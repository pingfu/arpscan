using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace arpscan;

public sealed partial class ArpScanner
{
    /// <summary>
    /// Windows: simultaneous SendARP() calls. Linux / macOS: addresses probed per second, which
    /// has to stay low enough not to overflow the kernel's neighbour table (1024 entries on Linux).
    /// </summary>
    public static int DefaultConcurrency => OperatingSystem.IsWindows() ? 512 : 128;

    private readonly int _concurrency;

    // Windows: a budget of in-flight probes, shared by every network being scanned
    private readonly SemaphoreSlim _probes;

    // Linux / macOS: the neighbour table is shared, so only one network gets to fill it at a time
    private readonly SemaphoreSlim _neighbourTable = new(1);

    public ArpScanner(int concurrency)
    {
        _concurrency = concurrency;
        _probes = new SemaphoreSlim(concurrency);

        if (OperatingSystem.IsWindows())
        {
            // the work is all blocking waits, so don't make the thread pool ramp up slowly
            ThreadPool.GetMinThreads(out var workers, out var io);
            ThreadPool.SetMinThreads(Math.Max(workers, concurrency + 64), io);
        }
    }

    /// <summary>
    /// Scans every host address in the target network. Safe to call for several networks at once.
    /// </summary>
    /// <param name="target">Network to scan.</param>
    /// <param name="found">Called (possibly concurrently) for each host which answers.</param>
    /// <param name="advance">Called (possibly concurrently) with the number of addresses just completed.</param>
    public async Task ScanAsync(ScanTarget target, Action<IPAddress, PhysicalAddress> found, Action<int> advance)
    {
        var self = target.Subnet.Address;
        var hosts = target.Subnet.Hosts.Where(h => !h.Equals(self)).ToList();

        // we don't need to ARP for our own address
        if (target.Subnet.HostCount > hosts.Count)
        {
            found(self, target.Interface.GetPhysicalAddress());
            advance(1);
        }

        if (OperatingSystem.IsWindows())
        {
            await ScanWindowsAsync(self, hosts, found, advance).ConfigureAwait(false);
        }
        else
        {
            await ScanUnixAsync(target, hosts, found, advance).ConfigureAwait(false);
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Windows: SendARP() resolves an address and blocks until it gets an answer or gives up
    // ---------------------------------------------------------------------------------------------

    [SupportedOSPlatform("windows")]
    private Task ScanWindowsAsync(IPAddress source, List<IPAddress> hosts, Action<IPAddress, PhysicalAddress> found, Action<int> advance)
    {
        var sourceAddress = BitConverter.ToUInt32(source.GetAddressBytes(), 0);

        return Task.WhenAll(hosts.Select(Probe));

        async Task Probe(IPAddress host)
        {
            await _probes.WaitAsync().ConfigureAwait(false);
            try
            {
                var mac = await Task.Run(() => Resolve(host)).ConfigureAwait(false);
                if (mac != null) found(host, mac);
            }
            finally
            {
                _probes.Release();
                advance(1);
            }
        }

        PhysicalAddress? Resolve(IPAddress host)
        {
            var mac = new byte[6];
            var length = mac.Length;

            var result = SendArp(BitConverter.ToUInt32(host.GetAddressBytes(), 0), sourceAddress, mac, ref length);

            return result == 0 && length == mac.Length ? new PhysicalAddress(mac) : null;
        }
    }

    [DllImport("iphlpapi.dll", EntryPoint = "SendARP")]
    private static extern int SendArp(uint destIpAddress, uint srcIpAddress, byte[] macAddress, ref int macAddressLength);

    // ---------------------------------------------------------------------------------------------
    // Linux / macOS: sending raw ARP frames needs root, so instead send a UDP datagram at each
    // address, which makes the kernel resolve it, and then read the answers out of the kernel's
    // neighbour table.
    // ---------------------------------------------------------------------------------------------

    private async Task ScanUnixAsync(ScanTarget target, List<IPAddress> hosts, Action<IPAddress, PhysicalAddress> found, Action<int> advance)
    {
        var settle = TimeSpan.FromSeconds(1);

        var seen = new HashSet<IPAddress>();
        var payload = new byte[1];

        await _neighbourTable.WaitAsync().ConfigureAwait(false);
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(target.Subnet.Address, 0));

            foreach (var batch in hosts.Chunk(_concurrency))
            {
                foreach (var host in batch)
                {
                    try
                    {
                        // discard port
                        socket.SendTo(payload, new IPEndPoint(host, 9));
                    }
                    catch (SocketException)
                    {
                        // e.g. host unreachable from a previous failed resolution, carry on
                    }
                }

                await Task.Delay(settle).ConfigureAwait(false);
                Report();
                advance(batch.Length);
            }

            // one more look for slow responders (sleepy wifi devices)
            await Task.Delay(settle).ConfigureAwait(false);
            Report();
        }
        finally
        {
            _neighbourTable.Release();
        }

        void Report()
        {
            foreach (var (address, mac) in ReadNeighbours(target.Interface.Name))
            {
                if (target.Subnet.Contains(address) && seen.Add(address))
                {
                    found(address, mac);
                }
            }
        }
    }

    private static IEnumerable<(IPAddress Address, PhysicalAddress Mac)> ReadNeighbours(string interfaceName)
    {
        return OperatingSystem.IsLinux() ? ReadProcNetArp(interfaceName) : ReadArpCommand(interfaceName);
    }

    /// <summary>
    /// Linux. Format of /proc/net/arp:
    /// <code>
    /// IP address       HW type     Flags       HW address            Mask     Device
    /// 192.168.0.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
    /// </code>
    /// </summary>
    private static IEnumerable<(IPAddress, PhysicalAddress)> ReadProcNetArp(string interfaceName)
    {
        const int complete = 0x2; // ATF_COM

        foreach (var line in File.ReadLines("/proc/net/arp").Skip(1))
        {
            var columns = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (columns.Length < 6 || columns[5] != interfaceName) continue;

            if (!int.TryParse(columns[2].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var flags) || (flags & complete) == 0) continue;

            if (IPAddress.TryParse(columns[0], out var address) && TryParseMac(columns[3], out var mac))
            {
                yield return (address, mac);
            }
        }
    }

    /// <summary>
    /// macOS (and other BSDs). Format of `arp -an`:
    /// <code>
    /// ? (192.168.0.1) at a4:83:e7:1:2:3 on en0 ifscope [ethernet]
    /// ? (192.168.0.9) at (incomplete) on en0 ifscope [ethernet]
    /// </code>
    /// </summary>
    private static IEnumerable<(IPAddress, PhysicalAddress)> ReadArpCommand(string interfaceName)
    {
        string output;
        try
        {
            using var process = Process.Start(new ProcessStartInfo("arp", "-an")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            })!;

            process.ErrorDataReceived += (_, _) => { };
            process.BeginErrorReadLine();
            output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            throw new PlatformNotSupportedException("Unable to read the ARP table, could not run 'arp -an'.", e);
        }

        foreach (Match match in ArpLine().Matches(output))
        {
            if (match.Groups["if"].Value != interfaceName) continue;

            if (IPAddress.TryParse(match.Groups["ip"].Value, out var address) && TryParseMac(match.Groups["mac"].Value, out var mac))
            {
                yield return (address, mac);
            }
        }
    }

    [GeneratedRegex(@"\((?<ip>[\d.]+)\) at (?<mac>[0-9a-fA-F:]+) on (?<if>\S+)")]
    private static partial Regex ArpLine();

    /// <summary>
    /// Parses aa:bb:cc:dd:ee:ff, tolerating the BSD habit of dropping leading zeros (a:b:c:d:e:f).
    /// </summary>
    private static bool TryParseMac(string value, out PhysicalAddress mac)
    {
        mac = PhysicalAddress.None;

        var parts = value.Split(':');
        if (parts.Length != 6) return false;

        var bytes = new byte[6];
        for (var i = 0; i < bytes.Length; i++)
        {
            if (!byte.TryParse(parts[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[i])) return false;
        }

        if (bytes.All(b => b == 0)) return false;

        mac = new PhysicalAddress(bytes);
        return true;
    }
}
