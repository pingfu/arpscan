using System.Net;
using System.Net.Sockets;

namespace arpscan;

/// <summary>
/// Checks which TCP ports accept a connection.
/// </summary>
public sealed class PortScanner
{
    public static readonly int[] DefaultPorts = [22, 80, 443];

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(1);

    // shared across every host, so a large port range can't exhaust sockets
    private readonly SemaphoreSlim _gate = new(256);
    private readonly int[] _ports;

    public PortScanner(IEnumerable<int> ports)
    {
        _ports = ports.Distinct().Order().ToArray();
    }

    /// <summary>
    /// Returns the open ports on the host, in ascending order.
    /// </summary>
    public async Task<IReadOnlyList<int>> ScanAsync(IPAddress address)
    {
        var open = await Task.WhenAll(_ports.Select(port => IsOpenAsync(address, port))).ConfigureAwait(false);

        return _ports.Where((_, i) => open[i]).ToList();
    }

    private async Task<bool> IsOpenAsync(IPAddress address, int port)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            using var timeout = new CancellationTokenSource(Timeout);

            await socket.ConnectAsync(new IPEndPoint(address, port), timeout.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException)
        {
            // refused, unreachable, or filtered
            return false;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Parses a port specification such as "8080", "5000-5010" or "8080,5000-5010".
    /// </summary>
    public static bool TryParse(string value, ICollection<int> ports)
    {
        var parsed = new List<int>();

        foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var range = part.Split('-');
            if (range.Length > 2) return false;

            if (!TryParsePort(range[0], out var first)) return false;

            var last = first;
            if (range.Length == 2 && (!TryParsePort(range[1], out last) || last < first)) return false;

            parsed.AddRange(Enumerable.Range(first, last - first + 1));
        }

        if (parsed.Count == 0) return false;

        foreach (var port in parsed)
        {
            ports.Add(port);
        }

        return true;
    }

    private static bool TryParsePort(string value, out int port)
    {
        return int.TryParse(value, System.Globalization.NumberStyles.None, null, out port) && port is >= 1 and <= 65535;
    }
}
