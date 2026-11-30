using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading.Channels;
using Spectre.Console;

namespace arpscan;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var all = false;
        var noPrompt = false;
        var concurrency = ArpScanner.DefaultConcurrency;
        var ports = new SortedSet<int>(PortScanner.DefaultPorts);

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];

            switch (arg)
            {
                case "-a" or "--all":
                    all = true;
                    break;
                case "-d" or "--default":
                    noPrompt = true;
                    break;
                case "-c" or "--concurrency":
                    if (++i >= args.Length || !int.TryParse(args[i], out concurrency) || concurrency is < 1 or > 8192)
                    {
                        AnsiConsole.MarkupLine("[red]--concurrency needs a number between 1 and 8192.[/]");
                        return 1;
                    }
                    break;
                case "-h" or "--help" or "-?" or "/?":
                    PrintUsage();
                    return 0;
                default:
                    // anything else is a port, a port range, or a comma separated list of them
                    if (PortScanner.TryParse(arg, ports)) break;

                    AnsiConsole.MarkupLineInterpolated($"[red]Unknown option:[/] {arg}");
                    PrintUsage();
                    return 1;
            }
        }

        // don't leave the cursor hidden if we're interrupted mid-scan
        Console.CancelKeyPress += (_, _) => AnsiConsole.Cursor.Show();

        var targets = ScanTarget.Discover();
        if (targets.Count == 0)
        {
            AnsiConsole.MarkupLine("[yellow]No scannable IPv4 networks found.[/] Interfaces must be up, and networks no larger than a /19.");
            return 1;
        }

        var selected = SelectTargets(targets, all, noPrompt);
        if (selected.Count == 0)
        {
            AnsiConsole.MarkupLine("[yellow]Nothing selected to scan.[/]");
            return 1;
        }

        // every network is scanned at once in the background, and reported one after another
        var scanner = new ArpScanner(concurrency);
        var portScanner = new PortScanner(ports);
        var scans = selected.Select(target => new Scan(target, scanner, portScanner)).ToList();

        try
        {
            foreach (var scan in scans)
            {
                await Report(scan);
            }
        }
        catch (Exception e) when (e is PlatformNotSupportedException or IOException or System.Net.Sockets.SocketException)
        {
            AnsiConsole.MarkupLineInterpolated($"[red]Scan failed:[/] {e.Message}");
            return 1;
        }

        return 0;
    }

    private static List<ScanTarget> SelectTargets(List<ScanTarget> targets, bool all, bool noPrompt)
    {
        if (all) return targets;

        var defaults = targets.Where(t => t.IsDefaultRoute).ToList();

        if (targets.Count == 1) return targets;

        if (noPrompt || !AnsiConsole.Profile.Capabilities.Interactive || Console.IsInputRedirected)
        {
            if (defaults.Count == 0)
            {
                AnsiConsole.MarkupLine("[yellow]Couldn't work out which interface owns the default route.[/] Use --all, or run interactively to choose.");
            }

            return defaults;
        }

        var nameWidth = targets.Max(t => t.Interface.Name.Length);
        var cidrWidth = targets.Max(t => t.Subnet.ToString().Length);

        var prompt = new MultiSelectionPrompt<ScanTarget>()
            .Title("Which networks should be scanned?")
            .NotRequired()
            .PageSize(Math.Max(3, Math.Min(targets.Count, 20)))
            .InstructionsText("[grey](<space> to toggle, <enter> to scan)[/]")
            .UseConverter(t =>
            {
                var name = Markup.Escape(t.Interface.Name.PadRight(nameWidth));
                var cidr = t.Subnet.ToString().PadRight(cidrWidth);
                var note = t.IsDefaultRoute ? "  [green]default route[/]" : "";

                return $"{name}  {cidr}  [grey]{t.Subnet.HostCount,4} hosts[/]{note}";
            })
            .AddChoices(targets);

        foreach (var target in defaults)
        {
            prompt.Select(target);
        }

        return AnsiConsole.Prompt(prompt);
    }

    /// <summary>
    /// Prints the hosts found by a scan as they arrive, until the scan is finished.
    /// </summary>
    private static async Task Report(Scan scan)
    {
        var subnet = scan.Target.Subnet;
        var count = 0;

        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLineInterpolated($"Interface  . . . . . . : [bold]{scan.Target.Interface.Name}[/]");
        AnsiConsole.MarkupLineInterpolated($"Address  . . . . . . . : {subnet.Address}/{subnet.Mask}");
        AnsiConsole.MarkupLineInterpolated($"Network Address  . . . : {subnet.NetworkAddress}");
        AnsiConsole.MarkupLineInterpolated($"Broadcast Address  . . : {subnet.BroadcastAddress}");
        AnsiConsole.MarkupLineInterpolated($"Usable address range . : {subnet.FirstAddress} - {subnet.LastAddress}");
        AnsiConsole.MarkupLineInterpolated($"Size . . . . . . . . . : {subnet.HostCount} addresses");
        AnsiConsole.WriteLine();

        await AnsiConsole.Progress()
            .AutoClear(true)
            .Columns(new TaskDescriptionColumn(), new ProgressBarColumn(), new PercentageColumn(), new RemainingTimeColumn(), new SpinnerColumn())
            .StartAsync(async context =>
            {
                var progress = context.AddTask("Scanning", maxValue: subnet.HostCount);
                var reader = scan.Hosts.Reader;
                var available = reader.WaitToReadAsync().AsTask();

                while (true)
                {
                    progress.Value = scan.Completed;

                    // wake up regularly to keep the progress bar moving
                    if (await Task.WhenAny(available, Task.Delay(100)) != available) continue;
                    if (!await available) break;

                    while (reader.TryRead(out var host))
                    {
                        count++;
                        Print(host, subnet);
                    }

                    available = reader.WaitToReadAsync().AsTask();
                }
            });

        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLineInterpolated($"[grey]{count} of {subnet.HostCount} addresses responded.[/]");
    }

    private static void Print(Host host, Subnet subnet)
    {
        var bytes = host.Mac.GetAddressBytes();
        var mac = bytes.Length == 0 ? "unknown" : BitConverter.ToString(bytes);

        var vendor = host.Vendor.Length > 24 ? host.Vendor[..23] + "…" : host.Vendor;
        var name = host.Name ?? "";
        var ports = string.Join(",", host.Ports);
        var self = host.Address.Equals(subnet.Address) ? " [grey](this machine)[/]" : "";

        var line = $"  [green]{host.Address,-15}[/] [[{mac,-17}]]  {Markup.Escape(vendor.PadRight(24))}  [blue]{ports,-10}[/]  {Markup.Escape(name)}{self}";

        AnsiConsole.MarkupLine(line.TrimEnd());
    }

    private static void PrintUsage()
    {
        AnsiConsole.WriteLine($"""
            Usage: arpscan [options] [ports]

            Finds hosts on the local network by resolving every address with ARP, then
            looks up each one's vendor, hostname and open TCP ports.
            With no options, prompts for which networks to scan.

            Options:
              -d, --default         Don't prompt, scan the network which owns the default route
              -a, --all             Don't prompt, scan every eligible network
              -c, --concurrency N   Simultaneous ARP probes (default {ArpScanner.DefaultConcurrency})
              -h, --help            Show this help

            Ports:
              {string.Join(", ", PortScanner.DefaultPorts)} are always checked. Add more as ports, ranges or lists:
                arpscan 8080 5000-5010 3389,5900
            """);
    }

    private sealed record Host(IPAddress Address, PhysicalAddress Mac, string Vendor, string? Name, IReadOnlyList<int> Ports);

    /// <summary>
    /// A scan of one network, running in the background from the moment it's created.
    /// </summary>
    private sealed class Scan
    {
        private readonly PortScanner _portScanner;
        private int _completed;

        public Scan(ScanTarget target, ArpScanner scanner, PortScanner portScanner)
        {
            Target = target;
            _portScanner = portScanner;

            _ = Task.Run(() => Run(scanner));
        }

        public ScanTarget Target { get; }

        /// <summary>
        /// Hosts which answered, once their details have been looked up. Completes when the scan does.
        /// </summary>
        public Channel<Host> Hosts { get; } = Channel.CreateUnbounded<Host>();

        /// <summary>
        /// Number of addresses probed so far.
        /// </summary>
        public int Completed => Volatile.Read(ref _completed);

        private async Task Run(ArpScanner scanner)
        {
            var lookups = new ConcurrentBag<Task>();

            try
            {
                await scanner.ScanAsync(Target, (address, mac) => lookups.Add(Describe(address, mac)), n => Interlocked.Add(ref _completed, n));
                await Task.WhenAll(lookups);

                Hosts.Writer.Complete();
            }
            catch (Exception e)
            {
                Hosts.Writer.Complete(e);
            }
        }

        private async Task Describe(IPAddress address, PhysicalAddress mac)
        {
            var isSelf = address.Equals(Target.Subnet.Address);

            var name = isSelf ? Task.FromResult<string?>(Dns.GetHostName()) : HostnameResolver.ResolveAsync(address);
            var ports = _portScanner.ScanAsync(address);

            await Hosts.Writer.WriteAsync(new Host(address, mac, Oui.Lookup(mac), await name, await ports));
        }
    }
}
