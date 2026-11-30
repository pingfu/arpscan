using System.Net;
using System.Net.NetworkInformation;
using Spectre.Console;

namespace arpscan;

public static class Program
{
    public static int Main(string[] args)
    {
        var all = false;
        var noPrompt = false;

        foreach (var arg in args)
        {
            switch (arg)
            {
                case "-a" or "--all":
                    all = true;
                    break;
                case "-d" or "--default":
                    noPrompt = true;
                    break;
                case "-h" or "--help" or "-?" or "/?":
                    PrintUsage();
                    return 0;
                default:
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

        foreach (var target in selected)
        {
            Scan(target);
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

    private static void Scan(ScanTarget target)
    {
        var subnet = target.Subnet;
        var count = 0;
        var consoleLock = new Lock();

        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLineInterpolated($"Interface  . . . . . . : [bold]{target.Interface.Name}[/]");
        AnsiConsole.MarkupLineInterpolated($"Address  . . . . . . . : {subnet.Address}/{subnet.Mask}");
        AnsiConsole.MarkupLineInterpolated($"Network Address  . . . : {subnet.NetworkAddress}");
        AnsiConsole.MarkupLineInterpolated($"Broadcast Address  . . : {subnet.BroadcastAddress}");
        AnsiConsole.MarkupLineInterpolated($"Usable address range . : {subnet.FirstAddress} - {subnet.LastAddress}");
        AnsiConsole.MarkupLineInterpolated($"Size . . . . . . . . . : {subnet.HostCount} addresses");
        AnsiConsole.WriteLine();

        AnsiConsole.Progress()
            .AutoClear(true)
            .Columns(new TaskDescriptionColumn(), new ProgressBarColumn(), new PercentageColumn(), new RemainingTimeColumn(), new SpinnerColumn())
            .Start(context =>
            {
                var progress = context.AddTask("Scanning", maxValue: subnet.HostCount);

                ArpScanner.Scan(target, Found, n => progress.Increment(n));
            });

        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLineInterpolated($"[grey]{count} of {subnet.HostCount} addresses responded.[/]");

        void Found(IPAddress address, PhysicalAddress mac)
        {
            var self = address.Equals(subnet.Address) ? " [grey](this machine)[/]" : "";

            // prevent output from concurrent callbacks overlapping
            lock (consoleLock)
            {
                count++;
                AnsiConsole.MarkupLine($"  [green]{address,-15}[/] [[{FormatMac(mac)}]]{self}");
            }
        }
    }

    private static string FormatMac(PhysicalAddress mac)
    {
        var bytes = mac.GetAddressBytes();
        return bytes.Length == 0 ? "unknown" : BitConverter.ToString(bytes);
    }

    private static void PrintUsage()
    {
        AnsiConsole.WriteLine("""
            Usage: arpscan [options]

            Finds hosts on the local network by resolving every address with ARP.
            With no options, prompts for which networks to scan.

            Options:
              -d, --default   Don't prompt, scan the network which owns the default route
              -a, --all       Don't prompt, scan every eligible network
              -h, --help      Show this help
            """);
    }
}
