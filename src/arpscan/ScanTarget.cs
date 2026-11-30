using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace arpscan;

/// <summary>
/// An IPv4 network attached to a local interface which can be ARP scanned.
/// </summary>
public sealed class ScanTarget
{
    // restrict scanning to /19 networks and smaller
    private const int MaxHosts = 8190;

    private ScanTarget(NetworkInterface networkInterface, Subnet subnet)
    {
        Interface = networkInterface;
        Subnet = subnet;
    }

    public NetworkInterface Interface { get; }
    public Subnet Subnet { get; }

    /// <summary>
    /// True if this is the interface address the default route goes out of.
    /// </summary>
    public bool IsDefaultRoute { get; private set; }

    public static List<ScanTarget> Discover()
    {
        var targets = new List<ScanTarget>();
        var hasGateway = new HashSet<ScanTarget>();

        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            // Linux reports Unknown for plenty of perfectly healthy interfaces
            if (ni.OperationalStatus is not (OperationalStatus.Up or OperationalStatus.Unknown)) continue;
            if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp) continue;

            IPInterfaceProperties properties;
            var gateway = false;
            try
            {
                properties = ni.GetIPProperties();
                gateway = properties.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
            }
            catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
            {
                continue;
            }

            foreach (var unicast in properties.UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork) continue;

                // 169.254.0.0/16 (APIPA)
                var octets = unicast.Address.GetAddressBytes();
                if (octets[0] == 169 && octets[1] == 254) continue;

                var subnet = new Subnet(unicast.Address, unicast.IPv4Mask);
                if (subnet.HostCount is < 1 or > MaxHosts) continue;

                var target = new ScanTarget(ni, subnet);
                targets.Add(target);
                if (gateway) hasGateway.Add(target);
            }
        }

        // prefer the address the OS would actually route internet traffic from, and fall back to any
        // interface with a gateway (e.g. when a full-tunnel VPN owns the default route)
        var defaultAddress = GetDefaultRouteAddress();
        var defaults = targets.Where(t => t.Subnet.Address.Equals(defaultAddress)).ToList();
        if (defaults.Count == 0) defaults = targets.Where(hasGateway.Contains).ToList();

        foreach (var target in defaults)
        {
            target.IsDefaultRoute = true;
        }

        return targets;
    }

    /// <summary>
    /// Asks the routing table which local address would be used to reach the internet.
    /// Connecting a UDP socket selects a route, but doesn't put anything on the wire.
    /// </summary>
    private static IPAddress? GetDefaultRouteAddress()
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53));
            return (socket.LocalEndPoint as IPEndPoint)?.Address;
        }
        catch (SocketException)
        {
            // no default route
            return null;
        }
    }
}
