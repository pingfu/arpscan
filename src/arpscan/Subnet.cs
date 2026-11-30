using System.Buffers.Binary;
using System.Net;
using System.Numerics;

namespace arpscan;

/// <summary>
/// An IPv4 interface address and the network it sits on.
/// </summary>
public sealed class Subnet
{
    private readonly uint _network;
    private readonly uint _broadcast;

    public Subnet(IPAddress address, IPAddress mask)
    {
        Address = address;
        Mask = mask;

        var ip = ToUInt32(address);
        var maskBits = ToUInt32(mask);

        _network = ip & maskBits;
        _broadcast = ip | ~maskBits;

        PrefixLength = BitOperations.PopCount(maskBits);
    }

    public IPAddress Address { get; }
    public IPAddress Mask { get; }
    public int PrefixLength { get; }

    public IPAddress NetworkAddress => ToIPAddress(_network);
    public IPAddress BroadcastAddress => ToIPAddress(_broadcast);
    public IPAddress FirstAddress => ToIPAddress(_network + 1);
    public IPAddress LastAddress => ToIPAddress(_broadcast - 1);

    /// <summary>
    /// Number of usable host addresses (excludes the network and broadcast addresses).
    /// Zero for /31 and /32 networks.
    /// </summary>
    public long HostCount => Math.Max(0, (long)_broadcast - _network - 1);

    public IEnumerable<IPAddress> Hosts
    {
        get
        {
            for (var i = _network + 1; i < _broadcast; i++)
            {
                yield return ToIPAddress(i);
            }
        }
    }

    public bool Contains(IPAddress address)
    {
        var ip = ToUInt32(address);
        return ip >= _network && ip <= _broadcast;
    }

    public override string ToString() => $"{Address}/{PrefixLength}";

    private static uint ToUInt32(IPAddress address) => BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());

    private static IPAddress ToIPAddress(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }
}
