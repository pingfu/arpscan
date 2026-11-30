using System.Net;
using System.Net.Sockets;
using System.Text;

namespace arpscan;

/// <summary>
/// Tries to find a name for an address on the local network.
/// </summary>
public static class HostnameResolver
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(1500);

    /// <summary>
    /// Asks reverse DNS, mDNS and NetBIOS at the same time, and returns the first answer in that
    /// order of preference. Null if nobody knows.
    /// </summary>
    public static async Task<string?> ResolveAsync(IPAddress address)
    {
        var dns = ReverseDnsAsync(address);
        var mdns = MdnsAsync(address);
        var netbios = NetBiosAsync(address);

        return Clean(await dns.ConfigureAwait(false))
            ?? Clean(await mdns.ConfigureAwait(false))
            ?? Clean(await netbios.ConfigureAwait(false));
    }

    private static string? Clean(string? name)
    {
        if (name == null) return null;

        name = new string(name.Where(c => !char.IsControl(c)).ToArray()).Trim().TrimEnd('.');

        return name.Length == 0 ? null : name;
    }

    // ---------------------------------------------------------------------------------------------
    // Reverse DNS: whatever the system resolver says. Works when the router registers DHCP names.
    // ---------------------------------------------------------------------------------------------

    private static async Task<string?> ReverseDnsAsync(IPAddress address)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(address).WaitAsync(Timeout).ConfigureAwait(false);

            // some resolvers hand the address back when there's no name
            return IPAddress.TryParse(entry.HostName, out _) ? null : entry.HostName;
        }
        catch (Exception e) when (e is SocketException or TimeoutException or ArgumentException)
        {
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // mDNS: a PTR query for d.c.b.a.in-addr.arpa sent straight to the host on port 5353.
    // Answered by Apple devices, printers, and anything running Avahi.
    // ---------------------------------------------------------------------------------------------

    private static async Task<string?> MdnsAsync(IPAddress address)
    {
        var octets = address.GetAddressBytes();
        var name = $"{octets[3]}.{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa";

        var query = new List<byte>
        {
            0x00, 0x00, // id
            0x00, 0x00, // flags: standard query
            0x00, 0x01, // one question
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };

        foreach (var label in name.Split('.'))
        {
            query.Add((byte)label.Length);
            query.AddRange(Encoding.ASCII.GetBytes(label));
        }

        query.AddRange([
            0x00,       // end of name
            0x00, 0x0C, // type PTR
            0x80, 0x01  // class IN, unicast response please
        ]);

        var response = await ExchangeAsync(address, 5353, query.ToArray()).ConfigureAwait(false);

        return response == null ? null : ParsePtr(response);
    }

    private static string? ParsePtr(byte[] message)
    {
        if (message.Length < 12) return null;

        var questions = message[4] << 8 | message[5];
        var answers = message[6] << 8 | message[7];
        var offset = 12;

        for (var i = 0; i < questions; i++)
        {
            if (ReadName(message, ref offset) == null) return null;
            offset += 4; // type, class
        }

        for (var i = 0; i < answers; i++)
        {
            if (ReadName(message, ref offset) == null || offset + 10 > message.Length) return null;

            var type = message[offset] << 8 | message[offset + 1];
            var length = message[offset + 8] << 8 | message[offset + 9];
            offset += 10; // type, class, ttl, rdlength

            if (type == 0x0C) return ReadName(message, ref offset);

            offset += length;
        }

        return null;
    }

    /// <summary>
    /// Reads a (possibly compressed) DNS name, leaving offset just past where it was written.
    /// </summary>
    private static string? ReadName(byte[] message, ref int offset)
    {
        var name = new StringBuilder();
        var position = offset;
        var jumped = false;
        var hops = 0;

        while (true)
        {
            if (position >= message.Length) return null;

            int length = message[position];

            if (length == 0)
            {
                if (!jumped) offset = position + 1;
                return name.ToString();
            }

            // compression pointer to somewhere else in the message
            if ((length & 0xC0) == 0xC0)
            {
                if (position + 1 >= message.Length || ++hops > 16) return null;
                if (!jumped) offset = position + 2;

                jumped = true;
                position = (length & 0x3F) << 8 | message[position + 1];
                continue;
            }

            position++;
            if (position + length > message.Length) return null;

            if (name.Length > 0) name.Append('.');
            name.Append(Encoding.UTF8.GetString(message, position, length));
            position += length;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // NetBIOS: a node status request on port 137. Answered by Windows, Samba, and most NAS boxes.
    // ---------------------------------------------------------------------------------------------

    private static async Task<string?> NetBiosAsync(IPAddress address)
    {
        var query = new List<byte>
        {
            0xA5, 0x5A, // id
            0x00, 0x00, // flags: query
            0x00, 0x01, // one question
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20        // name length
        };

        // the wildcard name "*", padded with nulls to 16 bytes, each byte encoded as two letters
        query.AddRange("CK"u8);
        query.AddRange(Enumerable.Repeat((byte)'A', 30));

        query.AddRange([
            0x00,       // end of name
            0x00, 0x21, // type NBSTAT
            0x00, 0x01  // class IN
        ]);

        var response = await ExchangeAsync(address, 137, query.ToArray()).ConfigureAwait(false);

        // header (12), name (34), type, class, ttl, rdlength (10), then the name count
        const int countOffset = 56;
        const int entrySize = 18;

        if (response == null || response.Length <= countOffset) return null;

        for (var i = 0; i < response[countOffset]; i++)
        {
            var entry = countOffset + 1 + i * entrySize;
            if (entry + entrySize > response.Length) break;

            var suffix = response[entry + 15];
            var isGroup = (response[entry + 16] & 0x80) != 0;

            // suffix 0x00 on a unique name is the workstation (computer) name
            if (suffix == 0x00 && !isGroup)
            {
                return Encoding.ASCII.GetString(response, entry, 15).TrimEnd();
            }
        }

        return null;
    }

    private static async Task<byte[]?> ExchangeAsync(IPAddress address, int port, byte[] request)
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            using var timeout = new CancellationTokenSource(Timeout);

            await socket.ConnectAsync(new IPEndPoint(address, port), timeout.Token).ConfigureAwait(false);
            await socket.SendAsync(request, SocketFlags.None, timeout.Token).ConfigureAwait(false);

            var buffer = new byte[1500];
            var received = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token).ConfigureAwait(false);

            return buffer[..received];
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException)
        {
            // nothing listening, or no answer
            return null;
        }
    }
}
