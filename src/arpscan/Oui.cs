using System.Globalization;
using System.Net.NetworkInformation;

namespace arpscan;

/// <summary>
/// Looks up the vendor a MAC address prefix is registered to, using the IEEE registry
/// embedded in the assembly (oui.txt, see tools/update-oui.ps1).
/// </summary>
public static class Oui
{
    private static readonly Lazy<Dictionary<uint, string>> Registry = new(Load);

    public static string Lookup(PhysicalAddress mac)
    {
        var bytes = mac.GetAddressBytes();
        if (bytes.Length < 3) return "";

        // locally administered addresses aren't registered to anybody, these days they're
        // almost always the randomised "private" addresses of phones and laptops
        if ((bytes[0] & 0x02) != 0) return "(randomised)";

        var prefix = (uint)(bytes[0] << 16 | bytes[1] << 8 | bytes[2]);

        return Registry.Value.GetValueOrDefault(prefix, "");
    }

    private static Dictionary<uint, string> Load()
    {
        var registry = new Dictionary<uint, string>(capacity: 45000);

        using var stream = typeof(Oui).Assembly.GetManifestResourceStream("oui.txt");
        if (stream == null) return registry;

        using var reader = new StreamReader(stream);

        // AABBCC<tab>Vendor name
        while (reader.ReadLine() is { } line)
        {
            if (line.Length > 7 && uint.TryParse(line.AsSpan(0, 6), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var prefix))
            {
                registry[prefix] = line[7..];
            }
        }

        return registry;
    }
}
