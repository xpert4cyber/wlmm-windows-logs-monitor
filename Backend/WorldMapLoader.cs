using System.Buffers.Binary;
using System.Text;

namespace Wlm.Backend;

public sealed record WorldCountryShape(
    string IsoA2,
    string Name,
    string Continent,
    double CenterLon,
    double CenterLat,
    List<(double Lon, double Lat)[]> Rings);

/// <summary>
/// 100% pure-C# ESRI Shapefile (.shp + .dbf) parser for Natural Earth ne_110m_admin_0_countries.
/// Renders crisp offline vector world maps directly in native WPF with zero web/SVG/CDN dependencies.
/// </summary>
public static class WorldMapLoader
{
    public static List<WorldCountryShape> LoadShapefile(string shpPath)
    {
        var result = new List<WorldCountryShape>(200);
        if (!File.Exists(shpPath)) return result;

        var dbfPath = Path.ChangeExtension(shpPath, ".dbf");
        var attrs = File.Exists(dbfPath) ? ReadDbfAttributes(dbfPath) : [];

        using var fs = File.OpenRead(shpPath);
        using var br = new BinaryReader(fs);
        if (fs.Length < 100) return result;
        fs.Seek(100, SeekOrigin.Begin); // Skip 100-byte shapefile header

        int recIndex = 0;
        Span<byte> hdr = stackalloc byte[8];
        while (fs.Position + 8 <= fs.Length)
        {
            // Record header is big-endian: record number (4) + content length in 16-bit words (4)
            if (fs.Read(hdr) != 8) break;
            int contentWords = BinaryPrimitives.ReadInt32BigEndian(hdr[4..8]);
            long contentBytes = contentWords * 2L;
            long recEnd = fs.Position + contentBytes;
            if (recEnd > fs.Length || contentBytes < 4) break;

            int shapeType = br.ReadInt32(); // Little-endian
            var rings = new List<(double Lon, double Lat)[]>();

            if (shapeType == 5 && contentBytes >= 44) // Polygon
            {
                fs.Seek(32, SeekOrigin.Current); // Skip bounding box (4 * double)
                int numParts = br.ReadInt32();
                int numPoints = br.ReadInt32();
                if (numParts > 0 && numPoints > 0 && numParts < 4096 && numPoints < 200_000)
                {
                    var partStarts = new int[numParts];
                    for (int i = 0; i < numParts; i++) partStarts[i] = br.ReadInt32();

                    var pts = new (double Lon, double Lat)[numPoints];
                    for (int i = 0; i < numPoints; i++)
                    {
                        double x = br.ReadDouble();
                        double y = br.ReadDouble();
                        pts[i] = (x, y);
                    }

                    for (int i = 0; i < numParts; i++)
                    {
                        int s = Math.Clamp(partStarts[i], 0, numPoints);
                        int e = i + 1 < numParts ? Math.Clamp(partStarts[i + 1], s, numPoints) : numPoints;
                        int len = e - s;
                        if (len >= 3)
                        {
                            var ring = new (double Lon, double Lat)[len];
                            Array.Copy(pts, s, ring, 0, len);
                            rings.Add(ring);
                        }
                    }
                }
            }

            fs.Seek(recEnd, SeekOrigin.Begin);

            string iso = "";
            string name = "";
            string cont = "";
            if (recIndex < attrs.Count)
            {
                var d = attrs[recIndex];
                // Prefer ISO_A2_EH (handles France/Norway in Natural Earth where ISO_A2 can be "-99"!)
                iso = PickAttr(d, "ISO_A2_EH", "ISO_A2", "WB_A2");
                if (iso is "-99" or "-1" or "") iso = PickAttr(d, "POSTAL", "ADM0_A3");
                if (iso.Length > 2) iso = iso[..2];
                name = PickAttr(d, "NAME", "ADMIN", "NAME_LONG");
                cont = PickAttr(d, "CONTINENT", "REGION_UN");
            }

            if (rings.Count > 0)
            {
                // Compute rough centroid from largest ring for country pin fallback
                var main = rings.MaxBy(r => r.Length)!;
                double sumX = 0, sumY = 0;
                foreach (var p in main) { sumX += p.Lon; sumY += p.Lat; }
                result.Add(new WorldCountryShape(iso.ToUpperInvariant(), name, cont, sumX / main.Length, sumY / main.Length, rings));
            }
            recIndex++;
        }

        return result;
    }

    private static string PickAttr(Dictionary<string, string> d, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (d.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v) && v != "-99")
                return v;
        }
        return "";
    }

    private static List<Dictionary<string, string>> ReadDbfAttributes(string dbfPath)
    {
        var list = new List<Dictionary<string, string>>();
        try
        {
            using var fs = File.OpenRead(dbfPath);
            using var br = new BinaryReader(fs);
            if (fs.Length < 32) return list;

            br.ReadByte(); // version
            fs.Seek(3, SeekOrigin.Current); // date
            int numRecords = br.ReadInt32();
            short headerLen = br.ReadInt16();
            short recordLen = br.ReadInt16();
            fs.Seek(32, SeekOrigin.Begin);

            var fields = new List<(string Name, int Length)>();
            while (fs.Position + 32 <= headerLen)
            {
                byte first = br.ReadByte();
                if (first == 0x0D) break;
                var nameBytes = new byte[11];
                nameBytes[0] = first;
                if (fs.Read(nameBytes, 1, 10) != 10) break;
                var fname = Encoding.ASCII.GetString(nameBytes).TrimEnd('\0', ' ');
                fs.Seek(5, SeekOrigin.Current); // type (1) + disp (4)
                int flen = br.ReadByte();
                fs.Seek(15, SeekOrigin.Current); // rest of descriptor
                fields.Add((fname, flen));
            }

            fs.Seek(headerLen, SeekOrigin.Begin);
            var buf = new byte[recordLen];
            for (int r = 0; r < numRecords; r++)
            {
                if (fs.Read(buf, 0, recordLen) != recordLen) break;
                var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                int off = 1; // skip deletion flag byte
                foreach (var (fname, flen) in fields)
                {
                    if (off + flen > recordLen) break;
                    if (fname is "ISO_A2" or "ISO_A2_EH" or "WB_A2" or "POSTAL" or "ADM0_A3" or "NAME" or "ADMIN" or "NAME_LONG" or "CONTINENT" or "REGION_UN")
                    {
                        var val = Encoding.UTF8.GetString(buf, off, flen).Trim(' ', '\0');
                        dict[fname] = val;
                    }
                    off += flen;
                }
                list.Add(dict);
            }
        }
        catch { }
        return list;
    }
}
