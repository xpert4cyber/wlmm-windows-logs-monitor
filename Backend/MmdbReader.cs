using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Wlm.Backend;

/// <summary>
/// 100% pure-C# read-only MaxMind DB v2 (.mmdb) binary reader (zero external NuGet packages).
/// Supports GeoLite2 (City/ASN/Country), DB-IP Lite, IPinfo Lite, IP2Location Lite, and IP2Proxy Lite MMDBs.
/// Uses MemoryMappedFile for near-zero managed heap footprint and thread-safe microsecond IP lookups.
/// </summary>
public sealed unsafe class MmdbReader : IDisposable
{
    private static readonly byte[] MetadataMarker =
        [0xAB, 0xCD, 0xEF, (byte)'M', (byte)'a', (byte)'x', (byte)'M', (byte)'i', (byte)'n', (byte)'d', (byte)'.', (byte)'c', (byte)'o', (byte)'m'];

    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _accessor;
    private readonly byte* _ptr;
    private readonly long _length;
    private readonly long _dataSectionStart;
    private readonly int _nodeCount;
    private readonly int _recordSize;
    private readonly int _nodeByteSize;
    private readonly int _searchTreeSize;
    private readonly int _ipVersion;
    private readonly int _ipv4StartNode;

    public string FilePath { get; }
    public string DatabaseType { get; }
    public DateTimeOffset BuildEpochUtc { get; }
    public int IpVersion => _ipVersion;
    public int NodeCount => _nodeCount;
    public long FileSizeBytes => _length;

    public MmdbReader(string path)
    {
        FilePath = path;
        var fi = new FileInfo(path);
        _length = fi.Length;
        if (_length < 64) throw new InvalidDataException($"MMDB too small: {path}");

        _mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, 0, MemoryMappedFileAccess.Read);
        _accessor = _mmf.CreateViewAccessor(0, _length, MemoryMappedFileAccess.Read);
        byte* p = null;
        _accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref p);
        _ptr = p;

        // Locate metadata marker within last 128 KB (per MaxMind DB spec)
        long metaOffset = FindMetadataOffset();
        if (metaOffset < 0)
        {
            Dispose();
            throw new InvalidDataException($"Invalid MMDB metadata marker: {path}");
        }

        // Decode metadata map directly from file offset
        var (metaObj, _) = DecodeValue(metaOffset, baseOffset: 0, depth: 0);
        if (metaObj is not Dictionary<string, object?> meta)
        {
            Dispose();
            throw new InvalidDataException($"Corrupt MMDB metadata map: {path}");
        }

        _nodeCount = GetInt(meta, "node_count");
        _recordSize = GetInt(meta, "record_size");
        _ipVersion = GetInt(meta, "ip_version");
        DatabaseType = meta.TryGetValue("database_type", out var dt) ? dt?.ToString() ?? "" : "";
        var epochSec = meta.TryGetValue("build_epoch", out var be) ? ToLong(be) : 0;
        BuildEpochUtc = epochSec > 0 ? DateTimeOffset.FromUnixTimeSeconds(epochSec) : DateTimeOffset.MinValue;

        if (_nodeCount <= 0 || _recordSize is not (24 or 28 or 32))
        {
            Dispose();
            throw new InvalidDataException($"Unsupported MMDB node_count={_nodeCount} record_size={_recordSize}: {path}");
        }

        _nodeByteSize = _recordSize / 4; // 2 records per node -> recordSize * 2 / 8
        _searchTreeSize = _nodeCount * _nodeByteSize;
        _dataSectionStart = _searchTreeSize + 16; // 16-byte null separator between tree and data
        _ipv4StartNode = _ipVersion == 6 ? ComputeIpv4StartNode() : 0;
    }

    public Dictionary<string, object?>? Find(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        bool isV4 = ip.AddressFamily == AddressFamily.InterNetwork;
        if (isV4 && _ipVersion != 4 && _ipVersion != 6) return null;
        if (!isV4 && _ipVersion != 6) return null;

        Span<byte> bytes = stackalloc byte[16];
        int byteCount = isV4 ? 4 : 16;
        if (!ip.TryWriteBytes(bytes[..byteCount], out int written) || written != byteCount) return null;

        int node = isV4 ? _ipv4StartNode : 0;
        int bitCount = byteCount * 8;

        for (int i = 0; i < bitCount && node < _nodeCount; i++)
        {
            int bit = (bytes[i >> 3] >> (7 - (i & 7))) & 1;
            node = ReadNodeRecord(node, bit);
        }

        if (node == _nodeCount) return null; // Not found
        if (node > _nodeCount)
        {
            long dataOffset = (node - _nodeCount) - 16 + _dataSectionStart;
            if (dataOffset < _dataSectionStart || dataOffset >= _length) return null;
            var (obj, _) = DecodeValue(dataOffset, _dataSectionStart, 0);
            return obj as Dictionary<string, object?>;
        }
        return null;
    }

    private int ComputeIpv4StartNode()
    {
        int node = 0;
        // Traverse 96 zero bits (::/96 prefix in IPv6 tree)
        for (int i = 0; i < 96 && node < _nodeCount; i++)
            node = ReadNodeRecord(node, 0);
        return node;
    }

    private int ReadNodeRecord(int nodeNum, int index)
    {
        long off = (long)nodeNum * _nodeByteSize;
        if (off + _nodeByteSize > _searchTreeSize) return _nodeCount;

        if (_recordSize == 24)
        {
            off += index * 3;
            return (_ptr[off] << 16) | (_ptr[off + 1] << 8) | _ptr[off + 2];
        }
        if (_recordSize == 28)
        {
            byte mid = _ptr[off + 3];
            if (index == 0)
                return ((mid & 0xF0) << 20) | (_ptr[off] << 16) | (_ptr[off + 1] << 8) | _ptr[off + 2];
            return ((mid & 0x0F) << 24) | (_ptr[off + 4] << 16) | (_ptr[off + 5] << 8) | _ptr[off + 6];
        }
        // 32-bit
        off += index * 4;
        return (int)BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(_ptr + off, 4));
    }

    private long FindMetadataOffset()
    {
        long searchStart = Math.Max(0, _length - 131072 - MetadataMarker.Length);
        int markerLen = MetadataMarker.Length;
        // Scan backwards so we always match the real trailing metadata marker
        for (long i = _length - markerLen; i >= searchStart; i--)
        {
            if (_ptr[i] != MetadataMarker[0]) continue;
            bool match = true;
            for (int j = 1; j < markerLen; j++)
            {
                if (_ptr[i + j] != MetadataMarker[j]) { match = false; break; }
            }
            if (match) return i + markerLen;
        }
        return -1;
    }

    private (object? Value, long NextOffset) DecodeValue(long offset, long baseOffset, int depth)
    {
        if (depth > 32 || offset < 0 || offset >= _length) return (null, offset);
        byte ctrl = _ptr[offset++];
        int type = ctrl >> 5;

        // Pointer (type 1)
        if (type == 1)
        {
            int pSize = (ctrl >> 3) & 0x03;
            int val3 = ctrl & 0x07;
            long ptrOffset = pSize switch
            {
                0 => ((long)val3 << 8) | _ptr[offset++],
                1 => (((long)val3 << 16) | ((long)_ptr[offset] << 8) | _ptr[offset + 1]) + 2048,
                2 => (((long)val3 << 24) | ((long)_ptr[offset] << 16) | ((long)_ptr[offset + 1] << 8) | _ptr[offset + 2]) + 526336,
                _ => BinaryPrimitives.ReadUInt32BigEndian(new ReadOnlySpan<byte>(_ptr + offset, 4))
            };
            if (pSize == 1) offset += 2;
            else if (pSize == 2) offset += 3;
            else if (pSize == 3) offset += 4;

            var (target, _) = DecodeValue(baseOffset + ptrOffset, baseOffset, depth + 1);
            return (target, offset);
        }

        // Extended type (type 0)
        if (type == 0)
            type = 7 + _ptr[offset++];

        int size = ctrl & 0x1F;
        if (size == 29) size = 29 + _ptr[offset++];
        else if (size == 30) { size = 285 + ((_ptr[offset] << 8) | _ptr[offset + 1]); offset += 2; }
        else if (size == 31) { size = 65821 + ((_ptr[offset] << 16) | (_ptr[offset + 1] << 8) | _ptr[offset + 2]); offset += 3; }

        switch (type)
        {
            case 2: // UTF-8 String
                if (offset + size > _length) return ("", _length);
                var str = Encoding.UTF8.GetString(new ReadOnlySpan<byte>(_ptr + offset, size));
                return (str, offset + size);

            case 3: // Double (IEEE-754 BE 8 bytes)
                if (offset + 8 > _length) return (0.0, _length);
                return (BinaryPrimitives.ReadDoubleBigEndian(new ReadOnlySpan<byte>(_ptr + offset, 8)), offset + 8);

            case 4: // Bytes
                if (offset + size > _length) return (Array.Empty<byte>(), _length);
                return (new ReadOnlySpan<byte>(_ptr + offset, size).ToArray(), offset + size);

            case 5: // Uint16
                return ((uint)ReadUnsigned(offset, size), offset + size);

            case 6: // Uint32
                return ((uint)ReadUnsigned(offset, size), offset + size);

            case 7: // Map
                var map = new Dictionary<string, object?>(size, StringComparer.Ordinal);
                long cur = offset;
                for (int i = 0; i < size; i++)
                {
                    var (kObj, afterKey) = DecodeValue(cur, baseOffset, depth + 1);
                    var (vObj, afterVal) = DecodeValue(afterKey, baseOffset, depth + 1);
                    if (kObj is string ks) map[ks] = vObj;
                    cur = afterVal;
                }
                return (map, cur);

            case 8: // Int32 (BE signed)
                return ((int)ReadUnsigned(offset, size), offset + size);

            case 9: // Uint64
                return (ReadUnsigned(offset, size), offset + size);

            case 10: // Uint128
                return (new ReadOnlySpan<byte>(_ptr + offset, Math.Min(size, (int)(_length - offset))).ToArray(), offset + size);

            case 11: // Array
                var arr = new List<object?>(size);
                long acur = offset;
                for (int i = 0; i < size; i++)
                {
                    var (item, next) = DecodeValue(acur, baseOffset, depth + 1);
                    arr.Add(item);
                    acur = next;
                }
                return (arr, acur);

            case 14: // Boolean (value encoded in size 0/1)
                return (size != 0, offset);

            case 15: // Float (IEEE-754 BE 4 bytes)
                if (offset + 4 > _length) return (0f, _length);
                return (BinaryPrimitives.ReadSingleBigEndian(new ReadOnlySpan<byte>(_ptr + offset, 4)), offset + 4);

            default:
                return (null, offset + size);
        }
    }

    private ulong ReadUnsigned(long offset, int size)
    {
        if (size <= 0 || offset + size > _length) return 0;
        ulong val = 0;
        for (int i = 0; i < size; i++)
            val = (val << 8) | _ptr[offset + i];
        return val;
    }

    private static int GetInt(Dictionary<string, object?> map, string key)
        => map.TryGetValue(key, out var v) ? (int)ToLong(v) : 0;

    private static long ToLong(object? v) => v switch
    {
        int i => i,
        uint u => u,
        long l => l,
        ulong ul => (long)ul,
        double d => (long)d,
        _ => 0
    };

    public void Dispose()
    {
        try { _accessor.SafeMemoryMappedViewHandle.ReleasePointer(); } catch { }
        try { _accessor.Dispose(); } catch { }
        try { _mmf.Dispose(); } catch { }
    }
}
