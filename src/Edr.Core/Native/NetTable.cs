using System.Net;
using System.Runtime.InteropServices;

namespace Edr.Core.Native;

public static partial class NetTable
{
    public readonly record struct Connection(string Remote, int RemotePort, string Local, int Pid);

    public readonly record struct Route(string Destination, int PrefixBits, string NextHop, int IfIndex);

    private const int AfInet = 2, AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const uint StateSynSent = 3, StateEstablished = 5;

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedTcpTable(nint table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int af, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetIpForwardTable(nint table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order);

    [LibraryImport("dnsapi.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DnsGetCacheDataTable(out nint entries);

    [LibraryImport("dnsapi.dll")]
    private static partial void DnsFree(nint data, int freeType);

    private static nint Fill(Func<nint, int, (uint Err, int Size)> call, out int size)
    {
        size = 0;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var (err, need) = call(0, 0);
            if (err != 122 && err != 0) return 0;
            need = Math.Max(need, 64) + 4096;
            var buf = Marshal.AllocHGlobal(need);
            var (err2, got) = call(buf, need);
            if (err2 == 0) { size = got; return buf; }
            Marshal.FreeHGlobal(buf);
            if (err2 != 122) return 0;
        }
        return 0;
    }

    private static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    public static List<Connection> TcpConnections()
    {
        var list = new List<Connection>();
        foreach (var af in new[] { AfInet, AfInet6 })
        {
            var buf = Fill((p, n) => { var s = n; var e = GetExtendedTcpTable(p, ref s, false, af, TcpTableOwnerPidAll, 0); return (e, s); }, out _);
            if (buf == 0) continue;
            try
            {
                var count = Marshal.ReadInt32(buf);
                var rowSize = af == AfInet ? 24 : 56;
                for (var i = 0; i < count && i < 200_000; i++)
                {
                    var row = buf + 4 + i * rowSize;
                    if (af == AfInet)
                    {
                        var state = (uint)Marshal.ReadInt32(row);
                        if (state is not (StateEstablished or StateSynSent)) continue;
                        var local = new IPAddress((uint)Marshal.ReadInt32(row + 4));
                        var remote = new IPAddress((uint)Marshal.ReadInt32(row + 12));
                        list.Add(new(remote.ToString(), Port((uint)Marshal.ReadInt32(row + 16)), local.ToString(), Marshal.ReadInt32(row + 20)));
                    }
                    else
                    {
                        var state = (uint)Marshal.ReadInt32(row + 48);
                        if (state is not (StateEstablished or StateSynSent)) continue;
                        var lb = new byte[16];
                        var rb = new byte[16];
                        Marshal.Copy(row, lb, 0, 16);
                        Marshal.Copy(row + 24, rb, 0, 16);
                        var remote = new IPAddress(rb);
                        var text = remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4().ToString() : remote.ToString();
                        list.Add(new(text, Port((uint)Marshal.ReadInt32(row + 44)), new IPAddress(lb).ToString(), Marshal.ReadInt32(row + 52)));
                    }
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return list;
    }

    public static List<Route> Routes()
    {
        var list = new List<Route>();
        var buf = Fill((p, n) => { var s = n; var e = GetIpForwardTable(p, ref s, false); return (e, s); }, out _);
        if (buf == 0) return list;
        try
        {
            var count = Marshal.ReadInt32(buf);
            for (var i = 0; i < count && i < 100_000; i++)
            {
                var row = buf + 4 + i * 56;
                var dest = new IPAddress((uint)Marshal.ReadInt32(row));
                var mask = (uint)Marshal.ReadInt32(row + 4);
                var bits = System.Numerics.BitOperations.PopCount(mask);
                var hop = new IPAddress((uint)Marshal.ReadInt32(row + 12));
                list.Add(new(dest.ToString(), bits, hop.ToString(), Marshal.ReadInt32(row + 16)));
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }

    public static List<string> DnsCacheNames(int max = 20_000)
    {
        var names = new List<string>();
        try
        {
            if (!DnsGetCacheDataTable(out var head)) return names;
            var p = head;
            while (p != 0)
            {
                var next = Marshal.ReadIntPtr(p);
                var name = Marshal.ReadIntPtr(p + IntPtr.Size);
                if (name != 0)
                {
                    if (names.Count < max && Marshal.PtrToStringUni(name) is { Length: > 0 } s) names.Add(s);
                    DnsFree(name, 0);
                }
                DnsFree(p, 0);
                p = next;
            }
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { }
        return names;
    }
}
