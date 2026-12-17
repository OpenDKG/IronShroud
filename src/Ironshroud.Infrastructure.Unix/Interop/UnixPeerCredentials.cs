// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Ironshroud.Infrastructure.Unix.Interop;

/// <summary>
/// Effective uid of the process on the other end of a connected Unix domain socket:
/// <c>getpeereid(2)</c> on macOS/BSD, <c>SO_PEERCRED</c> on Linux (development and CI).
/// </summary>
internal static class UnixPeerCredentials
{
    private const int SolSocketLinux = 1;

    private const int SoPeerCredLinux = 17;

    private const int SolLocalMac = 0;

    private const int LocalPeerPidMac = 0x002;

    private const int ProcPidPathInfoMaxSize = 4096;

    /// <summary>Pid of the peer of a connected Unix socket (<c>LOCAL_PEERPID</c> on macOS, <c>SO_PEERCRED</c> on Linux).</summary>
    public static bool TryGetPeerProcessId(Socket socket, out int pid)
    {
        ArgumentNullException.ThrowIfNull(socket);
        pid = 0;

        try
        {
            var fd = checked((int)socket.Handle);
            if (OperatingSystem.IsMacOS())
            {
                var value = 0;
                var length = sizeof(int);
                if (getsockopt(fd, SolLocalMac, LocalPeerPidMac, ref value, ref length) != 0 || value <= 0)
                {
                    return false;
                }

                pid = value;
                return true;
            }

            if (OperatingSystem.IsLinux())
            {
                var credentials = default(UCred);
                var length = Marshal.SizeOf<UCred>();
                if (getsockopt(fd, SolSocketLinux, SoPeerCredLinux, ref credentials, ref length) != 0 || credentials.Pid <= 0)
                {
                    return false;
                }

                pid = credentials.Pid;
                return true;
            }
        }
        catch (Exception exception) when (exception is
                     DllNotFoundException or EntryPointNotFoundException or ObjectDisposedException)
        {
            return false;
        }

        return false;
    }

    /// <summary>Resolves the executable path of a peer process id (<c>/proc/&lt;pid&gt;/exe</c> on Linux, <c>proc_pidpath</c> on macOS).</summary>
    public static bool TryGetProcessExecutablePath(int pid, out string path)
    {
        path = string.Empty;
        if (pid <= 0)
        {
            return false;
        }

        try
        {
            if (OperatingSystem.IsLinux())
            {
                var linkPath = $"/proc/{pid}/exe";
                var target = File.ResolveLinkTarget(linkPath, returnFinalTarget: true);
                if (target is not null && !string.IsNullOrWhiteSpace(target.FullName))
                {
                    path = target.FullName;
                    return true;
                }

                return false;
            }

            if (OperatingSystem.IsMacOS())
            {
                var buffer = new byte[ProcPidPathInfoMaxSize];
                var written = proc_pidpath(pid, buffer, (uint)buffer.Length);
                if (written > 0)
                {
                    path = System.Text.Encoding.UTF8.GetString(buffer, 0, written).TrimEnd('\0');
                    return !string.IsNullOrWhiteSpace(path);
                }

                return false;
            }
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }

        return false;
    }

    public static bool TryGetPeerUid(Socket socket, out uint uid)
    {
        ArgumentNullException.ThrowIfNull(socket);
        uid = uint.MaxValue;

        try
        {
            var fd = (int)socket.Handle;
            if (OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
            {
                if (getpeereid(fd, out var peerUid, out _) != 0)
                {
                    return false;
                }

                uid = peerUid;
                return true;
            }

            if (OperatingSystem.IsLinux())
            {
                var credentials = default(UCred);
                var length = Marshal.SizeOf<UCred>();
                if (getsockopt(fd, SolSocketLinux, SoPeerCredLinux, ref credentials, ref length) != 0)
                {
                    return false;
                }

                uid = credentials.Uid;
                return true;
            }
        }
        catch (Exception exception) when (exception is
                     DllNotFoundException or EntryPointNotFoundException or ObjectDisposedException)
        {
            return false;
        }

        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UCred
    {
        public int Pid;
        public uint Uid;
        public uint Gid;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getpeereid(int socket, out uint euid, out uint egid);

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int socket, int level, int optionName, ref UCred optionValue, ref int optionLength);

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int socket, int level, int optionName, ref int optionValue, ref int optionLength);

    [DllImport("libproc", SetLastError = true)]
    private static extern int proc_pidpath(int pid, byte[] buffer, uint bufferSize);
}
