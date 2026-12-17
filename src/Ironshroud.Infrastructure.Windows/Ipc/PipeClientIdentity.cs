// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Ironshroud.Infrastructure.Windows.Ipc;

/// <summary>
/// Reads the SID of the process on the other end of a pipe. This is the identity check used after
/// the DACL: the DACL decides who may connect, this decides who actually did.
/// </summary>
public static class PipeClientIdentity
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    private const uint TokenQuery = 0x0008;

    private const int TokenUserInformation = 1;

    private const int TokenElevationInformation = 20;

    public static string? TryGetClientSid(SafePipeHandle pipe) =>
        TryGetClientIdentity(pipe).Sid;

    public static (string? Sid, string? ImagePath, bool IsElevatedAdmin) TryGetClientIdentity(SafePipeHandle pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);

        if (!GetNamedPipeClientProcessId(pipe, out var processId))
        {
            return (null, null, false);
        }

        using var process = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (process.IsInvalid)
        {
            return (null, null, false);
        }

        var imagePath = TryGetProcessImagePath(process);

        if (!OpenProcessToken(process, TokenQuery, out var token))
        {
            return (null, imagePath, false);
        }

        using (token)
        {
            var isElevatedAdmin = IsTokenElevatedAdmin(token);
            GetTokenInformation(token, TokenUserInformation, IntPtr.Zero, 0, out var required);
            if (required <= 0)
            {
                return (null, imagePath, isElevatedAdmin);
            }

            var buffer = Marshal.AllocHGlobal(required);
            try
            {
                if (!GetTokenInformation(token, TokenUserInformation, buffer, required, out _))
                {
                    return (null, imagePath, isElevatedAdmin);
                }

                // TOKEN_USER { SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; } }
                var sidPointer = Marshal.ReadIntPtr(buffer);
                var sid = sidPointer == IntPtr.Zero ? null : new SecurityIdentifier(sidPointer).Value;
                return (sid, imagePath, isElevatedAdmin);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static bool IsTokenElevatedAdmin(SafeAccessTokenHandle token)
    {
        var buffer = Marshal.AllocHGlobal(sizeof(int));
        try
        {
            if (!GetTokenInformation(token, TokenElevationInformation, buffer, sizeof(int), out _))
            {
                return false;
            }

            if (Marshal.ReadInt32(buffer) == 0)
            {
                return false;
            }

            using var identity = new WindowsIdentity(token.DangerousGetHandle());
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string? TryGetProcessImagePath(SafeProcessHandle process)
    {
        var capacity = 1024;
        var buffer = new char[capacity];
        if (!QueryFullProcessImageNameW(process, 0, buffer, ref capacity) || capacity <= 0)
        {
            return null;
        }

        return new string(buffer, 0, capacity);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(
        SafeProcessHandle processHandle,
        uint flags,
        [Out] char[] exeName,
        ref int size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(
        SafeProcessHandle processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        int tokenInformationLength,
        out int returnLength);
}
