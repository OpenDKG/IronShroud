// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Runtime.InteropServices;

namespace LockTier.Setup;

/// <summary>
/// Modern Windows 10/11 native folder picker backed by <c>IFileOpenDialog</c> (<c>FOS_PICKFOLDERS</c>).
/// Keeps LockTier.Setup dependency-free (no WinForms/WPF bloat) while giving users and Enterprise IT
/// a native Explorer dialog to choose a custom installation directory.
/// </summary>
internal static class SetupFolderPicker
{
    private const uint FosPickFolders = 0x00000020;
    private const uint FosForceFileSystem = 0x00000040;
    private const uint FosNoChangeDir = 0x00000008;
    private const uint FosPathMustExist = 0x00000800;
    private const uint SigdnFileSysPath = 0x80058000;
    private const int HResultCancelled = unchecked((int)0x800704C7);

    public static string? PickFolder(nint ownerHwnd, string title, string? initialDir)
    {
        IFileOpenDialog? dialog = null;
        IShellItem? initialItem = null;
        IShellItem? resultItem = null;
        nint pathPtr = nint.Zero;

        try
        {
            dialog = (IFileOpenDialog)new FileOpenDialogClass();
            dialog.GetOptions(out uint options);
            dialog.SetOptions(options | FosPickFolders | FosForceFileSystem | FosPathMustExist | FosNoChangeDir);
            dialog.SetTitle(title);

            if (!string.IsNullOrWhiteSpace(initialDir))
            {
                var seedDir = Directory.Exists(initialDir)
                    ? initialDir
                    : Path.GetDirectoryName(initialDir);
                if (!string.IsNullOrWhiteSpace(seedDir) && Directory.Exists(seedDir))
                {
                    var iidShellItem = typeof(IShellItem).GUID;
                    if (SHCreateItemFromParsingName(seedDir, nint.Zero, in iidShellItem, out initialItem) == 0 &&
                        initialItem is not null)
                    {
                        dialog.SetFolder(initialItem);
                    }
                }
            }

            int hr = dialog.Show(ownerHwnd);
            if (hr == HResultCancelled || hr != 0)
            {
                return null;
            }

            dialog.GetResult(out resultItem);
            if (resultItem is null)
            {
                return null;
            }

            resultItem.GetDisplayName(SigdnFileSysPath, out pathPtr);
            return pathPtr == nint.Zero ? null : Marshal.PtrToStringUni(pathPtr);
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or ExternalException)
        {
            return null;
        }
        finally
        {
            if (pathPtr != nint.Zero) Marshal.FreeCoTaskMem(pathPtr);
            if (resultItem is not null) Marshal.ReleaseComObject(resultItem);
            if (initialItem is not null) Marshal.ReleaseComObject(initialItem);
            if (dialog is not null) Marshal.ReleaseComObject(dialog);
        }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHCreateItemFromParsingName(
        string pszPath,
        nint pbc,
        in Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItem? ppv);

    [ComImport]
    [Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
    private class FileOpenDialogClass
    {
    }

    [ComImport]
    [Guid("42F85136-DB7E-439C-85F1-E4075D135FC8")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileOpenDialog
    {
        [PreserveSig]
        int Show(nint hwndOwner);

        void SetFileTypes(uint cFileTypes, nint rgFilterSpec);
        void SetFileTypeIndex(uint iFileType);
        void GetFileTypeIndex(out uint piFileType);
        void Advise(nint pfde, out uint pdwCookie);
        void Unadvise(uint dwCookie);
        void SetOptions(uint fos);
        void GetOptions(out uint pfos);
        void SetDefaultFolder(IShellItem psi);
        void SetFolder(IShellItem psi);
        void GetFolder(out IShellItem ppsi);
        void GetCurrentSelection(out IShellItem ppsi);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
        void GetResult(out IShellItem ppsi);
    }

    [ComImport]
    [Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(nint pbc, in Guid bhid, in Guid riid, out nint ppv);
        void GetParent(out IShellItem ppsi);
        void GetDisplayName(uint sigdnName, out nint ppszName);
        void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        void Compare(IShellItem psi, uint hint, out int piOrder);
    }
}
