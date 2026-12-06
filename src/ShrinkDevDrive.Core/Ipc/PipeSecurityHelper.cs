using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.Ipc;

/// <summary>
/// Cryptographic helpers and strict Windows ACL factories for local-only Named Pipe IPC
/// (<c>PIPE_REJECT_REMOTE_CLIENTS</c> + <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c>), ancestor-chain reparse-point
/// rejection, atomic create-time DACL one-time token files with single-handle consume/zero/delete,
/// and peer PID / SessionId / User SID verification (SR-26).
/// </summary>
public static class PipeSecurityHelper
{
    private const uint PipeAccessDuplex = 0x00000003;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint PipeTypeByte = 0x00000000;
    private const uint PipeReadModeByte = 0x00000000;
    private const uint PipeWait = 0x00000000;
    internal const uint PipeRejectRemoteClients = 0x00000008;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafePipeHandle CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        nint lpSecurityAttributes);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientSessionId(
        SafePipeHandle pipe,
        out uint clientSessionId);

    public static string GeneratePipeName() =>
        $"ShrinkDevDrive.Ipc.{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}";

    public static string GenerateAuthToken() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public static PipeSecurity CreateRestrictedPipeSecurity()
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID.");
        var adminGroup = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);

        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(networkSid, PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(currentUser, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(adminGroup, PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }

    /// <summary>
    /// Creates a local-only Named Pipe server stream using Win32 <c>CreateNamedPipeW</c> with
    /// <c>PIPE_REJECT_REMOTE_CLIENTS</c>, <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c>, and an atomic create-time DACL
    /// denying <c>NT AUTHORITY\NETWORK</c> and allowing only the current user SID + Administrators (SR-26).
    /// </summary>
    public static NamedPipeServerStream CreateRestrictedServerStream(string pipeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        var currentUserSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID for Named Pipe DACL.");
        // Explicit Deny for NT AUTHORITY\NETWORK (NU), Allow only current user SID and Builtin Administrators (BA).
        var sddl = $"D:P(D;;GA;;;NU)(A;;GA;;;{currentUserSid})(A;;GA;;;BA)";

        if (!AdvApi32Native.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                AdvApi32Native.SddlRevision1,
                out var secDescPtr,
                out _))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(AdvApi32Native.ConvertStringSecurityDescriptorToSecurityDescriptorW), pipeName);
        }

        var saPtr = nint.Zero;
        try
        {
            var sa = new Kernel32Native.SecurityAttributes
            {
                Length = (uint)Marshal.SizeOf<Kernel32Native.SecurityAttributes>(),
                SecurityDescriptor = secDescPtr,
                InheritHandle = false
            };

            saPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Kernel32Native.SecurityAttributes>());
            Marshal.StructureToPtr(sa, saPtr, false);

            var fullPipePath = $@"\\.\pipe\{pipeName}";
            var handle = CreateNamedPipeW(
                fullPipePath,
                dwOpenMode: PipeAccessDuplex | FileFlagOverlapped | FileFlagFirstPipeInstance,
                dwPipeMode: PipeTypeByte | PipeReadModeByte | PipeWait | PipeRejectRemoteClients,
                nMaxInstances: 1,
                nOutBufferSize: 64 * 1024,
                nInBufferSize: 64 * 1024,
                nDefaultTimeOut: 0,
                lpSecurityAttributes: saPtr);

            if (handle.IsInvalid)
            {
                handle.Dispose();
                Win32ExceptionHelper.ThrowLastWin32Error("CreateNamedPipeW(PIPE_REJECT_REMOTE_CLIENTS)", fullPipePath);
            }

            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            if (saPtr != nint.Zero)
            {
                Marshal.FreeHGlobal(saPtr);
            }
            if (secDescPtr != nint.Zero)
            {
                Kernel32Native.LocalFree(secDescPtr);
            }
        }
    }

    /// <summary>
    /// Verifies local client PID immediately on Named Pipe connect (SR-26).
    /// </summary>
    public static uint VerifyConnectedPipeClientPid(NamedPipeServerStream server, int? expectedChildPid)
    {
        ArgumentNullException.ThrowIfNull(server);

        if (!Kernel32Native.GetNamedPipeClientProcessId(server.SafePipeHandle, out var clientPid) || clientPid == 0)
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"Refusing IPC connection: failed to verify local client PID (Win32 error {err}).");
        }

        if (expectedChildPid.HasValue && (int)clientPid != expectedChildPid.Value)
        {
            throw new UnauthorizedAccessException(
                $"Refusing IPC connection: connected peer PID {clientPid} does not match launched worker PID {expectedChildPid.Value}.");
        }

        return clientPid;
    }

    /// <summary>
    /// Verifies that the connected local Named Pipe client belongs to the exact same Windows Terminal Services
    /// session as the host process (SR-26).
    /// </summary>
    public static uint VerifyConnectedPipeClientSessionId(NamedPipeServerStream server)
    {
        ArgumentNullException.ThrowIfNull(server);

        if (!GetNamedPipeClientSessionId(server.SafePipeHandle, out var clientSessionId))
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"Refusing IPC connection: failed to verify local client SessionId (Win32 error {err}).");
        }

        var expectedSessionId = (uint)Process.GetCurrentProcess().SessionId;
        if (clientSessionId != expectedSessionId)
        {
            throw new UnauthorizedAccessException(
                $"Refusing IPC connection: connected peer SessionId {clientSessionId} does not match host SessionId {expectedSessionId}.");
        }

        return clientSessionId;
    }

    /// <summary>
    /// Verifies the connected Named Pipe peer user SID AFTER at least one byte (the auth frame) has been
    /// read from the pipe (Win32 ImpersonateNamedPipeClient requires prior pipe read; error 1368 otherwise).
    /// Strictly requires the peer's user SID to match this host session's user SID, and when
    /// <paramref name="requireElevated"/> is true additionally verifies Administrator membership (SR-26).
    /// </summary>
    public static void VerifyConnectedPipePeerSid(NamedPipeServerStream server, bool requireElevated = false)
    {
        ArgumentNullException.ThrowIfNull(server);

        var expectedUserSid = WindowsIdentity.GetCurrent().User
            ?? throw new UnauthorizedAccessException("Refusing IPC connection: unable to determine host user SID.");

        if (!AdvApi32Native.ImpersonateNamedPipeClient(server.SafePipeHandle))
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"Refusing IPC connection: ImpersonateNamedPipeClient failed (Win32 error {err}).");
        }

        try
        {
            using var peerIdentity = WindowsIdentity.GetCurrent();
            var peerSid = peerIdentity.User;
            if (peerSid is null || !expectedUserSid.Equals(peerSid))
            {
                throw new UnauthorizedAccessException(
                    $"Refusing IPC connection: peer user SID '{peerSid}' does not match host session user SID '{expectedUserSid}'.");
            }

            if (requireElevated)
            {
                var peerPrincipal = new WindowsPrincipal(peerIdentity);
                if (!peerPrincipal.IsInRole(WindowsBuiltInRole.Administrator))
                {
                    throw new UnauthorizedAccessException(
                        "Refusing elevated IPC connection: connected peer token is not elevated (Administrators role missing).");
                }
            }
        }
        finally
        {
            _ = AdvApi32Native.RevertToSelf();
        }
    }

    /// <summary>
    /// Creates a one-time IPC token file with an ATOMIC create-time DACL (current user + Administrators only,
    /// protected against inheritance), rejecting reparse points on every ancestor directory, verifying the
    /// opened directory handle, and rejecting reparse points on the created file (SR-26).
    /// </summary>
    public static string CreateProtectedTokenFile(string authToken, string? directoryOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authToken);

        var dir = string.IsNullOrWhiteSpace(directoryOverride)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "ShrinkDevDrive",
                "ipc-tokens")
            : Path.GetFullPath(directoryOverride);

        // Reject reparse points on any existing ancestor BEFORE creating subdirectories (SR-26).
        RejectReparsePointsInAncestorChain(dir, "IPC token directory ancestor");
        Directory.CreateDirectory(dir);
        RejectReparsePointsInAncestorChain(dir, "IPC token directory");
        VerifyDirectoryHandleNotReparsePoint(dir);
        ApplyRestrictedDirectoryAclOrThrow(dir);

        var currentUserSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID for token file DACL.");
        var sddl = $"D:P(A;;FA;;;{currentUserSid})(A;;FA;;;BA)";

        if (!AdvApi32Native.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                AdvApi32Native.SddlRevision1,
                out var secDescPtr,
                out _))
        {
            Win32ExceptionHelper.ThrowLastWin32Error(nameof(AdvApi32Native.ConvertStringSecurityDescriptorToSecurityDescriptorW), dir);
        }

        try
        {
            var tokenPath = Path.Combine(dir, $"tok-{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}.tmp");
            var sa = new Kernel32Native.SecurityAttributes
            {
                Length = (uint)Marshal.SizeOf<Kernel32Native.SecurityAttributes>(),
                SecurityDescriptor = secDescPtr,
                InheritHandle = false
            };

            var saPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Kernel32Native.SecurityAttributes>());
            try
            {
                Marshal.StructureToPtr(sa, saPtr, false);
                using var handle = Kernel32Native.CreateFileW(
                    tokenPath,
                    Kernel32Native.GenericWrite,
                    0,
                    saPtr,
                    Kernel32Native.CreateNew,
                    Kernel32Native.FileAttributeNormal | Kernel32Native.FileFlagOpenReparsePoint,
                    nint.Zero);

                if (handle.IsInvalid)
                {
                    Win32ExceptionHelper.ThrowLastWin32Error("CreateFileW(CreateProtectedTokenFile)", tokenPath);
                }

                VerifyHandleNotReparsePoint(handle, tokenPath);

                var bytes = Encoding.UTF8.GetBytes(authToken);
                using var fs = new FileStream(handle, FileAccess.Write, bufferSize: 256);
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            finally
            {
                Marshal.FreeHGlobal(saPtr);
            }

            return tokenPath;
        }
        finally
        {
            if (secDescPtr != nint.Zero)
            {
                Kernel32Native.LocalFree(secDescPtr);
            }
        }
    }

    /// <summary>
    /// Opens the one-time token file in a SINGLE exclusive handle (rejecting reparse points across the
    /// entire ancestor directory chain and the token handle itself), reads the token, overwrites the exact
    /// same handle with zeros, flushes, and marks it for deletion via FileDispositionInfo BEFORE closing —
    /// explicitly throwing if cleanup fails (SR-26).
    /// </summary>
    public static string ConsumeTokenFile(string tokenFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);
        var full = Path.GetFullPath(tokenFilePath);
        var parentDir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(parentDir))
        {
            RejectReparsePointsInAncestorChain(parentDir, "IPC token parent directory");
            VerifyDirectoryHandleNotReparsePoint(parentDir);
        }

        using var handle = Kernel32Native.CreateFileW(
            full,
            Kernel32Native.GenericRead | Kernel32Native.GenericWrite | Kernel32Native.DeleteAccess,
            0,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagOpenReparsePoint,
            nint.Zero);

        if (handle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"IPC token file could not be opened exclusively ('{full}', Win32 error {err}).");
        }

        VerifyHandleNotReparsePoint(handle, full);

        string token;
        using (var fs = new FileStream(handle, FileAccess.ReadWrite, bufferSize: 256))
        {
            if (fs.Length <= 0 || fs.Length > 4096)
            {
                MarkHandleForDeleteOrThrow(handle, full);
                throw new UnauthorizedAccessException($"IPC token file has invalid length ({fs.Length} B).");
            }

            var buf = new byte[fs.Length];
            fs.ReadExactly(buf, 0, buf.Length);
            token = Encoding.UTF8.GetString(buf).Trim();

            Array.Clear(buf);
            fs.Seek(0, SeekOrigin.Begin);
            fs.Write(buf, 0, buf.Length);
            fs.Flush(flushToDisk: true);

            MarkHandleForDeleteOrThrow(handle, full);
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            throw new UnauthorizedAccessException("IPC token file was empty.");
        }

        return token;
    }

    public static void SecureDeleteTokenFile(string? tokenFilePath)
    {
        if (string.IsNullOrWhiteSpace(tokenFilePath)) return;
        try
        {
            var full = Path.GetFullPath(tokenFilePath);
            if (!File.Exists(full)) return;

            using var handle = Kernel32Native.CreateFileW(
                full,
                Kernel32Native.GenericWrite | Kernel32Native.DeleteAccess,
                0,
                nint.Zero,
                Kernel32Native.OpenExisting,
                Kernel32Native.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid) return;
            VerifyHandleNotReparsePoint(handle, full);

            using var fs = new FileStream(handle, FileAccess.Write, bufferSize: 256);
            if (fs.Length > 0 && fs.Length <= 4096)
            {
                var zeros = new byte[fs.Length];
                fs.Write(zeros, 0, zeros.Length);
                fs.Flush(flushToDisk: true);
            }
            var disp = new Kernel32Native.FileDispositionInfoNative { DeleteFile = true };
            _ = Kernel32Native.SetFileInformationByHandle(
                handle,
                Kernel32Native.FileDispositionInfoClass,
                ref disp,
                (uint)Marshal.SizeOf<Kernel32Native.FileDispositionInfoNative>());
        }
        catch
        {
            // Best-effort cleanup when host cleans up after worker already consumed the file.
        }
    }

    internal static void RejectReparsePointsInAncestorChain(string fullPath, string label)
    {
        var current = Path.GetFullPath(fullPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var root = Path.GetPathRoot(current)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        while (!string.IsNullOrEmpty(current))
        {
            if (!string.IsNullOrEmpty(root) && string.Equals(current, root, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            var attrs = Kernel32Native.GetFileAttributesW(current);
            if (attrs != uint.MaxValue && (attrs & Kernel32Native.FileAttributeReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to use path containing reparse point as {label}: '{current}' (ancestor of '{fullPath}').");
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
    }

    private static void VerifyDirectoryHandleNotReparsePoint(string dirPath)
    {
        using var dirHandle = Kernel32Native.CreateFileW(
            dirPath,
            Kernel32Native.FileReadAttributes,
            Kernel32Native.FileShareAll,
            nint.Zero,
            Kernel32Native.OpenExisting,
            Kernel32Native.FileFlagBackupSemantics | Kernel32Native.FileFlagOpenReparsePoint,
            nint.Zero);

        if (dirHandle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"Failed to open IPC token directory handle '{dirPath}' for verification (Win32 error {err}).");
        }

        VerifyHandleNotReparsePoint(dirHandle, dirPath);
    }

    private static void MarkHandleForDeleteOrThrow(SafeFileHandle handle, string path)
    {
        var disp = new Kernel32Native.FileDispositionInfoNative { DeleteFile = true };
        if (!Kernel32Native.SetFileInformationByHandle(
                handle,
                Kernel32Native.FileDispositionInfoClass,
                ref disp,
                (uint)Marshal.SizeOf<Kernel32Native.FileDispositionInfoNative>()))
        {
            var err = Marshal.GetLastWin32Error();
            throw new IOException($"Failed to mark consumed IPC token file '{path}' for deletion (Win32 error {err}).");
        }
    }

    private static void VerifyHandleNotReparsePoint(SafeFileHandle handle, string path)
    {
        if (!Kernel32Native.GetFileInformationByHandleEx(
                handle,
                Kernel32Native.FileBasicInfoClass,
                out Kernel32Native.FileBasicInfoNative basicInfo,
                (uint)Marshal.SizeOf<Kernel32Native.FileBasicInfoNative>()))
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"Failed to verify attributes of IPC token handle '{path}' (Win32 error {err}).");
        }

        if ((basicInfo.FileAttributes & Kernel32Native.FileAttributeReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException($"Refusing to read or write reparse-point IPC token path: '{path}'.");
        }
    }

    private static void ApplyRestrictedDirectoryAclOrThrow(string dirPath)
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID.");
        var adminGroup = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var dirInfo = new DirectoryInfo(dirPath);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            currentUser,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            adminGroup,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(security);
    }
}
