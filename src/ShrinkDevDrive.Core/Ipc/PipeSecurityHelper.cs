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
/// Cryptographic helpers and strict Windows ACL factories for local Named Pipe IPC
/// and one-time authentication token files with atomic create-time DACL, reparse-point rejection,
/// single-handle consume/zero/delete, and peer PID/SID verification (SR-26).
/// </summary>
public static class PipeSecurityHelper
{
    public static string GeneratePipeName() =>
        $"ShrinkDevDrive.Ipc.{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}";

    public static string GenerateAuthToken() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public static PipeSecurity CreateRestrictedPipeSecurity()
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to determine current Windows user SID.");
        var adminGroup = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(currentUser, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(adminGroup, PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }

    public static NamedPipeServerStream CreateRestrictedServerStream(string pipeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        var pipeSecurity = CreateRestrictedPipeSecurity();
        return NamedPipeServerStreamAcl.Create(
            pipeName: pipeName,
            direction: PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            transmissionMode: PipeTransmissionMode.Byte,
            options: PipeOptions.Asynchronous,
            inBufferSize: 64 * 1024,
            outBufferSize: 64 * 1024,
            pipeSecurity: pipeSecurity);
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
    /// Verifies the connected Named Pipe peer user SID AFTER at least one byte (the auth frame) has been
    /// read from the pipe (Win32 ImpersonateNamedPipeClient requires prior pipe read; error 1368 otherwise) (SR-26).
    /// </summary>
    public static void VerifyConnectedPipePeerSid(NamedPipeServerStream server)
    {
        ArgumentNullException.ThrowIfNull(server);

        var expectedUserSid = WindowsIdentity.GetCurrent().User;
        if (!AdvApi32Native.ImpersonateNamedPipeClient(server.SafePipeHandle))
        {
            var err = Marshal.GetLastWin32Error();
            throw new UnauthorizedAccessException($"Refusing IPC connection: ImpersonateNamedPipeClient failed (Win32 error {err}).");
        }

        try
        {
            using var peerIdentity = WindowsIdentity.GetCurrent();
            var peerSid = peerIdentity.User;
            var peerPrincipal = new WindowsPrincipal(peerIdentity);
            var sameUser = expectedUserSid is not null && peerSid is not null && expectedUserSid.Equals(peerSid);
            var isElevatedAdmin = peerPrincipal.IsInRole(WindowsBuiltInRole.Administrator);
            if (!sameUser && !isElevatedAdmin)
            {
                throw new UnauthorizedAccessException(
                    $"Refusing IPC connection: peer SID '{peerSid}' does not match host user SID '{expectedUserSid}' and is not an Administrator.");
            }
        }
        finally
        {
            _ = AdvApi32Native.RevertToSelf();
        }
    }

    /// <summary>
    /// Creates a one-time IPC token file with an ATOMIC create-time DACL (current user + Administrators only,
    /// protected against inheritance), rejecting reparse points on both directory and file (SR-26).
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

        Directory.CreateDirectory(dir);
        RejectReparsePointPath(dir, "IPC token directory");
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
    /// Opens the one-time token file in a SINGLE exclusive handle (rejecting reparse points),
    /// reads the token, overwrites the exact same handle with zeros, flushes, and marks it for deletion
    /// via FileDispositionInfo BEFORE closing — explicitly throwing if cleanup fails (SR-26).
    /// </summary>
    public static string ConsumeTokenFile(string tokenFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);
        var full = Path.GetFullPath(tokenFilePath);
        var parentDir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(parentDir))
        {
            RejectReparsePointPath(parentDir, "IPC token parent directory");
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

    private static void RejectReparsePointPath(string path, string label)
    {
        var attrs = Kernel32Native.GetFileAttributesW(path);
        if (attrs != uint.MaxValue && (attrs & Kernel32Native.FileAttributeReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException($"Refusing to use reparse point as {label}: '{path}'.");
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
            throw new UnauthorizedAccessException($"Refusing to read or write reparse-point IPC token file: '{path}'.");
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
