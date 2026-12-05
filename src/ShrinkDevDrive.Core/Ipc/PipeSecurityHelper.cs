using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace ShrinkDevDrive.Core.Ipc;

/// <summary>
/// Cryptographic helpers and strict Windows ACL factories for local Named Pipe IPC
/// and one-time authentication token files (never passing secrets on process command lines).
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
        // Disable inheritance so Everyone / Users / Authenticated Users never gain pipe access.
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
        ApplyRestrictedDirectoryAcl(dir);

        var tokenPath = Path.Combine(dir, $"tok-{Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()}.tmp");
        var bytes = Encoding.UTF8.GetBytes(authToken);

        using (var fs = new FileStream(tokenPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }

        ApplyRestrictedFileAcl(tokenPath);
        return tokenPath;
    }

    /// <summary>
    /// Reads the one-time token file and immediately zeroes and deletes it so it cannot be replayed.
    /// </summary>
    public static string ConsumeTokenFile(string tokenFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenFilePath);
        var full = Path.GetFullPath(tokenFilePath);
        if (!File.Exists(full))
        {
            throw new UnauthorizedAccessException($"IPC token file not found: '{full}'.");
        }

        try
        {
            var token = File.ReadAllText(full, Encoding.UTF8).Trim();
            if (string.IsNullOrWhiteSpace(token))
            {
                throw new UnauthorizedAccessException("IPC token file was empty.");
            }
            return token;
        }
        finally
        {
            SecureDeleteTokenFile(full);
        }
    }

    public static void SecureDeleteTokenFile(string? tokenFilePath)
    {
        if (string.IsNullOrWhiteSpace(tokenFilePath)) return;
        try
        {
            var full = Path.GetFullPath(tokenFilePath);
            if (!File.Exists(full)) return;

            var len = new FileInfo(full).Length;
            if (len > 0 && len <= 4096)
            {
                using var fs = new FileStream(full, FileMode.Open, FileAccess.Write, FileShare.None);
                var zeros = new byte[len];
                fs.Write(zeros, 0, zeros.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Delete(full);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static void ApplyRestrictedFileAcl(string filePath)
    {
        var currentUser = WindowsIdentity.GetCurrent().User!;
        var adminGroup = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var fileInfo = new FileInfo(filePath);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(adminGroup, FileSystemRights.FullControl, AccessControlType.Allow));
        fileInfo.SetAccessControl(security);
    }

    private static void ApplyRestrictedDirectoryAcl(string dirPath)
    {
        try
        {
            var currentUser = WindowsIdentity.GetCurrent().User!;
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
        catch
        {
            // Directory ACL is defense-in-depth; file ACL is enforced per token file.
        }
    }
}
