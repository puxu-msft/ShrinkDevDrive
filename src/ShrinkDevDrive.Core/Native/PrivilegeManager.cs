using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ShrinkDevDrive.Core.Native;

public sealed record PrivilegeActivationResult(
    bool IsAdministrator,
    bool BackupEnabled,
    bool RestoreEnabled,
    bool SecurityEnabled,
    bool TakeOwnershipEnabled);

public sealed record TokenPrivilegeInfo(
    string Name,
    bool IsEnabled,
    bool EnabledByDefault);

public sealed record PrivilegeHardeningReport(
    bool IsAdministrator,
    IReadOnlyList<string> RetainedPrivileges,
    IReadOnlyList<string> RemovedPrivileges,
    IReadOnlyList<string> FailedToRemovePrivileges);

public static class PrivilegeManager
{
    /// <summary>
    /// Strict minimal privilege whitelist retained by elevated ShrinkDevDrive CLI / Worker processes.
    /// Every other token privilege (including SeDebugPrivilege, SeLoadDriverPrivilege, SeShutdownPrivilege,
    /// SeRemoteShutdownPrivilege, SeImpersonatePrivilege, SeAssignPrimaryTokenPrivilege, SeTcbPrivilege,
    /// SeCreateTokenPrivilege, SeSystemEnvironmentPrivilege, SeProfileSingleProcessPrivilege, etc.)
    /// is permanently stripped via SE_PRIVILEGE_REMOVED.
    /// </summary>
    public static readonly IReadOnlySet<string> RequiredElevatedPrivilegeWhitelist =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            AdvApi32Native.SeManageVolumePrivilege,
            AdvApi32Native.SeBackupPrivilege,
            AdvApi32Native.SeRestorePrivilege,
            AdvApi32Native.SeSecurityPrivilege,
            AdvApi32Native.SeTakeOwnershipPrivilege,
            AdvApi32Native.SeCreateSymbolicLinkPrivilege,
            AdvApi32Native.SeChangeNotifyPrivilege,
            AdvApi32Native.SeIncreaseWorkingSetPrivilege
        };

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static IReadOnlyList<TokenPrivilegeInfo> GetTokenPrivileges()
    {
        nint tokenHandle = nint.Zero;
        nint buffer = nint.Zero;
        try
        {
            using var currentProcess = Process.GetCurrentProcess();
            if (!AdvApi32Native.OpenProcessToken(currentProcess.Handle, AdvApi32Native.TokenQuery, out tokenHandle))
            {
                return Array.Empty<TokenPrivilegeInfo>();
            }

            _ = AdvApi32Native.GetTokenInformation(
                tokenHandle,
                AdvApi32Native.TokenInformationClassPrivileges,
                nint.Zero,
                0,
                out var requiredLength);

            if (requiredLength == 0)
            {
                return Array.Empty<TokenPrivilegeInfo>();
            }

            buffer = Marshal.AllocHGlobal((int)requiredLength);
            if (!AdvApi32Native.GetTokenInformation(
                    tokenHandle,
                    AdvApi32Native.TokenInformationClassPrivileges,
                    buffer,
                    requiredLength,
                    out _))
            {
                return Array.Empty<TokenPrivilegeInfo>();
            }

            var count = (uint)Marshal.ReadInt32(buffer, 0);
            var entrySize = Marshal.SizeOf<AdvApi32Native.LuidAndAttributes>();
            var results = new List<TokenPrivilegeInfo>((int)count);
            var nameBuffer = new char[256];

            for (var i = 0; i < count; i++)
            {
                var entryPtr = nint.Add(buffer, 4 + i * entrySize);
                var entry = Marshal.PtrToStructure<AdvApi32Native.LuidAndAttributes>(entryPtr);
                var luid = entry.Luid;
                uint nameLen = (uint)nameBuffer.Length;

                string name;
                if (AdvApi32Native.LookupPrivilegeNameW(null, ref luid, nameBuffer, ref nameLen))
                {
                    name = new string(nameBuffer, 0, (int)nameLen);
                }
                else
                {
                    name = $"LUID:{luid.HighPart:X8}-{luid.LowPart:X8}";
                }

                results.Add(new TokenPrivilegeInfo(
                    Name: name,
                    IsEnabled: (entry.Attributes & AdvApi32Native.SePrivilegeEnabled) != 0,
                    EnabledByDefault: (entry.Attributes & AdvApi32Native.SePrivilegeEnabledByDefault) != 0));
            }

            return results.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }
        finally
        {
            if (buffer != nint.Zero) Marshal.FreeHGlobal(buffer);
            if (tokenHandle != nint.Zero) AdvApi32Native.CloseHandle(tokenHandle);
        }
    }

    public static IReadOnlyList<string> ComputePrivilegesToRemove(
        IEnumerable<string> presentPrivileges,
        IReadOnlySet<string>? allowedWhitelist = null)
    {
        var whitelist = allowedWhitelist ?? RequiredElevatedPrivilegeWhitelist;
        return presentPrivileges
            .Where(name => !string.IsNullOrWhiteSpace(name) && !whitelist.Contains(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Permanently removes every privilege not in the minimal whitelist from the current process token
    /// using AdjustTokenPrivileges with SE_PRIVILEGE_REMOVED (0x00000004).
    /// </summary>
    public static PrivilegeHardeningReport HardenProcessPrivileges(IReadOnlySet<string>? allowedWhitelist = null)
    {
        var isAdmin = IsAdministrator();
        var whitelist = allowedWhitelist ?? RequiredElevatedPrivilegeWhitelist;
        var before = GetTokenPrivileges();
        var toRemove = ComputePrivilegesToRemove(before.Select(p => p.Name), whitelist);

        var removed = new List<string>();
        var failed = new List<string>();

        if (toRemove.Count > 0)
        {
            nint tokenHandle = nint.Zero;
            try
            {
                using var currentProcess = Process.GetCurrentProcess();
                if (AdvApi32Native.OpenProcessToken(
                        currentProcess.Handle,
                        AdvApi32Native.TokenAdjustPrivileges | AdvApi32Native.TokenQuery,
                        out tokenHandle))
                {
                    foreach (var privName in toRemove)
                    {
                        if (!AdvApi32Native.LookupPrivilegeValueW(null, privName, out var luid))
                        {
                            failed.Add(privName);
                            continue;
                        }

                        var tp = new AdvApi32Native.TokenPrivileges
                        {
                            PrivilegeCount = 1,
                            Privileges = new AdvApi32Native.LuidAndAttributes
                            {
                                Luid = luid,
                                Attributes = AdvApi32Native.SePrivilegeRemoved
                            }
                        };

                        if (AdvApi32Native.AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, nint.Zero, nint.Zero)
                            && Marshal.GetLastWin32Error() == Win32ExceptionHelper.ErrorSuccess)
                        {
                            removed.Add(privName);
                        }
                        else
                        {
                            failed.Add(privName);
                        }
                    }
                }
                else
                {
                    failed.AddRange(toRemove);
                }
            }
            finally
            {
                if (tokenHandle != nint.Zero)
                {
                    AdvApi32Native.CloseHandle(tokenHandle);
                }
            }
        }

        var retained = GetTokenPrivileges()
            .Select(p => p.Name)
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new PrivilegeHardeningReport(
            IsAdministrator: isAdmin,
            RetainedPrivileges: retained,
            RemovedPrivileges: removed,
            FailedToRemovePrivileges: failed);
    }

    public static PrivilegeHardeningReport DropUnnecessaryPrivileges(IReadOnlySet<string>? allowedWhitelist = null) =>
        HardenProcessPrivileges(allowedWhitelist);

    public static PrivilegeActivationResult TryEnableMigrationPrivileges()
    {
        var isAdmin = IsAdministrator();
        var backup = TryEnablePrivilege(AdvApi32Native.SeBackupPrivilege);
        var restore = TryEnablePrivilege(AdvApi32Native.SeRestorePrivilege);
        var security = TryEnablePrivilege(AdvApi32Native.SeSecurityPrivilege);
        var takeOwnership = TryEnablePrivilege(AdvApi32Native.SeTakeOwnershipPrivilege);

        return new PrivilegeActivationResult(
            IsAdministrator: isAdmin,
            BackupEnabled: backup,
            RestoreEnabled: restore,
            SecurityEnabled: security,
            TakeOwnershipEnabled: takeOwnership);
    }

    public static bool TryEnablePrivilege(string privilegeName)
    {
        nint tokenHandle = nint.Zero;
        try
        {
            using var currentProcess = Process.GetCurrentProcess();
            if (!AdvApi32Native.OpenProcessToken(
                    currentProcess.Handle,
                    AdvApi32Native.TokenAdjustPrivileges | AdvApi32Native.TokenQuery,
                    out tokenHandle))
            {
                return false;
            }

            if (!AdvApi32Native.LookupPrivilegeValueW(null, privilegeName, out var luid))
            {
                return false;
            }

            var tp = new AdvApi32Native.TokenPrivileges
            {
                PrivilegeCount = 1,
                Privileges = new AdvApi32Native.LuidAndAttributes
                {
                    Luid = luid,
                    Attributes = AdvApi32Native.SePrivilegeEnabled
                }
            };

            if (!AdvApi32Native.AdjustTokenPrivileges(
                    tokenHandle,
                    false,
                    ref tp,
                    0,
                    nint.Zero,
                    nint.Zero))
            {
                return false;
            }

            return Marshal.GetLastWin32Error() == Win32ExceptionHelper.ErrorSuccess;
        }
        finally
        {
            if (tokenHandle != nint.Zero)
            {
                AdvApi32Native.CloseHandle(tokenHandle);
            }
        }
    }
}
