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

public sealed record TokenPrivilegesQueryResult(
    bool Succeeded,
    IReadOnlyList<TokenPrivilegeInfo> Privileges,
    string? ErrorMessage = null);

public sealed record PrivilegeHardeningReport(
    bool IsAdministrator,
    IReadOnlyList<string> RetainedPrivileges,
    IReadOnlyList<string> RemovedPrivileges,
    IReadOnlyList<string> FailedToRemovePrivileges,
    bool QuerySucceeded = true,
    bool EnforcementVerified = true,
    IReadOnlyList<string>? UnexpectedRetainedPrivileges = null,
    string? FailureReason = null)
{
    public bool IsFullyHardened =>
        QuerySucceeded
        && EnforcementVerified
        && FailedToRemovePrivileges.Count == 0
        && (UnexpectedRetainedPrivileges is null || UnexpectedRetainedPrivileges.Count == 0);
}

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

    public static IReadOnlyList<TokenPrivilegeInfo> GetTokenPrivileges() =>
        GetTokenPrivilegesChecked().Privileges;

    /// <summary>
    /// Queries current process token privileges, explicitly distinguishing query failures from a real
    /// empty privilege list so hardening enforcement can fail closed (SR-27).
    /// </summary>
    public static TokenPrivilegesQueryResult GetTokenPrivilegesChecked()
    {
        nint tokenHandle = nint.Zero;
        nint buffer = nint.Zero;
        try
        {
            using var currentProcess = Process.GetCurrentProcess();
            if (!AdvApi32Native.OpenProcessToken(currentProcess.Handle, AdvApi32Native.TokenQuery, out tokenHandle))
            {
                var err = Marshal.GetLastWin32Error();
                return new TokenPrivilegesQueryResult(false, Array.Empty<TokenPrivilegeInfo>(), $"OpenProcessToken(TOKEN_QUERY) failed with Win32 error {err}.");
            }

            _ = AdvApi32Native.GetTokenInformation(
                tokenHandle,
                AdvApi32Native.TokenInformationClassPrivileges,
                nint.Zero,
                0,
                out var requiredLength);

            var sizeErr = Marshal.GetLastWin32Error();
            if (requiredLength == 0)
            {
                return new TokenPrivilegesQueryResult(false, Array.Empty<TokenPrivilegeInfo>(), $"GetTokenInformation(TokenPrivileges) sizing failed (Win32 error {sizeErr}).");
            }

            buffer = Marshal.AllocHGlobal((int)requiredLength);
            if (!AdvApi32Native.GetTokenInformation(
                    tokenHandle,
                    AdvApi32Native.TokenInformationClassPrivileges,
                    buffer,
                    requiredLength,
                    out _))
            {
                var readErr = Marshal.GetLastWin32Error();
                return new TokenPrivilegesQueryResult(false, Array.Empty<TokenPrivilegeInfo>(), $"GetTokenInformation(TokenPrivileges) failed (Win32 error {readErr}).");
            }

            var count = (uint)Marshal.ReadInt32(buffer, 0);
            var entrySize = Marshal.SizeOf<AdvApi32Native.LuidAndAttributes>();
            if (4UL + count * (ulong)entrySize > requiredLength)
            {
                return new TokenPrivilegesQueryResult(false, Array.Empty<TokenPrivilegeInfo>(), $"TokenPrivileges buffer bounds exceeded (count={count}, len={requiredLength}).");
            }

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

            return new TokenPrivilegesQueryResult(true, results.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList());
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
    /// using AdjustTokenPrivileges with SE_PRIVILEGE_REMOVED (0x00000004), and re-verifies the token
    /// afterwards so callers can hard-refuse mutating commands if hardening was incomplete (SR-27).
    /// </summary>
    public static PrivilegeHardeningReport HardenProcessPrivileges(IReadOnlySet<string>? allowedWhitelist = null)
    {
        var isAdmin = IsAdministrator();
        var whitelist = allowedWhitelist ?? RequiredElevatedPrivilegeWhitelist;
        var beforeQuery = GetTokenPrivilegesChecked();
        if (!beforeQuery.Succeeded)
        {
            return new PrivilegeHardeningReport(
                IsAdministrator: isAdmin,
                RetainedPrivileges: Array.Empty<string>(),
                RemovedPrivileges: Array.Empty<string>(),
                FailedToRemovePrivileges: Array.Empty<string>(),
                QuerySucceeded: false,
                EnforcementVerified: false,
                UnexpectedRetainedPrivileges: Array.Empty<string>(),
                FailureReason: $"Pre-hardening token privilege query failed: {beforeQuery.ErrorMessage}");
        }

        var toRemove = ComputePrivilegesToRemove(beforeQuery.Privileges.Select(p => p.Name), whitelist);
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

        var afterQuery = GetTokenPrivilegesChecked();
        if (!afterQuery.Succeeded)
        {
            return new PrivilegeHardeningReport(
                IsAdministrator: isAdmin,
                RetainedPrivileges: Array.Empty<string>(),
                RemovedPrivileges: removed,
                FailedToRemovePrivileges: failed,
                QuerySucceeded: false,
                EnforcementVerified: false,
                UnexpectedRetainedPrivileges: Array.Empty<string>(),
                FailureReason: $"Post-hardening token privilege verification query failed: {afterQuery.ErrorMessage}");
        }

        var retained = afterQuery.Privileges
            .Select(p => p.Name)
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var unexpectedRetained = ComputePrivilegesToRemove(retained, whitelist);
        var verified = failed.Count == 0 && unexpectedRetained.Count == 0;
        var failureReason = verified
            ? null
            : $"Privilege hardening incomplete: failedToRemove=[{string.Join(", ", failed)}], unexpectedRetained=[{string.Join(", ", unexpectedRetained)}].";

        return new PrivilegeHardeningReport(
            IsAdministrator: isAdmin,
            RetainedPrivileges: retained,
            RemovedPrivileges: removed,
            FailedToRemovePrivileges: failed,
            QuerySucceeded: true,
            EnforcementVerified: verified,
            UnexpectedRetainedPrivileges: unexpectedRetained,
            FailureReason: failureReason);
    }

    /// <summary>
    /// Enforces privilege hardening and throws <see cref="InvalidOperationException"/> if querying,
    /// stripping, or post-verification failed (SR-27 hard gate before mutating commands).
    /// </summary>
    public static PrivilegeHardeningReport HardenProcessPrivilegesOrThrow(IReadOnlySet<string>? allowedWhitelist = null)
    {
        var report = HardenProcessPrivileges(allowedWhitelist);
        EnsureHardenedOrThrow(report);
        return report;
    }

    public static void EnsureHardenedOrThrow(PrivilegeHardeningReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (!report.IsFullyHardened)
        {
            throw new InvalidOperationException(
                $"Refusing to execute mutating command because process token privilege hardening failed: {report.FailureReason ?? "unverified token state"}");
        }
    }

    /// <summary>
    /// Temporarily enables a single privilege (such as SeDebugPrivilege for read-only handle inspection)
    /// and ALWAYS disables it in Dispose/finally so the process never leaks elevated diagnostic rights (SR-27).
    /// </summary>
    public static IDisposable AcquireTemporaryPrivilegeScope(string privilegeName, out bool acquired)
    {
        var wasAlreadyEnabled = GetTokenPrivileges()
            .Any(p => p.Name.Equals(privilegeName, StringComparison.OrdinalIgnoreCase) && p.IsEnabled);
        acquired = wasAlreadyEnabled || TryEnablePrivilege(privilegeName);
        return new TemporaryPrivilegeScope(privilegeName, shouldDisableOnDispose: acquired && !wasAlreadyEnabled);
    }

    private sealed class TemporaryPrivilegeScope(string privilegeName, bool shouldDisableOnDispose) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (shouldDisableOnDispose)
            {
                _ = TryDisablePrivilege(privilegeName);
            }
        }
    }

    public static bool TryDisablePrivilege(string privilegeName) =>
        TrySetPrivilegeAttributes(privilegeName, attributes: 0);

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

    public static bool TryEnablePrivilege(string privilegeName) =>
        TrySetPrivilegeAttributes(privilegeName, AdvApi32Native.SePrivilegeEnabled);

    private static bool TrySetPrivilegeAttributes(string privilegeName, uint attributes)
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
                    Attributes = attributes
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
