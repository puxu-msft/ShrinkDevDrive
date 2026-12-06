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
    private sealed class TemporaryPrivilegeFailureState
    {
        public readonly object SyncRoot = new();
        public readonly HashSet<string> Unrestored = new(StringComparer.OrdinalIgnoreCase);
        public string? LastError;
    }

    private static readonly TemporaryPrivilegeFailureState ProcessWideTemporaryPrivilegeState = new();
    private static readonly AsyncLocal<TemporaryPrivilegeFailureState?> TestScopedTemporaryPrivilegeState = new();

    private static TemporaryPrivilegeFailureState ActiveTemporaryPrivilegeState =>
        TestScopedTemporaryPrivilegeState.Value ?? ProcessWideTemporaryPrivilegeState;

    /// <summary>
    /// True whenever a temporary privilege scope (e.g. SeDebugPrivilege for read-only handle inspection)
    /// failed to restore/disable its privilege on Dispose (or failed post-restore token verification).
    /// Mutating command gates (<see cref="EnsureHardenedOrThrow"/> and <see cref="HardenProcessPrivileges"/>)
    /// refuse to reuse a process in this tainted state (SR-27).
    /// </summary>
    public static bool HasUnrestoredTemporaryPrivilege
    {
        get
        {
            var state = ActiveTemporaryPrivilegeState;
            lock (state.SyncRoot)
            {
                return state.Unrestored.Count > 0;
            }
        }
    }

    public static IReadOnlyList<string> UnrestoredTemporaryPrivileges
    {
        get
        {
            var state = ActiveTemporaryPrivilegeState;
            lock (state.SyncRoot)
            {
                return state.Unrestored
                    .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }
        }
    }

    public static string? LastTemporaryPrivilegeRestoreError
    {
        get
        {
            var state = ActiveTemporaryPrivilegeState;
            lock (state.SyncRoot)
            {
                return state.LastError;
            }
        }
    }

    internal static IDisposable BeginIsolatedTemporaryPrivilegeTestScope()
    {
        var previous = TestScopedTemporaryPrivilegeState.Value;
        TestScopedTemporaryPrivilegeState.Value = new TemporaryPrivilegeFailureState();
        return new TestScopeReset(previous);
    }

    internal static void ResetUnrestoredTemporaryPrivilegeStateForTests()
    {
        var state = ActiveTemporaryPrivilegeState;
        lock (state.SyncRoot)
        {
            state.Unrestored.Clear();
            state.LastError = null;
        }
    }

    private sealed class TestScopeReset(TemporaryPrivilegeFailureState? previous) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            TestScopedTemporaryPrivilegeState.Value = previous;
        }
    }

    private static void RecordUnrestoredTemporaryPrivilege(string privilegeName, string reason)
    {
        var state = ActiveTemporaryPrivilegeState;
        lock (state.SyncRoot)
        {
            state.Unrestored.Add(privilegeName);
            state.LastError = reason;
        }
    }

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

    private static readonly object HardeningSync = new();

    /// <summary>
    /// Permanently removes every privilege not in the minimal whitelist from the current process token
    /// using AdjustTokenPrivileges with SE_PRIVILEGE_REMOVED (0x00000004), and re-verifies the token
    /// afterwards so callers can hard-refuse mutating commands if hardening was incomplete (SR-27).
    /// </summary>
    public static PrivilegeHardeningReport HardenProcessPrivileges(IReadOnlySet<string>? allowedWhitelist = null)
    {
        lock (HardeningSync)
        {
            return HardenProcessPrivilegesCore(allowedWhitelist);
        }
    }

    private static PrivilegeHardeningReport HardenProcessPrivilegesCore(IReadOnlySet<string>? allowedWhitelist)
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
        var hasUnrestoredTemp = HasUnrestoredTemporaryPrivilege;
        var verified = failed.Count == 0 && unexpectedRetained.Count == 0 && !hasUnrestoredTemp;

        string? failureReason = null;
        if (!verified)
        {
            var reasonParts = new List<string>();
            if (failed.Count > 0 || unexpectedRetained.Count > 0)
            {
                reasonParts.Add($"failedToRemove=[{string.Join(", ", failed)}], unexpectedRetained=[{string.Join(", ", unexpectedRetained)}]");
            }
            if (hasUnrestoredTemp)
            {
                reasonParts.Add($"unrestoredTemporaryPrivileges=[{string.Join(", ", UnrestoredTemporaryPrivileges)}] ({LastTemporaryPrivilegeRestoreError ?? "restore failed"})");
            }
            failureReason = $"Privilege hardening incomplete: {string.Join("; ", reasonParts)}.";
        }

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
    /// stripping, post-verification, or a prior temporary privilege restoration failed (SR-27 hard gate before mutating commands).
    /// </summary>
    public static PrivilegeHardeningReport HardenProcessPrivilegesOrThrow(IReadOnlySet<string>? allowedWhitelist = null)
    {
        var report = HardenProcessPrivileges(allowedWhitelist);
        EnsureHardenedOrThrow(report);
        return report;
    }

    public static void ThrowIfUnrestoredTemporaryPrivilege()
    {
        if (HasUnrestoredTemporaryPrivilege)
        {
            var leaked = string.Join(", ", UnrestoredTemporaryPrivileges);
            throw new InvalidOperationException(
                $"Refusing to execute mutating command because a prior temporary privilege scope failed to restore token state (unrestored=[{leaked}]: {LastTemporaryPrivilegeRestoreError ?? "unknown restore failure"}). Terminate and restart this process.");
        }
    }

    public static void EnsureHardenedOrThrow(PrivilegeHardeningReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        ThrowIfUnrestoredTemporaryPrivilege();
        if (!report.IsFullyHardened)
        {
            throw new InvalidOperationException(
                $"Refusing to execute mutating command because process token privilege hardening failed: {report.FailureReason ?? "unverified token state"}");
        }
    }

    public sealed class TemporaryPrivilegeScope : IDisposable
    {
        private readonly string _privilegeName;
        private readonly bool _shouldDisableOnDispose;
        private readonly Func<string, bool> _disablePrivilege;
        private readonly Func<TokenPrivilegesQueryResult> _queryPrivileges;
        private bool _disposed;

        internal TemporaryPrivilegeScope(
            string privilegeName,
            bool wasAlreadyEnabled,
            bool acquired,
            bool shouldDisableOnDispose,
            Func<string, bool> disablePrivilege,
            Func<TokenPrivilegesQueryResult> queryPrivileges)
        {
            _privilegeName = privilegeName;
            WasAlreadyEnabled = wasAlreadyEnabled;
            Acquired = acquired;
            _shouldDisableOnDispose = shouldDisableOnDispose;
            _disablePrivilege = disablePrivilege;
            _queryPrivileges = queryPrivileges;
            RestoreSucceeded = !shouldDisableOnDispose;
        }

        public string PrivilegeName => _privilegeName;
        public bool WasAlreadyEnabled { get; }
        public bool Acquired { get; }
        public bool RestoreAttempted { get; private set; }
        public bool RestoreSucceeded { get; private set; }
        public string? RestoreFailureReason { get; private set; }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (!_shouldDisableOnDispose)
            {
                return;
            }

            RestoreAttempted = true;
            bool disabled;
            try
            {
                disabled = _disablePrivilege(_privilegeName);
            }
            catch (Exception ex)
            {
                RestoreSucceeded = false;
                RestoreFailureReason = $"Disabling temporary privilege '{_privilegeName}' threw {ex.GetType().Name}: {ex.Message}";
                RecordUnrestoredTemporaryPrivilege(_privilegeName, RestoreFailureReason);
                return;
            }

            if (!disabled)
            {
                RestoreSucceeded = false;
                RestoreFailureReason = $"AdjustTokenPrivileges failed to disable temporary privilege '{_privilegeName}' on scope exit.";
                RecordUnrestoredTemporaryPrivilege(_privilegeName, RestoreFailureReason);
                return;
            }

            // Re-verify token state after AdjustTokenPrivileges to ensure the privilege is genuinely disabled (SR-27).
            var afterQuery = _queryPrivileges();
            if (!afterQuery.Succeeded)
            {
                RestoreSucceeded = false;
                RestoreFailureReason = $"Post-restore token verification failed for temporary privilege '{_privilegeName}': {afterQuery.ErrorMessage ?? "query failed"}";
                RecordUnrestoredTemporaryPrivilege(_privilegeName, RestoreFailureReason);
                return;
            }

            var stillEnabled = afterQuery.Privileges.Any(p =>
                p.Name.Equals(_privilegeName, StringComparison.OrdinalIgnoreCase) && p.IsEnabled);
            if (stillEnabled)
            {
                RestoreSucceeded = false;
                RestoreFailureReason = $"Temporary privilege '{_privilegeName}' remained enabled in the process token after restore attempt.";
                RecordUnrestoredTemporaryPrivilege(_privilegeName, RestoreFailureReason);
                return;
            }

            RestoreSucceeded = true;
        }
    }

    /// <summary>
    /// Temporarily enables a single privilege (such as SeDebugPrivilege for read-only handle inspection)
    /// and strictly verifies that Dispose disables it (checking both AdjustTokenPrivileges and post-restore
    /// token state). Any restoration failure sets <see cref="HasUnrestoredTemporaryPrivilege"/> so mutating
    /// command gates refuse to reuse this process (SR-27).
    /// </summary>
    public static IDisposable AcquireTemporaryPrivilegeScope(string privilegeName, out bool acquired) =>
        AcquireTemporaryPrivilegeScopeCore(
            privilegeName,
            out acquired,
            queryPrivileges: GetTokenPrivilegesChecked,
            enablePrivilege: TryEnablePrivilege,
            disablePrivilege: TryDisablePrivilege);

    internal static TemporaryPrivilegeScope AcquireTemporaryPrivilegeScopeCore(
        string privilegeName,
        out bool acquired,
        Func<TokenPrivilegesQueryResult> queryPrivileges,
        Func<string, bool> enablePrivilege,
        Func<string, bool> disablePrivilege)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privilegeName);
        var beforeQuery = queryPrivileges();
        if (!beforeQuery.Succeeded)
        {
            acquired = false;
            return new TemporaryPrivilegeScope(
                privilegeName,
                wasAlreadyEnabled: false,
                acquired: false,
                shouldDisableOnDispose: false,
                disablePrivilege: disablePrivilege,
                queryPrivileges: queryPrivileges);
        }

        var wasAlreadyEnabled = beforeQuery.Privileges
            .Any(p => p.Name.Equals(privilegeName, StringComparison.OrdinalIgnoreCase) && p.IsEnabled);
        acquired = wasAlreadyEnabled || enablePrivilege(privilegeName);
        return new TemporaryPrivilegeScope(
            privilegeName,
            wasAlreadyEnabled: wasAlreadyEnabled,
            acquired: acquired,
            shouldDisableOnDispose: acquired && !wasAlreadyEnabled,
            disablePrivilege: disablePrivilege,
            queryPrivileges: queryPrivileges);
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
