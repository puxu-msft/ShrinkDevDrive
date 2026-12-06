using System.Text.Json;
using System.Text.Json.Serialization;
using ShrinkDevDrive.Core.Discovery;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;

namespace ShrinkDevDrive.Cli;

public sealed record CliErrorEnvelope(
    bool Ok,
    int ExitCode,
    string ErrorCode,
    string Message,
    IReadOnlyList<OccupyingProcessInfo>? OccupyingProcesses = null);

public sealed record EnvCheckPayload(
    string OsVersion,
    string DotNetRuntime,
    bool IsAdministrator,
    PrivilegeActivationResult Privileges,
    DevDriveStatus DevDriveStatus,
    IReadOnlyList<AutoAttachVirtualDiskEntry> AutoAttachVirtualDisks,
    IReadOnlyList<TokenPrivilegeInfo>? TokenPrivileges = null);

public sealed record InspectPayload(
    VhdxInspectionReport Report,
    ulong? EstimatedMinimumSafeVirtualSizeBytes,
    string? MinimumSafeBasis);

public sealed class CliOutputFormatter
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        TypeInfoResolver = IpcFrameCodec.CreateLosslessFileTimeTypeInfoResolver(),
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    private readonly TextWriter _stdout;
    private readonly TextWriter _stderr;
    private readonly bool _isInteractiveTerminal;

    public CliOutputFormatter(TextWriter stdout, TextWriter stderr, bool isInteractiveTerminal)
    {
        _stdout = stdout;
        _stderr = stderr;
        _isInteractiveTerminal = isInteractiveTerminal;
    }

    public void WriteJson<T>(T payload)
    {
        _stdout.WriteLine(JsonSerializer.Serialize(payload, JsonOptions));
    }

    public void WriteError(int exitCode, string errorCode, string message, bool json, IReadOnlyList<OccupyingProcessInfo>? occupyingProcesses = null)
    {
        if (json)
        {
            WriteJson(new CliErrorEnvelope(false, exitCode, errorCode, message, occupyingProcesses));
            return;
        }

        _stderr.WriteLine($"[ERROR] ({errorCode}) {message}");
        if (occupyingProcesses is { Count: > 0 })
        {
            WriteOccupyingProcessDetails(_stderr, occupyingProcesses);
        }
    }

    public void WriteLockInspection(VhdxLockInspectionReport report, bool json)
    {
        if (json)
        {
            WriteJson(report);
            return;
        }

        WriteSection("Volume Occupancy & Handle Diagnostics");
        WriteRow("Input Target", report.InputPath);
        if (!string.IsNullOrWhiteSpace(report.VhdxPath))
        {
            WriteRow("Backing VHDX", report.VhdxPath);
        }
        WriteRow("Attached", report.IsAttached ? $"Yes ({report.PhysicalDrivePath ?? "mounted"})" : "No (detached)");
        WriteRow("Scan Privilege", report.IsAdministrator
            ? (report.HasElevatedHandleScanPrivilege ? "Administrator + SeDebugPrivilege (full handle scan)" : "Administrator")
            : "Standard User (non-elevated; system/elevated processes require Admin)");
        WriteRow("Any Volume In Use", report.AnyVolumeInUse ? "Yes" : "No");
        WriteRow("Can Force Dismount", report.IsAttached
            ? (report.CanForceDismount ? "Yes (safety guardrails passed)" : $"No ({string.Join("; ", report.ForceDismountSafetyBlockers)})")
            : "N/A (already detached)");

        foreach (var vol in report.Volumes)
        {
            WriteSection($"Volume {vol.TargetPath}");
            WriteRow("Volume GUID", vol.VolumeGuidPath ?? "(unknown)");
            WriteRow("NT Device Path", vol.NtDevicePath ?? "(unresolved)");
            if (vol.MountPaths is { Count: > 0 })
            {
                WriteRow("Mount Paths", string.Join(", ", vol.MountPaths));
            }
            WriteRow("Lock Probe", $"{vol.LockProbeStatus} ({vol.DiagnosticMessage ?? "OK"})");
        }

        if (report.OccupyingProcesses.Count > 0)
        {
            _stdout.WriteLine($"\nOccupying Processes ({report.OccupyingProcesses.Count}):");
            WriteOccupyingProcessDetails(_stdout, report.OccupyingProcesses);
        }
        else if (report.IsAttached)
        {
            _stdout.WriteLine("\nOccupying Processes: 0 detected at current privilege level.");
        }

        if (report.Reasons.Count > 0)
        {
            _stdout.WriteLine("\nSystem / Diagnostic Reasons:");
            foreach (var r in report.Reasons)
            {
                _stdout.WriteLine($"  [{r.Severity.ToString().ToUpperInvariant()}:{r.Code}] {r.Title}");
                _stdout.WriteLine($"    {r.Message}");
                if (r.RelatedPaths is { Count: > 0 })
                {
                    foreach (var p in r.RelatedPaths.Take(5))
                    {
                        _stdout.WriteLine($"      - {p}");
                    }
                }
            }
        }

        if (report.UninspectableProcessCount > 0)
        {
            _stdout.WriteLine($"\nUninspectable Processes ({report.UninspectableProcessCount} total):");
            if (report.RequiresElevationForFullHandleScan)
            {
                _stdout.WriteLine("  Note: Re-run from an elevated Administrator terminal to inspect system/service/elevated process handles.");
            }
            foreach (var u in report.UninspectableProcesses.Take(10))
            {
                var svc = u.ServiceNames is { Count: > 0 } ? $" [Service: {string.Join(", ", u.ServiceNames.Take(2))}]" : string.Empty;
                _stdout.WriteLine($"  - PID {u.ProcessId,-7} {u.ProcessName,-22} ({u.FileHandleCount,4} file handles){svc} | {u.Reason}");
            }
            if (report.UninspectableProcessCount > 10)
            {
                _stdout.WriteLine($"  ... and {report.UninspectableProcessCount - 10} more uninspectable process(es).");
            }
        }

        if (report.IsAttached && !string.IsNullOrWhiteSpace(report.VhdxPath))
        {
            _stdout.WriteLine("\nRecommended Next Steps:");
            if (report.OccupyingProcesses.Any(p => !p.IsSystemOrCritical))
            {
                _stdout.WriteLine(report.CanForceDismount
                    ? "  - Close the user processes listed above, or:"
                    : "  - Close the user processes listed above.");
            }
            if (report.CanForceDismount)
            {
                _stdout.WriteLine($"  - Force-dismount & detach VHDX : shrinkdevdrive detach \"{report.VhdxPath}\" --force");
                _stdout.WriteLine($"  - Force-dismount & shrink      : shrinkdevdrive shrink \"{report.VhdxPath}\" --size <SIZE> --force-dismount");
            }
        }
    }

    public void WriteDetachResult(DetachWorkflowResult result, bool json)
    {
        if (json)
        {
            WriteJson(result);
            return;
        }

        WriteSection("VHDX Detach Completed");
        WriteRow("Target VHDX", result.VhdxPath);
        WriteRow("Was Attached", result.WasAttached.ToString());
        WriteRow("Detached", result.Detached.ToString());
        WriteRow("Force Dismount Used", result.ForceDismountUsed.ToString());
        if (result.DismountedVolumes.Count > 0)
        {
            WriteRow("Dismounted Volumes", string.Join(", ", result.DismountedVolumes));
        }
        if (result.TerminatedProcesses.Count > 0)
        {
            _stdout.WriteLine("\nProcess Termination Results:");
            foreach (var t in result.TerminatedProcesses)
            {
                _stdout.WriteLine($"  - PID {t.ProcessId,-7} {t.ProcessName,-20} [{(t.Terminated ? "TERMINATED" : "SKIPPED/FAILED")}] {t.StatusMessage}");
            }
        }
        if (result.DisconnectedProcesses.Count > 0)
        {
            _stdout.WriteLine($"\nProcesses Whose Open Handles Were Invalidated ({result.DisconnectedProcesses.Count}):");
            WriteOccupyingProcessDetails(_stdout, result.DisconnectedProcesses);
        }
        WriteNotes(result.Notes);
    }

    public void WriteEnvCheck(EnvCheckPayload payload, bool json)
    {
        if (json)
        {
            WriteJson(payload);
            return;
        }

        WriteSection("Environment Check");
        WriteRow("OS Version", payload.OsVersion);
        WriteRow(".NET Runtime", payload.DotNetRuntime);
        WriteRow("Administrator", payload.IsAdministrator ? "Yes" : "No (attach/format/resize require elevation)");
        WriteRow("SeBackupPrivilege", payload.Privileges.BackupEnabled ? "Enabled" : "Not held");
        WriteRow("SeRestorePrivilege", payload.Privileges.RestoreEnabled ? "Enabled" : "Not held");
        WriteRow("SeSecurityPrivilege", payload.Privileges.SecurityEnabled ? "Enabled" : "Not held");
        WriteRow("SeTakeOwnershipPriv", payload.Privileges.TakeOwnershipEnabled ? "Enabled" : "Not held");
        WriteRow("Dev Drive Support", payload.DevDriveStatus.SystemDevDriveEnabled ? "Enabled" : "Disabled/Unavailable");
        if (payload.TokenPrivileges is { Count: > 0 } tokenPrivs)
        {
            WriteRow("Token Privileges", $"{tokenPrivs.Count} ({string.Join(", ", tokenPrivs.Select(p => p.Name))})");
        }
        WriteRow("AutoAttach VHDXs", payload.AutoAttachVirtualDisks.Count.ToString());
        foreach (var entry in payload.AutoAttachVirtualDisks)
        {
            _stdout.WriteLine($"  - {entry.KeyName} => {entry.RegisteredPath}");
        }
    }

    public void WriteDiscovery(VhdxDiscoveryReport report, bool json)
    {
        if (json)
        {
            WriteJson(report);
            return;
        }

        WriteSection("VHDX & Dev Drive Discovery");
        WriteRow("Administrator", report.IsAdministrator ? "Yes" : "No (non-elevated scan)");
        WriteRow("Dev Drive OS Support", report.SystemDevDriveEnabled ? "Enabled" : "Disabled/Unavailable");
        WriteRow("Discovered Items", report.Items.Count.ToString());

        foreach (var item in report.Items)
        {
            var fsLabel = item.FileSystem ?? "Unknown FS";
            var devTag = item.IsDevDrive == true
                ? (item.IsDevDriveTrusted == true ? " [DevDrive:Trusted]" : " [DevDrive:Untrusted]")
                : string.Empty;
            var hostStr = item.HostFileSizeBytes is { } h ? ByteSizeParser.FormatBinary(h) : "N/A";
            var virtStr = item.VirtualSizeBytes is { } v ? ByteSizeParser.FormatBinary(v) : "N/A";
            var mounts = item.MountPaths.Count > 0 ? string.Join(", ", item.MountPaths) : "(detached/GUID)";

            _stdout.WriteLine($"\n  * {item.DisplayName}{devTag}");
            _stdout.WriteLine($"      Path        : {item.VhdxPath ?? "(direct volume / unresolved)"} (Exists={item.ExistsOnDisk}, Attached={item.IsCurrentlyAttached}, AutoAttach={item.IsAutoAttachRegistered})");
            _stdout.WriteLine($"      Size        : Host={hostStr} / Virtual={virtStr} ({item.AllocationType?.ToString() ?? "Unknown"})");
            _stdout.WriteLine($"      Volume      : {fsLabel} | Mounts={mounts}");
            if (item.UsedVolumeBytes is { } used && item.TotalVolumeBytes is { } total)
            {
                _stdout.WriteLine($"      Usage       : {ByteSizeParser.FormatBinary(used)} / {ByteSizeParser.FormatBinary(total)}");
            }
            _stdout.WriteLine($"      Sources     : {string.Join(", ", item.DiscoverySources)}");
        }

        if (report.Warnings.Count > 0)
        {
            _stdout.WriteLine("\nWarnings:");
            foreach (var w in report.Warnings)
            {
                _stdout.WriteLine($"  - {w}");
            }
        }
    }

    public void WriteInspection(InspectPayload payload, bool json)
    {
        if (json)
        {
            WriteJson(payload);
            return;
        }

        var report = payload.Report;
        var d = report.DiskInfo;

        WriteSection("VHDX Inspection");
        WriteRow("Path", d.Path);
        WriteRow("Format / Allocation", $"{d.Format} / {d.AllocationType}");
        WriteRow("Virtual Size", $"{ByteSizeParser.FormatBinary(d.VirtualSizeBytes)} ({d.VirtualSizeBytes:N0} B)");
        WriteRow("Physical Size (VHDX)", $"{ByteSizeParser.FormatBinary(d.PhysicalSizeBytes)} ({d.PhysicalSizeBytes:N0} B)");
        WriteRow("Host File Size", $"{ByteSizeParser.FormatBinary(d.HostFileSizeBytes)} ({d.HostFileSizeBytes:N0} B)");
        WriteRow("Block / Sector (L/P)", $"{ByteSizeParser.FormatBinary(d.BlockSizeBytes)} / {d.LogicalSectorSizeBytes} B / {d.PhysicalSectorSizeBytes} B");
        WriteRow("Identifier / DiskId", $"{d.Identifier} / {d.VirtualDiskId}");
        WriteRow("4K Aligned / Loaded", $"{d.Is4kAligned} / {d.IsLoaded}");
        WriteRow("AutoAttach Registered", report.AutoAttachEntry is not null ? $"Yes ({report.AutoAttachEntry.KeyName})" : "No");
        WriteRow("Currently Attached", report.WasAlreadyAttached ? $"Yes ({report.PhysicalDrivePath})" : "No (detached)");

        if (payload.EstimatedMinimumSafeVirtualSizeBytes is { } minSafe)
        {
            WriteRow("Est. Min Safe Shrink", $"{ByteSizeParser.FormatBinary(minSafe)} ({payload.MinimumSafeBasis})");
        }
        else if (!string.IsNullOrEmpty(payload.MinimumSafeBasis))
        {
            WriteRow("Est. Min Safe Shrink", payload.MinimumSafeBasis);
        }

        if (report.ReFsInPlaceSummary is { IsReFs: true } probe)
        {
            WriteSection($"Offline ReFS {probe.Version ?? "?"} In-Place Probe (Read-Only)");
            WriteRow("In-Place Eligible", probe.SupportsInPlaceShrink ? "Yes (ReFS 3.14 + 4 KiB clusters + GPT)" : $"No ({probe.UnsupportedReason})");
            WriteRow("Containers / Cluster", $"{probe.TotalContainers:N0} x 64 MiB ({probe.ClusterSizeBytes} B cluster)");
            WriteRow("Active Data Containers", $"{probe.ActiveDataContainers:N0} ({ByteSizeParser.FormatBinary(probe.AllocatedDataBytes)} allocated data)");
            WriteRow("Reclaimable Meta Pools", $"{probe.EmptyContainerAllocPoolBands + probe.EmptySmallAllocPoolBands:N0} empty pool bands ({ByteSizeParser.FormatBinary(probe.ReclaimableMetadataPoolBytes)})");
            WriteRow("Redo Log Bands (Pinned)", $"{probe.RedoLogBands:N0} ({ByteSizeParser.FormatBinary((ulong)probe.RedoLogBands * 64UL * 1024 * 1024)})");
            WriteRow("Clean Dismount / Log", $"Clean={probe.IsCleanlyDismounted}, PendingVhdxLog={probe.HasPendingVhdxLog}, Checksums={probe.ChecksumsVerified:N0} ok / {probe.ChecksumsFailed} failed");
        }

        if (report.DiskLayout is { } layout)
        {
            WriteSection($"Disk #{layout.DiskNumber} Partition Layout ({layout.Style})");
            foreach (var p in layout.Partitions)
            {
                _stdout.WriteLine($"  Partition #{p.PartitionNumber,-2} | Offset: {ByteSizeParser.FormatBinary(p.StartingOffsetBytes),10} | Length: {ByteSizeParser.FormatBinary(p.LengthBytes),10} | {p.Name}");
            }
        }

        foreach (var v in report.Volumes)
        {
            WriteSection($"Volume {v.VolumeGuidPath}");
            WriteRow("File System / Label", $"{v.FileSystem} / '{v.Label}' (Cluster: {v.ClusterSizeBytes} B)");
            WriteRow("Mount Paths", v.MountPaths.Count > 0 ? string.Join(", ", v.MountPaths) : "(GUID only)");
            WriteRow("Used / Total / Free", $"{ByteSizeParser.FormatBinary(v.UsedBytes)} / {ByteSizeParser.FormatBinary(v.TotalBytes)} / {ByteSizeParser.FormatBinary(v.FreeBytes)}");
            if (v.DevDrive is { } dd)
            {
                WriteRow("Dev Drive / Trusted", $"{dd.IsDevDrive} / {dd.IsTrusted}");
            }
        }
    }

    public void WriteCompactPlan(CompactPlan plan, bool dryRun, bool json)
    {
        if (json)
        {
            WriteJson(new { dryRun, plan });
            return;
        }

        WriteSection(dryRun ? "Compact Plan (Dry-Run)" : "Compact Execution Plan");
        WriteRow("Target VHDX", plan.VhdxPath);
        WriteRow("Allocation Type", plan.Inspection.DiskInfo.AllocationType.ToString());
        WriteRow("Current Host Size", ByteSizeParser.FormatBinary(plan.Inspection.DiskInfo.HostFileSizeBytes));
        WriteRow("ReTrim / Zero-Scan", $"{plan.ReTrimPlanned} / {plan.ZeroScanPlanned}");
        WriteRow("Requires Elevation", plan.RequiresElevation ? "Yes" : "No");
        WriteRow("Force Dismount", plan.ForceDismountEnabled ? "Enabled (--force-dismount)" : "Disabled");
        WriteRow("Ready to Proceed", plan.CanProceed ? "Yes" : "No (blocked)");

        WritePlanDiagnostics(plan.Blockers, plan.Warnings, plan.Steps, plan.OccupyingProcesses, plan.LockReport);
    }

    public void WriteCompactResult(CompactWorkflowResult result, bool json)
    {
        if (json)
        {
            WriteJson(result);
            return;
        }

        var c = result.CompactResult;
        WriteSection("Compact Completed");
        WriteRow("Target VHDX", result.VhdxPath);
        WriteRow("ReTrim Executed", result.ReTrimExecuted.ToString());
        WriteRow("Host Size Before", ByteSizeParser.FormatBinary(c.HostFileSizeBeforeBytes));
        WriteRow("Host Size After", ByteSizeParser.FormatBinary(c.HostFileSizeAfterBytes));
        WriteRow("Space Reclaimed", ByteSizeParser.FormatBinary(c.ReclaimedBytes));
        WriteRow("Duration", $"{c.Duration.TotalSeconds:F2}s");
        WriteNotes(result.Notes);
    }

    public void WriteShrinkPlan(ShrinkPlan plan, ParsedByteSize parsedSize, bool dryRun, bool json)
    {
        if (json)
        {
            WriteJson(new { dryRun, requestedSize = parsedSize, plan });
            return;
        }

        WriteSection(dryRun ? "Shrink Plan (Dry-Run)" : "Shrink Execution Plan");
        WriteRow("Target VHDX", plan.VhdxPath);
        WriteRow("Strategy", $"{plan.SelectedStrategy} (Recommended: {plan.RecommendedStrategy})");
        WriteRow("Virtual Size", $"{ByteSizeParser.FormatBinary(plan.CurrentVirtualSizeBytes)} -> {parsedSize.FormatSummary()}");
        WriteRow("Current Host Size", ByteSizeParser.FormatBinary(plan.CurrentHostFileSizeBytes));
        if (plan.SourceUsedBytes is { } used)
        {
            WriteRow("Source Used Space", ByteSizeParser.FormatBinary(used));
        }
        if (plan.EstimatedMinimumSafeVirtualSizeBytes is { } minSafe)
        {
            WriteRow("Est. Min Safe Size", ByteSizeParser.FormatBinary(minSafe));
        }
        WriteRow("Dev Drive / 50 GiB Floor", $"{plan.IsDevDrive} / {(plan.DevDriveFloorApplies ? "Enforced" : "Not enforced")}");
        WriteRow("Requires Elevation", plan.RequiresElevation ? "Yes (UAC required)" : "No (offline user-mode ReFS in-place)");
        if (plan.SelectedStrategy == ShrinkStrategy.ReFsInPlace && plan.InPlaceSummary is { } ip)
        {
            WriteSection("ReFS 3.14 In-Place Shrink Plan");
            WriteRow("Containers", $"{ip.OldTotalContainers:N0} -> {ip.TargetTotalContainers:N0}");
            WriteRow("Containers to Relocate", $"{ip.ContainersToRelocate:N0} ({ByteSizeParser.FormatBinary(ip.AllocatedDataToRelocateBytes)} allocated data / {ByteSizeParser.FormatBinary(ip.ContainerRelocationSpanBytes)} span)");
            WriteRow("Reclaimable Meta Pools", $"{ip.ReclaimedEmptyContainerAllocBands:N0} ContainerAlloc + {ip.ReclaimedEmptySmallAllocBands:N0} SmallAlloc ({ByteSizeParser.FormatBinary(ip.ReclaimedMetadataPoolBytes)})");
            WriteRow("High-Region Reclaim", $"~{ByteSizeParser.FormatBinary(ip.EstimatedHighRegionHostBytesReclaimed)} (existing high VHDX blocks {ByteSizeParser.FormatBinary(ip.HighRegionVhdxHostBytes)})");
            WriteRow("Low-Region Free Unmap", $"{ip.UnmappedLowRegionVhdxBlocks:N0} block(s) (~{ByteSizeParser.FormatBinary(ip.EstimatedLowRegionHostBytesReclaimed)})");
            WriteRow("Est. Total Host Reclaim", $"~{ByteSizeParser.FormatBinary(ip.EstimatedHostBytesReclaimed)} (High + Low)");
            WriteRow("Stage 2 Host Compaction", $"{ip.EstimatedStage2HostBlocksToMove:N0} block(s) (~{ByteSizeParser.FormatBinary(ip.EstimatedStage2HostMoveBytes)} move)");
            WriteRow("Stage 1 Undo Journal", $"~{ByteSizeParser.FormatBinary(ip.EstimatedUndoJournalBytes)} in '{plan.StagingDirectory}'");
            WriteRow("Checkpoints Relocated", $"CHKP#0={ip.Checkpoint0Relocated}, CHKP#1={ip.Checkpoint1Relocated}");
        }
        else
        {
            WriteRow("Backup Retention", plan.KeepBackup ? $"Retain in '{plan.BackupDirectory}'" : "Delete after post-swap validation");
        }

        if (plan.HostStorageCheck is { } hs)
        {
            var needLabel = plan.SelectedStrategy == ShrinkStrategy.ReFsInPlace ? "Need Undo Journal ~" : "Need ~";
            WriteRow("Staging Directory", $"{hs.StagingDirectory} ({(hs.IsCrossVolumeStaging ? "Cross-volume" : "Same-volume")})");
            WriteRow("Host Free (Target/Stage)", $"{ByteSizeParser.FormatBinary(hs.TargetDriveFreeBytes)} / {ByteSizeParser.FormatBinary(hs.StagingDriveFreeBytes)} ({needLabel}{ByteSizeParser.FormatBinary(hs.EstimatedRequiredStagingBytes)})");
        }
        WriteRow("Force Dismount", plan.ForceDismountEnabled ? "Enabled (--force-dismount)" : "Disabled");
        WriteRow("Ready to Proceed", plan.CanProceed ? "Yes" : "No (blocked)");

        WritePlanDiagnostics(plan.Blockers, plan.Warnings, plan.Steps, plan.OccupyingProcesses, plan.LockReport);
    }

    public void WriteShrinkResult(ShrinkWorkflowResult result, bool json)
    {
        if (json)
        {
            WriteJson(result);
            return;
        }

        WriteSection("Shrink Completed");
        WriteRow("Target VHDX", result.VhdxPath);
        WriteRow("Strategy Executed", result.ExecutedStrategy.ToString());
        WriteRow("Virtual Size", $"{ByteSizeParser.FormatBinary(result.VirtualSizeBeforeBytes)} -> {ByteSizeParser.FormatBinary(result.VirtualSizeAfterBytes)}");
        WriteRow("Host File Size", $"{ByteSizeParser.FormatBinary(result.HostFileSizeBeforeBytes)} -> {ByteSizeParser.FormatBinary(result.HostFileSizeAfterBytes)}");
        if (result.InPlaceResult is { } ipRes)
        {
            WriteRow("Containers", $"{ipRes.OldTotalContainers:N0} -> {ipRes.NewTotalContainers:N0} (Relocated: {ipRes.ContainersRelocated:N0}, {ByteSizeParser.FormatBinary(ipRes.DataBytesRelocated)})");
            WriteRow("Reclaimed Meta Pools", $"{ipRes.ReclaimedEmptyContainerAllocBands:N0} ContainerAlloc + {ipRes.ReclaimedEmptySmallAllocBands:N0} SmallAlloc ({ByteSizeParser.FormatBinary(ipRes.ReclaimedMetadataPoolBytes)})");
            WriteRow("Low-Region Unmapped", $"{ipRes.UnmappedLowRegionVhdxBlocks:N0} VHDX block(s) ({ByteSizeParser.FormatBinary(ipRes.LowRegionHostBytesReclaimed)})");
            WriteRow("Stage 2 Host Compact", ipRes.Stage2CompactionCancelled
                ? "Cancelled safely (Stage 1 VHDX valid)"
                : $"{ipRes.Stage2HostBlocksMoved:N0} block(s) moved ({ByteSizeParser.FormatBinary(ipRes.Stage2HostBytesMoved)})");
            WriteRow("Stage 1 Undo Peak", ByteSizeParser.FormatBinary(ipRes.Stage1UndoJournalPeakBytes));
            WriteRow("Post-Shrink Checksums", $"{ipRes.PostShrinkChecksumsVerified:N0} verified, {ipRes.PostShrinkChecksumsFailed} failed (MountVerified={ipRes.MountVerificationPassed})");
        }
        else
        {
            WriteRow("Backup Retained", result.BackupVhdxPath ?? "(none / deleted)");
        }
        WriteRow("Total Duration", $"{result.TotalDuration.TotalSeconds:F2}s");

        if (result.MigrationReport is { } mr)
        {
            WriteRow("Migration Summary", $"{mr.UniqueFilesCopied} unique files, {mr.HardLinksCreated} hardlinks, {mr.ReparsePointsCopied} reparse points, {mr.AlternateDataStreamsCopied} ADS, {mr.SparseFilesPreserved} sparse");
        }
        if (result.VerificationReport is { } vr)
        {
            WriteRow("Verification", $"Passed={vr.Passed} (Files={vr.DestinationFiles}, HardLinkGroups={vr.HardLinkGroupsVerified}, Reparse={vr.ReparsePointsVerified}, Hashed={vr.FilesHashed})");
        }

        WriteNotes(result.Notes);
    }

    public void WritePaused(ShrinkPausedException ex, bool json)
    {
        var cp = ex.Checkpoint;
        if (json)
        {
            WriteJson(new
            {
                ok = false,
                paused = true,
                exitCode = ExitCodes.PausedWithCheckpoint,
                errorCode = ShrinkPausedException.DefaultErrorCode,
                message = ex.Message,
                checkpointPath = ex.CheckpointPath,
                vhdxPath = cp.VhdxPath,
                phase = cp.Phase,
                completedContainers = cp.CompletedContainerCount,
                totalContainers = cp.RelocationPlan.Count,
                stage2CompletedBlocks = cp.Stage2CompletedBlocksMoved,
                stage2TotalBlocks = cp.Stage2TotalBlocksToMove
            });
            return;
        }

        WriteSection("Shrink Paused (Checkpoint Saved)");
        WriteRow("Target VHDX", cp.VhdxPath);
        WriteRow("Checkpoint File", ex.CheckpointPath);
        WriteRow("Phase", cp.Phase.ToString());
        if (cp.Phase == ShrinkResumePhase.Stage2CompactingHost)
        {
            WriteRow("Stage 2 Progress", $"{cp.Stage2CompletedBlocksMoved:N0}/{cp.Stage2TotalBlocksToMove:N0} host block(s) committed");
        }
        else
        {
            WriteRow("Stage 1 Progress", $"{cp.CompletedContainerCount:N0}/{cp.RelocationPlan.Count:N0} container(s) relocated");
        }
        WriteRow("Resume Command", $"shrinkdevdrive shrink \"{cp.VhdxPath}\" --resume --yes");
        _stdout.WriteLine($"\n{ex.Message}");
    }

    public void WriteRecoveryScan(RecoveryScanResult scan, bool json)
    {
        if (json)
        {
            WriteJson(scan);
            return;
        }

        var undoList = scan.UndoJournalsOrEmpty;
        var cpList = scan.ResumeCheckpointsOrEmpty;
        WriteSection("Recovery Scan");
        WriteRow("Scanned Path", scan.ScannedPath);
        WriteRow("Resume Checkpoints", cpList.Count.ToString());
        WriteRow("Pending Swap Journals", scan.Journals.Count.ToString());
        WriteRow("In-Place Undo Journals", undoList.Count.ToString());
        WriteRow("Orphan Staging VHDXs", scan.OrphanStagingFiles.Count.ToString());
        WriteRow("Retained Backup VHDXs", scan.BackupFiles.Count.ToString());

        if (cpList.Count > 0)
        {
            _stdout.WriteLine("\nIn-Place Resume Checkpoints (.shrink-resume.json):");
            foreach (var cp in cpList)
            {
                var status = cp.CanResume ? "RESUMABLE" : (cp.CanRollback ? "ROLLBACK_REQUIRED" : "STALE/BLOCKED");
                var fp = cp.FingerprintMatches ? "Fingerprint=OK" : "Fingerprint=MISMATCH";
                var progStr = cp.Phase == ShrinkResumePhase.Stage2CompactingHost
                    ? $"HostBlocks {cp.Stage2CompletedBlocks:N0}/{cp.Stage2TotalBlocks:N0}"
                    : $"Containers {cp.CompletedContainers:N0}/{cp.TotalContainers:N0}";
                _stdout.WriteLine($"  - [{status}] {cp.CheckpointPath} ({cp.Phase}, {progStr}, {fp})");
                _stdout.WriteLine($"      Target({(cp.TargetExists ? (cp.TargetIsAttached ? "attached" : "detached") : "missing")}): {cp.VhdxPath} -> Target {ByteSizeParser.FormatBinary(cp.TargetVirtualDiskSizeBytes)}");
                _stdout.WriteLine($"      Status: {cp.DiagnosticMessage}");
                _stdout.WriteLine($"      Advice: {cp.RecommendedAction}");
            }
        }

        if (scan.Journals.Count > 0)
        {
            _stdout.WriteLine("\nSwap Journals (.shrink-journal.json):");
            foreach (var j in scan.Journals)
            {
                _stdout.WriteLine($"  - [{j.Journal.State}] {j.JournalPath}");
                _stdout.WriteLine($"      Original({(j.OriginalExists ? "exists" : "missing")}): {j.Journal.OriginalPath}");
                _stdout.WriteLine($"      Backup  ({(j.BackupExists ? "exists" : "missing")}): {j.Journal.BackupPath}");
                _stdout.WriteLine($"      Advice  : {j.RecommendedAction}");
            }
        }

        if (undoList.Count > 0)
        {
            _stdout.WriteLine("\nIn-Place Undo Journals (.shrink-undo):");
            foreach (var u in undoList)
            {
                var status = u.NeedsRollback ? "NEEDS_ROLLBACK" : (u.IsHeaderValid ? "CLEANABLE" : "CORRUPTED");
                _stdout.WriteLine($"  - [{status}] {u.JournalPath} ({ByteSizeParser.FormatBinary(u.JournalSizeBytes)}, {u.ValidEntryCount} frame(s))");
                _stdout.WriteLine($"      Target({(u.TargetExists ? (u.TargetIsAttached ? "attached" : "detached") : "missing")}): {u.TargetVhdxPath ?? "(unknown)"} (OrigLen={ByteSizeParser.FormatBinary(u.OriginalFileLengthBytes)})");
                _stdout.WriteLine($"      Advice: {u.RecommendedAction}");
            }
        }

        if (scan.OrphanStagingFiles.Count > 0)
        {
            _stdout.WriteLine("\nOrphan Staging VHDXs:");
            foreach (var s in scan.OrphanStagingFiles)
            {
                var status = s.ReferencedByActiveJournal ? "PROTECTED (active journal)" : (s.IsAttached ? "attached" : "detached");
                _stdout.WriteLine($"  - {s.Path} ({ByteSizeParser.FormatBinary(s.SizeBytes)}, {status})");
            }
        }

        if (scan.BackupFiles.Count > 0)
        {
            _stdout.WriteLine("\nRetained Backup VHDXs (never auto-deleted):");
            foreach (var b in scan.BackupFiles)
            {
                _stdout.WriteLine($"  - {b.Path} ({ByteSizeParser.FormatBinary(b.SizeBytes)})");
            }
        }
    }

    public void WriteRecoveryAction(RecoveryActionResult action, RecoveryScanResult scan, bool json)
    {
        if (json)
        {
            WriteJson(new { scan, action });
            return;
        }

        var rolledUndo = action.RolledBackUndoJournals ?? Array.Empty<string>();
        var cleanedUndo = action.CleanedUndoJournals ?? Array.Empty<string>();
        var cleanedCheckpoints = action.CleanedResumeCheckpoints ?? Array.Empty<string>();

        WriteSection("Recovery Completed");
        WriteRow("Swap Journals Rolled Back", action.RolledBackJournals.Count.ToString());
        WriteRow("Undo Journals Rolled Back", rolledUndo.Count.ToString());
        WriteRow("Stale Undo Files Deleted", cleanedUndo.Count.ToString());
        WriteRow("Stale Checkpoints Deleted", cleanedCheckpoints.Count.ToString());
        WriteRow("Staging Files Deleted", action.CleanedStagingFiles.Count.ToString());
        foreach (var j in action.RolledBackJournals)
        {
            _stdout.WriteLine($"  [ROLLED BACK]      {j}");
        }
        foreach (var u in rolledUndo)
        {
            _stdout.WriteLine($"  [UNDO ROLLED BACK] {u}");
        }
        foreach (var u in cleanedUndo)
        {
            _stdout.WriteLine($"  [UNDO DELETED]     {u}");
        }
        foreach (var c in cleanedCheckpoints)
        {
            _stdout.WriteLine($"  [CP DELETED]       {c}");
        }
        foreach (var s in action.CleanedStagingFiles)
        {
            _stdout.WriteLine($"  [STAGING DELETED]  {s}");
        }
        WriteNotes(action.Notes);
    }

    public IProgress<MigrationProgress>? CreateMigrationProgressReporter(bool json)
    {
        if (json)
        {
            return null;
        }

        return new Progress<MigrationProgress>(p =>
        {
            const int barWidth = 24;
            var filled = (int)Math.Round(p.PercentComplete / 100.0 * barWidth);
            filled = Math.Clamp(filled, 0, barWidth);
            var bar = new string('#', filled) + new string('-', barWidth - filled);

            var isInPlacePhase = p.Phase is MigrationPhase.PreCheck
                or MigrationPhase.CreatingUndoJournal
                or MigrationPhase.RelocatingContainers
                or MigrationPhase.RebuildingMetadata
                or MigrationPhase.ShrinkingGptAndVhdx
                or MigrationPhase.VerifyingMount
                or MigrationPhase.CompactingHostVhdx;

            var line = p.Phase == MigrationPhase.CompactingHostVhdx
                ? $"[{bar}] {p.PercentComplete,5:F1}% | {p.Phase,-21} | HostBlocks {p.FilesProcessed}/{p.TotalFiles} | {ByteSizeParser.FormatBinary(p.BytesCopied)}/{ByteSizeParser.FormatBinary(p.TotalBytes)}"
                : isInPlacePhase
                    ? $"[{bar}] {p.PercentComplete,5:F1}% | {p.Phase,-21} | Containers {p.FilesProcessed}/{p.TotalFiles} | {p.CurrentRelativePath}"
                    : $"[{bar}] {p.PercentComplete,5:F1}% | {p.Phase,-21} | Files {p.FilesProcessed}/{p.TotalFiles} | HL {p.HardLinksCreated} | {ByteSizeParser.FormatBinary(p.BytesCopied)}/{ByteSizeParser.FormatBinary(p.TotalBytes)}";

            if (_isInteractiveTerminal)
            {
                _stdout.Write($"\r{line,-118}");
                if (p.Phase == MigrationPhase.Completed)
                {
                    _stdout.WriteLine();
                }
            }
            else
            {
                _stdout.WriteLine(line);
            }
        });
    }

    private void WritePlanDiagnostics(
        IReadOnlyList<PlanBlocker> blockers,
        IReadOnlyList<PlanWarning> warnings,
        IReadOnlyList<string> steps,
        IReadOnlyList<OccupyingProcessInfo>? occupyingProcesses = null,
        VhdxLockInspectionReport? lockReport = null)
    {
        if (blockers.Count > 0)
        {
            _stdout.WriteLine("\nBlockers:");
            foreach (var b in blockers)
            {
                _stdout.WriteLine($"  [BLOCKED:{b.Code}] {b.Message}");
                if (!string.IsNullOrWhiteSpace(b.Remediation))
                {
                    _stdout.WriteLine($"    -> Action: {b.Remediation}");
                }
            }
        }

        var procs = lockReport?.OccupyingProcesses is { Count: > 0 }
            ? lockReport.OccupyingProcesses
            : occupyingProcesses;
        if (procs is { Count: > 0 })
        {
            _stdout.WriteLine($"\nOccupying Processes & Open Handles ({procs.Count}):");
            WriteOccupyingProcessDetails(_stdout, procs);
        }

        if (lockReport is not null)
        {
            if (lockReport.Reasons.Count > 0)
            {
                _stdout.WriteLine("\nOccupancy / Safety Reasons:");
                foreach (var r in lockReport.Reasons)
                {
                    _stdout.WriteLine($"  [{r.Severity.ToString().ToUpperInvariant()}:{r.Code}] {r.Title}: {r.Message}");
                }
            }

            if (lockReport.UninspectableProcessCount > 0 && (lockReport.AnyVolumeInUse || lockReport.RequiresElevationForFullHandleScan))
            {
                _stdout.WriteLine($"\nUninspectable Processes: {lockReport.UninspectableProcessCount} system/elevated process(es) could not be duplicated at current privilege level.");
                if (lockReport.RequiresElevationForFullHandleScan)
                {
                    _stdout.WriteLine("  -> Re-run elevated or run 'shrinkdevdrive locks <vhdx>' as Administrator for full service/system handle scan.");
                }
            }
        }

        if (warnings.Count > 0)
        {
            _stdout.WriteLine("\nWarnings:");
            foreach (var w in warnings)
            {
                _stdout.WriteLine($"  [WARN:{w.Code}] {w.Message}");
            }
        }

        if (steps.Count > 0)
        {
            _stdout.WriteLine("\nPlanned Steps:");
            for (var i = 0; i < steps.Count; i++)
            {
                _stdout.WriteLine($"  {i + 1}. {steps[i]}");
            }
        }
    }

    private static void WriteOccupyingProcessDetails(TextWriter writer, IReadOnlyList<OccupyingProcessInfo> processes)
    {
        foreach (var p in processes)
        {
            var tags = new List<string>();
            if (p.HandleKinds is { Count: > 0 })
            {
                foreach (var k in p.HandleKinds)
                {
                    tags.Add(k switch
                    {
                        VolumeHandleKind.CurrentWorkingDirectory => "[CWD]",
                        VolumeHandleKind.OpenFile => "[File]",
                        VolumeHandleKind.OpenDirectory => "[Dir]",
                        VolumeHandleKind.VolumeHandle => "[Volume]",
                        VolumeHandleKind.Executable => "[Exe]",
                        VolumeHandleKind.LoadedModule => "[Module]",
                        _ => $"[{k}]"
                    });
                }
            }
            else
            {
                tags.Add($"[{p.DetectionSource}]");
            }

            if (p.ServiceNames is { Count: > 0 })
            {
                tags.Add($"[Service:{string.Join(",", p.ServiceNames.Take(2))}]");
            }

            var safetyTag = p.IsSystemOrCritical ? "Protected" : "Terminable";
            var handleLabel = p.TotalMatchedHandles > 0 ? $"{p.TotalMatchedHandles} handle(s)" : "matched";
            writer.WriteLine($"  - PID {p.ProcessId,-7} {p.ProcessName,-22} {string.Join(" ", tags)} | {handleLabel} | {safetyTag}");

            if (!string.IsNullOrWhiteSpace(p.ExecutablePath))
            {
                writer.WriteLine($"      Exe  : {p.ExecutablePath}");
            }
            if (!string.IsNullOrWhiteSpace(p.CommandLine))
            {
                var cmdPreview = p.CommandLine.Length > 180 ? p.CommandLine[..180] + "..." : p.CommandLine;
                writer.WriteLine($"      Cmd  : {cmdPreview}");
            }
            if (p.OccupiedPaths is { Count: > 0 })
            {
                foreach (var path in p.OccupiedPaths.Take(8))
                {
                    writer.WriteLine($"      Path : {path}");
                }
                if (p.OccupiedPaths.Count > 8)
                {
                    writer.WriteLine($"      ... (+{p.OccupiedPaths.Count - 8} more paths)");
                }
            }
        }
    }

    private void WriteSection(string title)
    {
        _stdout.WriteLine($"=== {title} ===");
    }

    private void WriteRow(string label, string value)
    {
        _stdout.WriteLine($"{label,-24}: {value}");
    }

    private void WriteNotes(IReadOnlyList<string> notes)
    {
        if (notes.Count == 0) return;
        _stdout.WriteLine("\nNotes:");
        foreach (var note in notes)
        {
            _stdout.WriteLine($"  - {note}");
        }
    }
}
