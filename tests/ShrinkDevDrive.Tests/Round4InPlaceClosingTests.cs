using System.Buffers.Binary;
using System.Security.Cryptography;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Round 4 InPlace closing verification suite covering the final 2 independent P0s
/// (SR-07 incl. SR-04/05/06 cluster-exclusive extent &amp; Standby Object sub-tree gates,
/// and SR-08 single-session circular VHDX redo log state machine across all 5 power-loss cut points)
/// and all remaining InPlace P1s (R4-01, SR-01, SR-02, SR-03, SR-11, SR-22, R2-09).
/// </summary>
[Collection("ActiveTxIndexSerial")]
[Trait(TestLayers.TraitName, TestLayers.Unit)]
public sealed class Round4InPlaceClosingTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _activeTxDir;
    private readonly string? _prevActiveTxDir;

    public Round4InPlaceClosingTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-R4-{Guid.NewGuid():N}");
        _activeTxDir = Path.Combine(_tempDir, "active-tx-index");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(_activeTxDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _activeTxDir;
        FileIdentityHelper.DirectoryFlushOverrideForTest = null;
        FileIdentityHelper.PathExistenceProbeOverrideForTest = null;
        FileIdentityHelper.StrictFreeSpaceOverrideForTest = null;
        FileIdentityHelper.VolumeIdentityOverrideForTest = null;
    }

    public void Dispose()
    {
        FileIdentityHelper.DirectoryFlushOverrideForTest = null;
        FileIdentityHelper.PathExistenceProbeOverrideForTest = null;
        FileIdentityHelper.StrictFreeSpaceOverrideForTest = null;
        FileIdentityHelper.VolumeIdentityOverrideForTest = null;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    // =========================================================================
    // 1. SR-07 + SR-06 (P0): Deterministic counterexample — decoded 24B file extent
    //    overlapping a Root #11 cluster inside a retained CA band MUST be caught
    //    cluster-by-cluster and hard-blocked from clearing/reallocation/writing!
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr07_Sr06_Decoded24BFileExtentOverlappingRoot11ClusterInRetainedCaBand_IsHardBlocked()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr07-extent-overlaps-r11.vhdx");
        var layout = CreateSyntheticReFs314Vhdx(
            vhdxPath,
            totalContainers: 30,
            injectFileExtentOverlappingRoot11InRetainedCaBand: true);

        var origSha = Sha256Hex(File.ReadAllBytes(vhdxPath));
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var reader = new ReFsVolumeReader(ro, layout.PartOffset, layout.PartLength);
            var snap = reader.ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);

            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.False(snap.IsValidAndComplete);
            Assert.NotNull(snap.ClusterOwnerMap);
            Assert.True(snap.ClusterOwnerMap!.HasNonTreeExtentAtCluster(layout.Root11PhysicalLcn));
            Assert.Contains(
                snap.ClusterOwnerMap.OwnershipConflicts,
                c => c.Contains("NonTreeExtent", StringComparison.OrdinalIgnoreCase)
                    && c.Contains("Root #11", StringComparison.OrdinalIgnoreCase));

            // Direct per-cluster clearing gate MUST reject the overlapped Root #11 cluster!
            Assert.False(snap.ClusterOwnerMap.IsRebuiltClusterExclusiveForClearing(
                layout.Root11PhysicalLcn,
                isSmallAllocPool: false,
                out var conflictReason));
            Assert.Contains("non-tree file/object extent", conflictReason, StringComparison.OrdinalIgnoreCase);

            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, targetVirtualSize);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b => b.Contains("NonTreeExtent", StringComparison.OrdinalIgnoreCase));
        }

        // End-to-end ShrinkVhdx MUST refuse to write a single byte!
        var ex = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false)));
        Assert.Contains("NonTreeExtent", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(origSha, Sha256Hex(File.ReadAllBytes(vhdxPath)));
    }

    [Fact]
    public void Sr07_PerClusterExtentBitset_AllowsCowFileSharing_RejectsUnallocatedMaClusterAndCrossOrUnknownContainerExtents()
    {
        // Part A: CoW block cloning across files on pure data clusters is permitted (0 conflicts),
        // while overlap against Fixed/CHKP/Tree/ObjectSubtree is rejected regardless of claim order!
        var map = new ReFsPhysicalClusterOwnerMap(totalContainers: 32, clustersPerContainer: 16384, totalClusters: 32UL * 16384);
        var dataCluster = 5UL * 16384 + 100;
        map.RecordNonTreeExtentRange(dataCluster, 8, isStandby: false);
        map.RecordNonTreeExtentRange(dataCluster + 4, 8, isStandby: false); // overlapping CoW clone
        Assert.Empty(map.OwnershipConflicts);
        Assert.True(map.HasNonTreeExtentAtCluster(dataCluster));
        Assert.True(map.HasNonTreeExtentAtCluster(dataCluster + 11));
        Assert.False(map.HasNonTreeExtentAtCluster(dataCluster + 12));

        // Claiming a rebuilt tree cluster BEFORE or AFTER an extent MUST raise a conflict and block clearing
        var r11Cluster = 2UL * 16384 + 40;
        map.ClaimActiveTreeCluster(r11Cluster, rootIndex: 11);
        map.RecordNonTreeExtentRange(r11Cluster, 4, isStandby: false);
        Assert.NotEmpty(map.OwnershipConflicts);
        Assert.False(map.IsRebuiltClusterExclusiveForClearing(r11Cluster, isSmallAllocPool: false, out _));

        // Part B: Decoded extent in an allocated partial band where the SPECIFIC cluster bit in MediumAlloc is 0 -> BLOCKED!
        var vhdxUnallocCluster = Path.Combine(_tempDir, "sr07-extent-ma-bit-zero.vhdx");
        CreateSyntheticReFs314Vhdx(
            vhdxUnallocCluster,
            totalContainers: 30,
            injectFileExtentOnPartiallyAllocatedBandWithZeroMaBit: true);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxUnallocCluster))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b =>
                b.Contains("Non-tree extent contradiction", StringComparison.OrdinalIgnoreCase)
                && b.Contains("FREE", StringComparison.OrdinalIgnoreCase));
        }

        // Part C: Cross-container & unknown-CID 24B extents in Root #0 MUST fail strict audit (never silently ignored)!
        foreach (var mode in new[] { BadExtent24Kind.CrossContainer, BadExtent24Kind.UnknownContainerId })
        {
            var path = Path.Combine(_tempDir, $"sr07-bad-ext-{mode}.vhdx");
            var layout = CreateSyntheticReFs314Vhdx(path, totalContainers: 30, badExtent24Kind: mode);
            using var ro = VhdxRawDisk.OpenReadOnly(path);
            var reader = new ReFsVolumeReader(ro, layout.PartOffset, layout.PartLength);
            var snap = reader.ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.Contains(snap.Trees.Single(t => t.RootIndex == 0).Errors, e => e.Contains("SR-07", StringComparison.OrdinalIgnoreCase));
        }
    }

    // =========================================================================
    // 2. SR-04 + SR-05 + SR-07 (P0): Independent Standby Root #0 Object sub-tree
    //    traversal, zero silent skips (missing MSB+, duplicate Lcn0, cross-CHKP
    //    conflict), and CHKP 4-cluster bounds/band-crossing rejection!
    // =========================================================================

    [Fact]
    public void Sr04_Sr07_StandbyUniqueObjectSubtreeFaults_MissingMsb_DuplicateLcn_AndCrossChkpConflict_AreHardBlocked()
    {
        // Case A: Standby CHKP has a unique Object Table sub-tree page missing MSB+ signature while Active is 100% clean!
        var vhdxMissingMsb = Path.Combine(_tempDir, "sr04-standby-objsub-missing-msb.vhdx");
        var layoutMsb = CreateSyntheticReFs314Vhdx(
            vhdxMissingMsb,
            totalContainers: 30,
            standbyObjectSubtreeFault: StandbyObjectSubtreeFaultKind.MissingMsbSignature);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxMissingMsb))
        {
            var snap = new ReFsVolumeReader(ro, layoutMsb.PartOffset, layoutMsb.PartLength)
                .ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.NotNull(snap.NonTreeExtentAuditErrors);
            Assert.Contains(snap.NonTreeExtentAuditErrors!, e =>
                e.Contains("Standby", StringComparison.OrdinalIgnoreCase)
                && e.Contains("MSB+", StringComparison.OrdinalIgnoreCase));
            Assert.False(new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024).CanProceed);
        }

        // Case B: Standby CHKP Object Table references the SAME sub-tree Lcn0 twice within Standby CHKP -> duplicate detected!
        var vhdxDupLcn = Path.Combine(_tempDir, "sr04-standby-objsub-dup-lcn.vhdx");
        var layoutDup = CreateSyntheticReFs314Vhdx(
            vhdxDupLcn,
            totalContainers: 30,
            standbyObjectSubtreeFault: StandbyObjectSubtreeFaultKind.DuplicateSubtreeLcn0);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxDupLcn))
        {
            var snap = new ReFsVolumeReader(ro, layoutDup.PartOffset, layoutDup.PartLength)
                .ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.NotNull(snap.NonTreeExtentAuditErrors);
            Assert.Contains(snap.NonTreeExtentAuditErrors!, e =>
                e.Contains("Standby", StringComparison.OrdinalIgnoreCase)
                && e.Contains("duplicate/aliased", StringComparison.OrdinalIgnoreCase));
            Assert.False(new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024).CanProceed);
        }

        // Case C: Standby CHKP Object Table sub-tree page occupies Active Root #11's physical cluster -> cross-CHKP conflict!
        var vhdxCross = Path.Combine(_tempDir, "sr04-standby-objsub-cross-r11.vhdx");
        var layoutCross = CreateSyntheticReFs314Vhdx(
            vhdxCross,
            totalContainers: 30,
            standbyObjectSubtreeFault: StandbyObjectSubtreeFaultKind.OverlapsActiveRoot11);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxCross))
        {
            var snap = new ReFsVolumeReader(ro, layoutCross.PartOffset, layoutCross.PartLength)
                .ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.NotNull(snap.ClusterOwnerMap);
            Assert.Contains(snap.ClusterOwnerMap!.OwnershipConflicts, c =>
                c.Contains("Standby ObjectSubtree", StringComparison.OrdinalIgnoreCase)
                && c.Contains("Root #11", StringComparison.OrdinalIgnoreCase));
            Assert.False(new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024).CanProceed);
        }
    }

    [Fact]
    public void Sr05_CheckpointFourClusterSpanExceedingVolumeOrBandBoundary_IsHardRejected()
    {
        // Case A: Standby CHKP placed at totalClusters - 2 (4-cluster span extends 2 clusters past volume end!)
        var vhdxPastEnd = Path.Combine(_tempDir, "sr05-chkp-past-end.vhdx");
        var layoutPastEnd = CreateSyntheticReFs314Vhdx(
            vhdxPastEnd,
            totalContainers: 30,
            standbyChkpLcnOverride: 30UL * 16384 - 2);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPastEnd))
        {
            var snap = new ReFsVolumeReader(ro, layoutPastEnd.PartOffset, layoutPastEnd.PartLength)
                .ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.False(snap.AllCheckpointsStructurallyValid);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.Contains(snap.DiagnosticNotes, d =>
                d.Contains("4-cluster reservation span exceeds volume TotalClusters", StringComparison.OrdinalIgnoreCase));

            var plan = new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b => b.Contains("4-cluster reservation span", StringComparison.OrdinalIgnoreCase));
        }

        // Case B: Standby CHKP placed at band 3 offset (cpc - 2) -> crosses band 3 -> band 4 boundary!
        var vhdxCrossBand = Path.Combine(_tempDir, "sr05-chkp-cross-band.vhdx");
        var layoutCrossBand = CreateSyntheticReFs314Vhdx(
            vhdxCrossBand,
            totalContainers: 30,
            standbyChkpLcnOverride: 3UL * 16384 + 16382);
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxCrossBand))
        {
            var snap = new ReFsVolumeReader(ro, layoutCrossBand.PartOffset, layoutCrossBand.PartLength)
                .ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.False(snap.AllCheckpointsStructurallyValid);
            Assert.Equal(ReFsAuditCompleteness.Invalid, snap.Completeness);
            Assert.Contains(snap.DiagnosticNotes, d =>
                d.Contains("crosses container band boundary", StringComparison.OrdinalIgnoreCase));
            Assert.False(new ReFsInPlaceShrinker().PlanOnDevice(ro, 1536UL * 1024 * 1024).CanProceed);
        }
    }

    // =========================================================================
    // 3. SR-08 (P0): Single-session persistent sessionLogGuid circular ring
    //    advancement (zero retire/re-activate churn, wrap-around safe) and
    //    all 5 power-loss cut points!
    // =========================================================================

    [Fact]
    public void Sr08_SingleSessionCircularLogStateMachine_AdvancesWithoutOverwritingPriorSlot_AndRetiresOnce()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr08-single-session-ring.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256UL * 1024 * 1024, Dynamic: true));

        // Allocate payload block 0 (with non-zero bytes so dynamic VHDX maps it FullyPresent!)
        ulong targetBaseHostOff;
        using (var setup = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var seed = new byte[64 * 1024];
            seed[0] = 0x5A;
            setup.Write(0, seed);
            setup.Flush();
            Assert.True(setup.TryGetHostFileOffset(0, out targetBaseHostOff));
        }

        var writtenLogRecords = new List<(uint RingOff, uint Len, ulong Seq, Guid LogGuid)>();
        var headerFlushes = new List<(int Slot, ulong Seq, Guid LogGuid)>();
        var expectedSectors = new Dictionary<ulong, byte[]>();

        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.OnLogEntryWrittenForTest = (off, len, seq, guid) => writtenLogRecords.Add((off, len, seq, guid));
            rw.OnHeaderSlotFlushedForTest = (slot, seq, _, _, guid) => headerFlushes.Add((slot, seq, guid));

            // Perform 12 consecutive commits in ONE persistent log session (each entry = 16 sectors = 64 KiB + 4K desc = 68 KiB,
            // so 12 commits span > 800 KiB; add 8 more -> wraps cleanly past 1 MiB without ever overwriting prior active entry!)
            var sessionGuid = Guid.NewGuid();
            for (var step = 0; step < 20; step++)
            {
                var batch = new List<VhdxLogSectorUpdate>(16);
                for (var s = 0; s < 16; s++)
                {
                    var off = targetBaseHostOff + (ulong)s * 4096UL;
                    var data = new byte[4096];
                    BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(0, 4), step + 1);
                    BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(4, 4), s);
                    data[4095] = (byte)((step * 17 + s) & 0xFF);
                    batch.Add(new VhdxLogSectorUpdate(off, data));
                    expectedSectors[off] = data;
                }

                rw.CommitSectorUpdatesForTest(
                    batch,
                    keepLogSessionActive: true,
                    explicitLogGuid: sessionGuid);

                Assert.True(rw.HasActiveSessionLog);
                Assert.Equal(sessionGuid, rw.ActiveSessionLogGuid);
                Assert.Equal(sessionGuid, rw.ActiveHeader.LogGuid);
            }

            // Before final retirement: ONLY ONE activation pair (2 header slot flushes), ZERO mid-session retirements!
            Assert.Equal(2, headerFlushes.Count);
            Assert.All(headerFlushes, h => Assert.Equal(sessionGuid, h.LogGuid));
            Assert.Equal(20, writtenLogRecords.Count);
            Assert.All(writtenLogRecords, r => Assert.Equal(sessionGuid, r.LogGuid));

            // Sequence numbers strictly monotonic 1..20; consecutive entries advance ring offset without overlapping prior entry!
            for (var i = 0; i < writtenLogRecords.Count; i++)
            {
                Assert.Equal((ulong)(i + 1), writtenLogRecords[i].Seq);
                if (i > 0)
                {
                    var prev = writtenLogRecords[i - 1];
                    var expectedNextOff = (uint)(((ulong)prev.RingOff + prev.Len) % rw.ActiveHeader.LogLength);
                    Assert.Equal(expectedNextOff, writtenLogRecords[i].RingOff);
                }
            }

            // Unified single retirement at end of session
            var cursorBeforeRetire = rw.LogWriteCursor;
            rw.RetireActiveLogSession();
            Assert.False(rw.HasActiveSessionLog);
            Assert.Equal(Guid.Empty, rw.ActiveHeader.LogGuid);
            Assert.Equal(4, headerFlushes.Count); // 2 activation + 2 retirement flushes total for 20 commits!
            Assert.Equal(Guid.Empty, headerFlushes[2].LogGuid);
            Assert.Equal(Guid.Empty, headerFlushes[3].LogGuid);
            // Cursor skipped past the retired terminator sector so a next session never overwrites it
            Assert.Equal((cursorBeforeRetire + 4096u) % rw.ActiveHeader.LogLength, rw.LogWriteCursor);
        }

        // Verify all target sectors landed byte-for-byte
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.False(ro.HasPendingLog);
            var buf = new byte[4096];
            foreach (var (off, exp) in expectedSectors)
            {
                ro.ReadRawHostFile(off, buf);
                Assert.Equal(exp, buf);
            }
        }
    }

    [Theory]
    [InlineData("VhdxLogAfterEntryWrittenBeforeActivate")]
    [InlineData("VhdxLogAfterFirstHeaderSlotActivated")]
    [InlineData("AfterVhdxLogHeaderActivated")]
    [InlineData("VhdxLogAfterSubsequentRingAdvance")]
    [InlineData("VhdxLogAfterFirstHeaderSlotRetired")]
    public void Sr08_AllFivePowerLossCutPoints_ProduceNativeCompatibleRecoverableState(string cutPoint)
    {
        var vhdxPath = Path.Combine(_tempDir, $"sr08-cutpoint-{cutPoint}.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256UL * 1024 * 1024, Dynamic: true));

        ulong targetOff;
        var initialSector = new byte[4096];
        new Random(808).NextBytes(initialSector);
        using (var setup = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            setup.Write(0, initialSector);
            setup.Flush();
            Assert.True(setup.TryGetHostFileOffset(0, out targetOff));
        }

        var step1Data = new byte[4096];
        Array.Fill(step1Data, (byte)0xA1);
        var step2Data = new byte[4096];
        Array.Fill(step2Data, (byte)0xB2);

        var hitCutPoint = false;
        var ex = Assert.Throws<SimulatedProcessCrashException>(() =>
        {
            using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
            void Hook(string stage)
            {
                if (stage == cutPoint && !hitCutPoint)
                {
                    hitCutPoint = true;
                    throw new SimulatedProcessCrashException(stage);
                }
            }

            if (cutPoint == "VhdxLogAfterSubsequentRingAdvance")
            {
                // Advance across 18 commits (past 1 MiB wrap-around!) then cut right after the subsequent ring advance
                var sessionGuid = Guid.NewGuid();
                for (var i = 0; i < 17; i++)
                {
                    var padBatch = new List<VhdxLogSectorUpdate>(16);
                    for (var s = 0; s < 16; s++)
                    {
                        var d = new byte[4096];
                        Array.Fill(d, (byte)(0x10 + i));
                        padBatch.Add(new VhdxLogSectorUpdate(targetOff + (ulong)s * 4096UL, d));
                    }
                    rw.CommitSectorUpdatesForTest(padBatch, keepLogSessionActive: true, explicitLogGuid: sessionGuid);
                }
                rw.CommitSectorUpdatesForTest(
                    [new VhdxLogSectorUpdate(targetOff, step2Data)],
                    keepLogSessionActive: true,
                    faultInjectionHook: Hook,
                    explicitLogGuid: sessionGuid);
            }
            else
            {
                rw.CommitSectorUpdatesForTest(
                    [new VhdxLogSectorUpdate(targetOff, step1Data)],
                    keepLogSessionActive: false,
                    faultInjectionHook: Hook);
            }
        });
        Assert.True(hitCutPoint);
        Assert.Contains(cutPoint, ex.Message, StringComparison.Ordinal);

        // Verify disk state and native-compatible replay recovery at EVERY cut point!
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var liveBuf = new byte[4096];
            ro.ReadRawHostFile(targetOff, liveBuf);

            if (cutPoint == "VhdxLogAfterEntryWrittenBeforeActivate")
            {
                // Pre-activation cut: LogGuid == Empty, original sector 100% intact!
                Assert.False(ro.HasPendingLog);
                Assert.Equal(initialSector, liveBuf);
                return;
            }

            if (cutPoint == "VhdxLogAfterFirstHeaderSlotRetired")
            {
                // Single-slot retirement already made active header LogGuid == Empty and target data is durable!
                Assert.False(ro.HasPendingLog);
                Assert.Equal(step1Data, liveBuf);
                return;
            }

            // Activated single-slot, activated dual-slot, or subsequent ring advance (incl. wrap-around):
            // Active header has non-zero LogGuid and ParsePendingLogEntries MUST parse valid sequence!
            Assert.True(ro.HasPendingLog);
            var parsed = ro.ParsePendingLogEntries();
            Assert.NotEmpty(parsed);
            Assert.All(parsed, e => Assert.True(e.IsChecksumValid));
        }

        var replayed = VhdxRawDisk.ReplayPendingVhdxLog(vhdxPath);
        Assert.True(replayed > 0);

        using (var post = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.False(post.HasPendingLog);
            var finalBuf = new byte[4096];
            post.ReadRawHostFile(targetOff, finalBuf);
            Assert.Equal(cutPoint == "VhdxLogAfterSubsequentRingAdvance" ? step2Data : step1Data, finalBuf);
        }
    }

    // =========================================================================
    // 4. R4-01 (P1): Rename state separated from directory flush durability +
    //    FileId-based relocation in catch + preserve anchor on failed dir flush!
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void R4_01_IsolationRenameSucceedsThenDirFlushThrows_CatchRelocatesByFileIdAndRestoresOrPreservesAnchor()
    {
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;

        // Part A: Isolation rename succeeds, immediate parent dir flush fails, then rollback's restore dir flush succeeds ->
        // catch MUST relocate the renamed isolated file via TargetFileIdentity and cleanly restore original filename!
        var vhdxPathA = Path.Combine(_tempDir, "r401-dirflush-once.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPathA, totalContainers: 30);
        var origShaA = Sha256Hex(File.ReadAllBytes(vhdxPathA));
        var origIdA = FileIdentityHelper.GetRequiredFromPath(vhdxPathA);
        var targetDir = Path.GetDirectoryName(vhdxPathA)!;

        var targetDirFlushes = 0;
        FileIdentityHelper.DirectoryFlushOverrideForTest = dir =>
        {
            if (string.Equals(Path.GetFullPath(dir), Path.GetFullPath(targetDir), StringComparison.OrdinalIgnoreCase))
            {
                targetDirFlushes++;
                // Flush #1 is SaveAtomic(Stage1IsolatingTarget anchor), Flush #2 is right after RenameOpenHandleSameDirectory!
                if (targetDirFlushes == 2)
                {
                    return false; // Simulate directory flush failure AFTER rename succeeded!
                }
            }
            return true;
        };

        var exA = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPathA,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UsePersistentStage1Isolation: true)));

        Assert.True(TerminalStateMetadata.TryGet(exA, out var stateA, out _));
        Assert.Equal(WorkerTerminalState.RolledBack, stateA);
        Assert.True(File.Exists(vhdxPathA), "Original filename MUST be restored after FileId relocation!");
        Assert.True(origIdA.Matches(FileIdentityHelper.GetRequiredFromPath(vhdxPathA)));
        Assert.Equal(origShaA, Sha256Hex(File.ReadAllBytes(vhdxPathA)));
        Assert.Empty(Directory.GetFiles(targetDir, "r401-dirflush-once.shrink-inprogress-*.vhdx"));

        // Part B: Isolation rename succeeds, immediate dir flush fails, AND rollback's restore dir flush ALSO fails ->
        // MUST preserve anchor (never delete anchor when directory flush durability is unconfirmed!) and emit RecoveryRequired!
        var vhdxPathB = Path.Combine(_tempDir, "r401-dirflush-persistent-fail.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPathB, totalContainers: 30);
        var cpPathB = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPathB);
        var flushesB = 0;
        FileIdentityHelper.DirectoryFlushOverrideForTest = dir =>
        {
            if (string.Equals(Path.GetFullPath(dir), Path.GetFullPath(targetDir), StringComparison.OrdinalIgnoreCase))
            {
                flushesB++;
                // Allow Flush #1 (anchor SaveAtomic), fail ALL subsequent targetDir flushes (isolation flush + restore flush)!
                if (flushesB >= 2)
                {
                    return false;
                }
            }
            return true;
        };

        var exB = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPathB,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UsePersistentStage1Isolation: true)));

        Assert.True(TerminalStateMetadata.TryGet(exB, out var stateB, out _));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, stateB);
        Assert.True(File.Exists(cpPathB), "Anchor MUST NOT be deleted when parent directory flush did not succeed (R4-01)!");
    }

    // =========================================================================
    // 5. SR-03 + R2-09 (P1): Irreversible Stage 1 -> Stage 2 handoff gate —
    //    error during rename-back dir flush or Stage 1 WAL delete MUST NOT
    //    fall back to Stage 1 rollback; emits PartialCommit and resumes cleanly!
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr03_R2_09_FailureAfterStage2CheckpointPersisted_NeverRollsBackStage1_EmitsPartialCommitAndResumes()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr03-irreversible-handoff.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
        var walPath = vhdxPath + UndoJournal.DefaultFileExtension;

        // Inject a normal IOException (NOT SimulatedProcessCrashException!) right BEFORE journal.CommitAndDelete(),
        // AFTER Stage 2 checkpoint was durably persisted and original filename was restored!
        var ex = Assert.Throws<Stage2CompactionFailedException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: true,
                UsePersistentStage1Isolation: true,
                FaultInjectionHook: stage =>
                {
                    if (stage == "Stage1ToStage2BeforeUndoDelete")
                    {
                        throw new IOException("Simulated failure deleting Stage 1 WAL after Stage 2 handoff");
                    }
                })));

        Assert.Equal(WorkerTerminalState.PartialCommit, ex.TerminalState);
        Assert.True(ex.Stage1AlreadyCommitted);
        Assert.True(File.Exists(cpPath), "Stage 2 handoff checkpoint MUST be preserved!");
        Assert.True(File.Exists(walPath), "Stage 1 WAL remains for idempotent cleanup on resume!");

        // VHDX MUST remain at shrunk Stage 1 target size (NOT rolled back to 2 GiB!)
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.Equal(targetVirtualSize, ro.VirtualDiskSizeBytes);
        }

        // Resuming from the preserved Stage 2 checkpoint idempotently deletes superseded Stage 1 WAL and completes Stage 2!
        var resumed = new ReFsInPlaceShrinker().ResumeVhdx(new ReFsInPlaceResumeOptions(CheckpointPath: cpPath));
        Assert.True(resumed.Succeeded);
        Assert.False(File.Exists(walPath));
        Assert.False(File.Exists(cpPath));
        Assert.Equal(targetVirtualSize, resumed.NewVirtualDiskSizeBytes);
    }

    // =========================================================================
    // 6. SR-22 + SR-02 (P1): Live WalWatermarkTracker reaches catch before inner
    //    returns + Stage 1 pause seal & unseal resume + missing pre-GUIDs fail-closed!
    // =========================================================================

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr22_LiveWalWatermarkSyncedBeforeInnerReturns_CatchesTruncatedTailInCatch_AndPauseSealsWal()
    {
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;

        // Part A: Inject truncation of WAL tail INSIDE inner execution (right after relocation advances watermark)
        // followed by a normal IOException BEFORE inner returns -> catch MUST see live WalWatermarkTracker,
        // refuse partial rollback, preserve WAL/checkpoint, and return RecoveryRequired!
        var vhdxTrunc = Path.Combine(_tempDir, "sr22-live-watermark.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxTrunc, totalContainers: 30);
        var walTrunc = vhdxTrunc + UndoJournal.DefaultFileExtension;
        var cpTrunc = ShrinkResumeCheckpoint.GetDefaultPath(vhdxTrunc);

        var ex = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxTrunc,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                Stage1CheckpointIntervalContainers: 99, // Do NOT save container-completion checkpoint yet; rely on live watermark!
                FaultInjectionHook: stage =>
                {
                    if (stage == "AfterContainerRelocation")
                    {
                        throw new IOException("Simulated inner failure after watermark advanced");
                    }
                },
                PreRollbackCleanup: _ =>
                {
                    // Truncate the WAL by removing its last complete frame (whole-frame truncation!) BEFORE catch replays it!
                    var truncLen = FindPreviousCompleteFrameOffset(walTrunc);
                    using var fs = new FileStream(walTrunc, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    fs.SetLength(truncLen);
                    fs.Flush(true);
                })));

        Assert.True(TerminalStateMetadata.TryGet(ex, out var stateTrunc, out _));
        Assert.Equal(WorkerTerminalState.RecoveryRequired, stateTrunc);
        Assert.True(File.Exists(walTrunc), "Truncated WAL MUST be preserved when live watermark rejects partial replay!");
        Assert.True(File.Exists(cpTrunc));

        // Part B: Stage 1 Pause writes CRC-32C SDDEND seal -> ResumeVhdx seamlessly unseals and finishes shrink!
        var vhdxPause = Path.Combine(_tempDir, "sr22-pause-seal.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPause, totalContainers: 30, extraHighDataBand: true);
        var walPause = vhdxPause + UndoJournal.DefaultFileExtension;
        var cpPause = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPause);

        using var pauseCts = new CancellationTokenSource();
        var pausedEx = Assert.Throws<ShrinkPausedException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPause,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                Stage1CheckpointIntervalContainers: 1,
                PauseToken: pauseCts.Token,
                FaultInjectionHook: stage =>
                {
                    if (stage == "AfterContainerCheckpoint:1")
                    {
                        pauseCts.Cancel();
                    }
                })));

        var inspected = UndoJournal.Inspect(walPause);
        Assert.True(inspected.IsHeaderValid);
        Assert.True(inspected.IsComplete);
        Assert.True(inspected.IsSealed, "Paused Stage 1 WAL MUST carry CRC-32C SDDEND completion seal (SR-22)!");
        Assert.Equal(inspected.LastValidOffset, pausedEx.Checkpoint.RequiredUndoJournalLengthBytes);

        // Resuming seamlessly unseals and finishes shrink cleanly!
        var resumed = new ReFsInPlaceShrinker().ResumeVhdx(new ReFsInPlaceResumeOptions(CheckpointPath: cpPause));
        Assert.True(resumed.Succeeded);
        Assert.Equal(targetVirtualSize, resumed.NewVirtualDiskSizeBytes);
        Assert.False(File.Exists(walPause));
        Assert.False(File.Exists(cpPause));
    }

    [Fact]
    public void Sr02_MissingPreGuidsOnVhdxUndoJournal_FailClosedByDefault_AllowExplicitManualOverride()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr02-missing-preguids.vhdx");
        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var fid = FileIdentityHelper.GetRequiredFromPath(vhdxPath);

        // Stage 1 WAL missing PreFileWriteGuid & PreDataWriteGuid (simulating incomplete legacy/compat WAL)
        var s1WalPath = vhdxPath + UndoJournal.DefaultFileExtension;
        using (var j = UndoJournal.Create(
            s1WalPath,
            (ulong)origBytes.Length,
            targetVhdxPath: vhdxPath,
            targetFileIdentity: fid,
            preFileWriteGuid: Guid.Empty,
            preDataWriteGuid: Guid.Empty,
            autoCapturePreGeneration: false))
        {
            j.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            j.Flush();
        }

        // Stage 2 mini-WAL missing PreFileWriteGuid / PreDataWriteGuid
        var s2WalPath = vhdxPath + UndoJournal.CompactUndoExtension;
        using (var mj = UndoJournal.Create(
            s2WalPath,
            (ulong)origBytes.Length,
            targetVhdxPath: vhdxPath,
            journalKind: UndoJournalKind.Stage2MiniBatUndo,
            batchNumber: 1,
            targetFileIdentity: fid,
            preFileWriteGuid: Guid.Empty,
            preDataWriteGuid: Guid.Empty,
            autoCapturePreGeneration: false))
        {
            mj.RecordPreImage(4096, origBytes.AsSpan(4096, 512));
            mj.SealAndFlush();
        }

        // Read-only verification & automatic rollback MUST fail closed for BOTH!
        var s1Info = UndoJournal.Inspect(s1WalPath);
        Assert.False(UndoJournal.TryVerifyTargetGenerationReadOnly(s1Info, vhdxPath, out var s1Reason));
        Assert.Contains("PreFileWriteGuid", s1Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<InvalidOperationException>(() => UndoJournal.Rollback(s1WalPath, vhdxPath, allowManualIdentityOverride: false));

        var s2Info = UndoJournal.Inspect(s2WalPath);
        Assert.False(UndoJournal.TryVerifyTargetGenerationReadOnly(s2Info, vhdxPath, out var s2Reason));
        Assert.Contains("PreFileWriteGuid", s2Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Throws<InvalidOperationException>(() => UndoJournal.Rollback(s2WalPath, vhdxPath, allowManualIdentityOverride: false));

        // Explicit manual override MUST still permit controlled operator replay!
        var replayed = UndoJournal.Rollback(s1WalPath, vhdxPath, allowManualIdentityOverride: true);
        Assert.Equal(1, replayed);
    }

    // =========================================================================
    // 7. SR-01 (P1): TryGetActiveTransaction distinguishes NotFound vs AccessDenied;
    //    SR-11 (P1): Exclusive handle space budget rejects failed volume probe
    //    (zero logical-root fallback) & enforces full JournaledVhdxDevice BAT budget!
    // =========================================================================

    [Fact]
    public void Sr01_TryGetActiveTransaction_ThrowsOnAccessDenied_AndOnlyTreatsExplicitNotFoundAsAbsent()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr01-probe.vhdx");
        File.WriteAllBytes(vhdxPath, new byte[4096]);
        var fid = FileIdentityHelper.GetRequiredFromPath(vhdxPath);
        var idxPath = FileIdentityHelper.GetActiveTransactionIndexPath(fid);

        // 1. Explicit ERROR_FILE_NOT_FOUND (2) -> absent (false)
        FileIdentityHelper.PathExistenceProbeOverrideForTest = p =>
            string.Equals(p, idxPath, StringComparison.OrdinalIgnoreCase)
                ? (FileIdentityHelper.PathExistenceProbeResult.NotFound, FileIdentityHelper.ErrorFileNotFound)
                : (FileIdentityHelper.PathExistenceProbeResult.ExistsDirectory, 0);
        Assert.False(FileIdentityHelper.TryGetActiveTransaction(fid, out var rec1, out var err1));
        Assert.Null(rec1);
        Assert.Null(err1);

        // 2. ERROR_ACCESS_DENIED (5) on index file -> MUST throw UnauthorizedAccessException (NEVER return false!)
        FileIdentityHelper.PathExistenceProbeOverrideForTest = p =>
            string.Equals(p, idxPath, StringComparison.OrdinalIgnoreCase)
                ? (FileIdentityHelper.PathExistenceProbeResult.AccessOrIoError, FileIdentityHelper.ErrorAccessDenied)
                : (FileIdentityHelper.PathExistenceProbeResult.ExistsDirectory, 0);
        Assert.Throws<UnauthorizedAccessException>(() => FileIdentityHelper.TryGetActiveTransaction(fid, out _, out _));

        // 3. Other Win32 I/O error (e.g., ERROR_IO_DEVICE = 1117) -> MUST throw IOException!
        FileIdentityHelper.PathExistenceProbeOverrideForTest = p =>
            string.Equals(p, idxPath, StringComparison.OrdinalIgnoreCase)
                ? (FileIdentityHelper.PathExistenceProbeResult.AccessOrIoError, 1117)
                : (FileIdentityHelper.PathExistenceProbeResult.ExistsDirectory, 0);
        Assert.Throws<IOException>(() => FileIdentityHelper.TryGetActiveTransaction(fid, out _, out _));

        // 4. HasUnresolvedArtifactsForActiveTransaction MUST NOT treat ERROR_ACCESS_DENIED on artifact as deleted!
        var fakeRec = new ActiveFileTransactionRecord(
            ActiveFileTransactionRecord.CurrentVersion,
            Guid.NewGuid(),
            fid.VolumeSerialNumber,
            fid.FileIdLow,
            fid.FileIdHigh,
            vhdxPath,
            vhdxPath,
            vhdxPath + ".shrink-resume.json",
            vhdxPath + ".shrink-undo",
            null,
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow);
        FileIdentityHelper.PathExistenceProbeOverrideForTest = p =>
            p.EndsWith(".shrink-undo", StringComparison.OrdinalIgnoreCase)
                ? (FileIdentityHelper.PathExistenceProbeResult.AccessOrIoError, FileIdentityHelper.ErrorAccessDenied)
                : (string.Equals(p, _tempDir, StringComparison.OrdinalIgnoreCase)
                    ? (FileIdentityHelper.PathExistenceProbeResult.ExistsDirectory, 0)
                    : (FileIdentityHelper.PathExistenceProbeResult.NotFound, FileIdentityHelper.ErrorFileNotFound));
        Assert.True(FileIdentityHelper.HasUnresolvedArtifactsForActiveTransaction(fakeRec, out _, out var inacc));
        Assert.Contains("Win32Error=5", inacc, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr11_ExclusiveHandleSpaceBudget_RejectsFailedVolumeProbeWithoutDriveRootFallback_AndEnforcesFullBatBudget()
    {
        const ulong targetVirtualSize = 1536UL * 1024 * 1024;
        var vhdxPath = Path.Combine(_tempDir, "sr11-exclusive-budget.vhdx");
        CreateSyntheticReFs314Vhdx(vhdxPath, totalContainers: 30);
        var origSha = Sha256Hex(File.ReadAllBytes(vhdxPath));

        // Part A: Real directory volume probe fails -> GetAvailableFreeSpaceForDirectoryStrict AND ShrinkVhdx MUST throw IOException
        // (NEVER fall back to Path.GetPathRoot logical drive root!)
        FileIdentityHelper.VolumeIdentityOverrideForTest = _ => (false, null, 0UL);
        Assert.Throws<IOException>(() => FileIdentityHelper.GetAvailableFreeSpaceForDirectoryStrict(_tempDir));

        var exProbe = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UsePersistentStage1Isolation: false)));
        Assert.IsType<IOException>(exProbe.InnerException);
        Assert.Equal(origSha, Sha256Hex(File.ReadAllBytes(vhdxPath)));

        // Part B: Volume probe succeeds, but free space is smaller than exclusive BAT/WAL budget -> blocked BEFORE first write!
        FileIdentityHelper.VolumeIdentityOverrideForTest = null;
        FileIdentityHelper.StrictFreeSpaceOverrideForTest = _ => 1024UL * 1024; // Only 1 MiB available
        var exSpace = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                CompactHostVhdxFile: false,
                UsePersistentStage1Isolation: false)));
        Assert.Contains("Insufficient free space", exSpace.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(origSha, Sha256Hex(File.ReadAllBytes(vhdxPath)));
    }

    // =========================================================================
    // Synthetic GPT + ReFS 3.14 test disk builder with Round-4 fault switches
    // =========================================================================

    private enum BadExtent24Kind
    {
        None,
        CrossContainer,
        UnknownContainerId
    }

    private enum StandbyObjectSubtreeFaultKind
    {
        None,
        MissingMsbSignature,
        DuplicateSubtreeLcn0,
        OverlapsActiveRoot11
    }

    private readonly record struct SyntheticLayoutInfo(
        ulong PartOffset,
        ulong PartLength,
        ulong Root11PhysicalLcn);

    private static SyntheticLayoutInfo CreateSyntheticReFs314Vhdx(
        string vhdxPath,
        ulong totalContainers,
        bool injectFileExtentOverlappingRoot11InRetainedCaBand = false,
        bool injectFileExtentOnPartiallyAllocatedBandWithZeroMaBit = false,
        BadExtent24Kind badExtent24Kind = BadExtent24Kind.None,
        StandbyObjectSubtreeFaultKind standbyObjectSubtreeFault = StandbyObjectSubtreeFaultKind.None,
        ulong? standbyChkpLcnOverride = null,
        bool extraHighDataBand = false)
    {
        const ulong virtualDiskBytes = 2UL * 1024 * 1024 * 1024;
        const uint sectorSize = 512;
        const uint clusterSize = 4096;
        const uint cpc = 16384;
        const ulong partStartLba = 32768UL;
        const ulong partOffset = partStartLba * sectorSize;
        var totalDiskSectors = virtualDiskBytes / sectorSize;
        var partSectors = (totalDiskSectors - 34) - partStartLba + 1;
        var partLength = partSectors * sectorSize;
        var totalClusters = totalContainers * cpc;
        var totalVolumeSectors = totalClusters * (clusterSize / sectorSize);

        new VirtualDiskService().CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, virtualDiskBytes, Dynamic: true));
        using var vhdx = VhdxRawDisk.OpenReadWrite(vhdxPath);
        WriteSyntheticGpt(vhdx, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), totalDiskSectors);

        const uint volSigU32 = 0x7A1B2C3Du;
        var volSigGuid = new Guid("11223344-5566-7788-99AA-BBCCDDEEFF00");
        var supbGuid = new Guid("AABBCCDD-EEFF-0011-2233-445566778899");
        const ulong vClock = 100UL;

        var partialDataBand = 5UL;
        var highDataBand2 = totalContainers - 4;
        var highDataBand = totalContainers - 3;
        var lastBand = totalContainers - 1;
        var chkp0Lcn = standbyChkpLcnOverride ?? (3UL * cpc + 0x20);
        var chkp1Lcn = 3UL * cpc + 0x40;

        var ctRows = new List<ReFsBuiltLeafRow>((int)totalContainers);
        for (ulong b = 0; b < totalContainers; b++)
        {
            var cid = b + 1;
            var f14 = b switch
            {
                0 or 3 => 0x0001u,
                1 => 0x4001u,
                2 => 0x4200u,
                _ when b == partialDataBand && injectFileExtentOnPartiallyAllocatedBandWithZeroMaBit => 0x0000u,
                _ when extraHighDataBand && b == highDataBand2 => 0x4000u,
                _ when b == highDataBand => 0x4000u,
                _ when b == lastBand => 0x0001u,
                _ => 0x2000u
            };
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), cid);
            BinaryPrimitives.WriteUInt32LittleEndian(key.AsSpan(12, 4), 1u);

            var val = new byte[160];
            key.CopyTo(val, 0);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x10, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x14, 4), f14);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x18, 8), cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 16, 8), b * cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(val.Length - 8, 8), cpc);
            ctRows.Add(new ReFsBuiltLeafRow(key, val));
        }

        var marker = new byte[4096];
        "R4-HIGH-BAND-DATA"u8.CopyTo(marker);
        vhdx.Write(partOffset + highDataBand * cpc * clusterSize, marker);

        var saBitmap = new byte[2048];
        var nextSaOff = 0;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocSaPage()
        {
            var off = nextSaOff;
            nextSaOff += 4;
            for (var k = 0; k < 4; k++) saBitmap[(off + k) >> 3] |= (byte)(1 << ((off + k) & 7));
            var plcn = 1UL * cpc + (ulong)off;
            return (plcn, plcn);
        }

        var ctDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(ctDesc.AsSpan(0, 4), (uint)ctDesc.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(ctDesc.AsSpan(0x20, 8), totalContainers);
        BinaryPrimitives.WriteUInt64LittleEndian(ctDesc.AsSpan(0x28, 8), totalContainers);

        var builtCt7 = ReFsBPlusTreeBuilder.Build(ctRows, ctDesc, ReFsTreeKind.ContainerTable, volSigU32, vClock, ReFsVolumeReader.ContainerTablePrimaryId, AllocSaPage);
        var builtCt8 = ReFsBPlusTreeBuilder.Build(ctRows, ctDesc, ReFsTreeKind.ContainerTable, volSigU32, vClock, ReFsVolumeReader.ContainerTableSecondaryId, AllocSaPage);
        foreach (var p in builtCt7.AllPages.Concat(builtCt8.AllPages)) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var saPageSlot = AllocSaPage();
        var saRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(1UL * cpc, cpc, saBitmap, rowField14: 0x0118) };
        var saDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextSaOff, 0);
        var builtSa = ReFsBPlusTreeBuilder.Build(saRows, saDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.SmallAllocatorTableId, () => saPageSlot);
        foreach (var p in builtSa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var caBitmap = new byte[2048];
        var nextCaOff = 0;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocCaPage()
        {
            var off = nextCaOff;
            nextCaOff += 4;
            for (var k = 0; k < 4; k++) caBitmap[(off + k) >> 3] |= (byte)(1 << ((off + k) & 7));
            var vlcn = (3UL << 15) | (uint)off; // CID 3 => Band 2 (retained CA pool)
            var plcn = 2UL * cpc + (ulong)off;
            return (vlcn, plcn);
        }

        var minimalDesc = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(minimalDesc.AsSpan(0, 4), (uint)minimalDesc.Length);

        // Build Root #11 FIRST so we know its exact physical LCN inside retained CA band 2!
        var r11Key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(r11Key.AsSpan(8, 8), totalClusters);
        var r11Val = new byte[24];
        r11Key.CopyTo(r11Val, 0);
        var builtR11 = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(r11Key, r11Val)], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x0F, AllocCaPage);
        foreach (var p in builtR11.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var r11PhysLcn = builtR11.RootPage.PhysicalLcn;
        var r11OffsetInBand2 = r11PhysLcn % cpc;

        var activeObjRows = new List<ReFsBuiltLeafRow>();
        if (injectFileExtentOverlappingRoot11InRetainedCaBand)
        {
            // SR-07 P0 exact counterexample: valid 0x40 24B file extent mapping to the EXACT cluster occupied by Root #11
            // inside retained CA band 2 (CID = 3, where CA & MA both mark the band/cluster allocated!)
            var extKey = new byte[16];
            extKey[0] = 0x40;
            var extVal = new byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(0, 8), 0UL);
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(8, 8), (3UL << 15) | r11OffsetInBand2);
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(16, 8), 4UL);
            activeObjRows.Add(new ReFsBuiltLeafRow(extKey, extVal));
        }
        else if (injectFileExtentOnPartiallyAllocatedBandWithZeroMaBit)
        {
            // Band 5 (CID = 6) has partial MA bitmap with bit 0x10 = 1, bit 0x80 = 0; extent covers +0x80!
            var extKey = new byte[16];
            extKey[0] = 0x40;
            var extVal = new byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(0, 8), 0UL);
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(8, 8), ((partialDataBand + 1) << 15) | 0x80UL);
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(16, 8), 4UL);
            activeObjRows.Add(new ReFsBuiltLeafRow(extKey, extVal));
        }
        else if (badExtent24Kind == BadExtent24Kind.CrossContainer)
        {
            var extKey = new byte[16];
            extKey[0] = 0x40;
            var extVal = new byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(8, 8), ((highDataBand + 1) << 15) | (cpc - 2UL));
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(16, 8), 8UL); // crosses container end!
            activeObjRows.Add(new ReFsBuiltLeafRow(extKey, extVal));
        }
        else if (badExtent24Kind == BadExtent24Kind.UnknownContainerId)
        {
            var extKey = new byte[16];
            extKey[0] = 0x40;
            var extVal = new byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(8, 8), (0xDEADUL << 15) | 0x10UL); // unknown CID!
            BinaryPrimitives.WriteUInt64LittleEndian(extVal.AsSpan(16, 8), 4UL);
            activeObjRows.Add(new ReFsBuiltLeafRow(extKey, extVal));
        }

        var builtActiveObj = ReFsBPlusTreeBuilder.Build(activeObjRows, minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x02, AllocCaPage);
        var builtSchema = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x01, AllocCaPage);
        var builtParentChild = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, 0x03, AllocCaPage);
        var builtCi = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock, ReFsVolumeReader.ContainerIndexTableId, AllocCaPage);
        foreach (var p in builtActiveObj.AllPages.Concat(builtSchema.AllPages).Concat(builtParentChild.AllPages).Concat(builtCi.AllPages))
        {
            vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
        }

        // Optional Standby-unique Root #0 Object Table pointing to faulty Standby-only Object sub-tree
        var standbyRoot0Ref = builtActiveObj.RootPage.PageRef;
        if (standbyObjectSubtreeFault != StandbyObjectSubtreeFaultKind.None)
        {
            var sbObjRows = new List<ReFsBuiltLeafRow>();
            if (standbyObjectSubtreeFault == StandbyObjectSubtreeFaultKind.MissingMsbSignature)
            {
                var (subVlcn, subPlcn) = AllocCaPage();
                var nonMsbPage = new byte[16384];
                "XXXX"u8.CopyTo(nonMsbPage.AsSpan(0, 4)); // Missing MSB+ signature!
                vhdx.Write(partOffset + subPlcn * clusterSize, nonMsbPage);
                var subRef = BuildStrictCrc64PageRefBytes(subVlcn, nonMsbPage);
                var k = new byte[16];
                k[0] = 0x10;
                sbObjRows.Add(new ReFsBuiltLeafRow(k, subRef));
            }
            else if (standbyObjectSubtreeFault == StandbyObjectSubtreeFaultKind.DuplicateSubtreeLcn0)
            {
                var builtSub = ReFsBPlusTreeBuilder.Build([], minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock - 1, 0x50, AllocCaPage);
                foreach (var p in builtSub.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
                var subRef = builtSub.RootPage.PageRef.RawBytes;
                var k1 = new byte[16]; k1[0] = 0x11;
                var k2 = new byte[16]; k2[0] = 0x12;
                sbObjRows.Add(new ReFsBuiltLeafRow(k1, subRef));
                sbObjRows.Add(new ReFsBuiltLeafRow(k2, subRef)); // Duplicate Lcn0 in same Standby CHKP!
            }
            else if (standbyObjectSubtreeFault == StandbyObjectSubtreeFaultKind.OverlapsActiveRoot11)
            {
                // Standby Object Table points to Root #11's valid MSB+ page (CRC passes, MSB+ passes,
                // so ONLY cross-CHKP Standby ObjectSubtree vs Active Root #11 ownership check catches it!)
                var k = new byte[16];
                k[0] = 0x13;
                sbObjRows.Add(new ReFsBuiltLeafRow(k, builtR11.RootPage.PageRef.RawBytes));
            }

            var builtSbObj = ReFsBPlusTreeBuilder.Build(sbObjRows, minimalDesc, ReFsTreeKind.Generic, volSigU32, vClock - 1, 0x02, AllocCaPage);
            foreach (var p in builtSbObj.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);
            standbyRoot0Ref = builtSbObj.RootPage.PageRef;
        }

        var band0Bm = new byte[2048];
        for (var bit = 0; bit < 0x20; bit++) band0Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var band3Bm = new byte[2048];
        if (!standbyChkpLcnOverride.HasValue)
        {
            for (var bit = 0x20; bit < 0x24; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        }
        else if (chkp0Lcn / cpc == 3)
        {
            var startBit = (int)(chkp0Lcn % cpc);
            for (var bit = startBit; bit < Math.Min((int)cpc, startBit + 4); bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        }
        for (var bit = 0x40; bit < 0x44; bit++) band3Bm[bit >> 3] |= (byte)(1 << (bit & 7));
        var lastBandBm = new byte[2048];
        for (var bit = (int)cpc - 4; bit < (int)cpc; bit++) lastBandBm[bit >> 3] |= (byte)(1 << (bit & 7));

        var medRows = new List<ReFsBuiltLeafRow>
        {
            MakeBitmapAllocatorRow(0UL, cpc, band0Bm, rowField14: 0x0218, pinned16: 0x20),
            MakeShortRunAllocatorRow(1UL * cpc, 2UL * cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0xFFFF),
            MakeBitmapAllocatorRow(3UL * cpc, cpc, band3Bm, rowField14: 0x0218, pinned16: 8)
        };

        if (injectFileExtentOnPartiallyAllocatedBandWithZeroMaBit)
        {
            var partialBm = new byte[2048];
            partialBm[0x10 >> 3] |= (byte)(1 << (0x10 & 7)); // Only cluster +0x10 allocated; +0x80 is FREE!
            medRows.Add(MakeShortRunAllocatorRow(4UL * cpc, 1UL * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0));
            medRows.Add(MakeBitmapAllocatorRow(partialDataBand * cpc, cpc, partialBm, rowField14: 0x0218, pinned16: 0));
            medRows.Add(MakeShortRunAllocatorRow((partialDataBand + 1) * cpc, (highDataBand - partialDataBand - 1) * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0));
            medRows.Add(MakeShortRunAllocatorRow(highDataBand * cpc, cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0));
        }
        else if (extraHighDataBand)
        {
            medRows.Add(MakeShortRunAllocatorRow(4UL * cpc, (highDataBand2 - 4) * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0));
            medRows.Add(MakeShortRunAllocatorRow(highDataBand2 * cpc, 2UL * cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0));
            vhdx.Write(partOffset + highDataBand2 * cpc * clusterSize, marker);
        }
        else
        {
            medRows.Add(MakeShortRunAllocatorRow(4UL * cpc, (highDataBand - 4) * cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0));
            medRows.Add(MakeShortRunAllocatorRow(highDataBand * cpc, cpc, freeSat: 0, m12: 2, m14: 0x0200, m16: 0));
        }

        medRows.Add(MakeShortRunAllocatorRow((highDataBand + 1) * cpc, cpc, freeSat: 0xFFFF, m12: 2, m14: 0x0200, m16: 0));
        medRows.Add(MakeBitmapAllocatorRow(lastBand * cpc, cpc, lastBandBm, rowField14: 0x0218, pinned16: 4));

        var medDesc = MakeAllocatorRootDescriptor(totalClusters, (totalContainers - 6) * cpc, 2UL * cpc + 0x20 + 8 + 4);
        var builtMed = ReFsBPlusTreeBuilder.Build(medRows, medDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.MediumAllocatorTableId, AllocCaPage);
        foreach (var p in builtMed.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var caPageSlot = AllocCaPage();
        var caRows = new List<ReFsBuiltLeafRow> { MakeBitmapAllocatorRow(2UL * cpc, cpc, caBitmap, rowField14: 0x0118) };
        var caDesc = MakeAllocatorRootDescriptor(cpc, cpc - (ulong)nextCaOff, 0);
        var builtCa = ReFsBPlusTreeBuilder.Build(caRows, caDesc, ReFsTreeKind.Allocator, volSigU32, vClock, ReFsVolumeReader.ContainerAllocatorTableId, () => caPageSlot);
        foreach (var p in builtCa.AllPages) vhdx.Write(partOffset + p.PhysicalLcn * clusterSize, p.RawPage);

        var activeRootRefs = new Dictionary<int, ReFsPageReference>
        {
            [0] = builtActiveObj.RootPage.PageRef,
            [1] = builtMed.RootPage.PageRef,
            [2] = builtCa.RootPage.PageRef,
            [3] = builtSchema.RootPage.PageRef,
            [4] = builtParentChild.RootPage.PageRef,
            [7] = builtCt7.RootPage.PageRef,
            [8] = builtCt8.RootPage.PageRef,
            [10] = builtCi.RootPage.PageRef,
            [11] = builtR11.RootPage.PageRef,
            [12] = builtSa.RootPage.PageRef
        };
        var standbyRootRefs = new Dictionary<int, ReFsPageReference>(activeRootRefs)
        {
            [0] = standbyRoot0Ref
        };

        vhdx.Write(partOffset + chkp0Lcn * clusterSize, BuildValidReFsCheckpointBytes(chkp0Lcn, volSigGuid, vClock, standbyRootRefs));
        vhdx.Write(partOffset + chkp1Lcn * clusterSize, BuildValidReFsCheckpointBytes(chkp1Lcn, volSigGuid, vClock + 1, activeRootRefs));

        vhdx.Write(partOffset + ReFsVolumeReader.PrimarySuperblockLcn * clusterSize, BuildValidReFsSuperblockBytes(ReFsVolumeReader.PrimarySuperblockLcn, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        if (chkp0Lcn != totalClusters - 2)
        {
            vhdx.Write(partOffset + (totalClusters - 2) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 2, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));
        }
        vhdx.Write(partOffset + (totalClusters - 3) * clusterSize, BuildValidReFsSuperblockBytes(totalClusters - 3, volSigGuid, supbGuid, chkp0Lcn, chkp1Lcn, volSigU32));

        var vbrBytes = BuildValidReFsVbrBytes(totalVolumeSectors);
        vhdx.Write(partOffset, vbrBytes);
        vhdx.Write(partOffset + (totalVolumeSectors - 1) * sectorSize, vbrBytes);
        vhdx.Flush();

        return new SyntheticLayoutInfo(partOffset, partLength, r11PhysLcn);
    }

    private static byte[] BuildStrictCrc64PageRefBytes(ulong vlcn0, ReadOnlySpan<byte> rawPage16K)
    {
        var crc = ReFsChecksums.ComputeCrc64Nvme(rawPage16K, zeroInit: false);
        var pr = new byte[0x30];
        BinaryPrimitives.WriteUInt64LittleEndian(pr.AsSpan(0x00, 8), vlcn0);
        BinaryPrimitives.WriteUInt64LittleEndian(pr.AsSpan(0x08, 8), vlcn0 + 1);
        BinaryPrimitives.WriteUInt64LittleEndian(pr.AsSpan(0x10, 8), vlcn0 + 2);
        BinaryPrimitives.WriteUInt64LittleEndian(pr.AsSpan(0x18, 8), vlcn0 + 3);
        pr[0x22] = 2; // CRC-64
        pr[0x23] = 8; // offset 8
        BinaryPrimitives.WriteUInt16LittleEndian(pr.AsSpan(0x24, 2), 8);
        BinaryPrimitives.WriteUInt16LittleEndian(pr.AsSpan(0x26, 2), 8);
        BinaryPrimitives.WriteUInt64LittleEndian(pr.AsSpan(0x28, 8), crc);
        return pr;
    }

    private static long FindPreviousCompleteFrameOffset(string journalPath)
    {
        using var fs = new FileStream(journalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        fs.Seek(188, SeekOrigin.Begin);
        var lenBuf = new byte[8];
        fs.ReadExactly(lenBuf);
        var pLen = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf.AsSpan(0, 4));
        var opLen = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf.AsSpan(4, 4));
        var pos = 196L + pLen + opLen + 4L;
        var prevStart = pos;
        var lastStart = pos;
        Span<byte> prefix = stackalloc byte[16];
        while (pos < fs.Length)
        {
            fs.Seek(pos, SeekOrigin.Begin);
            if (fs.Length - pos < 16) break;
            fs.ReadExactly(prefix);
            var frameLen = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(8, 4));
            if (frameLen == 0) break;
            prevStart = lastStart;
            lastStart = pos;
            pos += 16L + frameLen;
        }
        return lastStart > prevStart ? lastStart : prevStart;
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

    private static ReFsBuiltLeafRow MakeBitmapAllocatorRow(ulong startCluster, ulong lenClusters, byte[] bitmap, ushort rowField14, ushort pinned16 = 0)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), startCluster);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), lenClusters);
        var ones = 0;
        for (var i = 0; i < bitmap.Length; i++) ones += System.Numerics.BitOperations.PopCount(bitmap[i]);
        var val = new byte[24 + 2048];
        key.CopyTo(val, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)(lenClusters - (ulong)ones));
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), rowField14);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), pinned16);
        bitmap.CopyTo(val, 24);
        return new ReFsBuiltLeafRow(key, val);
    }

    private static ReFsBuiltLeafRow MakeShortRunAllocatorRow(ulong startCluster, ulong lenClusters, ushort freeSat, ushort m12, ushort m14, ushort m16)
    {
        var key = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), startCluster);
        BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), lenClusters);
        var val = new byte[24];
        key.CopyTo(val, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), freeSat);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), m12);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), m14);
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), m16);
        return new ReFsBuiltLeafRow(key, val);
    }

    private static byte[] MakeAllocatorRootDescriptor(ulong totalClusters, ulong freeClusters, ulong sysReserved)
    {
        var desc = new byte[0x88];
        BinaryPrimitives.WriteUInt32LittleEndian(desc.AsSpan(0, 4), (uint)desc.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x30, 8), totalClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x38, 8), freeClusters);
        BinaryPrimitives.WriteUInt64LittleEndian(desc.AsSpan(0x48, 8), sysReserved);
        return desc;
    }

    private static byte[] BuildValidReFsCheckpointBytes(ulong physLcn, Guid volSig, ulong vClock, Dictionary<int, ReFsPageReference> rootRefs)
    {
        var page = new byte[4096];
        "CHKP"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(8, 8), vClock);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physLcn);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0x54, 2), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0x56, 2), 14);

        const uint listCount = 13;
        const uint listOff = 0xA8;
        const uint firstRootOff = 0xE0;
        const uint rootEntrySize = 0x30;
        const uint selfOff = firstRootOff + listCount * rootEntrySize;
        const uint selfLen = 0x30;

        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x58, 4), selfOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x5C, 4), selfLen);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x60, 8), vClock);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), vClock);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x90, 4), listCount);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x94, 4), listOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x98, 4), listCount * 4);

        for (var i = 0; i < (int)listCount; i++)
        {
            var entryOff = firstRootOff + (uint)i * rootEntrySize;
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)listOff + i * 4, 4), entryOff);
            if (rootRefs.TryGetValue(i, out var pr) && pr.RawBytes.Length >= 0x30)
            {
                pr.RawBytes.AsSpan(0, 0x30).CopyTo(page.AsSpan((int)entryOff, 0x30));
            }
        }

        page.AsSpan((int)selfOff, (int)selfLen).Clear();
        var crc = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff, 8), physLcn);
        page[(int)selfOff + 0x22] = 1;
        page[(int)selfOff + 0x23] = 0x28;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x26, 2), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)selfOff + 0x28, 4), crc);
        return page;
    }

    private static byte[] BuildValidReFsSuperblockBytes(ulong physLcn, Guid volSig, Guid supbGuid, ulong chkp0Lcn, ulong chkp1Lcn, uint volSigU32)
    {
        var page = new byte[4096];
        "SUPB"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x0C, 4), volSigU32);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), physLcn);
        supbGuid.TryWriteBytes(page.AsSpan(0x50, 16));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x70, 4), 0x80u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x74, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x78, 4), 0xA0u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x7C, 4), 0x30u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x80, 8), chkp0Lcn);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x88, 8), chkp1Lcn);

        page.AsSpan(0xA0, 0x30).Clear();
        var crc = ReFsChecksums.ComputeCrc32C(page, zeroInit: false);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0xA0, 8), physLcn);
        page[0xA0 + 0x22] = 1;
        page[0xA0 + 0x23] = 8;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan(0xA0 + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0xA0 + 0x28, 4), crc);
        return page;
    }

    private static byte[] BuildValidReFsVbrBytes(ulong totalVolumeSectors)
    {
        var vbr = new byte[512];
        "ReFS"u8.CopyTo(vbr.AsSpan(3, 4));
        "FSRS"u8.CopyTo(vbr.AsSpan(0x10, 4));
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(0x14, 2), 512);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x18, 8), totalVolumeSectors);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(0x20, 4), 512);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(0x24, 4), 8);
        vbr[0x28] = 3;
        vbr[0x29] = 14;
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x38, 8), 0x1122334455667788UL);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x40, 8), 64UL * 1024 * 1024);
        vbr[510] = 0x55;
        vbr[511] = 0xAA;
        var ck = ReFsChecksums.ComputeVbrChecksum(vbr, 512);
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(0x16, 2), ck);
        return vbr;
    }

    private static void WriteSyntheticGpt(VhdxRawDisk vhdx, Guid diskGuid, Guid partGuid, Guid msrGuid, ulong totalSectors)
    {
        const int sectorSize = 512;
        var mbr = new byte[sectorSize];
        mbr[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(446 + 8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(mbr.AsSpan(446 + 12, 4), (uint)Math.Min(0xFFFF_FFFFUL, totalSectors - 1));
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        vhdx.Write(0, mbr);

        var array = new byte[128 * 128];
        new Guid("E3C9E316-0B5C-4DB8-817D-F92DF00215AE").TryWriteBytes(array.AsSpan(0, 16));
        msrGuid.TryWriteBytes(array.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(32, 8), 34UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(40, 8), 32767UL);

        GptDiskLayout.BasicDataPartitionTypeGuid.TryWriteBytes(array.AsSpan(128, 16));
        partGuid.TryWriteBytes(array.AsSpan(128 + 16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(128 + 32, 8), 32768UL);
        BinaryPrimitives.WriteUInt64LittleEndian(array.AsSpan(128 + 40, 8), totalSectors - 34);

        var arrayCrc = GptDiskParser.ComputeIeeeCrc32(array);
        vhdx.Write(2UL * sectorSize, array);
        vhdx.Write((totalSectors - 33) * sectorSize, array);

        byte[] BuildHdr(ulong myLba, ulong altLba, ulong arrayLba)
        {
            var h = new byte[sectorSize];
            "EFI PART"u8.CopyTo(h.AsSpan(0, 8));
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(8, 4), 0x00010000u);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(12, 4), 92u);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(24, 8), myLba);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(32, 8), altLba);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(40, 8), 34UL);
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(48, 8), totalSectors - 34);
            diskGuid.TryWriteBytes(h.AsSpan(56, 16));
            BinaryPrimitives.WriteUInt64LittleEndian(h.AsSpan(72, 8), arrayLba);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(80, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(84, 4), 128u);
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(88, 4), arrayCrc);
            var hCrc = GptDiskParser.ComputeIeeeCrc32(h.AsSpan(0, 92));
            BinaryPrimitives.WriteUInt32LittleEndian(h.AsSpan(16, 4), hCrc);
            return h;
        }

        vhdx.Write(1UL * sectorSize, BuildHdr(1UL, totalSectors - 1, 2UL));
        vhdx.Write((totalSectors - 1) * sectorSize, BuildHdr(totalSectors - 1, 1UL, totalSectors - 33));
    }
}
