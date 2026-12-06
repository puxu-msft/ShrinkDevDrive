using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;
using Xunit;

namespace ShrinkDevDrive.Tests;

/// <summary>
/// Targeted Wave 1 core storage &amp; transactional crash-consistency regression suite
/// covering SR-01 through SR-13, SR-22, and the assembly-wide Layer trait guard.
/// </summary>
public sealed class Wave1StorageHardeningTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string? _prevActiveTxDir;

    public Wave1StorageHardeningTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-W1-{Guid.NewGuid():N}");
        var activeTxDir = Path.Combine(_tempDir, "active-tx-index");
        Directory.CreateDirectory(_tempDir);
        Directory.CreateDirectory(activeTxDir);
        _prevActiveTxDir = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = activeTxDir;
    }

    public void Dispose()
    {
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = _prevActiveTxDir;
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    // -------------------------------------------------------------------------
    // Assembly-wide Test Layer Trait Reflection Guard
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void AllTestsInAssembly_MustHaveValidLayerTrait()
    {
        var validLayers = new HashSet<string>(StringComparer.Ordinal)
        {
            TestLayers.Unit,
            TestLayers.Integration,
            TestLayers.ElevatedE2E,
            TestLayers.ElevatedDevDrive
        };

        var missing = new List<string>();
        var assembly = typeof(Wave1StorageHardeningTests).Assembly;

        foreach (var type in assembly.GetTypes())
        {
            var classLayers = ExtractLayerTraits(type.CustomAttributes);
            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static))
            {
                var isTestMethod = method.CustomAttributes.Any(a =>
                    typeof(FactAttribute).IsAssignableFrom(a.AttributeType));
                if (!isTestMethod) continue;

                var methodLayers = ExtractLayerTraits(method.CustomAttributes);
                var allLayers = classLayers.Concat(methodLayers).ToList();
                if (allLayers.Count == 0 || !allLayers.All(validLayers.Contains))
                {
                    missing.Add($"{type.Name}.{method.Name}");
                }
            }
        }

        Assert.True(
            missing.Count == 0,
            $"The following test method(s) are missing a valid [Trait(\"{TestLayers.TraitName}\", ...)] attribute:\n  - {string.Join("\n  - ", missing)}");
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void AllElevatedVhdxTestClasses_MustUseSequentialCollection()
    {
        var unserialized = new List<string>();
        var assembly = typeof(Wave1StorageHardeningTests).Assembly;

        foreach (var type in assembly.GetTypes())
        {
            var classLayers = ExtractLayerTraits(type.CustomAttributes).ToList();
            var hasElevatedMethod = type.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static)
                .Any(m => m.CustomAttributes.Any(a => typeof(ElevatedFactAttribute).IsAssignableFrom(a.AttributeType))
                    || ExtractLayerTraits(m.CustomAttributes).Any(l => l is TestLayers.ElevatedE2E or TestLayers.ElevatedDevDrive));

            if (!hasElevatedMethod && !classLayers.Any(l => l is TestLayers.ElevatedE2E or TestLayers.ElevatedDevDrive))
            {
                continue;
            }

            var hasSequentialCollection = type.CustomAttributes.Any(a =>
                a.AttributeType == typeof(CollectionAttribute)
                && a.ConstructorArguments.Count == 1
                && string.Equals(a.ConstructorArguments[0].Value as string, ElevatedVhdxSequentialCollection.Name, StringComparison.Ordinal));

            if (!hasSequentialCollection)
            {
                unserialized.Add(type.Name);
            }
        }

        Assert.True(
            unserialized.Count == 0,
            $"Elevated VHDX test class(es) missing [Collection(ElevatedVhdxSequentialCollection.Name)]: {string.Join(", ", unserialized)}");
    }

    private static IEnumerable<string> ExtractLayerTraits(IEnumerable<CustomAttributeData> attrs)
    {
        foreach (var attr in attrs)
        {
            if (attr.AttributeType != typeof(TraitAttribute)) continue;
            if (attr.ConstructorArguments.Count == 2
                && string.Equals(attr.ConstructorArguments[0].Value as string, TestLayers.TraitName, StringComparison.Ordinal)
                && attr.ConstructorArguments[1].Value is string val)
            {
                yield return val;
            }
        }
    }

    // -------------------------------------------------------------------------
    // SR-01: Duplicate Shrink Refuses Without Truncating WAL + Shared Staging Disambiguation
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr01_DuplicateShrinkRefusesWithoutTruncatingWal_AndDisambiguatesSharedStaging()
    {
        var dirA = Path.Combine(_tempDir, "dirA");
        var dirB = Path.Combine(_tempDir, "dirB");
        var sharedStaging = Path.Combine(_tempDir, "shared-staging");
        Directory.CreateDirectory(dirA);
        Directory.CreateDirectory(dirB);
        Directory.CreateDirectory(sharedStaging);

        var vhdxA = Path.Combine(dirA, "dev.vhdx");
        var vhdxB = Path.Combine(dirB, "dev.vhdx");
        var svc = new VirtualDiskService();
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxA, 128UL * 1024 * 1024, Dynamic: true));
        svc.CreateVhdx(new VirtualDiskCreateOptions(vhdxB, 128UL * 1024 * 1024, Dynamic: true));

        // 1. Same bare filename in different directories MUST get distinct sidecar paths in shared staging
        var undoA = FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxA, UndoJournal.DefaultFileExtension, sharedStaging);
        var undoB = FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxB, UndoJournal.DefaultFileExtension, sharedStaging);
        var cpA = FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxA, ShrinkResumeCheckpoint.DefaultFileExtension, sharedStaging);
        var cpB = FileIdentityHelper.GetDisambiguatedSidecarPath(vhdxB, ShrinkResumeCheckpoint.DefaultFileExtension, sharedStaging);

        Assert.NotEqual(undoA, undoB, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(cpA, cpB, StringComparer.OrdinalIgnoreCase);

        // 2. CreateNew default refuses to overwrite/truncate an existing WAL!
        var preBytes = File.ReadAllBytes(vhdxA);
        var idA = FileIdentityHelper.TryGetFromPath(vhdxA);
        using (var j = UndoJournal.Create(undoA, (ulong)preBytes.Length, targetVhdxPath: vhdxA, targetFileIdentity: idA))
        {
            j.RecordPreImage(0, preBytes.AsSpan(0, 4096));
            j.Flush();
        }
        var walHashBefore = Sha256Hex(File.ReadAllBytes(undoA));
        var vhdxHashBefore = Sha256Hex(preBytes);

        Assert.Throws<InvalidOperationException>(() => UndoJournal.Create(undoA, (ulong)preBytes.Length, targetVhdxPath: vhdxA));
        Assert.Equal(walHashBefore, Sha256Hex(File.ReadAllBytes(undoA)));

        // 3. ReFsInPlaceShrinker.ShrinkVhdx hard-aborts when an unfinished WAL exists without modifying VHDX or WAL!
        var ex = Assert.Throws<InvalidOperationException>(() =>
            new ReFsInPlaceShrinker().ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxA,
                TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
                UndoJournalPath: undoA,
                CheckpointPath: cpA)));

        Assert.Contains("unfinished", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(walHashBefore, Sha256Hex(File.ReadAllBytes(undoA)));
        Assert.Equal(vhdxHashBefore, Sha256Hex(File.ReadAllBytes(vhdxA)));
    }

    // -------------------------------------------------------------------------
    // SR-02 & SR-22: Replaced-Disk Rejection, Stage 2 Generation Guard,
    //                Corrupt/Truncated/OutOfBounds WAL Preserved & Never Auto-Deleted
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr02_Sr22_RejectsReplacedFileAndExternalGeneration_PreservesCorruptAndOrphanMiniWal()
    {
        var vhdxPath = Path.Combine(_tempDir, "target.vhdx");
        var otherPath = Path.Combine(_tempDir, "replacement.vhdx");
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;

        var vds = new VirtualDiskService();
        vds.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 128UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(vhdxPath);
        var idOriginal = FileIdentityHelper.TryGetFromPath(vhdxPath);
        Assert.True(idOriginal.IsValid);

        using (var j = UndoJournal.Create(
            undoPath,
            (ulong)origBytes.Length,
            targetVhdxPath: vhdxPath,
            transactionId: Guid.NewGuid(),
            journalKind: UndoJournalKind.Stage1Undo,
            targetFileIdentity: idOriginal))
        {
            j.RecordPreImage(0, origBytes.AsSpan(0, 4096));
            j.Flush();
        }

        // Replace target.vhdx with a brand-new file (different FileId128!) at the exact same path
        vds.CreateVhdx(new VirtualDiskCreateOptions(otherPath, 128UL * 1024 * 1024, Dynamic: true));
        File.Delete(vhdxPath);
        File.Move(otherPath, vhdxPath);
        var replacedBytesBefore = File.ReadAllBytes(vhdxPath);
        var replacedHashBefore = Sha256Hex(replacedBytesBefore);

        var recovery = new RecoveryService(new StubRecoveryVhdxService());
        var scanReplaced = recovery.Scan(_tempDir);
        var discoveredReplaced = Assert.Single(scanReplaced.UndoJournalsOrEmpty);
        Assert.True(discoveredReplaced.NeedsManualReview);
        Assert.False(discoveredReplaced.NeedsRollback);

        // Must refuse both automatic cleanup and automatic rollback onto the replaced disk!
        Assert.Throws<InvalidOperationException>(() => recovery.CleanupUndoJournal(undoPath));
        Assert.True(File.Exists(undoPath));

        var rbEx = Assert.Throws<InvalidOperationException>(() => recovery.RollbackUndoJournal(undoPath));
        Assert.Contains("identity", rbEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(replacedHashBefore, Sha256Hex(File.ReadAllBytes(vhdxPath)));
        Assert.True(File.Exists(undoPath));

        // --- Stage 2 mini-WAL generation guard: refuse replay if disk was externally modified ---
        var miniWalPath = vhdxPath + UndoJournal.CompactUndoExtension;
        var currentId = FileIdentityHelper.TryGetFromPath(vhdxPath);
        ulong seqBefore;
        Guid fwBefore, dwBefore;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            seqBefore = ro.ActiveHeader.SequenceNumber;
            fwBefore = ro.ActiveHeader.FileWriteGuid;
            dwBefore = ro.ActiveHeader.DataWriteGuid;
        }
        using (var mj = UndoJournal.Create(
            miniWalPath,
            (ulong)replacedBytesBefore.Length,
            targetVhdxPath: vhdxPath,
            transactionId: Guid.NewGuid(),
            journalKind: UndoJournalKind.Stage2MiniBatUndo,
            batchNumber: 1,
            targetFileIdentity: currentId,
            preSequenceNumber: seqBefore,
            preFileWriteGuid: fwBefore,
            preDataWriteGuid: dwBefore))
        {
            mj.RecordPreImage(0x10000, replacedBytesBefore.AsSpan(0x10000, 4096));
            mj.Flush();
        }

        // Externally rotate VHDX headers (simulating mount/external edit with unrelated DataWriteGuid!)
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.EnsurePreWriteGuidBarrier(dataContentChanging: true);
        }
        var postExternalEditHash = Sha256Hex(File.ReadAllBytes(vhdxPath));

        // Mini-WAL rollback MUST refuse BEFORE touching the VHDX!
        var genEx = Assert.Throws<InvalidOperationException>(() =>
            UndoJournal.Rollback(miniWalPath, vhdxPath));
        Assert.Contains("Stage 2 mini-WAL", genEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("DataWriteGuid", genEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(postExternalEditHash, Sha256Hex(File.ReadAllBytes(vhdxPath)));

        // RecoveryService must flag orphaned .shrink-compact-undo as NeedsManualReview and refuse auto-cleanup
        var scanMini = recovery.Scan(miniWalPath);
        var discMini = Assert.Single(scanMini.UndoJournalsOrEmpty);
        Assert.True(discMini.NeedsManualReview);
        Assert.Equal(UndoJournalKind.Stage2MiniBatUndo, discMini.JournalKind);
        Assert.Throws<InvalidOperationException>(() => recovery.CleanupUndoJournal(miniWalPath));
        Assert.True(File.Exists(miniWalPath));

        // --- Corrupted / Truncated / Out-of-bounds WAL inspection & non-deletion ---
        var corruptPath = Path.Combine(_tempDir, "corrupt.vhdx" + UndoJournal.DefaultFileExtension);
        using (var cj = UndoJournal.Create(corruptPath, 65536, targetVhdxPath: vhdxPath, targetFileIdentity: currentId))
        {
            cj.RecordPreImage(0, new byte[512]);
            cj.RecordPreImage(512, new byte[512]);
            cj.Flush();
        }
        // Flip a byte inside the second frame payload to corrupt its CRC
        var corruptBytes = File.ReadAllBytes(corruptPath);
        corruptBytes[^10] ^= 0xFF;
        File.WriteAllBytes(corruptPath, corruptBytes);

        var corruptInfo = UndoJournal.Inspect(corruptPath);
        Assert.True(corruptInfo.IsHeaderValid);
        Assert.False(corruptInfo.IsComplete);
        Assert.Equal(UndoJournalIntegrityStatus.CorruptedFrame, corruptInfo.IntegrityStatus);
        Assert.Equal(1, corruptInfo.ValidEntryCount);
        Assert.True(corruptInfo.LastValidOffset > 0 && corruptInfo.LastValidOffset < corruptBytes.Length);
        Assert.Equal(corruptInfo.LastValidOffset, corruptInfo.FirstErrorOffset);
        Assert.Throws<InvalidOperationException>(() => recovery.CleanupUndoJournal(corruptPath));
        Assert.True(File.Exists(corruptPath));

        // Out-of-bounds frame: hostOffset + length > originalFileLength (with valid CRC!)
        var oobPath = Path.Combine(_tempDir, "oob.vhdx" + UndoJournal.DefaultFileExtension);
        using (var oj = UndoJournal.Create(oobPath, 4096, targetVhdxPath: vhdxPath, targetFileIdentity: currentId))
        {
            oj.RecordPreImage(8192, new byte[512]); // Beyond OriginalLength=4096!
            oj.Flush();
        }
        var oobInfo = UndoJournal.Inspect(oobPath);
        Assert.False(oobInfo.IsComplete);
        Assert.Equal(UndoJournalIntegrityStatus.InvalidFrameBounds, oobInfo.IntegrityStatus);
        Assert.Throws<InvalidDataException>(() => UndoJournal.Rollback(oobPath, vhdxPath));
        Assert.Throws<InvalidOperationException>(() => recovery.CleanupUndoJournal(oobPath));
    }

    // -------------------------------------------------------------------------
    // SR-03: Zero Dead-Window State Transitions (Stage 2 Checkpoint Before Mini-WAL Delete
    //        & Stage2TruncatingTail Crash Before/After SetLength Idempotency)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr03_Stage2Compaction_PersistsCheckpointBeforeMiniWalDelete_AndTailTruncationIsIdempotent()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr03-stage2.vhdx");
        var miniWalPath = vhdxPath + UndoJournal.CompactUndoExtension;
        var vds = new VirtualDiskService();
        vds.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512UL * 1024 * 1024, Dynamic: true));

        // Allocate 6 blocks (blocks 0..5), then unmap blocks 0..1 to leave a 2-block hole below blocks 2..5
        byte[] expectedBlock2 = new byte[4096];
        byte[] expectedBlock5 = new byte[4096];
        for (var i = 0; i < 4096; i++)
        {
            expectedBlock2[i] = (byte)((i * 7 + 3) & 0xFF);
            expectedBlock5[i] = (byte)((i * 13 + 9) & 0xFF);
        }

        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var blockBytes = rw.BlockSizeBytes;
            var scratch = new byte[4096];
            for (ulong blk = 0; blk < 6; blk++)
            {
                Array.Fill(scratch, (byte)(blk + 1));
                rw.Write(blk * blockBytes, scratch);
            }
            rw.Write(2 * blockBytes, expectedBlock2);
            rw.Write(5 * blockBytes, expectedBlock5);
            rw.Flush();
            rw.CommitLogicalShrinkWithoutCompaction(rw.VirtualDiskSizeBytes, lowPayloadBlocksToUnmap: [0UL, 1UL]);
        }

        // 1. Crash right at "Stage2BeforeMiniJournalDelete" (AFTER batch checkpoint callback fired, BEFORE mini-WAL delete!)
        VhdxHostCompactionBatchCommitted? savedCommit = null;
        Assert.Throws<SimulatedCrashException>(() =>
        {
            using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
            rw.CompactHostFileCrashSafe(
                miniBatJournalPath: miniWalPath,
                batchSizeBlocks: 1,
                onBatchCommitted: c => savedCommit = c,
                faultInjectionHook: hook =>
                {
                    if (hook == "Stage2BeforeMiniJournalDelete")
                    {
                        throw new SimulatedCrashException(hook);
                    }
                });
        });

        Assert.NotNull(savedCommit);
        Assert.True(File.Exists(miniWalPath), "Mini-WAL should still exist because crash happened before delete.");

        // Resuming from the committed batch (skipping mini-WAL rollback because checkpoint already advanced!)
        // deletes the stale mini-WAL and finishes moving the remaining block, pausing at Stage2BeforeTruncate!
        ulong expectedTruncLen = 0;
        Assert.Throws<SimulatedCrashException>(() =>
        {
            using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
            // Delete the superseded mini-WAL as ExecuteShrinkOrResumeCore does when PendingCleanupJournalPath matches
            if (File.Exists(miniWalPath)) File.Delete(miniWalPath);
            rw.CompactHostFileCrashSafe(
                miniBatJournalPath: miniWalPath,
                batchSizeBlocks: 2,
                priorCompletedBlocks: savedCommit!.CumulativeBlocksMoved,
                overallTotalBlocks: savedCommit.TotalBlocksToMove,
                onBeforeTailTruncate: len => expectedTruncLen = len,
                faultInjectionHook: hook =>
                {
                    if (hook == "Stage2BeforeTruncate")
                    {
                        throw new SimulatedCrashException(hook);
                    }
                });
        });

        Assert.True(expectedTruncLen > 0);
        Assert.True((ulong)new FileInfo(vhdxPath).Length > expectedTruncLen);

        // 2. Crash AFTER SetLength ("Stage2AfterTruncate") and verify idempotent completion on second resume!
        Assert.Throws<SimulatedCrashException>(() =>
        {
            using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
            rw.CompactHostFileCrashSafe(
                miniBatJournalPath: miniWalPath,
                faultInjectionHook: hook =>
                {
                    if (hook == "Stage2AfterTruncate")
                    {
                        throw new SimulatedCrashException(hook);
                    }
                });
        });

        Assert.Equal(expectedTruncLen, (ulong)new FileInfo(vhdxPath).Length);

        // Third resume (after tail already truncated) is a clean idempotent no-op and data is byte-identical!
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var res = rw.CompactHostFileCrashSafe(miniBatJournalPath: miniWalPath);
            Assert.Equal(0UL, res.TotalBlocksMovedThisRun);
            Assert.False(res.TruncatedHostTail);

            var actual2 = new byte[4096];
            var actual5 = new byte[4096];
            rw.Read(2 * rw.BlockSizeBytes, actual2);
            rw.Read(5 * rw.BlockSizeBytes, actual5);
            Assert.Equal(expectedBlock2, actual2);
            Assert.Equal(expectedBlock5, actual5);
        }
    }

    // -------------------------------------------------------------------------
    // SR-08: Pre-Write GUID Rotation, Compliant [MS-VHDX] Redo Log Write/Parse/Replay,
    //        and Stage 1 Persistent Isolation Restore on Rollback
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr08_VhdxRawDisk_RotatesWriteGuids_WritesAndReplaysCompliantRedoLog_AndRestoresIsolatedRollback()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr08-log.vhdx");
        var vds = new VirtualDiskService();
        vds.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256UL * 1024 * 1024, Dynamic: true));

        Guid fw0, dw0, fw1, dw1, fw2, dw2;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            fw0 = rw.ActiveHeader.FileWriteGuid;
            dw0 = rw.ActiveHeader.DataWriteGuid;

            // Stage 1 pre-write barrier rotates BOTH FileWriteGuid and DataWriteGuid
            rw.EnsurePreWriteGuidBarrier(dataContentChanging: true);
            fw1 = rw.ActiveHeader.FileWriteGuid;
            dw1 = rw.ActiveHeader.DataWriteGuid;
            Assert.NotEqual(fw0, fw1);
            Assert.NotEqual(dw0, dw1);
        }

        // Stage 2 pre-write barrier rotates FileWriteGuid while PRESERVING DataWriteGuid!
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.EnsurePreWriteGuidBarrier(dataContentChanging: false);
            fw2 = rw.ActiveHeader.FileWriteGuid;
            dw2 = rw.ActiveHeader.DataWriteGuid;
            Assert.NotEqual(fw1, fw2);
            Assert.Equal(dw1, dw2);
        }

        // Simulate abrupt power loss right AFTER activating [MS-VHDX] LogGuid in dual Headers
        // and BEFORE writing the modified BAT sector to the BAT region!
        var marker = new byte[4096];
        for (var i = 0; i < marker.Length; i++) marker[i] = (byte)(0xA5 ^ (i & 0xFF));

        Assert.Throws<SimulatedCrashException>(() =>
        {
            using var rw = VhdxRawDisk.OpenReadWrite(vhdxPath);
            rw.Write(0, marker); // Allocates block 0 -> dirties BAT sector 0
            rw.FlushBatAndHeaders(
                onBeforeRawFileOverwrite: null,
                onWalBarrier: null,
                rotateDataWriteGuid: true,
                faultInjectionHook: hook =>
                {
                    if (hook == "AfterVhdxLogHeaderActivated")
                    {
                        throw new SimulatedCrashException(hook);
                    }
                });
        });

        // Read-only probe exposes HasPendingLog & parses the pending [MS-VHDX] Redo Log entry;
        // OpenReadWrite MUST refuse editing a VHDX with an active un-replayed log!
        using (var roDirty = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.True(roDirty.HasPendingLog);
            var pending = roDirty.ParsePendingLogEntries();
            Assert.NotEmpty(pending);
            Assert.True(pending[0].Sectors.Count >= 1);
        }
        var dirtyEx = Assert.Throws<InvalidOperationException>(() => VhdxRawDisk.OpenReadWrite(vhdxPath));
        Assert.Contains("log", dirtyEx.Message, StringComparison.OrdinalIgnoreCase);

        // ReplayPendingVhdxLog parses the [MS-VHDX] "loge"/"desc"/"data" entry, replays the BAT sector, and clears LogGuid!
        var replayedSectors = VhdxRawDisk.ReplayPendingVhdxLog(vhdxPath);
        Assert.True(replayedSectors >= 1);

        // Now OpenReadOnly succeeds cleanly AND block 0 contains our exact marker!
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.Equal(Guid.Empty, ro.ActiveHeader.LogGuid);
            var readBack = new byte[4096];
            ro.Read(0, readBack);
            Assert.Equal(marker, readBack);
        }

        // Stage 1 persistent isolation: rollback restores isolated file back to logical original path!
        var origPath = Path.Combine(_tempDir, "isolated-orig.vhdx");
        vds.CreateVhdx(new VirtualDiskCreateOptions(origPath, 128UL * 1024 * 1024, Dynamic: true));
        var origBytes = File.ReadAllBytes(origPath);
        var origHash = Sha256Hex(origBytes);
        var txId = Guid.NewGuid();
        var isolatedPath = FileIdentityHelper.GetIsolatedWorkingPath(origPath, txId);
        var undoPath = origPath + UndoJournal.DefaultFileExtension;
        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(origPath);

        File.Move(origPath, isolatedPath);
        var isoId = FileIdentityHelper.TryGetFromPath(isolatedPath);
        long validLen;
        using (var j = UndoJournal.Create(undoPath, (ulong)origBytes.Length, targetVhdxPath: isolatedPath, transactionId: txId, targetFileIdentity: isoId))
        {
            j.RecordPreImage(0, origBytes.AsSpan(0, 4096));
            j.Flush();
            validLen = j.CurrentValidLengthBytes;
        }
        // Mutate isolated file first 4096 bytes
        using (var fs = new FileStream(isolatedPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Write(new byte[4096]);
            fs.Flush(true);
        }
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath)) // dummy header values; checkpoint rollback only needs identity+undo
        {
            ShrinkResumeCheckpoint.SaveAtomic(cpPath, new ShrinkResumeCheckpoint(
                Version: ShrinkResumeCheckpoint.CurrentVersion,
                VhdxPath: origPath,
                TargetVirtualDiskSizeBytes: 64UL * 1024 * 1024,
                ReclaimExcessMetadataPools: true,
                ReclaimFreeLowRegionVhdxBlocks: true,
                CompactHostVhdxFile: true,
                UndoJournalPath: undoPath,
                UndoJournalValidLengthBytes: validLen,
                Phase: ShrinkResumePhase.Stage1CommittingMetadata,
                ExpectedSequenceNumber: ro.ActiveHeader.SequenceNumber,
                ExpectedFileWriteGuid: ro.ActiveHeader.FileWriteGuid,
                ExpectedDataWriteGuid: ro.ActiveHeader.DataWriteGuid,
                ExpectedHostFileLength: (ulong)origBytes.Length,
                RelocationPlan: [],
                CompletedContainerCount: 0,
                Stage2TotalBlocksToMove: 0,
                Stage2CompletedBlocksMoved: 0,
                WasAlreadyAttached: false,
                OriginalMountPaths: [],
                WasAutoAttach: false,
                WasTrustedDevDrive: false,
                OriginalVirtualDiskSizeBytes: 128UL * 1024 * 1024,
                OriginalHostFileSizeBytes: (ulong)origBytes.Length,
                CreatedUtc: DateTimeOffset.UtcNow,
                UpdatedUtc: DateTimeOffset.UtcNow,
                TransactionId: txId,
                TargetVolumeSerial: isoId.VolumeSerialNumber,
                TargetFileIdLow: isoId.FileIdLow,
                TargetFileIdHigh: isoId.FileIdHigh,
                IsolatedWorkingVhdxPath: isolatedPath));
        }

        var recovery = new RecoveryService(new StubRecoveryVhdxService());
        var replayed = recovery.RollbackUndoJournal(undoPath, deleteJournalAfterRollback: true);
        Assert.Equal(1, replayed);
        Assert.True(File.Exists(origPath), "Isolated working VHDX should be atomically moved back to original path on rollback.");
        Assert.False(File.Exists(isolatedPath));
        Assert.False(File.Exists(cpPath));
        Assert.Equal(origHash, Sha256Hex(File.ReadAllBytes(origPath)));
    }

    // -------------------------------------------------------------------------
    // SR-09: GPT Primary/Backup Semantic Consistency Gate
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr09_GptParserAndEditor_BlocksPrimaryBackupMismatch_Overlaps_AndInvalidPmbr()
    {
        var partGuid = Guid.NewGuid();
        var baseBuf = BuildValidGptDiskBuffer(totalSectors: 131072, partGuid: partGuid, partStartLba: 2048, partEndLba: 120000);

        // Baseline parses and passes ValidateForWrite cleanly
        using (var dev = new MemoryVirtualBlockDevice((byte[])baseBuf.Clone(), 512))
        {
            var ok = GptDiskParser.Parse(dev);
            Assert.True(ok.BackupPartitionArrayMatchesPrimary);
            Assert.Empty(GptDiskParser.ValidateForWrite(ok));
        }

        // 1. Mutate ONLY Backup GPT partition array (recomputing valid Backup Array + Backup Header CRCs!)
        var mismatchedBackup = (byte[])baseBuf.Clone();
        var backupArrayOff = (int)((131072UL - 33UL) * 512UL);
        // Flip a byte in partition name on backup array only
        mismatchedBackup[backupArrayOff + 56] ^= 0x01;
        RecomputeGptHeaderAndArrayCrcs(mismatchedBackup, totalSectors: 131072, isBackup: true);

        using (var dev = new MemoryVirtualBlockDevice(mismatchedBackup, 512))
        {
            var parsed = GptDiskParser.Parse(dev);
            Assert.True(parsed.PrimaryHeader.IsHeaderCrcValid);
            Assert.True(parsed.BackupHeader!.IsHeaderCrcValid);
            Assert.True(parsed.BackupHeader.IsPartitionArrayCrcValid);
            Assert.False(parsed.BackupPartitionArrayMatchesPrimary);
            Assert.NotEmpty(GptDiskParser.ValidateForWrite(parsed));

            var snapBefore = Sha256Hex(dev.RawBuffer);
            Assert.Throws<InvalidDataException>(() =>
                GptDiskEditor.ShrinkPartitionAndPrepareDiskEnd(dev, partGuid, 65536, 98304));
            Assert.Equal(snapBefore, Sha256Hex(dev.RawBuffer));
        }

        // 2. Mutate Backup DiskGuid (valid Backup CRC, semantic mismatch vs Primary!)
        var badBackupGuid = (byte[])baseBuf.Clone();
        var backupHdrOff = (int)((131072UL - 1UL) * 512UL);
        badBackupGuid[backupHdrOff + 56] ^= 0xFF;
        RecomputeGptHeaderAndArrayCrcs(badBackupGuid, totalSectors: 131072, isBackup: true);
        using (var dev = new MemoryVirtualBlockDevice(badBackupGuid, 512))
        {
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("DiskGuid", StringComparison.OrdinalIgnoreCase));
        }

        // 3. Invalid Protective MBR OSType (non-0xEE)
        var badPmbr = (byte[])baseBuf.Clone();
        badPmbr[446 + 4] = 0x07; // NTFS MBR instead of 0xEE protective MBR
        using (var dev = new MemoryVirtualBlockDevice(badPmbr, 512))
        {
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("Protective MBR", StringComparison.OrdinalIgnoreCase) || e.Contains("0xEE", StringComparison.OrdinalIgnoreCase));
        }

        // 4. Overlapping partitions (valid CRCs on both primary and backup)
        var overlapBuf = BuildValidGptDiskBuffer(totalSectors: 131072, partGuid: partGuid, partStartLba: 2048, partEndLba: 80000,
            secondPartGuid: Guid.NewGuid(), secondStartLba: 50000, secondEndLba: 100000);
        using (var dev = new MemoryVirtualBlockDevice(overlapBuf, 512))
        {
            var errs = GptDiskParser.ValidateForWrite(GptDiskParser.Parse(dev));
            Assert.Contains(errs, e => e.Contains("overlap", StringComparison.OrdinalIgnoreCase));
        }
    }

    // -------------------------------------------------------------------------
    // SR-10: VHDX Pre-Write Geometry Audit (Overlapping BAT, Reserved Region Overlap,
    //        Unknown Required Region)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr10_VhdxRawDisk_ValidateGeometryForWrite_BlocksOverlappingBat_ReservedOverlap_AndUnknownRequiredRegion()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr10-geom.vhdx");
        var vds = new VirtualDiskService();
        vds.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 256UL * 1024 * 1024, Dynamic: true));

        // Allocate 2 payload blocks (non-zero payload!) so both BAT entries 0 and 1 are FullyPresent
        ulong batOffset;
        ulong blk0BatVal;
        var nonZeroSector = new byte[4096];
        nonZeroSector[0] = 0x55;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            rw.Write(0, nonZeroSector);
            rw.Write(rw.BlockSizeBytes, nonZeroSector);
            rw.Flush();
            var m0 = rw.GetPayloadBlockMapping(0);
            Assert.Equal(VhdxBatPayloadState.FullyPresent, m0.State);
            batOffset = rw.BatRegionOffset;
            blk0BatVal = m0.HostFileOffsetBytes | (ulong)VhdxBatPayloadState.FullyPresent;
        }

        // 1. Payload-to-payload overlap: point BAT[1] at the exact same host offset as BAT[0]!
        var aliasPath = Path.Combine(_tempDir, "sr10-alias.vhdx");
        File.Copy(vhdxPath, aliasPath);
        using (var fs = new FileStream(aliasPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Seek((long)(batOffset + 8), SeekOrigin.Begin);
            Span<byte> raw = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(raw, blk0BatVal);
            fs.Write(raw);
            fs.Flush(true);
        }
        var aliasEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(aliasPath));
        Assert.Contains("overlap", aliasEx.Message, StringComparison.OrdinalIgnoreCase);

        // 2. Payload-to-reserved-region overlap: point BAT[1] into Log Region at 1 MiB (0x100000)!
        var reservedOverlapPath = Path.Combine(_tempDir, "sr10-res-overlap.vhdx");
        File.Copy(vhdxPath, reservedOverlapPath);
        using (var fs = new FileStream(reservedOverlapPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Seek((long)(batOffset + 8), SeekOrigin.Begin);
            Span<byte> raw = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(raw, 0x0010_0000UL | (ulong)VhdxBatPayloadState.FullyPresent);
            fs.Write(raw);
            fs.Flush(true);
        }
        var resEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(reservedOverlapPath));
        Assert.Contains("overlap", resEx.Message, StringComparison.OrdinalIgnoreCase);

        // 3. Unknown required Region Table entry in both Region Tables (with valid Region Table CRC-32C!)
        var unknownReqPath = Path.Combine(_tempDir, "sr10-unknown-region.vhdx");
        File.Copy(vhdxPath, unknownReqPath);
        using (var fs = new FileStream(unknownReqPath, FileMode.Open, FileAccess.ReadWrite))
        {
            foreach (var rtOff in new[] { 192L * 1024, 256L * 1024 })
            {
                var rt = new byte[64 * 1024];
                fs.Seek(rtOff, SeekOrigin.Begin);
                fs.ReadExactly(rt);
                var count = BinaryPrimitives.ReadUInt32LittleEndian(rt.AsSpan(8, 4));
                var newEntryOff = 16 + (int)count * 32;
                Guid.NewGuid().TryWriteBytes(rt.AsSpan(newEntryOff, 16)); // Unknown Region GUID
                BinaryPrimitives.WriteUInt64LittleEndian(rt.AsSpan(newEntryOff + 16, 8), 64UL * 1024 * 1024);
                BinaryPrimitives.WriteUInt32LittleEndian(rt.AsSpan(newEntryOff + 24, 4), 1024 * 1024);
                BinaryPrimitives.WriteUInt32LittleEndian(rt.AsSpan(newEntryOff + 28, 4), 1u); // IsRequired = 1!
                BinaryPrimitives.WriteUInt32LittleEndian(rt.AsSpan(8, 4), count + 1);
                var crc = VhdxChecksums.ComputeStructureChecksum(rt);
                BinaryPrimitives.WriteUInt32LittleEndian(rt.AsSpan(4, 4), crc);
                fs.Seek(rtOff, SeekOrigin.Begin);
                fs.Write(rt);
            }
            fs.Flush(true);
        }
        var reqEx = Assert.Throws<InvalidDataException>(() => VhdxRawDisk.OpenReadWrite(unknownReqPath));
        Assert.Contains("required", reqEx.Message, StringComparison.OrdinalIgnoreCase);

        // 4. PlanOnDevice surfaces geometry failure cleanly as a hard blocker rather than swallowing!
        using (var roAlias = VhdxRawDisk.OpenReadOnly(aliasPath))
        {
            var plan = new ReFsInPlaceShrinker().PlanOnDevice(roAlias, 128UL * 1024 * 1024);
            Assert.False(plan.CanProceed);
            Assert.Contains(plan.Blockers, b => b.Contains("overlap", StringComparison.OrdinalIgnoreCase) || b.Contains("geometry", StringComparison.OrdinalIgnoreCase));
        }
    }

    // -------------------------------------------------------------------------
    // SR-11: Dirty 4 KiB BAT Sector Tracking (Minimal WAL Footprint)
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Integration)]
    public void Sr11_DirtyBatSectorTracking_OnlyLogsModified4KiBSectorsInsteadOfFullBat()
    {
        var vhdxPath = Path.Combine(_tempDir, "sr11-bat.vhdx");
        var vds = new VirtualDiskService();
        vds.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 512UL * 1024 * 1024, Dynamic: true));

        var loggedRanges = new List<(ulong Offset, int Length)>();
        var nonZeroSector = new byte[4096];
        nonZeroSector[0] = 0x77;
        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            Assert.Empty(rw.GetDirtyBatSectorIndicesForTest());
            rw.Write(0, nonZeroSector); // Allocates payload block 0 -> dirties ONLY BAT sector 0
            Assert.Equal([0], rw.GetDirtyBatSectorIndicesForTest());

            rw.FlushWithJournal((off, bytes) => loggedRanges.Add((off, bytes.Length)));
            Assert.Empty(rw.GetDirtyBatSectorIndicesForTest());
        }

        // Verify BAT-region pre-image logged ONLY the single 4 KiB sector (not the entire 1 MiB+ BAT region!)
        using var ro = VhdxRawDisk.OpenReadOnly(vhdxPath);
        var batLogs = loggedRanges.Where(r => r.Offset >= ro.BatRegionOffset && r.Offset < ro.BatRegionOffset + ro.BatRegionLength).ToList();
        var singleBatLog = Assert.Single(batLogs);
        Assert.Equal(4096, singleBatLog.Length);
    }

    // -------------------------------------------------------------------------
    // SR-04, SR-06, SR-07, SR-12, SR-13: ReFS Core Merkle Completeness,
    // Segmented 4-LCN, CT #7/#8 Flags14, Strict MediumAlloc, Dynamic B+ Tree
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr13_BPlusTreeBuilder_DynamicWideKeyPacking_MatchesEstimateExact_AndReaderReadsRowOffsetsEndAtPlus0x20()
    {
        // Build 320 ContainerTable-style leaf rows with 32-byte wide keys + 104-byte values
        var rows = new List<ReFsBuiltLeafRow>(320);
        for (var i = 0; i < 320; i++)
        {
            var key = new byte[32];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), (ulong)(i + 1) * 0x10);
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), (ulong)(i + 1));
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(16, 8), 0xCAFE_0000UL + (ulong)i);
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(24, 8), 0xBEEF_0000UL + (ulong)i);
            var val = new byte[104];
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0, 8), (ulong)i * 0x4000);
            rows.Add(new ReFsBuiltLeafRow(key, val));
        }

        var rootDesc = MakeTableDesc(0x40);
        var estimated = ReFsBPlusTreeBuilder.EstimateTotalPages(rows, rootDesc.Length, ReFsTreeKind.ContainerTable);
        Assert.True(estimated > 2, "320 wide rows should span multiple leaf pages and an internal root.");

        var nextLcn = 0x1000UL;
        var built = ReFsBPlusTreeBuilder.Build(
            rows,
            rootDesc,
            ReFsTreeKind.ContainerTable,
            volumeSignature: 0x1234,
            virtualClock: 42,
            tableIdHigh: 0x0000_0000_0000_0007UL,
            allocatePage: () =>
            {
                var l = nextLcn;
                nextLcn += 4;
                return (l, l);
            });

        // EstimateTotalPages MUST match actual Build page count!
        Assert.Equal(estimated, built.AllPages.Count);

        // Round-trip every built page through ReFsVolumeReader.ReadBPlusPage with strictChecksumMode: true!
        var totalClusters = (int)(nextLcn + 64);
        var buf = new byte[totalClusters * 4096];
        foreach (var p in built.AllPages)
        {
            Buffer.BlockCopy(p.RawPage, 0, buf, (int)(p.PhysicalLcn * 4096), p.RawPage.Length);
        }

        using var dev = new MemoryVirtualBlockDevice(buf, 512);
        var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
        var fakeVbr = MakeFakeVbr((ulong)totalClusters);

        var rootPage = reader.ReadBPlusPage(built.RootPage.PageRef, isPhysicalAddressed: true, fakeVbr, new Dictionary<ulong, ReFsContainerMapping>(), out _, strictChecksumMode: true);
        Assert.True(rootPage.IsChecksumValid);
        Assert.Empty(rootPage.StructuralErrors ?? []);
        Assert.True(rootPage.RowOffsetsEnd > rootPage.RowOffsetsStart, "Reader must read RowOffsetsEnd from nodeBase + 0x20.");

        // Single oversized row (> page capacity) must throw rather than overflow the page!
        var hugeRows = new[] { new ReFsBuiltLeafRow(new byte[32], new byte[17000]) };
        Assert.Throws<InvalidDataException>(() =>
            ReFsBPlusTreeBuilder.EstimateTotalPages(hugeRows, rootDesc.Length, ReFsTreeKind.ContainerTable));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr04_Sr06_Sr07_Sr12_ReFsAuditCompleteness_SegmentedLcn_CtFlags14_AndStrictMediumRules()
    {
        // --- SR-04: Cycle & checksum mismatch under strictChecksumMode mark tree Incomplete/Invalid ---
        var rows = new List<ReFsBuiltLeafRow>(200);
        for (var i = 0; i < 200; i++)
        {
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), (ulong)i * 0x4000);
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), 0x4000);
            rows.Add(new ReFsBuiltLeafRow(key, new byte[120]));
        }
        var nextLcn = 0x200UL;
        var built = ReFsBPlusTreeBuilder.Build(
            rows,
            MakeTableDesc(0x40),
            ReFsTreeKind.Allocator,
            volumeSignature: 0xABCD,
            virtualClock: 10,
            tableIdHigh: 1,
            allocatePage: () => { var l = nextLcn; nextLcn += 4; return (l, l); });
        var buf = new byte[(nextLcn + 64) * 4096];
        foreach (var p in built.AllPages) Buffer.BlockCopy(p.RawPage, 0, buf, (int)(p.PhysicalLcn * 4096), p.RawPage.Length);

        var fakeVbr = MakeFakeVbr(nextLcn + 64);
        var emptyCt = new Dictionary<ulong, ReFsContainerMapping>();

        // Clean traversal is ValidComplete with 0 failures
        using (var dev = new MemoryVirtualBlockDevice((byte[])buf.Clone(), 512))
        {
            var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
            var visitedBands = new HashSet<ulong>();
            var verified = 0;
            var audit = reader.TraverseTree(1, built.RootPage.PageRef, true, fakeVbr, emptyCt, null, collectPages: false, visitedBands, null, ref verified, new List<ReFsChecksumFailure>(), maxPages: int.MaxValue, strictChecksumMode: true);
            Assert.Equal(ReFsAuditCompleteness.ValidComplete, audit.Completeness);
            Assert.Empty(audit.Errors);
            Assert.Equal(0, audit.ChecksumFailed);
        }

        // Corrupt a single payload byte in a leaf page -> strictChecksumMode fails checksum & marks Invalid!
        var badCrcBuf = (byte[])buf.Clone();
        var leaf = built.AllPages.First(p => p.PhysicalLcn != built.RootPage.PhysicalLcn);
        badCrcBuf[leaf.PhysicalLcn * 4096 + 0x200] ^= 0xFF;
        using (var dev = new MemoryVirtualBlockDevice(badCrcBuf, 512))
        {
            var reader = new ReFsVolumeReader(dev, 0, (ulong)badCrcBuf.Length);
            var failures = new List<ReFsChecksumFailure>();
            var verified = 0;
            var audit = reader.TraverseTree(1, built.RootPage.PageRef, true, fakeVbr, emptyCt, null, collectPages: false, new HashSet<ulong>(), null, ref verified, failures, maxPages: int.MaxValue, strictChecksumMode: true);
            Assert.NotEqual(ReFsAuditCompleteness.ValidComplete, audit.Completeness);
            Assert.True(audit.ChecksumFailed > 0);
        }

        // Introduce a cycle: point the first child entry in the root page back to root LCN!
        var cycleBuf = (byte[])buf.Clone();
        var rootOff = (int)(built.RootPage.PhysicalLcn * 4096);
        var firstLeafLcn = built.AllPages[0].PhysicalLcn;
        var rootSlice = cycleBuf.AsSpan(rootOff, 16384);
        var replaced = false;
        for (var pos = 0x80; pos <= 16384 - 8; pos += 8)
        {
            if (BinaryPrimitives.ReadUInt64LittleEndian(rootSlice.Slice(pos, 8)) == firstLeafLcn)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(rootSlice.Slice(pos, 8), built.RootPage.PhysicalLcn);
                replaced = true;
                break;
            }
        }
        Assert.True(replaced);
        // Recompute root page CRC-64 so checksum passes and cycle detector is what catches it!
        var newRootCrc = ReFsChecksums.ComputeCrc64Nvme(rootSlice.Slice(0x30), zeroInit: false);
        var newCrcBytes = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(newCrcBytes, newRootCrc);
        var cycleRootRef = built.RootPage.PageRef with { StoredChecksum = newCrcBytes };

        using (var dev = new MemoryVirtualBlockDevice(cycleBuf, 512))
        {
            var reader = new ReFsVolumeReader(dev, 0, (ulong)cycleBuf.Length);
            var verified = 0;
            var audit = reader.TraverseTree(1, cycleRootRef, true, fakeVbr, emptyCt, null, collectPages: false, new HashSet<ulong>(), null, ref verified, new List<ReFsChecksumFailure>(), maxPages: int.MaxValue, strictChecksumMode: true);
            Assert.NotEqual(ReFsAuditCompleteness.ValidComplete, audit.Completeness);
            Assert.Contains(audit.Errors, e => e.Contains("cycle", StringComparison.OrdinalIgnoreCase) || e.Contains("duplicate", StringComparison.OrdinalIgnoreCase));
        }

        // --- SR-06: Segmented 4-LCN metadata page returns all 4 individual non-contiguous LCNs ---
        var segBuf = new byte[0x9000 * 4096];
        var segLcns = new ulong[] { 0x4000, 0x4005, 0x8002, 0x8009 };
        var singleLeafBytes = built.AllPages[0].RawPage;
        for (var c = 0; c < 4; c++)
        {
            Buffer.BlockCopy(singleLeafBytes, c * 4096, segBuf, (int)(segLcns[c] * 4096), 4096);
        }
        using (var segDev = new MemoryVirtualBlockDevice(segBuf, 512))
        {
            var segReader = new ReFsVolumeReader(segDev, 0, (ulong)segBuf.Length);
            var segVbr = MakeFakeVbr(0x9000);
            var segRef = new ReFsPageReference(segLcns[0], segLcns[1], segLcns[2], segLcns[3], 0, 2, 0x28, 8, 8, new byte[8], new byte[0x30]);
            var segPage = segReader.ReadBPlusPage(segRef, isPhysicalAddressed: true, segVbr, emptyCt, out _, strictChecksumMode: false);
            Assert.Equal(segLcns, segPage.AllResolvedPhysicalLcns);
        }

        // --- SR-07: Container Table #7 vs #8 comparison catches Flags14 mismatch & duplicate CIDs ---
        var valFree = new byte[0x68];
        BinaryPrimitives.WriteUInt32LittleEndian(valFree.AsSpan(0x14, 4), 0x2000u);
        var valLive = new byte[0x68];
        BinaryPrimitives.WriteUInt32LittleEndian(valLive.AsSpan(0x14, 4), 0x0000u);

        var ctA = new[] { new ReFsContainerMapping(0x10, 0x4000, 0x4000, 0, (uint)valFree.Length, new byte[16], valFree) };
        var ctB = new[] { new ReFsContainerMapping(0x10, 0x4000, 0x4000, 0, (uint)valLive.Length, new byte[16], valLive) };
        Assert.False(ReFsVolumeReader.CompareContainerTables(ctA, ctB), "Flags14 mismatch between CT #7 and CT #8 MUST fail comparison.");

        var ctDup = new[]
        {
            new ReFsContainerMapping(0x10, 0x4000, 0x4000, 0, (uint)valFree.Length, new byte[16], valFree),
            new ReFsContainerMapping(0x10, 0x8000, 0x4000, 0, (uint)valFree.Length, new byte[16], valFree)
        };
        Assert.False(ReFsVolumeReader.CompareContainerTables(ctDup, ctDup), "Duplicate ContainerId MUST fail comparison.");

        // --- SR-12: Strict ClassifyMediumShortRun & MediumAlloc Root Descriptor preservation/validation ---
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown, ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 2, m14: 0x1234, m16: 0, bandCount: 1));
        Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.Unknown, ReFsInPlaceShrinker.ClassifyMediumShortRun(m10: 0, m12: 2, m14: 0x0200, m16: 0x0074, bandCount: 2));

        // Valid 2-entry root descriptor preserves trailing bytes beyond 0x84!
        var validDesc = new byte[0x98];
        BinaryPrimitives.WriteUInt64LittleEndian(validDesc.AsSpan(0x60, 8), 0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(validDesc.AsSpan(0x68, 8), 0x8000UL);
        BinaryPrimitives.WriteUInt16LittleEndian(validDesc.AsSpan(0x70, 2), 0x0029);
        BinaryPrimitives.WriteUInt64LittleEndian(validDesc.AsSpan(0x72, 8), 0x8000UL);
        BinaryPrimitives.WriteUInt64LittleEndian(validDesc.AsSpan(0x7A, 8), 0x20000UL);
        BinaryPrimitives.WriteUInt16LittleEndian(validDesc.AsSpan(0x82, 2), 0x0129);
        validDesc[0x88] = 0xDE;
        validDesc[0x89] = 0xAD;
        validDesc[0x97] = 0xBE;

        var rebuiltDesc = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(validDesc, newTotalClusters: 0x18000UL, newTotalFreeClusters: 0x8000UL, newSystemReservedClusters: 0x1000UL);
        Assert.Equal(0xDE, rebuiltDesc[0x88]);
        Assert.Equal(0xAD, rebuiltDesc[0x89]);
        Assert.Equal(0xBE, rebuiltDesc[0x97]);
        Assert.Equal(0x10000UL, BinaryPrimitives.ReadUInt64LittleEndian(rebuiltDesc.AsSpan(0x7A, 8)));

        // Unknown region table layout at +0x60 MUST throw rather than silently wiping!
        var unknownDesc = (byte[])validDesc.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(unknownDesc.AsSpan(0x70, 2), 0x9999);
        Assert.Throws<InvalidDataException>(() =>
            ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(unknownDesc, 0x18000UL, 0x8000UL, 0x1000UL));
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void BuildMediumAllocatorRootDescriptor_PreservesCrossBuildRegionFlagsAndBoundary_AndRejectsInvalidLayouts()
    {
        static byte[] MakeDesc(ulong origTotal, ulong s0, ulong l0, ushort t0, ulong s1, ulong l1, ushort t1)
        {
            var buf = new byte[0x98];
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x30, 8), origTotal);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x60, 8), s0);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x68, 8), l0);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x70, 2), t0);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x72, 8), s1);
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x7A, 8), l1);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x82, 2), t1);
            buf[0x84] = 0xCA;
            buf[0x90] = 0xFE;
            buf[0x97] = 0x42;
            return buf;
        }

        // 1. Windows Server 2025 (Build 26100) uses 0x0011 / 0x0111 — must be preserved verbatim (NOT rewritten to 0x0029/0x0129)
        var win26100 = MakeDesc(0xFC000UL, 0UL, 0x8000UL, 0x0011, 0x8000UL, 0xF4000UL, 0x0111);
        var out26100 = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(win26100, 0x7C000UL, 0x40000UL, 0x2000UL);
        Assert.Equal(0x7C000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26100.AsSpan(0x30, 8)));
        Assert.Equal(0UL, BinaryPrimitives.ReadUInt64LittleEndian(out26100.AsSpan(0x60, 8)));
        Assert.Equal(0x8000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26100.AsSpan(0x68, 8)));
        Assert.Equal((ushort)0x0011, BinaryPrimitives.ReadUInt16LittleEndian(out26100.AsSpan(0x70, 2)));
        Assert.Equal(0x8000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26100.AsSpan(0x72, 8)));
        Assert.Equal(0x74000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26100.AsSpan(0x7A, 8)));
        Assert.Equal((ushort)0x0111, BinaryPrimitives.ReadUInt16LittleEndian(out26100.AsSpan(0x82, 2)));
        Assert.Equal(0xCA, out26100[0x84]);
        Assert.Equal(0xFE, out26100[0x90]);
        Assert.Equal(0x42, out26100[0x97]);

        // 2. Windows 11 (Build 26300) uses 0x0029 / 0x0129, and non-default origLen0 boundary must also be preserved verbatim
        var win26300CustomBoundary = MakeDesc(0x50000UL, 0UL, 0xC000UL, 0x0029, 0xC000UL, 0x44000UL, 0x0129);
        var out26300 = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(win26300CustomBoundary, 0x28000UL, 0x10000UL, 0x1000UL);
        Assert.Equal(0UL, BinaryPrimitives.ReadUInt64LittleEndian(out26300.AsSpan(0x60, 8)));
        Assert.Equal(0xC000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26300.AsSpan(0x68, 8)));
        Assert.Equal((ushort)0x0029, BinaryPrimitives.ReadUInt16LittleEndian(out26300.AsSpan(0x70, 2)));
        Assert.Equal(0xC000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26300.AsSpan(0x72, 8)));
        Assert.Equal(0x1C000UL, BinaryPrimitives.ReadUInt64LittleEndian(out26300.AsSpan(0x7A, 8)));
        Assert.Equal((ushort)0x0129, BinaryPrimitives.ReadUInt16LittleEndian(out26300.AsSpan(0x82, 2)));
        Assert.Equal(0xCA, out26300[0x84]);
        Assert.Equal(0x42, out26300[0x97]);

        // 3. Single-entry source (origLen1 == 0) preserves origType0 and derives origType0 | 0x0100 if second region is needed
        var singleEntry = MakeDesc(0x6000UL, 0UL, 0x6000UL, 0x0011, 0UL, 0UL, 0);
        var outSingleShrunk = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(singleEntry, 0x4000UL, 0x2000UL, 0x100UL);
        Assert.Equal(0x4000UL, BinaryPrimitives.ReadUInt64LittleEndian(outSingleShrunk.AsSpan(0x68, 8)));
        Assert.Equal((ushort)0x0011, BinaryPrimitives.ReadUInt16LittleEndian(outSingleShrunk.AsSpan(0x70, 2)));
        Assert.Equal(0UL, BinaryPrimitives.ReadUInt64LittleEndian(outSingleShrunk.AsSpan(0x7A, 8)));
        Assert.Equal((ushort)0, BinaryPrimitives.ReadUInt16LittleEndian(outSingleShrunk.AsSpan(0x82, 2)));

        var outSingleTwoRegion = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(singleEntry, 0xA000UL, 0x4000UL, 0x100UL);
        Assert.Equal(0x6000UL, BinaryPrimitives.ReadUInt64LittleEndian(outSingleTwoRegion.AsSpan(0x68, 8)));
        Assert.Equal((ushort)0x0011, BinaryPrimitives.ReadUInt16LittleEndian(outSingleTwoRegion.AsSpan(0x70, 2)));
        Assert.Equal(0x6000UL, BinaryPrimitives.ReadUInt64LittleEndian(outSingleTwoRegion.AsSpan(0x72, 8)));
        Assert.Equal(0x4000UL, BinaryPrimitives.ReadUInt64LittleEndian(outSingleTwoRegion.AsSpan(0x7A, 8)));
        Assert.Equal((ushort)0x0111, BinaryPrimitives.ReadUInt16LittleEndian(outSingleTwoRegion.AsSpan(0x82, 2)));

        // 4. Large 64 TiB volume where E0 (3%) + E1 (7%) = 10% < origTotalClusters:
        //    shrinking below origLen0 (e.g. 64 TiB -> 1500 GiB) preserves source flags and scales boundary to 0x8000
        var large64TiB = MakeDesc(0x3FFFFC000UL, 0UL, 0x1EC08000UL, 0x0029, 0x1EC08000UL, 0x47AE4000UL, 0x0129);
        var out1500GiB = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(large64TiB, 0x17700000UL, 0x17000000UL, 0x10000UL);
        Assert.Equal(0UL, BinaryPrimitives.ReadUInt64LittleEndian(out1500GiB.AsSpan(0x60, 8)));
        Assert.Equal(0x8000UL, BinaryPrimitives.ReadUInt64LittleEndian(out1500GiB.AsSpan(0x68, 8)));
        Assert.Equal((ushort)0x0029, BinaryPrimitives.ReadUInt16LittleEndian(out1500GiB.AsSpan(0x70, 2)));
        Assert.Equal(0x8000UL, BinaryPrimitives.ReadUInt64LittleEndian(out1500GiB.AsSpan(0x72, 8)));
        Assert.Equal(0x176F8000UL, BinaryPrimitives.ReadUInt64LittleEndian(out1500GiB.AsSpan(0x7A, 8)));
        Assert.Equal((ushort)0x0129, BinaryPrimitives.ReadUInt16LittleEndian(out1500GiB.AsSpan(0x82, 2)));
        Assert.Equal(0xCA, out1500GiB[0x84]);

        // 5. Empty template falls back to default 0x8000 / 0x0029 / 0x0129 while preserving trailing bytes
        var emptyTemplate = MakeDesc(0UL, 0UL, 0UL, 0, 0UL, 0UL, 0);
        var outEmpty = ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(emptyTemplate, 0x18000UL, 0x8000UL, 0x1000UL);
        Assert.Equal(0x8000UL, BinaryPrimitives.ReadUInt64LittleEndian(outEmpty.AsSpan(0x68, 8)));
        Assert.Equal((ushort)0x0029, BinaryPrimitives.ReadUInt16LittleEndian(outEmpty.AsSpan(0x70, 2)));
        Assert.Equal(0x10000UL, BinaryPrimitives.ReadUInt64LittleEndian(outEmpty.AsSpan(0x7A, 8)));
        Assert.Equal((ushort)0x0129, BinaryPrimitives.ReadUInt16LittleEndian(outEmpty.AsSpan(0x82, 2)));
        Assert.Equal(0xCA, outEmpty[0x84]);

        // 6. Malformed / mismatched layouts MUST still throw InvalidDataException
        var mismatchedFlags = MakeDesc(0xFC000UL, 0UL, 0x8000UL, 0x0011, 0x8000UL, 0xF4000UL, 0x0129);
        Assert.Throws<InvalidDataException>(() =>
            ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(mismatchedFlags, 0x7C000UL, 0x40000UL, 0x1000UL));

        var wrongHighByteType0 = MakeDesc(0xFC000UL, 0UL, 0x8000UL, 0x0111, 0x8000UL, 0xF4000UL, 0x0111);
        Assert.Throws<InvalidDataException>(() =>
            ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(wrongHighByteType0, 0x7C000UL, 0x40000UL, 0x1000UL));

        var nonContiguousStart1 = MakeDesc(0xFC000UL, 0UL, 0x8000UL, 0x0011, 0x9000UL, 0xF4000UL, 0x0111);
        Assert.Throws<InvalidDataException>(() =>
            ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(nonContiguousStart1, 0x7C000UL, 0x40000UL, 0x1000UL));

        var nonZeroStart0 = MakeDesc(0xFC000UL, 0x1000UL, 0x8000UL, 0x0011, 0x8000UL, 0xF4000UL, 0x0111);
        Assert.Throws<InvalidDataException>(() =>
            ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(nonZeroStart0, 0x7C000UL, 0x40000UL, 0x1000UL));

        var spanExceedsTotal = MakeDesc(0x80000UL, 0UL, 0x8000UL, 0x0011, 0x8000UL, 0xF4000UL, 0x0111);
        Assert.Throws<InvalidDataException>(() =>
            ReFsInPlaceShrinker.BuildMediumAllocatorRootDescriptor(spanExceedsTotal, 0x7C000UL, 0x40000UL, 0x1000UL));
    }

    // -------------------------------------------------------------------------
    // SR-05 & SR-07: Dual-CHKP Same High Band Non-Aliasing, Co-Resident Cluster Preservation,
    //                and f14=0x2000 vs MediumAlloc Contradiction Rejection
    // -------------------------------------------------------------------------

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr05_Sr07_ComputeRelocationPlan_AllocatesDistinctDualChkps_PreservesCoResidentData_AndRejectsContradictions()
    {
        const ulong cpc = 0x4000;
        const ulong oldContainers = 8;
        const ulong targetContainers = 5;
        const ulong totalClusters = oldContainers * cpc;

        // Build a synthetic ReFS volume in memory with 8 bands:
        // Band 0: system boot; Bands 1..3: free low slots; Band 4: SmallAlloc pool;
        // Band 5: BOTH CHKP#0 (+0x20) and CHKP#1 (+0x60) in the SAME high band, PLUS a co-resident live cluster at +0x100!
        // Band 6: ContainerAlloc pool (empty); Band 7: oldLastBand (Backup SUPB/VBR).
        var (dev, reader, vbr, snap) = BuildSyntheticReFsVolumeForRelocationPlan(
            oldContainers,
            cpc,
            chkp0Lcn: 5 * cpc + 0x20,
            chkp1Lcn: 5 * cpc + 0x60,
            coResidentBitInBand5: 0x100,
            injectF14FreeContradictionAtBand: null);

        using (dev)
        {
            var computed = ReFsInPlaceShrinker.ComputeRelocationPlan(
                reader,
                snap,
                vbr,
                targetContainers,
                reclaimExcessMetadataPools: false,
                out var blockers);

            Assert.Empty(blockers);
            Assert.NotEqual(computed.FinalChkp0Lcn, computed.FinalChkp1Lcn);
            Assert.True(Math.Abs((long)computed.FinalChkp0Lcn - (long)computed.FinalChkp1Lcn) >= 4);
            Assert.True(computed.FinalChkp0Lcn + 4 <= targetContainers * cpc);
            Assert.True(computed.FinalChkp1Lcn + 4 <= targetContainers * cpc);

            // Co-resident bit 0x100 MUST still be set in the relocated CHKP destination band!
            var dstBand = computed.FinalChkp0Lcn / cpc;
            Assert.Equal(dstBand, computed.FinalChkp1Lcn / cpc);
            var dstState = computed.FinalBandsByIndex[dstBand];
            Assert.True(dstState.HasBitmap && dstState.BitmapBytes is not null);
            Assert.NotEqual(0, dstState.BitmapBytes![0x100 >> 3] & (1 << (0x100 & 7)));
        }

        // Now test dedicated CHKP-only high band containing BOTH CHKP#0 & CHKP#1 (no co-resident data):
        // must STILL allocate two distinct, non-overlapping target LCNs!
        var (dev2, reader2, vbr2, snap2) = BuildSyntheticReFsVolumeForRelocationPlan(
            oldContainers,
            cpc,
            chkp0Lcn: 5 * cpc + 0x20,
            chkp1Lcn: 5 * cpc + 0x60,
            coResidentBitInBand5: null,
            injectF14FreeContradictionAtBand: null);

        using (dev2)
        {
            var computed2 = ReFsInPlaceShrinker.ComputeRelocationPlan(
                reader2,
                snap2,
                vbr2,
                targetContainers,
                reclaimExcessMetadataPools: false,
                out var blockers2);

            Assert.Empty(blockers2);
            Assert.NotEqual(computed2.FinalChkp0Lcn, computed2.FinalChkp1Lcn);
            Assert.True(Math.Abs((long)computed2.FinalChkp0Lcn - (long)computed2.FinalChkp1Lcn) >= 4);
            Assert.True(computed2.FinalChkp0Lcn + 4 <= targetContainers * cpc);
            Assert.True(computed2.FinalChkp1Lcn + 4 <= targetContainers * cpc);
        }

        // Now inject an SR-07 contradiction: Band 2 marked f14=0x2000 (Free) in CT #7/#8,
        // while MediumAlloc bitmap has an allocated cluster in Band 2 -> MUST block!
        var (dev3, reader3, vbr3, snap3) = BuildSyntheticReFsVolumeForRelocationPlan(
            oldContainers,
            cpc,
            chkp0Lcn: 5 * cpc + 0x20,
            chkp1Lcn: 5 * cpc + 0x60,
            coResidentBitInBand5: null,
            injectF14FreeContradictionAtBand: 2);

        using (dev3)
        {
            ReFsInPlaceShrinker.ComputeRelocationPlan(
                reader3,
                snap3,
                vbr3,
                targetContainers,
                reclaimExcessMetadataPools: false,
                out var blockers3);

            Assert.Contains(blockers3, b => b.Contains("contradiction", StringComparison.OrdinalIgnoreCase));
        }

        _ = totalClusters;
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void ComputeRelocationPlan_TreatsPostReTrimFlaggedFreeBandsAsEmptyRelocationDestinationsAndProvablyFree()
    {
        const ulong cpc = 0x4000;
        const ulong oldContainers = 8;
        const ulong targetContainers = 6;

        // Low bands 1..3 have f14=0x2000 (FlagFreeContainer) and m12=0x0006 (FlaggedFree, e.g. post-ReTrim ReFS 3.14).
        // High band 5 holds CHKP#0 & CHKP#1 and MUST successfully relocate into a FlaggedFree low band.
        var (dev, reader, vbr, snap) = BuildSyntheticReFsVolumeForRelocationPlan(
            oldContainers,
            cpc,
            chkp0Lcn: 5 * cpc + 0x20,
            chkp1Lcn: 5 * cpc + 0x60,
            coResidentBitInBand5: 0x100,
            injectF14FreeContradictionAtBand: null,
            freeShortRunRowType12: 0x0006);

        using (dev)
        {
            var computed = ReFsInPlaceShrinker.ComputeRelocationPlan(
                reader,
                snap,
                vbr,
                targetContainers,
                reclaimExcessMetadataPools: false,
                out var blockers);

            Assert.Empty(blockers);
            Assert.NotEmpty(computed.Relocations);
            Assert.Contains(computed.Relocations, r => r.SourceBand == 5 && r.DestinationBand is 1 or 2 or 3);

            // Remaining unused FlaggedFree low bands MUST also qualify as provably free for low-region BAT unmap!
            var provablyFree = ReFsInPlaceShrinker.ComputeProvablyFreeLowBands(
                computed.FinalBandsByIndex,
                targetContainers,
                computed.Relocations,
                finalChkp0Band: computed.FinalChkp0Lcn / cpc,
                finalChkp1Band: computed.FinalChkp1Lcn / cpc,
                finalContainerAllocBands: new HashSet<ulong>(),
                finalSmallAllocBands: new HashSet<ulong>(),
                visitedSystemTreeBands: null);

            Assert.NotEmpty(provablyFree);
            Assert.All(provablyFree, b => Assert.Equal(ReFsInPlaceShrinker.MediumShortRunKind.FlaggedFree, computed.FinalBandsByIndex[b].ShortRunKind));
        }
    }

    [Fact]
    [Trait(TestLayers.TraitName, TestLayers.Unit)]
    public void Sr05_ReadSnapshot_DetectsPrimaryVsBackupSuperblockCheckpointPointerDisagreement()
    {
        const ulong totalClusters = 128;
        const int clusterSize = 4096;
        var buf = new byte[totalClusters * clusterSize];

        // Primary VBR (sector 0) & Backup VBR (last sector)
        var vbr = BuildValidReFsVbrBytes(totalClusters * 8);
        Buffer.BlockCopy(vbr, 0, buf, 0, vbr.Length);
        Buffer.BlockCopy(vbr, 0, buf, (int)((totalClusters * 8 - 1) * 512), vbr.Length);

        var volSig = Guid.NewGuid();
        var supbGuid = Guid.NewGuid();
        var pSupb = BuildValidReFsSuperblockBytes(lcn: 0x1E, volSig, supbGuid, chkp0: 0x30, chkp1: 0x40);
        var bSupb1 = BuildValidReFsSuperblockBytes(lcn: totalClusters - 2, volSig, supbGuid, chkp0: 0x30, chkp1: 0x40);
        // Backup SUPB 2 has a VALID CRC-32C self-checksum, yet disagrees on CHKP#1 (0x50 != 0x40)!
        var bSupb2Mismatch = BuildValidReFsSuperblockBytes(lcn: totalClusters - 3, volSig, supbGuid, chkp0: 0x30, chkp1: 0x50);

        Buffer.BlockCopy(pSupb, 0, buf, (int)(0x1E * clusterSize), pSupb.Length);
        Buffer.BlockCopy(bSupb1, 0, buf, (int)((totalClusters - 2) * clusterSize), bSupb1.Length);
        Buffer.BlockCopy(bSupb2Mismatch, 0, buf, (int)((totalClusters - 3) * clusterSize), bSupb2Mismatch.Length);

        // Minimal CHKP stubs at 0x30 and 0x40 so ReadSnapshot progresses through all 3 SUPBs + Checkpoints
        foreach (var chkpLcn in new[] { 0x30UL, 0x40UL })
        {
            var cp = new byte[clusterSize];
            "CHKP"u8.CopyTo(cp.AsSpan(0, 4));
            BinaryPrimitives.WriteUInt64LittleEndian(cp.AsSpan(0x20, 8), chkpLcn);
            BinaryPrimitives.WriteUInt64LittleEndian(cp.AsSpan(0x60, 8), 10UL);
            Buffer.BlockCopy(cp, 0, buf, (int)(chkpLcn * clusterSize), cp.Length);
        }

        using var dev = new MemoryVirtualBlockDevice(buf, 512);
        var reader = new ReFsVolumeReader(dev, 0, (ulong)buf.Length);
        var snap = reader.ReadSnapshot(traverseAllTrees: false, strictChecksumMode: true);

        Assert.True(snap.PrimarySuperblock.IsSelfChecksumValid);
        Assert.True(snap.BackupSuperblock1.IsSelfChecksumValid);
        Assert.True(snap.BackupSuperblock2.IsSelfChecksumValid);
        Assert.False(snap.AllSuperblocksConsistent, "Disagreement between Primary SUPB and Backup SUPB 2 must set AllSuperblocksConsistent=false.");
        Assert.False(snap.IsValidAndComplete);
    }

    private static byte[] BuildValidReFsVbrBytes(ulong totalSectors)
    {
        var vbr = new byte[512];
        "ReFS"u8.CopyTo(vbr.AsSpan(3, 4));
        "FSRS"u8.CopyTo(vbr.AsSpan(16, 4));
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(20, 2), 0x38);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(24, 8), totalSectors);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(32, 4), 512u);
        BinaryPrimitives.WriteUInt32LittleEndian(vbr.AsSpan(36, 4), 8u);
        vbr[40] = 3;
        vbr[41] = 14;
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x38, 8), 0x123456789ABCDEF0UL);
        BinaryPrimitives.WriteUInt64LittleEndian(vbr.AsSpan(0x40, 8), 64UL * 1024 * 1024);
        var ck = ReFsChecksums.ComputeVbrChecksum(vbr, 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(vbr.AsSpan(22, 2), ck);
        return vbr;
    }

    private static byte[] BuildValidReFsSuperblockBytes(ulong lcn, Guid volSig, Guid supbGuid, ulong chkp0, ulong chkp1)
    {
        var page = new byte[4096];
        "SUPB"u8.CopyTo(page.AsSpan(0, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(4, 4), 2u);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(8, 8), 1UL);
        volSig.TryWriteBytes(page.AsSpan(0x10, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x20, 8), lcn);
        supbGuid.TryWriteBytes(page.AsSpan(0x50, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan(0x68, 8), 10UL); // VirtualClock
        const uint chkpOff = 0xA0;
        const uint selfOff = 0xB8;
        const uint selfLen = 0x30;
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x70, 4), chkpOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x74, 4), 2u);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x78, 4), selfOff);
        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(0x7C, 4), selfLen);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)chkpOff, 8), chkp0);
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)chkpOff + 8, 8), chkp1);

        // Compute CRC-32C with entire SelfDescriptor [selfOff..selfOff+selfLen) zeroed
        var ckBytes = ReFsChecksums.ComputePageChecksum(
            ReFsChecksumAlgorithm.Crc32CStandard,
            page,
            excludeOffset: (int)selfOff,
            excludeLength: (int)selfLen,
            skipRangeInsteadOfZeroFill: false);

        // Populate SelfDescriptor at 0xB8
        BinaryPrimitives.WriteUInt64LittleEndian(page.AsSpan((int)selfOff, 8), lcn);
        page[(int)selfOff + 0x22] = 1; // ChecksumType = CRC-32C
        page[(int)selfOff + 0x23] = 0x08;
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x24, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(page.AsSpan((int)selfOff + 0x26, 2), 8);
        ckBytes.CopyTo(page.AsSpan((int)selfOff + 0x28));
        return page;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static (MemoryVirtualBlockDevice Device, ReFsVolumeReader Reader, ReFsVbr Vbr, ReFsVolumeSnapshot Snapshot)
        BuildSyntheticReFsVolumeForRelocationPlan(
            ulong oldContainers,
            ulong cpc,
            ulong chkp0Lcn,
            ulong chkp1Lcn,
            int? coResidentBitInBand5,
            ulong? injectF14FreeContradictionAtBand,
            ushort freeShortRunRowType12 = 0x0002)
    {
        // Only allocate pages in band 0..1 of memory buffer so unit test uses tiny RAM (~24 MiB)
        var totalClusters = oldContainers * cpc;
        var memClusters = 0x1800UL; // 24 MiB backing for metadata pages placed inside band 0
        var buf = new byte[memClusters * 4096];
        var nextLcn = 0x100UL;
        (ulong LogicalLcn, ulong PhysicalLcn) AllocPage() { var l = nextLcn; nextLcn += 4; return (l, l); }
        (ulong LogicalLcn, ulong PhysicalLcn) AllocVirtualPage()
        {
            var l = nextLcn;
            nextLcn += 4;
            return ((0x10UL << 15) | l, l);
        }

        // Build Container Table #7/#8 entries (all 8 bands)
        var ctEntries = new List<ReFsContainerMapping>();
        var ctRows = new List<ReFsBuiltLeafRow>();
        for (ulong b = 0; b < oldContainers; b++)
        {
            uint f14 = b switch
            {
                0 => 0x0001u, // System fixed (VBR / Primary SUPB)
                1 or 2 or 3 => 0x2000u,
                4 => 0x4001u, // SmallAlloc pool
                5 => 0x0001u, // System fixed (holds CHKP#0 & CHKP#1)
                6 => 0x4200u, // ContainerAlloc pool
                _ => 0x0001u  // oldLastBand (System fixed tail Backup SUPB/VBR)
            };
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), (b + 1) * 0x10);
            var val = new byte[0x68];
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0, 8), b * cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(8, 8), cpc);
            BinaryPrimitives.WriteUInt32LittleEndian(val.AsSpan(0x14, 4), f14);
            ctEntries.Add(new ReFsContainerMapping((b + 1) * 0x10, b * cpc, cpc, 0, (uint)val.Length, key, val));
            ctRows.Add(new ReFsBuiltLeafRow(key, val));
        }

        // Build MediumAlloc rows covering [0..oldContainers)
        var medRows = new List<ReFsBuiltLeafRow>();
        for (ulong b = 0; b < oldContainers; b++)
        {
            var key = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(0, 8), b * cpc);
            BinaryPrimitives.WriteUInt64LittleEndian(key.AsSpan(8, 8), cpc);

            if (b is 1 or 2 or 3 && injectF14FreeContradictionAtBand != b)
            {
                // All-free or post-ReTrim FlaggedFree short run
                var val = new byte[24];
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), 0x4000);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), freeShortRunRowType12);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else if (b is 4 or 6)
            {
                // Delegated pool short run
                var val = new byte[24];
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0002);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0200);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), 0xFFFF);
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
            else
            {
                var val = new byte[24 + 2048];
                var bm = val.AsSpan(24, 2048);
                int setCount = 0;
                if (b == 0)
                {
                    for (var i = 0; i < 64; i++) { bm[i >> 3] |= (byte)(1 << (i & 7)); setCount++; }
                }
                else if (b == 5)
                {
                    var off0 = (int)(chkp0Lcn % cpc);
                    var off1 = (int)(chkp1Lcn % cpc);
                    for (var i = 0; i < 4; i++) { bm[(off0 + i) >> 3] |= (byte)(1 << ((off0 + i) & 7)); setCount++; }
                    for (var i = 0; i < 4; i++) { bm[(off1 + i) >> 3] |= (byte)(1 << ((off1 + i) & 7)); setCount++; }
                    if (coResidentBitInBand5.HasValue)
                    {
                        var cb = coResidentBitInBand5.Value;
                        bm[cb >> 3] |= (byte)(1 << (cb & 7));
                        setCount++;
                    }
                }
                else if (b == oldContainers - 1)
                {
                    for (var i = (int)cpc - 4; i < (int)cpc; i++) { bm[i >> 3] |= (byte)(1 << (i & 7)); setCount++; }
                }
                else if (injectF14FreeContradictionAtBand == b)
                {
                    bm[0] |= 1;
                    setCount = 1;
                }
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x10, 2), (ushort)(cpc - (ulong)setCount));
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x12, 2), 0x0001);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x14, 2), 0x0218);
                BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x16, 2), (ushort)setCount);
                medRows.Add(new ReFsBuiltLeafRow(key, val));
            }
        }

        // Empty ContainerAlloc (band 6) and SmallAlloc (band 4) bitmap rows
        var caVal = new byte[24 + 2048];
        BinaryPrimitives.WriteUInt16LittleEndian(caVal.AsSpan(0x10, 2), (ushort)cpc);
        BinaryPrimitives.WriteUInt16LittleEndian(caVal.AsSpan(0x12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(caVal.AsSpan(0x14, 2), 0x0118);
        var caKey = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(caKey.AsSpan(0, 8), 6 * cpc);
        BinaryPrimitives.WriteUInt64LittleEndian(caKey.AsSpan(8, 8), cpc);

        var saKey = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(saKey.AsSpan(0, 8), 4 * cpc);
        BinaryPrimitives.WriteUInt64LittleEndian(saKey.AsSpan(8, 8), cpc);

        var medBuilt = ReFsBPlusTreeBuilder.Build(medRows, MakeTableDesc(0x88), ReFsTreeKind.Allocator, 0x7777, 1, 1, AllocVirtualPage);
        var caBuilt = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(caKey, caVal)], MakeTableDesc(0x40), ReFsTreeKind.Allocator, 0x7777, 1, 2, AllocVirtualPage);
        var ct7Built = ReFsBPlusTreeBuilder.Build(ctRows, MakeTableDesc(0x40), ReFsTreeKind.ContainerTable, 0x7777, 1, 7, AllocPage);
        var ct8Built = ReFsBPlusTreeBuilder.Build(ctRows, MakeTableDesc(0x40), ReFsTreeKind.ContainerTable, 0x7777, 1, 8, AllocPage);
        var r11Built = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(new byte[16], new byte[24])], MakeTableDesc(0x40), ReFsTreeKind.Allocator, 0x7777, 1, 11, AllocVirtualPage);
        var saBuilt = ReFsBPlusTreeBuilder.Build([new ReFsBuiltLeafRow(saKey, (byte[])caVal.Clone())], MakeTableDesc(0x40), ReFsTreeKind.Allocator, 0x7777, 1, 12, AllocPage);

        foreach (var p in medBuilt.AllPages.Concat(caBuilt.AllPages).Concat(ct7Built.AllPages).Concat(ct8Built.AllPages).Concat(r11Built.AllPages).Concat(saBuilt.AllPages))
        {
            Buffer.BlockCopy(p.RawPage, 0, buf, (int)(p.PhysicalLcn * 4096), p.RawPage.Length);
        }

        var emptyRef = new ReFsPageReference(0, 0, 0, 0, 0, 0, 0, 0, 0, [], []);
        var roots = new List<ReFsCheckpointRootEntry>(13);
        for (var i = 0; i < 13; i++)
        {
            var pref = i switch
            {
                1 => medBuilt.RootPage.PageRef,
                2 => caBuilt.RootPage.PageRef,
                7 => ct7Built.RootPage.PageRef,
                8 => ct8Built.RootPage.PageRef,
                11 => r11Built.RootPage.PageRef,
                12 => saBuilt.RootPage.PageRef,
                _ => emptyRef
            };
            roots.Add(new ReFsCheckpointRootEntry(i, 0, 0x30, pref));
        }

        var vbr = MakeFakeVbr(totalClusters);
        var hdrSupb = new ReFsPageHeader("SUPB", 0, 1, Guid.NewGuid(), 0x1E, 0x1F, 0x20, 0x21, 0, 0);
        var hdrChkp = new ReFsPageHeader("CHKP", 0, 1, hdrSupb.VolumeSignature, chkp0Lcn, chkp0Lcn + 1, chkp0Lcn + 2, chkp0Lcn + 3, 0, 0);
        var supb = new ReFsSuperblock("Primary", 0x1E, 16384, hdrSupb, Guid.NewGuid(), 0, 1, 0, 2, 0, 0x30, [chkp0Lcn, chkp1Lcn], emptyRef, true, ReFsChecksumAlgorithm.Crc64NvmeStandard, false, []);
        var chkp = new ReFsCheckpoint(0, chkp0Lcn, 16384, hdrChkp, 3, 14, 0, 0x30, 1, 1, emptyRef, true, ReFsChecksumAlgorithm.Crc64NvmeStandard, false, roots, []);
        var snap = new ReFsVolumeSnapshot(
            PartitionOffsetBytes: 0,
            PartitionLengthBytes: totalClusters * 4096,
            PrimaryVbr: vbr,
            BackupVbr: vbr,
            PrimarySuperblock: supb,
            BackupSuperblock1: supb,
            BackupSuperblock2: supb,
            Checkpoints: [chkp, chkp],
            ActiveCheckpoint: chkp,
            Trees: [],
            ContainerTable7: ctEntries,
            ContainerTable8: ctEntries,
            ContainerTablesMatch: true,
            TotalChecksumsVerified: 6,
            TotalChecksumsFailed: 0,
            ChecksumFailures: [],
            DiagnosticNotes: [],
            VisitedSystemTreeBands: new HashSet<ulong> { 0, oldContainers - 1 },
            Completeness: ReFsAuditCompleteness.ValidComplete,
            VisitedNonRebuiltSystemBands: new HashSet<ulong> { 0, oldContainers - 1 },
            AllSuperblocksConsistent: true);

        var dev = new MemoryVirtualBlockDevice(buf, 512);
        var reader = new ReFsVolumeReader(dev, 0, totalClusters * 4096);
        return (dev, reader, vbr, snap);
    }

    private static byte[] MakeTableDesc(int length)
    {
        var desc = new byte[length];
        BinaryPrimitives.WriteUInt32LittleEndian(desc.AsSpan(0, 4), (uint)length);
        return desc;
    }

    private static ReFsVbr MakeFakeVbr(ulong totalClusters) => new(
        SectorOffsetInVolume: 0,
        Signature: "ReFS",
        FsrsSignature: "FSRS",
        Length: 0x38,
        StoredChecksum: 0,
        ComputedChecksum: 0,
        TotalSectors: totalClusters * 8,
        BytesPerSector: 512,
        SectorsPerCluster: 8,
        MajorVersion: 3,
        MinorVersion: 14,
        VolumeSerialNumber: 0x7777,
        BytesPerContainer: 64UL * 1024 * 1024,
        RawBytes: []);

    private static byte[] BuildValidGptDiskBuffer(
        ulong totalSectors,
        Guid partGuid,
        ulong partStartLba,
        ulong partEndLba,
        Guid? secondPartGuid = null,
        ulong secondStartLba = 0,
        ulong secondEndLba = 0)
    {
        const uint sectorSize = 512;
        const uint numEntries = 128;
        const uint entrySize = 128;
        const ulong arraySectors = 32;
        var buf = new byte[totalSectors * sectorSize];

        // Protective MBR (LBA 0)
        buf[446 + 4] = 0xEE;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(446 + 8, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(446 + 12, 4), (uint)Math.Min(totalSectors - 1, uint.MaxValue));
        buf[510] = 0x55;
        buf[511] = 0xAA;

        // Partition array (128 * 128 = 16 KiB)
        var arr = new byte[numEntries * entrySize];
        var basicDataType = Guid.Parse("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
        basicDataType.TryWriteBytes(arr.AsSpan(0, 16));
        partGuid.TryWriteBytes(arr.AsSpan(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(32, 8), partStartLba);
        BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(40, 8), partEndLba);

        if (secondPartGuid.HasValue)
        {
            basicDataType.TryWriteBytes(arr.AsSpan(128, 16));
            secondPartGuid.Value.TryWriteBytes(arr.AsSpan(128 + 16, 16));
            BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(128 + 32, 8), secondStartLba);
            BinaryPrimitives.WriteUInt64LittleEndian(arr.AsSpan(128 + 40, 8), secondEndLba);
        }

        // Write Primary & Backup partition arrays
        Buffer.BlockCopy(arr, 0, buf, (int)(2 * sectorSize), arr.Length);
        var backupArrayLba = totalSectors - 1 - arraySectors;
        Buffer.BlockCopy(arr, 0, buf, (int)(backupArrayLba * sectorSize), arr.Length);

        var diskGuid = Guid.NewGuid();
        WriteGptHeader(buf, headerLba: 1, altLba: totalSectors - 1, firstUsable: 34, lastUsable: backupArrayLba - 1, diskGuid: diskGuid, arrayLba: 2, numEntries: numEntries, entrySize: entrySize);
        WriteGptHeader(buf, headerLba: totalSectors - 1, altLba: 1, firstUsable: 34, lastUsable: backupArrayLba - 1, diskGuid: diskGuid, arrayLba: backupArrayLba, numEntries: numEntries, entrySize: entrySize);
        RecomputeGptHeaderAndArrayCrcs(buf, totalSectors, isBackup: false);
        RecomputeGptHeaderAndArrayCrcs(buf, totalSectors, isBackup: true);
        return buf;
    }

    private static void WriteGptHeader(byte[] buf, ulong headerLba, ulong altLba, ulong firstUsable, ulong lastUsable, Guid diskGuid, ulong arrayLba, uint numEntries, uint entrySize)
    {
        var h = buf.AsSpan((int)(headerLba * 512), 512);
        "EFI PART"u8.CopyTo(h.Slice(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(8, 4), 0x00010000u);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(12, 4), 92u);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(24, 8), headerLba);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(32, 8), altLba);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(40, 8), firstUsable);
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(48, 8), lastUsable);
        diskGuid.TryWriteBytes(h.Slice(56, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(h.Slice(72, 8), arrayLba);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(80, 4), numEntries);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(84, 4), entrySize);
    }

    private static void RecomputeGptHeaderAndArrayCrcs(byte[] buf, ulong totalSectors, bool isBackup)
    {
        var headerLba = isBackup ? totalSectors - 1 : 1UL;
        var arrayLba = isBackup ? totalSectors - 33 : 2UL;
        var h = buf.AsSpan((int)(headerLba * 512), 92);
        var arrCrc = GptDiskParser.ComputeIeeeCrc32(buf.AsSpan((int)(arrayLba * 512), 128 * 128));
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(88, 4), arrCrc);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(16, 4), 0u);
        var hdrCrc = GptDiskParser.ComputeIeeeCrc32(h);
        BinaryPrimitives.WriteUInt32LittleEndian(h.Slice(16, 4), hdrCrc);
    }

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    private sealed class SimulatedCrashException(string hookName) : Exception($"Simulated crash at {hookName}");

    private sealed class MemoryVirtualBlockDevice(byte[] buffer, uint logicalSectorSize) : IVirtualBlockDevice
    {
        public byte[] RawBuffer => buffer;
        public ulong VirtualDiskSizeBytes => (ulong)buffer.Length;
        public uint LogicalSectorSizeBytes => logicalSectorSize;
        public uint PhysicalSectorSizeBytes => logicalSectorSize;
        public bool IsReadOnly => false;

        public void Read(ulong virtualOffset, Span<byte> destination)
        {
            buffer.AsSpan((int)virtualOffset, destination.Length).CopyTo(destination);
        }

        public void Write(ulong virtualOffset, ReadOnlySpan<byte> source)
        {
            source.CopyTo(buffer.AsSpan((int)virtualOffset, source.Length));
        }

        public void Flush() { }
        public void Dispose() { }
    }

    private sealed class StubRecoveryVhdxService : IVirtualDiskService
    {
        public VirtualDiskInfo GetInfo(string vhdxPath) => new(
            vhdxPath, VirtualDiskFormat.Vhdx, VirtualDiskAllocationType.Dynamic,
            128UL * 1024 * 1024, 4UL * 1024 * 1024, 4UL * 1024 * 1024, 32 * 1024 * 1024, 512, 4096,
            Guid.NewGuid(), Guid.NewGuid(), true, false, 0, null);
        public string? TryGetPhysicalPath(string vhdxPath) => null;
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => throw new NotSupportedException();
        public void Detach(string vhdxPath) { }
        public VirtualDiskCompactResult Compact(string vhdxPath, bool readOnlyMode = false) => throw new NotSupportedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newSizeBytes = null, bool unsafeVirtualSize = false, bool shrinkToMinimumSafeSize = false) => throw new NotSupportedException();
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotSupportedException();
        public string GetPhysicalPath(string vhdxPath) => throw new NotSupportedException();
    }
}
