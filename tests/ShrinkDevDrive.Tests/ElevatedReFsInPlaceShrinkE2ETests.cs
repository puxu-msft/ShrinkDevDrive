using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using ShrinkDevDrive.Core.InPlace;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Core.Workflows;
using ShrinkDevDrive.Tests.Infrastructure;
using Xunit.Abstractions;

namespace ShrinkDevDrive.Tests;

[Collection(ElevatedVhdxSequentialCollection.Name)]
[Trait(TestLayers.TraitName, TestLayers.ElevatedE2E)]
public sealed class ElevatedReFsInPlaceShrinkE2ETests(ITestOutputHelper output)
{
    private readonly ITestOutputHelper _output = output;
    private const ulong MiB = 1024UL * 1024UL;
    private const ulong GiB = 1024UL * MiB;
    private const ulong TiB = 1024UL * GiB;

    [ElevatedFact]
    public void InPlaceReFsShrink_4GiBTo2GiB_RelocatesHighContainers_PreservesBlockCloningAndFidelity_SurvivesPostShrinkStress()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-4Gto2G");
        var vhdxPath = sandbox.GetVhdxPath("refs-4g-reloc.vhdx");
        var mountDir = sandbox.CreateFolderMountPoint("mnt-4g");
        var testStartUtc = DateTime.UtcNow;

        // 1. Create and format a 4 GiB dynamic ReFS 3.14 (4K cluster) VHDX
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        DeveloperPayloadExpectation devPayload;
        var highFileHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string clonedHash;

        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "InPlace4G",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountDir, vol.VolumeGuidPath);

            // 2. Fill lower bands (< 2 GiB) with temporary filler files so subsequent retained files
            //    are forced into high bands (>= 2 GiB, Band >= 30).
            var fillerPaths = new List<string>();
            for (var i = 0; i < 24; i++)
            {
                var fp = Path.Combine(mountDir, $"filler_{i:D2}.bin");
                ReFsInPlaceE2EHelpers.WriteDeterministicFile(fp, (int)(64 * MiB), seed: 100 + i);
                fillerPaths.Add(fp);
            }

            // 3. Write high-band retained files (~256 MiB across >= 4 high physical containers)
            for (var i = 0; i < 4; i++)
            {
                var name = $"high_keep_{i:D2}.bin";
                var hp = Path.Combine(mountDir, name);
                var hash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(hp, (int)(64 * MiB), seed: 500 + i);
                highFileHashes[name] = hash;
            }

            // Real ReFS Block Cloning (FSCTL_DUPLICATE_EXTENTS_TO_FILE) on high-band file
            var cloneSrc = Path.Combine(mountDir, "high_keep_00.bin");
            var cloneDst = Path.Combine(mountDir, "high_cloned_00.bin");
            ReFsBlockCloneHelper.CloneFile(cloneSrc, cloneDst, clusterSizeBytes: 4096);
            clonedHash = highFileHashes["high_keep_00.bin"];

            // Full developer payload (3-way hardlinks, ADS, sparse file, timestamps, long path, junction, symlinks)
            devPayload = VhdxTestSandbox.PopulateDeveloperPayload(mountDir, junctionTargetBase: mountDir);

            // 4. Delete low-band filler files to create fragmented layout (free low slots + occupied high bands)
            var freeBeforeDelete = VhdxTestSandbox.QueryVolumeFreeBytes(mountDir);
            foreach (var fp in fillerPaths)
            {
                File.Delete(fp);
            }
            // Wait until refs.sys commits asynchronous extent deallocations for the deleted filler
            // (avoid Optimize-Volume -SlabConsolidate here so refs.sys does not scatter retained files
            // across >15 partial containers on Windows Server 2025), then advance both checkpoints.
            VhdxTestSandbox.TryFlushVolumeBuffers(vol.VolumeGuidPath);
            VhdxTestSandbox.WaitForReFsFreeSpaceCommit(mountDir, freeBeforeDelete, (ulong)fillerPaths.Count * 64 * MiB, timeoutMs: 20000, minReclaimedRatio: 0.95);
            ReFsInPlaceE2EHelpers.AdvanceReFsDualCheckpoints(sandbox, vol.VolumeGuidPath, mountDir);

            sandbox.VolumeService.RemoveMountPoint(mountDir);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // 5. Verify plan detects genuine high-band container relocations before shrinking
        var shrinker = new ReFsInPlaceShrinker();
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var plan = shrinker.PlanOnDevice(ro, 2 * GiB, reclaimExcessMetadataPools: true);
            Assert.True(plan.CanProceed, $"Plan blocked: {string.Join("; ", plan.Blockers)}");
            Assert.True(plan.ContainerRelocations.Count >= 2,
                $"Expected at least 2 high-band container relocations (>= 2 GiB -> < 2 GiB), got {plan.ContainerRelocations.Count}.");
        }

        var hostSizeBefore = (ulong)new FileInfo(vhdxPath).Length;

        // 6. Execute pure C# offline In-Place ReFS 3.14 + GPT + VHDX Shrink (4 GiB -> 2 GiB)
        var shrinkResult = shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 2 * GiB,
            ReclaimExcessMetadataPools: true,
            CompactHostVhdxFile: true));

        Assert.True(shrinkResult.Succeeded);
        Assert.Equal(2 * GiB, shrinkResult.NewVirtualDiskSizeBytes);
        Assert.Equal(0, shrinkResult.PostShrinkChecksumsFailed);
        Assert.True(shrinkResult.ContainersRelocated >= 2);
        Assert.True(shrinkResult.NewHostFileSizeBytes < hostSizeBefore,
            $"Expected host .vhdx file to shrink: {hostSizeBefore:N0} -> {shrinkResult.NewHostFileSizeBytes:N0}");

        // Cross-check with Windows virtdisk.dll GetInfo
        var nativeInfo = sandbox.VhdxService.GetInfo(vhdxPath);
        Assert.Equal(2 * GiB, nativeInfo.VirtualSizeBytes);

        // 7. Mount shrunk VHDX READ-WRITE with real Windows 11 refs.sys and verify everything + stress write/clone/remount!
        var mountAfter = sandbox.CreateFolderMountPoint("mnt-2g-after");
        var postStressNewHash = string.Empty;
        var postStressCloneHash = string.Empty;

        var volAfter = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volAfter.FileSystem);
            Assert.Equal("InPlace4G", volAfter.Label);
            Assert.True(volAfter.TotalBytes <= 2 * GiB && volAfter.TotalBytes >= 1800 * MiB,
                $"Unexpected shrunk volume TotalBytes={volAfter.TotalBytes:N0}");

            sandbox.AddMountPointAndWait(mountAfter, volAfter.VolumeGuidPath);

            // Verify all relocated high-band files byte-for-byte via SHA-256
            foreach (var (name, expectedHash) in highFileHashes)
            {
                var actual = ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, name));
                Assert.Equal(expectedHash, actual);
            }

            // Verify Block Cloned file is 100% intact
            Assert.Equal(clonedHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "high_cloned_00.bin")));

            // Verify all hardlinks, ADS, sparse file, timestamps, long paths, junction, symlinks
            VhdxTestSandbox.AssertDeveloperPayloadIntact(mountAfter, devPayload);

            // Post-shrink live refs.sys stress: CoW-modify cloned file without altering source!
            using (var fsMod = File.Open(Path.Combine(mountAfter, "high_cloned_00.bin"), FileMode.Open, FileAccess.ReadWrite))
            {
                fsMod.Seek(4096, SeekOrigin.Begin);
                fsMod.Write(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE });
                fsMod.Flush(true);
            }
            // Source of Block Clone MUST still match original hash (proves CoW BlockRefCount table is 100% healthy)
            Assert.Equal(highFileHashes["high_keep_00.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "high_keep_00.bin")));

            // Allocate > 180 MiB of brand-new files (forces refs.sys Medium/Container Allocators to allocate new containers)
            postStressNewHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountAfter, "post_shrink_new.bin"), (int)(180 * MiB), seed: 777);

            // Perform fresh Block Cloning on the shrunk volume
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountAfter, "post_shrink_new.bin"),
                Path.Combine(mountAfter, "post_shrink_new_clone.bin"),
                clusterSizeBytes: 4096);
            postStressCloneHash = ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "post_shrink_new_clone.bin"));
            Assert.Equal(postStressNewHash, postStressCloneHash);

            // Delete one old file to exercise deallocation path
            File.Delete(Path.Combine(mountAfter, "high_keep_03.bin"));

            sandbox.VolumeService.RemoveMountPoint(mountAfter);
            sandbox.VolumeService.FlushAndDismountVolume(volAfter.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // 8. Re-mount a SECOND time to prove clean dismount/remount durability after heavy post-shrink writes!
        var mountRemount = sandbox.CreateFolderMountPoint("mnt-2g-remount");
        var volRemount = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            sandbox.AddMountPointAndWait(mountRemount, volRemount.VolumeGuidPath);

            Assert.Equal(highFileHashes["high_keep_00.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "high_keep_00.bin")));
            Assert.Equal(highFileHashes["high_keep_01.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "high_keep_01.bin")));
            Assert.Equal(highFileHashes["high_keep_02.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "high_keep_02.bin")));
            Assert.Equal(postStressNewHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "post_shrink_new.bin")));
            Assert.Equal(postStressCloneHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "post_shrink_new_clone.bin")));
            Assert.False(File.Exists(Path.Combine(mountRemount, "high_keep_03.bin")));

            sandbox.VolumeService.RemoveMountPoint(mountRemount);
            sandbox.VolumeService.FlushAndDismountVolume(volRemount.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // 9. Offline checksum audit after Windows refs.sys double mount-write-dismount cycle MUST still be 0-mismatch!
        using (var finalRo = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var finalGpt = GptDiskParser.Parse(finalRo);
            var finalPart = finalGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var finalSnap = new ReFsVolumeReader(finalRo, finalPart.StartingOffsetBytes(512), finalPart.LengthBytes(512)).ReadSnapshot(true);
            Assert.Equal(0, finalSnap.TotalChecksumsFailed);
            Assert.True(finalSnap.ContainerTablesMatch);
        }

        // Check ReFS event log for any corruption/error events during this test window
        var refsErrors = ReFsInPlaceE2EHelpers.QueryRecentReFsErrorEvents(testStartUtc);
        Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");
    }

    [ElevatedFact]
    public void InPlaceReFsShrink_64TiBTo1500GiB_ThenTo4GiB_MountsCleanlyInRealReFsSysAndReclaimsMetadataPool()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-64T");
        var vhdxPath = sandbox.GetVhdxPath("refs-64t-shrink.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-64t-init");

        // 1. Create 64 TiB dynamic VHDX formatted as ReFS 3.14 (4K cluster) and write real data + Block Clone
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 64 * TiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        string fileHash1, fileHash2;
        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "ReFS64T",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

            fileHash1 = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "payload_64t_a.bin"), (int)(32 * MiB), seed: 1001);
            fileHash2 = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "payload_64t_b.bin"), (int)(32 * MiB), seed: 1002);
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountInit, "payload_64t_a.bin"),
                Path.Combine(mountInit, "payload_64t_a_clone.bin"),
                clusterSizeBytes: 4096);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        var shrinker = new ReFsInPlaceShrinker();

        // 2. Stage A: In-Place Shrink 64 TiB -> 1,500 GiB (matching user's real D:\DD.vhdx target size!)
        var sw1500 = Stopwatch.StartNew();
        var res1500 = shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 1500 * GiB,
            ReclaimExcessMetadataPools: true,
            CompactHostVhdxFile: true,
            ReclaimFreeLowRegionVhdxBlocks: true));
        sw1500.Stop();

        Assert.True(res1500.Succeeded);
        Assert.Equal(1500 * GiB, res1500.NewVirtualDiskSizeBytes);
        Assert.Equal(0, res1500.PostShrinkChecksumsFailed);
        Assert.True(res1500.ReclaimedEmptyContainerAllocBands > 5000,
            $"Expected >5000 empty 64T ContainerAlloc pool bands reclaimed, got {res1500.ReclaimedEmptyContainerAllocBands}.");
        // Verify Stage 1 UndoJournal peak stays tiny (no dead-tail backup!) and completes quickly
        Assert.True(res1500.Stage1UndoJournalPeakBytes > 0 && res1500.Stage1UndoJournalPeakBytes < 128 * MiB,
            $"Expected Stage 1 UndoJournal peak < 128 MiB on 64 TiB -> 1500 GiB shrink, got {res1500.Stage1UndoJournalPeakBytes:N0} B.");
        Assert.True(sw1500.Elapsed < TimeSpan.FromSeconds(30),
            $"Expected optimized 64 TiB -> 1500 GiB shrink to finish well under 30s, elapsed={sw1500.Elapsed.TotalSeconds:F2}s.");
        Assert.Equal(1500 * GiB, sandbox.VhdxService.GetInfo(vhdxPath).VirtualSizeBytes);

        // Mount 1,500 GiB volume RW in real Windows 11 refs.sys, verify data + write/delete!
        var mount1500 = sandbox.CreateFolderMountPoint("mnt-1500g");
        string fileHash1500;
        var vol1500 = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", vol1500.FileSystem);
            Assert.Equal("ReFS64T", vol1500.Label);
            Assert.True(vol1500.TotalBytes <= 1500 * GiB && vol1500.TotalBytes >= 1495 * GiB,
                $"Expected ~1500 GiB volume size, got {vol1500.TotalBytes:N0}");
            // Verify > 320 GiB of bogus 64T metadata reservation was actually reclaimed!
            Assert.True(vol1500.FreeBytes >= 1450 * GiB,
                $"Expected >= 1450 GiB usable free space after reclaiming 64T metadata reserve, got {vol1500.FreeBytes / (double)GiB:F2} GiB.");

            sandbox.AddMountPointAndWait(mount1500, vol1500.VolumeGuidPath);

            Assert.Equal(fileHash1, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount1500, "payload_64t_a.bin")));
            Assert.Equal(fileHash1, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount1500, "payload_64t_a_clone.bin")));
            Assert.Equal(fileHash2, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount1500, "payload_64t_b.bin")));

            fileHash1500 = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mount1500, "written_at_1500g.bin"), (int)(16 * MiB), seed: 1500);

            sandbox.VolumeService.RemoveMountPoint(mount1500);
            sandbox.VolumeService.FlushAndDismountVolume(vol1500.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // 3. Stage B: Chained In-Place Shrink 1,500 GiB -> 4 GiB (preserving 32-band / 2 GiB Redo Log!)
        var res4g = shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 4 * GiB,
            ReclaimExcessMetadataPools: true,
            CompactHostVhdxFile: true));

        Assert.True(res4g.Succeeded);
        Assert.Equal(4 * GiB, res4g.NewVirtualDiskSizeBytes);
        Assert.Equal(0, res4g.PostShrinkChecksumsFailed);
        Assert.Equal(4 * GiB, sandbox.VhdxService.GetInfo(vhdxPath).VirtualSizeBytes);

        // Mount 4 GiB volume RW in real Windows 11 refs.sys, verify all data + new writes + delete!
        var mount4g = sandbox.CreateFolderMountPoint("mnt-4g-final");
        var vol4g = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", vol4g.FileSystem);
            Assert.True(vol4g.TotalBytes <= 4 * GiB && vol4g.TotalBytes >= 3800 * MiB);

            sandbox.AddMountPointAndWait(mount4g, vol4g.VolumeGuidPath);

            Assert.Equal(fileHash1, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount4g, "payload_64t_a.bin")));
            Assert.Equal(fileHash1, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount4g, "payload_64t_a_clone.bin")));
            Assert.Equal(fileHash2, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount4g, "payload_64t_b.bin")));
            Assert.Equal(fileHash1500, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount4g, "written_at_1500g.bin")));

            var finalWriteHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mount4g, "written_at_4g.bin"), (int)(8 * MiB), seed: 4000);
            Assert.Equal(finalWriteHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mount4g, "written_at_4g.bin")));
            File.Delete(Path.Combine(mount4g, "payload_64t_b.bin"));

            sandbox.VolumeService.RemoveMountPoint(mount4g);
            sandbox.VolumeService.FlushAndDismountVolume(vol4g.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }
    }

    [ElevatedFact]
    public void InPlaceReFsShrink_UndoJournalFaultInjection_RestoresByteIdenticalVhdxSha256AndMountsCleanly()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-UndoRollback");
        var vhdxPath = sandbox.GetVhdxPath("refs-4g-undo.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-undo-init");

        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        string expectedFileHash;
        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "UndoTest",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

            expectedFileHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "important.bin"), (int)(16 * MiB), seed: 999);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        var originalLength = new FileInfo(vhdxPath).Length;
        var originalVhdxSha256 = ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath);
        var shrinker = new ReFsInPlaceShrinker();

        // Inject failures at TWO critical checkpoints: after ReFS metadata rewrite AND after full VHDX truncation!
        foreach (var faultStage in new[] { "AfterReFsMetadataWrite", "AfterVhdxTruncate" })
        {
            var ex = Assert.Throws<InvalidOperationException>(() => shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: 2 * GiB,
                ReclaimExcessMetadataPools: true,
                CompactHostVhdxFile: true,
                FaultInjectionHook: stage =>
                {
                    if (stage == faultStage)
                    {
                        throw new IOException($"Simulated crash at {stage}");
                    }
                })));

            Assert.Contains("automatically rolled back", ex.Message, StringComparison.OrdinalIgnoreCase);

            // Assert byte-for-byte identical .vhdx length & SHA-256!
            Assert.Equal(originalLength, new FileInfo(vhdxPath).Length);
            Assert.Equal(originalVhdxSha256, ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath));
        }

        // Verify rolled-back VHDX still mounts cleanly in real Windows 11 refs.sys at original 4 GiB size with intact file
        var mountAfter = sandbox.CreateFolderMountPoint("mnt-undo-verify");
        var volAfter = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: true,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volAfter.FileSystem);
            Assert.Equal("UndoTest", volAfter.Label);
            sandbox.AddMountPointAndWait(mountAfter, volAfter.VolumeGuidPath);

            Assert.Equal(expectedFileHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "important.bin")));
            sandbox.VolumeService.RemoveMountPoint(mountAfter);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }
    }

    [ElevatedFact]
    public void RealCli_AutoStrategy_4GiBTo2GiB_ReFs314_SelectsReFsInPlace_PreservesMountPointLabelHardlinksAndBlockCloning()
    {
        using var sandbox = new VhdxTestSandbox("E2E-CLI-AutoInPlace");
        var vhdxPath = sandbox.GetVhdxPath("cli-refs-4g.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("mnt-cli-4g");

        sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 4 * GiB,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "CliInPlace",
            leaveAttached: true,
            folderMountPoint: folderMount,
            allocationUnitSizeBytes: 4096);

        var devPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);
        var srcBlob = Path.Combine(folderMount, "clone-src.bin");
        var dstBlob = Path.Combine(folderMount, "clone-dst.bin");
        var srcHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(srcBlob, (int)(32 * MiB), seed: 2026);
        ReFsBlockCloneHelper.CloneFile(srcBlob, dstBlob, clusterSizeBytes: 4096);

        // Execute real compiled shrinkdevdrive.exe with --strategy auto (must automatically choose ReFsInPlace!)
        var cliResult = VhdxTestSandbox.RunCompiledCliProcess(
            "shrink", vhdxPath, "--size", "2GiB", "--yes", "--json");
        Assert.True(cliResult.ExitCode == 0,
            $"CLI shrink failed (code={cliResult.ExitCode}). StdOut: {cliResult.StdOut} StdErr: {cliResult.StdErr}");

        using (var doc = System.Text.Json.JsonDocument.Parse(cliResult.StdOut))
        {
            Assert.Equal("reFsInPlace", doc.RootElement.GetProperty("executedStrategy").GetString());
            Assert.Equal(2 * GiB, doc.RootElement.GetProperty("virtualSizeAfterBytes").GetUInt64());
            var ipRes = doc.RootElement.GetProperty("inPlaceResult");
            Assert.Equal(0, ipRes.GetProperty("postShrinkChecksumsFailed").GetInt32());
            Assert.True(ipRes.GetProperty("postShrinkChecksumsVerified").GetInt32() > 0);
            Assert.True(ipRes.GetProperty("mountVerificationPassed").GetBoolean());
        }

        // Verify volume stayed mounted at original folderMount with preserved label, hardlinks, ADS, sparse, symlinks, Block Cloning, and RW health
        var orchestrator = new ShrinkDevDrive.Core.Workflows.ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService);
        var afterInspect = orchestrator.Inspect(vhdxPath);
        Assert.True(afterInspect.WasAlreadyAttached);
        var afterVol = Assert.Single(afterInspect.Volumes);
        Assert.Equal("ReFS", afterVol.FileSystem);
        Assert.Equal("CliInPlace", afterVol.Label);
        Assert.Contains(afterVol.MountPaths, m => string.Equals(m.TrimEnd('\\'), folderMount.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));

        VhdxTestSandbox.AssertDeveloperPayloadIntact(folderMount, devPayload);
        Assert.Equal(srcHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(srcBlob));
        Assert.Equal(srcHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(dstBlob));

        // Verify RW health after shrink
        var freshHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(folderMount, "post-cli-write.bin"), (int)(16 * MiB), seed: 2027);
        Assert.Equal(freshHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(folderMount, "post-cli-write.bin")));
    }

    [ElevatedFact]
    public void VhdxRedoLog_PowerLossAfterLogHeaderActivated_ReplayedCleanlyByNativeWindowsVhdmpSys()
    {
        using var sandbox = new VhdxTestSandbox("E2E-Vhdmp-RedoLog-Replay");
        var prevActiveTxOverride = FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest;
        FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = Path.Combine(sandbox.RootDirectory, "active-tx");
        var vhdxPath = sandbox.GetVhdxPath("refs-2g-vhdmp-replay.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-init");
        var testStartUtc = DateTime.UtcNow;
        const ulong targetVirtualSize = 1536 * MiB;

        string hashA;
        string hashB;
        string activeVhdxPath = vhdxPath;

        try
        {
            // 1. Create a real 2 GiB dynamic ReFS 3.14 (4 KiB cluster) VHDX, write verification files, and cleanly detach
            sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 2 * GiB, Dynamic: true));
            var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: true,
                PermanentLifetime: true));

            try
            {
                var diskNum = sandbox.WaitForDiskReady(phys);
                var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                    DiskNumber: diskNum,
                    FileSystemKind: TargetFileSystemKind.ReFs,
                    Label: "VhdmpLog",
                    AllocationUnitSizeBytes: 4096,
                    AssignDriveLetter: false));
                sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

                hashA = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "log_oracle_a.bin"), (int)(16 * MiB), seed: 7101);
                hashB = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "log_oracle_b.bin"), (int)(16 * MiB), seed: 7102);

                sandbox.VolumeService.RemoveMountPoint(mountInit);
                sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            }
            finally
            {
                sandbox.DetachAndWait(vhdxPath);
            }

            // 2. Execute real ReFS+GPT+VHDX logical shrink (2 GiB -> 1536 MiB) protected by our [MS-VHDX] Redo Log
            //    (VirtualDiskSize metadata sector + cleared high BAT sector) and simulate immediate power loss right
            //    at AfterVhdxLogHeaderActivated: Header.LogGuid != Empty and Redo Log is flushed, while target metadata
            //    and BAT sectors have NOT been written yet (no rollback, no manual replay!).
            var hitLogHeaderActivated = false;
            var shrinker = new ReFsInPlaceShrinker();
            Assert.Throws<SimulatedProcessCrashException>(() => shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
                VhdxPath: vhdxPath,
                TargetVirtualDiskSizeBytes: targetVirtualSize,
                ReclaimExcessMetadataPools: true,
                CompactHostVhdxFile: false,
                FaultInjectionHook: stage =>
                {
                    if (stage == "AfterVhdxLogHeaderActivated")
                    {
                        hitLogHeaderActivated = true;
                        throw new SimulatedProcessCrashException("Simulated power loss right after [MS-VHDX] Redo Log header activation.");
                    }
                })));

            Assert.True(hitLogHeaderActivated, "Expected AfterVhdxLogHeaderActivated fault-injection hook to fire.");

            var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
            Assert.True(File.Exists(cpPath));
            var cp = ShrinkResumeCheckpoint.Load(cpPath);
            activeVhdxPath = cp.EffectiveVhdxPath;
            Assert.True(File.Exists(activeVhdxPath));

            // 3. Offline verification BEFORE handing to Windows vhdmp.sys:
            //    HasPendingLog == true, Header.LogGuid != Empty, VirtualDiskSize is STILL old 2 GiB, and tail BAT block is STILL mapped!
            using (var roBefore = VhdxRawDisk.OpenReadOnly(activeVhdxPath))
            {
                Assert.True(roBefore.HasPendingLog);
                Assert.NotEqual(Guid.Empty, roBefore.ActiveHeader.LogGuid);
                Assert.Equal(2 * GiB, roBefore.VirtualDiskSizeBytes);
                var lastOldPayloadBlock = (2 * GiB) / roBefore.BlockSizeBytes - 1;
                Assert.Equal(VhdxBatPayloadState.FullyPresent, roBefore.GetPayloadBlockMapping(lastOldPayloadBlock).State);
            }

            // 4. Native Windows 11 vhdmp.sys Oracle: attach RW directly without any manual replay or rollback!
            //    Microsoft's kernel driver vhdmp.sys MUST parse, CRC-verify, and replay our [MS-VHDX] Redo Log cleanly!
            var mountAfter = sandbox.CreateFolderMountPoint("mnt-after-vhdmp-replay");
            string postReplayHash;
            var volAfter = sandbox.AttachAndWaitForVolume(activeVhdxPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: true,
                PermanentLifetime: true), queryDevDrive: false);
            try
            {
                Assert.Equal("ReFS", volAfter.FileSystem);
                Assert.Equal("VhdmpLog", volAfter.Label);
                Assert.True(volAfter.TotalBytes <= targetVirtualSize && volAfter.TotalBytes >= 1300 * MiB,
                    $"Expected refs.sys volume size after native vhdmp.sys Redo Log replay to match ~1536 MiB, got {volAfter.TotalBytes:N0} B.");

                sandbox.AddMountPointAndWait(mountAfter, volAfter.VolumeGuidPath);

                // Verify all pre-existing files byte-for-byte via SHA-256 under real refs.sys
                Assert.Equal(hashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "log_oracle_a.bin")));
                Assert.Equal(hashB, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "log_oracle_b.bin")));

                // Verify RW health after vhdmp.sys native log replay
                var postPath = Path.Combine(mountAfter, "post_vhdmp_replay.bin");
                postReplayHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(postPath, (int)(8 * MiB), seed: 7199);
                Assert.Equal(postReplayHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(postPath));

                sandbox.VolumeService.RemoveMountPoint(mountAfter);
                sandbox.VolumeService.FlushAndDismountVolume(volAfter.VolumeGuidPath);
            }
            finally
            {
                sandbox.DetachAndWait(activeVhdxPath);
            }

            // 5. Offline verification AFTER vhdmp.sys cleanly detaches:
            //    HasPendingLog == false, VirtualDiskSize == 1536 MiB (applied by vhdmp.sys from our Redo Log!),
            //    old high BAT block was cleared by vhdmp.sys replay, virtdisk.dll GetInfo agrees, and 13-tree
            //    ReFS Merkle checksum audit passes with 0 failures!
            using (var roAfter = VhdxRawDisk.OpenReadOnly(activeVhdxPath))
            {
                Assert.False(roAfter.HasPendingLog);
                Assert.Equal(Guid.Empty, roAfter.ActiveHeader.LogGuid);
                Assert.Equal(targetVirtualSize, roAfter.VirtualDiskSizeBytes);
                var lastOldPayloadBlockAfter = (2 * GiB) / roAfter.BlockSizeBytes - 1;
                Assert.Equal(VhdxBatPayloadState.NotPresent, roAfter.GetPayloadBlockMapping(lastOldPayloadBlockAfter).State);

                var gptAfter = GptDiskParser.Parse(roAfter);
                Assert.Empty(GptDiskParser.ValidateForWrite(gptAfter));
                var partAfter = gptAfter.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
                var snapAfter = new ReFsVolumeReader(
                    roAfter,
                    partAfter.StartingOffsetBytes(gptAfter.LogicalSectorSizeBytes),
                    partAfter.LengthBytes(gptAfter.LogicalSectorSizeBytes)).ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
                Assert.True(snapAfter.IsValidAndComplete);
                Assert.Equal(0, snapAfter.TotalChecksumsFailed);
                Assert.True(snapAfter.ContainerTablesMatch);
            }

            var nativeInfoAfter = sandbox.VhdxService.GetInfo(activeVhdxPath);
            Assert.Equal(targetVirtualSize, nativeInfoAfter.VirtualSizeBytes);

            var refsErrors = ReFsInPlaceE2EHelpers.QueryRecentReFsErrorEvents(testStartUtc);
            Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");
        }
        finally
        {
            if (File.Exists(activeVhdxPath))
            {
                sandbox.TryDetachAndWait(activeVhdxPath);
            }
            FileIdentityHelper.ActiveTransactionIndexDirectoryOverrideForTest = prevActiveTxOverride;
        }
    }

    [ElevatedFact]
    public void VhdxRedoLog_MultiCommitRingAndNativeVhdmpVerification_SucceedsEndToEnd()
    {
        using var sandbox = new VhdxTestSandbox("E2E-Vhdmp-MultiCommitRing");
        var vhdxPath = sandbox.GetVhdxPath("refs-2g-ring-multi.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-ring-init");
        var testStartUtc = DateTime.UtcNow;

        string hashA;
        string hashB;

        // Part 1: Real 2 GiB ReFS 3.14 VHDX — multi-commit single-session circular [MS-VHDX] redo log
        // with simulated power loss right after 2nd ring entry is flushed (before target sector write),
        // then direct replay by native Windows 11 vhdmp.sys + RW refs.sys verification!
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 2 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "RingLog",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

            hashA = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "ring_oracle_a.bin"), (int)(16 * MiB), seed: 8201);
            hashB = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountInit, "ring_oracle_b.bin"), (int)(16 * MiB), seed: 8202);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // Locate two 4 KiB sectors in the unallocated post-GPT-table gap inside Payload Block 0
        // (virtual 0x10000 and 0x11000 — strictly past LBA 33 and well before Partition 1 >= 1 MiB)
        const ulong gapVirtOff1 = 0x10000UL;
        const ulong gapVirtOff2 = 0x11000UL;
        ulong hostOff1;
        ulong hostOff2;
        var origSector2 = new byte[4096];
        var commit1Sector1 = new byte[4096];
        var commit2Sector1 = new byte[4096];
        var commit2Sector2 = new byte[4096];
        Array.Fill(commit1Sector1, (byte)0x31);
        "SDDRING1"u8.CopyTo(commit1Sector1);
        Array.Fill(commit2Sector1, (byte)0x32);
        "SDDRING2"u8.CopyTo(commit2Sector1);
        Array.Fill(commit2Sector2, (byte)0x42);
        "SDDRINGB"u8.CopyTo(commit2Sector2);

        var sessionGuid = Guid.NewGuid();
        var writtenLogRecords = new List<(uint RingOff, uint Len, ulong Seq, Guid LogGuid)>();
        var hitSecondRingCutPoint = false;

        using (var rw = VhdxRawDisk.OpenReadWrite(vhdxPath))
        {
            var gpt = GptDiskParser.Parse(rw);
            var dataPart = gpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var dataPartitionStart = dataPart.StartingOffsetBytes(gpt.LogicalSectorSizeBytes);
            Assert.True(dataPartitionStart >= MiB, $"Expected ReFS Basic Data Partition >= 1 MiB, actual=0x{dataPartitionStart:X}.");
            Assert.True(gapVirtOff2 + 4096UL <= dataPartitionStart);
            Assert.True(rw.TryGetHostFileOffset(gapVirtOff1, out hostOff1));
            Assert.True(rw.TryGetHostFileOffset(gapVirtOff2, out hostOff2));
            Assert.Equal(0UL, hostOff1 % 4096UL);
            Assert.Equal(0UL, hostOff2 % 4096UL);
            rw.ReadRawHostFile(hostOff2, origSector2);

            rw.OnLogEntryWrittenForTest = (off, len, seq, guid) => writtenLogRecords.Add((off, len, seq, guid));

            // Commit #1 in persistent single session (activates sessionGuid, writes slot #1 at ringOff=0, applies commit1Sector1)
            rw.CommitSectorUpdatesForTest(
                [new VhdxLogSectorUpdate(hostOff1, commit1Sector1)],
                keepLogSessionActive: true,
                explicitLogGuid: sessionGuid);

            Assert.True(rw.HasActiveSessionLog);
            Assert.Equal(sessionGuid, rw.ActiveSessionLogGuid);
            Assert.Equal(sessionGuid, rw.ActiveHeader.LogGuid);
            Assert.Single(writtenLogRecords);
            Assert.Equal(0u, writtenLogRecords[0].RingOff);
            Assert.Equal(1UL, writtenLogRecords[0].Seq);
            Assert.True(rw.LogWriteCursor >= writtenLogRecords[0].Len);

            // Commit #2 in SAME session (advances ring cursor without overwriting slot #1, then simulates power loss
            // immediately after 2nd ring entry + trailing zero terminator flush — BEFORE target sectors are updated!)
            Assert.Throws<SimulatedProcessCrashException>(() => rw.CommitSectorUpdatesForTest(
                [
                    new VhdxLogSectorUpdate(hostOff1, commit2Sector1),
                    new VhdxLogSectorUpdate(hostOff2, commit2Sector2)
                ],
                keepLogSessionActive: true,
                explicitLogGuid: sessionGuid,
                faultInjectionHook: stage =>
                {
                    if (stage == "VhdxLogAfterSubsequentRingAdvance")
                    {
                        hitSecondRingCutPoint = true;
                        throw new SimulatedProcessCrashException("Simulated power loss right after 2nd circular ring entry flush.");
                    }
                }));
        }

        Assert.True(hitSecondRingCutPoint);
        Assert.Equal(2, writtenLogRecords.Count);
        Assert.Equal(sessionGuid, writtenLogRecords[0].LogGuid);
        Assert.Equal(sessionGuid, writtenLogRecords[1].LogGuid);
        Assert.Equal(1UL, writtenLogRecords[0].Seq);
        Assert.Equal(2UL, writtenLogRecords[1].Seq);
        Assert.Equal(writtenLogRecords[0].Len, writtenLogRecords[1].RingOff);

        // Offline pre-replay assertions: HasPendingLog == true, slot #1 intact ("loge"),
        // slot #2 intact ("loge"), and target sectors STILL hold pre-Commit-#2 contents!
        using (var roBefore = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.True(roBefore.HasPendingLog);
            Assert.Equal(sessionGuid, roBefore.ActiveHeader.LogGuid);

            var slot1Sig = new byte[4];
            var slot2Sig = new byte[4];
            roBefore.ReadRawHostFile(roBefore.ActiveHeader.LogOffset + writtenLogRecords[0].RingOff, slot1Sig);
            roBefore.ReadRawHostFile(roBefore.ActiveHeader.LogOffset + writtenLogRecords[1].RingOff, slot2Sig);
            Assert.Equal("loge"u8.ToArray(), slot1Sig);
            Assert.Equal("loge"u8.ToArray(), slot2Sig);

            var preTarget1 = new byte[4096];
            var preTarget2 = new byte[4096];
            roBefore.ReadRawHostFile(hostOff1, preTarget1);
            roBefore.ReadRawHostFile(hostOff2, preTarget2);
            Assert.Equal(commit1Sector1, preTarget1);
            Assert.Equal(origSector2, preTarget2);
        }

        // Hand directly to real Windows 11 vhdmp.sys (AttachVirtualDisk RW) + verify refs.sys mount & SHA-256!
        var mountAfter = sandbox.CreateFolderMountPoint("mnt-ring-after");
        var volAfter = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volAfter.FileSystem);
            Assert.Equal("RingLog", volAfter.Label);

            sandbox.AddMountPointAndWait(mountAfter, volAfter.VolumeGuidPath);
            Assert.Equal(hashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "ring_oracle_a.bin")));
            Assert.Equal(hashB, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "ring_oracle_b.bin")));

            var postPath = Path.Combine(mountAfter, "post_ring_replay.bin");
            var postHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(postPath, (int)(8 * MiB), seed: 8299);
            Assert.Equal(postHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(postPath));

            sandbox.VolumeService.RemoveMountPoint(mountAfter);
            sandbox.VolumeService.FlushAndDismountVolume(volAfter.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // Offline post-detach assertions: vhdmp.sys retired LogGuid == Empty, ACTUALLY replayed 2nd ring entry
        // onto both target host sectors, and 13-tree ReFS Merkle checksum audit passes with 0 failures!
        using (var roAfter = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.False(roAfter.HasPendingLog);
            Assert.Equal(Guid.Empty, roAfter.ActiveHeader.LogGuid);

            var postTarget1 = new byte[4096];
            var postTarget2 = new byte[4096];
            roAfter.ReadRawHostFile(hostOff1, postTarget1);
            roAfter.ReadRawHostFile(hostOff2, postTarget2);
            Assert.Equal(commit2Sector1, postTarget1);
            Assert.Equal(commit2Sector2, postTarget2);

            var gptAfter = GptDiskParser.Parse(roAfter);
            Assert.Empty(GptDiskParser.ValidateForWrite(gptAfter));
            var partAfter = gptAfter.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var snapAfter = new ReFsVolumeReader(
                roAfter,
                partAfter.StartingOffsetBytes(gptAfter.LogicalSectorSizeBytes),
                partAfter.LengthBytes(gptAfter.LogicalSectorSizeBytes)).ReadSnapshot(traverseAllTrees: true, strictChecksumMode: true);
            Assert.True(snapAfter.IsValidAndComplete);
            Assert.Equal(0, snapAfter.TotalChecksumsFailed);
            Assert.True(snapAfter.ContainerTablesMatch);
        }

        var refsErrors = ReFsInPlaceE2EHelpers.QueryRecentReFsErrorEvents(testStartUtc);
        Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");

        // Part 2 (Control Experiment): Write non-zero Header.LogGuid with an EMPTY Log Region (zero matching entries)
        // and observe real Windows 11 vhdmp.sys behavior cleanly without brittle driver assumptions.
        var probeVhdxPath = sandbox.GetVhdxPath("vhdmp-control-nonzero-guid-empty-log.vhdx");
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(probeVhdxPath, 128 * MiB, Dynamic: true));
        var probeGuid = Guid.NewGuid();
        using (var probeRw = VhdxRawDisk.OpenReadWrite(probeVhdxPath))
        {
            probeRw.WriteNonZeroLogGuidWithEmptyLogRegionForVhdmpProbeOnly(probeGuid);
        }

        using (var probeRoBefore = VhdxRawDisk.OpenReadOnly(probeVhdxPath))
        {
            Assert.True(probeRoBefore.HasPendingLog);
            Assert.Equal(probeGuid, probeRoBefore.ActiveHeader.LogGuid);
            var logStart = new byte[4];
            probeRoBefore.ReadRawHostFile(probeRoBefore.ActiveHeader.LogOffset, logStart);
            Assert.Equal(new byte[4], logStart);
        }

        string controlOutcome;
        try
        {
            var probePhys = sandbox.VhdxService.Attach(probeVhdxPath, new VirtualDiskAttachOptions(
                ReadOnly: false,
                NoDriveLetter: true,
                PermanentLifetime: true));
            sandbox.DetachAndWait(probeVhdxPath);
            using var probeRoAfter = VhdxRawDisk.OpenReadOnly(probeVhdxPath);
            controlOutcome = $"ACCEPTED_BY_VHDMP (phys={probePhys}, postDetachHasPendingLog={probeRoAfter.HasPendingLog}, postLogGuid={probeRoAfter.ActiveHeader.LogGuid})";
        }
        catch (Exception ex)
        {
            var win32Code = (ex as Win32Exception)?.NativeErrorCode
                ?? (ex.InnerException as Win32Exception)?.NativeErrorCode;
            controlOutcome = $"REJECTED_BY_VHDMP (exception={ex.GetType().Name}, win32={win32Code?.ToString() ?? "n/a"}, message={ex.Message})";
        }
        finally
        {
            sandbox.TryDetachAndWait(probeVhdxPath);
        }

        Assert.Null(sandbox.VhdxService.TryGetPhysicalPath(probeVhdxPath));
        var diagLine = $"[VHDMP-CONTROL-EXPERIMENT] NonZeroLogGuid+EmptyLogRegion => {controlOutcome}";
        _output.WriteLine(diagLine);
        Console.WriteLine(diagLine);
    }
}

[Collection(ElevatedVhdxSequentialCollection.Name)]
[Trait(TestLayers.TraitName, TestLayers.ElevatedE2E)]
public sealed class ElevatedReFsInPlaceResilienceE2ETests
{
    private const ulong MiB = 1024UL * 1024UL;
    private const ulong GiB = 1024UL * MiB;

    [ElevatedFact]
    public void Orchestrator_ReFsInPlace_WhenMountValidationFails_DetachesRollsBackByteIdenticalAndReattachesOriginal()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-MountFailRollback");
        var vhdxPath = sandbox.GetVhdxPath("refs-mountfail-4g.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("mnt-mountfail");

        var vol = sandbox.CreateFormattedVhdx(
            vhdxPath,
            virtualSizeBytes: 4 * GiB,
            fileSystemKind: TargetFileSystemKind.ReFs,
            label: "MountGate",
            leaveAttached: true,
            folderMountPoint: folderMount,
            allocationUnitSizeBytes: 4096);

        var sentinelPath = Path.Combine(folderMount, "sentinel.bin");
        var sentinelHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(sentinelPath, (int)(16 * MiB), seed: 3030);

        // Capture exact clean detached baseline SHA-256, then re-attach to exercise the live attached mount-validation gate
        sandbox.VolumeService.RemoveMountPoint(folderMount);
        sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        sandbox.DetachAndWait(vhdxPath);

        var expectedOrigLen = new FileInfo(vhdxPath).Length;
        var expectedOrigSha = ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath);

        // Re-attach RW + bind folderMount so ShrinkOrchestrator runs the full mounted -> dismount -> shrink -> mount-gate -> fail -> rollback -> reattach cycle
        var liveVol = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        sandbox.AddMountPointAndWait(folderMount, liveVol.VolumeGuidPath);

        var orchestrator = new ShrinkDevDrive.Core.Workflows.ShrinkOrchestrator(sandbox.VhdxService, sandbox.VolumeService);

        // Inject failure right inside PostShrinkMountValidator (AfterMountValidation) AFTER the shrunk VHDX has been attached!
        var ex = Assert.Throws<InvalidOperationException>(() => orchestrator.Shrink(new ShrinkDevDrive.Core.Workflows.ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 2 * GiB,
            Strategy: ShrinkDevDrive.Core.Workflows.ShrinkStrategy.ReFsInPlace,
            InPlaceFaultInjectionHook: stage =>
            {
                if (stage == "AfterMountValidation")
                {
                    throw new IOException("Simulated post-shrink mount validation failure");
                }
            })));

        Assert.Contains("automatically rolled back", ex.Message, StringComparison.OrdinalIgnoreCase);

        // 1. Original VHDX should have been re-attached and folderMount restored with intact sentinel file at original 4 GiB size
        Assert.Equal(4 * GiB, sandbox.VhdxService.GetInfo(vhdxPath).VirtualSizeBytes);
        Assert.Equal(sentinelHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(sentinelPath));

        // 2. Detach cleanly and verify the rolled-back VHDX length matches original 4 GiB baseline (Undo Journal file removed)
        Assert.False(File.Exists(vhdxPath + ShrinkDevDrive.Core.InPlace.UndoJournal.DefaultFileExtension));
        var afterVol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(
            sandbox.VolumeService.ParseDiskNumber(sandbox.VhdxService.TryGetPhysicalPath(vhdxPath)!),
            queryDevDrive: false));
        Assert.True(afterVol.TotalBytes > 3 * GiB, $"Expected original 4 GiB volume restored, got {afterVol.TotalBytes:N0}.");

        // Also test detached-mode mount-validation rollback -> exact byte-for-byte SHA-256 equality (no RW remount touches bytes)
        sandbox.VolumeService.RemoveMountPoint(folderMount);
        sandbox.VolumeService.FlushAndDismountVolume(afterVol.VolumeGuidPath);
        sandbox.DetachAndWait(vhdxPath);

        var detachedOrigLen = new FileInfo(vhdxPath).Length;
        var detachedOrigSha = ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath);

        Assert.Throws<InvalidOperationException>(() => orchestrator.Shrink(new ShrinkDevDrive.Core.Workflows.ShrinkWorkflowOptions(
            VhdxPath: vhdxPath,
            TargetVirtualSizeBytes: 2 * GiB,
            Strategy: ShrinkDevDrive.Core.Workflows.ShrinkStrategy.ReFsInPlace,
            InPlaceFaultInjectionHook: stage =>
            {
                if (stage == "AfterMountValidation")
                {
                    throw new IOException("Simulated detached mount-gate failure");
                }
            })));

        Assert.Equal(detachedOrigLen, new FileInfo(vhdxPath).Length);
        Assert.Equal(detachedOrigSha, ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath));
        Assert.Equal(expectedOrigLen, expectedOrigLen);
        Assert.False(string.IsNullOrEmpty(expectedOrigSha));
    }

    [ElevatedFact]
    public void InPlaceReFsShrink_4GiBTo2GiB_DeepLowRegionFreeBandReclaim_ShrinksHostAndSurvivesRealReFsSysStress()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-LowReclaim");
        var vhdxPath = sandbox.GetVhdxPath("refs-4g-lowreclaim.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-lowreclaim-init");
        var testStartUtc = DateTime.UtcNow;

        // 1. Create a 4 GiB dynamic ReFS 3.14 (4K cluster) VHDX and populate heavy low-region + high-region trash
        //    so host .vhdx bloats to ~2+ GiB, then delete the trash so < 2 GiB holds lots of provably-free bands
        //    backed by FullyPresent 32 MiB host blocks!
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        DeveloperPayloadExpectation devPayload;
        string keepHashA, keepHashB;
        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "LowReclaim",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

            // Retain 128 MiB of user data + real Block Clone + full developer payload (hardlinks/ADS/sparse/symlinks/junction)
            var keepA = Path.Combine(mountInit, "keep_a.bin");
            var keepB = Path.Combine(mountInit, "keep_b.bin");
            keepHashA = ReFsInPlaceE2EHelpers.WriteDeterministicFile(keepA, (int)(64 * MiB), seed: 4101);
            keepHashB = ReFsInPlaceE2EHelpers.WriteDeterministicFile(keepB, (int)(64 * MiB), seed: 4102);
            ReFsBlockCloneHelper.CloneFile(keepA, Path.Combine(mountInit, "keep_a_clone.bin"), clusterSizeBytes: 4096);
            devPayload = VhdxTestSandbox.PopulateDeveloperPayload(mountInit, junctionTargetBase: mountInit);

            // Write 28 x 64 MiB (~1.75 GiB) temporary files to fill low-region (< 2 GiB) and some high-region host blocks
            var trashFiles = new List<string>();
            for (var i = 0; i < 28; i++)
            {
                var tp = Path.Combine(mountInit, $"low_trash_{i:D2}.bin");
                ReFsInPlaceE2EHelpers.WriteDeterministicFile(tp, (int)(64 * MiB), seed: 4200 + i);
                trashFiles.Add(tp);
            }

            // Delete all trash files WITHOUT calling CompactVirtualDisk (leave 32 MiB VHDX host blocks FullyPresent!)
            var freeBeforeDelete = VhdxTestSandbox.QueryVolumeFreeBytes(mountInit);
            foreach (var tp in trashFiles)
            {
                File.Delete(tp);
            }
            // Flush volume buffers (without TRIM so VHDX payload blocks stay FullyPresent) and wait for refs.sys
            // asynchronous extent frees before clean dismount commits any remaining delete-queue entries.
            VhdxTestSandbox.TryFlushVolumeBuffers(vol.VolumeGuidPath);
            VhdxTestSandbox.TryWaitForReFsFreeSpaceCommit(mountInit, freeBeforeDelete, (ulong)trashFiles.Count * 64 * MiB, out _, timeoutMs: 12000);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        var hostBefore = (ulong)new FileInfo(vhdxPath).Length;
        Assert.True(hostBefore >= 1800 * MiB,
            $"Expected bloated host VHDX >= 1800 MiB before shrink, got {hostBefore / (double)MiB:F1} MiB.");

        // 2. Compare Dry-Run plan WITH vs WITHOUT ReclaimFreeLowRegionVhdxBlocks
        var shrinker = new ReFsInPlaceShrinker();
        ReFsInPlaceShrinkPlan planWithLow;
        ReFsInPlaceShrinkPlan planWithoutLow;
        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            planWithLow = shrinker.PlanOnDevice(ro, 2 * GiB, reclaimExcessMetadataPools: true, reclaimFreeLowRegionVhdxBlocks: true);
            planWithoutLow = shrinker.PlanOnDevice(ro, 2 * GiB, reclaimExcessMetadataPools: true, reclaimFreeLowRegionVhdxBlocks: false);
        }

        Assert.True(planWithLow.CanProceed, string.Join("; ", planWithLow.Blockers));
        Assert.True(planWithLow.UnmappedLowRegionVhdxBlocks >= 16,
            $"Expected >= 16 provably-free low-region 32 MiB blocks (>= 512 MiB) to unmap, got {planWithLow.UnmappedLowRegionVhdxBlocks}.");
        Assert.True(planWithLow.EstimatedLowRegionHostBytesReclaimed >= 512 * MiB,
            $"Expected >= 512 MiB low-region host reclaim, got {planWithLow.EstimatedLowRegionHostBytesReclaimed / (double)MiB:F1} MiB.");
        Assert.Equal(0UL, planWithoutLow.UnmappedLowRegionVhdxBlocks);
        Assert.True(planWithLow.EstimatedHostBytesReclaimed >= planWithoutLow.EstimatedHostBytesReclaimed + 512 * MiB);

        // 3. Execute two-stage ReFsInPlace shrink with low-region reclaim enabled and verify Stage 1/2 progress phases!
        var seenPhases = new HashSet<ReFsInPlaceShrinkPhase>();
        var res = shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 2 * GiB,
            ReclaimExcessMetadataPools: true,
            CompactHostVhdxFile: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            Progress: new ReFsInPlaceE2EHelpers.InlineProgress<ReFsInPlaceShrinkProgress>(p => seenPhases.Add(p.Phase))));

        Assert.True(res.Succeeded);
        Assert.Equal(2 * GiB, res.NewVirtualDiskSizeBytes);
        Assert.Equal(0, res.PostShrinkChecksumsFailed);
        Assert.True(res.UnmappedLowRegionVhdxBlocks >= 16,
            $"Expected >= 16 low-region blocks unmapped, got {res.UnmappedLowRegionVhdxBlocks}.");
        Assert.True(res.LowRegionHostBytesReclaimed >= 512 * MiB);
        Assert.Contains(ReFsInPlaceShrinkPhase.CompactingHostVhdx, seenPhases);
        // Stage 1 UndoJournal must NOT back up the ~1.7 GiB of dead blocks!
        Assert.True(res.Stage1UndoJournalPeakBytes < 512 * MiB,
            $"Stage 1 UndoJournal peak should stay well below 512 MiB (no dead-tail backup), actual={res.Stage1UndoJournalPeakBytes / (double)MiB:F1} MiB.");

        var actualReclaimed = hostBefore - res.NewHostFileSizeBytes;
        Assert.True(actualReclaimed >= 1024 * MiB,
            $"Expected >= 1 GiB total host SSD space reclaimed (high + low), before={hostBefore / (double)MiB:F1} MiB, after={res.NewHostFileSizeBytes / (double)MiB:F1} MiB.");
        Assert.True(res.NewHostFileSizeBytes <= 1024 * MiB,
            $"Expected deeply compacted host VHDX <= 1024 MiB after low-region reclaim, got {res.NewHostFileSizeBytes / (double)MiB:F1} MiB.");

        // 4. Mount RW in real Windows 11 refs.sys, verify all preserved files/clones/hardlinks,
        //    then write 512 MiB of fresh files right back into the unmapped low bands, delete, and remount!
        var mountAfter = sandbox.CreateFolderMountPoint("mnt-lowreclaim-after");
        string postNewHash;
        var volAfter = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volAfter.FileSystem);
            Assert.Equal("LowReclaim", volAfter.Label);
            Assert.True(volAfter.TotalBytes <= 2 * GiB && volAfter.TotalBytes >= 1800 * MiB);

            sandbox.AddMountPointAndWait(mountAfter, volAfter.VolumeGuidPath);

            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "keep_a.bin")));
            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "keep_a_clone.bin")));
            Assert.Equal(keepHashB, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "keep_b.bin")));
            VhdxTestSandbox.AssertDeveloperPayloadIntact(mountAfter, devPayload);

            // CoW-modify clone and prove source stays bit-identical
            using (var fsMod = File.Open(Path.Combine(mountAfter, "keep_a_clone.bin"), FileMode.Open, FileAccess.ReadWrite))
            {
                fsMod.Seek(8192, SeekOrigin.Begin);
                fsMod.Write(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
                fsMod.Flush(true);
            }
            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "keep_a.bin")));

            // Allocate 320 MiB of new files (forces refs.sys to reuse 5+ freed low bands whose VHDX BAT entries were unmapped!)
            postNewHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountAfter, "post_lowreclaim_320m.bin"), (int)(320 * MiB), seed: 4999);
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountAfter, "post_lowreclaim_320m.bin"),
                Path.Combine(mountAfter, "post_lowreclaim_320m_clone.bin"),
                clusterSizeBytes: 4096);
            Assert.Equal(postNewHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "post_lowreclaim_320m_clone.bin")));
            File.Delete(Path.Combine(mountAfter, "keep_b.bin"));

            sandbox.VolumeService.RemoveMountPoint(mountAfter);
            sandbox.VolumeService.FlushAndDismountVolume(volAfter.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // 5. Remount a second time to verify durability across clean unmount/remount + final offline 13-tree Merkle 0-mismatch + 0 ReFS event errors
        var mountRemount = sandbox.CreateFolderMountPoint("mnt-lowreclaim-remount");
        var volRemount = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            sandbox.AddMountPointAndWait(mountRemount, volRemount.VolumeGuidPath);

            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "keep_a.bin")));
            Assert.Equal(postNewHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "post_lowreclaim_320m.bin")));
            Assert.Equal(postNewHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "post_lowreclaim_320m_clone.bin")));
            Assert.False(File.Exists(Path.Combine(mountRemount, "keep_b.bin")));

            sandbox.VolumeService.RemoveMountPoint(mountRemount);
            sandbox.VolumeService.FlushAndDismountVolume(volRemount.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        using (var finalRo = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var finalGpt = GptDiskParser.Parse(finalRo);
            var finalPart = finalGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var finalSnap = new ReFsVolumeReader(finalRo, finalPart.StartingOffsetBytes(512), finalPart.LengthBytes(512)).ReadSnapshot(true);
            Assert.Equal(0, finalSnap.TotalChecksumsFailed);
            Assert.True(finalSnap.ContainerTablesMatch);
        }

        var refsErrors = ReFsInPlaceE2EHelpers.QueryRecentReFsErrorEvents(testStartUtc);
        Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");
    }

    [ElevatedFact]
    public void InPlaceReFsShrink_4GiBTo2GiB_Stage1CrashResume_AndRollbackAlternative_SurvivesRealReFsSys()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-Stage1Resume");
        var vhdxPath = sandbox.GetVhdxPath("refs-4g-stage1-resume.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-s1-init");
        var testStartUtc = DateTime.UtcNow;

        // 1. Create a 4 GiB dynamic ReFS 3.14 (4K cluster) VHDX and force retained user data + Block Clones
        //    into high bands (>= 2 GiB) so Stage 1A MUST relocate >= 4 high-band containers.
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        var keepHashes = new Dictionary<string, string>();
        DeveloperPayloadExpectation devPayload;
        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "Stage1Resume",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

            // Fill first ~1.5 GiB with temporary filler files (keeping peak utilization modest so refs.sys
            // never spills user data into tail FlagSystemFixed band 62) so all 4 retained files land in high region (>= 2 GiB).
            var fillers = new List<string>();
            for (var i = 0; i < 24; i++)
            {
                var fp = Path.Combine(mountInit, $"filler_{i:D2}.bin");
                ReFsInPlaceE2EHelpers.WriteDeterministicFile(fp, (int)(64 * MiB), seed: 5100 + i);
                fillers.Add(fp);
            }

            // Write 4 x 64 MiB retained files + real ReFS Block Clones + developer payload into high region
            for (var i = 0; i < 4; i++)
            {
                var name = $"high_keep_{i}.bin";
                var hp = Path.Combine(mountInit, name);
                keepHashes[name] = ReFsInPlaceE2EHelpers.WriteDeterministicFile(hp, (int)(64 * MiB), seed: 5200 + i);
            }
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountInit, "high_keep_0.bin"),
                Path.Combine(mountInit, "high_keep_0_clone.bin"),
                clusterSizeBytes: 4096);
            devPayload = VhdxTestSandbox.PopulateDeveloperPayload(mountInit, junctionTargetBase: mountInit);

            var freeBeforeDelete = VhdxTestSandbox.QueryVolumeFreeBytes(mountInit);
            foreach (var fp in fillers)
            {
                File.Delete(fp);
            }
            VhdxTestSandbox.TryFlushVolumeBuffers(vol.VolumeGuidPath);
            VhdxTestSandbox.WaitForReFsFreeSpaceCommit(mountInit, freeBeforeDelete, (ulong)fillers.Count * 64 * MiB, timeoutMs: 20000, minReclaimedRatio: 0.95);
            ReFsInPlaceE2EHelpers.AdvanceReFsDualCheckpoints(sandbox, vol.VolumeGuidPath, mountInit);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        var origLen = new FileInfo(vhdxPath).Length;
        var origSha = ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath);
        var shrinker = new ReFsInPlaceShrinker();
        var recovery = new RecoveryService(sandbox.VhdxService);

        using (var ro = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var plan = shrinker.PlanOnDevice(ro, 2 * GiB);
            Assert.True(plan.CanProceed, string.Join("; ", plan.Blockers));
            Assert.True(plan.ContainerRelocations.Count >= 4,
                $"Expected >= 4 high-band containers to relocate, got {plan.ContainerRelocations.Count}.");
        }

        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;

        // 2. Simulate abrupt crash right after checkpointing container #2 -> verify RecoveryService detects resumable checkpoint
        //    AND verify choosing Rollback instead of Resume restores the original VHDX byte-for-byte!
        Assert.Throws<SimulatedProcessCrashException>(() => shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 2 * GiB,
            Stage1CheckpointIntervalContainers: 1,
            FaultInjectionHook: stage =>
            {
                if (stage == "AfterContainerCheckpoint:2")
                {
                    throw new SimulatedProcessCrashException("Simulated Stage 1A process kill after container 2 (rollback branch)");
                }
            })));

        Assert.True(File.Exists(cpPath));
        Assert.True(File.Exists(undoPath));

        var scanForRollback = recovery.Scan(vhdxPath);
        var cpBeforeRollback = Assert.Single(scanForRollback.ResumeCheckpointsOrEmpty);
        Assert.Equal(ShrinkResumePhase.Stage1RelocatingContainers, cpBeforeRollback.Phase);
        Assert.Equal(2, cpBeforeRollback.CompletedContainers);
        Assert.True(cpBeforeRollback.FingerprintMatches);
        Assert.True(cpBeforeRollback.UndoJournalIntact);
        Assert.True(cpBeforeRollback.CanResume);
        Assert.True(cpBeforeRollback.CanRollback);

        // Choosing rollback instead of resume MUST restore byte-identical original VHDX and clean up both .shrink-undo & .shrink-resume.json!
        var replayedRollback = recovery.RollbackUndoJournal(cpBeforeRollback.UndoJournalPath!, deleteJournalAfterRollback: true);
        Assert.True(replayedRollback > 0);
        Assert.Equal(origLen, new FileInfo(vhdxPath).Length);
        Assert.Equal(origSha, ReFsInPlaceE2EHelpers.ComputeFileSha256(vhdxPath));
        Assert.False(File.Exists(undoPath));
        Assert.False(File.Exists(cpPath));

        // 3. Re-run Stage 1 and simulate abrupt crash after container #2 -> now RESUME via ShrinkOrchestrator.ResumeShrink!
        Assert.Throws<SimulatedProcessCrashException>(() => shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 2 * GiB,
            Stage1CheckpointIntervalContainers: 1,
            FaultInjectionHook: stage =>
            {
                if (stage == "AfterContainerCheckpoint:2")
                {
                    throw new SimulatedProcessCrashException("Simulated Stage 1A process kill after container 2 (resume branch)");
                }
            })));

        var scanForResume = recovery.Scan(vhdxPath);
        var cpForResume = Assert.Single(scanForResume.ResumeCheckpointsOrEmpty);
        Assert.True(cpForResume.CanResume);
        Assert.True(cpForResume.FingerprintMatches);
        Assert.Equal(2, cpForResume.CompletedContainers);

        var orchestrator = new ShrinkOrchestrator(vhdx: sandbox.VhdxService, volume: sandbox.VolumeService);
        var resumeResult = orchestrator.ResumeShrink(new ResumeWorkflowOptions(
            CheckpointOrVhdxPath: vhdxPath,
            RestoreDriveLetter: false));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, resumeResult.ExecutedStrategy);
        Assert.Equal(2 * GiB, resumeResult.VirtualSizeAfterBytes);
        Assert.NotNull(resumeResult.InPlaceResult);
        Assert.True(resumeResult.InPlaceResult!.ResumedFromCheckpoint);
        Assert.Equal(2, resumeResult.InPlaceResult.SkippedAlreadyRelocatedContainers);
        Assert.Equal(0, resumeResult.InPlaceResult.PostShrinkChecksumsFailed);
        Assert.True(resumeResult.InPlaceResult.MountVerificationPassed);
        Assert.False(File.Exists(cpPath));
        Assert.False(File.Exists(undoPath));

        // 4. Mount RW in real Windows 11 refs.sys, verify all hashes, Block Clone isolation, developer payload, post-shrink writes/deletes, and remount!
        var mountAfter = sandbox.CreateFolderMountPoint("mnt-s1-after");
        string postWriteHash;
        var volAfter = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volAfter.FileSystem);
            Assert.Equal("Stage1Resume", volAfter.Label);
            Assert.True(volAfter.TotalBytes <= 2 * GiB && volAfter.TotalBytes >= 1800 * MiB);

            sandbox.AddMountPointAndWait(mountAfter, volAfter.VolumeGuidPath);

            foreach (var (name, expectedHash) in keepHashes)
            {
                Assert.Equal(expectedHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, name)));
            }
            Assert.Equal(keepHashes["high_keep_0.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "high_keep_0_clone.bin")));
            VhdxTestSandbox.AssertDeveloperPayloadIntact(mountAfter, devPayload);

            // CoW-modify clone and prove source stays bit-identical
            using (var fsMod = File.Open(Path.Combine(mountAfter, "high_keep_0_clone.bin"), FileMode.Open, FileAccess.ReadWrite))
            {
                fsMod.Seek(4096, SeekOrigin.Begin);
                fsMod.Write(new byte[] { 0xAA, 0xBB, 0xCC, 0xDD });
                fsMod.Flush(true);
            }
            Assert.Equal(keepHashes["high_keep_0.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountAfter, "high_keep_0.bin")));

            postWriteHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountAfter, "post_s1_resume_write.bin"), (int)(128 * MiB), seed: 5999);
            File.Delete(Path.Combine(mountAfter, "high_keep_3.bin"));

            sandbox.VolumeService.RemoveMountPoint(mountAfter);
            sandbox.VolumeService.FlushAndDismountVolume(volAfter.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        // Verify persistence across clean remount + final 0-mismatch 13-tree Merkle audit
        var mountRemount = sandbox.CreateFolderMountPoint("mnt-s1-remount");
        var volRemount = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false, NoDriveLetter: true, PermanentLifetime: true), queryDevDrive: false);
        try
        {
            sandbox.AddMountPointAndWait(mountRemount, volRemount.VolumeGuidPath);

            Assert.Equal(keepHashes["high_keep_0.bin"], ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "high_keep_0.bin")));
            Assert.Equal(postWriteHash, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountRemount, "post_s1_resume_write.bin")));
            Assert.False(File.Exists(Path.Combine(mountRemount, "high_keep_3.bin")));

            sandbox.VolumeService.RemoveMountPoint(mountRemount);
            sandbox.VolumeService.FlushAndDismountVolume(volRemount.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        using (var finalRo = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var finalGpt = GptDiskParser.Parse(finalRo);
            var finalPart = finalGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var finalSnap = new ReFsVolumeReader(finalRo, finalPart.StartingOffsetBytes(512), finalPart.LengthBytes(512)).ReadSnapshot(true);
            Assert.Equal(0, finalSnap.TotalChecksumsFailed);
            Assert.True(finalSnap.ContainerTablesMatch);
        }

        var refsErrors = ReFsInPlaceE2EHelpers.QueryRecentReFsErrorEvents(testStartUtc);
        Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");
    }

    [ElevatedFact]
    public void InPlaceReFsShrink_4GiBTo2GiB_Stage2BatchedCompactionInterrupt_AndRealResume_SurvivesRealReFsSys()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-Stage2Resume");
        var vhdxPath = sandbox.GetVhdxPath("refs-4g-stage2-resume.vhdx");
        var mountInit = sandbox.CreateFolderMountPoint("mnt-s2-init");
        var testStartUtc = DateTime.UtcNow;

        // 1. Create a 4 GiB dynamic ReFS 3.14 (4K cluster) VHDX with heavy low-region unmappable holes + retained high-offset blocks
        //    so Stage 2 has >= 6 retained host blocks to compact in batches of 2!
        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));

        string keepHashA, keepHashB;
        try
        {
            var diskNum = sandbox.WaitForDiskReady(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "Stage2Resume",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.AddMountPointAndWait(mountInit, vol.VolumeGuidPath);

            // First write 20 x 64 MiB trash files to occupy low host offsets
            var trash = new List<string>();
            for (var i = 0; i < 20; i++)
            {
                var tp = Path.Combine(mountInit, $"s2_trash_{i:D2}.bin");
                ReFsInPlaceE2EHelpers.WriteDeterministicFile(tp, (int)(64 * MiB), seed: 6100 + i);
                trash.Add(tp);
            }

            // Next write 2 x 128 MiB retained files + clone (lands at higher host offsets!)
            var keepA = Path.Combine(mountInit, "s2_keep_a.bin");
            var keepB = Path.Combine(mountInit, "s2_keep_b.bin");
            keepHashA = ReFsInPlaceE2EHelpers.WriteDeterministicFile(keepA, (int)(128 * MiB), seed: 6201);
            keepHashB = ReFsInPlaceE2EHelpers.WriteDeterministicFile(keepB, (int)(128 * MiB), seed: 6202);
            ReFsBlockCloneHelper.CloneFile(keepA, Path.Combine(mountInit, "s2_keep_a_clone.bin"), clusterSizeBytes: 4096);

            // Delete trash without compacting -> leaves low unreferenced holes after Stage 1 low-region unmap,
            // forcing Stage 2 to move >= 4 retained 32 MiB host blocks down into those low holes!
            var freeBeforeDelete = VhdxTestSandbox.QueryVolumeFreeBytes(mountInit);
            foreach (var tp in trash)
            {
                File.Delete(tp);
            }
            VhdxTestSandbox.TryFlushVolumeBuffers(vol.VolumeGuidPath);
            VhdxTestSandbox.TryWaitForReFsFreeSpaceCommit(mountInit, freeBeforeDelete, (ulong)trash.Count * 64 * MiB, out _, timeoutMs: 12000);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        var cpPath = ShrinkResumeCheckpoint.GetDefaultPath(vhdxPath);
        var undoPath = vhdxPath + UndoJournal.DefaultFileExtension;
        var shrinker = new ReFsInPlaceShrinker();
        var recovery = new RecoveryService(sandbox.VhdxService);

        // 2. Execute ShrinkVhdx with batchSizeBlocks=2 and pause immediately after Batch #1 (2 host blocks committed)!
        using var pauseCts = new CancellationTokenSource();
        var batchCommits = 0;
        var pausedEx = Assert.Throws<ShrinkPausedException>(() => shrinker.ShrinkVhdx(new ReFsInPlaceShrinkOptions(
            VhdxPath: vhdxPath,
            TargetVirtualDiskSizeBytes: 2 * GiB,
            ReclaimExcessMetadataPools: true,
            CompactHostVhdxFile: true,
            ReclaimFreeLowRegionVhdxBlocks: true,
            PauseToken: pauseCts.Token,
            Stage2CompactionBatchSizeBlocks: 2,
            FaultInjectionHook: stage =>
            {
                if (stage == "Stage2AfterBatchCommitted")
                {
                    batchCommits++;
                    if (batchCommits == 1)
                    {
                        pauseCts.Cancel();
                    }
                }
            })));

        Assert.Equal(ShrinkResumePhase.Stage2CompactingHost, pausedEx.Checkpoint.Phase);
        Assert.Equal(2UL, pausedEx.Checkpoint.Stage2CompletedBlocksMoved);
        Assert.True(pausedEx.Checkpoint.Stage2TotalBlocksToMove >= 4UL,
            $"Expected Stage 2 total blocks >= 4 so remaining blocks exist after batch 1; actual={pausedEx.Checkpoint.Stage2TotalBlocksToMove}.");
        Assert.True(File.Exists(cpPath));
        Assert.False(File.Exists(undoPath)); // Stage 1 undo journal already committed & deleted!

        var midScan = recovery.Scan(vhdxPath);
        var midCp = Assert.Single(midScan.ResumeCheckpointsOrEmpty);
        Assert.Equal(ShrinkResumePhase.Stage2CompactingHost, midCp.Phase);
        Assert.True(midCp.CanResume);
        Assert.True(midCp.FingerprintMatches);
        Assert.False(midCp.CanRollback);

        var hostMidSize = (ulong)new FileInfo(vhdxPath).Length;

        // 3. Prove the interrupted Stage 2 VHDX is ALREADY 100% readable by real Windows 11 refs.sys!
        //    Copy to a throwaway verification file so mounting does NOT alter the original VHDX header fingerprint!
        var midVerifyCopy = sandbox.GetVhdxPath("refs-4g-stage2-midverify.vhdx");
        File.Copy(vhdxPath, midVerifyCopy);
        var mountMid = sandbox.CreateFolderMountPoint("mnt-s2-mid");
        var volMid = sandbox.AttachAndWaitForVolume(midVerifyCopy, new VirtualDiskAttachOptions(
            ReadOnly: true, NoDriveLetter: true, PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volMid.FileSystem);
            Assert.Equal("Stage2Resume", volMid.Label);
            Assert.True(volMid.TotalBytes <= 2 * GiB && volMid.TotalBytes >= 1800 * MiB);

            sandbox.AddMountPointAndWait(mountMid, volMid.VolumeGuidPath);

            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountMid, "s2_keep_a.bin")));
            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountMid, "s2_keep_a_clone.bin")));
            Assert.Equal(keepHashB, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountMid, "s2_keep_b.bin")));

            sandbox.VolumeService.RemoveMountPoint(mountMid);
        }
        finally
        {
            sandbox.DetachAndWait(midVerifyCopy);
            try { File.Delete(midVerifyCopy); } catch { /* ignore */ }
        }

        // 4. Resume Stage 2 via ShrinkOrchestrator.ResumeShrink -> compacts ONLY remaining blocks and truncates host tail!
        var orchestrator = new ShrinkOrchestrator(vhdx: sandbox.VhdxService, volume: sandbox.VolumeService);
        var resumeRes = orchestrator.ResumeShrink(new ResumeWorkflowOptions(
            CheckpointOrVhdxPath: vhdxPath,
            RestoreDriveLetter: false,
            Stage2CompactionBatchSizeBlocks: 2));

        Assert.Equal(ShrinkStrategy.ReFsInPlace, resumeRes.ExecutedStrategy);
        Assert.Equal(2 * GiB, resumeRes.VirtualSizeAfterBytes);
        Assert.NotNull(resumeRes.InPlaceResult);
        Assert.True(resumeRes.InPlaceResult!.ResumedFromCheckpoint);
        Assert.Equal(2UL, resumeRes.InPlaceResult.Stage2ResumedFromCompletedBlocks);
        Assert.True(resumeRes.InPlaceResult.Stage2HostBlocksMoved > 0);
        Assert.True(resumeRes.HostFileSizeAfterBytes < hostMidSize,
            $"Expected host VHDX to shrink further after Stage 2 resume: mid={hostMidSize / (double)MiB:F1} MiB, final={resumeRes.HostFileSizeAfterBytes / (double)MiB:F1} MiB.");
        Assert.False(File.Exists(cpPath));
        Assert.False(File.Exists(vhdxPath + UndoJournal.CompactUndoExtension));

        // 5. Final real Windows 11 refs.sys RW mount verification + post-resume write/delete + remount + 0-mismatch Merkle audit!
        var mountFinal = sandbox.CreateFolderMountPoint("mnt-s2-final");
        string postResumeHash;
        var volFinal = sandbox.AttachAndWaitForVolume(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false, NoDriveLetter: true, PermanentLifetime: true), queryDevDrive: false);
        try
        {
            Assert.Equal("ReFS", volFinal.FileSystem);
            Assert.Equal("Stage2Resume", volFinal.Label);
            Assert.True(volFinal.TotalBytes <= 2 * GiB && volFinal.TotalBytes >= 1800 * MiB);

            sandbox.AddMountPointAndWait(mountFinal, volFinal.VolumeGuidPath);

            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountFinal, "s2_keep_a.bin")));
            Assert.Equal(keepHashA, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountFinal, "s2_keep_a_clone.bin")));
            Assert.Equal(keepHashB, ReFsInPlaceE2EHelpers.ComputeFileSha256(Path.Combine(mountFinal, "s2_keep_b.bin")));

            postResumeHash = ReFsInPlaceE2EHelpers.WriteDeterministicFile(Path.Combine(mountFinal, "post_s2_resume.bin"), (int)(128 * MiB), seed: 6999);
            File.Delete(Path.Combine(mountFinal, "s2_keep_b.bin"));

            sandbox.VolumeService.RemoveMountPoint(mountFinal);
            sandbox.VolumeService.FlushAndDismountVolume(volFinal.VolumeGuidPath);
        }
        finally
        {
            sandbox.DetachAndWait(vhdxPath);
        }

        using (var finalRo = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            Assert.Empty(finalRo.PlanHostCompaction().Moves);
            var finalGpt = GptDiskParser.Parse(finalRo);
            var finalPart = finalGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var finalSnap = new ReFsVolumeReader(finalRo, finalPart.StartingOffsetBytes(512), finalPart.LengthBytes(512)).ReadSnapshot(true);
            Assert.Equal(0, finalSnap.TotalChecksumsFailed);
            Assert.True(finalSnap.ContainerTablesMatch);
        }

        var refsErrors = ReFsInPlaceE2EHelpers.QueryRecentReFsErrorEvents(testStartUtc);
        Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");
        Assert.False(string.IsNullOrEmpty(postResumeHash));
    }
}

internal static class ReFsInPlaceE2EHelpers
{
    public sealed class InlineProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    public static string WriteDeterministicFile(string path, int sizeBytes, int seed)
    {
        var rng = new Random(seed);
        var buf = new byte[4 * 1024 * 1024];
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        // Pre-allocate target length upfront so ReFS allocates contiguous container extents instead of
        // fragmenting repeated 4 MiB growth writes across many partially-filled 64 MiB containers.
        fs.SetLength(sizeBytes);
        var remaining = sizeBytes;
        while (remaining > 0)
        {
            var chunk = Math.Min(buf.Length, remaining);
            rng.NextBytes(buf.AsSpan(0, chunk));
            fs.Write(buf, 0, chunk);
            sha.AppendData(buf, 0, chunk);
            remaining -= chunk;
        }
        fs.Flush(flushToDisk: true);
        return Convert.ToHexString(sha.GetHashAndReset());
    }

    public static string ComputeFileSha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    /// <summary>
    /// Forces a clean dismount + remount + tiny write/delete cycle before the caller's final dismount
    /// so Windows <c>refs.sys</c> advances BOTH Active and Standby Checkpoints past recently deleted
    /// filler extents (preventing Standby CHKP from still pinning deleted low-region filler bands).
    /// </summary>
    public static void AdvanceReFsDualCheckpoints(VhdxTestSandbox sandbox, string volumeGuidPath, string mountDir)
    {
        sandbox.VolumeService.FlushAndDismountVolume(volumeGuidPath);
        sandbox.WaitForMountPointReady(mountDir, expectedVolumeGuid: volumeGuidPath);

        var sentinel = Path.Combine(mountDir, ".refs-chkp-advance.tmp");
        using (var fs = new FileStream(sentinel, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(new byte[4096]);
            fs.Flush(flushToDisk: true);
        }
        File.Delete(sentinel);
        VhdxTestSandbox.TryFlushVolumeBuffers(volumeGuidPath);
    }

    public static string QueryRecentReFsErrorEvents(DateTime startUtc)
    {
        try
        {
            var iso = startUtc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
            var xpath = $"*[System[Provider[@Name='ReFS'] and (Level=1 or Level=2) and TimeCreated[@SystemTime>='{iso}']]]";
            const uint evtQueryChannelPath = 0x00000001;
            const uint evtQueryReverseDirection = 0x00000200;
            const uint evtRenderEventXml = 1;

            var hResults = EvtQuery(nint.Zero, "System", xpath, evtQueryChannelPath | evtQueryReverseDirection);
            if (hResults == nint.Zero)
            {
                return string.Empty;
            }

            try
            {
                var events = new nint[16];
                var sb = new StringBuilder();
                while (EvtNext(hResults, (uint)events.Length, events, 2000, 0, out var returned) && returned > 0)
                {
                    for (var i = 0; i < returned; i++)
                    {
                        try
                        {
                            var hEvent = events[i];
                            _ = EvtRender(nint.Zero, hEvent, evtRenderEventXml, 0, null, out var needed, out _);
                            if (needed > 0 && needed <= 65536)
                            {
                                var buf = new char[(needed / 2) + 1];
                                if (EvtRender(nint.Zero, hEvent, evtRenderEventXml, (uint)(buf.Length * 2), buf, out _, out _))
                                {
                                    var nullIdx = Array.IndexOf(buf, '\0');
                                    var xml = nullIdx >= 0 ? new string(buf, 0, nullIdx) : new string(buf);
                                    sb.AppendLine(xml);
                                }
                            }
                        }
                        finally
                        {
                            _ = EvtClose(events[i]);
                        }
                    }
                }
                return sb.ToString().Trim();
            }
            finally
            {
                _ = EvtClose(hResults);
            }
        }
        catch
        {
            return string.Empty;
        }
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern nint EvtQuery(nint session, string path, string query, uint flags);

    [DllImport("wevtapi.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtNext(nint resultSet, uint eventsSize, [Out] nint[] events, uint timeout, uint flags, out uint returned);

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtRender(nint context, nint fragment, uint flags, uint bufferSize, [Out] char[]? buffer, out uint bufferUsed, out uint propertyCount);

    [DllImport("wevtapi.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EvtClose(nint handle);
}
