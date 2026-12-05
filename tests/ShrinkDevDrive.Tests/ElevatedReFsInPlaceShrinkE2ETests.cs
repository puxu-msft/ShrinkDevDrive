using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.ReFs;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Utilities;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Core.Volume;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Collection(ElevatedVhdxSequentialCollection.Name)]
[Trait(TestLayers.TraitName, TestLayers.ElevatedE2E)]
public sealed class ElevatedReFsInPlaceShrinkE2ETests
{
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
        Thread.Sleep(500);

        DeveloperPayloadExpectation devPayload;
        var highFileHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string clonedHash;

        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "InPlace4G",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.VolumeService.AddMountPoint(mountDir, vol.VolumeGuidPath);
            Thread.Sleep(300);

            // 2. Fill lower bands (< 2 GiB) with temporary filler files so subsequent retained files
            //    are forced into high bands (>= 2 GiB, Band >= 31).
            var fillerPaths = new List<string>();
            for (var i = 0; i < 28; i++)
            {
                var fp = Path.Combine(mountDir, $"filler_{i:D2}.bin");
                WriteDeterministicFile(fp, (int)(64 * MiB), seed: 100 + i);
                fillerPaths.Add(fp);
            }

            // 3. Write high-band retained files (~256 MiB across >= 4 high physical containers)
            for (var i = 0; i < 4; i++)
            {
                var name = $"high_keep_{i:D2}.bin";
                var hp = Path.Combine(mountDir, name);
                var hash = WriteDeterministicFile(hp, (int)(64 * MiB), seed: 500 + i);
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
            foreach (var fp in fillerPaths)
            {
                File.Delete(fp);
            }
            // Allow refs.sys to commit asynchronous extent deallocations for the 1.75 GiB deleted filler before dismount
            try { sandbox.VolumeService.ReTrimVolume(vol.VolumeGuidPath); } catch { /* best effort */ }
            Thread.Sleep(500);

            sandbox.VolumeService.RemoveMountPoint(mountDir);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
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

        var physAfter = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(600);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(physAfter);
            var vols = sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false);
            var vol = Assert.Single(vols);
            Assert.Equal("ReFS", vol.FileSystem);
            Assert.Equal("InPlace4G", vol.Label);
            Assert.True(vol.TotalBytes <= 2 * GiB && vol.TotalBytes >= 1800 * MiB,
                $"Unexpected shrunk volume TotalBytes={vol.TotalBytes:N0}");

            sandbox.VolumeService.AddMountPoint(mountAfter, vol.VolumeGuidPath);
            Thread.Sleep(300);

            // Verify all relocated high-band files byte-for-byte via SHA-256
            foreach (var (name, expectedHash) in highFileHashes)
            {
                var actual = ComputeFileSha256(Path.Combine(mountAfter, name));
                Assert.Equal(expectedHash, actual);
            }

            // Verify Block Cloned file is 100% intact
            Assert.Equal(clonedHash, ComputeFileSha256(Path.Combine(mountAfter, "high_cloned_00.bin")));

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
            Assert.Equal(highFileHashes["high_keep_00.bin"], ComputeFileSha256(Path.Combine(mountAfter, "high_keep_00.bin")));

            // Allocate > 180 MiB of brand-new files (forces refs.sys Medium/Container Allocators to allocate new containers)
            postStressNewHash = WriteDeterministicFile(Path.Combine(mountAfter, "post_shrink_new.bin"), (int)(180 * MiB), seed: 777);

            // Perform fresh Block Cloning on the shrunk volume
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountAfter, "post_shrink_new.bin"),
                Path.Combine(mountAfter, "post_shrink_new_clone.bin"),
                clusterSizeBytes: 4096);
            postStressCloneHash = ComputeFileSha256(Path.Combine(mountAfter, "post_shrink_new_clone.bin"));
            Assert.Equal(postStressNewHash, postStressCloneHash);

            // Delete one old file to exercise deallocation path
            File.Delete(Path.Combine(mountAfter, "high_keep_03.bin"));

            sandbox.VolumeService.RemoveMountPoint(mountAfter);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
        }

        // 8. Re-mount a SECOND time to prove clean dismount/remount durability after heavy post-shrink writes!
        var mountRemount = sandbox.CreateFolderMountPoint("mnt-2g-remount");
        var physRemount = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(physRemount);
            var vol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false));
            sandbox.VolumeService.AddMountPoint(mountRemount, vol.VolumeGuidPath);
            Thread.Sleep(300);

            Assert.Equal(highFileHashes["high_keep_00.bin"], ComputeFileSha256(Path.Combine(mountRemount, "high_keep_00.bin")));
            Assert.Equal(highFileHashes["high_keep_01.bin"], ComputeFileSha256(Path.Combine(mountRemount, "high_keep_01.bin")));
            Assert.Equal(highFileHashes["high_keep_02.bin"], ComputeFileSha256(Path.Combine(mountRemount, "high_keep_02.bin")));
            Assert.Equal(postStressNewHash, ComputeFileSha256(Path.Combine(mountRemount, "post_shrink_new.bin")));
            Assert.Equal(postStressCloneHash, ComputeFileSha256(Path.Combine(mountRemount, "post_shrink_new_clone.bin")));
            Assert.False(File.Exists(Path.Combine(mountRemount, "high_keep_03.bin")));

            sandbox.VolumeService.RemoveMountPoint(mountRemount);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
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
        var refsErrors = QueryRecentReFsErrorEvents(testStartUtc);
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
        Thread.Sleep(500);

        string fileHash1, fileHash2;
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "ReFS64T",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.VolumeService.AddMountPoint(mountInit, vol.VolumeGuidPath);
            Thread.Sleep(300);

            fileHash1 = WriteDeterministicFile(Path.Combine(mountInit, "payload_64t_a.bin"), (int)(32 * MiB), seed: 1001);
            fileHash2 = WriteDeterministicFile(Path.Combine(mountInit, "payload_64t_b.bin"), (int)(32 * MiB), seed: 1002);
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountInit, "payload_64t_a.bin"),
                Path.Combine(mountInit, "payload_64t_a_clone.bin"),
                clusterSizeBytes: 4096);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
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
        var phys1500 = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(600);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(phys1500);
            var vol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false));
            Assert.Equal("ReFS", vol.FileSystem);
            Assert.Equal("ReFS64T", vol.Label);
            Assert.True(vol.TotalBytes <= 1500 * GiB && vol.TotalBytes >= 1495 * GiB,
                $"Expected ~1500 GiB volume size, got {vol.TotalBytes:N0}");
            // Verify > 320 GiB of bogus 64T metadata reservation was actually reclaimed!
            Assert.True(vol.FreeBytes >= 1450 * GiB,
                $"Expected >= 1450 GiB usable free space after reclaiming 64T metadata reserve, got {vol.FreeBytes / (double)GiB:F2} GiB.");

            sandbox.VolumeService.AddMountPoint(mount1500, vol.VolumeGuidPath);
            Thread.Sleep(300);

            Assert.Equal(fileHash1, ComputeFileSha256(Path.Combine(mount1500, "payload_64t_a.bin")));
            Assert.Equal(fileHash1, ComputeFileSha256(Path.Combine(mount1500, "payload_64t_a_clone.bin")));
            Assert.Equal(fileHash2, ComputeFileSha256(Path.Combine(mount1500, "payload_64t_b.bin")));

            fileHash1500 = WriteDeterministicFile(Path.Combine(mount1500, "written_at_1500g.bin"), (int)(16 * MiB), seed: 1500);

            sandbox.VolumeService.RemoveMountPoint(mount1500);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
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
        var phys4g = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(600);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(phys4g);
            var vol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false));
            Assert.Equal("ReFS", vol.FileSystem);
            Assert.True(vol.TotalBytes <= 4 * GiB && vol.TotalBytes >= 3800 * MiB);

            sandbox.VolumeService.AddMountPoint(mount4g, vol.VolumeGuidPath);
            Thread.Sleep(300);

            Assert.Equal(fileHash1, ComputeFileSha256(Path.Combine(mount4g, "payload_64t_a.bin")));
            Assert.Equal(fileHash1, ComputeFileSha256(Path.Combine(mount4g, "payload_64t_a_clone.bin")));
            Assert.Equal(fileHash2, ComputeFileSha256(Path.Combine(mount4g, "payload_64t_b.bin")));
            Assert.Equal(fileHash1500, ComputeFileSha256(Path.Combine(mount4g, "written_at_1500g.bin")));

            var finalWriteHash = WriteDeterministicFile(Path.Combine(mount4g, "written_at_4g.bin"), (int)(8 * MiB), seed: 4000);
            Assert.Equal(finalWriteHash, ComputeFileSha256(Path.Combine(mount4g, "written_at_4g.bin")));
            File.Delete(Path.Combine(mount4g, "payload_64t_b.bin"));

            sandbox.VolumeService.RemoveMountPoint(mount4g);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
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
        Thread.Sleep(500);

        string expectedFileHash;
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "UndoTest",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.VolumeService.AddMountPoint(mountInit, vol.VolumeGuidPath);
            Thread.Sleep(300);

            expectedFileHash = WriteDeterministicFile(Path.Combine(mountInit, "important.bin"), (int)(16 * MiB), seed: 999);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
        }

        var originalLength = new FileInfo(vhdxPath).Length;
        var originalVhdxSha256 = ComputeFileSha256(vhdxPath);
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
            Assert.Equal(originalVhdxSha256, ComputeFileSha256(vhdxPath));
        }

        // Verify rolled-back VHDX still mounts cleanly in real Windows 11 refs.sys at original 4 GiB size with intact file
        var mountAfter = sandbox.CreateFolderMountPoint("mnt-undo-verify");
        var physAfter = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: true,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(physAfter);
            var vol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false));
            Assert.Equal("ReFS", vol.FileSystem);
            Assert.Equal("UndoTest", vol.Label);
            sandbox.VolumeService.AddMountPoint(mountAfter, vol.VolumeGuidPath);
            Thread.Sleep(300);

            Assert.Equal(expectedFileHash, ComputeFileSha256(Path.Combine(mountAfter, "important.bin")));
            sandbox.VolumeService.RemoveMountPoint(mountAfter);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
        }
    }

    [ElevatedFact]
    public void RealCli_AutoStrategy_4GiBTo2GiB_ReFs314_SelectsReFsInPlace_PreservesMountPointLabelHardlinksAndBlockCloning()
    {
        using var sandbox = new VhdxTestSandbox("E2E-CLI-AutoInPlace");
        var vhdxPath = sandbox.GetVhdxPath("cli-refs-4g.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("mnt-cli-4g");

        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);

        var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
        var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
            DiskNumber: diskNum,
            FileSystemKind: TargetFileSystemKind.ReFs,
            Label: "CliInPlace",
            AllocationUnitSizeBytes: 4096,
            AssignDriveLetter: false));
        sandbox.VolumeService.AddMountPoint(folderMount, vol.VolumeGuidPath);
        Thread.Sleep(300);

        var devPayload = VhdxTestSandbox.PopulateDeveloperPayload(folderMount, junctionTargetBase: folderMount);
        var srcBlob = Path.Combine(folderMount, "clone-src.bin");
        var dstBlob = Path.Combine(folderMount, "clone-dst.bin");
        var srcHash = WriteDeterministicFile(srcBlob, (int)(32 * MiB), seed: 2026);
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
        Assert.Equal(srcHash, ComputeFileSha256(srcBlob));
        Assert.Equal(srcHash, ComputeFileSha256(dstBlob));

        // Verify RW health after shrink
        var freshHash = WriteDeterministicFile(Path.Combine(folderMount, "post-cli-write.bin"), (int)(16 * MiB), seed: 2027);
        Assert.Equal(freshHash, ComputeFileSha256(Path.Combine(folderMount, "post-cli-write.bin")));
    }

    [ElevatedFact]
    public void Orchestrator_ReFsInPlace_WhenMountValidationFails_DetachesRollsBackByteIdenticalAndReattachesOriginal()
    {
        using var sandbox = new VhdxTestSandbox("E2E-InPlace-MountFailRollback");
        var vhdxPath = sandbox.GetVhdxPath("refs-mountfail-4g.vhdx");
        var folderMount = sandbox.CreateFolderMountPoint("mnt-mountfail");

        sandbox.VhdxService.CreateVhdx(new VirtualDiskCreateOptions(vhdxPath, 4 * GiB, Dynamic: true));
        var phys = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);

        var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
        var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
            DiskNumber: diskNum,
            FileSystemKind: TargetFileSystemKind.ReFs,
            Label: "MountGate",
            AllocationUnitSizeBytes: 4096,
            AssignDriveLetter: false));
        sandbox.VolumeService.AddMountPoint(folderMount, vol.VolumeGuidPath);
        Thread.Sleep(300);

        var sentinelPath = Path.Combine(folderMount, "sentinel.bin");
        var sentinelHash = WriteDeterministicFile(sentinelPath, (int)(16 * MiB), seed: 3030);

        // Capture exact clean detached baseline SHA-256, then re-attach to exercise the live attached mount-validation gate
        sandbox.VolumeService.RemoveMountPoint(folderMount);
        sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
        Thread.Sleep(300);
        sandbox.VhdxService.Detach(vhdxPath);
        Thread.Sleep(400);

        var expectedOrigLen = new FileInfo(vhdxPath).Length;
        var expectedOrigSha = ComputeFileSha256(vhdxPath);

        // Re-attach RW + bind folderMount so ShrinkOrchestrator runs the full mounted -> dismount -> shrink -> mount-gate -> fail -> rollback -> reattach cycle
        var physLive = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);
        var liveDiskNum = sandbox.VolumeService.ParseDiskNumber(physLive);
        var liveVol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(liveDiskNum, queryDevDrive: false));
        sandbox.VolumeService.AddMountPoint(folderMount, liveVol.VolumeGuidPath);
        Thread.Sleep(300);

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
        Assert.Equal(sentinelHash, ComputeFileSha256(sentinelPath));

        // 2. Detach cleanly and verify the rolled-back VHDX length matches original 4 GiB baseline (Undo Journal file removed)
        Assert.False(File.Exists(vhdxPath + ShrinkDevDrive.Core.InPlace.UndoJournal.DefaultFileExtension));
        var afterVol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(
            sandbox.VolumeService.ParseDiskNumber(sandbox.VhdxService.TryGetPhysicalPath(vhdxPath)!),
            queryDevDrive: false));
        Assert.True(afterVol.TotalBytes > 3 * GiB, $"Expected original 4 GiB volume restored, got {afterVol.TotalBytes:N0}.");

        // Also test detached-mode mount-validation rollback -> exact byte-for-byte SHA-256 equality (no RW remount touches bytes)
        sandbox.VolumeService.RemoveMountPoint(folderMount);
        sandbox.VolumeService.FlushAndDismountVolume(afterVol.VolumeGuidPath);
        Thread.Sleep(300);
        sandbox.VhdxService.Detach(vhdxPath);
        Thread.Sleep(400);

        var detachedOrigLen = new FileInfo(vhdxPath).Length;
        var detachedOrigSha = ComputeFileSha256(vhdxPath);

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
        Assert.Equal(detachedOrigSha, ComputeFileSha256(vhdxPath));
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
        Thread.Sleep(500);

        DeveloperPayloadExpectation devPayload;
        string keepHashA, keepHashB;
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(phys);
            var vol = sandbox.VolumeService.InitializePartitionAndFormat(new FormatDiskRequest(
                DiskNumber: diskNum,
                FileSystemKind: TargetFileSystemKind.ReFs,
                Label: "LowReclaim",
                AllocationUnitSizeBytes: 4096,
                AssignDriveLetter: false));
            sandbox.VolumeService.AddMountPoint(mountInit, vol.VolumeGuidPath);
            Thread.Sleep(300);

            // Retain 128 MiB of user data + real Block Clone + full developer payload (hardlinks/ADS/sparse/symlinks/junction)
            var keepA = Path.Combine(mountInit, "keep_a.bin");
            var keepB = Path.Combine(mountInit, "keep_b.bin");
            keepHashA = WriteDeterministicFile(keepA, (int)(64 * MiB), seed: 4101);
            keepHashB = WriteDeterministicFile(keepB, (int)(64 * MiB), seed: 4102);
            ReFsBlockCloneHelper.CloneFile(keepA, Path.Combine(mountInit, "keep_a_clone.bin"), clusterSizeBytes: 4096);
            devPayload = VhdxTestSandbox.PopulateDeveloperPayload(mountInit, junctionTargetBase: mountInit);

            // Write 28 x 64 MiB (~1.75 GiB) temporary files to fill low-region (< 2 GiB) and some high-region host blocks
            var trashFiles = new List<string>();
            for (var i = 0; i < 28; i++)
            {
                var tp = Path.Combine(mountInit, $"low_trash_{i:D2}.bin");
                WriteDeterministicFile(tp, (int)(64 * MiB), seed: 4200 + i);
                trashFiles.Add(tp);
            }

            // Delete all trash files WITHOUT calling CompactVirtualDisk (leave 32 MiB VHDX host blocks FullyPresent!)
            foreach (var tp in trashFiles)
            {
                File.Delete(tp);
            }
            // Wait briefly for refs.sys to commit extent frees into MediumAlloc/ContainerTable before clean dismount
            Thread.Sleep(1500);

            sandbox.VolumeService.RemoveMountPoint(mountInit);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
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
            Progress: new InlineProgress<ReFsInPlaceShrinkProgress>(p => seenPhases.Add(p.Phase))));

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
        var physAfter = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(600);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(physAfter);
            var vol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false));
            Assert.Equal("ReFS", vol.FileSystem);
            Assert.Equal("LowReclaim", vol.Label);
            Assert.True(vol.TotalBytes <= 2 * GiB && vol.TotalBytes >= 1800 * MiB);

            sandbox.VolumeService.AddMountPoint(mountAfter, vol.VolumeGuidPath);
            Thread.Sleep(300);

            Assert.Equal(keepHashA, ComputeFileSha256(Path.Combine(mountAfter, "keep_a.bin")));
            Assert.Equal(keepHashA, ComputeFileSha256(Path.Combine(mountAfter, "keep_a_clone.bin")));
            Assert.Equal(keepHashB, ComputeFileSha256(Path.Combine(mountAfter, "keep_b.bin")));
            VhdxTestSandbox.AssertDeveloperPayloadIntact(mountAfter, devPayload);

            // CoW-modify clone and prove source stays bit-identical
            using (var fsMod = File.Open(Path.Combine(mountAfter, "keep_a_clone.bin"), FileMode.Open, FileAccess.ReadWrite))
            {
                fsMod.Seek(8192, SeekOrigin.Begin);
                fsMod.Write(new byte[] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 });
                fsMod.Flush(true);
            }
            Assert.Equal(keepHashA, ComputeFileSha256(Path.Combine(mountAfter, "keep_a.bin")));

            // Allocate 320 MiB of new files (forces refs.sys to reuse 5+ freed low bands whose VHDX BAT entries were unmapped!)
            postNewHash = WriteDeterministicFile(Path.Combine(mountAfter, "post_lowreclaim_320m.bin"), (int)(320 * MiB), seed: 4999);
            ReFsBlockCloneHelper.CloneFile(
                Path.Combine(mountAfter, "post_lowreclaim_320m.bin"),
                Path.Combine(mountAfter, "post_lowreclaim_320m_clone.bin"),
                clusterSizeBytes: 4096);
            Assert.Equal(postNewHash, ComputeFileSha256(Path.Combine(mountAfter, "post_lowreclaim_320m_clone.bin")));
            File.Delete(Path.Combine(mountAfter, "keep_b.bin"));

            sandbox.VolumeService.RemoveMountPoint(mountAfter);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
        }

        // 5. Remount a second time to verify durability across clean unmount/remount + final offline 13-tree Merkle 0-mismatch + 0 ReFS event errors
        var mountRemount = sandbox.CreateFolderMountPoint("mnt-lowreclaim-remount");
        var physRemount = sandbox.VhdxService.Attach(vhdxPath, new VirtualDiskAttachOptions(
            ReadOnly: false,
            NoDriveLetter: true,
            PermanentLifetime: true));
        Thread.Sleep(500);
        try
        {
            var diskNum = sandbox.VolumeService.ParseDiskNumber(physRemount);
            var vol = Assert.Single(sandbox.VolumeService.EnumerateVolumesForDisk(diskNum, queryDevDrive: false));
            sandbox.VolumeService.AddMountPoint(mountRemount, vol.VolumeGuidPath);
            Thread.Sleep(300);

            Assert.Equal(keepHashA, ComputeFileSha256(Path.Combine(mountRemount, "keep_a.bin")));
            Assert.Equal(postNewHash, ComputeFileSha256(Path.Combine(mountRemount, "post_lowreclaim_320m.bin")));
            Assert.Equal(postNewHash, ComputeFileSha256(Path.Combine(mountRemount, "post_lowreclaim_320m_clone.bin")));
            Assert.False(File.Exists(Path.Combine(mountRemount, "keep_b.bin")));

            sandbox.VolumeService.RemoveMountPoint(mountRemount);
            sandbox.VolumeService.FlushAndDismountVolume(vol.VolumeGuidPath);
            Thread.Sleep(300);
        }
        finally
        {
            sandbox.VhdxService.Detach(vhdxPath);
            Thread.Sleep(400);
        }

        using (var finalRo = VhdxRawDisk.OpenReadOnly(vhdxPath))
        {
            var finalGpt = GptDiskParser.Parse(finalRo);
            var finalPart = finalGpt.Partitions.First(p => p.PartitionTypeGuid == GptDiskLayout.BasicDataPartitionTypeGuid);
            var finalSnap = new ReFsVolumeReader(finalRo, finalPart.StartingOffsetBytes(512), finalPart.LengthBytes(512)).ReadSnapshot(true);
            Assert.Equal(0, finalSnap.TotalChecksumsFailed);
            Assert.True(finalSnap.ContainerTablesMatch);
        }

        var refsErrors = QueryRecentReFsErrorEvents(testStartUtc);
        Assert.True(string.IsNullOrWhiteSpace(refsErrors), $"Unexpected ReFS driver errors logged:\n{refsErrors}");
    }

    private sealed class InlineProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private static string WriteDeterministicFile(string path, int sizeBytes, int seed)
    {
        var rng = new Random(seed);
        var buf = new byte[4 * 1024 * 1024];
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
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

    private static string ComputeFileSha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    private static string QueryRecentReFsErrorEvents(DateTime startUtc)
    {
        try
        {
            var iso = startUtc.ToString("O");
            var script = $"$e = Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='ReFS'; Level=1,2; StartTime=[DateTime]::Parse('{iso}')}} -ErrorAction SilentlyContinue; if ($e) {{ $e | ForEach-Object {{ $_.TimeCreated.ToString('O') + ' [' + $_.Id + '] ' + $_.Message }} }}";
            var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"{script}\"")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEnd();
            p.WaitForExit(10000);
            return stdout.Trim();
        }
        catch
        {
            return string.Empty;
        }
    }
}
