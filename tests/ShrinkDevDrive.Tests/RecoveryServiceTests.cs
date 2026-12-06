using System.Text.Json;
using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Core.VirtualDisk;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Integration)]
public sealed class RecoveryServiceTests : IDisposable
{
    private readonly string _tempDir;

    public RecoveryServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-RecTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void ScanRollbackAndCleanup_DetachesAttachedSwappedFile_RestoresOriginal_AndCleansOrphanStaging()
    {
        var origPath = Path.Combine(_tempDir, "dev.vhdx");
        var stagingPath = Path.Combine(_tempDir, "dev.shrink-staging-abc123.vhdx");
        var orphanPath = Path.Combine(_tempDir, "other.shrink-staging-deadbeef.vhdx");
        var backupPath = Path.Combine(_tempDir, "dev.shrink-backup-20261205.vhdx");
        var journalPath = origPath + ".shrink-journal.json";

        // Simulate crash mid-postSwapValidator: swapped file sits at origPath (and is attached!), backup sits at backupPath
        File.WriteAllText(origPath, "SWAPPED-INCOMPLETE-VHDX");
        File.WriteAllText(backupPath, "ORIGINAL-GOOD-VHDX");
        File.WriteAllText(Path.Combine(_tempDir, "other.vhdx"), "CO-LOCATED-SOURCE-VHDX");
        File.WriteAllText(orphanPath, "ORPHAN-STAGING");

        var journal = new SwapJournal(origPath, stagingPath, backupPath, SwapTransactionState.Swapped, DateTimeOffset.UtcNow);
        File.WriteAllText(journalPath, JsonSerializer.Serialize(journal));

        var stubVhdx = new StubDetachTrackingVhdxService([origPath, orphanPath]);
        var svc = new RecoveryService(stubVhdx);

        // 1. Scan discovers journal, orphan staging, and backup
        var scan = svc.Scan(_tempDir);
        Assert.Single(scan.Journals);
        Assert.True(scan.Journals[0].NeedsRollback);
        Assert.Single(scan.OrphanStagingFiles);
        Assert.True(scan.OrphanStagingFiles[0].IsAttached);
        Assert.Single(scan.BackupFiles);

        // 2. Rollback detaches attached swapped origPath first, restores backup -> origPath, and moves swapped -> stagingPath
        var rolled = svc.RollbackJournal(journalPath, deleteJournalAfterRollback: true);
        Assert.Equal(SwapTransactionState.RolledBack, rolled.State);
        Assert.Contains(Path.GetFullPath(origPath), stubVhdx.DetachedPaths);
        Assert.Equal("ORIGINAL-GOOD-VHDX", File.ReadAllText(origPath));
        Assert.Equal("SWAPPED-INCOMPLETE-VHDX", File.ReadAllText(stagingPath));
        Assert.False(File.Exists(journalPath));

        // 3. Cleanup orphan staging detaches attached orphan and deletes only safe staging files (refusing backup/original)
        var cleanup = svc.CleanupOrphanStagingFiles([orphanPath, stagingPath, origPath, backupPath]);
        Assert.Equal(2, cleanup.CleanedStagingFiles.Count);
        Assert.False(File.Exists(orphanPath));
        Assert.False(File.Exists(stagingPath));
        Assert.True(File.Exists(origPath)); // Protected: not a staging file
        Assert.Contains(Path.GetFullPath(orphanPath), stubVhdx.DetachedPaths);
    }

    private sealed class StubDetachTrackingVhdxService : IVirtualDiskService
    {
        private readonly HashSet<string> _attached;
        public List<string> DetachedPaths { get; } = [];

        public StubDetachTrackingVhdxService(IEnumerable<string> attachedPaths)
        {
            _attached = attachedPaths.Select(Path.GetFullPath).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        public string? TryGetPhysicalPath(string vhdxPath) =>
            _attached.Contains(Path.GetFullPath(vhdxPath)) ? @"\\.\PhysicalDrive99" : null;

        public void Detach(string vhdxPath)
        {
            var full = Path.GetFullPath(vhdxPath);
            _attached.Remove(full);
            DetachedPaths.Add(full);
        }

        public VirtualDiskInfo GetInfo(string vhdxPath) => throw new NotImplementedException();
        public void CreateVhdx(VirtualDiskCreateOptions options) => throw new NotImplementedException();
        public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null) => throw new NotImplementedException();
        public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true) => throw new NotImplementedException();
        public VirtualDiskResizeResult Resize(string vhdxPath, ulong? newVirtualSizeBytes, bool resizeToSmallestSafe = false, bool allowUnsafeVirtualSize = false) => throw new NotImplementedException();
    }
}
