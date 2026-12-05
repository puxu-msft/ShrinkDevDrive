using ShrinkDevDrive.Core.Migration;
using ShrinkDevDrive.Tests.Infrastructure;

namespace ShrinkDevDrive.Tests;

[Trait(TestLayers.TraitName, TestLayers.Integration)]
public sealed class TransactionalSwapManagerTests : IDisposable
{
    private readonly string _tempDir;

    public TransactionalSwapManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ShrinkDevDrive-SwapTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void ExecuteSwap_CommitsAndRetainsBackupByDefault()
    {
        var orig = Path.Combine(_tempDir, "disk.vhdx");
        var replacement = Path.Combine(_tempDir, "disk.staging.vhdx");
        File.WriteAllText(orig, "ORIGINAL-VHDX");
        File.WriteAllText(replacement, "SHRUNK-VHDX");

        var mgr = new TransactionalSwapManager();
        var journal = mgr.ExecuteSwap(orig, replacement, postSwapValidator: path =>
        {
            Assert.Equal("SHRUNK-VHDX", File.ReadAllText(path));
        }, deleteBackupOnCommit: false);

        Assert.Equal(SwapTransactionState.Committed, journal.State);
        Assert.Equal("SHRUNK-VHDX", File.ReadAllText(orig));
        Assert.True(File.Exists(journal.BackupPath));
        Assert.Equal("ORIGINAL-VHDX", File.ReadAllText(journal.BackupPath));
        Assert.False(File.Exists(replacement));
    }

    [Fact]
    public void ExecuteSwap_RollsBackAtomicallyWhenPostSwapValidationFails()
    {
        var orig = Path.Combine(_tempDir, "disk.vhdx");
        var replacement = Path.Combine(_tempDir, "disk.staging.vhdx");
        File.WriteAllText(orig, "ORIGINAL-VHDX");
        File.WriteAllText(replacement, "CORRUPT-NEW-VHDX");

        var mgr = new TransactionalSwapManager();
        Assert.Throws<InvalidOperationException>(() =>
            mgr.ExecuteSwap(orig, replacement, postSwapValidator: _ =>
                throw new InvalidOperationException("Simulated mount failure")));

        // Original must be restored intact and replacement returned to its staging path
        Assert.True(File.Exists(orig));
        Assert.Equal("ORIGINAL-VHDX", File.ReadAllText(orig));
        Assert.True(File.Exists(replacement));
        Assert.Equal("CORRUPT-NEW-VHDX", File.ReadAllText(replacement));
    }

    [Fact]
    public void ExecuteSwap_InvokesPreRollbackCleanupToReleaseLockBeforeRestoringBackup()
    {
        var orig = Path.Combine(_tempDir, "locked-disk.vhdx");
        var replacement = Path.Combine(_tempDir, "locked-disk.staging.vhdx");
        File.WriteAllText(orig, "ORIGINAL-VHDX");
        File.WriteAllText(replacement, "NEW-VHDX");

        FileStream? simulatedMountLock = null;
        var cleanupInvoked = false;
        var mgr = new TransactionalSwapManager();

        try
        {
            Assert.Throws<InvalidOperationException>(() =>
                mgr.ExecuteSwap(
                    orig,
                    replacement,
                    postSwapValidator: swappedPath =>
                    {
                        // Simulate vhdmp locking the swapped VHDX after attach, then failing before commit.
                        simulatedMountLock = new FileStream(swappedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                        throw new InvalidOperationException("Simulated mount point failure after attach");
                    },
                    preRollbackCleanup: _ =>
                    {
                        cleanupInvoked = true;
                        simulatedMountLock?.Dispose();
                        simulatedMountLock = null;
                    }));
        }
        finally
        {
            simulatedMountLock?.Dispose();
        }

        Assert.True(cleanupInvoked);
        Assert.Equal("ORIGINAL-VHDX", File.ReadAllText(orig));
        Assert.Equal("NEW-VHDX", File.ReadAllText(replacement));
    }

    [Fact]
    public void ExecuteSwap_SupportsExplicitBackupAndStagingInSeparateSubdirectory()
    {
        var stagingDir = Path.Combine(_tempDir, "staging");
        Directory.CreateDirectory(stagingDir);

        var orig = Path.Combine(_tempDir, "prod.vhdx");
        var replacement = Path.Combine(stagingDir, "prod.shrink-staging-123.vhdx");
        var explicitBackup = Path.Combine(stagingDir, "prod.shrink-backup-explicit.vhdx");
        File.WriteAllText(orig, "ORIGINAL-BYTES");
        File.WriteAllText(replacement, "REBUILT-BYTES");

        var mgr = new TransactionalSwapManager();
        var journal = mgr.ExecuteSwap(orig, replacement, explicitBackupPath: explicitBackup, deleteBackupOnCommit: false);

        Assert.Equal(SwapTransactionState.Committed, journal.State);
        Assert.Equal("REBUILT-BYTES", File.ReadAllText(orig));
        Assert.Equal("ORIGINAL-BYTES", File.ReadAllText(explicitBackup));
        Assert.False(File.Exists(replacement));
        Assert.True(TransactionalSwapManager.AreSameVolume(orig, explicitBackup));
    }
}
