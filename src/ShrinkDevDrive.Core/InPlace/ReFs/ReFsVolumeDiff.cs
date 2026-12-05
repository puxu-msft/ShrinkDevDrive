using System.Text;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed record ByteRangeDiff(int Offset, int Length, string BeforeHex, string AfterHex);

/// <summary>
/// Structure-by-structure diff generator for comparing two ReFS 3.14 volume snapshots
/// (for example 2 GiB freshly formatted vs extended in-place to 4 GiB by native Windows refs.sys).
/// </summary>
public static class ReFsVolumeDiff
{
    public static IReadOnlyList<ByteRangeDiff> DiffBytes(ReadOnlySpan<byte> before, ReadOnlySpan<byte> after)
    {
        var diffs = new List<ByteRangeDiff>();
        var minLen = Math.Min(before.Length, after.Length);
        var i = 0;
        while (i < minLen)
        {
            if (before[i] == after[i])
            {
                i++;
                continue;
            }
            var start = i;
            while (i < minLen && before[i] != after[i])
            {
                i++;
            }
            diffs.Add(new ByteRangeDiff(
                start,
                i - start,
                Convert.ToHexString(before.Slice(start, i - start)),
                Convert.ToHexString(after.Slice(start, i - start))));
        }

        if (before.Length != after.Length)
        {
            diffs.Add(new ByteRangeDiff(
                minLen,
                Math.Abs(before.Length - after.Length),
                before.Length > minLen ? Convert.ToHexString(before.Slice(minLen)) : "<EOF>",
                after.Length > minLen ? Convert.ToHexString(after.Slice(minLen)) : "<EOF>"));
        }

        return diffs;
    }

    public static string FormatReport(string beforeLabel, ReFsVolumeSnapshot before, string afterLabel, ReFsVolumeSnapshot after)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"=== ReFS 3.14 Structural Diff: {beforeLabel} -> {afterLabel} ===");
        sb.AppendLine();

        sb.AppendLine("[1] Primary VBR Byte Diffs:");
        AppendByteDiffs(sb, before.PrimaryVbr.RawBytes, after.PrimaryVbr.RawBytes);
        sb.AppendLine($"    TotalSectors: {before.PrimaryVbr.TotalSectors} (0x{before.PrimaryVbr.TotalSectors:X}) -> {after.PrimaryVbr.TotalSectors} (0x{after.PrimaryVbr.TotalSectors:X})");
        sb.AppendLine($"    TotalClusters: {before.PrimaryVbr.TotalClusters} -> {after.PrimaryVbr.TotalClusters}");
        sb.AppendLine($"    TotalContainers: {before.PrimaryVbr.TotalContainers} -> {after.PrimaryVbr.TotalContainers}");
        sb.AppendLine();

        sb.AppendLine("[2] Primary Superblock Byte Diffs:");
        AppendByteDiffs(sb, before.PrimarySuperblock.RawBytes, after.PrimarySuperblock.RawBytes);
        sb.AppendLine($"    Backup SUPB1 LCN: 0x{before.BackupSuperblock1.PhysicalLcn:X} -> 0x{after.BackupSuperblock1.PhysicalLcn:X}");
        sb.AppendLine($"    Backup SUPB2 LCN: 0x{before.BackupSuperblock2.PhysicalLcn:X} -> 0x{after.BackupSuperblock2.PhysicalLcn:X}");
        sb.AppendLine();

        sb.AppendLine("[3] Active Checkpoint Summary:");
        sb.AppendLine($"    Before: Slot={before.ActiveCheckpoint.SlotIndex}, LCN=0x{before.ActiveCheckpoint.PhysicalLcn:X}, VClock={before.ActiveCheckpoint.VirtualClock}, AClock={before.ActiveCheckpoint.AllocatorClock}, Roots={before.ActiveCheckpoint.Roots.Count}");
        sb.AppendLine($"    After : Slot={after.ActiveCheckpoint.SlotIndex}, LCN=0x{after.ActiveCheckpoint.PhysicalLcn:X}, VClock={after.ActiveCheckpoint.VirtualClock}, AClock={after.ActiveCheckpoint.AllocatorClock}, Roots={after.ActiveCheckpoint.Roots.Count}");
        AppendByteDiffs(sb, before.ActiveCheckpoint.RawBytes, after.ActiveCheckpoint.RawBytes, maxDiffs: 40);
        sb.AppendLine();

        sb.AppendLine("[4] Root Trees Comparison:");
        var maxRoots = Math.Max(before.Trees.Count, after.Trees.Count);
        for (var i = 0; i < maxRoots; i++)
        {
            var bt = i < before.Trees.Count ? before.Trees[i] : null;
            var at = i < after.Trees.Count ? after.Trees[i] : null;
            sb.AppendLine($"    Root #{bt?.RootIndex ?? at?.RootIndex}: TableId=0x{bt?.TableIdLow ?? at?.TableIdLow:X}/0x{bt?.TableIdHigh ?? at?.TableIdHigh:X}");
            if (bt is not null && at is not null)
            {
                sb.AppendLine($"      Pages: {bt.TotalPagesVisited} -> {at.TotalPagesVisited} | LiveRows: {bt.LiveRows} -> {at.LiveRows} | Deleted: {bt.DeletedRows} -> {at.DeletedRows} | RootLCN: 0x{bt.RootLcn:X} -> 0x{at.RootLcn:X}");
                var descDiffs = DiffBytes(bt.RootTableDescriptorBytes, at.RootTableDescriptorBytes);
                if (descDiffs.Count > 0)
                {
                    sb.AppendLine($"      RootTableDescriptor ({bt.RootTableDescriptorBytes.Length}B -> {at.RootTableDescriptorBytes.Length}B) has {descDiffs.Count} changed range(s):");
                    foreach (var d in descDiffs.Take(16))
                    {
                        sb.AppendLine($"        +0x{d.Offset:X3} ({d.Length}B): {d.BeforeHex} -> {d.AfterHex}");
                    }
                }
            }
        }
        sb.AppendLine();

        sb.AppendLine($"[5] Container Table #7 Diff: {before.ContainerTable7.Count} -> {after.ContainerTable7.Count} containers");
        var beforeMap = before.ContainerTable7.ToDictionary(c => c.ContainerId);
        var afterMap = after.ContainerTable7.ToDictionary(c => c.ContainerId);
        var added = afterMap.Keys.Except(beforeMap.Keys).OrderBy(x => x).ToList();
        var removed = beforeMap.Keys.Except(afterMap.Keys).OrderBy(x => x).ToList();
        var changed = beforeMap.Keys.Intersect(afterMap.Keys)
            .Where(k => !beforeMap[k].RawValue.AsSpan().SequenceEqual(afterMap[k].RawValue))
            .OrderBy(x => x)
            .ToList();
        sb.AppendLine($"    Added: {added.Count}, Removed: {removed.Count}, ValueChanged: {changed.Count}");
        foreach (var id in added.Take(16))
        {
            var c = afterMap[id];
            sb.AppendLine($"      + Container 0x{id:X}: PhysStart=0x{c.PhysicalStartCluster:X}, Len=0x{c.PhysicalLengthClusters:X}");
        }
        foreach (var id in changed.Take(16))
        {
            var bc = beforeMap[id];
            var ac = afterMap[id];
            sb.AppendLine($"      ~ Container 0x{id:X}: PhysStart 0x{bc.PhysicalStartCluster:X} -> 0x{ac.PhysicalStartCluster:X}");
        }

        return sb.ToString();
    }

    private static void AppendByteDiffs(StringBuilder sb, byte[] before, byte[] after, int maxDiffs = 32)
    {
        var diffs = DiffBytes(before, after);
        if (diffs.Count == 0)
        {
            sb.AppendLine("    (identical)");
            return;
        }
        foreach (var d in diffs.Take(maxDiffs))
        {
            sb.AppendLine($"    +0x{d.Offset:X4} ({d.Length}B): {d.BeforeHex} -> {d.AfterHex}");
        }
        if (diffs.Count > maxDiffs)
        {
            sb.AppendLine($"    ... and {diffs.Count - maxDiffs} more changed byte range(s).");
        }
    }
}
