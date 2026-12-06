using System.Numerics;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

internal enum SparseBitsetAddResult
{
    Added = 0,
    AlreadyPresent = 1,
    BudgetExceeded = 2
}

/// <summary>
/// Band-granular lazy sparse bitset for 100% exact page/cluster alias deduplication across arbitrarily large
/// ReFS volumes (up to 64 TiB+) without silently dropping tracking past a fixed 65,536-entry cap (SR-04).
/// Each touched 16,384-cluster band allocates only 2 KiB (256 x ulong). If the hard memory/count budget is
/// exceeded, returns <see cref="SparseBitsetAddResult.BudgetExceeded"/> so callers fail closed as Incomplete.
/// </summary>
internal sealed class SparsePhysicalClusterBitset
{
    public const int DefaultMaxAllocatedBands = 65_536; // 128 MiB hard upper bound (> 1 billion clusters)
    private const int BitsPerBand = 16_384;
    private const int WordsPerBand = BitsPerBand / 64; // 256 ulongs = 2 KiB

    private readonly Dictionary<ulong, ulong[]> _bands = new();
    private readonly int _maxAllocatedBands;
    private readonly long _maxTotalSetBits;
    private long _count;

    public SparsePhysicalClusterBitset(
        int maxAllocatedBands = DefaultMaxAllocatedBands,
        long maxTotalSetBits = long.MaxValue)
    {
        if (maxAllocatedBands < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxAllocatedBands));
        }
        if (maxTotalSetBits < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxTotalSetBits));
        }
        _maxAllocatedBands = maxAllocatedBands;
        _maxTotalSetBits = maxTotalSetBits;
    }

    public long Count => _count;
    public int AllocatedBandCount => _bands.Count;
    public bool BudgetExceeded { get; private set; }

    public SparseBitsetAddResult TryAdd(ulong clusterOrKey)
    {
        var band = clusterOrKey >> 14;
        var bit = (int)(clusterOrKey & 0x3FFFUL);
        var wordIdx = bit >> 6;
        var mask = 1UL << (bit & 63);

        if (_bands.TryGetValue(band, out var words))
        {
            if ((words[wordIdx] & mask) != 0)
            {
                return SparseBitsetAddResult.AlreadyPresent;
            }
            if (_count >= _maxTotalSetBits)
            {
                BudgetExceeded = true;
                return SparseBitsetAddResult.BudgetExceeded;
            }
            words[wordIdx] |= mask;
            _count++;
            return SparseBitsetAddResult.Added;
        }

        if (_bands.Count >= _maxAllocatedBands || _count >= _maxTotalSetBits)
        {
            BudgetExceeded = true;
            return SparseBitsetAddResult.BudgetExceeded;
        }

        words = new ulong[WordsPerBand];
        words[wordIdx] = mask;
        _bands[band] = words;
        _count++;
        return SparseBitsetAddResult.Added;
    }

    /// <summary>
    /// Fast path for a 4-cluster aligned contiguous 16 KiB ReFS page: single dictionary lookup and single
    /// 4-bit mask check/set inside one ulong word (4x fewer hash lookups on 64 TiB volumes).
    /// Falls back to per-cluster TryAdd if unaligned or near budget ceiling.
    /// </summary>
    public SparseBitsetAddResult TryAddContiguous4(ulong plcn0)
    {
        var bit = (int)(plcn0 & 0x3FFFUL);
        if ((bit & 3) == 0 && _count <= _maxTotalSetBits - 4)
        {
            var band = plcn0 >> 14;
            var wordIdx = bit >> 6;
            var mask = 0xFUL << (bit & 63);

            if (_bands.TryGetValue(band, out var words))
            {
                if ((words[wordIdx] & mask) != 0)
                {
                    return SparseBitsetAddResult.AlreadyPresent;
                }
                words[wordIdx] |= mask;
                _count += 4;
                return SparseBitsetAddResult.Added;
            }

            if (_bands.Count >= _maxAllocatedBands)
            {
                BudgetExceeded = true;
                return SparseBitsetAddResult.BudgetExceeded;
            }

            words = new ulong[WordsPerBand];
            words[wordIdx] = mask;
            _bands[band] = words;
            _count += 4;
            return SparseBitsetAddResult.Added;
        }

        for (ulong k = 0; k < 4; k++)
        {
            var r = TryAdd(plcn0 + k);
            if (r != SparseBitsetAddResult.Added)
            {
                return r;
            }
        }
        return SparseBitsetAddResult.Added;
    }

    public bool Contains(ulong clusterOrKey)
    {
        var band = clusterOrKey >> 14;
        if (!_bands.TryGetValue(band, out var words))
        {
            return false;
        }
        var bit = (int)(clusterOrKey & 0x3FFFUL);
        return (words[bit >> 6] & (1UL << (bit & 63))) != 0;
    }
}

public enum ReFsClusterOwnerKind : byte
{
    None = 0,
    FixedVbrSupb = 1,
    ActiveChkp = 2,
    StandbyChkp = 3,
    RebuiltTree = 4,
    NonRebuiltTree = 5,
    StandbyTree = 6,
    ObjectSubtree = 7,
    NonTreeExtent = 8,
    MlogRedoLog = 9
}

/// <summary>
/// Global single-source-of-truth physical cluster ownership graph constructed across BOTH Active and Standby
/// Checkpoints, all 13 B+ trees, fixed VBR/SUPB/CHKP structures, verified non-tree extents, and MLog bands
/// (SR-04, SR-05, SR-06, SR-07).
/// Enforces pairwise cluster exclusivity within each Checkpoint (including CT #7 vs CT #8, tree vs tree,
/// and fixed region vs tree), proves old-tail band exclusivity cluster-by-cluster, and cross-verifies every
/// claimed cluster against on-disk allocator bitmaps.
/// </summary>
internal sealed class ReFsPhysicalClusterOwnerMap
{
    public const int DefaultMaxTrackedMetadataBands = 16_384; // 512 MiB hard upper bound (typical volume uses < 5 MiB)

    // Encoded owner tags stored in sparse per-band ushort[cpc] maps:
    //   0 = None
    //   1 = FixedVbrSupb
    //   2 = ActiveChkp
    //   3 = StandbyChkp
    //   10..22 = Tree Root #(tag - 10)
    //   30 = ObjectSubtree
    //   31 = NonTreeExtent
    private const ushort TagNone = 0;
    private const ushort TagFixedVbrSupb = 1;
    private const ushort TagActiveChkp = 2;
    private const ushort TagStandbyChkp = 3;
    private const ushort TagTreeBase = 10;
    private const ushort TagObjectSubtree = 30;
    private const ushort TagNonTreeExtent = 31;

    private readonly uint _cpc;
    private readonly ulong _totalClusters;
    private readonly int _maxTrackedBands;
    private readonly Dictionary<ulong, ushort[]> _activeOwners = new();
    private readonly Dictionary<ulong, ushort[]> _standbyOwners = new();
    private readonly Dictionary<ulong, byte[]> _nonTreeExtentClusterBitsets = new();
    private readonly BandBitSet _activeTreeBands;
    private readonly BandBitSet _standbyTreeBands;
    private readonly BandBitSet _nonRebuiltBands;
    private readonly BandBitSet _nonTreeExtentBands;
    private readonly BandBitSet _mlogBands;
    private readonly List<string> _conflicts = new();
    private readonly HashSet<ulong> _conflictingLcns = new();

    public ReFsPhysicalClusterOwnerMap(
        ulong totalContainers,
        uint clustersPerContainer,
        ulong totalClusters,
        int maxTrackedMetadataBands = DefaultMaxTrackedMetadataBands)
    {
        _cpc = clustersPerContainer;
        _totalClusters = totalClusters;
        _maxTrackedBands = Math.Max(1, maxTrackedMetadataBands);
        _activeTreeBands = new BandBitSet(totalContainers);
        _standbyTreeBands = new BandBitSet(totalContainers);
        _nonRebuiltBands = new BandBitSet(totalContainers);
        _nonTreeExtentBands = new BandBitSet(totalContainers);
        _mlogBands = new BandBitSet(totalContainers);
    }

    public bool BudgetExceeded { get; private set; }
    public IReadOnlyList<string> OwnershipConflicts => _conflicts;
    public IReadOnlySet<ulong> ConflictingLcns => _conflictingLcns;
    public IReadOnlySet<ulong> NonRebuiltOwnedBands => _nonRebuiltBands;
    public IReadOnlySet<ulong> NonTreeExtentBands => _nonTreeExtentBands;
    public IReadOnlySet<ulong> MlogBands => _mlogBands;
    public int TrackedNonTreeExtentBandCount => _nonTreeExtentClusterBitsets.Count;

    public static bool IsRebuiltSystemRoot(int rootIndex) => rootIndex is 1 or 2 or 7 or 8 or 11 or 12;

    private static string FormatTag(ushort tag, bool isStandby)
    {
        return tag switch
        {
            TagNone => "None",
            TagFixedVbrSupb => "FixedVbrSupb",
            TagActiveChkp => "ActiveChkp",
            TagStandbyChkp => "StandbyChkp",
            TagObjectSubtree => "ObjectSubtree",
            TagNonTreeExtent => "NonTreeExtent",
            >= TagTreeBase and < TagTreeBase + 20 => isStandby ? $"StandbyTree(Root #{tag - TagTreeBase})" : $"ActiveTree(Root #{tag - TagTreeBase})",
            _ => $"Tag({tag})"
        };
    }

    private void AddConflict(ulong plcn, string message)
    {
        _conflictingLcns.Add(plcn);
        if (_conflicts.Count < 64)
        {
            _conflicts.Add(message);
        }
    }

    private ushort[]? GetOrCreateBandArray(Dictionary<ulong, ushort[]> map, ulong band)
    {
        if (map.TryGetValue(band, out var arr))
        {
            return arr;
        }
        if (_activeOwners.Count + _standbyOwners.Count >= _maxTrackedBands)
        {
            BudgetExceeded = true;
            return null;
        }
        arr = new ushort[_cpc];
        map[band] = arr;
        return arr;
    }

    private byte[]? GetOrCreateExtentBitset(ulong band)
    {
        if (_nonTreeExtentClusterBitsets.TryGetValue(band, out var bm))
        {
            return bm;
        }
        // Each band bitset is only 2 KiB for cpc=16384 (16x smaller than ushort[cpc]); allow up to 65,536 bands (128 MiB) or _maxTrackedBands if lower
        var maxExtentBands = Math.Max(_maxTrackedBands, SparsePhysicalClusterBitset.DefaultMaxAllocatedBands);
        if (_nonTreeExtentClusterBitsets.Count >= maxExtentBands)
        {
            BudgetExceeded = true;
            return null;
        }
        bm = new byte[(_cpc + 7) / 8];
        _nonTreeExtentClusterBitsets[band] = bm;
        return bm;
    }

    public bool HasNonTreeExtentAtCluster(ulong plcn)
    {
        if (_cpc == 0 || plcn >= _totalClusters)
        {
            return false;
        }
        var band = plcn / _cpc;
        if (!_nonTreeExtentClusterBitsets.TryGetValue(band, out var bm))
        {
            return false;
        }
        var off = (int)(plcn % _cpc);
        return (bm[off >> 3] & (1 << (off & 7))) != 0;
    }

    public IEnumerable<(ulong Band, byte[] Bitset)> EnumerateNonTreeExtentBandBitsets()
    {
        foreach (var (band, bm) in _nonTreeExtentClusterBitsets)
        {
            yield return (band, bm);
        }
    }

    public void ClaimFixedSystemCluster(ulong plcn, ReFsClusterOwnerKind kind)
    {
        if (_cpc == 0 || plcn >= _totalClusters)
        {
            return;
        }

        var tag = kind switch
        {
            ReFsClusterOwnerKind.FixedVbrSupb => TagFixedVbrSupb,
            ReFsClusterOwnerKind.ActiveChkp => TagActiveChkp,
            ReFsClusterOwnerKind.StandbyChkp => TagStandbyChkp,
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };

        var band = plcn / _cpc;
        var off = (int)(plcn % _cpc);
        _nonRebuiltBands.Add(band);

        if (HasNonTreeExtentAtCluster(plcn))
        {
            AddConflict(plcn, $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: {FormatTag(tag, false)} overlaps NonTreeExtent (SR-07).");
        }

        var arr = GetOrCreateBandArray(_activeOwners, band);
        if (arr is null) return;

        var existing = arr[off];
        if (existing != TagNone)
        {
            // Allow idempotent re-claim of identical fixed role only for FixedVbrSupb (e.g., if PrimaryVBR == 0 checked twice)
            if (!(existing == TagFixedVbrSupb && tag == TagFixedVbrSupb))
            {
                AddConflict(plcn, $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict between {FormatTag(existing, false)} and {FormatTag(tag, false)} (SR-05/SR-07).");
            }
            return;
        }

        arr[off] = tag;
    }

    public void ClaimActiveTreeCluster(ulong plcn, int rootIndex)
    {
        if (_cpc == 0 || plcn >= _totalClusters)
        {
            return;
        }

        var band = plcn / _cpc;
        var off = (int)(plcn % _cpc);
        _activeTreeBands.Add(band);
        if (!IsRebuiltSystemRoot(rootIndex))
        {
            _nonRebuiltBands.Add(band);
        }

        var newTag = (ushort)(TagTreeBase + rootIndex);
        if (HasNonTreeExtentAtCluster(plcn))
        {
            AddConflict(plcn, $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: {FormatTag(newTag, false)} overlaps NonTreeExtent (SR-07).");
        }

        var arr = GetOrCreateBandArray(_activeOwners, band);
        if (arr is null) return;

        var existing = arr[off];
        if (existing != TagNone)
        {
            AddConflict(
                plcn,
                $"Physical cluster 0x{plcn:X} (Band {band}+{off}) ownership conflict: already claimed by {FormatTag(existing, false)}, cannot also belong to {FormatTag(newTag, false)} (SR-07).");
            return;
        }

        arr[off] = newTag;
    }

    public void ClaimActiveTreeContiguous4(ulong plcn0, int rootIndex)
    {
        if (_cpc == 0 || plcn0 > _totalClusters || _totalClusters - plcn0 < 4)
        {
            for (ulong k = 0; k < 4; k++) ClaimActiveTreeCluster(plcn0 + k, rootIndex);
            return;
        }

        var band = plcn0 / _cpc;
        var off = (int)(plcn0 % _cpc);
        if (off + 4 > (int)_cpc)
        {
            for (ulong k = 0; k < 4; k++) ClaimActiveTreeCluster(plcn0 + k, rootIndex);
            return;
        }

        _activeTreeBands.Add(band);
        if (!IsRebuiltSystemRoot(rootIndex))
        {
            _nonRebuiltBands.Add(band);
        }

        var newTag = (ushort)(TagTreeBase + rootIndex);
        if (_nonTreeExtentClusterBitsets.TryGetValue(band, out var extBm))
        {
            for (var k = 0; k < 4; k++)
            {
                var bit = off + k;
                if ((extBm[bit >> 3] & (1 << (bit & 7))) != 0)
                {
                    AddConflict(
                        plcn0 + (ulong)k,
                        $"Physical cluster 0x{plcn0 + (ulong)k:X} (Band {band}+{bit}) conflict: {FormatTag(newTag, false)} overlaps NonTreeExtent (SR-07).");
                }
            }
        }

        var arr = GetOrCreateBandArray(_activeOwners, band);
        if (arr is null) return;

        if ((arr[off] | arr[off + 1] | arr[off + 2] | arr[off + 3]) == TagNone)
        {
            arr[off] = newTag;
            arr[off + 1] = newTag;
            arr[off + 2] = newTag;
            arr[off + 3] = newTag;
            return;
        }

        for (var k = 0; k < 4; k++)
        {
            var existing = arr[off + k];
            if (existing != TagNone)
            {
                AddConflict(
                    plcn0 + (ulong)k,
                    $"Physical cluster 0x{plcn0 + (ulong)k:X} (Band {band}+{off + k}) ownership conflict: already claimed by {FormatTag(existing, false)}, cannot also belong to {FormatTag(newTag, false)} (SR-07).");
            }
            else
            {
                arr[off + k] = newTag;
            }
        }
    }

    public void ClaimStandbyTreeCluster(ulong plcn, int rootIndex)
    {
        if (_cpc == 0 || plcn >= _totalClusters)
        {
            return;
        }

        var band = plcn / _cpc;
        var off = (int)(plcn % _cpc);
        _standbyTreeBands.Add(band);
        if (!IsRebuiltSystemRoot(rootIndex))
        {
            _nonRebuiltBands.Add(band);
        }

        var newTag = (ushort)(TagTreeBase + rootIndex);
        if (HasNonTreeExtentAtCluster(plcn))
        {
            AddConflict(
                plcn,
                $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: {FormatTag(newTag, true)} overlaps NonTreeExtent (SR-04/SR-07).");
        }

        // 1. Standby tree page MUST NOT overlap Fixed VBR/SUPB/CHKP, ObjectSubtree, or a DIFFERENT Active tree root!
        if (_activeOwners.TryGetValue(band, out var activeArr))
        {
            var activeExisting = activeArr[off];
            if (activeExisting is TagFixedVbrSupb or TagActiveChkp or TagStandbyChkp or TagObjectSubtree)
            {
                AddConflict(
                    plcn,
                    $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: Standby Root #{rootIndex} overlaps Active {FormatTag(activeExisting, false)} (SR-04/SR-07).");
            }
            else if (activeExisting >= TagTreeBase && activeExisting < TagTreeBase + 20 && activeExisting != newTag)
            {
                AddConflict(
                    plcn,
                    $"Physical cluster 0x{plcn:X} (Band {band}+{off}) cross-checkpoint conflict: Active {FormatTag(activeExisting, false)} vs {FormatTag(newTag, true)} (SR-04/SR-07).");
            }
        }

        // 2. Within Standby CHKP itself, NO two trees (including Standby CT #7 vs #8) or two pages may share a physical cluster!
        var standbyArr = GetOrCreateBandArray(_standbyOwners, band);
        if (standbyArr is null) return;

        var standbyExisting = standbyArr[off];
        if (standbyExisting != TagNone)
        {
            AddConflict(
                plcn,
                $"Physical cluster 0x{plcn:X} (Band {band}+{off}) Standby CHKP ownership conflict: already claimed by {FormatTag(standbyExisting, true)}, cannot also belong to {FormatTag(newTag, true)} (SR-04/SR-07).");
            return;
        }

        standbyArr[off] = newTag;
    }

    public void ClaimStandbyTreeContiguous4(ulong plcn0, int rootIndex)
    {
        if (_cpc == 0 || plcn0 > _totalClusters || _totalClusters - plcn0 < 4)
        {
            for (ulong k = 0; k < 4; k++) ClaimStandbyTreeCluster(plcn0 + k, rootIndex);
            return;
        }

        var band = plcn0 / _cpc;
        var off = (int)(plcn0 % _cpc);
        if (off + 4 > (int)_cpc)
        {
            for (ulong k = 0; k < 4; k++) ClaimStandbyTreeCluster(plcn0 + k, rootIndex);
            return;
        }

        _standbyTreeBands.Add(band);
        if (!IsRebuiltSystemRoot(rootIndex))
        {
            _nonRebuiltBands.Add(band);
        }

        var newTag = (ushort)(TagTreeBase + rootIndex);
        if (_nonTreeExtentClusterBitsets.TryGetValue(band, out var extBm))
        {
            for (var k = 0; k < 4; k++)
            {
                var bit = off + k;
                if ((extBm[bit >> 3] & (1 << (bit & 7))) != 0)
                {
                    AddConflict(
                        plcn0 + (ulong)k,
                        $"Physical cluster 0x{plcn0 + (ulong)k:X} (Band {band}+{bit}) conflict: {FormatTag(newTag, true)} overlaps NonTreeExtent (SR-04/SR-07).");
                }
            }
        }

        if (_activeOwners.TryGetValue(band, out var activeArr))
        {
            for (var k = 0; k < 4; k++)
            {
                var activeExisting = activeArr[off + k];
                if (activeExisting is TagFixedVbrSupb or TagActiveChkp or TagStandbyChkp or TagObjectSubtree)
                {
                    AddConflict(
                        plcn0 + (ulong)k,
                        $"Physical cluster 0x{plcn0 + (ulong)k:X} (Band {band}+{off + k}) conflict: Standby Root #{rootIndex} overlaps Active {FormatTag(activeExisting, false)} (SR-04/SR-07).");
                }
                else if (activeExisting >= TagTreeBase && activeExisting < TagTreeBase + 20 && activeExisting != newTag)
                {
                    AddConflict(
                        plcn0 + (ulong)k,
                        $"Physical cluster 0x{plcn0 + (ulong)k:X} (Band {band}+{off + k}) cross-checkpoint conflict: Active {FormatTag(activeExisting, false)} vs {FormatTag(newTag, true)} (SR-04/SR-07).");
                }
            }
        }

        var standbyArr = GetOrCreateBandArray(_standbyOwners, band);
        if (standbyArr is null) return;

        if ((standbyArr[off] | standbyArr[off + 1] | standbyArr[off + 2] | standbyArr[off + 3]) == TagNone)
        {
            standbyArr[off] = newTag;
            standbyArr[off + 1] = newTag;
            standbyArr[off + 2] = newTag;
            standbyArr[off + 3] = newTag;
            return;
        }

        for (var k = 0; k < 4; k++)
        {
            var standbyExisting = standbyArr[off + k];
            if (standbyExisting != TagNone)
            {
                AddConflict(
                    plcn0 + (ulong)k,
                    $"Physical cluster 0x{plcn0 + (ulong)k:X} (Band {band}+{off + k}) Standby CHKP ownership conflict: already claimed by {FormatTag(standbyExisting, true)}, cannot also belong to {FormatTag(newTag, true)} (SR-04/SR-07).");
            }
            else
            {
                standbyArr[off + k] = newTag;
            }
        }
    }

    /// <summary>
    /// SR-04/SR-07: Claims an Object/Directory sub-tree physical cluster into Active OR Standby ownership maps
    /// independently, forbidding duplicate claims within the SAME Checkpoint and forbidding overlap with
    /// fixed regions, system trees, or non-tree file extents (while permitting COW sharing of identical
    /// ObjectSubtree pages across Active and Standby Checkpoints).
    /// </summary>
    public void ClaimObjectSubtreeCluster(ulong plcn, bool isStandby = false)
    {
        if (_cpc == 0 || plcn >= _totalClusters)
        {
            return;
        }

        var band = plcn / _cpc;
        var off = (int)(plcn % _cpc);
        _nonRebuiltBands.Add(band);

        if (HasNonTreeExtentAtCluster(plcn))
        {
            AddConflict(
                plcn,
                $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: {(isStandby ? "Standby " : "Active ")}ObjectSubtree overlaps NonTreeExtent (SR-07).");
        }

        if (!isStandby)
        {
            var arr = GetOrCreateBandArray(_activeOwners, band);
            if (arr is null) return;

            var existing = arr[off];
            if (existing != TagNone)
            {
                AddConflict(
                    plcn,
                    $"Physical cluster 0x{plcn:X} (Band {band}+{off}) Active CHKP ownership conflict: already claimed by {FormatTag(existing, false)}, cannot also belong to Active ObjectSubtree (SR-04/SR-07).");
                return;
            }

            arr[off] = TagObjectSubtree;
            return;
        }

        // Standby ObjectSubtree MUST NOT overlap Fixed structures or any Active system tree root!
        // (COW sharing with Active TagObjectSubtree is permitted across checkpoints.)
        if (_activeOwners.TryGetValue(band, out var activeArr))
        {
            var activeExisting = activeArr[off];
            if (activeExisting != TagNone && activeExisting != TagObjectSubtree)
            {
                AddConflict(
                    plcn,
                    $"Physical cluster 0x{plcn:X} (Band {band}+{off}) cross-checkpoint conflict: Active {FormatTag(activeExisting, false)} vs Standby ObjectSubtree (SR-04/SR-07).");
            }
        }

        var standbyArr = GetOrCreateBandArray(_standbyOwners, band);
        if (standbyArr is null) return;

        var standbyExisting = standbyArr[off];
        if (standbyExisting != TagNone)
        {
            AddConflict(
                plcn,
                $"Physical cluster 0x{plcn:X} (Band {band}+{off}) Standby CHKP ownership conflict: already claimed by {FormatTag(standbyExisting, true)}, cannot also belong to Standby ObjectSubtree (SR-04/SR-07).");
            return;
        }

        standbyArr[off] = TagObjectSubtree;
    }

    public void RecordNonTreeExtentBand(ulong band)
    {
        _nonTreeExtentBands.Add(band);
    }

    /// <summary>
    /// SR-07: Records a decoded non-tree file/object extent interval [plcnStart .. plcnStart + clusterLength)
    /// into the lazy per-band cluster bitset (2 KiB per touched 16,384-cluster band).
    /// Multiple file extents may share data clusters (e.g., ReFS CoW block cloning), but NO non-tree extent
    /// cluster may ever overlap Fixed VBR/SUPB/CHKP, any Active/Standby B+ tree page (especially rebuilt
    /// Root #1/#2/#7/#8/#11/#12), or any ObjectSubtree page!
    /// </summary>
    public void RecordNonTreeExtentRange(ulong plcnStart, ulong clusterLength, bool isStandby = false)
    {
        if (_cpc == 0 || clusterLength == 0 || plcnStart >= _totalClusters || clusterLength > _totalClusters - plcnStart)
        {
            AddConflict(
                plcnStart,
                $"Non-tree extent range [0x{plcnStart:X}..+0x{clusterLength:X}) is empty or exceeds volume bounds TotalClusters=0x{_totalClusters:X} (SR-07).");
            return;
        }

        var remaining = clusterLength;
        var curPlcn = plcnStart;
        var sourceLabel = isStandby ? "Standby NonTreeExtent" : "Active NonTreeExtent";

        while (remaining > 0)
        {
            var band = curPlcn / _cpc;
            var startOff = (int)(curPlcn % _cpc);
            var segLen = (int)Math.Min(remaining, (ulong)((int)_cpc - startOff));
            var endOff = startOff + segLen;

            _nonTreeExtentBands.Add(band);
            var bm = GetOrCreateExtentBitset(band);
            if (bm is null)
            {
                return;
            }

            // Set bits for [startOff .. endOff) quickly (byte-bulk inside aligned interior)
            var bit = startOff;
            while (bit < endOff && (bit & 7) != 0)
            {
                bm[bit >> 3] |= (byte)(1 << (bit & 7));
                bit++;
            }
            var fullByteStart = bit >> 3;
            var fullByteEnd = endOff >> 3;
            if (fullByteEnd > fullByteStart)
            {
                bm.AsSpan(fullByteStart, fullByteEnd - fullByteStart).Fill(0xFF);
                bit = fullByteEnd << 3;
            }
            while (bit < endOff)
            {
                bm[bit >> 3] |= (byte)(1 << (bit & 7));
                bit++;
            }

            // Strict per-cluster mutual exclusion against ALL Fixed / CHKP / Tree / ObjectSubtree owners!
            var hasActive = _activeOwners.TryGetValue(band, out var activeArr);
            var hasStandby = _standbyOwners.TryGetValue(band, out var standbyArr);
            if (hasActive || hasStandby)
            {
                var bandBase = band * _cpc;
                for (var off = startOff; off < endOff; off++)
                {
                    if (hasActive && activeArr![off] != TagNone)
                    {
                        var plcn = bandBase + (ulong)off;
                        AddConflict(
                            plcn,
                            $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: {sourceLabel} overlaps Active {FormatTag(activeArr[off], false)} (SR-07).");
                    }
                    if (hasStandby && standbyArr![off] != TagNone)
                    {
                        var plcn = bandBase + (ulong)off;
                        AddConflict(
                            plcn,
                            $"Physical cluster 0x{plcn:X} (Band {band}+{off}) conflict: {sourceLabel} overlaps Standby {FormatTag(standbyArr[off], true)} (SR-07).");
                    }
                }
            }

            curPlcn += (ulong)segLen;
            remaining -= (ulong)segLen;
        }
    }

    public void RecordMlogBand(ulong band)
    {
        _mlogBands.Add(band);
        _nonRebuiltBands.Add(band);
    }

    /// <summary>
    /// SR-06 &amp; SR-07: Proves that a physical cluster slated to be cleared during tree rebuild belongs EXCLUSIVELY
    /// to an expected rebuilt tree root and is NOT shared with any fixed structure, non-rebuilt tree,
    /// Standby non-rebuilt tree, ObjectSubtree, or decoded non-tree file extent!
    /// </summary>
    public bool IsRebuiltClusterExclusiveForClearing(ulong plcn, bool isSmallAllocPool, out string? conflictReason)
    {
        conflictReason = null;
        if (_cpc == 0 || plcn >= _totalClusters)
        {
            conflictReason = $"Cluster 0x{plcn:X} is out of volume bounds.";
            return false;
        }

        var band = plcn / _cpc;
        var off = (int)(plcn % _cpc);

        if (HasNonTreeExtentAtCluster(plcn))
        {
            conflictReason = $"Cluster 0x{plcn:X} (Band {band}+{off}) is claimed by a non-tree file/object extent and cannot be cleared/reallocated during tree rebuild (SR-06/SR-07).";
            return false;
        }

        if (!_activeOwners.TryGetValue(band, out var activeArr))
        {
            conflictReason = $"Cluster 0x{plcn:X} is not claimed by any Active rebuilt tree in global ownership map (SR-06).";
            return false;
        }

        var tag = activeArr[off];
        var isExpectedRebuiltRoot = isSmallAllocPool
            ? tag is (TagTreeBase + 7) or (TagTreeBase + 8) or (TagTreeBase + 12)
            : tag is (TagTreeBase + 1) or (TagTreeBase + 2) or (TagTreeBase + 11);
        if (!isExpectedRebuiltRoot)
        {
            conflictReason = $"Cluster 0x{plcn:X} is owned by {FormatTag(tag, false)}, not an eligible {(isSmallAllocPool ? "SmallAlloc" : "ContainerAlloc")} rebuilt tree (SR-06).";
            return false;
        }

        if (_standbyOwners.TryGetValue(band, out var standbyArr))
        {
            var sTag = standbyArr[off];
            if (sTag != TagNone)
            {
                var isStandbyRebuilt = sTag >= TagTreeBase && sTag < TagTreeBase + 20 && IsRebuiltSystemRoot(sTag - TagTreeBase);
                if (!isStandbyRebuilt)
                {
                    conflictReason = $"Cluster 0x{plcn:X} is still referenced by non-rebuilt {FormatTag(sTag, true)} (SR-06).";
                    return false;
                }
            }
        }

        return true;
    }

    /// <summary>
    /// SR-05: Proves cluster-by-cluster whether <paramref name="oldLastBand"/> contains ONLY Backup SUPB2/SUPB1/VBR
    /// in its final 4 clusters [cpc-4..cpc-1] plus any explicitly relocated CHKP 4-cluster span (strictly disjoint
    /// from the final 4 clusters and strictly within the band). Rejects ANY non-rebuilt/rebuilt/Standby/extent owner!
    /// </summary>
    public bool ValidateOldTailBandExclusivity(
        ulong oldLastBand,
        ulong? chkp0LcnInBand,
        ulong? chkp1LcnInBand,
        out List<string> errors)
    {
        errors = new List<string>();
        var bandBase = oldLastBand * _cpc;
        var tailFixedStart = (int)_cpc - 4;

        var chkp0Start = -1;
        if (chkp0LcnInBand.HasValue)
        {
            var rel = (long)(chkp0LcnInBand.Value - bandBase);
            if (rel < 0 || rel + 4 > tailFixedStart)
            {
                errors.Add($"CHKP#0 at 0x{chkp0LcnInBand.Value:X} in old tail band {oldLastBand} crosses band boundary or overlaps tail Backup SUPB/VBR [cpc-4..cpc-1] (SR-05).");
            }
            else
            {
                chkp0Start = (int)rel;
            }
        }

        var chkp1Start = -1;
        if (chkp1LcnInBand.HasValue)
        {
            var rel = (long)(chkp1LcnInBand.Value - bandBase);
            if (rel < 0 || rel + 4 > tailFixedStart)
            {
                errors.Add($"CHKP#1 at 0x{chkp1LcnInBand.Value:X} in old tail band {oldLastBand} crosses band boundary or overlaps tail Backup SUPB/VBR [cpc-4..cpc-1] (SR-05).");
            }
            else
            {
                chkp1Start = (int)rel;
            }
        }

        if (chkp0Start >= 0 && chkp1Start >= 0 && Math.Abs(chkp0Start - chkp1Start) < 4)
        {
            errors.Add($"CHKP#0 (+{chkp0Start}) and CHKP#1 (+{chkp1Start}) 4-cluster spans overlap inside old tail band {oldLastBand} (SR-05).");
        }

        bool IsAllowedChkpOffset(int off) =>
            (chkp0Start >= 0 && off >= chkp0Start && off < chkp0Start + 4)
            || (chkp1Start >= 0 && off >= chkp1Start && off < chkp1Start + 4);

        if (_activeOwners.TryGetValue(oldLastBand, out var activeArr))
        {
            for (var off = 0; off < (int)_cpc; off++)
            {
                var tag = activeArr[off];
                if (tag == TagNone) continue;
                if (off >= tailFixedStart && tag == TagFixedVbrSupb) continue;
                if (IsAllowedChkpOffset(off) && tag is TagActiveChkp or TagStandbyChkp) continue;

                errors.Add(
                    $"Old tail band {oldLastBand} cluster +{off} (LCN 0x{bandBase + (ulong)off:X}) is owned by {FormatTag(tag, false)}; " +
                    "cannot prove old tail band is dedicated exclusively to Backup SUPB/VBR/CHKP (SR-05).");
                if (errors.Count >= 8) break;
            }
        }

        if (_standbyOwners.TryGetValue(oldLastBand, out var standbyArr))
        {
            for (var off = 0; off < (int)_cpc; off++)
            {
                var sTag = standbyArr[off];
                if (sTag == TagNone) continue;
                errors.Add(
                    $"Old tail band {oldLastBand} cluster +{off} (LCN 0x{bandBase + (ulong)off:X}) is owned by {FormatTag(sTag, true)}; " +
                    "cannot collapse or discard old tail band while Standby CHKP references live pages in it (SR-05).");
                if (errors.Count >= 8) break;
            }
        }

        if (_nonTreeExtentBands.Contains(oldLastBand))
        {
            errors.Add($"Old tail band {oldLastBand} is referenced by non-tree file/object extents (SR-05/SR-07).");
        }
        if (_mlogBands.Contains(oldLastBand))
        {
            errors.Add($"Old tail band {oldLastBand} is owned by MLog redo log (SR-05/SR-07).");
        }

        return errors.Count == 0;
    }

    public bool HasNonCheckpointOwnerInBand(ulong band)
    {
        if (_nonTreeExtentBands.Contains(band) || _mlogBands.Contains(band))
        {
            return true;
        }
        if (_standbyOwners.TryGetValue(band, out var sArr))
        {
            for (var off = 0; off < (int)_cpc; off++)
            {
                if (sArr[off] != TagNone) return true;
            }
        }
        if (_activeOwners.TryGetValue(band, out var aArr))
        {
            for (var off = 0; off < (int)_cpc; off++)
            {
                var t = aArr[off];
                if (t != TagNone && t != TagActiveChkp && t != TagStandbyChkp)
                {
                    return true;
                }
            }
        }
        return false;
    }

    public bool HasAnyOwnerInBand(ulong band)
    {
        if (_nonTreeExtentBands.Contains(band) || _mlogBands.Contains(band) || _activeTreeBands.Contains(band) || _standbyTreeBands.Contains(band))
        {
            return true;
        }
        if (_activeOwners.TryGetValue(band, out var aArr))
        {
            for (var i = 0; i < (int)_cpc; i++)
            {
                if (aArr[i] != TagNone) return true;
            }
        }
        if (_standbyOwners.TryGetValue(band, out var sArr))
        {
            for (var i = 0; i < (int)_cpc; i++)
            {
                if (sArr[i] != TagNone) return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Enumerates every physical cluster claimed by ANY owner (Active or Standby) for bitmap cross-verification
    /// against on-disk MediumAlloc, ContainerAlloc, and SmallAlloc bitmaps (SR-05 &amp; SR-07).
    /// Sets <c>IsStandbyOnly = true</c> for historical VirtualClock-1 Standby-unique COW pages that are not
    /// claimed by ActiveCheckpoint.
    /// </summary>
    public IEnumerable<(ulong Band, int OffsetInBand, ulong Plcn, string OwnerLabel, bool IsTreePage, bool IsPhysicalTree, bool IsStandbyOnly, bool IsRebuiltRoot)> EnumerateAllClaimedClusters()
    {
        foreach (var (band, arr) in _activeOwners)
        {
            var bandBase = band * _cpc;
            for (var off = 0; off < (int)_cpc; off++)
            {
                var tag = arr[off];
                if (tag == TagNone) continue;
                var isTree = tag >= TagTreeBase && tag < TagTreeBase + 20;
                var rootIdx = isTree ? tag - TagTreeBase : -1;
                var isPhys = isTree && (rootIdx is 7 or 8 or 12);
                var isRebuilt = isTree && IsRebuiltSystemRoot(rootIdx);
                yield return (band, off, bandBase + (ulong)off, FormatTag(tag, false), isTree, isPhys, false, isRebuilt);
            }
        }

        foreach (var (band, arr) in _standbyOwners)
        {
            var bandBase = band * _cpc;
            for (var off = 0; off < (int)_cpc; off++)
            {
                var tag = arr[off];
                if (tag == TagNone) continue;
                if (_activeOwners.TryGetValue(band, out var aArr) && aArr[off] == tag) continue;
                var isTree = tag >= TagTreeBase && tag < TagTreeBase + 20;
                var rootIdx = isTree ? tag - TagTreeBase : -1;
                var isPhys = isTree && (rootIdx is 7 or 8 or 12);
                var isRebuilt = isTree && IsRebuiltSystemRoot(rootIdx);
                yield return (band, off, bandBase + (ulong)off, FormatTag(tag, true), isTree, isPhys, true, isRebuilt);
            }
        }
    }
}
