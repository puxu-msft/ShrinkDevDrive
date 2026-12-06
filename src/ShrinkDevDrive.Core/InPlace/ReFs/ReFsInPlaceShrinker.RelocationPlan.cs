using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using ShrinkDevDrive.Core.InPlace.Gpt;
using ShrinkDevDrive.Core.InPlace.Vhdx;
using ShrinkDevDrive.Core.Ipc;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.InPlace.ReFs;

public sealed partial class ReFsInPlaceShrinker
{
    internal sealed record ComputedRelocationModel(
        IReadOnlyList<ReFsContainerRelocationPlan> Relocations,
        IReadOnlyList<ulong> ReclaimedContainerAllocBands,
        IReadOnlyList<ulong> ReclaimedSmallAllocBands,
        bool Chkp0Relocated,
        bool Chkp1Relocated,
        ulong FinalChkp0Lcn,
        ulong FinalChkp1Lcn,
        ulong TotalRelocationDataBytes,
        MutableBandState[] FinalBandsByIndex,
        SortedDictionary<ulong, byte[]> FinalContainerAllocBitmaps,
        SortedDictionary<ulong, byte[]> FinalSmallAllocBitmaps,
        ReFsBuiltLeafRow? SmallAllocBootShortRow);

    private struct OldBandState
    {
        public bool Present;
        public ulong ContainerId;
        public uint Flags14;
        public bool HasBitmap;
        public byte[]? BitmapBytes;
        public ulong CachedBitmapAllocatedClusters;
        public ushort MedRowType12;
        public ushort MedField14;
        public ushort MedPinned16;
        public MediumShortRunKind ShortRunKind;

        public readonly ulong AllocatedClusters => HasBitmap && BitmapBytes is not null
            ? CachedBitmapAllocatedClusters
            : ShortRunKind switch
            {
                MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree => 0UL,
                MediumShortRunKind.Delegated
                    or MediumShortRunKind.FullData
                    or MediumShortRunKind.FullPinned
                    or MediumShortRunKind.FlaggedFull => 16384UL,
                _ => 16384UL
            };
    }

    internal static ComputedRelocationModel ComputeRelocationPlan(
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ReFsVbr vbr,
        ulong targetContainers,
        bool reclaimExcessMetadataPools,
        out List<string> blockers)
        => ComputeRelocationPlanCore(
            reader,
            snap,
            vbr,
            targetContainers,
            reclaimExcessMetadataPools,
            needRawContainerRows: true,
            out blockers);

    private static ComputedRelocationModel ComputeRelocationPlanCore(
        ReFsVolumeReader reader,
        ReFsVolumeSnapshot snap,
        ReFsVbr vbr,
        ulong targetContainers,
        bool reclaimExcessMetadataPools,
        bool needRawContainerRows,
        out List<string> blockers)
    {
        blockers = [];
        var cpc = vbr.ClustersPerContainer;
        var oldContainers = vbr.TotalContainers;
        var newLastBand = targetContainers - 1;
        var oldLastBand = oldContainers - 1;

        Dictionary<ulong, ReFsContainerMapping>? fallbackCtMap = null;
        Dictionary<ulong, ReFsContainerMapping> GetFallbackCtMap()
            => fallbackCtMap ??= snap.ContainerTable7.ToDictionary(c => c.ContainerId);

        (byte[] RawKey, byte[] RawValue) GetRawContainerRow(ulong cid)
        {
            if (!needRawContainerRows)
            {
                return ([], []);
            }
            if (snap.RetainedRawContainerRows is not null && snap.RetainedRawContainerRows.TryGetValue(cid, out var retained))
            {
                return retained;
            }
            if (snap.ContainerTable7.Count > 0 && GetFallbackCtMap().TryGetValue(cid, out var full))
            {
                return (full.RawKey, full.RawValue);
            }
            return ([], []);
        }

        MutableBandState MaterializeMutableBand(ulong targetBand, in OldBandState src)
        {
            var (rk, rv) = GetRawContainerRow(src.ContainerId);
            return new MutableBandState
            {
                Band = targetBand,
                ContainerId = src.ContainerId,
                Flags14 = src.Flags14,
                RawContainerKey = rk.Length > 0 ? (byte[])rk.Clone() : [],
                RawContainerValue = rv.Length > 0 ? (byte[])rv.Clone() : [],
                HasBitmap = src.HasBitmap,
                BitmapBytes = src.BitmapBytes is not null ? (byte[])src.BitmapBytes.Clone() : null,
                MedRowType12 = src.MedRowType12,
                MedField14 = src.MedField14,
                MedPinned16 = src.MedPinned16,
                ShortRunKind = src.ShortRunKind
            };
        }

        // 1. Load complete band map into compact struct array (zero per-band heap objects for 1M+ containers!) (SR-07 & SR-12)
        var oldBands = new OldBandState[oldContainers];
        if (snap.CompactContainerTable7 is { } compactCt7List)
        {
            var compactCt7 = CollectionsMarshal.AsSpan(compactCt7List);
            for (var i = 0; i < compactCt7.Length; i++)
            {
                ref readonly var c = ref compactCt7[i];
                if (c.PhysicalStartCluster % cpc != 0 || c.PhysicalLengthClusters != cpc)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} has unaligned extent (start=0x{c.PhysicalStartCluster:X}, len=0x{c.PhysicalLengthClusters:X}, cpc={cpc}).");
                    continue;
                }
                var band = c.PhysicalStartCluster / cpc;
                if (band >= oldContainers)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} points outside volume (band {band} >= {oldContainers}).");
                    continue;
                }
                if (oldBands[band].Present)
                {
                    blockers.Add($"Container Table collision: both CID 0x{oldBands[band].ContainerId:X} and CID 0x{c.ContainerId:X} map to physical band {band}.");
                    continue;
                }
                oldBands[band].Present = true;
                oldBands[band].ContainerId = c.ContainerId;
                oldBands[band].Flags14 = c.Flags14;
            }
        }
        else
        {
            foreach (var c in snap.ContainerTable7)
            {
                if (c.PhysicalStartCluster % cpc != 0 || c.PhysicalLengthClusters != cpc)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} has unaligned extent (start=0x{c.PhysicalStartCluster:X}, len=0x{c.PhysicalLengthClusters:X}, cpc={cpc}).");
                    continue;
                }
                var band = c.PhysicalStartCluster / cpc;
                if (band >= oldContainers)
                {
                    blockers.Add($"Container 0x{c.ContainerId:X} points outside volume (band {band} >= {oldContainers}).");
                    continue;
                }
                if (oldBands[band].Present)
                {
                    blockers.Add($"Container Table collision: both CID 0x{oldBands[band].ContainerId:X} and CID 0x{c.ContainerId:X} map to physical band {band}.");
                    continue;
                }
                var f14 = BinaryPrimitives.ReadUInt32LittleEndian(c.RawValue.AsSpan(0x14, 4));
                oldBands[band].Present = true;
                oldBands[band].ContainerId = c.ContainerId;
                oldBands[band].Flags14 = f14;
            }
        }

        for (ulong b = 0; b < oldContainers; b++)
        {
            if (!oldBands[b].Present)
            {
                blockers.Add($"Container Table is missing physical band {b}.");
                if (blockers.Count >= 16) break;
            }
        }

        // Populate MediumAlloc per-band state with strict alignment, overlap, and full-coverage checks (SR-12)
        var medPages = GetOrCollectTreePages(reader, snap, 1, isPhysical: false, vbr, fallbackCtMap);
        var medCovered = new bool[oldContainers];
        foreach (var page in medPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16 || row.Value.Length < 24)
                {
                    blockers.Add($"Malformed or unsupported MediumAlloc leaf row (keyLen={row.Key.Length}, expected exact 16; valLen={row.Value.Length}, SR-12).");
                    continue;
                }
                var startCluster = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var lenClusters = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                var m10 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x10, 2));
                var m12 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x12, 2));
                var m14 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x14, 2));
                var m16 = BinaryPrimitives.ReadUInt16LittleEndian(row.Value.AsSpan(0x16, 2));

                if (lenClusters == 0 || startCluster % cpc != 0 || lenClusters % cpc != 0
                    || startCluster > vbr.TotalClusters || lenClusters > vbr.TotalClusters - startCluster)
                {
                    blockers.Add($"Unaligned or out-of-range MediumAlloc row [start=0x{startCluster:X}, len=0x{lenClusters:X}] (cpc={cpc}, total=0x{vbr.TotalClusters:X}).");
                    continue;
                }

                if (row.Value.Length > 24)
                {
                    // SR-12: Strictly require canonical 2072-byte MediumAlloc bitmap value (24B header + 2048B bitmap),
                    // exact 1-band cluster length, verified m14 == 0x0218, and verified m12 in {0x0001, 0x0005, 0x0009}.
                    // NEVER silently truncate values > 2072 B or normalize unknown m14/m12!
                    if (row.Value.Length != 24 + 2048 || lenClusters != cpc)
                    {
                        blockers.Add(
                            $"Unsupported MediumAlloc bitmap row length ({row.Value.Length} B, expected exact {24 + 2048} B) or cluster length ({lenClusters}, expected {cpc}) at start=0x{startCluster:X} (SR-12).");
                        continue;
                    }
                    if (m14 != 0x0218 || m12 is not (0x0001 or 0x0005 or 0x0009))
                    {
                        blockers.Add(
                            $"Unsupported MediumAlloc bitmap row metadata (m12=0x{m12:X4}, m14=0x{m14:X4}) at band {startCluster / cpc}; expected m14=0x0218 and m12 in {{0x0001,0x0005,0x0009}} (SR-12).");
                        continue;
                    }

                    var band = startCluster / cpc;
                    if (band < oldContainers)
                    {
                        if (medCovered[band])
                        {
                            blockers.Add($"Overlapping MediumAlloc coverage detected at band {band}.");
                        }
                        medCovered[band] = true;
                        ref var bandSt = ref oldBands[band];
                        if (bandSt.Present)
                        {
                            var bm = row.Value.AsSpan(24, 2048).ToArray();
                            bandSt.HasBitmap = true;
                            bandSt.BitmapBytes = bm;
                            bandSt.CachedBitmapAllocatedClusters = CountSetBits(bm);
                            bandSt.MedRowType12 = m12;
                            bandSt.MedField14 = m14;
                            bandSt.MedPinned16 = m16;
                            bandSt.ShortRunKind = MediumShortRunKind.None;
                        }
                    }
                }
                else
                {
                    var startBand = startCluster / cpc;
                    var bandCount = lenClusters / cpc;
                    var shortKind = ClassifyMediumShortRun(m10, m12, m14, m16, bandCount);
                    for (ulong k = 0; k < bandCount; k++)
                    {
                        var b = startBand + k;
                        if (b < oldContainers)
                        {
                            if (medCovered[b])
                            {
                                blockers.Add($"Overlapping MediumAlloc coverage detected at band {b}.");
                            }
                            medCovered[b] = true;
                            ref var bandSt = ref oldBands[b];
                            if (bandSt.Present)
                            {
                                bandSt.HasBitmap = false;
                                bandSt.MedRowType12 = m12;
                                bandSt.MedField14 = m14;
                                bandSt.MedPinned16 = m16;
                                bandSt.ShortRunKind = shortKind;
                            }
                        }
                    }
                }
            }
        }

        // Reject any gap or unrecognized MediumAlloc band state before planning or mutating metadata.
        for (ulong b = 0; b < oldContainers; b++)
        {
            if (!medCovered[b])
            {
                blockers.Add($"MediumAlloc is missing coverage for physical band {b}.");
                if (blockers.Count >= 16) break;
                continue;
            }
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (!st.HasBitmap && (st.ShortRunKind == MediumShortRunKind.Unknown || st.ShortRunKind == MediumShortRunKind.None))
            {
                blockers.Add(
                    $"Unsupported or unclassified MediumAlloc row at band {b} (ShortRunKind={st.ShortRunKind}, m12=0x{st.MedRowType12:X4}, m14=0x{st.MedField14:X4}, m16=0x{st.MedPinned16:X4}, f14=0x{st.Flags14:X4}).");
            }
        }

        // 2. SR-07: Global Unique Ownership Audit across ContainerAlloc (Root #2), SmallAlloc (Root #12),
        //    Container Table (#7/#8), MediumAlloc (#1), and the full 13-tree reachability graph!
        var caPages = GetOrCollectTreePages(reader, snap, 2, isPhysical: false, vbr, fallbackCtMap);
        var caBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var page in caPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16 || row.Value.Length != 24 + 2048)
                {
                    blockers.Add($"Unsupported ContainerAlloc (Root #2) leaf row shape (keyLen={row.Key.Length}, valLen={row.Value.Length}; expected 16/2072, SR-07).");
                    continue;
                }
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var ln = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (st % cpc != 0 || ln != cpc || st / cpc >= oldContainers)
                {
                    blockers.Add($"Unaligned or out-of-range ContainerAlloc (Root #2) row [start=0x{st:X}, len=0x{ln:X}] (SR-07).");
                    continue;
                }
                if (caBitmaps.ContainsKey(st))
                {
                    blockers.Add($"Duplicate ContainerAlloc (Root #2) bitmap key at startCluster=0x{st:X} (band {st / cpc}, SR-07).");
                    continue;
                }
                var band = st / cpc;
                ref readonly var ctBand = ref oldBands[band];
                if (!ctBand.Present || ctBand.Flags14 != FlagContainerAllocPool)
                {
                    blockers.Add($"ContainerAlloc (Root #2) claims band {band}, but Container Table reports f14=0x{(ctBand.Present ? ctBand.Flags14 : 0u):X4} (expected 0x4200, SR-07).");
                    continue;
                }
                if (ctBand.HasBitmap || ctBand.ShortRunKind != MediumShortRunKind.Delegated)
                {
                    blockers.Add($"ContainerAlloc (Root #2) claims band {band}, but MediumAlloc does not mark it Delegated (HasBitmap={ctBand.HasBitmap}, Kind={ctBand.ShortRunKind}, SR-07).");
                    continue;
                }
                caBitmaps.Add(st, row.Value.AsSpan(24, 2048).ToArray());
            }
        }

        // SR-06 & SR-07: Track exact per-cluster physical LCNs (all 4 individual clusters per page!),
        // detect intra-pool cross-tree sharing (including CT #7 vs CT #8), reject cross-band segmented pages,
        // and prove exclusive ownership via snap.ClusterOwnerMap before any cluster is slated for clearing!
        var ownerMap = snap.ClusterOwnerMap;
        var oldR11Pages = GetOrCollectTreePages(reader, snap, 11, isPhysical: false, vbr, fallbackCtMap);
        var rebuiltCaClusterSet = new HashSet<ulong>();
        var rebuiltCaBands = new HashSet<ulong>();
        foreach (var p in medPages.Concat(caPages).Concat(oldR11Pages))
        {
            var plcns = p.AllResolvedPhysicalLcns;
            if (plcns.Count > 0)
            {
                var pBand = plcns[0] / cpc;
                foreach (var plcn in plcns)
                {
                    if (plcn / cpc != pBand)
                    {
                        blockers.Add($"Rebuilt ContainerAlloc page 0x{p.VirtualOrPhysicalLcn:X} spans multiple physical bands ({pBand} vs {plcn / cpc}, SR-06).");
                    }
                    if (!rebuiltCaClusterSet.Add(plcn))
                    {
                        blockers.Add($"Intra-pool ContainerAlloc ownership conflict: physical cluster 0x{plcn:X} is claimed by multiple rebuilt ContainerAlloc trees/pages (SR-06/SR-07).");
                    }
                    if (ownerMap is not null && !ownerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: false, out var caOwnErr))
                    {
                        blockers.Add($"Rebuilt ContainerAlloc cluster 0x{plcn:X} failed global exclusivity proof: {caOwnErr}");
                    }
                    rebuiltCaBands.Add(plcn / cpc);
                }
            }
        }

        // Load SmallAlloc (Root #12) bitmaps & boot short row [0x24..0x30) with strict key/length/disjointness validation (SR-07)!
        var saPages = GetOrCollectTreePages(reader, snap, 12, isPhysical: true, vbr, fallbackCtMap);
        var rebuiltSaClusterSet = new HashSet<ulong>();
        var rebuiltSaBands = new HashSet<ulong>();
        var saOwnershipBlockers = new List<string>();
        void TrackRebuiltSaCluster(ulong plcn, string sourceLabel)
        {
            if (!rebuiltSaClusterSet.Add(plcn))
            {
                saOwnershipBlockers.Add($"Intra-pool SmallAlloc ownership conflict: physical cluster 0x{plcn:X} is shared across multiple rebuilt {sourceLabel} trees/pages (e.g., CT #7 vs CT #8, SR-06/SR-07).");
            }
            if (ownerMap is not null && !ownerMap.IsRebuiltClusterExclusiveForClearing(plcn, isSmallAllocPool: true, out var saOwnErr))
            {
                saOwnershipBlockers.Add($"Rebuilt SmallAlloc cluster 0x{plcn:X} failed global exclusivity proof: {saOwnErr}");
            }
            rebuiltSaBands.Add(plcn / cpc);
        }

        if (snap.TreeVisitedPhysicalLcns is not null
            && snap.TreeVisitedPhysicalLcns.TryGetValue(7, out var ct7Plcns)
            && snap.TreeVisitedPhysicalLcns.TryGetValue(8, out var ct8Plcns))
        {
            foreach (var plcn in ct7Plcns) TrackRebuiltSaCluster(plcn, "CT #7");
            foreach (var plcn in ct8Plcns) TrackRebuiltSaCluster(plcn, "CT #8");
        }
        else
        {
            var ct7Pages = GetOrCollectTreePages(reader, snap, 7, isPhysical: true, vbr, fallbackCtMap);
            var ct8Pages = GetOrCollectTreePages(reader, snap, 8, isPhysical: true, vbr, fallbackCtMap);
            foreach (var p in ct7Pages.Concat(ct8Pages))
            {
                var plcns = p.AllResolvedPhysicalLcns;
                if (plcns.Count > 0)
                {
                    var pBand = plcns[0] / cpc;
                    foreach (var plcn in plcns)
                    {
                        if (plcn / cpc != pBand)
                        {
                            blockers.Add($"Rebuilt ContainerTable page 0x{p.VirtualOrPhysicalLcn:X} spans multiple physical bands ({pBand} vs {plcn / cpc}, SR-06).");
                        }
                        TrackRebuiltSaCluster(plcn, "ContainerTable");
                    }
                }
            }
        }
        foreach (var p in saPages)
        {
            var plcns = p.AllResolvedPhysicalLcns;
            if (plcns.Count > 0)
            {
                var pBand = plcns[0] / cpc;
                foreach (var plcn in plcns)
                {
                    if (plcn / cpc != pBand)
                    {
                        blockers.Add($"Rebuilt SmallAlloc page 0x{p.VirtualOrPhysicalLcn:X} spans multiple physical bands ({pBand} vs {plcn / cpc}, SR-06).");
                    }
                    TrackRebuiltSaCluster(plcn, "SmallAlloc #12");
                }
            }
        }
        if (saOwnershipBlockers.Count > 0)
        {
            blockers.AddRange(saOwnershipBlockers);
        }

        if (rebuiltCaClusterSet.Overlaps(rebuiltSaClusterSet))
        {
            var overlap = rebuiltCaClusterSet.First(rebuiltSaClusterSet.Contains);
            blockers.Add($"Cross-allocator ownership conflict: physical cluster 0x{overlap:X} belongs to both ContainerAlloc and SmallAlloc rebuilt trees (SR-06/SR-07).");
        }

        var saBitmaps = new SortedDictionary<ulong, byte[]>();
        ReFsBuiltLeafRow? saBootRow = null;
        foreach (var page in saPages)
        {
            if (page.TreeLevel != 0) continue;
            foreach (var row in page.Rows)
            {
                if (row.IsDeleted) continue;
                if (row.Key.Length != 16)
                {
                    blockers.Add($"Malformed SmallAlloc (Root #12) leaf row key length {row.Key.Length} (expected 16, SR-07).");
                    continue;
                }
                var st = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(0, 8));
                var ln = BinaryPrimitives.ReadUInt64LittleEndian(row.Key.AsSpan(8, 8));
                if (st == 0x24 && ln == 0x0C && row.Value.Length >= 26)
                {
                    if (saBootRow is not null)
                    {
                        blockers.Add("Duplicate SmallAlloc boot row [0x24..0x30) detected (SR-07).");
                        continue;
                    }
                    // Preserve boot [0x24..0x30) 12-cluster entry, marking it clean/free since CT7/CT8/SmallAlloc will live in Band 1+
                    var cleanVal = (byte[])row.Value.Clone();
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x10, 2), 0x000C);
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x12, 2), 0x0001);
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x14, 2), 0x0118);
                    BinaryPrimitives.WriteUInt16LittleEndian(cleanVal.AsSpan(0x16, 2), 0x0000);
                    cleanVal[24] = 0x00;
                    cleanVal[25] = 0xF0;
                    saBootRow = new ReFsBuiltLeafRow((byte[])row.Key.Clone(), cleanVal);
                    continue;
                }

                if (row.Value.Length != 24 + 2048 || st % cpc != 0 || ln != cpc || st / cpc >= oldContainers)
                {
                    blockers.Add($"Unsupported or unaligned SmallAlloc (Root #12) leaf row [start=0x{st:X}, len=0x{ln:X}, valLen={row.Value.Length}] (SR-07).");
                    continue;
                }
                if (saBitmaps.ContainsKey(st))
                {
                    blockers.Add($"Duplicate SmallAlloc (Root #12) bitmap key at startCluster=0x{st:X} (band {st / cpc}, SR-07).");
                    continue;
                }
                var band = st / cpc;
                if (caBitmaps.ContainsKey(st))
                {
                    blockers.Add($"Sub-allocator ownership conflict: band {band} is claimed by BOTH ContainerAlloc (Root #2) and SmallAlloc (Root #12) (SR-07).");
                    continue;
                }
                ref readonly var ctBand = ref oldBands[band];
                // Real Windows 11 ReFS 3.14 SmallAlloc bands carry CT f14=0x4001 (pinned pool) OR occasionally
                // f14=0x4000 (delegated non-pinned SmallAlloc band, verified on Windows 11 Build 26300),
                // ALWAYS paired with MediumAlloc Delegated (m16=0xFFFF) or FullPinned — NEVER Free(0x2000),
                // ContainerAlloc(0x4200), PartialData(0x0000), or MediumAlloc FullData(m16=0)!
                if (!ctBand.Present || ctBand.Flags14 is not (FlagSmallAllocPool or FlagFullData))
                {
                    blockers.Add($"SmallAlloc (Root #12) claims band {band}, but Container Table reports f14=0x{(ctBand.Present ? ctBand.Flags14 : 0u):X4} (expected 0x4001 or delegated 0x4000, SR-07).");
                    continue;
                }
                if (ctBand.HasBitmap || ctBand.ShortRunKind is not (MediumShortRunKind.Delegated or MediumShortRunKind.FullPinned))
                {
                    blockers.Add($"SmallAlloc (Root #12) claims band {band}, but MediumAlloc does not mark it Delegated/FullPinned (HasBitmap={ctBand.HasBitmap}, Kind={ctBand.ShortRunKind}, SR-07).");
                    continue;
                }
                saBitmaps.Add(st, row.Value.AsSpan(24, 2048).ToArray());
            }
        }

        // Identify CHKP#0 and CHKP#1 bands and validate distinctness + 4-cluster reservation bounds (SR-05)
        var origChkp0Lcn = snap.PrimarySuperblock.CheckpointLcns.Count > 0 ? snap.PrimarySuperblock.CheckpointLcns[0] : 0UL;
        var origChkp1Lcn = snap.PrimarySuperblock.CheckpointLcns.Count > 1 ? snap.PrimarySuperblock.CheckpointLcns[1] : 0UL;
        if (origChkp0Lcn == 0 || origChkp1Lcn == 0
            || origChkp0Lcn + 4 > vbr.TotalClusters || origChkp1Lcn + 4 > vbr.TotalClusters
            || Math.Abs((long)origChkp0Lcn - (long)origChkp1Lcn) < 4)
        {
            blockers.Add($"Invalid, out-of-bounds, or overlapping 4-cluster Checkpoint LCNs in Primary SUPB: CHKP#0=0x{origChkp0Lcn:X}, CHKP#1=0x{origChkp1Lcn:X}.");
        }
        var origChkp0Band = origChkp0Lcn / cpc;
        var origChkp1Band = origChkp1Lcn / cpc;

        var nonRebuiltVisitedBands = snap.VisitedNonRebuiltSystemBands ?? (IReadOnlySet<ulong>)new HashSet<ulong>();

        var caLiveNonRebuiltBands = new HashSet<ulong>();
        var caEmptyBands = new List<ulong>();
        foreach (var kv in caBitmaps)
        {
            var bandStart = kv.Key;
            var band = bandStart / cpc;
            var hasOtherLive = band == 0
                || band == oldLastBand
                || band == origChkp0Band
                || band == origChkp1Band
                || nonRebuiltVisitedBands.Contains(band)
                || saBitmaps.ContainsKey(bandStart)
                || rebuiltSaBands.Contains(band);
            if (!hasOtherLive)
            {
                var bm = kv.Value;
                for (var bit = 0; bit < (int)cpc; bit++)
                {
                    if ((bm[bit >> 3] & (1 << (bit & 7))) != 0)
                    {
                        if (!rebuiltCaClusterSet.Contains(bandStart + (ulong)bit))
                        {
                            hasOtherLive = true;
                            break;
                        }
                    }
                }
            }
            if (hasOtherLive) caLiveNonRebuiltBands.Add(band);
            else caEmptyBands.Add(band);
        }

        var saPinnedNonRebuiltBands = new HashSet<ulong>();
        var saEmptyOrRebuiltOnlyBands = new List<ulong>();
        foreach (var kv in saBitmaps)
        {
            var bandStart = kv.Key;
            var band = bandStart / cpc;
            var hasOtherLive = band == 0
                || band == oldLastBand
                || band == origChkp0Band
                || band == origChkp1Band
                || nonRebuiltVisitedBands.Contains(band)
                || caBitmaps.ContainsKey(bandStart)
                || rebuiltCaBands.Contains(band);
            if (!hasOtherLive)
            {
                var bm = kv.Value;
                for (var bit = 0; bit < (int)cpc; bit++)
                {
                    if ((bm[bit >> 3] & (1 << (bit & 7))) != 0)
                    {
                        if (!rebuiltSaClusterSet.Contains(bandStart + (ulong)bit))
                        {
                            hasOtherLive = true;
                            break;
                        }
                    }
                }
            }
            if (hasOtherLive) saPinnedNonRebuiltBands.Add(band);
            else saEmptyOrRebuiltOnlyBands.Add(band);
        }

        // SR-07: Cross-validate Container Table f14=0x2000 (Free) AND every claimed physical cluster in the global
        // ownerMap against MediumAlloc, ContainerAlloc, SmallAlloc, non-tree extents, and MLog bands BEFORE planning!
        if (ownerMap is not null)
        {
            for (ulong b = 0; b < oldContainers; b++)
            {
                ref readonly var st = ref oldBands[b];
                if (!st.Present) continue;
                if (st.Flags14 is FlagMlogPrimary or FlagMlogSecondary
                    || (st.Flags14 == FlagSmallAllocPool && !saBitmaps.ContainsKey(b * cpc)))
                {
                    ownerMap.RecordMlogBand(b);
                }
            }

            // Every claimed physical cluster in Active Checkpoint (VBR/SUPB/CHKPs/all 13 trees/ObjectSubtrees)
            // MUST be marked allocated in MediumAlloc AND its sub-allocator bitmap (CA/SA)!
            // For historical VirtualClock-1 Standby-only COW pages, Windows refs.sys legitimately frees superseded
            // pages in Active sub-allocator bitmaps when ActiveCheckpoint commits; still verify their MediumAlloc band
            // is not marked free for non-rebuilt trees (and ValidateOldTailBandExclusivity guards oldLastBand!).
            var bitmapMismatchCount = 0;
            foreach (var (band, off, plcn, ownerLabel, isTreePage, isPhysicalTree, isStandbyOnly, isRebuiltRoot) in ownerMap.EnumerateAllClaimedClusters())
            {
                if (band >= oldContainers || !oldBands[band].Present)
                {
                    blockers.Add($"Global ownership contradiction: {ownerLabel} claims cluster 0x{plcn:X} in missing/out-of-range band {band} (SR-07).");
                    if (++bitmapMismatchCount >= 8) break;
                    continue;
                }
                ref readonly var st = ref oldBands[band];
                var maAllocated = st.HasBitmap && st.BitmapBytes is not null
                    ? (st.BitmapBytes[off >> 3] & (1 << (off & 7))) != 0
                    : st.ShortRunKind is not (MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None);
                if (!maAllocated)
                {
                    // Skip ONLY Standby-only COW-superseded rebuilt tree pages whose old cluster was already freed in Active
                    if (!(isStandbyOnly && isRebuiltRoot))
                    {
                        blockers.Add(
                            $"Allocator contradiction (SR-05/SR-07): {ownerLabel} occupies physical cluster 0x{plcn:X} (Band {band}+{off}), " +
                            $"but MediumAlloc marks it FREE (HasBitmap={st.HasBitmap}, Kind={st.ShortRunKind}).");
                        if (++bitmapMismatchCount >= 8) break;
                    }
                    continue;
                }
                if (isStandbyOnly)
                {
                    // Historical VirtualClock-1 Standby COW pages are not required to remain set in Active's CA/SA bitmaps
                    continue;
                }
                if (isTreePage && !isPhysicalTree && caBitmaps.TryGetValue(band * cpc, out var caBm))
                {
                    if ((caBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        blockers.Add($"Allocator contradiction (SR-07): {ownerLabel} occupies cluster 0x{plcn:X} (Band {band}+{off}) in ContainerAlloc band, but ContainerAlloc bitmap bit is 0.");
                        if (++bitmapMismatchCount >= 8) break;
                    }
                }
                else if (isTreePage && isPhysicalTree && saBitmaps.TryGetValue(band * cpc, out var saBm))
                {
                    if ((saBm[off >> 3] & (1 << (off & 7))) == 0)
                    {
                        blockers.Add($"Allocator contradiction (SR-07): {ownerLabel} occupies cluster 0x{plcn:X} (Band {band}+{off}) in SmallAlloc band, but SmallAlloc bitmap bit is 0.");
                        if (++bitmapMismatchCount >= 8) break;
                    }
                }
            }

            // Every decoded non-tree file/object extent band AND every bit in its per-cluster bitset MUST be allocated in CT & MediumAlloc!
            foreach (var extBand in ownerMap.NonTreeExtentBands)
            {
                if (extBand >= oldContainers || !oldBands[extBand].Present)
                {
                    blockers.Add($"Non-tree extent references out-of-range/missing band {extBand} (SR-07).");
                    continue;
                }
                ref readonly var st = ref oldBands[extBand];
                if (st.Flags14 == FlagFreeContainer || st.AllocatedClusters == 0)
                {
                    blockers.Add(
                        $"Non-tree extent contradiction (SR-07): decoded file extent references band {extBand}, " +
                        $"but Container Table / MediumAlloc marks it empty/free (f14=0x{st.Flags14:X4}, AllocatedClusters={st.AllocatedClusters}).");
                }
            }

            var extClusterMismatchCount = 0;
            foreach (var (extBand, extBm) in ownerMap.EnumerateNonTreeExtentBandBitsets())
            {
                if (extBand >= oldContainers || !oldBands[extBand].Present)
                {
                    continue; // Already reported above
                }
                ref readonly var st = ref oldBands[extBand];
                if (st.HasBitmap && st.BitmapBytes is not null)
                {
                    var len = Math.Min(extBm.Length, st.BitmapBytes.Length);
                    for (var bi = 0; bi < len; bi++)
                    {
                        var unallocMask = (byte)(extBm[bi] & ~st.BitmapBytes[bi]);
                        if (unallocMask != 0)
                        {
                            var bitInByte = BitOperations.TrailingZeroCount(unallocMask);
                            var off = (bi << 3) + bitInByte;
                            var plcn = extBand * cpc + (ulong)off;
                            blockers.Add(
                                $"Non-tree extent contradiction (SR-07): decoded file extent occupies physical cluster 0x{plcn:X} (Band {extBand}+{off}), " +
                                "but MediumAlloc bitmap marks that cluster FREE.");
                            if (++extClusterMismatchCount >= 8) break;
                        }
                    }
                    if (extClusterMismatchCount >= 8) break;
                }
                else if (st.ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree or MediumShortRunKind.Unknown or MediumShortRunKind.None)
                {
                    blockers.Add(
                        $"Non-tree extent contradiction (SR-07): decoded file extent occupies clusters in band {extBand}, " +
                        $"but MediumAlloc short-run marks it FREE/Unknown (Kind={st.ShortRunKind}).");
                    if (++extClusterMismatchCount >= 8) break;
                }
            }
        }

        for (ulong b = 0; b < oldContainers; b++)
        {
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (st.Flags14 == FlagFreeContainer)
            {
                var medNonEmpty = st.AllocatedClusters != 0
                    || (!st.HasBitmap && st.ShortRunKind is not (MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree));
                if (medNonEmpty)
                {
                    blockers.Add($"Logical contradiction at band {b}: Container Table marks f14=0x2000 (Free) but MediumAlloc reports AllocatedClusters={st.AllocatedClusters}, ShortRunKind={st.ShortRunKind}.");
                }
                if (nonRebuiltVisitedBands.Contains(b)
                    || rebuiltCaBands.Contains(b)
                    || rebuiltSaBands.Contains(b)
                    || (ownerMap is not null && ownerMap.HasAnyOwnerInBand(b)))
                {
                    blockers.Add($"Logical contradiction at band {b}: Container Table marks f14=0x2000 (Free) but live system tree/SUPB/CHKP/Standby/extent references reside in this band (SR-07).");
                }
                if (caBitmaps.ContainsKey(b * cpc) || saBitmaps.ContainsKey(b * cpc))
                {
                    blockers.Add($"Logical contradiction at band {b}: Container Table marks f14=0x2000 (Free) but sub-allocator bitmap tracks this band.");
                }
            }
        }

        // 3. Determine which empty ContainerAlloc & SmallAlloc pool bands to KEEP vs RECLAIM
        // Always keep at least enough ContainerAlloc & SmallAlloc bands below newLastBand for rebuilt trees + future growth
        var minRetainCaBands = Math.Max(2, (int)Math.Min(16, Math.Max(2, targetContainers / 128)));
        var ctPagesEst = (int)((targetContainers + 80) / 80) + 10; // ~85 rows per leaf
        var minRetainSaBands = Math.Max(2, ((ctPagesEst * 2 + 64) / 3000) + 2);
        minRetainSaBands = (int)Math.Min((ulong)minRetainSaBands, Math.Max(1, targetContainers / 8));

        var retainedCaBands = new HashSet<ulong>(caLiveNonRebuiltBands);
        var reclaimedCaBands = new List<ulong>();
        foreach (var b in caEmptyBands.OrderBy(x => x))
        {
            if (b >= newLastBand)
            {
                reclaimedCaBands.Add(b);
            }
            else if (retainedCaBands.Count < minRetainCaBands || !reclaimExcessMetadataPools)
            {
                retainedCaBands.Add(b);
            }
            else
            {
                reclaimedCaBands.Add(b);
            }
        }

        var retainedSaBands = new HashSet<ulong>(saPinnedNonRebuiltBands);
        var reclaimedSaBands = new List<ulong>();
        foreach (var b in saEmptyOrRebuiltOnlyBands.OrderBy(x => x))
        {
            if (b >= newLastBand)
            {
                reclaimedSaBands.Add(b);
            }
            else if (retainedSaBands.Count < minRetainSaBands || !reclaimExcessMetadataPools)
            {
                retainedSaBands.Add(b);
            }
            else
            {
                reclaimedSaBands.Add(b);
            }
        }

        // IMPORTANT INVARIANT (empirically verified on Windows 11 Build 26300 ReFS 3.14):
        // f14=0x4001 bands that are NOT tracked in SmallAlloc (e.g., Bands 4..7 on 2G/4G, Bands 2..33 on 64T)
        // belong to the ReFS Redo Log (MLog stream) and MUST NEVER be reclaimed or dropped!
        // Only empty bands explicitly tracked in ContainerAlloc (Root #2) or SmallAlloc (Root #12) AND proven free
        // across CT, MediumAlloc, both sub-allocators, and all 13 trees may be reclaimed (SR-07).
        var reclaimedCaSet = new HashSet<ulong>(reclaimedCaBands);
        var reclaimedSaSet = new HashSet<ulong>(reclaimedSaBands);

        var chkp0NeedsReloc = origChkp0Band >= newLastBand;
        var chkp1NeedsReloc = origChkp1Band >= newLastBand;

        // SR-07: Strict multi-source agreement before ANY band can enter free destination / tail discard / unmap:
        // No reclaimedSet bypass — every reclaimed band MUST also pass full cross-pool, non-rebuilt, Standby, extent, MLog, and CHKP checks!
        bool IsProvenReclaimedPoolBand(ulong bandIdx, in OldBandState st)
        {
            if (bandIdx == 0 || bandIdx == oldLastBand || bandIdx == origChkp0Band || bandIdx == origChkp1Band) return false;
            if (nonRebuiltVisitedBands.Contains(bandIdx)) return false;
            if (ownerMap is not null && (ownerMap.NonRebuiltOwnedBands.Contains(bandIdx) || ownerMap.NonTreeExtentBands.Contains(bandIdx) || ownerMap.MlogBands.Contains(bandIdx)))
            {
                return false;
            }

            if (reclaimedCaSet.Contains(bandIdx))
            {
                return st.Flags14 == FlagContainerAllocPool
                    && caBitmaps.ContainsKey(bandIdx * cpc)
                    && !saBitmaps.ContainsKey(bandIdx * cpc)
                    && !caLiveNonRebuiltBands.Contains(bandIdx)
                    && !saPinnedNonRebuiltBands.Contains(bandIdx)
                    && !rebuiltSaBands.Contains(bandIdx);
            }
            if (reclaimedSaSet.Contains(bandIdx))
            {
                return (st.Flags14 is FlagSmallAllocPool or FlagFullData)
                    && !st.HasBitmap
                    && (st.ShortRunKind is MediumShortRunKind.Delegated or MediumShortRunKind.FullPinned)
                    && saBitmaps.ContainsKey(bandIdx * cpc)
                    && !caBitmaps.ContainsKey(bandIdx * cpc)
                    && !saPinnedNonRebuiltBands.Contains(bandIdx)
                    && !caLiveNonRebuiltBands.Contains(bandIdx)
                    && !rebuiltCaBands.Contains(bandIdx);
            }
            return false;
        }

        bool IsProvenEmptyContainer(ulong bandIdx, in OldBandState st) =>
            bandIdx > 0
            && bandIdx != oldLastBand
            && bandIdx != origChkp0Band
            && bandIdx != origChkp1Band
            && !nonRebuiltVisitedBands.Contains(bandIdx)
            && (ownerMap is null || !ownerMap.HasAnyOwnerInBand(bandIdx))
            && !caBitmaps.ContainsKey(bandIdx * cpc)
            && !saBitmaps.ContainsKey(bandIdx * cpc)
            && !caLiveNonRebuiltBands.Contains(bandIdx)
            && !saPinnedNonRebuiltBands.Contains(bandIdx)
            && !rebuiltCaBands.Contains(bandIdx)
            && !rebuiltSaBands.Contains(bandIdx)
            && st.AllocatedClusters == 0
            && ((st.Flags14 == FlagFreeContainer && (st.HasBitmap || st.ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree))
                || (st.Flags14 == FlagPartialData && (st.HasBitmap || st.ShortRunKind is MediumShortRunKind.AllFree or MediumShortRunKind.FlaggedFree)));

        // 5. Build compactly-ordered low free destination bands in [1 .. newLastBand - 1]
        var rawFreeLowBands = new List<ulong>();
        for (ulong b = 1; b < newLastBand; b++)
        {
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (IsProvenEmptyContainer(b, in st) || IsProvenReclaimedPoolBand(b, in st))
            {
                rawFreeLowBands.Add(b);
            }
        }

        var neededRelocSlots = 0;
        var hasLowCaPool = retainedCaBands.Any(b => b < newLastBand);
        var hasLowSaPool = retainedSaBands.Any(b => b < newLastBand);
        var willRelocateHighCaPool = false;
        var chkp0InOldLast = origChkp0Band == oldLastBand;
        var chkp1InOldLast = origChkp1Band == oldLastBand;
        if (chkp0InOldLast) neededRelocSlots++;
        if (chkp1InOldLast) neededRelocSlots++;

        for (ulong b = newLastBand; b < oldContainers; b++)
        {
            if (b == oldLastBand) continue;
            ref readonly var src = ref oldBands[b];
            if (!src.Present) continue;
            if (IsProvenEmptyContainer(b, in src) || IsProvenReclaimedPoolBand(b, in src)) continue;
            if (b != origChkp0Band && b != origChkp1Band && saPinnedNonRebuiltBands.Contains(b)) continue;
            neededRelocSlots++;
            if (b == origChkp0Band && b == origChkp1Band)
            {
                // Both checkpoints co-located in the same high band: prefer a second free band for fault-domain isolation when dedicated
                neededRelocSlots++;
            }
            if (src.Flags14 == FlagContainerAllocPool)
            {
                willRelocateHighCaPool = true;
            }
        }
        if (!hasLowCaPool && !willRelocateHighCaPool) neededRelocSlots++;
        if (!hasLowSaPool) neededRelocSlots++;

        var freeLowBands = new Queue<ulong>(SelectCompactLowDestinationBands(rawFreeLowBands, neededRelocSlots));

        // 6. Initialize finalBands[0 .. targetContainers - 1] starting with low bands that stay in place
        var finalBands = new MutableBandState[targetContainers];
        finalBands[0] = oldBands[0].Present ? MaterializeMutableBand(0, in oldBands[0]) : MakeFreeBandState(0, 0, [], []); // Band 0 fixed

        for (ulong b = 1; b < newLastBand; b++)
        {
            ref readonly var st = ref oldBands[b];
            if (!st.Present) continue;
            if (IsProvenReclaimedPoolBand(b, in st) || (st.Flags14 == FlagPartialData && IsProvenEmptyContainer(b, in st)))
            {
                var (rk, rv) = GetRawContainerRow(st.ContainerId);
                finalBands[b] = MakeFreeBandState(b, st.ContainerId, rk, rv);
            }
            else
            {
                finalBands[b] = MaterializeMutableBand(b, in st);
            }
        }

        // Reserve newLastBand for the tail Backup SUPB/VBR container (reusing oldLastBand's CID!)
        // SR-05: Strict exclusive verification of oldLastBand — NEVER collapse or discard a non-bitmap short-run
        // (FullData / Delegated / FullPinned / FlaggedFull) or non-FlagSystemFixed old tail band!
        ref readonly var oldLastState = ref oldBands[oldLastBand];
        if (!oldLastState.Present)
        {
            blockers.Add($"Old tail band {oldLastBand} is missing from Container Table (SR-05).");
        }
        else
        {
            if (oldLastState.Flags14 != FlagSystemFixed)
            {
                blockers.Add(
                    $"Old tail band {oldLastBand} has unexpected Container Table flags f14=0x{oldLastState.Flags14:X4} (expected FlagSystemFixed 0x0001); refusing to collapse or drop active contents (SR-05).");
            }
            if (!oldLastState.HasBitmap || oldLastState.BitmapBytes is null)
            {
                blockers.Add(
                    $"Old tail band {oldLastBand} has non-bitmap MediumAlloc state (ShortRunKind={oldLastState.ShortRunKind}, f14=0x{oldLastState.Flags14:X4}); " +
                    "cannot prove band contains only tail Backup SUPB/VBR clusters — refusing to skip relocation or discard (SR-05).");
            }
            else
            {
                if (caBitmaps.ContainsKey(oldLastBand * cpc) || saBitmaps.ContainsKey(oldLastBand * cpc)
                    || rebuiltCaBands.Contains(oldLastBand) || rebuiltSaBands.Contains(oldLastBand))
                {
                    blockers.Add($"Old tail band {oldLastBand} is referenced by sub-allocator or rebuilt B+ tree pages; cannot safely collapse to Backup SUPB/VBR-only tail band (SR-05).");
                }

                // SR-05: Per-cluster ownership proof across the ENTIRE oldLastBand via global ClusterOwnerMap
                // (catches non-rebuilt tree pages, Standby-only pages, rebuilt pages, extents, and CHKP overlap
                // even if MediumAlloc omitted their bitmap bits!)
                if (ownerMap is not null
                    && !ownerMap.ValidateOldTailBandExclusivity(
                        oldLastBand,
                        chkp0InOldLast ? origChkp0Lcn : null,
                        chkp1InOldLast ? origChkp1Lcn : null,
                        out var tailOwnerErrors))
                {
                    blockers.AddRange(tailOwnerErrors);
                }

                var nonTailBits = 0;
                var chkp0OffInLast = chkp0InOldLast ? (int)(origChkp0Lcn % cpc) : -1;
                var chkp1OffInLast = chkp1InOldLast ? (int)(origChkp1Lcn % cpc) : -1;
                if (chkp0OffInLast >= 0 && chkp0OffInLast + 4 > (int)cpc - 4)
                {
                    blockers.Add($"CHKP#0 (+{chkp0OffInLast}) in old tail band {oldLastBand} overlaps tail Backup SUPB/VBR [cpc-4..cpc-1] or crosses band boundary (SR-05).");
                }
                if (chkp1OffInLast >= 0 && chkp1OffInLast + 4 > (int)cpc - 4)
                {
                    blockers.Add($"CHKP#1 (+{chkp1OffInLast}) in old tail band {oldLastBand} overlaps tail Backup SUPB/VBR [cpc-4..cpc-1] or crosses band boundary (SR-05).");
                }
                for (var bit = 0; bit < (int)cpc - 4; bit++)
                {
                    if ((oldLastState.BitmapBytes[bit >> 3] & (1 << (bit & 7))) != 0)
                    {
                        var inChkp0 = chkp0OffInLast >= 0 && bit >= chkp0OffInLast && bit < chkp0OffInLast + 4;
                        var inChkp1 = chkp1OffInLast >= 0 && bit >= chkp1OffInLast && bit < chkp1OffInLast + 4;
                        if (!inChkp0 && !inChkp1) nonTailBits++;
                    }
                }
                if (nonTailBits > 0)
                {
                    blockers.Add($"Old tail band {oldLastBand} contains {nonTailBits} active non-SUPB/non-CHKP cluster(s); cannot safely collapse to Backup SUPB/VBR-only tail band.");
                }
                // Verify tail Backup SUPB2 (cpc-3), Backup SUPB1 (cpc-2), and Backup VBR (cpc-1) are marked allocated in bitmap
                for (var tBit = (int)cpc - 3; tBit < (int)cpc; tBit++)
                {
                    if ((oldLastState.BitmapBytes[tBit >> 3] & (1 << (tBit & 7))) == 0)
                    {
                        blockers.Add($"Old tail band {oldLastBand} MediumAlloc bitmap does not mark tail fixed cluster +{tBit} allocated (SR-05).");
                        break;
                    }
                }
            }

            var (lastRk, lastRv) = GetRawContainerRow(oldLastState.ContainerId);
            finalBands[newLastBand] = MakeTailSystemBandState(newLastBand, oldLastState.ContainerId, lastRk, lastRv, cpc);
        }

        // 7. Collect every band at >= newLastBand that MUST be relocated into freeLowBands
        var relocations = new List<ReFsContainerRelocationPlan>();
        var finalCaBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var b in retainedCaBands)
        {
            if (b < newLastBand && caBitmaps.TryGetValue(b * cpc, out var bm))
            {
                finalCaBitmaps[b * cpc] = (byte[])bm.Clone();
            }
        }
        var finalSaBitmaps = new SortedDictionary<ulong, byte[]>();
        foreach (var b in retainedSaBands)
        {
            if (b < newLastBand && saBitmaps.TryGetValue(b * cpc, out var bm))
            {
                finalSaBitmaps[b * cpc] = (byte[])bm.Clone();
            }
        }

        ulong finalChkp0Lcn = origChkp0Lcn;
        ulong finalChkp1Lcn = origChkp1Lcn;
        ulong totalRelocBytes = 0;

        // SR-05: Explicitly relocate CHKP#0 / CHKP#1 if either resided inside oldLastBand!
        if (chkp0InOldLast || chkp1InOldLast)
        {
            if (chkp0InOldLast)
            {
                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate CHKP#0 from old tail band {oldLastBand}.");
                }
                else
                {
                    var dstBand = freeLowBands.Dequeue();
                    var prevDst = finalBands[dstBand];
                    finalChkp0Lcn = dstBand * cpc + 0x20;
                    finalBands[dstBand] = MakeCheckpointBandState(dstBand, prevDst.ContainerId, prevDst.RawContainerKey, prevDst.RawContainerValue, 0x20);
                }
            }
            if (chkp1InOldLast)
            {
                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate CHKP#1 from old tail band {oldLastBand}.");
                }
                else
                {
                    var dstBand = freeLowBands.Dequeue();
                    var prevDst = finalBands[dstBand];
                    finalChkp1Lcn = dstBand * cpc + 0x20;
                    finalBands[dstBand] = MakeCheckpointBandState(dstBand, prevDst.ContainerId, prevDst.RawContainerKey, prevDst.RawContainerValue, 0x20);
                }
            }
        }

        for (ulong b = newLastBand; b < oldContainers; b++)
        {
            if (b == oldLastBand) continue; // Handled above as newLastBand + oldLastBand CHKP relocation
            ref readonly var src = ref oldBands[b];
            if (!src.Present) continue;
            if (IsProvenEmptyContainer(b, in src) || IsProvenReclaimedPoolBand(b, in src)) continue;

            // SR-05: Checkpoint band relocation with strict non-aliasing and co-resident data preservation!
            var hasChkp0 = b == origChkp0Band;
            var hasChkp1 = b == origChkp1Band;
            if (hasChkp0 || hasChkp1)
            {
                var off0 = hasChkp0 ? (int)(origChkp0Lcn % cpc) : -1;
                var off1 = hasChkp1 ? (int)(origChkp1Lcn % cpc) : -1;

                // Determine whether this band has ANY active clusters outside the CHKP page(s)
                var hasCoResidentData = !src.HasBitmap || src.BitmapBytes is null || src.Flags14 != FlagSystemFixed
                    || (ownerMap is not null && ownerMap.HasNonCheckpointOwnerInBand(b));
                if (!hasCoResidentData && src.BitmapBytes is not null)
                {
                    var chkpClusters = (hasChkp0 ? 4UL : 0UL) + (hasChkp1 ? 4UL : 0UL);
                    if (src.AllocatedClusters > chkpClusters)
                    {
                        hasCoResidentData = true;
                    }
                    else
                    {
                        for (var bit = 0; bit < (int)cpc; bit++)
                        {
                            if ((src.BitmapBytes[bit >> 3] & (1 << (bit & 7))) != 0)
                            {
                                var in0 = off0 >= 0 && bit >= off0 && bit < off0 + 4;
                                var in1 = off1 >= 0 && bit >= off1 && bit < off1 + 4;
                                if (!in0 && !in1)
                                {
                                    hasCoResidentData = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                if (freeLowBands.Count == 0)
                {
                    blockers.Add($"Insufficient low free bands below {newLastBand} to relocate Checkpoint band {b}.");
                    break;
                }

                if (hasCoResidentData)
                {
                    // Preserve the ENTIRE band (bitmap, CID, flags, and all non-CHKP co-resident active clusters)!
                    // Because origChkp0Lcn != origChkp1Lcn, preserving their in-band offsets keeps them strictly disjoint!
                    var dstBand = freeLowBands.Dequeue();
                    finalBands[dstBand] = MaterializeMutableBand(dstBand, in src);
                    if (hasChkp0) finalChkp0Lcn = dstBand * cpc + (ulong)off0;
                    if (hasChkp1) finalChkp1Lcn = dstBand * cpc + (ulong)off1;
                    totalRelocBytes += cpc * ClusterSize4K;
                    relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand, src.AllocatedClusters));
                }
                else if (hasChkp0 && hasChkp1)
                {
                    // Both CHKP#0 and CHKP#1 live in a dedicated CHKP-only band: allocate TWO strictly disjoint locations!
                    // Only split across two separate bands when enough low free bands remain for required CA/SA pools.
                    var (srcRk, srcRv) = GetRawContainerRow(src.ContainerId);
                    var dstBand0 = freeLowBands.Dequeue();
                    var minPoolsStillNeeded = (finalCaBitmaps.Count == 0 && !willRelocateHighCaPool ? 1 : 0)
                        + (finalSaBitmaps.Count == 0 ? 1 : 0);
                    if (freeLowBands.Count > minPoolsStillNeeded)
                    {
                        var dstBand1 = freeLowBands.Dequeue();
                        var prevDst1 = finalBands[dstBand1];
                        finalChkp0Lcn = dstBand0 * cpc + 0x20;
                        finalChkp1Lcn = dstBand1 * cpc + 0x20;
                        finalBands[dstBand0] = MakeCheckpointBandState(dstBand0, src.ContainerId, srcRk, srcRv, 0x20);
                        finalBands[dstBand1] = MakeCheckpointBandState(dstBand1, prevDst1.ContainerId, prevDst1.RawContainerKey, prevDst1.RawContainerValue, 0x20);
                        relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand0, 4));
                    }
                    else
                    {
                        // Single remaining low band: place CHKP#0 at +0x20 and CHKP#1 at strictly non-overlapping +0x40
                        finalChkp0Lcn = dstBand0 * cpc + 0x20;
                        finalChkp1Lcn = dstBand0 * cpc + 0x40;
                        var bm = new byte[2048];
                        SetBits(bm, 0x20, 4);
                        SetBits(bm, 0x40, 4);
                        finalBands[dstBand0] = new MutableBandState
                        {
                            Band = dstBand0,
                            ContainerId = src.ContainerId,
                            Flags14 = FlagSystemFixed,
                            RawContainerKey = srcRk.Length > 0 ? (byte[])srcRk.Clone() : [],
                            RawContainerValue = srcRv.Length > 0 ? (byte[])srcRv.Clone() : [],
                            HasBitmap = true,
                            BitmapBytes = bm,
                            MedRowType12 = 1,
                            MedField14 = 0x0218,
                            MedPinned16 = 8
                        };
                        relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand0, 8));
                    }
                }
                else
                {
                    // Single dedicated CHKP-only band (verified zero co-resident data above)
                    var (srcRk, srcRv) = GetRawContainerRow(src.ContainerId);
                    var dstBand = freeLowBands.Dequeue();
                    var newChkpLcn = dstBand * cpc + 0x20;
                    if (hasChkp0) finalChkp0Lcn = newChkpLcn;
                    if (hasChkp1) finalChkp1Lcn = newChkpLcn;

                    finalBands[dstBand] = MakeCheckpointBandState(dstBand, src.ContainerId, srcRk, srcRv, 0x20);
                    relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dstBand, 4));
                }
                continue;
            }

            if (saPinnedNonRebuiltBands.Contains(b))
            {
                blockers.Add($"Physical SmallAlloc band {b} contains non-rebuilt pinned physical pages above target boundary {newLastBand}.");
                continue;
            }

            // Relocate high data container, MLog container, live ContainerAlloc container, or other system container
            if (freeLowBands.Count == 0)
            {
                string FormatBandDiag(ulong idx, in OldBandState s) =>
                    $"{idx}:f{s.Flags14:X4}/a{s.AllocatedClusters}/{(s.HasBitmap ? $"bm{s.MedRowType12:X}" : s.ShortRunKind.ToString())}" +
                    $"{(ownerMap is not null && ownerMap.HasAnyOwnerInBand(idx) ? "/own" : "")}" +
                    $"{(caBitmaps.ContainsKey(idx * cpc) ? "/ca" : "")}" +
                    $"{(saBitmaps.ContainsKey(idx * cpc) ? "/sa" : "")}";

                var lowOcc = new List<string>();
                for (ulong i = 1; i < newLastBand && lowOcc.Count < 32; i++)
                {
                    if (oldBands[i].Present && !IsProvenEmptyContainer(i, in oldBands[i]) && !IsProvenReclaimedPoolBand(i, in oldBands[i]))
                    {
                        lowOcc.Add(FormatBandDiag(i, in oldBands[i]));
                    }
                }

                var highOcc = new List<string>();
                for (ulong i = newLastBand; i < oldContainers && highOcc.Count < 32; i++)
                {
                    if (i != oldLastBand && oldBands[i].Present && !IsProvenEmptyContainer(i, in oldBands[i]) && !IsProvenReclaimedPoolBand(i, in oldBands[i]))
                    {
                        highOcc.Add(FormatBandDiag(i, in oldBands[i]));
                    }
                }

                blockers.Add(
                    $"Insufficient free containers below target boundary (band < {newLastBand}) to relocate container 0x{src.ContainerId:X} from band {b} " +
                    $"(freeLow={rawFreeLowBands.Count}, neededHigh={neededRelocSlots}, lowOcc=[{string.Join(",", lowOcc)}], highOcc=[{string.Join(",", highOcc)}]).");
                break;
            }

            var dst = freeLowBands.Dequeue();
            finalBands[dst] = MaterializeMutableBand(dst, in src);

            if (src.Flags14 == FlagContainerAllocPool && caBitmaps.TryGetValue(b * cpc, out var caBm))
            {
                finalCaBitmaps[dst * cpc] = (byte[])caBm.Clone();
            }

            var allocCl = src.AllocatedClusters;
            if (allocCl > 0)
            {
                totalRelocBytes += cpc * ClusterSize4K;
            }
            relocations.Add(new ReFsContainerRelocationPlan(src.ContainerId, src.Flags14, b, dst, allocCl));
        }

        // SR-05 final sanity validation on planned CHKP#0 & CHKP#1 locations
        if (blockers.Count == 0)
        {
            var targetClustersPlanned = targetContainers * cpc;
            if (finalChkp0Lcn == 0 || finalChkp1Lcn == 0
                || finalChkp0Lcn + 4 > targetClustersPlanned || finalChkp1Lcn + 4 > targetClustersPlanned
                || Math.Abs((long)finalChkp0Lcn - (long)finalChkp1Lcn) < 4)
            {
                blockers.Add($"Planned Checkpoint LCNs are invalid or overlapping: CHKP#0=0x{finalChkp0Lcn:X}, CHKP#1=0x{finalChkp1Lcn:X}, targetClusters=0x{targetClustersPlanned:X}.");
            }
        }

        // Ensure we have at least 1 ContainerAlloc band and 1 SmallAlloc band in finalBands (< newLastBand)
        // (For extreme shrinks like 64T -> 2G where original Band 234 was above Band 30, live ContainerAlloc band 234 was relocated above!)
        if (finalCaBitmaps.Count == 0 && blockers.Count == 0)
        {
            if (freeLowBands.Count == 0)
            {
                blockers.Add("No free low band available to host ContainerAlloc pool.");
            }
            else
            {
                var dst = freeLowBands.Dequeue();
                var prev = finalBands[dst];
                finalBands[dst] = MakeDelegatedPoolBandState(dst, prev.ContainerId, FlagContainerAllocPool, prev.RawContainerKey, prev.RawContainerValue);
                finalCaBitmaps[dst * cpc] = new byte[2048];
            }
        }
        if (finalSaBitmaps.Count == 0 && blockers.Count == 0)
        {
            if (freeLowBands.Count == 0)
            {
                blockers.Add("No free low band available to host SmallAlloc pool.");
            }
            else
            {
                var dst = freeLowBands.Dequeue();
                var prev = finalBands[dst];
                finalBands[dst] = MakeDelegatedPoolBandState(dst, prev.ContainerId, FlagSmallAllocPool, prev.RawContainerKey, prev.RawContainerValue);
                finalSaBitmaps[dst * cpc] = new byte[2048];
            }
        }

        return new ComputedRelocationModel(
            Relocations: relocations,
            ReclaimedContainerAllocBands: reclaimedCaBands,
            ReclaimedSmallAllocBands: reclaimedSaBands,
            Chkp0Relocated: chkp0NeedsReloc,
            Chkp1Relocated: chkp1NeedsReloc,
            FinalChkp0Lcn: finalChkp0Lcn,
            FinalChkp1Lcn: finalChkp1Lcn,
            TotalRelocationDataBytes: totalRelocBytes,
            FinalBandsByIndex: finalBands,
            FinalContainerAllocBitmaps: finalCaBitmaps,
            FinalSmallAllocBitmaps: finalSaBitmaps,
            SmallAllocBootShortRow: saBootRow);
    }

}

