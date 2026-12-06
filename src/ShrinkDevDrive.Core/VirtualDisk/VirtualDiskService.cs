using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using ShrinkDevDrive.Core.Native;

namespace ShrinkDevDrive.Core.VirtualDisk;

/// <summary>
/// Hyper-V independent wrapper over Windows virtdisk.dll APIs.
/// </summary>
public sealed class VirtualDiskService : IVirtualDiskService
{
    public VirtualDiskInfo GetInfo(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Virtual disk file not found: {fullPath}", fullPath);
        }

        var hostFileSize = (ulong)new FileInfo(fullPath).Length;

        using var handle = OpenVirtualDiskHandle(
            fullPath,
            VirtDiskNative.VirtualDiskAccessMask.GetInfo,
            getInfoOnly: true,
            readOnly: true);

        var sizeInfo = QuerySizeInfo(handle, fullPath);
        var storageType = TryQueryStorageType(handle);
        var subtype = TryQueryUInt32(handle, VirtDiskNative.GetVirtualDiskInfoVersion.ProviderSubtype);
        var physSector = TryQueryUInt32(handle, VirtDiskNative.GetVirtualDiskInfoVersion.VhdPhysicalSectorSize)
            ?? sizeInfo.SectorSize;
        var is4k = (TryQueryUInt32(handle, VirtDiskNative.GetVirtualDiskInfoVersion.Is4kAligned) ?? 0) != 0;
        var isLoaded = (TryQueryUInt32(handle, VirtDiskNative.GetVirtualDiskInfoVersion.IsLoaded) ?? 0) != 0;
        var fragmentation = TryQueryUInt32(handle, VirtDiskNative.GetVirtualDiskInfoVersion.Fragmentation);
        var identifier = TryQueryGuid(handle, VirtDiskNative.GetVirtualDiskInfoVersion.Identifier) ?? Guid.Empty;
        var vdiskId = TryQueryGuid(handle, VirtDiskNative.GetVirtualDiskInfoVersion.VirtualDiskId) ?? Guid.Empty;

        // SmallestSafeVirtualSize requires an opened handle with full metadata/disk access if not loaded;
        // query best-effort because it may return ERROR_NOT_READY or ERROR_VHD_INVALID_STATE on uninitialized/ReFS disks.
        var smallestSafe = TryQueryUInt64(handle, VirtDiskNative.GetVirtualDiskInfoVersion.SmallestSafeVirtualSize);

        return new VirtualDiskInfo(
            Path: fullPath,
            Format: storageType is { } st ? (VirtualDiskFormat)st.DeviceId : InferFormatFromPath(fullPath),
            AllocationType: subtype is { } s ? (VirtualDiskAllocationType)s : VirtualDiskAllocationType.Unknown,
            VirtualSizeBytes: sizeInfo.VirtualSize,
            PhysicalSizeBytes: sizeInfo.PhysicalSize,
            HostFileSizeBytes: hostFileSize,
            BlockSizeBytes: sizeInfo.BlockSize,
            LogicalSectorSizeBytes: sizeInfo.SectorSize,
            PhysicalSectorSizeBytes: physSector,
            Identifier: identifier,
            VirtualDiskId: vdiskId,
            Is4kAligned: is4k,
            IsLoaded: isLoaded,
            FragmentationPercentage: fragmentation,
            SmallestSafeVirtualSizeBytes: smallestSafe);
    }

    public void CreateVhdx(VirtualDiskCreateOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Path);
        if (options.VirtualSizeBytes < 3UL * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "VHDX virtual size must be at least 3 MiB.");
        }

        var fullPath = Path.GetFullPath(options.Path);
        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var storageType = VirtDiskNative.VirtualStorageType.Vhdx;
        var createFlags = options.Dynamic
            ? VirtDiskNative.CreateVirtualDiskFlag.None
            : VirtDiskNative.CreateVirtualDiskFlag.FullPhysicalAllocation;

        var parameters = new VirtDiskNative.CreateVirtualDiskParametersV2
        {
            Version = 2,
            UniqueId = options.UniqueId ?? Guid.NewGuid(),
            MaximumSize = options.VirtualSizeBytes,
            BlockSizeInBytes = options.BlockSizeBytes,
            SectorSizeInBytes = options.LogicalSectorSizeBytes,
            PhysicalSectorSizeInBytes = options.PhysicalSectorSizeBytes,
            ParentPath = nint.Zero,
            SourcePath = nint.Zero,
            OpenFlags = VirtDiskNative.OpenVirtualDiskFlag.None,
            ParentVirtualStorageType = VirtDiskNative.VirtualStorageType.Auto,
            SourceVirtualStorageType = VirtDiskNative.VirtualStorageType.Auto,
            ResiliencyGuid = Guid.Empty
        };

        var err = VirtDiskNative.CreateVirtualDisk(
            ref storageType,
            fullPath,
            VirtDiskNative.VirtualDiskAccessMask.None,
            nint.Zero,
            createFlags,
            0,
            ref parameters,
            nint.Zero,
            out var handle);

        using (handle)
        {
            Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.CreateVirtualDisk), fullPath);
        }
    }

    public string Attach(string vhdxPath, VirtualDiskAttachOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        options ??= new VirtualDiskAttachOptions();
        var fullPath = Path.GetFullPath(vhdxPath);

        var access = options.ReadOnly
            ? VirtDiskNative.VirtualDiskAccessMask.AttachRo | VirtDiskNative.VirtualDiskAccessMask.GetInfo
            : VirtDiskNative.VirtualDiskAccessMask.AttachRw | VirtDiskNative.VirtualDiskAccessMask.GetInfo | VirtDiskNative.VirtualDiskAccessMask.Detach;

        using var handle = OpenVirtualDiskHandle(fullPath, access, getInfoOnly: false, readOnly: options.ReadOnly);

        var flags = VirtDiskNative.AttachVirtualDiskFlag.None;
        if (options.ReadOnly) flags |= VirtDiskNative.AttachVirtualDiskFlag.ReadOnly;
        if (options.NoDriveLetter) flags |= VirtDiskNative.AttachVirtualDiskFlag.NoDriveLetter;
        if (options.PermanentLifetime) flags |= VirtDiskNative.AttachVirtualDiskFlag.PermanentLifetime;
        if (options.AtBoot) flags |= VirtDiskNative.AttachVirtualDiskFlag.AtBoot;

        var parameters = VirtDiskNative.AttachVirtualDiskParametersV1.Default;
        var err = VirtDiskNative.AttachVirtualDisk(handle, nint.Zero, flags, 0, ref parameters, nint.Zero);
        Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.AttachVirtualDisk), fullPath);

        return GetPhysicalPathFromHandle(handle, fullPath);
    }

    public void Detach(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);

        using var handle = OpenVirtualDiskHandle(
            fullPath,
            VirtDiskNative.VirtualDiskAccessMask.Detach,
            getInfoOnly: false,
            readOnly: false);

        var err = VirtDiskNative.DetachVirtualDisk(handle, VirtDiskNative.DetachVirtualDiskFlag.None, 0);
        Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.DetachVirtualDisk), fullPath);
    }

    public IVerifiedVirtualDiskHandle? OpenVerifiedAttachedHandle(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Virtual disk file not found: '{fullPath}'.", fullPath);
        }

        var handle = OpenVirtualDiskHandle(
            fullPath,
            VirtDiskNative.VirtualDiskAccessMask.Detach | VirtDiskNative.VirtualDiskAccessMask.GetInfo,
            getInfoOnly: false,
            readOnly: false);

        try
        {
            var status = QueryAttachStatusFromHandle(handle, fullPath);
            if (status.IsConfirmedDetached)
            {
                handle.Dispose();
                return null;
            }
            if (status.State == VirtualDiskAttachQueryState.QueryFailed || string.IsNullOrEmpty(status.PhysicalPath))
            {
                handle.Dispose();
                throw new InvalidOperationException(
                    $"Cannot determine attach state for '{fullPath}': {status.Diagnostic ?? $"Win32 error {status.Win32ErrorCode}"}");
            }

            var vdiskId = TryQueryGuid(handle, VirtDiskNative.GetVirtualDiskInfoVersion.VirtualDiskId) ?? Guid.Empty;
            var identifier = TryQueryGuid(handle, VirtDiskNative.GetVirtualDiskInfoVersion.Identifier) ?? Guid.Empty;
            return new NativeVerifiedVirtualDiskHandle(fullPath, status.PhysicalPath, vdiskId, identifier, handle);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private sealed class NativeVerifiedVirtualDiskHandle : IVerifiedVirtualDiskHandle
    {
        private readonly SafeFileHandle _handle;
        private bool _disposed;

        public NativeVerifiedVirtualDiskHandle(
            string vhdxPath,
            string physicalPath,
            Guid virtualDiskId,
            Guid identifier,
            SafeFileHandle handle)
        {
            VhdxPath = vhdxPath;
            PhysicalPath = physicalPath;
            VirtualDiskId = virtualDiskId;
            Identifier = identifier;
            _handle = handle;
        }

        public string VhdxPath { get; }
        public string PhysicalPath { get; }
        public Guid VirtualDiskId { get; }
        public Guid Identifier { get; }

        public void Detach()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            // SR-17: Confirm the pinned handle STILL maps to the verified physical disk before detaching
            // directly on the SAME kernel virtual disk handle!
            var current = QueryAttachStatusFromHandle(_handle, VhdxPath);
            if (current.State == VirtualDiskAttachQueryState.QueryFailed)
            {
                throw new InvalidOperationException(
                    $"Refusing to detach '{VhdxPath}': failed to re-verify pinned virtual disk handle ({current.Diagnostic ?? $"Win32 error {current.Win32ErrorCode}"}).");
            }
            if (current.IsConfirmedDetached)
            {
                return;
            }
            if (!string.Equals(current.PhysicalPath, PhysicalPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Refusing to detach '{VhdxPath}': pinned virtual disk physical path drifted from '{PhysicalPath}' to '{current.PhysicalPath}'.");
            }

            var err = VirtDiskNative.DetachVirtualDisk(_handle, VirtDiskNative.DetachVirtualDiskFlag.None, 0);
            Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.DetachVirtualDisk), VhdxPath);
        }

        public VirtualDiskAttachStatus GetAttachStatus()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return QueryAttachStatusFromHandle(_handle, VhdxPath);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _handle.Dispose();
        }
    }

    public string? TryGetPhysicalPath(string vhdxPath)
    {
        var status = GetAttachStatus(vhdxPath);
        return status.State == VirtualDiskAttachQueryState.Attached ? status.PhysicalPath : null;
    }

    public VirtualDiskAttachStatus GetAttachStatus(string vhdxPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);
        if (!File.Exists(fullPath))
        {
            return new VirtualDiskAttachStatus(
                VirtualDiskAttachQueryState.QueryFailed,
                null,
                Win32ExceptionHelper.ErrorFileNotFound,
                $"Virtual disk file not found: '{fullPath}'.");
        }

        try
        {
            using var handle = OpenVirtualDiskHandle(
                fullPath,
                VirtDiskNative.VirtualDiskAccessMask.GetInfo,
                getInfoOnly: false,
                readOnly: true);

            return QueryAttachStatusFromHandle(handle, fullPath);
        }
        catch (System.ComponentModel.Win32Exception wex)
        {
            return new VirtualDiskAttachStatus(
                VirtualDiskAttachQueryState.QueryFailed,
                null,
                wex.NativeErrorCode,
                $"Failed to query virtual disk attach status for '{fullPath}': {wex.Message}");
        }
        catch (Exception ex)
        {
            return new VirtualDiskAttachStatus(
                VirtualDiskAttachQueryState.QueryFailed,
                null,
                null,
                $"Failed to query virtual disk attach status for '{fullPath}': {ex.Message}");
        }
    }

    private static VirtualDiskAttachStatus QueryAttachStatusFromHandle(SafeFileHandle handle, string fullPath)
    {
        var buffer = new char[512];
        uint byteLen = (uint)(buffer.Length * sizeof(char));
        var err = VirtDiskNative.GetVirtualDiskPhysicalPath(handle, ref byteLen, buffer);
        if (err == Win32ExceptionHelper.ErrorSuccess)
        {
            return new VirtualDiskAttachStatus(
                VirtualDiskAttachQueryState.Attached,
                ExtractNullTerminatedString(buffer));
        }

        // Known Windows VirtDisk error codes that specifically mean "virtual disk is not attached"
        const uint errorNotReady = 21;
        const uint errorDevNotExist = 55;
        const uint errorDeviceNotConnected = 1167;
        if (err is errorNotReady or errorDevNotExist or errorDeviceNotConnected or Win32ExceptionHelper.ErrorFileNotFound)
        {
            return new VirtualDiskAttachStatus(
                VirtualDiskAttachQueryState.Detached,
                null,
                (int)err,
                null);
        }

        return new VirtualDiskAttachStatus(
            VirtualDiskAttachQueryState.QueryFailed,
            null,
            (int)err,
            $"GetVirtualDiskPhysicalPath failed with Win32 error {err} for '{fullPath}'.");
    }

    public VirtualDiskCompactResult Compact(string vhdxPath, bool zeroScan = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        var fullPath = Path.GetFullPath(vhdxPath);

        var before = GetInfo(fullPath);
        var sw = Stopwatch.StartNew();

        // CompactVirtualDisk requires VIRTUAL_DISK_ACCESS_METAOPS (and ATTACH_RO when zero-scanning / FS-aware compaction).
        // For VHDX, opening with None (when using OpenVirtualDisk V2, VirtDisk derives access from operations) or MetaOps | AttachRo works cleanly.
        var flags = zeroScan
            ? VirtDiskNative.CompactVirtualDiskFlag.None
            : VirtDiskNative.CompactVirtualDiskFlag.NoZeroScan;
        var parameters = VirtDiskNative.CompactVirtualDiskParametersV1.Default;
        var diagParts = new List<string>();

        // Per Microsoft Learn & Windows-classic-samples (AttachVirtualDisk + CompactVirtualDisk):
        // Pass 1 (File-system-aware "Full" compaction, when elevated):
        //   1. Attach READ_ONLY + PERMANENT_LIFETIME + NO_DRIVE_LETTER, close attach handle.
        //   2. Explicitly open/mount volume(s) via GetVolumeInformationW so ntfs.sys/refs.sys mounts despite NO_DRIVE_LETTER.
        //   3. Open a fresh V2 handle and execute CompactVirtualDisk while attached read-only.
        //   4. Detach the read-only disk.
        // Pass 2 (File-system-agnostic zero-block scan):
        //   Execute detached CompactVirtualDisk (Microsoft recommends FS-aware followed by FS-agnostic for smallest VHDX).
        var fsAwareSucceeded = false;
        if (PrivilegeManager.IsAdministrator())
        {
            var roAttached = false;
            try
            {
                string? roPhysicalPath = null;
                using (var attachHandle = OpenVirtualDiskHandle(
                    fullPath,
                    VirtDiskNative.VirtualDiskAccessMask.AttachRo | VirtDiskNative.VirtualDiskAccessMask.GetInfo,
                    getInfoOnly: false,
                    readOnly: false))
                {
                    var attachParams = VirtDiskNative.AttachVirtualDiskParametersV1.Default;
                    var attachFlags = VirtDiskNative.AttachVirtualDiskFlag.ReadOnly
                        | VirtDiskNative.AttachVirtualDiskFlag.NoDriveLetter
                        | VirtDiskNative.AttachVirtualDiskFlag.PermanentLifetime;
                    var attachErr = VirtDiskNative.AttachVirtualDisk(attachHandle, nint.Zero, attachFlags, 0, ref attachParams, nint.Zero);
                    diagParts.Add($"roAttachErr=0x{attachErr:X8}");
                    if (attachErr == Win32ExceptionHelper.ErrorSuccess)
                    {
                        roAttached = true;
                        roPhysicalPath = TryGetPhysicalPathFromHandle(attachHandle);
                    }
                }

                if (roAttached)
                {
                    var mountedCount = !string.IsNullOrEmpty(roPhysicalPath)
                        ? WaitForAttachedVolumesMounted(roPhysicalPath, maxWaitMs: 3000)
                        : 0;
                    diagParts.Add($"roMountedVols={mountedCount}");

                    using var compactHandle = OpenVirtualDiskHandle(
                        fullPath,
                        VirtDiskNative.VirtualDiskAccessMask.MetaOps | VirtDiskNative.VirtualDiskAccessMask.GetInfo,
                        getInfoOnly: false,
                        readOnly: false);

                    var roErr = VirtDiskNative.CompactVirtualDisk(compactHandle, flags, ref parameters, nint.Zero);
                    diagParts.Add($"roCompactErr=0x{roErr:X8}");
                    if (roErr == Win32ExceptionHelper.ErrorSuccess)
                    {
                        fsAwareSucceeded = true;
                    }
                }
            }
            catch (Exception ex)
            {
                diagParts.Add($"roEx={ex.GetType().Name}:{ex.Message}");
            }
            finally
            {
                if (roAttached)
                {
                    try { Detach(fullPath); } catch { /* best effort */ }
                    WaitUntilDetached(fullPath, maxWaitMs: 2000);
                }
            }
        }

        if (!fsAwareSucceeded || zeroScan)
        {
            using var handle = OpenVirtualDiskHandle(
                fullPath,
                VirtDiskNative.VirtualDiskAccessMask.MetaOps | VirtDiskNative.VirtualDiskAccessMask.GetInfo,
                getInfoOnly: false,
                readOnly: false);

            var err = VirtDiskNative.CompactVirtualDisk(handle, flags, ref parameters, nint.Zero);
            diagParts.Add($"detachedCompactErr=0x{err:X8}");
            Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.CompactVirtualDisk), fullPath);
        }

        sw.Stop();
        var after = GetInfo(fullPath);

        return new VirtualDiskCompactResult(
            Path: fullPath,
            Diagnostics: string.Join(", ", diagParts),
            PhysicalSizeBeforeBytes: before.PhysicalSizeBytes,
            PhysicalSizeAfterBytes: after.PhysicalSizeBytes,
            HostFileSizeBeforeBytes: before.HostFileSizeBytes,
            HostFileSizeAfterBytes: after.HostFileSizeBytes,
            Duration: sw.Elapsed);
    }

    public VirtualDiskResizeResult Resize(
        string vhdxPath,
        ulong? newVirtualSizeBytes,
        bool resizeToSmallestSafe = false,
        bool allowUnsafeVirtualSize = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vhdxPath);
        if (!resizeToSmallestSafe && newVirtualSizeBytes is null)
        {
            throw new ArgumentException("Either newVirtualSizeBytes must be provided or resizeToSmallestSafe must be true.");
        }

        var fullPath = Path.GetFullPath(vhdxPath);
        var before = GetInfo(fullPath);
        var sw = Stopwatch.StartNew();

        using (var handle = OpenVirtualDiskHandle(
            fullPath,
            VirtDiskNative.VirtualDiskAccessMask.MetaOps | VirtDiskNative.VirtualDiskAccessMask.GetInfo,
            getInfoOnly: false,
            readOnly: false))
        {
            var flags = resizeToSmallestSafe
                ? VirtDiskNative.ResizeVirtualDiskFlag.ResizeToSmallestSafeVirtualSize
                : allowUnsafeVirtualSize
                    ? VirtDiskNative.ResizeVirtualDiskFlag.AllowUnsafeVirtualSize
                    : VirtDiskNative.ResizeVirtualDiskFlag.None;

            var parameters = new VirtDiskNative.ResizeVirtualDiskParametersV1
            {
                Version = 1,
                NewSize = resizeToSmallestSafe ? 0UL : newVirtualSizeBytes!.Value
            };

            var err = VirtDiskNative.ResizeVirtualDisk(handle, flags, ref parameters, nint.Zero);
            Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.ResizeVirtualDisk), fullPath);
        }

        sw.Stop();
        var after = GetInfo(fullPath);

        return new VirtualDiskResizeResult(
            Path: fullPath,
            VirtualSizeBeforeBytes: before.VirtualSizeBytes,
            VirtualSizeAfterBytes: after.VirtualSizeBytes,
            HostFileSizeBeforeBytes: before.HostFileSizeBytes,
            HostFileSizeAfterBytes: after.HostFileSizeBytes,
            Duration: sw.Elapsed);
    }

    private static SafeFileHandle OpenVirtualDiskHandle(
        string fullPath,
        VirtDiskNative.VirtualDiskAccessMask accessMask,
        bool getInfoOnly,
        bool readOnly)
    {
        var storageType = VirtDiskNative.VirtualStorageType.Auto;
        var parameters = VirtDiskNative.OpenVirtualDiskParametersV2.Create(getInfoOnly: getInfoOnly, readOnly: readOnly);

        // OpenVirtualDisk Version 2 requires accessMask == VIRTUAL_DISK_ACCESS_NONE;
        // access rights are determined by OpenVirtualDiskParametersV2 (GetInfoOnly / ReadOnly) and the target file ACL.
        var err = VirtDiskNative.OpenVirtualDisk(
            ref storageType,
            fullPath,
            VirtDiskNative.VirtualDiskAccessMask.None,
            VirtDiskNative.OpenVirtualDiskFlag.None,
            ref parameters,
            out var handle);

        if (err != Win32ExceptionHelper.ErrorSuccess || handle.IsInvalid)
        {
            handle?.Dispose();
            Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.OpenVirtualDisk), fullPath);
        }

        return handle!;
    }

    private static VirtDiskNative.GetVirtualDiskInfoSize QuerySizeInfo(SafeFileHandle handle, string path)
    {
        var info = new VirtDiskNative.GetVirtualDiskInfoSize
        {
            Version = VirtDiskNative.GetVirtualDiskInfoVersion.Size
        };
        uint size = (uint)Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoSize>();
        var err = VirtDiskNative.GetVirtualDiskInformation(handle, ref size, ref info, out _);
        Win32ExceptionHelper.ThrowIfFailed(err, "GetVirtualDiskInformation(Size)", path);
        return info;
    }

    private static VirtDiskNative.VirtualStorageType? TryQueryStorageType(SafeFileHandle handle)
    {
        var info = new VirtDiskNative.GetVirtualDiskInfoStorageType
        {
            Version = VirtDiskNative.GetVirtualDiskInfoVersion.VirtualStorageType
        };
        uint size = (uint)Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoStorageType>();
        var err = VirtDiskNative.GetVirtualDiskInformation(handle, ref size, ref info, out _);
        return err == Win32ExceptionHelper.ErrorSuccess ? info.Value : null;
    }

    private static uint? TryQueryUInt32(SafeFileHandle handle, VirtDiskNative.GetVirtualDiskInfoVersion version)
    {
        var info = new VirtDiskNative.GetVirtualDiskInfoUInt32 { Version = version };
        uint size = (uint)Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoUInt32>();
        var err = VirtDiskNative.GetVirtualDiskInformation(handle, ref size, ref info, out _);
        return err == Win32ExceptionHelper.ErrorSuccess ? info.Value : null;
    }

    private static ulong? TryQueryUInt64(SafeFileHandle handle, VirtDiskNative.GetVirtualDiskInfoVersion version)
    {
        var info = new VirtDiskNative.GetVirtualDiskInfoUInt64 { Version = version };
        uint size = (uint)Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoUInt64>();
        var err = VirtDiskNative.GetVirtualDiskInformation(handle, ref size, ref info, out _);
        return err == Win32ExceptionHelper.ErrorSuccess ? info.Value : null;
    }

    private static Guid? TryQueryGuid(SafeFileHandle handle, VirtDiskNative.GetVirtualDiskInfoVersion version)
    {
        var info = new VirtDiskNative.GetVirtualDiskInfoGuid { Version = version };
        uint size = (uint)Marshal.SizeOf<VirtDiskNative.GetVirtualDiskInfoGuid>();
        var err = VirtDiskNative.GetVirtualDiskInformation(handle, ref size, ref info, out _);
        return err == Win32ExceptionHelper.ErrorSuccess ? info.Value : null;
    }

    private static string GetPhysicalPathFromHandle(SafeFileHandle handle, string vhdxPath)
    {
        var buffer = new char[512];
        uint byteLen = (uint)(buffer.Length * sizeof(char));
        var err = VirtDiskNative.GetVirtualDiskPhysicalPath(handle, ref byteLen, buffer);
        Win32ExceptionHelper.ThrowIfFailed(err, nameof(VirtDiskNative.GetVirtualDiskPhysicalPath), vhdxPath);
        return ExtractNullTerminatedString(buffer);
    }

    private static string? TryGetPhysicalPathFromHandle(SafeFileHandle handle)
    {
        var buffer = new char[512];
        uint byteLen = (uint)(buffer.Length * sizeof(char));
        var err = VirtDiskNative.GetVirtualDiskPhysicalPath(handle, ref byteLen, buffer);
        return err == Win32ExceptionHelper.ErrorSuccess ? ExtractNullTerminatedString(buffer) : null;
    }

    private static string ExtractNullTerminatedString(char[] buffer)
    {
        var idx = Array.IndexOf(buffer, '\0');
        return idx >= 0 ? new string(buffer, 0, idx) : new string(buffer);
    }

    private void WaitUntilDetached(string fullPath, int maxWaitMs)
    {
        var deadline = Environment.TickCount64 + maxWaitMs;
        while (Environment.TickCount64 < deadline)
        {
            if (GetAttachStatus(fullPath).IsConfirmedDetached)
            {
                return;
            }
            Thread.Sleep(25);
        }
    }

    private static int WaitForAttachedVolumesMounted(string physicalDrivePath, int maxWaitMs)
    {
        var idxPrefix = physicalDrivePath.LastIndexOf("PhysicalDrive", StringComparison.OrdinalIgnoreCase);
        if (idxPrefix < 0 || !uint.TryParse(physicalDrivePath[(idxPrefix + "PhysicalDrive".Length)..].TrimEnd('\\'), out var targetDiskNum))
        {
            Thread.Sleep(100);
            return 0;
        }

        var deadline = Environment.TickCount64 + maxWaitMs;
        while (Environment.TickCount64 < deadline)
        {
            var mounted = ProbeMountedVolumesOnDisk(targetDiskNum);
            if (mounted > 0)
            {
                return mounted;
            }
            Thread.Sleep(30);
        }

        return ProbeMountedVolumesOnDisk(targetDiskNum);
    }

    private static int ProbeMountedVolumesOnDisk(uint targetDiskNum)
    {
        var mounted = 0;
        var volNameBuf = new char[260];
        var findHandle = Kernel32Native.FindFirstVolumeW(volNameBuf, (uint)volNameBuf.Length);
        if (findHandle == new nint(-1))
        {
            return 0;
        }

        var extentSize = Marshal.SizeOf<Kernel32Native.VolumeDiskExtents>();
        var extentBuf = Marshal.AllocHGlobal(extentSize);
        var labelBuf = new char[260];
        var fsBuf = new char[64];

        try
        {
            do
            {
                var volGuid = ExtractNullTerminatedString(volNameBuf);
                using var volHandle = Kernel32Native.CreateFileW(
                    volGuid.TrimEnd('\\'),
                    0,
                    Kernel32Native.FileShareRead | Kernel32Native.FileShareWrite,
                    nint.Zero,
                    Kernel32Native.OpenExisting,
                    0,
                    nint.Zero);

                if (volHandle.IsInvalid) continue;

                if (Kernel32Native.DeviceIoControl(
                        volHandle,
                        Kernel32Native.IoctlVolumeGetVolumeDiskExtents,
                        nint.Zero,
                        0,
                        extentBuf,
                        (uint)extentSize,
                        out _,
                        nint.Zero))
                {
                    var extents = Marshal.PtrToStructure<Kernel32Native.VolumeDiskExtents>(extentBuf);
                    if (extents.NumberOfDiskExtents > 0 && extents.FirstExtent.DiskNumber == targetDiskNum)
                    {
                        // Calling GetVolumeInformationW forces ntfs.sys/refs.sys to mount the volume even with NO_DRIVE_LETTER.
                        var root = volGuid.EndsWith('\\') ? volGuid : volGuid + "\\";
                        if (Kernel32Native.GetVolumeInformationW(root, labelBuf, (uint)labelBuf.Length, out _, out _, out _, fsBuf, (uint)fsBuf.Length))
                        {
                            mounted++;
                        }
                    }
                }
            }
            while (Kernel32Native.FindNextVolumeW(findHandle, volNameBuf, (uint)volNameBuf.Length));
        }
        finally
        {
            Marshal.FreeHGlobal(extentBuf);
            Kernel32Native.FindVolumeClose(findHandle);
        }

        return mounted;
    }

    private static VirtualDiskFormat InferFormatFromPath(string path) =>
        Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".vhdx" => VirtualDiskFormat.Vhdx,
            ".vhd" => VirtualDiskFormat.Vhd,
            ".vhds" => VirtualDiskFormat.VhdSet,
            ".iso" => VirtualDiskFormat.Iso,
            _ => VirtualDiskFormat.Unknown
        };
}
