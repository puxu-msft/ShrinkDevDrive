import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { createBridgeError, WebView2HostBridge, type HostEvent, type IHostBridge } from './bridge/hostBridge';
import type {
  EnvInfo,
  InspectEnvelope,
  InvokeCallbacks,
  PlanShrinkEnvelope,
  RecoveryActionResult,
  RecoveryScanResult,
  ShrinkWorkflowResult,
  VhdxDiscoveryReport,
} from './bridge/types';
import { formatBytes, GIB, parseSizeInput } from './utils/format';

class MockHostBridge implements IHostBridge {
  public readonly isWebViewHost = true;
  public readonly calls: Array<{ action: string; payload: unknown; callbacks?: InvokeCallbacks }> = [];
  public readonly cancelledIds: string[] = [];
  public readonly pausedIds: string[] = [];
  private readonly listeners = new Set<(ev: HostEvent) => void>();
  private readonly handlers = new Map<string, (payload: unknown, callbacks?: InvokeCallbacks) => Promise<unknown>>();

  public on(action: string, handler: (payload: unknown, callbacks?: InvokeCallbacks) => Promise<unknown>): this {
    this.handlers.set(action, handler);
    return this;
  }

  public emit(eventName: string, data: Record<string, unknown> | null): void {
    for (const l of this.listeners) {
      l({ eventName, data });
    }
  }

  public async invoke<TResult>(action: string, payload?: unknown, callbacks?: InvokeCallbacks): Promise<TResult> {
    this.calls.push({ action, payload, callbacks });
    const handler = this.handlers.get(action);
    if (!handler) {
      return {} as TResult;
    }
    return (await handler(payload, callbacks)) as TResult;
  }

  public async cancel(targetRequestId: string): Promise<void> {
    this.cancelledIds.push(targetRequestId);
  }

  public async pause(targetRequestId: string): Promise<void> {
    this.pausedIds.push(targetRequestId);
  }

  public onHostEvent(listener: (event: HostEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
}

function createBaseBridge(): MockHostBridge {
  const env: EnvInfo = {
    osVersion: 'Microsoft Windows NT 10.0.26300.0',
    dotNetRuntime: '10.0.15',
    isAdministrator: false,
    privileges: {
      isAdministrator: false,
      backupEnabled: false,
      restoreEnabled: false,
      securityEnabled: false,
      takeOwnershipEnabled: false,
    },
    tokenPrivileges: [{ name: 'SeChangeNotifyPrivilege', isEnabled: true, enabledByDefault: true }],
    devDriveStatus: { systemDevDriveEnabled: true, isDevDrive: false, isTrusted: false, rawQueryOutput: 'enabled' },
    autoAttachVirtualDisks: [{ keyName: '{abc}', registeredPath: 'D:\\Dev\\DevDrive.vhdx' }],
    workerExecutableExists: true,
    systemTheme: 'light',
  };

  const discovery: VhdxDiscoveryReport = {
    scannedUtc: '2026-12-06T00:00:00Z',
    isAdministrator: false,
    systemDevDriveEnabled: true,
    items: [
      {
        id: 'vhdx:d:\\dev\\devdrive.vhdx',
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        displayName: 'DevWork (DevDrive.vhdx)',
        existsOnDisk: true,
        hostFileSizeBytes: 60 * GIB,
        virtualSizeBytes: 120 * GIB,
        allocationType: 'Dynamic',
        isAutoAttachRegistered: true,
        autoAttachKeyName: '{abc}',
        isCurrentlyAttached: true,
        diskNumber: 2,
        volumeGuidPath: '\\\\?\\Volume{1111}\\',
        mountPaths: ['E:\\'],
        fileSystem: 'ReFS',
        volumeLabel: 'DevWork',
        totalVolumeBytes: 120 * GIB,
        usedVolumeBytes: 30 * GIB,
        freeVolumeBytes: 90 * GIB,
        isDevDrive: true,
        isDevDriveTrusted: true,
        discoverySources: ['AutoAttachRegistry', 'MountedVirtualDisk', 'MountedVolume'],
        notes: [],
      },
    ],
    warnings: [],
  };

  const inspectEnv: InspectEnvelope = {
    report: {
      diskInfo: {
        path: 'D:\\Dev\\DevDrive.vhdx',
        format: 'Vhdx',
        allocationType: 'Dynamic',
        virtualSizeBytes: 120 * GIB,
        physicalSizeBytes: 60 * GIB,
        hostFileSizeBytes: 60 * GIB,
        blockSizeBytes: 32 * 1024 * 1024,
        logicalSectorSizeBytes: 512,
        physicalSectorSizeBytes: 4096,
        identifier: '11111111-1111-1111-1111-111111111111',
        virtualDiskId: '11111111-1111-1111-1111-111111111111',
        is4kAligned: true,
        isLoaded: true,
      },
      wasAlreadyAttached: true,
      physicalDrivePath: '\\\\.\\PhysicalDrive2',
      volumes: [
        {
          volumeGuidPath: '\\\\?\\Volume{1111}\\',
          mountPaths: ['E:\\'],
          diskNumber: 2,
          fileSystem: 'ReFS',
          label: 'DevWork',
          volumeSerialNumber: 123,
          clusterSizeBytes: 4096,
          totalBytes: 120 * GIB,
          usedBytes: 30 * GIB,
          freeBytes: 90 * GIB,
          devDrive: { systemDevDriveEnabled: true, isDevDrive: true, isTrusted: true, rawQueryOutput: 'trusted' },
        },
      ],
      autoAttachEntry: { keyName: '{abc}', registeredPath: 'D:\\Dev\\DevDrive.vhdx' },
    },
    estimatedMinimumSafeVirtualSizeBytes: 50 * GIB,
    minimumSafeBasis: 'Dev Drive 50 GiB 最小限制',
  };

  return new MockHostBridge()
    .on('env', async () => env)
    .on('discover', async () => discovery)
    .on('inspect', async () => inspectEnv)
    .on('setTitleBarTheme', async () => ({ theme: 'light' }))
    .on('revealInExplorer', async () => ({ revealed: 'D:\\Dev\\DevDrive.vhdx' }));
}

describe('ShrinkDevDrive Web UI', () => {
  it('displays discovered Dev Drive cards and enforces 50 GiB Dev Drive floor guidance', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    render(<App bridge={bridge} />);

    // Dashboard displays auto-discovered Dev Drive
    expect(await screen.findByText('DevWork (DevDrive.vhdx)')).toBeInTheDocument();
    expect(screen.getByText(/Dev Drive · 已信任/)).toBeInTheDocument();
    expect(screen.getByText(/开机自动挂载/)).toBeInTheDocument();

    // Open Workspace
    await user.click(screen.getByRole('button', { name: /检查与收缩规划/ }));
    const sizeInput = await screen.findByLabelText(/目标虚拟容量/);

    // Enter 40GiB -> Dev Drive 50 GiB redline warning + downgrade checkbox appear
    await user.clear(sizeInput);
    await user.type(sizeInput, '40GiB');
    expect(await screen.findByText(/Windows 强制 Dev Drive 最小容量为 50 GiB/)).toBeInTheDocument();
    expect(screen.getByLabelText(/--downgrade-devdrive/)).toBeInTheDocument();

    // Enter 50GB (decimal SI) -> displays decimal unit clarification
    await user.clear(sizeInput);
    await user.type(sizeInput, '50GB');
    expect(screen.getByText(/十进制 1000 进制单位/)).toBeInTheDocument();
  });

  it('shows Dry-Run hard blockers with occupying processes and allows retry', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();
    const planSpy = vi.fn(async () => {
      const resp: PlanShrinkEnvelope = {
        requestedSize: { bytes: 60 * GIB, originalInput: '60GiB', unit: 'GiB', isDecimalUnit: false },
        plan: {
          vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
          inspection: (await bridge.invoke<InspectEnvelope>('inspect')).report,
          recommendedStrategy: 'rebuildAndMigrate',
          selectedStrategy: 'rebuildAndMigrate',
          currentVirtualSizeBytes: 120 * GIB,
          currentHostFileSizeBytes: 60 * GIB,
          targetVirtualSizeBytes: 60 * GIB,
          sourceUsedBytes: 30 * GIB,
          estimatedMinimumSafeVirtualSizeBytes: 50 * GIB,
          isDevDrive: true,
          devDriveFloorApplies: true,
          requiresElevation: true,
          keepBackup: true,
          allowOnlineSource: false,
          stagingDirectory: 'D:\\Dev',
          backupDirectory: 'D:\\Dev',
          hostStorageCheck: {
            targetDirectory: 'D:\\Dev',
            stagingDirectory: 'D:\\Dev',
            backupDirectory: 'D:\\Dev',
            isCrossVolumeStaging: false,
            targetDriveFreeBytes: 200 * GIB,
            stagingDriveFreeBytes: 200 * GIB,
            estimatedRequiredStagingBytes: 35 * GIB,
            estimatedRequiredTargetBytes: 35 * GIB,
            hasSufficientSpace: true,
          },
          occupyingProcesses: [
            { processId: 4242, processName: 'node', executablePath: 'E:\\tools\\node.exe', detectionSource: 'RestartManager' },
          ],
          blockers: [
            { code: 'VOLUME_IN_USE', message: 'Volume E:\\ is in use by node (PID 4242).', remediation: 'Close node.exe' },
          ],
          warnings: [],
          steps: ['Quiesce source VHDX', 'Migrate & verify'],
          canProceed: false,
        },
      };
      return resp;
    });
    bridge.on('planShrink', planSpy);

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));
    await screen.findByLabelText(/目标虚拟容量/);

    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));

    expect(await screen.findByText(/存在 1 项硬阻塞/)).toBeInTheDocument();
    expect(screen.getAllByText(/node \(PID 4242\)/).length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByRole('button', { name: /确认并开始收缩/ })).not.toBeInTheDocument();

    // Clicking retry re-invokes planShrink
    await user.click(screen.getByRole('button', { name: /重新检测占用/ }));
    await waitFor(() => expect(planSpy).toHaveBeenCalledTimes(2));
  });

  it('streams live progress, supports cancel, and renders before/after summary with explorer reveal', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    bridge.on('planShrink', async () => {
      const resp: PlanShrinkEnvelope = {
        requestedSize: { bytes: 60 * GIB, originalInput: '60GiB', unit: 'GiB', isDecimalUnit: false },
        plan: {
          vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
          inspection: (await bridge.invoke<InspectEnvelope>('inspect')).report,
          recommendedStrategy: 'rebuildAndMigrate',
          selectedStrategy: 'rebuildAndMigrate',
          currentVirtualSizeBytes: 120 * GIB,
          currentHostFileSizeBytes: 60 * GIB,
          targetVirtualSizeBytes: 60 * GIB,
          sourceUsedBytes: 30 * GIB,
          estimatedMinimumSafeVirtualSizeBytes: 50 * GIB,
          isDevDrive: true,
          devDriveFloorApplies: true,
          requiresElevation: true,
          keepBackup: true,
          allowOnlineSource: false,
          stagingDirectory: 'D:\\Dev',
          backupDirectory: 'D:\\Dev',
          hostStorageCheck: null,
          occupyingProcesses: [],
          blockers: [{ code: 'ELEVATION_REQUIRED', message: 'Needs UAC' }],
          warnings: [],
          steps: ['Rebuild & migrate', 'Verify SHA-256'],
          canProceed: false,
        },
      };
      return resp;
    });

    let resolveShrink!: (val: ShrinkWorkflowResult) => void;
    bridge.on('shrink', (_payload, callbacks) => {
      callbacks?.onProgress?.({
        phase: 'Copying',
        percentComplete: 62.5,
        filesProcessed: 125,
        totalFiles: 200,
        hardLinksCreated: 40,
        reparsePointsCreated: 8,
        bytesCopied: 15 * GIB,
        totalBytes: 24 * GIB,
        currentPath: 'repo\\src\\app.ts',
      });
      callbacks?.onLog?.({ level: 'info', message: 'Worker hardened token', timestampUtc: '2026-12-06T00:00:00Z' });
      return new Promise<ShrinkWorkflowResult>((res) => {
        resolveShrink = res;
      });
    });

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));
    await screen.findByLabelText(/目标虚拟容量/);

    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));
    await user.click(await screen.findByRole('button', { name: /确认并开始收缩/ }));
    expect(screen.getByText(/触发一次 Windows UAC 提权/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /立即执行收缩/ }));

    // Live progress is shown and Cancel button works
    expect(await screen.findByText(/62\.5%/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /取消任务/ }));
    expect(bridge.cancelledIds.length).toBe(1);

    // Complete shrink and verify result comparison + reveal backup
    await act(async () => {
      resolveShrink({
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        executedStrategy: 'rebuildAndMigrate',
        virtualSizeBeforeBytes: 120 * GIB,
        virtualSizeAfterBytes: 60 * GIB,
        hostFileSizeBeforeBytes: 60 * GIB,
        hostFileSizeAfterBytes: 32 * GIB,
        backupVhdxPath: 'D:\\Dev\\DevDrive.shrink-backup-20261206.vhdx',
        verificationReport: {
          passed: true,
          sourceFiles: 200,
          destinationFiles: 200,
          hardLinkGroupsVerified: 12,
          reparsePointsVerified: 8,
          alternateDataStreamsVerified: 2,
          filesHashed: 180,
        },
        totalDuration: '00:00:42',
        notes: [],
      });
    });

    expect(await screen.findByText(/Shrink 收缩成功/)).toBeInTheDocument();
    expect(screen.getByText(/SHA-256 全通过/)).toBeInTheDocument();
    expect(screen.getByText(/DevDrive\.shrink-backup-20261206\.vhdx/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /在资源管理器中定位/ }));
    expect(
      bridge.calls.some(
        (c) =>
          c.action === 'revealInExplorer' &&
          (c.payload as { path: string }).path === 'D:\\Dev\\DevDrive.shrink-backup-20261206.vhdx',
      ),
    ).toBe(true);
  });

  it('scans and executes crash recovery and responds to native fileDropped host events', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    let scannedCount = 0;
    bridge.on('recoverScan', async (): Promise<RecoveryScanResult> => {
      scannedCount++;
      if (scannedCount === 1) {
        return {
          scannedPath: 'D:\\Dev',
          journals: [
            {
              journalPath: 'D:\\Dev\\DevDrive.vhdx.shrink-journal.json',
              journal: {
                originalPath: 'D:\\Dev\\DevDrive.vhdx',
                newPath: 'D:\\Dev\\DevDrive.shrink-staging-1.vhdx',
                backupPath: 'D:\\Dev\\DevDrive.shrink-backup-1.vhdx',
                state: 'swapped',
                updatedUtc: '2026-12-06T00:00:00Z',
              },
              originalExists: true,
              newExists: false,
              backupExists: true,
              needsRollback: true,
              recommendedAction: 'Rollback required',
            },
          ],
          orphanStagingFiles: [],
          backupFiles: [{ path: 'D:\\Dev\\DevDrive.shrink-backup-1.vhdx', sizeBytes: 10 * GIB, lastWriteUtc: '2026-12-06T00:00:00Z' }],
        };
      }
      return { scannedPath: 'D:\\Dev', journals: [], orphanStagingFiles: [], backupFiles: [] };
    });

    bridge.on('recoverApply', async (): Promise<RecoveryActionResult> => ({
      rolledBackJournals: ['D:\\Dev\\DevDrive.vhdx.shrink-journal.json'],
      cleanedStagingFiles: ['D:\\Dev\\DevDrive.shrink-staging-1.vhdx'],
      notes: ['Rollback completed cleanly.'],
    }));

    render(<App bridge={bridge} />);
    await screen.findByText('DevWork (DevDrive.vhdx)');

    // Navigate to Recovery view
    await user.click(screen.getByRole('button', { name: /崩溃恢复与清理/ }));
    const pathInput = screen.getByLabelText(/恢复扫描路径/);
    await user.type(pathInput, 'D:\\Dev');
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));

    expect(await screen.findByText(/待回滚：1 项/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /执行恢复与清理/ }));
    await user.click(screen.getByRole('button', { name: /确认执行/ }));
    expect(await screen.findByText(/恢复操作已完成/)).toBeInTheDocument();

    // Native window drag-drop event opens Workspace directly
    act(() => {
      bridge.emit('fileDropped', { path: 'D:\\Dev\\DevDrive.vhdx' });
    });
    expect(await screen.findByLabelText(/目标虚拟容量/)).toBeInTheDocument();
  });

  it('parses IEC vs SI sizes accurately and bridges WebView2 progress/log/response messages', async () => {
    expect(parseSizeInput('50GiB')).toEqual({ bytes: 50 * GIB, isDecimalUnit: false, unit: 'GiB' });
    expect(parseSizeInput('50GB')).toEqual({ bytes: 50_000_000_000, isDecimalUnit: true, unit: 'GB' });
    expect(parseSizeInput('invalid')).toBeNull();
    expect(formatBytes(50 * GIB)).toBe('50.00 GiB');

    const listeners: Array<(ev: { data: unknown }) => void> = [];
    const posted: unknown[] = [];
    const fakeWebView = {
      postMessage(msg: unknown) {
        posted.push(msg);
      },
      addEventListener(_type: 'message', cb: (ev: { data: unknown }) => void) {
        listeners.push(cb);
      },
      removeEventListener(_type: 'message', cb: (ev: { data: unknown }) => void) {
        const idx = listeners.indexOf(cb);
        if (idx >= 0) listeners.splice(idx, 1);
      },
    };

    const wvBridge = new WebView2HostBridge(fakeWebView);
    const progressSeen: number[] = [];
    const reqPromise = wvBridge.invoke<{ ok: boolean }>('compact', { vhdxPath: 'D:\\x.vhdx' }, {
      requestId: 'wv-1',
      onProgress: (p) => progressSeen.push(p.percentComplete),
    });

    expect(posted).toHaveLength(1);
    expect(listeners).toHaveLength(1);
    const emitMsg = (data: unknown) => {
      for (const cb of listeners) cb({ data });
    };
    emitMsg({
      type: 'progress',
      requestId: 'wv-1',
      progress: {
        phase: 'Compacting',
        percentComplete: 50,
        filesProcessed: 1,
        totalFiles: 2,
        hardLinksCreated: 0,
        reparsePointsCreated: 0,
        bytesCopied: 0,
        totalBytes: 0,
        currentPath: '',
      },
    });
    emitMsg({ type: 'response', requestId: 'wv-1', ok: true, data: { ok: true } });

    const result = await reqPromise;
    expect(result.ok).toBe(true);
    expect(progressSeen).toEqual([50]);
  });

  it('renders ReFsInPlace strategy badge, Dry-Run metrics, non-UAC offline indicator, and in-place execution summary', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    // Simulate a detached ReFS 3.14 VHDX (offline user-mode ReFsInPlace, no UAC!)
    bridge.on('inspect', async (): Promise<InspectEnvelope> => ({
      report: {
        diskInfo: {
          path: 'D:\\Dev\\Offline64T.vhdx',
          format: 'Vhdx',
          allocationType: 'Dynamic',
          virtualSizeBytes: 2048 * GIB,
          physicalSizeBytes: 600 * GIB,
          hostFileSizeBytes: 600 * GIB,
          blockSizeBytes: 32 * 1024 * 1024,
          logicalSectorSizeBytes: 512,
          physicalSectorSizeBytes: 4096,
          identifier: '22222222-2222-2222-2222-222222222222',
          virtualDiskId: '22222222-2222-2222-2222-222222222222',
          is4kAligned: true,
          isLoaded: false,
        },
        wasAlreadyAttached: false,
        physicalDrivePath: null,
        volumes: [],
        autoAttachEntry: null,
        reFsInPlaceSummary: {
          isReFs: true,
          version: '3.14',
          clusterSizeBytes: 4096,
          totalContainers: 32767,
          totalClusters: 32767 * 16384,
          partitionOffsetBytes: 16 * 1024 * 1024,
          partitionLengthBytes: 2047 * GIB,
          supportsInPlaceShrink: true,
          unsupportedReason: null,
          isCleanlyDismounted: true,
          hasPendingVhdxLog: false,
          checksumsVerified: 25000,
          checksumsFailed: 0,
          activeDataContainers: 500,
          allocatedDataBytes: 25 * GIB,
          emptyContainerAllocPoolBands: 5200,
          emptySmallAllocPoolBands: 200,
          reclaimableMetadataPoolBytes: 337 * GIB,
          redoLogBands: 32,
        },
      },
      estimatedMinimumSafeVirtualSizeBytes: 40 * GIB,
      minimumSafeBasis: 'ReFS 3.14 离线只读原地估算',
    }));

    bridge.on('planShrink', async (): Promise<PlanShrinkEnvelope> => ({
      requestedSize: { bytes: 1500 * GIB, originalInput: '1500GiB', unit: 'GiB', isDecimalUnit: false },
      plan: {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        inspection: (await bridge.invoke<InspectEnvelope>('inspect')).report,
        recommendedStrategy: 'reFsInPlace',
        selectedStrategy: 'reFsInPlace',
        currentVirtualSizeBytes: 2048 * GIB,
        currentHostFileSizeBytes: 600 * GIB,
        targetVirtualSizeBytes: 1500 * GIB,
        sourceUsedBytes: 25 * GIB,
        estimatedMinimumSafeVirtualSizeBytes: 40 * GIB,
        isDevDrive: false,
        devDriveFloorApplies: false,
        requiresElevation: false,
        keepBackup: false,
        allowOnlineSource: false,
        stagingDirectory: 'D:\\Dev',
        backupDirectory: 'D:\\Dev',
        hostStorageCheck: {
          targetDirectory: 'D:\\Dev',
          stagingDirectory: 'D:\\Dev',
          backupDirectory: 'D:\\Dev',
          isCrossVolumeStaging: false,
          targetDriveFreeBytes: 300 * GIB,
          stagingDriveFreeBytes: 300 * GIB,
          estimatedRequiredStagingBytes: 19 * GIB,
          estimatedRequiredTargetBytes: 0,
          hasSufficientSpace: true,
        },
        occupyingProcesses: [],
        blockers: [],
        warnings: [],
        steps: ['Open detached VHDX', 'Create .shrink-undo', 'Relocate 299 containers'],
        inPlaceSummary: {
          oldTotalContainers: 1048575,
          targetTotalContainers: 23999,
          containersToRelocate: 299,
          containerRelocationSpanBytes: 18 * GIB,
          allocatedDataToRelocateBytes: 10 * GIB,
          reclaimedEmptyContainerAllocBands: 5228,
          reclaimedEmptySmallAllocBands: 199,
          reclaimedMetadataPoolBytes: 339 * GIB,
          highRegionVhdxHostBytes: 183 * GIB,
          estimatedHighRegionHostBytesReclaimed: 165 * GIB,
          unmappedLowRegionVhdxBlocks: 6400,
          estimatedLowRegionHostBytesReclaimed: 200 * GIB,
          estimatedHostBytesReclaimed: 365 * GIB,
          estimatedStage2HostBlocksToMove: 3200,
          estimatedStage2HostMoveBytes: 100 * GIB,
          estimatedUndoJournalBytes: 19 * GIB,
          checkpoint0Relocated: false,
          checkpoint1Relocated: true,
          isLiveMountedSampling: false,
        },
        canProceed: true,
      },
    }));

    bridge.on('shrink', async (_payload, callbacks): Promise<ShrinkWorkflowResult> => {
      callbacks?.onProgress?.({
        phase: 'RelocatingContainers',
        percentComplete: 45,
        filesProcessed: 150,
        totalFiles: 299,
        hardLinksCreated: 0,
        reparsePointsCreated: 0,
        bytesCopied: 9 * GIB,
        totalBytes: 18 * GIB,
        currentPath: '',
        message: 'Stage 1: Relocating container 0x40AEC',
      });
      callbacks?.onProgress?.({
        phase: 'CompactingHostVhdx',
        percentComplete: 88,
        filesProcessed: 2400,
        totalFiles: 3200,
        hardLinksCreated: 0,
        reparsePointsCreated: 0,
        bytesCopied: 75 * GIB,
        totalBytes: 100 * GIB,
        currentPath: '',
        message: 'Stage 2: Compacted host block 2400/3200',
      });
      return {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        executedStrategy: 'reFsInPlace',
        virtualSizeBeforeBytes: 2048 * GIB,
        virtualSizeAfterBytes: 1500 * GIB,
        hostFileSizeBeforeBytes: 600 * GIB,
        hostFileSizeAfterBytes: 235 * GIB,
        backupVhdxPath: null,
        inPlaceResult: {
          oldTotalContainers: 1048575,
          newTotalContainers: 23999,
          containersRelocated: 299,
          dataBytesRelocated: 18 * GIB,
          reclaimedEmptyContainerAllocBands: 5228,
          reclaimedEmptySmallAllocBands: 199,
          reclaimedMetadataPoolBytes: 339 * GIB,
          postShrinkChecksumsVerified: 563,
          postShrinkChecksumsFailed: 0,
          mountVerificationPassed: true,
          rolledBack: false,
          unmappedLowRegionVhdxBlocks: 6400,
          lowRegionHostBytesReclaimed: 200 * GIB,
          stage2HostBlocksMoved: 3200,
          stage2HostBytesMoved: 100 * GIB,
          stage1UndoJournalPeakBytes: 19 * GIB,
          stage2CompactionCancelled: false,
        },
        totalDuration: '00:00:25',
        notes: [],
      };
    });

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));
    expect(await screen.findByText(/支持原地缩容/)).toBeInTheDocument();

    // Open advanced options and verify ReFsInPlace strategy selector and low-region reclaim toggle exist
    await user.click(screen.getByRole('button', { name: /高级选项/ }));
    expect(screen.getByRole('option', { name: /ReFS 原地缩容/ })).toBeInTheDocument();
    expect(screen.getByText(/原地缩容时回收低区 100% 空闲 Band 的 VHDX 块/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));
    expect(await screen.findByText(/原地缩容 · 免全盘双份复制 · 原样保留 CoW\/硬链接/)).toBeInTheDocument();
    expect(screen.getByText(/无需 UAC，免提权离线执行/)).toBeInTheDocument();
    expect(screen.getByText(/299 个容器/)).toBeInTheDocument();
    expect(screen.getByText(/339\.00 GiB/)).toBeInTheDocument();
    expect(screen.getByText(/~365\.00 GiB/)).toBeInTheDocument();
    expect(screen.getByText(/6,400 块/)).toBeInTheDocument();
    expect(screen.getByText(/3,200 块/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /确认并开始收缩/ }));
    expect(screen.getByText(/不会触发 Windows UAC/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /立即执行收缩/ }));
    expect(await screen.findByText(/563 项校验 0 失败/)).toBeInTheDocument();
    expect(screen.getByText(/真实 refs\.sys 挂载通过/)).toBeInTheDocument();
    expect(screen.getByText(/6,400 块/)).toBeInTheDocument();
    expect(screen.getByText(/3,200 块搬运/)).toBeInTheDocument();
  });

  it('discovers and rolls back .shrink-undo in-place undo journals in RecoveryView', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    let scanCall = 0;
    bridge.on('recoverScan', async (): Promise<RecoveryScanResult> => {
      scanCall++;
      if (scanCall === 1) {
        return {
          scannedPath: 'D:\\Dev',
          journals: [],
          undoJournals: [
            {
              journalPath: 'D:\\Dev\\DevDrive.vhdx.shrink-undo',
              targetVhdxPath: 'D:\\Dev\\DevDrive.vhdx',
              originalFileLengthBytes: 60 * GIB,
              journalSizeBytes: 256 * 1024 * 1024,
              createdUtc: '2026-12-06T02:00:00Z',
              validEntryCount: 14,
              isHeaderValid: true,
              targetExists: true,
              targetIsAttached: false,
              needsRollback: true,
              recommendedAction: 'Incomplete in-place shrink detected; roll back undo journal.',
            },
          ],
          orphanStagingFiles: [],
          backupFiles: [],
        };
      }
      return { scannedPath: 'D:\\Dev', journals: [], undoJournals: [], orphanStagingFiles: [], backupFiles: [] };
    });

    bridge.on('recoverApply', async (): Promise<RecoveryActionResult> => ({
      rolledBackJournals: [],
      rolledBackUndoJournals: ['D:\\Dev\\DevDrive.vhdx.shrink-undo'],
      cleanedUndoJournals: [],
      cleanedStagingFiles: [],
      notes: ['Rolled back in-place undo journal cleanly.'],
    }));

    render(<App bridge={bridge} />);
    await screen.findByText('DevWork (DevDrive.vhdx)');

    await user.click(screen.getByRole('button', { name: /崩溃恢复与清理/ }));
    await user.type(screen.getByLabelText(/恢复扫描路径/), 'D:\\Dev');
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));

    expect(await screen.findByText(/发现的原地缩容撤销日志 \(\.shrink-undo\)/)).toBeInTheDocument();
    expect(screen.getByText(/已录 14 帧/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /执行恢复与清理/ }));
    await user.click(screen.getByRole('button', { name: /确认执行/ }));
    expect(await screen.findByText(/已回滚原地撤销日志：/)).toBeInTheDocument();
  });

  it('displays resumable checkpoint cards with fingerprint badges in RecoveryView and supports Resume and Rollback', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    let resumed = false;
    bridge.on('recoverScan', async (): Promise<RecoveryScanResult> => {
      if (resumed) {
        return {
          scannedPath: 'D:\\Dev',
          journals: [],
          undoJournals: [],
          resumeCheckpoints: [],
          orphanStagingFiles: [],
          backupFiles: [],
        };
      }
      return {
        scannedPath: 'D:\\Dev',
        journals: [],
        undoJournals: [],
        resumeCheckpoints: [
          {
            checkpointPath: 'D:\\Dev\\DevDrive.vhdx.shrink-resume.json',
            vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
            phase: 'stage1RelocatingContainers',
            targetVirtualDiskSizeBytes: 60 * GIB,
            originalVirtualDiskSizeBytes: 120 * GIB,
            originalHostFileSizeBytes: 80 * GIB,
            completedSteps: 4,
            totalSteps: 10,
            completedContainers: 4,
            totalContainers: 10,
            stage2CompletedBlocks: 0,
            stage2TotalBlocks: 0,
            undoJournalPath: 'D:\\Dev\\DevDrive.vhdx.shrink-undo',
            targetExists: true,
            targetIsAttached: false,
            fingerprintMatches: true,
            undoJournalIntact: true,
            canResume: true,
            canRollback: true,
            wasAlreadyAttached: false,
            originalMountPaths: [],
            createdUtc: '2026-12-06T02:00:00Z',
            updatedUtc: '2026-12-06T02:05:00Z',
            diagnosticMessage: 'Stage 1A paused cleanly at 4/10 containers; VHDX header fingerprint verified.',
            recommendedAction: 'Resume to continue relocating remaining containers seamlessly.',
          },
          {
            checkpointPath: 'D:\\Dev\\Dirty.vhdx.shrink-resume.json',
            vhdxPath: 'D:\\Dev\\Dirty.vhdx',
            phase: 'stage1RelocatingContainers',
            targetVirtualDiskSizeBytes: 40 * GIB,
            originalVirtualDiskSizeBytes: 80 * GIB,
            originalHostFileSizeBytes: 50 * GIB,
            completedSteps: 2,
            totalSteps: 8,
            completedContainers: 2,
            totalContainers: 8,
            stage2CompletedBlocks: 0,
            stage2TotalBlocks: 0,
            undoJournalPath: 'D:\\Dev\\Dirty.vhdx.shrink-undo',
            targetExists: true,
            targetIsAttached: false,
            fingerprintMatches: false,
            undoJournalIntact: true,
            canResume: false,
            canRollback: true,
            wasAlreadyAttached: false,
            originalMountPaths: [],
            createdUtc: '2026-12-06T01:00:00Z',
            updatedUtc: '2026-12-06T01:02:00Z',
            diagnosticMessage: 'VHDX header fingerprint mismatch detected; resuming is blocked.',
            recommendedAction: 'Roll back via .shrink-undo.',
          },
        ],
        orphanStagingFiles: [],
        backupFiles: [],
      };
    });

    bridge.on('resume', async (): Promise<ShrinkWorkflowResult> => {
      resumed = true;
      return {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        executedStrategy: 'reFsInPlace',
        virtualSizeBeforeBytes: 120 * GIB,
        virtualSizeAfterBytes: 60 * GIB,
        hostFileSizeBeforeBytes: 80 * GIB,
        hostFileSizeAfterBytes: 35 * GIB,
        backupVhdxPath: null,
        inPlaceResult: {
          oldTotalContainers: 1900,
          newTotalContainers: 950,
          containersRelocated: 10,
          dataBytesRelocated: 640 * 1024 * 1024,
          reclaimedEmptyContainerAllocBands: 10,
          reclaimedEmptySmallAllocBands: 2,
          reclaimedMetadataPoolBytes: 768 * 1024 * 1024,
          postShrinkChecksumsVerified: 180,
          postShrinkChecksumsFailed: 0,
          mountVerificationPassed: true,
          rolledBack: false,
          resumedFromCheckpoint: true,
          skippedAlreadyRelocatedContainers: 4,
        },
        totalDuration: '00:00:08',
        notes: [],
      };
    });

    render(<App bridge={bridge} />);
    await screen.findByText('DevWork (DevDrive.vhdx)');

    await user.click(screen.getByRole('button', { name: /崩溃恢复与清理/ }));
    await user.type(screen.getByLabelText(/恢复扫描路径/), 'D:\\Dev');
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));

    expect(await screen.findByText(/发现的原地缩容断点 \(\.shrink-resume\.json\)/)).toBeInTheDocument();
    expect(screen.getByText(/VHDX 指纹一致/)).toBeInTheDocument();
    expect(screen.getByText(/VHDX 指纹不匹配/)).toBeInTheDocument();
    expect(screen.getByText(/容器搬迁进度：4\/10 个容器/)).toBeInTheDocument();

    const resumeButtons = screen.getAllByRole('button', { name: /断点续跑 \(Resume\)/ });
    expect(resumeButtons[0]).not.toBeDisabled();
    expect(resumeButtons[1]).toBeDisabled();

    await user.click(resumeButtons[0]);
    expect(await screen.findByText(/断点续跑已全部完成并通过校验/)).toBeInTheDocument();
    expect(screen.getByText(/已跳过已完成容器：4 个/)).toBeInTheDocument();
  });

  it('supports pausing in-place shrink to save checkpoint and resuming from WorkspaceView banner', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    let hasCheckpoint = false;
    let rejectShrinkWithPause: ((reason: unknown) => void) | null = null;

    bridge.on('recoverScan', async (): Promise<RecoveryScanResult> => ({
      scannedPath: 'D:\\Dev\\DevDrive.vhdx',
      journals: [],
      undoJournals: [],
      resumeCheckpoints: hasCheckpoint
        ? [
            {
              checkpointPath: 'D:\\Dev\\DevDrive.vhdx.shrink-resume.json',
              vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
              phase: 'stage1RelocatingContainers',
              targetVirtualDiskSizeBytes: 60 * GIB,
              originalVirtualDiskSizeBytes: 120 * GIB,
              originalHostFileSizeBytes: 60 * GIB,
              completedSteps: 2,
              totalSteps: 6,
              completedContainers: 2,
              totalContainers: 6,
              stage2CompletedBlocks: 0,
              stage2TotalBlocks: 0,
              undoJournalPath: 'D:\\Dev\\DevDrive.vhdx.shrink-undo',
              targetExists: true,
              targetIsAttached: false,
              fingerprintMatches: true,
              undoJournalIntact: true,
              canResume: true,
              canRollback: true,
              wasAlreadyAttached: false,
              originalMountPaths: [],
              createdUtc: '2026-12-06T02:00:00Z',
              updatedUtc: '2026-12-06T02:01:00Z',
              diagnosticMessage: 'Stage 1A paused cleanly at 2/6 containers; VHDX header fingerprint verified.',
              recommendedAction: 'Resume to continue relocating remaining containers.',
            },
          ]
        : [],
      orphanStagingFiles: [],
      backupFiles: [],
    }));

    bridge.on('planShrink', async (): Promise<PlanShrinkEnvelope> => ({
      requestedSize: { bytes: 60 * GIB, originalInput: '60GiB', unit: 'GiB', isDecimalUnit: false },
      plan: {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        inspection: (await bridge.invoke<InspectEnvelope>('inspect')).report,
        recommendedStrategy: 'reFsInPlace',
        selectedStrategy: 'reFsInPlace',
        currentVirtualSizeBytes: 120 * GIB,
        currentHostFileSizeBytes: 60 * GIB,
        targetVirtualSizeBytes: 60 * GIB,
        sourceUsedBytes: 30 * GIB,
        estimatedMinimumSafeVirtualSizeBytes: 50 * GIB,
        isDevDrive: true,
        devDriveFloorApplies: true,
        requiresElevation: false,
        keepBackup: false,
        allowOnlineSource: false,
        stagingDirectory: 'D:\\Dev',
        backupDirectory: 'D:\\Dev',
        hostStorageCheck: null,
        occupyingProcesses: [],
        blockers: [],
        warnings: [],
        steps: ['Relocate 6 containers', 'Compact host blocks'],
        inPlaceSummary: {
          oldTotalContainers: 1900,
          targetTotalContainers: 950,
          containersToRelocate: 6,
          containerRelocationSpanBytes: 384 * 1024 * 1024,
          allocatedDataToRelocateBytes: 256 * 1024 * 1024,
          reclaimedEmptyContainerAllocBands: 2,
          reclaimedEmptySmallAllocBands: 1,
          reclaimedMetadataPoolBytes: 192 * 1024 * 1024,
          highRegionVhdxHostBytes: 10 * GIB,
          estimatedHostBytesReclaimed: 10 * GIB,
          estimatedUndoJournalBytes: 512 * 1024 * 1024,
          checkpoint0Relocated: false,
          checkpoint1Relocated: false,
          isLiveMountedSampling: false,
        },
        canProceed: true,
      },
    }));

    bridge.on('shrink', async (_payload, callbacks): Promise<ShrinkWorkflowResult> => {
      callbacks?.onProgress?.({
        phase: 'RelocatingContainers',
        percentComplete: 25,
        filesProcessed: 2,
        totalFiles: 6,
        hardLinksCreated: 0,
        reparsePointsCreated: 0,
        bytesCopied: 128 * 1024 * 1024,
        totalBytes: 384 * 1024 * 1024,
        currentPath: '',
        message: 'Stage 1: Relocated container 2/6',
      });
      return await new Promise<ShrinkWorkflowResult>((_resolve, reject) => {
        rejectShrinkWithPause = reject;
      });
    });

    bridge.on('resume', async (): Promise<ShrinkWorkflowResult> => {
      hasCheckpoint = false;
      return {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        executedStrategy: 'reFsInPlace',
        virtualSizeBeforeBytes: 120 * GIB,
        virtualSizeAfterBytes: 60 * GIB,
        hostFileSizeBeforeBytes: 60 * GIB,
        hostFileSizeAfterBytes: 32 * GIB,
        backupVhdxPath: null,
        inPlaceResult: {
          oldTotalContainers: 1900,
          newTotalContainers: 950,
          containersRelocated: 6,
          dataBytesRelocated: 384 * 1024 * 1024,
          reclaimedEmptyContainerAllocBands: 2,
          reclaimedEmptySmallAllocBands: 1,
          reclaimedMetadataPoolBytes: 192 * 1024 * 1024,
          postShrinkChecksumsVerified: 120,
          postShrinkChecksumsFailed: 0,
          mountVerificationPassed: true,
          rolledBack: false,
          resumedFromCheckpoint: true,
          skippedAlreadyRelocatedContainers: 2,
        },
        totalDuration: '00:00:05',
        notes: [],
      };
    });

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));
    await user.click(await screen.findByRole('button', { name: /Dry-Run 预检规划/ }));
    await user.click(await screen.findByRole('button', { name: /确认并开始收缩/ }));
    await user.click(await screen.findByRole('button', { name: /立即执行收缩/ }));

    // Pause button appears during Stage 1A container relocation
    const pauseBtn = await screen.findByRole('button', { name: /保存断点并暂停/ });
    await user.click(pauseBtn);
    expect(bridge.pausedIds.length).toBe(1);

    // Worker returns PAUSED with checkpoint summary
    hasCheckpoint = true;
    await act(async () => {
      rejectShrinkWithPause?.(
        createBridgeError('Paused cleanly at 2/6 containers.', 6, 'PAUSED', undefined, {
          checkpointPath: 'D:\\Dev\\DevDrive.vhdx.shrink-resume.json',
          vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
          phase: 'stage1RelocatingContainers',
          completedContainers: 2,
          totalContainers: 6,
          stage2CompletedBlocks: 0,
          stage2TotalBlocks: 0,
          message: 'Paused cleanly at 2/6 containers.',
        }),
      );
    });

    // Both paused summary and top resume banner appear cleanly
    expect(await screen.findByText(/原地缩容已暂停，断点已持久化落盘/)).toBeInTheDocument();
    expect(await screen.findByText(/检测到未完成的原地缩容断点/)).toBeInTheDocument();
    expect(screen.getByText(/VHDX 指纹一致/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /放弃并回滚原盘 \(Rollback\)/ })).toBeInTheDocument();

    // One-click resume finishes the shrink cleanly
    await user.click(screen.getByRole('button', { name: /立即断点续跑 \(Resume\)/ }));
    expect(await screen.findByText(/120 项校验 0 失败/)).toBeInTheDocument();
    expect(bridge.calls.some((c) => c.action === 'resume')).toBe(true);
  });

  it('displays kernel handle paths, protects system processes, supports force-detach, and unlocks preflight via forceDismount', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    let attached = true;
    const baseInspect = await bridge.invoke<InspectEnvelope>('inspect');
    bridge.on('inspect', async (): Promise<InspectEnvelope> => ({
      ...baseInspect,
      report: {
        ...baseInspect.report,
        wasAlreadyAttached: attached,
        physicalDrivePath: attached ? '\\\\.\\PhysicalDrive4' : null,
      },
    }));

    bridge.on('inspectLocks', async (payload) => {
      const p = payload as { useElevatedWorker?: boolean } | undefined;
      return {
        inputPath: 'D:\\Dev\\DevDrive.vhdx',
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        isAttached: attached,
        physicalDrivePath: attached ? '\\\\.\\PhysicalDrive4' : null,
        isAdministrator: Boolean(p?.useElevatedWorker),
        hasElevatedHandleScanPrivilege: Boolean(p?.useElevatedWorker),
        volumes: [],
        occupyingProcesses: attached
          ? [
              {
                processId: 4242,
                processName: 'pwsh',
                displayName: 'PowerShell 7',
                executablePath: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
                detectionSource: 'KernelHandleTable,PebCwd',
                isSystemOrCritical: false,
                handleCount: 5,
                totalMatchedHandles: 5,
                handleKinds: ['currentWorkingDirectory', 'openFile'],
                creationTimeFileTime: '133500000000000000',
                occupiedPaths: [
                  'E:\\repos\\a\\b\\c\\file1.log',
                  'E:\\repos\\a\\b\\c\\file2.log',
                  'E:\\repos\\a\\b\\c\\file3.log',
                  'E:\\repos\\a\\b\\c\\file4.log',
                ],
              },
              {
                processId: 888,
                processName: 'SearchIndexer',
                displayName: 'Windows Search',
                executablePath: 'C:\\Windows\\System32\\SearchIndexer.exe',
                detectionSource: 'KernelHandleTable',
                isSystemOrCritical: true,
                handleCount: 2,
                totalMatchedHandles: 2,
                handleKinds: ['openDirectory'],
                occupiedPaths: ['E:\\repos'],
                serviceNames: ['WSearch (Windows Search)'],
              },
            ]
          : [],
        reasons: [],
        uninspectableProcessCount: p?.useElevatedWorker ? 2 : 15,
        uninspectableProcesses: [],
        requiresElevationForFullHandleScan: !p?.useElevatedWorker,
        anyVolumeInUse: attached,
        canForceDismount: attached,
        forceDismountSafetyBlockers: [],
      };
    });

    bridge.on('terminateProcess', async (payload) => {
      const p = payload as { processId: number };
      return {
        processId: p.processId,
        processName: 'pwsh',
        terminated: true,
        statusMessage: `Terminated user process 'pwsh' (PID ${p.processId}).`,
      };
    });

    bridge.on('detach', async () => {
      attached = false;
      return {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        wasAttached: true,
        detached: true,
        forceDismountUsed: true,
        dismountedVolumes: ['E:\\'],
        disconnectedProcesses: [],
        terminatedProcesses: [],
        notes: ['Detached cleanly'],
      };
    });

    bridge.on('planShrink', async (payload): Promise<PlanShrinkEnvelope> => {
      const p = payload as { forceDismount?: boolean } | undefined;
      const force = Boolean(p?.forceDismount);
      return {
        requestedSize: { bytes: 60 * GIB, originalInput: '60GiB', unit: 'GiB', isDecimalUnit: false },
        plan: {
          vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
          inspection: baseInspect.report,
          recommendedStrategy: 'reFsInPlace',
          selectedStrategy: 'reFsInPlace',
          currentVirtualSizeBytes: 120 * GIB,
          currentHostFileSizeBytes: 60 * GIB,
          targetVirtualSizeBytes: 60 * GIB,
          sourceUsedBytes: 30 * GIB,
          estimatedMinimumSafeVirtualSizeBytes: 50 * GIB,
          isDevDrive: true,
          devDriveFloorApplies: true,
          requiresElevation: true,
          keepBackup: false,
          allowOnlineSource: false,
          stagingDirectory: 'D:\\Dev',
          backupDirectory: 'D:\\Dev',
          hostStorageCheck: null,
          occupyingProcesses: [
            {
              processId: 4242,
              processName: 'pwsh',
              detectionSource: 'KernelHandleTable',
              isSystemOrCritical: false,
              totalMatchedHandles: 5,
              handleKinds: ['currentWorkingDirectory', 'openFile'],
              occupiedPaths: ['E:\\repos\\a\\b\\c\\file1.log'],
            },
          ],
          blockers: force
            ? []
            : [{ code: 'VOLUME_IN_USE', message: 'Volume E:\\ is in use by pwsh (PID 4242).', remediation: 'Pass --force-dismount' }],
          warnings: force
            ? [{ code: 'FORCE_DISMOUNT_ENABLED', message: 'Force dismount enabled (--force-dismount).' }]
            : [],
          steps: ['Force-flush & dismount', 'Shrink in place'],
          forceDismountEnabled: force,
          canProceed: force,
        },
      };
    });

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));

    // 1. Top occupancy panel renders processes, handle badges, paths expansion, and system protection
    expect(await screen.findByText(/pwsh \(PID 4242\)/)).toBeInTheDocument();
    expect(screen.getByText(/SearchIndexer \(PID 888\)/)).toBeInTheDocument();
    expect(screen.getByText('CWD')).toBeInTheDocument();
    expect(screen.getByText('打开文件')).toBeInTheDocument();
    expect(screen.getByText(/服务：WSearch/)).toBeInTheDocument();
    expect(screen.getByText(/受保护进程/)).toBeInTheDocument();
    expect(screen.getByText(/E:\\repos\\a\\b\\c\\file1\.log/)).toBeInTheDocument();

    // Expand all 4 paths
    await user.click(screen.getByRole('button', { name: /展开全部 4 条路径/ }));
    expect(screen.getByText(/E:\\repos\\a\\b\\c\\file4\.log/)).toBeInTheDocument();

    // 2. Only 1 kill button exists (for user process pwsh, NOT for critical SearchIndexer)
    const killButtons = screen.getAllByRole('button', { name: /结束进程/ });
    expect(killButtons).toHaveLength(1);
    await user.click(killButtons[0]);
    await user.click(screen.getByRole('button', { name: /确认结束/ }));
    await waitFor(() => expect(bridge.calls.some((c) => c.action === 'terminateProcess')).toBe(true));

    // 3. Elevated scan button calls inspectLocks with useElevatedWorker: true
    await user.click(screen.getByRole('button', { name: /^提权扫描完整句柄$/ }));
    await waitFor(() =>
      expect(
        bridge.calls.some(
          (c) => c.action === 'inspectLocks' && (c.payload as { useElevatedWorker?: boolean })?.useElevatedWorker === true,
        ),
      ).toBe(true),
    );

    // 4. Dry-Run VOLUME_IN_USE -> checking force-dismount auto-refreshes planShrink and unlocks execution!
    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));
    expect(await screen.findByText(/存在 1 项硬阻塞/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /确认并开始收缩/ })).not.toBeInTheDocument();

    const forceCheckboxes = screen.getAllByLabelText(/强制切断句柄并卸载卷以继续/);
    await user.click(forceCheckboxes[forceCheckboxes.length - 1]);
    expect(await screen.findByText(/FORCE_DISMOUNT_ENABLED/)).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /确认并开始收缩/ })).toBeInTheDocument();

    // 5. One-click force detach confirms & detaches VHDX
    await user.click(screen.getByRole('button', { name: /强制切断句柄并卸载 VHDX/ }));
    await user.click(screen.getByRole('button', { name: /确认强制卸载 VHDX/ }));
    expect(await screen.findByText(/已完成刷盘并强制卸载 VHDX/)).toBeInTheDocument();
    expect(bridge.calls.some((c) => c.action === 'detach')).toBe(true);
  });

  it('SR-20: invalidates Dry-Run plan on preset click, resets forceDismount on disk switch, and discards stale async plan responses', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    const buildInspect = (vhdxPath: string): InspectEnvelope => ({
      report: {
        diskInfo: {
          path: vhdxPath,
          format: 'Vhdx',
          allocationType: 'Dynamic',
          virtualSizeBytes: 100 * GIB,
          physicalSizeBytes: 60 * GIB,
          hostFileSizeBytes: 60 * GIB,
          blockSizeBytes: 32 * 1024 * 1024,
          logicalSectorSizeBytes: 512,
          physicalSectorSizeBytes: 4096,
          identifier: '11111111-1111-1111-1111-111111111111',
          virtualDiskId: '11111111-1111-1111-1111-111111111111',
          is4kAligned: true,
          isLoaded: true,
        },
        wasAlreadyAttached: true,
        physicalDrivePath: '\\\\.\\PhysicalDrive4',
        volumes: [
          {
            volumeGuidPath: '\\\\?\\Volume{1111}\\',
            mountPaths: ['E:\\'],
            diskNumber: 4,
            fileSystem: 'ReFS',
            label: 'Dev',
            volumeSerialNumber: 1,
            clusterSizeBytes: 4096,
            totalBytes: 100 * GIB,
            freeBytes: 80 * GIB,
            usedBytes: 20 * GIB,
            devDrive: { systemDevDriveEnabled: true, isDevDrive: false, isTrusted: false, rawQueryOutput: '' },
          },
        ],
      },
      estimatedMinimumSafeVirtualSizeBytes: 30 * GIB,
      minimumSafeBasis: 'ReFS',
    });

    let resolveSlowPlanA: ((val: unknown) => void) | null = null;
    bridge.on('inspect', async (payload) => {
      const p = payload as { vhdxPath: string };
      return buildInspect(p.vhdxPath);
    });

    bridge.on('inspectLocks', async (payload) => {
      const p = payload as { vhdxOrVolumePath: string };
      return {
        inputPath: p.vhdxOrVolumePath,
        vhdxPath: p.vhdxOrVolumePath,
        isAttached: true,
        physicalDrivePath: '\\\\.\\PhysicalDrive4',
        isAdministrator: false,
        hasElevatedHandleScanPrivilege: false,
        volumes: [],
        occupyingProcesses: [],
        reasons: [],
        uninspectableProcessCount: 0,
        uninspectableProcesses: [],
        requiresElevationForFullHandleScan: false,
        anyVolumeInUse: false,
        canForceDismount: true,
        forceDismountSafetyBlockers: [],
      };
    });

    bridge.on('planShrink', async (payload) => {
      const p = payload as { vhdxPath: string; targetSizeInput: string; forceDismount?: boolean };
      if (p.vhdxPath.includes('DevDrive.vhdx') && p.targetSizeInput === '75GiB') {
        return await new Promise((resolve) => {
          resolveSlowPlanA = resolve;
        });
      }
      return {
        requestedSize: { bytes: 50 * GIB, originalInput: p.targetSizeInput, unit: 'GiB', isDecimalUnit: false },
        confirmationSnapshot: {
          snapshotId: `snap-${p.vhdxPath}-${p.targetSizeInput}`,
          action: 'shrink',
          targetPath: p.vhdxPath,
          targetFileIdentity: `PATH:${p.vhdxPath}`,
          parametersFingerprint: 'fp',
          forceDismount: Boolean(p.forceDismount),
          createdUtc: new Date().toISOString(),
        },
        plan: {
          vhdxPath: p.vhdxPath,
          inspection: buildInspect(p.vhdxPath).report,
          recommendedStrategy: 'reFsInPlace',
          selectedStrategy: 'reFsInPlace',
          currentVirtualSizeBytes: 100 * GIB,
          currentHostFileSizeBytes: 60 * GIB,
          targetVirtualSizeBytes: 50 * GIB,
          sourceUsedBytes: 20 * GIB,
          estimatedMinimumSafeVirtualSizeBytes: 30 * GIB,
          isDevDrive: false,
          devDriveFloorApplies: false,
          requiresElevation: true,
          keepBackup: true,
          allowOnlineSource: false,
          stagingDirectory: 'D:\\Dev',
          backupDirectory: 'D:\\Dev',
          occupyingProcesses: [],
          blockers: [],
          warnings: [],
          steps: ['Shrink'],
          forceDismountEnabled: Boolean(p.forceDismount),
          canProceed: true,
        },
      };
    });

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));
    expect(await screen.findByRole('button', { name: /Dry-Run 预检规划/ })).toBeInTheDocument();

    // 1. Run Dry-Run -> click preset button "75%" -> plan & execute button MUST immediately invalidate!
    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));
    expect(await screen.findByRole('button', { name: /确认并开始收缩/ })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '75%' }));
    expect(screen.queryByRole('button', { name: /确认并开始收缩/ })).not.toBeInTheDocument();

    // 2. Enable forceDismount on Disk A, start a slow plan on Disk A (75GiB), then drop Disk B ->
    //    forceDismount MUST reset to false AND the late Disk A plan response MUST be discarded!
    await user.click(screen.getByRole('button', { name: /高级选项/ }));
    const forceBox = screen.getByLabelText(/强制切断句柄并卸载卷以继续/) as HTMLInputElement;
    await user.click(forceBox);
    expect(forceBox.checked).toBe(true);

    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));
    await waitFor(() => expect(resolveSlowPlanA).not.toBeNull());

    // Simulate dropping Disk B while Disk A's planShrink is still in flight
    act(() => {
      bridge.emit('fileDropped', { path: 'D:\\Other\\DiskB.vhdx' });
    });
    await waitFor(() => expect(screen.getByText('D:\\Other\\DiskB.vhdx')).toBeInTheDocument());

    // Now resolve the stale Disk A plan -> MUST be ignored (execute button must NOT reappear!)
    act(() => {
      resolveSlowPlanA!({
        requestedSize: { bytes: 75 * GIB, originalInput: '75GiB', unit: 'GiB', isDecimalUnit: false },
        plan: {
          vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
          inspection: buildInspect('D:\\Dev\\DevDrive.vhdx').report,
          recommendedStrategy: 'reFsInPlace',
          selectedStrategy: 'reFsInPlace',
          currentVirtualSizeBytes: 100 * GIB,
          currentHostFileSizeBytes: 60 * GIB,
          targetVirtualSizeBytes: 75 * GIB,
          isDevDrive: false,
          devDriveFloorApplies: false,
          requiresElevation: false,
          keepBackup: true,
          allowOnlineSource: false,
          stagingDirectory: 'D:\\Dev',
          backupDirectory: 'D:\\Dev',
          occupyingProcesses: [],
          blockers: [],
          warnings: [],
          steps: ['Stale A'],
          canProceed: true,
        },
      });
    });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole('button', { name: /确认并开始收缩/ })).not.toBeInTheDocument();
    expect((screen.getByLabelText(/强制切断句柄并卸载卷以继续/) as HTMLInputElement).checked).toBe(false);
  });

  it('SR-21 & SR-24: RecoveryView invalidates preview on recursive toggle, requires single-checkpoint rollback confirmation, sends approvedManifest, and blocks nav while applying', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    let resolveApply: ((v: unknown) => void) | null = null;
    bridge.on('recoverScan', async () => ({
      scannedPath: 'D:\\Dev',
      journals: [],
      orphanStagingFiles: [
        { path: 'D:\\Dev\\a.shrink-staging-1.vhdx', sizeBytes: 1024, lastWriteUtc: new Date().toISOString(), isAttached: false, referencedByActiveJournal: false },
      ],
      backupFiles: [],
      undoJournals: [],
      resumeCheckpoints: [
        {
          checkpointPath: 'D:\\Dev\\a.vhdx.shrink-resume.json',
          vhdxPath: 'D:\\Dev\\a.vhdx',
          phase: 'stage1RelocatingContainers',
          targetVirtualDiskSizeBytes: 50 * GIB,
          originalVirtualDiskSizeBytes: 100 * GIB,
          originalHostFileSizeBytes: 60 * GIB,
          completedSteps: 1,
          totalSteps: 4,
          completedContainers: 1,
          totalContainers: 4,
          stage2CompletedBlocks: 0,
          stage2TotalBlocks: 0,
          undoJournalPath: 'D:\\Dev\\a.vhdx.shrink-undo',
          targetExists: true,
          targetIsAttached: false,
          fingerprintMatches: true,
          undoJournalIntact: true,
          canResume: true,
          canRollback: true,
          wasAlreadyAttached: false,
          originalMountPaths: [],
          createdUtc: new Date().toISOString(),
          updatedUtc: new Date().toISOString(),
          diagnosticMessage: 'Paused cleanly',
          recommendedAction: 'Resume or rollback',
        },
      ],
    }));

    bridge.on('recoverApply', async () => {
      return await new Promise((resolve) => {
        resolveApply = resolve;
      });
    });

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /崩溃恢复与清理/ }));

    const input = screen.getByLabelText('恢复扫描路径');
    await user.type(input, 'D:\\Dev');
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));
    expect(await screen.findByText(/a\.shrink-staging-1\.vhdx/)).toBeInTheDocument();

    // 1. Toggling recursive MUST invalidate previous scan preview immediately!
    await user.click(screen.getByLabelText(/递归扫描子目录/));
    expect(screen.queryByText(/a\.shrink-staging-1\.vhdx/)).not.toBeInTheDocument();

    // 2. Re-scan and test single-checkpoint rollback requires explicit second-step confirmation!
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));
    expect(await screen.findByText(/a\.vhdx/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /放弃并回滚原盘/ }));
    expect(await screen.findByText(/二次确认：放弃断点并原子回滚原盘/)).toBeInTheDocument();
    expect(bridge.calls.filter((c) => c.action === 'recoverApply')).toHaveLength(0);

    // Confirm single-checkpoint rollback -> sends explicit approvedManifest AND blocks nav tabs while in flight!
    await user.click(screen.getByRole('button', { name: /确认回滚此原盘/ }));
    await waitFor(() => expect(resolveApply).not.toBeNull());

    // Global busy guard (SR-24): sidebar dashboard tab MUST be disabled while RecoveryView apply is running!
    expect(screen.getByRole('button', { name: /工作台与发现/ })).toBeDisabled();

    const applyCall = bridge.calls.find((c) => c.action === 'recoverApply');
    const manifest = (applyCall?.payload as { approvedManifest?: { approvedUndoJournalPaths?: string[]; approvedItems?: Array<{ path: string; approvedAction: string }> } })?.approvedManifest;
    expect(manifest?.approvedUndoJournalPaths).toEqual(['D:\\Dev\\a.vhdx.shrink-undo']);
    expect(manifest?.approvedItems?.[0]?.path).toBe('D:\\Dev\\a.vhdx.shrink-undo');
    expect(manifest?.approvedItems?.[0]?.approvedAction).toBe('rollbackUndoJournal');

    act(() => {
      resolveApply!({
        rolledBackJournals: [],
        cleanedStagingFiles: [],
        notes: ['OK'],
        rolledBackUndoJournals: ['D:\\Dev\\a.vhdx.shrink-undo'],
      });
    });
    await waitFor(() => expect(screen.getByRole('button', { name: /工作台与发现/ })).not.toBeDisabled());
  });

  it('R2-05 & SR-20 & SR-21: preserves 64-bit FILETIME string precision (>2^53-1), forwards one-time host snapshots without replay, and sends identity-bound recovery manifests', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    // Precision-sensitive 64-bit Windows FILETIME (> Number.MAX_SAFE_INTEGER = 9007199254740991)
    // Converting this string to IEEE-754 number would truncate the trailing digits ("37" -> "30"/"40")!
    const exactFileTime64 = '133812345678901237';
    expect(String(Number(exactFileTime64))).not.toBe(exactFileTime64);

    bridge.on('inspect', async (): Promise<InspectEnvelope> => ({
      report: {
        diskInfo: {
          path: 'D:\\Dev\\DevDrive.vhdx',
          format: 'Vhdx',
          allocationType: 'Dynamic',
          virtualSizeBytes: 100 * GIB,
          physicalSizeBytes: 60 * GIB,
          hostFileSizeBytes: 60 * GIB,
          blockSizeBytes: 32 * 1024 * 1024,
          logicalSectorSizeBytes: 512,
          physicalSectorSizeBytes: 4096,
          identifier: '11111111-1111-1111-1111-111111111111',
          virtualDiskId: '11111111-1111-1111-1111-111111111111',
          is4kAligned: true,
          isLoaded: true,
        },
        wasAlreadyAttached: true,
        physicalDrivePath: '\\\\.\\PhysicalDrive4',
        volumes: [
          {
            volumeGuidPath: '\\\\?\\Volume{1111}\\',
            mountPaths: ['E:\\'],
            diskNumber: 4,
            fileSystem: 'ReFS',
            label: 'Dev',
            volumeSerialNumber: 1,
            clusterSizeBytes: 4096,
            totalBytes: 100 * GIB,
            freeBytes: 80 * GIB,
            usedBytes: 20 * GIB,
            devDrive: { systemDevDriveEnabled: true, isDevDrive: false, isTrusted: false, rawQueryOutput: '' },
          },
        ],
      },
      estimatedMinimumSafeVirtualSizeBytes: 30 * GIB,
      minimumSafeBasis: 'ReFS',
    }));

    bridge.on('inspectLocks', async () => ({
      inputPath: 'D:\\Dev\\DevDrive.vhdx',
      vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
      isAttached: true,
      physicalDrivePath: '\\\\.\\PhysicalDrive4',
      isAdministrator: true,
      hasElevatedHandleScanPrivilege: true,
      volumes: [],
      occupyingProcesses: [
        {
          processId: 7777,
          processName: 'node',
          detectionSource: 'KernelHandleTable',
          isSystemOrCritical: false,
          totalMatchedHandles: 2,
          handleKinds: ['openFile'],
          creationTimeFileTime: exactFileTime64,
          occupiedPaths: ['E:\\repo\\index.ts'],
        },
      ],
      reasons: [],
      uninspectableProcessCount: 0,
      uninspectableProcesses: [],
      requiresElevationForFullHandleScan: false,
      anyVolumeInUse: true,
      canForceDismount: true,
      forceDismountSafetyBlockers: [],
      detachConfirmationSnapshot: {
        snapshotId: 'snap-detach-once-1',
        action: 'detach',
        targetPath: 'D:\\Dev\\DevDrive.vhdx',
        targetFileIdentity: 'FID:0000000000000001:0000000000000000:00000000000000AA',
        parametersFingerprint: 'fp-detach',
        forceDismount: false,
        createdUtc: new Date().toISOString(),
        planGeneration: 1,
        canForceDismount: true,
      },
      terminateConfirmationSnapshots: {
        [`7777:${exactFileTime64}`]: {
          snapshotId: 'snap-term-7777',
          action: 'terminateProcess',
          targetPath: 'D:\\Dev\\DevDrive.vhdx',
          targetFileIdentity: 'FID:0000000000000001:0000000000000000:00000000000000AA',
          parametersFingerprint: 'fp-term',
          forceDismount: false,
          createdUtc: new Date().toISOString(),
          planGeneration: 2,
        },
      },
    }));

    bridge.on('terminateProcess', async (payload) => {
      const p = payload as { processId: number };
      return {
        processId: p.processId,
        processName: 'node',
        terminated: true,
        statusMessage: 'Terminated cleanly',
      };
    });

    bridge.on('planShrink', async () => ({
      requestedSize: { bytes: 50 * GIB, originalInput: '50GiB', unit: 'GiB', isDecimalUnit: false },
      confirmationSnapshot: {
        snapshotId: 'snap-shrink-once-1',
        action: 'shrink',
        targetPath: 'D:\\Dev\\DevDrive.vhdx',
        targetFileIdentity: 'FID:0000000000000001:0000000000000000:00000000000000AA',
        parametersFingerprint: 'fp-shrink',
        forceDismount: false,
        createdUtc: new Date().toISOString(),
        planGeneration: 3,
      },
      plan: {
        vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
        inspection: (await bridge.invoke<InspectEnvelope>('inspect')).report,
        recommendedStrategy: 'reFsInPlace',
        selectedStrategy: 'reFsInPlace',
        currentVirtualSizeBytes: 100 * GIB,
        currentHostFileSizeBytes: 60 * GIB,
        targetVirtualSizeBytes: 50 * GIB,
        isDevDrive: false,
        devDriveFloorApplies: false,
        requiresElevation: false,
        keepBackup: true,
        allowOnlineSource: false,
        stagingDirectory: 'D:\\Dev',
        backupDirectory: 'D:\\Dev',
        occupyingProcesses: [],
        blockers: [],
        warnings: [],
        steps: ['Shrink'],
        canProceed: true,
      },
    }));

    bridge.on('shrink', async () => ({
      vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
      executedStrategy: 'reFsInPlace',
      virtualSizeBeforeBytes: 100 * GIB,
      virtualSizeAfterBytes: 50 * GIB,
      hostFileSizeBeforeBytes: 60 * GIB,
      hostFileSizeAfterBytes: 30 * GIB,
      totalDuration: '00:00:01',
      notes: ['Done'],
    }));

    bridge.on('recoverScan', async () => ({
      scannedPath: 'D:\\Dev',
      journals: [
        {
          journalPath: 'D:\\Dev\\disk.vhdx.shrink-journal.json',
          journal: {
            originalPath: 'D:\\Dev\\disk.vhdx',
            newPath: 'D:\\Dev\\disk.shrink-staging-1.vhdx',
            backupPath: 'D:\\Dev\\disk.shrink-backup-1.vhdx',
            state: 'swapped',
            updatedUtc: new Date().toISOString(),
          },
          originalExists: true,
          newExists: false,
          backupExists: true,
          needsRollback: true,
          recommendedAction: 'Rollback required',
          artifactFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000111',
          targetFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000222',
          transactionId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        },
      ],
      orphanStagingFiles: [
        {
          path: 'D:\\Dev\\orphan.shrink-staging-9.vhdx',
          sizeBytes: 2048,
          lastWriteUtc: new Date().toISOString(),
          isAttached: false,
          referencedByActiveJournal: false,
          artifactFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000333',
        },
      ],
      backupFiles: [],
      undoJournals: [],
      resumeCheckpoints: [],
      recoveryConfirmationSnapshot: {
        snapshotId: 'snap-recover-1',
        action: 'recoverApply',
        targetPath: 'D:\\Dev',
        targetFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000001',
        parametersFingerprint: 'fp-rec',
        forceDismount: false,
        createdUtc: new Date().toISOString(),
        planGeneration: 4,
      },
    }));

    bridge.on('recoverApply', async () => ({
      rolledBackJournals: ['D:\\Dev\\disk.vhdx.shrink-journal.json'],
      cleanedStagingFiles: ['D:\\Dev\\orphan.shrink-staging-9.vhdx'],
      notes: ['Recovered cleanly'],
    }));

    render(<App bridge={bridge} />);
    await user.click(await screen.findByRole('button', { name: /检查与收缩规划/ }));
    expect(await screen.findByText(/node \(PID 7777\)/)).toBeInTheDocument();

    // 1. R2-05: Terminating process MUST round-trip exact 64-bit FILETIME string AND host snapshotId!
    await user.click(screen.getByRole('button', { name: /结束进程/ }));
    await user.click(screen.getByRole('button', { name: /确认结束/ }));
    await waitFor(() => expect(bridge.calls.some((c) => c.action === 'terminateProcess')).toBe(true));

    const termCall = bridge.calls.find((c) => c.action === 'terminateProcess');
    const termPayload = termCall?.payload as { creationTimeFileTime?: unknown; confirmationSnapshotId?: string };
    expect(typeof termPayload.creationTimeFileTime).toBe('string');
    expect(termPayload.creationTimeFileTime).toBe(exactFileTime64);
    expect(termPayload.confirmationSnapshotId).toBe('snap-term-7777');

    // 2. SR-20: Executing Shrink consumes one-time snapshotId and immediately clears frozen snapshot (preventing replay)!
    await user.click(screen.getByRole('button', { name: /Dry-Run 预检规划/ }));
    await user.click(await screen.findByRole('button', { name: /确认并开始收缩/ }));
    await user.click(await screen.findByRole('button', { name: /立即执行收缩/ }));
    await waitFor(() => expect(bridge.calls.some((c) => c.action === 'shrink')).toBe(true));

    const shrinkCall = bridge.calls.find((c) => c.action === 'shrink');
    expect((shrinkCall?.payload as { confirmationSnapshotId?: string })?.confirmationSnapshotId).toBe('snap-shrink-once-1');
    // Execute button must no longer be available after one-time snapshot consumption
    expect(screen.queryByRole('button', { name: /确认并开始收缩/ })).not.toBeInTheDocument();

    // 3. SR-21: RecoveryView sends confirmationSnapshotId + identity-bound approvedItems!
    await user.click(screen.getByRole('button', { name: /崩溃恢复与清理/ }));
    await user.type(screen.getByLabelText('恢复扫描路径'), 'D:\\Dev');
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));
    expect(await screen.findByText(/disk\.vhdx\.shrink-journal\.json/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /执行恢复与清理/ }));
    await user.click(screen.getByRole('button', { name: /确认执行/ }));
    await waitFor(() => expect(bridge.calls.some((c) => c.action === 'recoverApply')).toBe(true));

    const recCall = bridge.calls.find((c) => c.action === 'recoverApply');
    const recPayload = recCall?.payload as {
      confirmationSnapshotId?: string;
      approvedManifest?: {
        approvedItems?: Array<{
          path: string;
          approvedAction: string;
          artifactFileIdentity?: string;
          transactionId?: string;
          targetPath?: string;
          targetFileIdentity?: string;
        }>;
      };
    };
    expect(recPayload.confirmationSnapshotId).toBe('snap-recover-1');
    expect(recPayload.approvedManifest?.approvedItems).toEqual([
      {
        path: 'D:\\Dev\\disk.vhdx.shrink-journal.json',
        approvedAction: 'rollbackSwapJournal',
        artifactFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000111',
        transactionId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        targetPath: 'D:\\Dev\\disk.vhdx',
        targetFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000222',
      },
      {
        path: 'D:\\Dev\\orphan.shrink-staging-9.vhdx',
        approvedAction: 'cleanupStagingFile',
        artifactFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000333',
      },
    ]);
  });

  it('Web isolation anchor seam: dispatches restoreIsolationAnchor with restoreIsolatedCheckpoint in both RecoveryView and WorkspaceView when Stage1IsolatingTarget has no WAL', async () => {
    const user = userEvent.setup();
    const bridge = createBaseBridge();

    const anchorScan: RecoveryScanResult = {
      scannedPath: 'D:\\Dev',
      journals: [],
      orphanStagingFiles: [],
      backupFiles: [],
      undoJournals: [],
      resumeCheckpoints: [
        {
          checkpointPath: 'D:\\Dev\\DevDrive.vhdx.shrink-resume.json',
          vhdxPath: 'D:\\Dev\\DevDrive.vhdx',
          isolatedWorkingVhdxPath: 'D:\\Dev\\DevDrive.shrink-inprogress-tx1.vhdx',
          phase: 'stage1IsolatingTarget',
          targetVirtualDiskSizeBytes: 60 * GIB,
          originalVirtualDiskSizeBytes: 120 * GIB,
          originalHostFileSizeBytes: 60 * GIB,
          completedSteps: 0,
          totalSteps: 0,
          completedContainers: 0,
          totalContainers: 0,
          stage2CompletedBlocks: 0,
          stage2TotalBlocks: 0,
          undoJournalPath: null,
          targetExists: true,
          targetIsAttached: false,
          fingerprintMatches: true,
          undoJournalIntact: false,
          canResume: true,
          canRollback: true,
          wasAlreadyAttached: false,
          originalMountPaths: [],
          createdUtc: new Date().toISOString(),
          updatedUtc: new Date().toISOString(),
          diagnosticMessage: 'Interrupted during Stage 1 target isolation (0 mutations).',
          recommendedAction: 'Restore original filename cleanly.',
          needsManualReview: false,
          artifactFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000777',
          targetFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000888',
          transactionId: '12345678-1234-1234-1234-1234567890ab',
        },
      ],
      recoveryConfirmationSnapshot: {
        snapshotId: 'snap-anchor-1',
        action: 'recoverApply',
        targetPath: 'D:\\Dev',
        targetFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000001',
        parametersFingerprint: 'fp-anchor',
        forceDismount: false,
        createdUtc: new Date().toISOString(),
        planGeneration: 1,
      },
    };

    let anchorRestored = false;
    bridge.on('recoverScan', async (): Promise<RecoveryScanResult> =>
      anchorRestored
        ? { scannedPath: 'D:\\Dev', journals: [], orphanStagingFiles: [], backupFiles: [], undoJournals: [], resumeCheckpoints: [] }
        : anchorScan,
    );
    bridge.on('restoreIsolationAnchor', async (): Promise<RecoveryActionResult> => {
      anchorRestored = true;
      return {
        rolledBackJournals: [],
        cleanedStagingFiles: [],
        cleanedResumeCheckpoints: ['D:\\Dev\\DevDrive.vhdx.shrink-resume.json'],
        notes: ['Restored isolated VHDX back to original filename.'],
      };
    });

    render(<App bridge={bridge} />);
    await screen.findByText('DevWork (DevDrive.vhdx)');

    // 1. Test WorkspaceView pending checkpoint banner for zero-WAL Stage1IsolatingTarget anchor
    await user.click(screen.getByRole('button', { name: /检查与收缩规划/ }));
    const wsRestoreBtn = await screen.findByRole('button', { name: /恢复隔离锚点原名/ });
    await user.click(wsRestoreBtn);
    await user.click(screen.getByRole('button', { name: /确认恢复原始文件名/ }));

    await waitFor(() => expect(bridge.calls.some((c) => c.action === 'restoreIsolationAnchor')).toBe(true));
    const wsAnchorCall = bridge.calls.find((c) => c.action === 'restoreIsolationAnchor');
    const wsPayload = wsAnchorCall?.payload as {
      confirmationSnapshotId?: string;
      approvedManifest?: { approvedItems?: Array<{ path: string; approvedAction: string; artifactFileIdentity?: string }> };
    };
    expect(wsPayload.confirmationSnapshotId).toBe('snap-anchor-1');
    expect(wsPayload.approvedManifest?.approvedItems).toEqual([
      {
        path: 'D:\\Dev\\DevDrive.vhdx.shrink-resume.json',
        approvedAction: 'restoreIsolatedCheckpoint',
        artifactFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000777',
        transactionId: '12345678-1234-1234-1234-1234567890ab',
        targetPath: 'D:\\Dev\\DevDrive.vhdx',
        targetFileIdentity: 'FID:0000000000000001:0000000000000000:0000000000000888',
      },
    ]);
    // MUST NEVER fabricate rollbackUndoJournal from empty undoJournalPath!
    expect(bridge.calls.some((c) => c.action === 'recoverApply')).toBe(false);

    // 2. Test RecoveryView for zero-WAL Stage1IsolatingTarget anchor
    anchorRestored = false;
    await user.click(screen.getByRole('button', { name: /崩溃恢复与清理/ }));
    await user.type(screen.getByLabelText('恢复扫描路径'), 'D:\\Dev');
    await user.click(screen.getByRole('button', { name: /扫描残留/ }));

    const recRestoreBtn = await screen.findByRole('button', { name: /恢复隔离锚点原名/ });
    await user.click(recRestoreBtn);
    await user.click(screen.getByRole('button', { name: /确认恢复原始文件名/ }));

    await waitFor(() => expect(bridge.calls.filter((c) => c.action === 'restoreIsolationAnchor').length).toBe(2));
    expect(bridge.calls.some((c) => c.action === 'recoverApply')).toBe(false);
  });
});
