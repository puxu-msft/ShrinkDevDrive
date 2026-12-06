# ShrinkDevDrive

Windows 原生仅支持对 VHDX 与 ReFS / Dev Drive 执行 Extend，不提供对 ReFS 的 Shrink，且 `Optimize-VHD` 依赖 Hyper-V 模块。ShrinkDevDrive 以纯 C# / .NET 10 + 原生 Win32 API 填补这一空白，提供无 Hyper-V 依赖的动态 VHDX Compact、**纯自研离线 ReFS 3.14 + GPT + VHDX 原地缩容引擎（`ReFsInPlace`，免全盘双份复制、原样保留 ReFS Block Cloning/CoW 与硬链接、支持回收 64 TiB 静态空元数据预留池及 `.shrink-undo` 原子回滚）**、NTFS on VHDX 原生原地 Shrink，以及针对不支持原地格式的重建 + Win32 高保真迁移（`RebuildAndMigrate`）降级方案。

## 解决方案结构

- `src/ShrinkDevDrive.Core`：核心业务与原生互操作库（与 UI 完全解耦，供 CLI 与 WebView2 + 嵌入式 Web UI 桌面端共同复用）
  - `InPlace/`：纯 C# / .NET 10 离线原地缩容引擎：
    - `Vhdx/`：`[MS-VHDX]` 原生解析器、严格只读打开、BAT 映射、支持中置扩容 BAT 区域障碍保护的两阶段逻辑缩容与崩溃安全宿主机块紧缩（`VhdxRawDisk`、`VhdxChecksums`）
    - `Gpt/`：UEFI GPT & Protective MBR 原地解析与缩容编辑器（`GptDiskParser`、`GptDiskEditor`，精确重算 IEEE CRC-32）
    - `ReFs/`：ReFS 3.14 全链路校验和（VBR u16 / Castagnoli CRC-32C / Rocksoft CRC-64-NVME / SHA-256）、只读解析与 Merkle 校验器（`ReFsVolumeReader`）、MSB+ 多层 B+ 树构建器（`ReFsBPlusTreeBuilder`）与两阶段离线原地缩容引擎（`ReFsInPlaceShrinker`，阶段 1 负责高区容器紧凑重定位、双 Container Table 更新、Allocator 裁剪、空元数据池回收、几何证明的低区空闲 Band BAT 去分配与挂载验收；阶段 2 负责无死尾日志负担的崩溃安全宿主机块紧致与尾部截断）
    - `UndoJournal.cs`：大缓冲顺序写 + 显式 WAL 刷盘屏障 + 帧级 CRC-32C 的 `.shrink-undo` 原子撤销日志，支持跨断点安全续写（`OpenForAppend` 含末尾残帧截断修复），在阶段 1 异常、取消或挂载验收失败时逆序逐字节无损还原原 `.vhdx`
    - `ShrinkResumeCheckpoint.cs`：支持 Stage 1A + Stage 2 全链路离线断点续跑的原子检查点（`.shrink-resume.json`，写 `.tmp` + `Flush(true)` + `File.Move`），内含 VHDX 头部 4 字段防脏续跑指纹（`SequenceNumber`、`FileWriteGuid`、`DataWriteGuid`、`HostFileLength`）与原始挂载恢复元数据
  - `Native/`：`virtdisk.dll`、`kernel32.dll`、`advapi32.dll`、`ntdll.dll`、`rstrtmgr.dll` 原生 P/Invoke、特权激活与主动削权（`HardenProcessPrivileges` 基于 `SE_PRIVILEGE_REMOVED` 仅保留最小白名单）
  - `Discovery/`：非提权即可运行的 `VhdxDiscoveryService`（聚合 `AutoAttachVirtualDisks`、CIM `MSFT_Disk` 虚拟盘、`FindFirstVolumeW` 卷与 Dev Drive 探测）
  - `Ipc/`：无本地 TCP 端口的短生命周期 Named Pipe IPC（随机管道名 + 严格 `PipeSecurity` ACL + 一次性自毁令牌文件 + 常量时间鉴权 + NDJSON 帧上限与流式进度/取消）
  - `VirtualDisk/`：无 Hyper-V 依赖的 `VirtualDiskService`（Create / Open / Attach / Detach / GetInfo / Compact / Resize）
  - `Volume/`：GPT 分区/卷/ReFS/NTFS/Dev Drive 探测、信任与 `AutoAttachVirtualDisks` 过期项清理，支持安全强制卸载（`FlushFileBuffers` + `FSCTL_DISMOUNT_VOLUME` + `IOCTL_VOLUME_OFFLINE` + `DetachVirtualDisk`）的 `VolumeService`，关键进程保护白名单/黑名单 `ProcessSafetyGuard`，以及基于全系统 `NtQuerySystemInformation(SystemExtendedHandleInformation = 64)` + 动态 `File` `ObjectTypeIndex` + PEB CWD + Windows SCM 服务归属 + 安全护栏的内核级 `VolumeLockInspector`
  - `Migration/`：自研 Win32 高保真迁移引擎（`\\?\` 长路径、128-bit `FileId` 硬链接保真、Symlink/Junction 保真、命名 ADS、稀疏文件已分配区间复制、时间戳/属性/ACL、SHA-256 校验）、支持跨卷与回滚前自动 Detach 防锁死的 `TransactionalSwapManager`，以及崩溃恢复服务 `RecoveryService`
  - `Utilities/`：`ByteSizeParser`（严格区分二进制 `K/M/G/T`/`KiB/MiB/GiB/TiB` 与十进制 `KB/MB/GB/TB`）
  - `Workflows/`：`IShrinkOrchestrator` / `ShrinkOrchestrator` 及 `ShrinkPlan` / `CompactPlan` 预检规划模型
- `src/ShrinkDevDrive.App`：Windows 11 原生 WebView2 桌面轻壳（`ShrinkDevDrive.App.exe`，默认非提权 `asInvoker` 运行，支持 Win11 深浅色沉浸标题栏、窗口级 `.vhdx` 原生拖放、原生文件/目录选择器、离线虚拟主机 `https://app.shrinkdevdrive.local/` 零本地 TCP 端口，并复用同目录 `shrinkdevdrive.exe` 短生命周期削权 Worker）
- `src/ShrinkDevDrive.Web`：内嵌式现代 Web UI（React + TypeScript + Vite + Tailwind CSS + Lucide + Vitest，Fluent 2 视觉风格，支持工作台发现、空间刻度条与 Dry-Run 预检、实时流式进度与取消、前后体积对比、崩溃恢复与安全状态页）
- `src/ShrinkDevDrive.Cli`：正式命令行工具（输出程序集 `shrinkdevdrive`，基于 `System.CommandLine`，同时作为桌面端短生命周期提权 Named Pipe Worker）
- `tests/ShrinkDevDrive.Tests`：xUnit 自动化测试套件

## 正式 CLI (`shrinkdevdrive`) 用法

可通过 `dotnet run --project src\ShrinkDevDrive.Cli -- <command>` 或编译后的 `shrinkdevdrive.exe` 调用。

### 核心子命令

```powershell
# 1. 检查系统环境、管理员权限、令牌特权清单、Dev Drive 支持与 AutoAttachVirtualDisks 注册项
shrinkdevdrive env [--json]

# 1b. 非提权自动发现本机 VHDX 与已挂载 Dev Drive（供 GUI 启动与 CLI 列表使用）
shrinkdevdrive discover [--json]

# 2. 探测 VHDX 元数据、分区/卷布局、Dev Drive 信任态及估算最小安全收缩容量
shrinkdevdrive inspect <path.vhdx> [--attach-ro] [--json]

# 2b. 严格只读扫描卷占用句柄明细（精确列出进程 PID、CWD/打开文件/目录/模块/服务标签、具体路径、系统原因与受保护未扫描进程数）
shrinkdevdrive locks <path.vhdx-or-volume> [--json]

# 2c. 安全或强制卸载卷并分离 VHDX（--force 先刷盘再执行 FSCTL_DISMOUNT_VOLUME + IOCTL_VOLUME_OFFLINE 切断句柄且不杀宿主进程，卸载后可免 UAC 离线原地缩容）
shrinkdevdrive detach <path.vhdx> [--force|-f] [--kill-user-processes] [--yes|-y] [--json]

# 3. 原地回收动态 VHDX 宿主机空间（ReTrim + CompactVirtualDisk，无 Hyper-V 依赖）
shrinkdevdrive compact <path.vhdx> [--no-retrim] [--no-zero-scan] [--force-dismount] [--dry-run] [--yes|-y] [--json]

# 4. 收缩 VHDX（ReFS 3.14 自动优先走原地缩容 ReFsInPlace，未挂载时可免提权执行；支持 --force-dismount、--pause-on-cancel 与 --resume 断点续跑）
shrinkdevdrive shrink <path.vhdx> --size <target> \
  [--strategy auto|refs-inplace|ntfs-inplace|inplace|rebuild] \
  [--no-reclaim-metadata-pools] \
  [--no-reclaim-low-blocks] \
  [--force-dismount] \
  [--pause-on-cancel] \
  [--staging-dir <dir>] \
  [--downgrade-devdrive] \
  [--no-hash-verify] \
  [--delete-backup] \
  [--allow-online-source] \
  [--no-restore-mounts] \
  [--dry-run] [--yes|-y] [--json]

# 4b. 从 .shrink-resume.json 断点无缝续跑（未挂载且无需挂载恢复时免 UAC 直接离线续跑）
shrinkdevdrive shrink <path.vhdx> --resume [--staging-dir <dir>] [--no-restore-mounts] [--pause-on-cancel] [--yes|-y] [--json]

# 5. 扫描并恢复/续跑原地断点 (.shrink-resume.json)、原地撤销日志 (.shrink-undo)、重建事务日志 (.shrink-journal.json) 与孤儿暂存文件 (.shrink-staging-*.vhdx)
shrinkdevdrive recover <path-or-dir> [--recursive|-r] [--list] [--resume] [--no-restore-mounts] [--apply] [--rollback] [--cleanup-staging] [--delete-journal] [--dry-run] [--yes|-y] [--json]
```

### 容量单位语义

- **二进制（IEC，1024 进制）**：`K`/`KiB`、`M`/`MiB`、`G`/`GiB`、`T`/`TiB`（例如 `50G` = `50GiB` = `53,687,091,200` 字节）。
- **十进制（SI，1000 进制）**：`KB`、`MB`、`GB`、`TB`（例如 `50GB` = `50,000,000,000` 字节 ≈ `46.57 GiB`）。注意 Windows 对 Dev Drive 的最小容量限制为 **50 GiB**，传入 `50GB` 时预检会明确换算并提示。
- **纯字节整数**：如 `107374182400` 或 `4096B`。

### 退出码约定

| 退出码 | 含义 |
|---|---|
| `0` | 成功（或 `--dry-run` 预检全部通过） |
| `1` | 运行期执行失败（I/O / Win32 / 校验异常） |
| `2` | 参数错误或预检阻塞（如空间不足、容量不合法、Dev Drive 低于 50 GiB） |
| `3` | 需要管理员权限（Attach / 分区 / 格式化 / Resize / ReTrim / Dev Drive Trust） |
| `4` | 目标卷正被进程占用锁定（含占用进程名与 PID） |
| `5` | 用户取消（交互确认拒绝或 Ctrl+C） |
| `6` | 优雅暂停并已保存 `.shrink-resume.json` 断点（可通过 `shrink --resume` 无缝续跑） |

### 安全机制

- **默认保留原盘备份**：`shrink` 默认保留 `.shrink-backup-<timestamp>.vhdx`，仅在显式指定 `--delete-backup` 且切换后校验通过时才删除。
- **源卷只读静默保护**：对已挂载读写源卷执行重建迁移时，默认先检测卷占用进程，再卸载并以只读无盘符重挂源卷，避免后台写入造成校验不一致；仅显式 `--allow-online-source` 才允许在线迁移并给出警告。
- **回滚防锁死**：切换后若挂载/恢复盘符/恢复 Dev Drive Trust 失败，事务管理器会先自动 `Detach` 处于挂载状态的新盘，再原子恢复原盘备份并尝试重新挂载原盘。
- **跨卷暂存支持**：当原宿主机盘剩余空间不足时，可通过 `--staging-dir` 指定其他盘符构建新盘，并在空间受限时自动将备份安全放置到暂存盘。
- **交互确认与 `--dry-run`**：`compact`、`shrink`、`recover --apply/--rollback/--cleanup-staging` 默认展示完整执行计划并要求确认；脚本自动化可配合 `--dry-run --json` 预检与 `--yes --json` 执行。

## 构建与四层自动化测试金字塔

项目采用基于 xUnit `[Trait("Layer", "...")]` 的**四层自动化测试金字塔**，彻底消除非提权环境下静默 `return` 假绿灯：缺少管理员权限或 Dev Drive 支持时，高层测试通过 `[ElevatedFact]` / `[ElevatedDevDriveFact]` 明确报告为 **Skipped** 并注明原因。

| 层级 | Trait 过滤器 | 权限要求 | 覆盖范围 |
|---|---|---|---|
| **L0 `Unit`** | `Layer=Unit` | 非管理员 | 结构体 x64 ABI 布局、`ByteSizeParser`（IEC/SI）、`LongPathHelper`、预检规划（Dev Drive 50 GiB 规则/宿主机空间/占用策略）、事务状态机与回滚模拟、CLI 参数/退出码/JSON 契约 |
| **L1 `Integration`** | `Layer=Integration` | 非管理员 | 本机文件系统高保真迁移全特性（128-bit FileId 硬链接、稀疏文件、Symlink/Junction、ADS、长路径、属性/时间戳、SHA-256 校验与篡改检测）、真实裸 `.vhdx` 的 `virtdisk.dll` 原生操作、Restart Manager 真实文件锁探测、真实文件事务切换与 `RecoveryService`、`shrinkdevdrive` CLI 本地集成 |
| **L2 `ElevatedE2E`** | `Layer=ElevatedE2E` | 管理员 | 隔离 `%TEMP%` 沙箱中的真实带卷 VHDX 端到端测试：ReFS ReTrim + Compact 空间回收、ReFS 2 GiB→1 GiB 经真实 `shrinkdevdrive.exe` CLI 缩容与全保真+文件夹挂载点验证、NTFS 原地 Shrink + Rebuild 路径、真实挂载 VHDX 卷占用锁定与退出码 `4`、切换后故障注入防锁死回滚 + 真实 `recover --apply` 崩溃恢复 |
| **L3 `ElevatedDevDrive`** | `Layer=ElevatedDevDrive` | 管理员 + Win11 Dev Drive | 60 GiB 动态 Dev Drive VHDX 的 50 GiB 下限阻断、`--downgrade-devdrive` 降级放行、60 GiB→50 GiB 端到端缩容、Dev Drive 属性与 `fsutil devdrv trust` 信任态恢复，以及 `AutoAttachVirtualDisks` 旧 GUID 自动去重与测试项自动清理 |

> 所有自动化测试均只在 `%TEMP%` 独立沙箱目录中创建临时 `.vhdx`，并在 `finally` / `Dispose` 中彻底卸载、清理挂载点与测试注册表项，绝不触碰任何用户真实磁盘、分区或生产 VHDX。

### 桌面端构建与启动（Windows 11 WebView2 + Web UI）

```powershell
# 1. 安装并构建嵌入式 Web UI（输出至 src/ShrinkDevDrive.Web/dist）
Push-Location src\ShrinkDevDrive.Web
npm install
npm run build
npm test
Pop-Location

# 2. 构建完整解决方案（ShrinkDevDrive.App 自动内置 wwwroot 与同目录 shrinkdevdrive.exe Worker）
dotnet build ShrinkDevDrive.sln -c Debug
dotnet build ShrinkDevDrive.sln -c Release

# 3. 启动桌面应用（默认非提权，仅在执行写盘/深度探测时按需触发一次性 UAC）
.\src\ShrinkDevDrive.App\bin\Release\net10.0-windows\ShrinkDevDrive.App.exe
```

### 运行命令

```powershell
# 构建（Debug & Release）
dotnet build ShrinkDevDrive.sln
dotnet build ShrinkDevDrive.sln -c Release

# 使用统一分层测试脚本（推荐）
.\scripts\test.ps1 -Layer Web               # 仅运行前端 Vitest 测试
.\scripts\test.ps1 -Layer Unit
.\scripts\test.ps1 -Layer Integration
.\scripts\test.ps1 -Layer ElevatedE2E       # 需管理员权限；可加 -Elevate 自动提权启动
.\scripts\test.ps1 -Layer ElevatedDevDrive  # 需管理员权限且本机启用 Dev Drive
.\scripts\test.ps1 -Layer All -IncludeWeb   # 前端 Vitest + .NET 全量测试（非管理员下 L2/L3 明确显示为 Skipped）

# 或直接使用 dotnet test --filter
dotnet test ShrinkDevDrive.sln --filter "Layer=Unit"
dotnet test ShrinkDevDrive.sln --filter "Layer=Integration"
dotnet test ShrinkDevDrive.sln --filter "Layer=ElevatedE2E"
dotnet test ShrinkDevDrive.sln --filter "Layer=ElevatedDevDrive"
```

### CI 自动化门禁

`.github/workflows/ci.yml` 在具备管理员权限的 GitHub Actions `windows-latest` Runner 上自动执行：
1. `src/ShrinkDevDrive.Web` 嵌入式前端依赖安装（`npm ci`）、生产构建（`npm run build`，供 `ShrinkDevDrive.App` 打包完整 `wwwroot`）与 Vitest 测试（`npm test`）；
2. Debug 与 Release 零警告构建；
3. 依次运行 `Unit` → `Integration` → `ElevatedE2E`（真实带卷 ReFS / NTFS VHDX 与 CLI 端到端实测成为 CI 门禁）→ `ElevatedDevDrive`（按 Runner OS 能力自动执行或显式 Skipped）；
4. 归档所有层的 `.trx` 测试结果报告。
