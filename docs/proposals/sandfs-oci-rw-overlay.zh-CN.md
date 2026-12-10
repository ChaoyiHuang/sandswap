---
title: "RFC: SandFS 标准 OCI 镜像与全目录可写 CoW OverlayFS（overlay-rw）"
nav_exclude: true
search_exclude: true
---

# RFC: SandFS 标准 OCI 镜像与全目录可写 CoW OverlayFS（`overlay-rw`）设计方案

> **语言 / Language:** [English](sandfs-oci-rw-overlay.md) | **中文**

| 字段 | 内容 |
|---|---|
| **状态** | Proposed（已完成原型实现并在真实 KVM 测试环境完成功能、安全回归与性能验证） |
| **目标模式** | `mode = "overlay-rw"`（与现有只读 `overlay` 模式完全兼容共存） |
| **基准版本** | `main`（`v0.1.3-alpha`） |
| **涉及组件** | `vmm/virtiofsd`、`vmm/virtio-devices`、`vmm/vmm`、`warden`、`sandlot`、`gateway`、`sandctl`、`e2e` |

---

## 1. 问题背景与设计目标

### 1.1 现状与核心痛点

当前 SandFS 的 [overlay 模式](../how-it-works/sandfs.md) 基于**宿主机内核只读 OverlayFS** 配合可写 bind-mount 目录实现：

- 镜像层通过宿主机 `mount -t overlay -o ro,lowerdir=...` 合并后以只读方式暴露到 Guest 根文件系统；
- 仅 `/workspace`、`/home/agent` 和本地 tmpfs `/tmp` 允许写入，系统目录（`/etc`、`/usr`、`/var`、`/lib`、`/opt` 等）全部只读。

在通用 AI Agent 沙箱场景中，这种机制带来以下核心痛点：

1. **无法执行标准包管理与系统级安装**：Agent 经常需要执行 `apt-get install`、`yum`/`dnf`、`apk add`、`dpkg`、修改 `/etc` 配置、写入 `/var/lib` 或向 `/usr/local` 安装依赖，只读根文件系统直接返回 `EROFS`。
2. **0-cap `sandvmm` 下的 POSIX 权限与多用户语义缺失**：`sandvmm` 处于严格的 **0-capability 非特权身份**（`uid=987`，`CapEff=0`）。在透传路径下，`apt` 降权到 `_apt`、`dpkg`/`tar` 执行 `chown`/`chmod` 修改文件属主或特殊权限位都会触发 `EPERM`；同时，若 Guest 创建 `0400`/`0500` 只读文件并透传到宿主机，控制面清理卷时容易产生 `EACCES` 孤儿目录。
3. **宿主机 `mount(2)` 与分布式共享存储冲突**：宿主机内核可写 `overlayfs` 要求 `upperdir`/`workdir` 位于支持 `d_type`、xattr 与特定锁语义的本地文件系统，在 NFSv3、JuiceFS 等云原生共享存储上难以直接挂载，且宿主机挂载状态会破坏 Sandswap“计算节点无状态、跨节点自由迁移”的架构优势。
4. **多实例镜像零拷贝共享与增量保存诉求**：多个基于同一标准 OCI 镜像（如 `ubuntu:24.04`、`python:3.12-slim`）创建的沙箱，必须零拷贝共享只读 Base 层，各自仅落盘写入增量，并支持将沙箱改动以增量 Layer 形式保存为新模板（`SaveAsTemplate`），而非全量复制整个 rootfs。

### 1.2 设计目标（Goals）与非目标（Non-Goals）

**设计目标：**
1. **标准 OCI 全目录可写**：支持直接导入/拉取标准多 Layer OCI 镜像（`linux/amd64`），Guest 内 `/` 下全目录可读可写，完整支持 `apt` / `dpkg` / `yum` / `apk` / `tar --same-owner` 等真实包管理与 POSIX 文件系统操作。
2. **零拷贝多实例共享与增量快照**：同模板衍生实例共享同一份只读 Base Layers，单实例初始磁盘增量仅为 KB 级；`SaveAsTemplate` 仅导出实例 `upper/` 增量层并叠加在父模板层栈之上。
3. **零宿主机 `mount(2)`，兼容共享存储**：不调用宿主机内核 `mount -t overlay`，不依赖宿主机文件系统 xattr，天然兼容 ext4/XFS/NFSv3/JuiceFS 等本地与分布式存储。
4. **守住既有安全与延迟生命线**：不引入 Guest 内核改动、不放宽 `sandvmm` 权限、不退化热执行延迟与跨租户 VM 复用安全隔离。

**非目标（Non-Goals）：**
- 不在固定版本 Guest 内核（`ch-release-v7.2.8`）中开启 `CONFIG_OVERLAY_FS`；
- 不支持在 Guest 中通过 `mknod(2)` 创建新的字符/块设备节点（保持 `CAP_MKNOD` 裁剪与 0-cap `sandvmm` 安全模型）；
- 不在首期提供持久化自定义用户 xattr 或完整 POSIX ACL（详见第 7.2 节取舍说明）。

### 1.3 架构红线与硬约束

| 约束维度 | 硬性要求 |
|---|---|
| **延迟生命线** | 热执行延迟与只读 `overlay` 持平；冷切换控制在个位数毫秒级，不引入设备热插拔或 VM 重启 |
| **跨租户 VM 复用安全** | 同一常驻 tinyVM 必须在只读 `overlay` 与 `overlay-rw` 实例之间安全复用；切租户时彻底撤销前租户所有 FUSE inode/handle 并保留引用计数 tripwire |
| **最小权限边界** | `sandvmm` 保持 `uid=987`、`CapEff=0000000000000000`，所有 `vfs-rootfs*` 线程保持 `Seccomp=2` 过滤模式；禁止放宽 seccomp 白名单（不得调用 `pread64`/`pwrite64`/`readlink`/`canonicalize`/`seteffuid`） |
| **Guest 内核冻结** | 复用现有固定版本 Guest 内核（`CONFIG_OVERLAY_FS=n`、`CONFIG_USER_NS=n`） |
| **协议向后兼容** | 保持 `sandlot ↔ sandvmm` 原始控制帧协议 v1 与 `sandlot ↔ warden` vsock 协议 v1 兼容，支持灰度与混跑 |

---

## 2. 整体技术方案

### 2.1 核心架构思想

本方案采用 **“用户态原生 CoW OverlayFS 下沉至 `virtiofsd` + 纯文件虚拟 POSIX 元数据存储（`VStatStore`）”** 的一体化架构：

1. **在 `vmm/virtiofsd` 内原生实现 `OverlayFsBackend`**：直接在 Rust FUSE 后端合并 `upper/` 与只读 `lower_dirs[0..N]`，原生处理多层查找、OCI whiteout（`.wh.<name>`）与 opaque 目录（`.wh..wh..opq`）、基于 `work/` + `SYS_copy_file_range` + `renameat` 的原子 CoW copy-up、跨层硬链接、O(1) 目录重命名（Origin Redirect）及字节级写入配额（`ENOSPC`）。
2. **引入 `SandswapFs` 动态路由器**：单张常驻 virtio-fs 设备（tag `sandswap`）同时持有 `PassthroughFs`（服务存量只读 `overlay` 模式，零额外开销）与可热替换的 `Option<Arc<OverlayFsBackend>>`。每次切租户通过新增的控制帧 `OP_SET_FS_OVERLAY` 原子切换，无需热插拔设备、无需重启 VM。
3. **引入纯文件虚拟元数据层 `VStatStore`**：彻底解耦“Guest 可见 POSIX 元数据（任意 `uid`/`gid`/`mode`/SUID/SGID/sticky）”与“宿主机落盘权限（统一 `sandvmm:sandswap`、`0660`/`2770`）”。以只读 `.layer.vstat` + 压缩快照 `meta/vstat.snap` + CRC32 校验 WAL `meta/vstat.wal` 持久化，不依赖宿主机 xattr 与 `CAP_CHOWN`。
4. **零宿主机 `mount(2)`**：宿主机无需为 `overlay-rw` 卷执行任何 `mount(2)`/`umount(2)`，`sandlot` 只需解析模板层路径列表，通过 `OP_SET_FS_OVERLAY` 下发给 `sandvmm`，`warden` 在 Guest 内将 `/mnt/volumes/<alias>` 单次 bind-mount（`MS_NOSUID|MS_NODEV`）为根文件系统即可。

### 2.2 整体架构图

```mermaid
flowchart TD
    subgraph ControlPlane["控制面 (Go)"]
        GW["Gateway (HTTP / gRPC)"]
        SL_PROV["Sandlot Prov (Template / Volume 管理)"]
        SL_EXEC["Sandlot Exec (VM 池与挂载调度)"]
        GW --> SL_PROV
        GW --> SL_EXEC
    end

    subgraph Storage["共享 / 本地存储 (零宿主机 mount(2))"]
        TPL["TemplatesDir/layers/\n• sha256-xxx/ (+ .layer.vstat)\n• local-rw-xxx/ (+ .layer.vstat)"]
        REFS["TemplatesDir/refs/\n• ubuntu_24.04.overlay-rw.json"]
        VOL["VolRoot/sandfs-xxx/\n• upper/ (实例独占可写层)\n• work/  (原子 copy-up 暂存)\n• meta/  (vstat.snap + vstat.wal)\n• .template"]
    end

    subgraph VMM["sandvmm (Rust, uid=987, CapEff=0, Seccomp=2)"]
        RAW["Raw UDS Server\nOP_SET_FS_OVERLAY (op=2)\n路径围栏: --sandswap-allowed-root"]
        ROUTER["SandswapFs 动态路由器\n(Bit 62 分离 Inode / Handle 命名空间)"]
        PT["PassthroughFs\n(存量只读 overlay 模式)"]
        OVL["OverlayFsBackend\n(CoW / Whiteout / Redirect / Quota)"]
        VSTAT["VStatStore\n(.layer.vstat + snap + CRC32 WAL)"]
        RAW -->|"prepare_overlay / install_overlay"| ROUTER
        ROUTER -->|"ino < 2^62"| PT
        ROUTER -->|"ino >= 2^62"| OVL
        OVL <--> VSTAT
    end

    subgraph Guest["KVM tinyVM (Guest Kernel 冻结, CONFIG_OVERLAY_FS=n)"]
        WARDEN["Warden PID 1\n单根 bind-mount (MS_NOSUID|MS_NODEV)\n/dev/{null,zero,...} 0666"]
        AGENT["Agent 进程 (apt / dpkg / tar / shell)\n全目录可读写根文件系统"]
        WARDEN --> AGENT
    end

    SL_PROV --> TPL
    SL_PROV --> REFS
    SL_PROV --> VOL
    SL_EXEC -->|"OP_SET_FS_OVERLAY (UDS)"| RAW
    SL_EXEC -->|"Mount(mode=overlay-rw, alias) (vsock)"| WARDEN
    OVL -->|"O_RDONLY | O_NOFOLLOW"| TPL
    OVL -->|"O_RDWR | O_NOFOLLOW"| VOL
    AGENT <-->|"virtio-fs (FUSE)"| ROUTER
```

### 2.3 存储布局设计

#### 模板存储（`<TemplatesDir>`）
```text
<TemplatesDir>/
├── layers/
│   ├── sha256-<digest16>/          # 只读内容寻址 OCI 层（多实例零拷贝共享）
│   │   ├── .layer.vstat            # VSTL\x01 二进制元数据（保留原始 tar uid/gid/mode/rdev）
│   │   ├── etc/ ...
│   │   └── usr/ ...
│   └── local-rw-<name>-<ver>/      # SaveAsTemplate 导出的增量 Delta 层
│       ├── .layer.vstat
│       └── ...                     # 包含标准 OCI .wh.<name> / .wh..wh..opq
└── refs/
    └── <name>_<ver>.overlay-rw.json
```

Ref 文件示例（`layers` 按 OCI 标准**自底向上**排列，挂载时 `sandlot` 翻转为自顶向下传入 `sandvmm`）：
```json
{
  "name": "ubuntu-jq",
  "version": "v1",
  "mode": "overlay-rw",
  "layers": [
    "sha256-245c91b0e5fdf53496508e0512203aedfb2d8e88a84e17c78745832cfec9fa71",
    "local-rw-ubuntu-jq-v1"
  ]
}
```

#### 单实例卷目录（`<VolRoot>/<vol>/`）
```text
<VolRoot>/<derived-vol-name>/
├── upper/          # 实例独占可写目录树（初始空，~4KB；落盘统一 0660 / 2770）
├── work/           # 原子 copy-up 暂存目录（每次激活自动清理残留临时文件）
├── meta/
│   ├── vstat.snap  # VSTS\x01 压缩元数据快照（卸载/达阈值时原子替换）
│   └── vstat.wal   # CRC32 校验追加日志（记录运行期 set/delete/rename/clear）
├── .template       # 绑定模板引用（例如 ubuntu:24.04）
└── .sandfs-id      # 卷身份校验戳（宿主机控制面使用，对 Guest 隐藏）
```

### 2.4 全生命周期交互时序

```mermaid
sequenceDiagram
    autonumber
    participant User as 调用方 / CLI
    participant GW as Gateway
    participant SL as Sandlot (Prov / Exec)
    participant VMM as sandvmm (SandswapFs)
    participant W as Warden (Guest PID 1)

    Note over User,SL: 阶段 1：导入标准 OCI 镜像与创建实例（毫秒级、零拷贝）
    User->>SL: template-tool import --multilayer / PullTemplate
    SL->>SL: 逐层解压至 layers/sha256-* 并生成 .layer.vstat，写入 refs/*.overlay-rw.json
    User->>GW: POST /human/sandfs (template=ubuntu:24.04, mode=overlay-rw)
    GW->>SL: CreateVolume(overlay-rw)
    SL->>SL: 仅创建 upper/ work/ meta/ + .template (~2.4ms, 24KB)

    Note over User,W: 阶段 2：冷挂载与执行（单 VM 池零热插拔）
    User->>GW: POST /agent/execute (apt-get install jq)
    GW->>SL: Assign & Execute
    SL->>SL: ResolveOverlayRwLayers（反转为 top→bottom，零宿主机 mount）
    SL->>VMM: OP_SET_FS_OVERLAY(vol_dir, alias, quota, lower_dirs[])
    VMM->>VMM: 校验 --sandswap-allowed-root & tripwire，加载 .layer.vstat + snap/wal
    VMM-->>SL: OK (status=0)
    SL->>W: Mount(mode=overlay-rw, alias)
    W->>W: 单根 bind-mount /mnt/volumes/<alias> → /mnt/rootfs (MS_NOSUID|MS_NODEV)
    W->>W: ensure_skeleton_dir + /dev/* fchmodat(0666)，执行命令
    W-->>GW: stdout / exit_code

    Note over User,W: 阶段 3：跨租户切换与状态持久化
    SL->>W: Unmount（卸载 /mnt/rootfs + 清理缓存）
    SL->>VMM: OP_SET_FS(empty) 或下一个租户 OP_SET_FS_OVERLAY
    VMM->>VMM: revoke_agent_state()：压缩 vstat.snap、清空 WAL、撤销全部 inode/handle

    Note over User,SL: 阶段 4：增量 Delta SaveAsTemplate
    User->>GW: POST /human/sandfs/{id}/save-template (ubuntu-jq:v1)
    GW->>SL: SaveAsTemplate（冻结挂载后）
    SL->>SL: 复制 upper/、物化 Origin Redirect 为纯 OCI whiteout、生成 .layer.vstat
    SL->>SL: 写入 refs/ubuntu-jq_v1.overlay-rw.json (layers=[base..., delta])
```

---

## 3. 关键技术点实现说明

### 3.1 `SandswapFs` 动态路由与 `OP_SET_FS_OVERLAY` 控制协议

1. **命名空间无碰撞分离**：`SandswapFs`（`vmm/virtiofsd/src/overlay/router.rs`）将 `PassthroughFs` 与 `OverlayFsBackend` 的 FUSE `nodeid` 和 `handle` 通过 Bit 62 严格隔离：
   - `OVL_INODE_BASE = 1u64 << 62`，`OVL_ROOT_INODE = OVL_INODE_BASE | 2`；
   - `OVL_HANDLE_BASE = 1u64 << 62`；
   - 所有来自 Guest 的 FUSE 请求通过单条位比较 `ino >= OVL_INODE_BASE` / `fh >= OVL_HANDLE_BASE` 实现 O(1) 分发；根目录 `ROOT_ID` 下的 `lookup("<alias>")` 若当前激活了 `OverlayFsBackend` 则直接返回 `OVL_ROOT_INODE`。
2. **`OP_SET_FS_OVERLAY` 二进制控制帧（`op = 2`，协议版本保持 `v1`）**：
   沿用 `sandlot ↔ sandvmm` 持久化 Unix Socket 原始二进制帧通道（`vmm/vmm/src/raw_parse.rs`、`sandlot/vmm/raw_client.go`），避免 JSON 编解码与重新建连开销：
   ```text
   Frame Header (8B): [u8 version=1][u8 op=2][u16 flags=0][u32 body_len (BE)]
   Frame Body:
     [u8  tag_len][tag]
     [u8  id_len][id]
     [u16 volume_dir_len][volume_dir]
     [u8  alias_len][alias]
     [u64 quota_bytes (BE)]
     [u16 n_lowers (1..=64)]
     repeated n_lowers: [u16 lower_path_len][lower_path]
   ```
3. **两阶段原子激活**：`Server::update_filter_with_overlay_cancellable()` 先在锁外调用 `prepare_overlay()` 完成目录打开与 `VStatStore` 加载，再在持有 `root_lookup_lock` 时原子校验引用计数 tripwire 并 `install_overlay()`；任何失败都不破坏前一代状态，同时保持 `SerializableFileSystem` 委托兼容。

### 3.2 多层合并查找、OCI Whiteout/Opaque 语义与确定性 Inode

- **三态 `InodeOrigin` 模型**（`vmm/virtiofsd/src/overlay/mod.rs`）：
  - `UpperFile { rel_path }`：位于 `upper/` 的普通文件、符号链接、FIFO 或 Socket；
  - `LowerFile { layer_idx, rel_path }`：位于 `lower_dirs[layer_idx]` 的只读非目录对象；
  - `MergedDir { rel_path, in_upper, opaque, lower_path, lower_start, lower_end }`：跨 `upper/` 与 `lower_dirs[lower_start..lower_end)` 的合并目录视图。
- **Whiteout 与 Opaque 语义**：
  - 删除只读层文件/目录时，在 `upper/` 对应父目录创建零字节 `.wh.<name>` 标记；
  - 删除只读层目录后在原路径 `mkdir` 时，移除 `.wh.<name>` 并在新目录内写入 `.wh..wh..opq`，截断全部更底层目录项；
  - 所有 `.wh.*`、`.sandswap.*` 与 `.layer.vstat` 名称在 `lookup`/`readdir`/`create`/`unlink`/`rename` 中对 Guest 完全隐藏或拒绝写入。
- **确定性 `st_ino` 与 `st_dev`**：
  - 统一返回虚拟 `st_dev = 0x5353_0001`，避免跨层 `rename`/`link` 被 Guest 内核误判跨设备；
  - `compute_st_ino(layer_tag, host_ino)` 采用 SplitMix64 混淆并掩码至 `[1024, 2^61 - 1]`，保证 `readdir` 的 `d_ino` 与 `lookup`/`getattr` 的 `st_ino` 完全一致，且在 copy-up 之后保持 Guest 可见 `st_ino` 与 FUSE `nodeid` 恒定不变。

### 3.3 原子 CoW Copy-Up 与跨层硬链接

当对 `LowerFile` 发起写打开（`O_WRONLY`/`O_RDWR`/`O_TRUNC`）、`setattr`（截断/改属主/改权限/改时间）、`link` 或非目录 `rename` 时，触发 `ensure_upper()`：

1. **按 Inode 串行化**：获取节点级 `copy_up_mu` 锁，防止并发写同一只读层文件产生竞态；
2. **`work/` 原子暂存与 `O_TRUNC` 零拷贝快路径**：
   - 在 `work/cu_<ino>_<seq>` 创建临时文件（宿主权限 `0660`）；
   - 若调用带 `O_TRUNC`（`truncate_zero=true`），**直接跳过数据拷贝**（O(1) 完成）；
   - 否则先按文件大小预扣配额，再通过 **`libc::syscall(libc::SYS_copy_file_range, ...)`** 执行内核态零用户拷贝（跨文件系统不支持 `EXDEV`/`ENOSYS` 时自动回退到 64KB `read`/`write` 循环），并保留原 `atime`/`mtime`；
   - **静态编译工程陷阱修复**：`sandvmm` 使用 `+crt-static` 静态链接 glibc 时，`libc::copy_file_range` 包装符号存在未解析弱 GOT 表项（运行时跳 `0x0` 引发 `SIGSEGV`）。直接走原始 `libc::syscall(libc::SYS_copy_file_range, ...)` 彻底规避静态链接陷阱，且落入既有 seccomp 白名单；
3. **原子切换**：移除目标目录可能存在的 `.wh.<name>`，通过 `renameat(work/, upper/)` 原子落位，持久化原文件的虚拟 `VStat` 到 `upper_meta`，原地更新 `InodeState` 的 `origin`/`path_fd`/`host_key`，保持 `nodeid` 和 `st_ino` 不变；
4. **跨层硬链接（`link`）**：对源 `LowerFile` 先执行 `ensure_upper()` 提升至 `upper/`，再在同一 `upper/` 文件系统内执行 `linkat`，并对已有 `OverlayInode` 递增 `refcount`、绑定新路径到同一 FUSE `nodeid`，使两个路径共享完全一致的 `st_ino` 与内容。

### 3.4 虚拟 POSIX 元数据存储（`VStatStore`）

为解决 0-cap `sandvmm` 无法执行宿主 `chown`/保留特殊权限、以及 NFSv3/JuiceFS 不支持任意 xattr 的问题，`VStatStore`（`vmm/virtiofsd/src/overlay/vstat.rs`）实现了全纯文件结构的虚拟元数据存储：

- **三级解析优先级**：`upper_meta`（实例运行期变更，最高） → `lower_meta[layer_idx]`（只读 `.layer.vstat`） → 兜底默认（`uid=0, gid=0`，权限归一）。
- **宿主机统一权限**：`upper/` 内新创建或 copy-up 的常规文件一律 `0660`、目录一律 `2770`，属主恒为 `sandvmm:sandswap`；Guest 内执行的 `chmod 0400`、`chown 1000:1000`、`chmod 4755` 仅写入 `VStatStore` 内存表并追加 WAL，不触发宿主机权限收紧或 SUID 落盘，彻底根治卷删除时的 `EACCES` 孤儿。
- **二进制持久化格式**（无外部序列化库依赖，全部小端编码）：

| 文件 | 用途 | 编码格式 |
|---|---|---|
| `<layer>/.layer.vstat` | OCI 只读层原始元数据（`template-tool`/`PullTemplate`/`SaveAsTemplate` 生成） | `Magic "VSTL\x01"` + 重复记录 `[u32 path_len][path][u32 uid][u32 gid][u32 mode][u32 rdev]`（`0xFFFFFFFF` 表示未设置） |
| `<vol>/meta/vstat.snap` | 实例压缩快照（WAL 达 `4 MiB` 或 `revoke_agent_state()` 时写 `.tmp` 后 `renameat` 原子替换） | `Magic "VSTS\x01"` + `[u32 count]` + 重复 `VStatEntry`（含 `flags` 位图支持 `uid/gid/mode/rdev/redirect/opaque`） |
| `<vol>/meta/vstat.wal` | 运行期追加日志（无逐条 `fsync`，崩溃重启自动忽略截断/损坏尾帧） | 重复帧 `[u32 payload_len][u32 crc32_ieee][u8 op(SET/DELETE/RENAME/CLEAR_PREFIX)][payload]` |

### 3.5 O(1) 跨层目录重命名（Origin Redirect）

标准 `dpkg` / `apt` / 构建工具频繁对包含数百个文件的只读层目录执行 `rename(old_dir, new_dir)`。为避免 $O(\text{subtree})$ 递归 copy-up 写放大，本方案实现 **O(1) Origin Redirect**：

1. 移动包含下层可见内容的目录 `old_logical → new_logical` 时，不在 `upper/` 递归拷贝其下层子文件；
2. 仅在 `upper/` 创建（或移动）`new_logical` 目录，在 `old_logical` 父目录写入 `.wh.<old_name>`，并在 `new_logical` 目录写入 `.wh..wh..opq` 屏蔽原路径下层；
3. 在 `VStatStore` 中为 `new_logical` 持久化 `opaque = true, redirect = Some(src_lower_path)`，同时更新内存 `MergedDir.lower_path = src_lower_path`；后续对 `new_logical/<child>` 的查找自动合并 `upper/<new_logical>` 与 `lower/<src_lower_path>`；
4. **导出兼容性**：在 `SaveAsTemplate` 导出增量层时，`LoadVolumeVStatWithRedirects()`（`sandlot/provision/template/vstat.go`、`manager.go`）自动读取重定向记录，将重定向目录物化为标准 OCI 目录与 whiteout，保证导出的增量模板层符合标准 OCI 语义、无需跨层解析重定向链。

### 3.6 写配额隔离与合成 `statfs`

- 支持通过环境变量 `SANDSWAP_OVERLAY_QUOTA_BYTES`（经 `OP_SET_FS_OVERLAY` 的 `quota_bytes` 字段下发）为每个 `overlay-rw` 实例限制 `upper/` 写入配额；
- `OverlayFsBackend::new()` 初始化时统计 `upper/` 已有去重字节数，后续 `write`、`fallocate`、`copyfilerange`、`ftruncate` 与 copy-up 均通过原子 `reserve_quota` / `release_quota` 实时记账，超限时精确返回 `ENOSPC`；
- `statfs()` 在配置配额时返回配额总块数与剩余块数，未配置时返回固定合成的 1 TiB 容量，防止向 Guest 暴露宿主机真实磁盘使用率侧信道。

### 3.7 多层 OCI 导入、增量 `SaveAsTemplate` 与在用删除保护

- **多层导入**：新增 `template-tool import --multilayer`（`sandlot/cmd/template-tool/importcmd.go`、`sandlot/provision/template/imageimport/import.go`）与 `PullTemplate` 多层 `overlay-rw` 支持，逐层保留 OCI whiteout/opaque，解析 tar header 生成 `.layer.vstat` 并保持宿主机安全权限；
- **增量 `SaveAsTemplate`**：针对 `overlay-rw` 卷仅导出 `upper/` 增量（跳过全量底座拷贝与冗余骨架注入），还原并写入新 delta 层的 `.layer.vstat`，将新层追加在父模板 `Layers` 栈顶并生成 `refs/<name>_<ver>.overlay-rw.json`；
- **生命周期安全门禁**：`DeleteTemplate` 扫描所有活跃 `overlay-rw` 卷（`sandlot/provision/volume/volume.go`），若存在实例引用目标模板则拒绝删除并返回 HTTP `409 TEMPLATE_IN_USE`。

### 3.8 `warden` 挂载适配与设备节点权限修复

- **单根绑定挂载**（`warden/src/mount/workspace.rs`）：`mode == "overlay-rw"` 时将 `/mnt/volumes/<alias>` 以 `MS_BIND | MS_NOSUID | MS_NODEV` 挂载至 `/mnt/rootfs`，无需再拆分子目录 bind-mount，并通过 `ensure_skeleton_dir`（显式 `fchmodat` 保持 `/tmp` 为 `01777`）补齐缺失的 `/dev`、`/proc`、`/sys`、`/tmp`、`/run`、`/workspace`、`/home/agent`；
- **`/dev/*` umask 缺陷修复**（`warden/src/mount/hardening.rs`）：此前 `setup_minimal_dev` 调用 `mknod` 受进程 `umask 022` 影响导致 `/dev/null` 权限为 `0644`，非 root 用户（如 `apt` 降权后的 `_apt` 执行 `gpgv >/dev/null`）报 `Permission denied`。现已在创建 `/dev/{null,zero,full,urandom,random,tty}` 后显式 `fchmodat(0666)` 修复。

### 3.9 元数据热路径性能优化

在首轮 KVM 性能压测中，我们通过宿主机 `strace -c` 剖析 `vfs-rootfs` 线程发现热 `ls -lR` 触发了 `14,834` 次 FUSE 请求（主要来自 ~7,400 次多余的 `statx("/")` 与 1,090 次 `getdents64`）。据此完成 4 项精准优化：

1. **修复 `getattr(OVL_ROOT_INODE)` 零超时**：`lookup_root()` 保持 `entry_timeout = attr_timeout = 0`（防止跨租户缓存 alias dentry），但 `getattr()` 对 `OVL_ROOT_INODE` 对齐 `PassthroughFs::getattr` 返回 `self.attr_timeout`，彻底消除每次绝对路径遍历额外发送的 `FUSE_GETATTR("/")`；
2. **对齐 `CachePolicy` 超时派生**：`SandswapFs::new()` 按 `PassthroughFs::new()` 规则映射超时（`Never`/`Always`/`Metadata` → `86400s`，`Auto` → `1s`，`None` → `0s`），替代原本的 5s 默认值；
3. **开启目录缓存 + 零拷贝 `OverlayDirIter`**：`opendir()` 在缓存策略下返回 `KEEP_CACHE | CACHE_DIR`（Guest 为挂载卷唯一写者，Linux FUSE 本地变更自动失效目录页缓存）；目录快照以 `Arc<Vec<DirSnapshotEntry>>` 共享，使多批 `FUSE_READDIR` 从 $O(N^2)$ `CString` 克隆降为 $O(1)$ 零分配；
4. **复用 `parent_node.path_fd` 与懒查 whiteout**：`resolve_child_with_fd()` 与 `build_merged_dirents()` 直接复用父目录已打开的 `path_fd`（消除每次 `lookup` 从层根开始的逐级 `open_rel_at` 路径遍历）；优先执行 `openat(name)`，仅在 `ENOENT` 且存在更深层时才探测 `.wh.<name>` / `.wh..wh..opq`，单层场景下完全跳过 whiteout `statx`。

---

## 4. 安全模型与隔离边界分析

| 安全维度 | 实现机制与已验证不变量 |
|---|---|
| **零能力进程与严格 Seccomp** | `sandvmm` 全程运行于 `uid=987`、`CapEff=0000000000000000`；所有 `vfs-rootfs*` 工作线程处于 `Seccomp=2`（BPF 过滤）。`OverlayFsBackend` 与 `VStatStore` 全部 I/O 避免 `pread64`/`pwrite64`/`readlink`/`canonicalize`/`seteffuid`，未新增任何 seccomp 允许项；`security/seccomp-syscall-census.sh` 全量通过（`universe=385, denied=82, allow-decided=303`）。 |
| **VMM 路径围栏（防控制面越权）** | `sandlot` 启动 `sandvmm` 时通过 `--sandswap-allowed-root` 严格限定只读层根为 `<TemplatesDir>/layers`（**明确排除 `refs/` 与宿主机任意目录**）。`OP_SET_FS_OVERLAY` 在解析时强制校验所有 `lower_dirs` 落在允许根内、拒绝 `.` / `..` 路径组件，并以 `O_NOFOLLOW` 逐级打开，防止符号链接穿越。 |
| **跨租户 VM 复用隔离** | 继承并扩展 `Server` 的引用计数 tripwire：`agent_reference_count()` 聚合统计 `PassthroughFs` 与 `OverlayFsBackend` 的活跃句柄与未遗忘 inode；切租户时 `revoke_agent_state()` 设置 `revoked=true`（任何滞留请求立即返回 `ESTALE`）、压缩并关闭 `VStatStore`、清空 inode/handle 表；`lookup_root()` 恒定返回 0 缓存超时。 |
| **双层 SUID 中和与设备禁令** | 即使 Guest 内执行 `chmod 4755`，宿主机 `upper/` 落盘权限恒为 `0660`（零 SUID 位）；Guest 侧叠加 `PR_SET_NO_NEW_PRIVS` + 挂载标志 `MS_NOSUID \| MS_NODEV` 纵深防御。`mknod()` 拒绝 `S_IFCHR`/`S_IFBLK`（返回 `EPERM`）。 |
| **共享根目录防逃逸** | `e2e/share-root-gate.sh` 全部 24 项验证通过：Guest 无法枚举或触达兄弟租户卷，`vm.add-fs`/`vm.add-net` 保持 404 关闭。 |

---

## 5. 功能测试与回归验证结果

测试环境：真实 KVM 宿主机（`x86_64`，Linux `6.8.0`，`kvm_intel`，非特权服务身份 `sandprov=983 / sandlot=985 / sandserv=986 / sandvmm=987`，Seccomp ON）。

### 5.1 单元测试与静态审查

| 测试套件 | 结果 | 覆盖重点 |
|---|---|---|
| Rust `virtiofsd` | **106 / 106 通过** | 多层查找、whiteout/opaque、CoW copy-up、Origin Redirect 持久化、VStat 虚拟 `chown`/`chmod`、配额 `ENOSPC`、share-root 门禁 |
| Rust `virtio-devices` | **22 / 22 通过** | `SandswapFs` 设备激活、取消更新原子性、快照序列化/反序列化 |
| Rust `vmm` | **88 / 88 通过** | `OP_SET_FS_OVERLAY` 帧解析、边界检查、`--sandswap-allowed-root` 路径围栏 |
| Rust `warden` | **343 / 343 通过** | 挂载模式（含 24 项 root-gated 挂载验证）、`/dev/*` 权限、seccomp 规则 |
| Go (`common` / `sandlot` / `gateway` / `sandctl`) | **100% 通过** | `.layer.vstat` 编解码、多层导入、增量 `SaveAsTemplate`、控制面 `overlay-rw` 路由与模板保护 |
| `security/seccomp-syscall-census.sh` | **通过** | 系统调用清单零漂移（`universe=385, denied=82, allow-decided=303`） |

### 5.2 新增端到端测试（`e2e/oci-rw-overlay.sh`）：**42 / 42 通过**

| 阶段 | 验证内容 | 实测结果 |
|---|---|---|
| **1. 标准 OCI 多层导入** | `template-tool import --multilayer` 导入标准 `ubuntu:24.04` OCI 归档 | 生成 `ubuntu_24.04.overlay-rw.json` 与 `.layer.vstat` |
| **2. 零拷贝共享 & 零宿主挂载** | 基于同一 `ubuntu:24.04` 创建实例 A、B 并检查 `/proc/mounts` | `base=85,796KB`，`upperA=4KB`，`upperB=4KB`；宿主机 `overlay` 挂载数 = **0** |
| **3. 真实包管理** | 实例 A 内执行 `apt-get update && apt-get install -y jq` 并运行 `jq` | 完整通过，`dpkg` + `_apt` + `ldconfig` 正常运行 |
| **4. POSIX Overlay 压力测试（6 项）** | ① 非空 base 文件 CoW 追加（`/etc/profile`、`/etc/hosts`）；② 删除 base 文件生成 `.wh.issue`；③ 删建目录生成 `.wh..wh..opq`；④ 跨层目录重命名 `mv /usr/share/tabset /usr/share/tabset_moved`；⑤ 跨层硬链接 `ln /etc/passwd /var/tmp/passwd_hl`（`st_ino` 一致）；⑥ 虚拟 `chown 1000:1000` + `chmod 0400` | **6 / 6 全部通过** |
| **5. 严格跨实例隔离** | 单 VM 池（`small:1`）切换至实例 B 验证 | B 中无 `jq`、无改写、`/etc/issue` 与 `/usr/share/tabset` 完好；宿主机 base 层无任何 `jq` 污染 |
| **6. 换出冷重挂持久化** | 从 B 切回 A 触发完整卸载与冷重挂 | `jq`、改写、whiteout、opaque 目录、重定向目录及 `VStat (1000:1000 0400)` 100% 保留 |
| **7. 增量 Delta `SaveAsTemplate`** | 将 A 保存为 2 层模板 `ubuntu-jq:v1` 并派生实例 C | C 完整继承 `jq`、全部删除/重命名/VStat 状态，并成功在 2 层模板上继续执行多层 CoW 修改与删除 |
| **8. 宿主机安全与清理审计** | 检查 `sandvmm` 能力/seccomp、宿主机权限/SUID、在用删除门禁与卷清理 | `CapEff=0`，`vfs-rootfs*` `Seccomp=2 (2/2)`，宿主机零 SUID，Guest `0400` 落盘为 `0660 (uid=987)`，`DeleteTemplate` 返回 `409 TEMPLATE_IN_USE`，删除含 `0400` 文件的卷产生 **0 个 `EACCES` 孤儿** |

### 5.3 存量回归测试套件（零回归）

| 回归套件 | 结果 | 说明 |
|---|---|---|
| `e2e/share-root-gate.sh` | **24 / 24 通过** | 共享根隔离、逃逸矩阵、VMM API 收缩与宿主机权限零回归 |
| `e2e/overlayfs-isolation.sh` | **53 / 53 通过** | 既有只读 `overlay` 隔离、恶意 `refs` 拦截、伪造 `.template` 全部正常 |
| `e2e/protocol-version-e2e.sh` | **28 / 28 通过** | 跨版本协议握手拒绝、窗口协商、防循环抖动与存量 VM 重接管零回归 |
| `e2e/seccomp.sh` | **34 / 34 有效项通过** | 全部运行时 seccomp 拦截、能力集、SUID 中和、身份隔离均通过（注：测试宿主机 Ubuntu 22.04 旧头文件触发上游未改文件 `e2e/hardening-seccomp-probe.c` 的旧兜底号 `454`/`455`，该问题已在 `main` 提交 `6126eb8` 中修复；`warden/src/seccomp.rs` 实际正确拦截 `457`/`458`） |

---

## 6. 性能测试结果（`overlay-rw` vs 只读 `overlay`）

### 6.1 测试环境与方法学

- **硬件与软件**：真实 KVM 宿主机（`x86_64`、`kvm_intel`），`small:1` 单 VM 池（2 vCPU / 512 MB RAM），开启 Seccomp 与 `CapEff=0`，`LimitNOFILE=65536`（与生产 systemd 配置一致）。
- **公平基线**：所有模式均基于**完全相同的 `ubuntu:24.04` 镜像（~86 MB）**；`overlay-rw` 同时测试 **1 层、5 层、10 层**（后两者在 Base 之上叠加真实目录与 `.layer.vstat` 增量层，并共同修改 `/etc` 与 `/usr/share/doc` 以压测跨层合并开销）。
- **计时方式**：控制面/端到端延迟使用持久化 HTTP keep-alive Python 客户端测量以消除 `curl` 进程开销；Guest 内元数据与 I/O 负载使用 `date +%s%N` 在 VM 内部精确计时；所有冷切换测试均在租约到期后强制触发真实跨实例卸载与重新挂载。
- **对比对象**：以下数据均为第 3.9 节优化后的实测结果，与现有**只读 `overlay` 模式**（可写 I/O 测试在 `/workspace` 下执行）直接对比。

### 6.2 实例创建、磁盘占用、冷热延迟与内存开销

| 指标 | `overlay` (只读) | `overlay-rw` (1 层) | `overlay-rw` (5 层) | `overlay-rw` (10 层) | 相对只读 `overlay` |
|---|---:|---:|---:|---:|---|
| **CreateSandFS 耗时 (p50 / mean)** | 2.6 / 2.6 ms | **2.4 / 2.4 ms** | **2.5 / 2.4 ms** | **2.5 / 2.6 ms** | 持平（均 ~2.5 ms） |
| **单实例初始磁盘占用** | 20 KB | **24 KB** | **24 KB** | **24 KB** | 持平（KB 级零拷贝共享） |
| **冷切换（卸载+挂载+首执行）p50 / p95** | 4.6 / 5.2 ms | **6.4 / 7.2 ms** | **6.8 / 7.1 ms** | **7.9 / 8.3 ms** | 1L 仅 +1.8 ms；10L 仍 `< 8 ms` |
| **脏状态冷重挂（1,000 条 VStat）p50** | — | **10.8 ms** | — | — | `vstat.snap` 加载额外约 +4.4 ms |
| **热执行延迟 p50 / p95 (N=50)** | 2.82 / 2.97 ms | **2.74 / 2.85 ms** | **2.75 / 2.82 ms** | **2.77 / 3.30 ms** | **完全持平（零回退）** |
| **`sandvmm` 内存 `VmRSS`** | 39,240 KB | **39,328 KB** | **39,340 KB** | **39,356 KB** | 1L 仅 +88 KB；10L 仅 +116 KB |

### 6.3 元数据密集型负载对比（Guest 内计时）

| 测试项 | `overlay` (只读) | `overlay-rw` (1L) | `overlay-rw` (5L) | `overlay-rw` (10L) | 观察结论 |
|---|---:|---:|---:|---:|---|
| `find /usr`（冷 / 热，~2,708 项） | 68 / 36 ms | **71 / 41 ms** | **72 / 41 ms** | **76 / 43 ms** | 差值仅 +3~5 ms；10 层几乎无衰减 |
| `ls -R /usr/lib /usr/share`（热） | 26 ms | **30 ms** | **29 ms** | **32 ms** | 差值 +4 ms，层数扩展平稳 |
| `stat` 遍历 `/usr/lib /usr/share`（热） | 31 ms | **37 ms** | **35 ms** | **37 ms** | 差值 +6 ms |
| `ls -lR /usr/lib /usr/share`（冷 / 热） | 116 / 77 ms | **141 / 104 ms** | **141 / 104 ms** | **144 / 108 ms** | 约 1.2×~1.35×，1L~10L 几乎恒定 |
| `/etc` 全量文件 `open+read` | 23 ms | **23 ms** | **25 ms** | **27 ms** | 1L 100% 持平 |
| 1,000 小文件 `create` | 118 ms | **134 ms** | **134 ms** | **133 ms** | 含 `VStatStore` WAL 记录，仅 +13.5% |
| 1,000 文件 `chmod 0640` | 41 ms | **41 ms** | **42 ms** | **41 ms** | **100% 持平** |
| 1,000 文件 `chown 1000:1000` | 43 ms（失败 EPERM） | **56 ms（成功生效）** | **56 ms（成功生效）** | **54 ms（成功生效）** | 全量写入虚拟 `VStat` 且耗时极低 |
| 1,000 文件 `stat` | 7 ms | **8 ms** | **8 ms** | **7 ms** | **基本持平** |
| 1,000 文件 `rm -rf` | 36 ms | **57 ms** | **57 ms** | **55 ms** | 多出下层 whiteout 判定与 VStat 删除（+21 ms） |

### 6.4 读写吞吐与 CoW Copy-Up 延迟

| 测试项 | `overlay` (只读) | `overlay-rw` (1L) | 相对只读 `overlay` |
|---|---:|---:|---|
| 64 MB 顺序写（buffered） | 1,306.1 MB/s | **1,306.1 MB/s** | **100.0%** |
| 64 MB 顺序写（`conv=fdatasync`） | 344.1 MB/s | **344.1 MB/s** | **100.0%** |
| 64 MB 顺序读（warm） | 3,200.0 MB/s | **3,047.6 MB/s** | **95.2%** |
| 16 MB 4K 小块写（buffered） | 200.0 MB/s | **200.0 MB/s** | **100.0%** |
| 16 MB 4K 小块写（`conv=fdatasync`） | 134.5 MB/s | **133.3 MB/s** | **99.1%** |
| 50 MB Lower 层顺序读（冷 / 热） | 2,500.0 / 2,631.6 MB/s | **2,500.0 / 2,631.6 MB/s** | **100.0%（与内核只读层持平）** |
| **CoW Copy-Up（`notrunc` 覆写 1B）** | 不支持（EROFS） | **4KB: 5ms / 1MB: 5ms / 10MB: 12ms / 50MB: 40ms** | ~1.4 GB/s（`SYS_copy_file_range`） |
| **50 MB Lower 文件 `O_TRUNC` 覆写** | 不支持（EROFS） | **6 ms** | O(1) 零字节拷贝快路径 |

### 6.5 真实 Agent 负载表现

| 负载场景 | `overlay` (只读) | `overlay-rw` (1L) | `overlay-rw` (10L) |
|---|---:|---:|---:|
| `tar xf --no-same-owner`（344 项解压 / `rm -rf`） | 53 / 27 ms | **65 / 41 ms** | **69 / 43 ms** |
| `tar xf --same-owner`（默认保留属主解压 / `rm -rf`） | 失败（EPERM） | **83 / 41 ms（成功）** | — |
| `apt-get update && apt-get install -y jq` | 不可用（只读） | **16.5 s**（`update` 9.2s + `install` 7.3s） | — |
| 增量 `SaveAsTemplate`（`apt` 安装 `jq` 后导出） | 仅支持静态目录 | **45.5 ms**（增量 Delta 57,327 KB） | — |

### 6.6 热路径优化前后收益对照（`overlay-rw` 1L）

| 指标 | 优化前 | 优化后 | 提升幅度 |
|---|---:|---:|---:|
| 冷切换 p50 | 9.0 ms | **6.4 ms** | **1.4×** |
| 热执行 p50 | 3.90 ms | **2.74 ms** | **1.4×** |
| `find /usr`（热） | 79 ms | **41 ms** | **1.9×** |
| `ls -R`（热） | 87 ms | **30 ms** | **2.9×** |
| `statAll`（热） | 128 ms | **37 ms** | **3.5×** |
| `ls -lR`（热） | 315 ms | **104 ms** | **3.0×** |
| 1,000 文件 `stat` | 31 ms | **8 ms** | **3.9×** |
| 1,000 文件 `chmod` / `chown` | 93 / 113 ms | **41 / 56 ms** | **2.0–2.3×** |

---

## 7. 兼容性、已知限制与运维注意事项

### 7.1 兼容性与 `main`（`v0.1.3-alpha`）演进适配
- **协议无破坏升级**：`OP_SET_FS_OVERLAY (op=2)` 复用既有 `v1` 原始控制帧协议；未启用 `overlay-rw` 的既有部署与只读 `overlay` 模板行为 100% 不变。
- **单池混跑**：同一个热 tinyVM 池中的同一台 VM 可按请求动态在只读 `overlay` 与可写 `overlay-rw` 之间无缝切换，无需拆分 VM 池。
- **与 `SaveAsTemplate` 冻结机制（PR #88）天然契合**：`v0.1.3-alpha` 在 `SaveAsTemplate` 前会显式冻结并卸载卷；在 `overlay-rw` 中，卸载触发 `revoke_agent_state()` 自动完成 `vstat.snap` 压缩与 `vstat.wal` 刷空，天然保证增量导出的一致性。

### 7.2 已知限制与设计取舍
1. **xattr 与 POSIX ACL**：`OverlayFsBackend` 对 `getxattr` 返回 `ENODATA`、`listxattr` 返回空列表、`setxattr`/`removexattr` 返回 `EOPNOTSUPP`（刻意不返回 `ENOSYS`，避免在共享 FUSE 连接上永久禁用后续其他模式的 xattr 能力）。标准 Linux 发行版与 `apt`/`yum`/`apk`/`pip`/`npm` 均可正常运行；若业务强依赖持久化自定义 xattr 或 SELinux 标签，需后续扩展 `VStatStore`。
2. **设备节点创建**：在 0-cap `sandvmm` 与裁剪 `CAP_MKNOD` 约束下，`mknod()` 允许创建常规文件、FIFO 与 Unix Socket，禁止字符/块设备节点（返回 `EPERM`）；标准基础设备 `/dev/{null,zero,full,urandom,random,tty}` 由 `warden` 在启动挂载阶段以 `0666` 预建。
3. **单写者一致性假设**：`opendir()` 启用 `KEEP_CACHE | CACHE_DIR` 依赖 Sandswap 既有的租约独占保证（同一时刻仅有一个挂载 VM 写入该 SandFS 卷）。不支持在卷挂载期间由宿主机旁路直接修改 `upper/`。
4. **宿主机文件描述符上限**：遍历完整发行版 rootfs（约 10,000+ 文件）时，`virtiofsd` 会为活跃 FUSE inode 持有 `O_PATH` fd。生产 systemd 单元已配置 `LimitNOFILE=65536`；开发/测试环境手动启动 `sandlot`/`sandvmm` 时需确保 `ulimit -n >= 65536`（避免默认 `1024` 触发 `EMFILE`）。
5. **大文件首次修改延迟**：对下层大文件（如几百 MB 的数据库文件）做非截断修改（`O_RDWR` 无 `O_TRUNC`）时，首次写入会触发全文件 copy-up（实测本地 ext4 约 1.4 GB/s，50MB 约 40ms；在远程 NFS/JuiceFS 上受后端带宽影响）。

---

## 8. 拟改动代码模块索引

*（本 PR 仅提交设计文档供社区评审；方案达成共识后，将按模块拆分提交实现 PR。）*

| 模块 | 拟新增 / 修改文件 | 职责说明 |
|---|---|---|
| **virtiofsd Overlay 引擎** | `vmm/virtiofsd/src/overlay/{mod,vstat,router}.rs` | `OverlayFsBackend`、`VStatStore`、`SandswapFs` 动态路由器及单元测试 |
| **virtiofsd / VMM 接入** | `vmm/virtiofsd/src/{lib,filesystem,server}.rs`、`vmm/virtio-devices/src/fs.rs`、`vmm/vmm/src/{config,raw_parse,api/http/raw}.rs` | `OP_SET_FS_OVERLAY = 2`、两阶段激活、引用计数 tripwire、`--sandswap-allowed-root` 路径围栏 |
| **Warden Guest 挂载** | `warden/src/mount/{workspace,hardening}.rs`、`warden/src/raw_server.rs` | `overlay-rw` 单根 `MS_NOSUID\|MS_NODEV` 挂载、骨架目录权限与 `/dev/*` `0666` 修复 |
| **模板与卷存储面** | `sandlot/provision/template/{vstat,vstat_test,manager,extract_api}.go`、`imageimport/{archive,import}.go`、`cmd/template-tool/importcmd.go`、`provision/volume/volume.go` | 多层 OCI 导入/拉取、`.layer.vstat` 生成、增量 Delta `SaveAsTemplate`（含 Redirect 物化）、`DeleteTemplate` 在用检查 |
| **执行与控制面** | `sandlot/core/{overlay,handler,commands,provision}.go`、`sandlot/vmm/{raw_client,client,launcher}.go`、`gateway/{identity,registry,handler,storage}/*`、`sandctl/api_human.go` | 零宿主 `mount(2)` 的 `overlay-rw` 层解析、`OP_SET_FS_OVERLAY` 下发、配额透传、`AllowsPackageInstall()` 与 CLI/API 支持 |
| **E2E 验证套件** | `e2e/oci-rw-overlay.sh` | 标准 OCI `overlay-rw` 42 项端到端自动化验证脚本 |

---

## 9. 社区评审重点与后续演进方向

欢迎社区专家重点评审以下问题与后续演进方向：

1. **多队列高并发锁粒度**：当前 `OverlayFsBackend` 在 `inodes`（`RwLock`）与 `VStatStore.upper_meta`（`RwLock`）上使用全局读写锁。在多 virtqueue 并发高 IOPS 场景（如 `cargo build -j8`、`npm install`）下，是否需要分片锁进一步降低写锁竞争？
2. **超大目录与 FD 预算管理**：当前沿用 `MAX_OVL_INODES = 65536` 与 `LimitNOFILE=65536`。对于包含数十万小文件的超大型开发镜像，是否值得在 `sandvmm` 启动时自动抬升软限制至 `min(rlim_max, 1_000_000)`，或为低频 inode 引入 `O_PATH` fd 池/按需重开机制？
3. **NFSv3 / JuiceFS 实网压测**：当前方案在设计上零 `mount(2)`、零 xattr、WAL 容错，但本轮基准数据基于本地盘测得；建议明确在实现 PR 合入前需要覆盖的共享存储验证矩阵（NFSv3 / JuiceFS / CephFS）。
4. **`VStatStore` WAL 刷盘语义权衡**：当前 `append_wal()` 采用页缓存顺序追加写入、卸载或 4 MiB 阈值时 `fsync` + 原子压缩快照，换取了与只读 `overlay` 持平的 `chmod`/`chown` 延迟（41~56ms / 1,000 次）。是否需要提供可配置的 WAL 持久化策略（`buffered` / `periodic` / `strict`）？
5. **跨层只读 `.layer.vstat` 进程级缓存共享**：当前每次 `overlay-rw` 激活时独立加载对应层的 `.layer.vstat` 到进程内存（Ubuntu 24.04 实测仅增加 ~88 KB）；未来若单台 `sandvmm` 频繁切换高密度大镜像，可在 `SandswapFs` 层按层目录路径缓存不可变的 `Arc<HashMap<String, VStatEntry>>`，进一步将 10 层冷切换压低至 ~5 ms 以内。
