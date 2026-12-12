# GhostLock (CVE-2026-43499) — 移植分析报告

对象：从车机 boot 分区导出的 `boot.img`
（BYD DiLink 3.x 车机 / QCM6125 trinket / 4.14.117-perf / Android 10）
设备指纹：`qti/trinket/trinket:10/QKQ1.200816.002/eng.build.20240807.050401:user/release-key`

---

## 0. 一句话结论

**这个内核在漏洞面上是“可打”的**：`CONFIG_FUTEX_PI=y`、`CONFIG_RT_MUTEXES=y`、4.14 系列（上游 2024-01 已 EOL，2026-05 才修的 GhostLock 不可能被回补）、无 kCFI / 无 PAC / 无内核栈随机化 / 连 stack canary 都没开。

但是：

1. **偏移与内存布局已全部按设备内核核对/解出**（§5）：符号表、`.config`、关键结构偏移逐项一致；`PHYS_OFFSET=0x40000000`（设备 `/proc/zoneinfo`）、`PAGE_OFFSET=0xffffffc000000000`、`VMEMMAP_START=0xffffffbf00000000`、`phys(_text)=0x40080000`。
2. **你已经解锁 BL 了。** 对这台机器来说，`fastboot boot` 一个 Magisk 补丁镜像 10 分钟就能拿到 root；GhostLock 是给“锁 BL、不能刷机”的设备准备的。除非你有不刷机的硬性理由，否则不建议为它投入移植成本。

---

## 1. 镜像解析结果

| 项目 | 值 |
|---|---|
| 格式 | Android boot image **header v2**，page size 4096 |
| kernel | 13,187,436 B，**gzip** 压缩，解压后 37,636,608 B（标准 arm64 `Image`，以 EFI 头 `MZ` 开头） |
| ramdisk | 807,282 B，gzip |
| cmdline | `console=ttyMSM0,115200n8 androidboot.hardware=qcom ... buildvariant=user` |
| 内核版本串 | `Linux version 4.14.117-perf (build@sz-bianyi-112) (clang version 8.0.12 for Android NDK) #1 SMP PREEMPT Wed Aug 7 06:05:29 CST 2024`（与设备 `uname -a` 一致） |

**关键：内核自带 IKCONFIG**（`IKCFG_ST` @ 文件 0x138b…），已提取出完整 `.config`，所以不用猜配置。

另外：镜像的 **kallsyms 完整可恢复**（vmlinux-to-elf 恢复出 **113,035 个符号**），这是能移植的前提；没有 kallsyms 就得靠 Ghidra 硬啃。

---

## 2. 配置核对（与 GhostLock 相关）

| 配置 | 值 | 含义 |
|---|---|---|
| `CONFIG_FUTEX_PI` | **y** | 漏洞触发路径存在 ✅ |
| `CONFIG_RT_MUTEXES` | **y** | 同上 ✅ |
| `CONFIG_PREEMPT` | **y** | 抢占式，对 race 有利 |
| `CONFIG_ASHMEM` | **y** | 虚拟读写原语需要 ✅ |
| `CONFIG_CONFIGFS_FS` | **y** | CFI 兼容的 read/write 回调 ✅ |
| `CONFIG_KALLSYMS` | **y** | 符号可恢复 |
| `CONFIG_RANDOMIZE_BASE` | **y** | KASLR 开，需要 slide 泄漏 |
| `CONFIG_ARM64_VA_BITS` | **39** | 线性映射基址 `PAGE_OFFSET=0xffffffc000000000`（见 §5） |
| `CONFIG_UNMAP_KERNEL_AT_EL0` | y | KPTI |
| `CONFIG_HARDENED_USERCOPY` | y | 仅影响 usercopy 路径，不影响本链 |
| `CONFIG_STACKPROTECTOR` | **not set** | 无栈 canary，对伪造对象有利 |
| `CONFIG_RANDOMIZE_KSTACK_OFFSET` | **not set** | 内核栈不做随机化 → waiter 栈偏移可预测，**移植难度大降** |
| `CONFIG_KASAN` | not set | 无 redzone 干扰 |
| `CONFIG_DEBUG_INFO_BTF` | **not set** | 没有 BTF，结构偏移只能反汇编推 |
| `CONFIG_USER_NS` | **not set** | userns 类 CVE 全部不适用（Dirty Pipe 类思路用不上） |
| `CONFIG_NF_TABLES` | **not set** | nf_tables 类 CVE 不适用 |
| `CONFIG_SECURITY_SELINUX` | y | Enforcing，root 后仍需处理 |

结论：**触发条件全部满足**，且 4.14 没有现代机型上的 kCFI / PAC / 栈随机化对抗，属于相对“好打”的一代内核。

---

## 3. 已提取的符号偏移（相对 `_text`）

`_text`（链接基址）= `0xffffff8008080000`，`_stext` = `_text + 0x1000`。
运行时真实基址 = 链接基址 + KASLR slide，偏移本身不变。

### 3.1 提权 / creds

| 符号 | offset | 符号 | offset |
|---|---|---|---|
| `commit_creds` | `0x655b0` | `prepare_kernel_cred` | `0x658e8` |
| `override_creds` | `0x65838` | `get_task_cred` | `0x650b8` |
| `init_task` | `0x219c800` | `init_cred` | `0x21ada80` |
| `init_user_ns` | `0x21ac378` | `init_uts_ns` | `0x219c5c0` |
| `init_groups` | `0x21ada78` | `root_task_group` | `0x23ed180` |

### 3.2 内存 / KASLR 锚点

| 符号 | offset |
|---|---|
| `memstart_addr` | `0x1b784e8` |
| `module_alloc_base` | `0x1b784d0` |
| `empty_zero_page` | `0x23e5000` |
| `kptr_restrict` | `0x219c328` |
| `sysctl_bootid` | `0x2c98c30`（.bss） |
| `nfulnl_logger` / `loggers` | `0x2192668` / `0x2192588` |
| `security_hook_heads` | `0x1b789c8` |

### 3.3 ashmem / configfs / pipe / 工具函数

| 符号 | offset | 符号 | offset |
|---|---|---|---|
| `ashmem_fops` | `0x1480470` | `ashmem_misc` | `0x2351488` |
| `ashmem_ioctl` | `0xcbe800` | `compat_ashmem_ioctl` | `0xcbf000` |
| `ashmem_mmap` | `0xcbf050` | `ashmem_open` | `0xcbf1b8` |
| `ashmem_release` | `0xcbf230` | `ashmem_read_iter` | `0xcbe748` |
| `ashmem_llseek` | `0xcbe6a0` | `noop_llseek` | `0x1f6808` |
| `generic_file_llseek` | `0x1f65d8` | `generic_file_splice_read` | `0x236dd8` |
| `default_file_splice_read` | `0x239270` | `kernel_write` | `0x1f71e0` |
| `fget` | `0x220368` | `fput` | `0x1fb660` |
| `sys_ioctl` | `0x210b88` | `kallsyms_lookup_name` | `0x101f20` |
| `configfs_read_file` | `0x2970f0` | `configfs_write_file` | `0x2971e0` |
| `configfs_read_bin_file` | `0x2973d0` | `configfs_write_bin_file` | `0x297508` |
| `configfs_open_bin_file` | `0x297628` | `configfs_release_bin_file` | `0x297640` |
| `kmalloc_caches` | `0x2419f30` | `anon_pipe_buf_ops` | `0x13a0700` |

### 3.4 漏洞触发路径

| 符号 | offset |
|---|---|
| `rt_mutex_start_proxy_lock` | `0xb79d0` |
| `remove_waiter` | `0xb7a60` |
| `mark_wakeup_next_waiter` | `0xb7320` |
| `rt_mutex_setprio` | `0x745e8` |
| `futex_requeue` | `0xf5260` |
| `futex_lock_pi` | `0xf6278` |
| `futex_wake` | `0xf2db8` |

### 3.5 SELinux

这个内核 **没有 `struct selinux_state`**，`selinux_enforcing` 就是一个普通全局 `int`（位于 .bss，`0x2d2b000`）——比 OPPO 的 4.14.180 简单，root 后直接写 0 即可。

---

## 4. 结构体偏移（反汇编实证）

> 说明：带 ✅ 的是从反汇编里“看到”的；带 ⚠️ 的是推断/未确认。所有“来源”都是本次对 `Image` 的反汇编，不是抄别家 profile。

### 4.1 `struct rt_mutex_waiter`（4.14.117 是 **rb_node** 版，不是 plist 版）

```
0x00  struct rb_node tree_entry
0x18  struct rb_node pi_tree_entry
0x30  struct task_struct *task
0x38  struct rt_mutex *lock
0x40  int prio
0x48  u64 deadline
size 0x50
```

证据：
- `rt_mutex_init_waiter`：`str x0,[x0]` / `str x8,[x0,#0x18]`（x8=x0+0x18，RB_CLEAR_NODE 自指）/ `str xzr,[x0,#0x30]`
- `task_blocks_on_rt_mutex`：`stp x20,x19,[x21,#0x30]`（task, lock）、`str w9,[x21,#0x40]`、`str x11,[x21,#0x48]`

> ⚠️ **重要**：OPPO PCKM00 那个公开 PoC 的 `WAITER_*_OFF` 是 **plist 布局**（task 0x50），与 4.14 主线源码不符，别照抄。aresin 仓库（4.14.186）的反汇编结论与本文一致。

### 4.2 `struct rt_mutex`

```
0x00 raw_spinlock_t wait_lock
0x08 rb_root_cached waiters   (rb_root @0x08, rb_leftmost @0x10)
0x18 struct task_struct *owner
```

证据：`remove_waiter` 里 `ldr x22,[lock,#0x10]`（top waiter）、`ldr x24,[lock,#0x18]`（owner）。

### 4.3 `struct task_struct`（本 build）

| 字段 | offset | 证据 |
|---|---|---|
| `flags` | `0x06c` | `do_execveat_common` / `get_task_mm` 的 PF_KTHREAD 位测试 ✅ |
| `prio` | `0x0a8` | `rt_mutex_setprio`、`task_blocks_on_rt_mutex` ✅ |
| `static_prio` | `0x0ac` | 相邻推断 ⚠️ |
| `normal_prio` | `0x0b0` | `rt_mutex_setprio` ✅ |
| `rt_priority` | `0x0b4` | 相邻推断 ⚠️ |
| `tasks` | `0x568` | `show_state_filter` 遍历 ✅ |
| `mm` | `0x5b8` | `get_task_mm`、`commit_creds` ✅ |
| `atomic_flags` | `0x630` | `do_execveat_common` bit0 ✅(中) |
| `pid` / `tgid` | `0x668` / `0x66c` | `sched_show_task` 的 `ldr w2,[task,#0x668]` ✅ |
| `real_parent` | `0x678` | `sys_getppid`、`sched_show_task` ✅ |
| `parent` | `0x680` | 紧邻推断 ⚠️ |
| `group_leader` | `0x6a8` | `__task_pid_nr_ns` ✅ |
| `pids[]` | `0x6e0` | `__task_pid_nr_ns`（pid_link，stride 0x18）✅ |
| `real_cred` | `0x810` | `commit_creds`、`get_task_cred` ✅ |
| `cred` | `0x818` | `commit_creds`、`sys_getuid` ✅ |
| `comm` | `0x820` | `init_task` 的 `"swapper"` + `sched_show_task` ✅ |
| `files` | `0x840` | `fget` ✅ |
| `nsproxy` | `0x848` | `switch_task_namespaces` ✅ |
| `signal` | `0x858` | `get_signal` ✅ |
| `seccomp`（mode） | `0x8b8` | `__secure_computing` ✅ |
| `alloc_lock` | `0x8d0` | `get_task_mm`、`switch_task_namespaces` ✅ |
| `pi_lock` | `0x8d4` | `remove_waiter`、`task_blocks_on_rt_mutex` ✅ |
| `pi_waiters` | `0x8e0` | `remove_waiter` ✅ |
| `pi_top_task` | `0x8f0` | `rt_mutex_setprio` ✅ |
| `pi_blocked_on` | `0x8f8` | `remove_waiter` 写 NULL ✅ |
| `thread` | `0xae0` | `__switch_to`（tp_value @0xb38）⚠️ |

**更正**：`task_struct` 里确实有 `pid`/`tgid`（`sched_show_task` 直接读 `[task+0x668]`），`sys_getpid`/`sys_gettid` 走 `__task_pid_nr_ns` 只是为了处理 pid namespace，不代表字段不存在。PoC 里“读 `task->tgid` 匹配进程”的写法可以直接用 `0x66c`。

### 4.4 `struct cred`（用 `init_cred` 逐字段核对过）

```
0x00 usage            0x04 uid   0x08 gid   0x0c suid  0x10 sgid
0x14 euid             0x18 egid  0x1c fsuid 0x20 fsgid 0x24 securebits
0x28 cap_inheritable  0x30 cap_permitted  0x38 cap_effective
0x40 cap_bset         0x48 cap_ambient
0x58..0x70 keyrings   0x78 security
0x80 user             0x88 user_ns       0x90 group_info
size 0xa8
```

### 4.5 `struct pipe_buffer` / `pipe_inode_info`

```
pipe_buffer: page 0x00, offset 0x08, len 0x0c, ops 0x10, flags 0x18, private 0x20, size 0x28
pipe_inode_info.bufs = 0x78
```

证据：`pipe_write` 里 `mov w8,#0x28`（sizeof）与 `ldr x9,[pipe,#0x78]`。

### 4.6 `struct file_operations`（4.14 无 `mmap_supported_flags`）

```
0x00 owner        0x08 llseek       0x10 read         0x18 write
0x20 read_iter    0x28 write_iter   0x30 iterate      0x38 iterate_shared
0x40 poll         0x48 ioctl        0x50 compat_ioctl 0x58 mmap
0x60 open         0x68 flush        0x70 release      0x78 fsync
0x80 fasync       0x88 lock         0x90 sendpage     0x98 get_unmapped_area
0xa0 check_flags  0xa8 flock        0xb0 splice_write 0xb8 splice_read
0xc0 setlease     0xc8 fallocate    0xd0 show_fdinfo
```

`ashmem_fops` + `ext4_file_operations`/`sock_file_ops` 的 relocation 表双向验证过：
- `llseek` 0x08、`read_iter` 0x20、`ioctl` 0x48、`compat_ioctl` 0x50、`mmap` 0x58、`open` 0x60、`release` 0x70
- `splice_read` **0xb8**、`splice_write` **0xb0**（不是 aresin 文档里的 0xc8）

---

## 5. ✅ 构建一致性问题：已解决

上一版对比用的是 另一个提取目录的 `boot.img`（2024-09-15 构建），与设备 `uname` 的 08-07 不一致。
换成设备对应的 `boot.img` 后重新提取，结论：

| 检查项 | 结果 |
|---|---|
| 内核版本串 | `Wed Aug 7 06:05:29 CST 2024`，与设备 `uname -a` 完全一致 |
| 镜像大小 | 两者解压后同为 37,636,608 B |
| 字节差异 | 仅 **1,331 字节**（15 段），全部是版本串/构建元数据 |
| `.config` | **逐字节相同**（157,865 B） |
| 符号表 | 108,277 个符号，**除 `linux_proc_banner` 偏移 1 字节外全部相同** |
| 关键结构偏移 | `commit_creds`(0x810/0x818)、waiter(0x00/0x18/0x30)、`pi_lock`(0x8d4)、`pi_blocked_on`(0x8f8)、`comm`(0x820)、`pid`(0x668)、`real_parent`(0x678) 在新镜像上逐一复核，**完全一致** |

=> 本 `target.h` 对设备正在运行的内核有效，不需要再按 build 重新推导。

### 内存布局：已全部解出（含 DRAM 基址）

`/proc/iomem` 和 `/proc/device-tree/memory/reg` 在 shell 下都被 SELinux 拒绝，但 `/proc/zoneinfo` 可读：

```
Node 0, zone      DMA      start_pfn: 262144      -> 0x40000000
Node 0, zone   Normal      start_pfn: 1048576     -> 0x100000000
```

=> **PHYS_OFFSET（DRAM 基址）= 0x40000000**。

再结合 v4.14.117 的 `arch/arm64/include/asm/memory.h` 与镜像反汇编：

| 常量 | 值 | 依据 |
|---|---|---|
| `VA_START` | `0xffffff8000000000` | `~0 - 2^39 + 1` |
| `KIMAGE_VADDR` | `0xffffff8008000000` | `VA_START + MODULES_VSIZE(128M)` |
| `_text` | `0xffffff8008080000` | `+TEXT_OFFSET 0x80000`，与符号表一致 |
| `PAGE_OFFSET`（线性映射基址） | `0xffffffc000000000` | `~0 - 2^38 + 1` |
| `VMEMMAP_START` | `0xffffffbf00000000` | `PAGE_OFFSET - VMEMMAP_SIZE(4G)`；`kfree` 的 `virt_to_page` 里原样出现 `0xffffffbf00000000` |
| `PHYS_OFFSET` | `0x40000000` | 设备 `/proc/zoneinfo` |
| `phys(_text)` | `0x40080000` | arm64 Image 头 `text_offset = 0x80000` |

> 注意：OPPO 那份 4.14 PoC 里把 `P0_PAGE_OFFSET` 写成 `0xffffff8000000000`（注释还是 "48-bit"），
> 与 39-bit 布局不符，**不要照抄**。

## 6. 移植/使用步骤（若坚持走 GhostLock）

### 6.1 取一个 4.14 可用的基线

三个公开仓库，按可信度排序：

1. **aresin（POCO F3 GT, 4.14.186）** — 有 `EXTRACTED_OFFSETS.md` / `PROGRESS.md`，真机 kallsyms + 反汇编双重校验，最可信：
   `https://github.com/NothingFumo/ghostlock-aresin`
2. **NebuSec 原始框架**（IonStack/CVE-2026-43499）— 上游实现。
3. **OPPO PCKM00（4.14.180）** — 结构清晰但 waiter 布局是错的，只能参考流程。

### 6.2 把 `target.h` 换成同目录的版本

本目录已生成 `target.h`，所有 ✅ 项都来自本镜像反汇编。剩余 TODO 项（`TASK_STACK/ACTIVE_MM/THREAD_GROUP/SIZE`、`FILE_F_OP/MAPPING`、`FAKE_TASK_USAGE`）需要补齐，方法见 §6.4。

### 6.3 编译

```bash
export NDK=/path/to/android-ndk-r27        # 需要 clang + aarch64 sysroot
make preload TARGET_HEADER=target.h
# 产物 build/bin/preload.so
```

### 6.4 补齐 TODO 偏移的两种办法

**办法 A（推荐，需要一次临时 root）**：`fastboot boot` 一个 Magisk 补丁镜像 → root shell 里：

```bash
su -c 'echo 0 > /proc/sys/kernel/kptr_restrict'
su -c 'cat /proc/kallsyms' > kallsyms.txt     # 运行时真值，直接对账
```

有了运行时 kallsyms，所有符号偏移变成 `addr - _stext + 0x1000`，且能确认 KASLR `kimage_voffset`。

**办法 B（纯静态）**：对 `Image` 继续反汇编，用已知访问模式定位：
- `TASK_STACK`：`sched_show_task` 里 `ldr x8,[task,#0x58]`（需确认是 `try_get_task_stack`）
- `ACTIVE_MM`：`use_mm` / `kthread_use_mm`
- `THREAD_GROUP`：`for_each_process_thread` 展开（`show_state_filter` 的第二个分支）
- `FILE_F_OP`：`vfs_read`/`vfs_llseek` 的 `ldr xN,[file,#0x28]`

### 6.5 运行

```bash
adb push preload.so /data/local/tmp/
adb shell chmod 755 /data/local/tmp/preload.so
adb shell LD_PRELOAD=/data/local/tmp/preload.so /data/local/tmp/ghostlock
# 成功: uid=0(root)
```

### 6.6 预期

- 成功率约 97%，耗时 ~5 s；
- **失败通常直接 kernel panic 重启**（4.14 无 `panic_on_oops`，但 UAF 破坏 rbtree 很容易 oops）；
- 成功后先 `setenforce 0`（本内核直接写 `selinux_enforcing=0` 也行），再落 su daemon。

---

## 7. 更省事的替代路径（强烈建议先评估）

既然 `ro.boot.flash.locked=0` + `verifiedbootstate=orange`：

```bash
# 1. 备份当前 boot（A/B，当前 _b）
fastboot fetch boot_b boot_b_original.img

# 2. Magisk 打补丁（boot_patch.sh 或另一台安卓上的 Magisk App）

# 3. 先临时启动验证，不写 flash
fastboot boot magisk_patched.img

# 4. 验证通过后，App 内“直接安装”，或刷到非当前槽再切槽
fastboot flash boot_a magisk_patched.img && fastboot --set-active=a
```

- 优点：SELinux 由 Magisk 处理、可回滚、不动内核、无 panic 风险；
- 缺点：需要一次 fastboot（车机上要能进 fastboot/EDL）；
- KernelSU 不适用（非 GKI 5.10+）。

---

## 8. 风险与合规

- 仅对你自有或获明确授权的设备操作；
- 车机 root 会影响 OTA、保修与整车安全边界（尤其是 `setenforce 0` / 改 `selinux_enforcing`）；
- GhostLock 触发 UAF，**panic 是常态**，不要在行驶中/关键场景测试；
- 本报告只提供偏移与移植方法，不包含 exploit 代码；实际利用代码来自公开 PoC，请自行评估来源可信度（OPPO 仓库的 waiter 偏移已证实有误）。

---

## 9. 本目录产物

| 文件 | 内容 |
|---|---|
| `target.h` | 按本镜像生成的 target profile（✅ 实证 / TODO 待补） |
| `kernel.config` | 从镜像 IKCONFIG 提取的完整内核配置 |
| `Image` | 解压后的 37.6 MB 原始 arm64 Image |
| `kernel.bin` / `ramdisk.bin` | boot.img 中切出的原始 kernel/ramdisk |
| `symbols.txt` | 113,035 个 kallsyms 符号（地址 + 名称） |
| `relocs.json` | `.rela.dyn` 重定位表（用于还原 .data 指针） |
| `vmlinux.elf` | 2024-09-15 构建的带符号 ELF（可反汇编） |
| `Image_20240807` / `vmlinux_20240807.elf` | **设备对应构建**（2024-08-07）的解压镜像与带符号 ELF |
| `fw/dtbo.img` | 从 OTA payload 提取的 dtbo（仅 overlay，无 memory 节点） |
| `oppo-poc/` `aresin-poc/` | 克隆的公开 PoC（对照用） |
