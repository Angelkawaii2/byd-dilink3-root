> 完整进展与全部技术信息见上级目录 [PROGRESS.md](../PROGRESS.md)。本文件是过程性状态记录。

# 状态记录（2026-12-11）

## 目标
在 BYD DiLink 3.x 车机（QCM6125 / trinket / Android 10 / `4.14.117-perf`，2024-08-07 构建）
上，用 GhostLock（CVE-2026-43499）拿到临时 root 的可行性验证。BL 已解锁。

## 已完成

| # | 工作 | 结果 |
|---|---|---|
| 1 | 确认设备镜像 | 提取目录下的 `out/boot.img`，`uname` 逐字符一致 |
| 2 | 提取内核 | gzip → `Image_20240807`（37,636,608 B） |
| 3 | 恢复符号 | vmlinux-to-elf，108,277 符号；与 09-15 构建逐项一致（仅 1 个字符串差 1 字节） |
| 4 | 内核配置 | 从 IKCONFIG 提取；`FUTEX_PI=y`、`ASHMEM=y`、`CONFIGFS_FS=y`、SELinux、VA_BITS=39、无 BTF、无 USER_NS、无 NF_TABLES |
| 5 | 结构偏移 | waiter(rb_node)、rt_mutex、task_struct、cred、pipe_buffer、file_operations、files/fdtable、configfs 全部反汇编实证 |
| 6 | 内存布局 | `PAGE_OFFSET=0xffffffc000000000`、`PHYS_OFFSET=0x40000000`（/proc/zoneinfo）、`VMEMMAP_START=0xffffffbf00000000`（kfree 反汇编）、`phys(_text)=0x40080000`（Image 头 text_offset） |
| 7 | 环境预检 | shell 无 seccomp、/dev/ashmem 0666、configfs 挂 `/config`、/data 可执行、arm64/4K 页 |
| 8 | 漏洞确认 | 4.14.117 的 `futex_requeue` 用 `this->task` 启动 proxy lock，而 `remove_waiter` 用 `current` → 正是该 UAF；反汇编确认 |
| 9 | 移植工程 | `port/exploit/`，target.h 按设备值替换 |
| 10 | NDK | r29 darwin 安装于 `ghostlock/ndk/android-ndk-r29` |
| 11 | P2b 构建 | `port/exploit/p2b_leak`（leak-only，aarch64 PIE，API29，103,776 B，sha256 `eac3aac5…4ecf8`） |

## 关键发现（阻塞点）

**pselect 栈占位在本 build 上够不到 stale waiter。**

- `sys_futex`(0x70) → `do_futex`(0x1e0)，waiter 在 `sp+0xc0` → 相对入口 **S0−0x190**
- `sys_pselect6`(0xa0) → `core_sys_select`(0x1c0)，`stack_fds` 在 `sp+0x50` → 相对入口 **S0−0x210**
- `stack_fds` 256 B，nfds=320 时用户可控 120 B = [S0−0x210, S0−0x198)
- waiter 起点 S0−0x190，落在可控区外 8 字节
- 需要 `PSELECT_WAITER_WORD_SHIFT=16`，可控上限 14 → 不可行

结论：OPPO 的 pselect 路线（SHIFT=2）不适用于此内核；P2b 现在只能当诊断器。

## 下一步（进行中）
不再照抄 OPPO，按本内核实际展开：

1. 枚举能覆盖 `[S0−0x190, S0−0x140)` 的用户可控栈缓冲 syscall
2. 逐个反汇编计算缓冲相对入口 SP 的偏移
3. 候选：`writev/readv`（iovec stack 128 B）、`poll/ppoll`（256 B）、
   `sendmsg/recvmsg`、`setsockopt(MCAST_MSFILTER)`（264 B）
4. 找到合适的后再改 P2b 的 stamping 实现

## 未运行
按约定，未在设备上运行任何 exploit；p2b_leak 未 push。

## 2026-12-11 追加：栈占位原语扫描结果

完整分析见 [STAMPING_ANALYSIS.md](STAMPING_ANALYSIS.md)。

- 扫描了 1180 个 sys/do_ 开头的函数，156 处 `__arch_copy_from_user` 栈拷贝点，
  逐项计算了 `X`（相对入口 SP）与长度 `L`
- 约束：`X ≥ 0x190` 且 `X − L ≤ 0x140`
- pselect / writev / vmsplice / process_vm_readv / sendmsg / adjtimex / quotactl /
  prctl / ioctl-rtentry / poll / fb_ioctl **全部不满足**
- **唯一满足的是 `sys_rt_sigreturn` 的 FPSIMD 拷贝**：
  - 帧 0x2a0，`fpsimd.vregs` 在 S0−0x290，长度 0x200
  - waiter（S0−0x190）在 `vregs + 0x100`
  - 数据源是用户 sigframe 里的 `struct fpsimd_context.vregs`，32×16 字节全可控
  - 触发：SIGUSR1 handler → 修改 sigframe → rt_sigreturn

## 下一步（待确认）

1. 验证 sigframe 布局：handler 里如何定位 FPSIMD 记录、`vregs` 偏移、magic/size 校验
2. 写一个最小 POC：只做 “futex UAF → 信号 stamp → 检查内核栈内容”（可用 crash 行为/日志判断）
3. 把 P2b 的 stamping 从 pselect 换成 rt_sigreturn

## 2026-12-11 追加：sigframe 布局已验证（静态）

反汇编锚点（`sys_rt_sigreturn`）：

```
ldr  x22, [x0,#0xf8]   ; sf = 用户 sigframe
add  x9,  x22,#0xa8    ; &uc_sigmask
add  x9,  x22,#0x230   ; &uc_mcontext.sp
add  x17, x22,#0x250   ; &uc_mcontext.__reserved
```

从 handler 的 `ucontext_t *uc` 出发：

| 偏移 | 内容 |
|---|---|
| uc+0x1d0 | fpsimd head.magic（须 0x46508001） |
| uc+0x1d4 | head.size（须 0x210） |
| uc+0x1e0 | vregs[0] |
| **uc+0x2e0** | **vregs[16] = fake waiter 起点** |

已确认常量：FPSIMD_MAGIC=0x46508001、sizeof(fpsimd_context)=0x210、vregs 0x200。

产物：
- `probe/sigframe_probe`（零风险布局自检，aarch64 PIE，API29，
  sha256 `e18604ce…4bb3`）——未在设备上运行

## 下一步

1. （零风险）把 `probe/sigframe_probe` push 到设备跑一次，确认 `uc+0x1d0` 的 magic/size
2. 布局确认后，把 stamping 换成信号方案，改线程时序，重编 P2b

## 2026-12-11 追加：真机布局自检通过 ✅

```
adb push probe/sigframe_probe /data/local/tmp/
adb shell /data/local/tmp/sigframe_probe
```

输出：

```
uc_checked=1 magic=0x46508001 size=0x00000210 magic_ok=1 size_ok=1
LAYOUT OK: fake waiter goes at uc+0x2e0
exit=0
```

结论：真机上 handler 拿到的 `uc` 缓冲布局与静态推导完全一致，
fake waiter 应写 `uc+0x2e0`，`rt_sigreturn` 会把这段拷到 `S0−0x290`，
覆盖 `S0−0x190` 的 stale waiter。

## 待办

1. 实现信号 stamping 版本的 route（替换 slide.c 的 pselect stack copy）
2. 改线程时序：stamp 后 T2 不再 syscall，T3 触发 PI chain
3. 重编 P2b-v2，真机跑（有 panic 风险）

## 2026-12-11 真机运行（sigreturn stamping 版）结果

- 信号 stamping 机制本身工作正常：`stamp=1`（handler 布局校验通过并写入 vregs）
- 触发路径已修正：`sched_setattr` 在 4.14 是 `pi=false`，不会调用
  `rt_mutex_adjust_pi`；改用 `sched_setscheduler`（`pi=true`），返回 `ret=0`
- 但 boot_id 没有被改写：连续多次 attempt 都读到原始 UUID，
  说明 chain walk 没有用到我们伪造的 waiter

日志样例：

```
slide waiter pre-stamp
slide stamp tgkill pid=... tid=...
slide trigger sched_setscheduler tid=... ret=0 errno=0 stamp=1
slide bad leaked pointer=a04aba9a87efb1ce
```

### 判断

stamping 环节 OK；问题在 **UAF 状态**：OPPO 的 deadlock 流程很可能在 waiter
返回时已经通过 `rt_mutex_cleanup_proxy_lock() -> remove_waiter()` 清掉了
`pi_blocked_on`，于是 chain walk 读到 NULL 直接返回，不会崩也不会写。

### 参考：NebuSec 官方 PoC 的触发时序（已拉取 poc.c）

- waiter：lock(f_pi_chain) → WAIT_REQUEUE_PI(50ms 超时) → 等 deadlock_seen →
  **重复 stamp（ROUNDS 次）** → 等 scheduled
- main：CMP_REQUEUE_PI → 置 deadlock_seen
- consumer：等 stamp_ready → sched_setattr(tid)（6.x 上 pi 语义与 4.14 不同）

关键差异：官方 PoC 在 waiter **仍持有 f_pi_chain**、且**持续处于 stamp syscall 内**
时触发 sched_setattr；我们的版本是先 unlock 再一次性 stamp，随后在用户态自旋。

## 下一步

1. 按官方 PoC 的时序重写：waiter 持链不释放、循环 stamp（每次 tgkill→sigreturn）、
   consumer 在第一次 stamp 后触发
2. 先做一个“无 stamp”的崩溃复现器，确认该时序在本内核确实留下 dangling
   pi_blocked_on（有崩溃/异常即说明 UAF 成立）

## 2026-12-11 PoC 时序版真机结果：内核 panic ✅（UAF 被激活）

按 NebuSec poc.c 的时序重写后运行：

- waiter 持 f_pi_chain 不释放
- 50 ms 超时 + main 20 ms 后 CMP_REQUEUE_PI
- deadlock_seen 后连续 stamp 8 次，第一次后置 stamp_ready
- consumer 用 sched_setscheduler（pi=true）触发

日志：

```
slide waiter post-requeue-wait
slide trigger sched_setscheduler tid=16103 ret=0 errno=0 stamp=1
slide bad leaked pointer=a04aba9a87efb1ce
```

随后设备重启（uptime 归 0）——**内核 panic**。

意义：上一版是“什么都不发生”，这一版把 chain 真正打到了伪造的 waiter 上；
但写入没有落到 boot_id，而是先崩了。

### 最可能的崩溃点

`rt_mutex_adjust_prio_chain()` 在 dequeue 之前会调用

```c
prerequeue_top_waiter = rt_mutex_top_waiter(lock);
```

而 4.14 的实现：

```c
w = rb_entry(lock->waiters.rb_leftmost, struct rt_mutex_waiter, tree_entry);
BUG_ON(w->lock != lock);
```

我们的 fake lock（`page_base + LOCK_OFF`）在 PAGE_PAYLOAD_SLIDE 模式下
waiters 被清零 → `rb_leftmost == NULL` → `w = NULL` → `BUG_ON(NULL->lock)` → oops。

这和“先崩、没写 boot_id”完全吻合。

### 下一步

1. 让 fake lock 的 `waiters.rb_leftmost` 指向一个合法的 waiter（使 `w->lock == lock`），
   或者选一条不经过 `rt_mutex_top_waiter` 的 chain 路径
2. 对照 poc.c 里 fake waiter/lock 的最小构造（它只求崩溃，字段更简单）
3. 或者先不追求 boot_id 泄漏，直接验证“能稳定崩在 top_waiter”这一点

## 2026-12-11 连续三次 panic 记录（停止盲跑）

| 版本 | 时序/改动 | 结果 |
|---|---|---|
| v2 | unlock + 单次 pselect 式 stamp，sched_setattr | 无崩溃、无写入（pi=false，chain 未触发） |
| v3 | 改用 sched_setscheduler（pi=true） | 无崩溃、无写入 |
| v4 | PoC 时序（持链、50ms、8 次 stamp、第一次后触发） | trigger 返回 0 后 **panic**，boot_id 未写 |
| v5 | v4 + fake lock waiters 指向 fake_w0（过 top_waiter） | 同样 **panic**，boot_id 未写 |
| v6 | 触发改到“最后一次 stamp 之后” | **panic 提前**：日志停在 pre-requeue-wait |

设备三次重启，均已自动恢复。

结论：UAF 路径已被激活（会 panic），但写入始终没落到 boot_id；
v6 甚至在 requeue 阶段就崩，说明状态与预期偏差较大。

### 为什么建议暂停盲跑

- 没有 root 读不到 pstore/dmesg，panic 栈不可见，只能靠日志尾巴猜
- 每次猜测都可能让车机重启一次，成本高、收益低
- 已经证明“能打到伪造 waiter”，剩下的需要可观测的调试手段

### 建议的下一步（二选一）

A. **临时 root 调试**：BL 已解锁，`fastboot boot` 一个 Magisk 补丁过的 boot.img，
   拿到 root 后可读 `/proc/kallsyms`、`/sys/fs/pstore/console-ramoops`、`dmesg`，
   把 chain 崩在哪一行、stamp 是否命中都看清楚；boot 备份已在，可回滚。
   顺带如果目标只是 root，这一步本身就直接达成。

B. 接受当前研究进度：已验证漏洞可达、stamping 布局正确，但完整链未打通。
