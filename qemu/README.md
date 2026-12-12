# QEMU 环境

同一份设备内核在 QEMU virt 上的复现环境。

## 1. 内核补丁

原 `Image` 在 `is_scm_armv8`（文件偏移 `0x5483f0`）执行 Qualcomm SCM
的 `smc #0`，QEMU 下会触发 undefined instruction。把该函数开头改成
`mov w0,#0; ret`（字节 `00 00 80 52 c0 03 5f d6`）即可启动。

## 2. 启动

```bash
qemu-system-aarch64 -M virt,secure=on -cpu cortex-a72 -smp 8 -m 8192 \
  -kernel Image_qemu -dtb virt_ramoops.dtb \
  -initrd initramfs.cpio.gz \
  -append "rdinit=/init nokaslr panic_on_oops=1" \
  -display none -no-reboot -s -monitor unix:/tmp/qemu-mon,server,nowait
```

`virt_ramoops.dtb` 是 QEMU virt DTB 加了 reserved-memory ramoops 节点
（phys `0x50000000`，2MB）。内核 `CONFIG_PSTORE_RAM=y` 会把 printk
写进该区域，可用 QEMU monitor 读取：

```
pmemsave 0x50000000 0x200000 "/tmp/ro.bin"
```

（monitor 命令以 `\r` 结尾，文件名要加双引号。）

## 3. initramfs

`init.c` 编译为静态 aarch64 二进制后，与静态 exploit 一起打成 newc cpio：

```bash
$CC --target=aarch64-linux-android29 --sysroot=$SYSROOT -O2 -static init.c -o init
find init exploit | cpio -o -H newc | gzip > initramfs.cpio.gz
```

init 会挂载 proc/sys/tmpfs/configfs、创建 `/dev/ashmem` 等节点，
并把 stdout/stderr 重定向到 `/dev/kmsg`。

## 4. 调试

- lldb：`target create <vmlinux.elf>` → `gdb-remote 1234`，
  需要 `nokaslr` 保证符号地址正确
- 读物理内存：monitor `pmemsave`，或 lldb 里先发
  `Qqemu.PhyMemMode:1` 再读
