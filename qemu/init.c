/* Minimal initramfs init for QEMU: mounts, /dev nodes, kmsg console, exploit. */
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int find_misc(const char *name, int *minor) {
  FILE *f = fopen("/proc/misc", "r");
  if (!f) return -1;
  char line[128], nm[64];
  int n;
  while (fgets(line, sizeof(line), f)) {
    if (sscanf(line, "%d %63s", &n, nm) == 2 && strcmp(nm, name) == 0) {
      *minor = n; fclose(f); return 0;
    }
  }
  fclose(f);
  return -1;
}

int main(void) {
  mkdir("/proc", 0755); mkdir("/sys", 0755);
  mkdir("/dev", 0755); mkdir("/config", 0755);
  mount("proc", "/proc", "proc", 0, 0);
  mount("sysfs", "/sys", "sysfs", 0, 0);
  mount("tmpfs", "/dev", "tmpfs", 0, 0);
  mount("configfs", "/config", "configfs", 0, 0);

  int m = -1;
  if (find_misc("ashmem", &m) == 0) mknod("/dev/ashmem", S_IFCHR|0666, makedev(10,m));
  mknod("/dev/kmsg", S_IFCHR|0666, makedev(1,11));
  mknod("/dev/null", S_IFCHR|0666, makedev(1,3));
  mknod("/dev/zero", S_IFCHR|0666, makedev(1,5));
  mknod("/dev/random", S_IFCHR|0666, makedev(1,8));
  mknod("/dev/urandom", S_IFCHR|0666, makedev(1,9));

  int kmsg = open("/dev/kmsg", O_WRONLY);
  if (kmsg >= 0) { dup2(kmsg, 1); dup2(kmsg, 2); }

  char *argv[] = {"/exploit", 0};
  char *envp[] = {0};
  execve("/exploit", argv, envp);

  /* exec failed: stay alive as PID 1, don't panic the kernel */
  for (;;) pause();
  return 1;
}
