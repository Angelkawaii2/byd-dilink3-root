/* bootid_watch — log every change of /proc/sys/kernel/random/boot_id.
 * Survives kernel panic because each change is fsync'ed to disk. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
  char prev[64] = {0};
  int out = open("/data/local/tmp/bootid_seen.txt",
                 O_WRONLY | O_CREAT | O_TRUNC | O_SYNC, 0644);
  if (out < 0) return 1;
  for (;;) {
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
    if (fd >= 0) {
      char buf[64];
      memset(buf, 0, sizeof(buf));
      int n = read(fd, buf, sizeof(buf) - 1);
      close(fd);
      if (n > 0) {
        buf[strcspn(buf, "\n")] = 0;
        if (strcmp(buf, prev) != 0) {
          strncpy(prev, buf, sizeof(prev) - 1);
          char line[128];
          int m = snprintf(line, sizeof(line), "%s\n", buf);
          if (m > 0) {
            ssize_t w = write(out, line, (size_t)m);
            (void)w;
            fsync(out);
          }
        }
      }
    }
  }
  return 0;
}
