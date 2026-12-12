/*
 * sigframe_probe — zero-risk layout check for the rt_sigreturn stamping plan.
 * Installs a SA_SIGINFO handler, raises SIGUSR1, and reads the FPSIMD record
 * head out of the ucontext the kernel passes. Expects magic 0x46508001 and
 * size 0x210 at uc+0x1d0 / uc+0x1d4, and touches uc+0x2e0 (vregs[16]).
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile int g_magic_ok;
static volatile int g_size_ok;
static volatile uint32_t g_magic, g_size;

static void handler(int sig, siginfo_t *si, void *ucp) {
  (void)sig;
  (void)si;
  unsigned char *uc = (unsigned char *)ucp;
  g_magic = *(uint32_t *)(uc + 0x1d0);
  g_size = *(uint32_t *)(uc + 0x1d4);
  g_magic_ok = (g_magic == 0x46508001u);
  g_size_ok = (g_size == 0x210u);
  /* touch vregs[16..20] (the fake-waiter slot) to prove it is writable */
  volatile unsigned char *p = uc + 0x2e0;
  for (int i = 0; i < 0x50; i++) p[i] = (unsigned char)(0x40 + i);
}

int main(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGUSR1, &sa, NULL) != 0) {
    perror("sigaction");
    return 2;
  }
  if (raise(SIGUSR1) != 0) {
    perror("raise");
    return 3;
  }
  printf("uc_checked=1 magic=0x%08x size=0x%08x magic_ok=%d size_ok=%d\n",
         g_magic, g_size, g_magic_ok, g_size_ok);
  if (g_magic_ok && g_size_ok) {
    printf("LAYOUT OK: fake waiter goes at uc+0x2e0\n");
    return 0;
  }
  printf("LAYOUT MISMATCH: expected magic=0x46508001 size=0x210\n");
  return 1;
}
