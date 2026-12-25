#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define KGSL_IOC_TYPE 0x09
#define KGSL_PROP_DEVICE_INFO 0x1
#define KGSL_PROP_VERSION 0x8
#define KGSL_MEMFLAGS_USE_CPU_MAP 0x10000000ULL

struct kgsl_device_getproperty {
    unsigned int type;
    void *value;
    size_t sizebytes;
};

struct kgsl_version {
    unsigned int drv_major;
    unsigned int drv_minor;
    unsigned int dev_major;
    unsigned int dev_minor;
};

struct kgsl_devinfo {
    unsigned int device_id;
    unsigned int chip_id;
    unsigned int mmu_enabled;
    unsigned long gmem_gpubaseaddr;
    unsigned int gpu_id;
    size_t gmem_sizebytes;
};

struct kgsl_gpuobj_alloc {
    uint64_t size;
    uint64_t flags;
    uint64_t va_len;
    uint64_t mmapsize;
    unsigned int id;
    unsigned int metadata_len;
    uint64_t metadata;
};

struct kgsl_gpuobj_free {
    uint64_t flags;
    uint64_t priv;
    unsigned int id;
    unsigned int type;
    unsigned int len;
};

struct kgsl_gpuobj_info {
    uint64_t gpuaddr;
    uint64_t flags;
    uint64_t size;
    uint64_t va_len;
    uint64_t va_addr;
    unsigned int id;
};

#define IOCTL_KGSL_DEVICE_GETPROPERTY \
    _IOWR(KGSL_IOC_TYPE, 0x2, struct kgsl_device_getproperty)
#define IOCTL_KGSL_GPUOBJ_ALLOC \
    _IOWR(KGSL_IOC_TYPE, 0x45, struct kgsl_gpuobj_alloc)
#define IOCTL_KGSL_GPUOBJ_FREE \
    _IOW(KGSL_IOC_TYPE, 0x46, struct kgsl_gpuobj_free)
#define IOCTL_KGSL_GPUOBJ_INFO \
    _IOWR(KGSL_IOC_TYPE, 0x47, struct kgsl_gpuobj_info)

_Static_assert(sizeof(struct kgsl_device_getproperty) == 24,
               "kgsl_device_getproperty ABI mismatch");
_Static_assert(sizeof(struct kgsl_devinfo) == 40,
               "kgsl_devinfo ABI mismatch");
_Static_assert(sizeof(struct kgsl_gpuobj_alloc) == 48,
               "kgsl_gpuobj_alloc ABI mismatch");
_Static_assert(sizeof(struct kgsl_gpuobj_free) == 32,
               "kgsl_gpuobj_free ABI mismatch");
_Static_assert(sizeof(struct kgsl_gpuobj_info) == 48,
               "kgsl_gpuobj_info ABI mismatch");

static void show_ret(const char *label, int ret)
{
    if (ret < 0)
        printf("%s: ret=%d errno=%d (%s)\n", label, ret, errno, strerror(errno));
    else
        printf("%s: ret=%d\n", label, ret);
}

static int get_prop(int fd, unsigned int type, void *value, size_t size)
{
    struct kgsl_device_getproperty prop = {
        .type = type,
        .value = value,
        .sizebytes = size,
    };
    int ret = ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &prop);
    return ret;
}

int main(void)
{
    int fd;
    int ret;
    int failures = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    printf("uid=%d gid=%d kgsl_probe_readonly=1\n", getuid(), getgid());

    fd = open("/dev/kgsl-3d0", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("open: FAIL errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    printf("open: OK fd=%d\n", fd);

    struct kgsl_version ver;
    memset(&ver, 0, sizeof(ver));
    errno = 0;
    ret = get_prop(fd, KGSL_PROP_VERSION, &ver, sizeof(ver));
    if (ret < 0) {
        show_ret("getprop_version", ret);
        ++failures;
    } else {
        printf("getprop_version: OK drv=%u.%u dev=%u.%u\n",
               ver.drv_major, ver.drv_minor, ver.dev_major, ver.dev_minor);
    }

    struct kgsl_devinfo devinfo;
    memset(&devinfo, 0, sizeof(devinfo));
    errno = 0;
    ret = get_prop(fd, KGSL_PROP_DEVICE_INFO, &devinfo, sizeof(devinfo));
    if (ret < 0) {
        show_ret("getprop_device_info", ret);
        ++failures;
    } else {
        printf("getprop_device_info: OK device_id=%u chip_id=0x%x mmu=%u "
               "gmem_gpubaseaddr=0x%lx gpu_id=%u gmem_size=%zu\n",
               devinfo.device_id, devinfo.chip_id, devinfo.mmu_enabled,
               devinfo.gmem_gpubaseaddr, devinfo.gpu_id,
               devinfo.gmem_sizebytes);
    }

    struct kgsl_gpuobj_alloc alloc;
    memset(&alloc, 0, sizeof(alloc));
    alloc.size = 4096;
    alloc.flags = KGSL_MEMFLAGS_USE_CPU_MAP;
    errno = 0;
    ret = ioctl(fd, IOCTL_KGSL_GPUOBJ_ALLOC, &alloc);
    if (ret < 0) {
        show_ret("gpuobj_alloc", ret);
        ++failures;
    } else {
        printf("gpuobj_alloc: OK id=%u mmapsize=%" PRIu64 "\n",
               alloc.id, alloc.mmapsize);

        void *mapping = MAP_FAILED;
        if (alloc.mmapsize != 0) {
            errno = 0;
            mapping = mmap(NULL, alloc.mmapsize, PROT_READ | PROT_WRITE,
                           MAP_SHARED, fd, (off_t)alloc.id << 12);
            if (mapping == MAP_FAILED) {
                printf("mmap: FAIL errno=%d (%s)\n", errno, strerror(errno));
                ++failures;
            } else {
                printf("mmap: OK addr=%p size=%" PRIu64 "\n",
                       mapping, alloc.mmapsize);
            }
        } else {
            printf("mmap: skipped (mmapsize=0)\n");
        }

        struct kgsl_gpuobj_info info;
        memset(&info, 0, sizeof(info));
        info.id = alloc.id;
        errno = 0;
        ret = ioctl(fd, IOCTL_KGSL_GPUOBJ_INFO, &info);
        if (ret < 0) {
            show_ret("gpuobj_info", ret);
            ++failures;
        } else {
            printf("gpuobj_info: OK gpuaddr=0x%016" PRIx64
                   " flags=0x%016" PRIx64 " size=%" PRIu64
                   " va_len=%" PRIu64 " va_addr=0x%016" PRIx64 "\n",
                   info.gpuaddr, info.flags, info.size, info.va_len,
                   info.va_addr);
            if (info.gpuaddr >= 0x100000000ULL)
                printf("gpuaddr_above_4gb=1\n");
            else
                printf("gpuaddr_above_4gb=0\n");
        }

        if (mapping != MAP_FAILED)
            munmap(mapping, alloc.mmapsize);

        struct kgsl_gpuobj_free free_req;
        memset(&free_req, 0, sizeof(free_req));
        free_req.id = alloc.id;
        errno = 0;
        ret = ioctl(fd, IOCTL_KGSL_GPUOBJ_FREE, &free_req);
        if (ret < 0) {
            show_ret("gpuobj_free", ret);
            ++failures;
        } else {
            printf("gpuobj_free: OK id=%u\n", alloc.id);
        }
    }

    close(fd);
    printf("probe_done failures=%d\n", failures);
    return failures == 0 ? 0 : 2;
}
