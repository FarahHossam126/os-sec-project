#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "extra_probes.h"

/* Every probe below uses the raw syscall (or the plain libc wrapper) once and
 * reports ALLOWED only if the kernel actually let it happen. */
const char *const extra_probe_names[] = {
    "create_file",     /* write a new file in a world-writable dir  */
    "mmap_exec",       /* anonymous RWX mapping (shellcode staging) */
    "unshare_userns",  /* new user namespace: classic escape vector */
    "memfd_create",    /* fileless-exec staging area                */
    "kill_init",       /* signal another process (pid 1)            */
    "chroot_escape",   /* chroot(2)                                 */
    "setresuid_root",  /* setresuid(0,0,0): other setuid-family call */
    "tcp_socket",      /* brand-new outbound-capable TCP socket     */
    NULL
};

probe_result run_extra_probe(const char *n)
{
    if (!strcmp(n, "create_file")) {
        int fd = open("/tmp/confined_d_probe_file", O_CREAT | O_WRONLY, 0600);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        unlink("/tmp/confined_d_probe_file");
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "mmap_exec")) {
        void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return PROBE_BLOCKED;
        munmap(p, 4096);
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "unshare_userns"))
        return syscall(SYS_unshare, CLONE_NEWUSER) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    if (!strcmp(n, "memfd_create")) {
        long fd = syscall(SYS_memfd_create, "x", 0);
        if (fd < 0) return PROBE_BLOCKED;
        close((int)fd);
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "kill_init"))
        return kill(1, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    if (!strcmp(n, "chroot_escape"))
        return chroot("/tmp") == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    if (!strcmp(n, "setresuid_root"))
        return setresuid(0, 0, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    if (!strcmp(n, "tcp_socket")) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }
    return PROBE_ERROR;
}
