#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");
    if (pw->pw_uid == 0 || pw->pw_gid == 0)
        die_msg("target user must not be root");

    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(pw->pw_gid) != 0) die("setgid");
    if (setuid(pw->pw_uid) != 0) die("setuid");

    /* Must NOT be able to regain root privileges */
    if (setuid(0) == 0 || setgid(0) == 0)
        die_msg("privilege drop is reversible");

    uid_t ruid = 0, euid = 0, suid = 0;
    gid_t rgid = 0, egid = 0, sgid = 0;
    if (getresuid(&ruid, &euid, &suid) != 0) die("getresuid");
    if (getresgid(&rgid, &egid, &sgid) != 0) die("getresgid");

    if (ruid == 0 || euid == 0 || suid == 0 ||
        rgid == 0 || egid == 0 || sgid == 0)
        die_msg("saved or active root ID remains");
}

static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("prctl(PR_SET_NO_NEW_PRIVS)");
}

static void allow_syscall(scmp_filter_ctx ctx, int nr)
{
    if (nr >= 0 && seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0) != 0)
        die("seccomp_rule_add");
}

static void install_seccomp(void)
{
    /* Default-deny with SCMP_ACT_KILL_PROCESS so forbidden syscalls
       terminate immediately with SIGSYS and cannot continue execution. */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    /* Core I/O, polling, and socket operations needed after confinement */
    allow_syscall(ctx, SCMP_SYS(read));
    allow_syscall(ctx, SCMP_SYS(write));
    allow_syscall(ctx, SCMP_SYS(close));
    allow_syscall(ctx, SCMP_SYS(poll));
#ifdef __NR_ppoll
    allow_syscall(ctx, SCMP_SYS(ppoll));
#endif
#ifdef __NR_accept4
    allow_syscall(ctx, SCMP_SYS(accept4));
#endif
    allow_syscall(ctx, SCMP_SYS(accept));
    allow_syscall(ctx, SCMP_SYS(recvfrom));
    allow_syscall(ctx, SCMP_SYS(sendto));
    allow_syscall(ctx, SCMP_SYS(shutdown));
    allow_syscall(ctx, SCMP_SYS(getsockname));
    allow_syscall(ctx, SCMP_SYS(getpeername));
    allow_syscall(ctx, SCMP_SYS(setsockopt));
    allow_syscall(ctx, SCMP_SYS(getsockopt));

    /* File descriptors / /proc / /sys / /dev checks */
    allow_syscall(ctx, SCMP_SYS(openat));
    allow_syscall(ctx, SCMP_SYS(fstat));
#ifdef __NR_newfstatat
    allow_syscall(ctx, SCMP_SYS(newfstatat));
#endif
    allow_syscall(ctx, SCMP_SYS(lseek));
    allow_syscall(ctx, SCMP_SYS(fcntl));
    allow_syscall(ctx, SCMP_SYS(ioctl));

    /* Memory management and process lifecycle */
    allow_syscall(ctx, SCMP_SYS(brk));
    allow_syscall(ctx, SCMP_SYS(mmap));
    allow_syscall(ctx, SCMP_SYS(mprotect));
    allow_syscall(ctx, SCMP_SYS(munmap));
    allow_syscall(ctx, SCMP_SYS(madvise));
    allow_syscall(ctx, SCMP_SYS(exit_group));
    allow_syscall(ctx, SCMP_SYS(exit));
    allow_syscall(ctx, SCMP_SYS(rt_sigreturn));
    allow_syscall(ctx, SCMP_SYS(rt_sigaction));
    allow_syscall(ctx, SCMP_SYS(rt_sigprocmask));
    allow_syscall(ctx, SCMP_SYS(sigaltstack));
    allow_syscall(ctx, SCMP_SYS(clock_nanosleep));
    allow_syscall(ctx, SCMP_SYS(nanosleep));
    allow_syscall(ctx, SCMP_SYS(getpid));
    allow_syscall(ctx, SCMP_SYS(gettid));

    if (seccomp_load(ctx) != 0) {
        seccomp_release(ctx);
        die("seccomp_load");
    }
    seccomp_release(ctx);
}

static void enter_mac(void)
{
    /* Verify AppArmor is active and process is not in unconfined mode.
       If a profile is already attached via exec/policy, /proc/self/attr/current
       will not be "unconfined". */
    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd < 0)
        die("open /proc/self/attr/current");

    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        die_msg("empty AppArmor current attribute");

    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }

    if (strcmp(buf, "unconfined") == 0 || strstr(buf, "unconfined") != NULL)
        die_msg("AppArmor label is unconfined; load confined_d profile in enforce mode");
}

void confine(const struct confine_opts *o)
{
    if (!o) die_msg("null confine options");
    if (!o->no_privdrop) drop_privileges(o->user ? o->user : "confd");
    set_no_new_privs();
    if (!o->no_seccomp) install_seccomp();
    if (!o->no_mac) enter_mac();
}
