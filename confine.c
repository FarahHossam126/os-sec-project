#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

#ifndef MAC_ATTR_PATH
#define MAC_ATTR_PATH "/proc/self/attr/current"
#endif
#define MAC_PROFILE "confined_d"

/* ---------------------------------------------------------------- 4+5 */
static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");
    if (pw->pw_uid == 0 || pw->pw_gid == 0)
        die_msg("target user must not be root");

    /* Order matters: setgroups and setgid need CAP_SETGID, which we lose
     * the moment setuid() succeeds. */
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

/* ------------------------------------------------------------------ 6 */
static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("prctl(PR_SET_NO_NEW_PRIVS)");
}

/* ------------------------------------------------------------------ 7 */
static void allow(scmp_filter_ctx ctx, const char *name,
                  unsigned int argc, struct scmp_arg_cmp a)
{
    int nr = seccomp_syscall_resolve_name(name);
    if (nr < 0) return;                       /* not present on this arch */
    int rc = argc ? seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 1, a)
                  : seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0);
    if (rc != 0) { errno = -rc; die(name); }
}
#define ALLOW(ctx, name)          allow((ctx), (name), 0, (struct scmp_arg_cmp){0})
#define ALLOW_ARG(ctx, name, cmp) allow((ctx), (name), 1, (cmp))

static void install_seccomp(int lfd, int mac_fd)
{
    /* KILL_PROCESS: a forbidden syscall means the code is already doing
     * something we never wrote, so we do not let it continue (ERRNO would
     * let an attacker probe for allowed calls and carry on). */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    /* event loop */
    if (seccomp_syscall_resolve_name("poll") >= 0) ALLOW(ctx, "poll");
    else                                           ALLOW(ctx, "ppoll");
    ALLOW_ARG(ctx, "accept4", SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)lfd));
    ALLOW(ctx, "recvfrom");
    ALLOW(ctx, "sendto");
    ALLOW(ctx, "close");

    /* logging: stderr only */
    ALLOW_ARG(ctx, "write", SCMP_A0(SCMP_CMP_EQ, 2));

    /* MAC step: one write + one pread on the pre-opened attr fd */
    if (mac_fd >= 0) {
        ALLOW_ARG(ctx, "write",   SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_fd));
        ALLOW_ARG(ctx, "pread64", SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_fd));
    }

    /* memory: never executable (W^X) */
    ALLOW(ctx, "brk");
    ALLOW(ctx, "munmap");
    ALLOW_ARG(ctx, "mmap",     SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));
    ALLOW_ARG(ctx, "mmap2",    SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));
    ALLOW_ARG(ctx, "mprotect", SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));

    /* exit */
    ALLOW(ctx, "exit_group");
    ALLOW(ctx, "rt_sigreturn");

    if (seccomp_load(ctx) != 0) {
        seccomp_release(ctx);
        die("seccomp_load");
    }
    seccomp_release(ctx);
}

/* ------------------------------------------------------------------ 8 */
/* Open as root, before the drop (startup step 3), so that no open()/openat
 * is needed once seccomp is loaded. */
static int mac_open(void)
{
    int fd = open(MAC_ATTR_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) die("open " MAC_ATTR_PATH " (is AppArmor enabled?)");
    return fd;
}

/* We switch profile *after* the privilege drop (changeprofile), so the
 * profile never needs CAP_SETUID/CAP_SETGID and can say "deny capability". */
static void enter_mac(int fd)
{
    static const char cmd[] = "changeprofile " MAC_PROFILE;
    ssize_t n = write(fd, cmd, sizeof cmd - 1);
    if (n != (ssize_t)(sizeof cmd - 1))
        die("changeprofile " MAC_PROFILE " (profile loaded?)");

    char buf[256];
    n = pread(fd, buf, sizeof buf - 1, 0);
    if (n <= 0) die_msg("cannot read back AppArmor label");
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' '))
        buf[--n] = '\0';

    /* expect "confined_d (enforce)" */
    if (strncmp(buf, MAC_PROFILE, strlen(MAC_PROFILE)) != 0 ||
        strstr(buf, "(enforce)") == NULL)
        die_msg("AppArmor label is not confined_d in enforce mode");

    close(fd);
}

void confine(const struct confine_opts *o)
{
    if (!o) die_msg("null confine options");

    int mac_fd = -1;
    if (!o->no_mac) mac_fd = mac_open();                      /* 3 */
    if (!o->no_privdrop)
        drop_privileges(o->user ? o->user : "confd");         /* 4, 5 */
    set_no_new_privs();                                       /* 6 */
    if (!o->no_seccomp) install_seccomp(o->listen_fd, mac_fd);/* 7 */
    if (!o->no_mac) enter_mac(mac_fd);                        /* 8 */
}
