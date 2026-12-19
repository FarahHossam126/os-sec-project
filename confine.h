#ifndef CONFINE_H
#define CONFINE_H
#include <stdbool.h>
#include <sys/types.h>

struct confine_opts {
    const char *user;      /* unprivileged account, default "confd" */
    int listen_fd;         /* the already-bound listening socket */
    bool no_privdrop;      /* test-only switches */
    bool no_seccomp;
    bool no_mac;
};

/* Applies, in the order required by the assignment:
 *   open policy-visible files (as root) -> privdrop -> NO_NEW_PRIVS ->
 *   seccomp -> MAC (AppArmor changeprofile).
 * Aborts on any failure (fail closed). */
void confine(const struct confine_opts *o);

#endif
