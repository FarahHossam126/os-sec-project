# Seccomp allowlist for `confined_d` (applied after privdrop, before MAC)

Default action: **`SCMP_ACT_KILL_PROCESS`** (default-deny). A syscall outside this list
means the code is doing something we never wrote, so the whole process dies with `SIGSYS`
instead of getting `EPERM` and continuing (an `ERRNO` default would let an attacker probe
for allowed calls and keep running). Every entry below was checked against `strace -f`
of the real daemon: nothing else is called after confinement.

| Syscall | Argument filter | Why the daemon needs it |
| --- | --- | --- |
| `poll` (`ppoll` on arches without `poll`) | none | Main event loop: waits for the listener and client sockets. |
| `accept4` | fd == listening socket | Accepts a new client (`SOCK_NONBLOCK\|SOCK_CLOEXEC`). |
| `recvfrom` | none | `recv()` of client bytes. |
| `sendto` | none | `send()` of the uppercased reply (`MSG_NOSIGNAL`). |
| `close` | none | Closes client sockets (EOF, over-long line, error). |
| `write` | fd == 2 | Logging to stderr only. |
| `write` | fd == MAC attr fd | One write of `changeprofile confined_d` (the MAC step runs after seccomp). Only present when MAC is enabled. |
| `pread64` | fd == MAC attr fd | Reads the label back once to verify `confined_d (enforce)`. Only present when MAC is enabled. |
| `brk` | none | libc heap growth. |
| `mmap` / `mmap2` | `PROT_EXEC` bit must be 0 | libc allocator mappings; never executable (W^X). |
| `mprotect` | `PROT_EXEC` bit must be 0 | libc allocator guard pages; can never make memory executable. |
| `munmap` | none | Frees allocator mappings. |
| `exit_group` | none | Normal exit and probe exit code. |
| `rt_sigreturn` | none | Required by the kernel ABI to return from any signal frame (no handler is installed, so it is never used; kept because it cannot do harm and every libc exit path may need it). |

Deliberately **not** allowed: `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`,
`socket`, `connect`, `bind`, `listen`, `open`, `openat`, `creat`, `ptrace`, `mount`,
`umount2`, `chroot`, `unshare`, `setns`, `setuid`/`setgid`/`setresuid`/... , `kill`,
`memfd_create`, `read` (client reads use `recvfrom`), `fcntl`, `ioctl`.
Notably there is no `openat` at all: the MAC attribute file is opened *before* seccomp
(startup step 3), so seccomp alone already stops file access even with MAC and privdrop off.
