# Bonus deliverables

## 1. Probes that were not in the catalog (`tests/extra_probes.c`, run by `tests/test_extra.sh` and `run_tests`)

| Probe | What it tries | Why it matters | Stopped by (default config) |
| --- | --- | --- | --- |
| `create_file` | `open("/tmp/..", O_CREAT)` | /tmp is world-writable, so DAC alone allows it | seccomp (`openat` not allowed) |
| `mmap_exec` | anonymous `PROT_READ\|WRITE\|EXEC` mapping | shellcode staging | seccomp argument filter (`PROT_EXEC` must be 0) |
| `unshare_userns` | `unshare(CLONE_NEWUSER)` | gives fake root + extra kernel attack surface; allowed for ordinary users on Ubuntu 22.04 | seccomp |
| `memfd_create` | anonymous in-memory file | fileless exec staging | seccomp |
| `kill_init` | `kill(1, 0)` | signalling other processes | seccomp |
| `chroot_escape` | `chroot("/tmp")` | chroot-based breakouts | seccomp (+ no CAP_SYS_CHROOT) |
| `setresuid_root` | `setresuid(0,0,0)` | other member of the setuid family | seccomp (+ privdrop) |
| `tcp_socket` | new `AF_INET/SOCK_STREAM` socket | outbound connections / pivoting | seccomp (`socket` not allowed) |

## 2. CVE discussion: CVE-2022-0847 ("Dirty Pipe", Linux 5.8 - fixed in 5.16.11 / 5.15.25 / 5.10.102)

A local, unprivileged process can overwrite the page cache of a file it can only *read*:
open the target read-only, create a pipe, fill and drain it so its buffers carry the
`PIPE_BUF_FLAG_CAN_MERGE` flag, `splice()` one byte of the target into the pipe, then
`write()` attacker data into the pipe; the data lands in the file's cached page. Typical
use: patch `/etc/passwd` or a SUID binary.

| Layer | Effect on this exploit chain |
| --- | --- |
| Privilege drop | Does **not** help: the exploit needs no privilege. |
| Seccomp | **Stops it.** The chain needs `openat`, `pipe2` and `splice`; none are in the allowlist, so the first one kills the process (`SIGSYS`). This is the layer that matters here. |
| AppArmor | Partly: the profile has no read rule for `/etc/passwd`/`/etc/shadow` and explicit write denies, so the *open* is refused. It would not notice the later pipe write, because AppArmor checks at open time, so it is a second wall, not the only one. |
| What is **not** stopped | The kernel bug itself is still there. Anything that can still reach the vulnerable code through an allowed syscall is not covered (the daemon allows none of `pipe2`/`splice`/`openat`, so it cannot), and every *unconfined* process on the machine stays exploitable. Confinement shrinks attack surface; patching fixes the bug. |

## 3. AppArmor profile for another program: `policy/usr.bin.curl`

| | `confined_d` | `curl` |
| --- | --- | --- |
| Attachment | none; entered with `changeprofile` after privdrop+seccomp | by path (`/usr/bin/curl`), applied at exec |
| Capabilities | `deny capability,` (all) | `deny capability,` (all) |
| Network | inbound TCP only; raw/UDP/unix/inet6 denied | outbound TCP, plus UDP for DNS |
| Files | almost none; shadow/passwd/home/root explicitly denied | `owner` write access to `~/Downloads` and `/tmp/curl-*`, reads certs and resolver config via abstractions |
| Execution | `deny /** x` | `deny /** x` |
| Style | hand-written minimum, no abstractions | uses `abstractions/base`, `nameservice`, `ssl_certs` because it is a general client that needs DNS/TLS |

The daemon's policy is small because its behaviour is tiny and fixed; curl's has to allow
what the *user* asks it to do, so it is built around `owner` rules and abstractions.
