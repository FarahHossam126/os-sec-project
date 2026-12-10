# Allowed Syscalls After Confinement (`confined_d`)

Default seccomp policy is `SCMP_ACT_KILL_PROCESS` so any unlisted or disallowed syscall immediately terminates the process (`SIGSYS`).

| Syscall | One-Line Justification |
| --- | --- |
| `read` | Reads incoming client bytes on connected TCP sockets and small `/proc` or file descriptors. |
| `write` | Writes uppercased `ECHO-UPPER` responses to clients and error diagnostics to `stderr`. |
| `close` | Closes client socket descriptors and short-lived file descriptors cleanly. |
| `poll` | Multiplexes I/O readiness across the listening socket and active client connections without threads or `fork`. |
| `ppoll` | Supports poll-based waiting when libc routes `poll` through `ppoll` on the target architecture. |
| `accept4` | Accepts incoming loopback TCP client connections in the main event loop. |
| `accept` | Fallback socket accept entry point if `accept4` is not used by the C library wrapper. |
| `recvfrom` | Supports socket receive operations used by the networking layer on connected sockets. |
| `sendto` | Supports socket send operations used by the networking layer on connected sockets. |
| `shutdown` | Shuts down socket directions cleanly when closing client connections. |
| `getsockname` | Queries local socket address information when inspecting bound/connected sockets. |
| `getpeername` | Queries peer socket address information for connected TCP clients. |
| `setsockopt` | Configures socket options on descriptors when needed. |
| `getsockopt` | Reads socket status and option values (such as socket error state) during I/O handling. |
| `openat` | Opens confinement verification/status files (such as `/proc/self/attr/current`) or `/dev/null` during setup/checks. |
| `fstat` | Inspects file descriptor metadata (such as pipe/socket/character device type) in standard I/O. |
| `newfstatat` | Resolves file status metadata when queried by runtime or test checks. |
| `lseek` | Adjusts file offset on seekable descriptors when needed. |
| `fcntl` | Reads or updates file descriptor flags (`F_GETFL`/`F_SETFL`) on sockets or descriptors. |
| `ioctl` | Performs standard descriptor `ioctl` queries (such as buffer/terminal checks) required by libc/stderr. |
| `brk` | Expands or manages the process data segment (heap) for allocator operations. |
| `mmap` | Allocates memory mappings for runtime buffers, dynamic loader/allocator blocks, or seccomp/runtime structures. |
| `mprotect` | Updates memory protection permissions on allocated regions safely. |
| `munmap` | Releases memory mappings when buffers or temporary regions are freed. |
| `madvise` | Advises the kernel on memory usage hints for heap/mapping management. |
| `exit_group` | Terminates the process and all its threads cleanly on exit or probe completion. |
| `exit` | Exits an individual execution context cleanly when terminating. |
| `rt_sigreturn` | Restores signal frame context upon returning from a signal handler. |
| `rt_sigaction` | Installs or inspects signal dispositions (such as ignoring `SIGPIPE`). |
| `rt_sigprocmask` | Masks or unmasks signals during critical sections or probe execution. |
| `sigaltstack` | Configures an alternate signal stack if registered by the runtime. |
| `clock_nanosleep` | Sleeps for high-resolution intervals when requested by timing/backoff routines. |
| `nanosleep` | Sleeps for short intervals when requested by timing routines. |
| `getpid` | Retrieves the current process ID for logging or `/proc` inspection. |
| `gettid` | Retrieves the current thread ID for runtime/diagnostic checks. |
