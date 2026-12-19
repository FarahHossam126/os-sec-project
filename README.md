# confined_d: privilege drop + seccomp + AppArmor

```sh
sudo apt install libseccomp-dev apparmor apparmor-utils gcc make strace
make              # builds confined_d and run_tests (-Wall -Wextra -Werror)
sudo make test    # creates user confd, loads the AppArmor profile (enforce), runs all tests
./confined_d -p 9000                  # run as root; it confines itself before accept()
```

Test-only switches: `--no-privdrop`, `--no-seccomp`, `--no-mac`, `--probe NAME`.
Files: `confined_d.c`, `confine.c`, `policy/`, `syscalls.md`, `tests/`, `harness/`, `Report.pdf`, `BONUS.md`.
Use a VM, not your host.
