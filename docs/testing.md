# Testing

## Commands

```sh
cargo test                                   # this system's module's tests
cargo test --no-default-features             # the same, without the delay-load hook
cargo clippy --all-targets -- -D warnings    # and again with --no-default-features
cargo fmt --check
python3 scripts/sanity.py unsafe             # `unsafe` only where lib.rs allows it, each file in soundness.md
python3 scripts/sanity.py tests              # the integration tests are one binary, tests/it/
python3 scripts/sanity.py numerics           # integer overflow is spelled out
```

What each operating system's tests check, by `sunaba_probe` from inside a real sandbox and from outside it, is in [`soundness.md`](soundness.md)'s "What the tests check, and don't". Linux's chroot tests run a child as `Namespaces::keeping_chroot` starts one, by util-linux's `unshare` and `setpriv`: on a machine that doesn't let a process without privileges make a user namespace (Ubuntu's AppArmor, by default) they pass without trying. To run them there:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## CI

`.github/workflows/ci.yml`, on every push and pull request, and once a day (a new runner image or a new version of a dependency can break what no commit changed): on `ubuntu-latest`, `macos-latest` and `windows-latest`, the tests and clippy (`-D warnings`), and on Windows both again without the default features (the delay-load hook is Windows's alone); `cargo fmt --check` and `sanity.py` once, on Linux. The Linux job allows user namespaces first, so that the chroot tests run. The Windows runner's user is an administrator with UAC turned off, whose token's default DACL is neither an ordinary user's nor an elevated one's: the administrators, the system and the logon session, and not the user (an ordinary user's has the user, the system and the logon session; an elevated one's no logon session). So CI checks that the lockdown default DACL takes the logon session's entry out and grants the user, which an elevated shell can't; a machine of an ordinary user's checks the first again.

## What the tests can't hold

Each row: what isn't held by a test, why, what holds it instead, and what to do about it later. A mutation test that no test catches is here too, as an equivalent mutation or as one of these.

### Held by review

| What | Why no test | Held by | Later |
| --- | --- | --- | --- |
| The `SIGSYS` handler does only async-signal-safe things (no allocation, no lock) and never returns (`linux/sigsys.rs`) | Breaking it is mostly harmless: it hangs only when a call is refused while another thread holds the allocator's lock | Review, by `soundness.md`'s "Reviewing a change" | A sanitizer or a static check of what the handler calls |
| `Namespaces::enter` allocates nothing and takes no lock between a fork and an exec | As above: it goes wrong only when another thread held a lock at the fork | Review | As above |
| Linux: a `multi_threaded` policy's entry when the kernel refuses to sync the threads (another thread installed a filter of its own first): `Error::Seccomp`, with none of that filter on any thread | The probe's threads install no filter of their own, and a program under a sandbox has no reason to | Review; the kernel installs a `SECCOMP_FILTER_FLAG_TSYNC` filter on all threads or none | An attempt in which the earlier thread installs a filter, if a policy is ever entered where one might |
| A kernel without Landlock, or with it turned off (`Error::NoLandlock`); the best-effort Landlock restrictions; architectures other than x86-64 | It needs such a kernel or machine; the best-effort ones are behind system calls the tests' policy refuses anyway | Review | A runner of another architecture, when there is one |
| macOS: operations a profile could allow that the probe has no attempt for (NVRAM, distributed notifications, `process-exec` of an allowed path keeping the profile) | The probe tries files, sockets, processes, signals, Mach services, IOKit user clients, `sysctl`s and shared memory | Review | An attempt for each, when a policy allows one |
| Windows: what a sandboxed process can't read back: the transaction manager turned off, the job's user interface restrictions, DEP, SEHOP, heap termination, ASLR | The system gives no account of the first; the second needs win32k's calls, which the process has turned off; the rest are on in any 64-bit process or have no account to read | Review; the words given to the system have a unit test (`a_policy_asks_for_every_mitigation_but_what_it_was_told_to_allow`) | When a way to read one is found |
| Windows: two of `lower`'s: DLLs looked for only in the system's directories and the program's, and strict handle checks | The first needs a DLL of the same name in the working directory, to see it isn't loaded; a process in an app container has the second anyway (removing the line changes nothing) | Review | The first as an attempt of `sunaba_probe` |
| Windows: a thread that can't give the initial token back ends the process (`InitialTokenHere`'s drop); a copy of the token's handle that can't be made is an error and no process starts (`Command::spawn`) | Neither call fails for a thread or a handle that is there | Review | Nothing |
| Windows: a closed handle to the security device (`\Device\KsecDD`) has its slot filled by a copy of the event (`windows/handles.rs`'s `fill`), and the three things the closer does for a process unlike the tests': taking off protection from closing, not asking a pipe's name, keeping the thread on one processor from the close to the copy (`close_and_fill`, `Asker::name`) | A handle's value differs from one process to the next: the tests see that the device is gone and how many copies there are, not where they are; the tests' processes have no protected handle, no pipe a read waits on, and no thread moved meanwhile, so removing any of the three changes nothing they see | Review, against Chromium's `HandleCloserAgent::AttemptToStuffHandleSlot` | Nothing |
| Windows: two guards of a start, and the hook's other message: parameters shorter than where `LoaderThreads` is aren't written and the start is an error (`one_loader_thread`); a DLL that loads without the function asked for is said to have no such function (`delay_load_failed`) | The first needs a Windows whose structure changed; the second a system DLL without a function. A wrong offset for `LoaderThreads` keeps the process from starting, which the tests see, but not that this check stopped it | Review | Run the tests on each new version of Windows supported, and machopo's `renderer_sandbox_windows` |
| Windows: what module tampering protection does (`creation2::MODULE_TAMPERING_PROTECTION`, on only with Microsoft-signed DLLs alone); a start that can't write `pShimData` fails (`no_app_shim`); an x64 executable emulated on ARM64 isn't written (`emulated`) | The system gives no account of the first, and seeing it needs software that changes an executable's imports; a suspended process's handle has every right, so the write doesn't fail; the tests' machines run x64 natively | Review; the word given to the system has a unit test (as above), the zero written has `a_process_under_the_policy_is_given_no_compatibility_shim`, and the two conditions for emulation were caught by mutation tests | A manual check on a machine with such software; the tests on an ARM64 Windows (a runner of one) |
| Windows: `Command::spawn` is an error, and no process starts, when the system has no `CreateAppContainerToken` or refuses an attribute | It needs such a Windows | Review; `a_program_that_isnt_there_starts_nothing` sees the same path (an error and no process) | Run the tests on each new version of Windows supported |
| Windows: the failure hook's line (`__pfnDliFailureHook2`), and a build without the `delay-load-hook` feature defining no hook | `sunaba_probe` loads nothing on first use after lowering; a variable not defined can only be seen not to clash | A program's tests that delay-load and see the line (machopo's `renderer_sandbox_windows`); without the feature, the build and clippy | Nothing |
| Windows: `User32::load` restricts loading `user32.dll` to System32 (`LOAD_LIBRARY_SEARCH_SYSTEM32`), frees the module on a missing export, and `CloseWindowStation` runs on a failed desktop creation (`User32::load`, `make_alternate_desktop`) | Testing the first needs a fake `user32.dll` planted in the binary's directory; the others need a system `user32.dll` missing an export or refusing `CreateDesktopW` | Review; `sunaba_probe` has no `/DELAYLOAD` and starts with win32k turned off, proving linking `sunaba` doesn't import `user32.dll`, and the window station unit test and desktop integration tests exercise the loaded functions | Nothing |
| Windows: the console path of the standard streams | The tests' streams are pipes | Review; machopo's renderer started from a real console was checked by hand once (2026-11-26, Windows 11) | A test that opens a console |
| Windows 10 | The tests' machines and CI run Windows 11 (and Server) | Review | Nothing until it is supported |

### Checked by hand only

| What | Why no test | Held by | Later |
| --- | --- | --- | --- |
| Windows: the other desktop keeps a process that reached win32k off it (`make_alternate_desktop`: no security descriptor of its own, so its DACL is the starter's token's default DACL, with no app container in it) | It needs a process allowed win32k and on that desktop, and the crate never puts one there | 2026-11-27, Windows 11, a program written to probe it: a process allowed win32k doesn't start on a desktop with the default DACL (`0xC0000142`: `user32` can't connect), and does on one with the starter's DACL copied | Probe again on a change to the desktop's DACL or to `allow_win32k` |

### Held by a starter's tests

| What | Why not here | Held by |
| --- | --- | --- |
| Linux: a child in user and network namespaces other than its starter's (loopback alone, no capability, the same user), and `Namespaces::available` saying no where the machine forbids them | It takes a starter that starts a real child in them, and a namespace whose processes may make none | machopo's `renderer_sandbox::` tests (`a_renderer_process_goes_without_namespaces_where_the_machine_forbids_them` for the second) |

### Equivalent mutations

Breaking these changes nothing; written here so they aren't chased again.

- macOS's `environment` (`macos.rs`) not cutting the buffer to how much `sysctl` said it wrote: the buffer is the size the same `sysctl` answered first, what the kernel didn't write is zeroes, and the parsing stops at the empty string after the environment, before them. It is cut so that only what the kernel gave is parsed.
- Windows's `environment` (`windows.rs`) not checking that `ReadProcessMemory` read the whole length: a short read is already a failure (`ERROR_PARTIAL_COPY`), and a success read all of it. It is checked so that what wasn't read is never taken for the environment, whatever the call says.
