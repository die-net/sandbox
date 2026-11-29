# The Linux backend

How the sandbox is built on Linux, and what was tried and dropped. [security-model.md](security-model.md) says what it guarantees and [findings.md](findings.md) says what each part of it fixed.

## bubblewrap

bubblewrap builds the sandbox. It's the setup Flatpak runs every app through, so a reviewer can rely on its record and read only what this package hands it, where a builder of our own would have to be reviewed whole.

- The package needs bubblewrap 0.8.0 or later, from the distribution. The suite passes on 0.12.0, 0.9.0 and 0.8.0.
- It refuses a setuid copy, since bubblewrap's serious past flaws were in its setuid mode.
- `Command` works out the view. `Start` hands bubblewrap every option on a descriptor with `--args`, so pid 1's command line, which any process inside can read, doesn't list them.
- Each bind source is opened by the caller's process and passed as a descriptor with `--bind-fd` or `--ro-bind-fd`. The account's `passwd` and `group` entries go in with `--ro-bind-data`.
- bubblewrap makes new user, mount, pid, IPC and UTS namespaces, and a network namespace unless `NetworkHost` is asked for. It maps the account's uid and gid to the same ids inside, and closes every descriptor it was handed before it starts the command.
- The command follows `--` in bubblewrap's own argv. Putting it inside the `--args` body gives a usage error.

`Command` refuses to run as root. It opens paths and writes the sandbox's `passwd` in the calling process, so a caller that runs as root must switch to the sandbox's uid first.

Two options are left out on purpose, and one is off by default:

- **`--new-session`**, unless `Spec.OwnSession` is set. By default the command stays in its caller's session, which a caller may check a bridge by, and the filter refuses `TIOCSTI` instead. With it, bubblewrap calls `setsid` in pid 1, which `--as-pid-1` makes the first stage, so `Pid` leads the session and every process the command starts is in it (`TestEscapeOwnSession`, on bubblewrap 0.8.0, 0.9.0 and 0.12.0). pid 1 isn't a process group leader, since bubblewrap has a group of its own, so `setsid` can't fail there.
- **`--die-with-parent`.** See [the lifeline](#the-lifeline).
- **`--seccomp`.** The filter refuses calls the first stage makes, so the stage installs it after them.

### Descriptor passthrough

Spike L1 checked that bubblewrap passes unnamed inherited descriptors through to pid 1, which the control socket, the lifeline and `Spec.Files` all rest on. It ran on bubblewrap 0.12.0 on Debian 13, with a throwaway program that played the parent, the stage and the command. All of this held:

- Unnamed descriptors reach pid 1 at their numbers. bubblewrap consumes and closes the `--args` and `--info-fd` descriptors before the exec, so neither reaches pid 1.
- `--info-fd` gives `{"child-pid": N}`, and `N` is pid 1's host pid (`NSpid: N 1`).
- A listener bound inside `--unshare-net` and sent out over a `SOCK_SEQPACKET` socket with `SCM_RIGHTS` reaches the parent, which can accept on it and talk to the command.
- After pid 1 closes its end, the parent reads EOF on the control socket, so bubblewrap's monitor process holds no copy of it.
- The command holds only its own descriptors: no control socket, no lifeline, no info descriptor.
- Closing the lifeline's write end ends pid 1, bubblewrap and the command. So does `kill -9` of the parent, with no `Pdeathsig` anywhere.
- Inside `--unshare-all` the only interface is `lo`. TCP to a public address and to the gateways, and UDP, all fail with `network is unreachable`.

One caveat came out of it. The spike closed descriptors 3 and 4 in pid 1 "to be safe", and by then those numbers were Go's own epoll descriptor, so the runtime crashed with `epollwait on fd 4 failed with 9`. The stage must never close a descriptor by number once Go is running. It marks the inherited ones close-on-exec.

## The view

bubblewrap makes these mounts parent first, so a path bound back under a cover gets its mount point in the cover:

- The host's root, bound recursively and read-only.
- An empty tmpfs over each covered directory, made read-only once the binds inside it are in place. `/dev/null` goes over any other covered path, such as a file or a socket, which nothing can read from or connect to.
- The sandbox's own home and `Write` paths, read-write.
- Its `Read` paths, and the regular files that links in the host's `/etc` lead to under a default cover (such as Ubuntu's `/etc/resolv.conf`), read-only.
- A fresh `/proc`, and bubblewrap's own `/dev` with a new `devpts` instance, made read-only once `/dev/shm` and the stage's binary are mounted in it.
- A writable tmpfs for each of `/tmp`, `/var/tmp` and `/dev/shm`, each holding at most `Spec.ScratchSize` bytes (1 GiB by default), set with bubblewrap's `--size`.
- A `passwd` and `group` with one entry for the sandbox's uid and gid, whose home is its own directory.
- This binary, read-only at `/dev/sandbox-stage`, for the first stage.

Every tmpfs the sandbox can write has a size. The device nodes in `/dev` still work: `null`, `zero`, `full`, `random`, `urandom`, `tty`, `ptmx` with `/dev/pts`, and the `/dev/fd` and `/dev/std*` links.

Memory that isn't a file is outside the limit. `memfd_create` and anonymous shared memory count against no tmpfs, so only a cgroup's `memory.max` bounds them. A caller that needs that limit delegates a cgroup and passes it as `Cmd.CgroupFD` ([usage.md](usage.md#limits)).

The covered paths are:

- Every path the caller names in `Spec.Cover`.
- People's homes: the account's own, each home in `/etc/passwd` that its account owns, and the whole directory where two or more such homes sit side by side, which also hides homes that `/etc/passwd` doesn't list.
- `/home`, `/root`, `/run`, `/tmp`, `/var`, `/mnt`, `/media`, `/dev/shm`, snapper's `/.snapshots`, and an ostree host's `/sysroot`.
- From the host's mount table, every ZFS dataset's `.zfs` directory, and any other mount of a filesystem that shows a covered path somewhere else, such as a bind mount.

A cover inside another is left out when nothing bound between them would show it. A cover at the same path as a bind is left out too, since the bind shows that path whole.

The root is bound whole, rather than a list of what programs need, because a list is what breaks `npx`, `uvx` and toolchains under `/opt`, `/usr/local` or `/nix`. That's safe because file modes still apply inside, and the sandbox's uid owns nothing outside its own directories and the covered ones. It holds only while the account has no supplementary groups, since an unprivileged user namespace keeps them. `Check` warns about any.

## Paths and links

A sandbox's home and `Write` paths are untrusted: an earlier run, or another sandbox that shares the directory, may have changed what is in them. So `Command` and `Start` resolve every path themselves before bubblewrap starts:

- A home or `Write` path must have no link in it at all, since a sandbox that can write a directory on the way could have planted it. That refuses a link the operator made too, such as an ostree host's `/home`. The caller has to pass the real path, and must not resolve the path itself either.
- Any other path is followed through a link only where the link lies outside every directory the sandbox can write.
- The working directory is resolved the same way. It must be the home, a `Write` or `Read` path, or a path no cover hides, so a sandbox never starts in an empty cover.
- A covered path inside a writable directory that has gone missing stops the sandbox from starting, since a sandbox could have moved it away to uncover what it hid.
- No mount may lie inside the home or a `Write` path at all, and the home may not lie inside a `Write` path, since a sandbox that can rename a directory above it can put a link or a new tree there. So every mount point is inside a tmpfs bubblewrap made or a read-only host path, never content a sandbox wrote.
- Each bind source is opened with `openat2` and `RESOLVE_NO_SYMLINKS` and passed as a descriptor. A cover that has become a link since it was resolved stops the sandbox, so nothing swapped in between the check and the mount can redirect it.

## The first stage

bubblewrap doesn't start the command itself. With `--as-pid-1`, it starts this binary again inside as pid 1, holding `CAP_SYS_ADMIN` and `CAP_SETPCAP` from `--cap-add`. That first stage runs before anything untrusted does. Its argv is `/dev/sandbox-stage` alone, and the package's `init` finds it by `DIE_NET_SANDBOX_ROLE=stage` in its environment, which `Start` sets in bubblewrap's, and unsets it before anything else ([usage.md](usage.md#the-binary-runs-again-as-its-own-stage)). The stage:

1. Copies the view into a mount namespace of its own and makes every mount in it private. bubblewrap leaves the view a slave of the host's mounts, so a mount made on the host later would appear inside. Run unprivileged, bubblewrap puts pid 1 in a user namespace nested inside the one that owns the view's mounts, so its capabilities can't change the view.
2. Joins a new, anonymous session keyring, so the sandbox doesn't share the caller's.
3. Drops every capability, its bounding set included, and sets `no_new_privs`, which bubblewrap has already set for itself and everything under it (`main` in `bubblewrap.c`). Both belong to a thread, so it does this on the one thread it has locked, the one that execs next. It also asks to die with bubblewrap's outer process.
4. Execs itself again, with the same argv and `DIE_NET_SANDBOX_ROLE=reaper`. `unshare` moves only the calling thread, which leaves the whole of pid 1 in the new namespace and no process inside in bubblewrap's. The new image starts with that one thread's empty sets, so no thread of pid 1 holds a capability, and neither does the command, even as uid 0 inside. This second run, the reaper, makes itself undumpable, so the command can't open its memory, descriptors or root through `/proc`.
5. Reads its settings from the control socket, the command among them, binds the `Listen` listeners, sets the `Rlimits` (pid 1 holds them too), marks every inherited descriptor but the command's own close-on-exec (with `close_range`, or from `/proc/self/fd` before Linux 5.11, and if neither works it starts nothing and replies with the error), and installs the seccomp filter on all its threads.
6. Sends the caller the listeners, or its setup error, on the control socket.
7. Starts the command, whose environment holds no `DIE_NET_SANDBOX_ROLE` but the one `Check` and `Probe` give their child, and holds none of pid 1's descriptors. Then it sends the caller the start's error or that the command started, and closes the socket. So `Start` fails for a command that can't be started, such as one with an argument `execve` refuses (`TestStartRefusesAnArgvWithANul`, `TestStartRefusesAnArgvTooLong`, `TestAPIWaitStatus`). The first reply went before the start, so nothing the command does can fail `Start`: a caller that finds the socket's end in place of the second reply takes the command as started, and `Wait` has its status, as for a command that ends its sandbox with `kill(0)` at once (`TestStartSucceedsWhenTheCommandEndsTheSandboxAtOnce`). It then passes any `SIGTERM` or `SIGHUP` it gets on to the command, reaps orphans, and exits with the command's status, which ends everything left inside. Under `open`, where `ptrace` isn't filtered, a thread of the command or of an orphan can make pid 1 its tracer with `PTRACE_TRACEME`. pid 1's `wait4` then reports that thread's stops under its own id, whatever the flags (`eligible_child` and `wait_task_stopped` in `kernel/exit.c`). pid 1 never takes a stop for an exit. It detaches the thread and hands back the signal that stopped it, so the signal is delivered as if the thread had never been traced. That includes the `SIGTRAP` that `execve` sends a thread traced this way, which ends it unless `SIGTRAP` is ignored or blocked, since `execve` reset its handlers. Only the tracer's own thread can detach (`ptrace_check_attach` in `kernel/ptrace.c`). pid 1 starts the command and waits on its first thread, since it runs inside the package's `init`, which Go runs there, and that thread is also the namespace's child reaper and so the parent of every orphan (`TestAPIWaitLetsGoOfTracedThreads`). bubblewrap's own pid 1, which `--as-pid-1` replaces, takes such a stop for the command's exit, with status 255 (`do_init` in `bubblewrap.c`).

The stage holds `CAP_SYS_ADMIN` in its nested user namespace while the binary starts. So whatever Go initializes before this package, such as its imports' `init` functions, runs with it. The package plays the stage from its own `init`, which runs on the first thread with `runtime.LockOSThread`, and exits, so the program's `main` package and every package that imports this one never run there. What runs before is the adopting program's own code and what it links, not anything the sandbox runs, so such programs keep `init` functions out of it ([open issues](security-model.md#open-issues)).

## The control socket

A `SOCK_SEQPACKET` socketpair, passed through bubblewrap, carries the stage's settings in (the command, the kernel level, the listener count, the file count and the limits) and two replies out: the first with the listeners as descriptors, and the second once the command has started. The command line used to carry them, which left pid 1's argv naming them and made an exit status the only way to report an error. The command was the last to move, so pid 1's argv names nothing of it either.

The settings go in as many messages as they need, each led by a byte that says whether more follow. A command's argv can be as long as `execve` takes, about 2 MiB, and one message can't be longer than the socket's send buffer less 32 bytes (`unix_dgram_sendmsg` in `net/unix/af_unix.c`), which is 208 KiB by default (`net.core.wmem_default`). So a message holds at most 64 KiB, or what `SO_SNDBUF` says the buffer takes where that is less. `Start` writes them once bubblewrap has started, so the ones that don't fit in the buffer wait for the reaper to read the ones before (`TestLongCommandLine`, `TestSettingsMessages`). If bubblewrap has exited by then, `Start` returns that the sandbox didn't start, as it did when the write came first.

Neither the write nor the reads after it have a deadline, and bubblewrap's clone child holds the other ends. So a child left behind by an outer process that was killed before it let the child go on would hold `Start` for good. The settings go from a goroutine, so that `Start` reads `--info-fd` and the replies meanwhile and sees a failure there even while the write waits. A failed `Start` kills bubblewrap's whole process group, which `Start` gives it, and closes the lifeline before it waits for bubblewrap. While `Start` runs, a pidfd of bubblewrap's, made non-blocking with `fcntl` and waited on in the runtime's poller, does both when bubblewrap exits, as it does when a canceled context kills it. The watch stays armed after a successful `Start`, to close the lifeline only ([the lifeline](#the-lifeline)). That works from Linux 5.3, which added `pidfd_open` and the pidfd's `poll` (`pidfd_poll` in `kernel/fork.c`), where `pidfd_open` took no flags yet: `PIDFD_NONBLOCK` came in 5.10. Every holder of the other ends then goes, and the write ends. A write that fails on its own, with pid 1 alive and waiting for the rest, shuts the socket down both ways, which wakes the reaper's read and `Start`'s, and `Start` reports the write's error (`TestSettingsWriteFailureEndsTheSocket`, whose write fails for real on a message longer than the socket takes). A write that ends because the other end went, with `EPIPE` or `ECONNRESET`, as when bubblewrap dies, leaves the read's error to say why (`TestSettingsWritePeerGone`). The reaper refuses settings that aren't framed as `Start` frames them or carry no command (`TestSettingsRefusals`), since the stage is found by a variable and can be started on a socket the library didn't set up. The context's own kill stays `os/exec`'s default, through the process's pidfd: `os/exec` can call it after `Wait` has reaped bubblewrap, when a raw `kill` of the group's number could reach another group. The watch's first check asks `poll` with no wait, since `RawRead` clears the poller's readiness before it starts (`prepareRead` in `internal/poll/fd_unix.go`), and an exit just before that would otherwise be missed. That miss hung about one `Start` in 50 in the test below (`TestWatchExit` starts 20 watches of a child that exited first, since whether the poller has taken the readiness by then depends on the scheduler). With `OwnSession`, pid 1 has left the group, and the lifeline's close is what ends it. Its death signal can't: the first stage sets it, and it does nothing if bubblewrap died before then. Nor can `getppid` tell pid 1 that it has, since bubblewrap is outside pid 1's pid namespace, where `getppid` gives 0 (`getppid` in `kernel/sys.c`). The lifeline closes before the wait for bubblewrap, since that wait also waits for the command's streams, which pid 1 may hold (`TestStartEndsWhenBubblewrapLeavesAChild`, whose fake leaves a child in a session of its own that ends only at the lifeline's end, as pid 1 does). Before Linux 5.3 there's no pidfd, or none where a filter or a security module refuses `pidfd_open`, and a bubblewrap that exits while its child holds on still hangs `Start`. A descriptor limit or a lack of memory when the watch opens its pidfd fails `Start` instead, as such a limit does anywhere else in it (`TestWatchExitDescriptorLimit`) ([security-model.md](security-model.md#limits)).

The socket is trusted only during setup. The command never holds it: pid 1 marks it close-on-exec before the command starts, and the command can't reach pid 1's descriptors, since pid 1 is undumpable. Pid 1 sends its first reply before the command starts, its second once it has, and then closes its end. The caller ignores anything that arrives on it afterwards. It takes the sandbox's pid from `--info-fd` and nowhere else, since a process that could write the socket could lie about it.

## The lifeline

The caller passes pid 1 the read end of a pipe and keeps the only write end, close-on-exec. Pid 1 reads it from its first moment. When it reaches EOF, which is when the caller closes it or dies, however it dies, pid 1 exits and the namespace's other processes die with it. A caller that dies during setup leaves no command running either, since the closed write end reads as EOF whenever it's first read. A caller that dies after bubblewrap makes pid 1 but before it reads `--info-fd` only costs bubblewrap a `SIGPIPE`, and pid 1 reads EOF anyway.

The caller holds the write end as a bare descriptor, not an `*os.File`. An `*os.File`'s finalizer closes it once nothing refers to it (`newFile` in Go's `os/file_unix.go`), so a caller that dropped its `Cmd` after `Start`, without `Wait`, had its sandbox end at the next garbage collection. That was `TestEscapeParentKilled`'s intermittent failure on CI: its parent drops the `Cmd` once it has printed the pid, and a collection in the parent then ended the sandbox before the command printed its first line. A dropped `Cmd`'s sandbox now runs until its command ends or the caller exits, as a dropped `exec.Cmd`'s process does (`TestAPIDroppedCmdKeepsRunning`).

Nothing about the sandbox's lifetime rests on a finalizer, which Go doesn't promise to run. The pidfd watch of bubblewrap's exit that `Start` arms (see [the control socket](#the-control-socket)) stays armed after a successful `Start`, with one job left: when bubblewrap exits, it closes the lifeline and its own pidfd. Its kill of bubblewrap's group is for `Start` alone, since `Wait` may reap bubblewrap once `Start` has returned, and the group's number may then be another's. A mutex orders the two (`TestExitWatchKillsNothingAfterStart`). `Wait` ends the watch once it has reaped bubblewrap, which takes no time then, and leaves no goroutine behind. The watch also holds the `Listen` listeners until bubblewrap exits, so the runtime doesn't close a dropped `Cmd`'s listeners while the command may dial them. So a dropped `Cmd` holds nothing of the lifeline once its sandbox has ended. bubblewrap stays an unreaped child, since only `Wait` reaps it, and `os/exec`'s pidfd for it and the listeners, once bubblewrap has exited, are closed when the runtime collects them, which changes nothing in a sandbox that has ended. Where the host gives no pidfds (Linux before 5.3, or a filter that refuses `pidfd_open`), there is no watch, and a dropped `Cmd` holds the lifeline, one descriptor, until the caller exits. Nothing holds its listeners there either, so the runtime may close them while the command runs, and its dials are then refused.

`--die-with-parent` isn't used, and neither is `Pdeathsig` on the caller's side. Both fire when the OS thread that started the process exits, not when the process does, and a Go server's threads come and go. A locked goroutine that called `Start` and returned killed its sandbox.

The first stage sets `PR_SET_PDEATHSIG` on itself instead, whose parent is bubblewrap's outer process, a single-threaded program. Without it, a bubblewrap killed alone would leave pid 1 and the command holding the caller's output pipes, and `Wait`, which closes the lifeline, would never get past copying them.

## The process group and the terminal

`Start` always starts bubblewrap in a process group of its own, and keeps the caller's session unless `OwnSession` moves pid 1 to one of its own. The filter allows `kill`, `tgkill`, `pidfd_send_signal` and `setpriority`, and the kernel lets a process signal or renice a group in another pid namespace when the uid matches. A sandbox that shared its caller's group could end the caller and its siblings with `kill(0, sig)`, or slow them with `setpriority(PRIO_PGRP, 0, n)`. In a group of its own, `kill(0)` and `kill(-1)` reach only the sandbox.

A background group is stopped when it reads the terminal. So when `Stdin` is a terminal whose foreground group is the caller's, which is what `Run` passes, the sandbox's group takes the foreground. `Wait` gives it back to the caller's group, if the sandbox still holds it, with `SIGTTOU` blocked on the calling thread, since setting the foreground from the background would otherwise stop the caller. A Ctrl-C then goes to the sandbox's group and not the caller's. For `Run` that is enough: bubblewrap ends, and pid 1 follows it.

With `OwnSession`, `Start` doesn't hand the foreground over. The sandbox's session has no controlling terminal, so job control doesn't stop its reads (`tty_check_change` in `drivers/tty/tty_jobctrl.c` checks only a process's own controlling terminal), and no group in it could hold the terminal's foreground. bubblewrap's group would hold only bubblewrap's outer process, and a Ctrl-C there would end the sandbox while the caller kept running. The caller keeps the foreground, and a Ctrl-C goes to it (`TestOwnSessionTerminal`).

## The network

`NetworkNone`, the default, gives the sandbox a network namespace with only a loopback, which is private to it. That also makes the host's abstract sockets unreachable.

- **`Listen`.** The stage binds that many TCP listeners on `127.0.0.1` in the namespace, from port 3128, and sends them to the caller to serve.
- **`Loopback`.** Reserves ports from 4444 for a command that serves itself, such as a browser and its driver.
- **`NetworkHost`.** Shares the host's network, with its loopback and abstract sockets. It has to be asked for, and can't be combined with `Listen` or `Loopback`.

## The filter

The filter is an allowlist from the system calls Docker's default profile allows without a capability, as Go constants from `x/sys/unix` for amd64 and arm64. It refuses the rest with `ENOSYS`, so a call added in a later kernel stays refused until it is reviewed, and a program falls back as it would on an older kernel. It leaves out io_uring, `bpf`, `perf_event_open`, `userfaultfd`, the key calls, module and `kexec` calls, `ptrace`, the mount calls, `unshare` and `setns`.

Of what it allows, it checks the arguments of:

- **`clone`**, which may not make namespaces. `clone3` passes its flags in memory, where the filter can't read them, so it is refused, and libc falls back to `clone`.
- **`socket`**, which only makes Unix sockets and stream and datagram IP sockets of TCP, UDP and ping. Another family gets `EAFNOSUPPORT` and another type `ESOCKTNOSUPPORT`, so a program that probes falls back. Raw and packet sockets get `EPERM`.
- **`socketpair`**, which only makes Unix pairs.
- **`ioctl`**, which may not use `TIOCSTI` or `TIOCLINUX`, either of which could type a command into the terminal of whoever started the sandbox.
- **`setsockopt` and `getsockopt`**, which may not use the legacy netfilter options that replace and read iptables, arptables, ebtables, ip6tables, ipset and IPVS state.
- **`personality`**, which takes only the values Docker allows.

A call through another ABI, such as 32-bit x86 or x32, gets `ENOSYS`. The filter checks only the low 32 bits of each argument, since the kernel reads only those, so a caller can't pass a check by setting a high bit. Argument checks come before the plain list, so the kernel caches the result for every call on it. A call took about 7 ns longer under the filter on the spike's host.

The `Kernel` setting relaxes it:

- **`strict`**, the default, is the filter above.
- **`nested`** also allows user namespaces, the mount calls and `chroot`, for software that runs a sandbox of its own, such as Chromium or bubblewrap. The kernel locks the mounts it copies into a namespace the code makes, so it can't unmount a cover, make a read-only bind writable, or bind the root elsewhere without its covers. It can map its own uid and mount a tmpfs of its own, which those sandboxes need, and filesystems an unprivileged user namespace may mount, such as overlayfs and FUSE, which puts their code within its reach. The netfilter options stay refused.
- **`open`** gives up the allowlist, and keeps refusing other ABIs and the terminal ioctls. On an architecture with no list, such as 32-bit arm, it has no filter at all. It allows the key calls, which is why the stage gives the sandbox a session keyring of its own at every level.

A level is only raised, never lowered. `Command` refuses one the host can't give, and `Probe` shows which it can.

## Descriptors handed in

`Spec.Files` and the command's `Stdin`, `Stdout` and `Stderr` become descriptors in the command. Only descriptors 0 to 2 and the `Files` are open in it, at fixed numbers. The stage marks every other descriptor close-on-exec rather than closing it by number, since once Go's runtime is up a number may be one of its own, such as its epoll descriptor.

A descriptor is more than the access it was opened with. It grants whatever the underlying object's owner and mode let the sandbox's uid do, whatever mode the caller opened it in and whatever the sandbox covers, because `/proc/self/fd/N` reopens it. That is how Unix descriptors work, and nothing here prevents it. A caller that needs a limit passes a pipe or a socket. A socket can't be reopened, and a pipe reopens only as another end of the same pipe. [The finding](findings.md#descriptors-handed-in-reach-more-than-they-were-opened-for) shows it.

## Probe and Check

`Probe` tries the backend and returns a `Report`: which backend, which kernel levels it can give, whether killing the sandbox kills every process in it, whether loopback is private, and what the host's container is. Its trial is a real sandbox, started as `Start` starts one at the strictest kernel level the host can give, whose command is this binary's check child in a mode that does nothing, so it needs nothing from the host. A trial of bubblewrap alone passed on Ubuntu 26.04, where bubblewrap starts and the first stage is denied its capabilities. So like `Command`, `Probe` refuses root. The trial's command is found as the check child is, by `DIE_NET_SANDBOX_ROLE`, and reads its mode from descriptor 3. A trial that can't be built at all, before bubblewrap runs, such as for want of a temporary directory or a descriptor, is `probe.trial`, and isn't blamed on the host's sandboxing.

When no sandbox can start, `Report.Checks` ends at the first prerequisite that blocks it, with the fix. They are checked in this order:

1. bubblewrap missing, setuid or older than 0.8.
2. Running as root.
3. A trial that couldn't be built.
4. bubblewrap getting the label of Ubuntu 26.04's `bwrap` profile, which isn't this program's own. `Probe` reads the label while bubblewrap waits to read its `--args`, before it makes any namespace. It reads this program's own label through `/proc/self`, and leaves bubblewrap's unknown when `/proc` belongs to another pid namespace, where bubblewrap's pid would name another process. bubblewrap under another profile, such as one an operator wrote, isn't blamed, and a later finding explains the failure.
5. Ubuntu's AppArmor restriction on user namespaces.
6. A sysctl that turns user namespaces off.
7. Docker's or Podman's default seccomp profile.
8. Docker's AppArmor profile.
9. A masked `/proc` in a container or a systemd unit, where `ProtectKernelTunables=`, `ProtectKernelLogs=` and `ProtectProc=` mount over parts of it. systemd mounts `binfmt_misc` at `/proc/sys/fs/binfmt_misc` on every host, and a new procfs starts with it there, so it doesn't count.
10. A systemd unit's restrictions.

The two AppArmor findings apply only when this program runs unconfined, under its own profile, or under a label `Probe` can't read. Under another program's profile, such as `docker-default`, a profile for this path wouldn't attach, so a later finding explains the failure. They don't apply either when this program already runs under its own profile in enforce mode, since loading it again would change nothing. Under v0.1.0's profile, in unconfined mode, they print the new one to replace it.

[usage.md](usage.md#probe-and-check) says how a program uses them.

The AppArmor fix is a profile for this one binary's path, which `AppArmorProfile` returns and `Probe` prints. Ubuntu 24.04 and 26.04 need it, and Debian doesn't.

- **Ubuntu 24.04** sets `kernel.apparmor_restrict_unprivileged_userns=1`. The kernel then lets an unconfined program make a user namespace and takes its capabilities away, so `Start` fails with bubblewrap's own message, such as `loopback: Failed RTM_NEWADDR: Operation not permitted`.
- **Ubuntu 26.04** also attaches a profile to `/usr/bin/bwrap`, from `bwrap-userns-restrict` in the `apparmor` package. It lets bubblewrap make namespaces, and runs whatever bubblewrap starts as `bwrap//&unpriv_bwrap`, a stack whose `unpriv_bwrap` denies every capability. The first stage then can't make its mount namespace, and `Start` fails with `copy the view into a mount namespace of its own: operation not permitted`, whatever the sysctl says. The audit log shows `apparmor="DENIED" operation="capable" profile="unpriv_bwrap" comm="sandbox-stage" capname="sys_admin"`.

The profile allows everything, user namespaces and capabilities in them included, to this binary and every process it starts, and to no other program. It is in enforce mode with an `all` rule, because under `all` an exec keeps the profile, so bubblewrap and the stage never move into `bwrap`. The profile before it was in unconfined mode with only a `userns` rule. That worked on 24.04, but in unconfined mode an exec looks up the profile attached to the new program, and the kernel ignores the profile's own exec rules, so on 26.04 bubblewrap moved into `bwrap` with that profile loaded too.

The cost is that no program this binary starts moves into a profile of its own. That holds outside the sandbox too: a caller's other children, such as a browser or a tool with a stricter profile of its own, run under this one, which allows everything. AppArmor confines nothing the sandbox relies on, so this changes nothing inside it.

The profile has `attach_disconnected`, since bubblewrap writes `/proc/<pid>/uid_map` by a path AppArmor can't name from inside the new namespaces. It also lists `mount`, `umount`, `pivot_root`, `network` and `unix`, which `all` covers on AppArmor 5. Ubuntu 24.04's 4.0 parser leaves out of `all` a mount with `MS_SILENT`, which bubblewrap's first mount sets, and the creation of sockets. Both were found from the audit log, and the full suite passes on 24.04 and 26.04 under the profile, with nothing denied.

A profile on bubblewrap's own path would give the same to every program on the host that runs it.

`Check` runs the escape attempts of the generic suite in a child of this binary, inside a sandbox built from a `Spec` or, with none, in the caller's own context, which is what an operator's container or unit gives. The child is found by `DIE_NET_SANDBOX_ROLE=check` in its environment, which `Check` sets, or in a sandbox the reaper sets from the settings. Its argv is one word, and it gets its settings on a descriptor. Its own namespace attempts are this binary again, found by `DIE_NET_SANDBOX_ROLE=check-ns`, and read their mode, and the path a mode needs, from descriptor 3. Each attempt returns a pass when it failed. The suite tries to:

- make a user namespace, mount a tmpfs, call `io_uring_setup`, replace an iptables table, load a BPF program and make a cgroup;
- signal, trace and read the environment of processes outside;
- read well-known secrets and reach well-known sockets;
- write outside the home, read under each cover and reach the network directly.

The check of a cover lists what the cover shows and fails on any entry that isn't a path the sandbox binds back, or a directory on the way to one. It judges by the `Spec` as `prepare` returns it, which `Check` makes on the caller's side, since only there can it see the host's `/etc`. That `Spec` has the files that links in `/etc` lead to under a default cover, such as Ubuntu's `/etc/resolv.conf` into `/run/systemd/resolve/`. bubblewrap makes their parent directories as empty mount points in the cover's tmpfs. The caller's own `Spec` doesn't name them, so a check by it failed every Ubuntu host. The scratch directories (`/tmp`, `/var/tmp`, `/dev/shm`) are the sandbox's own tmpfs mounts, so they don't fail the check themselves. The check walks into them, and anything in one fails the cover.

The check of processes lists `/proc` and follows each pid's parent from its `stat`. A pid that isn't this child or one of its descendants is outside, apart from pid 1 when it is the sandbox's own stage. The other checks start and reap children during the walk, so a child listed may be gone when its `stat` is read. The read then gives `ENOENT` or `ESRCH`, or, while the child is being reaped, works and shows state `X` with parent 0 (`do_task_stat` in `fs/proc/array.c` reads the parent only under `lock_task_sighand`, which fails once `__exit_signal` in `kernel/exit.c` has run). Such a pid is left out, since it isn't listed any more. Any other failed read, such as `EACCES` under `hidepid`, counts as outside.

It also reports capabilities, `no_new_privs`, the seccomp mode and supplementary groups, and it takes a caller's own `Unreadable`, `Unwritable` and `Unreachable` lists. A group is supplementary unless it is the process's own gid or egid. Inside the sandbox, every host group that isn't mapped into its user namespace reads as the overflow gid (`kernel.overflowgid`, 65534), so that gid always counts, even for an account whose own group is `nogroup`. A pass means one attempt failed, not that every path is closed.

## Tried and dropped

- **Landlock alone.** Before ABI 9 it doesn't check socket files, so it doesn't keep a sandbox off the account's own services, and it leaves ptys, SysV IPC and other processes' command lines open too.
- **Landlock inside the namespaces.** Its file rules come from the same paths as the mounts, so they shared the mounts' mistakes: both planted-link findings got through it. Its ptrace and signal scopes repeat the pid namespace, and its abstract-socket scope and port rule repeat the network namespace. Under `nested` it refused what the mount locks already refuse, and stopped Chromium's and bubblewrap's sandboxes from starting, since it refuses mounts and writes to `/proc/<pid>/uid_map`. Its one real job, keeping a sandbox off the host's abstract sockets, ended when the network namespace came. Taking it out also took out a walk of the host's root on every start (a workaround so renames between directories work), refused terminal ioctls on device files, and a dependency from outside the standard library and `golang.org/x`. The filter still allows the Landlock calls, so a program inside can use Landlock on itself, as Cursor's sandbox does.
- **A namespace builder of our own.** The spike built the namespaces and the view itself with Go's `SysProcAttr`, a staging root and `pivot_root`. It worked, but its whole setup would have to be reviewed, where bubblewrap's has a long record. It had already needed a fix that bubblewrap doesn't: Go's ambient setup leaves capabilities in the inheritable set, which a file's inheritable capabilities combine with outside the bounding set.
- **An unconfined-mode AppArmor profile with a `userns` rule.** It was the fix for Ubuntu 24.04, and on 26.04 it left bubblewrap to move into its own `bwrap` profile. Adding `/usr/bin/bwrap ix` to it changed nothing, since the kernel ignores exec rules in unconfined mode ([the AppArmor fix](#probe-and-check)).
- **A `Probe` trial of bubblewrap alone.** It ran `true` under bubblewrap, which needs no capability, so it passed on Ubuntu 26.04 while no sandbox could start. The trial is a real sandbox now.
- **bubblewrap's `--seccomp`.** The filter refuses the calls the first stage makes, so the stage installs it after them.
- **bubblewrap's `--new-session` by default.** It would guard against `TIOCSTI`, but a new session fails a caller's check that a bridge is in the session of the command's starter. A process group of its own does the job a session would for signals. The filter refuses `TIOCSTI` instead. `Spec.OwnSession` turns it on for a caller that checks by the sandbox's own session instead.
- **bubblewrap's `--die-with-parent` and `Pdeathsig`.** Both fire on the exit of the thread that started the process. The lifeline replaces them ([the lifeline](#the-lifeline)).
- **bubblewrap's `--cap-add` to change the view or the network.** Unprivileged bubblewrap runs the command in a user namespace nested inside the one that owns the view's mounts and the network namespace. So the capabilities are real but don't reach either. That's why the first stage makes a mount namespace of its own, and why adding routes would need a network namespace of its own too.
- **The first stage making only itself private.** `unshare` moves one thread, and bubblewrap's own reaper stays behind, so other processes inside still see the host's later mounts through `/proc/<pid>/root`. The stage execs itself and is pid 1.
- **Letting the caller pick the process group.** A `Setpgid` field on `Cmd` made the shared group the default. Every sandbox gets its own now, and the field is gone.
- **Reading the pid from the control socket.** A sandbox that could write to it could lie. The pid comes from `--info-fd`.
- **Closing inherited descriptors by number.** Once Go's runtime is up, a freed number may be its epoll descriptor, which crashed the spike. The stage marks them close-on-exec.
- **Covering the machine id.** The sandbox makes no claim to hide the host, and addresses and much else identify it anyway.
- **elastic/go-seccomp-bpf.** It can't make `ENOSYS` the default or answer `EAFNOSUPPORT`, so the filter is written with `x/net/bpf` instead.
