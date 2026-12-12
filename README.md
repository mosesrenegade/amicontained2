# amicontained2

[![ci](https://github.com/mosesrenegade/amicontained2/actions/workflows/ci.yml/badge.svg)](https://github.com/mosesrenegade/amicontained2/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mosesrenegade/amicontained2.svg)](https://pkg.go.dev/github.com/mosesrenegade/amicontained2)
[![Github All Releases](https://img.shields.io/github/downloads/mosesrenegade/amicontained2/total.svg?style=for-the-badge)](https://github.com/mosesrenegade/amicontained2/releases)

Container introspection tool. Find out what container runtime is being used as
well as features available.

`amicontained2` is a fork of Jess Frazelle's
[genuinetools/amicontained](https://github.com/genuinetools/amicontained),
updated for current container stacks: cgroup v2 and cgroup namespaces,
containerd and CRI-O, Kubernetes/ECS/Nomad detection, current syscall tables on
eight architectures, and a syscall probe that is safe to run in privileged
containers. It keeps the original's output labels and only adds new lines,
except that the socket section header is now "Looking for container runtime
sockets".

**Table of Contents**

- [Installation](#installation)
    - [Binaries](#binaries)
    - [Via Go](#via-go)
    - [Container image](#container-image)
- [Usage](#usage)
- [What it checks](#what-it-checks)
    - [Container runtime detection](#container-runtime-detection)
    - [Blocked syscalls](#blocked-syscalls)
- [Examples](#examples)
    - [docker](#docker)
    - [containerd](#containerd)
    - [Other runtimes](#other-runtimes)
- [Credits](#credits)

## Installation

#### Binaries

Static binaries for `linux/amd64`, `arm64`, `arm`, `386`, `ppc64le`, `riscv64`,
`s390x` and `loong64` are attached to each release on the
[Releases Page](https://github.com/mosesrenegade/amicontained2/releases).

#### Via Go

Requires Go 1.26 or newer.

```bash
$ CGO_ENABLED=0 go install github.com/mosesrenegade/amicontained2@latest
```

#### Container image

```bash
$ make image            # or: docker build -t amicontained2 .
$ docker run --rm amicontained2
```

The image is built `FROM scratch` and contains only the static binary.

## Usage

```console
$ amicontained2 -h
amicontained2 -  A container introspection tool.

Usage: amicontained2 [flags] [command]

Flags:

  -d	enable debug logging

Commands:

  version  Show the version information.
```

`amicontained2` only runs on Linux.

## What it checks

- **Container runtime** and **orchestrator** (Kubernetes, Amazon ECS/Fargate, Nomad).
- **Namespaces**: whether the process is in its own `pid`, `user`, `cgroup`,
  `ipc`, `uts` and `time` namespaces or shares the host's, by comparing
  `/proc/self/ns/*` against the kernel's fixed inode numbers for the initial
  namespaces. (`mnt` and `net` are not reported: their initial namespaces only
  have fixed inode numbers on recent kernels.)
- **User namespace mappings** from `/proc/self/uid_map`.
- **AppArmor profile**.
- **Capabilities**: the effective, permitted, inheritable, bounding and ambient sets.
- **No New Privileges** (`no_new_privs`).
- **Seccomp** mode, and which syscalls are blocked.
- **Runtime sockets** reachable from inside the container: Docker and Podman
  API sockets (verified with an API call), plus containerd, CRI-O,
  cri-dockerd, BuildKit and kubelet sockets (identified by name and verified
  by connecting). `/proc` and `/sys` are not searched.

#### Container runtime detection

With cgroup v2 and a private cgroup namespace (the default for Docker,
containerd and Kubernetes on modern distributions) `/proc/self/cgroup` is just
`0::/`, so `amicontained2` checks, in order:

1. cgroup names (`docker-<id>.scope`, `cri-containerd-<id>.scope`,
   `crio-<id>.scope`, `libpod-<id>.scope`, `/lxc/`, ...), when visible;
2. the host paths of the container's root filesystem and of the
   `/etc/hostname`, `/etc/hosts` and `/etc/resolv.conf` bind mounts in
   `/proc/self/mountinfo` (e.g. `/var/lib/docker/containers/<id>/`,
   `/var/lib/containerd/io.containerd.*`, `containers/storage`);
3. marker files: `/.dockerenv` (Docker, checked before step 2) and `/run/.containerenv` (Podman, CRI-O);
4. the `container` environment variable and `/run/systemd/container`
   (systemd-nspawn, LXC, Podman);
5. `/proc/vz` (OpenVZ).

Detected runtimes are `docker`, `containerd`, `cri-o`, `podman`, `lxc`,
`lxc-libvirt`, `systemd-nspawn`, `openvz` and `garden`. Under Kubernetes the
runtime line names the CRI runtime and `Orchestrator: kubernetes` is printed
separately.

#### Blocked syscalls

Every syscall known to `golang.org/x/sys/unix` for the current architecture is
called and reported as blocked if it fails with `EPERM` or `EACCES`. Calls whose
zeroed arguments would have side effects (fd 0 is stdin, IPC id 0 is a real
object, `NULL` often means "turn off") get arguments that fail validation
instead, each call runs on a throwaway OS thread, and a few calls that cannot be
made safe (e.g. `exit`, `fork`, `vhangup`, `uretprobe`) are skipped. Syscalls
the kernel or the profile reports as unimplemented (`ENOSYS`) are left out.

`EPERM` can also come from a missing capability rather than seccomp, so a few
syscalls (e.g. `SETHOSTNAME`, `KEXEC_LOAD`) can show up as blocked even when
`Seccomp: disabled`.

## Examples

#### docker

```console
$ docker run --rm amicontained2
Container Runtime: docker
Orchestrator: none
Has Namespaces:
	pid: true
	user: false
	cgroup: true
	ipc: true
	uts: true
	time: false
AppArmor Profile: docker-default (enforce)
Capabilities:
	EFFECTIVE -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
	PERMITTED -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
No New Privileges: false
Seccomp: filtering
Blocked Syscalls (71):
	SYSLOG SETPGID SETSID USELIB USTAT SYSFS PIVOT_ROOT _SYSCTL ACCT SETTIMEOFDAY MOUNT UMOUNT2 SWAPON SWAPOFF REBOOT SETHOSTNAME SETDOMAINNAME IOPL IOPERM CREATE_MODULE INIT_MODULE DELETE_MODULE GET_KERNEL_SYMS QUERY_MODULE QUOTACTL NFSSERVCTL GETPMSG PUTPMSG AFS_SYSCALL TUXCALL SECURITY LOOKUP_DCOOKIE CLOCK_SETTIME VSERVER MBIND SET_MEMPOLICY GET_MEMPOLICY KEXEC_LOAD ADD_KEY REQUEST_KEY KEYCTL MIGRATE_PAGES UNSHARE MOVE_PAGES PERF_EVENT_OPEN FANOTIFY_INIT OPEN_BY_HANDLE_AT SETNS KCMP FINIT_MODULE KEXEC_FILE_LOAD BPF USERFAULTFD IO_URING_SETUP IO_URING_ENTER IO_URING_REGISTER OPEN_TREE MOVE_MOUNT FSOPEN FSCONFIG FSMOUNT FSPICK PIDFD_GETFD PROCESS_MADVISE MOUNT_SETATTR QUOTACTL_FD LANDLOCK_RESTRICT_SELF SET_MEMPOLICY_HOME_NODE LSM_GET_SELF_ATTR LSM_SET_SELF_ATTR LSM_LIST_MODULES
Looking for container runtime sockets

$ docker run --rm --pid host --privileged -v /var/run/docker.sock:/var/run/docker.sock amicontained2
Container Runtime: docker
Orchestrator: none
Has Namespaces:
	pid: false
	user: false
	cgroup: true
	ipc: true
	uts: true
	time: false
AppArmor Profile: unconfined
Capabilities:
	EFFECTIVE -> chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore
	PERMITTED -> chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore
	BOUNDING -> chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore
No New Privileges: false
Seccomp: disabled
Blocked Syscalls (2):
	SETPGID SETSID
Looking for container runtime sockets
Valid Docker Socket: /var/run/docker.sock
```

#### containerd

Using `ctr` (no seccomp profile by default):

```console
$ ctr run --rm --mount type=bind,src=$PWD/amicontained2,dst=/amicontained2,options=rbind:ro docker.io/library/alpine:latest t1 /amicontained2
Container Runtime: containerd
Orchestrator: none
Has Namespaces:
	pid: true
	user: false
	cgroup: true
	ipc: true
	uts: true
	time: false
AppArmor Profile: unconfined
Capabilities:
	EFFECTIVE -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
	PERMITTED -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
No New Privileges: true
Seccomp: disabled
Blocked Syscalls (21):
	SYSLOG SETPGID SETSID ACCT SETTIMEOFDAY SWAPON SWAPOFF REBOOT SETHOSTNAME SETDOMAINNAME INIT_MODULE DELETE_MODULE KEXEC_LOAD FANOTIFY_INIT FINIT_MODULE KEXEC_FILE_LOAD USERFAULTFD MOVE_MOUNT FSOPEN FSMOUNT FSPICK
Looking for container runtime sockets
```

#### Other runtimes

```console
$ kubectl run -it --rm --restart=Never --image=<your-registry>/amicontained2 amicontained2
$ podman run --rm -v ./amicontained2:/amicontained2:ro alpine /amicontained2
$ lxc-execute -n mycontainer -- /amicontained2
$ sudo systemd-nspawn --directory rootfs /usr/bin/amicontained2
$ unshare --user --map-root-user --pid --fork ./amicontained2
```

## Credits

Based on [amicontained](https://github.com/genuinetools/amicontained) by
Jess Frazelle and the Genuinetools authors, and on the `proc` package from
[jessfraz/bpfd](https://github.com/jessfraz/bpfd). Released under the MIT
license; see [LICENSE](LICENSE).
