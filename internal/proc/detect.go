// Package proc inspects /proc (and a few other well-known paths) to work out
// what kind of container, if any, the current process is running in.
//
// It started life as github.com/jessfraz/bpfd/proc and has been reworked for
// cgroup v2 / cgroup namespaces, where /proc/self/cgroup is usually just "0::/"
// and can no longer be relied on by itself.
package proc

import (
	"regexp"
	"strings"
)

// ContainerRuntime is the type for the various container runtime strings.
type ContainerRuntime string

const (
	// RuntimeDocker is the string for the docker runtime (dockerd / moby).
	RuntimeDocker ContainerRuntime = "docker"
	// RuntimeContainerd is the string for containerd (Kubernetes CRI, nerdctl, ctr).
	RuntimeContainerd ContainerRuntime = "containerd"
	// RuntimeCRIO is the string for the CRI-O runtime.
	RuntimeCRIO ContainerRuntime = "cri-o"
	// RuntimePodman is the string for the podman runtime.
	RuntimePodman ContainerRuntime = "podman"
	// RuntimeNspawn is the string for the systemd-nspawn runtime.
	RuntimeNspawn ContainerRuntime = "systemd-nspawn"
	// RuntimeLXC is the string for the lxc runtime (also LXD / Incus).
	RuntimeLXC ContainerRuntime = "lxc"
	// RuntimeLXCLibvirt is the string for the lxc-libvirt runtime.
	RuntimeLXCLibvirt ContainerRuntime = "lxc-libvirt"
	// RuntimeOpenVZ is the string for the openvz runtime.
	RuntimeOpenVZ ContainerRuntime = "openvz"
	// RuntimeGarden is the string for the garden (Cloud Foundry) runtime.
	RuntimeGarden ContainerRuntime = "garden"
	// RuntimeNotFound is the string for when no container runtime is found.
	RuntimeNotFound ContainerRuntime = "not-found"
)

// Orchestrator is the type for the various orchestrator strings.
type Orchestrator string

const (
	// OrchestratorKubernetes is the string for Kubernetes.
	OrchestratorKubernetes Orchestrator = "kubernetes"
	// OrchestratorECS is the string for Amazon ECS (including Fargate).
	OrchestratorECS Orchestrator = "ecs"
	// OrchestratorNomad is the string for HashiCorp Nomad.
	OrchestratorNomad Orchestrator = "nomad"
	// OrchestratorNone is the string for when no orchestrator is found.
	OrchestratorNone Orchestrator = "none"
)

// Evidence holds everything runtime detection looks at. It is gathered from
// the running system by CollectEvidence, and exists as a struct so detection
// can be tested against fixtures.
type Evidence struct {
	// Cgroup is the contents of /proc/self/cgroup.
	Cgroup string
	// MountInfo is the contents of /proc/self/mountinfo.
	MountInfo string
	// DockerEnv is true if /.dockerenv exists.
	DockerEnv bool
	// ContainerEnvFile is true if /run/.containerenv exists (podman, CRI-O).
	ContainerEnvFile bool
	// ContainerEnvContent is the contents of /run/.containerenv.
	ContainerEnvContent string
	// SystemdContainer is the contents of /run/systemd/container.
	SystemdContainer string
	// OpenVZ is true if /proc/vz exists but /proc/bc does not.
	OpenVZ bool
	// KubernetesSecrets is true if /var/run/secrets/kubernetes.io exists.
	KubernetesSecrets bool
	// Env is the process environment.
	Env map[string]string
}

type pattern struct {
	re      *regexp.Regexp
	runtime ContainerRuntime
}

var (
	// cgroupPatterns match runtime-specific cgroup names. These are only
	// visible with cgroup v1, or with cgroup v2 when the container shares the
	// host cgroup namespace (e.g. docker run --cgroupns=host). Order matters:
	// the more specific runtimes are checked first.
	cgroupPatterns = []pattern{
		{regexp.MustCompile(`cri-containerd-[[:xdigit:]]{12,}`), RuntimeContainerd},
		{regexp.MustCompile(`nerdctl-[[:xdigit:]]{12,}`), RuntimeContainerd},
		{regexp.MustCompile(`crio-(conmon-)?[[:xdigit:]]{12,}`), RuntimeCRIO},
		{regexp.MustCompile(`libpod-(conmon-)?[[:xdigit:]]{12,}|/libpod_parent/`), RuntimePodman},
		{regexp.MustCompile(`/docker/[[:xdigit:]]{12,}|docker-[[:xdigit:]]{12,}\.scope`), RuntimeDocker},
		{regexp.MustCompile(`/lxc-libvirt/|machine-lxc(\\x2d|-)`), RuntimeLXCLibvirt},
		{regexp.MustCompile(`/lxc/|/lxc\.payload[./]`), RuntimeLXC},
		{regexp.MustCompile(`/machine\.slice/machine-`), RuntimeNspawn},
		{regexp.MustCompile(`/garden/`), RuntimeGarden},
	}

	// mountPatterns match the host-side source paths of bind mounts in
	// /proc/self/mountinfo. Runtimes bind mount /etc/hostname, /etc/hosts and
	// /etc/resolv.conf from their state directories, and the overlay rootfs
	// options name the snapshotter directory, which leaks the runtime even
	// inside a private cgroup namespace. Docker is checked first because
	// Docker itself may use containerd snapshotters underneath.
	mountPatterns = []pattern{
		{regexp.MustCompile(`/docker/containers/[[:xdigit:]]{12,}/`), RuntimeDocker},
		{regexp.MustCompile(`/nerdctl/`), RuntimeContainerd},
		{regexp.MustCompile(`/io\.containerd\.(grpc\.v1\.cri|runtime\.v2\.task|snapshotter\.v1\.[a-z]+)/`), RuntimeContainerd},
		{regexp.MustCompile(`/docker/overlay2/`), RuntimeDocker},
	}

	// containersStoragePattern matches github.com/containers/storage paths,
	// which are shared by podman and CRI-O.
	containersStoragePattern = regexp.MustCompile(`/containers/storage/|/overlay-containers/[[:xdigit:]]{12,}/userdata/`)

	kubeletPodsPattern = regexp.MustCompile(`/kubelet/pods/|kubernetes\.io~`)

	// containerEnvValues maps values of the "container" environment variable
	// (and /run/systemd/container) to runtimes. See
	// https://systemd.io/CONTAINER_INTERFACE/
	containerEnvValues = map[string]ContainerRuntime{
		"docker":         RuntimeDocker,
		"podman":         RuntimePodman,
		"crio":           RuntimeCRIO,
		"cri-o":          RuntimeCRIO,
		"containerd":     RuntimeContainerd,
		"lxc":            RuntimeLXC,
		"lxc-libvirt":    RuntimeLXCLibvirt,
		"systemd-nspawn": RuntimeNspawn,
		"openvz":         RuntimeOpenVZ,
		"garden":         RuntimeGarden,
	}
)

// DetectRuntime works out which container runtime the evidence points to.
func DetectRuntime(ev Evidence) ContainerRuntime {
	// 1. Runtime-specific cgroup names, when visible.
	for _, p := range cgroupPatterns {
		if p.re.MatchString(ev.Cgroup) {
			return p.runtime
		}
	}

	// 2. /.dockerenv. Checked before mountinfo because Docker with the
	// containerd image store (and a custom data-root) has containerd
	// snapshotter paths in its rootfs mount.
	if ev.DockerEnv {
		return RuntimeDocker
	}

	// 3. Host paths leaking through mountinfo.
	mounts := containerMounts(ev.MountInfo)
	for _, p := range mountPatterns {
		if p.re.MatchString(mounts) {
			return p.runtime
		}
	}
	if containersStoragePattern.MatchString(mounts) {
		if isKubernetes(ev) {
			return RuntimeCRIO
		}
		return RuntimePodman
	}

	// 4. /run/.containerenv, dropped by podman and CRI-O.
	if ev.ContainerEnvFile {
		if strings.Contains(ev.ContainerEnvContent, `engine="podman`) {
			return RuntimePodman
		}
		if isKubernetes(ev) {
			return RuntimeCRIO
		}
		return RuntimePodman
	}

	// 5. The "container" environment variable, or the copy PID 1 may have
	// left in /run/systemd/container. Reading /proc/1/environ instead would
	// need CAP_SYS_PTRACE.
	for _, v := range []string{ev.Env["container"], ev.SystemdContainer} {
		if r := runtimeFromContainerEnv(v); r != RuntimeNotFound {
			return r
		}
	}

	// 6. OpenVZ: /proc/vz exists both inside and outside the container,
	// /proc/bc only outside.
	if ev.OpenVZ {
		return RuntimeOpenVZ
	}

	return RuntimeNotFound
}

func runtimeFromContainerEnv(v string) ContainerRuntime {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return RuntimeNotFound
	}
	if r, ok := containerEnvValues[v]; ok {
		return r
	}
	// Unknown but non-empty: trust what the environment says.
	return ContainerRuntime(v)
}

// DetectOrchestrator works out which orchestrator, if any, scheduled the
// container.
func DetectOrchestrator(ev Evidence) Orchestrator {
	switch {
	case isKubernetes(ev):
		return OrchestratorKubernetes
	case ev.Env["ECS_CONTAINER_METADATA_URI_V4"] != "",
		ev.Env["ECS_CONTAINER_METADATA_URI"] != "",
		strings.HasPrefix(ev.Env["AWS_EXECUTION_ENV"], "AWS_ECS_"),
		strings.Contains(ev.Cgroup, "/ecs/"):
		return OrchestratorECS
	case ev.Env["NOMAD_ALLOC_ID"] != "":
		return OrchestratorNomad
	}
	return OrchestratorNone
}

func isKubernetes(ev Evidence) bool {
	return ev.Env["KUBERNETES_SERVICE_HOST"] != "" ||
		ev.KubernetesSecrets ||
		strings.Contains(ev.Cgroup, "kubepods") ||
		kubeletPodsPattern.MatchString(containerMounts(ev.MountInfo))
}

// containerMounts returns the host-side details (root within the source
// filesystem, source and super options) of the mounts that a runtime sets up
// for a container: its root filesystem and the files it bind mounts in.
//
// Other mounts are deliberately ignored: on a host running containers,
// mountinfo also lists every container's rootfs (e.g. under
// /var/lib/docker/overlay2), which would otherwise make the host itself look
// like a container.
func containerMounts(mountinfo string) string {
	var b strings.Builder
	for _, line := range strings.Split(mountinfo, "\n") {
		// See proc_pid_mountinfo(5):
		// ID parentID major:minor root mountpoint options [optional...] - fstype source superoptions
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		fields := strings.Fields(pre)
		if len(fields) < 5 {
			continue
		}
		root, mountpoint := fields[3], fields[4]
		if !isContainerMountpoint(mountpoint) {
			continue
		}
		b.WriteString(root)
		b.WriteByte(' ')
		b.WriteString(post)
		b.WriteByte('\n')
	}
	return b.String()
}

func isContainerMountpoint(mp string) bool {
	switch mp {
	case "/", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/dev/termination-log":
		return true
	}
	return strings.HasPrefix(mp, "/var/run/secrets/") || strings.HasPrefix(mp, "/run/secrets/")
}
