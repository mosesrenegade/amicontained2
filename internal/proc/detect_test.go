package proc

import "testing"

const (
	hexID  = "ee928397ba723e1f010d94fdef0779b94204b5f2056eaedf0864789dbbaea2a9"
	podUID = "0b9f2a3c-7d1e-4f5a-9c3b-2e8d6f4a1b7c"
)

// Fixtures captured from real containers (Docker 28.5, containerd 2.x via
// ctr, cgroup v2, Linux 7.3).
const (
	dockerMountInfo = `933 852 0:122 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/2TJOHKZSB6UUJYMLMU32ATNW2E:/var/lib/docker/overlay2/l/O3I7E6CLFHYBA22ZBQMTKMH3XF,upperdir=/var/lib/docker/overlay2/d1275eb925e0/diff
935 933 0:131 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
940 938 0:31 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw
944 933 259:1 /var/lib/docker/containers/` + hexID + `/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/nvme0n1p1 rw,errors=remount-ro
962 933 259:1 /var/lib/docker/containers/` + hexID + `/hostname /etc/hostname rw,relatime - ext4 /dev/nvme0n1p1 rw,errors=remount-ro
963 933 259:1 /var/lib/docker/containers/` + hexID + `/hosts /etc/hosts rw,relatime - ext4 /dev/nvme0n1p1 rw,errors=remount-ro`

	dockerHostCgroupns = `0::/system.slice/docker-a10bcc9358a50af45e641922a863a729c3da8119fdc5dddcccb82e3774e36be1.scope`

	ctrMountInfo = `953 912 0:124 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs,upperdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/4/fs,workdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/4/work
973 953 0:139 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
979 953 0:144 / /run rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64`

	// A host running Docker containers: their rootfs mounts are visible, but
	// the host is not in a container.
	hostMountInfo = `34 2 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw,errors=remount-ro
373 34 0:68 / /var/lib/docker/overlay2/a2f6c0f012284d39dcc36fe99601d389a6e9db7ead96d2827b7de11d8ed725e5/merged rw,relatime shared:486 - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/C7LI76VH6MBXHS2TBHQ52UIJI4,upperdir=/var/lib/docker/overlay2/a2f6c0f01228/diff
421 32 0:7 net:[4026533161] /run/docker/netns/5d1b04f44fb6 rw shared:499 - nsfs nsfs rw
500 34 0:70 / /run/containerd/io.containerd.runtime.v2.task/k8s.io/` + hexID + `/rootfs rw,relatime - overlay overlay rw,lowerdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs`
	hostCgroup = `0::/user.slice/user-1000.slice/user@1000.service/app.slice/app.service`
)

// Fixtures below are built from the documented layouts of runtimes that could
// not be run where these tests were written; they have not been captured
// from live systems.
const (
	k8sContainerdMountInfo = `1 0 0:100 / / rw - overlay overlay rw,lowerdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/9/fs
2 1 259:1 /var/lib/kubelet/pods/` + podUID + `/etc-hosts /etc/hosts rw - ext4 /dev/sda1 rw
3 1 259:1 /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/` + hexID + `/hostname /etc/hostname rw - ext4 /dev/sda1 rw
4 1 259:1 /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/` + hexID + `/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda1 rw
5 1 0:200 / /var/run/secrets/kubernetes.io/serviceaccount ro - tmpfs tmpfs rw`

	k8sCRIOMountInfo = `1 0 0:100 / / rw - overlay overlay rw,lowerdir=/var/lib/containers/storage/overlay/l/ABCDEF
2 1 259:1 /var/lib/kubelet/pods/` + podUID + `/etc-hosts /etc/hosts rw - ext4 /dev/sda1 rw
3 1 0:25 /containers/storage/overlay-containers/` + hexID + `/userdata/hostname /etc/hostname rw - tmpfs tmpfs rw
4 1 0:200 / /var/run/secrets/kubernetes.io/serviceaccount ro - tmpfs tmpfs rw`

	podmanRootlessMountInfo = `1 0 0:100 / / rw - overlay overlay rw,lowerdir=/home/u/.local/share/containers/storage/overlay/l/ABCDEF
2 1 0:25 /containers/overlay-containers/` + hexID + `/userdata/hostname /etc/hostname rw - tmpfs tmpfs rw`
)

func TestDetectRuntime(t *testing.T) {
	tests := []struct {
		name string
		ev   Evidence
		want ContainerRuntime
	}{
		{"docker, private cgroupns", Evidence{Cgroup: "0::/", MountInfo: dockerMountInfo, DockerEnv: true}, RuntimeDocker},
		{"docker, mountinfo only", Evidence{Cgroup: "0::/", MountInfo: dockerMountInfo}, RuntimeDocker},
		{"docker, .dockerenv only", Evidence{Cgroup: "0::/", DockerEnv: true}, RuntimeDocker},
		{"docker, host cgroupns", Evidence{Cgroup: dockerHostCgroupns}, RuntimeDocker},
		{"docker, cgroup v1", Evidence{Cgroup: "12:pids:/docker/" + hexID + "\n0::/docker/" + hexID}, RuntimeDocker},
		{"docker, containerd image store, custom data-root", Evidence{Cgroup: "0::/", DockerEnv: true, MountInfo: "1 0 0:100 / / rw - overlay overlay rw,lowerdir=/data/dk/containerd/daemon/io.containerd.snapshotter.v1.overlayfs/snapshots/3/fs\n2 1 259:1 /data/dk/containers/" + hexID + "/hostname /etc/hostname rw - ext4 /dev/sda1 rw"}, RuntimeDocker},
		{"containerd via ctr", Evidence{Cgroup: "0::/", MountInfo: ctrMountInfo}, RuntimeContainerd},
		{"containerd, k8s, private cgroupns", Evidence{Cgroup: "0::/", MountInfo: k8sContainerdMountInfo, KubernetesSecrets: true}, RuntimeContainerd},
		{"containerd, k8s cgroup", Evidence{Cgroup: "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + podUID + ".slice/cri-containerd-" + hexID + ".scope"}, RuntimeContainerd},
		{"containerd, nerdctl cgroup", Evidence{Cgroup: "0::/system.slice/nerdctl-" + hexID + ".scope"}, RuntimeContainerd},
		{"cri-o, k8s cgroup", Evidence{Cgroup: "0::/kubepods.slice/kubepods-pod" + podUID + ".slice/crio-" + hexID + ".scope"}, RuntimeCRIO},
		{"cri-o, k8s mountinfo", Evidence{Cgroup: "0::/", MountInfo: k8sCRIOMountInfo}, RuntimeCRIO},
		{"cri-o, containerenv in k8s", Evidence{Cgroup: "0::/", ContainerEnvFile: true, Env: map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1"}}, RuntimeCRIO},
		{"podman, cgroup", Evidence{Cgroup: "0::/machine.slice/libpod-" + hexID + ".scope/container"}, RuntimePodman},
		{"podman, rootless mountinfo", Evidence{Cgroup: "0::/", MountInfo: podmanRootlessMountInfo}, RuntimePodman},
		{"podman, containerenv", Evidence{Cgroup: "0::/", ContainerEnvFile: true, ContainerEnvContent: `engine="podman-5.6.0"`}, RuntimePodman},
		{"podman, env", Evidence{Cgroup: "0::/", Env: map[string]string{"container": "podman"}}, RuntimePodman},
		{"docker-in-k8s via cri-dockerd", Evidence{Cgroup: "0::/kubepods.slice/kubepods-pod" + podUID + ".slice/docker-" + hexID + ".scope"}, RuntimeDocker},
		{"lxc, cgroup v1", Evidence{Cgroup: "4:memory:/lxc/c1"}, RuntimeLXC},
		{"lxc, payload cgroup", Evidence{Cgroup: "0::/lxc.payload.c1/init.scope"}, RuntimeLXC},
		{"lxc, env", Evidence{Cgroup: "0::/", Env: map[string]string{"container": "lxc"}}, RuntimeLXC},
		{"lxc-libvirt, cgroup", Evidence{Cgroup: `0::/machine.slice/machine-lxc\x2d1234\x2dc1.scope`}, RuntimeLXCLibvirt},
		{"systemd-nspawn, cgroup", Evidence{Cgroup: "0::/machine.slice/machine-c1.scope/payload"}, RuntimeNspawn},
		{"systemd-nspawn, env", Evidence{Cgroup: "0::/", Env: map[string]string{"container": "systemd-nspawn"}}, RuntimeNspawn},
		{"systemd-nspawn, /run/systemd/container", Evidence{Cgroup: "0::/", SystemdContainer: "systemd-nspawn"}, RuntimeNspawn},
		{"unknown container env passed through", Evidence{Cgroup: "0::/", Env: map[string]string{"container": "oci"}}, ContainerRuntime("oci")},
		{"garden", Evidence{Cgroup: "4:memory:/garden/" + hexID}, RuntimeGarden},
		{"openvz", Evidence{Cgroup: "0::/", OpenVZ: true}, RuntimeOpenVZ},
		{"host with running containers", Evidence{Cgroup: hostCgroup, MountInfo: hostMountInfo}, RuntimeNotFound},
		{"host docker daemon cgroup", Evidence{Cgroup: "0::/system.slice/docker.service"}, RuntimeNotFound},
		{"host containerd daemon cgroup", Evidence{Cgroup: "0::/system.slice/containerd.service"}, RuntimeNotFound},
		{"empty", Evidence{}, RuntimeNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DetectRuntime(tt.ev); got != tt.want {
				t.Errorf("DetectRuntime() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDetectOrchestrator(t *testing.T) {
	tests := []struct {
		name string
		ev   Evidence
		want Orchestrator
	}{
		{"kubernetes env", Evidence{Env: map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1"}}, OrchestratorKubernetes},
		{"kubernetes secrets", Evidence{KubernetesSecrets: true}, OrchestratorKubernetes},
		{"kubernetes cgroup", Evidence{Cgroup: "0::/kubepods/burstable/pod" + podUID + "/" + hexID}, OrchestratorKubernetes},
		{"kubernetes mountinfo", Evidence{MountInfo: k8sContainerdMountInfo}, OrchestratorKubernetes},
		{"ecs", Evidence{Env: map[string]string{"ECS_CONTAINER_METADATA_URI_V4": "http://169.254.170.2/v4/abc"}}, OrchestratorECS},
		{"fargate", Evidence{Env: map[string]string{"AWS_EXECUTION_ENV": "AWS_ECS_FARGATE"}}, OrchestratorECS},
		{"nomad", Evidence{Env: map[string]string{"NOMAD_ALLOC_ID": "abc"}}, OrchestratorNomad},
		{"plain docker", Evidence{MountInfo: dockerMountInfo, DockerEnv: true}, OrchestratorNone},
		// kubelet pod volumes on a node are not inside the container.
		{"kubernetes node host", Evidence{MountInfo: "1 0 259:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:50 / /var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~projected/kube-api-access rw - tmpfs tmpfs rw"}, OrchestratorNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DetectOrchestrator(tt.ev); got != tt.want {
				t.Errorf("DetectOrchestrator() = %q, want %q", got, tt.want)
			}
		})
	}
}
