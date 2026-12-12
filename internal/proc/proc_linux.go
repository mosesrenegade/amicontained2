package proc

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/moby/sys/capability"
)

// SeccompMode is the type for the various seccomp mode strings.
type SeccompMode string

const (
	// SeccompModeDisabled is equivalent to "0" in the /proc/{pid}/status file.
	SeccompModeDisabled SeccompMode = "disabled"
	// SeccompModeStrict is equivalent to "1" in the /proc/{pid}/status file.
	SeccompModeStrict SeccompMode = "strict"
	// SeccompModeFiltering is equivalent to "2" in the /proc/{pid}/status file.
	SeccompModeFiltering SeccompMode = "filtering"
	// SeccompModeUnknown is returned when the mode cannot be read.
	SeccompModeUnknown SeccompMode = "unknown"

	apparmorUnconfined = "unconfined"
)

var seccompModes = map[string]SeccompMode{
	"0": SeccompModeDisabled,
	"1": SeccompModeStrict,
	"2": SeccompModeFiltering,
}

// CollectEvidence gathers the inputs for DetectRuntime and DetectOrchestrator
// from the running system.
func CollectEvidence() Evidence {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}

	return Evidence{
		Cgroup:              readFileString("/proc/self/cgroup"),
		MountInfo:           readFileString("/proc/self/mountinfo"),
		DockerEnv:           fileExists("/.dockerenv"),
		ContainerEnvFile:    fileExists("/run/.containerenv"),
		ContainerEnvContent: readFileString("/run/.containerenv"),
		SystemdContainer:    readFileString("/run/systemd/container"),
		OpenVZ:              fileExists("/proc/vz") && !fileExists("/proc/bc"),
		KubernetesSecrets:   fileExists("/var/run/secrets/kubernetes.io"),
		Env:                 env,
	}
}

// Namespaces lists the namespaces reported by HasNamespace, in output order.
//
// Only namespaces whose initial (host) namespace has had a fixed inode number
// for a long time are listed (see include/linux/proc_ns.h). The initial mnt
// and net namespaces only got fixed inode numbers in recent kernels; on older
// kernels their inode numbers are dynamic and can't be told apart from a
// container's, so they are left out.
var Namespaces = []string{"pid", "user", "cgroup", "ipc", "uts", "time"}

var initNamespaceInodes = map[string]uint64{
	"ipc":    0xEFFFFFFF, // PROC_IPC_INIT_INO
	"uts":    0xEFFFFFFE, // PROC_UTS_INIT_INO
	"user":   0xEFFFFFFD, // PROC_USER_INIT_INO
	"pid":    0xEFFFFFFC, // PROC_PID_INIT_INO
	"cgroup": 0xEFFFFFFB, // PROC_CGROUP_INIT_INO
	"time":   0xEFFFFFFA, // PROC_TIME_INIT_INO
}

// HasNamespace reports whether the current process is in a namespace of the
// given type other than the host's initial one.
func HasNamespace(ns string) (bool, error) {
	initIno, ok := initNamespaceInodes[ns]
	if !ok {
		return false, fmt.Errorf("unsupported namespace type %q", ns)
	}

	file := "/proc/self/ns/" + ns
	link, err := os.Readlink(file)
	if err != nil {
		return false, err
	}
	ino, err := parseNamespaceLink(link)
	if err != nil {
		return false, fmt.Errorf("%s: %w", file, err)
	}
	return ino != initIno, nil
}

// parseNamespaceLink parses the inode out of a /proc/self/ns/* symlink target
// such as "pid:[4026531836]".
func parseNamespaceLink(link string) (uint64, error) {
	_, rest, ok := strings.Cut(link, ":[")
	if !ok || !strings.HasSuffix(rest, "]") {
		return 0, fmt.Errorf("unexpected namespace link %q", link)
	}
	return strconv.ParseUint(strings.TrimSuffix(rest, "]"), 10, 64)
}

// GetAppArmorProfile returns the AppArmor profile of the current process.
func GetAppArmorProfile() string {
	// Since Linux 5.8, AppArmor has its own attr directory. The legacy
	// /proc/self/attr/current belongs to whichever LSM is "first", which is
	// SELinux on SELinux hosts.
	f := readFileString("/proc/self/attr/apparmor/current")
	if f == "" && !fileExists("/proc/self/attr/apparmor") && readFileString("/sys/module/apparmor/parameters/enabled") == "Y" {
		// Older kernels: only trust the legacy file when AppArmor is on.
		f = readFileString("/proc/self/attr/current")
	}
	if f == "" {
		return apparmorUnconfined
	}
	return f
}

// UserMapping holds the values for a {uid,gid}_map.
type UserMapping struct {
	ContainerID int64
	HostID      int64
	Range       int64
}

// GetUserNamespaceMappings returns the uid mappings of the current process,
// or nil if it has the identity mapping of the initial user namespace.
func GetUserNamespaceMappings() []UserMapping {
	return parseUserMappings(readFileString("/proc/self/uid_map"))
}

func parseUserMappings(f string) []UserMapping {
	var mappings []UserMapping
	for _, line := range strings.Split(f, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 3 {
			continue
		}
		var m UserMapping
		var err1, err2, err3 error
		m.ContainerID, err1 = strconv.ParseInt(parts[0], 10, 64)
		m.HostID, err2 = strconv.ParseInt(parts[1], 10, 64)
		m.Range, err3 = strconv.ParseInt(parts[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil
		}
		if m.ContainerID == 0 && m.HostID == 0 && m.Range == 4294967295 {
			// The identity mapping of the initial user namespace.
			return nil
		}
		mappings = append(mappings, m)
	}
	return mappings
}

// CapabilitySet is a named set of capabilities, e.g. "BOUNDING".
type CapabilitySet struct {
	Name string
	Caps []string
}

// GetCapabilities returns the capability sets of the current process, in a
// stable order.
func GetCapabilities() ([]CapabilitySet, error) {
	caps, err := capability.NewPid2(0)
	if err != nil {
		return nil, err
	}
	if err := caps.Load(); err != nil {
		return nil, err
	}

	sets := []struct {
		name  string
		which capability.CapType
	}{
		{"EFFECTIVE", capability.EFFECTIVE},
		{"PERMITTED", capability.PERMITTED},
		{"INHERITABLE", capability.INHERITABLE},
		{"BOUNDING", capability.BOUNDING},
		{"AMBIENT", capability.AMBIENT},
	}

	all := capability.ListKnown()
	var out []CapabilitySet
	for _, s := range sets {
		cs := CapabilitySet{Name: s.name}
		for _, c := range all {
			if caps.Get(s.which, c) {
				cs.Caps = append(cs.Caps, c.String())
			}
		}
		out = append(out, cs)
	}
	return out, nil
}

// GetSeccompEnforcingMode returns the seccomp mode of the current process.
func GetSeccompEnforcingMode() SeccompMode {
	if m, ok := seccompModes[getStatusEntry(readFileString("/proc/self/status"), "Seccomp")]; ok {
		return m
	}
	return SeccompModeUnknown
}

// GetNoNewPrivileges reports whether no_new_privs is set for the current
// process.
func GetNoNewPrivileges() bool {
	return getStatusEntry(readFileString("/proc/self/status"), "NoNewPrivs") == "1"
}

func getStatusEntry(status, key string) string {
	for _, line := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func fileExists(file string) bool {
	_, err := os.Stat(file)
	return err == nil
}

func readFileString(file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
