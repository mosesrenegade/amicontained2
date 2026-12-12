package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// skipDirs are pseudo-filesystems that never hold runtime sockets but are
// expensive (or hazardous) to walk.
var skipDirs = map[string]bool{
	"/proc": true,
	"/sys":  true,
}

// knownSockets maps socket file names to the service that usually listens on
// them. These speak gRPC (or ttrpc), so they're identified by name and by
// whether we can connect to them.
var knownSockets = map[string]string{
	"containerd.sock":       "containerd",
	"containerd.sock.ttrpc": "containerd (ttrpc)",
	"crio.sock":             "cri-o",
	"cri-dockerd.sock":      "cri-dockerd",
	"buildkitd.sock":        "buildkitd",
	"kubelet.sock":          "kubelet",
	"dockershim.sock":       "dockershim",
}

// findRuntimeSockets walks the filesystem from root looking for unix sockets
// that expose a container runtime API, and prints the ones that respond.
func findRuntimeSockets(root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			debugf("%v", err)
			return nil
		}
		if d.IsDir() && skipDirs[path] {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		// Don't trust d.Type(): it comes from the directory listing, which
		// for a bind-mounted socket (e.g. -v /var/run/docker.sock:...)
		// describes the placeholder file underneath the mount. Lstat sees the
		// socket.
		info, err := d.Info()
		if err != nil || info.Mode()&fs.ModeSocket == 0 {
			return nil
		}

		debugf("Checking socket: %s", path)
		if engine, ok := probeDockerAPI(path); ok {
			fmt.Printf("Valid %s Socket: %s\n", engine, path)
			return nil
		}
		if svc, ok := knownSockets[filepath.Base(path)]; ok && canConnect(path) {
			fmt.Printf("Valid %s Socket: %s\n", svc, path)
			return nil
		}
		debugf("Invalid Socket: %s", path)
		return nil
	})
}

// probeDockerAPI checks whether the socket serves the Docker Engine API, which
// podman also implements. It returns "Docker" or "Podman".
func probeDockerAPI(path string) (string, bool) {
	client := http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 100 * time.Millisecond}
				return d.DialContext(ctx, "unix", path)
			},
			ResponseHeaderTimeout: time.Second,
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("http://localhost/version")
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", false
	}

	var v struct {
		APIVersion string `json:"ApiVersion"`
		Components []struct {
			Name string `json:"Name"`
		} `json:"Components"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil || v.APIVersion == "" {
		return "", false
	}
	for _, c := range v.Components {
		if strings.Contains(strings.ToLower(c.Name), "podman") {
			return "Podman", true
		}
	}
	return "Docker", true
}

func canConnect(path string) bool {
	conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
