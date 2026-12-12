//go:build linux

// Command amicontained2 is a container introspection tool: it reports the
// container runtime, namespaces, capabilities, LSM profile, seccomp filter and
// reachable runtime sockets visible from inside a container.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mosesrenegade/amicontained2/internal/proc"
	"github.com/mosesrenegade/amicontained2/version"
)

var debug bool

func debugf(format string, args ...any) {
	if debug {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

func main() {
	fs := flag.NewFlagSet("amicontained2", flag.ExitOnError)
	fs.BoolVar(&debug, "d", false, "enable debug logging")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `amicontained2 -  A container introspection tool.

Usage: amicontained2 [flags] [command]

Flags:

`)
		fs.PrintDefaults()
		fmt.Fprintf(fs.Output(), `
Commands:

  version  Show the version information.
`)
	}
	_ = fs.Parse(os.Args[1:])

	switch fs.Arg(0) {
	case "":
		run()
	case "version":
		fmt.Printf("amicontained2:\n version     : %s\n git hash    : %s\n go version  : %s\n", version.Version(), version.Commit(), version.GoVersion())
	default:
		fmt.Fprintf(os.Stderr, "amicontained2: unknown command %q\n\n", fs.Arg(0))
		fs.Usage()
		os.Exit(1)
	}
}

func run() {
	// Container Runtime
	ev := proc.CollectEvidence()
	fmt.Printf("Container Runtime: %s\n", proc.DetectRuntime(ev))
	fmt.Printf("Orchestrator: %s\n", proc.DetectOrchestrator(ev))

	// Namespaces
	fmt.Println("Has Namespaces:")
	for _, namespace := range proc.Namespaces {
		ns, err := proc.HasNamespace(namespace)
		if err != nil {
			fmt.Printf("\t%s: error -> %v\n", namespace, err)
			continue
		}
		fmt.Printf("\t%s: %t\n", namespace, ns)
	}

	// User Namespace Mappings
	if userMappings := proc.GetUserNamespaceMappings(); len(userMappings) > 0 {
		fmt.Println("User Namespace Mappings:")
		for _, m := range userMappings {
			fmt.Printf("\tContainer -> %d\tHost -> %d\tRange -> %d\n", m.ContainerID, m.HostID, m.Range)
		}
	}

	// AppArmor Profile
	fmt.Printf("AppArmor Profile: %s\n", proc.GetAppArmorProfile())

	// Capabilities
	caps, err := proc.GetCapabilities()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getting capabilities failed: %v\n", err)
	}
	if len(caps) > 0 {
		fmt.Println("Capabilities:")
		for _, set := range caps {
			if len(set.Caps) > 0 {
				fmt.Printf("\t%s -> %s\n", set.Name, strings.Join(set.Caps, " "))
			}
		}
	}

	// No New Privileges
	fmt.Printf("No New Privileges: %t\n", proc.GetNoNewPrivileges())

	// Seccomp
	fmt.Printf("Seccomp: %s\n", proc.GetSeccompEnforcingMode())
	seccompIter()

	// Runtime sockets
	fmt.Println("Looking for container runtime sockets")
	findRuntimeSockets("/")
}
