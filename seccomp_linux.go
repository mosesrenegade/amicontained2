package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

//go:generate go run ./internal/gensyscalls

type syscallEntry struct {
	nr   int
	name string
}

// skipSyscalls must never be probed: they block forever, terminate or fork the
// process, or change its seccomp state.
var skipSyscalls = map[string]bool{
	// These cause a hang.
	"RT_SIGRETURN": true, "SIGRETURN": true, "SELECT": true, "_NEWSELECT": true,
	"PAUSE": true, "PSELECT6": true, "PSELECT6_TIME64": true, "PPOLL": true,
	"PPOLL_TIME64": true,
	// These exit the process.
	"EXIT": true, "EXIT_GROUP": true,
	// Things break horribly if these are called and succeed.
	"CLONE": true, "CLONE3": true, "FORK": true, "VFORK": true,
	// Skip seccomp itself.
	"SECCOMP": true,
	// These raise SIGILL when not called from a uprobe trampoline (Linux 6.11+).
	"URETPROBE": true, "UPROBE": true,
	// With CAP_SYS_TTY_CONFIG this hangs up the controlling terminal, and it
	// takes no arguments that could make it fail harmlessly.
	"VHANGUP": true,
}

// Argument values that make a syscall fail argument validation.
const (
	badFD = ^uintptr(0) // -1: never a valid file descriptor, IPC id or key
)

// probeArgs replaces the zeroed arguments for syscalls where zeros have side
// effects: fd 0 is stdin, IPC id 0 is a real object, cmd 0 is often IPC_RMID,
// and NULL often means "turn off". The replacements still pass through the
// seccomp filter and the kernel's permission checks (so EPERM from a filter
// or a missing capability is reported the same way) but then fail argument
// validation instead of doing anything.
var probeArgs = map[string][3]uintptr{
	// 0 is PTRACE_TRACEME, which leaves the probing thread stopped under the
	// parent process on the next signal and hangs the whole program.
	"PTRACE": {unix.PTRACE_PEEKDATA, 0, 0},

	// fd 0 is stdin: don't close, chmod, chown, truncate, seek, shut down,
	// touch, or load a module / kernel from it.
	"CLOSE":            {badFD, 0, 0},
	"CLOSE_RANGE":      {1, 0, 0}, // first > last: EINVAL
	"FCHMOD":           {badFD, 0, 0},
	"FCHOWN":           {badFD, 0, 0},
	"FCHOWN32":         {badFD, 0, 0},
	"FTRUNCATE":        {badFD, 0, 0},
	"FTRUNCATE64":      {badFD, 0, 0},
	"LSEEK":            {badFD, 0, 0},
	"_LLSEEK":          {badFD, 0, 0},
	"SHUTDOWN":         {badFD, 0, 0},
	"FUTIMESAT":        {badFD, 0, 0},
	"UTIMENSAT":        {badFD, 0, 0},
	"UTIMENSAT_TIME64": {badFD, 0, 0},
	"FINIT_MODULE":     {badFD, 0, 0},
	"KEXEC_FILE_LOAD":  {badFD, badFD, 0},

	// SysV IPC: id 0 is the first object in the namespace and cmd 0 is
	// IPC_RMID; key 0 is IPC_PRIVATE, which creates a new queue.
	"SHMCTL": {badFD, 0, 0},
	"MSGCTL": {badFD, 0, 0},
	"SEMCTL": {badFD, 0, 0},
	"SHMAT":  {badFD, 0, 0},
	"MSGGET": {badFD, 0, 0},

	// A NULL name with length 0 blanks the hostname; length -1 is EINVAL.
	"SETHOSTNAME":   {0, badFD, 0},
	"SETDOMAINNAME": {0, badFD, 0},
	// Zero segments unloads the loaded kexec kernel; too many is EINVAL.
	"KEXEC_LOAD": {0, 1 << 20, 0},
	// NULL turns process accounting off; a bad pointer is EFAULT.
	"ACCT": {1, 0, 0},
	// A size of 0 clears the supplementary groups; -1 is EINVAL.
	"SETGROUPS":   {badFD, 0, 0},
	"SETGROUPS32": {badFD, 0, 0},
}

// seccompIter calls every syscall with zeroed arguments to find out which
// ones the seccomp filter blocks.
func seccompIter() {
	if len(syscalls) == 0 {
		fmt.Println("Blocked Syscalls: syscall probing is not supported on this architecture")
		return
	}

	var allowed, blocked []string

	for _, sc := range syscalls {
		if skipSyscalls[sc.name] {
			continue
		}

		// The call may block, so invoke asynchronously and rely on rejections
		// being fast.
		args := probeArgs[sc.name]
		errs := make(chan error, 1)
		go func(nr uintptr) {
			// Credentials, scheduling and similar state set by a raw
			// syscall belong to the calling OS thread. Lock this goroutine
			// to its thread and never unlock, so the runtime discards the
			// thread when the goroutine exits instead of reusing it.
			runtime.LockOSThread()
			_, _, err := unix.Syscall(nr, args[0], args[1], args[2])
			errs <- err
		}(uintptr(sc.nr))

		var err error
		select {
		case err = <-errs:
		case <-time.After(100 * time.Millisecond):
			// The syscall was allowed, but it didn't return.
		}

		switch {
		case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
			// Docker and most runtimes return EPERM, LXC returns EACCES.
			blocked = append(blocked, sc.name)
		case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EOPNOTSUPP):
			// Not implemented by this kernel, or rejected by a profile that
			// predates the syscall: neither allowed nor blocked.
		default:
			allowed = append(allowed, sc.name)
		}
	}

	if debug && len(allowed) > 0 {
		fmt.Printf("Allowed Syscalls (%d):\n", len(allowed))
		fmt.Printf("\t%s\n", strings.Join(allowed, " "))
	}

	if len(blocked) > 0 {
		fmt.Printf("Blocked Syscalls (%d):\n", len(blocked))
		fmt.Printf("\t%s\n", strings.Join(blocked, " "))
	}
}
