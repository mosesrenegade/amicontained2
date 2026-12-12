//go:build linux && !386 && !amd64 && !arm && !arm64 && !loong64 && !ppc64le && !riscv64 && !s390x

package main

// syscalls is empty on architectures without a generated table; see
// internal/gensyscalls.
var syscalls []syscallEntry
