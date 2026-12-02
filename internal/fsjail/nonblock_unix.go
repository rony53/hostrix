//go:build unix

package fsjail

import "syscall"

// nonblock stops open(2) from hanging on FIFOs; regular files are unaffected.
const nonblock = syscall.O_NONBLOCK
