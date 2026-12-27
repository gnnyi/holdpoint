//go:build unix

package audit

import (
	"os"
	"syscall"
)

// lock takes an exclusive lock. Two writers would each extend the same head and
// fork the chain. The kernel drops the lock when the process exits.
func lock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
