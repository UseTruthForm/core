//go:build !windows

package sources

import (
	"os"
	"os/exec"
	"syscall"
)

const shell, shellFlag = "sh", "-c"

// openToRead opens a file without waiting on it: a FIFO opened to read
// waits for a writer, and would hold a restore past any timeout.
func openToRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// systemDirs are where a file is the system's state, not a value a person
// put there: /proc/self/environ is the whole environment of the restore.
var systemDirs = []string{"/proc", "/sys", "/dev"}

// wholeGroup has a command run in a process group of its own, and has a
// cancel end the group: the command and what it started.
func wholeGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
