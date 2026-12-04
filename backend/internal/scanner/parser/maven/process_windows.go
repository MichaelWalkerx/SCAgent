//go:build windows

package maven

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

const createNewProcessGroup = 0x00000200

func configureMavenProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewProcessGroup}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		pid := processID(command)
		if pid != "" {
			_ = exec.Command("taskkill", "/T", "/F", "/PID", pid).Run()
		}
		return command.Process.Kill()
	}
	command.WaitDelay = 5 * time.Second
}
