//go:build !unix

package terminal

import (
	"errors"
	"os"
	"os/exec"
)

var errPTYUnsupported = errors.New("native PTY is only supported on Unix systems")

func startWithPTY(_ *exec.Cmd, _, _ int) (*os.File, error) {
	return nil, errPTYUnsupported
}

func resizePTY(_ *os.File, _, _ int) error {
	return nil
}

func killProcessGracefully(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
