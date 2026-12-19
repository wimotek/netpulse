//go:build unix

package terminal

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

func startWithPTY(cmd *exec.Cmd, cols, rows int) (*os.File, error) {
	return pty.StartWithSize(cmd, &pty.Winsize{
		Rows: uint16(clampInt(rows, 5, 500)),
		Cols: uint16(clampInt(cols, 20, 500)),
	})
}

func resizePTY(ptmx *os.File, cols, rows int) error {
	if ptmx == nil {
		return nil
	}
	return pty.Setsize(ptmx, &pty.Winsize{
		Rows: uint16(clampInt(rows, 5, 500)),
		Cols: uint16(clampInt(cols, 20, 500)),
	})
}

func killProcessGracefully(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
}
