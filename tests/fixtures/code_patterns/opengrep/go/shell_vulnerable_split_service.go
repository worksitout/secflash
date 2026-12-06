// Sample for sf-go-shell, second half of a two-file case: nothing here reads what was sent. The
// host comes from shell_vulnerable_split_controller.go, and the marked line must be caught.
package samples

import (
	"context"
	"os/exec"
)

func traceHost(ctx context.Context, host string) ([]byte, error) {
	return exec.CommandContext(ctx, "bash", "-c", "traceroute "+host).Output() // expect: sf-go-shell
}
