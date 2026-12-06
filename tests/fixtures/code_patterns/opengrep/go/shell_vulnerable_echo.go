// Sample for sf-go-shell: Echo handlers that hand request data to a shell line, or let it pick
// the program that is run.
package samples

import (
	"os/exec"

	"github.com/labstack/echo/v4"
)

func Ping(c echo.Context) error {
	host := c.QueryParam("host")
	out, err := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput() // expect: sf-go-shell
	if err != nil {
		return err
	}
	return c.String(200, string(out))
}

func RunTool(c echo.Context) error {
	tool := c.FormValue("tool")
	out, _ := exec.Command(tool, "--version").Output() // expect: sf-go-shell
	return c.String(200, string(out))
}

type convertJob struct {
	Format string `json:"format"`
}

func Convert(c echo.Context) error {
	var job convertJob
	if err := c.Bind(&job); err != nil {
		return err
	}
	line := "convert input.png output." + job.Format
	exec.CommandContext(c.Request().Context(), "/bin/bash", "-c", line).Run() // expect: sf-go-shell
	return nil
}
