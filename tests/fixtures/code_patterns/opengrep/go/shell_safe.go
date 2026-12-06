// Sample for sf-go-shell: must not be caught. Request data passed as one argument of a fixed
// program (no shell reads it), a number read out first, a value checked against the app's own
// list, a quoted value, and a shell line made only of the app's own text.
package samples

import (
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strconv"

	"github.com/alessio/shellescape"
)

var hostName = regexp.MustCompile(`^[a-z0-9.-]+$`)
var tools = []string{"dig", "whois"}

func SafeLookup(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	exec.Command("dig", "+short", host).Run()
	exec.CommandContext(r.Context(), "nslookup", host).Run()
}

func SafeCount(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("n"))
	if err != nil {
		return
	}
	exec.Command("sh", "-c", "seq "+strconv.Itoa(n)).Run()
}

func SafeChecked(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if !hostName.MatchString(host) {
		return
	}
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	tool := r.FormValue("tool")
	if !slices.Contains(tools, tool) {
		return
	}
	exec.Command(tool, "example.com").Run()
	name := r.FormValue("name")
	exec.Command("bash", "-c", "echo "+shellescape.Quote(name)).Run()
}

func SafeFixed(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", "uptime && df -h").Run()
}
