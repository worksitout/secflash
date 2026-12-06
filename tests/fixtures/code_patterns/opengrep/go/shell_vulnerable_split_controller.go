// Sample for sf-go-shell, first half of a two-file case: a chi handler reads the request and
// hands the value on. The command is built in shell_vulnerable_split_service.go, in the same
// package, where the line must be caught.
package samples

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func Traceroute(w http.ResponseWriter, r *http.Request) {
	host := chi.URLParam(r, "host")
	out, err := traceHost(r.Context(), host)
	if err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.Write(out)
}
