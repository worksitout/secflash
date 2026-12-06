// Sample for sf-go-path: net/http with gorilla/mux, a file served or written by a path the
// request names.
package samples

import (
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gorilla/mux"
)

func ServeReport(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("report")
	http.ServeFile(w, r, filepath.Join("reports", name)) // expect: sf-go-path
}

func SaveAttachment(w http.ResponseWriter, r *http.Request) {
	dir := mux.Vars(r)["dir"]
	f, err := os.Create("attachments/" + dir + "/file.bin") // expect: sf-go-path
	if err != nil {
		return
	}
	defer f.Close()
	io.Copy(f, r.Body)
}
