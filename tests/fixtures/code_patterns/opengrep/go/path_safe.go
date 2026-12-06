// Sample for sf-go-path: must not be caught. Only the file's own name kept (filepath.Base, an
// upload's Filename), the path cleaned as a rooted one, a full path checked to stay in its
// folder, filepath.IsLocal, a check for ".." (also as one part of a longer condition, in a
// helper), and a number read out first.
package samples

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const root = "/srv/files"

func SafeDownload(c *gin.Context) {
	name := filepath.Base(c.Query("file"))
	c.File(filepath.Join(root, name))
	file, err := c.FormFile("upload")
	if err != nil {
		return
	}
	c.SaveUploadedFile(file, filepath.Join(root, file.Filename))
}

func SafeRooted(w http.ResponseWriter, r *http.Request) {
	clean := filepath.Clean("/" + r.URL.Query().Get("p"))
	http.ServeFile(w, r, filepath.Join(root, clean))
}

func SafePrefix(w http.ResponseWriter, r *http.Request) {
	full := filepath.Join(root, r.FormValue("p"))
	if !strings.HasPrefix(full, root+string(filepath.Separator)) {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	os.ReadFile(full)
	rel := r.FormValue("rel")
	if !filepath.IsLocal(rel) {
		return
	}
	os.Remove(filepath.Join(root, rel))
}

func SafeChunk(c *gin.Context) {
	saveChunk(c.PostForm("name"), c.PostForm("md5"))
}

func saveChunk(name string, sum string) error {
	if strings.Contains(name, "..") || strings.Contains(sum, "..") {
		return os.ErrInvalid
	}
	return os.MkdirAll(root+"/chunks/"+sum+"/"+name, 0o755)
}

func SafeNumbered(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("page"))
	if err != nil {
		return
	}
	os.ReadFile(filepath.Join(root, "page-"+strconv.Itoa(n)+".html"))
}
