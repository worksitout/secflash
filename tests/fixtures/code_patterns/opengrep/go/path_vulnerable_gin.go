// Sample for sf-go-path: gin handlers that read, send or delete a file whose path comes from the
// request (filepath.Join and filepath.Clean keep a ../ that climbs out of the folder).
package samples

import (
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
)

const uploads = "./uploads"

func Download(c *gin.Context) {
	name := c.Query("file")
	c.File(filepath.Join(uploads, name)) // expect: sf-go-path
}

func ReadNote(c *gin.Context) {
	p := filepath.Clean(c.Param("note"))
	data, err := os.ReadFile(filepath.Join("notes", p)) // expect: sf-go-path
	if err != nil {
		c.String(404, "not found")
		return
	}
	c.Data(200, "text/plain", data)
}

func RemoveExport(c *gin.Context) {
	var req struct {
		Path string `json:"path"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	os.Remove(req.Path) // expect: sf-go-path
}
