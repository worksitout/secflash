// Sample for sf-go-template: gin handlers that parse request data as the template itself, so
// the visitor picks what it prints and calls.
package samples

import (
	"fmt"
	"html/template"

	"github.com/gin-gonic/gin"
)

func Banner(c *gin.Context) {
	text := fmt.Sprintf("<h2>Results for %s</h2>", c.Query("q"))
	t, err := template.New("banner").Parse(text) // expect: sf-go-template
	if err != nil {
		return
	}
	t.Execute(c.Writer, c)
}

func TemplatePreview(c *gin.Context) {
	t := template.New("preview").Funcs(template.FuncMap{})
	t, _ = t.Parse(c.PostForm("tpl")) // expect: sf-go-template
	t.Execute(c.Writer, nil)
}
