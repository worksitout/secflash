// Sample for sf-go-xss: must not be caught. Escaped text, plain text that starts with no tag
// (net/http sends it as text/plain), JSON, a template that escapes the value itself, gin's
// c.String and c.JSON, and a value cleaned by an HTML sanitizer.
package samples

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/microcosm-cc/bluemonday"
)

var page = template.Must(template.New("page").Parse(`<p>{{.}}</p>`))
var policy = bluemonday.UGCPolicy()

func SafeHello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))
	fmt.Fprintf(w, "Hello %s", name)
	page.Execute(w, name)
}

func SafeJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	out, _ := json.Marshal(map[string]string{"q": r.FormValue("q")})
	w.Write(out)
}

func SafeTyped(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	bio := policy.Sanitize(r.FormValue("bio"))
	w.Write([]byte("<div>" + bio + "</div>"))
	w.Write([]byte(template.HTMLEscapeString(r.FormValue("title"))))
}

func SafeGinText(c *gin.Context) {
	c.String(200, "you searched for %s", c.Query("q"))
	c.JSON(200, gin.H{"q": c.Query("q")})
	c.Data(200, "text/plain; charset=utf-8", []byte(c.Query("q")))
}
