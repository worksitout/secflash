// Sample for sf-go-xss: net/http handlers that send request data as HTML: text that starts with
// a tag (net/http sends it as text/html), a response typed text/html, and template.HTML.
package samples

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
)

var profile = template.Must(template.New("p").Parse(`<div>{{.}}</div>`))

func Hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name) // expect: sf-go-xss
}

func Notice(w http.ResponseWriter, r *http.Request) {
	msg := r.FormValue("msg")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, "<div class=\"notice\">"+msg+"</div>") // expect: sf-go-xss
}

func Bio(w http.ResponseWriter, r *http.Request) {
	bio := template.HTML(r.FormValue("bio")) // expect: sf-go-xss
	profile.Execute(w, bio)
}
