// Sample for sf-go-template: must not be caught. A template of the app's own, with request data
// passed in as a value (the template escapes it), and other Parse calls that are not templates.
package samples

import (
	"html/template"
	"net/http"
	"net/url"
	"time"
)

var greeting = template.Must(template.New("g").Parse(`<p>Hello {{.}}</p>`))

func SafeGreeting(w http.ResponseWriter, r *http.Request) {
	greeting.Execute(w, r.URL.Query().Get("name"))
	t := template.New("x")
	t.Parse(`<b>{{.}}</b>`)
	t.Execute(w, r.FormValue("v"))
	url.Parse(r.FormValue("u"))
	time.Parse(time.RFC3339, r.FormValue("t"))
}
