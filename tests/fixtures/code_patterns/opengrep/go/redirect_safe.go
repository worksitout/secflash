// Sample for sf-go-redirect: must not be caught. A path on the app's own site with a value after
// it, the page the visitor came from, an address checked to start on the own site, an address
// parsed and its host checked, the app's own relative-path check (also as one part of a
// longer condition), and gin redirecting to a fixed page.
package samples

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

func SafeProfileRedirect(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	http.Redirect(w, r, "/users/"+id, http.StatusFound)
	http.Redirect(w, r, "/search?q="+url.QueryEscape(r.FormValue("q")), http.StatusFound)
	http.Redirect(w, r, r.Header.Get("Referer"), http.StatusFound)
}

func SafeNext(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
	back := r.FormValue("back")
	u, err := url.Parse(back)
	if err != nil || u.Host != "" {
		return
	}
	http.Redirect(w, r, back, http.StatusFound)
}

func isRelativePath(u string) bool { return strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") }

func SafeLoginDone(w http.ResponseWriter, r *http.Request) {
	redirectURL := r.FormValue("redirect_url")
	if redirectURL != "" && isRelativePath(redirectURL) {
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func SafeGin(c *gin.Context) {
	if c.Query("done") == "1" {
		c.Redirect(http.StatusFound, "/thanks")
	}
}
