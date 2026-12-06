// Sample for sf-go-redirect: net/http and Echo handlers that send the visitor to an address the
// request names.
package samples

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

func AfterLogin(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	http.Redirect(w, r, next, http.StatusFound) // expect: sf-go-redirect
}

func Out(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.URL.Query().Get("to")) // expect: sf-go-redirect
	w.WriteHeader(http.StatusSeeOther)
}

func Bounce(c echo.Context) error {
	return c.Redirect(http.StatusFound, c.QueryParam("return_to")) // expect: sf-go-redirect
}
