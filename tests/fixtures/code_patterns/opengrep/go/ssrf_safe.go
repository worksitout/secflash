// Sample for sf-go-ssrf: must not be caught. An address whose host is written out (only the
// path changes), an address parsed and its host checked, a host checked by the app's own
// allow-list function, a client whose dialer checks each address it connects to, and a
// number read out first.
package samples

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

var publicOnlyDial func(ctx context.Context, network, addr string) (net.Conn, error)

var allowedHosts = map[string]bool{"api.example.com": true}

func isAllowedHost(u *url.URL) bool { return allowedHosts[u.Host] }

func SafeProfile(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	http.Get(fmt.Sprintf("https://api.github.com/users/%s", user))
	http.Get("https://api.example.com/search?q=" + url.QueryEscape(user))
}

func SafeCheckedURL(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("url")
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if u.Host != "images.example.com" {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	http.Get(raw)
	other, err := url.Parse(r.FormValue("other"))
	if err != nil || !isAllowedHost(other) {
		return
	}
	http.Get(other.String())
}

func SafeDialer(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = publicOnlyDial
	guarded := &http.Client{Transport: transport}
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return
	}
	guarded.Do(req)
}

func SafePage(w http.ResponseWriter, r *http.Request) {
	page, err := strconv.Atoi(r.FormValue("page"))
	if err != nil {
		return
	}
	http.Get("https://api.example.com/items?page=" + strconv.Itoa(page))
}
