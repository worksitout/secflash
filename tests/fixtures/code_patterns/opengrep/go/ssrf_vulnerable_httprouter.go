// Sample for sf-go-ssrf: httprouter handlers that connect to a host the request names.
package samples

import (
	"net"
	"net/http"

	"github.com/julienschmidt/httprouter"
)

var client = &http.Client{}

func CheckPort(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	host := ps.ByName("host")
	conn, err := net.Dial("tcp", host+":443") // expect: sf-go-ssrf
	if err != nil {
		return
	}
	conn.Close()
}

func Fetch(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {
	target := r.Header.Get("X-Upstream")
	client.Get(target) // expect: sf-go-ssrf
}
