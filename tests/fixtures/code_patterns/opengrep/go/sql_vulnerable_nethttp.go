// Sample for sf-go-sql: net/http handlers that put request data into SQL text (a query
// parameter, a form value, a JSON body decoded into a struct, a gorilla/mux path part).
package samples

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/gorilla/mux"
)

var db *sql.DB

func SearchUsers(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := db.Query("SELECT id FROM users WHERE name = '" + name + "'") // expect: sf-go-sql
	if err != nil {
		return
	}
	defer rows.Close()
}

func DeletePost(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	query := fmt.Sprintf("DELETE FROM posts WHERE id = %s", id)
	db.ExecContext(r.Context(), query) // expect: sf-go-sql
}

type listFilter struct {
	Sort string `json:"sort"`
}

func ListItems(w http.ResponseWriter, r *http.Request) {
	var f listFilter
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		return
	}
	db.QueryRow("SELECT * FROM items ORDER BY " + f.Sort) // expect: sf-go-sql
}

func ShowTeam(w http.ResponseWriter, r *http.Request) {
	slug := mux.Vars(r)["slug"]
	db.Query(fmt.Sprintf("SELECT * FROM teams WHERE slug = '%s'", slug)) // expect: sf-go-sql
}
