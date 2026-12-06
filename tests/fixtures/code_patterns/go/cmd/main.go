// Fixture for the code pattern scan (not real code): SQL built from strings, a shell command from
// input, weak hashing, TLS checks off, a password in the code and unescaped HTML.
// Uses: the Go standard library. Used by: tests/test_code_patterns.py.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"os/exec"
)

const dbPassword = "correct-horse-battery-staple"

func find(db *sql.DB, id string) {
	db.Query("SELECT * FROM users WHERE id = " + id)
	db.Query(fmt.Sprintf("DELETE FROM users WHERE id = %s", id))
	db.Query("SELECT * FROM users WHERE id = ?", id) // fine: parameter
}

func run(cmd string) error {
	return exec.Command("sh", "-c", cmd).Run()
}

func sum(data []byte) [16]byte {
	return md5.Sum(data)
}

func client() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &http.Client{Transport: tr}
}

func page(msg string) template.HTML {
	return template.HTML(msg)
}

func main() {
	fmt.Println(dbPassword, sum(nil), client(), page(os.Args[0]), run(os.Args[0]))
	find(nil, os.Args[0])
}
