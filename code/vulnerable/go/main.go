// Deliberately vulnerable. Test data for SAST tools, do not deploy.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

const apiKey = "sk_test_FAKEFAKEFAKEFAKEFAKEFAKE" // fake hardcoded key

var db *sql.DB

func user(w http.ResponseWriter, r *http.Request) {
	rows, _ := db.Query("SELECT * FROM users WHERE name = '" + r.URL.Query().Get("name") + "'") // SQL injection
	defer rows.Close()
}

func ping(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+r.URL.Query().Get("host")).Output() // command injection
	w.Write(out)
}

func file(w http.ResponseWriter, r *http.Request) {
	data, _ := os.ReadFile(filepath.Join("/srv/files", r.URL.Query().Get("name"))) // path traversal
	w.Write(data)
}

func fetch(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // TLS verification off
	resp, _ := client.Get(r.URL.Query().Get("url"))                                                         // SSRF
	defer resp.Body.Close()
}

func token(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "%x", md5.Sum([]byte(fmt.Sprint(rand.Int())))) // weak random + weak hash
}

func main() {
	http.HandleFunc("/user", user)
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/file", file)
	http.HandleFunc("/fetch", fetch)
	http.HandleFunc("/token", token)
	http.ListenAndServe(":8080", nil) // no TLS, no timeouts
}
