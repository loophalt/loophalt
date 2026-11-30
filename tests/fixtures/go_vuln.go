// Fixture: vulnerable Go (intentionally insecure — scanner must flag)
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"log"
	"math/rand"
	"net/http"
	"os/exec"
	"regexp"
	texttemplate "text/template"
)

var db *sql.DB

const apiKey = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1" // SEC001
const password = "s3cr3t-p@ssw0rd-2024" // SEC002

func getUser(name string) {
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name) // SQLI003
	db.Query(q)
}

func handle(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id") // tainted
	db.Query("SELECT * FROM t WHERE id = " + id) // SQLI003 concat (tainted)
}

func runIt(userCmd string) {
	exec.Command("sh", "-c", userCmd).Run() // CMD003 critical
}

func weakCrypto() {
	block, _ := des.NewCipher([]byte("12345678")) // CRY003 + CRY005
	_ = block
	iv := []byte("0123456789abcdef") // CRY004 hardcoded IV
	_ = iv
}

func encryptZeroIV(key, plaintext []byte) []byte {
	block, _ := aes.NewCipher(key)
	enc := cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)) // CRY005 zero IV
	out := make([]byte, len(plaintext))
	enc.CryptBlocks(out, plaintext)
	return out
}

func encryptZeroIVVar(key, plaintext []byte) []byte {
	block, _ := aes.NewCipher(key)
	iv := make([]byte, aes.BlockSize)
	enc := cipher.NewCBCEncrypter(block, iv) // CRY005 zero IV via variable
	out := make([]byte, len(plaintext))
	enc.CryptBlocks(out, plaintext)
	return out
}

func makeToken() string {
	token := fmt.Sprintf("%06d", rand.Intn(1000000)) // RAND003
	return token
}

func insecureClient() {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // TLS004
	_ = tr
}

func insecureClientMultiline() {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // TLS004
	}
	_ = tr
}

// --- 2026 expansion: new-rule coverage ---
func oldTLSClient() {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}} // TLS002
	_ = tr
}

var emailRe = regexp.MustCompile(`^(a+)+$`) // REDOS001

func logToken(token string) {
	log.Printf("user token: %s", token) // LOG001
}

func renderBio(w http.ResponseWriter, r *http.Request) {
	bio := r.URL.Query().Get("bio") // tainted
	out := template.HTML(bio) // XSS005: escaping bypass on tainted input
	_ = out
	_ = template.HTML(r.URL.Query().Get("bio")) // XSS005 direct source
	_ = template.HTML("<b>" + bio + "</b>") // XSS005 concatenation
}

func renderPage(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	tmpl := texttemplate.Must(texttemplate.New("page").Parse("<h1>{{.}}</h1>"))
	_ = tmpl.ExecuteTemplate(w, "page", name) // XSS005: text/template into ResponseWriter
}

// --- AUTH001: Go routes without auth middleware ---
func goAuthRoutes(r *gin.Engine, mux *mux.Router) {
	r.GET("/admin/users", listUsers) // AUTH001: gin route, no middleware
	mux.HandleFunc("/internal/metrics", metricsHandler) // AUTH001: mux, no auth
	r.Route("/admin", func(r chi.Router) {
		r.Get("/users", listUsers) // AUTH001: chi route, no auth in block
	})
}


// --- HDR001: HTTP server with handlers but no security headers ---
func main() {
	http.HandleFunc("/user", handle)
	http.HandleFunc("/bio", renderBio)
	log.Fatal(http.ListenAndServe(":8080", nil)) // HDR001: no headers set
}

// --- Issue #97: ERR001 error leak + CORS001 wildcard origin ---
func handleErr(w http.ResponseWriter, r *http.Request, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError) // ERR001
}

var corsConfig = struct {
	AllowedOrigins []string
}{
	AllowedOrigins: []string{"*"}, // CORS001
}
// --- DOS001: Go servers with no timeouts (Slowloris) ---
func startBareServer() {
	log.Fatal(http.ListenAndServe(":8080", nil)) // DOS001
}

func startBareTLSServer() {
	log.Fatal(http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", nil)) // DOS001
}

func startServerNoTimeouts() {
	srv := &http.Server{Addr: ":8080"} // DOS001
	_ = srv.ListenAndServe()
}

func startServerZeroTimeout() {
	srv := &http.Server{Addr: ":8080", ReadTimeout: 0} // DOS001
	_ = srv
}

