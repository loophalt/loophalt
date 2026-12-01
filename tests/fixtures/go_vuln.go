// Fixture: vulnerable Go (intentionally insecure — scanner must flag)
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	texttemplate "text/template"

	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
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
	hash := md5.Sum([]byte(password)) // CRY001
	_ = hash
	sum := sha1.Sum([]byte(password)) // CRY002
	_ = sum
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

func uploadDoc(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("doc") // UPL001
	defer file.Close()
	dst, _ := os.Create("/var/www/uploads/" + header.Filename)
	defer dst.Close()
	io.Copy(dst, file)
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

// --- Issue #167: JWT002 Go port ---
func parseToken(t string, claims jwt.Claims, keyFunc jwt.Keyfunc) {
	_, _ = jwt.ParseWithClaims(t, claims, keyFunc, jwt.WithValidMethods([]string{"none"})) // JWT002
	_, _ = jwt.ParseWithClaims(t, claims, keyFunc, jwt.WithoutClaimsValidation()) // JWT002
}

// --- Issue #75: JWT001 Go port ---
func parseUnverified(t string) {
	parser := jwt.NewParser()
	_, _, _ = parser.ParseUnverified(t, jwt.MapClaims{}) // JWT001
	_, _ = jwt.Parse(t, nil) // JWT001: nil key function
	_, _ = jwt.ParseWithClaims(t, jwt.MapClaims{}, nil) // JWT001: nil key function
}

// --- Issue #95: Go taint sinks SSRF001/PATH001/PATH002 ---
func fetchRemote(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u") // tainted
	resp, _ := http.Get(u) // SSRF001: user-influenced URL in outbound request
	_ = resp
}

func fetchRemoteDirect(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get(r.URL.Query().Get("u")) // SSRF001: tainted source inline
}

func readUserFile(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("f") // tainted
	data, _ := os.ReadFile(name) // PATH001: file access with user-influenced path
	_ = data
}

func readArgFile() {
	data, _ := os.ReadFile(os.Args[1]) // PATH001: path from command-line argument
	_ = data
}

func readTraversalFile(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("f") // tainted
	f, _ := os.Open("../data/" + name) // PATH002: '..' traversal with user input
	_ = f
}

// --- Issue #168: fixture coverage for SEC003/SEC004/REDIR001/EVAL001 (Go) ---
func hardcodedSecrets() {
	pem := "-----BEGIN PRIVATE KEY-----" // SEC003
	_ = pem
	id := "AKIAIOSFODNN7EXAMPLE" // SEC004
	_ = id
}

func redirectUser(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next") // tainted
	http.Redirect(w, r, next, http.StatusFound) // REDIR001
}

// Go has no eval builtin; this line only pins EVAL001's declared Go
// coverage (issue #168 offers this or narrowing the declared languages).
func evalDynamic(r *http.Request) {
	eval(r.URL.Query().Get("code")) // EVAL001
}

// --- Issue #261: variable-mediated SQLI003 ---
func handleVarSQL(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	query := "SELECT * FROM items WHERE id = " + id
	db.Query(query) // SQLI003 concat via variable
}

// --- Issue #84: LDAP001 Go port ---
func searchUser(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	username := r.URL.Query().Get("u") // tainted
	filter := fmt.Sprintf("(uid=%s)", username)
	req, _ := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"dn"}, nil) // LDAP001
	_, _ = conn.Search(req)
	_ = req
}
