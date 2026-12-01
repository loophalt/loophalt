// Fixture: clean Go — the scanner must report ZERO findings here.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
)

var db *sql.DB

func getUser(id string) {
	db.Query("SELECT * FROM users WHERE id = $1", id) // parameterized
}

func handle(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id") // tainted but safely parameterized
	db.QueryRow("SELECT * FROM t WHERE id = $1", id)
}

func runIt() {
	exec.Command("/usr/bin/ls", "-la").Run() // direct binary, no shell
}

func strongCrypto(key []byte) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	_ = block
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil { // random IV
		return
	}
}

func encryptSafe(key, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil { // CRY005-safe: random IV
		return nil
	}
	enc := cipher.NewCBCEncrypter(block, iv)
	out := make([]byte, len(plaintext))
	enc.CryptBlocks(out, plaintext)
	return out
}

func makeToken() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return ""
	}
	return n.String()
}

func secureClient() {
	tr := &http.Transport{}
	_ = tr
	_ = http.DefaultClient
}

// --- 2026 expansion: safe counterparts (must stay silent) ---
var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`) // REDOS001-safe

func modernTLSClient() {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}} // TLS002-safe
	_ = tr
}

func rootCAsClient(pool *x509.CertPool) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}} // TLS004-safe
	_ = tr
}

func renderStatic() {
	// XSS005-safe: static literals keep escaping bypass off the table
	out := template.HTML("<b>hello</b>")
	_ = out
	_ = template.HTML(`<i>fixed markup</i>`)
}

func uploadDocSafe(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("doc")
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	defer file.Close()
	ext := strings.ToLower(filepath.Ext(header.Filename))
	allowedExtensions := map[string]bool{".jpg": true, ".png": true}
	if !allowedExtensions[ext] {
		http.Error(w, "type not allowed", http.StatusBadRequest)
		return
	}
	sniff := make([]byte, 512)
	if _, err := file.Read(sniff); err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	ct := http.DetectContentType(sniff)
	if ct != "image/jpeg" && ct != "image/png" {
		http.Error(w, "type not allowed", http.StatusBadRequest)
		return
	}
	name := make([]byte, 16)
	if _, err := rand.Read(name); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	dst := "/srv/uploads/" + hex.EncodeToString(name) + ".bin"
	out, err := os.Create(dst)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	defer out.Close()
	io.Copy(out, file)
}

// --- AUTH001-safe: Go routes protected by auth middleware ---
func goAuthRoutesClean(r *gin.Engine, mux *mux.Router) {
	admin := r.Group("/admin", AuthMiddleware())
	admin.GET("/users", listUsers) // AUTH001-safe: group carries auth
	r.GET("/admin/users", AuthMiddleware(), listUsers) // AUTH001-safe: inline middleware
	r.GET("/public/info", infoHandler) // AUTH001-safe: not a sensitive path
	secure := mux.PathPrefix("/admin").Subrouter()
	secure.Use(AuthMiddleware)
	secure.HandleFunc("/panel", panelHandler) // AUTH001-safe: subrouter has auth
	r.Route("/settings", func(r chi.Router) {
		r.Use(AuthMiddleware)
		r.Get("/profile", getProfile) // AUTH001-safe: block has auth middleware
	})
}


// --- HDR001-safe: baseline headers set in middleware, then served ---
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

func serveSecure() {
	http.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	log.Fatal(http.ListenAndServe(":8080", securityHeaders(http.DefaultServeMux)))
}

// --- Issue #167: JWT002-safe Go counterparts ---
func parseTokenSafe(t string, claims jwt.Claims, keyFunc jwt.Keyfunc) {
	_, _ = jwt.ParseWithClaims(t, claims, keyFunc, jwt.WithValidMethods([]string{"HS256"})) // JWT002-safe
	_, _ = jwt.ParseWithClaims(t, claims, keyFunc) // JWT002-safe: real key func, no disabling option
}

// --- Issue #75: JWT001-safe Go counterparts ---
func parseVerified(t string, claims jwt.Claims, key []byte) {
	keyFunc := func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}
	_, _ = jwt.ParseWithClaims(t, claims, keyFunc) // JWT001-safe: real key func
	_, _ = jwt.Parse(t, keyFunc) // JWT001-safe: real key func
}

// --- Issue #84: LDAP001-safe Go counterparts ---
func searchUserSafe(w http.ResponseWriter, r *http.Request, conn *ldap.Conn) {
	username := r.URL.Query().Get("u") // tainted
	safe := ldap.EscapeFilter(username)
	filter := fmt.Sprintf("(uid=%s)", safe)
	req, _ := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, []string{"dn"}, nil) // LDAP001-safe: escaped
	_, _ = conn.Search(req)
	_ = req
}

func searchUserStatic(conn *ldap.Conn) {
	req, _ := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid=admin)", []string{"dn"}, nil) // LDAP001-safe: static filter
	_, _ = conn.Search(req)
	_ = req
}
