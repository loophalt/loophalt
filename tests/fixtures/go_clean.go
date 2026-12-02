// Fixture: clean Go — the scanner must report ZERO findings here.
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/csrf"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

var db *sql.DB
var users *mongo.Collection

func fileChecksum(data []byte) [32]byte {
	return sha256.Sum256(data) // safe: checksum of file data
}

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

// REDOS002-safe: a fixed literal pattern and QuoteMeta-wrapped input stay silent.
var fixedRe = regexp.MustCompile(`^\d+$`) // REDOS002-safe (literal)

func searchUsersSafe(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rx, _ := regexp.Compile(regexp.QuoteMeta(q)) // REDOS002-safe (escaped)
	_ = rx
	rx2, _ := regexp.Compile("^abc$") // REDOS002-safe (literal)
	_ = rx2
}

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

// --- Issue #79: protected Go counterparts ---
func protectedFormRoutes(r *gin.Engine) {
	// gorilla token middleware: every mutating route gets a token
	// check, so the POST below stays silent (the marker covers the
	// whole file).
	tokenMiddleware := csrf.Protect([]byte(os.Getenv("CSRF_KEY")))
	r.Use(tokenMiddleware)
	r.POST("/submit", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "saved")
	}) // Issue #79-safe: token middleware
}

func setSessionCookie(w http.ResponseWriter) {
	// Strict same-site session cookies are a defence on their own.
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "abc",
		SameSite: http.SameSiteStrictMode,
		Secure:   true,
		HttpOnly: true,
	}) // Issue #79-safe: strict same-site session cookie
}

// --- Issue #157-safe: NOSQL001 Go counterparts ---
func mongoLookupSafe(w http.ResponseWriter, r *http.Request) {
	// NOSQL001-safe: a literal filter carries no user input.
	users.FindOne(context.Background(), bson.M{"_id": "507f1f77bcf86cd799439011"})
}
