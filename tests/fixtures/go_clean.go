// Fixture: clean Go — the scanner must report ZERO findings here.
package main

import (
	"archive/tar"
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"plugin"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/csrf"
)

var db *sql.DB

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

// Issue #903: a scalar cast makes the value inert for SQLI003.
func castQuery(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	db.Query("SELECT * FROM t WHERE id = " + strconv.Itoa(id)) // SQLI003-safe: Atoi/Itoa cast
}

func runIt() {
	exec.Command("/usr/bin/ls", "-la").Run() // direct binary, no shell
}

func runFixed() {
	// A variable holding only a string literal is a fixed command,
	// not user input (issue #391): no CMD003.
	cmd := "ls"
	exec.Command("sh", "-c", cmd).Run()
}

func runAllowlisted(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode") // tainted, but allowlisted below
	allowed := map[string]bool{"report": true, "summary": true}
	if !allowed[mode] {
		log.Fatal("bad mode")
	}
	exec.Command("tool", mode).Run() // allowlisted arg (issue #264): no CMD003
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
	// TMO001-safe: timeouts set on the Server, so ListenAndServe is safe
	srv := &http.Server{
		Addr:              ":8080",
		Handler:           securityHeaders(http.DefaultServeMux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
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

// --- Issue #368: DOS001-safe bounded body reads ---
func readBodyBounded(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20)) // DOS001-safe
	_ = body
}

func readBodyLimited(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // DOS001-safe
	_ = body
}

func readBodyReassigned(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, _ := io.ReadAll(r.Body) // DOS001-safe: bounded above
	_ = body
}

// --- Issue #158-safe: guarded archive extraction stays silent ---
func extractZipGuarded(archive, dest string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		path := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(filepath.Clean(path), filepath.Clean(dest)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal file path: %s", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(path)
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err := io.Copy(out, rc); err != nil {
			return err
		}
	}
	return nil
}

func extractTarGuarded(archive, dest string) error {
	tf, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer tf.Close()
	tr := tar.NewReader(tf)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		path := filepath.Join(dest, hdr.Name)
		if !strings.HasPrefix(filepath.Clean(path), filepath.Clean(dest)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal file path: %s", hdr.Name)
		}
		out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err := io.Copy(out, tr); err != nil {
			return err
		}
	}
	return nil
}

// --- Issue #157: NOSQL001-safe Go counterparts ---
func mongoLiteralFilter() {
	// Literal filter: no input flows into the query, so it stays clean.
	users.FindOne(context.Background(), bson.M{"_id": "507f1f77bcf86cd799439011"})
}

func mongoSafeFilter(w http.ResponseWriter, r *http.Request) {
	// Filter rebuilt from a literal after a tainted build: only the
	// latest assignment counts, so the tainted one does not leak.
	username := r.FormValue("username")
	filter := bson.M{"username": username}
	filter = bson.M{"username": "fixed"}
	users.FindOne(context.Background(), filter)
}

// Issue #572: LOG002-safe log shapes — %-args and sanitised value.
func logLoginSafe(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username") // tainted
	log.Printf("Login attempt for user: %s", username) // LOG002-safe: %-args
	safe := strings.ReplaceAll(username, "\n", "")
	log.Println("Login attempt for user: " + safe) // LOG002-safe: sanitised
}

// --- Issue #361: EXC001-safe Go counterparts — the error is handled ---
func readHandled() error {
	data, err := os.ReadFile("a.txt")
	if err != nil {
		log.Printf("read failed: %v", err)
		return err
	}
	_ = data
	return nil
}

func readHandledBareReturn() {
	if _, err := os.ReadFile("a.txt"); err != nil {
		log.Printf("read failed: %v", err)
		return
	}
}

func readSwallowPatternInert() {
	// The pattern named only in a string, a raw string or a comment
	// is not code, so it stays silent.
	_ = "if err != nil {}"
	_ = `if err != nil {}`
	// if err != nil {}
	var user string
	if user != nil { // not an error variable, so no EXC001
	}
	_, err := os.ReadFile("a.txt")
	if err != nil {
		_ = err // explicitly acknowledged, not an empty body
	}
}

func hashPasswordSafe(pw []byte) ([]byte, error) {
	return bcrypt.GenerateFromPassword(pw, 12) // CRY007-safe
}
// --- Issue #222: sanitized values stay clean ---
func safeDerived(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("f")
	p := sanitize(q)
	os.ReadFile(p) // clean: sanitize() may validate
}

// --- Issue #714: MASS001 Go port — binding into a dedicated DTO stays silent ---
var gormDBClean *gorm.DB

func massGoDTOCreate(c *gin.Context) {
	var req CreateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	user := User{Name: req.Name, Email: req.Email}
	gormDBClean.Create(&user)
}

func massGoDTOBind(c *gin.Context) {
	var form UserForm
	c.Bind(&form)
	_ = form
}

func massGoDTODecode(r *http.Request) {
	var input CreateUserInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		return
	}
	_ = input
}

func massGoDTODecoderVar(r *http.Request) {
	dec := json.NewDecoder(r.Body)
	var payload CreateUserPayload
	dec.Decode(&payload)
	_ = payload
}

func massGoDTOUnmarshal(r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var dto UserDTO
	json.Unmarshal(body, &dto)
	_ = dto
}
// --- Issue #722: a literal plugin path is a fixed deployment detail ---
func loadFixedPlugin() {
	p, err := plugin.Open("/usr/lib/app/plugins/auth.so")
	if err != nil {
		return
	}
	_ = p
}

// --- Issue #716: DISP001 Go port — literal and allowlisted names stay silent ---
type dispSvcClean struct{}

func (dispSvcClean) Save()   {}
func (dispSvcClean) Delete() {}

func dispLiteral(w http.ResponseWriter, r *http.Request) {
	v := reflect.ValueOf(dispSvcClean{})
	v.MethodByName("Save").Call(nil)
}

func dispMapGuard(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	allowed := map[string]bool{"Save": true, "Delete": true}
	if !allowed[action] {
		return
	}
	v := reflect.ValueOf(dispSvcClean{})
	v.MethodByName(action).Call(nil)
}

func dispPositiveGuard(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	allowed := []string{"Save", "Delete"}
	v := reflect.ValueOf(dispSvcClean{})
	if slices.Contains(allowed, action) {
		v.MethodByName(action).Call(nil)
	}
}

func dispSwitchGuard(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	switch action {
	case "Save", "Delete":
	default:
		return
	}
	v := reflect.ValueOf(dispSvcClean{})
	v.MethodByName(action).Call(nil)
}

func dispSwitchCase(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	v := reflect.ValueOf(dispSvcClean{})
	switch action {
	case "Save":
		v.MethodByName(action).Call(nil)
	default:
		return
	}
}

func dispMapLookup(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	methods := map[string]string{"save": "Save", "delete": "Delete"}
	name, ok := methods[action]
	if !ok {
		return
	}
	v := reflect.ValueOf(dispSvcClean{})
	v.MethodByName(name).Call(nil)
}

// --- Issue #965: PATH003 Go port — safe temp-file shapes ---
func path003CreateTemp(data []byte) {
	f, err := os.CreateTemp(os.TempDir(), "up-*")
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(data)
}

func path003OpenFileExcl(data []byte) {
	p := filepath.Join(os.TempDir(), fmt.Sprintf("up-%d", time.Now().Unix()))
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(data)
}

func path003NonTemp(data []byte) {
	p := filepath.Join("/srv/uploads", fmt.Sprintf("up-%d", time.Now().Unix()))
	os.WriteFile(p, data, 0644)
}

func path003Reassigned(data []byte) {
	p := filepath.Join(os.TempDir(), fmt.Sprintf("up-%d", time.Now().Unix()))
	p = "/srv/data/out.txt"
	os.WriteFile(p, data, 0644)
}

func path003Commented(data []byte) {
	// p := filepath.Join(os.TempDir(), fmt.Sprintf("up-%d", time.Now().Unix())); os.WriteFile(p, data, 0644)
	/* os.WriteFile(filepath.Join(os.TempDir(), fmt.Sprintf("up-%d", time.Now().Unix())), data, 0644) */
	_ = data
}

func path003SinkInString(data []byte) {
	s := "os.WriteFile(filepath.Join(os.TempDir(), fmt.Sprintf(\"up-%d\", time.Now().Unix())), data, 0644)"
	_ = s
	_ = data
}

func path003CreateTempDir(data []byte) {
	d, _ := os.CreateTemp(os.TempDir(), "up-*")
	os.WriteFile(filepath.Join(d, "out.txt"), data, 0644)
}
