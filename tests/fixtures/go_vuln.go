// Fixture: vulnerable Go (intentionally insecure — scanner must flag)
package main

import (
	"archive/tar"
	"archive/zip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	_ "expvar"
	"fmt"
	"html/template"
	"io"
	"io/ioutil"
	"log"
	"math/rand"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/exec"
	"path/filepath"
	"plugin"
	"reflect"
	"regexp"
	texttemplate "text/template"

	"github.com/antchfx/xmlquery"
	"github.com/antchfx/xpath"
	"github.com/golang-jwt/jwt/v5"
	"github.com/reiver/go-telnet" // CLEAR001: cleartext Telnet client (issue #497)
)

var db *sql.DB

const apiKey = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1" // SEC001
const password = "s3cr3t-p@ssw0rd-2024" // SEC002
const sessionToken = "xK9mQ2vZ8wLp4RtY7uI3oP6sA1dF5gH0jK9mN3bV6cX8z" // SEC005 (issue #729)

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

func runDirectSource() {
	exec.Command("sh", "-c", os.Args[1])        // CMD003 critical (issue #384)
	exec.Command("ls", os.Args[1])              // CMD003 high (issue #384)
	exec.Command("sh", "-c", "ls "+os.Args[1]) // CMD003 critical (issue #384)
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
	sum256 := sha256.Sum256([]byte(password)) // CRY006 password hash
	_ = sum256
	sum512 := sha512.Sum512([]byte(password)) // CRY006 password hash
	_ = sum512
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

// --- Issue #299: REDOS002 ported to Go (regexp built from user input) ---
func searchUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q") // tainted
	rx, _ := regexp.Compile(q) // REDOS002 (tainted)
	_ = rx
	rx2, _ := regexp.Compile(r.URL.Query().Get("q")) // REDOS002 (direct source)
	_ = rx2
	rx3, _ := regexp.Compile("^" + q + "$") // REDOS002 (concatenated)
	_ = rx3
	rx4, _ := regexp.Compile(fmt.Sprintf("^%s$", q)) // REDOS002 (formatted)
	_ = rx4
	rx5, _ := regexp.MustCompile(r.FormValue("pat")) // REDOS002 (MustCompile, tainted)
	_ = rx5
}

func logToken(token string) {
	log.Printf("user token: %s", token) // LOG001
}

// Issue #572: LOG002 log injection via unsanitised user input.
func logLogin(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username") // tainted
	log.Println("Login attempt for user: " + username) // LOG002
}

func logUserInput(r *http.Request) {
	username := r.FormValue("username") // tainted
	log.Printf("Login attempt for user: " + username) // LOG002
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
	log.Fatal(http.ListenAndServe(":8080", nil)) // HDR001: no headers set; TMO001: no timeouts
}

// --- TMO001: http.Server with no timeout fields ---
func serveNoTimeouts() {
	srv := &http.Server{Addr: ":8080", Handler: http.DefaultServeMux} // TMO001: no timeouts
	log.Fatal(srv.ListenAndServe())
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

// --- Issue #76: DBG001 Go port — pprof/expvar debug endpoints ---
func debugEndpoints() {
	http.HandleFunc("/debug/pprof/", pprof.Index) // DBG001: pprof handler on the public mux
	http.Handle("/debug/vars", expvar.Handler()) // DBG001: expvar handler exposes runtime vars
	log.Fatal(http.ListenAndServe(":8080", nil)) // HDR001: no headers set
}

// --- Issue #79: unprotected Go form handlers (no token defence) ---
func submitForm(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "saved")
}

func formVulnRoutes(r *gin.Engine, mux *mux.Router) {
	r.POST("/submit", submitForm) // Issue #79: gin POST, no defence
	mux.HandleFunc("/update", submitForm) // Issue #79: mux, no method restriction
	http.HandleFunc("POST /api/delete", submitForm) // Issue #79: Go 1.22 method pattern
}

// --- Issue #368: DOS001 unbounded request-body read ---
func readBodyUnbounded(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body) // DOS001
	_ = body
}

func readBodyUnboundedReq(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body) // DOS001
	_ = body
}

func readBodyUnboundedIoutil(w http.ResponseWriter, r *http.Request) {
	body, _ := ioutil.ReadAll(r.Body) // DOS001
	_ = body
}

// --- Issue #158: ZIP001 Go port — archive extraction without validation ---
func extractZip(archive, dest string) {
	zr, _ := zip.OpenReader(archive)
	defer zr.Close()
	for _, f := range zr.File {
		rc, _ := f.Open()
		out, _ := os.Create(filepath.Join(dest, f.Name)) // ZIP001
		io.Copy(out, rc)
		out.Close()
	}
}

func extractTar(archive, dest string) {
	tf, _ := os.Open(archive)
	defer tf.Close()
	tr := tar.NewReader(tf)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		out, _ := os.OpenFile(filepath.Join(dest, hdr.Name), os.O_CREATE|os.O_WRONLY, 0644) // ZIP001
		io.Copy(out, tr)
		out.Close()
	}
}

func extractZipNamed(archive, dest string) {
	zr, _ := zip.OpenReader(archive)
	defer zr.Close()
	for _, f := range zr.File {
		name := f.Name
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = os.WriteFile(filepath.Join(dest, name), data, 0644) // ZIP001
	}
}

// --- Issue #157: NOSQL001 Go port — mongo-driver queries from input ---
func nosqlGoLogin(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username") // tainted
	password := r.FormValue("password") // tainted
	filter := bson.M{"username": username, "password": password}
	users.FindOne(context.Background(), filter) // NOSQL001: filter built from input
}

func nosqlGoSearch(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q") // tainted
	users.Find(context.Background(), bson.M{"name": q}) // NOSQL001: inline tainted filter
}

// --- Issue #361: EXC001 Go port — empty if err != nil swallows errors ---
func readSwallowed() {
	data, err := os.ReadFile("a.txt") // EXC001: empty error check
	if err != nil {
	}
	_ = data
}

func readSwallowedOneLine() {
	_, err := os.ReadFile("a.txt")
	if err != nil {} // EXC001: empty error check on one line
}

func readSwallowedCommentOnly() {
	_, err := os.ReadFile("a.txt")
	if err != nil { // EXC001: comment-only body still swallows the error
		// ignored on purpose
	}
}

func readSwallowedNamedErr() {
	data, err2 := os.ReadFile("a.txt")
	if err2 != nil { // EXC001: named error variable
	}
	_ = data
}

func readSwallowedInitForm() {
	if err := os.Chdir("/tmp"); err != nil { // EXC001: init-statement form
	}
}

func readSwallowedReadErr() {
	data, readErr := os.ReadFile("a.txt")
	if readErr != nil { // EXC001: readErr variant
		/* nothing here */
	}
	_ = data
}

// SEC006: a provider token in a known leaked format
var leakedProviderToken = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func hashPasswordWeak(pw []byte) ([]byte, error) {
	return bcrypt.GenerateFromPassword(pw, 4) // CRY007
}
// --- Issue #222: taint flows through derived expressions ---
func derivedPath(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("f") // tainted
	p := "/data/" + q
	os.ReadFile(p) // PATH001 (concatenated)
	url := "https://api.example.com/" + q
	http.Get(url) // SSRF001 (concatenated)
	s := fmt.Sprintf("/data/%s", q)
	os.ReadFile(s) // PATH001 (Sprintf)
}

// --- Issue #717: SEC007 credential in URL query string (Go) ---
func sec007Go(key string) {
	url := "https://api.example.com/data?api_key=" + key
	http.Get(url) // SEC007 (variable: sensitive param in query string)
	http.Post("https://api.example.com/data?token="+key, "application/json", nil) // SEC007 (concat shape)
	req, _ := http.NewRequest("GET", "https://api.example.com/data?secret="+key, nil) // SEC007 (NewRequest URL arg)
	client := &http.Client{}
	client.Do(req) // already flagged at NewRequest above — no duplicate
	client.Get("https://api.example.com/data?password=" + key) // SEC007 (http.Client sink)
	req2, _ := http.NewRequest("GET", "https://api.example.com/data", nil)
	req2.URL.RawQuery = "api_key=" + key
	client.Do(req2) // SEC007 (RawQuery assigned after construction)

// --- Issue #714: MASS001 Go port — request body bound into a DB model ---
var gormDB *gorm.DB

func massGoCreateUser(c *gin.Context) {
	var user User
	if err := c.ShouldBindJSON(&user); err != nil { // MASS001: body into model
		return
	}
	gormDB.Create(&user) // GORM save: the bound model is persisted
}

func massGoBindAccount(c *gin.Context) {
	var account Account
	c.Bind(&account) // MASS001
	gormDB.Save(&account)
}

func massGoShouldBind(c *gin.Context) {
	var profile Profile
	c.ShouldBind(&profile) // MASS001
	gormDB.Save(&profile)
}

func massGoDecode(r *http.Request) {
	var user User
	if err := json.NewDecoder(r.Body).Decode(&user); err != nil { // MASS001
		return
	}
	gormDB.Create(&user)
}

func massGoDecoderVar(r *http.Request) {
	dec := json.NewDecoder(r.Body)
	var user User
	dec.Decode(&user) // MASS001
	gormDB.Save(&user)
}

func massGoUnmarshal(r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var user User
	json.Unmarshal(body, &user) // MASS001
	gormDB.Create(&user)
}
// --- Issue #722: PLG001 — native plugin loaded from a user-controlled path ---
func loadPluginFromArgs() {
	name := os.Args[1]
	p, err := plugin.Open(name) // PLG001
	if err != nil {
		return
	}
	_ = p
}

func loadPluginConcat() {
	p, _ := plugin.Open("/opt/plugins/" + os.Args[2]) // PLG001
	_ = p
}

// --- Issue #716: DISP001 Go port — reflect MethodByName on user input ---
type dispSvc struct{}

func (dispSvc) Save()   {}
func (dispSvc) Delete() {}

func dispHandler(w http.ResponseWriter, r *http.Request) {
	action := r.FormValue("action")
	v := reflect.ValueOf(dispSvc{})
	v.MethodByName(action).Call(nil)                  // DISP001
	v.MethodByName(r.FormValue("op")).Call(nil)       // DISP001
	v.MethodByName("Do" + action).Call(nil)           // DISP001
	name := fmt.Sprintf("Run%s", action)
	v.MethodByName(name).Call(nil)                    // DISP001
	m, _ := reflect.TypeOf(dispSvc{}).MethodByName(action) // DISP001
	_ = m

// --- Issue #715: XPATH001 ported to Go (antchfx) ---
func queryXML(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("user") // tainted
	doc, _ := xmlquery.LoadURL("https://example.com/users.xml")
	_ = xmlquery.Query(doc, "//user[name='"+username+"']") // XPATH001 (concat)
	_ = xmlquery.QueryAll(doc, username) // XPATH001 (tainted var)
	expr, _ := xpath.Compile("//user[name='" + username + "']") // XPATH001 (concat)
	_ = expr
	_ = xmlquery.Query(doc, "//user[name='alice']") // silent (literal)
}

// Post-quantum migration: quantum-vulnerable crypto
var pqcRsa, _ = rsa.GenerateKey(rand.Reader, 2048) // CRY008
var pqcEc, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // CRY009
var pqcDsaParams dsa.Parameters // CRY010
var _ = dsa.GenerateParameters(&pqcDsaParams, rand.Reader, dsa.L2048N256) // CRY010
const pqcCipher = "aes-128-gcm" // CRY011

// --- Issue #77: COOKIE001 Go port — http.Cookie without HttpOnly ---
func cookieBareGo(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"}) // COOKIE001
}

func cookieHttpOnlyOffGo(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", HttpOnly: false}) // COOKIE001
}

func cookieMultiLineGo(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ // COOKIE001
		Name:   "session",
		Value:  "abc",
		Secure: true,
	})
}
