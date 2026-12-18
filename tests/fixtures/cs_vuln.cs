// Fixture: vulnerable C# (intentionally insecure — scanner must flag)
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.IO.Compression;
using Microsoft.IdentityModel.Tokens;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using MongoDB.Bson;
using MongoDB.Driver;
using Newtonsoft.Json;

public class Vulnerable
{
    public void Run(HttpRequest Request, HttpResponse Response, string[] args, SqlConnection conn)
    {
        var apiKey = "abcdabcdabcdabcdabcdabcd"; // SEC001
        string password = "hunter2secret!"; // SEC002

        var id = Request.Query["id"]; // tainted
        var name = Request.Form["name"]; // tainted
        var userInput = Request.Query["cmd"]; // tainted
        var query = Request.Query["q"]; // tainted
        var stream = Request.Body; // tainted
        var fileName = Request.Query["file"]; // tainted
        var text = File.ReadAllText("/var/data/" + fileName); // PATH001
        File.WriteAllText(fileName, "hello"); // PATH001
        var fs = new FileStream(fileName, FileMode.Open); // PATH001

        var cmd = new SqlCommand($"SELECT * FROM users WHERE id = {id}", conn); // SQLI006 (interpolation)
        var q = "SELECT * FROM users WHERE name = '" + name + "'"; // formatted
        var cmd2 = new SqlCommand(q, conn); // SQLI006 (formatted var)
        var cmd3 = new SqlCommand("SELECT * FROM users WHERE id = '" + id + "'", conn); // SQLI006 (concat)
        var cmd4 = new SqlCommand(query, conn); // SQLI006 (tainted var)
        var q2 = string.Format("SELECT * FROM users WHERE id = '{0}'", id);
        var cmd5 = new SqlCommand(q2, conn); // SQLI006 (String.Format)
        var cmd6 = new SqlCommand();
        cmd6.CommandText = $"SELECT * FROM users WHERE id = {id}"; // SQLI006 (CommandText)
        var safeCmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
        safeCmd.Parameters.AddWithValue("@id", id); // safe: parameter

        Process.Start("cmd.exe", "/c " + userInput); // CMD006 (shell)
        Process.Start("powershell", "-Command " + userInput); // CMD006 (powershell)
        Process.Start(userInput); // CMD006 (tainted)
        var psi = new ProcessStartInfo("cmd.exe", "/c " + userInput); // CMD006 (ProcessStartInfo)
        Process.Start(psi);
        var psi2 = new ProcessStartInfo();
        psi2.Arguments = "/c " + userInput; // CMD006 (Arguments)
        Process.Start("notepad.exe"); // safe: literal
        Process.Start("notepad.exe", "file.txt"); // safe: literal args

        Response.Write(name); // XSS008 (tainted)
        Response.Write($"Hello {name}"); // XSS008 (interpolation)
        Response.Write("Hello " + name); // XSS008 (concat)
        Response.Write("Hello, world!"); // safe: literal
        Response.Write(HttpUtility.HtmlEncode(name)); // safe: encoded

        // --- Issue #848: XSS005 Html.Raw escaping bypass (C# / Razor) ---
        var rawName = Html.Raw(name); // XSS005 (tainted)
        var rawInterp = Html.Raw($"Hello {name}"); // XSS005 (interpolation)
        var rawConcat = Html.Raw("Hello " + name); // XSS005 (concatenation)
        var rawDirect = Html.Raw(Request.Query["bio"]); // XSS005 (direct source)
        var rawLiteral = Html.Raw("<b>static</b>"); // safe: literal
        var rawEncoded = Html.Raw(HttpUtility.HtmlEncode(name)); // safe: encoded

        var formatter = new BinaryFormatter();
        var obj = formatter.Deserialize(stream); // DESER004 (tainted)
        var data = File.ReadAllBytes("data.bin");
        var obj2 = formatter.Deserialize(new MemoryStream(data)); // DESER004 (dynamic data, medium)
        // Issue #505: the other unsafe .NET deserializers
        var obj3 = new NetDataContractSerializer().ReadObject(Request.InputStream); // DESER004 (tainted)
        var obj4 = new LosFormatter().Deserialize(Request["viewstate"]); // DESER004 (tainted)
        var soap = new SoapFormatter();
        var obj5 = soap.Deserialize(stream); // DESER004 (tainted)
        var obj6 = new LosFormatter().Deserialize("aGVsbG8="); // safe: constant payload

        // Issue #842: Json.NET with TypeNameHandling.All
        var userJson = Request.Query["json"]; // tainted
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        var deserObj = JsonConvert.DeserializeObject<object>(userJson, settings); // DESER001
        JsonConvert.DeserializeObject<object>(Request.Query["payload"], settings); // DESER001
        var payload = File.ReadAllText("data.json");
        var deserObj3 = JsonConvert.DeserializeObject<object>(payload, settings); // DESER001
        var deserModel = new User();
        JsonConvert.PopulateObject(userJson, deserModel, settings); // DESER001
        var deserObj4 = JsonConvert.DeserializeObject<object>( // DESER001
            userJson, settings);

        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => true; // TLS005
        ServicePointManager.ServerCertificateValidationCallback += (sender, certificate, chain, sslPolicyErrors) => true; // TLS005
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // TLS005
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => errors == SslPolicyErrors.None; // safe: validates

        // TLS002 (issue #701): pinning TLS 1.0/1.1 in .NET
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11; // TLS002
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls10; // TLS002
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls11; // TLS002
        var tlsOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls }; // TLS002
        handler.SslProtocols = SslProtocols.Tls10; // TLS002

        var token = Request.Headers["Authorization"]; // tainted
        var jwtHandler = new JwtSecurityTokenHandler();
        var jwt = new JwtSecurityToken(token); // JWT001 (parse-only, no verification)
        var userId = jwt.Subject;
        var parsed = jwtHandler.ReadJwtToken(token); // JWT001
        var parsed2 = jwtHandler.ReadToken(token); // JWT001
        var weakParams = new TokenValidationParameters { ValidateIssuerSigningKey = false }; // JWT001

        var hash = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // CRY001
        var hash2 = SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // CRY002
        var hash3 = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // CRY006
        var weakHash = BCrypt.Net.BCrypt.HashPassword(password, 4); // CRY007
        var des = DES.Create(); // CRY003
        var tripleDes = TripleDES.Create(); // CRY003
        var sha = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes("static-pepper")); // safe: SHA-256 of a static string, not a password
        // NOSQL001 (issue #473): MongoDB.Driver queries built from user input
        var client = new MongoClient("mongodb://localhost");
        var users = client.GetDatabase("app").GetCollection<User>("users");
        var found = users.Find(BsonDocument.Parse(Request.Query["filter"])).FirstOrDefault(); // NOSQL001 (BsonDocument.Parse of request data)
        var byId = users.Find(Builders<User>.Filter.Eq(u => u.Id, id)).FirstOrDefault(); // NOSQL001 (tainted filter)
        // LOG001 (issue #590): ILogger / Serilog calls writing secrets to logs
        _logger.LogInformation("User login with password {Password}", password); // LOG001
        Log.Warning("Auth token {Token} rejected", token); // LOG001 (Serilog)
        // LOG002 (issue #703): user input built into the log message
        var logUser = Request.Query["username"]; // tainted
        _logger.LogInformation($"User login: {logUser}"); // LOG002 (interpolated)
        _logger.LogWarning("User login: " + logUser); // LOG002 (concatenated)
        Log.Information($"Login failed for {logUser}"); // LOG002 (Serilog interpolated)
        var safeUser = users.Find(Builders<User>.Filter.Eq(u => u.Id, "507f1f77bcf86cd799439011")).FirstOrDefault(); // safe: literal filter
        // LDAP injection (issue #569): DirectorySearcher filter built from user input
        var ldapUid = Request.Query["uid"]; // tainted
        using var searcher = new DirectorySearcher(entry);
        searcher.Filter = "(uid=" + ldapUid + ")"; // LDAP001
        var ldapResult = searcher.FindOne();
        // --- Issue #499: positive fixtures for SEC003/SEC004/SEC005 on C# ---
        var privateKey = "-----BEGIN PRIVATE KEY-----"; // SEC003
        var awsAccessKey = "AKIAIOSFODNN7EXAMPLE"; // SEC004
        var apiToken = "Zx9kQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA"; // SEC005

        var uploadPath = Request.Query["archive"]; // tainted
        var destDir = "/tmp/unpacked";
        ZipFile.ExtractToDirectory(uploadPath, destDir); // ZIP001
        using (var archive = ZipFile.OpenRead(uploadPath))
        {
            foreach (var entry in archive.Entries)
            {
                entry.ExtractToFile(Path.Combine(destDir, entry.FullName)); // ZIP001
            }
        }
    }

    // SSRF001 (issue #476): HttpClient calls with a user-controlled URL
    public async Task FetchUrl(HttpRequest Request)
    {
        var http = new HttpClient();
        var target = Request.Query["url"]; // tainted
        var resp = await http.GetAsync(target); // SSRF001 (tainted var)
        var resp2 = await http.PostAsync(Request.Query["endpoint"], null); // SSRF001 (direct source)
        var resp3 = await http.GetStringAsync("https://api.example.com/" + target); // SSRF001 (concat)
        var resp4 = await http.GetAsync($"https://api.example.com/{target}"); // SSRF001 (interpolation)
        var safe = await http.GetAsync("https://api.example.com/health"); // safe: literal URL
        // EVAL001 (issue #700): Roslyn scripting on user-controlled code
        var result = await CSharpScript.EvaluateAsync<int>(target); // EVAL001 (tainted var)
        var result2 = await CSharpScript.EvaluateAsync(Request.Query["code"]); // EVAL001 (direct source)
        var script = CSharpScript.Create("return 1 + " + target); // EVAL001 (concat)
        await script.RunAsync(); // EVAL001 (script built from dynamic code)
        var script2 = CSharpScript.Create($"return {target};"); // EVAL001 (interpolation)
        await script2.RunAsync(); // EVAL001 (script built from dynamic code)
    }

    public void ConfigureApp(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args); // HDR001: no headers set
        var app = builder.Build();
        app.MapGet("/", () => "Hello World");
        app.Run();
    }

    public static void Main(string[] args)
    {
        var input = Console.ReadLine(); // tainted
        var first = args[0]; // tainted
        Process.Start("cmd.exe", "/c " + input); // CMD006 (shell via stdin)
        Response.Write(first); // XSS008 (tainted via args)
    }
}

// AUTH001: ASP.NET Core controller on a sensitive route with no [Authorize]
[Route("admin/users")]
public class AdminController : ControllerBase
{
    public IActionResult ListUsers() // AUTH001
    {
        return Ok();
    }

    [HttpGet("admin/settings")]
    public IActionResult GetSettings() // AUTH001
    {
        return Ok();
    }

    [AllowAnonymous]
    [HttpGet("admin/public-list")]
    public IActionResult PublicList() // AUTH001 ([AllowAnonymous])
    {
        return Ok();
    }

    [Authorize]
    public IActionResult SafeAction()
    {
        return Ok();
    }
    // EXC001: empty catch swallows the error
    public void SwallowError()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException)
        {
        }
    }

    // EXC001: bare catch, body holds only a comment
    public void SwallowBare()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch
        {
            // nothing to see here
        }
    }
}

// SEC006: a provider token in a known leaked format
internal static class LeakedProviderToken { internal const string Value = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"; }
// CRY005: ECB mode and an all-zero IV
public void WeakAes()
{
    using var aes = Aes.Create();
    aes.Mode = CipherMode.ECB;
    aes.IV = new byte[16];
}
// CRY004: fixed IV bytes assigned to a symmetric cipher
public void FixedIv()
{
    using var aes = Aes.Create();
    aes.IV = Encoding.UTF8.GetBytes("0123456789abcdef"); // CRY004
    aes.IV = Convert.FromBase64String("AAECAwQFBgcICQoLDA0ODw=="); // CRY004
    aes.IV = new byte[16] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }; // CRY004
}
// SQLI006 (issue #481): EF Core's raw-SQL escape hatch with interpolation
public List<User> WeakEfCore(AppDbContext db, string name)
{
    return db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'").ToList();
}


[HttpPost]
public async Task<IActionResult> Upload(IFormFile file)
{
    using var stream = System.IO.File.Create(Path.Combine("uploads", file.FileName)); // UPL001
    await file.CopyToAsync(stream);
    return Ok();
}

public string ReadTraversal(HttpRequest Request)
{
    return File.ReadAllText("data/../" + Request.Query["f"]); // PATH002
}

public IActionResult OpenRedirect(HttpRequest Request)
{
    return Redirect(Request.Query["next"]); // REDIR001
}

// BIND001 (issue #695): Kestrel / TcpListener bound to all interfaces.
public class BindAllInterfaces
{
    public void Configure(WebApplicationBuilder builder)
    {
        builder.WebHost.UseUrls("http://0.0.0.0:5000"); // BIND001
        builder.WebHost.UseUrls("http://*:5000"); // BIND001
        builder.WebHost.ConfigureKestrel(o => o.ListenAnyIP(5000)); // BIND001
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Any, 5000)); // BIND001
        var listener = new TcpListener(IPAddress.Any, 8080); // BIND001
        var endpoint = new IPEndPoint(IPAddress.Any, 8080); // BIND001
        var listenerParse = new TcpListener(IPAddress.Parse("0.0.0.0"), 8080); // BIND001 (issue #770)
        var endpointIpv6 = new IPEndPoint(IPAddress.IPv6Any, 8080); // BIND001 (issue #770)
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.IPv6Any, 5000)); // BIND001 (issue #770)
    }
}

public TokenValidationParameters WeakTokenValidation()
{
    return new TokenValidationParameters
    {
        ValidateIssuerSigningKey = false, // JWT002
        ValidAlgorithms = new[] { SecurityAlgorithms.None } // JWT002
    };
}

public async Task<string> FetchNoTimeout(string url)
{
    var http = new HttpClient(); // TIMEOUT001
    return await http.GetStringAsync(url);
}

public XmlNode LookupUserXpath(HttpRequest req)
{
    var name = req.Query["name"];
    var doc = new XmlDocument();
    doc.Load("users.xml");
    return doc.SelectSingleNode("//user[name='" + name + "']"); // XPATH001
}

public XmlDocument ParseUnsafeXml(string userXml)
{
    var doc = new XmlDocument();
    doc.LoadXml(userXml); // XXE001
    return doc;
}

// --- Issue #785: CLEAR001 cleartext FTP via FtpWebRequest ---
public void DownloadFtpFile()
{
    var ftpRequest = (FtpWebRequest)WebRequest.Create("ftp://example.com/file.txt"); // CLEAR001
    ftpRequest.Method = WebRequestMethods.Ftp.DownloadFile;
    var ftpRequest2 = FtpWebRequest.Create(new Uri("ftp://example.com/file.txt")); // CLEAR001
    var ftpRequest3 = WebRequest.Create("ftp://example.com/file.txt"); // CLEAR001
}

// --- Issue #783: DBG001 developer exception page wired unconditionally ---
public void ConfigureDebugPage(WebApplication app)
{
    app.UseDeveloperExceptionPage(); // DBG001
}

// --- Issue #777: CRLF001 user input written into response headers (C#) ---
public void SetUserHeader(HttpRequest Request, HttpResponse Response)
{
    var headerUser = Request.Query["name"]; // tainted
    Response.Headers.Add("X-User", headerUser); // CRLF001
    Response.Headers.Add("X-User", $"Hello {headerUser}"); // CRLF001 (interpolated)
    Response.Headers.Add("X-User", "Hello " + headerUser); // CRLF001 (concatenated)
    Response.Headers["X-User"] = headerUser; // CRLF001 (indexer)
    Response.Headers.Append("X-User", Request.Query["name"]); // CRLF001 (direct source)
}

// --- Issue #851: ASSERT001 Debug.Assert guarding auth (C#) ---
public void Transfer(Account account, decimal amount)
{
    Debug.Assert(account.Owner == currentUser); // ASSERT001
    Trace.Assert(User.IsInRole("Admin")); // ASSERT001
    Debug.Assert(Request.Headers["X-Token"] == expectedToken); // ASSERT001

public bool CheckToken(string providedToken, string storedToken, string apiKey, string storedKey)
{
    if (providedToken == storedToken) { return true; } // CMP001
    if (apiKey.Equals(storedKey)) { return true; } // CMP001
    if (string.Equals(providedToken, storedToken)) { return true; } // CMP001
    return false;
}
// --- Issue #839: PERM001 Everyone granted FullControl via ACL ---
public void GrantEveryone(string path)
{
    var rule = new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, AccessControlType.Allow); // PERM001
    var usersRule = new FileSystemAccessRule("BUILTIN\\Users", FileSystemRights.Modify, AccessControlType.Allow); // PERM001
    var worldRule = new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Write, AccessControlType.Allow); // PERM001
    var security = new FileSecurity();
    security.AddAccessRule(rule);
    File.SetAccessControl(path, security);
// --- Issue #851: ASSERT001 Debug.Assert / Trace.Assert as runtime validation ---
public void Transfer(Account account, decimal amount, HttpRequest Request, string currentUser, string token)
{
    Debug.Assert(account.Owner == currentUser); // ASSERT001
    Debug.Assert(Request.Query["role"] == "admin"); // ASSERT001
    Debug.Assert(token == "expected"); // ASSERT001
    Trace.Assert(User.Identity.IsAuthenticated); // ASSERT001
    Debug.Assert(Request.Form["amount"] == amount.ToString()); // ASSERT001
}

// --- Issue #846: DISP001 dynamic dispatch via reflection (C#) ---
public object DispatchMethod(HttpRequest Request, object target, object obj, Type type, object value)
{
    var methodName = Request.Query["method"]; // tainted
    var m = target.GetType().GetMethod(methodName); // DISP001
    var result = m.Invoke(target, null);
    var direct = type.GetMethod(Request.Query["method"]).Invoke(obj, null); // DISP001 (direct source)
    var concat = target.GetType().GetMethod("Do" + methodName).Invoke(target, null); // DISP001 (concatenation)
    var interp = target.GetType().GetMethod($"Run_{methodName}"); // DISP001 (interpolation)
    var multi = target.GetType().GetMethod( // DISP001 (multi-line call)
        methodName).Invoke(target, null);
    var propName = Request.Query["prop"]; // tainted
    target.GetType().GetProperty(propName).SetValue(target, value); // DISP001 (property set)
    var fieldName = Request.Query["field"]; // tainted
    var field = target.GetType().GetField(fieldName); // DISP001 (field set)
    field.SetValue(target, value);
    return result;}

// --- Issue #920: DOS001 unbounded Request.Body read (C#) ---
public async Task UploadBody(HttpRequest Request)
{
    using var ms = new MemoryStream();
    await Request.Body.CopyToAsync(ms); // DOS001
    var text = await new StreamReader(Request.Body).ReadToEndAsync(); // DOS001
    var sync = new StreamReader(Request.Body).ReadToEnd(); // DOS001
    Request.Body.CopyTo(ms); // DOS001
}
public async Task UploadBodyReq(HttpRequest req)
{
    using var ms2 = new MemoryStream();
    await req.Body.CopyToAsync(ms2); // DOS001
    var text2 = await new StreamReader(req.Body).ReadToEndAsync(); // DOS001
}
public async Task UploadBodyCtx(HttpContext context)
{
    using var ms3 = new MemoryStream();
    await context.Request.Body.CopyToAsync(ms3); // DOS001
}

// --- Issue #711: SSH001 SSH.NET host key accepted unconditionally ---
public void ConnectSshUnverified()
{
    var sshClient = new SshClient("example.com", "alice", "password");
    sshClient.HostKeyReceived += (sender, e) => { e.CanTrust = true; }; // SSH001
    sshClient.HostKeyReceived += (sender, e) => e.CanTrust = true; // SSH001
    sshClient.HostKeyReceived += delegate(object sender, HostKeyEventArgs e) { e.CanTrust = true; }; // SSH001
    sshClient.HostKeyReceived += TrustAnyHostKey; // SSH001
    sshClient.Connect();
}

public void TrustAnyHostKey(object sender, HostKeyEventArgs e)
{
    e.CanTrust = true;
}

// --- Issue #781: CORS002 C# — AllowAnyOrigin + AllowCredentials / SetIsOriginAllowed(_ => true) ---
public void ConfigureCorsInsecure(CorsPolicyBuilder policy)
{
    policy.AllowAnyOrigin().AllowCredentials(); // CORS002
    policy.SetIsOriginAllowed(_ => true); // CORS002
}

// SSTI001 (issue #705): C# template engines rendering user input AS the template.
public async Task RenderUserTemplate(HttpRequest Request)
{
    var userTemplate = Request.Query["template"]; // tainted
    var engine = new RazorLightEngineBuilder().Build();
    var html = await engine.CompileRenderStringAsync("key", userTemplate, null); // SSTI001 (tainted template)
    var html2 = await engine.CompileRenderStringAsync("key", "Hello " + userTemplate, null); // SSTI001 (concat)
    var html3 = await engine.CompileRenderStringAsync("key", $"Hello {userTemplate}", null); // SSTI001 (interpolation)
    var keyed = await engine.CompileRenderAsync(userTemplate, null); // SSTI001 (dynamic key)
    var parsed = Scriban.Template.Parse(userTemplate); // SSTI001 (Scriban, tainted)
    var parsed2 = Scriban.Template.Parse("Hello " + userTemplate); // SSTI001 (Scriban, concat)
    var compiled = RazorEngine.Engine.Razor.RunCompile(userTemplate, "key", null, null); // SSTI001 (RazorEngine)
    var parsedRazor = RazorEngine.Engine.Razor.Parse(userTemplate, null); // SSTI001 (RazorEngine Parse)
// --- Issue #779: SEC007 credential in URL query string (C#) ---
public async Task FetchWithCredentialInUrl(string token, string apiKey)
{
    var http = new HttpClient();
    var resp = await http.GetAsync("https://api.example.com/data?api_key=<redacted>"); // SEC007 (literal)
    var resp2 = await http.GetAsync($"https://api.example.com/data?token=<redacted>"); // SEC007 (interpolated)
    var keyUrl = "https://api.example.com/data?api_key=" + apiKey;
    var resp3 = await http.PostAsync(keyUrl, null); // SEC007 (variable-built URL)
    var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data?password=<redacted>"); // SEC007 (message URL)
    var resp4 = await http.SendAsync(request); // SEC007 (request message variable)
    var resp5 = await http.GetStringAsync("https://api.example.com/data?access_token=<redacted>"); // SEC007 (GetStringAsync)
    var resp6 = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/data?token=<redacted>")); // SEC007 (inline message)
}
// --- Issue #709: ERR001 exception details sent to the client ---
public IActionResult LeakExceptionMessage()
{
    try { throw new Exception("boom"); }
    catch (Exception ex) { return StatusCode(500, ex.Message); } // ERR001
}

public IResult LeakExceptionToString()
{
    try { throw new Exception("boom"); }
    catch (Exception ex) { return Results.Problem(ex.ToString()); } // ERR001
}

public IResult LeakExceptionBadRequest()
{
    try { throw new Exception("boom"); }
    catch (Exception ex) { return Results.BadRequest(ex.Message); } // ERR001
}

public IActionResult LeakStackTrace()
{
    try { throw new Exception("boom"); }
    catch (Exception ex) { return Content(ex.StackTrace); } // ERR001
}

public IResult LeakExceptionAssigned()
{
    try { throw new Exception("boom"); }
    catch (Exception ex)
    {
        var problem = Results.Problem(ex.Message); // ERR001
        return problem;
    }
}

public void LeakExceptionWrite(HttpResponse Response)
{
    try { throw new Exception("boom"); }
    catch (Exception ex) { Response.Write(ex.Message); } // ERR001
}

// Post-quantum migration: quantum-vulnerable crypto
class PqcVuln {
    object RsaKey = RSA.Create(2048); // CRY008
    object EcKey = ECDsa.Create(); // CRY009
    object DsaKey = DSA.Create(); // CRY010
    string Cipher = "aes-128-gcm"; // CRY011
}

// --- Issue #912: REDOS001 nested-quantifier regex literals (C#) ---
public void ScanWithRegex(string s, string pattern)
{
    var r = new Regex("(a+)+$"); // REDOS001
    var verbatim = new Regex(@"(x+x+)+y"); // REDOS001 (verbatim literal)
    Regex.IsMatch(s, @"^(\w+\s?)*$"); // REDOS001
    Regex.Match(s, "(.*a){10}"); // REDOS001
    Regex.Replace(s, "(x+x+)+y", "safe"); // REDOS001 (pattern argument only)
    Regex.Split(s, "((a+))*b"); // REDOS001
    Regex.Matches(s, $@"(a*)*"); // REDOS001 ($@" literal without holes)
}
// Issue #468: state-changing action with no token validation
public class ProfileController : Controller
{
    [HttpPost]
    public IActionResult Save(string name)
    {
        return Ok();
    }
}

// REDOS002 (issue #708): Regex built from user input.
public class UserRegex
{
    public Regex FromRequest(HttpRequest Request)
    {
        var pattern = Request.Query["pattern"];
        var direct = new Regex(Request.Query["q"]); // REDOS002
        var tainted = new Regex(pattern); // REDOS002
        var concat = new Regex("^" + pattern + "$"); // REDOS002
        var interp = new Regex($"^{pattern}$"); // REDOS002
        return tainted;
    }
}

// REDOS003 (issue #1079): C# Regex matching with no matchTimeout
// and no RegexOptions.NonBacktracking.
public class UnboundedRegex
{
    public bool Check(string s)
    {
        var plain = new Regex("^[a-z]+$"); // REDOS003
        bool a = Regex.IsMatch(s, "^[a-z]+$"); // REDOS003
        var m = Regex.Match(s, "^[0-9]+$"); // REDOS003
        string r = Regex.Replace(s, "^[a-z]+$", "x"); // REDOS003
        return a;
    }
}

// --- Issue #855: HDR002 security headers set with weak values (C#) ---
public void ConfigureWeakHeaders(WebApplication app)
{
    app.Use(async (ctx, next) =>
    {
        ctx.Response.Headers.Add("Strict-Transport-Security", "max-age=60"); // HDR002
        ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"; // HDR002
        ctx.Response.Headers.Append("X-Frame-Options", "ALLOWALL"); // HDR002
        await next();
    });
}

// --- Issue #465: COOKIE001 ASP.NET cookies without HttpOnly/Secure ---
public void SetSessionCookie(HttpResponse Response, string token)
{
    Response.Cookies.Append("session", token); // COOKIE001 (bare Append, no options)
    Response.Cookies.Append("remember", token, new CookieOptions { Secure = true }); // COOKIE001 (no HttpOnly)
    Response.Cookies.Append("prefs", token, new CookieOptions { HttpOnly = false, Secure = true }); // COOKIE001 (HttpOnly off)
    Response.Cookies.Append("theme", token, new CookieOptions { HttpOnly = true, Secure = false }); // COOKIE001 (Secure off)
    var legacy = new HttpCookie("legacy", token); // COOKIE001 (no flags)
    var plain = new Cookie("plain", token) { HttpOnly = true }; // COOKIE001 (no Secure)
    Response.Headers.Append("Set-Cookie", "handbuilt=" + token); // COOKIE001 (hand-built header)
}

// --- Issue #564: wildcard CORS policy in ASP.NET Core ---
public void ConfigureCorsWildcard(CorsPolicyBuilder policy)
{
    policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod(); // CORS001 (AllowAnyOrigin)
    policy.WithOrigins("*"); // CORS001 (WithOrigins wildcard)
}

// --- Issue #844: MASS001 mass assignment via model binding (C#) ---
[Route("api/users")]
public class UsersController : ControllerBase
{
    private readonly AppDbContext _db;
    public UsersController(AppDbContext db) { _db = db; }

    [HttpPost]
    public IActionResult Create(User user)
    {
        _db.Users.Add(user); // MASS001
        _db.SaveChanges();
        return Ok(user);
    }

    [HttpPut("{id}")]
    public IActionResult Replace(int id, User user)
    {
        _db.Users.Update(user); // MASS001
        _db.SaveChanges();
        return Ok(user);
    }

    [HttpPost("bulk")]
    public IActionResult CreateMany(List<User> users)
    {
        _db.Users.AddRange(users); // MASS001
        _db.SaveChanges();
        return Ok();
    }

    [HttpPost("attach")]
    public IActionResult AttachUser(User user)
    {
        _db.Users.Attach(user); // MASS001
        _db.SaveChanges();
        return Ok();
    }
}

// --- Issue #972: CSRF002 C# — [IgnoreAntiforgeryToken] disables antiforgery validation ---
[IgnoreAntiforgeryToken] // CSRF002
public class TransferController : Controller
{
    [HttpPost, IgnoreAntiforgeryToken] // CSRF002
    public IActionResult Transfer() { return Ok(); }

    [Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute] // CSRF002
    [HttpPost]
    public IActionResult Payout() { return Ok(); }
}

// --- Issue #972: CSRF002 C# — [IgnoreAntiforgeryToken] ---
[IgnoreAntiforgeryToken]
[HttpPost]
public IActionResult Transfer() { MoveMoney(); return Ok(); }

// --- Issue #1136: SES001 ASP.NET Core login writes the session
// identity without Session.Clear() first ---
public class SesAccountController : Controller
{
    [HttpPost]
    public IActionResult Login(LoginModel model)
    {
        if (CheckPassword(model)) {
            HttpContext.Session.SetString("user_id", model.Id.ToString()); // SES001
            return RedirectToAction("Home");
        }
        return View();
    }

    [HttpPost]
    public IActionResult SignIn(LoginModel model)
    {
        HttpContext.Session["UserId"] = model.Id; // SES001 (indexer form)
        return RedirectToAction("Home");
    }

    [HttpPost]
    public async Task<IActionResult> LoginAsync(LoginModel model)
    {
        var result = await _signInManager.PasswordSignInAsync(model.Email, model.Password, false, false);
        if (result.Succeeded) {
            HttpContext.Session.SetInt32("userId", model.Id); // SES001 (SetInt32 form)
        }
        return View();
    }
}

// A Clear() only after the write is too late.
public class SesLateClearController : Controller
{
    [HttpPost]
    public IActionResult Login(LoginModel model)
    {
        HttpContext.Session.SetString("current_user_id", model.Id.ToString()); // SES001 (Clear after the write)
        HttpContext.Session.Clear();
        return RedirectToAction("Home");
    }
}

// --- Issue #1186: XSS009 [ValidateInput(false)] disables request validation ---
public class ValidateInputController : Controller
{
    [ValidateInput(false)] // XSS009
    public ActionResult Save(string comment)
    {
        return View();
    }

    [HttpPost, ValidateInput(false)] // XSS009 (combined attribute list)
    public ActionResult SaveCombined(string comment)
    {
        return View();
    }
}
