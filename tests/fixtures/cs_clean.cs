// Fixture: clean C# — the scanner must report ZERO findings here.
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using MongoDB.Bson;
using MongoDB.Driver;

public class Clean
{
    public void Run(HttpRequest Request, HttpResponse Response, string[] args, SqlConnection conn)
    {
        string apiKey = Environment.GetEnvironmentVariable("API_KEY");
        string password = Environment.GetEnvironmentVariable("APP_PASSWORD");

        var id = Request.Query["id"];
        var name = Request.Form["name"];

        var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        var cmd2 = new SqlCommand("SELECT * FROM users WHERE name = @name", conn);
        cmd2.Parameters.AddWithValue("@name", name);

        Process.Start("notepad.exe");
        Process.Start("notepad.exe", "file.txt");

        Response.Write("Hello, world!");
        Response.Write(HttpUtility.HtmlEncode(name));

        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => errors == SslPolicyErrors.None;

        var sha = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes("static-pepper"));
        var strongHash = BCrypt.Net.BCrypt.HashPassword(password, 12); // CRY007-safe: recommended cost

        // CRY005-safe (issue #566): CBC with a random IV, and AES-GCM
        // with a random nonce — no ECB mode, no zero IV.
        var aesSafe = Aes.Create();
        aesSafe.Mode = CipherMode.CBC;
        var safeIv = new byte[16];
        RandomNumberGenerator.Fill(safeIv);
        aesSafe.IV = safeIv;
        var gcmKey = new byte[32];
        RandomNumberGenerator.Fill(gcmKey);
        var nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        var gcm = new AesGcm(gcmKey);
        var plaintext = Encoding.UTF8.GetBytes("hello");
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        gcm.Encrypt(nonce, plaintext, ciphertext, tag);
        var checksum = MD5.Create().ComputeHash(File.ReadAllBytes("logo.png"));

        var stream = Request.Body;
        var user = JsonSerializer.Deserialize<User>(stream);

        var input = Console.ReadLine();
        var first = args[0];
        Console.WriteLine(input);
        Console.WriteLine(first);

        // NOSQL001 clean (issue #473): literal filter only, no user input
        var client = new MongoClient("mongodb://localhost");
        var users = client.GetDatabase("app").GetCollection<User>("users");
        var safeUser = users.Find(Builders<User>.Filter.Eq(u => u.Id, "507f1f77bcf86cd799439011")).FirstOrDefault();
        var doc = BsonDocument.Parse("{ \"_id\": \"507f1f77bcf86cd799439011\" }");
    }

    public void ConfigureApp(string[] args)
    {
        // HDR001-safe: HSTS plus middleware setting the baseline headers.
        var builder = WebApplication.CreateBuilder(args);
        var app = builder.Build();
        app.UseHsts();
        app.Use(async (context, next) =>
        {
            context.Response.Headers["Content-Security-Policy"] = "default-src 'self'";
            context.Response.Headers["X-Frame-Options"] = "DENY";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            await next();
        });
        app.MapGet("/", () => "Hello World");
        app.Run();
    }
}

// AUTH001 clean: authorized controller on a sensitive route
[Authorize(Roles = "Admin")]
[Route("admin/users")]
public class CleanAdminController : ControllerBase
{
    public IActionResult ListUsers()
    {
        return Ok();
    }
}

// AUTH001 clean: no [Authorize] needed on a non-sensitive route
[Route("api/public")]
public class PublicController : ControllerBase
{
    public IActionResult Index()
    {
        return Ok();
    }
}

// EXC001 clean: handled, rethrown and narrowed catches are not swallowed
public class ErrorHandling
{
    public void Handled()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine(ex.Message);
        }
    }

    public void Rethrown()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException)
        {
            throw;
        }
    }

    public void Narrowed()
    {
        try
        {
            File.Delete("audit.log");
        }
        catch (IOException) when (Environment.GetEnvironmentVariable("AUDIT") == "1")
        {
        }
    }
}
