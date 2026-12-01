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

public class Clean
{
    public void Run(HttpRequest request, string[] args)
    {
        string name = Request.Query["name"] ?? "guest";
        string userId = Request.Query["id"] ?? "0";

        // Parameterized queries stay silent, even with user input.
        var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", null);
        cmd.Parameters.AddWithValue("@id", userId);
        var cmd2 = new SqlCommand("SELECT * FROM users WHERE name = @name", null);
        cmd2.Parameters.AddWithValue("@name", name);
        cmd2.CommandText = "SELECT * FROM users WHERE id = @id";

        // Static commands stay silent.
        Process.Start("notepad.exe");
        Process.Start("notepad.exe", "notes.txt");
        var psi = new ProcessStartInfo("notepad.exe", "notes.txt");
        psi.Arguments = "-n 5";

        // Encoded output and static text stay silent.
        Response.Write("Hello, world!");
        Response.Write(HttpUtility.HtmlEncode(name));
        Response.Write(HttpUtility.UrlEncode(name));

        // Safe deserialization and strong crypto stay silent.
        var data = JsonSerializer.Deserialize<object>(Request.Form["payload"]);
        using var sha = SHA256.Create();
        byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(name));
        using var aes = Aes.Create();

        // TLS validation stays on: the callback validates the certificate.
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) =>
            errors == SslPolicyErrors.None && cert != null && cert.Issuer == "CN=Trusted";

        // Secrets come from the environment, never from literals.
        string apiKey = Environment.GetEnvironmentVariable("API_KEY");
        string password = Environment.GetEnvironmentVariable("APP_PASSWORD");

        // A URL in a string keeps its // — it is not a comment.
        string url = "http://example.com/search?q=" + Uri.EscapeDataString(name);
        Console.WriteLine(url);
        Console.WriteLine(args.Length);

        // Process.Start(cmd) is dangerous — a comment naming a sink must stay silent
        // Request.Query["id"] is validated upstream — a comment naming a source must not taint
        /* new SqlCommand("SELECT * FROM users WHERE id = " + userId, null); */
        /* var bad = new BinaryFormatter().Deserialize(stream); */

        // Review findings (PR #256): false positives that must stay silent.
        // Source-like text inside a string literal is not a source (F8).
        string doc = "see Request.Form docs";
        Response.Write(doc);
        // A /* … */ block comment spanning lines must not scan as code (F9).
        /*
        Process.Start(Request.Query["cmd"]);
        string bad = Request.Query["x"];
        */
        string ok = "fine"; /* trailing comment
           continues here with Request.Query["y"] mentioned */ string alsoOk = "fine";
        // A formatted var reassigned to a constant, or interpolated
        // below the sink, is not formatted as of the sink (F10).
        string q10 = $"SELECT * FROM orders WHERE id = {userId}";
        q10 = "SELECT 1";
        var cmd10 = new SqlCommand(q10, null);
        var cmd10b = new SqlCommand(q10b, null);
        string q10b = $"SELECT * FROM t WHERE id = {userId}";
        // A tainted connection string is not SQL injection through a
        // static query (F11).
        string connStr = Request.Query["conn"];
        var da = new SqlDataAdapter("SELECT * FROM users", connStr);
        // Untainted output is not "user input" (F15).
        Response.Write(DateTime.Now.ToString());
        int counter = 3;
        Response.Write(counter.ToString());
        // A tainted name that merely appears as a word inside the SQL
        // text is not a flow (F19).
        var cmd19 = new SqlCommand("SELECT name FROM users", null);
        // Verbatim string literals are literals (F21).
        Process.Start(@"notepad.exe");
        Response.Write(@"Hello");
        Process.Start($@"notepad.exe");
        // .FileName/.Arguments on objects that are not a
        // ProcessStartInfo are not process launches (F22).
        var metadata = new Metadata();
        metadata.FileName = name;
        var config = new Config();
        config.Arguments = userId;
    }
}
