// Fixture: vulnerable C# (intentionally insecure — scanner must flag)
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Web;

public class Vulnerable
{
    // Hardcoded secrets
    private const string ApiKey = "abcdef0123456789abcdef0123456789"; // SEC001
    private const string Password = "hunter2-secret"; // SEC002

    public void Run(HttpRequest request, string[] args)
    {
        string name = Request.Query["name"]; // tainted
        string userId = Request.Query["id"]; // tainted
        string query = Request.Query["q"]; // tainted
        string userInput = Request.Form["cmd"]; // tainted
        string comment = Request.Form["comment"]; // tainted
        string script = Console.ReadLine(); // tainted
        string file = args[0]; // tainted (CLI args)

        // SQL injection: interpolation, concatenation, formatted var,
        // tainted var, and CommandText assignment
        var cmd = new SqlCommand($"SELECT * FROM users WHERE name = '{name}'", null); // SQLI006 (interpolated)
        var cmd2 = new SqlCommand("SELECT * FROM users WHERE id = " + userId, null); // SQLI006 (concat)
        string q = $"SELECT * FROM orders WHERE id = {userId}"; // formatted
        var cmd3 = new SqlCommand(q, null); // SQLI006 (formatted var)
        var cmd4 = new SqlCommand(query, null); // SQLI006 (tainted var)
        var cmd5 = new SqlCommand("SELECT * FROM users WHERE id = @id", null); // safe: parameterized literal
        cmd5.Parameters.AddWithValue("@id", userId); // safe: bound parameter
        var cmd6 = new SqlCommand("SELECT * FROM users", null);
        cmd6.CommandText = "SELECT * FROM users WHERE id = " + userId; // SQLI006 (CommandText concat)
        cmd6.CommandText = "SELECT * FROM users WHERE id = @id"; // safe: parameterized literal

        // Command injection: shell with tainted args, interpolation,
        // tainted command, and dynamic command of unknown origin
        Process.Start("cmd.exe", "/c " + userInput); // CMD006 critical (shell + taint)
        Process.Start($"powershell -Command {script}"); // CMD006 critical (interpolated)
        Process.Start(userInput); // CMD006 critical (tainted)
        Process.Start($@"{userInput}"); // CMD006 critical (verbatim interpolation)
        string tool = GetToolName();
        Process.Start(tool); // CMD006 high (dynamic, unknown origin)
        Process.Start("notepad.exe"); // safe: literal
        var psi = new ProcessStartInfo("cmd.exe", "/c " + userInput); // CMD006 critical (shell + taint)
        psi.FileName = userInput; // CMD006 critical (tainted FileName)
        psi.Arguments = "/c " + userInput; // CMD006 critical (tainted Arguments)
        psi.Arguments = "-n 5"; // safe: literal

        // XSS: Response.Write of unencoded input
        Response.Write("Hello " + name); // XSS008 (concat)
        Response.Write($"<p>{comment}</p>"); // XSS008 (interpolated)
        Response.Write(userInput); // XSS008 (tainted var)
        Response.Write("Hello, world!"); // safe: literal
        Response.Write(HttpUtility.HtmlEncode(name)); // safe: encoded

        // Insecure deserialization
        var formatter = new BinaryFormatter();
        var obj = formatter.Deserialize(new MemoryStream(Encoding.UTF8.GetBytes(userInput))); // DESER004 high (tainted)
        var obj2 = new BinaryFormatter().Deserialize(File.OpenRead("data.bin")); // DESER004 medium (dynamic data)
        var data = System.Text.Json.JsonSerializer.Deserialize<object>("{}"); // safe: JSON, not BinaryFormatter

        // TLS validation disabled
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => true; // TLS005 (always true)
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // TLS005

        // Review findings (PR #256): lowercase receivers, built
        // queries, direct sources, qualified sinks, multiline
        // statements, mixed output, initializers, escaped quotes.
        string low = request.Query["low"]; // tainted (lowercase receiver)
        var cmd7 = new SqlCommand(low, null); // SQLI006 (lowercase receiver)
        string q7 = "SELECT * FROM users WHERE id = " + userId; // SQLI006 (concat-built var)
        var cmd8 = new SqlCommand(q7, null);
        string q8 = string.Format("SELECT * FROM users WHERE id = {0}", userId); // SQLI006 (Format-built var)
        var cmd9 = new SqlCommand(q8, null);
        var cmd10 = new SqlCommand(Request.Query["q"], null); // SQLI006 (direct source)
        cmd10.CommandText = Request.Query["q"]; // SQLI006 (direct source)
        var cmd11 = new System.Data.SqlClient.SqlCommand(q7, null); // SQLI006 (qualified sink)
        cmd11.CommandText += " AND id = " + userId; // SQLI006 (CommandText +=)
        cmd11.CommandText =
            "SELECT * FROM users WHERE id = " + userId; // SQLI006 (multiline CommandText)
        var obj3 = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter().Deserialize(Request.Form["d"]); // DESER004 (qualified sink)
        this.Response.Write(name); // XSS008 (qualified receiver)
        Response.Write(HttpUtility.HtmlEncode(name) + comment); // XSS008 (mixed encoded + raw)
        handler.ServerCertificateCustomValidationCallback =
            (sender, cert, chain, errors) => true; // TLS005 (multiline callback)
        handler.ServerCertificateCustomValidationCallback = (sender, cert, chain, errors) => {
            return true; // TLS005 (multiline block body)
        };
        var psi2 = new ProcessStartInfo {
            FileName = "cmd.exe",
            Arguments = "/c " + userInput // CMD006 critical (initializer)
        };
        Process.Start(psi2); // CMD006 high (dynamic command)
        string cmd13 = $"powershell -Command {script}"; // CMD006 critical via variable
        Process.Start(cmd13);
        string id16 = GetToolName();
        var cmd14 = new SqlCommand($"SELECT * FROM users WHERE \"Id\" = {id16}", null); // SQLI006 (escaped quotes)
        var cmd15 = new SqlCommand($@"SELECT * FROM users WHERE ""Id"" = {id16}", null); // SQLI006 (verbatim escaped quotes)
        string q16 = $@"SELECT * FROM users WHERE ""Id"" = {id16}";
        var cmd16 = new SqlCommand(q16, null); // SQLI006 (verbatim formatted var)
        var psi3 = new ProcessStartInfo();
        psi3.Arguments =
            "/c " + userInput; // CMD006 critical (multiline property)

        // Weak crypto for passwords
        byte[] hash = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(Password)); // CRY001 (MD5 password hash)
        byte[] hash2 = SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(Password)); // CRY002 (SHA-1 password hash)
        var des = DES.Create(); // CRY003 (DES)
    }

    private string GetToolName()
    {
        return "notepad.exe";
    }
}
