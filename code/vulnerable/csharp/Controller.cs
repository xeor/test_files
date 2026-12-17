// Deliberately vulnerable. Test data for SAST tools, do not deploy.
using System.Data.SqlClient;
using System.Diagnostics;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class VulnerableController : Controller
{
    private const string ConnectionString = "Server=db;User Id=sa;Password=NotReal-Passw0rd!;"; // hardcoded password

    public IActionResult User(string name)
    {
        using var connection = new SqlConnection(ConnectionString);
        new SqlCommand($"SELECT * FROM Users WHERE Name = '{name}'", connection).ExecuteReader(); // SQL injection
        return Ok();
    }

    public IActionResult Ping(string host) =>
        Ok(Process.Start("cmd.exe", "/c ping " + host)); // command injection

    public IActionResult File(string name) =>
        PhysicalFile(System.IO.Path.Combine("C:\\files", name), "application/octet-stream"); // path traversal

    public IActionResult Load() =>
        Ok(new BinaryFormatter().Deserialize(Request.Body)); // unsafe deserialization

    public IActionResult Hash(string password) =>
        Ok(MD5.HashData(System.Text.Encoding.UTF8.GetBytes(password))); // weak hash

    public IActionResult Go(string url) => Redirect(url); // open redirect
}
