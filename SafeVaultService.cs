using System;
using Microsoft.Data.SqlClient;
using System.Text.RegularExpressions;
using System.Web; // For HtmlEncode
// Requires: dotnet add package BCrypt.Net-Next

public class SafeVaultService
{
    private readonly string _connectionString;

    public SafeVaultService(string connectionString)
    {
        _connectionString = connectionString;
    }

    // --- ACTIVITY 1: Input Validation & XSS Prevention ---
    public string SanitizeInput(string input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        // HTML Encode to prevent Cross-Site Scripting (XSS)
        return HttpUtility.HtmlEncode(input.Trim());
    }

    public bool IsValidEmail(string email)
    {
        // Basic Regex to validate email format
        var emailRegex = new Regex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$");
        return emailRegex.IsMatch(email);
    }

    // --- ACTIVITY 1 & 2: Parameterized Queries, Auth & RBAC ---
    public bool RegisterUser(string username, string email, string rawPassword, string role = "User")
    {
        if (!IsValidEmail(email)) throw new ArgumentException("Invalid email format.");

        string sanitizedUsername = SanitizeInput(username);
        string hashedPassword = BCrypt.Net.BCrypt.HashPassword(rawPassword);

        // Parameterized query prevents SQL Injection
        string query = "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@Username, @Email, @PasswordHash, @Role)";

        using (SqlConnection conn = new SqlConnection(_connectionString))
        using (SqlCommand cmd = new SqlCommand(query, conn))
        {
            cmd.Parameters.AddWithValue("@Username", sanitizedUsername);
            cmd.Parameters.AddWithValue("@Email", email);
            cmd.Parameters.AddWithValue("@PasswordHash", hashedPassword);
            cmd.Parameters.AddWithValue("@Role", role);

            conn.Open();
            int result = cmd.ExecuteNonQuery();
            return result > 0;
        }
    }

    public bool AuthenticateUser(string username, string rawPassword, out string? userRole)
    {
        userRole = null;
        string sanitizedUsername = SanitizeInput(username);
        
        // Parameterized query for safe retrieval
        string query = "SELECT PasswordHash, Role FROM Users WHERE Username = @Username";

        using (SqlConnection conn = new SqlConnection(_connectionString))
        using (SqlCommand cmd = new SqlCommand(query, conn))
        {
            cmd.Parameters.AddWithValue("@Username", sanitizedUsername);
            conn.Open();

            using (SqlDataReader reader = cmd.ExecuteReader())
            {
                if (reader.Read())
                {
                    string storedHash = reader["PasswordHash"]?.ToString() ?? "";
                    if (BCrypt.Net.BCrypt.Verify(rawPassword, storedHash))
                    {
                        userRole = reader["Role"].ToString();
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // --- ACTIVITY 2: Role-Based Access Control (RBAC) ---
    public bool CanAccessAdminDashboard(string currentRole)
    {
        return string.Equals(currentRole, "Admin", StringComparison.OrdinalIgnoreCase);
    }
}