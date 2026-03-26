using NUnit.Framework;
using System;

[TestFixture]
public class TestInputValidation 
{
    private SafeVaultService _service;

    [SetUp]
    public void Setup()
    {
        _service = new SafeVaultService("Server=myServerAddress;Database=myDataBase;User Id=myUsername;Password=myPassword;");
    }

    [Test]
    public void TestForXSS_Sanitization_EncodesMaliciousTags() 
    {
        // Arrange
        string maliciousInput = "<script>alert('XSS')</script>";

        // Act
        string safeOutput = _service.SanitizeInput(maliciousInput);

        // Assert
        Assert.That(safeOutput, Is.Not.EqualTo(maliciousInput));
        Assert.That(safeOutput.Contains("&lt;script&gt;"), Is.True);
    }

    [Test]
    public void TestEmailValidation_RejectsInvalidFormats()
    {
        // Arrange
        string maliciousEmail = "admin@safevault.com'; DROP TABLE Users; --";

        // Act
        bool isValid = _service.IsValidEmail(maliciousEmail);

        // Assert
        Assert.That(isValid, Is.False, "Email validation failed to block an SQL injection payload.");
    }

    [Test]
    public void TestRBAC_AdminAccess_Granted()
    {
        // Act
        bool canAccess = _service.CanAccessAdminDashboard("Admin");

        // Assert
        Assert.That(canAccess, Is.True);
    }

    [Test]
    public void TestRBAC_UserAccess_Denied()
    {
        // Act
        bool canAccess = _service.CanAccessAdminDashboard("User");

        // Assert
        Assert.That(canAccess, Is.False);
    }
}