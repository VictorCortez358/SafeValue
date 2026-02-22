using NUnit.Framework;
using SafeValue.Security;

[TestFixture]
public class TestInputValidation
{
    [Test]
    public void TestForSQLInjection()
    {
        var payload = "admin'; DROP TABLE Users; --";

        var sanitized = InputSanitizer.Sanitize(payload);

        Assert.That(sanitized, Does.Not.Contain("DROP").IgnoreCase);
        Assert.That(sanitized, Does.Not.Contain("--"));
        Assert.That(sanitized, Does.Not.Contain(";"));
    }

    [Test]
    public void TestForXSS()
    {
        var payload = "<script>alert('xss')</script>victor";

        var sanitized = InputSanitizer.Sanitize(payload);

        Assert.That(sanitized, Does.Not.Contain("<script>").IgnoreCase);
        Assert.That(sanitized, Does.Not.Contain("alert").IgnoreCase);
        Assert.That(sanitized, Is.EqualTo("victor"));
    }
}
