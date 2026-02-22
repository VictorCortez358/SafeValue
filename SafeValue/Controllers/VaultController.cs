using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeValue.Authorization;

namespace SafeValue.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme)]
public class VaultController : ControllerBase
{
    [HttpGet("credentials/policies")]
    [Authorize(Policy = AppPolicies.CredentialsManagement)]
    public IActionResult CredentialsPolicies()
    {
        return Ok(new
        {
            rule = "Credential rotation and access policy management",
            allowedRoles = new[] { AppRoles.PlatformAdmin, AppRoles.SecurityAnalyst }
        });
    }

    [HttpGet("financial-records")]
    [Authorize(Policy = AppPolicies.FinancialRecordsRead)]
    public IActionResult FinancialRecords()
    {
        return Ok(new
        {
            rule = "Read access to financial records",
            allowedRoles = new[] { AppRoles.PlatformAdmin, AppRoles.FinanceManager, AppRoles.Auditor }
        });
    }

    [HttpPost("financial-records")]
    [Authorize(Policy = AppPolicies.FinancialRecordsWrite)]
    public IActionResult UpdateFinancialRecords()
    {
        return Ok(new
        {
            rule = "Write access to financial records",
            allowedRoles = new[] { AppRoles.PlatformAdmin, AppRoles.FinanceManager }
        });
    }

    [HttpGet("audit-trail")]
    [Authorize(Policy = AppPolicies.AuditTrailRead)]
    public IActionResult AuditTrail()
    {
        return Ok(new
        {
            rule = "Read access to security and compliance audit trail",
            allowedRoles = new[] { AppRoles.PlatformAdmin, AppRoles.SecurityAnalyst, AppRoles.Auditor }
        });
    }

    [HttpPost("users")]
    [Authorize(Policy = AppPolicies.UserAdministration)]
    public IActionResult ManageUsers()
    {
        return Ok(new
        {
            rule = "User lifecycle administration",
            allowedRoles = new[] { AppRoles.PlatformAdmin }
        });
    }
}
