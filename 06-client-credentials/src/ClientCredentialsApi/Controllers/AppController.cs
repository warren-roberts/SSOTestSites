using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace ClientCredentialsApi.Controllers;

[ApiController, Route("api/app"), Authorize(Roles = "Lab.Run")]
public sealed class AppController : ControllerBase
{
    [HttpGet("inspect")]
    public IActionResult Inspect() => Ok(new
    {
        authenticated = User.Identity?.IsAuthenticated,
        authenticationType = User.Identity?.AuthenticationType,
        userPresent = false,
        applicationId = User.FindFirst("azp")?.Value ?? User.FindFirst("appid")?.Value,
        // The default inbound claim mapper renames the token's "roles" claim to ClaimTypes.Role,
        // which is why [Authorize(Roles = "Lab.Run")] matches. Read both so the diagnostic output
        // reflects the app role whether or not claim mapping is in effect.
        roles = User.FindAll(ClaimTypes.Role).Concat(User.FindAll("roles")).Select(c => c.Value).Distinct(),
        claims = User.Claims.Select(c => new { c.Type, c.Value, c.Issuer })
    });
}
