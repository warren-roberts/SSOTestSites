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
        roles = User.FindAll("roles").Select(c => c.Value),
        claims = User.Claims.Select(c => new { c.Type, c.Value, c.Issuer })
    });
}
