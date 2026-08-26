using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;
using Microsoft.Identity.Web.Resource;

namespace OboApi.Controllers;

[ApiController, Route("api/obo"), Authorize]
public sealed class OboController(ITokenAcquisition tokenAcquisition, IHttpClientFactory clients) : ControllerBase
{
    [HttpGet("inspect")]
    [RequiredScope(RequiredScopesConfigurationKey = "Entra:Scopes")]
    public async Task<IActionResult> Inspect(CancellationToken cancellationToken)
    {
        var graphToken = await tokenAcquisition.GetAccessTokenForUserAsync(["User.Read"]);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://graph.microsoft.com/v1.0/me?$select=id,displayName,userPrincipalName,mail");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", graphToken);
        using var response = await clients.CreateClient().SendAsync(request, cancellationToken);
        var graphBody = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode) return StatusCode((int)response.StatusCode, new { stage = "graph", response = graphBody });
        return Ok(new
        {
            stage = "web → protected API → Microsoft Graph",
            incomingIdentity = User.Claims.Select(c => new { c.Type, c.Value, c.Issuer }),
            incomingScopes = User.FindFirstValue("scp"),
            graph = JsonSerializer.Deserialize<JsonElement>(graphBody),
            graphToken = new { acquired = true, rawValueReturned = false }
        });
    }
}
