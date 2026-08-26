using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Client;
using SsoLab.Core.Diagnostics;

namespace ClientCredentialsWeb.Controllers;

public sealed class HomeController(IConfiguration configuration, IDiagnosticRecorder recorder, IConfidentialClientApplication client, IHttpClientFactory clients) : Controller
{
    [HttpPost("/auth/start"), ValidateAntiForgeryToken]
    public async Task<IActionResult> Start(CancellationToken cancellationToken)
    {
        recorder.Begin(HttpContext, "OAuth 2.0 client credentials (app-only)");
        try
        {
            var scope = configuration["DownstreamApi:Scope"] ?? throw new InvalidOperationException("DownstreamApi:Scope is missing.");
            var baseUrl = configuration["DownstreamApi:BaseUrl"] ?? "http://client-credentials-api:8080";
            recorder.Event(HttpContext, "App token request", $"Requesting {scope}; no user or browser identity is included.");
            var result = await client.AcquireTokenForClient([scope]).ExecuteAsync(cancellationToken);
            recorder.AddToken(HttpContext, "App-only access token", "OAuth access token", result.AccessToken, true, "Acquired by MSAL.NET using client credentials.");
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(result.AccessToken);
            var principal = new ClaimsPrincipal(new ClaimsIdentity(jwt.Claims, "client_credentials", "appid", "roles"));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl.TrimEnd('/')}/api/app/inspect");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", result.AccessToken);
            using var response = await clients.CreateClient().SendAsync(request, cancellationToken);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode) throw new HttpRequestException($"Protected API returned {(int)response.StatusCode} {response.ReasonPhrase}: {body}");
            recorder.Success(HttpContext, principal, "App-only client credentials flow succeeded (no user authenticated)", new Dictionary<string, string>
            {
                ["Protected API HTTP status"] = $"{(int)response.StatusCode} {response.ReasonPhrase}",
                ["Protected API diagnostic response"] = body,
                ["Token source"] = result.AuthenticationResultMetadata.TokenSource.ToString(),
                ["Expires"] = result.ExpiresOn.ToString("u"),
                ["User principal"] = "None — this flow authenticates the application"
            });
            return Redirect("/diagnostics");
        }
        catch (Exception exception)
        {
            var id = recorder.Failure(HttpContext, exception, "Client credentials token acquisition or API call failed");
            return Redirect($"/auth/failure/{id}");
        }
    }

    [HttpGet("/signout")]
    public IActionResult SignOutUser() => Redirect("/");
}
