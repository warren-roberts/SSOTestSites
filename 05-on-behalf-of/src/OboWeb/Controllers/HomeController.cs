using System.Net.Http.Headers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;
using SsoLab.Core.Diagnostics;

namespace OboWeb.Controllers;

public sealed class HomeController(IConfiguration configuration, IDiagnosticRecorder recorder, ITokenAcquisition tokenAcquisition, IHttpClientFactory clients) : Controller
{
    [HttpPost("/auth/start"), ValidateAntiForgeryToken]
    public IActionResult Start()
    {
        recorder.Begin(HttpContext, "OAuth 2.0 on-behalf-of");
        return Challenge(new AuthenticationProperties { RedirectUri = "/obo/complete" }, OpenIdConnectDefaults.AuthenticationScheme);
    }

    [Authorize, HttpGet("/obo/complete")]
    public async Task<IActionResult> Complete(CancellationToken cancellationToken)
    {
        try
        {
            var scope = configuration["DownstreamApi:Scope"] ?? throw new InvalidOperationException("DownstreamApi:Scope is missing.");
            var baseUrl = configuration["DownstreamApi:BaseUrl"] ?? "http://obo-api:8080";
            var token = await tokenAcquisition.GetAccessTokenForUserAsync([scope]);
            recorder.AddToken(HttpContext, "Token sent to OBO API", "Delegated API access token", token, true, "Acquired for the custom access_as_user scope.");
            recorder.Event(HttpContext, "Protected API call", $"Calling {baseUrl}/api/obo/inspect with the delegated bearer token.");
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{baseUrl.TrimEnd('/')}/api/obo/inspect");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await clients.CreateClient().SendAsync(request, cancellationToken);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode) throw new HttpRequestException($"OBO API returned {(int)response.StatusCode} {response.ReasonPhrase}: {body}");
            recorder.Success(HttpContext, User, "On-behalf-of chain reached Microsoft Graph", new Dictionary<string, string>
            {
                ["OBO API HTTP status"] = $"{(int)response.StatusCode} {response.ReasonPhrase}",
                ["OBO API diagnostic response"] = body,
                ["Web-to-API scope"] = scope
            });
            return Redirect("/diagnostics");
        }
        catch (Exception exception)
        {
            var id = recorder.Failure(HttpContext, exception, "On-behalf-of chain failed");
            return Redirect($"/auth/failure/{id}");
        }
    }

    [HttpGet("/signout")]
    public IActionResult SignOutUser() => User.Identity?.IsAuthenticated == true
        ? SignOut(new AuthenticationProperties { RedirectUri = "/" }, CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme)
        : Redirect("/");
}
