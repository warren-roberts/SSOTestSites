using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;
using SsoLab.Core.Diagnostics;

namespace DelegatedOAuth.Controllers;

public sealed class HomeController(IDiagnosticRecorder recorder, ITokenAcquisition tokenAcquisition, IHttpClientFactory httpClientFactory) : Controller
{
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    [HttpPost("/auth/start"), ValidateAntiForgeryToken]
    public IActionResult Start()
    {
        recorder.Begin(HttpContext, "Delegated OAuth authorization code");
        return Challenge(new AuthenticationProperties { RedirectUri = "/oauth/complete" }, OpenIdConnectDefaults.AuthenticationScheme);
    }

    [Authorize, HttpGet("/oauth/complete")]
    public async Task<IActionResult> Complete(CancellationToken cancellationToken)
    {
        try
        {
            recorder.Event(HttpContext, "Access token acquisition", "Requesting delegated User.Read from the per-user MSAL token cache.");
            var token = await tokenAcquisition.GetAccessTokenForUserAsync(["User.Read"]);
            recorder.AddToken(HttpContext, "Microsoft Graph access token", "OAuth access token", token, true, "Acquired by Microsoft.Identity.Web for Graph; decoded structure is diagnostic-only.");
            using var request = new HttpRequestMessage(HttpMethod.Get, "https://graph.microsoft.com/v1.0/me?$select=id,displayName,userPrincipalName,mail");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await httpClientFactory.CreateClient().SendAsync(request, cancellationToken);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode) throw new HttpRequestException($"Microsoft Graph returned {(int)response.StatusCode} {response.ReasonPhrase}: {body}");
            using var document = JsonDocument.Parse(body);
            var properties = new Dictionary<string, string>
            {
                ["Graph HTTP status"] = $"{(int)response.StatusCode} {response.ReasonPhrase}",
                ["Graph /me"] = JsonSerializer.Serialize(document.RootElement, IndentedJson),
                ["Requested delegated scope"] = "User.Read"
            };
            recorder.Success(HttpContext, User, "Delegated OAuth succeeded and Microsoft Graph /me responded", properties);
            return Redirect("/diagnostics");
        }
        catch (Exception exception)
        {
            var id = recorder.Failure(HttpContext, exception, "Delegated token acquisition or Graph call failed");
            return Redirect($"/auth/failure/{id}");
        }
    }

    [HttpGet("/signout")]
    public IActionResult SignOutUser() => User.Identity?.IsAuthenticated == true
        ? SignOut(new AuthenticationProperties { RedirectUri = "/" }, CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme)
        : Redirect("/");
}
