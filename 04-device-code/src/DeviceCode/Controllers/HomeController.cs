using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using SsoLab.Core.Diagnostics;

namespace DeviceCode.Controllers;

public sealed class HomeController(IDiagnosticRecorder recorder, DeviceFlowService deviceFlow) : Controller
{
    [HttpPost("/auth/start"), ValidateAntiForgeryToken]
    public IActionResult Start()
    {
        recorder.Begin(HttpContext, "OAuth 2.0 device authorization grant");
        var operation = deviceFlow.Start();
        recorder.Event(HttpContext, "Device authorization requested", $"Operation {operation.Id} created; waiting for Microsoft Entra to issue a user code.");
        return Redirect($"/device/{operation.Id}");
    }

    [HttpGet("/device/{id}")]
    public async Task<IActionResult> Status(string id)
    {
        var operation = deviceFlow.Get(id);
        if (operation is null) return NotFound();
        if (operation.Status == "complete" && operation.Result is not null)
        {
            var result = operation.Result;
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(result.IdToken);
            var identity = new ClaimsIdentity(jwt.Claims, CookieAuthenticationDefaults.AuthenticationScheme, "name", "roles");
            var principal = new ClaimsPrincipal(identity);
            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal,
                new AuthenticationProperties { ExpiresUtc = result.ExpiresOn, IsPersistent = false });
            recorder.Event(HttpContext, "Token polling completed", "Microsoft Entra returned an authentication result after the user entered the device code.");
            recorder.AddToken(HttpContext, "ID token", "Device-code ID token", result.IdToken, true, "Validated by MSAL.NET as part of the device authorization result.");
            recorder.AddToken(HttpContext, "Microsoft Graph access token", "OAuth access token", result.AccessToken, true, "Acquired by MSAL.NET for User.Read; decoded structure is diagnostic-only.");
            recorder.Success(HttpContext, principal, "Device code authentication succeeded", new Dictionary<string, string>
            {
                ["Account username"] = result.Account.Username,
                ["Tenant ID"] = result.TenantId,
                ["Scopes"] = string.Join(" ", result.Scopes),
                ["Expires"] = result.ExpiresOn.ToString("u")
            });
            return Redirect("/diagnostics");
        }
        if (operation.Exception is not null)
        {
            var failureId = recorder.Failure(HttpContext, operation.Exception, $"Device code flow {operation.Status}");
            return Redirect($"/auth/failure/{failureId}");
        }
        return View("DeviceStatus", operation);
    }

    [HttpGet("/signout")]
    public async Task<IActionResult> SignOutUser()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return Redirect("/");
    }
}
