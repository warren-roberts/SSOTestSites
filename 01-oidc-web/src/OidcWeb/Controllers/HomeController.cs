using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Mvc;
using SsoLab.Core.Diagnostics;

namespace OidcWeb.Controllers;

public sealed class HomeController(IDiagnosticRecorder recorder) : Controller
{
    [HttpPost("/auth/start"), ValidateAntiForgeryToken]
    public IActionResult Start()
    {
        recorder.Begin(HttpContext, "OpenID Connect authorization code + PKCE");
        return Challenge(new AuthenticationProperties { RedirectUri = "/diagnostics" }, OpenIdConnectDefaults.AuthenticationScheme);
    }

    [HttpGet("/signout")]
    public IActionResult SignOutUser() => User.Identity?.IsAuthenticated == true
        ? SignOut(new AuthenticationProperties { RedirectUri = "/" }, CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme)
        : Redirect("/");
}
