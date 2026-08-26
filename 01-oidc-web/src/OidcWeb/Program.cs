using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Identity.Web;
using SsoLab.Core.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSsoLab(builder.Configuration, options =>
{
    options.Title = "OpenID Connect Web Sign-In";
    options.Protocol = "OIDC · Authorization code + PKCE";
    options.Description = "Authenticate a workforce user with Microsoft Entra, validate the ID token, establish a local cookie, and inspect each redirect event.";
    options.PrimaryButton = "Sign in with OpenID Connect";
    options.Accent = "#5eead4";
    options.ConfigurationChecklist =
    [
        "Set ENTRA_TENANT_ID, OIDC_CLIENT_ID, and OIDC_CLIENT_SECRET in the root .env file.",
        "Register https://localhost:5101/signin-oidc as a Web redirect URI.",
        "Register https://localhost:5101/signout-callback-oidc as the front-channel logout URL."
    ];
});
builder.Services.AddAuthentication(OpenIdConnectDefaults.AuthenticationScheme)
    .AddMicrosoftIdentityWebApp(builder.Configuration.GetSection("Entra"));
builder.Services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.ResponseType = "code";
    options.UsePkce = true;
    options.SaveTokens = true;
    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");

    // This lab exists to show exactly what Microsoft Entra put in the token, so both of the
    // framework's default claim-tidying behaviours are turned off here.
    //
    // 1. OpenIdConnectOptions ships with DeleteClaimActions for nonce, aud, azp, acr, iss, iat,
    //    nbf, exp, at_hash, c_hash, ipaddr, platf and ver. Those are the protocol claims most
    //    worth inspecting when debugging, so keep them rather than discarding them.
    // 2. MapInboundClaims rewrites short OIDC claim names into long WS-Fed URIs - sub becomes
    //    .../nameidentifier, email becomes .../emailaddress, oid becomes .../objectidentifier.
    //    Disabling it means the diagnostics table shows the names that are actually on the wire.
    //
    // NameClaimType and RoleClaimType must then be set to the raw names, because the defaults
    // point at the mapped URIs and User.Identity.Name would otherwise come back empty.
    options.ClaimActions.Clear();
    options.MapInboundClaims = false;
    options.TokenValidationParameters.NameClaimType = "name";
    options.TokenValidationParameters.RoleClaimType = "roles";
    var redirect = options.Events.OnRedirectToIdentityProvider;
    var validated = options.Events.OnTokenValidated;
    var remoteFailure = options.Events.OnRemoteFailure;
    options.Events.OnRedirectToIdentityProvider = async context =>
    {
        if (redirect is not null) await redirect(context);
        context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>()
            .Event(context.HttpContext, "Authorization request", $"Authority: {context.Options.Authority}; response_type={context.ProtocolMessage.ResponseType}; scopes={context.ProtocolMessage.Scope}");
    };
    options.Events.OnTokenValidated = async context =>
    {
        if (validated is not null) await validated(context);
        var recorder = context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>();
        recorder.Event(context.HttpContext, "ID token validated", "Signature, issuer, audience, nonce, and lifetime validation completed.");
        recorder.AddToken(context.HttpContext, "ID token", "OIDC ID token", context.ProtocolMessage.IdToken, true, "Validated by the ASP.NET Core OpenID Connect handler.");
        recorder.Success(context.HttpContext, context.Principal, "User authenticated with OpenID Connect");
    };
    options.Events.OnRemoteFailure = async context =>
    {
        if (remoteFailure is not null) await remoteFailure(context);
        var failure = context.Failure ?? new InvalidOperationException("Microsoft Entra returned an unspecified remote authentication failure.");
        var id = context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>().Failure(context.HttpContext, failure, "OpenID Connect authentication failed");
        context.Response.Redirect($"/auth/failure/{id}");
        context.HandleResponse();
    };
});

var app = builder.Build();
app.UseSsoLab();
app.Run();

public partial class Program;
