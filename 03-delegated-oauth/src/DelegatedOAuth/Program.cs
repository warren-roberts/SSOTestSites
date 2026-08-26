using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Identity.Web;
using SsoLab.Core.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSsoLab(builder.Configuration, options =>
{
    options.Title = "Delegated OAuth + Microsoft Graph";
    options.Protocol = "OAuth 2.0 · Authorization code grant";
    options.Description = "Sign in a user, redeem an authorization code, acquire a delegated User.Read access token, and call Microsoft Graph /me.";
    options.PrimaryButton = "Authorize and call Microsoft Graph";
    options.Accent = "#a78bfa";
    options.ConfigurationChecklist =
    [
        "Set ENTRA_TENANT_ID, DELEGATED_CLIENT_ID, and DELEGATED_CLIENT_SECRET in .env.",
        "Register https://localhost:5103/signin-oidc as a Web redirect URI.",
        "Grant delegated Microsoft Graph User.Read permission."
    ];
});
builder.Services.AddAuthentication(OpenIdConnectDefaults.AuthenticationScheme)
    .AddMicrosoftIdentityWebApp(builder.Configuration.GetSection("Entra"))
    .EnableTokenAcquisitionToCallDownstreamApi(["User.Read"])
    .AddInMemoryTokenCaches();
builder.Services.AddHttpClient();
builder.Services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.ResponseType = "code";
    options.UsePkce = true;
    options.SaveTokens = true;
    var redirect = options.Events.OnRedirectToIdentityProvider;
    var validated = options.Events.OnTokenValidated;
    var remoteFailure = options.Events.OnRemoteFailure;
    options.Events.OnRedirectToIdentityProvider = async context =>
    {
        if (redirect is not null) await redirect(context);
        context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>()
            .Event(context.HttpContext, "Authorization and consent request", $"response_type={context.ProtocolMessage.ResponseType}; scopes={context.ProtocolMessage.Scope}");
    };
    options.Events.OnTokenValidated = async context =>
    {
        if (validated is not null) await validated(context);
        var recorder = context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>();
        recorder.AddToken(context.HttpContext, "ID token", "OIDC ID token", context.ProtocolMessage.IdToken, true, "Validated ID token used to authenticate the user.");
        recorder.Event(context.HttpContext, "User authentication complete", "The delegated Graph access token is acquired separately from the ID token.");
    };
    options.Events.OnRemoteFailure = async context =>
    {
        if (remoteFailure is not null) await remoteFailure(context);
        var failure = context.Failure ?? new InvalidOperationException("Microsoft Entra returned an unspecified remote authentication failure.");
        var id = context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>().Failure(context.HttpContext, failure, "Delegated OAuth authentication failed");
        context.Response.Redirect($"/auth/failure/{id}");
        context.HandleResponse();
    };
});

var app = builder.Build();
app.UseSsoLab();
app.Run();

public partial class Program;
