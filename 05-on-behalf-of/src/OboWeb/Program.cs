using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Identity.Web;
using SsoLab.Core.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
var apiScope = builder.Configuration["DownstreamApi:Scope"] ?? "api://00000000-0000-0000-0000-000000000000/access_as_user";
builder.Services.AddSsoLab(builder.Configuration, options =>
{
    options.Title = "OAuth On-Behalf-Of";
    options.Protocol = "OAuth 2.0 · Delegated web → API → Graph";
    options.Description = "Authenticate a user in the web tier, call a protected API, and exchange the incoming token for Microsoft Graph access on the user's behalf.";
    options.PrimaryButton = "Run the on-behalf-of chain";
    options.Accent = "#38bdf8";
    options.ConfigurationChecklist =
    [
        "Configure the OBO Web and OBO API app registrations in .env.",
        "Expose access_as_user on the API and preauthorize the Web client.",
        "Grant the API delegated Microsoft Graph User.Read permission and admin consent."
    ];
});
builder.Services.AddAuthentication(OpenIdConnectDefaults.AuthenticationScheme)
    .AddMicrosoftIdentityWebApp(builder.Configuration.GetSection("Entra"))
    .EnableTokenAcquisitionToCallDownstreamApi([apiScope])
    .AddInMemoryTokenCaches();
builder.Services.AddHttpClient();
builder.Services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.ResponseType = "code";
    options.UsePkce = true;
    options.SaveTokens = true;
    var validated = options.Events.OnTokenValidated;
    var remoteFailure = options.Events.OnRemoteFailure;
    options.Events.OnTokenValidated = async context =>
    {
        if (validated is not null) await validated(context);
        var recorder = context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>();
        recorder.AddToken(context.HttpContext, "Web ID token", "OIDC ID token", context.ProtocolMessage.IdToken, true, "Validated at the web tier.");
        recorder.Event(context.HttpContext, "Web identity validated", "Next, the web tier acquires a delegated token for the lab API.");
    };
    options.Events.OnRemoteFailure = async context =>
    {
        if (remoteFailure is not null) await remoteFailure(context);
        var failure = context.Failure ?? new InvalidOperationException("Microsoft Entra returned an unspecified remote authentication failure.");
        var id = context.HttpContext.RequestServices.GetRequiredService<IDiagnosticRecorder>().Failure(context.HttpContext, failure, "OBO web authentication failed");
        context.Response.Redirect($"/auth/failure/{id}");
        context.HandleResponse();
    };
});

var app = builder.Build();
app.UseSsoLab();
app.Run();

public partial class Program;
