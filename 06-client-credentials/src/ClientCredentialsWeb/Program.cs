using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Identity.Client;
using SsoLab.Core.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSsoLab(builder.Configuration, options =>
{
    options.Title = "OAuth Client Credentials";
    options.Protocol = "OAuth 2.0 · App-only client credentials";
    options.Description = "Acquire an application token with no user present, call a protected lab API, and inspect the app identity and assigned role.";
    options.PrimaryButton = "Run app-only test";
    options.Accent = "#4ade80";
    options.ConfigurationChecklist =
    [
        "Configure the Client Credentials client and API app registrations in .env.",
        "Expose the Lab.Run application role on the API registration.",
        "Assign Lab.Run to the client application and grant admin consent."
    ];
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
builder.Services.AddSingleton<IConfidentialClientApplication>(_ =>
{
    var tenant = builder.Configuration["Entra:TenantId"] ?? throw new InvalidOperationException("Entra:TenantId is missing.");
    var clientId = builder.Configuration["Entra:ClientId"] ?? throw new InvalidOperationException("Entra:ClientId is missing.");
    var secret = builder.Configuration["Entra:ClientSecret"] ?? throw new InvalidOperationException("Entra:ClientSecret is missing.");
    return ConfidentialClientApplicationBuilder.Create(clientId).WithClientSecret(secret).WithAuthority(AzureCloudInstance.AzurePublic, tenant).Build();
});
builder.Services.AddHttpClient();

var app = builder.Build();
app.UseSsoLab();
app.Run();

public partial class Program;
