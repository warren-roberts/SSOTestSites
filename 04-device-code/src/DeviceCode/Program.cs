using DeviceCode;
using Microsoft.AspNetCore.Authentication.Cookies;
using SsoLab.Core.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSsoLab(builder.Configuration, options =>
{
    options.Title = "OAuth Device Code";
    options.Protocol = "OAuth 2.0 · Device authorization grant";
    options.Description = "Start a device flow, use the displayed code at Microsoft's device login page, and inspect the polling and token result.";
    options.PrimaryButton = "Generate a device code";
    options.Accent = "#fbbf24";
    options.ConfigurationChecklist =
    [
        "Set ENTRA_TENANT_ID and DEVICE_CLIENT_ID in .env.",
        "Enable Allow public client flows on the Device Code app registration.",
        "Grant delegated Microsoft Graph User.Read permission."
    ];
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(options =>
{
    options.Cookie.Name = "sso_lab_device";
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.ExpireTimeSpan = TimeSpan.FromHours(1);
});
builder.Services.AddSingleton<DeviceFlowService>();

var app = builder.Build();
app.UseSsoLab();
app.Run();

public partial class Program;
