using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using SsoLab.Core.Diagnostics;

namespace SsoLab.Tests;

public sealed class DiagnosticsTests
{
    [Fact]
    public void SanitizerRedactsSensitiveValuesByDefault()
    {
        var sanitizer = new DiagnosticSanitizer(Options.Create(new DiagnosticOptions()));
        var result = sanitizer.Sanitize("access_token", "ey.secret.value", sensitive: true);
        Assert.StartsWith("[REDACTED sha256:", result, StringComparison.Ordinal);
    }

    [Fact]
    public void SanitizerNeverRevealsConfiguredSecretsInSensitiveMode()
    {
        var sanitizer = new DiagnosticSanitizer(Options.Create(new DiagnosticOptions { ShowSensitiveData = true }));
        Assert.Equal("[REDACTED]", sanitizer.Sanitize("client_secret", "never-show-this", sensitive: false));
        Assert.Equal("[REDACTED]", sanitizer.Sanitize("refresh_token", "never-show-this", sensitive: true));
    }

    [Fact]
    public void TokenInspectorProjectsJwtMetadataWithoutTrustingValidation()
    {
        var token = new JwtSecurityToken(
            issuer: "https://issuer.example",
            audience: "api://lab",
            claims: [new Claim("scp", "User.Read")],
            notBefore: DateTime.UtcNow.AddMinutes(-1),
            expires: DateTime.UtcNow.AddMinutes(30));
        var raw = new JwtSecurityTokenHandler().WriteToken(token);
        var sanitizer = new DiagnosticSanitizer(Options.Create(new DiagnosticOptions { ShowSensitiveData = true }));
        var artifact = TokenInspector.Inspect("ID token", "JWT", raw, false, "Structural decode only.", sanitizer);
        Assert.Equal("https://issuer.example", artifact.Issuer);
        Assert.Contains("api://lab", artifact.Audiences);
        Assert.False(artifact.IsValidated);
        Assert.Contains("scp", artifact.Payload.Keys);
    }

    [Fact]
    public void RecorderTracksOneFlowWithinARequestAndIsolatesBrowsers()
    {
        var options = Options.Create(new DiagnosticOptions { MaximumSnapshots = 10, RetentionMinutes = 30 });
        var sanitizer = new DiagnosticSanitizer(options);
        var recorder = new InMemoryDiagnosticRecorder(options, sanitizer);
        var firstBrowser = new DefaultHttpContext();
        var snapshot = recorder.Begin(firstBrowser, "test protocol");
        recorder.Event(firstBrowser, "callback", "received");
        recorder.Success(firstBrowser, new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "user-1")], "test")), "ok");
        Assert.Same(snapshot, recorder.Latest(firstBrowser));
        Assert.True(snapshot.Succeeded);
        Assert.Contains(snapshot.Events, x => x.Name == "callback");
        Assert.Single(snapshot.Claims);
        Assert.Null(recorder.Get(new DefaultHttpContext(), snapshot.Id));
    }

    [Fact]
    public void FailureProjectionHidesStackTraceUntilSensitiveMode()
    {
        var safe = new DiagnosticSanitizer(Options.Create(new DiagnosticOptions()));
        var detail = safe.FromException(new InvalidOperationException("failure", new ArgumentException("inner")));
        Assert.Contains("Enable Diagnostics__ShowSensitiveData", detail.StackTrace, StringComparison.Ordinal);
        Assert.Single(detail.InnerFailures);
    }
}
