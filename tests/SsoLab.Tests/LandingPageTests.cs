extern alias OidcApp;
extern alias SamlApp;
extern alias DelegatedApp;
extern alias DeviceApp;
extern alias OboWebApp;
extern alias OboApiApp;
extern alias ClientWebApp;
extern alias ClientApiApp;

using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace SsoLab.Tests;

public sealed class LandingPageTests
{
    [Fact]
    public async Task AllPublicSitesRenderMeaningfulLandingPages()
    {
        await AssertLanding<OidcApp::Program>("OpenID Connect Web Sign-In");
        await AssertLanding<SamlApp::Program>("SAML 2.0 Service Provider");
        await AssertLanding<DelegatedApp::Program>("Delegated OAuth");
        await AssertLanding<DeviceApp::Program>("OAuth Device Code");
        await AssertLanding<OboWebApp::Program>("OAuth On-Behalf-Of");
        await AssertLanding<ClientWebApp::Program>("OAuth Client Credentials");
    }

    [Fact]
    public async Task CompanionApisRejectAnonymousRequests()
    {
        await AssertUnauthorized<OboApiApp::Program>("/api/obo/inspect");
        await AssertUnauthorized<ClientApiApp::Program>("/api/app/inspect");
    }

    private static async Task AssertLanding<TEntryPoint>(string expected) where TEntryPoint : class
    {
        await using var factory = new WebApplicationFactory<TEntryPoint>();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = true });
        var response = await client.GetAsync("/");
        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(expected, body, StringComparison.Ordinal);
        Assert.Contains("Microsoft Entra local protocol lab", body, StringComparison.Ordinal);
    }

    private static async Task AssertUnauthorized<TEntryPoint>(string path) where TEntryPoint : class
    {
        await using var factory = new WebApplicationFactory<TEntryPoint>();
        using var client = factory.CreateClient();
        var response = await client.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
