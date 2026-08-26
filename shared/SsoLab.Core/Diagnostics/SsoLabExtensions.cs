using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace SsoLab.Core.Diagnostics;

public static class SsoLabExtensions
{
    public static IMvcBuilder AddSsoLab(this IServiceCollection services, IConfiguration configuration, Action<LabSiteOptions> configure)
    {
        services.AddOptions<DiagnosticOptions>().Bind(configuration.GetSection("Diagnostics"));
        services.Configure(configure);
        services.AddSingleton<IDiagnosticSanitizer, DiagnosticSanitizer>();
        services.AddSingleton<IDiagnosticRecorder, InMemoryDiagnosticRecorder>();
        services.AddHealthChecks();
        return services.AddControllersWithViews().AddApplicationPart(typeof(LabController).Assembly);
    }

    public static WebApplication UseSsoLab(this WebApplication app)
    {
        if (!app.Environment.IsDevelopment()) app.UseExceptionHandler("/auth/unhandled");
        app.UseHsts();
        app.UseHttpsRedirection();
        app.UseStaticFiles();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
        app.MapHealthChecks("/health/ready");
        app.MapControllers();
        app.MapControllerRoute("default", "{controller=Lab}/{action=Index}/{id?}");
        return app;
    }
}
