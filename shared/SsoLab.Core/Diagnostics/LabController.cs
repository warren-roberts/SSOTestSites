using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace SsoLab.Core.Diagnostics;

public sealed class LabController(
    IOptions<LabSiteOptions> siteOptions,
    IOptions<DiagnosticOptions> diagnosticOptions,
    IDiagnosticRecorder recorder) : Controller
{
    [HttpGet("/")]
    public IActionResult Index() => View("~/Views/Lab/Index.cshtml", new LabPageModel(siteOptions.Value, diagnosticOptions.Value.ShowSensitiveData));

    [HttpGet("/diagnostics")]
    public IActionResult Diagnostics([FromQuery] string? id = null)
    {
        var snapshot = id is null ? recorder.Latest(HttpContext) : recorder.Get(HttpContext, id);
        return snapshot is null ? NotFound("No diagnostic snapshot is available for this browser session.") : View("~/Views/Lab/Diagnostics.cshtml", snapshot);
    }

    [HttpGet("/auth/failure/{id}")]
    public IActionResult Failure(string id)
    {
        var snapshot = recorder.Get(HttpContext, id);
        return snapshot is null ? NotFound("The failure record is missing, expired, or belongs to another browser session.") : View("~/Views/Lab/Diagnostics.cshtml", snapshot);
    }

    [HttpGet("/auth/unhandled")]
    public IActionResult Unhandled()
    {
        var error = HttpContext.Features.Get<IExceptionHandlerFeature>()?.Error ?? new InvalidOperationException("An unknown application error occurred.");
        var id = recorder.Failure(HttpContext, error, "Unhandled application failure");
        return Redirect($"/auth/failure/{id}");
    }
}

public sealed record LabPageModel(LabSiteOptions Site, bool SensitiveDiagnosticsEnabled);
