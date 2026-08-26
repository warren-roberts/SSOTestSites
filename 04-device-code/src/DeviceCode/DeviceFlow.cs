using System.Collections.Concurrent;
using Microsoft.Identity.Client;

namespace DeviceCode;

public sealed class DeviceFlowService(IConfiguration configuration)
{
    private readonly ConcurrentDictionary<string, DeviceOperation> _operations = new();

    public DeviceOperation Start()
    {
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-30);
        foreach (var stale in _operations.Where(x => x.Value.CreatedAt < cutoff)) _operations.TryRemove(stale.Key, out _);
        foreach (var excess in _operations.Values.OrderBy(x => x.CreatedAt).Take(Math.Max(0, _operations.Count - 99))) _operations.TryRemove(excess.Id, out _);
        var operation = new DeviceOperation { Id = Guid.NewGuid().ToString("N"), Status = "starting", CreatedAt = DateTimeOffset.UtcNow };
        _operations[operation.Id] = operation;
        operation.Task = RunAsync(operation);
        return operation;
    }

    public DeviceOperation? Get(string id) => _operations.TryGetValue(id, out var operation) ? operation : null;

    private async Task RunAsync(DeviceOperation operation)
    {
        try
        {
            var tenantId = configuration["Entra:TenantId"] ?? throw new InvalidOperationException("Entra:TenantId is missing.");
            var clientId = configuration["Entra:ClientId"] ?? throw new InvalidOperationException("Entra:ClientId is missing.");
            var app = PublicClientApplicationBuilder.Create(clientId).WithAuthority(AzureCloudInstance.AzurePublic, tenantId).Build();
            operation.Result = await app.AcquireTokenWithDeviceCode(["User.Read", "openid", "profile", "email"], code =>
            {
                operation.UserCode = code.UserCode;
                operation.VerificationUrl = code.VerificationUrl;
                operation.Message = code.Message;
                operation.ExpiresOn = code.ExpiresOn;
                operation.Status = "pending";
                return Task.CompletedTask;
            }).ExecuteAsync();
            operation.Status = "complete";
        }
        catch (Exception exception)
        {
            operation.Exception = exception;
            operation.Status = exception is MsalClientException { ErrorCode: "authentication_canceled" } ? "cancelled" : "failed";
        }
    }
}

public sealed class DeviceOperation
{
    public required string Id { get; init; }
    public required string Status { get; set; }
    public required DateTimeOffset CreatedAt { get; init; }
    public string? UserCode { get; set; }
    public string? VerificationUrl { get; set; }
    public string? Message { get; set; }
    public DateTimeOffset ExpiresOn { get; set; }
    public AuthenticationResult? Result { get; set; }
    public Exception? Exception { get; set; }
    public Task? Task { get; set; }
}
