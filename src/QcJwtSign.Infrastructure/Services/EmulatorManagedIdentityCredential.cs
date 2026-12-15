using System.Net.Http.Json;
using Azure.Core;

namespace QcJwtSign.Api.Services;

/// <summary>
/// Obtains tokens from Lowkey Vault's fake Managed Identity endpoint (port 8080).
/// Replace with <c>DefaultAzureCredential</c> (Azure.Identity) when targeting a real Azure Key Vault.
/// </summary>
public sealed class EmulatorManagedIdentityCredential(HttpClient http, Uri tokenEndpoint) : TokenCredential
{
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
        GetTokenAsync(requestContext, cancellationToken).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        var resource = requestContext.Scopes.FirstOrDefault()?.Replace("/.default", string.Empty) ?? "https://vault.azure.net";
        var url = $"{tokenEndpoint}?resource={Uri.EscapeDataString(resource)}";
        var response = await http.GetFromJsonAsync<TokenResponse>(url, cancellationToken)
            ?? throw new InvalidOperationException("Empty token response from Key Vault emulator.");
        return new AccessToken(response.access_token, DateTimeOffset.FromUnixTimeSeconds(response.expires_on));
    }

    private sealed record TokenResponse(string access_token, long expires_on);
}
