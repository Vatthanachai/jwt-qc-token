using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace QcJwtSign.Api.Services;

public sealed class EncryptedTokenValidator(
    ITokenEncryptionService encryption,
    IOptionsMonitor<JwtBearerOptions> jwt,
    ILogger<EncryptedTokenValidator> logger) : IEncryptedTokenValidator
{
    public Task<ClaimsIdentity?> ValidateAsync(string token, CancellationToken ct) =>
        token.StartsWith("qc-pqc-v1.", StringComparison.Ordinal)
            ? ValidatePqcAsync(token, ct)
            : ValidateJweAsync(token, ct);

    public async Task<ClaimsIdentity?> ValidateJweAsync(string token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 100_000 || token.Split('.').Length != 5 ||
            !HasSupportedJweHeader(token))
        {
            logger.LogWarning("Invalid JWE token format or protected header.");
            return null;
        }

        using var rsa = await encryption.GetRsaAsync(ct);
        string inner;
        try
        {
            inner = encryption.DecryptJwe(token, rsa);
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException or FormatException or CryptographicException)
        {
            logger.LogWarning("JWE token decryption failed: {ErrorType}.", ex.GetType().Name);
            return null;
        }

        return await ValidateInnerAsync(inner);
    }

    public async Task<ClaimsIdentity?> ValidatePqcAsync(string token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 100_000 ||
            !token.StartsWith("qc-pqc-v1.", StringComparison.Ordinal))
        {
            logger.LogWarning("Invalid PQC envelope format.");
            return null;
        }

        using var kem = await encryption.GetKemAsync(ct);
        string inner;
        try
        {
            inner = encryption.DecryptPqc(token, kem);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or CryptographicException)
        {
            logger.LogWarning("PQC envelope decryption failed: {ErrorType}.", ex.GetType().Name);
            return null;
        }

        return await ValidateInnerAsync(inner);
    }

    private async Task<ClaimsIdentity?> ValidateInnerAsync(string token)
    {
        var parameters = jwt.Get(JwtBearerDefaults.AuthenticationScheme).TokenValidationParameters;
        var result = await TokenService.ValidateAsync(token, parameters);
        if (!result.IsValid)
        {
            logger.LogWarning("Encrypted token inner signature or claims validation failed: {ErrorType}.",
                result.Exception?.GetType().Name);
            return null;
        }
        return result.ClaimsIdentity;
    }

    private static bool HasSupportedJweHeader(string token)
    {
        try
        {
            var header = JsonSerializer.Deserialize<JsonElement>(Base64UrlEncoder.DecodeBytes(token.Split('.')[0]));
            return header.ValueKind == JsonValueKind.Object &&
                header.EnumerateObject().Select(p => p.Name).Distinct(StringComparer.Ordinal).Count() == header.EnumerateObject().Count() &&
                !header.TryGetProperty("zip", out _) && !header.TryGetProperty("crit", out _) &&
                header.TryGetProperty("alg", out var alg) && alg.ValueKind == JsonValueKind.String &&
                alg.GetString() == SecurityAlgorithms.RsaOAEP &&
                header.TryGetProperty("enc", out var enc) && enc.ValueKind == JsonValueKind.String &&
                enc.GetString() == SecurityAlgorithms.Aes256CbcHmacSha512 &&
                header.TryGetProperty("cty", out var cty) && cty.ValueKind == JsonValueKind.String &&
                cty.GetString() == "JWT";
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return false;
        }
    }
}
