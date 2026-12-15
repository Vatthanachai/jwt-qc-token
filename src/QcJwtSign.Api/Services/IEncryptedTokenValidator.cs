using System.Security.Claims;

namespace QcJwtSign.Api.Services;

public interface IEncryptedTokenValidator
{
    Task<ClaimsIdentity?> ValidateAsync(string token, CancellationToken ct);
    Task<ClaimsIdentity?> ValidateJweAsync(string token, CancellationToken ct);
    Task<ClaimsIdentity?> ValidatePqcAsync(string token, CancellationToken ct);
}
