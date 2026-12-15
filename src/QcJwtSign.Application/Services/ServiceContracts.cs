using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

public sealed record ActiveSigningKey(string Kid, string Algorithm, X509SecurityKey SecurityKey, X509Certificate2 Certificate);

public interface ICertificateStore
{
    Task<string> SaveAsync(string name, X509Certificate2 cert, IDictionary<string, string> tags, CancellationToken ct);
    Task<X509Certificate2?> TryLoadAsync(string name, string? version, CancellationToken ct);
}

public interface ISigningKeyService
{
    ActiveSigningKey Active { get; }
    X509Certificate2 RootCa { get; }
    IReadOnlyCollection<X509SecurityKey> ValidationKeys { get; }
    IEnumerable<SecurityKey> ResolveValidationKeys(string? kid);
    Task InitializeAsync(CancellationToken ct);
    Task<SigningKey> RotateAsync(CancellationToken ct);
}

public interface ITokenEncryptionService
{
    Task<RSA> GetRsaAsync(CancellationToken ct);
    Task<MLKem> GetKemAsync(CancellationToken ct);
    string EncryptJwe(string token, RSA recipient);
    string EncryptPqc(string token, MLKem recipient);
    string DecryptJwe(string token, RSA recipient);
    string DecryptPqc(string token, MLKem recipient);
}

public interface ITokenService
{
    Task<IssuedTokenResult> IssueAsync(AppUser user, AccessTokenFormat format, CancellationToken ct);
    Task<IssuedTokenResult?> RefreshAsync(string? refreshToken, CancellationToken ct);
}

