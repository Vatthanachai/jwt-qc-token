using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Crypto;
using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

public sealed record ActiveSigningKey(string Kid, string Algorithm, X509SecurityKey SecurityKey, X509Certificate2 Certificate);

/// <summary>
/// Owns the lifecycle of the PQC signing certificates:
/// root CA + active signing cert (private keys in Key Vault, public metadata in PostgreSQL).
/// </summary>
public sealed class SigningKeyService(
    KeyVaultCertificateStore vault,
    IServiceScopeFactory scopeFactory,
    IOptions<PqcJwtOptions> options,
    IHostEnvironment env,
    ILogger<SigningKeyService> logger)
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly PqcJwtOptions _options = options.Value;
    private ActiveSigningKey? _active;
    private X509Certificate2? _rootCa;
    private FrozenDictionary<string, X509SecurityKey> _validationKeys = FrozenDictionary<string, X509SecurityKey>.Empty;

    public ActiveSigningKey Active => _active ?? throw new InvalidOperationException("Signing key not initialized.");

    public X509Certificate2 RootCa => _rootCa ?? throw new InvalidOperationException("Root CA not initialized.");

    /// <summary>Public keys of all non-expired signing certificates (incl. rotated ones).</summary>
    public IReadOnlyCollection<X509SecurityKey> ValidationKeys => _validationKeys.Values;

    public IEnumerable<SecurityKey> ResolveValidationKeys(string? kid) =>
        kid is not null && _validationKeys.TryGetValue(kid, out var key) ? [key] : _validationKeys.Values;

    public async Task InitializeAsync(CancellationToken ct)
    {
        if (!MLDsa.IsSupported)
            throw new PlatformNotSupportedException(
                "ML-DSA is not supported on this OS. Requires Windows with PQC-enabled CNG or OpenSSL 3.5+.");

        await _lock.WaitAsync(ct);
        try
        {
            _rootCa = await LoadOrCreateRootCaAsync(ct);

            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var active = await db.SigningKeys.SingleOrDefaultAsync(k => k.IsActive, ct);

            X509Certificate2? cert = null;
            if (active is not null && active.NotAfter > DateTimeOffset.UtcNow.AddDays(1))
            {
                cert = await vault.TryLoadAsync(active.VaultSecretName, active.VaultSecretVersion, ct);
                if (cert is null)
                    logger.LogWarning("Active signing key {Kid} not found in Key Vault; issuing a new one.", active.Kid);
            }

            if (cert is null)
                await RotateCoreAsync(db, ct);
            else
                _active = ToActive(active!, cert);

            await RefreshValidationKeysAsync(db, ct);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<SigningKey> RotateAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var entity = await RotateCoreAsync(db, ct);
            await RefreshValidationKeysAsync(db, ct);
            return entity;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task RefreshValidationKeysAsync(CancellationToken ct)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        await RefreshValidationKeysAsync(scope.ServiceProvider.GetRequiredService<AppDbContext>(), ct);
    }

    private async Task<SigningKey> RotateCoreAsync(AppDbContext db, CancellationToken ct)
    {
        var algorithm = MlDsaAlgorithms.ToMLDsaAlgorithm(_options.SigningAlgorithm);
        var cert = PqcCertificateFactory.CreateSigningCertificate(
            RootCa, _options.SigningCertSubject, algorithm, TimeSpan.FromDays(_options.SigningCertValidityDays));
        var kid = PqcCertificateFactory.GetSha256Thumbprint(cert);
        var secretName = $"qc-jwt-signing-{Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA256))[..16]}";

        var version = await vault.SaveAsync(secretName, cert, new Dictionary<string, string>
        {
            ["kid"] = kid,
            ["alg"] = _options.SigningAlgorithm,
            ["purpose"] = "jwt-signing"
        }, ct);

        var now = DateTimeOffset.UtcNow;
        await db.SigningKeys.Where(k => k.IsActive)
            .ExecuteUpdateAsync(s => s.SetProperty(k => k.IsActive, false).SetProperty(k => k.RetiredAt, now), ct);

        var entity = new SigningKey
        {
            Kid = kid,
            Algorithm = _options.SigningAlgorithm,
            Subject = cert.Subject,
            Issuer = cert.Issuer,
            SerialNumber = cert.SerialNumber,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            CertificatePem = cert.ExportCertificatePem(),
            VaultSecretName = secretName,
            VaultSecretVersion = version,
            IsActive = true
        };
        db.SigningKeys.Add(entity);
        await db.SaveChangesAsync(ct);

        ExportPublicCertificate($"jwt-signing-{secretName["qc-jwt-signing-".Length..]}.pem", entity.CertificatePem);
        logger.LogInformation("New {Alg} signing certificate issued. kid={Kid}", entity.Algorithm, kid);

        _active = ToActive(entity, cert);
        return entity;
    }

    private async Task<X509Certificate2> LoadOrCreateRootCaAsync(CancellationToken ct)
    {
        var ca = await vault.TryLoadAsync(_options.RootCaSecretName, null, ct);
        if (ca is not null && ca.NotAfter > DateTime.UtcNow)
            return ca;

        logger.LogInformation("Creating new {Alg} root CA", _options.RootCaAlgorithm);
        ca = PqcCertificateFactory.CreateRootCa(
            _options.RootCaSubject,
            MlDsaAlgorithms.ToMLDsaAlgorithm(_options.RootCaAlgorithm),
            TimeSpan.FromDays(_options.RootCaValidityDays));

        await vault.SaveAsync(_options.RootCaSecretName, ca, new Dictionary<string, string>
        {
            ["alg"] = _options.RootCaAlgorithm,
            ["purpose"] = "root-ca"
        }, ct);
        ExportPublicCertificate("root-ca.pem", ca.ExportCertificatePem());
        return ca;
    }

    private async Task RefreshValidationKeysAsync(AppDbContext db, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var keys = await db.SigningKeys.AsNoTracking().Where(k => k.NotAfter > now).ToListAsync(ct);

        _validationKeys = keys.ToFrozenDictionary(
            k => k.Kid,
            k => new X509SecurityKey(X509Certificate2.CreateFromPem(k.CertificatePem), k.Kid));
    }

    private static ActiveSigningKey ToActive(SigningKey entity, X509Certificate2 cert)
    {
        using var publicKey = cert.GetMLDsaPublicKey();
        if (!cert.HasPrivateKey || publicKey is null)
            throw new InvalidOperationException("Signing certificate has no ML-DSA private key.");
        return new ActiveSigningKey(entity.Kid, entity.Algorithm, new X509SecurityKey(cert, entity.Kid), cert);
    }

    private void ExportPublicCertificate(string fileName, string pem)
    {
        if (string.IsNullOrWhiteSpace(_options.CertificateExportDirectory))
            return;

        var dir = Path.GetFullPath(Path.Combine(env.ContentRootPath, _options.CertificateExportDirectory));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, fileName), pem);
    }
}
