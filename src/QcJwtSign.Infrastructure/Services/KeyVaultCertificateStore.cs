using System.Security.Cryptography.X509Certificates;
using Azure;
using Azure.Security.KeyVault.Secrets;
using QcJwtSign.Api.Crypto;

namespace QcJwtSign.Api.Services;

/// <summary>
/// Stores PQC certificates (with private key) in Azure Key Vault as PKCS#12 secrets.
/// Key Vault "keys"/"certificates" APIs (real Azure and emulators) don't support ML-DSA yet,
/// so the PFX is kept as a secret with the same content type Key Vault uses for certificate-backed secrets.
/// </summary>
public sealed class KeyVaultCertificateStore(SecretClient client, ILogger<KeyVaultCertificateStore> logger) : ICertificateStore
{
    public const string PfxContentType = "application/x-pkcs12";

    public async Task<string> SaveAsync(string name, X509Certificate2 cert, IDictionary<string, string> tags, CancellationToken ct)
    {
        var secret = new KeyVaultSecret(name, Convert.ToBase64String(PqcCertificateFactory.ExportPfx(cert)));
        secret.Properties.ContentType = PfxContentType;
        secret.Properties.NotBefore = cert.NotBefore.ToUniversalTime();
        secret.Properties.ExpiresOn = cert.NotAfter.ToUniversalTime();
        foreach (var (k, v) in tags)
            secret.Properties.Tags[k] = v;

        var saved = await client.SetSecretAsync(secret, ct);
        logger.LogInformation("Stored certificate {Subject} in Key Vault secret {Name} (version {Version})",
            cert.Subject, name, saved.Value.Properties.Version);
        return saved.Value.Properties.Version;
    }

    public async Task<X509Certificate2?> TryLoadAsync(string name, string? version, CancellationToken ct)
    {
        try
        {
            var secret = await client.GetSecretAsync(name, version, ct);
            return PqcCertificateFactory.ImportPfx(Convert.FromBase64String(secret.Value.Value));
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
    }
}
