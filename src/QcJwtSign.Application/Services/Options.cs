namespace QcJwtSign.Api.Services;

public sealed class PqcJwtOptions
{
    public const string Section = "PqcJwt";

    public string Issuer { get; set; } = "https://localhost/qc-jwt-sign";
    public string Audience { get; set; } = "qc-jwt-sign-api";
    public int TokenLifetimeMinutes { get; set; } = 30;
    public int RefreshTokenLifetimeDays { get; set; } = 7;

    /// <summary>JWT signing algorithm: ML-DSA-44, ML-DSA-65 or ML-DSA-87.</summary>
    public string SigningAlgorithm { get; set; } = "ML-DSA-65";
    public string RootCaAlgorithm { get; set; } = "ML-DSA-87";

    public string RootCaSubject { get; set; } = "CN=QC JWT POC Root CA, O=QC JWT POC";
    public string SigningCertSubject { get; set; } = "CN=QC JWT POC Token Signing, O=QC JWT POC";
    public int RootCaValidityDays { get; set; } = 3650;
    public int SigningCertValidityDays { get; set; } = 90;

    public string RootCaSecretName { get; set; } = "qc-jwt-root-ca";

    /// <summary>Directory where public certificates (PEM) are exported. Empty = disabled.</summary>
    public string? CertificateExportDirectory { get; set; } = "../../certs";
}

public sealed class KeyVaultOptions
{
    public const string Section = "KeyVault";

    public string VaultUri { get; set; } = "https://localhost:8443";
    public string TokenEndpoint { get; set; } = "http://localhost:8080/metadata/identity/oauth2/token";

    /// <summary>Emulator uses a self-signed TLS certificate; only trust it for local development.</summary>
    public bool TrustEmulatorCertificate { get; set; } = true;
}
