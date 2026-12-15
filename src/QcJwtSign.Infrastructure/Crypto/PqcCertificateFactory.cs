using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace QcJwtSign.Api.Crypto;

/// <summary>
/// Creates post-quantum (ML-DSA / FIPS 204) X.509 certificates:
/// a self-signed root CA and JWT signing certificates issued by that CA.
/// </summary>
public static class PqcCertificateFactory
{
    public static X509Certificate2 CreateRootCa(string subject, MLDsaAlgorithm algorithm, TimeSpan validity)
    {
        using var key = MLDsa.GenerateKey(algorithm);
        var request = new CertificateRequest(new X500DistinguishedName(subject), key);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddMinutes(-5), now.Add(validity));
    }

    public static X509Certificate2 CreateSigningCertificate(
        X509Certificate2 issuer, string subject, MLDsaAlgorithm algorithm, TimeSpan validity)
    {
        using var issuerKey = issuer.GetMLDsaPrivateKey()
            ?? throw new InvalidOperationException("Issuer certificate has no ML-DSA private key.");
        using var key = MLDsa.GenerateKey(algorithm);

        var request = new CertificateRequest(new X500DistinguishedName(subject), key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = notBefore.Add(validity);
        if (notAfter > issuer.NotAfter)
            notAfter = issuer.NotAfter;

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F; // keep the serial number positive

        using var publicOnly = request.Create(
            issuer.SubjectName, X509SignatureGenerator.CreateForMLDsa(issuerKey), notBefore, notAfter, serial);
        return publicOnly.CopyWithPrivateKey(key);
    }

    /// <summary>Base64url SHA-256 thumbprint, used as both <c>kid</c> and <c>x5t#S256</c>.</summary>
    public static string GetSha256Thumbprint(X509Certificate2 cert) =>
        Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(cert.GetCertHash(HashAlgorithmName.SHA256));

    public static byte[] ExportPfx(X509Certificate2 cert) =>
        cert.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password: string.Empty);

    public static X509Certificate2 ImportPfx(byte[] pfx) =>
        X509CertificateLoader.LoadPkcs12(pfx, string.Empty, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
}
