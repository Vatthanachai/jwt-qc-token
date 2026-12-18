using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Controllers;

public sealed record SigningKeyDto(string Kid, string Algorithm, string Subject, string Issuer, string SerialNumber,
    DateTimeOffset NotBefore, DateTimeOffset NotAfter, bool IsActive, string VaultSecretName, string? VaultSecretVersion,
    DateTimeOffset CreatedAt, DateTimeOffset? RetiredAt);

[ApiController]
[Route("api/certificates")]
[Tags("Certificates")]
public class CertificatesController(IApplicationStore store, ISigningKeyService keys) : ControllerBase
{
    [HttpGet]
    [EndpointSummary("List PQC signing certificates")]
    public async Task<IActionResult> List(CancellationToken ct) => Ok((await store.GetSigningKeysAsync(ct))
        .Select(k => new SigningKeyDto(k.Kid, k.Algorithm, k.Subject, k.Issuer, k.SerialNumber, k.NotBefore, k.NotAfter,
            k.IsActive, k.VaultSecretName, k.VaultSecretVersion, k.CreatedAt, k.RetiredAt)).ToList());

    [HttpPost("rotate")]
    [Authorize(Roles = "admin")]
    [EndpointSummary("Issue a new ML-DSA signing certificate (admin). Old keys stay valid for verification.")]
    public async Task<Ok<SigningKeyDto>> Rotate(CancellationToken ct)
    {
        var k = await keys.RotateAsync(ct);
        return TypedResults.Ok(new SigningKeyDto(k.Kid, k.Algorithm, k.Subject, k.Issuer, k.SerialNumber, k.NotBefore, k.NotAfter,
            k.IsActive, k.VaultSecretName, k.VaultSecretVersion, k.CreatedAt, k.RetiredAt));
    }

    [HttpGet("root-ca.pem")]
    [EndpointSummary("Download the ML-DSA root CA certificate (public)")]
    public ContentHttpResult RootCa() => TypedResults.Text(keys.RootCa.ExportCertificatePem(), "application/x-pem-file");

    [HttpGet("{kid}.pem")]
    [EndpointSummary("Download a signing certificate (public) by kid")]
    public async Task<Results<ContentHttpResult, NotFound>> Certificate(string kid, CancellationToken ct)
    {
        var key = await store.FindSigningKeyAsync(kid, ct);
        return key is null ? TypedResults.NotFound() : TypedResults.Text(key.CertificatePem, "application/x-pem-file");
    }
}
