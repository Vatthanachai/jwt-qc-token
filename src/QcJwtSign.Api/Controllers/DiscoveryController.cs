using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Controllers;

[ApiController]
[Tags("Discovery")]
public class DiscoveryController(ISigningKeyService keys) : ControllerBase
{
    [HttpGet("/.well-known/jwks.json")]
    [EndpointSummary("JWKS with ML-DSA public keys (kty = AKP)")]
    public IActionResult Jwks()
    {
        var jwks = keys.ValidationKeys.Select(x509Key =>
        {
            using var mlDsa = x509Key.Certificate.GetMLDsaPublicKey()!;
            var jwk = JsonWebKeyConverter.ConvertFromMlDsaSecurityKey(new MlDsaSecurityKey(mlDsa) { KeyId = x509Key.KeyId });
            return new { kty = jwk.Kty, alg = jwk.Alg, use = JsonWebKeyUseNames.Sig, kid = jwk.Kid, pub = jwk.Pub,
                x5c = new[] { Convert.ToBase64String(x509Key.Certificate.RawData), Convert.ToBase64String(keys.RootCa.RawData) } };
        }).ToList();
        return Ok(new { keys = jwks });
    }
}
