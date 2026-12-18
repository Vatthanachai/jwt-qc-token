using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Controllers;

public sealed record VerifyRequest(string Token);
public sealed record VerifyResponse(bool IsValid, string? Error, JsonElement? Header, JsonElement? Payload);
public sealed record EncryptedVerifyResponse(bool IsValid, string? Error, IEnumerable<object>? Claims);

[ApiController]
[Route("api/tokens")]
[Tags("Tokens")]
public class TokensController(IOptionsMonitor<JwtBearerOptions> jwt, IEncryptedTokenValidator validator, IApplicationStore store) : ControllerBase
{
    [HttpPost("verify")]
    [EndpointSummary("Validate any JWT against the published ML-DSA keys")]
    public async Task<Ok<VerifyResponse>> Verify(VerifyRequest req)
    {
        var result = await TokenService.ValidateAsync(req.Token, jwt.Get(JwtBearerDefaults.AuthenticationScheme).TokenValidationParameters);
        return TypedResults.Ok(new VerifyResponse(result.IsValid, result.Exception?.Message, DecodeSegment(req.Token, 0), DecodeSegment(req.Token, 1)));
    }

    [HttpPost("verify/jwe")]
    [EndpointSummary("Decrypt local JWE and validate its inner ML-DSA signature and claims")]
    public async Task<Ok<EncryptedVerifyResponse>> VerifyJwe(VerifyRequest req, CancellationToken ct) => ResponseFor(await validator.ValidateJweAsync(req.Token, ct));

    [HttpPost("verify/pqc")]
    [EndpointSummary("Decrypt local ML-KEM POC envelope and validate its inner ML-DSA signature and claims")]
    public async Task<Ok<EncryptedVerifyResponse>> VerifyPqc(VerifyRequest req, CancellationToken ct) => ResponseFor(await validator.ValidatePqcAsync(req.Token, ct));

    [HttpGet("issued")]
    [Authorize]
    [EndpointSummary("Audit log of issued tokens (PostgreSQL)")]
    public async Task<IActionResult> Issued(CancellationToken ct, int take = 50) => Ok(await store.GetIssuedTokensAsync(take, ct));

    private static Ok<EncryptedVerifyResponse> ResponseFor(ClaimsIdentity? identity) => TypedResults.Ok(identity is null
        ? new EncryptedVerifyResponse(false, "Invalid encrypted token.", null)
        : new EncryptedVerifyResponse(true, null, identity.Claims.Select(c => (object)new { c.Type, c.Value }).ToArray()));

    private static JsonElement? DecodeSegment(string token, int index)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return null;
        try { return JsonSerializer.Deserialize<JsonElement>(Base64UrlEncoder.DecodeBytes(parts[index])); }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException) { return null; }
    }
}
