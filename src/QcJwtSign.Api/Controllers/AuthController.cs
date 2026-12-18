using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Controllers;

public sealed record CredentialsRequest(string Username, string Password);
public sealed record RefreshRequest(string? RefreshToken);
public sealed record ClaimResponse(string Type, string Value);
public sealed record MeResponse(string? Name, IEnumerable<ClaimResponse> Claims);

[ApiController]
[Route("api/auth")]
[Tags("Auth")]
public class AuthController(IUserAuthenticationService users, ITokenService tokens) : ControllerBase
{
    [HttpPost("register")]
    [EndpointSummary("Register a user")]
    public async Task<Results<Created, Conflict<string>, ValidationProblem>> Register(CredentialsRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Username) || req.Password is not { Length: >= 8 })
            return TypedResults.ValidationProblem(new Dictionary<string, string[]> { ["password"] = ["Username is required and password must be at least 8 characters."] });
        if (!await users.RegisterAsync(req.Username, req.Password, ct))
            return TypedResults.Conflict("Username already exists.");
        return TypedResults.Created();
    }

    [HttpPost("token")]
    [EndpointSummary("Login and get an ML-DSA signed JWT")]
    public Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> Token(CredentialsRequest req, CancellationToken ct) => Issue(req, AccessTokenFormat.Signed, ct);

    [HttpPost("token/jwe")]
    [EndpointSummary("Login and issue an ML-DSA signed JWT encrypted as JWE for the local recipient")]
    public Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> TokenJwe(CredentialsRequest req, CancellationToken ct) => Issue(req, AccessTokenFormat.Jwe, ct);

    [HttpPost("token/pqc")]
    [EndpointSummary("Login and issue an ML-DSA signed JWT in a non-standard ML-KEM encrypted POC envelope")]
    public Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> TokenPqc(CredentialsRequest req, CancellationToken ct) => Issue(req, AccessTokenFormat.Pqc, ct);

    [HttpPost("refresh")]
    [EndpointSummary("Rotate a refresh token and issue a new access token in the original format")]
    [EndpointDescription("Refresh tokens are single-use. Reusing one revokes its entire refresh session.")]
    public async Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> Refresh(RefreshRequest req, CancellationToken ct)
    {
        PreventTokenCaching();
        var result = await tokens.RefreshAsync(req.RefreshToken, ct);
        return result is null ? TypedResults.Unauthorized() : TypedResults.Ok(result);
    }

    [HttpGet("me")]
    [Authorize]
    [EndpointSummary("Protected endpoint: returns claims from the validated PQC JWT")]
    public Ok<MeResponse> Me() => TypedResults.Ok(new MeResponse(User.Identity?.Name, User.Claims.Select(c => new ClaimResponse(c.Type, c.Value)).ToArray()));

    [HttpGet("me/encrypted")]
    [Authorize(AuthenticationSchemes = EncryptedBearerHandler.SchemeName)]
    [EndpointSummary("Return claims after decrypting and validating an encrypted bearer token")]
    [EndpointDescription("Accepts the local JWE or ML-KEM POC envelope. Signed-only tokens are not accepted.")]
    public Ok<MeResponse> MeEncrypted() => Me();

    private async Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> Issue(CredentialsRequest req, AccessTokenFormat format, CancellationToken ct)
    {
        PreventTokenCaching();
        var user = await users.AuthenticateAsync(req.Username, req.Password, ct);
        return user is null ? TypedResults.Unauthorized() : TypedResults.Ok(await tokens.IssueAsync(user, format, ct));
    }

    private void PreventTokenCaching()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers.Pragma = "no-cache";
    }
}
