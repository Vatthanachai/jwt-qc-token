using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace QcJwtSign.Api.OpenApi;

/// <summary>Adds the Bearer (ML-DSA JWT) security scheme so Scalar shows an auth input.</summary>
internal sealed class BearerSecuritySchemeTransformer : IOpenApiDocumentTransformer
{
    public const string SchemeName = "Bearer";

    public Task TransformAsync(OpenApiDocument document, OpenApiDocumentTransformerContext context, CancellationToken cancellationToken)
    {
        document.Info.Title = "QC JWT Sign POC";
        document.Info.Description =
            "Post-quantum JWT signing with ML-DSA (FIPS 204) certificates stored in an Azure Key Vault emulator. " +
            "Call `POST /api/auth/token` (demo / P@ssw0rd!) and paste the `access_token` into the Bearer auth field.";

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes[SchemeName] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT (ML-DSA)",
            Description = "JWT signed with ML-DSA-65"
        };
        return Task.CompletedTask;
    }
}

/// <summary>Marks endpoints that require authorization with the Bearer requirement.</summary>
internal sealed class BearerSecurityOperationTransformer : IOpenApiOperationTransformer
{
    public Task TransformAsync(OpenApiOperation operation, OpenApiOperationTransformerContext context, CancellationToken cancellationToken)
    {
        var requiresAuth = context.Description.ActionDescriptor.EndpointMetadata
            .OfType<Microsoft.AspNetCore.Authorization.IAuthorizeData>().Any();
        if (requiresAuth)
        {
            operation.Security ??= [];
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference(BearerSecuritySchemeTransformer.SchemeName, context.Document)] = []
            });
        }
        return Task.CompletedTask;
    }
}
