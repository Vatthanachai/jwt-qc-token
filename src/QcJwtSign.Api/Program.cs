using Autofac;
using Autofac.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.OpenApi;
using QcJwtSign.Api.Services;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<PqcJwtOptions>(builder.Configuration.GetSection(PqcJwtOptions.Section));
builder.Services.Configure<KeyVaultOptions>(builder.Configuration.GetSection(KeyVaultOptions.Section));

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseNpgsql(builder.Configuration.GetConnectionString("Postgres")));

builder.Host.UseServiceProviderFactory(new AutofacServiceProviderFactory());
builder.Host.ConfigureContainer<ContainerBuilder>(container => { container.RegisterModule<ApplicationModule>(); container.RegisterType<EncryptedTokenValidator>().As<IEncryptedTokenValidator>().SingleInstance(); });
builder.Services.AddHttpClient(nameof(EmulatorManagedIdentityCredential));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer()
    .AddScheme<AuthenticationSchemeOptions, EncryptedBearerHandler>(EncryptedBearerHandler.SchemeName, _ => { });
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<PqcJwtOptions>, ISigningKeyService>((o, pqc, keys) =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters = TokenService.CreateValidationParameters(pqc.Value, keys);
    });
builder.Services.AddAuthorization();
builder.Services.AddControllers(options => options.SuppressImplicitRequiredAttributeForNonNullableReferenceTypes = true);

builder.Services.AddOpenApi(o =>
{
    o.AddDocumentTransformer<BearerSecuritySchemeTransformer>();
    o.AddOperationTransformer<BearerSecurityOperationTransformer>();
});

var app = builder.Build();

await DatabaseInitializer.InitializeAsync(app.Services, app.Configuration);

app.MapOpenApi();
app.MapScalarApiReference(o => o
    .WithTitle("QC JWT Sign POC")
    .AddPreferredSecuritySchemes(BearerSecuritySchemeTransformer.SchemeName));
app.MapGet("/", () => Results.Redirect("/scalar")).ExcludeFromDescription();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();
