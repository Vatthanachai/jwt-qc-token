using Autofac;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

public sealed class ApplicationModule : Module
{
    protected override void Load(ContainerBuilder builder)
    {
        builder.Register(context =>
        {
            var kv = context.Resolve<IOptions<KeyVaultOptions>>().Value;
            var http = context.Resolve<IHttpClientFactory>().CreateClient(nameof(EmulatorManagedIdentityCredential));
            var options = new SecretClientOptions { DisableChallengeResourceVerification = true };
            if (kv.TrustEmulatorCertificate)
                options.Transport = new HttpClientTransport(new HttpClientHandler
                {
                    ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
                });
            return new SecretClient(new Uri(kv.VaultUri), new EmulatorManagedIdentityCredential(http, new Uri(kv.TokenEndpoint)), options);
        }).SingleInstance();
        builder.RegisterType<KeyVaultCertificateStore>().As<ICertificateStore>().SingleInstance();
        builder.RegisterType<SigningKeyService>().As<ISigningKeyService>().SingleInstance();
        builder.RegisterType<TokenEncryptionService>().As<ITokenEncryptionService>().SingleInstance();
        builder.RegisterType<ApplicationStore>().As<IApplicationStore>().InstancePerLifetimeScope();
        builder.RegisterType<TokenService>().As<ITokenService>().InstancePerLifetimeScope();
        builder.RegisterType<UserAuthenticationService>().As<IUserAuthenticationService>().InstancePerLifetimeScope();
        builder.RegisterType<PasswordHasher<AppUser>>().As<IPasswordHasher<AppUser>>().SingleInstance();
    }
}
