using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using TechHub.SSO.Core.Entities;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace TechHub.SSO.Api.Data;

/// <summary>
/// Siembra inicial de la base de datos: tenant demo + aplicación OpenIddict.
/// Idempotente: puede ejecutarse en cada arranque (usa migraciones aplicadas).
/// </summary>
public static class SsoDbSeeder
{
    public static async Task SeedAsync(IServiceProvider services, ILogger logger)
    {
        using var scope = services.CreateScope();
        var context = scope.ServiceProvider.GetRequiredService<SsoDbContext>();

        // Migraciones incluidas: específicas de PostgreSQL (Migrations/Postgres).
        // Si usa SqlServer, genere primero sus migraciones propias (ver README).
        if (context.Database.IsRelational())
            await context.Database.MigrateAsync();

        await SeedTenantAsync(context, logger);
        await SeedUsersAsync(context, logger);
        await SeedApplicationsAsync(scope.ServiceProvider, logger);
#if DEBUG
        // En desarrollo también se permite el callback local HTTP de la SPA (ver README).
        await EnsureDevRedirectUriAsync(scope.ServiceProvider, logger);
#endif
    }

#if DEBUG
    private static async Task EnsureDevRedirectUriAsync(IServiceProvider services, ILogger logger)
    {
        var manager = services.GetRequiredService<IOpenIddictApplicationManager>();
        if (await manager.FindByClientIdAsync("techhub-web") is not object app) return;

        var devUri = new Uri("http://localhost:3000/callback");
        var devLogoutUri = new Uri("http://localhost:3000/signout-callback-oidc");

        var existing = (await manager.GetRedirectUrisAsync(app)).ToList();
        var existingLogout = (await manager.GetPostLogoutRedirectUrisAsync(app)).ToList();
        if (!existing.Contains(devUri.ToString()))
        {
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = "techhub-web",
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "TechHub Web Client",
                ClientType = ClientTypes.Public,
            };
            foreach (var uri in existing.Select(u => new Uri(u)).Append(devUri))
                descriptor.RedirectUris.Add(uri);
            foreach (var uri in existingLogout.Select(u => new Uri(u)).Append(devLogoutUri))
                descriptor.PostLogoutRedirectUris.Add(uri);

            // UpdateAsync con descriptor reemplaza los valores: conservamos los existentes.
            await manager.UpdateAsync(app, descriptor);
            logger.LogInformation("Redirect URI de desarrollo añadido a techhub-web: {Uri}", devUri);
        }
    }
#endif

    private static async Task SeedTenantAsync(SsoDbContext context, ILogger logger)
    {
        var tenantId = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var demoTenant = await context.Tenants.FindAsync(tenantId);
        if (demoTenant is not null)
        {
            demoTenant.IsActive = true;
            demoTenant.TrialEndDate = DateTime.UtcNow.AddDays(7);
            await context.SaveChangesAsync();
            logger.LogInformation("Tenant demo existente activado: {Domain}", demoTenant.Domain);
            return;
        }

        demoTenant = new Tenant
        {
            Id = tenantId,
            Name = "Demo Tenant",
            Domain = "demo.techhub.com",
            IsActive = true,
            CreatedAt = DateTime.UtcNow,
            TrialEndDate = DateTime.UtcNow.AddDays(7),
            PlanType = PlanType.Trial
        };

        context.Tenants.Add(demoTenant);
        await context.SaveChangesAsync();
        logger.LogInformation("Tenant demo sembrado: {Domain}", demoTenant.Domain);
    }

    /// <summary>
    /// Usuarios de prueba para el tenant demo (solo desarrollo).
    /// Contraseñas: Admin123! / User123! — NO usar estas credenciales en producción.
    /// </summary>
    private static async Task SeedUsersAsync(SsoDbContext context, ILogger logger)
    {
        var tenantId = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var tenant = await context.Tenants.FindAsync(tenantId);
        if (tenant is null) return;

        var users = new[]
        {
            new ApplicationUser
            {
                Id = Guid.NewGuid(),
                Email = "admin@demo.techhub.com",
                PasswordHash = TechHub.SSO.Api.Services.PasswordHasher.Hash("Admin123!"),
                FirstName = "Ada",
                LastName = "Lovelace",
                TenantId = tenant.Id,
                IsEmailConfirmed = true,
                Roles = "admin",
                CreatedAt = DateTime.UtcNow
            },
            new ApplicationUser
            {
                Id = Guid.NewGuid(),
                Email = "user@demo.techhub.com",
                PasswordHash = TechHub.SSO.Api.Services.PasswordHasher.Hash("User123!"),
                FirstName = "Alan",
                LastName = "Turing",
                TenantId = tenant.Id,
                IsEmailConfirmed = true,
                Roles = "user",
                CreatedAt = DateTime.UtcNow
            }
        };

        var missingUsers = new List<ApplicationUser>();
        foreach (var user in users)
        {
            var exists = await context.ApplicationUsers.AnyAsync(
                u => u.Email == user.Email && u.TenantId == tenant.Id);
            if (!exists)
            {
                missingUsers.Add(user);
            }
        }

        if (missingUsers.Count == 0)
        {
            logger.LogInformation("Usuarios de prueba ya existen para el tenant demo");
            return;
        }

        context.ApplicationUsers.AddRange(missingUsers);
        await context.SaveChangesAsync();
        logger.LogInformation("Usuarios de prueba sembrados: {Emails}",
            string.Join(", ", missingUsers.Select(u => u.Email)));
    }

    private static async Task SeedApplicationsAsync(IServiceProvider services, ILogger logger)
    {
        var manager = services.GetRequiredService<IOpenIddictApplicationManager>();

        var publicClientRedirects = new List<string>
        {
            "http://127.0.0.1:5081/auth/login-callback"
        };
        var publicClientLogouts = new List<string>
        {
            "http://127.0.0.1:5081/"
        };

        var erpAuthorityForCreate = Environment.GetEnvironmentVariable("ERP_AUTHORITY");
        if (!string.IsNullOrWhiteSpace(erpAuthorityForCreate))
        {
            var baseUri = erpAuthorityForCreate.TrimEnd('/');
            publicClientRedirects.Add($"{baseUri}/auth/login-callback");
            publicClientLogouts.Add(baseUri);
        }

        var webApp = await manager.FindByClientIdAsync("techhub-web");
        if (webApp is not null)
        {
            var existingRedirects = (await manager.GetRedirectUrisAsync(webApp)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var existingLogouts = (await manager.GetPostLogoutRedirectUrisAsync(webApp)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var allRedirects = existingRedirects
                .Concat(publicClientRedirects)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(uri => new Uri(uri));
            var allLogouts = existingLogouts
                .Concat(publicClientLogouts)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(uri => new Uri(uri));

            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = "techhub-web",
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "TechHub Web Client",
                ClientType = ClientTypes.Public
            };
            foreach (var uri in allRedirects)
                descriptor.RedirectUris.Add(uri);
            foreach (var uri in allLogouts)
                descriptor.PostLogoutRedirectUris.Add(uri);
            foreach (var permission in new[]
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Scopes.Email,
                Permissions.Scopes.Profile,
                Permissions.Scopes.Roles,
                Permissions.Prefixes.Scope + "erp_access",
                Permissions.Prefixes.Scope + "scraper_access"
            })
            {
                descriptor.Permissions.Add(permission);
            }

            await manager.UpdateAsync(webApp, descriptor);
        }

        if (await manager.FindByClientIdAsync("techhub-web") is null)
        {
            var redirectUris = new List<string>
            {
                "https://localhost:5001/signin-oidc"
            };
            var logoutUris = new List<string>
            {
                "https://localhost:5001/signout-callback-oidc"
            };

            var erpAuthority = Environment.GetEnvironmentVariable("ERP_AUTHORITY");
            if (!string.IsNullOrWhiteSpace(erpAuthority))
            {
                var baseUri = erpAuthority.TrimEnd('/');
                redirectUris.Add($"{baseUri}/signin-oidc");
                logoutUris.Add($"{baseUri}/signout-callback-oidc");
            }

            var localClientUri = Environment.GetEnvironmentVariable("ERP_CLIENT_REDIRECT_URI")
                ?? "http://127.0.0.1:5081/auth/login-callback";
            var localLogoutUri = Environment.GetEnvironmentVariable("ERP_CLIENT_LOGOUT_URI")
                ?? "http://127.0.0.1:5081/";
            redirectUris.Add(localClientUri);
            logoutUris.Add(localLogoutUri);

            // Cliente público SPA con flujo authorization code + PKCE.
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = "techhub-web",
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "TechHub Web Client",
                ClientType = ClientTypes.Public,
                Permissions =
                {
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.GrantTypes.RefreshToken,
                    Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email,
                    Permissions.Scopes.Profile,
                    Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + "erp_access",
                    Permissions.Prefixes.Scope + "scraper_access"
                }
            };
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(new Uri(uri));
            foreach (var uri in logoutUris)
                descriptor.PostLogoutRedirectUris.Add(new Uri(uri));

            await manager.CreateAsync(descriptor);
            logger.LogInformation("Aplicación OpenIddict 'techhub-web' creada.");
        }

        if (await manager.FindByClientIdAsync("techhub-service") is null)
        {
            // Cliente confidencial interno (M2M) para endpoints de administración como /api/auth/upgrade.
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = "techhub-service",
                ClientSecret = Environment.GetEnvironmentVariable("SSO_SERVICE_CLIENT_SECRET")
                    ?? "ChangeMe_Dev_Secret_123!", // Solo desarrollo; en producción definir la variable de entorno.
                ConsentType = ConsentTypes.Systematic,
                DisplayName = "TechHub Internal Service",
                ClientType = ClientTypes.Confidential,
                Permissions =
                {
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.ClientCredentials,
                    Permissions.Scopes.Roles,
                    Permissions.Prefixes.Scope + "erp_access"
                }
            };
            await manager.CreateAsync(descriptor);
            logger.LogInformation("Aplicación OpenIddict 'techhub-service' creada.");
        }
    }
}
