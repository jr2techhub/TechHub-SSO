using Microsoft.AspNetCore.RateLimiting;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.HttpOverrides;
using Npgsql;
using System.Security.Cryptography.X509Certificates;
using TechHub.SSO.Api.Data;
using TechHub.SSO.Api.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor |
        ForwardedHeaders.XForwardedProto;
    options.KnownNetworks.Clear();
    options.KnownProxies.Clear();
});

var neonUrl = builder.Configuration["DATABASE_URL"] ?? builder.Configuration["NEON_DATABASE_URL"];
if (!string.IsNullOrWhiteSpace(neonUrl))
{
    builder.Configuration["ConnectionStrings:DefaultConnection"] =
        BuildNpgsqlConnectionString(neonUrl);
}

// ── Database ────────────────────────────────────────────────────────────────
// Backend por defecto: PostgreSQL. MSSQL preparado mediante "Database:Provider": "SqlServer".
builder.Services.AddDbContext<SsoDbContext>(options =>
    options.UseConfiguredProvider(builder.Configuration));

// ── OpenIddict ───────────────────────────────────────────────────────────────
builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore()
               .UseDbContext<SsoDbContext>();
    })
    .AddServer(options =>
    {
        options.AllowAuthorizationCodeFlow()
               .RequireProofKeyForCodeExchange()
               .AllowRefreshTokenFlow()
               .AllowClientCredentialsFlow();

        options.SetAuthorizationEndpointUris("connect/authorize")
               .SetTokenEndpointUris("connect/token")
               .SetUserinfoEndpointUris("connect/userinfo")
               .SetLogoutEndpointUris("connect/logout");

        options.RegisterScopes("openid", "email", "profile", "roles", "erp_access", "scraper_access");

        // Los clientes (techhub-web, techhub-service) se siembran en SsoDbSeeder.
        options.DisableAccessTokenEncryption(); // JWT legibles para recursos de terceros.

        options.UseAspNetCore()
               .EnableAuthorizationEndpointPassthrough()
               .EnableTokenEndpointPassthrough()
               .EnableUserinfoEndpointPassthrough()
               .EnableLogoutEndpointPassthrough();

#if DEBUG
        // En desarrollo se permite HTTP para poder probar el flujo completo localmente.
        // En producción esto NUNCA se habilita: OpenIddict exige HTTPS por defecto.
        options.UseAspNetCore().DisableTransportSecurityRequirement();

        options.AddDevelopmentEncryptionCertificate()
               .AddDevelopmentSigningCertificate();
#else
        var signingCertificate = builder.Configuration["OpenIddict:SigningCertificate:CertificatePem"];
        var signingKey = builder.Configuration["OpenIddict:SigningCertificate:PrivateKeyPem"];
        var encryptionCertificate = builder.Configuration["OpenIddict:EncryptionCertificate:CertificatePem"];
        var encryptionKey = builder.Configuration["OpenIddict:EncryptionCertificate:PrivateKeyPem"];
        if (string.IsNullOrWhiteSpace(signingCertificate) ||
            string.IsNullOrWhiteSpace(signingKey) ||
            string.IsNullOrWhiteSpace(encryptionCertificate) ||
            string.IsNullOrWhiteSpace(encryptionKey))
        {
            throw new InvalidOperationException(
                "Configure los certificados PEM de firma y cifrado de OpenIddict antes de iniciar en producción.");
        }

        options.AddSigningCertificate(X509Certificate2.CreateFromPem(signingCertificate, signingKey));
        options.AddEncryptionCertificate(X509Certificate2.CreateFromPem(encryptionCertificate, encryptionKey));
#endif
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.UseAspNetCore();
    });

// ── Cookie de sesión para el flujo authorization_code ────────────────────────
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/account/login";
        options.AccessDeniedPath = "/account/login";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
        options.Cookie.Name = "techhub_sso_session";
        options.Cookie.HttpOnly = true;
#if DEBUG
        // En desarrollo (HTTP local) AllowOnlySecureCookies permitiría la cookie;
        // Always la descartaría silenciosamente en el navegador y rompería el SSO.
        // En producción se mantiene Always: la cookie solo viaja por HTTPS.
        options.Cookie.SecurePolicy = CookieSecurePolicy.None;
#else
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
#endif
        // Anti-CSRF: SameSite=Lax es el valor correcto para flujos OIDC redirect-based
        // (la cookie viaja en GET de redirección pero NO en POSTs cross-site).
        options.Cookie.SameSite = SameSiteMode.Lax;
    });

// ── Caché (rendimiento) ──────────────────────────────────────────────────────
// Capa L1: memory cache siempre disponible.
builder.Services.AddMemoryCache();
// Capa L2 opcional: Redis distribuido si se define "Redis:ConnectionString".
var redisConnection = builder.Configuration["Redis:ConnectionString"];
if (!string.IsNullOrEmpty(redisConnection))
{
    builder.Services.AddStackExchangeRedisCache(options =>
    {
        options.Configuration = redisConnection;
        options.InstanceName = "techhub-sso:";
    });
}

builder.Services.AddAuthorization();

// ── Aplicación y servicios ───────────────────────────────────────────────────
// El formulario de autenticación VIVE en este servidor (patrón Hosted Login /
// Authorization Server UI): los clientes OIDC solo hacen challenge-auth con
// returnurl; nunca reciben ni procesan credenciales.
builder.Services.AddControllersWithViews();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
builder.Services.AddScoped<IAuthService, AuthService>();
// Caché de dos capas usada por AuthService (L1 memory siempre; L2 Redis opcional).
builder.Services.AddSingleton<IAuthCache>(sp =>
    new AuthCache(
        sp.GetRequiredService<Microsoft.Extensions.Caching.Memory.IMemoryCache>(),
        sp.GetService<Microsoft.Extensions.Caching.Distributed.IDistributedCache>()));

// ── Rate limiting para endpoints de autenticación ────────────────────────────
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("auth", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,                    // máx. 10 peticiones...
                Window = TimeSpan.FromMinutes(1),    // ...por minuto y por IP origen
                AutoReplenishment = true
            }));
});

// ── CORS: lista blanca configurable (nunca AllowAnyOrigin con credenciales) ──
var allowedOrigins = builder.Configuration
    .GetSection("Cors:AllowedOrigins")
    .Get<string[]>() ?? ["https://localhost:5001", "https://app.techhub.com"];
var erpAuthority = builder.Configuration["ERP_AUTHORITY"];
if (!string.IsNullOrWhiteSpace(erpAuthority) &&
    !allowedOrigins.Contains(erpAuthority, StringComparer.OrdinalIgnoreCase))
{
    allowedOrigins = [.. allowedOrigins, erpAuthority];
}

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.WithOrigins(allowedOrigins)
              .WithMethods("GET", "POST")
              .WithHeaders("Authorization", "Content-Type");
    });
});

var app = builder.Build();
app.UseForwardedHeaders();

// ── Pipeline HTTP ────────────────────────────────────────────────────────────
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();
app.UseRateLimiter();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.MapGet("/health", () => Results.Ok(new { status = "ok", database = "configured" }));

// Seed de base de datos y datos demo solo en desarrollo o staging explícito.
var enableTestProfile = app.Environment.IsDevelopment()
    || string.Equals(
        app.Configuration["TEST_PROFILE"],
        "true",
        StringComparison.OrdinalIgnoreCase);
if (enableTestProfile)
{
    await SsoDbSeeder.SeedAsync(app.Services,
        app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("SsoDbSeeder"));
}

app.Run();

static string BuildNpgsqlConnectionString(string databaseUrl)
{
    var uri = new Uri(databaseUrl);
    var userInfo = Uri.UnescapeDataString(uri.UserInfo).Split(':', 2);
    if (userInfo.Length != 2)
        throw new InvalidOperationException("DATABASE_URL must include username and password.");

    var database = uri.AbsolutePath.Trim('/');
    if (string.IsNullOrWhiteSpace(database))
        throw new InvalidOperationException("DATABASE_URL must include a database name.");

    return new NpgsqlConnectionStringBuilder
    {
        Host = uri.Host,
        Port = uri.IsDefaultPort ? 5432 : uri.Port,
        Database = database,
        Username = userInfo[0],
        Password = userInfo[1],
        SslMode = SslMode.Require
    }.ConnectionString;
}
