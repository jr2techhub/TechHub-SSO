using Microsoft.EntityFrameworkCore;
using TechHub.SSO.Api.Data;
using TechHub.SSO.Core.Entities;

namespace TechHub.SSO.Api.Services;

public enum AuthOutcome
{
    Success,
    InvalidCredentials,
    LockedOut,
    TrialExpired,
    TenantDisabled,
    DuplicateEmail,
    DuplicateDomain
}

public record AuthResult
{
    public AuthResult(AuthOutcome outcome, ApplicationUser? user = null, Tenant? tenant = null)
    {
        Outcome = outcome;
        User = user;
        Tenant = tenant;
    }

    public AuthOutcome Outcome { get; init; }
    public ApplicationUser? User { get; init; }
    public Tenant? Tenant { get; init; }

    public bool Succeeded => Outcome == AuthOutcome.Success;
}

public interface IAuthService
{
    Task<AuthResult> RegisterAsync(string email, string password, string firstName, string lastName, string tenantName, string domain);
    Task<AuthResult> ValidateCredentialsAsync(string email, Guid tenantId, string password);
    /// <summary>Resuelve el tenant de un usuario por email (para el login hosted multi-tenant).
    /// No revela existencia: devuelve null tanto si no existe como ante ambigüedad controlada.</summary>
    Task<(ApplicationUser User, Tenant Tenant)?> ResolveUserByGlobalEmailAsync(string email);
    Task<ApplicationUser?> GetUserByEmailAsync(string email, Guid tenantId);
    Task<Tenant?> FindTenantByDomainAsync(string domain);
    Task<bool> IsTrialExpiredAsync(Guid tenantId);
    Task<bool> UpgradeTenantAsync(Guid tenantId, PlanType newPlan);
}

public class AuthService : IAuthService
{
    private const int TrialDays = 7;
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    // Rendimiento: cachear el estado del tenant (cambios raros, lecturas frecuentes).
    private static readonly TimeSpan TenantCacheTtl = TimeSpan.FromMinutes(2);

    private readonly SsoDbContext _context;
    private readonly IAuthCache _cache;
    // Testability: los providers in-memory (usados en tests) no soportan
    // ExecuteUpdate; se degrada a SELECT+SaveChanges. Los providers reales
    // (Npgsql/SqlServer) usan el UPDATE directo, más rápido.
    private readonly bool _supportsExecuteUpdate;

    public AuthService(SsoDbContext context, IAuthCache cache)
    {
        _context = context;
        _cache = cache;
        _supportsExecuteUpdate = context.Database.IsRelational();
    }

    private static string TenantStateKey(Guid tenantId) => $"tenant:{tenantId}:state";

    /// <summary>
    /// UPDATE directo por PK sin change tracking (1 sola ida a BD). En providers no
    /// relacionales (p.ej. InMemory en tests) se degrada a SELECT + SaveChanges.
    /// </summary>
    private Task PersistLoginCountersAsync(Guid userId, int accessFailedCount,
        DateTime? lockoutEndUtc, DateTime? lastLoginAt)
    {
        if (_supportsExecuteUpdate)
        {
            return _context.ApplicationUsers
                .Where(u => u.Id == userId)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(u => u.AccessFailedCount, accessFailedCount)
                    .SetProperty(u => u.LockoutEndUtc, lockoutEndUtc)
                    .SetProperty(u => u.LastLoginAt, lastLoginAt));
        }

        return PersistLoginCountersFallbackAsync(userId, accessFailedCount, lockoutEndUtc, lastLoginAt);
    }

    private async Task PersistLoginCountersFallbackAsync(Guid userId, int accessFailedCount,
        DateTime? lockoutEndUtc, DateTime? lastLoginAt)
    {
        var tracked = await _context.ApplicationUsers.FirstOrDefaultAsync(u => u.Id == userId);
        if (tracked is null) return;
        tracked.AccessFailedCount = accessFailedCount;
        tracked.LockoutEndUtc = lockoutEndUtc;
        if (lastLoginAt.HasValue) tracked.LastLoginAt = lastLoginAt;
        await _context.SaveChangesAsync();
    }

    /// <summary>UPDATE condicionado de plan/trial/activo sin SELECT previo ni tracking.</summary>
    private async Task<int> UpgradeTenantColumnsAsync(Guid tenantId, PlanType newPlan)
    {
        if (_supportsExecuteUpdate)
        {
            return await _context.Tenants
                .Where(t => t.Id == tenantId)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(t => t.PlanType, newPlan)
                    .SetProperty(t => t.TrialEndDate, (DateTime?)null)
                    .SetProperty(t => t.IsActive, true)); // Un upgrade reactiva un tenant cuyo trial expiró.
        }

        var tenant = await _context.Tenants.FirstOrDefaultAsync(t => t.Id == tenantId);
        if (tenant is null) return 0;
        tenant.PlanType = newPlan;
        tenant.TrialEndDate = null;
        tenant.IsActive = true;
        return await _context.SaveChangesAsync();
    }

    public async Task<AuthResult> RegisterAsync(string email, string password, string firstName, string lastName, string tenantName, string domain)
    {
        email = NormalizeEmail(email);
        domain = NormalizeDomain(domain);

        // El dominio del tenant debe ser único en todo el sistema: se comprueba con un
        // EXISTS barato ANTES de la transacción para poder distinguirlo de un email
        // duplicado (el índice único lo garantiza igualmente bajo concurrencia).
        if (await _context.Tenants.AnyAsync(t => t.Domain == domain))
            return new AuthResult(AuthOutcome.DuplicateDomain);

        // Crear Tenant con trial de 7 días y su usuario admin en la misma transacción.
        // La estrategia de reintentos de Npgsql no admite transacciones iniciadas por el
        // usuario fuera de un CreateExecutionStrategy(): envolver todo como unidad reintentable.
        return await _context.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            await using var transaction = await _context.Database.BeginTransactionAsync();

            var tenant = new Tenant
            {
                Id = Guid.NewGuid(),
                Name = tenantName,
                Domain = domain,
                IsActive = true,
                CreatedAt = DateTime.UtcNow,
                TrialEndDate = DateTime.UtcNow.AddDays(TrialDays),
                PlanType = PlanType.Trial
            };

            _context.Tenants.Add(tenant);

            var user = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                Email = email,
                PasswordHash = PasswordHasher.Hash(password),
                FirstName = firstName,
                LastName = lastName,
                TenantId = tenant.Id,
                Roles = "admin",
                IsEmailConfirmed = false,
                CreatedAt = DateTime.UtcNow
            };

            _context.ApplicationUsers.Add(user);

            try
            {
                await _context.SaveChangesAsync();
                await transaction.CommitAsync();
            }
            catch (DbUpdateException)
            {
                await transaction.RollbackAsync();
                // Viola el índice único (TenantId, Email): email duplicado en ese tenant.
                return new AuthResult(AuthOutcome.DuplicateEmail);
            }

            return new AuthResult(AuthOutcome.Success, user, tenant);
        });
    }

    public async Task<AuthResult> ValidateCredentialsAsync(string email, Guid tenantId, string password)
    {
        email = NormalizeEmail(email);

        // Rendimiento: proyección mínima (evita materializar entidades completas con
        // change tracking). Solo se leen los campos necesarios para la decisión.
        var snapshot = await _context.ApplicationUsers
            .AsNoTracking()
            .Where(u => u.Email == email && u.TenantId == tenantId)
            .Select(u => new UserSnapshot(
                u.Id, u.Email, u.PasswordHash, u.FirstName, u.LastName, u.Roles,
                u.AccessFailedCount, u.LockoutEndUtc))
            .FirstOrDefaultAsync();

        // Anti-enumeración: si el usuario no existe se ejecuta igualmente un hash
        // para igualar el coste temporal y se devuelve el mismo resultado genérico.
        if (snapshot is null)
        {
            PasswordHasher.Verify(password, PasswordHasher.DummyHash);
            return new AuthResult(AuthOutcome.InvalidCredentials);
        }

        var now = DateTime.UtcNow;

        if (snapshot.LockoutEndUtc.HasValue && snapshot.LockoutEndUtc.Value > now)
            return new AuthResult(AuthOutcome.LockedOut, user: snapshot.ToDetachedUser(tenantId));

        // El estado del tenant (activo/plan/trial) se lee cacheado: cambia rara vez y
        // se invalida en UpgradeTenantAsync. No se cachean datos sensibles del usuario.
        var cached = await _cache.GetAsync<TenantCacheEntry>(TenantStateKey(tenantId));
        if (cached is null)
        {
            // Rendimiento: lectura cacheada sin tracking + proyección mínima.
            var dbTenant = await _context.Tenants
                .AsNoTracking()
                .Where(t => t.Id == tenantId)
                .Select(t => TenantCacheEntry.From(t))
                .FirstOrDefaultAsync();
            if (dbTenant is null)
                return new AuthResult(AuthOutcome.TenantDisabled, user: snapshot.ToDetachedUser(tenantId));
            cached = dbTenant;
            await _cache.SetAsync(TenantStateKey(tenantId), cached, TenantCacheTtl);
        }

        if (!cached.IsActive)
            return new AuthResult(AuthOutcome.TenantDisabled,
                user: snapshot.ToDetachedUser(tenantId), tenant: cached.ToEntity());

        if (!PasswordHasher.Verify(password, snapshot.PasswordHash))
        {
            // Persistencia mínima: UPDATE directo por PK (AccessFailedCount + LockoutEndUtc),
            // sin re-fetch ni change tracking en providers relacionales.
            var newCount = snapshot.AccessFailedCount + 1;
            var willLock = newCount >= MaxFailedAttempts;
            var lockoutUntil = willLock ? now.Add(LockoutDuration) : (DateTime?)null;

            await PersistLoginCountersAsync(snapshot.Id, willLock ? 0 : newCount, lockoutUntil, lastLoginAt: null);

            return new AuthResult(AuthOutcome.InvalidCredentials,
                user: snapshot.WithFailedAttempt(tenantId, now, MaxFailedAttempts, LockoutDuration),
                tenant: cached.ToEntity());
        }

        // Expiración de trial: solo se DESACTIVA el flag de expiración devolviendo
        // el resultado correspondiente; NO se borran datos como efecto colateral del login.
        if (cached.IsTrialExpired(now))
            return new AuthResult(AuthOutcome.TrialExpired,
                user: snapshot.ToDetachedUser(tenantId), tenant: cached.ToEntity());

        // Éxito: reseteo de contador + último login en un único UPDATE por PK.
        await PersistLoginCountersAsync(snapshot.Id, accessFailedCount: 0, lockoutEndUtc: null, lastLoginAt: now);

        return new AuthResult(AuthOutcome.Success,
            user: snapshot.ToDetachedUser(tenantId, lastLoginAt: now), tenant: cached.ToEntity());
    }

    public async Task<ApplicationUser?> GetUserByEmailAsync(string email, Guid tenantId)
    {
        email = NormalizeEmail(email);
        // Solo lectura: sin overhead de change tracking.
        return await _context.ApplicationUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Email == email && u.TenantId == tenantId);
    }

    /// <summary>
    /// Resuelve el usuario y su tenant a partir del email (login hosted multi-tenant).
    /// El email es único globalmente (índice único en la BD), por lo que no hay ambigüedad.
    /// Devuelve null sin revelar si el motivo es inexistencia (anti-enumeración: el
    /// coste temporal se iguala con un hash dummy en ValidateCredentialsAsync).
    /// </summary>
    public async Task<(ApplicationUser User, Tenant Tenant)?> ResolveUserByGlobalEmailAsync(string email)
    {
        email = NormalizeEmail(email);

        // Rendimiento: el tenant (rara vez cambia) se sirve desde caché; la consulta
        // SQL queda como lookup simple por email único, sin JOIN ni change tracking.
        var user = await _context.ApplicationUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Email == email);

        if (user is null)
            return null;

        var key = TenantStateKey(user.TenantId);
        var entry = await _cache.GetAsync<TenantCacheEntry>(key);
        if (entry is null)
        {
            entry = await _context.Tenants
                .AsNoTracking()
                .Where(t => t.Id == user.TenantId)
                .Select(t => TenantCacheEntry.From(t))
                .FirstOrDefaultAsync();

            if (entry is null)
                return null; // Huérfano sin tenant: mismo tratamiento anti-revelación.

            await _cache.SetAsync(key, entry, TenantCacheTtl);
        }

        return (user, entry.ToEntity());
    }

    public async Task<Tenant?> FindTenantByDomainAsync(string domain)
    {
        domain = NormalizeDomain(domain);
        // Caché corto: el selector de tenant se consulta en cada inicio de sesión hosted.
        var key = $"tenant:domain:{domain}";
        var cached = await _cache.GetAsync<TenantCacheEntry>(key);
        if (cached is not null)
            return cached.ToEntity();

        var entry = await _context.Tenants
            .AsNoTracking()
            .Where(t => t.Domain == domain)
            .Select(t => TenantCacheEntry.From(t))
            .FirstOrDefaultAsync();

        if (entry is null)
            return null;

        await _cache.SetAsync(key, entry, TenantCacheTtl);
        return entry.ToEntity();
    }

    public async Task<bool> IsTrialExpiredAsync(Guid tenantId)
    {
        // El estado del trial vive en la caché de tenant (invalidada al hacer upgrade):
        // evita una ida a BD extra por request que comprueba el trial.
        var cached = await _cache.GetAsync<TenantCacheEntry>(TenantStateKey(tenantId));
        if (cached is not null)
            return cached.IsTrialExpired(DateTime.UtcNow);

        var entry = await _context.Tenants
            .AsNoTracking()
            .Where(t => t.Id == tenantId)
            .Select(t => TenantCacheEntry.From(t))
            .FirstOrDefaultAsync();

        if (entry is null)
            return true; // Tenant inexistente: tratar como no-autenticable.

        await _cache.SetAsync(TenantStateKey(tenantId), entry, TenantCacheTtl);
        return entry.IsTrialExpired(DateTime.UtcNow);
    }

    public async Task<bool> UpgradeTenantAsync(Guid tenantId, PlanType newPlan)
    {
        // Seguridad: nunca se puede "degradar" a Trial desde la API de upgrade.
        if (newPlan == PlanType.Trial)
            return false;

        // Rendimiento: UPDATE condicionado directo (sin SELECT previo ni change tracking).
        var updated = await UpgradeTenantColumnsAsync(tenantId, newPlan);

        if (updated == 0)
            return false;

        // Invalidar caché para que el nuevo estado se refleje de inmediato.
        await _cache.RemoveAsync(TenantStateKey(tenantId));
        return true;
    }

    private static string NormalizeEmail(string email) =>
        email.Trim().ToLowerInvariant();

    private static string NormalizeDomain(string domain) =>
        domain.Trim().ToLowerInvariant();
}

/// <summary>
/// Proyección mínima de usuario para la validación de credenciales: solo lectura
/// sin change tracking; las escrituras posteriores se hacen con ExecuteUpdateAsync.
/// </summary>
public sealed record UserSnapshot(
    Guid Id,
    string Email,
    string PasswordHash,
    string FirstName,
    string LastName,
    string Roles,
    int AccessFailedCount,
    DateTime? LockoutEndUtc)
{
    /// <summary>Entidad detached (solo lectura) lista para el pipeline de claims.</summary>
    public ApplicationUser ToDetachedUser(Guid tenantId, DateTime? lastLoginAt = null) => new()
    {
        Id = Id,
        Email = Email,
        FirstName = FirstName,
        LastName = LastName,
        Roles = Roles,
        TenantId = tenantId,
        AccessFailedCount = AccessFailedCount,
        LockoutEndUtc = LockoutEndUtc,
        LastLoginAt = lastLoginAt
    };

    /// <summary>Refleja en el objeto devuelto el intento fallido persistido vía ExecuteUpdate.</summary>
    public ApplicationUser WithFailedAttempt(Guid tenantId, DateTime now,
        int maxFailedAttempts, TimeSpan lockoutDuration)
    {
        var newCount = AccessFailedCount + 1;
        var willLock = newCount >= maxFailedAttempts;
        var user = ToDetachedUser(tenantId);
        user.AccessFailedCount = willLock ? 0 : newCount;
        user.LockoutEndUtc = willLock ? now.Add(lockoutDuration) : null;
        return user;
    }
}

/// <summary>
/// Proyección mínima y segura del estado del tenant para la caché:
/// NO incluye usuarios ni datos sensibles; es inmutable y serializable.
/// </summary>
public sealed record TenantCacheEntry(
    Guid Id,
    string Name,
    string Domain,
    bool IsActive,
    DateTime CreatedAt,
    DateTime? TrialEndDate,
    PlanType PlanType)
{
    public static TenantCacheEntry From(Tenant t) =>
        new(t.Id, t.Name, t.Domain, t.IsActive, t.CreatedAt, t.TrialEndDate, t.PlanType);

    public bool IsTrialExpired(DateTime utcNow) =>
        PlanType == PlanType.Trial && TrialEndDate.HasValue && TrialEndDate.Value < utcNow;
}

internal static class TenantCacheEntryExtensions
{
    /// <summary>Convierte la proyección cacheada en una entidad detached (solo lectura).</summary>
    public static Tenant ToEntity(this TenantCacheEntry e) => new()
    {
        Id = e.Id,
        Name = e.Name,
        Domain = e.Domain,
        IsActive = e.IsActive,
        CreatedAt = e.CreatedAt,
        TrialEndDate = e.TrialEndDate,
        PlanType = e.PlanType
    };
}
