# TechHub-SSO

Repositorio: https://github.com/jr2techhub/TechHub-SSO

Servidor de Identidad Centralizado (Single Sign-On - SSO) para el ecosistema TechHub.

## Descripción

Este proyecto implementa un servidor de identidad basado en **OpenIddict** y **.NET 9** que proporciona autenticación centralizada para todos los productos del ecosistema TechHub (ERP-Lite, MarketScraper, etc.).

## Características

- ✅ **OAuth2 / OpenID Connect** compatible
- ✅ **Flujo de Authorization Code** con PKCE obligatorio
- ✅ **Gestión Multi-Tenant** con soporte para múltiples organizaciones
- ✅ **Trial Automático** de 7 días para nuevos registros
- ✅ **Bloqueo y Limpieza** automática post-trial
- ✅ **Escalabilidad** para agregar nuevos clientes (productos) fácilmente

## Estructura del Proyecto

```
TechHub-SSO/
├── src/
│   ├── TechHub.SSO.Api/          # API principal con OpenIddict
│   │   ├── Controllers/           # Controladores (Auth, Register)
│   │   ├── Data/                  # DbContext
│   │   ├── Services/              # Servicios de autenticación
│   │   └── Program.cs             # Configuración OpenIddict
│   └── TechHub.SSO.Core/          # Entidades compartidas
│       └── Entities/
└── TechHub-SSO.sln
```

## Configuración

### Base de Datos

El proveedor predeterminado es **PostgreSQL**. Configura la cadena de conexión en `appsettings.json` o mediante `ConnectionStrings__DefaultConnection`:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=localhost;Port=5432;Database=techhub_sso;Username=techhub;Password=..."
  }
}
```

El formulario común de inicio de sesión vive en el servidor SSO (`/account/login`). El usuario indica el dominio de su organización y sus credenciales; las aplicaciones cliente nunca reciben la contraseña. El SSO resuelve el tenant y completa el flujo OIDC.

### Ejecución

1. Restaurar paquetes:
   ```bash
   dotnet restore
   ```

2. Aplicar migraciones (si se usan):
   ```bash
   dotnet ef database update --project src/TechHub.SSO.Api
   ```

3. Ejecutar el servidor:
   ```bash
   dotnet run --project src/TechHub.SSO.Api
   ```

El servidor estará disponible en `https://localhost:5001` por defecto.

## Registro de Nuevos Tenants

Los nuevos usuarios pueden registrarse vía API:

```bash
POST https://localhost:5001/api/auth/register
Content-Type: application/json

{
  "email": "usuario@empresa.com",
  "password": "Password123!",
  "firstName": "Juan",
  "lastName": "Pérez",
  "tenantName": "Mi Empresa SAS",
  "domain": "miempresa.techhub.com"
}
```

**Respuesta:**
- Se crea un Tenant con plan **Trial** de 7 días
- El usuario puede acceder inmediatamente a todos los productos conectados
- Al vencer los 7 días, la cuenta se bloquea automáticamente

## Integración con Clientes (Productos)

Para integrar un producto como cliente OIDC:

### 1. Registrar el cliente en OpenIddict

Registrar cada aplicación cliente en OpenIddict con sus URI de callback exactas y permisos mínimos. La aplicación `techhub-web` de ejemplo se crea en `SsoDbSeeder`; los clientes públicos deben usar Authorization Code + PKCE y no deben incluir un secreto en el navegador.

### 2. Configurar el cliente

En el `appsettings.json` del producto cliente:

```json
{
  "SsoSettings": {
    "Authority": "https://localhost:5001",
    "ClientId": "erplite-client",
    "ClientSecret": "secret-opcional",
    "Scopes": ["openid", "profile", "email", "erp_access"]
  }
}
```

El cliente redirige al usuario al endpoint `/connect/authorize`. No debe enviar email ni contraseña a endpoints propios del cliente. `POST /api/auth/login` está retirado y devuelve `410 Gone`.

## Scopes Disponibles

- `openid` - Requerido para OIDC
- `email` - Acceso al email del usuario
- `profile` - Información básica del perfil
- `roles` - Roles del usuario
- `erp_access` - Acceso al ERP-Lite
- `scraper_access` - Acceso al MarketScraper

## Seguridad

- **Desarrollo**: Usa certificados de desarrollo auto-firmados; HTTP solo está permitido en `DEBUG`.
- **Producción**: Configurar certificados PEM de firma y cifrado mediante `OpenIddict:SigningCertificate:Path`, `OpenIddict:SigningCertificate:KeyPath`, `OpenIddict:EncryptionCertificate:Path` y `OpenIddict:EncryptionCertificate:KeyPath`. Las claves privadas deben almacenarse fuera del repositorio y protegerse con permisos del sistema o un gestor de secretos.
- **Passwords**: Hash con PBKDF2-HMAC-SHA512, salt aleatorio y comparación en tiempo constante.
- **CORS**: Orígenes permitidos mediante `Cors:AllowedOrigins`; configurar explícitamente los dominios de producción.

## Roadmap

- [ ] Agregar MFA (Multi-Factor Authentication)
- [ ] Panel de administración de tenants
- [ ] Integración con Google/GitHub Login
- [ ] Auditoría de logs de acceso
- [ ] Soporte para SAML2 (empresas enterprise)

## Licencia

Propietario - TechHub © 2025

---

**Documentación bilingüe / Bilingual documentation:**

This project implements an Identity Server based on **OpenIddict** and **.NET 9** providing centralized authentication for all TechHub ecosystem products.

New tenants get a **7-day Trial** automatically. After expiration, authentication is blocked; data is not automatically deleted.

For production, configure persistent signing and encryption PEM certificates and protect their private keys.
