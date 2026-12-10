using System.ComponentModel.DataAnnotations;

namespace TechHub.SSO.Api.Models;

/// <summary>
/// Modelo del formulario hosted de login. El returnurl SOLO puede ser una ruta
/// local, lo que evita open redirects hacia dominios externos.
/// </summary>
public class LoginViewModel
{
    [Required, MaxLength(100)]
    public string Domain { get; set; } = string.Empty;

    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [Required, DataType(DataType.Password), MaxLength(128)]
    public string Password { get; set; } = string.Empty;

    /// <summary>Ruta local a la que volver tras un login exitoso (p. ej. /connect/authorize?...).</summary>
    public string? ReturnUrl { get; set; }
}
