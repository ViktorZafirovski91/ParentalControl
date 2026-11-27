using System.ComponentModel.DataAnnotations;

namespace FamilySafety.Api.Infrastructure.Persistence;

/// <summary>Bound from <c>ConnectionStrings</c>. The value is a secret outside Development and is never logged.</summary>
public sealed class DatabaseOptions
{
    public const string SectionPath = "ConnectionStrings";

    [Required(AllowEmptyStrings = false, ErrorMessage = "ConnectionStrings:Default is not configured.")]
    public string Default { get; set; } = string.Empty;
}
