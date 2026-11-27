using Microsoft.Extensions.Options;
using Npgsql;

namespace FamilySafety.Api.Infrastructure.Persistence;

/// <summary>
/// Startup checks on the connection string that data annotations cannot express. Failure messages never
/// contain the connection string (it holds a password) or the parser's exception text (which can echo it).
/// </summary>
public sealed class DatabaseOptionsValidator(IHostEnvironment environment) : IValidateOptions<DatabaseOptions>
{
    public const string InvalidMessage = "ConnectionStrings:Default is not a valid PostgreSQL connection string.";

    public const string IncludeErrorDetailMessage =
        "ConnectionStrings:Default must not enable Include Error Detail outside Development: PostgreSQL error " +
        "details (for example unique-violation key values) can contain personal data and end up in logs.";

    public ValidateOptionsResult Validate(string? name, DatabaseOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.Default))
        {
            return ValidateOptionsResult.Success; // reported by the [Required] annotation
        }

        NpgsqlConnectionStringBuilder builder;
        try
        {
            builder = new NpgsqlConnectionStringBuilder(options.Default);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidCastException)
        {
            return ValidateOptionsResult.Fail(InvalidMessage);
        }

        if (builder.IncludeErrorDetail && !environment.IsDevelopment())
        {
            return ValidateOptionsResult.Fail(IncludeErrorDetailMessage);
        }

        return ValidateOptionsResult.Success;
    }
}
