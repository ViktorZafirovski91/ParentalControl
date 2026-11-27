using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Infrastructure.Options;

/// <summary>
/// The one way modules register configuration: bind a section, validate it with data annotations
/// and (optionally) a custom <see cref="IValidateOptions{TOptions}"/>, and fail at startup rather than
/// at first use. Data annotations do not recurse into nested objects, so nested rules belong in the
/// custom validator.
/// </summary>
public static class ValidatedOptionsExtensions
{
    public static OptionsBuilder<TOptions> AddValidatedOptions<TOptions>(
        this IServiceCollection services, string sectionPath)
        where TOptions : class =>
        services.AddOptions<TOptions>()
            .BindConfiguration(sectionPath)
            .ValidateDataAnnotations()
            .ValidateOnStart();

    public static OptionsBuilder<TOptions> AddValidatedOptions<TOptions, TValidator>(
        this IServiceCollection services, string sectionPath)
        where TOptions : class
        where TValidator : class, IValidateOptions<TOptions>
    {
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<TOptions>, TValidator>());
        return services.AddValidatedOptions<TOptions>(sectionPath);
    }
}
