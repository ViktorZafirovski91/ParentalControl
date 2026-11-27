using Microsoft.AspNetCore.Mvc;

namespace FamilySafety.Api.Infrastructure.Http;

/// <summary>
/// Builds RFC 9457 problem responses with the stable extension members every client keys on
/// (<c>code</c>, <c>traceId</c>) and a <c>type</c> URI derived from the code (ADR-0001 "Error model").
/// </summary>
public static class ApiProblem
{
    /// <summary>Placeholder host until the product has a domain; clients must key on <c>code</c>, not on this URI.</summary>
    public const string TypeBaseUri = "https://familysafety.local/problems/";

    public const string CodeExtension = "code";
    public const string TraceIdExtension = "traceId";

    public static string TypeFor(string code) => TypeBaseUri + code;

    /// <summary>Creates a problem result. <paramref name="detail"/> and extension values must never contain user input or secrets.</summary>
    public static IResult Create(
        int status,
        string code,
        string title,
        string? detail = null,
        IReadOnlyDictionary<string, object?>? extensions = null)
    {
        var problem = new ProblemDetails
        {
            Status = status,
            Title = title,
            Detail = detail,
            Type = TypeFor(code),
        };
        problem.Extensions[CodeExtension] = code;
        if (extensions is not null)
        {
            foreach (var (key, value) in extensions)
            {
                problem.Extensions[key] = value;
            }
        }

        return TypedResults.Problem(problem);
    }

    /// <summary>
    /// 400 <c>validation_failed</c>. Error values are stable codes (for example Identity error codes such as
    /// <c>PasswordTooShort</c>), never descriptions, because descriptions can echo user input.
    /// </summary>
    public static IResult Validation(IDictionary<string, string[]> errors)
    {
        var problem = new HttpValidationProblemDetails(errors)
        {
            Status = StatusCodes.Status400BadRequest,
            Title = "One or more fields are invalid.",
            Type = TypeFor(ProblemCodes.ValidationFailed),
        };
        problem.Extensions[CodeExtension] = ProblemCodes.ValidationFailed;
        return TypedResults.Problem(problem);
    }
}
