using FamilySafety.Api.Modules.Identity.Domain;
using Microsoft.AspNetCore.Identity;

namespace FamilySafety.Api.Modules.Identity.Passwords;

/// <summary>
/// Adds the rules Identity's built-in validator lacks: maximum length, common-password blocklist, and
/// "must not contain the email local part". Minimum length stays with Identity (<c>PasswordTooShort</c>).
/// Error descriptions are fixed strings; they never echo the password or email.
/// </summary>
public sealed class PasswordPolicyValidator : IPasswordValidator<ParentUser>
{
    public Task<IdentityResult> ValidateAsync(UserManager<ParentUser> manager, ParentUser user, string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            // Identity's own validator reports the empty/short password.
            return Task.FromResult(IdentityResult.Success);
        }

        var errors = new List<IdentityError>();

        if (password.Length > PasswordPolicy.MaxLength)
        {
            errors.Add(new IdentityError
            {
                Code = PasswordPolicy.ErrorCodes.TooLong,
                Description = $"Passwords must be at most {PasswordPolicy.MaxLength} characters.",
            });
        }

        if (CommonPasswordList.Contains(password))
        {
            errors.Add(new IdentityError
            {
                Code = PasswordPolicy.ErrorCodes.TooCommon,
                Description = "This password is too common.",
            });
        }

        if (ContainsEmailLocalPart(password, user.Email))
        {
            errors.Add(new IdentityError
            {
                Code = PasswordPolicy.ErrorCodes.ContainsEmail,
                Description = "Passwords must not contain the email address.",
            });
        }

        return Task.FromResult(errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed([.. errors]));
    }

    private static bool ContainsEmailLocalPart(string password, string? email)
    {
        var at = email?.LastIndexOf('@') ?? -1;
        if (at <= 0)
        {
            return false;
        }

        var localPart = email![..at];
        if (string.Equals(password, localPart, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return localPart.Length >= PasswordPolicy.EmailLocalPartMinLengthForContainment
            && password.Contains(localPart, StringComparison.OrdinalIgnoreCase);
    }
}
