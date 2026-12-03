import { HttpErrorResponse } from '@angular/common/http';

import { SafeErrorHandler, describeForConsole } from './safe-error-handler';

describe('SafeErrorHandler', () => {
  it('reports only status and problem code for HTTP errors, never the body', () => {
    const error = new HttpErrorResponse({
      status: 401,
      url: '/api/auth/mfa/totp/confirm',
      error: { code: 'invalid_mfa_code', accessToken: 'leak-me', recoveryCodes: ['LEAK-ME00-0000-0000'] },
    });
    const text = describeForConsole(error);
    expect(text).toBe('Unhandled HTTP error: status 401, code invalid_mfa_code');
  });

  it.each([
    ['eyJhbGciOiJIUzI1NiJ9.payload.signature', 'a token-shaped value'],
    ['Invalid_MFA_Code', 'upper case'],
    ['code with spaces', 'spaces'],
    ['x'.repeat(65), 'more than 64 characters'],
    ['', 'an empty string'],
    ['abc\nsecret', 'a newline'],
  ])('prints "other" instead of a code that is not a problem code (%s: %s)', (code) => {
    const error = new HttpErrorResponse({ status: 400, error: { code } });
    expect(describeForConsole(error)).toBe('Unhandled HTTP error: status 400, code other');
  });

  it('prints a 64-character snake_case code as is', () => {
    const code = 'a_'.repeat(32);
    expect(describeForConsole(new HttpErrorResponse({ status: 400, error: { code } }))).toBe(
      `Unhandled HTTP error: status 400, code ${code}`,
    );
  });

  it('does not print error messages, which could embed data', () => {
    expect(describeForConsole(new TypeError('secret JBSWY3DP'))).toBe('Unhandled error: TypeError');
  });

  it('keeps the Angular error code for debugging', () => {
    expect(describeForConsole(new Error('NG0100: ExpressionChanged... value secret'))).toBe('Unhandled error: Error NG0100');
  });

  it('writes the sanitized line only', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    new SafeErrorHandler().handleError(new HttpErrorResponse({ status: 500, error: { accessToken: 'x-token' } }));
    expect(spy).toHaveBeenCalledWith('Unhandled HTTP error: status 500, code none');
    spy.mockRestore();
  });
});
