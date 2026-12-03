import { HttpErrorResponse, HttpHeaders } from '@angular/common/http';

import { describeError, describeFieldError, lockoutMessage, toApiError } from './api-error';

function httpError(status: number, body: unknown, headers?: Record<string, string>): HttpErrorResponse {
  return new HttpErrorResponse({ status, error: body, headers: new HttpHeaders(headers ?? {}) });
}

describe('toApiError', () => {
  it('reads code, field errors and retryAfter from a problem body', () => {
    const error = toApiError(
      httpError(400, {
        code: 'validation_failed',
        title: 'One or more fields are invalid.',
        errors: { password: ['PasswordTooShort', 'PasswordTooCommon'], email: ['InvalidEmail'] },
      }),
    );
    expect(error.status).toBe(400);
    expect(error.code).toBe('validation_failed');
    expect(error.fieldErrors).toEqual({ password: ['PasswordTooShort', 'PasswordTooCommon'], email: ['InvalidEmail'] });
  });

  it('prefers the retryAfter extension and falls back to the Retry-After header', () => {
    expect(toApiError(httpError(423, { code: 'account_locked', retryAfter: 600 })).retryAfterSeconds).toBe(600);
    expect(toApiError(httpError(423, { code: 'account_locked' }, { 'Retry-After': '90' })).retryAfterSeconds).toBe(90);
  });

  it('copes with a missing or non-JSON body', () => {
    const error = toApiError(httpError(401, null));
    expect(error.code).toBeNull();
    expect(error.fieldErrors).toEqual({});
    expect(toApiError(httpError(500, '<html>oops</html>')).code).toBeNull();
  });

  it('maps a non-HTTP error to an unknown error', () => {
    expect(toApiError(new Error('boom')).status).toBe(-1);
  });
});

describe('describeError', () => {
  const base = { fieldErrors: {}, retryAfterSeconds: null };

  it('gives one generic message for invalid_credentials (also covers contention), never "wrong password"', () => {
    const message = describeError({ ...base, status: 401, code: 'invalid_credentials' });
    expect(message).toContain('could not sign you in');
    expect(message.toLowerCase()).not.toContain('wrong password');
  });

  it('explains a lockout with the remaining minutes', () => {
    expect(describeError({ ...base, status: 423, code: 'account_locked', retryAfterSeconds: 61 })).toContain('about 2 minutes');
    expect(lockoutMessage(30)).toContain('about 1 minute.');
    expect(lockoutMessage(null)).toContain('try again later');
  });

  it('treats 413 payload_too_large, CSRF and 5xx as a generic error without details', () => {
    const generic = 'Something went wrong on our side. Please try again in a moment.';
    expect(describeError({ ...base, status: 413, code: 'payload_too_large' })).toBe(generic);
    expect(describeError({ ...base, status: 403, code: 'csrf_header_missing' })).toBe(generic);
    expect(describeError({ ...base, status: 500, code: 'internal_error' })).toBe(generic);
  });

  it('treats 503 service_busy (S8) as a calm wait-and-retry message', () => {
    expect(describeError({ ...base, status: 503, code: 'service_busy' })).toContain('busy right now');
  });

  it('describes a network failure', () => {
    expect(describeError({ ...base, status: 0, code: null })).toContain('could not reach');
  });

  it('maps known validation codes and never echoes unknown ones', () => {
    expect(describeFieldError('PasswordTooShort')).toContain('12 characters');
    expect(describeFieldError('SomethingNew')).toBe('Please check this value.');
  });
});
