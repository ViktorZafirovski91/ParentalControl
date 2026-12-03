import { HttpErrorResponse } from '@angular/common/http';

import { ProblemCode } from './problem-codes';

export { ProblemCode };

/** A failed API call reduced to the fields the UI may use. Never carries the request or response body. */
export interface ApiError {
  /** HTTP status; 0 when the server could not be reached. */
  readonly status: number;
  readonly code: string | null;
  /** Validation error codes per field (keys as sent by the API, e.g. `email`, `password`, `code`). */
  readonly fieldErrors: Readonly<Record<string, readonly string[]>>;
  readonly retryAfterSeconds: number | null;
}

export function toApiError(error: unknown): ApiError {
  if (!(error instanceof HttpErrorResponse)) {
    return { status: -1, code: null, fieldErrors: {}, retryAfterSeconds: null };
  }

  const body: unknown = error.error;
  const problem = isRecord(body) ? body : {};
  const code = typeof problem['code'] === 'string' ? problem['code'] : null;

  return {
    status: error.status,
    code,
    fieldErrors: readFieldErrors(problem['errors']),
    retryAfterSeconds: readRetryAfter(problem['retryAfter'], error.headers?.get('Retry-After') ?? null),
  };
}

/** The problem code of an HTTP error, or null. Used by interceptors that must not build a full ApiError. */
export function problemCodeOf(error: HttpErrorResponse): string | null {
  const body: unknown = error.error;
  return isRecord(body) && typeof body['code'] === 'string' ? body['code'] : null;
}

/**
 * A plain-language message for an error that is not tied to one field. Wording is calm and does not guess at
 * causes the API does not state (brief 07). `401 invalid_credentials` deliberately has one generic text: it
 * also covers contention ("busy, try again"), so it must not claim the password was wrong.
 */
export function describeError(error: ApiError): string {
  switch (error.code) {
    case ProblemCode.InvalidCredentials:
      return 'We could not sign you in with those details. Check your email and password and try again.';
    case ProblemCode.AccountLocked:
      return lockoutMessage(error.retryAfterSeconds);
    case ProblemCode.ServiceBusy:
      return 'The service is busy right now. Wait a moment, then try again.';
    case ProblemCode.RateLimited:
      return 'There have been many attempts from this network in a short time. Wait a minute, then try again.';
    case ProblemCode.EmailAlreadyRegistered:
      return 'An account with this email address already exists. Sign in instead.';
    case ProblemCode.SessionExpired:
    case ProblemCode.InvalidRefreshToken:
    case ProblemCode.RefreshTokenReused:
      return 'Your session has ended. Please sign in again.';
    case ProblemCode.InvalidMfaCode:
      return 'That code did not match. Check the time on your phone and enter the newest code from your app.';
    case ProblemCode.MfaSetupExpired:
      return 'The setup step expired after 15 minutes. Please start the setup again.';
    case ProblemCode.MfaSetupNotStarted:
      return 'Please start the setup again.';
    case ProblemCode.ValidationFailed:
      return 'Some fields need attention. See the messages next to them.';
    default:
      break;
  }

  if (error.status === 0) {
    return 'We could not reach the service. Check your connection and try again.';
  }

  // 413 payload_too_large, 403 csrf_header_missing, 5xx and anything unknown: one generic text, no details.
  return 'Something went wrong on our side. Please try again in a moment.';
}

export function lockoutMessage(retryAfterSeconds: number | null): string {
  const base = 'For your protection, sign-in for this account is paused after several unsuccessful attempts.';
  if (retryAfterSeconds === null) {
    return `${base} Please try again later.`;
  }
  const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  return `${base} You can try again in about ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}.`;
}

const fieldMessages: Readonly<Record<string, string>> = {
  EmailRequired: 'Enter your email address.',
  InvalidEmail: 'Enter a valid email address, like name@example.com.',
  PasswordRequired: 'Enter your password.',
  PasswordTooShort: 'Use at least 12 characters.',
  PasswordTooLong: 'Use at most 128 characters.',
  PasswordTooCommon: 'This password is too common. Choose a less predictable one, for example a few unrelated words.',
  PasswordContainsEmail: 'The password must not contain your email name.',
  CodeRequired: 'Enter the 6-digit code from your authenticator app.',
  TooLong: 'This value is too long.',
};

/** A message for one server validation code. Unknown codes get a neutral fallback, never the raw code. */
export function describeFieldError(code: string): string {
  return fieldMessages[code] ?? 'Please check this value.';
}

function readFieldErrors(value: unknown): Record<string, readonly string[]> {
  if (!isRecord(value)) {
    return {};
  }
  const result: Record<string, readonly string[]> = {};
  for (const [field, codes] of Object.entries(value)) {
    if (Array.isArray(codes)) {
      result[field] = codes.filter((c): c is string => typeof c === 'string');
    }
  }
  return result;
}

function readRetryAfter(extension: unknown, header: string | null): number | null {
  if (typeof extension === 'number' && Number.isFinite(extension) && extension > 0) {
    return Math.ceil(extension);
  }
  const parsed = header === null ? Number.NaN : Number.parseInt(header, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
