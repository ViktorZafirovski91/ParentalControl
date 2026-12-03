/**
 * Stable problem codes from backend Infrastructure/Http/ProblemCodes.cs. Clients key on `code`, never on the
 * `title` or `type` text. Kept free of Angular imports so the pure session machine (ADR-0008) can use it.
 */
export const ProblemCode = {
  ValidationFailed: 'validation_failed',
  EmailAlreadyRegistered: 'email_already_registered',
  RateLimited: 'rate_limited',
  InvalidCredentials: 'invalid_credentials',
  AccountLocked: 'account_locked',
  MfaRequired: 'mfa_required',
  CsrfHeaderMissing: 'csrf_header_missing',
  SessionExpired: 'session_expired',
  InvalidRefreshToken: 'invalid_refresh_token',
  RefreshTokenSuperseded: 'refresh_token_superseded',
  RefreshTokenReused: 'refresh_token_reused',
  InvalidMfaCode: 'invalid_mfa_code',
  MfaChallengeExpired: 'mfa_challenge_expired',
  MfaAlreadyEnabled: 'mfa_already_enabled',
  MfaSetupNotStarted: 'mfa_setup_not_started',
  MfaSetupExpired: 'mfa_setup_expired',
  Unauthorized: 'unauthorized',
  PayloadTooLarge: 'payload_too_large',
  /** Proposed in ADR-0005 (S8 G-pool): 503 with Retry-After when the attempt gate is full. Treated like 429. */
  ServiceBusy: 'service_busy',
} as const;
