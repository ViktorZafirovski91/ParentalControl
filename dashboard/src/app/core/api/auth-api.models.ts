/**
 * Wire types for the parent auth API. They mirror the backend records in
 * backend/src/FamilySafety.Api/Modules/Identity/Endpoints/AuthContracts.cs (System.Text.Json web defaults:
 * camelCase names, DateTimeOffset as an ISO-8601 string). The backend code is the source of truth.
 */

export interface Credentials {
  readonly email: string;
  readonly password: string;
}

/** ADR-0001 `AuthenticatedResponse`. The refresh token is never in the body (HttpOnly cookie only). */
export interface AuthenticatedResponse {
  readonly status: 'authenticated';
  readonly accessToken: string;
  readonly tokenType: 'Bearer';
  readonly expiresIn: number;
  readonly accessTokenExpiresAt: string;
  readonly mfaSatisfied: boolean;
  readonly mfaEnrollmentRequired: boolean;
  /**
   * The account the session belongs to (S-UID, ADR-0008 section 8): a lower-case GUID string. The dashboard
   * compares it on every refresh and confirm (a tab never adopts another parent's session). Kept in memory only:
   * never in the URL, Web Storage, a BroadcastChannel message, a log or an error report.
   */
  readonly userId: string;
}

/** ADR-0001 `MfaRequiredResponse`: password accepted, second factor pending (handled in D2). */
export interface MfaRequiredResponse {
  readonly status: 'mfa_required';
  readonly mfaToken: string;
  readonly mfaTokenExpiresAt: string;
  readonly methods: readonly string[];
}

export type LoginResponse = AuthenticatedResponse | MfaRequiredResponse;

/** `login/mfa` (D2): the challenge token plus exactly one of `code` and `recoveryCode`. */
export interface LoginMfaRequest {
  readonly mfaToken: string;
  readonly code?: string;
  readonly recoveryCode?: string;
}

/** `mfa/totp/setup`: returned once. Held only in component memory during enrollment. */
export interface TotpSetupResponse {
  readonly secret: string;
  readonly otpauthUri: string;
  readonly expiresAt: string;
}

/** `mfa/totp/confirm`: the new MFA session plus the recovery codes, shown once. */
export interface TotpEnrolledResponse extends AuthenticatedResponse {
  readonly recoveryCodes: readonly string[];
}

export interface MeResponse {
  readonly userId: string;
  readonly email: string;
  readonly family: { readonly id: string; readonly role: string };
  readonly mfa: {
    readonly enabled: boolean;
    readonly enabledAt: string | null;
    readonly recoveryCodesRemaining: number;
  };
  readonly mfaEnrollmentRequired: boolean;
}
