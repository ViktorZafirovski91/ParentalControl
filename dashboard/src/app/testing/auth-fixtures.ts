import { HttpErrorResponse } from '@angular/common/http';
import { HttpTestingController, TestRequest } from '@angular/common/http/testing';

import { ApiPaths } from '../core/api/auth-api';
import { AuthenticatedResponse, MeResponse, TotpEnrolledResponse } from '../core/api/auth-api.models';
import { AuthSession } from '../core/auth/auth-session';
import { SIGN_OUT_PENDING_KEY, SIGN_OUT_PENDING_VALUE } from '../core/auth/sign-out-pending';

/** Test-only fixtures. Values are obviously fake; no real credentials or personal data. */

/** The fake parent of most tests (S-UID format: lower-case GUID). Matches `me().userId`. */
export const USER_A = '00000000-0000-0000-0000-000000000001';
/** Another fake parent, for identity checks (F3, I2). */
export const USER_B = '00000000-0000-0000-0000-0000000000b2';

export function authenticated(overrides: Partial<AuthenticatedResponse> = {}): AuthenticatedResponse {
  return {
    status: 'authenticated',
    accessToken: 'test-access-token',
    tokenType: 'Bearer',
    expiresIn: 600,
    accessTokenExpiresAt: '2026-12-01T12:10:00Z',
    mfaSatisfied: false,
    mfaEnrollmentRequired: true,
    userId: USER_A,
    ...overrides,
  };
}

export function enrolled(overrides: Partial<TotpEnrolledResponse> = {}): TotpEnrolledResponse {
  return {
    ...authenticated({ accessToken: 'mfa-session-token', mfaSatisfied: true, mfaEnrollmentRequired: false }),
    recoveryCodes: ['AAAA-BBBB-CCCC', 'DDDD-EEEE-FFFF'],
    ...overrides,
  };
}

/**
 * Puts `session` into SignedIn the way the app does it: a restore answered with `response`. Returns once the
 * session has adopted it. The refresh request is expected and answered here.
 */
export async function signIn(
  session: AuthSession,
  http: HttpTestingController,
  overrides: Partial<AuthenticatedResponse> = {},
): Promise<void> {
  const restored = session.restore();
  http.expectOne(ApiPaths.refresh).flush(authenticated(overrides));
  const outcome = await restored;
  if (outcome !== 'refreshed') {
    throw new Error(`test sign-in failed: ${outcome}`);
  }
}

/**
 * Puts `session` into SignedIn through an explicit sign-in with `email` (so the typed email is kept for the
 * enrollment form). The login request is expected and answered here.
 */
export async function signInWithLogin(
  session: AuthSession,
  http: HttpTestingController,
  email: string,
  overrides: Partial<AuthenticatedResponse> = {},
): Promise<void> {
  const result = session.login({ email, password: 'a-long-enough-password' });
  http.expectOne(ApiPaths.login).flush(authenticated(overrides));
  const outcome = await result;
  if (outcome.kind !== 'signed-in') {
    throw new Error(`test sign-in failed: ${outcome.kind}`);
  }
}

/**
 * A change of the sign-out bit made by another tab of this browser: storage is updated and this window receives
 * the `storage` event (null: removed).
 */
export function otherTabWritesBit(value: '1' | null): void {
  const oldValue = localStorage.getItem(SIGN_OUT_PENDING_KEY);
  if (value === null) {
    localStorage.removeItem(SIGN_OUT_PENDING_KEY);
  } else {
    localStorage.setItem(SIGN_OUT_PENDING_KEY, value);
  }
  window.dispatchEvent(new StorageEvent('storage', { key: SIGN_OUT_PENDING_KEY, oldValue, newValue: value }));
}

export const NO_CONTENT = { status: 204, statusText: 'No Content' } as const;

/** Lets awaited command promises and their continuations run. */
export function flushMicrotasks(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve));
}

export function me(overrides: Partial<MeResponse> = {}): MeResponse {
  return {
    userId: USER_A,
    email: 'parent@example.test',
    family: { id: '00000000-0000-0000-0000-000000000002', role: 'owner' },
    mfa: { enabled: true, enabledAt: '2026-12-01T12:00:00Z', recoveryCodesRemaining: 10 },
    mfaEnrollmentRequired: false,
    ...overrides,
  };
}

export function problem(status: number, code: string, extra: Record<string, unknown> = {}) {
  return { body: { status, code, title: 'fixed title', ...extra }, opts: { status, statusText: 'Error' } };
}

export function httpProblem(status: number, code: string, extra: Record<string, unknown> = {}): HttpErrorResponse {
  return new HttpErrorResponse({ status, error: { status, code, ...extra } });
}

/** A temporary failure for each status class the session must survive (never signs the parent out). */
export const TEMPORARY_FAILURES: readonly (readonly [label: string, respond: (req: TestRequest) => void])[] = [
  ['offline (status 0)', (req) => req.error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' })],
  ['429 rate_limited', (req) => respondProblem(req, 429, 'rate_limited')],
  ['bare 429 with no body', (req) => req.flush(null, { status: 429, statusText: 'Too Many Requests' })],
  ['500 with no body', (req) => req.flush(null, { status: 500, statusText: 'Server Error' })],
  ['502 from a proxy', (req) => req.flush('Bad Gateway', { status: 502, statusText: 'Bad Gateway' })],
  ['503 service_busy', (req) => respondProblem(req, 503, 'service_busy')],
  ['bare 503 with no body', (req) => req.flush(null, { status: 503, statusText: 'Service Unavailable' })],
];

/** Answers that prove the session is over (refresh endpoint). */
export const TERMINAL_REFRESH_FAILURES: readonly (readonly [label: string, respond: (req: TestRequest) => void])[] = [
  ['401 invalid_refresh_token', (req) => respondProblem(req, 401, 'invalid_refresh_token')],
  ['401 refresh_token_reused', (req) => respondProblem(req, 401, 'refresh_token_reused')],
  ['401 session_expired', (req) => respondProblem(req, 401, 'session_expired')],
  ['bare 401 with no body', (req) => req.flush(null, { status: 401, statusText: 'Unauthorized' })],
  ['401 unauthorized', (req) => respondProblem(req, 401, 'unauthorized')],
];

export function respondProblem(req: TestRequest, status: number, code: string): void {
  const p = problem(status, code);
  req.flush(p.body, p.opts);
}

/**
 * Web Storage may hold the sign-out-pending flag and nothing else: exactly key `fs.signout-pending` with value
 * "1" in localStorage, an empty sessionStorage, and no write of any other key or value.
 */
export function expectOnlySignOutPendingFlagInStorage(setItemCalls: readonly unknown[][]): void {
  for (const call of setItemCalls) {
    expect(call).toEqual([SIGN_OUT_PENDING_KEY, SIGN_OUT_PENDING_VALUE]);
  }
  const stored = Object.fromEntries(
    Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i)!).map((k) => [k, localStorage.getItem(k)]),
  );
  for (const [key, value] of Object.entries(stored)) {
    expect([key, value]).toEqual([SIGN_OUT_PENDING_KEY, SIGN_OUT_PENDING_VALUE]);
  }
  expect(sessionStorage.length).toBe(0);
}
