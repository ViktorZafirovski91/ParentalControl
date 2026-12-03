import { HttpClient, HttpContext, HttpContextToken } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

import {
  AuthenticatedResponse,
  Credentials,
  LoginMfaRequest,
  LoginResponse,
  MeResponse,
  TotpEnrolledResponse,
  TotpSetupResponse,
} from './auth-api.models';

/** Same-origin API paths. The dev server proxies `/api` to the backend (see proxy.conf.json). */
export const ApiPaths = {
  authPrefix: '/api/auth',
  register: '/api/auth/register',
  login: '/api/auth/login',
  loginMfa: '/api/auth/login/mfa',
  refresh: '/api/auth/token/refresh',
  logout: '/api/auth/logout',
  totpSetup: '/api/auth/mfa/totp/setup',
  totpConfirm: '/api/auth/mfa/totp/confirm',
  me: '/api/me',
} as const;

/**
 * Marks a session command request (ADR-0008 section 9): register, login, login/mfa, refresh, confirm, logout.
 * The session runner owns every answer to these, so the auth interceptor adds headers but applies no 401/403
 * handling and never attaches the in-memory bearer by itself (only `EXPLICIT_BEARER`).
 */
export const SESSION_COMMAND = new HttpContextToken<boolean>(() => false);

/** The bearer a session command carries (confirm; the logout of a parent's own sign-out). Null: none. */
export const EXPLICIT_BEARER = new HttpContextToken<string | null>(() => null);

/** Set on a request that must be identified by the refresh cookie only (the cookie-only logouts). */
export const OMIT_BEARER = new HttpContextToken<boolean>(() => false);

/**
 * Typed client for the parent auth endpoints. It only moves data; session state lives in AuthSession, which is
 * the only caller of the session command methods.
 * The dashboard and the API share one origin (ADR-0001, ADR-0006), so the browser already sends and stores the
 * HttpOnly refresh cookie (`Path=/api/auth`) on these calls. `withCredentials` on the cookie-bearing calls only
 * states that intent explicitly; it does not mean cross-origin hosting is supported (it is not).
 */
@Injectable({ providedIn: 'root' })
export class AuthApi {
  private readonly http = inject(HttpClient);

  register(credentials: Credentials): Observable<AuthenticatedResponse> {
    return this.http.post<AuthenticatedResponse>(ApiPaths.register, credentials, command());
  }

  login(credentials: Credentials): Observable<LoginResponse> {
    return this.http.post<LoginResponse>(ApiPaths.login, credentials, command());
  }

  loginMfa(request: LoginMfaRequest): Observable<AuthenticatedResponse> {
    return this.http.post<AuthenticatedResponse>(ApiPaths.loginMfa, request, command());
  }

  refresh(): Observable<AuthenticatedResponse> {
    return this.http.post<AuthenticatedResponse>(ApiPaths.refresh, null, command());
  }

  /**
   * `bearer`: the captured access token of a parent's own sign-out, or null for a cookie-only logout
   * (OMIT_BEARER). The endpoint is cookie-identified either way.
   */
  logout(bearer: string | null): Observable<void> {
    const context =
      bearer === null ? commandContext().set(OMIT_BEARER, true) : commandContext().set(EXPLICIT_BEARER, bearer);
    return this.http.post<void>(ApiPaths.logout, null, { withCredentials: true, context });
  }

  confirmTotp(code: string, bearer: string): Observable<TotpEnrolledResponse> {
    return this.http.post<TotpEnrolledResponse>(
      ApiPaths.totpConfirm,
      { code },
      { withCredentials: true, context: commandContext().set(EXPLICIT_BEARER, bearer) },
    );
  }

  /** A data request (not a session command): bearer and 401 handling by the interceptor. */
  startTotpSetup(currentPassword: string): Observable<TotpSetupResponse> {
    return this.http.post<TotpSetupResponse>(ApiPaths.totpSetup, { currentPassword });
  }

  me(): Observable<MeResponse> {
    return this.http.get<MeResponse>(ApiPaths.me);
  }
}

function commandContext(): HttpContext {
  return new HttpContext().set(SESSION_COMMAND, true);
}

function command(): { withCredentials: true; context: HttpContext } {
  return { withCredentials: true, context: commandContext() };
}
