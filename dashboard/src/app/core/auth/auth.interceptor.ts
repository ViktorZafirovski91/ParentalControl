import {
  HttpContextToken,
  HttpErrorResponse,
  HttpHandlerFn,
  HttpInterceptorFn,
  HttpRequest,
} from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, defer, from, switchMap, throwError } from 'rxjs';

import { ProblemCode, problemCodeOf, toApiError } from '../api/api-error';
import { ApiPaths, EXPLICIT_BEARER, OMIT_BEARER, SESSION_COMMAND } from '../api/auth-api';
import { AuthSession } from './auth-session';
import { isBearerRejection } from './session-machine';

/**
 * Set on the one retry of a request, so its 401 is never refreshed or retried again.
 *
 * Defence in depth: a loop is already structurally impossible, because the retry is sent with `next()` (the
 * rest of the chain) and never re-enters this interceptor's catchError. The flag stays so that a future change
 * (e.g. retrying through HttpClient, or reordering interceptors) cannot turn a persistent 401 into a loop.
 */
const RETRIED_AFTER_REFRESH = new HttpContextToken<boolean>(() => false);

/** Endpoints authenticated by credentials, the mfaToken, or the refresh cookie: never the in-memory bearer. */
const NO_BEARER_PATHS: ReadonlySet<string> = new Set([
  ApiPaths.register,
  ApiPaths.login,
  ApiPaths.loginMfa,
  ApiPaths.refresh,
]);

/**
 * ADR-0008 section 9.
 *
 * Session commands (`SESSION_COMMAND`: register, login, login/mfa, refresh, confirm, logout) get only the bearer
 * the session machine chose (`EXPLICIT_BEARER`) and **no** 401/403 handling: the machine owns those answers.
 * Errors of the logout request in particular are never refreshed or routed.
 *
 * Data requests (`/api/me`, `mfa/totp/setup`, D2 data):
 * - the in-memory bearer is attached only while signed in (not to a request marked OMIT_BEARER);
 * - the session epoch is recorded at send. If it changed by the time an error arrives (a sign-out, another
 *   parent), the error goes back untouched: no refresh, no retry, no navigation (I3);
 * - on a bearer rejection (a bare 401: JwtBearer suppresses status-code pages; or 401 `unauthorized`) with an
 *   unchanged epoch: if a newer token exists (the token version moved), retry once with it; otherwise ask the
 *   session for a refresh and retry once on `refreshed`. This interceptor never navigates for a session end
 *   (the session runner does);
 * - 403 `mfa_required`: mark enrollment as required (same epoch only) and route to `/enroll` (ADR-0002).
 * Endpoint-specific 401 codes (`invalid_credentials`, `invalid_mfa_code`, `session_expired`, ...) are left to
 * the caller.
 */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  if (!isApiUrl(req.url)) {
    return next(req);
  }
  if (req.context.get(SESSION_COMMAND)) {
    return next(withBearer(req, req.context.get(OMIT_BEARER) ? null : req.context.get(EXPLICIT_BEARER)));
  }

  const session = inject(AuthSession);
  const router = inject(Router);
  const usesBearer = !NO_BEARER_PATHS.has(req.url) && !req.context.get(OMIT_BEARER) && session.isAuthenticated();
  const sentToken = usesBearer ? session.accessToken() : null;
  const sentEpoch = session.epoch;
  const sentTokenVersion = session.tokenVersion;

  return next(withBearer(req, sentToken)).pipe(
    catchError((error: unknown) => {
      if (!(error instanceof HttpErrorResponse) || session.epoch !== sentEpoch) {
        // A late answer from a session phase that is gone belongs to nobody now.
        return throwError(() => error);
      }

      if (error.status === 403 && problemCodeOf(error) === ProblemCode.MfaRequired) {
        session.markEnrollmentRequired(sentEpoch);
        void router.navigateByUrl('/enroll');
        return throwError(() => error);
      }

      if (sentToken === null || !isBearerRejection(toApiError(error)) || req.context.get(RETRIED_AFTER_REFRESH)) {
        return throwError(() => error);
      }

      const current = session.accessToken();
      if (session.tokenVersion !== sentTokenVersion && current !== null) {
        // The request was sent with an older token; a refresh already produced a newer one.
        return next(withBearer(markRetried(req), current));
      }
      return refreshAndRetry(req, next, session, sentEpoch, sentTokenVersion, error);
    }),
  );
};

function refreshAndRetry(
  req: HttpRequest<unknown>,
  next: HttpHandlerFn,
  session: AuthSession,
  sentEpoch: number,
  sentTokenVersion: number,
  original: HttpErrorResponse,
) {
  return defer(() => from(session.refresh(sentEpoch, sentTokenVersion))).pipe(
    switchMap((outcome) => {
      const token = session.accessToken();
      if (outcome === 'refreshed' && token !== null && session.epoch === sentEpoch) {
        return next(withBearer(markRetried(req), token));
      }
      // `ended`: the session runner navigated. `unavailable`: temporary, the session is kept and the caller shows
      // its own error. `discarded`: a sign-out or another session phase owns the outcome.
      return throwError(() => original);
    }),
  );
}

function markRetried(req: HttpRequest<unknown>): HttpRequest<unknown> {
  return req.clone({ context: req.context.set(RETRIED_AFTER_REFRESH, true) });
}

function withBearer(req: HttpRequest<unknown>, token: string | null): HttpRequest<unknown> {
  return token === null ? req : req.clone({ setHeaders: { Authorization: `Bearer ${token}` } });
}

function isApiUrl(url: string): boolean {
  return url.startsWith('/api/');
}
