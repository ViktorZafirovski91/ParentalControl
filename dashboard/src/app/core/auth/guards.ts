import { HttpErrorResponse } from '@angular/common/http';
import { inject } from '@angular/core';
import { CanActivateFn, Router, UrlTree } from '@angular/router';
import { catchError, defaultIfEmpty, map, of, tap } from 'rxjs';

import { toApiError } from '../api/api-error';
import { AuthSession, isTerminalAuthFailure } from './auth-session';
import { ConnectionProblem } from './connection-problem';
import { isBearerRejection } from './session-machine';

/**
 * Route rules (ADR-0002 enforcement, ADR-0006, ADR-0008 rule 5.8):
 * - Signed out: only sign-in and registration.
 * - Signed in, enrollment pending: only the enrollment screen. Nothing else is rendered before enrollment.
 * - Enrolled: the (placeholder) home page.
 * Guards never navigate for a session end: they return false and leave that to the session runner.
 */

/** Home and every future feature route. Asks `/api/me` (database state, not the token snapshot) each time. */
export const enrolledGuard: CanActivateFn = (_route, state) => {
  const session = inject(AuthSession);
  const router = inject(Router);
  const problem = inject(ConnectionProblem);

  if (!session.isAuthenticated()) {
    return router.createUrlTree(['/login']);
  }
  if (session.mfaEnrollmentRequired()) {
    return router.createUrlTree(['/enroll']);
  }

  return session.loadMe().pipe(
    tap(() => problem.dismiss()),
    map((me) => (me.mfaEnrollmentRequired ? router.createUrlTree(['/enroll']) : true)),
    catchError((error: unknown) => of(onMeFailure(error, session, router, problem, state.url))),
    // loadMe() completes without a value when the session phase changed meanwhile: cancel; the runner navigates.
    defaultIfEmpty(false),
  );
};

/**
 * Who navigates for each failure:
 * - the session is already gone: the session runner navigated; this guard only cancels;
 * - 403 `mfa_required`: the interceptor marks enrollment as required and navigates to `/enroll`, and this guard
 *   also redirects to `/enroll`. Two layers, one target URL, which is harmless;
 * - a terminal 401 the interceptor does not refresh on (`session_expired`, ...): this guard ends the session
 *   locally (`endLocally`; the runner navigates) and cancels;
 * - anything else is temporary (offline, 429, 5xx, a bare 401 whose refresh failed temporarily): the session is
 *   kept, navigation is cancelled and the app shell offers "try again".
 */
function onMeFailure(
  error: unknown,
  session: AuthSession,
  router: Router,
  problem: ConnectionProblem,
  targetUrl: string,
): boolean | UrlTree {
  if (!session.isAuthenticated()) {
    return false;
  }
  if (session.mfaEnrollmentRequired()) {
    return router.createUrlTree(['/enroll']);
  }
  const apiError = error instanceof HttpErrorResponse ? toApiError(error) : null;
  if (apiError !== null && isTerminalAuthFailure(apiError) && !isBearerRejection(apiError)) {
    session.endLocally('session-ended');
    return false;
  }
  problem.report('navigation', targetUrl);
  return false;
}

/** The enrollment screen: needs a session; an already enrolled (MFA) session goes home. */
export const enrollmentGuard: CanActivateFn = () => {
  const session = inject(AuthSession);
  const router = inject(Router);

  if (!session.isAuthenticated()) {
    return router.createUrlTree(['/login']);
  }
  if (session.mfaSatisfied() && !session.mfaEnrollmentRequired()) {
    return router.createUrlTree(['/']);
  }
  return true;
};

/** Sign-in and registration: a signed-in parent is sent on (home, or enrollment via the home guard). */
export const signedOutGuard: CanActivateFn = () => {
  const session = inject(AuthSession);
  const router = inject(Router);

  if (!session.isAuthenticated()) {
    return true;
  }
  return router.createUrlTree([session.mfaEnrollmentRequired() ? '/enroll' : '/']);
};
