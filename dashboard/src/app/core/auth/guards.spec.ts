import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { EnvironmentInjector, runInInjectionContext } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { ActivatedRouteSnapshot, Router, RouterStateSnapshot, UrlTree, provideRouter } from '@angular/router';
import { Observable, firstValueFrom, isObservable } from 'rxjs';

import { ApiPaths } from '../api/auth-api';
import {
  NO_CONTENT,
  TEMPORARY_FAILURES,
  TERMINAL_REFRESH_FAILURES,
  me,
  problem,
  signIn,
  signInWithLogin,
} from '../../testing/auth-fixtures';
import { AuthSession } from './auth-session';
import { authInterceptor } from './auth.interceptor';
import { ConnectionProblem } from './connection-problem';
import { csrfInterceptor } from './csrf.interceptor';
import { enrolledGuard, enrollmentGuard, signedOutGuard } from './guards';

type GuardResult = boolean | UrlTree;

describe('route guards', () => {
  let session: AuthSession;
  let router: Router;
  let http: HttpTestingController;
  let navigate: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    localStorage.clear();
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    session = TestBed.inject(AuthSession);
    router = TestBed.inject(Router);
    http = TestBed.inject(HttpTestingController);
    vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
    navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    try {
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  function run(guard: typeof enrolledGuard): GuardResult | Observable<GuardResult> {
    return runInInjectionContext(TestBed.inject(EnvironmentInjector), () =>
      guard({} as ActivatedRouteSnapshot, { url: '/target' } as RouterStateSnapshot),
    ) as GuardResult | Observable<GuardResult>;
  }

  function urlOf(result: GuardResult): string | true | false {
    return result instanceof UrlTree ? router.serializeUrl(result) : result;
  }

  async function settle(result: GuardResult | Observable<GuardResult>, respond: () => void): Promise<string | boolean> {
    if (!isObservable(result)) {
      return urlOf(result);
    }
    const pending = firstValueFrom(result);
    respond();
    return urlOf(await pending);
  }

  describe('enrolledGuard (home and future features)', () => {
    it('sends a signed-out visitor to sign-in', () => {
      expect(urlOf(run(enrolledGuard) as GuardResult)).toBe('/login');
    });

    it('sends a pre-enrollment session to enrollment without rendering anything else', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: true });
      expect(urlOf(run(enrolledGuard) as GuardResult)).toBe('/enroll');
    });

    it('routes to enrollment when /api/me says mfaEnrollmentRequired', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      const result = await settle(run(enrolledGuard), () =>
        http.expectOne(ApiPaths.me).flush(me({ mfaEnrollmentRequired: true })),
      );
      expect(result).toBe('/enroll');
      expect(session.mfaEnrollmentRequired()).toBe(true);
    });

    it('routes to enrollment when /api/me answers 403 mfa_required', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      const forbidden = problem(403, 'mfa_required');
      const result = await settle(run(enrolledGuard), () =>
        http.expectOne(ApiPaths.me).flush(forbidden.body, forbidden.opts),
      );
      expect(result).toBe('/enroll');
    });

    it('lets an enrolled parent through', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      const result = await settle(run(enrolledGuard), () => http.expectOne(ApiPaths.me).flush(me()));
      expect(result).toBe(true);
      expect(session.me()?.mfa.enabled).toBe(true);
    });

    it('ends the session locally when /api/me reports it has ended; the runner navigates, the guard cancels', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      const expired = problem(401, 'session_expired');
      const result = await settle(run(enrolledGuard), () =>
        http.expectOne(ApiPaths.me).flush(expired.body, expired.opts),
      );
      expect(result).toBe(false);
      expect(session.isAuthenticated()).toBe(false);
      expect(navigate).toHaveBeenCalledTimes(1);
      expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'session-ended' } });
      expect(router.navigateByUrl).not.toHaveBeenCalled();
      http.expectNone(ApiPaths.logout);
    });

    it.each(TEMPORARY_FAILURES)(
      '/api/me failed temporarily (%s): keeps the session, cancels navigation and offers "try again"',
      async (_label, respond) => {
        await signIn(session, http, { accessToken: 'mine', mfaEnrollmentRequired: false, mfaSatisfied: true });
        const result = await settle(run(enrolledGuard), () => respond(http.expectOne(ApiPaths.me)));

        expect(result).toBe(false);
        expect(session.accessToken()).toBe('mine');
        expect(TestBed.inject(ConnectionProblem).current()).toEqual({
          kind: 'navigation',
          retryUrl: '/target',
          stillUnreachable: false,
        });
        expect(router.navigateByUrl).not.toHaveBeenCalled();
      },
    );

    it.each(TERMINAL_REFRESH_FAILURES)(
      'bare 401 and the refresh answered %s: exactly one navigation (the session runner), no retry state',
      async (_label, respond) => {
        await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
        const result = await settle(run(enrolledGuard), () => {
          http.expectOne(ApiPaths.me).flush(null, { status: 401, statusText: 'Unauthorized' });
          respond(http.expectOne(ApiPaths.refresh));
        });

        expect(result).toBe(false);
        expect(session.isAuthenticated()).toBe(false);
        expect(navigate).toHaveBeenCalledTimes(1);
        expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'session-ended' } });
        expect(router.navigateByUrl).not.toHaveBeenCalled();
        expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
      },
    );

    it.each(TEMPORARY_FAILURES)(
      'bare 401 and the refresh failed temporarily (%s): keeps the session and offers "try again"',
      async (_label, respond) => {
        await signIn(session, http, { accessToken: 'mine', mfaEnrollmentRequired: false, mfaSatisfied: true });
        const result = await settle(run(enrolledGuard), () => {
          http.expectOne(ApiPaths.me).flush(null, { status: 401, statusText: 'Unauthorized' });
          respond(http.expectOne(ApiPaths.refresh));
        });

        expect(result).toBe(false);
        expect(session.accessToken()).toBe('mine');
        expect(router.navigateByUrl).not.toHaveBeenCalled();
        expect(TestBed.inject(ConnectionProblem).current()?.kind).toBe('navigation');
      },
    );

    it('sign-out while /api/me is pending: cancels, stores nothing, reports no problem', async () => {
      await signInWithLogin(session, http, 'a@example.test', { mfaEnrollmentRequired: false, mfaSatisfied: true });
      const result = await settle(run(enrolledGuard), () => {
        const pending = http.expectOne(ApiPaths.me);
        void session.signOut('user');
        http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
        pending.flush(me({ email: 'a@example.test' }));
      });

      expect(result).toBe(false);
      expect(session.me()).toBeNull();
      expect(session.accountEmail()).toBeNull();
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
      expect(router.navigateByUrl).not.toHaveBeenCalled();
    });

    it('a successful check clears an earlier "try again" state', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      TestBed.inject(ConnectionProblem).report('navigation', '/target');
      await settle(run(enrolledGuard), () => http.expectOne(ApiPaths.me).flush(me()));
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
    });
  });

  describe('enrollmentGuard', () => {
    it('requires a session', () => {
      expect(urlOf(run(enrollmentGuard) as GuardResult)).toBe('/login');
    });

    it('allows a pre-enrollment session', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: true });
      expect(run(enrollmentGuard)).toBe(true);
    });

    it('sends an enrolled (MFA) session home', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      expect(urlOf(run(enrollmentGuard) as GuardResult)).toBe('/');
    });
  });

  describe('signedOutGuard (sign-in, registration)', () => {
    it('allows a signed-out visitor', () => {
      expect(run(signedOutGuard)).toBe(true);
    });

    it('sends a pre-enrollment session to enrollment', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: true });
      expect(urlOf(run(signedOutGuard) as GuardResult)).toBe('/enroll');
    });

    it('sends an enrolled session home', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: true });
      expect(urlOf(run(signedOutGuard) as GuardResult)).toBe('/');
    });
  });
});
