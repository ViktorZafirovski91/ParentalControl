import { Location } from '@angular/common';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { EnvironmentInjector, runInInjectionContext } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';

import { ApiPaths } from '../api/auth-api';
import { NO_CONTENT, authenticated, flushMicrotasks, respondProblem } from '../../testing/auth-fixtures';
import { AuthSession } from './auth-session';
import { authInterceptor } from './auth.interceptor';
import { ConnectionProblem } from './connection-problem';
import { csrfInterceptor } from './csrf.interceptor';
import { SIGN_OUT_PENDING_KEY } from './sign-out-pending';
import { restoreSessionOnStart } from './startup';

/** Documented timeouts (ADR-0008 rule 5.7). Literals on purpose, so changing a constant fails a test. */
const RESTORE_SOFT_TIMEOUT_MS = 15_000;
const COMMAND_HARD_TIMEOUT_MS = 30_000;
const LOGOUT_TIMEOUT_MS = 15_000;

const offline = (req: TestRequest): void =>
  req.error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });

describe('restoreSessionOnStart (app initializer)', () => {
  let http: HttpTestingController;
  let replaceState: ReturnType<typeof vi.spyOn>;
  let navigate: ReturnType<typeof vi.spyOn>;
  let navigateByUrl: ReturnType<typeof vi.spyOn>;

  /** Configures the app as a fresh page load would find it; `pending` simulates the persisted bit. */
  function load(pending: boolean): void {
    localStorage.clear();
    if (pending) {
      localStorage.setItem(SIGN_OUT_PENDING_KEY, '1');
    }
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    http = TestBed.inject(HttpTestingController);
    replaceState = vi.spyOn(TestBed.inject(Location), 'replaceState').mockImplementation(() => undefined);
    const router = TestBed.inject(Router);
    navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    navigateByUrl = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
  }

  function start(): Promise<void> {
    return runInInjectionContext(TestBed.inject(EnvironmentInjector), () => restoreSessionOnStart());
  }

  function session(): AuthSession {
    return TestBed.inject(AuthSession);
  }

  afterEach(() => {
    // Clean up first, and reset even if verify() fails, so one failure does not leak state into later tests.
    vi.useRealTimers();
    vi.restoreAllMocks();
    localStorage.clear();
    try {
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  describe('with the sign-out bit set', () => {
    it('retries the sign-out (cookie only) instead of refreshing; confirmed → bit removed, "You have signed out"', async () => {
      load(true);
      const started = start();

      http.expectNone(ApiPaths.refresh);
      const logout = http.expectOne(ApiPaths.logout);
      expect(logout.request.withCredentials).toBe(true);
      expect(logout.request.headers.has('Authorization')).toBe(false);
      logout.flush(null, NO_CONTENT);
      await started;

      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
      expect(session().signOutPending()).toBe(false);
      expect(session().isAuthenticated()).toBe(false);
      expect(replaceState).toHaveBeenCalledWith('/login', 'notice=signed-out');
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
    });

    it.each([
      ['offline (status 0)', offline],
      ['503', (req: TestRequest) => req.flush(null, { status: 503, statusText: 'Service Unavailable' })],
    ])('still failing (%s): stays signed out with the unconfirmed notice, never "try again"', async (_l, respond) => {
      load(true);
      const started = start();
      respond(http.expectOne(ApiPaths.logout));
      await started;

      http.expectNone(ApiPaths.refresh);
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe('1');
      expect(session().isAuthenticated()).toBe(false);
      expect(replaceState).toHaveBeenCalledWith('/login', 'notice=signout-unconfirmed');
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
    });

    it('offline start, then the browser comes back online: the sign-out is retried automatically', async () => {
      load(true);
      vi.spyOn(TestBed.inject(Router), 'url', 'get').mockReturnValue('/login?notice=signout-unconfirmed');
      const started = start();
      offline(http.expectOne(ApiPaths.logout));
      await started;
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe('1');

      window.dispatchEvent(new Event('online'));
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await flushMicrotasks();

      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
      expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'signed-out' } });
    });

    it('an online retry that fails again keeps the bit and does not navigate away from another page', async () => {
      load(true);
      const started = start();
      offline(http.expectOne(ApiPaths.logout));
      await started;

      window.dispatchEvent(new Event('online'));
      http.expectOne(ApiPaths.logout).flush(null, { status: 502, statusText: 'Bad Gateway' });
      await flushMicrotasks();

      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe('1');
      expect(navigate).not.toHaveBeenCalled();
    });

    it('an online event during the start-up sign-out sends no second logout', async () => {
      load(true);
      const started = start();
      const startupLogout = http.expectOne(ApiPaths.logout);

      window.dispatchEvent(new Event('online'));
      await flushMicrotasks();
      http.expectNone(ApiPaths.logout);
      expect(session().busy()).toBe('signOut');

      offline(startupLogout);
      await started;
      expect(session().busy()).toBeNull();

      // Afterwards the online retry works as before.
      window.dispatchEvent(new Event('online'));
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await flushMicrotasks();
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
    });

    it('the bit was removed by another tab after a failed start (event missed), then online: no logout', async () => {
      load(true);
      const started = start();
      offline(http.expectOne(ApiPaths.logout));
      await started;
      expect(session().signOutPending()).toBe(true);

      localStorage.removeItem(SIGN_OUT_PENDING_KEY);
      window.dispatchEvent(new Event('online'));
      await flushMicrotasks();

      http.expectNone(ApiPaths.logout);
      expect(session().signOutPending()).toBe(false);
    });

    it('the bit was removed before start-up ran: refreshes, no logout', async () => {
      load(true);
      expect(session().signOutPending()).toBe(true); // read when the session was created
      localStorage.removeItem(SIGN_OUT_PENDING_KEY);

      const started = start();
      http.expectNone(ApiPaths.logout);
      http.expectOne(ApiPaths.refresh).flush(authenticated());
      await started;
      expect(session().isAuthenticated()).toBe(true);
      expect(replaceState).not.toHaveBeenCalled();
    });

    it(`no answer within ${LOGOUT_TIMEOUT_MS} ms counts as unconfirmed; the request is cancelled`, async () => {
      vi.useFakeTimers();
      load(true);
      const started = start();
      const logout = http.expectOne(ApiPaths.logout);

      vi.advanceTimersByTime(LOGOUT_TIMEOUT_MS - 1);
      expect(logout.cancelled).toBe(false);
      vi.advanceTimersByTime(1);
      await started;

      expect(logout.cancelled).toBe(true);
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe('1');
      expect(replaceState).toHaveBeenCalledWith('/login', 'notice=signout-unconfirmed');
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
    });
  });

  describe('without the sign-out bit', () => {
    it('refreshes and never calls logout', async () => {
      load(false);
      const started = start();
      http.expectNone(ApiPaths.logout);
      http.expectOne(ApiPaths.refresh).flush(authenticated());
      await started;
      expect(session().isAuthenticated()).toBe(true);
      expect(replaceState).not.toHaveBeenCalled();
    });

    it('no session (terminal 401): signed out quietly; a known ?notice= from the URL may be shown', async () => {
      load(false);
      const started = start();
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
      await started;
      expect(session().isAuthenticated()).toBe(false);
      expect(session().urlNoticeAllowed()).toBe(true);
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
    });

    it('a temporary failure shows "cannot reach the server"; a ?notice= from the URL is not trusted', async () => {
      load(false);
      const started = start();
      offline(http.expectOne(ApiPaths.refresh));
      await started;
      expect(TestBed.inject(ConnectionProblem).current()?.kind).toBe('restore');
      expect(session().urlNoticeAllowed()).toBe(false);
    });

    it('the online event does nothing when no sign-out is pending', async () => {
      load(false);
      const started = start();
      http.expectOne(ApiPaths.refresh).flush(null, { status: 401, statusText: 'Unauthorized' });
      await started;

      window.dispatchEvent(new Event('online'));
      await flushMicrotasks();
      http.expectNone(ApiPaths.logout);
    });

    describe('slow restore', () => {
      async function slowStart(): Promise<TestRequest> {
        vi.useFakeTimers();
        load(false);
        const started = start();
        const refresh = http.expectOne(ApiPaths.refresh);
        vi.advanceTimersByTime(RESTORE_SOFT_TIMEOUT_MS - 1);
        expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
        vi.advanceTimersByTime(1);
        await started;
        expect(TestBed.inject(ConnectionProblem).current()?.kind).toBe('restore');
        expect(refresh.cancelled).toBe(false);
        expect(session().phase()).toBe('restoring');
        return refresh;
      }

      it(`after ${RESTORE_SOFT_TIMEOUT_MS} ms: "cannot reach"; "Try again" joins the open restore (no second refresh)`, async () => {
        const refresh = await slowStart();
        const retried = session().restore();
        http.expectNone(ApiPaths.refresh);

        refresh.flush(authenticated());
        await expect(retried).resolves.toBe('refreshed');
        expect(session().isAuthenticated()).toBe(true);
      });

      it('a late success adopts the session, dismisses the problem and goes to its retry URL', async () => {
        const refresh = await slowStart();
        refresh.flush(authenticated());

        expect(session().isAuthenticated()).toBe(true);
        expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
        expect(navigateByUrl).toHaveBeenCalledWith('/');
      });

      it(`a late terminal answer dismisses the problem and goes to sign-in`, async () => {
        const refresh = await slowStart();
        respondProblem(refresh, 401, 'invalid_refresh_token');

        expect(session().isAuthenticated()).toBe(false);
        expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
        expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: {} });
      });

      it(`no answer within ${COMMAND_HARD_TIMEOUT_MS} ms: the restore is aborted and "Try again" stays`, async () => {
        const refresh = await slowStart();
        const retried = session().restore();
        vi.advanceTimersByTime(COMMAND_HARD_TIMEOUT_MS - RESTORE_SOFT_TIMEOUT_MS);

        expect(refresh.cancelled).toBe(true);
        await expect(retried).resolves.toBe('unavailable');
        expect(session().phase()).toBe('signed-out');
        expect(TestBed.inject(ConnectionProblem).current()?.kind).toBe('restore');
      });
    });
  });
});
