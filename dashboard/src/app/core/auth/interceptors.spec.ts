import { HttpClient, HttpErrorResponse, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';

import { ApiPaths, AuthApi } from '../api/auth-api';
import {
  NO_CONTENT,
  TEMPORARY_FAILURES,
  TERMINAL_REFRESH_FAILURES,
  USER_B,
  authenticated,
  flushMicrotasks,
  otherTabWritesBit,
  problem,
  signIn,
  signInWithLogin,
} from '../../testing/auth-fixtures';
import { AuthSession } from './auth-session';
import { authInterceptor } from './auth.interceptor';
import { CSRF_HEADER_NAME, CSRF_HEADER_VALUE, csrfInterceptor } from './csrf.interceptor';

const UNAUTHORIZED = { status: 401, statusText: 'Unauthorized' } as const;

describe('HTTP interceptors', () => {
  let client: HttpClient;
  let http: HttpTestingController;
  let session: AuthSession;
  let navigate: ReturnType<typeof vi.spyOn>;
  let navigateByUrl: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    localStorage.clear();
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    client = TestBed.inject(HttpClient);
    http = TestBed.inject(HttpTestingController);
    session = TestBed.inject(AuthSession);
    const router = TestBed.inject(Router);
    navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    navigateByUrl = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
  });

  afterEach(() => {
    // Clean up first, and reset even if verify() fails, so one failure does not leak state into later tests.
    vi.restoreAllMocks();
    localStorage.clear();
    try {
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  describe('CSRF header', () => {
    it.each([
      ApiPaths.register,
      ApiPaths.login,
      ApiPaths.loginMfa,
      ApiPaths.refresh,
      ApiPaths.logout,
      ApiPaths.totpSetup,
      ApiPaths.totpConfirm,
    ])('is sent on %s', (path) => {
      client.post(path, {}).subscribe();
      expect(http.expectOne(path).request.headers.get(CSRF_HEADER_NAME)).toBe(CSRF_HEADER_VALUE);
    });

    it('is not sent outside /api/auth', () => {
      client.get(ApiPaths.me).subscribe();
      client.get('/api/authority-lookalike').subscribe();
      expect(http.expectOne(ApiPaths.me).request.headers.has(CSRF_HEADER_NAME)).toBe(false);
      expect(http.expectOne('/api/authority-lookalike').request.headers.has(CSRF_HEADER_NAME)).toBe(false);
    });
  });

  describe('bearer token', () => {
    it('is attached to data requests from memory while signed in', async () => {
      await signIn(session, http, { accessToken: 'abc' });
      client.get(ApiPaths.me).subscribe();
      expect(http.expectOne(ApiPaths.me).request.headers.get('Authorization')).toBe('Bearer abc');
    });

    it.each([ApiPaths.register, ApiPaths.login, ApiPaths.loginMfa, ApiPaths.refresh])('is not sent to %s', async (path) => {
      await signIn(session, http, { accessToken: 'abc' });
      client.post(path, {}).subscribe();
      expect(http.expectOne(path).request.headers.has('Authorization')).toBe(false);
    });

    it('session commands carry only the bearer the session chose: cookie-only logout has none', async () => {
      await signIn(session, http, { accessToken: 'abc' });
      const api = TestBed.inject(AuthApi);
      api.logout(null).subscribe();
      expect(http.expectOne(ApiPaths.logout).request.headers.has('Authorization')).toBe(false);
      api.logout('captured').subscribe();
      expect(http.expectOne(ApiPaths.logout).request.headers.get('Authorization')).toBe('Bearer captured');
      api.refresh().subscribe();
      expect(http.expectOne(ApiPaths.refresh).request.headers.has('Authorization')).toBe(false);
    });

    it('is not attached while signing out (the logout carries the captured bearer itself)', async () => {
      await signIn(session, http, { accessToken: 'abc' });
      void session.signOut('user');
      client.get('/api/devices').subscribe({ error: () => undefined });
      expect(http.expectOne('/api/devices').request.headers.has('Authorization')).toBe(false);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
    });

    it('is not sent to other origins', async () => {
      await signIn(session, http, { accessToken: 'abc' });
      client.get('https://elsewhere.example/api/me').subscribe();
      expect(http.expectOne('https://elsewhere.example/api/me').request.headers.has('Authorization')).toBe(false);
    });
  });

  describe('401 handling (data requests)', () => {
    it('refreshes once and retries with the new token', async () => {
      await signIn(session, http, { accessToken: 'old' });
      let body: unknown;
      client.get(ApiPaths.me).subscribe((b) => (body = b));

      const unauthorized = problem(401, 'unauthorized');
      http.expectOne(ApiPaths.me).flush(unauthorized.body, unauthorized.opts);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'new' }));
      await flushMicrotasks();

      const retry = http.expectOne(ApiPaths.me);
      expect(retry.request.headers.get('Authorization')).toBe('Bearer new');
      retry.flush({ ok: true });
      expect(body).toEqual({ ok: true });
    });

    it('shares a single in-flight refresh between parallel 401s', async () => {
      await signIn(session, http, { accessToken: 'old' });
      client.get('/api/one').subscribe();
      client.get('/api/two').subscribe();

      http.expectOne('/api/one').flush(null, UNAUTHORIZED);
      http.expectOne('/api/two').flush(null, UNAUTHORIZED);

      const refreshes = http.match(ApiPaths.refresh);
      expect(refreshes.length).toBe(1);
      refreshes[0].flush(authenticated({ accessToken: 'new' }));
      await flushMicrotasks();

      expect(http.expectOne('/api/one').request.headers.get('Authorization')).toBe('Bearer new');
      expect(http.expectOne('/api/two').request.headers.get('Authorization')).toBe('Bearer new');
    });

    it('does not loop: a second 401 after the retry is returned to the caller', async () => {
      await signIn(session, http, { accessToken: 'old' });
      let status: number | undefined;
      client.get(ApiPaths.me).subscribe({ error: (e: HttpErrorResponse) => (status = e.status) });

      http.expectOne(ApiPaths.me).flush(null, UNAUTHORIZED);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'new' }));
      await flushMicrotasks();
      http.expectOne(ApiPaths.me).flush(null, UNAUTHORIZED);

      http.expectNone(ApiPaths.refresh);
      expect(status).toBe(401);
    });

    it.each(TERMINAL_REFRESH_FAILURES)(
      'refresh answered %s: the session ends and the runner navigates once (session-ended)',
      async (_label, respond) => {
        await signIn(session, http, { accessToken: 'old' });
        let failed = false;
        client.get(ApiPaths.me).subscribe({ error: () => (failed = true) });

        http.expectOne(ApiPaths.me).flush(null, UNAUTHORIZED);
        respond(http.expectOne(ApiPaths.refresh));
        await flushMicrotasks();

        expect(failed).toBe(true);
        expect(session.isAuthenticated()).toBe(false);
        expect(navigate).toHaveBeenCalledTimes(1);
        expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'session-ended' } });
        expect(navigateByUrl).not.toHaveBeenCalled();
      },
    );

    it.each(TEMPORARY_FAILURES)(
      'refresh failed temporarily (%s): returns the original 401, keeps the session, does not navigate',
      async (_label, respond) => {
        await signIn(session, http, { accessToken: 'old' });
        let error: HttpErrorResponse | undefined;
        client.get(ApiPaths.me).subscribe({ error: (e: HttpErrorResponse) => (error = e) });

        http.expectOne(ApiPaths.me).flush(null, UNAUTHORIZED);
        respond(http.expectOne(ApiPaths.refresh));
        await flushMicrotasks();

        expect(error?.status).toBe(401);
        expect(error?.url).toBe(ApiPaths.me);
        expect(session.isAuthenticated()).toBe(true);
        expect(session.accessToken()).toBe('old');
        expect(navigate).not.toHaveBeenCalled();
        http.expectNone(ApiPaths.me);
      },
    );

    it('a 401 for an older token, after a refresh already produced a newer one, retries once without refreshing', async () => {
      await signIn(session, http, { accessToken: 'old' });
      let body: unknown;
      client.get(ApiPaths.me).subscribe((b) => (body = b));
      const first = http.expectOne(ApiPaths.me);
      expect(first.request.headers.get('Authorization')).toBe('Bearer old');

      // Another call's refresh finished while this request was in flight.
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'newer' }));
      await refreshed;
      first.flush(null, UNAUTHORIZED);

      http.expectNone(ApiPaths.refresh);
      const retry = http.expectOne(ApiPaths.me);
      expect(retry.request.headers.get('Authorization')).toBe('Bearer newer');
      retry.flush({ ok: true });
      expect(body).toEqual({ ok: true });
    });

    it('a sign-out during the refresh: no retry, no navigation from here, the late token is dropped', async () => {
      await signIn(session, http, { accessToken: 'old' });
      let failed = false;
      client.get(ApiPaths.me).subscribe({ error: () => (failed = true) });
      http.expectOne(ApiPaths.me).flush(null, UNAUTHORIZED);
      const refresh = http.expectOne(ApiPaths.refresh);

      const signedOut = session.signOut('user');
      expect(refresh.cancelled).toBe(true);
      await flushMicrotasks();
      expect(failed).toBe(true);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await signedOut;

      expect(session.accessToken()).toBeNull();
      expect(navigateByUrl).not.toHaveBeenCalled();
      http.expectNone(ApiPaths.me);
    });

    describe('a late 401 after the session phase changed (I3)', () => {
      it.each([
        ['confirmed (204)', 204, 'No Content'],
        ['unconfirmed (503)', 503, 'Service Unavailable'],
      ] as const)('sign-out %s while /api/me is in flight: no refresh, no retry, no navigation', async (_l, status, statusText) => {
        await signIn(session, http, { accessToken: 'a-token' });
        let error: HttpErrorResponse | undefined;
        client.get(ApiPaths.me).subscribe({ error: (e: HttpErrorResponse) => (error = e) });
        const inFlight = http.expectOne(ApiPaths.me);

        const signedOut = session.signOut('user');
        http.expectOne(ApiPaths.logout).flush(null, { status, statusText });
        await signedOut;
        const navigations = navigate.mock.calls.length;
        inFlight.flush(null, UNAUTHORIZED);

        http.expectNone(ApiPaths.refresh);
        http.expectNone(ApiPaths.me);
        expect(error?.status).toBe(401);
        expect(session.isAuthenticated()).toBe(false);
        expect(navigate.mock.calls.length).toBe(navigations);
        expect(navigateByUrl).not.toHaveBeenCalled();
      });

      it("sign out A, sign in B, then A's request gets a 401: it is not resent with B's token", async () => {
        await signInWithLogin(session, http, 'a@example.test', { accessToken: 'a-token' });
        let error: HttpErrorResponse | undefined;
        client.get('/api/devices').subscribe({ error: (e: HttpErrorResponse) => (error = e) });
        const fromA = http.expectOne('/api/devices');
        expect(fromA.request.headers.get('Authorization')).toBe('Bearer a-token');

        const signedOut = session.signOut('user');
        http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
        await signedOut;
        await signInWithLogin(session, http, 'b@example.test', { accessToken: 'b-token', userId: USER_B });
        fromA.flush(null, UNAUTHORIZED);

        http.expectNone('/api/devices');
        http.expectNone(ApiPaths.refresh);
        expect(error?.status).toBe(401);
        expect(session.accessToken()).toBe('b-token');
      });

      it('a bare 401 answered while the sign-out is in flight: no refresh, no navigation', async () => {
        await signIn(session, http, { accessToken: 'a-token' });
        client.get('/api/devices').subscribe({ error: () => undefined });
        const inFlight = http.expectOne('/api/devices');

        const signedOut = session.signOut('user');
        const logout = http.expectOne(ApiPaths.logout);
        const navigations = navigate.mock.calls.length;
        inFlight.flush(null, UNAUTHORIZED);

        http.expectNone(ApiPaths.refresh);
        http.expectNone('/api/devices');
        expect(navigate.mock.calls.length).toBe(navigations);
        logout.flush(null, NO_CONTENT);
        await signedOut;
      });

      it('another tab signed this tab out while a request was in flight: its 401 is not refreshed', async () => {
        await signIn(session, http, { accessToken: 'a-token' });
        client.get('/api/devices').subscribe({ error: () => undefined });
        const inFlight = http.expectOne('/api/devices');
        otherTabWritesBit('1');
        inFlight.flush(null, UNAUTHORIZED);
        http.expectNone(ApiPaths.refresh);
        http.expectNone(ApiPaths.logout);
      });

      it('a late 403 mfa_required after sign-out does not navigate to enrollment', async () => {
        await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: false });
        client.get('/api/devices').subscribe({ error: () => undefined });
        const inFlight = http.expectOne('/api/devices');
        session.endLocally('session-ended');
        const forbidden = problem(403, 'mfa_required');
        inFlight.flush(forbidden.body, forbidden.opts);

        expect(navigateByUrl).not.toHaveBeenCalled();
      });
    });

    describe('errors of session commands are never refreshed or routed by the interceptor', () => {
      it.each([
        ['a bare 401', 401, null],
        ['403 mfa_required', 403, 'mfa_required'],
        ['401 unauthorized', 401, 'unauthorized'],
      ] as const)('the logout request answers %s: no refresh, no /enroll; the sign-out ends unconfirmed', async (_l, status, code) => {
        await signIn(session, http, { accessToken: 'a-token', mfaEnrollmentRequired: false });
        const signedOut = session.signOut('user');
        const logout = http.expectOne(ApiPaths.logout);
        expect(logout.request.headers.get('Authorization')).toBe('Bearer a-token');
        if (code) {
          const p = problem(status, code);
          logout.flush(p.body, p.opts);
        } else {
          logout.flush(null, { status, statusText: 'Error' });
        }

        await expect(signedOut).resolves.toBe('unconfirmed');
        http.expectNone(ApiPaths.refresh);
        expect(navigateByUrl).not.toHaveBeenCalled();
        expect(session.isAuthenticated()).toBe(false);
      });

      it('a refresh request answering 401 is not refreshed again by the interceptor', async () => {
        await signIn(session, http);
        const refreshed = session.refresh(session.epoch, session.tokenVersion);
        http.expectOne(ApiPaths.refresh).flush(null, UNAUTHORIZED);
        await expect(refreshed).resolves.toBe('ended');
        http.expectNone(ApiPaths.refresh);
      });
    });

    it('leaves endpoint-specific 401 codes to the caller (no refresh)', async () => {
      await signIn(session, http, { accessToken: 'abc' });
      let code: string | undefined;
      client.post(ApiPaths.totpSetup, { currentPassword: 'x' }).subscribe({
        error: (e: { error: { code: string } }) => (code = e.error.code),
      });
      const wrong = problem(401, 'invalid_credentials');
      http.expectOne(ApiPaths.totpSetup).flush(wrong.body, wrong.opts);
      http.expectNone(ApiPaths.refresh);
      expect(code).toBe('invalid_credentials');
    });

    it('does not refresh when no token was sent (signed out)', () => {
      client.get(ApiPaths.me).subscribe({ error: () => undefined });
      http.expectOne(ApiPaths.me).flush(null, UNAUTHORIZED);
      http.expectNone(ApiPaths.refresh);
    });
  });

  describe('403 mfa_required', () => {
    it('routes to enrollment and marks enrollment as required', async () => {
      await signIn(session, http, { mfaEnrollmentRequired: false, mfaSatisfied: false });
      let failed = false;
      client.get('/api/devices').subscribe({ error: () => (failed = true) });

      const forbidden = problem(403, 'mfa_required');
      http.expectOne('/api/devices').flush(forbidden.body, forbidden.opts);

      expect(failed).toBe(true);
      expect(session.mfaEnrollmentRequired()).toBe(true);
      expect(navigateByUrl).toHaveBeenCalledWith('/enroll');
    });

    it('does not route on other 403 codes', async () => {
      await signIn(session, http);
      client.get('/api/devices').subscribe({ error: () => undefined });
      const csrf = problem(403, 'csrf_header_missing');
      http.expectOne('/api/devices').flush(csrf.body, csrf.opts);
      expect(navigateByUrl).not.toHaveBeenCalled();
    });
  });
});
