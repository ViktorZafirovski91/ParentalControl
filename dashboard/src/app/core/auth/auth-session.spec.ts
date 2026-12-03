import { Location } from '@angular/common';
import { HttpErrorResponse, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { ErrorHandler, Provider } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { EMPTY } from 'rxjs';

import { ApiPaths, AuthApi } from '../api/auth-api';
import {
  NO_CONTENT,
  TEMPORARY_FAILURES,
  TERMINAL_REFRESH_FAILURES,
  USER_A,
  USER_B,
  authenticated,
  enrolled,
  expectOnlySignOutPendingFlagInStorage,
  me,
  otherTabWritesBit,
  respondProblem,
  signIn,
  signInWithLogin,
} from '../../testing/auth-fixtures';
import { SafeErrorHandler } from '../safe-error-handler';
import { AuthSession, ConfirmResult, LogoutOutcome, RefreshOutcome, SESSION_EXCLUSIVE } from './auth-session';
import { authInterceptor } from './auth.interceptor';
import { ConnectionProblem } from './connection-problem';
import { csrfInterceptor } from './csrf.interceptor';
import {
  COMMAND_HARD_TIMEOUT_MS,
  MachineEvent,
  SIGNOUT_WRITER_WAIT_MS,
  SUPERSEDED_RETRY_DELAY_MS,
} from './session-machine';
import { SIGN_OUT_PENDING_KEY } from './sign-out-pending';

/**
 * Runner tests (ADR-0008 test plan): the AuthSession facade over the session machine, with real HTTP plumbing
 * (HttpTestingController), real storage and storage events. Another tab is simulated by writing localStorage and
 * dispatching the `storage` event this window would receive.
 */
describe('AuthSession (runner)', () => {
  let session: AuthSession;
  let http: HttpTestingController;
  let navigate: ReturnType<typeof vi.spyOn>;

  function configure(extra: Provider[] = []): void {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
        provideHttpClientTesting(),
        ...extra,
      ],
    });
    session = TestBed.inject(AuthSession);
    http = TestBed.inject(HttpTestingController);
    const router = TestBed.inject(Router);
    navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
  }

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    configure();
  });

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

  function bitStored(): string | null {
    return localStorage.getItem(SIGN_OUT_PENDING_KEY);
  }

  /** Signed in with an enrollment pending, and a confirm in flight. */
  async function confirmInFlight(): Promise<{ confirm: TestRequest; result: Promise<ConfirmResult> }> {
    await signIn(session, http, { accessToken: 'pre-enrollment-token' });
    const result = session.confirmEnrollment('123456');
    const confirm = http.expectOne(ApiPaths.totpConfirm);
    expect(confirm.request.headers.get('Authorization')).toBe('Bearer pre-enrollment-token');
    return { confirm, result };
  }

  /** A fresh runner with `extra` providers (the previous one is destroyed). */
  function reconfigure(extra: Provider[]): void {
    TestBed.resetTestingModule();
    configure(extra);
  }

  /** The machine throws once, on the next event that matches `when` (a bug no command sequence reaches). */
  function failStepOn(when: (event: MachineEvent) => boolean): void {
    const real = session['reducer'];
    session['reducer'] = (model, event) => {
      if (when(event)) {
        session['reducer'] = real;
        throw new Error('session machine bug (test)');
      }
      return real(model, event);
    };
  }

  /** The machine throws on an event that carries no answer and no timer (it fails "out of the blue"). */
  function makeStepThrow(): void {
    failStepOn((event) => event.type === 'markEnrollmentRequired');
    session.markEnrollmentRequired(session.epoch);
  }

  /** Nothing is left open or half-delivered in the runner. */
  function expectNoLeftovers(open: number): void {
    expect(session['requests'].size).toBe(open);
    expect(session['settling'].size).toBe(0);
  }

  function expectCookieOnlyLogout(): TestRequest {
    const logout = http.expectOne(ApiPaths.logout);
    expect(logout.request.headers.has('Authorization')).toBe(false);
    expect(logout.request.withCredentials).toBe(true);
    return logout;
  }

  describe('memory-only session and storage', () => {
    it('keeps the access token in memory only (no Web Storage, no JS cookie)', async () => {
      const setItem = vi.spyOn(Storage.prototype, 'setItem');
      await signIn(session, http, { accessToken: 'secret-token-value' });

      expect(session.accessToken()).toBe('secret-token-value');
      expect(session.isAuthenticated()).toBe(true);
      expect(session.userId()).toBe(USER_A);
      expect(setItem).not.toHaveBeenCalled();
      expect(localStorage.length + sessionStorage.length).toBe(0);
      expect(document.cookie).not.toContain('secret-token-value');
    });

    it('an unconfirmed sign-out persists only the bit ("fs.signout-pending" = "1"): no token, email or id', async () => {
      const setItem = vi.spyOn(Storage.prototype, 'setItem');
      await signInWithLogin(session, http, 'parent@example.test', { accessToken: 'secret-token-value' });
      session.loadMe().subscribe();
      http.expectOne(ApiPaths.me).flush(me());

      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, { status: 500, statusText: 'Server Error' });
      await expect(signedOut).resolves.toBe('unconfirmed');

      expect(setItem).toHaveBeenCalledTimes(1);
      expectOnlySignOutPendingFlagInStorage(setItem.mock.calls);
      expect(bitStored()).toBe('1');
      const stored = `${localStorage.getItem(SIGN_OUT_PENDING_KEY)};${document.cookie}`;
      for (const secretOrPersonal of ['secret-token-value', 'parent@example.test', USER_A, me().family.id]) {
        expect(stored).not.toContain(secretOrPersonal);
      }
    });

    it('userId is never written to the URL: navigation carries only the notice key', async () => {
      await signIn(session, http);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await signedOut;
      expect(JSON.stringify(navigate.mock.calls)).not.toContain(USER_A);
    });

    it('keeps the email typed at sign-in for the enrollment form, and forgets it when signed out', async () => {
      await signInWithLogin(session, http, 'parent@example.test');
      expect(session.accountEmail()).toBe('parent@example.test');
      session.endLocally('session-ended');
      expect(session.accountEmail()).toBeNull();
    });
  });

  describe('refresh', () => {
    it('single-flights concurrent refreshes into one request', async () => {
      await signIn(session, http, { accessToken: 'old' });
      const epoch = session.epoch;
      const version = session.tokenVersion;
      const results = Promise.all([0, 1, 2].map(() => session.refresh(epoch, version)));

      const requests = http.match(ApiPaths.refresh);
      expect(requests.length).toBe(1);
      expect(requests[0].request.withCredentials).toBe(true);
      expect(requests[0].request.headers.get('X-Requested-With')).toBe('fs-dashboard');
      expect(requests[0].request.headers.has('Authorization')).toBe(false);
      requests[0].flush(authenticated({ accessToken: 'rotated' }));

      await expect(results).resolves.toEqual(['refreshed', 'refreshed', 'refreshed']);
      expect(session.accessToken()).toBe('rotated');
      // Same parent: the epoch does not change on a refresh, so in-flight data requests stay valid.
      expect(session.epoch).toBe(epoch);
      expect(session.tokenVersion).toBe(version + 1);
    });

    it('a refresh asked for an older token version sends nothing: a newer token already exists', async () => {
      await signIn(session, http);
      const stale = session.tokenVersion;
      const first = session.refresh(session.epoch, stale);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'newer' }));
      await first;

      await expect(session.refresh(session.epoch, stale)).resolves.toBe('refreshed');
      http.expectNone(ApiPaths.refresh);
    });

    it('a refresh for an older epoch is discarded and sends nothing', async () => {
      await signIn(session, http);
      const oldEpoch = session.epoch;
      session.endLocally('session-ended');
      await signIn(session, http);

      await expect(session.refresh(oldEpoch, 1)).resolves.toBe('discarded');
      http.expectNone(ApiPaths.refresh);
    });

    it.each(TERMINAL_REFRESH_FAILURES)('answered %s: signed out with session-ended, one navigation', async (_l, respond) => {
      await signIn(session, http);
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      respond(http.expectOne(ApiPaths.refresh));

      await expect(refreshed).resolves.toBe('ended');
      expect(session.isAuthenticated()).toBe(false);
      expect(session.accessToken()).toBeNull();
      expect(session.notice()).toBe('session-ended');
      expect(navigate).toHaveBeenCalledTimes(1);
      expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'session-ended' } });
      http.expectNone(ApiPaths.logout);
    });

    it.each(TEMPORARY_FAILURES)('failed temporarily (%s): the session is kept (I4)', async (_l, respond) => {
      await signIn(session, http, { accessToken: 'mine' });
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      respond(http.expectOne(ApiPaths.refresh));

      await expect(refreshed).resolves.toBe('unavailable');
      expect(session.accessToken()).toBe('mine');
      expect(navigate).not.toHaveBeenCalled();
    });

    it(`superseded: one retry after ${SUPERSEDED_RETRY_DELAY_MS} ms inside the same command`, async () => {
      vi.useFakeTimers();
      await signIn(session, http);
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'refresh_token_superseded');
      http.expectNone(ApiPaths.refresh);

      vi.advanceTimersByTime(SUPERSEDED_RETRY_DELAY_MS);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'after-retry' }));
      await expect(refreshed).resolves.toBe('refreshed');
      expect(session.accessToken()).toBe('after-retry');
    });

    it('F3: a refresh that answers for another parent drops the token, says other-account, sends no logout', async () => {
      await signIn(session, http, { accessToken: 'a-token' });
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'b-token', userId: USER_B }));

      await expect(refreshed).resolves.toBe('ended');
      expect(session.isAuthenticated()).toBe(false);
      expect(session.accessToken()).toBeNull();
      expect(session.userId()).toBeNull();
      expect(session.notice()).toBe('other-account');
      expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'other-account' } });
      // The cookie belongs to the other parent's live session in another tab: not ours to end.
      http.expectNone(ApiPaths.logout);
      expect(bitStored()).toBeNull();
    });

    it.each([
      ['upper case', 'ABCDEF01-0000-0000-0000-000000000001'],
      ['braced', `{${USER_A}}`],
      ['missing', undefined],
      ['a number', 42],
    ])('userId %s in a refresh answer is never adopted (counted temporary)', async (_l, userId) => {
      await signIn(session, http, { accessToken: 'mine' });
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      http.expectOne(ApiPaths.refresh).flush({ ...authenticated({ accessToken: 'other' }), userId });

      await expect(refreshed).resolves.toBe('unavailable');
      expect(session.accessToken()).toBe('mine');
    });
  });

  describe('restore and sign-in', () => {
    it.each([
      ['upper case', 'AAAAAAAA-0000-0000-0000-000000000001'],
      ['malformed', 'not-a-guid'],
    ])('restore with a %s userId: not adopted, unavailable', async (_l, userId) => {
      const restored = session.restore();
      http.expectOne(ApiPaths.refresh).flush(authenticated({ userId }));
      await expect(restored).resolves.toBe('unavailable');
      expect(session.isAuthenticated()).toBe(false);
    });

    it('login with a malformed userId is a generic error; nothing is adopted and the bit is kept', async () => {
      otherTabWritesBit('1');
      const result = session.login({ email: 'a@example.test', password: 'x' });
      http.expectOne(ApiPaths.login).flush(authenticated({ userId: 'NOT-A-GUID' }));
      const outcome = await result;
      expect(outcome.kind).toBe('error');
      expect(session.isAuthenticated()).toBe(false);
      expect(bitStored()).toBe('1');
    });

    it('an explicit sign-in clears the bit (the server revoked the replaced session); mfa_required does not', async () => {
      otherTabWritesBit('1');
      const challenge = session.login({ email: 'a@example.test', password: 'x' });
      http.expectOne(ApiPaths.login).flush({
        status: 'mfa_required',
        mfaToken: 'challenge',
        mfaTokenExpiresAt: '2026-12-01T12:05:00Z',
        methods: ['totp'],
      });
      expect((await challenge).kind).toBe('mfa-required');
      expect(bitStored()).toBe('1');

      await signInWithLogin(session, http, 'a@example.test');
      expect(bitStored()).toBeNull();
      expect(session.signOutPending()).toBe(false);
    });

    it('login while signed in is rejected without a request', async () => {
      await signIn(session, http);
      await expect(session.login({ email: 'a', password: 'b' })).resolves.toEqual({
        kind: 'rejected',
        reason: 'already-signed-in',
      });
      http.expectNone(ApiPaths.login);
    });
  });

  describe('sign-out', () => {
    it('confirmed: bit set first, logout with the captured bearer, then bit cleared and "You have signed out"', async () => {
      await signIn(session, http, { accessToken: 'a-token' });
      const signedOut = session.signOut('user');

      expect(session.phase()).toBe('signing-out');
      expect(session.isAuthenticated()).toBe(false);
      expect(session.accessToken()).toBeNull();
      expect(bitStored()).toBe('1');
      expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: {} });
      const logout = http.expectOne(ApiPaths.logout);
      expect(logout.request.headers.get('Authorization')).toBe('Bearer a-token');
      expect(logout.request.withCredentials).toBe(true);
      logout.flush(null, NO_CONTENT);

      await expect(signedOut).resolves.toBe('confirmed');
      expect(bitStored()).toBeNull();
      expect(session.notice()).toBe('signed-out');
      expect(navigate).toHaveBeenLastCalledWith(['/login'], { queryParams: { notice: 'signed-out' } });
    });

    it.each(TEMPORARY_FAILURES)('not confirmed (%s): signout-unconfirmed, the bit stays set', async (_l, respond) => {
      await signIn(session, http);
      const signedOut = session.signOut('user');
      respond(http.expectOne(ApiPaths.logout));

      await expect(signedOut).resolves.toBe('unconfirmed');
      expect(bitStored()).toBe('1');
      expect(session.notice()).toBe('signout-unconfirmed');
      // A silent restore must not sign the parent back in.
      await expect(session.restore()).resolves.toBe('ended');
      http.expectNone(ApiPaths.refresh);
    });

    it('double-click: one logout request; both callers get the outcome', async () => {
      await signIn(session, http);
      const first = session.signOut('user');
      const second = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await expect(Promise.all([first, second])).resolves.toEqual(['confirmed', 'confirmed']);
    });

    it('effect order: the bit is written before the running refresh is aborted and before the logout request', async () => {
      await signIn(session, http);
      void session.refresh(session.epoch, session.tokenVersion);
      const refresh = http.expectOne(ApiPaths.refresh);
      const logoutCalls = vi.spyOn(TestBed.inject(AuthApi), 'logout');
      const seenAtWrite: { refreshCancelled: boolean; logouts: number }[] = [];
      const original = Storage.prototype.setItem;
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (this: Storage, key: string, value: string) {
        seenAtWrite.push({ refreshCancelled: refresh.cancelled, logouts: logoutCalls.mock.calls.length });
        original.call(this, key, value);
      });

      void session.signOut('user');

      expect(seenAtWrite).toEqual([{ refreshCancelled: false, logouts: 0 }]);
      // Rotation-only requests are aborted on preemption: a late rotated cookie belongs to the revoked session.
      expect(refresh.cancelled).toBe(true);
      expect(logoutCalls).toHaveBeenCalledTimes(1);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
    });

    it('F2: a "Try signing out again" queued behind a sign-in finds the parent signed in and does nothing', async () => {
      otherTabWritesBit('1');
      const login = session.login({ email: 'a@example.test', password: 'x' });
      const retry = session.signOut('retry');
      http.expectOne(ApiPaths.login).flush(authenticated());

      expect((await login).kind).toBe('signed-in');
      await expect(retry).resolves.toBeNull();
      http.expectNone(ApiPaths.logout);
      expect(session.isAuthenticated()).toBe(true);
    });

    it('F2: a sign-in while signing out is rejected busy, with no request', async () => {
      await signIn(session, http);
      void session.signOut('user');
      const logout = http.expectOne(ApiPaths.logout);

      await expect(session.login({ email: 'a', password: 'b' })).resolves.toEqual({ kind: 'rejected', reason: 'busy' });
      await expect(session.register({ email: 'a', password: 'b' })).resolves.toEqual({
        kind: 'rejected',
        reason: 'busy',
      });
      http.expectNone(ApiPaths.login);
      http.expectNone(ApiPaths.register);
      logout.flush(null, NO_CONTENT);
    });

    it('F4: a sign-out cancels the superseded-retry timer: no second refresh', async () => {
      vi.useFakeTimers();
      await signIn(session, http);
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'refresh_token_superseded');

      const signedOut = session.signOut('user');
      await expect(refreshed).resolves.toBe('discarded');
      vi.advanceTimersByTime(SUPERSEDED_RETRY_DELAY_MS * 10);
      http.expectNone(ApiPaths.refresh);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await expect(signedOut).resolves.toBe('confirmed');
    });

    it("F5: this tab's logout fails after another tab cleared the bit: the bit stays clear, no warning", async () => {
      await signIn(session, http);
      const signedOut = session.signOut('user');
      otherTabWritesBit(null); // another tab confirmed a sign-out, or signed in
      http.expectOne(ApiPaths.logout).flush(null, { status: 503, statusText: 'Service Unavailable' });

      await expect(signedOut).resolves.toBe('unconfirmed');
      expect(bitStored()).toBeNull();
      expect(session.signOutPending()).toBe(false);
      // This tab claims nothing: neither "signed out" nor "could not confirm".
      expect(session.notice()).toBeNull();
    });

    it('rule 5.3 (c): a 2xx logout after another tab cleared the bit does not claim "You have signed out"', async () => {
      await signIn(session, http);
      const signedOut = session.signOut('user');
      otherTabWritesBit(null);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);

      await expect(signedOut).resolves.toBe('unconfirmed');
      expect(session.notice()).toBeNull();
      expect(bitStored()).toBeNull();
    });

    it('an external clear after an unconfirmed sign-out removes the warning and never shows "signed out"', async () => {
      await signIn(session, http);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, { status: 503, statusText: 'Service Unavailable' });
      await signedOut;
      expect(session.notice()).toBe('signout-unconfirmed');

      otherTabWritesBit(null);
      expect(session.notice()).toBeNull();
    });

    it('a storage event with key null (storage cleared in another tab) counts as a removal of the bit', async () => {
      await signIn(session, http);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, { status: 503, statusText: 'Service Unavailable' });
      await signedOut;

      localStorage.clear();
      window.dispatchEvent(new StorageEvent('storage', { key: null }));
      expect(session.signOutPending()).toBe(false);
      expect(session.notice()).toBeNull();
    });

    it('L1: an unconfirmed sign-out, then a confirmed retry: the bit is cleared (no deferred clear exists)', async () => {
      await signIn(session, http);
      const first = session.signOut('user');
      http.expectOne(ApiPaths.logout).error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });
      await expect(first).resolves.toBe('unconfirmed');

      const retry = session.signOut('retry');
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      await expect(retry).resolves.toBe('confirmed');
      expect(bitStored()).toBeNull();
      expect(session.notice()).toBe('signed-out');
    });

    it('another tab starts a sign-out while this tab is signed in: signed out locally, no request', async () => {
      await signIn(session, http);
      otherTabWritesBit('1');

      expect(session.isAuthenticated()).toBe(false);
      expect(navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'signed-out-elsewhere' } });
      http.expectNone(ApiPaths.logout);
      // While the other tab's logout is pending the bit decides ("could not confirm"); then this tab's own notice.
      expect(session.notice()).toBe('signout-unconfirmed');
      otherTabWritesBit(null);
      expect(session.notice()).toBe('signed-out-elsewhere');
    });

    it('a bit set by another tab is seen before a queued command runs, even if its event was missed', async () => {
      await signIn(session, http);
      localStorage.setItem(SIGN_OUT_PENDING_KEY, '1'); // no storage event
      await expect(session.refresh(session.epoch, session.tokenVersion)).resolves.toBe('discarded');
      http.expectNone(ApiPaths.refresh);
      expect(session.isAuthenticated()).toBe(false);
    });
  });

  describe('confirm and the detached request (rule 5.2, 5.3)', () => {
    it('confirm succeeds: adopts the new MFA session (same epoch); codes passed through, never stored', async () => {
      const { confirm, result } = await confirmInFlight();
      const epoch = session.epoch;
      confirm.flush(enrolled({ recoveryCodes: ['CODE-ONE', 'CODE-TWO'] }));

      await expect(result).resolves.toEqual({ kind: 'enrolled', recoveryCodes: ['CODE-ONE', 'CODE-TWO'] });
      expect(session.accessToken()).toBe('mfa-session-token');
      expect(session.mfaSatisfied()).toBe(true);
      expect(session.epoch).toBe(epoch);
      expect(JSON.stringify(session['model'])).not.toContain('CODE-ONE');
    });

    it('confirm answered with a bare 401: refreshes inside the command, then retries once with the new token', async () => {
      const { confirm, result } = await confirmInFlight();
      confirm.flush(null, { status: 401, statusText: 'Unauthorized' });
      http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'fresh' }));
      const retry = http.expectOne(ApiPaths.totpConfirm);
      expect(retry.request.headers.get('Authorization')).toBe('Bearer fresh');
      retry.flush(enrolled());

      expect((await result).kind).toBe('enrolled');
    });

    it('confirm answered for another parent: never adopted; integrity sign-out with a cookie-only logout', async () => {
      const { confirm, result } = await confirmInFlight();
      confirm.flush(enrolled({ userId: USER_B }));

      await expect(result).resolves.toEqual({ kind: 'superseded' });
      expect(session.accessToken()).toBeNull();
      expect(bitStored()).toBe('1');
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      expect(bitStored()).toBeNull();
    });

    describe.each([
      ['the confirm answers after the first logout', 'logout-first'],
      ['the confirm answers before the first logout', 'confirm-first'],
    ] as const)('F1: sign-out during a confirm (%s)', (_label, order) => {
      it('the confirm is detached, not cancelled; "signed out" only after the second, cookie-only logout', async () => {
        const { confirm, result } = await confirmInFlight();
        const setItem = vi.spyOn(Storage.prototype, 'setItem');
        const logoutCalls = vi.spyOn(TestBed.inject(AuthApi), 'logout');

        const signedOut = session.signOut('user');
        await expect(result).resolves.toEqual({ kind: 'superseded' });
        expect(confirm.cancelled).toBe(false);
        expect(session.detachedOpen()).toBe(true);
        expect(setItem.mock.invocationCallOrder[0]).toBeLessThan(logoutCalls.mock.invocationCallOrder[0]);
        const first = http.expectOne(ApiPaths.logout);
        expect(first.request.headers.get('Authorization')).toBe('Bearer pre-enrollment-token');

        if (order === 'logout-first') {
          first.flush(null, NO_CONTENT);
          http.expectNone(ApiPaths.logout); // waits for the detached confirm
          expect(session.phase()).toBe('signing-out');
          confirm.flush(enrolled());
        } else {
          confirm.flush(enrolled());
          http.expectNone(ApiPaths.logout); // the first logout is still in flight
          first.flush(null, NO_CONTENT);
        }
        // The confirm's new session is never adopted; a cookie-only logout is sent after its settlement.
        expect(session.accessToken()).toBeNull();
        expect(session.phase()).toBe('signing-out');
        expect(session.notice()).toBeNull();
        expectCookieOnlyLogout().flush(null, NO_CONTENT);

        await expect(signedOut).resolves.toBe('confirmed');
        expect(session.notice()).toBe('signed-out');
        expect(session.detachedOpen()).toBe(false);
        expect(bitStored()).toBeNull();
      });
    });

    it('a confirm asked for after the sign-out click is rejected and sends nothing', async () => {
      await signIn(session, http);
      void session.signOut('user');
      await expect(session.confirmEnrollment('123456')).resolves.toEqual({ kind: 'rejected', reason: 'discarded' });
      http.expectNone(ApiPaths.totpConfirm);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
    });

    it('the detached confirm answers 400: no second logout; "signed out" after the first 204', async () => {
      const { confirm } = await confirmInFlight();
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      respondProblem(confirm, 400, 'invalid_mfa_code');

      await expect(signedOut).resolves.toBe('confirmed');
      http.expectNone(ApiPaths.logout);
      expect(session.notice()).toBe('signed-out');
    });

    it(`the detached confirm is still open after ${SIGNOUT_WRITER_WAIT_MS} ms: aborted, signout-unconfirmed, bit kept`, async () => {
      vi.useFakeTimers();
      const { confirm } = await confirmInFlight();
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);

      vi.advanceTimersByTime(SIGNOUT_WRITER_WAIT_MS - 1);
      expect(confirm.cancelled).toBe(false);
      vi.advanceTimersByTime(1);
      expect(confirm.cancelled).toBe(true);
      // Its cookie may have been stored: the cookie-only logout is sent, but the ending can never be "signed out".
      expect(session.detachedOpen()).toBe(false);
      expectCookieOnlyLogout().flush(null, NO_CONTENT);

      await expect(signedOut).resolves.toBe('unconfirmed');
      expect(bitStored()).toBe('1');
      expect(session.notice()).toBe('signout-unconfirmed');
    });

    it('a detached confirm aborted by its own hard timeout counts the same (possibly-cookie, aborted)', async () => {
      vi.useFakeTimers();
      const { confirm } = await confirmInFlight();
      vi.advanceTimersByTime(20_000); // the confirm has 10 s of its 30 s left
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);

      vi.advanceTimersByTime(10_000);
      expect(confirm.cancelled).toBe(true);
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      await expect(signedOut).resolves.toBe('unconfirmed');
      expect(bitStored()).toBe('1');
    });

    it('another tab signs out during a confirm; the confirm answers 200 later → integrity sign-out', async () => {
      const { confirm, result } = await confirmInFlight();
      otherTabWritesBit('1');
      await expect(result).resolves.toEqual({ kind: 'superseded' });
      expect(session.phase()).toBe('signed-out');
      expect(confirm.cancelled).toBe(false);
      http.expectNone(ApiPaths.logout);

      confirm.flush(enrolled());
      expect(session.phase()).toBe('signing-out');
      expect(session.accessToken()).toBeNull();
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      expect(session.phase()).toBe('signed-out');
      expect(session.detachedOpen()).toBe(false);
    });
  });

  describe('the detached gate (rule 5.3)', () => {
    /** Ended locally while a confirm was in flight: SignedOut with the confirm detached. */
    async function detachedConfirm(): Promise<TestRequest> {
      const { confirm, result } = await confirmInFlight();
      session.endLocally('session-ended');
      await expect(result).resolves.toEqual({ kind: 'superseded' });
      expect(session.phase()).toBe('signed-out');
      expect(session.detachedOpen()).toBe(true);
      return confirm;
    }

    it('login, register, loginMfa and restore are rejected busy, send nothing and are not queued', async () => {
      const confirm = await detachedConfirm();

      const credentials = { email: 'a@example.test', password: 'secret-password-value' };
      await expect(session.login(credentials)).resolves.toEqual({ kind: 'rejected', reason: 'busy' });
      await expect(session.register(credentials)).resolves.toEqual({ kind: 'rejected', reason: 'busy' });
      await expect(session.loginMfa({ mfaToken: 'secret-mfa-token', code: '123456' })).resolves.toEqual({
        kind: 'rejected',
        reason: 'busy',
      });
      await expect(session.restore()).resolves.toBe('busy');

      http.expectNone(ApiPaths.login);
      http.expectNone(ApiPaths.register);
      http.expectNone(ApiPaths.loginMfa);
      http.expectNone(ApiPaths.refresh);
      // Credentials are never held behind a detached request.
      expect(session['model'].queue).toEqual([]);
      expect(JSON.stringify(session['model'])).not.toContain('secret-password-value');
      expect(JSON.stringify(session['model'])).not.toContain('secret-mfa-token');
      respondProblem(confirm, 400, 'invalid_mfa_code');
    });

    it('the detached confirm answers 400: the gate opens at once, with no logout', async () => {
      const confirm = await detachedConfirm();
      respondProblem(confirm, 400, 'invalid_mfa_code');

      expect(session.detachedOpen()).toBe(false);
      http.expectNone(ApiPaths.logout);
      await signInWithLogin(session, http, 'a@example.test');
      expect(session.isAuthenticated()).toBe(true);
    });

    it('the detached confirm answers 200: cookie-only logout first, then the gate opens', async () => {
      const confirm = await detachedConfirm();
      confirm.flush(enrolled());

      expect(session.accessToken()).toBeNull();
      expect(session.phase()).toBe('signing-out');
      expect(bitStored()).toBe('1');
      await expect(session.login({ email: 'a', password: 'b' })).resolves.toEqual({ kind: 'rejected', reason: 'busy' });
      expectCookieOnlyLogout().flush(null, NO_CONTENT);

      expect(session.detachedOpen()).toBe(false);
      expect(bitStored()).toBeNull();
      await signInWithLogin(session, http, 'a@example.test');
    });

    it('the detached confirm is aborted by the writer wait: unconfirmed, bit kept; the gate opens when the logout ends', async () => {
      vi.useFakeTimers();
      const confirm = await detachedConfirm();
      vi.advanceTimersByTime(SIGNOUT_WRITER_WAIT_MS);
      expect(confirm.cancelled).toBe(true);

      const logout = expectCookieOnlyLogout();
      expect(session.phase()).toBe('signing-out');
      logout.error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });

      expect(session.phase()).toBe('signed-out');
      expect(session.detachedOpen()).toBe(false);
      expect(bitStored()).toBe('1');
      expect(session.notice()).toBe('signout-unconfirmed');
    });

    it('even a 2xx cookie-only logout after an aborted detached request ends unconfirmed', async () => {
      vi.useFakeTimers();
      await detachedConfirm();
      vi.advanceTimersByTime(SIGNOUT_WRITER_WAIT_MS);
      expectCookieOnlyLogout().flush(null, NO_CONTENT);

      expect(bitStored()).toBe('1');
      expect(session.notice()).toBe('signout-unconfirmed');
      expect(session.detachedOpen()).toBe(false);
    });
  });

  describe('data requests and the epoch (I3)', () => {
    it('loadMe stores /api/me for the current parent', async () => {
      await signIn(session, http);
      let value: unknown;
      session.loadMe().subscribe((v) => (value = v));
      http.expectOne(ApiPaths.me).flush(me({ email: 'stored@example.test' }));
      expect(value).toEqual(me({ email: 'stored@example.test' }));
      expect(session.accountEmail()).toBe('stored@example.test');
    });

    it.each([
      ['a value', (req: TestRequest) => req.flush(me())],
      ['an error', (req: TestRequest) => req.flush(null, { status: 500, statusText: 'Server Error' })],
    ])('a late /api/me %s after a sign-out is dropped (no value, no error)', async (_l, respond) => {
      await signIn(session, http);
      const seen: string[] = [];
      session.loadMe().subscribe({
        next: () => seen.push('value'),
        error: () => seen.push('error'),
        complete: () => seen.push('complete'),
      });
      const pending = http.expectOne(ApiPaths.me);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await signedOut;

      respond(pending);
      expect(seen).toEqual(['complete']);
      expect(session.me()).toBeNull();
    });

    it("a late /api/me of parent A after parent B signed in is not stored as B's", async () => {
      await signInWithLogin(session, http, 'a@example.test');
      session.loadMe().subscribe();
      const lateForA = http.expectOne(ApiPaths.me);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await signedOut;
      await signInWithLogin(session, http, 'b@example.test', { userId: USER_B });

      lateForA.flush(me({ email: 'a@example.test' }));
      expect(session.me()).toBeNull();
      expect(session.accountEmail()).toBe('b@example.test');
    });
  });

  describe('tab closed during a sign-out', () => {
    it('the next start sends the logout again (the bit survived)', async () => {
      const { confirm } = await confirmInFlight();
      void session.signOut('user');
      http.expectOne(ApiPaths.logout);
      expect(confirm.cancelled).toBe(false);
      expect(bitStored()).toBe('1');

      // The tab is closed before any answer: everything of this page is gone, the bit is not.
      TestBed.resetTestingModule();
      configure();
      const started = session.start();
      http.expectNone(ApiPaths.refresh);
      expectCookieOnlyLogout().flush(null, NO_CONTENT);

      await expect(started).resolves.toBe('confirmed');
      expect(bitStored()).toBeNull();
    });
  });

  it('every command promise resolves (never rejects), also when its request is preempted', async () => {
    await signIn(session, http);
    const outcomes: (RefreshOutcome | LogoutOutcome | null)[] = [];
    const refresh = session.refresh(session.epoch, session.tokenVersion).then((o) => outcomes.push(o));
    const refreshRequest = http.expectOne(ApiPaths.refresh);
    const signOut = session.signOut('user').then((o) => outcomes.push(o));
    expect(refreshRequest.cancelled).toBe(true);
    http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
    await Promise.all([refresh, signOut]);
    expect(outcomes).toEqual(['discarded', 'confirmed']);
  });

  describe('the "page could not be loaded, you are still signed in" problem (code review D1-R5 M1)', () => {
    const ENDINGS: readonly (readonly [string, (s: AuthSession) => void])[] = [
      [
        'a user sign-out',
        (s) => {
          void s.signOut('user');
          http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
        },
      ],
      ['endLocally', (s) => s.endLocally('session-ended')],
      ['another tab starts a sign-out', () => otherTabWritesBit('1')],
      [
        'a terminal refresh',
        (s) => {
          void s.refresh(s.epoch, s.tokenVersion);
          respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
        },
      ],
      [
        'a refresh answered for another parent',
        (s) => {
          void s.refresh(s.epoch, s.tokenVersion);
          http.expectOne(ApiPaths.refresh).flush(authenticated({ userId: USER_B }));
        },
      ],
    ];

    it.each(ENDINGS)('is dismissed when %s ends the session', async (_label, end) => {
      await signIn(session, http);
      const problem = TestBed.inject(ConnectionProblem);
      problem.report('navigation', '/');
      end(session);
      expect(session.isAuthenticated()).toBe(false);
      expect(problem.current()).toBeNull();
    });

    it('is kept on a temporary refresh failure (still signed in); a restore problem is left alone', async () => {
      await signIn(session, http);
      const problem = TestBed.inject(ConnectionProblem);
      problem.report('navigation', '/');
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      http.expectOne(ApiPaths.refresh).flush(null, { status: 503, statusText: 'Service Unavailable' });
      await expect(refreshed).resolves.toBe('unavailable');
      expect(problem.current()?.kind).toBe('navigation');

      problem.report('restore', '/');
      session.endLocally('session-ended');
      expect(problem.current()?.kind).toBe('restore');
    });
  });

  describe('runner robustness (code review D1-R5 L4-L8)', () => {
    it('L4: a session request that completes without a value settles as a status-0 error (restore: unavailable)', async () => {
      vi.spyOn(TestBed.inject(AuthApi), 'refresh').mockReturnValue(EMPTY);
      await expect(session.restore()).resolves.toBe('unavailable');
      expect(session.phase()).toBe('signed-out');
    });

    it('L4: a logout that completes without a value is unconfirmed; the bit stays set', async () => {
      await signIn(session, http);
      vi.spyOn(TestBed.inject(AuthApi), 'logout').mockReturnValue(EMPTY);
      await expect(session.signOut('user')).resolves.toBe('unconfirmed');
      expect(bitStored()).toBe('1');
    });

    it('L5: the hard timeout runs from the send, also while the exclusive section (D3 lock) never starts it', async () => {
      vi.useFakeTimers();
      reconfigure([{ provide: SESSION_EXCLUSIVE, useValue: () => new Promise<void>(() => undefined) }]);
      const restored = session.restore();
      vi.advanceTimersByTime(COMMAND_HARD_TIMEOUT_MS - 1);
      expect(session.phase()).toBe('restoring');
      vi.advanceTimersByTime(1);
      await expect(restored).resolves.toBe('unavailable');
      http.expectNone(ApiPaths.refresh);
    });

    it('L5: a rejected exclusive section (D3 lock) settles the command as timed out; nothing is sent', async () => {
      reconfigure([{ provide: SESSION_EXCLUSIVE, useValue: () => Promise.reject(new Error('lock refused')) }]);
      await expect(session.restore()).resolves.toBe('unavailable');
      await expect(session.login({ email: 'a@example.test', password: 'x' })).resolves.toEqual({
        kind: 'error',
        error: { status: 0, code: null, fieldErrors: {}, retryAfterSeconds: null },
      });
      http.expectNone(ApiPaths.refresh);
      http.expectNone(ApiPaths.login);
    });

    it('L5: a synchronous throw from the exclusive section settles the command as timed out; nothing is sent', async () => {
      reconfigure([
        {
          provide: SESSION_EXCLUSIVE,
          useValue: () => {
            throw new Error('lock API missing');
          },
        },
      ]);
      await expect(session.restore()).resolves.toBe('unavailable');
      await expect(session.login({ email: 'a@example.test', password: 'x' })).resolves.toEqual({
        kind: 'error',
        error: { status: 0, code: null, fieldErrors: {}, retryAfterSeconds: null },
      });
      http.expectNone(ApiPaths.refresh);
      http.expectNone(ApiPaths.login);
      expectNoLeftovers(0);
    });

    it('L7: destroying the session resolves every outstanding caller with a neutral result', async () => {
      const old = session;
      const login = old.login({ email: 'a@example.test', password: 'x' });
      const request = http.expectOne(ApiPaths.login);
      TestBed.resetTestingModule();

      await expect(login).resolves.toEqual({ kind: 'superseded' });
      expect(request.cancelled).toBe(true);
      // A command asked of a destroyed session resolves at once too.
      await expect(old.restore()).resolves.toBe('discarded');
      await expect(old.signOut('user')).resolves.toBeNull();
      configure();
    });

    it.each([
      ['a deep link', '/settings/devices?tab=2', '/settings/devices?tab=2'],
      ['the root', '', '/'],
      ['a protocol-relative path', '//elsewhere.example/x', '/'],
    ])('L8: the start-up problem keeps the page-load URL (%s) as its retry URL', async (_label, path, retryUrl) => {
      vi.spyOn(TestBed.inject(Location), 'path').mockReturnValue(path);
      const navigateByUrl = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
      const problem = TestBed.inject(ConnectionProblem);
      const started = session.start();
      http.expectOne(ApiPaths.refresh).flush(null, { status: 503, statusText: 'Service Unavailable' });
      await expect(started).resolves.toBe('unavailable');
      expect(problem.current()).toEqual({ kind: 'restore', retryUrl, stillUnreachable: false });

      // "Try again" fails again: still the same URL; then it succeeds and the runner goes there.
      const again = session.restore();
      http.expectOne(ApiPaths.refresh).flush(null, { status: 503, statusText: 'Service Unavailable' });
      await expect(again).resolves.toBe('unavailable');
      expect(problem.current()?.retryUrl).toBe(retryUrl);
      const third = session.restore();
      http.expectOne(ApiPaths.refresh).flush(authenticated());
      await expect(third).resolves.toBe('refreshed');
      expect(problem.current()).toBeNull();
      expect(navigateByUrl).toHaveBeenLastCalledWith(retryUrl);
    });
  });

  describe('fail-closed when the machine throws (code review D1-R5 L6, M-L6; security L-A, L-B)', () => {
    let handleError: ReturnType<typeof vi.fn>;

    beforeEach(() => {
      handleError = vi.fn();
      reconfigure([{ provide: ErrorHandler, useValue: { handleError } }]);
    });

    it('from SignedIn: token dropped, bit written, "could not confirm" (never "session ended"), to the sign-in page', async () => {
      await signIn(session, http, { accessToken: 'a-token' });
      const problem = TestBed.inject(ConnectionProblem);
      problem.report('navigation', '/');
      const epoch = session.epoch;

      expect(() => makeStepThrow()).not.toThrow();

      expect(handleError).toHaveBeenCalledTimes(1);
      expect(session.phase()).toBe('signed-out');
      expect(session.isAuthenticated()).toBe(false);
      expect(session.accessToken()).toBeNull();
      expect(session.epoch).toBe(epoch + 1);
      // Pessimistic: the cookie may live, so the bit is written and the notice says so, with a retry.
      expect(bitStored()).toBe('1');
      expect(session.signOutPending()).toBe(true);
      expect(session.notice()).toBe('signout-unconfirmed');
      expect(navigate).toHaveBeenCalledTimes(1);
      expect(navigate).toHaveBeenLastCalledWith(['/login'], { queryParams: { notice: 'signout-unconfirmed' } });
      expect(problem.current()).toBeNull();
      // The machine's state is not trusted: no sign-out is started from the failure itself.
      http.expectNone(ApiPaths.logout);
      expect(session.detachedOpen()).toBe(false);
      expectNoLeftovers(0);
      // Without the bit (another tab confirmed a sign-out or signed in) this tab claims nothing: no "session ended".
      otherTabWritesBit(null);
      expect(session.notice()).toBeNull();
      otherTabWritesBit('1');

      // "Try signing out again" logs out (cookie-only) and only then says "You have signed out".
      const retry = session.signOut('retry');
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      await expect(retry).resolves.toBe('confirmed');
      expect(bitStored()).toBeNull();
      expect(session.notice()).toBe('signed-out');
    });

    it('from SignedIn, the next start logs out instead of restoring the session', async () => {
      await signIn(session, http);
      makeStepThrow();
      expect(bitStored()).toBe('1');

      TestBed.resetTestingModule(); // the tab is reloaded
      configure();
      const started = session.start();
      http.expectNone(ApiPaths.refresh);
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      await expect(started).resolves.toBe('confirmed');
      expect(bitStored()).toBeNull();
    });

    it('from SignedIn with a running refresh: the refresh is aborted, its caller released, no second refresh', async () => {
      await signIn(session, http);
      const epoch = session.epoch;
      const version = session.tokenVersion;
      const refreshed = session.refresh(epoch, version);
      const refresh = http.expectOne(ApiPaths.refresh);

      makeStepThrow();

      await expect(refreshed).resolves.toBe('discarded');
      expect(refresh.cancelled).toBe(true);
      expect(session.detachedOpen()).toBe(false);
      expectNoLeftovers(0);
      // Nothing can start another refresh of that session: the old epoch is gone and the bit blocks a restore.
      await expect(session.refresh(epoch, version)).resolves.toBe('discarded');
      await expect(session.restore()).resolves.toBe('ended');
      http.expectNone(ApiPaths.refresh);
    });

    describe('from SignedIn with a running confirm: the confirm is detached, not cancelled', () => {
      async function failDuringConfirm(): Promise<TestRequest> {
        const { confirm, result } = await confirmInFlight();
        makeStepThrow();
        await expect(result).resolves.toEqual({ kind: 'superseded' });
        expect(confirm.cancelled).toBe(false);
        expect(bitStored()).toBe('1');
        expect(session.notice()).toBe('signout-unconfirmed');
        expect(session.detachedOpen()).toBe(true);
        expectNoLeftovers(1);
        // The gate is closed until it settles.
        await expect(session.login({ email: 'a', password: 'b' })).resolves.toEqual({ kind: 'rejected', reason: 'busy' });
        await expect(session.restore()).resolves.toBe('busy');
        http.expectNone(ApiPaths.login);
        return confirm;
      }

      it('a later 2xx is never adopted: integrity sign-out (cookie-only logout), then "signed out"', async () => {
        const confirm = await failDuringConfirm();
        confirm.flush(enrolled());

        expect(session.accessToken()).toBeNull();
        expect(session.phase()).toBe('signing-out');
        expectCookieOnlyLogout().flush(null, NO_CONTENT);
        expect(session.phase()).toBe('signed-out');
        expect(session.detachedOpen()).toBe(false);
        expect(session.notice()).toBe('signed-out');
        expect(bitStored()).toBeNull();
        expectNoLeftovers(0);
      });

      it('a later status 0 counts possibly-cookie: a cookie-only logout follows it', async () => {
        const confirm = await failDuringConfirm();
        confirm.error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });

        expect(session.phase()).toBe('signing-out');
        expectCookieOnlyLogout().flush(null, NO_CONTENT);
        expect(session.detachedOpen()).toBe(false);
        expectNoLeftovers(0);
      });

      it('its hard timeout counts possibly-cookie (aborted): even a 2xx logout ends unconfirmed, bit kept', async () => {
        vi.useFakeTimers();
        const confirm = await failDuringConfirm();
        vi.advanceTimersByTime(COMMAND_HARD_TIMEOUT_MS);
        expect(confirm.cancelled).toBe(true);

        expectCookieOnlyLogout().flush(null, NO_CONTENT);
        expect(session.phase()).toBe('signed-out');
        expect(session.notice()).toBe('signout-unconfirmed');
        expect(bitStored()).toBe('1');
        expect(session.detachedOpen()).toBe(false);
        expectNoLeftovers(0);
      });

      it('a later 400 opens the gate with no logout; the fail-closed bit stays', async () => {
        const confirm = await failDuringConfirm();
        respondProblem(confirm, 400, 'invalid_mfa_code');

        http.expectNone(ApiPaths.logout);
        expect(session.detachedOpen()).toBe(false);
        expect(bitStored()).toBe('1');
        expect(session.notice()).toBe('signout-unconfirmed');
        expectNoLeftovers(0);
      });
    });

    it('from SignedOut with a running login: the login is detached (no bit yet); a later 2xx is ended', async () => {
      const login = session.login({ email: 'a@example.test', password: 'x' });
      const request = http.expectOne(ApiPaths.login);

      makeStepThrow();

      await expect(login).resolves.toEqual({ kind: 'superseded' });
      expect(request.cancelled).toBe(false);
      expect(session.detachedOpen()).toBe(true);
      expect(bitStored()).toBeNull();
      expect(navigate).not.toHaveBeenCalled();

      request.flush(authenticated());
      expect(session.isAuthenticated()).toBe(false);
      expect(bitStored()).toBe('1');
      expectCookieOnlyLogout().flush(null, NO_CONTENT);
      expect(session.detachedOpen()).toBe(false);
      expect(bitStored()).toBeNull();
      expectNoLeftovers(0);
    });

    describe('the failing event is the settlement of a detached request', () => {
      /** Ended locally while a confirm was in flight: SignedOut, bit clear, with the confirm detached. */
      async function detachedConfirm(): Promise<TestRequest> {
        const { confirm, result } = await confirmInFlight();
        session.endLocally('session-ended');
        await expect(result).resolves.toEqual({ kind: 'superseded' });
        expect(bitStored()).toBeNull();
        expect(session.detachedOpen()).toBe(true);
        return confirm;
      }

      it.each([
        ['a 2xx', (req: TestRequest) => req.flush(enrolled())],
        ['a status 0', (req: TestRequest) => req.error(new ProgressEvent('error'), { status: 0, statusText: '' })],
      ])('%s (possibly-cookie): the bit is written and "could not confirm" shown', async (_l, respond) => {
        const confirm = await detachedConfirm();
        failStepOn((event) => event.type === 'settled');
        respond(confirm);

        expect(handleError).toHaveBeenCalledTimes(1);
        expect(bitStored()).toBe('1');
        expect(session.notice()).toBe('signout-unconfirmed');
        expect(session.detachedOpen()).toBe(false);
        http.expectNone(ApiPaths.logout);
        expectNoLeftovers(0);
      });

      it('a 400 (no-cookie, rule 5.2): no bit; the gate opens', async () => {
        const confirm = await detachedConfirm();
        failStepOn((event) => event.type === 'settled');
        respondProblem(confirm, 400, 'invalid_mfa_code');

        expect(handleError).toHaveBeenCalledTimes(1);
        expect(bitStored()).toBeNull();
        expect(session.detachedOpen()).toBe(false);
        expectNoLeftovers(0);
      });

      it('its writer wait expiring: the request is aborted and the bit written', async () => {
        vi.useFakeTimers();
        const confirm = await detachedConfirm();
        failStepOn((event) => event.type === 'timer');
        vi.advanceTimersByTime(SIGNOUT_WRITER_WAIT_MS);

        expect(handleError).toHaveBeenCalledTimes(1);
        expect(confirm.cancelled).toBe(true);
        expect(bitStored()).toBe('1');
        expect(session.detachedOpen()).toBe(false);
        http.expectNone(ApiPaths.logout);
        expectNoLeftovers(0);
      });

      it('a settlement dropped behind the failing event still writes the bit', async () => {
        const confirm = await detachedConfirm();
        otherTabWritesBit('1');
        localStorage.removeItem(SIGN_OUT_PENDING_KEY); // another tab cleared it; its storage event is not seen yet
        // The bit sync that runs before the settlement fails, so the settlement itself is dropped.
        failStepOn((event) => event.type === 'bitChanged');
        confirm.flush(enrolled());

        expect(handleError).toHaveBeenCalledTimes(1);
        expect(bitStored()).toBe('1');
        expect(session.notice()).toBe('signout-unconfirmed');
        expect(session.detachedOpen()).toBe(false);
        expectNoLeftovers(0);
      });
    });

    describe('code review D1-R5 fix round 2 re-gate F1-F3', () => {
      it('F1: an integrity sign-out queued behind a running login is dropped: the bit is written anyway', async () => {
        // SignedOut, a login running; a stale cookie-setting refresh 2xx (rule 5.4) queues signOut(integrity) behind
        // it (the state of session-machine.spec "detachedOpen() while the integrity sign-out is queued"). The stale
        // settlement is delivered the way the runner delivers any settlement (`settling`, then `dispatch`).
        const login = session.login({ email: 'a@example.test', password: 'x' });
        const request = http.expectOne(ApiPaths.login);
        session['settling'].add(77);
        session['dispatch']({
          type: 'settled',
          request: 77,
          requestKind: 'refresh',
          answer: { kind: 'ok', body: authenticated({ accessToken: 'stale' }) },
        });
        expect(session['model'].queue).toEqual([
          { callerId: null, command: { kind: 'signOut', trigger: 'integrity', afterAbort: false } },
        ]);
        expect(bitStored()).toBeNull();

        makeStepThrow();

        await expect(login).resolves.toEqual({ kind: 'superseded' });
        expect(handleError).toHaveBeenCalledTimes(1);
        expect(bitStored()).toBe('1');
        expect(session.notice()).toBe('signout-unconfirmed');
        expect(session.detachedOpen()).toBe(true);

        // The detached login is refused (no-cookie, rule 5.2): the gate opens, but the stale cookie may still live.
        respondProblem(request, 401, 'invalid_credentials');
        expect(session.detachedOpen()).toBe(false);
        http.expectNone(ApiPaths.logout);
        expect(bitStored()).toBe('1');
        expect(session.signOutPending()).toBe(true);
        expect(session.notice()).toBe('signout-unconfirmed');
        expectNoLeftovers(0);
      });

      it('F2: "You have signed out" is not kept while a moved request stays detached', async () => {
        otherTabWritesBit('1');
        const retried = session.signOut('retry');
        expectCookieOnlyLogout().flush(null, NO_CONTENT);
        await expect(retried).resolves.toBe('confirmed');
        expect(session.notice()).toBe('signed-out');

        const registered = session.register({ email: 'a@example.test', password: 'x' });
        const request = http.expectOne(ApiPaths.register);
        makeStepThrow();

        await expect(registered).resolves.toEqual({ kind: 'superseded' });
        expect(session.detachedOpen()).toBe(true);
        expect(session.notice()).toBeNull();
        expect(bitStored()).toBeNull();

        respondProblem(request, 409, 'email_already_registered');
        expect(session.detachedOpen()).toBe(false);
        expect(session.notice()).toBeNull();
        expectNoLeftovers(0);
      });

      it('F2: with nothing detached, a confirmed "You have signed out" is kept', async () => {
        otherTabWritesBit('1');
        const retried = session.signOut('retry');
        expectCookieOnlyLogout().flush(null, NO_CONTENT);
        await expect(retried).resolves.toBe('confirmed');

        makeStepThrow();

        expect(handleError).toHaveBeenCalledTimes(1);
        expect(session.notice()).toBe('signed-out');
        expect(bitStored()).toBeNull();
      });

      it("F3: the failing event is another tab's bit: the model's bit comes from storage", async () => {
        otherTabWritesBit('1');
        const retried = session.signOut('retry');
        expectCookieOnlyLogout().flush(null, NO_CONTENT);
        await expect(retried).resolves.toBe('confirmed');
        expect(session.notice()).toBe('signed-out');

        failStepOn((event) => event.type === 'bitChanged');
        otherTabWritesBit('1');

        expect(handleError).toHaveBeenCalledTimes(1);
        expect(session['model'].bit).toBe(true);
        expect(session.signOutPending()).toBe(true);
        expect(session.notice()).toBe('signout-unconfirmed');
        http.expectNone(ApiPaths.logout);
      });
    });

    it('the session keeps working after a failure', async () => {
      makeStepThrow();
      expect(handleError).toHaveBeenCalledTimes(1);
      await signInWithLogin(session, http, 'a@example.test');
      expect(session.isAuthenticated()).toBe(true);
    });
  });

  it('userId never reaches the console: sign-in, refresh, /api/me, F3, sign-out, the error handler, a machine failure', async () => {
    reconfigure([{ provide: ErrorHandler, useClass: SafeErrorHandler }]);
    const methods = ['log', 'info', 'warn', 'error', 'debug', 'trace', 'dir', 'table'] as const;
    const spies = methods.map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));

    await signInWithLogin(session, http, 'parent@example.test');
    const refreshed = session.refresh(session.epoch, session.tokenVersion);
    http.expectOne(ApiPaths.refresh).flush(authenticated({ accessToken: 'rotated' }));
    await refreshed;
    session.loadMe().subscribe();
    http.expectOne(ApiPaths.me).flush(me());
    const signedOut = session.signOut('user');
    http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
    await signedOut;

    // F3: another parent's session answers a refresh.
    await signIn(session, http);
    const other = session.refresh(session.epoch, session.tokenVersion);
    http.expectOne(ApiPaths.refresh).flush(authenticated({ userId: USER_B }));
    await other;

    // The app's error handler, fed errors that carry the ids, and a machine failure (reported through it).
    const handler = TestBed.inject(ErrorHandler);
    handler.handleError(new HttpErrorResponse({ status: 500, error: { code: USER_A, userId: USER_A } }));
    handler.handleError(new Error(`failed for ${USER_B}`));
    await signIn(session, http);
    makeStepThrow();

    const printed = JSON.stringify(spies.flatMap((spy) => spy.mock.calls));
    expect(spies[methods.indexOf('error')]).toHaveBeenCalledTimes(3); // the sink was exercised
    expect(printed).not.toContain(USER_A);
    expect(printed).not.toContain(USER_B);
  });
});
