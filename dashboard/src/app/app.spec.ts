import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { EnvironmentInjector, runInInjectionContext } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';

import { App } from './app';
import { ApiPaths } from './core/api/auth-api';
import { AuthSession } from './core/auth/auth-session';
import { authInterceptor } from './core/auth/auth.interceptor';
import { ConnectionProblem } from './core/auth/connection-problem';
import { csrfInterceptor } from './core/auth/csrf.interceptor';
import { SIGN_OUT_PENDING_KEY } from './core/auth/sign-out-pending';
import { restoreSessionOnStart } from './core/auth/startup';
import { NO_CONTENT, TEMPORARY_FAILURES, authenticated, respondProblem, signIn } from './testing/auth-fixtures';

describe('App shell', () => {
  let session: AuthSession;
  let router: Router;
  let http: HttpTestingController;

  beforeEach(() => {
    localStorage.clear();
    TestBed.configureTestingModule({
      imports: [App],
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    session = TestBed.inject(AuthSession);
    router = TestBed.inject(Router);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    localStorage.clear();
    try {
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  async function render() {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    return { fixture, el: fixture.nativeElement as HTMLElement };
  }

  it('shows no account controls when signed out', async () => {
    const { el } = await render();
    expect(el.querySelector('header')?.textContent).toContain('Family Safety');
    expect(el.querySelector('header button')).toBeNull();
    expect(el.querySelector('a.skip-link')?.getAttribute('href')).toBe('#main');
  });

  describe('sign-out', () => {
    it('confirmed by the server: the session is gone before any navigation, then "You have signed out"', async () => {
      const signedInAtNavigation: boolean[] = [];
      const navigate = vi.spyOn(router, 'navigate').mockImplementation(() => {
        signedInAtNavigation.push(session.isAuthenticated());
        return Promise.resolve(true);
      });
      await signIn(session, http);
      const { fixture, el } = await render();

      el.querySelector<HTMLButtonElement>('header button')!.click();
      // The sign-out preempts at once: no features, no "Sign out" while it runs.
      await fixture.whenStable();
      expect(el.querySelector('header button')).toBeNull();
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await fixture.whenStable();

      expect(session.isAuthenticated()).toBe(false);
      expect(navigate.mock.calls).toEqual([
        [['/login'], { queryParams: {} }],
        [['/login'], { queryParams: { notice: 'signed-out' } }],
      ]);
      expect(signedInAtNavigation).toEqual([false, false]);
    });

    it.each(TEMPORARY_FAILURES)(
      'not confirmed (%s): still signed out locally, never says "You have signed out", no silent restore',
      async (_label, respond) => {
        const navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
        await signIn(session, http);
        const { fixture, el } = await render();

        el.querySelector<HTMLButtonElement>('header button')!.click();
        respond(http.expectOne(ApiPaths.logout));
        await fixture.whenStable();

        expect(session.isAuthenticated()).toBe(false);
        expect(session.accessToken()).toBeNull();
        expect(navigate).toHaveBeenLastCalledWith(['/login'], { queryParams: { notice: 'signout-unconfirmed' } });
        expect(navigate).not.toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'signed-out' } });

        // The refresh cookie may still be valid: a silent restore must not sign the parent back in, and the
        // pending sign-out survives a reload (persisted bit).
        await expect(session.restore()).resolves.toBe('ended');
        http.expectNone(ApiPaths.refresh);
        expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe('1');
      },
    );

    it('"Sign out" stays available while an enrollment confirm runs (it preempts the confirm)', async () => {
      vi.spyOn(router, 'navigate').mockResolvedValue(true);
      await signIn(session, http);
      const { fixture, el } = await render();
      void session.confirmEnrollment('123456');
      const confirm = http.expectOne(ApiPaths.totpConfirm);
      await fixture.whenStable();
      expect(session.busy()).toBe('confirm');

      const button = el.querySelector<HTMLButtonElement>('header button')!;
      expect(button.disabled).toBe(false);
      button.click();
      expect(confirm.cancelled).toBe(false);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      confirm.flush(null, { status: 400, statusText: 'Bad Request' });
      await fixture.whenStable();
      expect(session.notice()).toBe('signed-out');
    });
  });

  describe('server unreachable at start', () => {
    it.each(TEMPORARY_FAILURES)('restore failed (%s): shows "cannot reach the server" with a retry', async (_l, respond) => {
      const start = runInInjectionContext(TestBed.inject(EnvironmentInjector), () => restoreSessionOnStart());
      respond(http.expectOne(ApiPaths.refresh));
      await start;

      const { el } = await render();
      const problem = el.querySelector('[data-testid="connection-problem"]');
      expect(problem?.textContent).toContain('cannot reach the Family Safety server');
      expect(problem?.getAttribute('role')).toBe('status');
      expect(el.querySelector('router-outlet')).toBeNull();
      expect(Array.from(el.querySelectorAll('button')).map((b) => b.textContent?.trim())).toContain('Try again');
    });

    it('no refresh cookie: no problem shown (the parent is simply signed out)', async () => {
      const start = runInInjectionContext(TestBed.inject(EnvironmentInjector), () => restoreSessionOnStart());
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
      await start;
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
    });

    it('"Try again" restores the session and continues; a second failure says it was tried', async () => {
      const navigateByUrl = vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
      TestBed.inject(ConnectionProblem).report('restore', '/');
      const { fixture, el } = await render();
      const tryAgain = () =>
        Array.from(el.querySelectorAll('button'))
          .find((b) => b.textContent?.trim() === 'Try again')!
          .click();

      tryAgain();
      http.expectOne(ApiPaths.refresh).error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="still-unreachable"]')).not.toBeNull();
      expect(navigateByUrl).not.toHaveBeenCalled();

      tryAgain();
      http.expectOne(ApiPaths.refresh).flush(authenticated());
      await fixture.whenStable();
      expect(session.isAuthenticated()).toBe(true);
      expect(TestBed.inject(ConnectionProblem).current()).toBeNull();
      expect(navigateByUrl).toHaveBeenCalledWith('/');
    });

    it('the "still unreachable" note belongs to one problem: a new or dismissed problem does not show it', async () => {
      const problem = TestBed.inject(ConnectionProblem);
      problem.report('restore', '/');
      const { fixture, el } = await render();
      Array.from(el.querySelectorAll('button'))
        .find((b) => b.textContent?.trim() === 'Try again')!
        .click();
      http.expectOne(ApiPaths.refresh).error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="still-unreachable"]')).not.toBeNull();

      problem.dismiss();
      problem.report('navigation', '/later');
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="connection-problem"]')).not.toBeNull();
      expect(el.querySelector('[data-testid="still-unreachable"]')).toBeNull();
    });

    it('"Try again" for a page that is still unreachable says it was tried', async () => {
      const problem = TestBed.inject(ConnectionProblem);
      // The guard reports the problem again during the retried navigation.
      vi.spyOn(router, 'navigateByUrl').mockImplementation(() => {
        problem.report('navigation', '/target');
        return Promise.resolve(false);
      });
      problem.report('navigation', '/target');
      const { fixture, el } = await render();
      expect(el.querySelector('[data-testid="still-unreachable"]')).toBeNull();

      Array.from(el.querySelectorAll('button'))
        .find((b) => b.textContent?.trim() === 'Try again')!
        .click();
      await fixture.whenStable();
      expect(problem.current()?.stillUnreachable).toBe(true);
      expect(el.querySelector('[data-testid="still-unreachable"]')).not.toBeNull();
    });

    it('"Try again" is disabled while a preempted request of this tab is still open (detached gate)', async () => {
      vi.spyOn(router, 'navigate').mockResolvedValue(true);
      await signIn(session, http);
      void session.confirmEnrollment('123456');
      const confirm = http.expectOne(ApiPaths.totpConfirm);
      session.endLocally('session-ended');
      TestBed.inject(ConnectionProblem).report('restore', '/');
      const { fixture, el } = await render();

      const tryAgain = Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Try again')!;
      expect(tryAgain.disabled).toBe(true);
      expect(el.querySelector('[data-testid="finishing-previous"]')?.textContent).toContain(
        'Finishing the previous request…',
      );
      tryAgain.click();
      http.expectNone(ApiPaths.refresh);

      confirm.flush(null, { status: 400, statusText: 'Bad Request' });
      await fixture.whenStable();
      expect(tryAgain.disabled).toBe(false);
      expect(el.querySelector('[data-testid="finishing-previous"]')).toBeNull();
    });
  });
});
