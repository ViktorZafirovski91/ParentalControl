import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';

import { ApiPaths } from '../../core/api/auth-api';
import { AuthSession } from '../../core/auth/auth-session';
import { authInterceptor } from '../../core/auth/auth.interceptor';
import { csrfInterceptor } from '../../core/auth/csrf.interceptor';
import { SIGN_OUT_PENDING_KEY } from '../../core/auth/sign-out-pending';
import {
  NO_CONTENT,
  USER_B,
  authenticated,
  flushMicrotasks,
  otherTabWritesBit,
  problem,
  respondProblem,
  signIn,
} from '../../testing/auth-fixtures';
import { Login } from './login';

describe('Login', () => {
  let fixture: ComponentFixture<Login>;
  let el: HTMLElement;
  let http: HttpTestingController;
  let session: AuthSession;
  let router: Router;

  beforeEach(async () => {
    localStorage.clear();
    TestBed.configureTestingModule({
      imports: [Login],
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
        provideHttpClientTesting(),
      ],
    });
    http = TestBed.inject(HttpTestingController);
    session = TestBed.inject(AuthSession);
    router = TestBed.inject(Router);
    vi.spyOn(router, 'navigateByUrl').mockResolvedValue(true);
    vi.spyOn(router, 'navigate').mockResolvedValue(true);
    fixture = TestBed.createComponent(Login);
    el = fixture.nativeElement as HTMLElement;
    await fixture.whenStable();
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

  async function fillAndSubmit(email = 'parent@example.test', password = 'a-long-enough-password'): Promise<void> {
    for (const [selector, value] of [
      ['#login-email', email],
      ['#login-password', password],
    ] as const) {
      const input = el.querySelector<HTMLInputElement>(selector)!;
      input.value = value;
      input.dispatchEvent(new Event('input'));
    }
    el.querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await fixture.whenStable();
  }

  it('posts credentials with the CSRF header and routes a pre-enrollment login to enrollment', async () => {
    await fillAndSubmit();
    const req = http.expectOne(ApiPaths.login);
    expect(req.request.headers.get('X-Requested-With')).toBe('fs-dashboard');
    expect(req.request.withCredentials).toBe(true);
    req.flush(authenticated({ mfaEnrollmentRequired: true }));
    await fixture.whenStable();

    expect(session.isAuthenticated()).toBe(true);
    expect(router.navigateByUrl).toHaveBeenCalledWith('/enroll');
  });

  it('shows the D2 placeholder for an MFA-required response and keeps no mfaToken', async () => {
    await fillAndSubmit();
    http.expectOne(ApiPaths.login).flush({
      status: 'mfa_required',
      mfaToken: 'challenge-token-value',
      mfaTokenExpiresAt: '2026-12-01T12:05:00Z',
      methods: ['totp', 'recovery_code'],
    });
    await fixture.whenStable();

    expect(el.querySelector('[data-testid="mfa-pending"]')?.textContent).toContain('two-step verification');
    expect(session.isAuthenticated()).toBe(false);
    expect(el.innerHTML).not.toContain('challenge-token-value');
    expect(router.navigateByUrl).not.toHaveBeenCalled();
  });

  it('shows one generic message for invalid_credentials and focuses it', async () => {
    await fillAndSubmit();
    const invalid = problem(401, 'invalid_credentials');
    http.expectOne(ApiPaths.login).flush(invalid.body, invalid.opts);
    await fixture.whenStable();

    const alert = el.querySelector('[data-testid="form-error"]');
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('could not sign you in');
    expect(document.activeElement).toBe(alert);
    http.expectNone(ApiPaths.refresh);
  });

  it('shows a friendly lockout message with the wait time', async () => {
    await fillAndSubmit();
    const locked = problem(423, 'account_locked', { retryAfter: 300 });
    http.expectOne(ApiPaths.login).flush(locked.body, locked.opts);
    await fixture.whenStable();
    expect(el.querySelector('[data-testid="form-error"]')?.textContent).toContain('about 5 minutes');
  });

  it('maps validation errors to the fields', async () => {
    await fillAndSubmit('parent@example.test', 'x');
    const invalid = problem(400, 'validation_failed', { errors: { password: ['PasswordRequired'] } });
    http.expectOne(ApiPaths.login).flush(invalid.body, invalid.opts);
    await fixture.whenStable();

    expect(el.querySelector('#login-password-error')?.textContent).toContain('Enter your password');
    expect(el.querySelector('#login-password')?.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement?.id).toBe('login-password');
  });

  it('does not submit an empty form', async () => {
    el.querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await fixture.whenStable();
    http.expectNone(ApiPaths.login);
    expect(el.querySelector('#login-email-error')).not.toBeNull();
  });

  it('keeps the typed email in memory for the enrollment form', async () => {
    await fillAndSubmit('parent@example.test');
    http.expectOne(ApiPaths.login).flush(authenticated({ mfaEnrollmentRequired: true }));
    await fixture.whenStable();
    expect(session.accountEmail()).toBe('parent@example.test');
  });

  it('leaving the page does not cancel the sign-in (the session owns it); a late answer does not navigate', async () => {
    await fillAndSubmit();
    const req = http.expectOne(ApiPaths.login);
    fixture.destroy();
    expect(req.cancelled).toBe(false);
    req.flush(authenticated());
    await flushMicrotasks();
    expect(session.isAuthenticated()).toBe(true);
    expect(router.navigateByUrl).not.toHaveBeenCalled();
  });

  function buttonByText(text: string): HTMLButtonElement | undefined {
    return Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.trim() === text);
  }

  describe('after an unconfirmed sign-out (the bit is set)', () => {
    beforeEach(async () => {
      otherTabWritesBit('1');
      await fixture.whenStable();
    });

    it('says the sign-out was not confirmed, never "You have signed out"', () => {
      const notice = el.querySelector('[data-testid="notice"]');
      expect(notice?.textContent).toContain('We could not confirm sign-out with the server.');
      expect(notice?.textContent).toContain(
        'Your session may still be active in this browser, and reloading or closing this page does not end it.',
      );
      expect(notice?.textContent).toContain('On a shared computer, try again as soon as possible.');
      // 429 and 5xx are not "offline": the text must not blame the connection.
      expect(notice?.textContent).not.toContain('when you are online');
      expect(notice?.getAttribute('role')).toBe('status');
      expect(el.textContent).not.toContain('You have signed out');
    });

    it('"Try signing out again" sends a cookie-only logout and then says "You have signed out"', async () => {
      buttonByText('Try signing out again')!.click();
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="signing-out"]')?.textContent).toContain('Signing out');
      const req = http.expectOne(ApiPaths.logout);
      expect(req.request.headers.get('X-Requested-With')).toBe('fs-dashboard');
      expect(req.request.headers.has('Authorization')).toBe(false);
      req.flush(null, NO_CONTENT);
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')?.textContent).toContain('You have signed out.');
    });

    it('a retry that fails again keeps the unconfirmed notice', async () => {
      buttonByText('Try signing out again')!.click();
      http.expectOne(ApiPaths.logout).error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')?.textContent).toContain('could not confirm sign-out');
    });

    it('another tab confirms the sign-out: the warning goes away without claiming anything', async () => {
      otherTabWritesBit(null);
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')).toBeNull();
    });

    it('an explicit sign-in clears the bit', async () => {
      await fillAndSubmit();
      http.expectOne(ApiPaths.login).flush(authenticated({ mfaEnrollmentRequired: true }));
      await fixture.whenStable();

      expect(session.signOutPending()).toBe(false);
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
    });

    it('sign-in is disabled while the sign-out runs, also against a submit by Enter', async () => {
      buttonByText('Try signing out again')!.click();
      const logout = http.expectOne(ApiPaths.logout);
      await fixture.whenStable();

      const submitButton = el.querySelector<HTMLButtonElement>('button[type="submit"]')!;
      expect(submitButton.disabled).toBe(true);
      await fillAndSubmit();
      el.querySelector('form')!.dispatchEvent(new Event('submit'));
      await fixture.whenStable();
      http.expectNone(ApiPaths.login);

      logout.flush(null, NO_CONTENT);
      await fixture.whenStable();
      expect(submitButton.disabled).toBe(false);
    });
  });

  describe('URL notices (?notice=)', () => {
    it('"signed-out" and "signout-unconfirmed" are never taken from the URL on their own', async () => {
      for (const key of ['signed-out', 'signout-unconfirmed']) {
        fixture.componentRef.setInput('notice', key);
        await fixture.whenStable();
        expect(el.querySelector('[data-testid="notice"]')).toBeNull();
      }
    });

    it('?notice=signed-out after a restore that failed temporarily is not shown', async () => {
      fixture.componentRef.setInput('notice', 'signed-out');
      const restored = session.restore();
      http.expectOne(ApiPaths.refresh).flush(null, { status: 503, statusText: 'Service Unavailable' });
      await restored;
      await fixture.whenStable();
      expect(el.textContent).not.toContain('You have signed out');
    });

    it('?notice=signed-out after a page load whose restore ended with a terminal 401 is shown (reload of the page)', async () => {
      fixture.componentRef.setInput('notice', 'signed-out');
      const started = session.start();
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
      await expect(started).resolves.toBe('signed-out');
      await fixture.whenStable();
      const notice = el.querySelector('[data-testid="notice"]');
      expect(notice?.textContent).toContain('You have signed out.');
      expect(notice?.getAttribute('role')).toBe('status');
    });

    it('?notice=signed-out after a "Try again" restore that ended with a terminal 401 is not shown', async () => {
      fixture.componentRef.setInput('notice', 'signed-out');
      const restored = session.restore();
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
      await expect(restored).resolves.toBe('ended');
      await fixture.whenStable();
      expect(el.textContent).not.toContain('You have signed out');
    });

    it('a failed sign-in removes a URL notice shown after the page load (it would be stale next to the error)', async () => {
      fixture.componentRef.setInput('notice', 'signed-out');
      const started = session.start();
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
      await started;
      await fixture.whenStable();
      expect(el.textContent).toContain('You have signed out.');

      await fillAndSubmit();
      respondProblem(http.expectOne(ApiPaths.login), 401, 'invalid_credentials');
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="form-error"]')).not.toBeNull();
      expect(el.textContent).not.toContain('You have signed out');
    });

    it('after a page load whose restore ended with a terminal 401, only known notices are shown', async () => {
      const started = session.start();
      respondProblem(http.expectOne(ApiPaths.refresh), 401, 'invalid_refresh_token');
      await started;

      fixture.componentRef.setInput('notice', 'session-ended');
      await fixture.whenStable();
      expect(el.textContent).toContain('Your session has ended');

      fixture.componentRef.setInput('notice', '<script>');
      await fixture.whenStable();
      expect(el.querySelector('[role="status"]')).toBeNull();

      // The bit decides "could not confirm"; the URL never does.
      fixture.componentRef.setInput('notice', 'signout-unconfirmed');
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')).toBeNull();
    });
  });

  describe('session notices', () => {
    it('another parent signed in in this browser: explains the other-account sign-out', async () => {
      await signIn(session, http);
      const refreshed = session.refresh(session.epoch, session.tokenVersion);
      http.expectOne(ApiPaths.refresh).flush(authenticated({ userId: USER_B }));
      await refreshed;
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')?.textContent).toContain(
        'A different account was signed in to Family Safety in this browser',
      );
    });

    it('signed out because another tab started a sign-out (after that tab confirmed it)', async () => {
      await signIn(session, http);
      otherTabWritesBit('1');
      otherTabWritesBit(null);
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')?.textContent).toContain(
        'a sign-out was started in another tab or window',
      );
    });
  });

  describe('detached gate (a preempted request of this tab is still open)', () => {
    it('sign-in is disabled with "Finishing the previous request…"; a submit sends nothing', async () => {
      await signIn(session, http);
      void session.confirmEnrollment('123456');
      const confirm = http.expectOne(ApiPaths.totpConfirm);
      session.endLocally('session-ended');
      await fixture.whenStable();

      const submitButton = el.querySelector<HTMLButtonElement>('button[type="submit"]')!;
      expect(submitButton.disabled).toBe(true);
      const status = el.querySelector('[data-testid="finishing-previous"]');
      expect(status?.textContent).toContain('Finishing the previous request…');
      expect(status?.getAttribute('role')).toBe('status');
      await fillAndSubmit();
      el.querySelector('form')!.dispatchEvent(new Event('submit'));
      await fixture.whenStable();
      http.expectNone(ApiPaths.login);

      // The detached confirm fails (no cookie): the gate opens at once.
      respondProblem(confirm, 400, 'invalid_mfa_code');
      await fixture.whenStable();
      expect(submitButton.disabled).toBe(false);
      expect(el.querySelector('[data-testid="finishing-previous"]')).toBeNull();
    });

    it('"Try signing out again" is disabled too', async () => {
      await signIn(session, http);
      void session.confirmEnrollment('123456');
      const confirm = http.expectOne(ApiPaths.totpConfirm);
      otherTabWritesBit('1');
      await fixture.whenStable();
      expect(buttonByText('Try signing out again')?.disabled).toBe(true);

      respondProblem(confirm, 400, 'invalid_mfa_code');
      await fixture.whenStable();
      expect(buttonByText('Try signing out again')?.disabled).toBe(false);
    });
  });
});
