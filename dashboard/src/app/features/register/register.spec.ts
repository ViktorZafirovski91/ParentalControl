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
  authenticated,
  flushMicrotasks,
  otherTabWritesBit,
  problem,
  respondProblem,
  signIn,
} from '../../testing/auth-fixtures';
import { Register } from './register';

const PASSWORD = 'four unrelated words here';

describe('Register', () => {
  let fixture: ComponentFixture<Register>;
  let el: HTMLElement;
  let http: HttpTestingController;
  let session: AuthSession;
  let router: Router;

  beforeEach(async () => {
    localStorage.clear();
    TestBed.configureTestingModule({
      imports: [Register],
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
    fixture = TestBed.createComponent(Register);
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

  async function fill(email: string, password: string, confirm: string): Promise<void> {
    for (const [selector, value] of [
      ['#register-email', email],
      ['#register-password', password],
      ['#register-confirm', confirm],
    ] as const) {
      const input = el.querySelector<HTMLInputElement>(selector)!;
      input.value = value;
      input.dispatchEvent(new Event('input'));
      input.dispatchEvent(new Event('blur'));
    }
    await fixture.whenStable();
  }

  async function submit(): Promise<void> {
    el.querySelector<HTMLButtonElement>('button[type="submit"]')!.click();
    await fixture.whenStable();
  }

  it('registers and routes straight to enrollment', async () => {
    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    const req = http.expectOne(ApiPaths.register);
    expect(req.request.body).toEqual({ email: 'parent@example.test', password: PASSWORD });
    expect(req.request.headers.get('X-Requested-With')).toBe('fs-dashboard');
    req.flush(authenticated({ mfaEnrollmentRequired: true }), { status: 201, statusText: 'Created' });
    await fixture.whenStable();

    expect(session.mfaEnrollmentRequired()).toBe(true);
    expect(router.navigateByUrl).toHaveBeenCalledWith('/enroll');
  });

  it('keeps the registered email in memory for the enrollment form', async () => {
    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    http.expectOne(ApiPaths.register).flush(authenticated(), { status: 201, statusText: 'Created' });
    await fixture.whenStable();
    expect(session.accountEmail()).toBe('parent@example.test');
  });

  it('a registration clears a pending sign-out', async () => {
    otherTabWritesBit('1');
    expect(session.signOutPending()).toBe(true);

    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    http.expectOne(ApiPaths.register).flush(authenticated(), { status: 201, statusText: 'Created' });
    await fixture.whenStable();

    expect(session.signOutPending()).toBe(false);
    expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
  });

  it('registration is disabled while a sign-out is running', async () => {
    otherTabWritesBit('1');
    const signedOut = session.signOut('retry');
    const logout = http.expectOne(ApiPaths.logout);
    await fill('parent@example.test', PASSWORD, PASSWORD);

    const submitButton = el.querySelector<HTMLButtonElement>('button[type="submit"]')!;
    expect(submitButton.disabled).toBe(true);
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    http.expectNone(ApiPaths.register);

    logout.flush(null, NO_CONTENT);
    await signedOut;
    await fixture.whenStable();
    expect(submitButton.disabled).toBe(false);
  });

  describe('after an unconfirmed sign-out (the bit is set; security review D1-R5 L1)', () => {
    function buttonByText(text: string): HTMLButtonElement | undefined {
      return Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.trim() === text);
    }

    it('shows the same "could not confirm" notice and "Try signing out again" as the sign-in page', async () => {
      otherTabWritesBit('1');
      await fixture.whenStable();
      const notice = el.querySelector('[data-testid="notice"]');
      expect(notice?.textContent).toContain('We could not confirm sign-out with the server.');
      expect(notice?.getAttribute('role')).toBe('status');
      expect(buttonByText('Try signing out again')?.disabled).toBe(false);
    });

    it('"Try signing out again" sends a cookie-only logout; the page stays and the warning goes on success', async () => {
      otherTabWritesBit('1');
      await fixture.whenStable();
      buttonByText('Try signing out again')!.click();
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="signing-out"]')).not.toBeNull();
      const logout = http.expectOne(ApiPaths.logout);
      expect(logout.request.headers.has('Authorization')).toBe(false);
      logout.flush(null, NO_CONTENT);
      await fixture.whenStable();

      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
      expect(el.querySelector('[data-testid="notice"]')).toBeNull();
      // The parent learns the retry worked (code review D1-R5 fix round 2 nit).
      const done = el.querySelector('[data-testid="signed-out-notice"]');
      expect(done?.textContent?.trim()).toBe('You have signed out.');
      expect(done?.getAttribute('role')).toBe('status');
      // A background sign-out never moves the parent off this page (it navigates only from the sign-in page).
      expect(router.navigate).not.toHaveBeenCalled();
    });

    it('no notice without the bit: other sign-in notices belong to the sign-in page', async () => {
      await signIn(session, http);
      session.endLocally('session-ended');
      await fixture.whenStable();
      expect(el.querySelector('[data-testid="notice"]')).toBeNull();
      expect(el.querySelector('[data-testid="signed-out-notice"]')).toBeNull();
    });
  });

  it('leaving the page does not cancel the registration (the session owns it); a late answer does not navigate', async () => {
    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    const req = http.expectOne(ApiPaths.register);
    fixture.destroy();
    expect(req.cancelled).toBe(false);
    req.flush(authenticated(), { status: 201, statusText: 'Created' });
    await flushMicrotasks();
    expect(session.isAuthenticated()).toBe(true);
    expect(router.navigateByUrl).not.toHaveBeenCalled();
  });

  it('detached gate: disabled with "Finishing the previous request…" while a preempted request is open', async () => {
    await signIn(session, http);
    void session.confirmEnrollment('123456');
    const confirm = http.expectOne(ApiPaths.totpConfirm);
    session.endLocally('session-ended');
    await fill('parent@example.test', PASSWORD, PASSWORD);

    const submitButton = el.querySelector<HTMLButtonElement>('button[type="submit"]')!;
    expect(submitButton.disabled).toBe(true);
    expect(el.querySelector('[data-testid="finishing-previous"]')?.textContent).toContain(
      'Finishing the previous request…',
    );
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    await fixture.whenStable();
    http.expectNone(ApiPaths.register);

    respondProblem(confirm, 400, 'invalid_mfa_code');
    await fixture.whenStable();
    expect(submitButton.disabled).toBe(false);
  });

  it('fail-closed with the registration detached: "Finishing the previous request…", not "You have signed out."', async () => {
    // A confirmed sign-out first: the page says "You have signed out."
    otherTabWritesBit('1');
    const signedOut = session.signOut('retry');
    http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
    await signedOut;
    await fixture.whenStable();
    expect(el.querySelector('[data-testid="signed-out-notice"]')?.textContent?.trim()).toBe('You have signed out.');

    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    const req = http.expectOne(ApiPaths.register);
    // The session machine throws (a bug-only path): the running registration is detached, not cancelled.
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const real = session['reducer'];
    session['reducer'] = () => {
      session['reducer'] = real;
      throw new Error('session machine bug (test)');
    };
    session.markEnrollmentRequired(session.epoch);
    await fixture.whenStable();

    expect(req.cancelled).toBe(false);
    expect(el.querySelector('[data-testid="finishing-previous"]')?.textContent).toContain(
      'Finishing the previous request…',
    );
    expect(el.querySelector('[data-testid="signed-out-notice"]')).toBeNull();

    respondProblem(req, 409, 'email_already_registered');
    await fixture.whenStable();
    expect(el.querySelector('[data-testid="finishing-previous"]')).toBeNull();
    expect(el.querySelector('[data-testid="signed-out-notice"]')).toBeNull();
  });

  it('checks length and confirmation on the client before calling the API', async () => {
    await fill('parent@example.test', 'short', 'different');
    await submit();
    http.expectNone(ApiPaths.register);
    expect(el.querySelector('#register-password-error')?.textContent).toContain('at least 12');
  });

  it('flags mismatched passwords', async () => {
    await fill('parent@example.test', PASSWORD, `${PASSWORD}!`);
    await submit();
    http.expectNone(ApiPaths.register);
    expect(el.querySelector('#register-confirm-error')?.textContent).toContain('do not match');
  });

  it('maps server validation codes to the password field and focuses it', async () => {
    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    const invalid = problem(400, 'validation_failed', { errors: { password: ['PasswordTooCommon'] } });
    http.expectOne(ApiPaths.register).flush(invalid.body, invalid.opts);
    await fixture.whenStable();

    expect(el.querySelector('#register-password-error')?.textContent).toContain('too common');
    expect(document.activeElement?.id).toBe('register-password');
  });

  it('explains an existing account', async () => {
    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    const conflict = problem(409, 'email_already_registered');
    http.expectOne(ApiPaths.register).flush(conflict.body, conflict.opts);
    await fixture.whenStable();
    expect(el.querySelector('[data-testid="form-error"]')?.textContent).toContain('already exists');
  });

  it('treats 413 payload_too_large as a generic error', async () => {
    await fill('parent@example.test', PASSWORD, PASSWORD);
    await submit();
    const tooLarge = problem(413, 'payload_too_large');
    http.expectOne(ApiPaths.register).flush(tooLarge.body, tooLarge.opts);
    await fixture.whenStable();
    expect(el.querySelector('[data-testid="form-error"]')?.textContent).toContain('Something went wrong');
    expect(session.isAuthenticated()).toBe(false);
  });
});
