import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';

import { ApiPaths } from '../../core/api/auth-api';
import { TotpEnrolledResponse, TotpSetupResponse } from '../../core/api/auth-api.models';
import { AuthSession } from '../../core/auth/auth-session';
import { authInterceptor } from '../../core/auth/auth.interceptor';
import { csrfInterceptor } from '../../core/auth/csrf.interceptor';
import { SIGN_OUT_PENDING_KEY } from '../../core/auth/sign-out-pending';
import {
  NO_CONTENT,
  USER_B,
  authenticated,
  expectOnlySignOutPendingFlagInStorage,
  flushMicrotasks,
  me,
  problem,
  signIn,
  signInWithLogin,
} from '../../testing/auth-fixtures';
import { Enroll, RECOVERY_CODES_FILE_NAME } from './enroll';

const SETUP: TotpSetupResponse = {
  secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
  otpauthUri: 'otpauth://totp/FamilySafety:parent%40example.test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=FamilySafety&algorithm=SHA1&digits=6&period=30',
  expiresAt: '2026-12-01T12:15:00Z',
};

const CODES = Array.from({ length: 10 }, (_, i) => `TEST-CODE-000${i}-ABCD`);

function enrolled(): TotpEnrolledResponse {
  return {
    ...authenticated({ accessToken: 'mfa-session-token', mfaSatisfied: true, mfaEnrollmentRequired: false }),
    recoveryCodes: CODES,
  };
}

describe('Enroll', () => {
  let fixture: ComponentFixture<Enroll>;
  let el: HTMLElement;
  let http: HttpTestingController;
  let session: AuthSession;
  let router: Router;
  // Browser globals some tests replace; put back after every test so nothing leaks into later specs.
  let clipboardDescriptor: PropertyDescriptor | undefined;
  let originalCreateObjectURL: typeof URL.createObjectURL | undefined;
  let originalRevokeObjectURL: typeof URL.revokeObjectURL | undefined;

  beforeEach(async () => {
    clipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    originalCreateObjectURL = URL.createObjectURL;
    originalRevokeObjectURL = URL.revokeObjectURL;
    localStorage.clear();
    sessionStorage.clear();
    TestBed.configureTestingModule({
      imports: [Enroll],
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
    await signIn(session, http, { accessToken: 'pre-enrollment-token' });

    fixture = TestBed.createComponent(Enroll);
    el = fixture.nativeElement as HTMLElement;
    await fixture.whenStable();
  });

  afterEach(() => {
    // Clean up first, and reset even if verify() fails, so one failure does not leak state into later tests.
    localStorage.clear();
    if (clipboardDescriptor) {
      Object.defineProperty(navigator, 'clipboard', clipboardDescriptor);
    } else {
      delete (navigator as { clipboard?: unknown }).clipboard;
    }
    Object.assign(URL, { createObjectURL: originalCreateObjectURL, revokeObjectURL: originalRevokeObjectURL });
    vi.restoreAllMocks();
    try {
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  async function type(selector: string, value: string): Promise<void> {
    const input = el.querySelector<HTMLInputElement>(selector);
    if (!input) throw new Error(`missing ${selector}`);
    input.value = value;
    input.dispatchEvent(new Event('input'));
    await fixture.whenStable();
  }

  async function submit(): Promise<void> {
    el.querySelector<HTMLButtonElement>('form button[type="submit"]')!.click();
    await fixture.whenStable();
  }

  function buttonByText(text: string): HTMLButtonElement {
    const button = Array.from(el.querySelectorAll('button')).find((b) => b.textContent?.trim() === text);
    if (!button) throw new Error(`missing button ${text}`);
    return button;
  }

  async function reachScanStep(): Promise<void> {
    await type('#enroll-password', 'correct horse battery staple');
    await submit();
    const req = http.expectOne(ApiPaths.totpSetup);
    expect(req.request.body).toEqual({ currentPassword: 'correct horse battery staple' });
    expect(req.request.headers.get('Authorization')).toBe('Bearer pre-enrollment-token');
    req.flush(SETUP);
    await fixture.whenStable();
  }

  async function reachCodesStep(): Promise<void> {
    await reachScanStep();
    await type('#enroll-code', '123 456');
    await submit();
    const req = http.expectOne(ApiPaths.totpConfirm);
    expect(req.request.body).toEqual({ code: '123456' });
    expect(req.request.headers.get('X-Requested-With')).toBe('fs-dashboard');
    req.flush(enrolled());
    await flushMicrotasks();
    await fixture.whenStable();
  }

  it('asks for the password first and does not call the API with an empty password', async () => {
    expect(el.querySelector('h1')?.textContent).toContain('Set up two-step verification');
    await submit();
    http.expectNone(ApiPaths.totpSetup);
    expect(el.querySelector('#enroll-password-error')?.textContent).toContain('Enter your password');
  });

  it('renders the QR code client-side and shows the secret as a text fallback', async () => {
    await reachScanStep();

    const svg = el.querySelector('fs-qr-code svg');
    expect(svg).not.toBeNull();
    expect(svg?.getAttribute('role')).toBe('img');
    expect(svg?.querySelector('path')?.getAttribute('d')).toMatch(/^M\d+ \d+h1v1h-1z/);
    expect(el.querySelector('img')).toBeNull();
    expect(el.querySelector('[data-testid="totp-secret"]')?.textContent?.replace(/\s/g, '')).toBe(SETUP.secret);
    // The password field is gone and its value is not kept.
    expect(el.querySelector('#enroll-password')).toBeNull();
  });

  it('confirms the code, adopts the new MFA session and shows the recovery codes once', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    await reachCodesStep();

    expect(session.accessToken()).toBe('mfa-session-token');
    expect(session.mfaSatisfied()).toBe(true);
    const listed = Array.from(el.querySelectorAll('[data-testid="recovery-codes"] li')).map((li) => li.textContent?.trim());
    expect(listed).toEqual(CODES);
    // The TOTP secret is dropped once confirmed.
    expect(el.textContent).not.toContain(SETUP.secret.slice(0, 8));
    // Never persisted: Web Storage may only ever hold the sign-out-pending flag, and here not even that.
    expectOnlySignOutPendingFlagInStorage(setItem.mock.calls);
    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it('requires the "I saved them" acknowledgement before continuing, then forgets the codes', async () => {
    await reachCodesStep();
    const cont = buttonByText('Continue');
    expect(cont.disabled).toBe(true);

    const ack = el.querySelector<HTMLInputElement>('#enroll-ack')!;
    ack.click();
    await fixture.whenStable();
    expect(cont.disabled).toBe(false);

    cont.click();
    await fixture.whenStable();
    expect(router.navigateByUrl).toHaveBeenCalledWith('/');
    expect(el.querySelector('[data-testid="recovery-codes"] li')).toBeNull();
    expect(el.textContent).not.toContain(CODES[0]);
  });

  it('copies the codes to the clipboard and warns that clipboard history or sync may keep a copy', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    await reachCodesStep();

    buttonByText('Copy codes').click();
    await fixture.whenStable();
    await Promise.resolve();
    await fixture.whenStable();

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(CODES.join('\n'));
    expect(el.textContent).toContain('Copied to the clipboard');
    expect(el.textContent).toContain('clipboard history or clipboard sync');
  });

  it('downloads the codes as a local text file (no network), then removes the link and revokes the URL', async () => {
    const createObjectURL = vi.fn(() => 'blob:local');
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const clicked: { download: string; href: string; connected: boolean }[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicked.push({ download: this.download, href: this.getAttribute('href') ?? '', connected: this.isConnected });
    });
    await reachCodesStep();
    const downloadLink = () => document.querySelector(`a[download="${RECOVERY_CODES_FILE_NAME}"]`);

    buttonByText('Download as a text file').click();

    expect(click).toHaveBeenCalledTimes(1);
    // Firefox needs the anchor in the document; revoking in the same task can cancel the download.
    expect(clicked).toEqual([{ download: RECOVERY_CODES_FILE_NAME, href: 'blob:local', connected: true }]);
    expect(revokeObjectURL).not.toHaveBeenCalled();
    expect(downloadLink()).not.toBeNull();

    await new Promise((resolve) => setTimeout(resolve));
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:local');
    expect(downloadLink()).toBeNull();

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    const blob = (createObjectURL.mock.calls[0] as unknown as [Blob])[0];
    const text = await blob.text();
    CODES.forEach((code) => expect(text).toContain(code));
  });

  describe('signed out while a request is in flight (ADR-0008: the confirm is detached, not cancelled)', () => {
    async function confirmSent(): Promise<TestRequest> {
      await reachScanStep();
      await type('#enroll-code', '123456');
      await submit();
      return http.expectOne(ApiPaths.totpConfirm);
    }

    function expectNothingShown(): void {
      expect(el.querySelector('[data-testid="recovery-codes"]')).toBeNull();
      expect(el.textContent).not.toContain(CODES[0]);
      expect(el.textContent).not.toContain(SETUP.secret.slice(0, 8));
    }

    it('F1: one logout with the bearer, then a cookie-only logout after the confirm; "signed out" only after both', async () => {
      const confirm = await confirmSent();
      const signedOut = session.signOut('user');
      await fixture.whenStable();
      expect(confirm.cancelled).toBe(false);
      const first = http.expectOne(ApiPaths.logout);
      expect(first.request.headers.get('Authorization')).toBe('Bearer pre-enrollment-token');
      first.flush(null, NO_CONTENT);
      expect(session.notice()).toBeNull();
      expect(session.signOutPending()).toBe(true);

      confirm.flush(enrolled());
      await fixture.whenStable();
      const second = http.expectOne(ApiPaths.logout);
      expect(second.request.headers.has('Authorization')).toBe(false);
      expect(second.request.withCredentials).toBe(true);
      second.flush(null, NO_CONTENT);

      await expect(signedOut).resolves.toBe('confirmed');
      expect(session.isAuthenticated()).toBe(false);
      expect(session.accessToken()).toBeNull();
      expect(session.signOutPending()).toBe(false);
      expect(router.navigate).toHaveBeenLastCalledWith(['/login'], { queryParams: { notice: 'signed-out' } });
      expect(router.navigateByUrl).not.toHaveBeenCalled();
      expectNothingShown();
    });

    it('the confirm answers before the first logout: the cookie-only logout is still sent after both', async () => {
      const confirm = await confirmSent();
      const signedOut = session.signOut('user');
      const first = http.expectOne(ApiPaths.logout);
      confirm.flush(enrolled());
      http.expectNone(ApiPaths.logout);
      first.flush(null, NO_CONTENT);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await expect(signedOut).resolves.toBe('confirmed');
      expectNothingShown();
    });

    it('the detached confirm fails (400): no second logout', async () => {
      const confirm = await confirmSent();
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      const wrong = problem(401, 'invalid_mfa_code');
      confirm.flush(wrong.body, { ...wrong.opts, status: 400 });

      await expect(signedOut).resolves.toBe('confirmed');
      http.expectNone(ApiPaths.logout);
    });

    it('the cookie-only logout fails: the bit stays set ("could not confirm"), never "signed out"', async () => {
      const confirm = await confirmSent();
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      confirm.flush(enrolled());
      http.expectOne(ApiPaths.logout).error(new ProgressEvent('error'), { status: 0, statusText: 'Unknown Error' });

      await expect(signedOut).resolves.toBe('unconfirmed');
      expect(session.signOutPending()).toBe(true);
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe('1');
      expect(session.notice()).toBe('signout-unconfirmed');
    });

    it('the page is destroyed first: the confirm is still not cancelled and its session is still ended', async () => {
      const confirm = await confirmSent();
      const signedOut = session.signOut('user');
      fixture.destroy();
      expect(confirm.cancelled).toBe(false);
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      confirm.flush(enrolled());
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);

      await expect(signedOut).resolves.toBe('confirmed');
      expect(session.isAuthenticated()).toBe(false);
    });

    it('a late session_expired of the detached confirm does not replace the sign-out navigation', async () => {
      const confirm = await confirmSent();
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      const expired = problem(401, 'session_expired');
      confirm.flush(expired.body, expired.opts);
      await signedOut;
      await fixture.whenStable();

      expect(router.navigate).not.toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'session-ended' } });
      expect(router.navigate).toHaveBeenLastCalledWith(['/login'], { queryParams: { notice: 'signed-out' } });
    });

    it('setup: a late answer creates no server session (no extra logout) and does not show the TOTP secret', async () => {
      await type('#enroll-password', 'correct horse battery staple');
      await submit();
      const setup = http.expectOne(ApiPaths.totpSetup);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await signedOut;

      setup.flush(SETUP);
      await fixture.whenStable();
      http.expectNone(ApiPaths.logout);
      expect(el.querySelector('fs-qr-code')).toBeNull();
      expect(el.textContent).not.toContain(SETUP.secret.slice(0, 8));
    });
  });

  it('leaving the page does not cancel an in-flight confirm: the new session is adopted, the codes are not kept', async () => {
    await reachScanStep();
    await type('#enroll-code', '123456');
    await submit();
    const confirm = http.expectOne(ApiPaths.totpConfirm);
    const component = fixture.componentInstance as unknown as { recoveryCodes: () => readonly string[] | null };
    fixture.destroy();
    expect(confirm.cancelled).toBe(false);

    confirm.flush(enrolled());
    // The server replaced the session (ADR-0002): keep working with the new one, never the replaced token.
    expect(session.accessToken()).toBe('mfa-session-token');
    expect(component.recoveryCodes()).toBeNull();
    expect(router.navigate).not.toHaveBeenCalled();
    expect(router.navigateByUrl).not.toHaveBeenCalled();
  });

  it('leaving the page, then a confirm error: no navigation from a destroyed page', async () => {
    await reachScanStep();
    await type('#enroll-code', '123456');
    await submit();
    const confirm = http.expectOne(ApiPaths.totpConfirm);
    fixture.destroy();
    const expired = problem(401, 'session_expired');
    confirm.flush(expired.body, expired.opts);
    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('leaving the page cancels an in-flight setup', async () => {
    await type('#enroll-password', 'correct horse battery staple');
    await submit();
    const setup = http.expectOne(ApiPaths.totpSetup);
    fixture.destroy();
    expect(setup.cancelled).toBe(true);
  });

  describe('password-manager hint', () => {
    function hint(): HTMLInputElement | null {
      return el.querySelector<HTMLInputElement>('[data-testid="username-hint"]');
    }

    /** Signs in again through the sign-in form path, so the typed email is known. */
    async function signInAgainAs(email: string): Promise<void> {
      session.endLocally('session-ended');
      await signInWithLogin(session, http, email, { accessToken: 'pre-enrollment-token' });
      await fixture.whenStable();
    }

    it('adds a hidden, read-only username field with the email typed at sign-in or registration', async () => {
      await signInAgainAs('parent@example.test');

      const input = hint();
      expect(input?.value).toBe('parent@example.test');
      expect(input?.getAttribute('autocomplete')).toBe('username');
      expect(input?.readOnly).toBe(true);
      expect(input?.hidden).toBe(true);
      expect(input?.tabIndex).toBe(-1);
      expect(input?.closest('form')?.querySelector('#enroll-password')).not.toBeNull();
    });

    it('prefers the stored email from /api/me', async () => {
      await signInAgainAs('typed@example.test');
      session.loadMe().subscribe();
      http.expectOne(ApiPaths.me).flush(me({ email: 'stored@example.test', mfaEnrollmentRequired: true }));
      await fixture.whenStable();
      expect(hint()?.value).toBe('stored@example.test');
    });

    it("after signing out A and registering B, a late /api/me of A does not put A's email in the field", async () => {
      await signInAgainAs('a@example.test');
      session.loadMe().subscribe();
      const lateForA = http.expectOne(ApiPaths.me);
      const signedOut = session.signOut('user');
      http.expectOne(ApiPaths.logout).flush(null, NO_CONTENT);
      await signedOut;
      const registered = session.register({ email: 'b@example.test', password: 'four unrelated words here' });
      http.expectOne(ApiPaths.register).flush(authenticated({ accessToken: 'b-token', userId: USER_B }));
      await registered;

      lateForA.flush(me({ email: 'a@example.test', mfaEnrollmentRequired: true }));
      await fixture.whenStable();
      expect(hint()?.value).toBe('b@example.test');
    });

    it('is left out when the email is not known (never taken from the URL)', () => {
      expect(session.accountEmail()).toBeNull();
      expect(hint()).toBeNull();
    });
  });

  it('shows a wrong confirmation code next to the field and stays on the step', async () => {
    await reachScanStep();
    await type('#enroll-code', '000000');
    await submit();
    const wrong = problem(401, 'invalid_mfa_code');
    http.expectOne(ApiPaths.totpConfirm).flush(wrong.body, wrong.opts);
    await flushMicrotasks();
    await fixture.whenStable();

    expect(el.querySelector('#enroll-code-error')?.textContent).toContain('did not match');
    expect(el.querySelector('#enroll-code')?.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement?.id).toBe('enroll-code');
    http.expectNone(ApiPaths.refresh);
  });

  it('409 mfa_already_enabled on confirm ends the stale pre-enrollment session and goes to sign-in', async () => {
    await reachScanStep();
    await type('#enroll-code', '123456');
    await submit();
    const conflict = problem(409, 'mfa_already_enabled');
    http.expectOne(ApiPaths.totpConfirm).flush(conflict.body, conflict.opts);
    await flushMicrotasks();
    await fixture.whenStable();

    expect(session.isAuthenticated()).toBe(false);
    expect(router.navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'already-enrolled' } });
  });

  it('an expired setup returns to the first step with an explanation', async () => {
    await reachScanStep();
    await type('#enroll-code', '123456');
    await submit();
    const expired = problem(409, 'mfa_setup_expired');
    http.expectOne(ApiPaths.totpConfirm).flush(expired.body, expired.opts);
    await flushMicrotasks();
    await fixture.whenStable();

    expect(el.querySelector('#enroll-password')).not.toBeNull();
    expect(el.querySelector('[data-testid="form-info"]')?.textContent).toContain('expired');
    expect(el.querySelector('fs-qr-code')).toBeNull();
  });

  it('shows a friendly lockout message on 423', async () => {
    await type('#enroll-password', 'whatever-password');
    await submit();
    const locked = problem(423, 'account_locked', { retryAfter: 840 });
    http.expectOne(ApiPaths.totpSetup).flush(locked.body, locked.opts);
    await fixture.whenStable();

    const alert = el.querySelector('[data-testid="form-error"]');
    expect(alert?.textContent).toContain('about 14 minutes');
    expect(document.activeElement).toBe(alert);
  });

  it('a rejected password on setup is shown generically on the field', async () => {
    await type('#enroll-password', 'not-the-password');
    await submit();
    const invalid = problem(401, 'invalid_credentials');
    http.expectOne(ApiPaths.totpSetup).flush(invalid.body, invalid.opts);
    await fixture.whenStable();

    expect(el.querySelector('#enroll-password-error')?.textContent).toContain('could not confirm your password');
    http.expectNone(ApiPaths.refresh);
  });

  it('413 payload_too_large is a generic error', async () => {
    await type('#enroll-password', 'x');
    await submit();
    const tooLarge = problem(413, 'payload_too_large');
    http.expectOne(ApiPaths.totpSetup).flush(tooLarge.body, tooLarge.opts);
    await fixture.whenStable();

    expect(el.querySelector('[data-testid="form-error"]')?.textContent).toContain('Something went wrong');
  });

  it('session_expired sends the parent to sign-in', async () => {
    await reachScanStep();
    await type('#enroll-code', '123456');
    await submit();
    const expired = problem(401, 'session_expired');
    http.expectOne(ApiPaths.totpConfirm).flush(expired.body, expired.opts);
    await flushMicrotasks();
    await fixture.whenStable();

    expect(session.isAuthenticated()).toBe(false);
    expect(router.navigate).toHaveBeenCalledWith(['/login'], { queryParams: { notice: 'session-ended' } });
  });

  it('QA: 409 mfa_setup_not_started on confirm returns to the first step with an explanation', async () => {
    await reachScanStep();
    await type('#enroll-code', '123456');
    await submit();
    const p = problem(409, 'mfa_setup_not_started');
    http.expectOne(ApiPaths.totpConfirm).flush(p.body, p.opts);
    await flushMicrotasks();
    await fixture.whenStable();

    expect(el.querySelector('#enroll-password')).not.toBeNull();
    expect(el.querySelector('[data-testid="form-info"]')?.textContent?.length).toBeGreaterThan(0);
    expect(el.querySelector('fs-qr-code')).toBeNull();
  });

  it('QA: 503 service_busy on setup is a calm busy message, not a session end', async () => {
    await type('#enroll-password', 'whatever-password');
    await submit();
    const p = problem(503, 'service_busy');
    http.expectOne(ApiPaths.totpSetup).flush(p.body, p.opts);
    await fixture.whenStable();

    expect(el.querySelector('[data-testid="form-error"]')?.textContent).toContain('busy right now');
    expect(session.isAuthenticated()).toBe(true);
    http.expectNone(ApiPaths.refresh);
  });
});
