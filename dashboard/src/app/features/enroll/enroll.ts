import { DatePipe } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  DOCUMENT,
  DestroyRef,
  ElementRef,
  Injector,
  OnDestroy,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { NonNullableFormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { finalize } from 'rxjs';

import { ApiError, ProblemCode, describeError, toApiError } from '../../core/api/api-error';
import { AuthApi } from '../../core/api/auth-api';
import { TotpSetupResponse } from '../../core/api/auth-api.models';
import { AuthSession, ConfirmResult } from '../../core/auth/auth-session';
import { takeWhileEpoch } from '../../core/auth/session-epoch';
import { fieldMessage } from '../../shared/form-errors';
import { focusAfterRender, focusFirstInvalid } from '../../shared/focus';
import { QrCode } from '../../shared/qr-code';

export type EnrollStep = 'password' | 'scan' | 'codes';

/** 6 digits, optionally typed as "123 456". */
const TOTP_CODE_PATTERN = /^\s*\d{3}\s?\d{3}\s*$/;

export const RECOVERY_CODES_FILE_NAME = 'family-safety-recovery-codes.txt';

/**
 * TOTP enrollment (ADR-0002): password re-entry → scan QR / type secret → confirm a code → recovery codes once.
 *
 * Secrets stay in this component's signals only. The TOTP secret and otpauth URI are dropped as soon as the
 * code is confirmed; the recovery codes are dropped when the parent acknowledges them or leaves the page.
 * Nothing here is written to storage or logged.
 */
@Component({
  selector: 'fs-enroll',
  imports: [ReactiveFormsModule, QrCode, DatePipe],
  templateUrl: './enroll.html',
  styleUrl: './enroll.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class Enroll implements OnDestroy {
  private readonly api = inject(AuthApi);
  private readonly session = inject(AuthSession);
  private readonly router = inject(Router);
  private readonly injector = inject(Injector);
  private readonly document = inject(DOCUMENT);
  private readonly destroyRef = inject(DestroyRef);
  private readonly stepHeading = viewChild<ElementRef<HTMLElement>>('stepHeading');
  private readonly formRef = viewChild<ElementRef<HTMLElement>>('formRef');
  private readonly alertRef = viewChild<ElementRef<HTMLElement>>('alertRef');

  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly passwordForm = this.fb.group({ currentPassword: ['', [Validators.required]] });
  protected readonly codeForm = this.fb.group({
    code: ['', [Validators.required, Validators.pattern(TOTP_CODE_PATTERN)]],
  });

  protected readonly step = signal<EnrollStep>('password');
  protected readonly setup = signal<TotpSetupResponse | null>(null);
  protected readonly recoveryCodes = signal<readonly string[] | null>(null);
  protected readonly acknowledged = signal(false);
  protected readonly submitting = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly info = signal<string | null>(null);
  protected readonly copyStatus = signal<string | null>(null);
  /** Server validation codes per field. */
  private readonly serverFieldErrors = signal<ApiError['fieldErrors']>({});
  /** Plain-text messages for a field, set from a problem code (e.g. a wrong TOTP code). */
  private readonly fieldMessages = signal<Readonly<Record<string, string>>>({});
  /** Set in ngOnDestroy; a confirm result that arrives later only updates the session, never the view. */
  private destroyed = false;

  /**
   * The account email for the hidden `autocomplete="username"` field, so a password manager can offer the right
   * saved password. From `/api/me` or what the parent typed at sign-in or registration; never from the URL.
   */
  protected readonly accountEmail = this.session.accountEmail;

  /** The secret in groups of four, easier to type into an authenticator app by hand. */
  protected readonly groupedSecret = computed(() => this.setup()?.secret.match(/.{1,4}/g)?.join(' ') ?? '');

  protected passwordError(): string | null {
    return (
      this.fieldMessages()['currentPassword'] ??
      fieldMessage(this.passwordForm.controls.currentPassword, this.serverFieldErrors()['currentPassword'], {
        required: 'Enter your password.',
      })
    );
  }

  protected codeError(): string | null {
    return (
      this.fieldMessages()['code'] ??
      fieldMessage(this.codeForm.controls.code, this.serverFieldErrors()['code'], {
        required: 'Enter the 6-digit code from your authenticator app.',
        pattern: 'The code is 6 digits, for example 123456.',
      })
    );
  }

  protected startSetup(): void {
    if (!this.beginSubmit(this.passwordForm)) {
      return;
    }
    const { currentPassword } = this.passwordForm.getRawValue();
    // A data request: cancelled when the page is destroyed, and dropped (value and error) once the session phase
    // it was sent in is gone (a sign-out), so a late answer never shows the TOTP secret. Setup creates no session.
    this.api
      .startTotpSetup(currentPassword)
      .pipe(
        takeWhileEpoch(this.session),
        finalize(() => this.submitting.set(false)),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe({
        next: (setup) => {
          this.passwordForm.reset();
          this.setup.set(setup);
          this.goTo('scan');
        },
        error: (error: unknown) => this.onSetupError(toApiError(error)),
      });
  }

  /**
   * The confirm is a session command (ADR-0008): the session owns the request, so leaving this page never
   * cancels it. A sign-out while it is in flight detaches it (it is not aborted; its new session is ended by a
   * cookie-only logout after it settles) and this page gets `superseded`; the recovery codes of that response are
   * lost (ADR-0006). Codes are passed through to this page only, never stored by the session.
   */
  protected async confirm(): Promise<void> {
    if (!this.beginSubmit(this.codeForm)) {
      return;
    }
    const code = this.codeForm.getRawValue().code.replace(/\s+/g, '');
    const result = await this.session.confirmEnrollment(code);
    this.submitting.set(false);
    if (this.destroyed) {
      // The page is gone, so the codes cannot be shown; they are not kept anywhere.
      return;
    }
    this.onConfirmResult(result);
  }

  protected async copyCodes(): Promise<void> {
    const codes = this.recoveryCodes();
    if (!codes) {
      return;
    }
    try {
      await navigator.clipboard.writeText(codes.join('\n'));
      this.copyStatus.set(
        'Copied to the clipboard. Paste them somewhere safe. Your clipboard history or clipboard sync, if you ' +
          'use them, may keep a copy, so remove it there too.',
      );
    } catch {
      this.copyStatus.set('Copying did not work in this browser. Select the codes and copy them, or download them.');
    }
  }

  protected downloadCodes(): void {
    const codes = this.recoveryCodes();
    if (!codes) {
      return;
    }
    const text = [
      'Family Safety recovery codes',
      'Each code can be used once to sign in if you lose access to your authenticator app.',
      'Keep this file somewhere private.',
      '',
      ...codes,
      '',
    ].join('\n');
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const link = this.document.createElement('a');
    link.href = url;
    link.download = RECOVERY_CODES_FILE_NAME;
    link.hidden = true;
    // Firefox only starts a download from an anchor that is in the document. Revoking the URL in the same task
    // can cancel the download in some browsers, so clean up on the next task.
    this.document.body.appendChild(link);
    link.click();
    setTimeout(() => {
      link.remove();
      URL.revokeObjectURL(url);
    });
    this.copyStatus.set('The download has started. Store the file somewhere private.');
  }

  protected toggleAcknowledged(event: Event): void {
    this.acknowledged.set((event.target as HTMLInputElement).checked);
  }

  /** Recovery codes are shown exactly once: they are dropped from memory before leaving the screen. */
  protected finish(): void {
    if (!this.acknowledged()) {
      return;
    }
    this.recoveryCodes.set(null);
    void this.router.navigateByUrl('/');
  }

  protected restart(): void {
    this.setup.set(null);
    this.codeForm.reset();
    this.goTo('password');
  }

  ngOnDestroy(): void {
    this.destroyed = true;
    this.setup.set(null);
    this.recoveryCodes.set(null);
  }

  private beginSubmit(form: typeof this.passwordForm | typeof this.codeForm): boolean {
    if (this.submitting()) {
      return false;
    }
    this.error.set(null);
    this.info.set(null);
    this.serverFieldErrors.set({});
    this.fieldMessages.set({});
    if (form.invalid) {
      form.markAllAsTouched();
      focusFirstInvalid(this.injector, () => this.formRef());
      return false;
    }
    this.submitting.set(true);
    return true;
  }

  private onSetupError(error: ApiError): void {
    switch (error.code) {
      case ProblemCode.InvalidCredentials:
        // Also returned under contention ("busy"); the text does not claim the password was wrong.
        this.showFieldError('currentPassword', 'We could not confirm your password. Check it and try again.');
        return;
      case ProblemCode.MfaAlreadyEnabled:
        this.leaveAlreadyEnrolled();
        return;
      case ProblemCode.SessionExpired:
        this.leaveSessionEnded();
        return;
      default:
        this.showError(error);
    }
  }

  private onConfirmResult(result: ConfirmResult): void {
    switch (result.kind) {
      case 'enrolled':
        this.recoveryCodes.set([...result.recoveryCodes]);
        this.setup.set(null);
        this.codeForm.reset();
        this.goTo('codes');
        return;
      case 'error':
        this.onConfirmError(result.error);
        return;
      case 'superseded':
        // Signed out (or the session changed) while the request was open: drop the secret; the session navigates.
        this.setup.set(null);
        return;
      case 'rejected':
        if (result.reason === 'not-allowed') {
          // The session no longer needs enrollment (e.g. completed in another way): nothing to confirm here.
          void this.router.navigateByUrl('/');
        }
        return;
    }
  }

  private onConfirmError(error: ApiError): void {
    switch (error.code) {
      case ProblemCode.InvalidMfaCode:
        this.showFieldError('code', describeError(error));
        return;
      case ProblemCode.MfaSetupExpired:
      case ProblemCode.MfaSetupNotStarted:
        this.restart();
        this.info.set(describeError(error));
        return;
      case ProblemCode.MfaAlreadyEnabled:
        this.leaveAlreadyEnrolled();
        return;
      case ProblemCode.SessionExpired:
        this.leaveSessionEnded();
        return;
      default:
        this.showError(error);
    }
  }

  /** 409 `mfa_already_enabled`: an enrolled session goes home; a pre-enrollment session is stale, so sign in again. */
  private leaveAlreadyEnrolled(): void {
    if (this.session.mfaSatisfied()) {
      void this.router.navigateByUrl('/');
      return;
    }
    this.session.endLocally('already-enrolled');
  }

  /** The session runner signs out locally and navigates to sign-in with the notice. */
  private leaveSessionEnded(): void {
    this.session.endLocally('session-ended');
  }

  private showFieldError(field: string, message: string): void {
    this.error.set(null);
    this.fieldMessages.set({ [field]: message });
    focusFirstInvalid(this.injector, () => this.formRef());
  }

  private showError(error: ApiError): void {
    if (error.code === ProblemCode.ValidationFailed && Object.keys(error.fieldErrors).length > 0) {
      this.serverFieldErrors.set(error.fieldErrors);
      focusFirstInvalid(this.injector, () => this.formRef());
      return;
    }
    this.error.set(describeError(error));
    focusAfterRender(this.injector, () => this.alertRef());
  }

  private goTo(step: EnrollStep): void {
    this.step.set(step);
    focusAfterRender(this.injector, () => this.stepHeading());
  }
}
