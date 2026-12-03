import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  Injector,
  OnDestroy,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import {
  AbstractControl,
  NonNullableFormBuilder,
  ReactiveFormsModule,
  ValidationErrors,
  ValidatorFn,
  Validators,
} from '@angular/forms';
import { Router, RouterLink } from '@angular/router';

import { ApiError, ProblemCode, describeError } from '../../core/api/api-error';
import { AuthSession } from '../../core/auth/auth-session';
import { NOTICE_TEXT } from '../../core/auth/notices';
import { fieldMessage } from '../../shared/form-errors';
import { focusAfterRender, focusFirstInvalid } from '../../shared/focus';
import { SignOutUnconfirmedNotice } from '../../shared/sign-out-unconfirmed-notice';

/** Mirrors the backend policy (ADR-0001: 12..128 characters, no composition rules). The server stays authoritative. */
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

/** Group-level check; the message is shown under the confirmation field. */
const passwordsMatch: ValidatorFn = (group: AbstractControl): ValidationErrors | null => {
  const password = group.get('password')?.value as string | undefined;
  const confirm = group.get('confirmPassword')?.value as string | undefined;
  return confirm && password !== confirm ? { mismatch: true } : null;
};

@Component({
  selector: 'fs-register',
  imports: [ReactiveFormsModule, RouterLink, SignOutUnconfirmedNotice],
  templateUrl: './register.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class Register implements OnDestroy {
  protected readonly session = inject(AuthSession);
  private readonly router = inject(Router);
  private readonly injector = inject(Injector);
  private readonly formRef = viewChild<ElementRef<HTMLElement>>('formRef');
  private readonly alertRef = viewChild<ElementRef<HTMLElement>>('alertRef');
  private destroyed = false;

  protected readonly minLength = PASSWORD_MIN_LENGTH;

  protected readonly form = inject(NonNullableFormBuilder).group(
    {
      email: ['', [Validators.required, Validators.email]],
      password: [
        '',
        [Validators.required, Validators.minLength(PASSWORD_MIN_LENGTH), Validators.maxLength(PASSWORD_MAX_LENGTH)],
      ],
      confirmPassword: ['', [Validators.required]],
    },
    { validators: passwordsMatch },
  );

  protected readonly submitting = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly serverFieldErrors = signal<ApiError['fieldErrors']>({});
  /**
   * Only the two sign-out notices: a sign-out started in this browser was not confirmed (the bit; security review
   * D1-R5 L1), or it was confirmed (after "Try signing out again" or a background retry; the page stays here).
   * Other notices belong to the sign-in page.
   */
  protected readonly signOutUnconfirmed = computed(() => this.session.notice() === 'signout-unconfirmed');
  protected readonly signedOut = computed(() => this.session.notice() === 'signed-out');
  protected readonly signedOutText = NOTICE_TEXT['signed-out'];
  /** Not while signing out, or while a preempted request of this tab is still open (detached gate, rule 5.3). */
  protected readonly submitDisabled = computed(
    () => this.submitting() || this.session.phase() === 'signing-out' || this.session.detachedOpen(),
  );

  protected emailError(): string | null {
    return fieldMessage(this.form.controls.email, this.serverFieldErrors()['email'], {
      required: 'Enter your email address.',
      email: 'Enter a valid email address, like name@example.com.',
    });
  }

  protected passwordError(): string | null {
    return fieldMessage(this.form.controls.password, this.serverFieldErrors()['password'], {
      required: 'Choose a password.',
      minlength: `Use at least ${PASSWORD_MIN_LENGTH} characters.`,
      maxlength: `Use at most ${PASSWORD_MAX_LENGTH} characters.`,
    });
  }

  protected confirmError(): string | null {
    const own = fieldMessage(this.form.controls.confirmPassword, undefined, {
      required: 'Enter the password again.',
    });
    if (own) {
      return own;
    }
    return this.form.controls.confirmPassword.touched && this.form.hasError('mismatch')
      ? 'The two passwords do not match.'
      : null;
  }

  protected async submit(): Promise<void> {
    if (this.submitDisabled()) {
      return;
    }
    this.error.set(null);
    this.serverFieldErrors.set({});
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      focusFirstInvalid(this.injector, () => this.formRef());
      return;
    }

    const { email, password } = this.form.getRawValue();
    this.submitting.set(true);
    // The session owns the request: leaving this page does not cancel it (ADR-0008); a result that arrives after
    // the page is gone changes the session only, never this view or the route.
    const result = await this.session.register({ email, password });
    this.submitting.set(false);
    if (this.destroyed) {
      return;
    }
    switch (result.kind) {
      case 'signed-in':
        this.form.reset();
        // ADR-0002: registration leads straight into TOTP enrollment.
        void this.router.navigateByUrl('/enroll');
        return;
      case 'error':
        this.onError(result.error);
        return;
      default:
        // `rejected` / `superseded`: nothing was adopted; the page already says why.
        return;
    }
  }

  ngOnDestroy(): void {
    this.destroyed = true;
  }

  private onError(error: ApiError): void {
    if (error.code === ProblemCode.ValidationFailed && Object.keys(error.fieldErrors).length > 0) {
      this.serverFieldErrors.set(error.fieldErrors);
      const onlyUnknownFields = !('email' in error.fieldErrors) && !('password' in error.fieldErrors);
      if (onlyUnknownFields) {
        this.error.set(describeError({ ...error, code: null }));
        focusAfterRender(this.injector, () => this.alertRef());
      } else {
        focusFirstInvalid(this.injector, () => this.formRef());
      }
      return;
    }
    this.error.set(describeError(error));
    focusAfterRender(this.injector, () => this.alertRef());
  }
}
