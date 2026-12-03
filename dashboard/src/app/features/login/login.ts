import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  Injector,
  OnDestroy,
  computed,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import { NonNullableFormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';

import { ApiError, ProblemCode, describeError } from '../../core/api/api-error';
import { AuthSession, LoginResult } from '../../core/auth/auth-session';
import { NOTICE_TEXT, NoticeKey, isNoticeKey } from '../../core/auth/notices';
import { fieldMessage } from '../../shared/form-errors';
import { focusAfterRender, focusFirstInvalid } from '../../shared/focus';
import { SignOutUnconfirmedNotice } from '../../shared/sign-out-unconfirmed-notice';

/** The sign-out could not be confirmed (the bit is set): the notice comes with "Try signing out again". */
const SIGNOUT_UNCONFIRMED: NoticeKey = 'signout-unconfirmed';

@Component({
  selector: 'fs-login',
  imports: [ReactiveFormsModule, RouterLink, SignOutUnconfirmedNotice],
  templateUrl: './login.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class Login implements OnDestroy {
  private readonly router = inject(Router);
  private readonly injector = inject(Injector);
  protected readonly session = inject(AuthSession);
  private readonly formRef = viewChild<ElementRef<HTMLElement>>('formRef');
  private readonly alertRef = viewChild<ElementRef<HTMLElement>>('alertRef');
  private destroyed = false;

  /** `?notice=` from the URL. Used only after a page load whose restore ended with a terminal 401 (ADR-0008 s. 7). */
  readonly notice = input<string | undefined>();
  /**
   * The notice to show: the session's (the bit set always means "could not confirm"; a phase notice the bit no
   * longer backs is dropped), else a known URL notice when the session allows it. "You have signed out" and
   * "could not confirm" are never taken from the URL otherwise; "could not confirm" never is (the bit decides).
   */
  private readonly effectiveNotice = computed<NoticeKey | null>(() => {
    const own = this.session.notice();
    if (own !== null) {
      return own;
    }
    const fromUrl = this.notice();
    if (this.session.urlNoticeAllowed() && isNoticeKey(fromUrl) && fromUrl !== SIGNOUT_UNCONFIRMED) {
      return fromUrl;
    }
    return null;
  });
  protected readonly noticeText = computed(() => {
    const key = this.effectiveNotice();
    return key === null ? null : NOTICE_TEXT[key];
  });
  protected readonly signOutUnconfirmed = computed(() => this.effectiveNotice() === SIGNOUT_UNCONFIRMED);
  protected readonly signingOut = computed(() => this.session.phase() === 'signing-out');
  /** The detached gate (rule 5.3): a preempted request of this tab is still open. */
  protected readonly finishingPrevious = computed(() => this.session.detachedOpen());
  protected readonly submitDisabled = computed(
    () => this.submitting() || this.signingOut() || this.finishingPrevious(),
  );

  protected readonly form = inject(NonNullableFormBuilder).group({
    email: ['', [Validators.required]],
    password: ['', [Validators.required]],
  });

  protected readonly submitting = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly serverFieldErrors = signal<ApiError['fieldErrors']>({});
  /** Password accepted, second factor needed. The mfaToken is not kept: the challenge screen is D2. */
  protected readonly mfaPending = signal(false);

  protected emailError(): string | null {
    return fieldMessage(this.form.controls.email, this.serverFieldErrors()['email'], {
      required: 'Enter your email address.',
    });
  }

  protected passwordError(): string | null {
    return fieldMessage(this.form.controls.password, this.serverFieldErrors()['password'], {
      required: 'Enter your password.',
    });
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

    const credentials = this.form.getRawValue();
    this.submitting.set(true);
    // The session owns the request: leaving this page does not cancel it (ADR-0008); a result that arrives after
    // the page is gone changes the session only, never this view or the route.
    const result = await this.session.login(credentials);
    this.submitting.set(false);
    if (!this.destroyed) {
      this.onResult(result);
    }
  }

  protected startOver(): void {
    this.mfaPending.set(false);
    this.form.reset();
  }

  ngOnDestroy(): void {
    this.destroyed = true;
  }

  private onResult(result: LoginResult): void {
    switch (result.kind) {
      case 'signed-in':
        this.form.controls.password.reset();
        void this.router.navigateByUrl(result.enrollmentRequired ? '/enroll' : '/');
        return;
      case 'mfa-required':
        // The challenge (and its mfaToken) is not kept: the challenge screen is D2.
        this.form.controls.password.reset();
        this.mfaPending.set(true);
        return;
      case 'error':
        this.onError(result.error);
        return;
      case 'rejected':
      case 'superseded':
        // Nothing was adopted. The page already says why (signing out, or finishing the previous request).
        return;
    }
  }

  private onError(error: ApiError): void {
    if (error.code === ProblemCode.ValidationFailed && Object.keys(error.fieldErrors).length > 0) {
      this.serverFieldErrors.set(error.fieldErrors);
      focusFirstInvalid(this.injector, () => this.formRef());
      return;
    }
    this.error.set(describeError(error));
    focusAfterRender(this.injector, () => this.alertRef());
  }
}
