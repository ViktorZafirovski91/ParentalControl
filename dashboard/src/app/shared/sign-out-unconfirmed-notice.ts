import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';

import { AuthSession } from '../core/auth/auth-session';
import { NOTICE_TEXT } from '../core/auth/notices';

/**
 * "We could not confirm sign-out…" with "Try signing out again" (ADR-0008 section 7, row "SignedOut, bit set").
 * Shown by the sign-in and the registration page whenever the session's notice is `signout-unconfirmed`, which
 * only the persisted bit produces (never a URL). The retry is disabled while a sign-in or registration runs, while
 * the detached gate is closed, or while a sign-out is already queued. The session runner navigates with the
 * outcome when this page is the sign-in page; elsewhere the notice simply updates.
 */
@Component({
  selector: 'fs-sign-out-unconfirmed-notice',
  template: `
    <div class="alert alert-warning" role="status" data-testid="notice">
      <p>{{ text }}</p>
      <div class="actions">
        <button type="button" class="button button-secondary" [disabled]="retryDisabled()" (click)="retry()">
          Try signing out again
        </button>
      </div>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SignOutUnconfirmedNotice {
  private readonly session = inject(AuthSession);

  protected readonly text = NOTICE_TEXT['signout-unconfirmed'];
  protected readonly retryDisabled = computed(() => {
    const busy = this.session.busy();
    return busy === 'login' || busy === 'register' || this.session.detachedOpen() || this.session.signOutQueued();
  });

  protected retry(): void {
    if (!this.retryDisabled()) {
      void this.session.signOut('retry');
    }
  }
}
