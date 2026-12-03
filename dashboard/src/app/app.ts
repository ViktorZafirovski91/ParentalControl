import { ChangeDetectionStrategy, Component, ElementRef, Injector, inject, signal, viewChild } from '@angular/core';
import { Router, RouterOutlet } from '@angular/router';

import { AuthSession } from './core/auth/auth-session';
import { ConnectionProblem } from './core/auth/connection-problem';
import { focusAfterRender } from './shared/focus';

@Component({
  selector: 'fs-root',
  imports: [RouterOutlet],
  templateUrl: './app.html',
  styleUrl: './app.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {
  private readonly router = inject(Router);
  private readonly injector = inject(Injector);
  private readonly problemRef = viewChild<ElementRef<HTMLElement>>('problemRef');
  protected readonly session = inject(AuthSession);
  protected readonly problem = inject(ConnectionProblem);

  protected readonly retrying = signal(false);

  /** Preempts any running session command (ADR-0008 rule 5.2); the session runner navigates. */
  protected signOut(): void {
    void this.session.signOut('user');
  }

  protected async retry(): Promise<void> {
    const current = this.problem.current();
    if (!current || this.retrying() || this.session.detachedOpen()) {
      return;
    }
    this.retrying.set(true);
    try {
      if (current.kind === 'restore') {
        // Joins a restore that is still open. On success or a definite end the session runner dismisses the
        // problem and navigates (one layer navigates for session changes).
        const outcome = await this.session.restore();
        if (outcome === 'unavailable') {
          this.problem.markStillUnreachable();
          focusAfterRender(this.injector, () => this.problemRef());
        }
        return;
      }
      this.problem.dismiss();
      await this.router.navigateByUrl(current.retryUrl);
      // A guard reports the problem again if the server is still unreachable; say that this was a second try.
      this.problem.markStillUnreachable();
    } finally {
      this.retrying.set(false);
    }
  }
}
