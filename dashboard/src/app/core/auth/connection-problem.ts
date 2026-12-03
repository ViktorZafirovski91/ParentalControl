import { Injectable, signal } from '@angular/core';

/**
 * - `restore`: at start the server could not be asked whether a session exists. The app shows a "try again"
 *   state instead of the sign-in page, because the parent may well still be signed in.
 * - `navigation`: a guarded page could not be checked (offline, busy, server error). The session is kept.
 */
export type ConnectionProblemKind = 'restore' | 'navigation';

export interface ConnectionProblemState {
  readonly kind: ConnectionProblemKind;
  /** Router URL to try again. Always an in-app path produced by the router, never user input. */
  readonly retryUrl: string;
  /** "Try again" ran for this problem and the server was still unreachable, so the parent sees it was tried. */
  readonly stillUnreachable: boolean;
}

/** A temporary failure the app shell shows with a retry action. Temporary failures never sign the parent out. */
@Injectable({ providedIn: 'root' })
export class ConnectionProblem {
  private readonly state = signal<ConnectionProblemState | null>(null);
  readonly current = this.state.asReadonly();

  /** A new problem: any "still unreachable" note from an earlier one does not carry over. */
  report(kind: ConnectionProblemKind, retryUrl: string): void {
    this.state.set({ kind, retryUrl, stillUnreachable: false });
  }

  /** "Try again" ran and the current problem is still there. No effect if there is no problem. */
  markStillUnreachable(): void {
    this.state.update((s) => (s ? { ...s, stillUnreachable: true } : s));
  }

  dismiss(): void {
    this.state.set(null);
  }
}
