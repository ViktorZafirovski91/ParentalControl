import { Location } from '@angular/common';
import { DestroyRef, ErrorHandler, Injectable, InjectionToken, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { Observable, Subscription, defer, tap } from 'rxjs';

import { toApiError } from '../api/api-error';
import { AuthApi } from '../api/auth-api';
import { Credentials, LoginMfaRequest, MeResponse } from '../api/auth-api.models';
import { ConnectionProblem } from './connection-problem';
import { NoticeKey } from './notices';
import { takeWhileEpoch } from './session-epoch';
import {
  Answer,
  Command,
  CommandKind,
  CommandResult,
  CommandResults,
  ConfirmResult,
  Effect,
  EndLocallyReason,
  LoginResult,
  LogoutOutcome,
  MachineEvent,
  Model,
  NavigateWhen,
  PhaseKind,
  RefreshOutcome,
  RequestKind,
  RequestSpec,
  RestoreOutcome,
  SignInResult,
  SignOutTrigger,
  StartOutcome,
  StepResult,
  EMPTY_RESPONSE_ERROR,
  detachedOpen,
  displayedNotice,
  initialModel,
  runningRequest,
  settlementMayHaveSetCookie,
  step,
  writerTimer,
} from './session-machine';
import { SignOutPendingStore } from './sign-out-pending';

export type {
  ConfirmResult,
  LoginResult,
  LogoutOutcome,
  RefreshOutcome,
  RestoreOutcome,
  SignInResult,
  SignOutTrigger,
  StartOutcome,
} from './session-machine';
export { isTerminalAuthFailure } from './session-machine';

/**
 * The network part of every session command goes through this (ADR-0008 section 6.2). D1: run it directly.
 * D3: `navigator.locks.request('fs-session', { mode: 'exclusive' }, fn)`, so cookie-touching commands serialize
 * across the tabs of the profile. `fn` settles when its request settles or is aborted (which releases the lock).
 */
export type SessionExclusive = (fn: () => Promise<void>) => Promise<void>;
export const SESSION_EXCLUSIVE = new InjectionToken<SessionExclusive>('SESSION_EXCLUSIVE', {
  providedIn: 'root',
  factory: () => (fn) => fn(),
});

/** What the UI may read. A projection of the model without the queue, the running command's inputs or codes. */
interface SessionView {
  readonly phase: PhaseKind;
  readonly epoch: number;
  readonly userId: string | null;
  readonly accessToken: string | null;
  readonly tokenVersion: number;
  readonly mfaSatisfied: boolean;
  readonly mfaEnrollmentRequired: boolean;
  readonly me: MeResponse | null;
  readonly enteredEmail: string | null;
  readonly notice: NoticeKey | null;
  readonly urlNoticeAllowed: boolean;
  readonly bit: boolean;
  readonly busy: CommandKind | null;
  readonly detachedOpen: boolean;
  readonly signOutQueued: boolean;
}

interface OpenRequest {
  readonly kind: RequestKind;
  subscription: Subscription | null;
  timer: ReturnType<typeof setTimeout> | null;
  /** Releases the `exclusive` section (D3: the lock). */
  release: () => void;
}

interface PendingCaller {
  readonly kind: CommandKind;
  readonly resolve: (result: CommandResult) => void;
}

/**
 * What an outstanding caller gets when the runner can no longer answer it (the service is destroyed, or the
 * machine failed): nothing was adopted, and nothing more will happen for it.
 */
const NEUTRAL_RESULT: { readonly [K in CommandKind]: CommandResults[K] } = {
  start: 'signed-out',
  restore: 'discarded',
  login: { kind: 'superseded' },
  register: { kind: 'superseded' },
  loginMfa: { kind: 'superseded' },
  refresh: 'discarded',
  confirm: { kind: 'superseded' },
  signOut: null,
  endLocally: null,
};

/**
 * The parent's session (ADR-0001, ADR-0006, ADR-0008): a facade over the pure state machine in
 * `session-machine.ts`, plus the effect runner.
 *
 * - Every session-changing call is a command; commands run one at a time per tab, each evaluated when it
 *   reaches the head of the queue. Every command method returns a Promise that never rejects.
 * - This service is the only owner of session HTTP subscriptions: no component can cancel a session command by
 *   being destroyed.
 * - It is the only layer that navigates for a session change (rule 5.8).
 * - The access token lives in memory only (never Web Storage, IndexedDB or a JS-set cookie). The one Web Storage
 *   entry is the non-secret sign-out bit (`SignOutPendingStore`).
 * - Nothing here logs. The model is never logged, serialized or exposed: the UI reads a projection without the
 *   queue, credentials or codes.
 */
@Injectable({ providedIn: 'root' })
export class AuthSession {
  private readonly api = inject(AuthApi);
  private readonly store = inject(SignOutPendingStore);
  private readonly router = inject(Router);
  private readonly location = inject(Location);
  private readonly problem = inject(ConnectionProblem);
  private readonly exclusive = inject(SESSION_EXCLUSIVE);
  private readonly errorHandler = inject(ErrorHandler);

  private model: Model = initialModel(this.store.resync());
  private readonly view = signal<SessionView>(viewOf(this.model));
  private readonly callers = new Map<number, PendingCaller>();
  /** Requests that are open: sent, not settled, not aborted. */
  private readonly requests = new Map<number, OpenRequest>();
  /** Requests that settled and whose `settled` event is queued for the machine (dropped if aborted meanwhile). */
  private readonly settling = new Set<number>();
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly events: MachineEvent[] = [];
  private dispatching = false;
  private nextCallerId = 1;
  /** While the app initializer waits for `start()`, navigation writes the first URL (Location.replaceState). */
  private initializing = false;
  /**
   * The URL the page was loaded with (an in-app path from `Location`): "Try again" on the start-up problem goes
   * back to it, so a deep link survives a slow or failed restore.
   */
  private initialUrl = '/';
  private destroyed = false;
  /** The reducer. A field only so that tests can make one step throw (the fail-closed path). */
  private reducer: (model: Model, event: MachineEvent) => StepResult = step;

  readonly phase = computed(() => this.view().phase);
  readonly isAuthenticated = computed(() => this.view().phase === 'signed-in');
  readonly accessToken = computed(() => this.view().accessToken);
  readonly userId = computed(() => this.view().userId);
  readonly mfaSatisfied = computed(() => this.view().mfaSatisfied);
  readonly mfaEnrollmentRequired = computed(() => this.view().mfaEnrollmentRequired);
  readonly me = computed(() => this.view().me);
  /** The account email, for the password manager hint on the enrollment form. Never taken from the URL. */
  readonly accountEmail = computed(() => this.view().me?.email ?? this.view().enteredEmail);
  /** The sign-in page notice (ADR-0008 section 7). */
  readonly notice = computed(() => this.view().notice);
  /** The current SignedOut phase came from a restore that ended with a terminal 401: a URL notice may be shown. */
  readonly urlNoticeAllowed = computed(() => this.view().urlNoticeAllowed);
  /** The persisted sign-out bit. */
  readonly signOutPending = computed(() => this.view().bit);
  /** The running command's kind. */
  readonly busy = computed(() => this.view().busy);
  /** The detached gate (rule 5.3): sign-in, registration and "Try again" are disabled while it is true. */
  readonly detachedOpen = computed(() => this.view().detachedOpen);
  readonly signOutQueued = computed(() => this.view().signOutQueued);

  constructor() {
    const unwatch = this.store.watch((value) => this.dispatch({ type: 'bitChanged', value }));
    inject(DestroyRef).onDestroy(() => {
      this.destroyed = true;
      unwatch();
      this.timers.forEach((handle) => clearTimeout(handle));
      this.timers.clear();
      this.requests.forEach((open) => this.close(open));
      this.requests.clear();
      this.settling.clear();
      this.events.length = 0;
      // No awaiting caller is left hanging.
      this.releaseCallers();
    });
  }

  /** Changes on every phase entry (not on a refresh or confirm of the same parent). Compare across async work. */
  get epoch(): number {
    return this.model.phase.epoch;
  }

  /** Increments on every token adoption while signed in. */
  get tokenVersion(): number {
    return this.model.phase.kind === 'signed-in' ? this.model.phase.tokenVersion : 0;
  }

  /** App start: retry a pending sign-out (bit set), or silently resume the session from the refresh cookie. */
  async start(): Promise<StartOutcome> {
    const path = this.location.path(true);
    // Only a plain in-app path (the router never leaves the app, but keep the value obviously local).
    this.initialUrl = path.startsWith('/') && !path.startsWith('//') ? path : '/';
    this.initializing = true;
    try {
      return await this.run('start', { kind: 'start' });
    } finally {
      this.initializing = false;
    }
  }

  /** "Try again" at start: joins an open restore; rejected `busy` while the detached gate is closed. */
  restore(): Promise<RestoreOutcome> {
    return this.run('restore', { kind: 'restore' });
  }

  login(credentials: Credentials): Promise<LoginResult> {
    return this.run('login', { kind: 'login', credentials });
  }

  register(credentials: Credentials): Promise<SignInResult> {
    return this.run('register', { kind: 'register', credentials });
  }

  /** D2 (the challenge screen). Same rules as `login`. */
  loginMfa(request: LoginMfaRequest): Promise<SignInResult> {
    return this.run('loginMfa', { kind: 'loginMfa', request });
  }

  /** A refresh for a request sent in `seenEpoch` with `seenTokenVersion` (the interceptor's 401 path). */
  refresh(seenEpoch: number, seenTokenVersion: number): Promise<RefreshOutcome> {
    return this.run('refresh', { kind: 'refresh', seenEpoch, seenTokenVersion });
  }

  /** Enrollment confirm: adopts the new MFA session; the recovery codes are passed through, never stored. */
  confirmEnrollment(code: string): Promise<ConfirmResult> {
    return this.run('confirm', { kind: 'confirm', code });
  }

  signOut(trigger: SignOutTrigger): Promise<LogoutOutcome | null> {
    return this.run('signOut', { kind: 'signOut', trigger });
  }

  /** The server ended the session (a terminal answer outside refresh), or a stale pre-enrollment session. */
  endLocally(reason: EndLocallyReason): void {
    void this.run('endLocally', { kind: 'endLocally', reason });
  }

  /** 403 `mfa_required` on a request sent in `seenEpoch`. */
  markEnrollmentRequired(seenEpoch: number): void {
    this.dispatch({ type: 'markEnrollmentRequired', seenEpoch });
  }

  /**
   * Current account state from the database (a data request, not a command). An answer or error from an older
   * epoch is dropped (`takeWhileEpoch`): nothing is stored and the observable completes without a value or error.
   */
  loadMe(): Observable<MeResponse> {
    return defer(() => {
      const seenEpoch = this.epoch;
      return this.api.me().pipe(
        takeWhileEpoch(this),
        tap((me) => this.dispatch({ type: 'meLoaded', seenEpoch, me })),
      );
    });
  }

  // --- runner --------------------------------------------------------------------------------------------------

  private run<K extends CommandKind>(kind: K, command: Extract<Command, { kind: K }>): Promise<CommandResults[K]> {
    return new Promise<CommandResults[K]>((resolve) => {
      if (this.destroyed) {
        resolve(NEUTRAL_RESULT[kind]);
        return;
      }
      const callerId = this.nextCallerId++;
      this.callers.set(callerId, { kind, resolve: (result) => resolve(result as CommandResults[K]) });
      this.dispatch({ type: 'enqueue', callerId, command });
    });
  }

  /** Events are processed one at a time, in order, also when an effect causes another event. */
  private dispatch(event: MachineEvent): void {
    if (this.destroyed) {
      return;
    }
    this.events.push(event);
    if (this.dispatching) {
      return;
    }
    this.dispatching = true;
    try {
      while (this.events.length > 0) {
        // Rule 3: another tab may have changed the bit since its storage event was queued. The event stays at the
        // head while the bit is synced, so a failure there still sees it among the dropped events.
        if (this.events[0].type !== 'bitChanged' && !this.syncBit()) {
          return; // The machine failed and the runner failed closed (the remaining events are dropped).
        }
        const next = this.events.shift()!;
        if (!this.stepAndApply(next)) {
          return;
        }
      }
    } finally {
      this.dispatching = false;
    }
  }

  /** Returns false if the machine failed (see `failClosed`). */
  private syncBit(): boolean {
    const stored = this.store.resync();
    return stored === this.model.bit || this.stepAndApply({ type: 'bitChanged', value: stored });
  }

  /** Returns false if the machine failed (see `failClosed`). */
  private stepAndApply(event: MachineEvent): boolean {
    if (event.type === 'settled' && !this.settling.delete(event.request)) {
      return true; // Aborted meanwhile: an aborted request never reaches the machine.
    }
    let result: StepResult;
    try {
      result = this.reducer(this.model, event);
    } catch (error) {
      this.failClosed(error, event);
      return false;
    }
    this.apply(result);
    return true;
  }

  /**
   * The machine threw on `failing` (a bug: no reachable state should do this). Nothing of that step is applied, and
   * the machine's state is no longer trusted, so the runner runs none of its rows (no sign-out is started). It fails
   * closed, pessimistically (ADR-0008 section 10):
   * - The bit is written (before anything is aborted, rule 3) if this tab was signed in, or if the failing event or
   *   a dropped one was a settlement the machine would have counted possibly-cookie, or an expired writer wait, or
   *   an integrity sign-out was queued (it is dropped with the queue). The model's bit is then read back from the
   *   store, so a failing `bitChanged` from another tab still counts. A kept "You have signed out" is dropped while a
   *   request stays detached. The parent then sees "We could not confirm sign-out" with "Try signing out again",
   *   never "Your session has ended" while its cookie may live; the next start, `online` event or retry logs out.
   * - The token is dropped (a new SignedOut epoch, so data requests in flight are cut); queued events are dropped
   *   and every caller is released with a neutral result.
   * - The running command's request is handled as a preemption would: a session-creating one becomes detached (its
   *   hard timer bounds it, and its settlement goes through the machine's detached rows: the gate stays closed until
   *   then, and an integrity sign-out follows if it may have set a cookie); a rotation-only one (refresh, restore)
   *   or a logout is aborted. Detached requests that are still open stay detached; nothing else is left open.
   * The error goes to the app's ErrorHandler (SafeErrorHandler: no data on the console).
   */
  private failClosed(error: unknown, failing: MachineEvent): void {
    const dropped = this.events.splice(0);
    const before = this.model;
    const phase = before.phase;

    // Signed in, or an integrity sign-out was still queued (a possibly-cookie settlement already happened, rule 5.4,
    // and the sign-out that ends it is dropped here): the cookie may live.
    let mayHoldCookie =
      phase.kind === 'signed-in' ||
      before.queue.some((q) => q.command.kind === 'signOut' && q.command.trigger === 'integrity');
    const expired = new Set<number>();
    const lost = [failing, ...dropped.filter((e) => e.type !== 'settled' || this.settling.has(e.request))];
    for (const event of lost) {
      if (event.type === 'settled') {
        mayHoldCookie = settlementMayHaveSetCookie(before, event) || mayHoldCookie;
      } else if (event.type === 'timer') {
        const writer = before.detached.find((d) => writerTimer(d.request) === event.timer);
        if (writer !== undefined) {
          // The writer wait expired: the request is aborted and counted 'possibly-cookie (aborted)'.
          expired.add(writer.request);
          mayHoldCookie = true;
        }
      }
    }
    this.settling.clear();
    if (mayHoldCookie) {
      this.store.set();
    }

    const running = before.running === null ? null : runningRequest(before.running);
    const detached = before.detached.filter((d) => !expired.has(d.request) && this.requests.has(d.request));
    if (running !== null && running.sessionCreating && this.requests.has(running.request)) {
      detached.push({ request: running.request });
    }
    const kept = new Set(detached.map((d) => d.request));
    for (const [id, open] of [...this.requests]) {
      if (!kept.has(id)) {
        this.requests.delete(id);
        this.close(open);
      }
    }
    const keptTimers = new Set(detached.map((d) => writerTimer(d.request)));
    for (const [key, handle] of [...this.timers]) {
      if (!keptTimers.has(key)) {
        clearTimeout(handle);
        this.timers.delete(key);
      }
    }

    this.model = {
      ...before,
      phase: {
        kind: 'signed-out',
        epoch: phase.epoch + 1,
        // When the bit is set it decides what is shown ("could not confirm"); no other claim is made. While a request
        // stays detached, an earlier "You have signed out" may no longer hold (I1), so it is dropped too.
        notice: detached.length > 0 || phase.kind !== 'signed-out' ? null : phase.notice,
        urlNoticeAllowed: false,
      },
      // From storage, after the optional set(): the failing event may itself have been another tab's change.
      bit: this.store.resync(),
      started: true,
      running: null,
      queue: [],
      detached,
    };
    this.view.set(viewOf(this.model));
    this.releaseCallers();
    if (phase.kind === 'signed-in' || phase.kind === 'signing-out') {
      this.dismissNavigationProblem();
      this.navigate(displayedNotice(this.model), 'always');
    }
    this.errorHandler.handleError(error);
  }

  /** Resolves every outstanding caller with its neutral result (nothing adopted, nothing more will happen). */
  private releaseCallers(): void {
    const pending = [...this.callers.values()];
    this.callers.clear();
    for (const caller of pending) {
      caller.resolve(NEUTRAL_RESULT[caller.kind]);
    }
  }

  private apply(result: { model: Model; effects: readonly Effect[] }): void {
    this.model = result.model;
    this.view.set(viewOf(this.model));
    for (const effect of result.effects) {
      this.perform(effect);
    }
  }

  private perform(effect: Effect): void {
    switch (effect.type) {
      case 'writeBit':
        if (effect.value) {
          this.store.set();
        } else {
          this.store.clear();
        }
        return;
      case 'send':
        this.send(effect.request, effect.spec, effect.timeoutMs);
        return;
      case 'abort': {
        const open = this.requests.get(effect.request);
        if (open) {
          this.requests.delete(effect.request);
          this.close(open);
        }
        this.settling.delete(effect.request);
        return;
      }
      case 'detach':
        return; // The request stays open; its settlement is handled by the machine's detached rows.
      case 'startTimer':
        this.timers.set(
          effect.timer,
          setTimeout(() => {
            this.timers.delete(effect.timer);
            this.dispatch({ type: 'timer', timer: effect.timer });
          }, effect.ms),
        );
        return;
      case 'cancelTimer': {
        const handle = this.timers.get(effect.timer);
        if (handle !== undefined) {
          clearTimeout(handle);
          this.timers.delete(effect.timer);
        }
        return;
      }
      case 'resolve': {
        const caller = this.callers.get(effect.callerId);
        this.callers.delete(effect.callerId);
        caller?.resolve(effect.result);
        return;
      }
      case 'navigate':
        // Every session end and sign-out start: a "page could not be loaded, you are still signed in" banner
        // would now be false (code review D1-R5 M1).
        this.dismissNavigationProblem();
        this.navigate(effect.notice, effect.when);
        return;
      case 'problem':
        this.onProblem(effect.action);
        return;
    }
  }

  private send(id: number, spec: RequestSpec, timeoutMs: number): void {
    const open: OpenRequest = { kind: spec.kind, subscription: null, timer: null, release: () => undefined };
    this.requests.set(id, open);
    const settle = (answer: Answer): void => {
      if (this.requests.get(id) !== open) {
        return; // Already settled, aborted, or closed by the fail-closed path.
      }
      this.requests.delete(id);
      this.close(open);
      this.settling.add(id);
      this.dispatch({ type: 'settled', request: id, requestKind: spec.kind, answer });
    };
    // The hard timeout runs from the send, not from when `exclusive` lets the request start: a command waiting for
    // the D3 lock is bounded the same way. On expiry: abort, and tell the machine (temporary, error, unconfirmed
    // or 'possibly-cookie (aborted)', by kind).
    open.timer = setTimeout(() => {
      open.timer = null;
      settle({ kind: 'timeout' });
    }, timeoutMs);
    const section = (): Promise<void> =>
      this.exclusive(
        () =>
          new Promise<void>((release) => {
            open.release = release;
            if (this.requests.get(id) !== open) {
              release(); // Aborted or timed out before it could start.
              return;
            }
            open.subscription = this.requestFor(spec).subscribe({
              next: (body) => settle({ kind: 'ok', body }),
              error: (error: unknown) => settle({ kind: 'error', error: toApiError(error) }),
              // Completed without an answer: counted pessimistically (status 0), never left hanging.
              complete: () => settle({ kind: 'error', error: EMPTY_RESPONSE_ERROR }),
            });
          }),
      );
    let started: Promise<void>;
    try {
      started = section();
    } catch (error) {
      // A synchronous throw from `exclusive` is handled like a rejection (code review D1-R5 fix round 2).
      started = Promise.reject(error);
    }
    started.catch(() => {
      // The exclusive section failed (D3: the lock request was rejected): nothing is known about the request,
      // so it counts as timed out.
      settle({ kind: 'timeout' });
    });
  }

  /** Stops the request (if still running) and its timer, and releases the exclusive section. */
  private close(open: OpenRequest): void {
    if (open.timer !== null) {
      clearTimeout(open.timer);
      open.timer = null;
    }
    open.subscription?.unsubscribe();
    open.release();
  }

  private requestFor(spec: RequestSpec): Observable<unknown> {
    switch (spec.kind) {
      case 'refresh':
        return this.api.refresh();
      case 'login':
        return this.api.login(spec.credentials);
      case 'register':
        return this.api.register(spec.credentials);
      case 'loginMfa':
        return this.api.loginMfa(spec.request);
      case 'confirm':
        return this.api.confirmTotp(spec.code, spec.bearer);
      case 'logout':
        return this.api.logout(spec.bearer);
    }
  }

  private navigate(notice: NoticeKey | null, when: NavigateWhen): void {
    if (this.initializing) {
      // The router has not navigated yet; its first navigation reads this URL.
      this.location.replaceState('/login', notice === null ? '' : `notice=${notice}`);
      return;
    }
    if (when === 'if-on-login' && !this.router.url.startsWith('/login')) {
      return;
    }
    void this.router.navigate(['/login'], { queryParams: notice === null ? {} : { notice } });
  }

  private dismissNavigationProblem(): void {
    if (this.problem.current()?.kind === 'navigation') {
      this.problem.dismiss();
    }
  }

  private onProblem(action: 'report' | 'resolved' | 'to-login'): void {
    if (action === 'report') {
      // Keep the URL the parent asked for: the page-load URL, or the one of the restore problem already showing.
      const current = this.problem.current();
      this.problem.report('restore', current?.kind === 'restore' ? current.retryUrl : this.initialUrl);
      return;
    }
    const current = this.problem.current();
    if (current?.kind !== 'restore') {
      return;
    }
    this.problem.dismiss();
    if (action === 'resolved') {
      void this.router.navigateByUrl(current.retryUrl);
    } else {
      this.navigate(null, 'always');
    }
  }
}

function viewOf(model: Model): SessionView {
  const phase = model.phase;
  const signedIn = phase.kind === 'signed-in' ? phase : null;
  return {
    phase: phase.kind,
    epoch: phase.epoch,
    userId: signedIn?.userId ?? null,
    accessToken: signedIn?.token.accessToken ?? null,
    tokenVersion: signedIn?.tokenVersion ?? 0,
    mfaSatisfied: signedIn?.token.mfaSatisfied ?? false,
    mfaEnrollmentRequired: signedIn?.token.mfaEnrollmentRequired ?? false,
    me: signedIn?.me ?? null,
    enteredEmail: signedIn?.enteredEmail ?? null,
    notice: displayedNotice(model),
    urlNoticeAllowed: phase.kind === 'signed-out' && phase.urlNoticeAllowed,
    bit: model.bit,
    busy: model.running?.kind ?? null,
    detachedOpen: detachedOpen(model),
    signOutQueued: model.queue.some((q) => q.command.kind === 'signOut'),
  };
}
