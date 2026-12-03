/**
 * The dashboard session core as a pure, serialized state machine (ADR-0008).
 *
 * Pure TypeScript: no Angular, no RxJS, no timers, no I/O. `step(model, event)` returns the next model and the
 * effects the runner (`auth-session.ts`) must carry out, in order. Every session decision lives here, so every
 * interleaving is a reducer test.
 *
 * The model holds the access token and, while a command runs, a TOTP code. Never log, serialize or expose it.
 */
import type { ApiError } from '../api/api-error';
import type {
  Credentials,
  LoginMfaRequest,
  MeResponse,
  MfaRequiredResponse,
} from '../api/auth-api.models';
import { ProblemCode } from '../api/problem-codes';
import { NoticeKey, SIGN_OUT_NOTICE } from './notices';

// ---------------------------------------------------------------------------------------------------------------
// Timeouts (ADR-0008 rule 5.7)
// ---------------------------------------------------------------------------------------------------------------

/** UI only: after this the start-up shows "cannot reach the server"; the restore request keeps running. */
export const RESTORE_SOFT_TIMEOUT_MS = 15_000;
/** Refresh, restore, login, register, login/mfa, confirm: aborted after this, counted temporary or error. */
export const COMMAND_HARD_TIMEOUT_MS = 30_000;
/** Every logout: aborted after this, counted unconfirmed (the bit stays set). */
export const LOGOUT_TIMEOUT_MS = 15_000;
/** A detached session-creating request is aborted this long after it was detached (in any phase). */
export const SIGNOUT_WRITER_WAIT_MS = 15_000;
/** Delay before the one retry of a refresh answered `refresh_token_superseded`. */
export const SUPERSEDED_RETRY_DELAY_MS = 300;

/** S-UID (ADR-0008 section 8): the only accepted `userId` format. Compared as exact strings. */
const USER_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// ---------------------------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------------------------

export type SignOutTrigger = 'user' | 'retry' | 'online' | 'startup' | 'integrity';
export type EndLocallyReason = 'session-ended' | 'already-enrolled';

export type Command =
  | { readonly kind: 'start' }
  | { readonly kind: 'restore' }
  | { readonly kind: 'login'; readonly credentials: Credentials }
  | { readonly kind: 'register'; readonly credentials: Credentials }
  | { readonly kind: 'loginMfa'; readonly request: LoginMfaRequest }
  | { readonly kind: 'refresh'; readonly seenEpoch: number; readonly seenTokenVersion: number }
  | { readonly kind: 'confirm'; readonly code: string }
  /** `afterAbort`: an integrity sign-out after a detached request was aborted; it can never end `signed-out`. */
  | { readonly kind: 'signOut'; readonly trigger: SignOutTrigger; readonly afterAbort?: boolean }
  | { readonly kind: 'endLocally'; readonly reason: EndLocallyReason };

export type CommandKind = Command['kind'];

/**
 * - `refreshed`: a valid access token is held. `ended`: the session is over (terminal answer, or nothing to
 *   restore). `unavailable`: a temporary failure; nothing changed. `discarded`: the command no longer applies (a
 *   sign-out started, the session it was asked for is gone, or a newer epoch); nothing was adopted.
 */
export type RefreshOutcome = 'refreshed' | 'ended' | 'unavailable' | 'discarded';
/** `busy`: rejected by the detached gate (rule 5.3); nothing was sent. */
export type RestoreOutcome = RefreshOutcome | 'busy';
export type LogoutOutcome = 'confirmed' | 'unconfirmed';
export type StartOutcome = 'signed-in' | 'signed-out' | 'unavailable' | LogoutOutcome;
export type RejectReason = 'busy' | 'already-signed-in' | 'not-signed-in' | 'not-allowed' | 'discarded';

export type SignInResult =
  | { readonly kind: 'signed-in'; readonly enrollmentRequired: boolean }
  | { readonly kind: 'error'; readonly error: ApiError }
  | { readonly kind: 'rejected'; readonly reason: RejectReason }
  /** A sign-out or another tab's sign-out preempted the command; its result is never adopted. */
  | { readonly kind: 'superseded' };
export type LoginResult = SignInResult | { readonly kind: 'mfa-required'; readonly challenge: MfaRequiredResponse };
export type ConfirmResult =
  | { readonly kind: 'enrolled'; readonly recoveryCodes: readonly string[] }
  | { readonly kind: 'error'; readonly error: ApiError }
  | { readonly kind: 'rejected'; readonly reason: RejectReason }
  | { readonly kind: 'superseded' };

export interface CommandResults {
  readonly start: StartOutcome;
  readonly restore: RestoreOutcome;
  readonly login: LoginResult;
  readonly register: SignInResult;
  readonly loginMfa: SignInResult;
  readonly refresh: RefreshOutcome;
  readonly confirm: ConfirmResult;
  readonly signOut: LogoutOutcome | null;
  readonly endLocally: null;
}
export type CommandResult = CommandResults[CommandKind];

export interface SessionToken {
  readonly accessToken: string;
  readonly expiresAt: string;
  readonly mfaSatisfied: boolean;
  readonly mfaEnrollmentRequired: boolean;
}

export interface SignedOutPhase {
  readonly kind: 'signed-out';
  readonly epoch: number;
  readonly notice: NoticeKey | null;
  /** Entered from a restore that ended with a terminal 401: a known `?notice=` from the URL may be shown. */
  readonly urlNoticeAllowed: boolean;
}
export interface RestoringPhase {
  readonly kind: 'restoring';
  readonly epoch: number;
  readonly slow: boolean;
}
export interface SignedInPhase {
  readonly kind: 'signed-in';
  readonly epoch: number;
  readonly userId: string;
  readonly token: SessionToken;
  readonly tokenVersion: number;
  readonly me: MeResponse | null;
  readonly enteredEmail: string | null;
}
export interface SigningOutPhase {
  readonly kind: 'signing-out';
  readonly epoch: number;
  /** Rule 5.3 (c): this tab wrote the bit and no other tab has cleared it since. */
  readonly bitOwned: boolean;
  /** Navigate at the end always (sign-out from a signed-in page, start-up) or only if on the sign-in page. */
  readonly navigateAtEnd: NavigateWhen;
}
export type Phase = SignedOutPhase | RestoringPhase | SignedInPhase | SigningOutPhase;
export type PhaseKind = Phase['kind'];

export interface Caller {
  readonly id: number;
  /** `start`: the app initializer (its result type differs). */
  readonly via: 'start' | 'command';
}

interface RunBase {
  readonly id: number;
  readonly callers: readonly Caller[];
}
export interface RestoreRun extends RunBase {
  readonly kind: 'restore';
  /** Null while waiting for the superseded retry. */
  readonly request: number | null;
  readonly retried: boolean;
  /** The page-load restore (`start`, and "Try again" joining it): only its terminal 401 allows a `?notice=`. */
  readonly atStart: boolean;
}
export interface RefreshRun extends RunBase {
  readonly kind: 'refresh';
  readonly request: number | null;
  readonly retried: boolean;
}
export interface SignInRun extends RunBase {
  readonly kind: 'login' | 'register' | 'loginMfa';
  readonly request: number;
  /** The typed email (memory only, for the enrollment form's password-manager hint). */
  readonly email: string | null;
}
export interface ConfirmRun extends RunBase {
  readonly kind: 'confirm';
  readonly code: string;
  /** `refresh`/`refresh-wait`: the inline refresh after a bare 401; `retry`: the one confirm retry after it. */
  readonly stage: 'confirm' | 'refresh' | 'refresh-wait' | 'retry';
  readonly request: number | null;
  readonly refreshRetried: boolean;
}
export interface SignOutRun extends RunBase {
  readonly kind: 'signOut';
  /** The logout in flight, if any. */
  readonly logout: number | null;
  /** `seq` when the logout in flight was sent. */
  readonly logoutSentAtSeq: number;
  /** `seq` when the last logout that returned 2xx was sent; null if none did. */
  readonly okAtSeq: number | null;
  /** Number of 'possibly-cookie' settlements of detached requests seen by this sign-out. */
  readonly seq: number;
  /** A detached request was aborted ('possibly-cookie (aborted)'): the sign-out can only end unconfirmed. */
  readonly aborted: boolean;
}
export type Running = RestoreRun | RefreshRun | SignInRun | ConfirmRun | SignOutRun;

/** A preempted session-creating request that is still open (rule 5.2). */
export interface Detached {
  readonly request: number;
}

export interface Queued {
  readonly callerId: number | null;
  readonly command: Command;
}

export interface Model {
  readonly phase: Phase;
  /** The persisted "a sign-out started here and has not been confirmed" bit (rule 3). */
  readonly bit: boolean;
  readonly started: boolean;
  readonly running: Running | null;
  readonly detached: readonly Detached[];
  readonly queue: readonly Queued[];
  /** Next id for runs, requests and timers. */
  readonly nextId: number;
}

export type RequestSpec =
  | { readonly kind: 'refresh' }
  | { readonly kind: 'login'; readonly credentials: Credentials }
  | { readonly kind: 'register'; readonly credentials: Credentials }
  | { readonly kind: 'loginMfa'; readonly request: LoginMfaRequest }
  | { readonly kind: 'confirm'; readonly code: string; readonly bearer: string }
  | { readonly kind: 'logout'; readonly bearer: string | null };
export type RequestKind = RequestSpec['kind'];

/** How a request ended, as the page saw it. `timeout`: the runner aborted it at its hard timeout. */
export type Answer =
  | { readonly kind: 'ok'; readonly body: unknown }
  | { readonly kind: 'error'; readonly error: ApiError }
  | { readonly kind: 'timeout' };

export type NavigateWhen = 'always' | 'if-on-login';

export type MachineEvent =
  | { readonly type: 'enqueue'; readonly callerId: number | null; readonly command: Command }
  | {
      readonly type: 'settled';
      readonly request: number;
      readonly requestKind: RequestKind;
      readonly answer: Answer;
    }
  | { readonly type: 'timer'; readonly timer: string }
  | { readonly type: 'bitChanged'; readonly value: boolean }
  | { readonly type: 'markEnrollmentRequired'; readonly seenEpoch: number }
  | { readonly type: 'meLoaded'; readonly seenEpoch: number; readonly me: MeResponse };

export type Effect =
  | { readonly type: 'writeBit'; readonly value: boolean }
  | { readonly type: 'send'; readonly request: number; readonly spec: RequestSpec; readonly timeoutMs: number }
  | { readonly type: 'abort'; readonly request: number }
  | { readonly type: 'detach'; readonly request: number }
  | { readonly type: 'startTimer'; readonly timer: string; readonly ms: number }
  | { readonly type: 'cancelTimer'; readonly timer: string }
  | { readonly type: 'resolve'; readonly callerId: number; readonly result: CommandResult }
  | { readonly type: 'navigate'; readonly notice: NoticeKey | null; readonly when: NavigateWhen }
  /**
   * The start-up "cannot reach the server" state: `report` it; the restore `resolved` it (dismiss and go to its
   * retry URL) or ended signed out (`to-login`: dismiss and go to the sign-in page). The runner applies
   * `resolved`/`to-login` only if a restore problem is showing.
   */
  | { readonly type: 'problem'; readonly action: 'report' | 'resolved' | 'to-login' };

export interface StepResult {
  readonly model: Model;
  readonly effects: readonly Effect[];
}

// ---------------------------------------------------------------------------------------------------------------
// Public helpers
// ---------------------------------------------------------------------------------------------------------------

export function initialModel(bit: boolean): Model {
  return {
    phase: { kind: 'signed-out', epoch: 0, notice: null, urlNoticeAllowed: false },
    bit,
    started: false,
    running: null,
    detached: [],
    queue: [],
    nextId: 1,
  };
}

/**
 * The detached gate (rule 5.3): a session-creating request of this tab was preempted and is still open, or the
 * integrity sign-out that must follow its settlement has not started yet.
 */
export function detachedOpen(model: Model): boolean {
  return (
    model.detached.length > 0 ||
    model.queue.some((q) => q.command.kind === 'signOut' && q.command.trigger === 'integrity')
  );
}

/** The notice the sign-in page shows (ADR-0008 section 7). Only meaningful while signed out. */
export function displayedNotice(model: Model): NoticeKey | null {
  const phase = model.phase;
  if (phase.kind !== 'signed-out') {
    return null;
  }
  if (model.bit) {
    return 'signout-unconfirmed';
  }
  // Another tab confirmed the sign-out or signed in since: this tab claims nothing.
  return phase.notice === 'signout-unconfirmed' ? null : phase.notice;
}

function isValidUserId(value: unknown): value is string {
  return typeof value === 'string' && USER_ID_PATTERN.test(value);
}

/** 401 with no problem body (a bearer rejection) or tagged `unauthorized`. */
export function isBearerRejection(error: ApiError): boolean {
  return error.status === 401 && (error.code === null || error.code === ProblemCode.Unauthorized);
}

const TERMINAL_401_CODES: ReadonlySet<string> = new Set([
  ProblemCode.InvalidRefreshToken,
  ProblemCode.RefreshTokenReused,
  ProblemCode.SessionExpired,
  // Only reaches the classifier after its one retry.
  ProblemCode.RefreshTokenSuperseded,
  ProblemCode.Unauthorized,
]);

/**
 * True only for answers that prove the session is over: a bare 401, or 401 with one of TERMINAL_401_CODES.
 * Status 0, 429, 5xx and 503 `service_busy` are temporary and never sign the parent out (I4).
 */
export function isTerminalAuthFailure(error: ApiError): boolean {
  return error.status === 401 && (error.code === null || TERMINAL_401_CODES.has(error.code));
}

/** Timer keys: `<kind>:<id>`. */
const timerKey = {
  soft: (runId: number) => `soft:${runId}`,
  retry: (runId: number) => `retry:${runId}`,
  writer: (request: number) => `writer:${request}`,
} as const;

/** The writer-wait timer of a detached request (the runner's fail-closed path keeps it, see `auth-session.ts`). */
export function writerTimer(request: number): string {
  return timerKey.writer(request);
}

/** Error handed to a caller whose request was aborted at its hard timeout. */
export const TIMEOUT_ERROR: ApiError = { status: 0, code: null, fieldErrors: {}, retryAfterSeconds: null };
/** Error handed to a caller whose 2xx answer could not be used (missing or malformed fields, bad `userId`). */
export const MALFORMED_RESPONSE_ERROR: ApiError = { status: -1, code: null, fieldErrors: {}, retryAfterSeconds: null };
/**
 * A request that completed without any answer (no value, no error). Status 0, like a lost connection, so it is
 * counted pessimistically: temporary for a refresh, an error for a sign-in, 'possibly-cookie' for a detached
 * request, unconfirmed for a logout.
 */
export const EMPTY_RESPONSE_ERROR: ApiError = { status: 0, code: null, fieldErrors: {}, retryAfterSeconds: null };
const COOKIE_SETTING: ReadonlySet<RequestKind> = new Set(['confirm', 'login', 'register', 'loginMfa', 'refresh']);

// ---------------------------------------------------------------------------------------------------------------
// The reducer
// ---------------------------------------------------------------------------------------------------------------

export function step(model: Model, event: MachineEvent): StepResult {
  const ctx = new Ctx(model);
  switch (event.type) {
    case 'enqueue':
      onEnqueue(ctx, event.callerId, event.command);
      break;
    case 'settled':
      onSettled(ctx, event.request, event.requestKind, event.answer);
      break;
    case 'timer':
      onTimer(ctx, event.timer);
      break;
    case 'bitChanged':
      onBitChanged(ctx, event.value);
      break;
    case 'markEnrollmentRequired':
      onMarkEnrollmentRequired(ctx, event.seenEpoch);
      break;
    case 'meLoaded':
      onMeLoaded(ctx, event.seenEpoch, event.me);
      break;
  }
  pump(ctx);
  return { model: ctx.m, effects: ctx.fx };
}

type Mutable<T> = { -readonly [K in keyof T]: T[K] };
type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

class Ctx {
  readonly fx: Effect[] = [];
  readonly m: Mutable<Omit<Model, 'detached' | 'queue'>> & { detached: Detached[]; queue: Queued[] };

  constructor(model: Model) {
    this.m = { ...model, detached: [...model.detached], queue: [...model.queue] };
  }

  newId(): number {
    const id = this.m.nextId;
    this.m.nextId = id + 1;
    return id;
  }

  emit(effect: Effect): void {
    this.fx.push(effect);
  }

  resolve(callerId: number | null, result: CommandResult): void {
    if (callerId !== null) {
      this.emit({ type: 'resolve', callerId, result });
    }
  }

  /** Every phase entry gets a new epoch (the only same-epoch change is SignedIn → SignedIn, done in place). */
  enter(next: DistributiveOmit<Phase, 'epoch'>): void {
    this.m.phase = { ...next, epoch: this.m.phase.epoch + 1 } as Phase;
  }

  writeBit(value: boolean): void {
    this.emit({ type: 'writeBit', value });
    this.m.bit = value;
  }

  send(spec: RequestSpec, timeoutMs: number): number {
    const request = this.newId();
    this.emit({ type: 'send', request, spec, timeoutMs });
    return request;
  }

  signedIn(): SignedInPhase {
    const phase = this.m.phase;
    if (phase.kind !== 'signed-in') {
      throw new Error('session machine: expected SignedIn');
    }
    return phase;
  }

  signingOut(): { phase: SigningOutPhase; run: SignOutRun } {
    const phase = this.m.phase;
    const run = this.m.running;
    if (phase.kind !== 'signing-out' || run?.kind !== 'signOut') {
      throw new Error('session machine: expected SigningOut with its sign-out running');
    }
    return { phase, run };
  }
}

function isGated(command: Command): boolean {
  return (
    command.kind === 'login' || command.kind === 'register' || command.kind === 'loginMfa' || command.kind === 'restore'
  );
}

function rejectedBusy(command: Command): CommandResult {
  return command.kind === 'restore' ? 'busy' : { kind: 'rejected', reason: 'busy' };
}

function isPreemptive(command: Command): boolean {
  return (
    (command.kind === 'signOut' && (command.trigger === 'user' || command.trigger === 'integrity')) ||
    command.kind === 'endLocally'
  );
}

function onEnqueue(ctx: Ctx, callerId: number | null, command: Command): void {
  const phase = ctx.m.phase;
  // Preemptive commands bypass the queue (section 4).
  if (phase.kind === 'signed-in' && isPreemptive(command)) {
    evaluateSignedIn(ctx, callerId, command);
    return;
  }
  // Commands that carry no epoch and only make sense for the session they were asked for are decided now, so a
  // queued one can never act on a session that a sign-in running ahead of it creates (code review D1-R5 L1).
  if (phase.kind !== 'signed-in') {
    if (command.kind === 'endLocally') {
      ctx.resolve(callerId, null);
      return;
    }
    if (command.kind === 'confirm') {
      ctx.resolve(callerId, {
        kind: 'rejected',
        reason: phase.kind === 'signing-out' ? 'discarded' : 'not-signed-in',
      });
      return;
    }
    if (phase.kind === 'signed-out' && command.kind === 'signOut' && command.trigger === 'user') {
      // Transition table: `signOut('user')` in SignedOut is a no-op (bit clear) or a `retry` (bit set). Queued as
      // a `retry`, it is also a no-op if a sign-in running ahead of it ends in SignedIn.
      ctx.m.queue.push({ callerId, command: { kind: 'signOut', trigger: 'retry' } });
      return;
    }
  }
  // The detached gate (SignedOut only, rule 5.3) is evaluated at enqueue time too, so credentials are never queued
  // behind a detached request (they may wait behind a running command, which is bounded by its hard timeout). In
  // Restoring and SigningOut the column's own answer applies (`restore` in SigningOut: `discarded`).
  if (phase.kind === 'signed-out' && isGated(command) && detachedOpen(ctx.m)) {
    ctx.resolve(callerId, rejectedBusy(command));
    return;
  }
  // Restoring and SigningOut are owned by their running command; every other command is decided now.
  if (phase.kind === 'restoring' || phase.kind === 'signing-out') {
    decideWhileOwned(ctx, callerId, command);
    return;
  }
  // Single flight: a refresh for the current epoch joins the one already running.
  const running = ctx.m.running;
  if (
    command.kind === 'refresh' &&
    running?.kind === 'refresh' &&
    phase.kind === 'signed-in' &&
    command.seenEpoch === phase.epoch
  ) {
    join(ctx, callerId);
    return;
  }
  ctx.m.queue.push({ callerId, command });
}

/** Evaluates queued commands at the head of the queue, against the then-current model (rule 5.1). */
function pump(ctx: Ctx): void {
  while (ctx.m.queue.length > 0) {
    const kind = ctx.m.phase.kind;
    if (kind === 'restoring' || kind === 'signing-out') {
      const next = ctx.m.queue.shift()!;
      decideWhileOwned(ctx, next.callerId, next.command);
      continue;
    }
    if (ctx.m.running !== null) {
      return;
    }
    const next = ctx.m.queue.shift()!;
    if (kind === 'signed-out' && isGated(next.command) && detachedOpen(ctx.m)) {
      ctx.resolve(next.callerId, rejectedBusy(next.command));
    } else if (kind === 'signed-in') {
      evaluateSignedIn(ctx, next.callerId, next.command);
    } else {
      evaluateSignedOut(ctx, next.callerId, next.command);
    }
  }
}

function join(ctx: Ctx, callerId: number | null): void {
  const running = ctx.m.running;
  if (running !== null && callerId !== null) {
    ctx.m.running = { ...running, callers: [...running.callers, { id: callerId, via: 'command' }] };
  }
}

/** Transition table (section 4), columns "SignedOut, bit clear" and "SignedOut, bit set". */
function evaluateSignedOut(ctx: Ctx, callerId: number | null, command: Command): void {
  const bit = ctx.m.bit;
  switch (command.kind) {
    case 'start':
      if (ctx.m.started) {
        ctx.resolve(callerId, 'signed-out');
        return;
      }
      ctx.m.started = true;
      if (bit) {
        startSignOutFromSignedOut(ctx, callerOf(callerId, 'start'), 'startup', false);
      } else {
        startRestore(ctx, callerOf(callerId, 'start'), true);
      }
      return;
    case 'restore':
      if (bit) {
        // The parent wanted to be signed out: no request.
        ctx.emit({ type: 'problem', action: 'to-login' });
        ctx.resolve(callerId, 'ended');
        return;
      }
      startRestore(ctx, callerOf(callerId, 'command'), false);
      return;
    case 'login':
    case 'register':
    case 'loginMfa':
      startSignIn(ctx, callerId, command);
      return;
    case 'refresh':
      ctx.resolve(callerId, 'discarded');
      return;
    case 'confirm':
      ctx.resolve(callerId, { kind: 'rejected', reason: 'not-signed-in' });
      return;
    case 'signOut':
      if (command.trigger === 'integrity') {
        startSignOutFromSignedOut(ctx, callerOf(callerId, 'command'), 'integrity', command.afterAbort ?? false);
      } else if (bit) {
        // `user` with the bit set is treated as `retry`.
        const trigger = command.trigger === 'user' ? 'retry' : command.trigger;
        startSignOutFromSignedOut(ctx, callerOf(callerId, 'command'), trigger, false);
      } else {
        ctx.resolve(callerId, null);
      }
      return;
    case 'endLocally':
      ctx.resolve(callerId, null);
      return;
  }
}

/** Transition table (section 4), column "SignedIn" (its P rows arrive here from enqueue, bypassing the queue). */
function evaluateSignedIn(ctx: Ctx, callerId: number | null, command: Command): void {
  const phase = ctx.signedIn();
  switch (command.kind) {
    case 'start':
      ctx.m.started = true;
      ctx.resolve(callerId, 'signed-in');
      return;
    case 'restore':
      ctx.resolve(callerId, 'refreshed');
      return;
    case 'login':
    case 'register':
    case 'loginMfa':
      ctx.resolve(callerId, { kind: 'rejected', reason: 'already-signed-in' });
      return;
    case 'refresh':
      if (command.seenEpoch !== phase.epoch) {
        ctx.resolve(callerId, 'discarded');
      } else if (command.seenTokenVersion < phase.tokenVersion) {
        // A newer token already exists: no request.
        ctx.resolve(callerId, 'refreshed');
      } else {
        startRefresh(ctx, callerId);
      }
      return;
    case 'confirm':
      if (!phase.token.mfaEnrollmentRequired) {
        ctx.resolve(callerId, { kind: 'rejected', reason: 'not-allowed' });
      } else {
        startConfirm(ctx, callerId, command.code);
      }
      return;
    case 'signOut':
      if (command.trigger === 'user' || command.trigger === 'integrity') {
        signOutFromSignedIn(ctx, callerId, command.trigger, command.afterAbort ?? false);
      } else {
        ctx.resolve(callerId, null);
      }
      return;
    case 'endLocally':
      preempt(ctx);
      ctx.enter({ kind: 'signed-out', notice: command.reason, urlNoticeAllowed: false });
      ctx.emit({ type: 'navigate', notice: command.reason, when: 'always' });
      ctx.resolve(callerId, null);
      return;
  }
}

/** Transition table (section 4), columns "Restoring" and "SigningOut": decided at once, never queued. */
function decideWhileOwned(ctx: Ctx, callerId: number | null, command: Command): void {
  const signingOut = ctx.m.phase.kind === 'signing-out';
  switch (command.kind) {
    case 'start':
      ctx.resolve(callerId, 'signed-out');
      return;
    case 'restore':
      if (signingOut) {
        ctx.resolve(callerId, 'discarded');
      } else {
        join(ctx, callerId); // "Try again" joins the open restore: one refresh per cookie (closes R1).
      }
      return;
    case 'login':
    case 'register':
    case 'loginMfa':
      ctx.resolve(callerId, { kind: 'rejected', reason: 'busy' });
      return;
    case 'refresh':
      ctx.resolve(callerId, 'discarded');
      return;
    case 'confirm':
      ctx.resolve(callerId, { kind: 'rejected', reason: signingOut ? 'discarded' : 'not-signed-in' });
      return;
    case 'signOut':
      if (signingOut && (command.trigger === 'user' || command.trigger === 'retry' || command.trigger === 'integrity')) {
        join(ctx, callerId);
      } else {
        ctx.resolve(callerId, null);
      }
      return;
    case 'endLocally':
      ctx.resolve(callerId, null);
      return;
  }
}

function callerOf(callerId: number | null, via: Caller['via']): Caller | null {
  return callerId === null ? null : { id: callerId, via };
}

function callers(caller: Caller | null): readonly Caller[] {
  return caller === null ? [] : [caller];
}

// --- starting commands ------------------------------------------------------------------------------------------

function startRestore(ctx: Ctx, caller: Caller | null, atStart: boolean): void {
  const id = ctx.newId();
  ctx.enter({ kind: 'restoring', slow: false });
  const request = ctx.send({ kind: 'refresh' }, COMMAND_HARD_TIMEOUT_MS);
  ctx.m.running = {
    kind: 'restore',
    id,
    callers: callers(caller),
    request,
    retried: false,
    atStart,
  };
  ctx.emit({ type: 'startTimer', timer: timerKey.soft(id), ms: RESTORE_SOFT_TIMEOUT_MS });
}

function startSignIn(
  ctx: Ctx,
  callerId: number | null,
  command: Extract<Command, { kind: 'login' | 'register' | 'loginMfa' }>,
): void {
  const id = ctx.newId();
  const spec: RequestSpec =
    command.kind === 'loginMfa'
      ? { kind: 'loginMfa', request: command.request }
      : { kind: command.kind, credentials: command.credentials };
  const request = ctx.send(spec, COMMAND_HARD_TIMEOUT_MS);
  ctx.m.running = {
    kind: command.kind,
    id,
    callers: callers(callerOf(callerId, 'command')),
    request,
    // Only the email is kept (memory, for the enrollment form); the password went out with the request.
    email: command.kind === 'loginMfa' ? null : command.credentials.email,
  };
}

function startRefresh(ctx: Ctx, callerId: number | null): void {
  const id = ctx.newId();
  const request = ctx.send({ kind: 'refresh' }, COMMAND_HARD_TIMEOUT_MS);
  ctx.m.running = {
    kind: 'refresh',
    id,
    callers: callers(callerOf(callerId, 'command')),
    request,
    retried: false,
  };
}

function startConfirm(ctx: Ctx, callerId: number | null, code: string): void {
  const phase = ctx.signedIn();
  const id = ctx.newId();
  const request = ctx.send({ kind: 'confirm', code, bearer: phase.token.accessToken }, COMMAND_HARD_TIMEOUT_MS);
  ctx.m.running = {
    kind: 'confirm',
    id,
    callers: callers(callerOf(callerId, 'command')),
    code,
    stage: 'confirm',
    request,
    refreshRetried: false,
  };
}

/** `signOut('user' | 'integrity')` from SignedIn (P): bit first, then preempt, then the logout. */
function signOutFromSignedIn(
  ctx: Ctx,
  callerId: number | null,
  trigger: 'user' | 'integrity',
  afterAbort: boolean,
): void {
  const bearer = trigger === 'user' ? ctx.signedIn().token.accessToken : null;
  // Rule 3: the bit is written synchronously before any abort, detach or logout request.
  ctx.writeBit(true);
  preempt(ctx);
  ctx.enter({ kind: 'signing-out', bitOwned: true, navigateAtEnd: 'always' });
  ctx.emit({ type: 'navigate', notice: null, when: 'always' });
  beginSignOut(ctx, callerOf(callerId, 'command'), bearer, afterAbort);
}

function startSignOutFromSignedOut(
  ctx: Ctx,
  caller: Caller | null,
  trigger: SignOutTrigger,
  afterAbort: boolean,
): void {
  ctx.writeBit(true);
  ctx.enter({
    kind: 'signing-out',
    bitOwned: true,
    navigateAtEnd: trigger === 'startup' ? 'always' : 'if-on-login',
  });
  beginSignOut(ctx, caller, null, afterAbort);
}

function beginSignOut(ctx: Ctx, caller: Caller | null, bearer: string | null, afterAbort: boolean): void {
  ctx.m.running = {
    kind: 'signOut',
    id: ctx.newId(),
    callers: callers(caller),
    logout: null,
    logoutSentAtSeq: 0,
    okAtSeq: null,
    seq: 0,
    aborted: afterAbort,
  };
  sendLogout(ctx, bearer);
}

function sendLogout(ctx: Ctx, bearer: string | null): void {
  const { run } = ctx.signingOut();
  const logout = ctx.send({ kind: 'logout', bearer }, LOGOUT_TIMEOUT_MS);
  ctx.m.running = { ...run, logout, logoutSentAtSeq: run.seq };
}

// --- preemption (rule 5.2) --------------------------------------------------------------------------------------

/**
 * Releases the running command's callers at once (`superseded`; its result is never adopted), cancels its
 * timers, and handles its request by kind: rotation-only requests (refresh, restore) are aborted; session-creating
 * requests (confirm, login, register, login/mfa) are detached and stay open (bounded by SIGNOUT_WRITER_WAIT_MS).
 */
function preempt(ctx: Ctx): void {
  const run = ctx.m.running;
  if (run === null) {
    return;
  }
  ctx.m.running = null;
  for (const caller of run.callers) {
    ctx.resolve(caller.id, supersededResult(run, caller));
  }
  switch (run.kind) {
    case 'restore':
      ctx.emit({ type: 'cancelTimer', timer: timerKey.soft(run.id) });
      cancelRetryAndAbort(ctx, run.id, run.request);
      return;
    case 'refresh':
      cancelRetryAndAbort(ctx, run.id, run.request);
      return;
    case 'confirm':
      if (run.stage === 'refresh' || run.stage === 'refresh-wait') {
        cancelRetryAndAbort(ctx, run.id, run.request);
      } else if (run.request !== null) {
        detach(ctx, run.request);
      }
      return;
    case 'login':
    case 'register':
    case 'loginMfa':
      detach(ctx, run.request);
      return;
    case 'signOut':
      // Never preempted: every preempting command joins or defers to a running sign-out.
      return;
  }
}

function cancelRetryAndAbort(ctx: Ctx, runId: number, request: number | null): void {
  ctx.emit({ type: 'cancelTimer', timer: timerKey.retry(runId) });
  if (request !== null) {
    ctx.emit({ type: 'abort', request });
  }
}

function detach(ctx: Ctx, request: number): void {
  ctx.m.detached.push({ request });
  ctx.emit({ type: 'detach', request });
  ctx.emit({ type: 'startTimer', timer: timerKey.writer(request), ms: SIGNOUT_WRITER_WAIT_MS });
}

function supersededResult(run: Running, caller: Caller): CommandResult {
  switch (run.kind) {
    case 'restore':
      return caller.via === 'start' ? 'signed-out' : 'ended';
    case 'refresh':
      return 'discarded';
    case 'signOut':
      return null;
    default:
      return { kind: 'superseded' };
  }
}

// --- settlements --------------------------------------------------------------------------------------------------

function onSettled(ctx: Ctx, request: number, requestKind: RequestKind, answer: Answer): void {
  const run = ctx.m.running;
  if (run !== null && requestOf(run) === request) {
    settleRunning(ctx, run, answer);
    return;
  }
  const index = ctx.m.detached.findIndex((d) => d.request === request);
  if (index >= 0) {
    ctx.m.detached.splice(index, 1);
    ctx.emit({ type: 'cancelTimer', timer: timerKey.writer(request) });
    settleDetached(ctx, classifyDetached(answer));
    return;
  }
  // Defensive cookie rule (rule 5.4): a successful cookie-setting answer for a command that is no longer running
  // is never adopted; whatever cookie it stored is ended.
  if (answer.kind === 'ok' && COOKIE_SETTING.has(requestKind)) {
    settleDetached(ctx, 'cookie');
  }
}

function requestOf(run: Running): number | null {
  return run.kind === 'signOut' ? run.logout : run.request;
}

/**
 * The running command's open request, and whether it is session-creating (rule 5.2: login, register, login/mfa, and
 * a confirm in its confirm or retry stage) or not (refresh, restore, confirm's inline refresh, logout). For the
 * runner's fail-closed path, which must treat it the way a preemption would.
 */
export function runningRequest(run: Running): { readonly request: number; readonly sessionCreating: boolean } | null {
  const request = requestOf(run);
  if (request === null) {
    return null;
  }
  const sessionCreating =
    run.kind === 'login' ||
    run.kind === 'register' ||
    run.kind === 'loginMfa' ||
    (run.kind === 'confirm' && (run.stage === 'confirm' || run.stage === 'retry'));
  return { request, sessionCreating };
}

/**
 * Whether the machine would have treated this settlement as possibly having stored a cookie the tab does not hold:
 * a session-creating request (running or detached) answered 2xx or status 0 or timed out (rule 5.2), or a 2xx
 * cookie-setting answer for a request nothing is waiting for (rule 5.4). For the runner's fail-closed path, which
 * cannot hand the settlement to the machine and keeps its pessimistic consequence instead (the bit).
 */
export function settlementMayHaveSetCookie(
  model: Model,
  event: Extract<MachineEvent, { readonly type: 'settled' }>,
): boolean {
  const run = model.running;
  const running = run === null ? null : runningRequest(run);
  if (running !== null && running.request === event.request) {
    return running.sessionCreating && classifyDetached(event.answer) !== 'none';
  }
  if (model.detached.some((d) => d.request === event.request)) {
    return classifyDetached(event.answer) !== 'none';
  }
  return event.answer.kind === 'ok' && COOKIE_SETTING.has(event.requestKind);
}

type DetachedSettlement = 'cookie' | 'aborted' | 'none';

/** Rule 5.2: 'possibly-cookie' if 2xx or status 0, or aborted by a timeout; anything else is 'no-cookie'. */
function classifyDetached(answer: Answer): DetachedSettlement {
  switch (answer.kind) {
    case 'ok':
      return 'cookie';
    case 'timeout':
      return 'aborted';
    case 'error':
      return answer.error.status === 0 ? 'cookie' : 'none';
  }
}

function settleDetached(ctx: Ctx, settlement: DetachedSettlement): void {
  const phase = ctx.m.phase;
  if (phase.kind === 'signing-out') {
    const { run } = ctx.signingOut();
    if (settlement !== 'none') {
      ctx.m.running = { ...run, seq: run.seq + 1, aborted: run.aborted || settlement === 'aborted' };
    }
    advanceSignOut(ctx);
    return;
  }
  if (settlement === 'none') {
    return; // The gate opens (if this was the last one).
  }
  const afterAbort = settlement === 'aborted';
  if (phase.kind === 'signed-in') {
    signOutFromSignedIn(ctx, null, 'integrity', afterAbort);
    return;
  }
  // SignedOut (reached through endLocally or another tab's sign-out): the integrity sign-out goes first.
  ctx.m.queue.unshift({ callerId: null, command: { kind: 'signOut', trigger: 'integrity', afterAbort } });
}

function onTimer(ctx: Ctx, timer: string): void {
  const separator = timer.indexOf(':');
  const kind = timer.slice(0, separator);
  const id = Number(timer.slice(separator + 1));
  const run = ctx.m.running;
  switch (kind) {
    case 'soft':
      if (run?.kind === 'restore' && run.id === id && ctx.m.phase.kind === 'restoring' && !ctx.m.phase.slow) {
        ctx.m.phase = { ...ctx.m.phase, slow: true };
        ctx.emit({ type: 'problem', action: 'report' });
        // The initializer stops waiting; "Try again" callers keep waiting for the request.
        for (const caller of run.callers) {
          if (caller.via === 'start') {
            ctx.resolve(caller.id, 'unavailable');
          }
        }
        ctx.m.running = { ...run, callers: run.callers.filter((c) => c.via !== 'start') };
      }
      return;
    case 'retry':
      if (run === null || run.id !== id) {
        return; // Cancelled by a preemption: no new request (F4).
      }
      if ((run.kind === 'restore' || run.kind === 'refresh') && run.request === null) {
        ctx.m.running = { ...run, request: ctx.send({ kind: 'refresh' }, COMMAND_HARD_TIMEOUT_MS) };
      } else if (run.kind === 'confirm' && run.stage === 'refresh-wait') {
        ctx.m.running = {
          ...run,
          stage: 'refresh',
          request: ctx.send({ kind: 'refresh' }, COMMAND_HARD_TIMEOUT_MS),
        };
      }
      return;
    case 'writer': {
      const index = ctx.m.detached.findIndex((d) => d.request === id);
      if (index < 0) {
        return;
      }
      ctx.m.detached.splice(index, 1);
      ctx.emit({ type: 'abort', request: id });
      settleDetached(ctx, 'aborted');
      return;
    }
    default:
      return;
  }
}

function settleRunning(ctx: Ctx, run: Running, answer: Answer): void {
  switch (run.kind) {
    case 'restore':
      settleRestore(ctx, run, answer);
      return;
    case 'refresh':
      settleRefresh(ctx, run, answer);
      return;
    case 'login':
    case 'register':
    case 'loginMfa':
      settleSignIn(ctx, run, answer);
      return;
    case 'confirm':
      settleConfirm(ctx, run, answer);
      return;
    case 'signOut':
      if (answer.kind === 'ok') {
        ctx.m.running = { ...run, logout: null, okAtSeq: run.logoutSentAtSeq };
        advanceSignOut(ctx);
      } else {
        finishSignOut(ctx, 'unconfirmed');
      }
      return;
  }
}

function isSuperseded(answer: Answer): boolean {
  return (
    answer.kind === 'error' &&
    answer.error.status === 401 &&
    answer.error.code === ProblemCode.RefreshTokenSuperseded
  );
}

function isTerminal(answer: Answer): boolean {
  return answer.kind === 'error' && isTerminalAuthFailure(answer.error);
}

function waitForSupersededRetry(ctx: Ctx, run: RestoreRun | RefreshRun): void {
  ctx.m.running = { ...run, request: null, retried: true };
  ctx.emit({ type: 'startTimer', timer: timerKey.retry(run.id), ms: SUPERSEDED_RETRY_DELAY_MS });
}

function settleRestore(ctx: Ctx, run: RestoreRun, answer: Answer): void {
  if (isSuperseded(answer) && !run.retried) {
    waitForSupersededRetry(ctx, run);
    return;
  }
  ctx.m.running = null;
  ctx.emit({ type: 'cancelTimer', timer: timerKey.soft(run.id) });
  const auth = answer.kind === 'ok' ? readAuthenticated(answer.body) : null;
  let outcome: RefreshOutcome;
  if (auth !== null) {
    ctx.enter(signedInPhase(auth, null));
    ctx.emit({ type: 'problem', action: 'resolved' });
    outcome = 'refreshed';
  } else if (isTerminal(answer)) {
    // Section 7: a `?notice=` from the URL is used only after the page-load restore ended with a terminal 401.
    ctx.enter({ kind: 'signed-out', notice: null, urlNoticeAllowed: run.atStart });
    ctx.emit({ type: 'problem', action: 'to-login' });
    outcome = 'ended';
  } else {
    // Temporary, hard timeout, or a 2xx that cannot be used (missing or malformed userId).
    ctx.enter({ kind: 'signed-out', notice: null, urlNoticeAllowed: false });
    ctx.emit({ type: 'problem', action: 'report' });
    outcome = 'unavailable';
  }
  for (const caller of run.callers) {
    ctx.resolve(caller.id, caller.via === 'start' ? startOutcomeOf(outcome) : outcome);
  }
}

function startOutcomeOf(outcome: RefreshOutcome): StartOutcome {
  switch (outcome) {
    case 'refreshed':
      return 'signed-in';
    case 'unavailable':
      return 'unavailable';
    default:
      return 'signed-out';
  }
}

function settleRefresh(ctx: Ctx, run: RefreshRun, answer: Answer): void {
  if (isSuperseded(answer) && !run.retried) {
    waitForSupersededRetry(ctx, run);
    return;
  }
  ctx.m.running = null;
  const outcome = applyRefreshAnswer(ctx, answer);
  for (const caller of run.callers) {
    ctx.resolve(caller.id, outcome);
  }
}

/**
 * The refresh row of the settlement table (also used by confirm's inline refresh). Returns `refreshed` (token
 * adopted, same epoch), `ended` (SignedOut and navigated) or `unavailable` (nothing changed).
 */
function applyRefreshAnswer(ctx: Ctx, answer: Answer): RefreshOutcome {
  const phase = ctx.signedIn();
  if (answer.kind === 'ok') {
    const auth = readAuthenticated(answer.body);
    if (auth === null) {
      return 'unavailable';
    }
    if (auth.userId !== phase.userId) {
      // F3 / I2: the cookie now belongs to another parent's live session (another tab signed in). Drop the token,
      // and send no logout: that session is not ours to end.
      ctx.enter({ kind: 'signed-out', notice: 'other-account', urlNoticeAllowed: false });
      ctx.emit({ type: 'navigate', notice: 'other-account', when: 'always' });
      return 'ended';
    }
    adopt(ctx, auth);
    return 'refreshed';
  }
  if (isTerminal(answer)) {
    ctx.enter({ kind: 'signed-out', notice: 'session-ended', urlNoticeAllowed: false });
    ctx.emit({ type: 'navigate', notice: 'session-ended', when: 'always' });
    return 'ended';
  }
  return 'unavailable';
}

/** SignedIn → SignedIn: same parent, same epoch, newer token. */
function adopt(ctx: Ctx, auth: AuthenticatedFields): void {
  const phase = ctx.signedIn();
  const me = phase.me && !auth.mfaEnrollmentRequired ? { ...phase.me, mfaEnrollmentRequired: false } : phase.me;
  ctx.m.phase = { ...phase, token: auth.token, tokenVersion: phase.tokenVersion + 1, me };
}

function settleSignIn(ctx: Ctx, run: SignInRun, answer: Answer): void {
  ctx.m.running = null;
  const callerIds = run.callers.map((c) => c.id);
  const resolveAll = (result: CommandResult): void => callerIds.forEach((id) => ctx.resolve(id, result));
  switch (answer.kind) {
    case 'timeout':
      clearSignedOutNotice(ctx);
      resolveAll({ kind: 'error', error: TIMEOUT_ERROR });
      return;
    case 'error':
      clearSignedOutNotice(ctx);
      resolveAll({ kind: 'error', error: answer.error });
      return;
    case 'ok': {
      if (run.kind === 'login') {
        const challenge = readMfaRequired(answer.body);
        if (challenge !== null) {
          // No cookie, no session; the bit stays as it is. The challenge goes to the caller, not the model.
          resolveAll({ kind: 'mfa-required', challenge });
          return;
        }
      }
      const auth = readAuthenticated(answer.body);
      if (auth === null) {
        clearSignedOutNotice(ctx);
        resolveAll({ kind: 'error', error: MALFORMED_RESPONSE_ERROR });
        return;
      }
      // The server revoked the replaced cookie's session: the pending sign-out is done.
      ctx.writeBit(false);
      ctx.enter(signedInPhase(auth, run.email));
      resolveAll({ kind: 'signed-in', enrollmentRequired: auth.token.mfaEnrollmentRequired });
      return;
    }
  }
}

/**
 * A failed sign-in makes the earlier notice stale ("You have signed out", a URL notice): the page shows the error
 * instead. Same phase and epoch; only the notice goes. A set bit still shows "could not confirm" (section 7).
 */
function clearSignedOutNotice(ctx: Ctx): void {
  const phase = ctx.m.phase;
  if (phase.kind === 'signed-out') {
    ctx.m.phase = { ...phase, notice: null, urlNoticeAllowed: false };
  }
}

function settleConfirm(ctx: Ctx, run: ConfirmRun, answer: Answer): void {
  const resolveAll = (result: CommandResult): void => run.callers.forEach((c) => ctx.resolve(c.id, result));
  if (run.stage === 'confirm' || run.stage === 'retry') {
    if (answer.kind === 'error' && run.stage === 'confirm' && isBearerRejection(answer.error)) {
      // The access token expired: refresh inside this command (a refresh queued behind it would deadlock).
      ctx.m.running = { ...run, stage: 'refresh', request: ctx.send({ kind: 'refresh' }, COMMAND_HARD_TIMEOUT_MS) };
      return;
    }
    ctx.m.running = null;
    if (answer.kind === 'timeout') {
      resolveAll({ kind: 'error', error: TIMEOUT_ERROR });
      return;
    }
    if (answer.kind === 'error') {
      resolveAll({ kind: 'error', error: answer.error });
      return;
    }
    const enrolled = readEnrolled(answer.body);
    if (enrolled === null || enrolled.userId !== ctx.signedIn().userId) {
      // A cookie was set for a session this tab cannot attribute: end it (integrity sign-out).
      resolveAll({ kind: 'superseded' });
      signOutFromSignedIn(ctx, null, 'integrity', false);
      return;
    }
    adopt(ctx, enrolled);
    // Recovery codes are passed through to the caller and never stored in the model.
    resolveAll({ kind: 'enrolled', recoveryCodes: enrolled.recoveryCodes });
    return;
  }

  // The inline refresh.
  if (isSuperseded(answer) && !run.refreshRetried) {
    ctx.m.running = { ...run, stage: 'refresh-wait', request: null, refreshRetried: true };
    ctx.emit({ type: 'startTimer', timer: timerKey.retry(run.id), ms: SUPERSEDED_RETRY_DELAY_MS });
    return;
  }
  const outcome = applyRefreshAnswer(ctx, answer);
  if (outcome === 'refreshed') {
    const bearer = ctx.signedIn().token.accessToken;
    ctx.m.running = {
      ...run,
      stage: 'retry',
      request: ctx.send({ kind: 'confirm', code: run.code, bearer }, COMMAND_HARD_TIMEOUT_MS),
    };
    return;
  }
  ctx.m.running = null;
  if (outcome === 'ended') {
    resolveAll({ kind: 'superseded' });
    return;
  }
  const error =
    answer.kind === 'error' ? answer.error : answer.kind === 'timeout' ? TIMEOUT_ERROR : MALFORMED_RESPONSE_ERROR;
  resolveAll({ kind: 'error', error });
}

// --- sign-out (rule 5.3) ------------------------------------------------------------------------------------------

/**
 * Ends SigningOut as `signed-out` only when (a) no detached request is open, (b) a logout sent after the last
 * 'possibly-cookie' settlement returned 2xx (sending one cookie-only logout if needed), and (c) the bit is still
 * this tab's to clear. An aborted detached request makes the ending `signout-unconfirmed` with the bit kept.
 */
function advanceSignOut(ctx: Ctx): void {
  const { phase, run } = ctx.signingOut();
  if (run.logout !== null || ctx.m.detached.length > 0) {
    return;
  }
  if (run.okAtSeq !== run.seq) {
    sendLogout(ctx, null);
    return;
  }
  finishSignOut(ctx, !run.aborted && phase.bitOwned && ctx.m.bit ? 'confirmed' : 'unconfirmed');
}

function finishSignOut(ctx: Ctx, outcome: LogoutOutcome): void {
  const { phase, run } = ctx.signingOut();
  ctx.m.running = null;
  if (outcome === 'confirmed') {
    ctx.writeBit(false);
  }
  const notice = SIGN_OUT_NOTICE[outcome];
  ctx.enter({ kind: 'signed-out', notice, urlNoticeAllowed: false });
  for (const caller of run.callers) {
    ctx.resolve(caller.id, outcome);
  }
  ctx.emit({ type: 'navigate', notice, when: phase.navigateAtEnd });
}

// --- external events ----------------------------------------------------------------------------------------------

/** External events table (section 4). */
function onBitChanged(ctx: Ctx, value: boolean): void {
  ctx.m.bit = value;
  const phase = ctx.m.phase;
  if (value) {
    if (phase.kind === 'signed-in') {
      // Another tab started a sign-out: sign this tab out locally, with no request (section 6.1).
      preempt(ctx);
      ctx.enter({ kind: 'signed-out', notice: 'signed-out-elsewhere', urlNoticeAllowed: false });
      ctx.emit({ type: 'navigate', notice: 'signed-out-elsewhere', when: 'always' });
    } else if (phase.kind === 'restoring') {
      preempt(ctx);
      ctx.enter({ kind: 'signed-out', notice: null, urlNoticeAllowed: false });
      ctx.emit({ type: 'problem', action: 'to-login' });
    }
    return;
  }
  if (phase.kind === 'signing-out') {
    // Another tab confirmed a sign-out or signed in: this tab's logout continues, but it may no longer clear the
    // bit or claim "signed out" (rule 5.3 (c)).
    ctx.m.phase = { ...phase, bitOwned: false };
  }
}

function onMarkEnrollmentRequired(ctx: Ctx, seenEpoch: number): void {
  const phase = ctx.m.phase;
  if (phase.kind === 'signed-in' && phase.epoch === seenEpoch) {
    ctx.m.phase = { ...phase, token: { ...phase.token, mfaEnrollmentRequired: true } };
  }
}

function onMeLoaded(ctx: Ctx, seenEpoch: number, me: MeResponse): void {
  const phase = ctx.m.phase;
  if (phase.kind !== 'signed-in' || phase.epoch !== seenEpoch || me.userId !== phase.userId) {
    return;
  }
  const token = me.mfaEnrollmentRequired ? { ...phase.token, mfaEnrollmentRequired: true } : phase.token;
  ctx.m.phase = { ...phase, me, token };
}

// --- response parsing ---------------------------------------------------------------------------------------------

interface AuthenticatedFields {
  readonly userId: string;
  readonly token: SessionToken;
  readonly mfaEnrollmentRequired: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Copies only the session fields; a missing field or a `userId` outside the S-UID format → null (never adopted). */
function readAuthenticated(body: unknown): AuthenticatedFields | null {
  if (!isRecord(body) || body['status'] !== 'authenticated') {
    return null;
  }
  const accessToken = body['accessToken'];
  const expiresAt = body['accessTokenExpiresAt'];
  const mfaSatisfied = body['mfaSatisfied'];
  const mfaEnrollmentRequired = body['mfaEnrollmentRequired'];
  const userId = body['userId'];
  if (
    typeof accessToken !== 'string' ||
    accessToken.length === 0 ||
    typeof expiresAt !== 'string' ||
    typeof mfaSatisfied !== 'boolean' ||
    typeof mfaEnrollmentRequired !== 'boolean' ||
    !isValidUserId(userId)
  ) {
    return null;
  }
  return {
    userId,
    mfaEnrollmentRequired,
    token: { accessToken, expiresAt, mfaSatisfied, mfaEnrollmentRequired },
  };
}

function readEnrolled(body: unknown): (AuthenticatedFields & { recoveryCodes: readonly string[] }) | null {
  const auth = readAuthenticated(body);
  if (auth === null || !isRecord(body)) {
    return null;
  }
  const codes = body['recoveryCodes'];
  if (!Array.isArray(codes) || !codes.every((c): c is string => typeof c === 'string')) {
    return null;
  }
  return { ...auth, recoveryCodes: [...codes] };
}

function readMfaRequired(body: unknown): MfaRequiredResponse | null {
  if (!isRecord(body) || body['status'] !== 'mfa_required' || typeof body['mfaToken'] !== 'string') {
    return null;
  }
  return body as unknown as MfaRequiredResponse;
}

function signedInPhase(auth: AuthenticatedFields, enteredEmail: string | null): DistributiveOmit<Phase, 'epoch'> {
  return {
    kind: 'signed-in',
    userId: auth.userId,
    token: auth.token,
    tokenVersion: 1,
    me: null,
    enteredEmail,
  };
}
