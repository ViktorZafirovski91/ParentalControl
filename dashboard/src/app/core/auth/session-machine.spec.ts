import type { ApiError } from '../api/api-error';
import {
  Answer,
  COMMAND_HARD_TIMEOUT_MS,
  Command,
  CommandResult,
  Effect,
  LOGOUT_TIMEOUT_MS,
  MALFORMED_RESPONSE_ERROR,
  MachineEvent,
  Model,
  PhaseKind,
  RESTORE_SOFT_TIMEOUT_MS,
  RequestKind,
  SIGNOUT_WRITER_WAIT_MS,
  SUPERSEDED_RETRY_DELAY_MS,
  TIMEOUT_ERROR,
  detachedOpen,
  displayedNotice,
  initialModel,
  step,
} from './session-machine';

// ---------------------------------------------------------------------------------------------------------------
// Pure helpers (no Angular)
// ---------------------------------------------------------------------------------------------------------------

const USER_A = '00000000-0000-0000-0000-000000000001';
const USER_B = '00000000-0000-0000-0000-0000000000b2';
const CREDENTIALS = { email: 'parent@example.test', password: 'a-long-enough-password' };
const CALLER = 99;

function authBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    status: 'authenticated',
    accessToken: 'token-a1',
    tokenType: 'Bearer',
    expiresIn: 600,
    accessTokenExpiresAt: '2026-12-01T12:10:00Z',
    mfaSatisfied: false,
    mfaEnrollmentRequired: true,
    userId: USER_A,
    ...overrides,
  };
}

function apiError(status: number, code: string | null = null): ApiError {
  return { status, code, fieldErrors: {}, retryAfterSeconds: null };
}

const ok = (body: unknown = authBody()): Answer => ({ kind: 'ok', body });
const fail = (status: number, code: string | null = null): Answer => ({ kind: 'error', error: apiError(status, code) });
const TIMEOUT: Answer = { kind: 'timeout' };

const TERMINAL: readonly (readonly [string, Answer])[] = [
  ['401 invalid_refresh_token', fail(401, 'invalid_refresh_token')],
  ['401 refresh_token_reused', fail(401, 'refresh_token_reused')],
  ['401 session_expired', fail(401, 'session_expired')],
  ['bare 401', fail(401)],
  ['401 unauthorized', fail(401, 'unauthorized')],
];
const TEMPORARY: readonly (readonly [string, Answer])[] = [
  ['status 0', fail(0)],
  ['429 rate_limited', fail(429, 'rate_limited')],
  ['bare 429', fail(429)],
  ['500', fail(500)],
  ['502', fail(502)],
  ['503 service_busy', fail(503, 'service_busy')],
  ['bare 503', fail(503)],
  ['401 with an unknown code', fail(401, 'something_new')],
  ['hard timeout (aborted)', TIMEOUT],
];
const BAD_USER_IDS: readonly (readonly [string, unknown])[] = [
  ['missing', undefined],
  ['upper case', USER_A.toUpperCase().replace('00000000-', 'AAAAAAAA-')],
  ['not a GUID', 'parent-a'],
  ['braced GUID', `{${USER_A}}`],
  ['a number', 42],
  ['null', null],
];

interface Run {
  model: Model;
  effects: Effect[];
}

function apply(model: Model, ...events: MachineEvent[]): Run {
  const effects: Effect[] = [];
  let current = model;
  for (const event of events) {
    const result = step(current, event);
    current = result.model;
    effects.push(...result.effects);
  }
  return { model: current, effects };
}

const enqueue = (command: Command, callerId: number | null = CALLER): MachineEvent => ({
  type: 'enqueue',
  callerId,
  command,
});

function sends(effects: readonly Effect[]): Extract<Effect, { type: 'send' }>[] {
  return effects.filter((e): e is Extract<Effect, { type: 'send' }> => e.type === 'send');
}

/** The request id of the last send of `kind`. */
function lastSend(effects: readonly Effect[], kind: RequestKind): number {
  const found = sends(effects).filter((e) => e.spec.kind === kind);
  if (found.length === 0) {
    throw new Error(`no ${kind} sent`);
  }
  return found[found.length - 1].request;
}

function settled(request: number, requestKind: RequestKind, answer: Answer): MachineEvent {
  return { type: 'settled', request, requestKind, answer };
}

function timerOf(effects: readonly Effect[], kind: string): string {
  const found = effects.filter(
    (e): e is Extract<Effect, { type: 'startTimer' }> => e.type === 'startTimer' && e.timer.startsWith(`${kind}:`),
  );
  if (found.length === 0) {
    throw new Error(`no ${kind} timer`);
  }
  return found[found.length - 1].timer;
}

const PENDING = Symbol('pending');
type Expected = CommandResult | typeof PENDING;

function resultFor(effects: readonly Effect[], callerId: number): Expected {
  const found = effects.find((e) => e.type === 'resolve' && e.callerId === callerId);
  return found && found.type === 'resolve' ? found.result : PENDING;
}

/** A readable list of effects, without the resolve of the caller under test (checked separately). */
function summary(effects: readonly Effect[], skipCaller = CALLER): string[] {
  const out: string[] = [];
  for (const e of effects) {
    switch (e.type) {
      case 'writeBit':
        out.push(`bit=${e.value ? 1 : 0}`);
        break;
      case 'send':
        out.push(
          e.spec.kind === 'logout' ? `send logout${e.spec.bearer === null ? ' cookie-only' : ' +bearer'}` : `send ${e.spec.kind}`,
        );
        break;
      case 'abort':
      case 'detach':
        out.push(e.type);
        break;
      case 'startTimer':
        out.push(`timer ${e.timer.split(':')[0]}`);
        break;
      case 'cancelTimer':
        out.push(`cancel ${e.timer.split(':')[0]}`);
        break;
      case 'resolve':
        if (e.callerId !== skipCaller) {
          out.push(`resolve ${e.callerId}`);
        }
        break;
      case 'navigate':
        out.push(`navigate ${e.notice ?? 'login'}${e.when === 'if-on-login' ? ' if-on-login' : ''}`);
        break;
      case 'problem':
        out.push(`problem ${e.action}`);
        break;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Phase variants
// ---------------------------------------------------------------------------------------------------------------

type Variant = 'SignedOut/bit clear' | 'SignedOut/bit set' | 'Restoring' | 'Restoring/slow' | 'SignedIn/idle'
  | 'SignedIn/refresh running' | 'SignedIn/confirm running' | 'SigningOut';

function restoring(): Run {
  return apply(initialModel(false), enqueue({ kind: 'restore' }, 1));
}

function signedIn(body: Record<string, unknown> = authBody()): Run {
  const r = restoring();
  return apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', ok(body)));
}

function withConfirmRunning(): Run {
  const s = signedIn();
  return apply(s.model, enqueue({ kind: 'confirm', code: '123456' }, 3));
}

function variant(name: Variant): Model {
  switch (name) {
    case 'SignedOut/bit clear':
      return initialModel(false);
    case 'SignedOut/bit set':
      return initialModel(true);
    case 'Restoring':
      return restoring().model;
    case 'Restoring/slow': {
      const r = restoring();
      return apply(r.model, { type: 'timer', timer: timerOf(r.effects, 'soft') }).model;
    }
    case 'SignedIn/idle':
      return signedIn().model;
    case 'SignedIn/refresh running': {
      const s = signedIn().model;
      return apply(s, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }, 2)).model;
    }
    case 'SignedIn/confirm running':
      return withConfirmRunning().model;
    case 'SigningOut':
      return apply(signedIn().model, enqueue({ kind: 'signOut', trigger: 'user' }, 4)).model;
  }
}

/** The command under test, built against the model it is applied to (refresh uses the current epoch/version). */
type CommandName = 'start' | 'restore' | 'login' | 'register' | 'loginMfa' | 'refresh' | 'confirm' | 'signOut user'
  | 'signOut retry' | 'signOut online' | 'signOut integrity' | 'endLocally';

function command(name: CommandName, model: Model): Command {
  switch (name) {
    case 'start':
      return { kind: 'start' };
    case 'restore':
      return { kind: 'restore' };
    case 'login':
      return { kind: 'login', credentials: CREDENTIALS };
    case 'register':
      return { kind: 'register', credentials: CREDENTIALS };
    case 'loginMfa':
      return { kind: 'loginMfa', request: { mfaToken: 'mfa-token', code: '123456' } };
    case 'refresh':
      return {
        kind: 'refresh',
        seenEpoch: model.phase.epoch,
        seenTokenVersion: model.phase.kind === 'signed-in' ? model.phase.tokenVersion : 0,
      };
    case 'confirm':
      return { kind: 'confirm', code: '123456' };
    case 'signOut user':
      return { kind: 'signOut', trigger: 'user' };
    case 'signOut retry':
      return { kind: 'signOut', trigger: 'retry' };
    case 'signOut online':
      return { kind: 'signOut', trigger: 'online' };
    case 'signOut integrity':
      return { kind: 'signOut', trigger: 'integrity' };
    case 'endLocally':
      return { kind: 'endLocally', reason: 'session-ended' };
  }
}

const busy = { kind: 'rejected', reason: 'busy' } as const;
const alreadySignedIn = { kind: 'rejected', reason: 'already-signed-in' } as const;
const notSignedIn = { kind: 'rejected', reason: 'not-signed-in' } as const;

type Row = readonly [Variant, CommandName, PhaseKind, Expected, readonly string[]];

const LOGOUT_COOKIE = ['bit=1', 'send logout cookie-only'];
const PREEMPT_REFRESH = ['resolve 2', 'cancel retry', 'abort'];
const PREEMPT_CONFIRM = ['resolve 3', 'detach', 'timer writer'];

// The transition table of ADR-0008 section 4: every command × every phase variant (12 × 8 = 96 rows).
const TRANSITIONS: readonly Row[] = [
  // SignedOut, bit clear
  ['SignedOut/bit clear', 'start', 'restoring', PENDING, ['send refresh', 'timer soft']],
  ['SignedOut/bit clear', 'restore', 'restoring', PENDING, ['send refresh', 'timer soft']],
  ['SignedOut/bit clear', 'login', 'signed-out', PENDING, ['send login']],
  ['SignedOut/bit clear', 'register', 'signed-out', PENDING, ['send register']],
  ['SignedOut/bit clear', 'loginMfa', 'signed-out', PENDING, ['send loginMfa']],
  ['SignedOut/bit clear', 'refresh', 'signed-out', 'discarded', []],
  ['SignedOut/bit clear', 'confirm', 'signed-out', notSignedIn, []],
  ['SignedOut/bit clear', 'signOut user', 'signed-out', null, []],
  ['SignedOut/bit clear', 'signOut retry', 'signed-out', null, []],
  ['SignedOut/bit clear', 'signOut online', 'signed-out', null, []],
  ['SignedOut/bit clear', 'signOut integrity', 'signing-out', PENDING, LOGOUT_COOKIE],
  ['SignedOut/bit clear', 'endLocally', 'signed-out', null, []],
  // SignedOut, bit set
  ['SignedOut/bit set', 'start', 'signing-out', PENDING, LOGOUT_COOKIE],
  ['SignedOut/bit set', 'restore', 'signed-out', 'ended', ['problem to-login']],
  ['SignedOut/bit set', 'login', 'signed-out', PENDING, ['send login']],
  ['SignedOut/bit set', 'register', 'signed-out', PENDING, ['send register']],
  ['SignedOut/bit set', 'loginMfa', 'signed-out', PENDING, ['send loginMfa']],
  ['SignedOut/bit set', 'refresh', 'signed-out', 'discarded', []],
  ['SignedOut/bit set', 'confirm', 'signed-out', notSignedIn, []],
  ['SignedOut/bit set', 'signOut user', 'signing-out', PENDING, LOGOUT_COOKIE],
  ['SignedOut/bit set', 'signOut retry', 'signing-out', PENDING, LOGOUT_COOKIE],
  ['SignedOut/bit set', 'signOut online', 'signing-out', PENDING, LOGOUT_COOKIE],
  ['SignedOut/bit set', 'signOut integrity', 'signing-out', PENDING, LOGOUT_COOKIE],
  ['SignedOut/bit set', 'endLocally', 'signed-out', null, []],
  // Restoring (and slow): the running restore owns the phase; everything is decided at once.
  ...(['Restoring', 'Restoring/slow'] as const).flatMap((v): Row[] => [
    [v, 'start', 'restoring', 'signed-out', []],
    [v, 'restore', 'restoring', PENDING, []], // joins: no second refresh
    [v, 'login', 'restoring', busy, []],
    [v, 'register', 'restoring', busy, []],
    [v, 'loginMfa', 'restoring', busy, []],
    [v, 'refresh', 'restoring', 'discarded', []],
    [v, 'confirm', 'restoring', notSignedIn, []],
    [v, 'signOut user', 'restoring', null, []],
    [v, 'signOut retry', 'restoring', null, []],
    [v, 'signOut online', 'restoring', null, []],
    [v, 'signOut integrity', 'restoring', null, []],
    [v, 'endLocally', 'restoring', null, []],
  ]),
  // SignedIn, idle
  ['SignedIn/idle', 'start', 'signed-in', 'signed-in', []],
  ['SignedIn/idle', 'restore', 'signed-in', 'refreshed', []],
  ['SignedIn/idle', 'login', 'signed-in', alreadySignedIn, []],
  ['SignedIn/idle', 'register', 'signed-in', alreadySignedIn, []],
  ['SignedIn/idle', 'loginMfa', 'signed-in', alreadySignedIn, []],
  ['SignedIn/idle', 'refresh', 'signed-in', PENDING, ['send refresh']],
  ['SignedIn/idle', 'confirm', 'signed-in', PENDING, ['send confirm']],
  ['SignedIn/idle', 'signOut user', 'signing-out', PENDING, ['bit=1', 'navigate login', 'send logout +bearer']],
  ['SignedIn/idle', 'signOut retry', 'signed-in', null, []],
  ['SignedIn/idle', 'signOut online', 'signed-in', null, []],
  ['SignedIn/idle', 'signOut integrity', 'signing-out', PENDING, ['bit=1', 'navigate login', 'send logout cookie-only']],
  ['SignedIn/idle', 'endLocally', 'signed-out', null, ['navigate session-ended']],
  // SignedIn, refresh running: non-preemptive commands wait at the queue; a refresh joins.
  ['SignedIn/refresh running', 'start', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'restore', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'login', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'register', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'loginMfa', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'refresh', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'confirm', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'signOut user', 'signing-out', PENDING,
    ['bit=1', ...PREEMPT_REFRESH, 'navigate login', 'send logout +bearer']],
  ['SignedIn/refresh running', 'signOut retry', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'signOut online', 'signed-in', PENDING, []],
  ['SignedIn/refresh running', 'signOut integrity', 'signing-out', PENDING,
    ['bit=1', ...PREEMPT_REFRESH, 'navigate login', 'send logout cookie-only']],
  ['SignedIn/refresh running', 'endLocally', 'signed-out', null, [...PREEMPT_REFRESH, 'navigate session-ended']],
  // SignedIn, confirm running: a preempted confirm is detached, never aborted (H1).
  ['SignedIn/confirm running', 'start', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'restore', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'login', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'register', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'loginMfa', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'refresh', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'confirm', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'signOut user', 'signing-out', PENDING,
    ['bit=1', ...PREEMPT_CONFIRM, 'navigate login', 'send logout +bearer']],
  ['SignedIn/confirm running', 'signOut retry', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'signOut online', 'signed-in', PENDING, []],
  ['SignedIn/confirm running', 'signOut integrity', 'signing-out', PENDING,
    ['bit=1', ...PREEMPT_CONFIRM, 'navigate login', 'send logout cookie-only']],
  ['SignedIn/confirm running', 'endLocally', 'signed-out', null, [...PREEMPT_CONFIRM, 'navigate session-ended']],
  // SigningOut: the running sign-out owns the phase.
  ['SigningOut', 'start', 'signing-out', 'signed-out', []],
  ['SigningOut', 'restore', 'signing-out', 'discarded', []],
  ['SigningOut', 'login', 'signing-out', busy, []],
  ['SigningOut', 'register', 'signing-out', busy, []],
  ['SigningOut', 'loginMfa', 'signing-out', busy, []],
  ['SigningOut', 'refresh', 'signing-out', 'discarded', []],
  ['SigningOut', 'confirm', 'signing-out', { kind: 'rejected', reason: 'discarded' }, []],
  ['SigningOut', 'signOut user', 'signing-out', PENDING, []], // joins the running sign-out
  ['SigningOut', 'signOut retry', 'signing-out', PENDING, []], // joins
  ['SigningOut', 'signOut online', 'signing-out', null, []],
  ['SigningOut', 'signOut integrity', 'signing-out', PENDING, []], // joins
  ['SigningOut', 'endLocally', 'signing-out', null, []],
];

describe('session machine (ADR-0008)', () => {
  describe('transition table: every command × every phase', () => {
    it('covers 12 commands × 8 phase variants', () => {
      expect(TRANSITIONS.length).toBe(96);
    });

    it.each(TRANSITIONS)('%s + %s → %s', (variantName, commandName, nextPhase, expected, effects) => {
      const before = variant(variantName);
      const { model, effects: actual } = apply(before, enqueue(command(commandName, before)));
      expect(model.phase.kind).toBe(nextPhase);
      expect(resultFor(actual, CALLER)).toEqual(expected);
      expect(summary(actual)).toEqual(effects);
      // A command that changes the phase gets a new epoch; one that does not keeps it.
      if (nextPhase === before.phase.kind) {
        expect(model.phase.epoch).toBe(before.phase.epoch);
      } else {
        expect(model.phase.epoch).toBe(before.phase.epoch + 1);
      }
    });

    it('a command evaluated later (queued) is decided against the model at the head of the queue (F2)', () => {
      // SignedOut with the bit set: a sign-in runs, a retry sign-out queues behind it.
      const first = apply(initialModel(true), enqueue({ kind: 'login', credentials: CREDENTIALS }, 1));
      const login = lastSend(first.effects, 'login');
      let r = apply(first.model, enqueue({ kind: 'signOut', trigger: 'retry' }, 2));
      expect(summary(r.effects)).toEqual([]);
      expect(resultFor(r.effects, 2)).toBe(PENDING);
      // The sign-in succeeds (clears the bit); the retry then finds SignedIn and does nothing.
      r = apply(r.model, settled(login, 'login', ok()));
      expect(r.model.phase.kind).toBe('signed-in');
      expect(r.model.bit).toBe(false);
      expect(resultFor(r.effects, 2)).toBeNull();
      expect(sends(r.effects)).toEqual([]);
    });
  });

  describe('detached gate (rule 5.3)', () => {
    /** SignedOut with a detached confirm: another tab's sign-out preempted it (bit set), then maybe cleared. */
    function detachedModel(bit: boolean): Model {
      const c = withConfirmRunning();
      let m = apply(c.model, { type: 'bitChanged', value: true }).model;
      if (!bit) {
        m = apply(m, { type: 'bitChanged', value: false }).model;
      }
      expect(m.phase.kind).toBe('signed-out');
      expect(detachedOpen(m)).toBe(true);
      return m;
    }

    const GATED: readonly (readonly [string, Command, CommandResult])[] = [
      ['login', { kind: 'login', credentials: CREDENTIALS }, busy],
      ['register', { kind: 'register', credentials: CREDENTIALS }, busy],
      ['loginMfa', { kind: 'loginMfa', request: { mfaToken: 'mfa-token', code: '123456' } }, busy],
      ['restore', { kind: 'restore' }, 'busy'],
    ];
    const rows = [false, true].flatMap((bit) => GATED.map(([name, cmd, result]) => [bit ? 'bit set' : 'bit clear', name, cmd, result, bit] as const));

    it.each(rows)('SignedOut (%s) + %s while a detached request is open → busy, nothing sent, nothing queued', (_b, _n, cmd, result, bit) => {
      const before = detachedModel(bit);
      const { model, effects } = apply(before, enqueue(cmd));
      expect(resultFor(effects, CALLER)).toEqual(result);
      expect(summary(effects)).toEqual([]);
      expect(model.queue).toEqual([]);
      expect(model.phase).toEqual(before.phase);
      // No credentials anywhere in the model.
      expect(JSON.stringify(model)).not.toContain(CREDENTIALS.password);
    });

    it('sign-out commands are never gated (they are how the gate ends)', () => {
      const before = detachedModel(true);
      const { model, effects } = apply(before, enqueue({ kind: 'signOut', trigger: 'retry' }));
      expect(model.phase.kind).toBe('signing-out');
      expect(summary(effects)).toEqual(LOGOUT_COOKIE);
    });
  });

  describe('settlement table', () => {
    describe('restore', () => {
      function restoreWith(answer: Answer, via: 'start' | 'restore' = 'restore'): Run & { before: Model } {
        const r = apply(initialModel(false), enqueue({ kind: via }));
        const res = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', answer));
        return { ...res, before: r.model };
      }

      it('200 with a valid userId → SignedIn (new epoch), refreshed; the soft timer is cancelled', () => {
        const { model, effects, before } = restoreWith(ok());
        expect(model.phase).toMatchObject({ kind: 'signed-in', userId: USER_A, tokenVersion: 1, epoch: before.phase.epoch + 1 });
        expect(resultFor(effects, CALLER)).toBe('refreshed');
        expect(summary(effects)).toEqual(['cancel soft', 'problem resolved']);
      });

      it('via start: 200 → "signed-in"; terminal → "signed-out"; temporary → "unavailable"', () => {
        expect(resultFor(restoreWith(ok(), 'start').effects, CALLER)).toBe('signed-in');
        expect(resultFor(restoreWith(fail(401, 'invalid_refresh_token'), 'start').effects, CALLER)).toBe('signed-out');
        expect(resultFor(restoreWith(fail(503), 'start').effects, CALLER)).toBe('unavailable');
      });

      it.each(BAD_USER_IDS)('200 with userId %s → never adopted, counted temporary', (_label, userId) => {
        const { model, effects } = restoreWith(ok(authBody({ userId })));
        expect(model.phase.kind).toBe('signed-out');
        expect(resultFor(effects, CALLER)).toBe('unavailable');
        expect(summary(effects)).toEqual(['cancel soft', 'problem report']);
      });

      it.each([
        ['no accessToken', { accessToken: undefined }],
        ['empty accessToken', { accessToken: '' }],
        ['status mfa_required', { status: 'mfa_required' }],
        ['a non-object body', null],
      ])('200 with %s → never adopted', (_label, overrides) => {
        const body = overrides === null ? 'text' : authBody(overrides as Record<string, unknown>);
        expect(resultFor(restoreWith(ok(body)).effects, CALLER)).toBe('unavailable');
      });

      it.each(TERMINAL)('%s → SignedOut(null), ended; a URL notice only after the page-load restore', (_label, answer) => {
        const { model, effects } = restoreWith(answer);
        // "Try again" (a restore of its own): the URL notice is not trusted (section 7).
        expect(model.phase).toMatchObject({ kind: 'signed-out', notice: null, urlNoticeAllowed: false });
        expect(resultFor(effects, CALLER)).toBe('ended');
        expect(summary(effects)).toEqual(['cancel soft', 'problem to-login']);
        expect(restoreWith(answer, 'start').model.phase).toMatchObject({ kind: 'signed-out', urlNoticeAllowed: true });
      });

      it('a "Try again" that joined the page-load restore keeps it the page-load restore', () => {
        const r = apply(initialModel(false), enqueue({ kind: 'start' }, 1));
        const slow = apply(r.model, { type: 'timer', timer: timerOf(r.effects, 'soft') });
        const joined = apply(slow.model, enqueue({ kind: 'restore' }, 2));
        const done = apply(joined.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401)));
        expect(done.model.phase).toMatchObject({ kind: 'signed-out', urlNoticeAllowed: true });
        expect(resultFor(done.effects, 2)).toBe('ended');
      });

      it.each(TEMPORARY)('%s → SignedOut(null) and the "cannot reach" problem, unavailable (I4)', (_label, answer) => {
        const { model, effects } = restoreWith(answer);
        expect(model.phase).toMatchObject({ kind: 'signed-out', notice: null, urlNoticeAllowed: false });
        expect(resultFor(effects, CALLER)).toBe('unavailable');
        expect(summary(effects)).toEqual(['cancel soft', 'problem report']);
      });

      it('superseded → one retry after 300 ms inside the command; superseded again → ended', () => {
        const r = apply(initialModel(false), enqueue({ kind: 'restore' }));
        let s = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401, 'refresh_token_superseded')));
        expect(summary(s.effects)).toEqual(['timer retry']);
        expect(s.effects).toContainEqual(expect.objectContaining({ type: 'startTimer', ms: SUPERSEDED_RETRY_DELAY_MS }));
        expect(resultFor(s.effects, CALLER)).toBe(PENDING);
        s = apply(s.model, { type: 'timer', timer: timerOf(s.effects, 'retry') });
        expect(summary(s.effects)).toEqual(['send refresh']);
        s = apply(s.model, settled(lastSend(s.effects, 'refresh'), 'refresh', fail(401, 'refresh_token_superseded')));
        expect(resultFor(s.effects, CALLER)).toBe('ended');
      });

      it('soft timeout (15 s) → Restoring(slow); the initializer gets "unavailable", the request keeps running', () => {
        const r = apply(initialModel(false), enqueue({ kind: 'start' }));
        expect(r.effects).toContainEqual(expect.objectContaining({ type: 'startTimer', ms: RESTORE_SOFT_TIMEOUT_MS }));
        expect(r.effects).toContainEqual(expect.objectContaining({ type: 'send', timeoutMs: COMMAND_HARD_TIMEOUT_MS }));
        const s = apply(r.model, { type: 'timer', timer: timerOf(r.effects, 'soft') });
        expect(s.model.phase).toMatchObject({ kind: 'restoring', slow: true, epoch: r.model.phase.epoch });
        expect(resultFor(s.effects, CALLER)).toBe('unavailable');
        expect(summary(s.effects)).toEqual(['problem report']);
        // A "Try again" joins; the late success signs in and resolves it.
        const t = apply(s.model, enqueue({ kind: 'restore' }, 7));
        expect(sends(t.effects)).toEqual([]);
        const u = apply(t.model, settled(lastSend(r.effects, 'refresh'), 'refresh', ok()));
        expect(u.model.phase.kind).toBe('signed-in');
        expect(resultFor(u.effects, 7)).toBe('refreshed');
        expect(summary(u.effects, 7)).toEqual(['cancel soft', 'problem resolved']);
      });
    });

    describe('refresh', () => {
      function refreshWith(answer: Answer): Run & { before: Model } {
        const s = signedIn().model;
        const r = apply(s, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }));
        const res = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', answer));
        return { ...res, before: s };
      }

      it('200, same userId → same epoch, new token, tokenVersion + 1', () => {
        const { model, effects, before } = refreshWith(ok(authBody({ accessToken: 'token-a2' })));
        expect(model.phase).toMatchObject({ kind: 'signed-in', epoch: before.phase.epoch, tokenVersion: 2 });
        expect(model.phase.kind === 'signed-in' && model.phase.token.accessToken).toBe('token-a2');
        expect(resultFor(effects, CALLER)).toBe('refreshed');
        expect(summary(effects)).toEqual([]);
      });

      it('200, another userId (F3) → SignedOut(other-account), token dropped, no logout', () => {
        const { model, effects } = refreshWith(ok(authBody({ userId: USER_B, accessToken: 'token-b1' })));
        expect(model.phase).toMatchObject({ kind: 'signed-out', notice: 'other-account' });
        expect(resultFor(effects, CALLER)).toBe('ended');
        expect(summary(effects)).toEqual(['navigate other-account']);
        expect(JSON.stringify(model)).not.toContain('token-b1');
      });

      it.each(BAD_USER_IDS)('200 with userId %s → not adopted, unavailable, still SignedIn', (_label, userId) => {
        const { model, effects } = refreshWith(ok(authBody({ userId, accessToken: 'token-x' })));
        expect(model.phase.kind).toBe('signed-in');
        expect(model.phase.kind === 'signed-in' && model.phase.token.accessToken).toBe('token-a1');
        expect(resultFor(effects, CALLER)).toBe('unavailable');
      });

      it.each(TERMINAL)('%s → SignedOut(session-ended), navigate, ended', (_label, answer) => {
        const { model, effects } = refreshWith(answer);
        expect(model.phase).toMatchObject({ kind: 'signed-out', notice: 'session-ended' });
        expect(resultFor(effects, CALLER)).toBe('ended');
        expect(summary(effects)).toEqual(['navigate session-ended']);
      });

      it.each(TEMPORARY)('%s → unchanged, unavailable (I4)', (_label, answer) => {
        const { model, effects, before } = refreshWith(answer);
        expect(model.phase).toEqual(before.phase);
        expect(resultFor(effects, CALLER)).toBe('unavailable');
        expect(summary(effects)).toEqual([]);
      });

      it('superseded → retry after 300 ms; superseded again → session-ended', () => {
        const s = signedIn().model;
        let r = apply(s, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }));
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401, 'refresh_token_superseded')));
        expect(summary(r.effects)).toEqual(['timer retry']);
        r = apply(r.model, { type: 'timer', timer: timerOf(r.effects, 'retry') });
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401, 'refresh_token_superseded')));
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'session-ended' });
      });

      it('an old epoch → discarded; an old token version → refreshed with no request', () => {
        const s = signedIn().model;
        const old = apply(s, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch - 1, seenTokenVersion: 1 }));
        expect(resultFor(old.effects, CALLER)).toBe('discarded');
        const r = apply(s, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }, 1));
        const done = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', ok()));
        const stale = apply(done.model, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }));
        expect(resultFor(stale.effects, CALLER)).toBe('refreshed');
        expect(sends(stale.effects)).toEqual([]);
      });

      it('concurrent refreshes share one request (single flight)', () => {
        const s = signedIn().model;
        const r = apply(
          s,
          enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }, 1),
          enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }, 2),
        );
        expect(sends(r.effects)).toHaveLength(1);
        const done = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', ok()));
        expect(resultFor(done.effects, 1)).toBe('refreshed');
        expect(resultFor(done.effects, 2)).toBe('refreshed');
      });
    });

    describe('login / register / loginMfa', () => {
      function signInWith(kind: 'login' | 'register' | 'loginMfa', answer: Answer, bit = true): Run {
        const cmd: Command =
          kind === 'loginMfa'
            ? { kind, request: { mfaToken: 'mfa-token', code: '123456' } }
            : { kind, credentials: CREDENTIALS };
        const r = apply(initialModel(bit), enqueue(cmd));
        return apply(r.model, settled(lastSend(r.effects, kind), kind, answer));
      }

      it.each(['login', 'register', 'loginMfa'] as const)('%s authenticated → bit cleared, SignedIn with the typed email', (kind) => {
        const { model, effects } = signInWith(kind, ok());
        expect(summary(effects)).toEqual(['bit=0']);
        expect(model.bit).toBe(false);
        expect(model.phase).toMatchObject({
          kind: 'signed-in',
          userId: USER_A,
          enteredEmail: kind === 'loginMfa' ? null : CREDENTIALS.email,
        });
        expect(resultFor(effects, CALLER)).toEqual({ kind: 'signed-in', enrollmentRequired: true });
        // The password never stays in the model.
        expect(JSON.stringify(model)).not.toContain(CREDENTIALS.password);
      });

      it('login mfa_required → unchanged, the bit is not cleared, the challenge goes to the caller only', () => {
        const challenge = { status: 'mfa_required', mfaToken: 'mfa-token', mfaTokenExpiresAt: 'x', methods: ['totp'] };
        const { model, effects } = signInWith('login', ok(challenge));
        expect(summary(effects)).toEqual([]);
        expect(model.bit).toBe(true);
        expect(model.phase.kind).toBe('signed-out');
        expect(resultFor(effects, CALLER)).toEqual({ kind: 'mfa-required', challenge });
        expect(JSON.stringify(model)).not.toContain('mfa-token');
      });

      it.each([
        ['401 invalid_credentials', fail(401, 'invalid_credentials')],
        ['423 account_locked', fail(423, 'account_locked')],
        ['409 email_already_registered', fail(409, 'email_already_registered')],
        ['status 0', fail(0)],
      ])('%s → unchanged, error with the ApiError', (_label, answer) => {
        const { model, effects } = signInWith('login', answer);
        expect(model.phase.kind).toBe('signed-out');
        expect(model.bit).toBe(true);
        expect(resultFor(effects, CALLER)).toEqual({ kind: 'error', error: (answer as { error: ApiError }).error });
      });

      it('hard timeout → error (status 0), unchanged', () => {
        const { effects } = signInWith('register', TIMEOUT);
        expect(resultFor(effects, CALLER)).toEqual({ kind: 'error', error: TIMEOUT_ERROR });
      });

      it.each(BAD_USER_IDS)('authenticated with userId %s → generic error, never adopted, bit kept', (_label, userId) => {
        const { model, effects } = signInWith('login', ok(authBody({ userId })));
        expect(model.phase.kind).toBe('signed-out');
        expect(model.bit).toBe(true);
        expect(resultFor(effects, CALLER)).toEqual({ kind: 'error', error: MALFORMED_RESPONSE_ERROR });
      });
    });

    describe('confirm', () => {
      function confirmRun(): Run {
        return withConfirmRunning();
      }
      const confirmed = (overrides: Record<string, unknown> = {}) =>
        ok(authBody({ accessToken: 'token-mfa', mfaSatisfied: true, mfaEnrollmentRequired: false, recoveryCodes: ['c1', 'c2'], ...overrides }));

      it('200, same userId → SignedIn, same epoch, new MFA token; codes passed through, not stored', () => {
        const c = confirmRun();
        const r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', confirmed()));
        expect(r.model.phase).toMatchObject({ kind: 'signed-in', epoch: c.model.phase.epoch, tokenVersion: 2 });
        expect(r.model.phase.kind === 'signed-in' && r.model.phase.token).toMatchObject({ mfaSatisfied: true, mfaEnrollmentRequired: false });
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'enrolled', recoveryCodes: ['c1', 'c2'] });
        expect(JSON.stringify(r.model)).not.toContain('c1');
        expect(JSON.stringify(r.model)).not.toContain('123456');
      });

      it.each<readonly [string, unknown]>([['another userId', USER_B], ...BAD_USER_IDS])('200 with %s → integrity sign-out (cookie-only logout), caller superseded', (_label, userId) => {
        const c = confirmRun();
        const r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', confirmed({ userId })));
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'superseded' });
        expect(summary(r.effects)).toEqual(['resolve 3', 'bit=1', 'navigate login', 'send logout cookie-only']);
        expect(r.model.phase.kind).toBe('signing-out');
      });

      it('200 without recovery codes → integrity sign-out', () => {
        const c = confirmRun();
        const r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', confirmed({ recoveryCodes: 'x' })));
        expect(r.model.phase.kind).toBe('signing-out');
      });

      it('bare 401 → inline refresh, then one retry with the new bearer → enrolled', () => {
        const c = confirmRun();
        let r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', fail(401)));
        expect(summary(r.effects)).toEqual(['send refresh']);
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', ok(authBody({ accessToken: 'token-a2' }))));
        const retry = sends(r.effects);
        expect(retry).toHaveLength(1);
        expect(retry[0].spec).toEqual({ kind: 'confirm', code: '123456', bearer: 'token-a2' });
        r = apply(r.model, settled(retry[0].request, 'confirm', confirmed()));
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'enrolled', recoveryCodes: ['c1', 'c2'] });
      });

      it('bare 401 twice → the second is returned as an error (no loop)', () => {
        const c = confirmRun();
        let r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', fail(401)));
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', ok()));
        r = apply(r.model, settled(lastSend(r.effects, 'confirm'), 'confirm', fail(401)));
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'error', error: apiError(401) });
        expect(sends(r.effects)).toEqual([]);
      });

      it.each([
        ['terminal', fail(401, 'invalid_refresh_token'), 'session-ended'],
        ['another userId', ok(authBody({ userId: USER_B })), 'other-account'],
      ] as const)('bare 401, inline refresh %s → SignedOut(%s), caller superseded', (_label, answer, notice) => {
        const c = confirmRun();
        let r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', fail(401)));
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', answer));
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice });
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'superseded' });
        expect(sends(r.effects)).toEqual([]);
      });

      it('bare 401, inline refresh temporary → error, still SignedIn (I4)', () => {
        const c = confirmRun();
        let r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', fail(401)));
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(503, 'service_busy')));
        expect(r.model.phase.kind).toBe('signed-in');
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'error', error: apiError(503, 'service_busy') });
      });

      it('bare 401, inline refresh superseded → retried after 300 ms inside the command', () => {
        const c = confirmRun();
        let r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', fail(401)));
        r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401, 'refresh_token_superseded')));
        expect(summary(r.effects)).toEqual(['timer retry']);
        r = apply(r.model, { type: 'timer', timer: timerOf(r.effects, 'retry') });
        expect(summary(r.effects)).toEqual(['send refresh']);
      });

      it.each([
        ['400 invalid_mfa_code', fail(400, 'invalid_mfa_code'), apiError(400, 'invalid_mfa_code')],
        ['401 session_expired', fail(401, 'session_expired'), apiError(401, 'session_expired')],
        ['409 mfa_setup_expired', fail(409, 'mfa_setup_expired'), apiError(409, 'mfa_setup_expired')],
        ['hard timeout', TIMEOUT, TIMEOUT_ERROR],
      ])('%s → unchanged, error', (_label, answer, error) => {
        const c = confirmRun();
        const r = apply(c.model, settled(lastSend(c.effects, 'confirm'), 'confirm', answer));
        expect(r.model.phase).toEqual(c.model.phase);
        expect(resultFor(r.effects, 3)).toEqual({ kind: 'error', error });
      });

      it('confirm needs mfaEnrollmentRequired', () => {
        const s = signedIn(authBody({ mfaEnrollmentRequired: false, mfaSatisfied: true })).model;
        const r = apply(s, enqueue({ kind: 'confirm', code: '123456' }));
        expect(resultFor(r.effects, CALLER)).toEqual({ kind: 'rejected', reason: 'not-allowed' });
      });
    });

    describe('logout', () => {
      function signingOut(): Run {
        return apply(signedIn().model, enqueue({ kind: 'signOut', trigger: 'user' }));
      }

      it('2xx with (a)-(c) holding → bit cleared, SignedOut(signed-out), confirmed', () => {
        const s = signingOut();
        expect(s.effects).toContainEqual(expect.objectContaining({ type: 'send', timeoutMs: LOGOUT_TIMEOUT_MS }));
        const r = apply(s.model, settled(lastSend(s.effects, 'logout'), 'logout', ok(null)));
        expect(summary(r.effects)).toEqual(['bit=0', 'navigate signed-out']);
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signed-out' });
        expect(resultFor(r.effects, CALLER)).toBe('confirmed');
        expect(displayedNotice(r.model)).toBe('signed-out');
      });

      it.each([...TEMPORARY, ['401', fail(401)] as const, ['403', fail(403, 'csrf_header_missing')] as const])(
        '%s → SignedOut(signout-unconfirmed), bit kept, unconfirmed',
        (_label, answer) => {
          const s = signingOut();
          const r = apply(s.model, settled(lastSend(s.effects, 'logout'), 'logout', answer));
          expect(summary(r.effects)).toEqual(['navigate signout-unconfirmed']);
          expect(r.model.bit).toBe(true);
          expect(resultFor(r.effects, CALLER)).toBe('unconfirmed');
          expect(displayedNotice(r.model)).toBe('signout-unconfirmed');
        },
      );

      it('2xx after another tab cleared the bit (rule 5.3 c) → no "signed out" claim, bit untouched', () => {
        const s = signingOut();
        const cleared = apply(s.model, { type: 'bitChanged', value: false });
        const r = apply(cleared.model, settled(lastSend(s.effects, 'logout'), 'logout', ok(null)));
        expect(summary(r.effects)).toEqual(['navigate signout-unconfirmed']);
        expect(resultFor(r.effects, CALLER)).toBe('unconfirmed');
        expect(displayedNotice(r.model)).toBeNull();
      });

      it('a retry joins the running sign-out and gets its outcome', () => {
        const s = signingOut();
        const j = apply(s.model, enqueue({ kind: 'signOut', trigger: 'retry' }, 5));
        const r = apply(j.model, settled(lastSend(s.effects, 'logout'), 'logout', ok(null)));
        expect(resultFor(r.effects, 5)).toBe('confirmed');
      });
    });

    describe('detached requests (rule 5.2, 5.3)', () => {
      /** A user sign-out preempts a running confirm: the confirm is detached, the first logout is sent. */
      function detachedInSigningOut(): Run & { confirm: number; logout: number } {
        const c = withConfirmRunning();
        const confirm = lastSend(c.effects, 'confirm');
        const s = apply(c.model, enqueue({ kind: 'signOut', trigger: 'user' }));
        return { ...s, confirm, logout: lastSend(s.effects, 'logout') };
      }

      it('possibly-cookie (delivered 200) after the first logout returned 2xx → one cookie-only logout; signed-out after its 2xx', () => {
        const d = detachedInSigningOut();
        let r = apply(d.model, settled(d.logout, 'logout', ok(null)));
        expect(r.model.phase.kind).toBe('signing-out'); // (a): the detached confirm is still open
        expect(summary(r.effects)).toEqual([]);
        r = apply(r.model, settled(d.confirm, 'confirm', ok(authBody({ recoveryCodes: [] }))));
        expect(summary(r.effects)).toEqual(['cancel writer', 'send logout cookie-only']);
        const second = lastSend(r.effects, 'logout');
        r = apply(r.model, settled(second, 'logout', ok(null)));
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signed-out' });
        expect(resultFor(r.effects, CALLER)).toBe('confirmed');
      });

      it('possibly-cookie before the first logout answered → the 2xx of that logout does not count (b); a cookie-only logout follows', () => {
        const d = detachedInSigningOut();
        let r = apply(d.model, settled(d.confirm, 'confirm', fail(0)));
        expect(summary(r.effects)).toEqual(['cancel writer']);
        r = apply(r.model, settled(d.logout, 'logout', ok(null)));
        expect(summary(r.effects)).toEqual(['send logout cookie-only']);
        r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', ok(null)));
        expect(resultFor(r.effects, CALLER)).toBe('confirmed');
      });

      it('no-cookie (400) → no second logout; signed-out once the first logout returned 2xx', () => {
        const d = detachedInSigningOut();
        let r = apply(d.model, settled(d.confirm, 'confirm', fail(400, 'invalid_mfa_code')));
        r = apply(r.model, settled(d.logout, 'logout', ok(null)));
        expect(sends(r.effects)).toEqual([]);
        expect(resultFor(r.effects, CALLER)).toBe('confirmed');
      });

      it.each([
        ['the writer wait (15 s from detach)', 'writer'],
        ['its own hard timeout', 'hard'],
      ])('aborted by %s → cookie-only logout, then signout-unconfirmed with the bit kept', (_label, how) => {
        const d = detachedInSigningOut();
        expect(d.effects).toContainEqual(expect.objectContaining({ type: 'startTimer', ms: SIGNOUT_WRITER_WAIT_MS }));
        let r = apply(d.model, settled(d.logout, 'logout', ok(null)));
        r =
          how === 'writer'
            ? apply(r.model, { type: 'timer', timer: timerOf(d.effects, 'writer') })
            : apply(r.model, settled(d.confirm, 'confirm', TIMEOUT));
        expect(summary(r.effects)).toEqual(
          how === 'writer' ? ['abort', 'send logout cookie-only'] : ['cancel writer', 'send logout cookie-only'],
        );
        r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', ok(null)));
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signout-unconfirmed' });
        expect(r.model.bit).toBe(true);
        expect(summary(r.effects)).not.toContain('bit=0');
        expect(resultFor(r.effects, CALLER)).toBe('unconfirmed');
        expect(detachedOpen(r.model)).toBe(false);
      });

      /** SignedOut with a detached confirm, reached through endLocally or another tab's sign-out. */
      function detachedInSignedOut(via: 'endLocally' | 'bitChanged'): Run & { confirm: number } {
        const c = withConfirmRunning();
        const confirm = lastSend(c.effects, 'confirm');
        const s =
          via === 'endLocally'
            ? apply(c.model, enqueue({ kind: 'endLocally', reason: 'session-ended' }))
            : apply(c.model, { type: 'bitChanged', value: true });
        expect(s.model.phase.kind).toBe('signed-out');
        expect(detachedOpen(s.model)).toBe(true);
        return { ...s, confirm };
      }

      it.each(['endLocally', 'bitChanged'] as const)(
        'SignedOut (via %s), possibly-cookie → signOut(integrity) at the head of the queue; bit cleared only by its own 2xx',
        (via) => {
          const d = detachedInSignedOut(via);
          let r = apply(d.model, settled(d.confirm, 'confirm', ok(authBody({ recoveryCodes: [] }))));
          expect(summary(r.effects)).toEqual(['cancel writer', 'bit=1', 'send logout cookie-only']);
          expect(r.model.phase).toMatchObject({ kind: 'signing-out', bitOwned: true });
          expect(detachedOpen(r.model)).toBe(false);
          r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', ok(null)));
          expect(summary(r.effects)).toEqual(['bit=0', 'navigate signed-out if-on-login']);
          expect(r.model.bit).toBe(false);
        },
      );

      it('SignedOut, no-cookie → the gate opens at once, no logout', () => {
        const d = detachedInSignedOut('endLocally');
        const r = apply(d.model, settled(d.confirm, 'confirm', fail(400, 'invalid_mfa_code')));
        expect(summary(r.effects)).toEqual(['cancel writer']);
        expect(detachedOpen(r.model)).toBe(false);
        const login = apply(r.model, enqueue({ kind: 'login', credentials: CREDENTIALS }));
        expect(summary(login.effects)).toEqual(['send login']);
      });

      it('SignedOut, aborted (writer wait) → integrity sign-out that can only end unconfirmed; the gate opens when it ends', () => {
        const d = detachedInSignedOut('endLocally');
        let r = apply(d.model, { type: 'timer', timer: timerOf(d.effects, 'writer') });
        expect(summary(r.effects)).toEqual(['abort', 'bit=1', 'send logout cookie-only']);
        r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', ok(null)));
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signout-unconfirmed' });
        expect(r.model.bit).toBe(true);
        expect(detachedOpen(r.model)).toBe(false);
      });

      it('SignedOut, integrity logout fails → unconfirmed, the gate opens anyway', () => {
        const d = detachedInSignedOut('bitChanged');
        let r = apply(d.model, settled(d.confirm, 'confirm', ok(authBody({ recoveryCodes: [] }))));
        r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', fail(0)));
        expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signout-unconfirmed' });
        expect(detachedOpen(r.model)).toBe(false);
      });

      it('a detached response is never adopted (its token never reaches the model)', () => {
        const d = detachedInSigningOut();
        const r = apply(d.model, settled(d.confirm, 'confirm', ok(authBody({ accessToken: 'detached-token', recoveryCodes: ['x'] }))));
        expect(JSON.stringify(r.model)).not.toContain('detached-token');
      });

      it('a writer timer for a request that already settled does nothing', () => {
        const d = detachedInSigningOut();
        const r = apply(d.model, settled(d.confirm, 'confirm', fail(400)));
        const t = apply(r.model, { type: 'timer', timer: timerOf(d.effects, 'writer') });
        expect(t.effects).toEqual([]);
      });
    });
  });

  describe('external events', () => {
    it.each([
      ['SignedOut/bit clear', 'signed-out', []],
      ['SignedOut/bit set', 'signed-out', []],
      ['SigningOut', 'signing-out', []],
      ['SignedIn/idle', 'signed-out', ['navigate signed-out-elsewhere']],
      ['SignedIn/refresh running', 'signed-out', [...PREEMPT_REFRESH, 'navigate signed-out-elsewhere']],
      ['SignedIn/confirm running', 'signed-out', [...PREEMPT_CONFIRM, 'navigate signed-out-elsewhere']],
      ['Restoring', 'signed-out', ['resolve 1', 'cancel soft', 'cancel retry', 'abort', 'problem to-login']],
    ] as const)('bitChanged(true) in %s → %s, no request', (name, next, effects) => {
      const r = apply(variant(name), { type: 'bitChanged', value: true });
      expect(r.model.phase.kind).toBe(next);
      expect(r.model.bit).toBe(true);
      expect(summary(r.effects)).toEqual(effects);
      expect(sends(r.effects)).toEqual([]);
    });

    it('bitChanged(true) in SignedIn → notice signed-out-elsewhere', () => {
      const r = apply(variant('SignedIn/idle'), { type: 'bitChanged', value: true });
      expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signed-out-elsewhere' });
      // The bit is set (another tab's sign-out is in flight): pessimistic "could not confirm" until it clears.
      expect(displayedNotice(r.model)).toBe('signout-unconfirmed');
      expect(displayedNotice(apply(r.model, { type: 'bitChanged', value: false }).model)).toBe('signed-out-elsewhere');
    });

    it.each(['SignedOut/bit set', 'SignedIn/idle', 'Restoring'] as const)('bitChanged(false) in %s → bit=0 only', (name) => {
      const before = variant(name);
      const r = apply(before, { type: 'bitChanged', value: false });
      expect(r.model.bit).toBe(false);
      expect(r.model.phase).toEqual(before.phase);
      expect(r.effects).toEqual([]);
    });

    it('bitChanged(false) in SigningOut → bit=0, the own logout continues and never re-sets it', () => {
      const r = apply(variant('SigningOut'), { type: 'bitChanged', value: false });
      expect(r.model.bit).toBe(false);
      expect(r.model.phase).toMatchObject({ kind: 'signing-out', bitOwned: false });
      expect(r.effects).toEqual([]);
    });

    it('markEnrollmentRequired: same epoch sets the flag; another epoch or phase is ignored', () => {
      const s = signedIn(authBody({ mfaEnrollmentRequired: false, mfaSatisfied: true })).model;
      const same = apply(s, { type: 'markEnrollmentRequired', seenEpoch: s.phase.epoch }).model;
      expect(same.phase.kind === 'signed-in' && same.phase.token.mfaEnrollmentRequired).toBe(true);
      const old = apply(s, { type: 'markEnrollmentRequired', seenEpoch: s.phase.epoch - 1 }).model;
      expect(old).toEqual(s);
      const out = initialModel(false);
      expect(apply(out, { type: 'markEnrollmentRequired', seenEpoch: 0 }).model).toEqual(out);
    });

    it('meLoaded: stored for the same epoch and parent only', () => {
      const s = signedIn().model;
      const me = { userId: USER_A, email: 'a@example.test', family: { id: 'f', role: 'owner' }, mfa: { enabled: false, enabledAt: null, recoveryCodesRemaining: 0 }, mfaEnrollmentRequired: true };
      const same = apply(s, { type: 'meLoaded', seenEpoch: s.phase.epoch, me }).model;
      expect(same.phase.kind === 'signed-in' && same.phase.me).toEqual(me);
      expect(apply(s, { type: 'meLoaded', seenEpoch: s.phase.epoch - 1, me }).model).toEqual(s);
      expect(apply(s, { type: 'meLoaded', seenEpoch: s.phase.epoch, me: { ...me, userId: USER_B } }).model).toEqual(s);
    });

    describe('defensive stale cookie-writer rule (rule 5.4)', () => {
      it('a successful login answer for a command that is no longer running → signOut(integrity), never adopted', () => {
        const r = apply(initialModel(false), settled(77, 'login', ok(authBody({ accessToken: 'stale' }))));
        expect(r.model.phase).toMatchObject({ kind: 'signing-out', bitOwned: true });
        expect(summary(r.effects)).toEqual(LOGOUT_COOKIE);
        expect(JSON.stringify(r.model)).not.toContain('stale');
      });

      it('a successful refresh answer for a refresh that is no longer running, while SignedIn → integrity preempts', () => {
        const r = apply(variant('SignedIn/idle'), settled(77, 'refresh', ok(authBody({ accessToken: 'stale' }))));
        expect(r.model.phase.kind).toBe('signing-out');
        expect(summary(r.effects)).toEqual(['bit=1', 'navigate login', 'send logout cookie-only']);
      });

      it('a successful confirm answer during a sign-out → counts as possibly-cookie (another cookie-only logout)', () => {
        const before = variant('SigningOut');
        const logout = before.running?.kind === 'signOut' ? before.running.logout! : -1;
        let r = apply(before, settled(77, 'confirm', ok(authBody())));
        r = apply(r.model, settled(logout, 'logout', ok(null)));
        expect(summary(r.effects)).toEqual(['send logout cookie-only']);
      });

      it('a stale error, or a stale logout answer, changes nothing', () => {
        const before = variant('SignedIn/idle');
        expect(apply(before, settled(77, 'refresh', fail(401))).model).toEqual(before);
        expect(apply(before, settled(77, 'logout', ok(null))).model).toEqual(before);
      });
    });
  });

  describe('effect order (rule 3)', () => {
    it.each(['SignedIn/refresh running', 'SignedIn/confirm running'] as const)(
      '%s + sign-out: the bit is written before any abort or detach and before the logout request',
      (name) => {
        const r = apply(variant(name), enqueue({ kind: 'signOut', trigger: 'user' }));
        const order = r.effects.map((e) => e.type);
        const bit = order.indexOf('writeBit');
        expect(bit).toBe(0);
        for (const type of ['abort', 'detach', 'send'] as const) {
          const index = order.indexOf(type);
          if (index >= 0) {
            expect(index).toBeGreaterThan(bit);
          }
        }
        // The preempted caller is released before the logout is sent.
        expect(order.indexOf('resolve')).toBeLessThan(order.indexOf('send'));
      },
    );

    it('the sign-out logout of a parent carries the captured bearer; later logouts are cookie-only', () => {
      const r = apply(variant('SignedIn/idle'), enqueue({ kind: 'signOut', trigger: 'user' }));
      expect(sends(r.effects)[0].spec).toEqual({ kind: 'logout', bearer: 'token-a1' });
    });
  });

  describe('timers', () => {
    it('a superseded-retry timer that fires after a sign-out preempted the refresh sends nothing (F4)', () => {
      const s = signedIn().model;
      let r = apply(s, enqueue({ kind: 'refresh', seenEpoch: s.phase.epoch, seenTokenVersion: 1 }));
      r = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401, 'refresh_token_superseded')));
      const retry = timerOf(r.effects, 'retry');
      const out = apply(r.model, enqueue({ kind: 'signOut', trigger: 'user' }, 5));
      expect(summary(out.effects, 5)).toContain('cancel retry');
      const late = apply(out.model, { type: 'timer', timer: retry });
      expect(sends(late.effects)).toEqual([]);
    });

    it('an unknown timer does nothing', () => {
      const before = variant('SignedIn/idle');
      expect(apply(before, { type: 'timer', timer: 'other:1' }).effects).toEqual([]);
    });
  });

  describe('epoch-less commands are decided at enqueue unless SignedIn (code review D1-R5 L1)', () => {
    /** SignedOut (bit as given) with a login running. */
    function loginRunning(bit: boolean): Run & { login: number } {
      const r = apply(initialModel(bit), enqueue({ kind: 'login', credentials: CREDENTIALS }, 1));
      return { ...r, login: lastSend(r.effects, 'login') };
    }

    it('endLocally while a sign-in runs is a no-op at once and never ends the session that sign-in creates', () => {
      const l = loginRunning(false);
      const e = apply(l.model, enqueue({ kind: 'endLocally', reason: 'session-ended' }));
      expect(resultFor(e.effects, CALLER)).toBeNull();
      expect(e.model.queue).toEqual([]);
      const done = apply(e.model, settled(l.login, 'login', ok()));
      expect(done.model.phase.kind).toBe('signed-in');
      expect(summary(done.effects, 1)).toEqual(['bit=0']);
    });

    it('confirm while signed out is rejected at once, also with a sign-in running ahead of it', () => {
      const l = loginRunning(false);
      const c = apply(l.model, enqueue({ kind: 'confirm', code: '123456' }));
      expect(resultFor(c.effects, CALLER)).toEqual(notSignedIn);
      expect(c.model.queue).toEqual([]);
      const done = apply(c.model, settled(l.login, 'login', ok()));
      expect(sends(done.effects)).toEqual([]);
    });

    it('signOut("user") queued in SignedOut (bit set) behind a sign-in does not end the new session', () => {
      const l = loginRunning(true);
      const q = apply(l.model, enqueue({ kind: 'signOut', trigger: 'user' }));
      expect(resultFor(q.effects, CALLER)).toBe(PENDING);
      const done = apply(q.model, settled(l.login, 'login', ok()));
      expect(done.model.phase.kind).toBe('signed-in');
      expect(resultFor(done.effects, CALLER)).toBeNull();
      expect(sends(done.effects)).toEqual([]);
    });

    it('signOut("user") queued in SignedOut (bit set) behind a failed sign-in still retries the logout', () => {
      const l = loginRunning(true);
      const q = apply(l.model, enqueue({ kind: 'signOut', trigger: 'user' }));
      const done = apply(q.model, settled(l.login, 'login', fail(401, 'invalid_credentials')));
      expect(done.model.phase.kind).toBe('signing-out');
      expect(summary(done.effects, 1)).toEqual(LOGOUT_COOKIE);
    });
  });

  describe('a failed sign-in clears the stale notice (code review D1-R5 L2)', () => {
    /** SignedOut(signed-out) after a confirmed sign-out. */
    function signedOutConfirmed(): Model {
      const s = apply(signedIn().model, enqueue({ kind: 'signOut', trigger: 'user' }, 1));
      const r = apply(s.model, settled(lastSend(s.effects, 'logout'), 'logout', ok(null)));
      expect(displayedNotice(r.model)).toBe('signed-out');
      return r.model;
    }

    it.each([
      ['an error', fail(401, 'invalid_credentials')],
      ['a hard timeout', TIMEOUT],
      ['a malformed 2xx', ok(authBody({ userId: 'not-a-guid' }))],
    ] as const)('after %s: no "You have signed out" next to the error; same epoch', (_label, answer) => {
      const before = signedOutConfirmed();
      const l = apply(before, enqueue({ kind: 'login', credentials: CREDENTIALS }));
      const r = apply(l.model, settled(lastSend(l.effects, 'login'), 'login', answer));
      expect(resultFor(r.effects, CALLER)).toMatchObject({ kind: 'error' });
      expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: null, urlNoticeAllowed: false });
      expect(r.model.phase.epoch).toBe(before.phase.epoch);
      expect(displayedNotice(r.model)).toBeNull();
    });

    it('a URL notice allowed by the page-load restore is dropped too; a set bit still shows "could not confirm"', () => {
      const r = apply(initialModel(false), enqueue({ kind: 'start' }, 1));
      const ended = apply(r.model, settled(lastSend(r.effects, 'refresh'), 'refresh', fail(401)));
      expect(ended.model.phase).toMatchObject({ urlNoticeAllowed: true });
      const withBit = apply(ended.model, { type: 'bitChanged', value: true });
      const l = apply(withBit.model, enqueue({ kind: 'register', credentials: CREDENTIALS }));
      const failed = apply(
        l.model,
        settled(lastSend(l.effects, 'register'), 'register', fail(409, 'email_already_registered')),
      );
      expect(failed.model.phase).toMatchObject({ kind: 'signed-out', urlNoticeAllowed: false });
      expect(displayedNotice(failed.model)).toBe('signout-unconfirmed');
    });
  });

  describe('the detached gate applies in SignedOut only (ADR-0008 transition table)', () => {
    it('SigningOut with a detached confirm: restore → discarded (the SigningOut column), login → busy', () => {
      const c = withConfirmRunning();
      const s = apply(c.model, enqueue({ kind: 'signOut', trigger: 'user' }, 4));
      expect(detachedOpen(s.model)).toBe(true);
      const r = apply(s.model, enqueue({ kind: 'restore' }));
      expect(resultFor(r.effects, CALLER)).toBe('discarded');
      const l = apply(s.model, enqueue({ kind: 'login', credentials: CREDENTIALS }));
      expect(resultFor(l.effects, CALLER)).toEqual(busy);
      expect(sends([...r.effects, ...l.effects])).toEqual([]);
    });
  });

  describe('detachedOpen() while the integrity sign-out is queued behind a running command (QA gap)', () => {
    /** SignedOut with a login running; then a stale cookie-setting 2xx queues signOut(integrity) behind it. */
    function integrityQueuedBehindLogin(): Run & { login: number } {
      const l = apply(initialModel(false), enqueue({ kind: 'login', credentials: CREDENTIALS }, 1));
      const stale = apply(l.model, settled(77, 'refresh', ok(authBody({ accessToken: 'stale' }))));
      return { ...stale, login: lastSend(l.effects, 'login') };
    }

    it('the gate is closed from the stale cookie settlement until the integrity sign-out starts', () => {
      const stale = integrityQueuedBehindLogin();
      expect(stale.model.detached).toEqual([]);
      expect(stale.model.queue).toEqual([
        { callerId: null, command: { kind: 'signOut', trigger: 'integrity', afterAbort: false } },
      ]);
      expect(detachedOpen(stale.model)).toBe(true);
      expect(sends(stale.effects)).toEqual([]);

      const gated: readonly Command[] = [
        { kind: 'register', credentials: CREDENTIALS },
        { kind: 'loginMfa', request: { mfaToken: 'mfa-token', code: '123456' } },
        { kind: 'restore' },
      ];
      for (const cmd of gated) {
        const r = apply(stale.model, enqueue(cmd));
        expect(resultFor(r.effects, CALLER)).toEqual(cmd.kind === 'restore' ? 'busy' : busy);
        expect(r.model.queue).toHaveLength(1);
        expect(sends(r.effects)).toEqual([]);
      }

      // The login fails: the integrity sign-out starts at once; the gate opens (SigningOut owns the phase now).
      const done = apply(stale.model, settled(stale.login, 'login', fail(401, 'invalid_credentials')));
      expect(done.model.phase.kind).toBe('signing-out');
      expect(summary(done.effects, 1)).toEqual(LOGOUT_COOKIE);
      expect(detachedOpen(done.model)).toBe(false);
      const end = apply(done.model, settled(lastSend(done.effects, 'logout'), 'logout', ok(null)));
      expect(end.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signed-out' });
      expect(JSON.stringify(end.model)).not.toContain('stale');
    });

    it('the login succeeds: the queued integrity sign-out then ends the new session (it shares the cookie slot)', () => {
      const stale = integrityQueuedBehindLogin();
      const done = apply(stale.model, settled(stale.login, 'login', ok()));
      expect(resultFor(done.effects, 1)).toEqual({ kind: 'signed-in', enrollmentRequired: true });
      expect(done.model.phase.kind).toBe('signing-out');
      expect(summary(done.effects, 1)).toEqual(['bit=0', 'bit=1', 'navigate login', 'send logout cookie-only']);
    });
  });

  describe('SignedOut detached rows: status 0 and the hard timeout (QA gap)', () => {
    function detachedAfterEndLocally(): Run & { confirm: number } {
      const c = withConfirmRunning();
      const s = apply(c.model, enqueue({ kind: 'endLocally', reason: 'session-ended' }));
      expect(s.model.phase.kind).toBe('signed-out');
      return { ...s, confirm: lastSend(c.effects, 'confirm') };
    }

    it('status 0 (delivered, not aborted) is possibly-cookie → integrity sign-out; its 2xx confirms', () => {
      const d = detachedAfterEndLocally();
      let r = apply(d.model, settled(d.confirm, 'confirm', fail(0)));
      expect(summary(r.effects)).toEqual(['cancel writer', 'bit=1', 'send logout cookie-only']);
      expect(r.model.phase).toMatchObject({ kind: 'signing-out', bitOwned: true });
      r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', ok(null)));
      expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signed-out' });
      expect(r.model.bit).toBe(false);
    });

    it('its own hard timeout is possibly-cookie (aborted) → an integrity sign-out that ends unconfirmed even on 2xx', () => {
      const d = detachedAfterEndLocally();
      let r = apply(d.model, settled(d.confirm, 'confirm', TIMEOUT));
      expect(summary(r.effects)).toEqual(['cancel writer', 'bit=1', 'send logout cookie-only']);
      expect(detachedOpen(r.model)).toBe(false);
      r = apply(r.model, settled(lastSend(r.effects, 'logout'), 'logout', ok(null)));
      expect(r.model.phase).toMatchObject({ kind: 'signed-out', notice: 'signout-unconfirmed' });
      expect(r.model.bit).toBe(true);
      expect(summary(r.effects)).not.toContain('bit=0');
    });
  });
});
