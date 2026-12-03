/**
 * Invariant explorer for the session machine (ADR-0008 test plan). Pure and deterministic: no Angular, no timers.
 *
 * World: browser tabs (each a machine model driven like the runner drives it), ONE shared cookie slot (the refresh
 * cookie jar), the shared persisted bit, and the server's sessions. Every request goes through separate steps:
 *   sent → (confirm only: liveness check →) server commit → the network stores its Set-Cookie → delivered to the page.
 * Cookie storage is a step of its own: it can happen after the page aborted the request, and a response reaches the
 * page only after its cookie was stored (ADR-0008 Context). A logout is "revoke at commit, clear at store".
 *
 * Checked after every step (see `checkState` / `checkTransition`):
 * - I1 (own tab): "You have signed out" shown ⇒ no live session in the jar that was created by a request this tab
 *   sent (or that existed) before its sign-out started, and no detached request of this tab is open.
 * - I2: SignedIn ⇒ the held token belongs to a session of the tab's `userId`.
 * - I3: every open request of a tab is its running command's or a detached one (rotation-only requests open at a
 *   preemption were aborted, session-creating ones detached); a detached response is never adopted.
 * - I4: a temporary answer or a soft timeout never leaves SignedIn.
 * - SigningOut ∧ the bit is still this tab's ⇒ bit set; SignedIn ⇒ bit clear.
 * - No login / register / loginMfa / refresh is sent while the tab's detached gate is closed.
 * - SigningOut ⇒ only logouts are sent. No refresh is sent while the bit is set (C1).
 * - Each response is delivered to the page at most once.
 *
 * Timeout residuals (ADR-0008 section 10): a session whose cookie was stored only after the page aborted its
 * creating request at a timeout is not counted by I1 if that request was still running (hard timeout of a
 * sign-in or confirm) when the sign-out started or before, or if the "signed out" claim comes from a later
 * sign-out than the one that saw the abort;
 * see `ServerSession.lateCookie`. A preemption abort (the mutation below) is always counted.
 *
 * Cross-tab scope: I1 is checked for sessions created by the tab itself (or present before it signed out). A
 * session created by ANOTHER tab's request that was in flight when this tab's sign-out started is not covered:
 * without a cross-tab lock (D3) a tab cannot know about another tab's open request, so ADR-0008 section 6.1 lists
 * it under "not guaranteed until D3". The other invariants are checked for every tab.
 */
import type { ApiError } from '../api/api-error';
import {
  Answer,
  Command,
  Effect,
  MachineEvent,
  Model,
  RequestSpec,
  detachedOpen,
  displayedNotice,
  initialModel,
  step,
} from './session-machine';

/** The explorer's own oracle (ADR-0008 rule 5.2), independent of the machine: requests that create a session. */
const SESSION_CREATING: ReadonlySet<RequestSpec['kind']> = new Set(['confirm', 'login', 'register', 'loginMfa']);

const USERS = {
  A: '00000000-0000-0000-0000-00000000000a',
  B: '00000000-0000-0000-0000-00000000000b',
  R: '00000000-0000-0000-0000-00000000000c',
} as const;

interface ServerSession {
  id: number;
  user: string;
  live: boolean;
  mfa: boolean;
  /** World step at which the creating request was sent (-1: before the run). */
  createdAt: number;
  /** Tab that sent the creating request (-1: before the run). */
  createdByTab: number;
  /** Request id of the creating request (-1: before the run). */
  createdByRequest: number;
  /**
   * Its cookie reached the jar only after the page had aborted the creating request at a timeout: how it was
   * aborted and at which step. ADR-0008 section 10 residuals (no clock in the explorer, so the bounds by
   * SIGNOUT_WRITER_WAIT_MS and the OPS-9 server timeouts cannot be modelled):
   * - `running`: a sign-in, registration or confirm that was still the running command hit its hard timeout. It
   *   is counted an error (not 'possibly-cookie'), so a later sign-out may say "signed out" before the late
   *   cookie arrives. Not counted by I1.
   * - `detached`: a preempted request aborted by a timeout. The sign-out that was running then must end
   *   `signout-unconfirmed` (still counted by I1); only a later, separate sign-out (started after the abort) is
   *   not.
   */
  lateCookie: { readonly abort: 'running' | 'detached'; readonly abortedAt: number } | null;
}

interface Outcome {
  answer: Answer;
  /** Set-Cookie: a session id, a deletion, or nothing. */
  cookie: number | 'clear' | null;
  token: string | null;
}

interface WorldRequest {
  tab: number;
  id: number;
  spec: RequestSpec;
  sentAt: number;
  presented: number | null;
  bearerSid: number | null;
  stage: 'sent' | 'checked' | 'committed' | 'stored';
  outcome: Outcome | null;
  aborted: boolean;
  /** The response reached the page (as itself or as a network error). */
  delivered: boolean;
  /** The connection dropped before the cookie was stored: it never will be. */
  lost: boolean;
  /** The page aborted it at a timeout (hard timeout or writer wait), not by a preemption: as what, and when. */
  timedOut: { readonly abort: 'running' | 'detached'; readonly abortedAt: number } | null;
}

interface Tab {
  model: Model;
  timers: string[];
  signOutStartedAt: number | null;
}

interface World {
  step: number;
  sessions: ServerSession[];
  jar: number | null;
  bit: boolean;
  tabs: Tab[];
  requests: WorldRequest[];
  tokens: Record<string, number>;
  nextSid: number;
  nextToken: number;
  violation: string | null;
}

interface Action {
  readonly label: string;
  readonly run: (world: World) => void;
}

/** Mutations of the machine are injected by tests through this (null = the real machine). */
type StepFn = typeof step;

function newWorld(tabs: number): World {
  return {
    step: 0,
    sessions: [
      {
        id: 1,
        user: USERS.A,
        live: true,
        mfa: false,
        createdAt: -1,
        createdByTab: -1,
        createdByRequest: -1,
        lateCookie: null,
      },
    ],
    jar: 1,
    bit: false,
    tabs: Array.from({ length: tabs }, () => ({ model: initialModel(false), timers: [], signOutStartedAt: null })),
    requests: [],
    tokens: {},
    nextSid: 2,
    nextToken: 1,
    violation: null,
  };
}

function clone(world: World): World {
  return JSON.parse(JSON.stringify(world)) as World;
}

function apiError(status: number, code: string | null = null): ApiError {
  return { status, code, fieldErrors: {}, retryAfterSeconds: null };
}

function liveSession(world: World, sid: number | null): ServerSession | null {
  const s = sid === null ? null : world.sessions.find((x) => x.id === sid);
  return s && s.live ? s : null;
}

function issueToken(world: World, sid: number): string {
  const token = `t${world.nextToken++}`;
  world.tokens[token] = sid;
  return token;
}

function authBody(world: World, session: ServerSession, token: string, extra: Record<string, unknown> = {}) {
  return {
    status: 'authenticated',
    accessToken: token,
    tokenType: 'Bearer',
    expiresIn: 600,
    accessTokenExpiresAt: '2026-12-01T12:10:00Z',
    mfaSatisfied: session.mfa,
    mfaEnrollmentRequired: !session.mfa,
    userId: session.user,
    ...extra,
  };
}

function createSession(world: World, req: WorldRequest, user: string, mfa: boolean): ServerSession {
  const session: ServerSession = {
    id: world.nextSid++,
    user,
    live: true,
    mfa,
    createdAt: req.sentAt,
    createdByTab: req.tab,
    createdByRequest: req.id,
    lateCookie: null,
  };
  world.sessions.push(session);
  return session;
}

/** The server processes the request (for confirm: after its liveness check passed). */
function commit(world: World, req: WorldRequest): void {
  const spec = req.spec;
  switch (spec.kind) {
    case 'refresh': {
      const s = liveSession(world, req.presented);
      if (s) {
        const token = issueToken(world, s.id);
        req.outcome = { answer: { kind: 'ok', body: authBody(world, s, token) }, cookie: s.id, token };
      } else {
        req.outcome = { answer: { kind: 'error', error: apiError(401, 'invalid_refresh_token') }, cookie: 'clear', token: null };
      }
      break;
    }
    case 'login':
    case 'register':
    case 'loginMfa': {
      const user = spec.kind === 'register' ? USERS.R : spec.kind === 'login' && spec.credentials.email === 'b' ? USERS.B : USERS.A;
      const replaced = liveSession(world, req.presented);
      if (replaced) {
        replaced.live = false; // RevokeReplacedCookieSessionAsync
      }
      const s = createSession(world, req, user, spec.kind === 'loginMfa');
      const token = issueToken(world, s.id);
      req.outcome = { answer: { kind: 'ok', body: authBody(world, s, token) }, cookie: s.id, token };
      break;
    }
    case 'confirm': {
      const bearer = world.sessions.find((x) => x.id === req.bearerSid)!;
      for (const s of world.sessions) {
        if (s.user === bearer.user) {
          s.live = false; // confirm revokes all sessions of the user
        }
      }
      const s = createSession(world, req, bearer.user, true);
      const token = issueToken(world, s.id);
      req.outcome = {
        answer: { kind: 'ok', body: authBody(world, s, token, { recoveryCodes: ['code-1'] }) },
        cookie: s.id,
        token,
      };
      break;
    }
    case 'logout': {
      const cookieSession = req.presented === null ? null : world.sessions.find((x) => x.id === req.presented);
      if (cookieSession) {
        cookieSession.live = false;
      }
      const bearer = req.bearerSid === null ? null : world.sessions.find((x) => x.id === req.bearerSid);
      if (bearer && (cookieSession === null || cookieSession === undefined || cookieSession.user === bearer.user)) {
        bearer.live = false;
      }
      req.outcome = { answer: { kind: 'ok', body: null }, cookie: 'clear', token: null };
      break;
    }
  }
  req.stage = 'committed';
}

// ---------------------------------------------------------------------------------------------------------------
// The tab runner (mirrors auth-session.ts) and the invariants
// ---------------------------------------------------------------------------------------------------------------

function fail(world: World, message: string): void {
  if (world.violation === null) {
    world.violation = message;
  }
}

function openRequest(world: World, tab: number, id: number): WorldRequest | undefined {
  return world.requests.find((r) => r.tab === tab && r.id === id && !r.aborted && !r.delivered);
}

function requestOfRunning(model: Model): number | null {
  const run = model.running;
  if (run === null) {
    return null;
  }
  return run.kind === 'signOut' ? run.logout : run.request;
}

class Driver {
  constructor(private readonly stepFn: StepFn) {}

  /** The runner's dispatch: re-read the bit first (rule 3), drop answers of aborted requests. */
  dispatch(world: World, tabIndex: number, event: MachineEvent): void {
    const tab = world.tabs[tabIndex];
    if (event.type !== 'bitChanged' && world.bit !== tab.model.bit) {
      this.apply(world, tabIndex, { type: 'bitChanged', value: world.bit });
    }
    if (event.type === 'settled') {
      const req = openRequest(world, tabIndex, event.request);
      if (!req) {
        return; // aborted meanwhile: never reaches the machine
      }
      req.delivered = true;
      this.removeTimer(tab, `hard:${req.id}`);
    }
    this.apply(world, tabIndex, event);
  }

  private apply(world: World, tabIndex: number, event: MachineEvent): void {
    const tab = world.tabs[tabIndex];
    const before = tab.model;
    const { model, effects } = this.stepFn(before, event);
    tab.model = model;
    if (model.phase.kind === 'signing-out' && before.phase.kind !== 'signing-out') {
      tab.signOutStartedAt = world.step;
    }
    for (const effect of effects) {
      this.perform(world, tabIndex, effect);
    }
    checkTransition(world, tabIndex, before, model, effects, event);
  }

  private perform(world: World, tabIndex: number, effect: Effect): void {
    const tab = world.tabs[tabIndex];
    switch (effect.type) {
      case 'writeBit':
        world.bit = effect.value;
        return;
      case 'send': {
        const bearer = effect.spec.kind === 'confirm' || effect.spec.kind === 'logout' ? effect.spec.bearer : null;
        world.requests.push({
          tab: tabIndex,
          id: effect.request,
          spec: effect.spec,
          sentAt: world.step,
          presented: world.jar,
          bearerSid: bearer === null ? null : (world.tokens[bearer] ?? null),
          stage: 'sent',
          outcome: null,
          aborted: false,
          delivered: false,
          lost: false,
          timedOut: null,
        });
        tab.timers.push(`hard:${effect.request}`);
        return;
      }
      case 'abort': {
        const req = openRequest(world, tabIndex, effect.request);
        if (req) {
          req.aborted = true;
        }
        this.removeTimer(tab, `hard:${effect.request}`);
        return;
      }
      case 'startTimer':
        tab.timers.push(effect.timer);
        return;
      case 'cancelTimer':
        this.removeTimer(tab, effect.timer);
        return;
      default:
        return;
    }
  }

  private removeTimer(tab: Tab, key: string): void {
    tab.timers = tab.timers.filter((t) => t !== key);
  }
}

function checkTransition(
  world: World,
  tabIndex: number,
  before: Model,
  after: Model,
  effects: readonly Effect[],
  event: MachineEvent,
): void {
  const where = `tab ${tabIndex}`;
  const sent = effects.filter((e): e is Extract<Effect, { type: 'send' }> => e.type === 'send');
  for (const s of sent) {
    const cookieUsing = s.spec.kind === 'login' || s.spec.kind === 'register' || s.spec.kind === 'loginMfa' || s.spec.kind === 'refresh';
    if (cookieUsing && (detachedOpen(before) || detachedOpen(after))) {
      fail(world, `${where}: ${s.spec.kind} sent while a detached request is open (detached gate)`);
    }
    if (after.phase.kind === 'signing-out' && s.spec.kind !== 'logout') {
      fail(world, `${where}: ${s.spec.kind} sent while signing out`);
    }
    if (s.spec.kind === 'refresh' && after.bit) {
      fail(world, `${where}: refresh sent while the sign-out bit is set (C1)`);
    }
  }
  // I4
  const temporary =
    (event.type === 'settled' &&
      (event.answer.kind === 'timeout' ||
        (event.answer.kind === 'error' && event.answer.error.status !== 401 && event.answer.error.status !== 400))) ||
    (event.type === 'timer' && event.timer.startsWith('soft:'));
  if (temporary && before.phase.kind === 'signed-in' && after.phase.kind !== 'signed-in') {
    // A detached settlement cannot happen while SignedIn, so any exit here is a temporary answer ending the session.
    fail(world, `${where}: left SignedIn on a temporary answer (I4)`);
  }
  // I3: a detached response is never adopted.
  if (event.type === 'settled' && before.detached.some((d) => d.request === event.request) && after.phase.kind === 'signed-in') {
    const req = world.requests.find((r) => r.tab === tabIndex && r.id === event.request);
    if (req?.outcome?.token && after.phase.token.accessToken === req.outcome.token) {
      fail(world, `${where}: a detached response was adopted (I3)`);
    }
  }
}

function checkState(world: World): void {
  world.tabs.forEach((tab, index) => {
    const m = tab.model;
    const where = `tab ${index}`;
    // I1 (own tab)
    if (displayedNotice(m) === 'signed-out') {
      if (m.detached.length > 0) {
        fail(world, `${where}: "signed out" shown with a detached request open (I1)`);
      }
      const s = liveSession(world, world.jar);
      const startedAt = tab.signOutStartedAt ?? Number.POSITIVE_INFINITY;
      const own = s !== null && (s.createdByTab === index || s.createdByTab === -1);
      // A running abort is excused up to and including the step its sign-out starts in: a sign-out queued behind
      // the running command starts in the same world step as its hard-timeout abort (fix round 2 found `<` alone
      // fails there). A detached abort needs the strict `<`, or the sign-out that saw the abort (and must end
      // unconfirmed, M12) would no longer be checked. A running abort after the sign-out started is not excused.
      const late = s?.lateCookie ?? null;
      const residual =
        late !== null &&
        ((late.abort === 'running' && late.abortedAt <= startedAt) || late.abortedAt < startedAt);
      if (s && own && s.createdAt < startedAt && !residual) {
        fail(world, `${where}: "signed out" shown while the jar holds a live session from before the sign-out (I1)`);
      }
    }
    // I2
    if (m.phase.kind === 'signed-in') {
      const sid = world.tokens[m.phase.token.accessToken];
      const s = world.sessions.find((x) => x.id === sid);
      if (!s || s.user !== m.phase.userId) {
        fail(world, `${where}: SignedIn as ${m.phase.userId} with a token of ${s?.user ?? 'nobody'} (I2)`);
      }
      if (m.bit) {
        fail(world, `${where}: SignedIn with the bit set`);
      }
    }
    if (m.phase.kind === 'signing-out' && m.phase.bitOwned && !m.bit) {
      fail(world, `${where}: SigningOut without the bit`);
    }
    // I3: every open request is accounted for.
    for (const req of world.requests) {
      if (req.tab !== index || req.aborted || req.delivered) {
        continue;
      }
      const tracked = req.id === requestOfRunning(m) || m.detached.some((d) => d.request === req.id);
      if (!tracked) {
        fail(world, `${where}: ${req.spec.kind} request left open, neither running nor detached (I3)`);
      }
      if (m.phase.kind === 'signing-out' && req.spec.kind !== 'logout' && !m.detached.some((d) => d.request === req.id)) {
        fail(world, `${where}: ${req.spec.kind} still open in SigningOut and not detached (I3)`);
      }
      if (m.detached.some((d) => d.request === req.id) && !SESSION_CREATING.has(req.spec.kind)) {
        fail(world, `${where}: rotation-only ${req.spec.kind} detached instead of aborted (I3)`);
      }
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------

const CREDENTIALS = { A: { email: 'a', password: 'pa' }, B: { email: 'b', password: 'pb' } };

function commandActions(driver: Driver, world: World, tabIndex: number, includeStart: boolean): Action[] {
  const tab = world.tabs[tabIndex];
  const m = tab.model;
  const cmd = (label: string, command: Command): Action => ({
    label: `t${tabIndex}:${label}`,
    run: (w) => driver.dispatch(w, tabIndex, { type: 'enqueue', callerId: w.step, command }),
  });
  const actions: Action[] = [];
  if (includeStart && !m.started) {
    actions.push(cmd('start', { kind: 'start' }));
  }
  actions.push(
    cmd('user-sign-out', { kind: 'signOut', trigger: 'user' }),
    cmd('retry', { kind: 'signOut', trigger: 'retry' }),
    cmd('online', { kind: 'signOut', trigger: 'online' }),
    cmd('login-A', { kind: 'login', credentials: CREDENTIALS.A }),
    cmd('login-B', { kind: 'login', credentials: CREDENTIALS.B }),
    cmd('register', { kind: 'register', credentials: CREDENTIALS.A }),
    cmd('restore', { kind: 'restore' }),
    cmd('end-locally', { kind: 'endLocally', reason: 'session-ended' }),
  );
  if (m.phase.kind === 'signed-in') {
    actions.push(cmd('401-refresh', { kind: 'refresh', seenEpoch: m.phase.epoch, seenTokenVersion: m.phase.tokenVersion }));
    if (m.phase.token.mfaEnrollmentRequired) {
      actions.push(cmd('confirm', { kind: 'confirm', code: '123456' }));
    }
  }
  if (world.bit !== m.bit) {
    actions.push({
      label: `t${tabIndex}:storage-event`,
      run: (w) => driver.dispatch(w, tabIndex, { type: 'bitChanged', value: w.bit }),
    });
  }
  for (const timer of tab.timers) {
    actions.push({
      label: `t${tabIndex}:timer:${timer}`,
      run: (w) => {
        const t = w.tabs[tabIndex];
        t.timers = t.timers.filter((x) => x !== timer);
        if (timer.startsWith('hard:')) {
          const id = Number(timer.slice(5));
          const req = openRequest(w, tabIndex, id);
          if (req) {
            const abort = t.model.detached.some((d) => d.request === id) ? 'detached' : 'running';
            // The runner aborts at its hard timeout, then tells the machine.
            driver.dispatch(w, tabIndex, { type: 'settled', request: id, requestKind: req.spec.kind, answer: { kind: 'timeout' } });
            req.aborted = true;
            req.timedOut = { abort, abortedAt: w.step };
          }
          return;
        }
        driver.dispatch(w, tabIndex, { type: 'timer', timer });
        if (timer.startsWith('writer:')) {
          // The writer wait aborts the detached request (through the machine's abort effect).
          const req = w.requests.find((r) => r.tab === tabIndex && r.id === Number(timer.slice(7)));
          if (req?.aborted) {
            req.timedOut = { abort: 'detached', abortedAt: w.step };
          }
        }
      },
    });
  }
  return actions;
}

function networkActions(driver: Driver, world: World): Action[] {
  const actions: Action[] = [];
  world.requests.forEach((req, index) => {
    const name = `t${req.tab}:net:${req.spec.kind}#${req.id}`;
    const at = (w: World): WorldRequest => w.requests[index];
    if (req.stage === 'sent') {
      actions.push({
        label: `${name}:commit`,
        run: (w) => {
          const r = at(w);
          if (r.spec.kind === 'confirm') {
            // Liveness check first (SessionLiveness): a logout may come between check and commit.
            if (liveSession(w, r.bearerSid)) {
              r.stage = 'checked';
            } else {
              r.outcome = { answer: { kind: 'error', error: apiError(401, 'session_expired') }, cookie: null, token: null };
              r.stage = 'committed';
            }
          } else {
            commit(w, r);
          }
        },
      });
      actions.push({
        label: `${name}:503`,
        run: (w) => {
          const r = at(w);
          r.outcome = { answer: { kind: 'error', error: apiError(503, 'service_busy') }, cookie: null, token: null };
          r.stage = 'stored';
        },
      });
    }
    if (req.stage === 'checked') {
      actions.push({ label: `${name}:commit`, run: (w) => commit(w, at(w)) });
    }
    if (req.stage === 'committed' && !req.lost) {
      actions.push({
        label: `${name}:store-cookie`,
        run: (w) => {
          const r = at(w);
          const cookie = r.outcome?.cookie ?? null;
          if (cookie === 'clear') {
            w.jar = null;
          } else if (cookie !== null) {
            w.jar = cookie;
            const created = w.sessions.find((x) => x.id === cookie);
            if (r.timedOut && created && created.createdByTab === r.tab && created.createdByRequest === r.id) {
              created.lateCookie = r.timedOut;
            }
          }
          r.stage = 'stored';
        },
      });
      actions.push({
        label: `${name}:lost`,
        run: (w) => {
          const r = at(w);
          r.lost = true;
          if (!r.aborted && !r.delivered) {
            driver.dispatch(w, r.tab, { type: 'settled', request: r.id, requestKind: r.spec.kind, answer: { kind: 'error', error: apiError(0) } });
          }
        },
      });
    }
    if (req.stage === 'stored' && !req.aborted && !req.delivered) {
      actions.push({
        label: `${name}:deliver`,
        run: (w) => {
          const r = at(w);
          driver.dispatch(w, r.tab, { type: 'settled', request: r.id, requestKind: r.spec.kind, answer: r.outcome!.answer });
        },
      });
    }
  });
  return actions;
}

function enabledActions(driver: Driver, world: World, includeStart: boolean): Action[] {
  const actions: Action[] = [];
  world.tabs.forEach((_tab, index) => actions.push(...commandActions(driver, world, index, includeStart)));
  actions.push(...networkActions(driver, world));
  actions.push(
    { label: 'ext:other-tab-sets-bit', run: (w) => void (w.bit = true) },
    { label: 'ext:other-tab-clears-bit', run: (w) => void (w.bit = false) },
  );
  return actions;
}

function perform(world: World, action: Action): World {
  const next = clone(world);
  next.step += 1;
  action.run(next);
  checkState(next);
  return next;
}

/** State identity for deduplication: everything except the step counter. */
function keyOf(world: World): string {
  return JSON.stringify({ ...world, step: 0 });
}

/** Runs a scripted prefix: each pattern must match exactly one enabled action. */
function script(driver: Driver, world: World, patterns: readonly RegExp[]): World {
  let current = world;
  for (const pattern of patterns) {
    const matches = enabledActions(driver, current, true).filter((a) => pattern.test(a.label));
    if (matches.length !== 1) {
      throw new Error(`script step ${pattern} matched ${matches.length} actions`);
    }
    current = perform(current, matches[0]);
    if (current.violation) {
      throw new Error(`script prefix violates an invariant: ${current.violation}`);
    }
  }
  return current;
}

// ---------------------------------------------------------------------------------------------------------------
// Exploration
// ---------------------------------------------------------------------------------------------------------------

interface Found {
  violation: string;
  path: string[];
}

/**
 * All interleavings up to `depth` steps (states are deduplicated per remaining depth; no-op steps are skipped).
 * `commandTabs`: the tabs whose commands, timers and storage events are explored; the network steps of every tab
 * always are. Used to keep a two-tab scenario's search space bounded.
 */
export function exploreExhaustive(
  stepFn: StepFn,
  start: World,
  depth: number,
  commandTabs: readonly number[] | null = null,
): { found: Found | null; states: number } {
  const explored = (action: Action): boolean => {
    const tab = /^t(\d+):(?!net:)/.exec(action.label);
    return commandTabs === null || tab === null || commandTabs.includes(Number(tab[1]));
  };
  const driver = new Driver(stepFn);
  const seen = new Set<string>();
  let states = 0;
  const visit = (world: World, remaining: number, path: string[]): Found | null => {
    if (remaining === 0) {
      return null;
    }
    const currentKey = keyOf(world);
    for (const action of enabledActions(driver, world, false).filter(explored)) {
      const next = perform(world, action);
      const nextPath = [...path, action.label];
      if (next.violation) {
        return { violation: next.violation, path: nextPath };
      }
      const key = keyOf(next);
      if (key === currentKey) {
        continue; // a no-op step
      }
      const memo = `${remaining}|${key}`;
      if (seen.has(memo)) {
        continue;
      }
      seen.add(memo);
      states++;
      const found = visit(next, remaining - 1, nextPath);
      if (found) {
        return found;
      }
    }
    return null;
  };
  return { found: visit(start, depth, []), states };
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Seeded random walks over two tabs sharing the jar and the bit. */
export function exploreRandom(stepFn: StepFn, walks: number, length: number, seed: number): Found | null {
  const driver = new Driver(stepFn);
  const random = mulberry32(seed);
  for (let walk = 0; walk < walks; walk++) {
    let world = newWorld(2);
    const path: string[] = [];
    for (let i = 0; i < length; i++) {
      const actions = enabledActions(driver, world, true);
      // Favour progress of open requests and timers a little, so walks reach deep interleavings.
      const network = actions.filter((a) => a.label.includes(':net:') || a.label.includes(':timer:'));
      const pool = network.length > 0 && random() < 0.5 ? network : actions;
      const action = pool[Math.floor(random() * pool.length)];
      path.push(action.label);
      world = perform(world, action);
      if (world.violation) {
        return { violation: `${world.violation} (walk ${walk})`, path };
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Scenarios (single tab, exhaustive) and the tests
// ---------------------------------------------------------------------------------------------------------------

const SIGNED_IN = [/^t0:start$/, /^t0:net:refresh#\d+:commit$/, /^t0:net:refresh#\d+:store-cookie$/, /^t0:net:refresh#\d+:deliver$/];

/** [name, scripted prefix, number of tabs (default 1); in a two-tab scenario only tab 0's commands are explored]. */
export const SCENARIOS: readonly (readonly [string, readonly RegExp[], number?])[] = [
  ['signed in, idle', SIGNED_IN],
  ['signed in, confirm sent', [...SIGNED_IN, /^t0:confirm$/]],
  ['signed in, confirm committed, cookie not stored yet', [...SIGNED_IN, /^t0:confirm$/, /^t0:net:confirm#\d+:commit$/, /^t0:net:confirm#\d+:commit$/]],
  ['signed in, refresh sent', [...SIGNED_IN, /^t0:401-refresh$/]],
  ['signed out by another tab, confirm detached', [...SIGNED_IN, /^t0:confirm$/, /^ext:other-tab-sets-bit$/, /^t0:storage-event$/]],
  ['signing out, logout and detached confirm in flight', [...SIGNED_IN, /^t0:confirm$/, /^t0:user-sign-out$/]],
  ['sign-out unconfirmed (logout lost), old session live', [...SIGNED_IN, /^t0:user-sign-out$/, /^t0:net:logout#\d+:503$/, /^t0:net:logout#\d+:deliver$/]],
  ['bit set, login running', [...SIGNED_IN, /^t0:user-sign-out$/, /^t0:net:logout#\d+:503$/, /^t0:net:logout#\d+:deliver$/, /^t0:login-A$/]],
  ['ended locally with a detached confirm', [...SIGNED_IN, /^t0:confirm$/, /^t0:end-locally$/]],
  [
    // The confirm committed (its cookie not stored yet); the first logout already revoked, cleared and answered.
    'signing out, confirm committed, first logout done',
    [
      ...SIGNED_IN,
      /^t0:confirm$/,
      /^t0:net:confirm#\d+:commit$/,
      /^t0:net:confirm#\d+:commit$/,
      /^t0:user-sign-out$/,
      /^t0:net:logout#\d+:commit$/,
      /^t0:net:logout#\d+:store-cookie$/,
      /^t0:net:logout#\d+:deliver$/,
    ],
  ],
  [
    // Tab 1 signed in as parent B: the shared jar now holds B's session; tab 0 still holds A's token (F3, I2).
    'two tabs, tab 1 signed in as another parent',
    [
      ...SIGNED_IN,
      /^t1:login-B$/,
      /^t1:net:login#\d+:commit$/,
      /^t1:net:login#\d+:store-cookie$/,
      /^t1:net:login#\d+:deliver$/,
    ],
    2,
  ],
];

export const EXHAUSTIVE_DEPTH = 5;
export const RANDOM_WALKS = 2_000;
export const RANDOM_WALK_LENGTH = 25;
export const RANDOM_SEED = 20261201;

export function scenarioWorld(stepFn: StepFn, patterns: readonly RegExp[], tabs = 1): World {
  return script(new Driver(stepFn), newWorld(tabs), patterns);
}

describe('session machine invariant explorer (ADR-0008 I1–I4)', () => {
  it(`holds every invariant in all interleavings up to ${EXHAUSTIVE_DEPTH} steps from each scenario`, () => {
    let total = 0;
    for (const [name, patterns, tabs = 1] of SCENARIOS) {
      const { found, states } = exploreExhaustive(step, scenarioWorld(step, patterns, tabs), EXHAUSTIVE_DEPTH, [0]);
      total += states;
      expect(found, `${name}: ${found?.violation}\n  path: ${found?.path.join(' → ')}`).toBeNull();
    }
    expect(total).toBeGreaterThan(10_000);
  }, 120_000);

  it(`holds every invariant in ${RANDOM_WALKS} seeded random walks of ${RANDOM_WALK_LENGTH} steps over two tabs`, () => {
    const found = exploreRandom(step, RANDOM_WALKS, RANDOM_WALK_LENGTH, RANDOM_SEED);
    expect(found, `${found?.violation}\n  path: ${found?.path.join(' → ')}`).toBeNull();
  }, 120_000);

  describe('the explorer catches the mutations ADR-0008 requires it to catch', () => {
    /** Runs the exhaustive search from each scenario until a violation is found. */
    function firstViolation(stepFn: StepFn): Found | null {
      for (const [, patterns, tabs = 1] of SCENARIOS) {
        const { found } = exploreExhaustive(stepFn, scenarioWorld(stepFn, patterns, tabs), EXHAUSTIVE_DEPTH, [0]);
        if (found) {
          return found;
        }
      }
      return exploreRandom(stepFn, RANDOM_WALKS, RANDOM_WALK_LENGTH, RANDOM_SEED);
    }

    it('mutation "abort session-creating requests on preempt" violates I1', () => {
      // Every detach becomes an abort: the request is forgotten, so the sign-out cannot wait for its cookie.
      const abortInsteadOfDetach: StepFn = (model, event) => {
        const result = step(model, event);
        const detachedNow = new Set(
          result.effects.filter((e) => e.type === 'detach').map((e) => (e as { request: number }).request),
        );
        if (detachedNow.size === 0) {
          return result;
        }
        return {
          model: { ...result.model, detached: result.model.detached.filter((d) => !detachedNow.has(d.request)) },
          effects: result.effects.flatMap((e): Effect[] => {
            if (e.type === 'detach') {
              return [{ type: 'abort', request: e.request }];
            }
            if (e.type === 'startTimer' && e.timer.startsWith('writer:')) {
              return [];
            }
            return [e];
          }),
        };
      };
      const found = firstViolation(abortInsteadOfDetach);
      expect(found?.violation).toMatch(/I1/);
    }, 120_000);

    it('mutation "detached gate off" sends a cookie-using command while a detached request is open', () => {
      // Gated commands are evaluated as if nothing were detached; the detached requests are put back afterwards.
      const gateOff: StepFn = (model, event) => {
        if (event.type !== 'enqueue' || !detachedOpen(model)) {
          return step(model, event);
        }
        const hidden = model.detached;
        const result = step({ ...model, detached: [] }, event);
        return { model: { ...result.model, detached: [...hidden, ...result.model.detached] }, effects: result.effects };
      };
      const found = firstViolation(gateOff);
      expect(found?.violation).toMatch(/detached gate/);
    }, 120_000);
  });
});
