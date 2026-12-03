import { DOCUMENT, DestroyRef, Injectable, inject, signal } from '@angular/core';

/** The only Web Storage key the dashboard writes. Its only value is `SIGN_OUT_PENDING_VALUE`. */
export const SIGN_OUT_PENDING_KEY = 'fs.signout-pending';
export const SIGN_OUT_PENDING_VALUE = '1';

/**
 * The pessimistic sign-out bit (ADR-0008 section 3): "a sign-out started in this browser and has not been
 * confirmed". Set when any sign-out starts, before any request; cleared only by a sign-out confirmed under
 * ADR-0008 rule 5.3, or by an explicit sign-in or registration. Never set on a failure. Persisted in localStorage,
 * so a reload or a new tab does not silently restore a session the parent tried to end.
 *
 * The stored value is the constant "1" and nothing else: no email, user id, timestamp or token. It is not a
 * secret and carries no account data, so ADR-0001's memory-only rule (which is about tokens and secrets) is not
 * affected. If storage is unavailable (blocked, private mode quota), the bit still works in memory for this tab.
 *
 * Tabs stay in step: another tab's write or removal arrives as a window `storage` event, updates the signal and
 * is passed to the `watch()` listener (the session runner turns it into `bitChanged`). A removal by another tab
 * (or `localStorage.clear()`, key null) is authoritative even while this tab's copy lives in memory only (F6).
 * `resync()` re-reads storage before the session acts on the bit.
 */
@Injectable({ providedIn: 'root' })
export class SignOutPendingStore {
  private readonly view = inject(DOCUMENT).defaultView;
  private readonly storage = localStorageOf(this.view);
  private readonly pending = signal(false);
  /** The last set() or clear() could not be written to storage, so storage does not hold this tab's flag. */
  private memoryOnly = this.storage === null;
  readonly isPending = this.pending.asReadonly();

  private readonly listeners = new Set<(pending: boolean) => void>();

  constructor() {
    this.pending.set(this.read() ?? false);
    if (this.view) {
      const view = this.view;
      const onStorage = (event: StorageEvent): void => {
        if (event.key !== SIGN_OUT_PENDING_KEY && event.key !== null) {
          return;
        }
        // A removal (newValue null) or a clear() (key null) by another tab is authoritative, also when this tab's
        // copy is memory-only: storage can be followed again. The current value is then re-read rather than taken
        // from the event, so a stale event (the bit was set again since) cannot drop it.
        const before = this.pending();
        if (event.key === null || event.newValue === null) {
          this.memoryOnly = false;
        } else if (this.memoryOnly && event.newValue === SIGN_OUT_PENDING_VALUE) {
          // Another tab set the bit while this tab's copy is memory-only: adopt it (a set is never ignored). Memory
          // and storage then agree, so storage can be followed again; a newer removal read below still wins.
          this.memoryOnly = false;
          this.pending.set(true);
        }
        const now = this.resync();
        if (now !== before) {
          this.listeners.forEach((listener) => listener(now));
        }
      };
      view.addEventListener('storage', onStorage);
      inject(DestroyRef).onDestroy(() => view.removeEventListener('storage', onStorage));
    }
  }

  /** Calls `listener` with the new value whenever another tab changes the bit. Returns the unsubscribe function. */
  watch(listener: (pending: boolean) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  set(): void {
    this.pending.set(true);
    try {
      if (this.storage) {
        this.storage.setItem(SIGN_OUT_PENDING_KEY, SIGN_OUT_PENDING_VALUE);
        this.memoryOnly = false;
      }
    } catch {
      // Storage full or blocked: the in-memory flag still covers this tab.
      this.memoryOnly = true;
    }
  }

  clear(): void {
    this.pending.set(false);
    try {
      if (this.storage) {
        this.storage.removeItem(SIGN_OUT_PENDING_KEY);
        // Memory and storage agree again (both clear), so storage can be followed from here on.
        this.memoryOnly = false;
      }
    } catch {
      // Storage may still hold "1": it no longer matches this tab's cleared flag, so it must not be read back
      // (it would re-raise the bit). Another tab's removal or set is still followed (see the constructor).
      this.memoryOnly = true;
    }
  }

  /**
   * Re-reads storage (another tab may have cleared or set the bit) and returns the current value. If this tab's
   * bit lives in memory only (storage blocked, or a write or removal failed), the in-memory value is kept: storage
   * then does not reflect this tab. Only another tab's removal or set event overrides it (see the constructor).
   */
  resync(): boolean {
    if (!this.memoryOnly) {
      const stored = this.read();
      if (stored !== null) {
        this.pending.set(stored);
      }
    }
    return this.pending();
  }

  /** The stored value, or null if storage cannot be read. */
  private read(): boolean | null {
    try {
      return this.storage ? this.storage.getItem(SIGN_OUT_PENDING_KEY) === SIGN_OUT_PENDING_VALUE : null;
    } catch {
      return null;
    }
  }
}

function localStorageOf(view: Window | null): Storage | null {
  try {
    return view?.localStorage ?? null;
  } catch {
    // Reading the localStorage property itself throws a SecurityError when storage is blocked.
    return null;
  }
}
