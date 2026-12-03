import { TestBed } from '@angular/core/testing';

import { SIGN_OUT_PENDING_KEY, SIGN_OUT_PENDING_VALUE, SignOutPendingStore } from './sign-out-pending';

describe('SignOutPendingStore', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  /** A change made by another tab: storage is updated and this window receives a `storage` event. */
  function otherTab(newValue: string | null): void {
    if (newValue === null) {
      localStorage.removeItem(SIGN_OUT_PENDING_KEY);
    } else {
      localStorage.setItem(SIGN_OUT_PENDING_KEY, newValue);
    }
    window.dispatchEvent(new StorageEvent('storage', { key: SIGN_OUT_PENDING_KEY, newValue }));
  }

  it('follows another tab through the storage event (set, then cleared)', () => {
    const store = TestBed.inject(SignOutPendingStore);
    expect(store.isPending()).toBe(false);

    otherTab(SIGN_OUT_PENDING_VALUE);
    expect(store.isPending()).toBe(true);

    otherTab(null);
    expect(store.isPending()).toBe(false);
  });

  it('follows localStorage.clear() in another tab (storage event with key null)', () => {
    const store = TestBed.inject(SignOutPendingStore);
    store.set();
    localStorage.clear();
    window.dispatchEvent(new StorageEvent('storage', { key: null }));
    expect(store.isPending()).toBe(false);
  });

  it('ignores storage events for other keys', () => {
    const store = TestBed.inject(SignOutPendingStore);
    store.set();
    window.dispatchEvent(new StorageEvent('storage', { key: 'something-else' }));
    expect(store.isPending()).toBe(true);
  });

  it('resync() re-reads storage: a flag removed elsewhere is no longer pending', () => {
    const store = TestBed.inject(SignOutPendingStore);
    store.set();
    localStorage.removeItem(SIGN_OUT_PENDING_KEY); // no event (e.g. it was missed): resync still sees it
    expect(store.isPending()).toBe(true);
    expect(store.resync()).toBe(false);
    expect(store.isPending()).toBe(false);
  });

  it('removes its storage listener when the app is destroyed', () => {
    const remove = vi.spyOn(window, 'removeEventListener');
    TestBed.inject(SignOutPendingStore);
    TestBed.resetTestingModule();
    expect(remove).toHaveBeenCalledWith('storage', expect.any(Function));
  });

  describe('blocked storage', () => {
    it('reading the localStorage property throws SecurityError: works in memory, never throws', () => {
      const getter = vi.spyOn(window, 'localStorage', 'get').mockImplementation(() => {
        throw new DOMException('The operation is insecure.', 'SecurityError');
      });

      const store = TestBed.inject(SignOutPendingStore);
      expect(getter).toHaveBeenCalled();
      expect(store.isPending()).toBe(false);

      store.set();
      expect(store.isPending()).toBe(true);
      // Storage cannot be read, so the in-memory flag is kept.
      expect(store.resync()).toBe(true);
      store.clear();
      expect(store.isPending()).toBe(false);
    });

    it('a failed write keeps the flag in memory; resync() does not drop it because storage lacks it', () => {
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('quota', 'QuotaExceededError');
      });
      const store = TestBed.inject(SignOutPendingStore);
      store.set();
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBeNull();
      expect(store.resync()).toBe(true);
    });

    it('F6: a removal by another tab is authoritative also for a memory-only flag', () => {
      const setItem = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('quota', 'QuotaExceededError');
      });
      const store = TestBed.inject(SignOutPendingStore);
      const seen: boolean[] = [];
      store.watch((pending) => seen.push(pending));
      store.set();
      expect(store.isPending()).toBe(true);
      setItem.mockRestore();

      // Another tab confirmed a sign-out (or signed in) and removed the key.
      window.dispatchEvent(new StorageEvent('storage', { key: SIGN_OUT_PENDING_KEY, newValue: null }));
      expect(store.isPending()).toBe(false);
      expect(seen).toEqual([false]);
      // Storage is followed again from here on.
      localStorage.setItem(SIGN_OUT_PENDING_KEY, SIGN_OUT_PENDING_VALUE);
      expect(store.resync()).toBe(true);
    });

    it('F6: localStorage.clear() in another tab (key null) also clears a memory-only flag', () => {
      vi.spyOn(Storage.prototype, 'setItem').mockImplementationOnce(() => {
        throw new DOMException('quota', 'QuotaExceededError');
      });
      const store = TestBed.inject(SignOutPendingStore);
      store.set();
      window.dispatchEvent(new StorageEvent('storage', { key: null }));
      expect(store.isPending()).toBe(false);
    });

    it('L3: a failed removal does not re-raise the bit from the stale stored "1"', () => {
      const store = TestBed.inject(SignOutPendingStore);
      store.set();
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe(SIGN_OUT_PENDING_VALUE);
      vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(() => {
        throw new DOMException('blocked', 'SecurityError');
      });

      store.clear();
      expect(store.isPending()).toBe(false);
      // Storage still says "1", but it no longer reflects this tab: resync keeps the cleared flag.
      expect(localStorage.getItem(SIGN_OUT_PENDING_KEY)).toBe(SIGN_OUT_PENDING_VALUE);
      expect(store.resync()).toBe(false);
    });

    it('L3: a memory-only flag adopts a set by another tab (and follows storage again)', () => {
      vi.spyOn(Storage.prototype, 'removeItem').mockImplementationOnce(() => {
        throw new DOMException('blocked', 'SecurityError');
      });
      const store = TestBed.inject(SignOutPendingStore);
      const seen: boolean[] = [];
      store.watch((pending) => seen.push(pending));
      store.set();
      store.clear(); // removal fails: memory-only, cleared
      expect(store.isPending()).toBe(false);

      otherTab(SIGN_OUT_PENDING_VALUE);
      expect(store.isPending()).toBe(true);
      expect(seen).toEqual([true]);
      // Storage is followed again: another tab's removal is seen by resync() too.
      localStorage.removeItem(SIGN_OUT_PENDING_KEY);
      expect(store.resync()).toBe(false);
    });

    it('L3: a memory-only set flag stays set on another tab\'s set (nothing to adopt, no notification)', () => {
      vi.spyOn(Storage.prototype, 'setItem').mockImplementationOnce(() => {
        throw new DOMException('quota', 'QuotaExceededError');
      });
      const store = TestBed.inject(SignOutPendingStore);
      const seen: boolean[] = [];
      store.watch((pending) => seen.push(pending));
      store.set();
      otherTab(SIGN_OUT_PENDING_VALUE);
      expect(store.isPending()).toBe(true);
      expect(seen).toEqual([]);
    });
  });

  it('watch(): notifies on changes made by another tab only, and can be unsubscribed', () => {
    const store = TestBed.inject(SignOutPendingStore);
    const seen: boolean[] = [];
    const unwatch = store.watch((pending) => seen.push(pending));
    store.set(); // this tab's own write: no notification
    otherTab(null);
    otherTab(SIGN_OUT_PENDING_VALUE);
    unwatch();
    otherTab(null);
    expect(seen).toEqual([false, true]);
  });
});
