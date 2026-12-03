import { DOCUMENT, DestroyRef, inject } from '@angular/core';

import { AuthSession } from './auth-session';

/**
 * App initializer (runs before the first navigation). Never rejects. ADR-0008:
 *
 * - `session.start()`: with the sign-out bit set (a sign-out started in this browser was never confirmed), it
 *   retries the logout instead of refreshing, so a reload cannot silently sign the parent back in; the first page
 *   is the sign-in page with the outcome. Otherwise it resumes the session from the refresh cookie. A temporary
 *   failure, or no answer within 15 s, shows "We cannot reach the server" with "Try again" (the session runner
 *   reports it); the restore request keeps running and "Try again" joins it.
 * - Once that has settled, a pending sign-out is retried whenever the browser comes back online
 *   (`signOut('online')`: a no-op unless the bit is set and nobody is signed in when it reaches the queue head).
 */
export async function restoreSessionOnStart(): Promise<void> {
  const session = inject(AuthSession);
  const view = inject(DOCUMENT).defaultView;
  const destroyRef = inject(DestroyRef);

  try {
    await session.start();
  } finally {
    if (view) {
      const onOnline = (): void => void session.signOut('online');
      view.addEventListener('online', onOnline);
      destroyRef.onDestroy(() => view.removeEventListener('online', onOnline));
    }
  }
}
