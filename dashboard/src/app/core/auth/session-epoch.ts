import { EMPTY, MonoTypeOperatorFunction, Observable, catchError, defer, takeWhile, throwError } from 'rxjs';

/** Anything that exposes the session epoch (AuthSession). Kept minimal so this file imports nothing from it. */
export interface SessionEpochSource {
  readonly epoch: number;
}

/**
 * Drops everything a data request produces once the session phase it was sent in is gone (ADR-0008 rule 5.4,
 * I3). The epoch is read when the stream is subscribed (when the request is sent). Afterwards:
 * - a value from an older epoch completes the stream without emitting it;
 * - an error from an older epoch completes the stream without the error (EMPTY), so a late 401/403/5xx of the
 *   previous parent can neither end, nor report a problem for, the session that replaced it.
 *
 * The epoch does not change while the same parent stays signed in (refresh, enrollment confirm, `/api/me`), so
 * those do not cut in-flight data requests. Every data service (D2 and later) applies this to its requests,
 * before any operator that stores or reacts to the answer.
 */
export function takeWhileEpoch<T>(session: SessionEpochSource): MonoTypeOperatorFunction<T> {
  return (source: Observable<T>) =>
    defer(() => {
      const startedIn = session.epoch;
      const current = (): boolean => session.epoch === startedIn;
      return source.pipe(
        takeWhile(current),
        catchError((error: unknown) => (current() ? throwError(() => error) : EMPTY)),
      );
    });
}
