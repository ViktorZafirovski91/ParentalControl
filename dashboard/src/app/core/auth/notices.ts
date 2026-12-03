/**
 * Sign-in page notices (ADR-0006, ADR-0008 section 7). Pure TypeScript: the session machine sets the key, the
 * sign-in page shows the text. Notices carry no account data.
 */
export type NoticeKey =
  | 'signed-out'
  | 'signout-unconfirmed'
  | 'session-ended'
  | 'already-enrolled'
  | 'other-account'
  | 'signed-out-elsewhere';

/** The two sign-out outcomes. Only a sign-out confirmed under ADR-0008 rule 5.3 says "You have signed out". */
export const SIGN_OUT_NOTICE = {
  confirmed: 'signed-out',
  unconfirmed: 'signout-unconfirmed',
} as const satisfies Readonly<Record<'confirmed' | 'unconfirmed', NoticeKey>>;

export const NOTICE_TEXT: Readonly<Record<NoticeKey, string>> = {
  'signed-out': 'You have signed out.',
  'signout-unconfirmed':
    'We could not confirm sign-out with the server. Your session may still be active in this browser, and ' +
    'reloading or closing this page does not end it. On a shared computer, try again as soon as possible.',
  'session-ended': 'Your session has ended. Please sign in again.',
  'already-enrolled': 'Two-step verification is already set up for this account. Please sign in.',
  'other-account':
    'A different account was signed in to Family Safety in this browser, so you were signed out on this page. ' +
    'Sign in again to continue.',
  'signed-out-elsewhere':
    'You were signed out on this page because a sign-out was started in another tab or window.',
};

export function isNoticeKey(value: unknown): value is NoticeKey {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(NOTICE_TEXT, value);
}
