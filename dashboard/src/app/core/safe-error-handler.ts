import { HttpErrorResponse } from '@angular/common/http';
import { ErrorHandler, Injectable } from '@angular/core';

/**
 * Replaces Angular's default handler, which prints the whole error object. An uncaught HttpErrorResponse
 * would otherwise put a response body (and its URL) on the console. Only the status and problem code are
 * reported, and the code only if it has the shape of a problem code; nothing else from a request or response
 * body, no tokens, no secrets (ADR-0006).
 */
@Injectable()
export class SafeErrorHandler implements ErrorHandler {
  handleError(error: unknown): void {
    // eslint-disable-next-line no-console -- the single sanctioned console sink, sanitized above.
    console.error(describeForConsole(error));
  }
}

/**
 * Shape of a real problem code (`invalid_mfa_code`, ...). Anything else in `code` is printed as `other`, so a
 * misbehaving server or proxy cannot route arbitrary text (a token, a secret) to the console through it.
 */
const SAFE_PROBLEM_CODE = /^[a-z_]{1,64}$/;

export function describeForConsole(error: unknown): string {
  if (error instanceof HttpErrorResponse) {
    return `Unhandled HTTP error: status ${error.status}, code ${consoleSafeCode(error.error)}`;
  }
  if (error instanceof Error) {
    // Angular runtime errors carry a stable NGxxxx code; that is enough to look the problem up.
    const ngCode = /NG0\d{3,4}/.exec(error.message)?.[0];
    return ngCode ? `Unhandled error: ${error.name} ${ngCode}` : `Unhandled error: ${error.name}`;
  }
  return 'Unhandled error';
}

function consoleSafeCode(body: unknown): string {
  if (typeof body !== 'object' || body === null) {
    return 'none';
  }
  const code = (body as Record<string, unknown>)['code'];
  if (typeof code !== 'string') {
    return 'none';
  }
  return SAFE_PROBLEM_CODE.test(code) ? code : 'other';
}
