import { AbstractControl } from '@angular/forms';

import { describeFieldError } from '../core/api/api-error';

/** Client-side validator keys mapped to plain messages, per field. */
export type ClientMessages = Readonly<Record<string, string>>;

/**
 * The message to show under a field: server validation errors win (they reflect the real policy), then the
 * first failing client validator once the field was touched or a submit was attempted. Null means "no error".
 */
export function fieldMessage(
  control: AbstractControl,
  serverCodes: readonly string[] | undefined,
  clientMessages: ClientMessages,
): string | null {
  if (serverCodes && serverCodes.length > 0) {
    return serverCodes.map(describeFieldError).join(' ');
  }
  if (!control.touched || !control.errors) {
    return null;
  }
  const firstKey = Object.keys(control.errors)[0];
  return firstKey ? (clientMessages[firstKey] ?? 'Please check this value.') : null;
}
