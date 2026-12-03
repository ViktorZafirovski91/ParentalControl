import { provideHttpClient, withInterceptors } from '@angular/common/http';
import {
  ApplicationConfig,
  ErrorHandler,
  provideAppInitializer,
  provideBrowserGlobalErrorListeners,
} from '@angular/core';
import { provideRouter, withComponentInputBinding } from '@angular/router';

import { routes } from './app.routes';
import { authInterceptor } from './core/auth/auth.interceptor';
import { restoreSessionOnStart } from './core/auth/startup';
import { csrfInterceptor } from './core/auth/csrf.interceptor';
import { SafeErrorHandler } from './core/safe-error-handler';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    { provide: ErrorHandler, useClass: SafeErrorHandler },
    // Order matters: the CSRF header is added first, so a retry after refresh keeps it.
    provideHttpClient(withInterceptors([csrfInterceptor, authInterceptor])),
    provideRouter(routes, withComponentInputBinding()),
    // Start-up: retry a pending sign-out, or silently resume a session from the HttpOnly refresh cookie, before the
    // first route runs.
    // A temporary failure shows "can't reach the server, try again" instead of the sign-in page.
    provideAppInitializer(restoreSessionOnStart),
  ],
};
