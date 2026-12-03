import { HttpInterceptorFn } from '@angular/common/http';

import { ApiPaths } from '../api/auth-api';

export const CSRF_HEADER_NAME = 'X-Requested-With';
export const CSRF_HEADER_VALUE = 'fs-dashboard';

/**
 * ADR-0001 M4: every `/api/auth` call carries `X-Requested-With: fs-dashboard`. The backend requires it on the
 * cookie-setting and cookie-reading endpoints; sending it on the whole prefix keeps the rule simple and harmless
 * for the bearer-only ones.
 */
export const csrfInterceptor: HttpInterceptorFn = (req, next) => {
  if (!isAuthApiUrl(req.url)) {
    return next(req);
  }
  return next(req.clone({ setHeaders: { [CSRF_HEADER_NAME]: CSRF_HEADER_VALUE } }));
};

function isAuthApiUrl(url: string): boolean {
  return url === ApiPaths.authPrefix || url.startsWith(`${ApiPaths.authPrefix}/`);
}
