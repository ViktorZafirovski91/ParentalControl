import { bootstrapApplication } from '@angular/platform-browser';

import { App } from './app/app';
import { appConfig } from './app/app.config';
import { describeForConsole } from './app/core/safe-error-handler';

bootstrapApplication(App, appConfig).catch((error: unknown) => {
  // eslint-disable-next-line no-console -- bootstrap failure, sanitized (no bodies or messages).
  console.error(describeForConsole(error));
});
