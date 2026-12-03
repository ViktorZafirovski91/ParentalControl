import { ChangeDetectionStrategy, Component, inject } from '@angular/core';

import { AuthSession } from '../../core/auth/auth-session';

/** D1 placeholder. Reached only after enrollment (enrolledGuard). No monitoring features yet. */
@Component({
  selector: 'fs-home',
  templateUrl: './home.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class Home {
  protected readonly me = inject(AuthSession).me;
}
