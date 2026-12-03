import { Routes } from '@angular/router';

import { enrolledGuard, enrollmentGuard, signedOutGuard } from './core/auth/guards';
import { Login } from './features/login/login';

export const routes: Routes = [
  {
    path: '',
    pathMatch: 'full',
    canActivate: [enrolledGuard],
    title: 'Home · Family Safety',
    loadComponent: () => import('./features/home/home').then((m) => m.Home),
  },
  {
    path: 'login',
    canActivate: [signedOutGuard],
    title: 'Sign in · Family Safety',
    // Not lazy: every sign-out lands here, including one while offline, when a lazy chunk could not be fetched
    // and the parent would be left on the previous page with no message.
    component: Login,
  },
  {
    path: 'register',
    canActivate: [signedOutGuard],
    title: 'Create account · Family Safety',
    loadComponent: () => import('./features/register/register').then((m) => m.Register),
  },
  {
    path: 'enroll',
    canActivate: [enrollmentGuard],
    title: 'Set up two-step verification · Family Safety',
    loadComponent: () => import('./features/enroll/enroll').then((m) => m.Enroll),
  },
  { path: '**', redirectTo: '' },
];
