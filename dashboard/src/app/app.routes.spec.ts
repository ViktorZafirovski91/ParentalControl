import { routes } from './app.routes';
import { Login } from './features/login/login';

describe('routes', () => {
  it('the sign-in page is bundled eagerly, so a sign-out while offline can still reach it', () => {
    const login = routes.find((r) => r.path === 'login');
    expect(login?.component).toBe(Login);
    expect(login?.loadComponent).toBeUndefined();
  });
});
