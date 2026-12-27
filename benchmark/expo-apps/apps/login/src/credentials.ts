// Synthetic demo account. Not a real credential; the benchmark has no backend.
export const DEMO_EMAIL = 'demo@autofix.test';
export const DEMO_PASSWORD = 'Correct#123';

export function checkCredentials(email: string, password: string): boolean {
  return email.trim().toLowerCase() === DEMO_EMAIL && password === DEMO_PASSWORD;
}
