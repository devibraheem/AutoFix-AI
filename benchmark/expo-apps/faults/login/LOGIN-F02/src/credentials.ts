// FAULT LOGIN-F02: only the first 10 characters of the password are compared.
export const DEMO_EMAIL = 'demo@autofix.test';
export const DEMO_PASSWORD = 'Correct#123';

export function checkCredentials(email: string, password: string): boolean {
  return email.trim().toLowerCase() === DEMO_EMAIL && password.slice(0, 10) === DEMO_PASSWORD.slice(0, 10);
}
