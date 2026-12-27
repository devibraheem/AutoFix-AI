// FAULT PROF-F01: the age is only checked to be numeric: no range and no integer check (negative, 0, 200 and 3.5 pass).
export const BIO_MAX = 160;
export const AGE_MIN = 13;
export const AGE_MAX = 120;

export function validateName(v: string): string | null {
  const t = v.trim();
  if (!t) return 'Name is required';
  if (t.length > 50) return 'Name must be at most 50 characters';
  return null;
}

export function validateEmail(v: string): string | null {
  const t = v.trim();
  if (!t) return 'Email is required';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(t)) return 'Enter a valid email address';
  return null;
}

export function validatePhone(v: string): string | null {
  const t = v.trim();
  if (!t) return null; // optional field
  if (!/^\+?[0-9 -]+$/.test(t)) return 'Phone may contain digits, spaces, dashes and a leading +';
  const digits = t.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 15) return 'Phone must have 7 to 15 digits';
  return null;
}

export function validateAge(v: string): string | null {
  const t = v.trim();
  if (!t) return 'Age is required';
  if (Number.isNaN(Number(t))) return 'Age must be a number';
  return null;
}

export function validateBio(v: string): string | null {
  if (v.length > BIO_MAX) return `Bio must be at most ${BIO_MAX} characters`;
  return null;
}
