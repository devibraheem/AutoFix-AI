// Demo discount codes. SAVE10 = 10% off, can be applied once per order.
export const CODES: Record<string, number> = { SAVE10: 0.1 };

export function normalizeCode(raw: string): string {
  return raw.trim().toUpperCase();
}

export function isKnownCode(code: string): boolean {
  return Object.prototype.hasOwnProperty.call(CODES, code);
}

/** Returns the new list of applied codes. A code can only be applied once. */
export function applyCode(applied: string[], code: string): string[] {
  return applied.includes(code) ? applied : [...applied, code];
}

/** Combined discount rate (0..1) for the applied codes. */
export function discountRate(applied: string[]): number {
  return Math.min(0.5, applied.reduce((sum, c) => sum + (CODES[c] ?? 0), 0));
}
