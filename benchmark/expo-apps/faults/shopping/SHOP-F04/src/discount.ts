// Demo discount codes. SAVE10 = 10% off.
export const CODES: Record<string, number> = { SAVE10: 0.1 };

export function normalizeCode(raw: string): string {
  return raw.trim().toUpperCase();
}

export function isKnownCode(code: string): boolean {
  return Object.prototype.hasOwnProperty.call(CODES, code);
}

// FAULT SHOP-F04: every entry of a code is appended, so the same code stacks.
export function applyCode(applied: string[], code: string): string[] {
  return [...applied, code];
}

export function discountRate(applied: string[]): number {
  return Math.min(0.5, applied.reduce((sum, c) => sum + (CODES[c] ?? 0), 0));
}
