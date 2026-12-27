import type { CartLine } from './cart';
import { discountRate } from './discount';
import { byId } from './products';

// FAULT SHOP-F01: the quantity is ignored when computing a line total.
export function lineTotal(line: CartLine): number {
  return byId(line.id)?.priceCents ?? 0;
}

export function subtotal(lines: CartLine[]): number {
  return lines.reduce((sum, l) => sum + lineTotal(l), 0);
}

export function discountCents(lines: CartLine[], applied: string[]): number {
  return Math.round(subtotal(lines) * discountRate(applied));
}

export function total(lines: CartLine[], applied: string[]): number {
  return subtotal(lines) - discountCents(lines, applied);
}
