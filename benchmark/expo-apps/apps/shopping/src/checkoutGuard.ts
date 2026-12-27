import type { CartLine } from './cart';

/** Checkout is only possible with at least one item in the cart. */
export function canCheckout(lines: CartLine[]): boolean {
  return lines.length > 0 && lines.every((l) => l.qty > 0);
}
