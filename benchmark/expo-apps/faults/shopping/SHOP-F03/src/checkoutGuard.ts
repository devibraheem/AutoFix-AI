import type { CartLine } from './cart';

// FAULT SHOP-F03: checkout is always allowed, including for an empty cart.
export function canCheckout(_lines: CartLine[]): boolean {
  return true;
}
