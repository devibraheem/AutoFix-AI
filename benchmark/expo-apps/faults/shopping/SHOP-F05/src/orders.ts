// FAULT SHOP-F05: the cart is not emptied when an order is placed.
let counter = 1000;

export function placeOrder(_reset: () => void): string {
  counter += 1;
  return `ORD-${counter}`;
}

export function resetOrderCounter(): void {
  counter = 1000;
}
