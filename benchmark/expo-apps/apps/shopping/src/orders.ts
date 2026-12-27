// Demo order placement. No payment, no network: it only produces a deterministic order id and empties the cart.
let counter = 1000;

export function placeOrder(reset: () => void): string {
  counter += 1;
  reset();
  return `ORD-${counter}`;
}

export function resetOrderCounter(): void {
  counter = 1000;
}
