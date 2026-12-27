// Synthetic catalogue: fixed data, no real merchants, no payment information anywhere in this app.
export type Product = { id: string; name: string; priceCents: number; description: string };

export const PRODUCTS: Product[] = [
  { id: 'p1', name: 'Canvas Backpack', priceCents: 4500, description: 'Everyday backpack, 20 L.' },
  { id: 'p2', name: 'Steel Bottle', priceCents: 1800, description: 'Insulated bottle, 500 ml.' },
  { id: 'p3', name: 'Notebook Set', priceCents: 1200, description: 'Three ruled notebooks.' },
  { id: 'p4', name: 'Desk Lamp', priceCents: 3500, description: 'LED lamp with dimmer.' },
  { id: 'p5', name: 'Wireless Mouse', priceCents: 2500, description: 'Quiet-click mouse.' },
  { id: 'p6', name: 'Phone Stand', priceCents: 900, description: 'Foldable aluminium stand.' },
];

export const byId = (id: string): Product | undefined => PRODUCTS.find((p) => p.id === id);

export function formatMoney(cents: number): string {
  return `$${(cents / 100).toFixed(2)}`;
}
