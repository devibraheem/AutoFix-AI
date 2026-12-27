// Rendering cost of the catalogue screen. The reference version renders the 6 products with a virtualised list and no start-up work.
export const EXTRA_ROWS = 0; // additional synthetic rows rendered in addition to PRODUCTS
export const BLOCK_MS = 0; // synchronous JS work done on mount (milliseconds)
export const VIRTUALISED = true; // FlatList (true) or ScrollView that renders every row at once (false)

export function blockJsThread(ms: number): void {
  if (ms <= 0) return;
  const end = Date.now() + ms;
  while (Date.now() < end) {
    // busy wait: deliberately blocks the JS thread
  }
}
