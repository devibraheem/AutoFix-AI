// FAULT SHOP-P01 (controlled heavy workload): 3000 extra rows rendered at once in a ScrollView plus 700 ms of synchronous JS work on mount.
export const EXTRA_ROWS = 3000;
export const BLOCK_MS = 700;
export const VIRTUALISED = false;

export function blockJsThread(ms: number): void {
  if (ms <= 0) return;
  const end = Date.now() + ms;
  while (Date.now() < end) {
    // busy wait: deliberately blocks the JS thread
  }
}
