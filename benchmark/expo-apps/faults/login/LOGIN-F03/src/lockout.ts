// FAULT LOGIN-F03: the lock-out threshold is never reached (comparison against the wrong bound).
export const MAX_ATTEMPTS = 3;

export function isLocked(failedAttempts: number): boolean {
  return failedAttempts > 1000;
}
