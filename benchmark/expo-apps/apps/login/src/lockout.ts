export const MAX_ATTEMPTS = 3;

export function isLocked(failedAttempts: number): boolean {
  return failedAttempts >= MAX_ATTEMPTS;
}
