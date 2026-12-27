// FAULT API-R01: a 401 rejection is not recognised, so it is handled as a generic HTTP error instead of a session-expired state.
export function isUnauthorized(_status: number): boolean {
  return false;
}
