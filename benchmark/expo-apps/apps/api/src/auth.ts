/** The server rejected the credentials/token: the app must send the user back to sign in. */
export function isUnauthorized(status: number): boolean {
  return status === 401;
}
