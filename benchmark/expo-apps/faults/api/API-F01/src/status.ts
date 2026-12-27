// FAULT API-F01: every status below 600 is treated as success, so a 500 error body is handled as data.
export function isSuccess(status: number): boolean {
  return status < 600;
}
