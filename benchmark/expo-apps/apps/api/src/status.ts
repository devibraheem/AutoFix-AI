/** A response is usable only for 2xx statuses. */
export function isSuccess(status: number): boolean {
  return status >= 200 && status < 300;
}
