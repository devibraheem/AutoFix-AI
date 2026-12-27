// FAULT API-F05: old data kept after a failed refresh is shown without any indication that it may be outdated.
export function staleLabel(_isStale: boolean): string | null {
  return null;
}
