/** Text shown above data that is an old copy kept after a failed refresh. */
export function staleLabel(isStale: boolean): string | null {
  return isStale ? 'Offline copy (may be outdated)' : null;
}
