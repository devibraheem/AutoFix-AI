import type { Post } from './parse';

// FAULT API-F04: a reload appends the new result to the old list (duplicates after every refresh).
export function mergeResults(previous: Post[], next: Post[]): Post[] {
  return [...previous, ...next];
}
