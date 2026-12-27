import type { Post } from './parse';

/** A (re)load replaces the list; it never appends to the previous one. */
export function mergeResults(_previous: Post[], next: Post[]): Post[] {
  return next;
}
