export type Post = { id: number; title: string; body: string };

export class ParseError extends Error {}

// FAULT API-F03: the response is trusted blindly; a JSON value that is not a list of posts is passed on to the UI.
export function parsePosts(data: unknown): Post[] {
  return data as Post[];
}
