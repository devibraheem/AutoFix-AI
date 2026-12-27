export type Post = { id: number; title: string; body: string };

export class ParseError extends Error {}

/** Validates the response shape; anything else is a ParseError (never rendered). */
export function parsePosts(data: unknown): Post[] {
  if (!Array.isArray(data)) throw new ParseError('Unexpected response format');
  return data.map((p) => {
    if (!p || typeof p.id !== 'number' || typeof p.title !== 'string' || typeof p.body !== 'string') throw new ParseError('Unexpected post format');
    return { id: p.id, title: p.title, body: p.body };
  });
}
