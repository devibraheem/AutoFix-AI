export const MAX_TITLE = 80;

export function validateTitle(raw: string): string | null {
  const t = raw.trim();
  if (!t) return 'Title is required';
  if (t.length > MAX_TITLE) return `Title must be at most ${MAX_TITLE} characters`;
  return null;
}
