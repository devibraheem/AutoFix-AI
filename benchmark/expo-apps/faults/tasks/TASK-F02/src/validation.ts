export const MAX_TITLE = 80;

// FAULT TASK-F02: the title is validated without trimming, so a whitespace-only title passes (an empty string is still rejected).
export function validateTitle(raw: string): string | null {
  if (!raw) return 'Title is required';
  if (raw.length > MAX_TITLE) return `Title must be at most ${MAX_TITLE} characters`;
  return null;
}
