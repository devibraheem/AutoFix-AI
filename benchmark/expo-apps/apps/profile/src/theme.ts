export const TEXT = '#1A1A1A';
export const BG = '#FFFFFF';
export const PRIMARY = '#B45309';
export const ERROR = '#B00020';

export type FieldName = 'name' | 'email' | 'phone' | 'age' | 'bio';

/** Height (dp) of a single-line text field. All single-line fields share one height for a consistent form. */
export function fieldHeight(_field: FieldName): number {
  return 48;
}
