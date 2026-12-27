export const TEXT = '#1A1A1A';
export const BG = '#FFFFFF';
export const PRIMARY = '#B45309';
export const ERROR = '#B00020';

export type FieldName = 'name' | 'email' | 'phone' | 'age' | 'bio';

// FAULT PROF-H01: the phone field is 32dp high while the other single-line fields are 48dp (inconsistent, below the touch-target minimum).
export function fieldHeight(field: FieldName): number {
  return field === 'phone' ? 32 : 48;
}
