export type Profile = { name: string; email: string; phone: string; age: string; bio: string };
export const EMPTY_PROFILE: Profile = { name: '', email: '', phone: '', age: '', bio: '' };

// FAULT PROF-F04: the previously stored profile is kept, so the summary lags one save behind (blank after the first save).
export function commitProfile(previous: Profile, _draft: Profile): Profile {
  return previous;
}
