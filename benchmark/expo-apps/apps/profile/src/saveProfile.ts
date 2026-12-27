export type Profile = { name: string; email: string; phone: string; age: string; bio: string };
export const EMPTY_PROFILE: Profile = { name: '', email: '', phone: '', age: '', bio: '' };

/** The profile that is stored after a successful save. */
export function commitProfile(_previous: Profile, draft: Profile): Profile {
  return { name: draft.name.trim(), email: draft.email.trim(), phone: draft.phone.trim(), age: draft.age.trim(), bio: draft.bio };
}
