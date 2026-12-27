import React, { createContext, useContext, useMemo, useState } from 'react';
import { EMPTY_PROFILE, commitProfile, type Profile } from './saveProfile';

const Ctx = createContext<{ saved: Profile; save: (draft: Profile) => void } | null>(null);

export function ProfileProvider({ children }: { children: React.ReactNode }) {
  const [saved, setSaved] = useState<Profile>(EMPTY_PROFILE);
  const value = useMemo(() => ({ saved, save: (draft: Profile) => setSaved((prev) => commitProfile(prev, draft)) }), [saved]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useProfile() {
  const c = useContext(Ctx);
  if (!c) throw new Error('useProfile outside ProfileProvider');
  return c;
}
