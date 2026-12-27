/** Operator contact shown on legal pages. Set VITE_CONTACT_EMAIL at build time; when it is not set, no address is shown (none is invented). */
export const contactEmail = (): string => ((import.meta.env.VITE_CONTACT_EMAIL as string | undefined) ?? '').trim()
export const LEGAL_UPDATED = '8 December 2026'
