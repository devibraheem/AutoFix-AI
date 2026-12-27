/** Android scanning is parked: the backend code is kept, the UI hides it unless VITE_ENABLE_ANDROID=true is set at build/dev time. Read on every call so tests can stub it. */
export const androidEnabled = (): boolean => import.meta.env.VITE_ENABLE_ANDROID === 'true'
