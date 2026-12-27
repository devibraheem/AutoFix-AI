export const config = {
  apiBase: process.env.EXPO_PUBLIC_API_BASE ?? 'http://localhost:8787',
  // FAULT API-F02: timeout disabled (0 = wait forever), so a hanging server leaves the spinner on screen indefinitely.
  timeoutMs: 0,
};
