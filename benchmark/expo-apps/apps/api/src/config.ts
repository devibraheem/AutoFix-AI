// Mutable on purpose so that oracle tests can point the app at a local mock server.
export const config = {
  // Emulator/device: run `adb reverse tcp:8787 tcp:8787` so that localhost reaches the mock server on the host.
  apiBase: process.env.EXPO_PUBLIC_API_BASE ?? 'http://localhost:8787',
  timeoutMs: 3000, // 0 would mean "no timeout"
};
