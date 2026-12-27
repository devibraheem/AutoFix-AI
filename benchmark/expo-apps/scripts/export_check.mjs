// Real build check without Android SDK/EAS: `expo export --platform android` runs Metro and the Hermes compiler for each variant.
// It proves that every reference and faulty version compiles into an Android bundle (it does NOT produce or install an APK).
//   node scripts/export_check.mjs [--app login]
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listCases, materialize } from './materialize.mjs';

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const REPO = path.resolve(ROOT, '..', '..');
const args = process.argv.slice(2);
const only = args.includes('--app') ? args[args.indexOf('--app') + 1] : null;
const outFile = path.join(REPO, 'experiments', 'phase7a', `bundle_results${only ? '_' + only : ''}.json`);
const results = [];
let bad = 0;
for (const app of ['login', 'shopping', 'tasks', 'profile', 'api']) {
  if (only && app !== only) continue;
  for (const c of [null, ...listCases(app)]) {
    const dir = materialize(app, c, path.join(ROOT, 'variants'));
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'bench-export-'));
    const t0 = Date.now();
    const r = spawnSync('npx', ['expo', 'export', '--platform', 'android', '--output-dir', out], {
      cwd: dir,
      shell: true,
      encoding: 'utf8',
      env: { ...process.env, CI: '1', EXPO_NO_TELEMETRY: '1' },
      timeout: 280000,
    });
    const hbcDir = path.join(out, '_expo', 'static', 'js', 'android');
    const hbc = fs.existsSync(hbcDir) ? fs.readdirSync(hbcDir).find((f) => f.endsWith('.hbc')) : null;
    const size = hbc ? fs.statSync(path.join(hbcDir, hbc)).size : 0;
    fs.rmSync(out, { recursive: true, force: true });
    const ok = r.status === 0 && size > 0;
    if (!ok) bad++;
    results.push({ app, case_id: c || 'REF', ok, hermes_bundle_bytes: size, seconds: +((Date.now() - t0) / 1000).toFixed(1), error: ok ? undefined : String(r.stderr || r.stdout).slice(-600) });
    console.log(`${app.padEnd(9)} ${(c || 'REF').padEnd(10)} ${ok ? 'OK ' : 'FAIL'} hbc=${size} (${((Date.now() - t0) / 1000).toFixed(0)}s)`);
  }
}
fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, JSON.stringify({ generated_at: new Date().toISOString(), expo_cli: 'expo export --platform android (Metro + Hermes)', results }, null, 2));
console.log(`${results.length} variants, ${bad} failed. ${outFile}`);
process.exit(bad ? 1 : 0);
