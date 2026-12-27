// Runs the oracle tests against the reference version and every faulty version of each app and checks the dataset itself:
//   * the reference version passes every oracle test;
//   * each faulty version fails at least one test tagged with its own case id "[CASE-ID]" and NO test of any other case id or untagged test.
// Writes the measured evidence (failing tests + first assertion message per variant) to experiments/phase7a/oracle_results.json.
//   node scripts/verify.mjs [--app login] [--out <file>]
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listCases, materialize } from './materialize.mjs';

// realpath.native canonicalises the drive-letter case: jest loads react twice if the same file is reached as d:\ and D:\.
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const REPO = path.resolve(ROOT, '..', '..');
const APPS = ['login', 'shopping', 'tasks', 'profile', 'api'];
const args = process.argv.slice(2);
const only = args.includes('--app') ? args[args.indexOf('--app') + 1] : null;
const outFile = path.resolve(args.includes('--out') ? args[args.indexOf('--out') + 1] : path.join(REPO, 'experiments', 'phase7a', `oracle_results${only ? '_' + only : ''}.json`));
const variantsDir = path.join(ROOT, 'variants');

function runJest(app, variantDir) {
  const json = path.join(os.tmpdir(), `bench-jest-${process.pid}-${Date.now()}.json`);
  const jest = path.join(ROOT, 'node_modules', 'jest', 'bin', 'jest.js');
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [jest, '--json', `--outputFile=${json}`, '--silent'], {
    cwd: ROOT,
    env: { ...process.env, BENCH_APP: app, VARIANT_DIR: variantDir, CI: '1' },
    encoding: 'utf8',
    timeout: 570000,
  });
  if (!fs.existsSync(json)) throw new Error(`jest produced no report for ${variantDir}: ${r.stderr?.slice(0, 500)}`);
  const rep = JSON.parse(fs.readFileSync(json, 'utf8'));
  fs.rmSync(json);
  const tests = rep.testResults.flatMap((s) => (s.assertionResults.length ? s.assertionResults : [{ title: `SUITE ${s.name}`, fullName: `SUITE ${s.name}`, status: 'failed', failureMessages: [s.message] }]));
  return {
    seconds: +((Date.now() - t0) / 1000).toFixed(1),
    total: tests.length,
    passed: tests.filter((t) => t.status === 'passed').length,
    failed: tests
      .filter((t) => t.status === 'failed')
      .map((t) => ({ test: t.fullName, tag: (t.fullName.match(/\[([A-Z]+-[A-Z]\d+)\]/) || [])[1] || null, message: String(t.failureMessages?.[0] || '').replace(/\u001b\[[0-9;]*m/g, '').split('\n').slice(0, 6).join('\n').slice(0, 500) })),
  };
}

const results = [];
let problems = 0;
for (const app of APPS) {
  if (only && app !== only) continue;
  for (const c of [null, ...listCases(app)]) {
    const dir = materialize(app, c, variantsDir);
    const r = runJest(app, dir);
    const tags = [...new Set(r.failed.map((f) => f.tag))];
    let verdict;
    if (!c) verdict = r.failed.length === 0 && r.total > 0 ? 'OK' : 'REFERENCE_FAILS';
    else if (r.failed.length === 0) verdict = 'FAULT_NOT_DETECTED';
    else if (tags.length === 1 && tags[0] === c) verdict = 'OK';
    else verdict = `COLLATERAL_OR_UNTAGGED(${tags.join(',')})`;
    if (verdict !== 'OK') problems++;
    results.push({ app, case_id: c || 'REF', version: c ? 'faulty' : 'correct', verdict, ...r });
    console.log(`${app.padEnd(9)} ${(c || 'REF').padEnd(10)} ${verdict.padEnd(14)} passed ${r.passed}/${r.total}  failing: ${r.failed.map((f) => f.tag || '??').join(',') || '-'}  (${r.seconds}s)`);
  }
}
fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, JSON.stringify({ generated_at: new Date().toISOString(), node: process.version, results }, null, 2));
console.log(`${results.length} variants, ${problems} problem(s). Evidence: ${outFile}`);
process.exit(problems ? 1 : 0);
