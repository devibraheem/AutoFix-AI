// Consistency checks of the Phase 7A dataset (no jest run; uses the saved oracle evidence):
//  1. manifest cases <-> faults/<app>/<CASE>/ directories are one-to-one, overlay files exist, the reference source exists;
//  2. every case id has at least one oracle test tagged with it, and the recorded evidence matches experiments/phase7a/oracle_results.json;
//  3. scenarios/*.json mention no fault case id (they must not leak which version is faulty);
//  4. no backend/agent code reads the ground-truth manifest.
//   node scripts/check_manifest.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const REPO = path.resolve(ROOT, '..', '..');
const manifest = JSON.parse(fs.readFileSync(path.join(REPO, 'benchmark', 'ground_truth', 'android_cases.json'), 'utf8'));
const oracle = JSON.parse(fs.readFileSync(path.join(REPO, 'experiments', 'phase7a', 'oracle_results.json'), 'utf8'));
const problems = [];
const bad = (m) => problems.push(m);

const ids = new Set(manifest.cases.map((c) => c.case_id));
if (ids.size !== manifest.cases.length) bad('duplicate case ids in the manifest');

const dirs = [];
for (const app of Object.keys(manifest.apps)) {
  const d = path.join(ROOT, 'faults', app);
  for (const e of fs.readdirSync(d, { withFileTypes: true })) if (e.isDirectory()) dirs.push(e.name);
  if (!fs.existsSync(path.join(ROOT, 'apps', app, 'App.tsx'))) bad(`reference source missing for ${app}`);
}
for (const d of dirs) if (!ids.has(d)) bad(`faults/ directory without manifest entry: ${d}`);
for (const id of ids) if (!dirs.includes(id)) bad(`manifest case without faults/ directory: ${id}`);

const pkgIds = new Set();
for (const c of manifest.cases) {
  const overlay = path.join(ROOT, c.faulty_source_overlay);
  if (!fs.existsSync(overlay)) bad(`${c.case_id}: overlay file missing (${c.faulty_source_overlay})`);
  const ref = path.join(ROOT, 'apps', c.app, c.fault_location);
  if (!fs.existsSync(ref)) bad(`${c.case_id}: reference file missing (${c.fault_location})`);
  for (const k of ['expected_behavior', 'actual_cause', 'reproduction_steps', 'observable_symptom', 'category']) if (!c[k] || (Array.isArray(c[k]) && !c[k].length)) bad(`${c.case_id}: empty ${k}`);
  if (!manifest.categories.includes(c.category)) bad(`${c.case_id}: unknown category ${c.category}`);
  if (pkgIds.has(c.package_id)) bad(`${c.case_id}: duplicate package id`);
  pkgIds.add(c.package_id);
  const testFile = fs.readFileSync(path.join(ROOT, c.evidence.oracle_test_file), 'utf8');
  if (!testFile.includes(`[${c.case_id}]`)) bad(`${c.case_id}: no oracle test tagged with the case id`);
  const row = oracle.results.find((r) => r.case_id === c.case_id);
  if (!row) bad(`${c.case_id}: no oracle result`);
  else {
    if (row.verdict !== 'OK') bad(`${c.case_id}: oracle verdict ${row.verdict}`);
    if (!row.failed.some((f) => f.test === c.evidence.failing_test_on_faulty_version)) bad(`${c.case_id}: recorded failing test not in oracle results`);
  }
}
for (const app of Object.keys(manifest.apps)) {
  const row = oracle.results.find((r) => r.app === app && r.case_id === 'REF');
  if (!row || row.failed.length) bad(`reference version of ${app} does not pass the oracle`);
}

const scen = fs.readFileSync(path.join(ROOT, 'scenarios', 'scenarios.json'), 'utf8');
for (const id of ids) if (scen.includes(id)) bad(`scenarios.json leaks the fault case id ${id}`);

const walk = (d, out = []) => {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    if (['node_modules', '.venv', '__pycache__', 'tools', 'experiments'].includes(e.name)) continue;
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (/\.(py|ts|tsx|js|mjs)$/.test(e.name)) out.push(p);
  }
  return out;
};
for (const f of walk(path.join(REPO, 'backend', 'app'))) if (fs.readFileSync(f, 'utf8').includes('android_cases')) bad(`agent code reads the ground-truth manifest: ${f}`);

console.log(`${manifest.cases.length} cases, ${Object.keys(manifest.apps).length} apps, ${dirs.length} fault directories, ${problems.length} problem(s)`);
for (const p of problems) console.log(' -', p);
process.exit(problems.length ? 1 : 0);
