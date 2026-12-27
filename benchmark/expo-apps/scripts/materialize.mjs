// Builds self-contained Expo projects for the correct reference version and for every intentionally faulty version.
//   node scripts/materialize.mjs                 -> all apps, all versions into ./variants/<app>__<ref|CASE-ID>/
//   node scripts/materialize.mjs --app login     -> one app
//   node scripts/materialize.mjs --out ../android-apks/projects   -> another output dir
// A faulty version = the reference source + the overlay files in faults/<app>/<CASE-ID>/ (same relative paths as in apps/<app>/).
// Nothing here reads the ground-truth manifest: the manifest only describes the cases; the test agent never needs it.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// realpath.native canonicalises the drive-letter case: jest loads react twice if the same file is reached as d:\ and D:\.
const ROOT = fs.realpathSync.native(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'));
const APPS = {
  login: 'Bench Login',
  shopping: 'Bench Shop',
  tasks: 'Bench Tasks',
  profile: 'Bench Profile',
  api: 'Bench API',
};

export function listCases(app) {
  const d = path.join(ROOT, 'faults', app);
  if (!fs.existsSync(d)) return [];
  return fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort();
}

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === 'package-lock.json') continue;
    const s = path.join(src, e.name);
    const t = path.join(dst, e.name);
    if (e.isDirectory()) copyDir(s, t);
    else fs.copyFileSync(s, t);
  }
}

export function packageId(app, caseId) {
  const suffix = caseId ? caseId.toLowerCase().replace(/[^a-z0-9]/g, '') : 'ref';
  return `com.autofix.bench.${app}.${/^[a-z]/.test(suffix) ? suffix : 'v' + suffix}`;
}

export function materialize(app, caseId, outRoot) {
  const name = `${app}__${caseId || 'ref'}`;
  const dst = path.join(outRoot, name);
  fs.rmSync(dst, { recursive: true, force: true, maxRetries: 5, retryDelay: 400 });
  copyDir(path.join(ROOT, 'apps', app), dst);
  if (caseId) {
    const ov = path.join(ROOT, 'faults', app, caseId);
    if (!fs.existsSync(ov)) throw new Error(`unknown case ${app}/${caseId}`);
    copyDir(ov, dst);
  }
  const label = `${APPS[app]} ${caseId ? `[${caseId}]` : '[REF]'}`;
  const appJson = {
    expo: {
      name: label,
      slug: `autofix-bench-${app}-${(caseId || 'ref').toLowerCase()}`,
      version: '1.0.0',
      orientation: 'portrait',
      userInterfaceStyle: 'light',
      android: { package: packageId(app, caseId), versionCode: 1 },
      extra: { benchApp: app, benchCase: caseId || 'REF', benchRole: caseId ? 'faulty' : 'correct' },
    },
  };
  fs.writeFileSync(path.join(dst, 'app.json'), JSON.stringify(appJson, null, 2) + '\n');
  // Standalone projects: no workspace linkage; scoped package name stays unique per variant.
  const pkg = JSON.parse(fs.readFileSync(path.join(dst, 'package.json'), 'utf8'));
  pkg.name = `autofix-bench-${app}-${(caseId || 'ref').toLowerCase()}`;
  fs.writeFileSync(path.join(dst, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
  const eas = {
    cli: { version: '>= 16.0.0', appVersionSource: 'local' },
    build: {
      preview: { distribution: 'internal', android: { buildType: 'apk' }, env: { EXPO_PUBLIC_API_BASE: 'http://localhost:8787' } },
    },
  };
  fs.writeFileSync(path.join(dst, 'eas.json'), JSON.stringify(eas, null, 2) + '\n');
  fs.writeFileSync(path.join(dst, 'tsconfig.json'), JSON.stringify({ extends: 'expo/tsconfig.base', compilerOptions: { strict: true } }, null, 2) + '\n');
  return dst;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const only = args.includes('--app') ? args[args.indexOf('--app') + 1] : null;
  const out = path.resolve(args.includes('--out') ? args[args.indexOf('--out') + 1] : path.join(ROOT, 'variants'));
  let n = 0;
  for (const app of Object.keys(APPS)) {
    if (only && app !== only) continue;
    for (const c of [null, ...listCases(app)]) {
      materialize(app, c, out);
      n++;
    }
  }
  console.log(`materialized ${n} projects into ${out}`);
}
