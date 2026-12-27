// "Build" step for this plain-Node project: every source file must at least parse.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const Module = require('module');

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);
}
let failed = 0;
for (const f of walk(path.join(__dirname, '..', 'src')).filter((p) => p.endsWith('.js'))) {
  try {
    new vm.Script(Module.wrap(fs.readFileSync(f, 'utf8')), { filename: f });
  } catch (e) {
    failed++;
    console.error(`SyntaxError in ${f}: ${e.message}`);
  }
}
if (failed) process.exit(1);
console.log('build ok');
