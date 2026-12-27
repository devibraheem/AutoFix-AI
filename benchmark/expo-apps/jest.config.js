// Oracle tests run against ONE materialized variant, chosen by VARIANT_DIR (absolute path of variants/<app>__<ref|CASE>).
// Oracle tests live outside the app sources (oracle/<app>/) and import the app only through the @app / @appRoot aliases.
const path = require('node:path');

const variant = process.env.VARIANT_DIR || '';
const app = process.env.BENCH_APP || '';

module.exports = {
  preset: 'jest-expo',
  rootDir: __dirname,
  roots: [path.join(__dirname, 'oracle', app || '')],
  setupFilesAfterEnv: [path.join(__dirname, 'oracle', 'support', 'nodeFetch.js')],
  testMatch: ['**/*.test.ts', '**/*.test.tsx'],
  moduleNameMapper: {
    '^@app/(.*)$': path.join(variant, 'src', '$1'),
    '^@appRoot/(.*)$': path.join(variant, '$1'),
  },
  modulePaths: [path.join(__dirname, 'node_modules')],
  testTimeout: 30000,
};
