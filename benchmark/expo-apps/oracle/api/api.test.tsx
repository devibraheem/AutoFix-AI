// Oracle tests for the API benchmark app. They run the app against the REAL mock server (mock-api/server.mjs) in a child process.
// "[API-..]" tags name the case a test detects.
import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react-native';
import App from '@appRoot/App';
import { config } from '@app/config';

let server: ChildProcess;
let base = '';
const wait = { timeout: 9000 };

beforeAll(async () => {
  server = spawn(process.execPath, [path.join(__dirname, '..', '..', 'mock-api', 'server.mjs'), '--port', '0'], { stdio: ['ignore', 'pipe', 'inherit'] });
  base = await new Promise<string>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('mock server did not start')), 10000);
    server.stdout!.on('data', (d: Buffer) => {
      const m = String(d).match(/listening on ([\d.]+:\d+)/);
      if (m) {
        clearTimeout(t);
        resolve(`http://${m[1]}`);
      }
    });
  });
  config.apiBase = base;
});

afterAll(() => {
  server.kill();
});

async function mode(m: string) {
  const r = await fetch(`${base}/__mode`, { method: 'POST', body: JSON.stringify({ mode: m }) });
  expect(r.status).toBe(200);
}

beforeEach(async () => {
  await fetch(`${base}/__reset`, { method: 'POST' });
});

const press = (id: string) => fireEvent.press(screen.getByTestId(id));
const present = (id: string) => screen.queryByTestId(id) !== null;
const items = () => screen.queryAllByTestId(/^post-item-/).length;

describe('api', () => {
  it('shows a loading indicator and then the three posts', async () => {
    await mode('slow');
    render(<App />);
    expect(present('posts-loading')).toBe(true);
    await screen.findByTestId('posts-list', {}, wait);
    expect(present('posts-loading')).toBe(false);
    expect(items()).toBe(3);
  });

  it('shows an empty state for an empty list', async () => {
    await mode('empty');
    render(<App />);
    await screen.findByTestId('posts-empty', {}, wait);
  });

  it('[API-F01] a 500 response shows an error with a retry button, not a list', async () => {
    await mode('http500');
    render(<App />);
    const err = await screen.findByTestId('posts-error', {}, wait);
    expect(String(err.props.children)).toMatch(/500/);
    expect(present('posts-retry')).toBe(true);
    expect(present('posts-list')).toBe(false);
  });

  it('[API-F02] a request that never answers ends with a timeout error', async () => {
    await mode('timeout');
    render(<App />);
    const err = await screen.findByTestId('posts-error', {}, wait);
    expect(String(err.props.children)).toMatch(/timed out/i);
  }, 20000);

  it('[API-F03] a 200 response with an unexpected JSON shape is rejected with an error message', async () => {
    await mode('wrongshape');
    render(<App />);
    const err = await screen.findByTestId('posts-error', {}, wait);
    expect(String(err.props.children)).toMatch(/unexpected/i);
  });

  it('a 200 response that is not JSON is handled as an error', async () => {
    await mode('malformed');
    render(<App />);
    await screen.findByTestId('posts-error', {}, wait);
  });

  it('retry after a temporary failure loads the list (flaky server)', async () => {
    await mode('flaky');
    render(<App />);
    await screen.findByTestId('posts-error', {}, wait);
    await act(async () => press('posts-retry'));
    await screen.findByTestId('posts-list', {}, wait);
    expect(items()).toBe(3);
  });

  it('[API-F04] refreshing replaces the list instead of appending to it', async () => {
    render(<App />);
    await screen.findByTestId('posts-list', {}, wait);
    await act(async () => press('posts-refresh'));
    await screen.findByTestId('post-item-0', {}, wait);
    expect(items()).toBe(3);
  });

  it('[API-F05] old data kept after a failed refresh is labelled as an outdated copy', async () => {
    render(<App />);
    await screen.findByTestId('posts-list', {}, wait);
    await mode('http500');
    await act(async () => press('posts-refresh'));
    await screen.findByTestId('posts-error', {}, wait);
    expect(present('posts-stale-label')).toBe(true);
    expect(items()).toBe(3);
  });

  it('[API-R01] a 401 response is rejected with a session-expired state that leads to sign-in', async () => {
    await mode('unauthorized');
    render(<App />);
    await screen.findByTestId('posts-session-expired', {}, wait);
    expect(present('posts-list')).toBe(false);
    press('posts-signin');
    expect(present('signin-title')).toBe(true);
  });
});
