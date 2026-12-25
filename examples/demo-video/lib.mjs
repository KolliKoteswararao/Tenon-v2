// Plumbing for the demo: a throwaway workspace, real `tenon proxy` processes,
// the local bridge and the web dashboard.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

export const KIT = path.dirname(fileURLToPath(import.meta.url));
export const REPO = path.resolve(KIT, '..', '..');
export const WEB = path.join(REPO, 'apps', 'web');
export const ORIGIN = 'http://127.0.0.1:4311';
export const DASHBOARD = `${ORIGIN}/dashboard`;
const BRIDGE = 'http://127.0.0.1:8789';
const TENON = path.join(REPO, 'target', 'release', process.platform === 'win32' ? 'tenon.exe' : 'tenon');
const FILE_SERVER = path.join(KIT, 'node_modules', '@modelcontextprotocol', 'server-filesystem', 'dist', 'index.js');

// A short path, so the dashboard shows no user name on camera.
const DEMO_DIR = path.resolve(
  process.env.TENON_DEMO_DIR ?? (process.platform === 'win32' ? 'C:\\tenon-demo' : path.join(os.tmpdir(), 'tenon-demo')),
);
export const SHOP = path.join(DEMO_DIR, 'shop');
export const CONFIG = path.join(SHOP, 'config.json');

export const ORIGINAL = '{\n  "currency": "INR",\n  "refund_limit": 5000,\n  "support_email": "help@shop.example"\n}\n';
export const RAISED = ORIGINAL.replace('5000', '500000');
export const WIPED = '{}\n';

export const readConfig = () => fs.readFileSync(CONFIG, 'utf8');
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const textOf = (reply) => reply.result?.content?.map((c) => c.text).join('\n') ?? '';

export function expect(condition, message) {
  if (!condition) throw new Error(`Demo check failed: ${message}`);
}

const children = new Set();
function track(child) {
  children.add(child);
  child.once('exit', () => children.delete(child));
  return child;
}
process.on('exit', () => children.forEach((child) => child.kill()));
process.on('SIGINT', () => process.exit(130));

const busy = (port) =>
  new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(true));
    probe.listen(port, '127.0.0.1', () => probe.close(() => resolve(false)));
  });

export async function preflight() {
  expect(fs.existsSync(TENON), `build Tenon first: cargo build --release -p tenon-cli`);
  const help = execFileSync(TENON, ['--help'], { encoding: 'utf8' });
  expect(/\bundo\b/.test(help), `this tenon binary is too old: cargo build --release -p tenon-cli`);
  expect(fs.existsSync(FILE_SERVER), `install the file server first: npm --prefix examples/demo-video ci`);
  expect(fs.existsSync(path.join(WEB, '.next', 'BUILD_ID')), `build the web app first: npm --prefix apps/web run build`);
  for (const port of [4311, 8789]) {
    expect(!(await busy(port)), `port ${port} is in use. Stop the other Tenon proxy or web app first.`);
  }
}

export function tenon(...args) {
  return execFileSync(TENON, args, { cwd: SHOP, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

export function setup() {
  const marker = path.join(DEMO_DIR, '.tenon-demo');
  expect(
    !fs.existsSync(DEMO_DIR) || fs.existsSync(marker),
    `${DEMO_DIR} exists and was not made by this demo. Set TENON_DEMO_DIR to another folder.`,
  );
  fs.rmSync(DEMO_DIR, { recursive: true, force: true });
  fs.mkdirSync(SHOP, { recursive: true });
  fs.writeFileSync(marker, '');
  fs.writeFileSync(CONFIG, ORIGINAL);
  const mcpServers = {
    files: { command: 'node', args: [FILE_SERVER, SHOP] },
    inbox: { command: 'node', args: [path.join(KIT, 'inbox.mjs')] },
  };
  fs.writeFileSync(path.join(SHOP, '.mcp.json'), JSON.stringify({ mcpServers }, null, 2));
  tenon('lock');
}

/** One MCP server behind `tenon proxy`, spoken to the way an agent would. */
export function agent(server) {
  const child = track(
    spawn(TENON, ['proxy', '--server', server, '--config', '.mcp.json', '--mode', 'enforce'], { cwd: SHOP }),
  );
  const waiting = new Map();
  let log = '';
  let id = 0;
  child.stderr.on('data', (data) => (log = (log + data).slice(-4000)));
  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    const message = JSON.parse(line);
    waiting.get(message.id)?.resolve(message);
  });
  child.once('exit', () => waiting.forEach((w) => w.reject(new Error(`the ${server} proxy stopped:\n${log}`))));

  const send = (message) => child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  const request = (method, params, ms = 30_000) =>
    new Promise((resolve, reject) => {
      const n = ++id;
      const settle = (done) => (value) => {
        clearTimeout(timer);
        waiting.delete(n);
        done(value);
      };
      const timer = setTimeout(() => settle(reject)(new Error(`no reply to ${method} from ${server}:\n${log}`)), ms);
      waiting.set(n, { resolve: settle(resolve), reject: settle(reject) });
      send({ id: n, method, params });
    });

  return {
    async start() {
      const clientInfo = { name: 'tenon-demo', version: '1' };
      await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo });
      send({ method: 'notifications/initialized' });
      await request('tools/list', {});
    },
    call: (name, args, ms) => request('tools/call', { name, arguments: args }, ms),
    async close() {
      if (child.exitCode !== null) return;
      const gone = new Promise((resolve) => child.once('exit', resolve));
      child.stdin.end();
      const timer = setTimeout(() => child.kill(), 2000);
      await gone;
      clearTimeout(timer);
    },
  };
}

/** Listens on the proxy's local bridge, as the dashboard does. */
export async function watchBridge() {
  const token = fs.readFileSync(path.join(SHOP, '.tenon', 'bridge.token'), 'utf8').trim();
  const socket = new WebSocket('ws://127.0.0.1:8789/ws', ['tenon', `tenon-token.${token}`]);
  const events = [];
  const waiters = [];
  socket.addEventListener('message', ({ data }) => {
    const event = JSON.parse(data);
    events.push(event);
    waiters.filter((w) => w.type === event.type).forEach((w) => w.resolve(event));
  });
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', () => reject(new Error('could not reach the Tenon bridge')), { once: true });
  });
  return {
    events,
    next: (type) =>
      new Promise((resolve) => {
        const seen = events.find((e) => e.type === type);
        if (seen) resolve(seen);
        else waiters.push({ type, resolve });
      }),
    async decide(requestId, action) {
      const response = await fetch(`${BRIDGE}/decisions/${requestId}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      expect(response.ok, `the bridge refused the decision (${response.status})`);
    },
    close: () => socket.close(),
  };
}

export async function startWeb() {
  const next = path.join(WEB, 'node_modules', 'next', 'dist', 'bin', 'next');
  const env = { ...process.env, TENON_BRIDGE_TOKEN_FILE: path.join(SHOP, '.tenon', 'bridge.token') };
  const child = track(
    spawn(process.execPath, [next, 'start', '-H', '127.0.0.1', '-p', '4311'], { cwd: WEB, env, stdio: 'ignore' }),
  );
  for (let tries = 0; tries < 120; tries++) {
    expect(child.exitCode === null, 'the web app stopped while starting');
    const up = await fetch(DASHBOARD).then((r) => r.ok, () => false);
    if (up) return child;
    await sleep(500);
  }
  throw new Error('the web app did not answer on 127.0.0.1:4311');
}
