// A stdio MCP server that really changes files in its working folder.
// argv[2]: the protocol it speaks, "2026-07-28" (stateless) or an
// `initialize`-era version.
const fs = require('node:fs');
const readline = require('node:readline');

const version = process.argv[2] ?? '2025-06-18';
const stateless = version === '2026-07-28';
const tools = ['read_file', 'write_file', 'delete_file'].map((name) => ({
  name,
  description: `${name.split('_')[0]} a file`,
  inputSchema: { type: 'object' },
}));

const send = (message) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
const reply = (id, result) => send({ id, result: stateless ? { resultType: 'complete', ...result } : result });
const fail = (id, code, message) => send({ id, error: { code, message } });
const cache = stateless ? { ttlMs: 1000, cacheScope: 'public' } : {};

function call({ name, arguments: args }) {
  if (name === 'write_file') fs.writeFileSync(args.path, args.content);
  if (name === 'delete_file') fs.rmSync(args.path);
  const text = name === 'read_file' ? fs.readFileSync(args.path, 'utf8') : 'done';
  return { content: [{ type: 'text', text }] };
}

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  const meta = params?._meta ?? {};
  if (stateless && meta['io.modelcontextprotocol/protocolVersion'] !== version) {
    return fail(id, -32602, 'missing required _meta');
  }
  if (stateless && method === 'server/discover') {
    return reply(id, { supportedVersions: [version], capabilities: { tools: {} }, ...cache });
  }
  if (!stateless && method === 'initialize') {
    return reply(id, { protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: 'files', version: '1' } });
  }
  if (method === 'tools/list') return reply(id, { tools, ...cache });
  if (method === 'tools/call') {
    try {
      return reply(id, call(params));
    } catch (error) {
      return reply(id, { content: [{ type: 'text', text: error.message }], isError: true });
    }
  }
  return fail(id, -32601, 'method not found');
});
