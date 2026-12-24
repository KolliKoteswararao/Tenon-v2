// A stdio MCP server that speaks only 2026-07-28: no `initialize`, and every
// request must carry its protocol version and capabilities in `_meta`.
// argv[2]: how many milliseconds late it starts reading.
const readline = require('node:readline');

const tools = [
  { name: 'read_file', description: 'Read a file', inputSchema: { type: 'object' } },
  { name: 'write_file', description: 'Write a file', inputSchema: { type: 'object' } },
];

const send = (message) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
const reply = (id, result) => send({ id, result: { resultType: 'complete', ...result } });
const fail = (id, code, message) => send({ id, error: { code, message } });
const cache = { ttlMs: 1000, cacheScope: 'public' };

process.stderr.write('stateless mock server started\n');
const lines = () => readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  if (method === 'initialize') return fail(id, -32601, 'initialize is not supported');
  const meta = params?._meta ?? {};
  if (
    meta['io.modelcontextprotocol/protocolVersion'] !== '2026-07-28' ||
    !meta['io.modelcontextprotocol/clientCapabilities']
  ) {
    return fail(id, -32602, 'missing required _meta');
  }
  if (method === 'server/discover') {
    reply(id, { supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, instructions: 'Stateless mock.', ...cache });
  } else if (method === 'tools/list') {
    reply(id, { tools, ...cache });
  } else if (method === 'tools/call') {
    reply(id, { content: [{ type: 'text', text: `called ${params.name}` }] });
  } else {
    fail(id, -32601, 'method not found');
  }
});
setTimeout(lines, Number(process.argv[2] ?? 0));
