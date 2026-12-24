// A stdio MCP server of the `initialize` era, as strict as real ones.
// argv[2]: the protocol version it speaks.
// argv[3]: what it does with a request that arrives before `initialize`:
//          "error" (default), "silent" (never answers) or "exit".
const readline = require('node:readline');

const version = process.argv[2] ?? '2025-06-18';
const early = process.argv[3] ?? 'error';
const tools = [
  { name: 'read_file', description: 'Read a file', inputSchema: { type: 'object' } },
  { name: 'write_file', description: 'Write a file', inputSchema: { type: 'object' } },
];

const send = (message) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
const reply = (id, result) => send({ id, result });
let initialized = false;

process.stderr.write('legacy mock server started\n');
readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  if (method === 'initialize') {
    initialized = true;
    reply(id, { protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: 'legacy', version: '1' } });
  } else if (!initialized) {
    if (early === 'exit') process.exit(1);
    if (early === 'error') send({ id, error: { code: -32601, message: 'method not found' } });
  } else if (method === 'tools/list') {
    reply(id, { tools });
  } else if (method === 'tools/call') {
    reply(id, { content: [{ type: 'text', text: `called ${params.name}` }] });
  } else {
    send({ id, error: { code: -32601, message: 'method not found' } });
  }
});
