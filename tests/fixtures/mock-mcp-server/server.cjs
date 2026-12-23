// A minimal stdio MCP server for the gateway tests.
const readline = require('node:readline');

const tools = [
  { name: 'read_file', description: 'Read a file', inputSchema: { type: 'object' } },
  { name: 'write_file', description: 'Write a file', inputSchema: { type: 'object' } },
];

const reply = (id, result) =>
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');

process.stderr.write('mock server started\n');
readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return;
  if (method === 'initialize') {
    reply(id, { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'mock', version: '1' } });
  } else if (method === 'tools/list') {
    reply(id, { tools });
  } else {
    if (params?.arguments?.notify) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message', params: { data: 'ping' } }) + '\n');
    }
    reply(id, { content: [{ type: 'text', text: `called ${params?.name}` }] });
  }
});
