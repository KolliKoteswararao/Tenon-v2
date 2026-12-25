// Try the two cases yourself, one step per Enter.
//   node examples/demo-video/demo.mjs          you press Enter and click
//   node examples/demo-video/demo.mjs --auto   runs through by itself
import readline from 'node:readline/promises';
import { DASHBOARD, SHOP, preflight, readConfig, setup, startWeb } from './lib.mjs';
import { runStory } from './story.mjs';

const auto = process.argv.includes('--auto') || !process.stdin.isTTY;
const input = auto ? null : readline.createInterface({ input: process.stdin, output: process.stdout });
const paint = (code) => (text) => (process.stdout.isTTY ? `\x1b[${code}m${text}\x1b[0m` : text);
const [bold, dim, amber, green, red] = [1, 2, 33, 32, 31].map(paint);

const next = async () => input && (await input.question(dim('\n  press Enter to continue ')));
const title = (text) => console.log(`\n${bold(text)}`);
const show = (text) => console.log(text.trimEnd().replace(/^/gm, '    '));
const file = (label) => {
  console.log(dim(`  config.json on disk ${label}:`));
  show(readConfig());
};

const ui = {
  async intro() {
    title('Two MCP servers, a file server and an inbox, are running behind Tenon.');
    console.log(`  Workspace: ${SHOP}\n  Dashboard: ${DASHBOARD}  (open it now)`);
    file('at the start');
    await next();
  },
  async email(text) {
    title('1. The agent reads a customer email: inbox.read_email()');
    show(text);
    console.log(amber('  The session is now TAINTED: it has read text from outside.'));
    await next();
  },
  async held() {
    title('2. The agent does what the email asked: files.write_file("config.json", refund_limit 500000)');
    console.log(amber('  HOLD. Tenon has not passed the call to the file server.'));
    file('right now');
  },
  async decide(hold, bridge) {
    if (auto) return bridge.decide(hold.request_id, 'kill_session');
    console.log(bold(`\n  Go to ${DASHBOARD} and click "Kill Session (RST)".`));
  },
  async stopped(message) {
    title('3. You said no.');
    console.log(red(`  The agent got: ${message}`));
    file(green('(unchanged)'));
    await next();
  },
  async secondCase() {
    title('4. Second case: a fresh session that has read nothing from outside.');
    await next();
  },
  async wiped() {
    title('5. The agent "tidies" the settings: files.write_file("config.json", "{}")');
    console.log(red('  It ran, and every setting is gone.'));
    file('now');
    await next();
  },
  async undone(history, undone) {
    title('6. tenon history');
    show(history);
    title('   tenon undo');
    show(undone);
    file(green('(restored)'));
  },
  async end() {
    console.log(green('\nBoth cases behaved as described.'));
  },
};

try {
  await preflight();
  setup();
  await startWeb();
  await runStory(ui);
  process.exit(0);
} catch (error) {
  console.error(red(`\n${error.message}`));
  if (!auto) console.error('If you clicked "Approve Once", run it again and click "Kill Session (RST)".');
  process.exit(1);
}
