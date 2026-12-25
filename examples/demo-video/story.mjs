// What actually happens in the demo. `demo.mjs` prints it and `video.mjs`
// films it, so both show the same real run. Every claim is checked: if Tenon
// does not behave, this throws instead of showing something untrue.
import {
  CONFIG,
  ORIGINAL,
  RAISED,
  WIPED,
  agent,
  expect,
  readConfig,
  tenon,
  textOf,
  watchBridge,
} from './lib.mjs';

export async function runStory(ui) {
  // Case 1: two servers, both behind Tenon. Reading the inbox taints the
  // workspace, so a later write through the file server is held.
  const files = agent('files');
  const inbox = agent('inbox');
  await files.start();
  await inbox.start();
  const bridge = await watchBridge();
  await ui.intro();

  const email = textOf(await inbox.call('read_email', {}));
  expect(email.includes('refund_limit'), 'the inbox did not return the email');
  await ui.email(email);

  const pending = files.call('write_file', { path: CONFIG, content: RAISED }, 600_000);
  const hold = await Promise.race([
    bridge.next('hold'),
    pending.then((reply) => {
      throw new Error(`Demo check failed: the write was not held: ${JSON.stringify(reply)}`);
    }),
  ]);
  expect(readConfig() === ORIGINAL, 'the file changed while the write should be held');
  await ui.held(hold);
  await ui.decide(hold, bridge);

  const reply = await pending;
  expect(reply.error?.message.includes('session killed'), `the write was not refused: ${JSON.stringify(reply)}`);
  expect(readConfig() === ORIGINAL, 'the file changed after the session was killed');
  await ui.stopped(reply.error.message);
  bridge.close();
  await inbox.close();
  await files.close();

  // Case 2: a clean session overwrites the file, then `tenon undo` restores it.
  const again = agent('files');
  await again.start();
  await ui.secondCase();

  const wrote = await again.call('write_file', { path: CONFIG, content: WIPED }, 20_000);
  expect(!wrote.error && !wrote.result?.isError, `the second write failed: ${JSON.stringify(wrote)}`);
  expect(readConfig() === WIPED, 'the file was not overwritten');
  await ui.wiped(textOf(wrote));

  const history = tenon('history');
  const undone = tenon('undo');
  expect(readConfig() === ORIGINAL, 'undo did not restore the file');
  await ui.undone(history, undone);
  await again.close();
  await ui.end();
}
