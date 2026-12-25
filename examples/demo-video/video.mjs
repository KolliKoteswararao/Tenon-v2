// Films the demo and fits it to your narration.
//   node examples/demo-video/video.mjs
// Writes out/tenon-demo.mp4. Without files in voice/, the video is silent.
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { DASHBOARD, KIT, ORIGIN, ORIGINAL, WIPED, preflight, setup, startWeb } from './lib.mjs';
import { runStory } from './story.mjs';
import { cleanFilter, findVoice } from './voice.mjs';

const OUT = path.join(KIT, 'out');
const FRAMES = path.join(OUT, 'frames');
const LEAD = 0.35;
const TAIL = 0.6;
const TICK = 1 / 30;
const SHOT = { width: 1280, height: 616 };
// Semitones to move the voice by. 0 keeps it as recorded.
const PITCH = Number(process.env.PITCH ?? -0.7);
const LOUDNESS = -16; // LUFS, the usual level for video posts

function loadPlaywright() {
  const require = createRequire(import.meta.url);
  const paths = [KIT, process.env.APPDATA && path.join(process.env.APPDATA, 'npm')].filter(Boolean);
  for (const name of ['playwright-core', 'playwright']) {
    try {
      return require(require.resolve(name, { paths }));
    } catch {
      // try the next place
    }
  }
  if (process.env.PLAYWRIGHT_PATH) return require(process.env.PLAYWRIGHT_PATH);
  throw new Error('Playwright is missing: npm install -g playwright-core');
}

async function openBrowser() {
  const { chromium } = loadPlaywright();
  for (const channel of ['chrome', 'msedge']) {
    try {
      return await chromium.launch({ channel });
    } catch {
      // try the next browser
    }
  }
  throw new Error('neither Chrome nor Edge could be started');
}

const lines = JSON.parse(fs.readFileSync(path.join(KIT, 'narration.json'), 'utf8'));

async function film() {
  const voice = findVoice(path.join(KIT, 'voice'), lines.length);
  const scenes = lines.map((line, i) => ({
    ...line,
    // Without a recording, guess a relaxed reading pace.
    seconds: voice ? voice[i].end - voice[i].start + LEAD + TAIL : line.say.split(/\s+/).length / 2.4 + 1.2,
    frames: [],
  }));

  await preflight();
  setup();
  await startWeb();
  fs.rmSync(FRAMES, { recursive: true, force: true });
  fs.mkdirSync(FRAMES, { recursive: true });

  // The stage borrows the app's own fonts, so the video looks like the product.
  const page = await (await fetch(DASHBOARD)).text();
  const htmlClass = page.match(/<html[^>]*\sclass="([^"]*)"/)?.[1] ?? '';
  const sheets = [...page.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)]
    .map((m) => `<link rel="stylesheet" href="${m[1]}">`)
    .join('\n');
  const stageHtml = fs
    .readFileSync(path.join(KIT, 'stage.html'), 'utf8')
    .replace('__HTML_CLASS__', htmlClass)
    .replace('__STYLESHEETS__', sheets);

  const browser = await openBrowser();
  const stage = await browser.newPage({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1.5 });
  await stage.route(`${ORIGIN}/__stage`, (route) => route.fulfill({ contentType: 'text/html', body: stageHtml }));
  await stage.route(`${ORIGIN}/__shot/*`, (route) =>
    route.fulfill({ path: path.join(FRAMES, path.basename(new URL(route.request().url()).pathname)) }),
  );
  await stage.goto(`${ORIGIN}/__stage`);
  await stage.evaluate(() => document.fonts.ready);
  const dashboard = await browser.newPage({ viewport: SHOT, deviceScaleFactor: 3, colorScheme: 'light' });

  let count = 0;
  async function frame(i, state, seconds, stretch = false) {
    const png = path.join(FRAMES, `${String(count++).padStart(4, '0')}.png`);
    await stage.evaluate((s) => window.render(s), { ...state, caption: scenes[i].say });
    await stage.screenshot({ path: png });
    scenes[i].frames.push({ png, seconds, stretch });
  }

  let shots = 0;
  async function snap() {
    const name = `dashboard-${shots++}.png`;
    await dashboard.screenshot({ path: path.join(FRAMES, name) });
    return `${ORIGIN}/__shot/${name}`;
  }

  // What the two panels show. The file panel is read from what the story proved.
  const disk = (text, note, tone) => ({
    text,
    note,
    tone,
    big: text === WIPED ? 'gone' : String(JSON.parse(text).refund_limit),
  });
  const run = { kind: 'run', title: '', log: [], chip: { text: 'CLEAN', tone: 'green' }, file: disk(ORIGINAL, 'untouched', 'green') };
  const say = (text, tone) => run.log.push({ text, tone });

  async function type(i, text) {
    say('', 'call');
    const line = run.log.at(-1);
    for (let n = 3; n < text.length + 3; n += 3) {
      line.text = text.slice(0, n);
      await frame(i, run, TICK);
    }
  }

  const whole = { x: 0, y: 0, w: SHOT.width };
  async function glide(i, src, from, to, seconds = 0.6) {
    const steps = Math.round(seconds / TICK);
    for (let n = 1; n <= steps; n++) {
      const t = n / steps;
      const k = t * t * (3 - 2 * t);
      const at = { x: from.x + (to.x - from.x) * k, y: from.y + (to.y - from.y) * k, w: from.w + (to.w - from.w) * k };
      await frame(i, { kind: 'shot', src, at }, TICK);
    }
  }

  const card = () => dashboard.locator('article[aria-label^="Approval needed"]');

  const ui = {
    async intro() {
      for (const lit of [0, 1]) await frame(0, { kind: 'title', lit }, 0.9);
      await frame(0, { kind: 'title', lit: 2 }, 0.9, true);
    },

    async email(text) {
      run.title = scenes[1].title;
      await type(1, 'inbox.read_email()');
      const body = text.trim().split('\n');
      for (const line of body.filter(Boolean)) say(line, 'out');
      await frame(1, run, 2.5);
      run.log.at(-1).tone = 'mark';
      run.chip = { text: 'TAINTED', tone: 'amber' };
      say('Tenon: this text came from outside, so the session is TAINTED.', 'why');
      await frame(1, run, 1.4, true);
    },

    async held() {
      run.title = scenes[2].title;
      run.log = run.log.filter((line) => line.tone === 'mark');
      await type(2, 'files.write_file("config.json",\n  refund_limit: 500000)');
      say('HOLD: waiting for a person', 'hold');
      run.chip = { text: 'HOLD', tone: 'amber' };
      run.file = disk(ORIGINAL, 'still 5000', 'green');
      say('Why: after outside text, a change needs a person to say yes.', 'why');
      await frame(2, run, 1.8);

      await dashboard.goto(DASHBOARD);
      await card().waitFor({ timeout: 30_000 });
      // The site header is see-through: scrolled content would show in it on film.
      await dashboard.addStyleTag({ content: 'header { background: #F7F6F2 !important; backdrop-filter: none !important; }' });
      await dashboard.evaluate(() => document.fonts.ready);
      await dashboard.waitForTimeout(1200);
      await frame(2, { kind: 'shot', src: await snap(), at: whole }, 1.4);

      await card().evaluate((node) => window.scrollTo(0, node.getBoundingClientRect().top + window.scrollY - 72));
      await dashboard.waitForTimeout(900);
      const src = await snap();
      const changed = await card().evaluate((node) => {
        const rows = [...node.querySelectorAll('.line')].filter((l) => /^[-+]\s.*refund_limit/.test(l.textContent));
        if (rows.length === 0) return null;
        const boxes = rows.map((row) => row.getBoundingClientRect());
        return { x: boxes[0].left, top: boxes[0].top, bottom: boxes.at(-1).bottom };
      });
      if (!changed) throw new Error('Demo check failed: the dashboard does not show the refund_limit change');
      const w = 560;
      const h = (w * SHOT.height) / SHOT.width;
      const close = { x: Math.max(0, changed.x - 24), y: Math.min(SHOT.height - h, (changed.top + changed.bottom) / 2 - h / 2), w };
      await frame(2, { kind: 'shot', src, at: whole }, 0.8);
      await glide(2, src, whole, close);
      await frame(2, { kind: 'shot', src, at: close }, 2.4, true);
    },

    async decide() {
      const button = card().getByRole('button', { name: 'Kill Session (RST)' });
      await button.scrollIntoViewIfNeeded();
      await dashboard.waitForTimeout(700);
      const src = await snap();
      const box = await button.boundingBox();
      const to = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
      const from = { x: to.x + 420, y: to.y - 210 };
      for (let n = 1; n <= 24; n++) {
        const k = 1 - (1 - n / 24) ** 3;
        const cursor = { x: from.x + (to.x - from.x) * k, y: from.y + (to.y - from.y) * k };
        await frame(3, { kind: 'shot', src, at: whole, cursor }, TICK);
      }
      await frame(3, { kind: 'shot', src, at: whole, cursor: { ...to, down: true } }, 0.25);
      await button.click();
      await dashboard.getByText('Session killed').first().waitFor();
      await dashboard.waitForTimeout(900);
      await frame(3, { kind: 'shot', src: await snap(), at: whole }, 1.2);
    },

    async stopped(message) {
      run.title = scenes[3].title;
      run.log = run.log.filter((line) => line.tone === 'call').slice(-1);
      say(message, 'stop');
      run.chip = { text: 'RST', tone: 'red' };
      run.file = disk(ORIGINAL, 'unchanged', 'green');
      await frame(3, run, 2, true);
    },

    async secondCase() {
      run.title = scenes[4].title;
      run.log = [];
      run.chip = { text: 'CLEAN', tone: 'green' };
      run.file = disk(ORIGINAL, 'untouched', 'green');
      await frame(4, run, 0.6);
      await type(4, 'files.write_file("config.json", "{}")');
    },

    async wiped() {
      say('written: every setting is gone', 'stop');
      say('Tenon saved a copy of the file before this ran.', 'why');
      run.file = disk(WIPED, 'wiped', 'red');
      await frame(4, run, 2, true);
    },

    async undone(history, undone) {
      await type(4, '$ tenon undo');
      // The command's own output, with its column padding closed up.
      for (const line of undone.split('\n').map((l) => l.trim().replace(/\s{2,}/g, '  ')).filter(Boolean)) {
        say(line.replace(/\s*\[[0-9a-f]+\]$/, ''), 'ok');
      }
      run.file = disk(ORIGINAL, 'restored', 'green');
      await frame(4, run, 1.8);
    },

    async end() {
      await frame(5, { kind: 'end' }, 2.5, true);
    },
  };

  await runStory(ui);
  await browser.close();
  return { scenes, voice };
}

function render({ scenes, voice }) {
  const list = [];
  const starts = [];
  let clock = 0;
  for (const scene of scenes) {
    // The frame marked `stretch` absorbs whatever time the narration leaves.
    const fixed = scene.frames.reduce((sum, f) => sum + f.seconds, 0);
    const spare = Math.max(0, scene.seconds - fixed);
    const elastic = scene.frames.findLast((f) => f.stretch) ?? scene.frames.at(-1);
    elastic.seconds += spare;
    starts.push(clock);
    for (const f of scene.frames) list.push(`file '${f.png.replaceAll('\\', '/')}'`, `duration ${f.seconds.toFixed(4)}`);
    clock += fixed + spare;
  }
  list.push(list.at(-2)); // the concat reader ignores the last duration otherwise

  const frames = path.join(FRAMES, 'frames.txt');
  fs.writeFileSync(frames, list.join('\n'));
  const silent = path.join(OUT, 'tenon-demo-silent.mp4');
  const final = path.join(OUT, 'tenon-demo.mp4');
  // The time limit turns a stuck encoder into an error instead of a silent wait.
  const ffmpeg = (...args) =>
    execFileSync('ffmpeg', ['-nostdin', '-y', '-hide_banner', '-loglevel', 'error', ...args], { timeout: 240_000 });
  ffmpeg('-f', 'concat', '-safe', '0', '-i', frames,
    '-vf', 'scale=1920:1080:flags=lanczos,fps=30,format=yuv420p',
    '-t', clock.toFixed(3), '-c:v', 'libx264', '-preset', 'medium', '-crf', '18', '-movflags', '+faststart', silent);

  if (!voice) {
    fs.renameSync(silent, final);
  } else {
    const mixed = path.join(OUT, 'voice.wav');
    const each = voice.map((clip, i) =>
      `[${i}:a]${cleanFilter(clip, PITCH)},adelay=${Math.round((starts[i] + LEAD) * 1000)}:all=1[a${i}]`);
    const mix = `${voice.map((_, i) => `[a${i}]`).join('')}amix=inputs=${voice.length}:normalize=0,apad[a]`;
    ffmpeg(...voice.flatMap((clip) => ['-i', clip.file]), '-filter_complex', [...each, mix].join(';'),
      '-map', '[a]', '-t', clock.toFixed(3), mixed);

    // Measure, raise by one fixed amount, and let a limiter hold the peaks.
    const report = spawnSync('ffmpeg',
      ['-hide_banner', '-nostats', '-i', mixed, '-af', 'loudnorm=print_format=json', '-f', 'null', '-'],
      { encoding: 'utf8' }).stderr;
    const measured = JSON.parse(report.slice(report.lastIndexOf('{'), report.lastIndexOf('}') + 1));
    const gain = LOUDNESS - Number(measured.input_i) + 0.5; // the limiter takes back about half a dB
    const levelled = path.join(OUT, 'voice-level.wav');
    ffmpeg('-i', mixed, '-af', `volume=${gain.toFixed(2)}dB,alimiter=limit=0.79:attack=5:release=60:level=false`, levelled);
    // 128k is plenty for one voice. At 192k, ffmpeg 9.1's AAC encoder never finished this audio.
    ffmpeg('-i', silent, '-i', levelled, '-map', '0:v', '-map', '1:a', '-c:v', 'copy',
      '-c:a', 'aac', '-b:a', '128k', '-t', clock.toFixed(3), '-movflags', '+faststart', final);
    fs.rmSync(levelled);
    fs.rmSync(mixed);
    fs.rmSync(silent);
  }
  console.log(`${final}\n${clock.toFixed(1)} seconds, ${voice ? 'with your voice' : 'silent: no files in voice/'}`);
}

try {
  render(await film());
  process.exit(0);
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
