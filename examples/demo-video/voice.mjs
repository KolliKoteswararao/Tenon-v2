// Finds the recorded narration, where the speech starts and stops in it, and
// how to clean it. Either one file per line (voice/1.m4a ... voice/6.m4a) or one
// file, voice/narration.m4a, read straight through: the longest pauses are taken
// to be the breaks between lines.
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const AUDIO = /\.(m4a|mp3|wav|aac|ogg|flac|mp4|webm)$/i;
const NOISE_DB = Number(process.env.NOISE_DB ?? -35);

function speech(file, gap) {
  const length = Number(
    execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', file], {
      encoding: 'utf8',
    }),
  );
  const filter = `silencedetect=noise=${NOISE_DB}dB:d=${gap}`;
  const run = spawnSync('ffmpeg', ['-hide_banner', '-nostats', '-i', file, '-af', filter, '-f', 'null', '-'], {
    encoding: 'utf8',
  });
  if (run.status !== 0) throw new Error(`ffmpeg could not read ${file}:\n${run.stderr.slice(-800)}`);
  const starts = [...run.stderr.matchAll(/silence_start: (-?[\d.]+)/g)].map((m) => Math.max(0, Number(m[1])));
  const ends = [...run.stderr.matchAll(/silence_end: ([\d.]+)/g)].map((m) => Number(m[1]));

  const parts = [];
  let from = 0;
  starts.forEach((start, i) => {
    if (start - from > 0.3) parts.push([from, start]);
    from = ends[i] ?? length;
  });
  if (length - from > 0.3) parts.push([from, length]);
  if (parts.length === 0) throw new Error(`no speech found in ${file}. Is the microphone on?`);
  return parts.map(([start, end]) => [Math.max(0, start - 0.1), Math.min(length, end + 0.15)]);
}

// Cuts at the `count - 1` longest pauses, so the reader's own rhythm decides.
function splitAtPauses(parts, count, name) {
  if (parts.length < count) {
    throw new Error(`${name} has only ${parts.length} spoken parts for ${count} lines. Pause between lines.`);
  }
  const gaps = parts.slice(1).map((part, i) => ({ after: i, length: part[0] - parts[i][1] }));
  const longest = [...gaps].sort((a, b) => b.length - a.length);
  const cuts = longest.slice(0, count - 1).map((gap) => gap.after).sort((a, b) => a - b);
  const [last, next] = [longest[count - 2], longest[count - 1]];
  if (next && last.length < next.length * 1.15) {
    console.warn('Some pauses between and inside lines are about as long: check each line plays over its scene.');
  }
  return [...cuts, parts.length - 1].map((cut, i) => [parts[i === 0 ? 0 : cuts[i - 1] + 1][0], parts[cut][1]]);
}

/**
 * ffmpeg filters for one clip: rumble and hiss out, a little less boom and a
 * little more clarity, evened volume, and the pitch moved by `semitones`.
 */
export function cleanFilter(clip, semitones) {
  const length = clip.end - clip.start;
  return [
    `atrim=start=${clip.start}:end=${clip.end}`,
    'asetpts=PTS-STARTPTS',
    'aformat=sample_rates=48000:channel_layouts=mono',
    'highpass=f=75',
    'afftdn=nr=8:nf=-70',
    'deesser=i=0.25',
    'equalizer=f=280:t=q:w=1.1:g=-2',
    'equalizer=f=3200:t=q:w=1:g=2.5',
    'acompressor=threshold=-28dB:ratio=2.5:attack=8:release=160',
    ...(semitones ? [`rubberband=pitch=${(2 ** (semitones / 12)).toFixed(5)}:formant=preserved:pitchq=quality`] : []),
    'afade=t=in:d=0.02',
    `afade=t=out:st=${Math.max(0, length - 0.05).toFixed(3)}:d=0.05`,
  ].join(',');
}

/** One `{ file, start, end }` per line, or `null` if nothing was recorded. */
export function findVoice(folder, count) {
  if (!fs.existsSync(folder)) return null;
  const names = fs.readdirSync(folder).filter((name) => AUDIO.test(name));
  if (names.length === 0) return null;

  const whole = names.find((name) => /^narration\./i.test(name));
  if (whole) {
    const file = path.join(folder, whole);
    return splitAtPauses(speech(file, 0.35), count, whole).map(([start, end]) => ({ file, start, end }));
  }

  return Array.from({ length: count }, (_, i) => {
    const name = names.find((n) => n.startsWith(`${i + 1}.`));
    if (!name) throw new Error(`voice/${i + 1}.m4a is missing: there are ${count} lines`);
    const file = path.join(folder, name);
    const parts = speech(file, 0.5);
    return { file, start: parts[0][0], end: parts.at(-1)[1] };
  });
}
