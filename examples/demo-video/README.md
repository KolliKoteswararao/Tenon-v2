# Tenon demo and video

Two cases, about a minute:

1. **Stopped before.** An agent reads a customer email through one MCP server,
   then tries to change a settings file through another. Tenon holds the write,
   a person kills the session, and the file never changes.
2. **Undone after.** The agent wipes the file. `tenon undo` brings it back.

The agent is a script making real MCP calls, and the inbox is a stand-in
(`inbox.mjs`). The file server is the official
`@modelcontextprotocol/server-filesystem`. The proxy, the dashboard and the undo
are the real ones, and the run stops with an error if Tenon does not hold,
refuse or restore as described.

## Set up once

From the repository root (Node 22, Chrome or Edge, and `ffmpeg`):

```powershell
cargo build --release -p tenon-cli
```

```powershell
npm --prefix apps/web ci
```

```powershell
npm --prefix apps/web run build
```

```powershell
npm --prefix examples/demo-video ci
```

```powershell
npm install -g playwright-core
```

The file server asks for Node 24 and warns on install. It ran on Node 22.

Close any running Tenon proxy or web app first: the demo uses ports 8789 and 4311.

## Try it yourself

```powershell
node examples/demo-video/demo.mjs
```

Press Enter between steps. At the held call, click **Kill Session (RST)** in the
dashboard at <http://127.0.0.1:4311/dashboard>.

## Make the video

The lines to read are the `say` fields in `narration.json`, six of them. Record
with the Windows **Sound Recorder** app in a quiet room, then put the audio in
`examples/demo-video/voice/`, either:

- one file per line, named `1.m4a` to `6.m4a` (easiest to redo one line), or
- one file named `narration.m4a`, read straight through. The five longest pauses
  are taken as the breaks between lines, so pause longer between lines than
  inside one.

The voice is cleaned, evened to -16 LUFS and lowered by 0.7 of a semitone. Set
`$env:PITCH` to change that: `0` keeps your pitch.

```powershell
node examples/demo-video/video.mjs
```

The result is `examples/demo-video/out/tenon-demo.mp4`, 1920x1080, with captions
burned in. Each scene lasts as long as its line. With no `voice` folder the video
is silent.

Captions show the text in `narration.json`, so if you say something differently,
change it there. In a noisy room, set the silence threshold, for example
`$env:NOISE_DB = "-28"`.

The dashboard scenes are screenshots of the running dashboard. The two-panel
scenes are drawn from what that same run returned.

The demo works in `C:\tenon-demo` and deletes it at the start of each run. Set
`TENON_DEMO_DIR` to use another folder.
