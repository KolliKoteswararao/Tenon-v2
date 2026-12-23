/** The worker sends a keep-alive every 15 s, so this much silence is a dead stream. */
export const STALL_MS = 45_000;

/** `reader.read()` that neither waits forever nor fails with a bare `TypeError`. */
export async function readWithStall(
  reader: ReadableStreamDefaultReader<string>,
  stallMs: number = STALL_MS,
): Promise<ReadableStreamReadResult<string>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stalled = new Promise<"stalled">((resolve) => {
    timer = setTimeout(resolve, stallMs, "stalled");
  });
  let result: ReadableStreamReadResult<string> | "stalled";
  try {
    result = await Promise.race([reader.read(), stalled]);
  } catch {
    throw new Error("The connection to tenon-worker dropped in the middle of the scan. Scan again.");
  } finally {
    clearTimeout(timer);
  }
  if (result === "stalled") {
    void reader.cancel().catch(() => {});
    throw new Error(
      `The scan stalled: nothing arrived from tenon-worker for ${Math.round(stallMs / 1000)} seconds. Scan again.`,
    );
  }
  return result;
}
