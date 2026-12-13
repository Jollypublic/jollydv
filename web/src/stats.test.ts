// Tests for stats.ts: `npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { formatStats } from "./stats.ts";

test("formatStats renders the server's stats keys and skips absent ones", () => {
  const lines = formatStats({
    rtt_us: 12500, offset_us: -40, fps: 59.5, bitrate_bps: 4_200_000, codec: "vp9", encode_us_p50: 3200, drops: 2, extra: 1,
  });
  assert.deepEqual(lines, [
    "rtt 12.5 ms", "offset -0.04 ms", "fps 59.5", "bitrate 4.20 Mbit/s", "codec vp9", "encode p50 3.2 ms", "drops 2",
  ]);
  assert.deepEqual(formatStats({ fps: 30 }), ["fps 30"]);
  assert.deepEqual(formatStats(undefined), ["no stats yet"]);
});

const FIXTURE = { rtt_us: 12500, fps: 59.5, codec: "vp9", drops: 2 };

test("overlay_shows_websocket", () => {
  assert.deepEqual(formatStats(FIXTURE, "websocket"), [
    "rtt 12.5 ms", "fps 59.5", "codec vp9", "transport websocket", "drops 2",
  ]);
});

test("overlay_shows_webtransport", () => {
  assert.deepEqual(formatStats(FIXTURE, "webtransport"), [
    "rtt 12.5 ms", "fps 59.5", "codec vp9", "transport webtransport", "drops 2",
  ]);
});
