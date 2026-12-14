import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { HEADER_LEN, decodeHeader, typeInfo, validateHeader } from "./proto.ts";
import * as c from "./cbor.ts";
import * as f from "./files.ts";
import { MAX_FILE_BYTES, MESSAGE_TYPE } from "./protocol_constants.ts";

const dir = new URL("../../crates/jdv-proto/tests/vectors/", import.meta.url);
const vec = (n: string) => {
  const s = JSON.parse(readFileSync(new URL(`control_file_${n}.json`, dir), "utf8"));
  return { b64: s.cbor_b64 as string, v: s.value as Record<string, unknown> };
};
const body = (m: Uint8Array) => Buffer.from(m.subarray(HEADER_LEN)).toString("base64");

test("encoded messages match the jdv-proto golden vectors", () => {
  const cases: [string, number, Uint8Array][] = [
    ["offer", MESSAGE_TYPE.file_offer, f.encodeOffer({ id: 2, name: "report.txt", size: 5 })],
    ["accept", MESSAGE_TYPE.file_accept, f.encodeAccept({ id: 2, offset: 32768 })],
    ["chunk", MESSAGE_TYPE.file_chunk, f.encodeChunk({ id: 2, offset: 0, data: Uint8Array.of(104, 105) })],
    ["done", MESSAGE_TYPE.file_done, f.encodeDone({ id: 2, sha256: new Uint8Array(32).fill(7), name: "report.txt" })],
    ["cancel", MESSAGE_TYPE.file_cancel, f.encodeCancel({ id: 2, reason: "cancelled" })],
  ];
  for (const [n, type, msg] of cases) {
    assert.equal(body(msg), vec(n).b64, n);
    const h = decodeHeader(msg);
    assert.equal(h.channel, 5);
    assert.equal(h.message_type, type);
    assert.equal(h.flags, 1);
    assert.equal(h.length, msg.length - HEADER_LEN);
    validateHeader(h, "c2s"); // channel, direction and CBOR flag agree with the registry
  }
});

test("accept without offset and done without name omit the keys", () => {
  assert.deepEqual(c.decode(f.encodeAccept({ id: 3 }).subarray(HEADER_LEN)), { id: 3 });
  assert.deepEqual(c.decode(f.encodeDone({ id: 3, sha256: new Uint8Array(32) }).subarray(HEADER_LEN)), { id: 3, sha256: new Uint8Array(32) });
});

test("file_cancel 0x0504 is in the registry", () => {
  const t = typeInfo(0x0504);
  assert.deepEqual(t && [t.name, t.channel, t.dir, t.cbor], ["file_cancel", 5, "both", true]);
});

const msg = (type: number, v: c.Value) => {
  const b = c.encode(v);
  const m = new Uint8Array(HEADER_LEN + b.length);
  m.set([5, type & 255, type >> 8, 1, b.length & 255, (b.length >> 8) & 255, 0, 0]);
  m.set(b, HEADER_LEN);
  return m;
};

test("server offers are listed and a server file_cancel withdraws one", () => {
  const files = f.createFiles();
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "a.txt", size: 5 }));
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 4, name: "b.txt", size: 9 }));
  assert.deepEqual(files.offers, [{ id: 2, name: "a.txt", size: 5 }, { id: 4, name: "b.txt", size: 9 }]);
  files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 2, reason: "gone" }));
  assert.deepEqual(files.offers, [{ id: 4, name: "b.txt", size: 9 }]);
  files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 99, reason: "gone" })); // unknown id: ignored
  assert.equal(files.offers.length, 1);
});

test("malformed, odd-id, duplicate and surplus offers are not listed", () => {
  const files = f.createFiles();
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 3, name: "odd", size: 1 }));
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: 7, size: 1 }));
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "x", size: -1 }));
  files.receive(Uint8Array.of(5, 0, 5, 1, 3, 0, 0, 0, 0xff, 0xff, 0xff)); // bad CBOR
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "ok", size: 1 }));
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "dup", size: 1 }));
  assert.deepEqual(files.offers, [{ id: 2, name: "ok", size: 1 }]);
  for (let i = 1; i < 100; i++) files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2 * i + 2, name: `n${i}`, size: 1 }));
  assert.equal(files.offers.length, f.MAX_OFFERS);
});

test("isAcceptableName agrees with every entry of the shared file_names.json", () => {
  const v = JSON.parse(readFileSync(new URL("file_names.json", dir), "utf8")) as { accept: string[]; refuse: { name: string; rule: string }[] };
  assert.ok(v.accept.length > 0 && v.refuse.length > 0);
  for (const n of v.accept) assert.equal(f.isAcceptableName(n), true, `accept ${JSON.stringify(n)}`);
  for (const r of v.refuse) assert.equal(f.isAcceptableName(r.name), false, `refuse ${r.rule} ${JSON.stringify(r.name)}`);
});

test("isAcceptableName refuses hidden and misleading names", () => {
  for (const n of ["a​b.txt", "­x", "x﻿.txt", "\u{E0041}x", " a.txt", "a.txt ", "-rf", "CONIN$", "conout$.log", "CON .txt", "nul  .txt"])
    assert.equal(f.isAcceptableName(n), false, `refuse ${JSON.stringify(n)}`);
  for (const n of ["a-b.txt", "a b.txt", "CONSOLE.txt", "con$.txt"]) assert.equal(f.isAcceptableName(n), true, `accept ${JSON.stringify(n)}`);
});

test("a server offer with a refused name is left out of the listing", () => {
  const files = f.createFiles();
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "../etc", size: 1 }));
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 4, name: "CON.txt", size: 1 }));
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 6, name: "ok.txt", size: 1 }));
  assert.deepEqual(files.offers, [{ id: 6, name: "ok.txt", size: 1 }]);
});

test("messages on other channels are ignored", () => {
  const files = f.createFiles();
  const m = msg(MESSAGE_TYPE.file_offer, { id: 2, name: "a", size: 1 });
  m[0] = 4;
  files.receive(m);
  assert.equal(files.offers.length, 0);
});

test("reset() clears the listing; state() reports offers and transfers", () => {
  const files = f.createFiles();
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "a.txt", size: 5 }));
  assert.deepEqual(files.state(), { offers: [{ id: 2, name: "a.txt", size: 5 }], transfers: [] });
  files.reset();
  assert.deepEqual(files.state(), { offers: [], transfers: [] });
  files.receive(msg(MESSAGE_TYPE.file_offer, { id: 2, name: "again", size: 1 }));
  assert.equal(files.offers.length, 1);
});

// Downloads. A mock socket records what is sent; a fake `save` records what is saved.
const rig = () => {
  const sent: { type: number; body: Record<string, unknown> }[] = [];
  const saved: { blob: Blob; name: string }[] = [];
  const parts: number[] = [];
  const files = f.createFiles({
    send: (m) => sent.push({ type: decodeHeader(m).message_type, body: c.decode(m.subarray(HEADER_LEN)) as Record<string, unknown> }),
    save: (blob, name) => saved.push({ blob, name }),
    blob: (p) => { const b = new Blob(p); parts.push(b.size); return b; },
  });
  const offer = (id: number, size: number, name = `f${id}`) => files.receive(msg(MESSAGE_TYPE.file_offer, { id, name, size }));
  const chunk = (id: number, offset: number, data: Uint8Array) => files.receive(msg(MESSAGE_TYPE.file_chunk, { id, offset, data }));
  const done = (id: number, sha256: Uint8Array) => files.receive(msg(MESSAGE_TYPE.file_done, { id, sha256 }));
  const transfer = (id: number) => files.state().transfers.find((t) => t.id === id);
  return { files, sent, saved, parts, offer, chunk, done, transfer };
};

test("a server file_cancel of the active download fails it and starts the queued one", () => {
  const r = rig();
  r.offer(2, 40000);
  r.offer(4, 10);
  r.files.download(2);
  r.files.download(4);
  assert.equal(r.sent.length, 1); // the second one queues
  r.chunk(2, 0, new Uint8Array(32768));
  r.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 2, reason: "timeout" }));
  assert.deepEqual([r.transfer(2)?.state, r.transfer(2)?.reason], ["failed", "timeout"]);
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_accept, body: { id: 4, offset: 0 } });
  assert.equal(r.transfer(4)?.state, "downloading");
  assert.deepEqual(r.files.offers.map((o) => o.id), [4]);
});

test("a download the client cancels (sequence, bad_hash) withdraws its offer locally", () => {
  const r = rig();
  r.offer(2, 5);
  r.offer(4, 5);
  r.files.download(2);
  r.chunk(2, 1, Uint8Array.of(1, 2, 3, 4)); // wrong offset
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 2, reason: "sequence" } });
  r.files.download(4);
  r.chunk(4, 0, Uint8Array.of(1, 2, 3, 4, 5));
  r.done(4, new Uint8Array(32));
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 4, reason: "bad_hash" } });
  assert.deepEqual(r.files.offers, []);
  const n = r.sent.length;
  r.files.download(2); // a withdrawn offer can't be started again
  assert.equal(r.sent.length, n);
});

const bytes = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 31 + 7) & 255);
const sha = (b: Uint8Array) => new Uint8Array(createHash("sha256").update(b).digest());
/** Sends `data` as §4.4 chunks of offer `id`. */
const sendAll = (r: ReturnType<typeof rig>, id: number, data: Uint8Array) => {
  for (let o = 0; o < data.length; o += f.CHUNK) r.chunk(id, o, data.subarray(o, o + f.CHUNK));
};

test("a download end to end: accept at 0, acks every 262144 bytes, receipt, saved Blob", async () => {
  const r = rig();
  const data = bytes(600000);
  r.offer(2, data.length, "report.bin");
  r.files.download(2);
  assert.deepEqual(r.sent[0], { type: MESSAGE_TYPE.file_accept, body: { id: 2, offset: 0 } });
  sendAll(r, 2, data);
  assert.deepEqual(r.sent.slice(1).map((s) => s.body), [{ id: 2, offset: 262144 }, { id: 2, offset: 524288 }]);
  assert.equal(r.transfer(2)?.bytes, 600000);
  assert.equal(r.saved.length, 0);
  r.done(2, sha(data));
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_done, body: { id: 2, sha256: sha(data) } });
  assert.equal(r.saved.length, 1);
  assert.equal(r.saved[0].name, "report.bin");
  assert.deepEqual(new Uint8Array(await r.saved[0].blob.arrayBuffer()), data);
  assert.equal(r.transfer(2)?.state, "done");
  assert.deepEqual(r.files.offers.map((o) => o.id), [2]); // stays live after the receipt (§4.4)
});

test("chunks are gathered into 8 MiB part-Blobs and the file is a Blob of those", async () => {
  const r = rig();
  const data = bytes(2 * f.PART + 5);
  r.offer(2, data.length);
  r.files.download(2);
  sendAll(r, 2, data);
  assert.deepEqual(r.parts, [f.PART, f.PART]); // each part made once 8 MiB has arrived
  assert.equal(r.sent.length, 1 + 64); // the accept, then one ack per 262144 bytes
  r.done(2, sha(data));
  assert.deepEqual(r.parts, [f.PART, f.PART, 5, data.length]);
  assert.deepEqual(new Uint8Array(await r.saved[0].blob.arrayBuffer()), data);
});

test("downloads run one at a time; the next starts after a receipt", () => {
  const r = rig();
  r.offer(2, 3);
  r.offer(4, 3);
  r.files.download(2);
  r.files.download(4);
  assert.deepEqual([r.transfer(2)?.state, r.transfer(4)?.state], ["downloading", "queued"]);
  r.chunk(4, 0, bytes(3)); // the queued one's chunk is out of sequence for the active one
  assert.deepEqual(r.sent.at(-2), { type: MESSAGE_TYPE.file_cancel, body: { id: 2, reason: "sequence" } });
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_accept, body: { id: 4, offset: 0 } });
  r.chunk(4, 0, bytes(3));
  r.done(4, sha(bytes(3)));
  assert.equal(r.transfer(4)?.state, "done");
});

test("each chunk refusal sends file_cancel sequence and saves nothing", () => {
  const cases: [string, (r: ReturnType<typeof rig>) => void][] = [
    ["wrong id", (r) => r.chunk(4, 0, bytes(f.CHUNK))],
    ["offset not the bytes so far", (r) => { r.chunk(2, 0, bytes(f.CHUNK)); r.chunk(2, 0, bytes(f.CHUNK)); }],
    ["over 32768 bytes", (r) => r.chunk(2, 0, bytes(f.CHUNK + 1))],
    ["empty", (r) => r.chunk(2, 0, bytes(0))],
    ["short chunk that isn't the last", (r) => r.chunk(2, 0, bytes(1000))],
    ["past size", (r) => { r.chunk(2, 0, bytes(f.CHUNK)); r.chunk(2, f.CHUNK, bytes(f.CHUNK)); }],
    ["data not bytes", (r) => r.files.receive(msg(MESSAGE_TYPE.file_chunk, { id: 2, offset: 0, data: "x" }))],
    ["file_done before size", (r) => { r.chunk(2, 0, bytes(f.CHUNK)); r.done(2, sha(bytes(f.CHUNK))); }],
  ];
  for (const [n, run] of cases) {
    const r = rig();
    r.offer(2, 40000);
    r.offer(4, 40000);
    r.files.download(2);
    run(r);
    assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 2, reason: "sequence" } }, n);
    assert.deepEqual([r.transfer(2)?.state, r.transfer(2)?.reason], ["failed", "sequence"], n);
    r.done(2, sha(bytes(40000))); // later messages for it are ignored
    assert.equal(r.saved.length, 0, n);
  }
});

test("a hash mismatch sends file_cancel bad_hash and saves nothing", () => {
  const r = rig();
  const data = bytes(40000);
  r.offer(2, data.length);
  r.files.download(2);
  sendAll(r, 2, data);
  const bad = sha(data);
  bad[0] ^= 1;
  r.done(2, bad);
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 2, reason: "bad_hash" } });
  assert.deepEqual([r.transfer(2)?.state, r.transfer(2)?.reason], ["failed", "bad_hash"]);
  assert.equal(r.saved.length, 0);
});

// Download failures: a mock socket and a fake clock.
const rig2 = () => {
  let now = 1000;
  const sent: { type: number; body: Record<string, unknown> }[] = [];
  const files = f.createFiles({
    send: (m) => sent.push({ type: decodeHeader(m).message_type, body: c.decode(m.subarray(HEADER_LEN)) as Record<string, unknown> }),
    now: () => now,
  });
  const offer = (id: number, size: number) => files.receive(msg(MESSAGE_TYPE.file_offer, { id, name: `f${id}`, size }));
  const transfer = (id: number) => files.state().transfers.find((t) => t.id === id);
  return { files, sent, offer, transfer, advance: (ms: number) => { now += ms; files.tick(); } };
};

test("a server file_cancel of a queued download fails it with the reason", () => {
  const r = rig2();
  r.offer(2, 10);
  r.offer(4, 10);
  r.files.download(2);
  r.files.download(4);
  r.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 4, reason: "gone" }));
  assert.deepEqual([r.transfer(4)?.state, r.transfer(4)?.reason], ["failed", "gone"]);
  assert.equal(r.transfer(2)?.state, "downloading");
  assert.equal(r.sent.length, 1); // nothing is sent back for a server cancel
});

test("reset() fails the download in flight as connection lost", () => {
  const r = rig2();
  r.offer(2, 10);
  r.files.download(2);
  r.files.reset();
  assert.deepEqual([r.transfer(2)?.state, r.transfer(2)?.reason], ["failed", "connection lost"]);
  assert.deepEqual(r.files.offers, []);
  assert.equal(r.sent.length, 1); // no cancel on a dead connection
});

test("a download with no message for 70 s fails as timeout and sends file_cancel", () => {
  const r = rig2();
  r.offer(2, 40000);
  r.files.download(2);
  r.advance(69000);
  assert.equal(r.transfer(2)?.state, "downloading");
  r.files.receive(msg(MESSAGE_TYPE.file_chunk, { id: 2, offset: 0, data: new Uint8Array(32768) })); // progress restarts the clock
  r.advance(69000);
  assert.equal(r.transfer(2)?.state, "downloading");
  r.advance(1001);
  assert.deepEqual([r.transfer(2)?.state, r.transfer(2)?.reason], ["failed", "timeout"]);
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 2, reason: "timeout" } });
});

test("cancel(id) sends file_cancel cancelled and drops the offer", () => {
  const r = rig2();
  r.offer(2, 10);
  r.offer(4, 10);
  r.files.download(2);
  r.files.cancel(2);
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 2, reason: "cancelled" } });
  assert.deepEqual([r.transfer(2)?.state, r.transfer(2)?.reason], ["failed", "cancelled"]);
  assert.deepEqual(r.files.offers.map((o) => o.id), [4]);
});

// Uploads: a mock socket whose `bufferedAmount` the test sets, fake files, and deferrals run by hand.
const fake = (name: string, data: Uint8Array, reads: number[][] = []): f.FileLike => ({
  name,
  size: data.length,
  slice: (a: number, b: number) => { reads.push([a, b]); return { arrayBuffer: async () => data.slice(a, b).buffer }; },
});
const urig = () => {
  const sent: { type: number; body: Record<string, unknown> }[] = [];
  const deferred: (() => void)[] = [];
  const sock = { bufferedAmount: 0 };
  const files = f.createFiles({
    send: (m) => sent.push({ type: decodeHeader(m).message_type, body: c.decode(m.subarray(HEADER_LEN)) as Record<string, unknown> }),
    buffered: () => sock.bufferedAmount,
    defer: (fn) => deferred.push(fn),
  });
  const accept = (id: number, offset?: number) => files.receive(msg(MESSAGE_TYPE.file_accept, offset === undefined ? { id } : { id, offset }));
  const receipt = (id: number, sha256: Uint8Array, name: string) => files.receive(msg(MESSAGE_TYPE.file_done, { id, sha256, name }));
  const transfer = (id: number) => files.state().transfers.find((t) => t.id === id);
  const chunks = () => sent.filter((s) => s.type === MESSAGE_TYPE.file_chunk);
  /** Lets the pending `arrayBuffer()` reads resolve. */
  const settle = async () => { for (let i = 0; i < 5; i++) await new Promise((res) => setImmediate(res)); };
  return { files, sent, deferred, sock, accept, receipt, transfer, chunks, settle };
};

test("a progress file_accept with a NaN or fractional offset is sequence, and nothing more is sent", async () => {
  for (const [n, bad] of [["NaN", NaN], ["fractional", 1.5]] as const) {
    const r = urig();
    r.files.upload([fake("big.bin", bytes(2 * f.WINDOW))]);
    r.accept(1);
    await r.settle();
    assert.equal(r.chunks().length, f.WINDOW / f.CHUNK, n); // stopped at the window
    r.accept(1, bad);
    await r.settle();
    assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 1, reason: "sequence" } }, n);
    assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "sequence"], n);
  }
});

test("an upload end to end: offer, accept, chunks read with slice, file_done, receipt with the stored name", async () => {
  const r = urig();
  const data = bytes(100000);
  const reads: number[][] = [];
  r.files.upload([fake("report.bin", data, reads)]);
  assert.deepEqual(r.sent, [{ type: MESSAGE_TYPE.file_offer, body: { id: 1, name: "report.bin", size: 100000 } }]);
  await r.settle();
  assert.equal(reads.length, 0); // nothing is read before the accept
  r.accept(1);
  await r.settle();
  assert.deepEqual(reads, [[0, 32768], [32768, 65536], [65536, 98304], [98304, 100000]]);
  assert.deepEqual(r.chunks().map((s) => s.body), reads.map(([a, b]) => ({ id: 1, offset: a, data: data.slice(a, b) })));
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_done, body: { id: 1, sha256: sha(data) } });
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.bytes], ["finishing", 100000]);
  r.receipt(1, sha(data), "report (1).bin");
  assert.deepEqual(r.transfer(1), { id: 1, bytes: 100000, state: "done", name: "report (1).bin", dir: "up" });
});

test("an upload is paced on the window: at most 786432 bytes past the last accept", async () => {
  const r = urig();
  const data = bytes(2000000);
  const reads: number[][] = [];
  r.files.upload([fake("big.bin", data, reads)]);
  r.accept(1);
  await r.settle();
  assert.equal(r.chunks().length, 24); // 786432 bytes
  assert.equal(reads.length, 24); // no read ahead of the window
  r.accept(1, 262144);
  await r.settle();
  assert.equal(r.chunks().length, 32); // up to 262144 + 786432
  r.accept(1, 262144); // doesn't advance: ignored
  await r.settle();
  assert.equal(r.chunks().length, 32);
  r.accept(1, 1048576);
  await r.settle();
  r.accept(1, 1835008);
  await r.settle();
  assert.deepEqual(r.chunks().at(-1)?.body, { id: 1, offset: 1998848, data: data.slice(1998848) });
  assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_done, body: { id: 1, sha256: sha(data) } });
});

test("a progress file_accept going backwards or past the bytes sent, or a first one past 0, is sequence", async () => {
  for (const [n, offsets] of [["first accept at 5", [5]], ["backwards", [undefined, 262144, 32768]], ["past the bytes sent", [undefined, f.WINDOW + 1]]] as const) {
    const r = urig();
    r.files.upload([fake("big.bin", bytes(2 * f.WINDOW))]);
    for (const o of offsets) {
      assert.equal(r.sent.at(-1)?.type === MESSAGE_TYPE.file_cancel, false, n);
      r.accept(1, o);
      await r.settle();
    }
    assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_cancel, body: { id: 1, reason: "sequence" } }, n);
  }
});

test("an upload is paced on bufferedAmount: no chunk while it is 1 MiB or more", async () => {
  const r = urig();
  r.sock.bufferedAmount = f.MAX_BUFFERED;
  r.files.upload([fake("a.bin", bytes(100000))]);
  r.accept(1);
  await r.settle();
  assert.equal(r.chunks().length, 0);
  assert.equal(r.deferred.length, 1);
  r.deferred.shift()?.(); // still full: it waits again
  await r.settle();
  assert.deepEqual([r.chunks().length, r.deferred.length], [0, 1]);
  r.sock.bufferedAmount = f.MAX_BUFFERED - 1;
  r.deferred.shift()?.();
  await r.settle();
  assert.equal(r.chunks().length, 4);
  assert.equal(r.sent.at(-1)?.type, MESSAGE_TYPE.file_done);
});

test("a refused name and an over-cap size are reported with their rule and never sent", () => {
  const r = urig();
  const big = (size: number) => ({ name: "big.bin", size, slice: () => { throw new Error("read"); } });
  r.files.upload([fake("../x", bytes(3)), fake("CON.txt", bytes(3)), big(MAX_FILE_BYTES + 1), big(MAX_FILE_BYTES)]);
  assert.deepEqual(r.files.state().transfers.map((t) => [t.id, t.state, t.reason]),
    [[1, "failed", "bad_name"], [3, "failed", "bad_name"], [5, "failed", "too_large"], [7, "offered", undefined]]);
  assert.deepEqual(r.sent, [{ type: MESSAGE_TYPE.file_offer, body: { id: 7, name: "big.bin", size: MAX_FILE_BYTES } }]); // the cap itself is allowed
});

test("three files run in order, each after the previous one's receipt", async () => {
  const r = urig();
  const data = [bytes(10), bytes(40000), bytes(0)];
  r.files.upload([fake("a", data[0]), fake("b", data[1])]);
  r.files.upload([fake("c", data[2])]);
  for (const [i, id] of [1, 3, 5].entries()) {
    assert.deepEqual(r.sent.at(-1)?.body, { id, name: "abc"[i], size: data[i].length });
    assert.deepEqual(r.files.state().transfers.map((t) => t.state), ["done", "done", "done"].map((s, j) => (j < i ? s : j === i ? "offered" : "queued")));
    r.accept(id);
    await r.settle();
    assert.deepEqual(r.sent.at(-1), { type: MESSAGE_TYPE.file_done, body: { id, sha256: sha(data[i]) } });
    r.receipt(id, sha(data[i]), `stored-${"abc"[i]}`);
  }
  assert.deepEqual(r.files.state().transfers.map((t) => t.name), ["stored-a", "stored-b", "stored-c"]);
  assert.equal(r.sent.filter((s) => s.type === MESSAGE_TYPE.file_offer).length, 3);
});

test("a receipt with the wrong hash is bad_hash; reset() fails the upload in flight and stops its chunks", async () => {
  const r = urig();
  r.files.upload([fake("a", bytes(10)), fake("b", bytes(2 * f.WINDOW)), fake("c", bytes(1))]);
  r.accept(1);
  await r.settle();
  r.receipt(1, new Uint8Array(32), "a");
  assert.equal(r.sent.at(-2)?.type, MESSAGE_TYPE.file_done); // no file_cancel after the upload's own file_done
  assert.deepEqual(r.sent.at(-1)?.body, { id: 3, name: "b", size: 2 * f.WINDOW });
  r.accept(3);
  r.files.reset(); // with reads in flight
  await r.settle();
  assert.equal(r.chunks().filter((s) => s.body.id === 3).length, 0);
  assert.deepEqual(r.files.state().transfers.map((t) => [t.id, t.state, t.reason]), [[3, "failed", "connection lost"], [5, "queued", undefined]]);
});

// Upload failures: a mock socket, fake files and a fake clock.
const urig2 = () => {
  let now = 1000;
  const sent: { type: number; body: Record<string, unknown> }[] = [];
  const files = f.createFiles({
    send: (m) => sent.push({ type: decodeHeader(m).message_type, body: c.decode(m.subarray(HEADER_LEN)) as Record<string, unknown> }),
    now: () => now,
  });
  const transfer = (id: number) => files.state().transfers.find((t) => t.id === id);
  return { files, sent, transfer, advance: (ms: number) => { now += ms; files.tick(); } };
};

test("a file_cancel from the agent fails the upload with its reason and starts the next", () => {
  const r = urig2();
  r.files.upload([fake("a", bytes(10)), fake("b", bytes(10))]);
  r.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 1, reason: "exists" }));
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "exists"]);
  assert.deepEqual(r.sent.map((s) => s.type), [MESSAGE_TYPE.file_offer, MESSAGE_TYPE.file_offer]); // no cancel sent back
  assert.deepEqual(r.sent.at(-1)?.body, { id: 3, name: "b", size: 10 });
});

test("an upload with no message for 70 s fails as timeout, sends file_cancel and starts the next", () => {
  const r = urig2();
  r.files.upload([fake("a", bytes(10)), fake("b", bytes(10))]);
  r.advance(69000);
  assert.equal(r.transfer(1)?.state, "offered");
  r.files.receive(msg(MESSAGE_TYPE.file_accept, { id: 1 })); // a message restarts the clock
  r.advance(69000);
  assert.equal(r.transfer(1)?.state, "uploading");
  r.advance(1001);
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "timeout"]);
  assert.deepEqual(r.sent.at(-2), { type: MESSAGE_TYPE.file_cancel, body: { id: 1, reason: "timeout" } });
  assert.deepEqual(r.sent.at(-1)?.body, { id: 3, name: "b", size: 10 });
});

// After an upload's own file_done the page offers and sends no cancel.
const frig = () => {
  let now = 1000;
  const sent: { type: number; body: Record<string, unknown> }[] = [];
  const files = f.createFiles({
    send: (m) => sent.push({ type: decodeHeader(m).message_type, body: c.decode(m.subarray(HEADER_LEN)) as Record<string, unknown> }),
    now: () => now,
  });
  const transfer = (id: number) => files.state().transfers.find((t) => t.id === id);
  const cancels = () => sent.filter((s) => s.type === MESSAGE_TYPE.file_cancel);
  const settle = async () => { for (let i = 0; i < 5; i++) await new Promise((res) => setImmediate(res)); };
  const finishing = async (data = bytes(10)) => {
    files.upload([fake("a.txt", data)]);
    files.receive(msg(MESSAGE_TYPE.file_accept, { id: 1 }));
    await settle();
    return data;
  };
  return { files, sent, transfer, cancels, finishing, advance: (ms: number) => { now += ms; files.tick(); } };
};

test("after file_done the state is finishing, cancel sends nothing, the receipt gives done", async () => {
  const r = frig();
  const data = await r.finishing();
  assert.equal(r.sent.at(-1)?.type, MESSAGE_TYPE.file_done);
  assert.equal(r.transfer(1)?.state, "finishing");
  const n = r.sent.length;
  r.files.cancel(1);
  assert.equal(r.sent.length, n);
  assert.equal(r.transfer(1)?.state, "finishing");
  r.files.receive(msg(MESSAGE_TYPE.file_done, { id: 1, sha256: sha(data), name: "a.txt" }));
  assert.equal(r.transfer(1)?.state, "done");
  assert.equal(r.transfer(1)?.dir, "up");
});

test("a finishing upload that stalls for 70 s fails as timeout with no file_cancel", async () => {
  const r = frig();
  await r.finishing();
  r.advance(70001);
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "timeout"]);
  assert.equal(r.cancels().length, 0);
});

test("a receipt with a wrong hash while finishing fails bad_hash and sends no file_cancel", async () => {
  const r = frig();
  await r.finishing();
  r.files.receive(msg(MESSAGE_TYPE.file_done, { id: 1, sha256: new Uint8Array(32), name: "a.txt" }));
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "bad_hash"]);
  assert.equal(r.cancels().length, 0);
});

test("a receipt with no hash while finishing fails and sends no file_cancel", async () => {
  const r = frig();
  await r.finishing();
  r.files.receive(msg(MESSAGE_TYPE.file_done, { id: 1, name: "a.txt" }));
  assert.equal(r.transfer(1)?.state, "failed");
  assert.equal(r.cancels().length, 0);
});

test("a late out-of-range file_accept while finishing fails sequence and sends no file_cancel", async () => {
  const r = frig();
  await r.finishing();
  r.files.receive(msg(MESSAGE_TYPE.file_accept, { id: 1, offset: 999 }));
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "sequence"]);
  assert.equal(r.cancels().length, 0);
});

test("cancel(id) of an upload sends file_cancel cancelled and starts the next", () => {
  const r = urig2();
  r.files.upload([fake("a", bytes(10)), fake("b", bytes(10)), fake("c", bytes(10))]);
  r.files.cancel(5); // still queued: nothing to tell the server
  assert.deepEqual([r.transfer(5)?.state, r.transfer(5)?.reason], ["failed", "cancelled"]);
  assert.equal(r.sent.length, 1);
  r.files.cancel(1);
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "cancelled"]);
  assert.deepEqual(r.sent.at(-2), { type: MESSAGE_TYPE.file_cancel, body: { id: 1, reason: "cancelled" } });
  assert.deepEqual(r.sent.at(-1)?.body, { id: 3, name: "b", size: 10 });
});

test("reset() fails the upload in flight as connection lost and keeps the rest queued", () => {
  const r = urig2();
  r.files.upload([fake("a", bytes(10)), fake("b", bytes(10))]);
  r.files.reset();
  assert.deepEqual(r.files.state().transfers.map((t) => [t.id, t.state, t.reason]), [[1, "failed", "connection lost"], [3, "queued", undefined]]);
  assert.equal(r.sent.length, 1); // no cancel on a dead connection
});

test("a quota cancel keeps an integer retry_after_s in 1..3600 on an upload and on a download", () => {
  const r = urig();
  r.files.upload([fake("a", bytes(10))]);
  r.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 1, reason: "quota", retry_after_s: 754 }));
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason, r.transfer(1)?.retry_after_s], ["failed", "quota", 754]);
  const d = rig2();
  d.offer(2, 10);
  d.files.download(2);
  d.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 2, reason: "quota", retry_after_s: 754 }));
  assert.deepEqual([d.transfer(2)?.reason, d.transfer(2)?.retry_after_s], ["quota", 754]);
});

test("retry_after_s out of range, not an integer, a string, or on another reason is dropped", () => {
  const cases: [string, unknown][] = [["quota", 0], ["quota", 3601], ["quota", 1.5], ["quota", "9"], ["cancelled", 754]];
  for (const [reason, v] of cases) {
    const r = urig();
    r.files.upload([fake("a", bytes(10))]);
    r.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 1, reason, retry_after_s: v as number }));
    assert.equal(r.transfer(1)?.retry_after_s, undefined, `${reason} ${String(v)}`);
  }
});

test("a space_floor cancel fails the upload with that reason", () => {
  const r = urig();
  r.files.upload([fake("a", bytes(10))]);
  r.files.receive(msg(MESSAGE_TYPE.file_cancel, { id: 1, reason: "space_floor" }));
  assert.deepEqual([r.transfer(1)?.state, r.transfer(1)?.reason], ["failed", "space_floor"]);
});
