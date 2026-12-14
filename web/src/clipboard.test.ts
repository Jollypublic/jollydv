// Tests for clipboard.ts: `npm test`. Mock socket, fake clipboard.
import { test } from "node:test";
import assert from "node:assert/strict";
import { decode, encode } from "./cbor.ts";
import { decodeHeader, HEADER_LEN, FLAG_CBOR, validateHeader } from "./proto.ts";
import * as c from "./clipboard.ts";
import { CHANNEL, MAX_CLIPBOARD_BYTES, MESSAGE_TYPE } from "./protocol_constants.ts";
import { attachKeyboard } from "./keyboard.ts";

const parse = (m: Uint8Array) => {
  const h = decodeHeader(m);
  validateHeader(h, "c2s");
  return { h, body: h.flags & FLAG_CBOR ? (decode(m.subarray(HEADER_LEN)) as Record<string, any>) : m.subarray(HEADER_LEN) };
};
const msg = (type: number, v: Record<string, any>) => {
  const body = encode(v);
  const b = new Uint8Array(HEADER_LEN + body.length);
  b[0] = 4;
  new DataView(b.buffer).setUint16(1, type, true);
  b[3] = FLAG_CBOR;
  new DataView(b.buffer).setUint32(4, body.length, true);
  b.set(body, HEADER_LEN);
  return b;
};
const setup = () => {
  const sent: Uint8Array[] = [];
  const written: string[] = [];
  const cb = c.createClipboard((m) => sent.push(m), { writeText: async (t) => void written.push(t) });
  return { sent, written, cb };
};
const MIME = "text/plain;charset=utf-8";
const enc = (s: string) => new TextEncoder().encode(s);

test("remote offer is requested at once; data is written inside the Ctrl+C activation", async () => {
  const { sent, written, cb } = setup();
  cb.onKeydown({ code: "KeyC", ctrlKey: true });
  cb.receive(msg(MESSAGE_TYPE.clipboard_offer, { id: 2, mime: ["image/png", MIME], size: 5 }));
  assert.equal(sent.length, 1);
  const r = parse(sent[0]);
  assert.equal(r.h.message_type, MESSAGE_TYPE.clipboard_request);
  assert.deepEqual(r.body, { id: 2, mime: MIME });
  cb.receive(msg(MESSAGE_TYPE.clipboard_data, { id: 2, offset: 0, last: false, data: enc("he") }));
  cb.receive(msg(MESSAGE_TYPE.clipboard_data, { id: 2, offset: 2, last: true, data: enc("llo") }));
  assert.deepEqual(written, ["hello"]);
  assert.equal(cb.text, "hello");
});

test("without Ctrl+C the text is kept for the next copy event", () => {
  const { written, cb } = setup();
  cb.receive(msg(MESSAGE_TYPE.clipboard_offer, { id: 2, mime: [MIME], size: 2 }));
  cb.receive(msg(MESSAGE_TYPE.clipboard_data, { id: 2, offset: 0, last: true, data: enc("hi") }));
  assert.deepEqual(written, []);
  let set: [string, string] | undefined;
  let prevented = false;
  cb.onCopy({ clipboardData: { setData: (t, d) => (set = [t, d]) }, preventDefault: () => (prevented = true) });
  assert.deepEqual(set, ["text/plain", "hi"]);
  assert.ok(prevented);
});

test("non-text offers, bad ids, bad offsets and oversize offers are ignored", () => {
  const { sent, cb } = setup();
  cb.receive(msg(MESSAGE_TYPE.clipboard_offer, { id: 2, mime: ["image/png"], size: 5 }));
  cb.receive(msg(MESSAGE_TYPE.clipboard_offer, { id: 4, mime: [MIME], size: MAX_CLIPBOARD_BYTES + 1 }));
  assert.equal(sent.length, 0);
  cb.receive(msg(MESSAGE_TYPE.clipboard_offer, { id: 6, mime: [MIME], size: 4 }));
  cb.receive(msg(MESSAGE_TYPE.clipboard_data, { id: 8, offset: 0, last: true, data: enc("abcd") })); // wrong id
  cb.receive(msg(MESSAGE_TYPE.clipboard_data, { id: 6, offset: 1, last: true, data: enc("abcd") })); // out of sequence
  assert.equal(cb.text, undefined);
});

// ADR-004 Amendment 1: the last chunk carries `paste: true`; the page sends no Ctrl+V of its own.
test("a three-chunk paste sends the offer and data, marks only the last chunk, and sends no key", () => {
  const { sent, cb } = setup();
  const text = "x".repeat(2 * 32768 + 10);
  let prevented = false;
  cb.onPaste({ clipboardData: { getData: (t) => (t === "text/plain" ? text : "") }, preventDefault: () => (prevented = true) });
  assert.ok(prevented);
  const p = sent.map(parse);
  assert.equal(p.length, 4); // the offer and three chunks, no `key` message
  assert.equal(p[0].h.message_type, MESSAGE_TYPE.clipboard_offer);
  assert.equal(p[0].body.id % 2, 1);
  assert.deepEqual(p[0].body.mime, [MIME]);
  assert.equal(p[0].body.size, text.length);
  assert.ok(p.slice(1).every((d) => d.h.message_type === MESSAGE_TYPE.clipboard_data));
  assert.deepEqual([p[1].body.offset, p[1].body.last, p[1].body.data.length, "paste" in p[1].body], [0, false, 32768, false]);
  assert.deepEqual([p[2].body.offset, p[2].body.last, p[2].body.data.length, "paste" in p[2].body], [32768, false, 32768, false]);
  assert.deepEqual([p[3].body.offset, p[3].body.last, p[3].body.data.length, p[3].body.paste], [65536, true, 10, true]);
  // the next paste uses the next odd id
  cb.onPaste({ clipboardData: { getData: () => "a" }, preventDefault() {} });
  assert.equal(parse(sent[4]).body.id, 3);
});

test("a small paste sends the offer and one chunk with paste: true, and no key message", () => {
  const { sent, cb } = setup();
  cb.onPaste({ clipboardData: { getData: () => "hi" }, preventDefault() {} });
  const p = sent.map(parse);
  assert.deepEqual(p.map((m) => m.h.message_type), [MESSAGE_TYPE.clipboard_offer, MESSAGE_TYPE.clipboard_data]);
  assert.deepEqual([p[1].body.last, p[1].body.paste], [true, true]);
});

// Cmd+V with the real keyboard module, which sends Cmd as MetaLeft.
const withKeyboard = () => {
  const t = new EventTarget();
  const sent: Uint8Array[] = [];
  const kb = attachKeyboard(t, (m) => sent.push(m), { skip: (e) => c.skipForClipboard(e as unknown as c.ClipKey) });
  const cb = c.createClipboard((m) => sent.push(m), { writeText: async () => {} }, Date.now, kb.releaseHeld);
  const keys = () => sent.map(parse).filter((p) => p.h.message_type === 0x0300).map((p) => {
    const b = p.body as Uint8Array;
    return [new TextDecoder().decode(b.subarray(5)), b[2] === 1];
  });
  const key = (type: string, code: string, meta = false) =>
    Object.assign(new Event(type, { cancelable: true }), { code, metaKey: meta, getModifierState: (m: string) => meta && m === "Meta" });
  const paste = () => cb.onPaste({ clipboardData: { getData: () => "hi" }, preventDefault() {} });
  return { t, sent, keys, key, paste };
};

test("a Cmd+V paste sends Ctrl down, Meta up and Ctrl up before the offer; the Cmd key-up sends nothing", () => {
  const { t, sent, keys, key, paste } = withKeyboard();
  t.dispatchEvent(key("keydown", "MetaLeft", true));
  const v = key("keydown", "KeyV", true);
  t.dispatchEvent(v);
  assert.equal(v.defaultPrevented, false); // left to the browser, which fires `paste`
  paste();
  const z = key("keydown", "KeyZ", true);
  t.dispatchEvent(z);
  assert.equal(z.defaultPrevented, true); // no `z` typed, no browser undo
  const v2 = key("keydown", "KeyV", true);
  t.dispatchEvent(v2);
  assert.equal(v2.defaultPrevented, false); // the second Cmd+V still raises the paste path
  t.dispatchEvent(key("keyup", "MetaLeft"));
  assert.deepEqual(keys(), [["MetaLeft", true], ["ControlLeft", true], ["MetaLeft", false], ["ControlLeft", false]]);
  assert.deepEqual(sent.map((m) => parse(m).h.message_type), [0x0300, 0x0300, 0x0300, 0x0300, MESSAGE_TYPE.clipboard_offer, MESSAGE_TYPE.clipboard_data]);
});

test("a paste with no Meta held sends no key message", () => {
  const { sent, keys, paste } = withKeyboard();
  paste();
  assert.deepEqual(keys(), []);
  assert.deepEqual(sent.map((m) => parse(m).h.message_type), [MESSAGE_TYPE.clipboard_offer, MESSAGE_TYPE.clipboard_data]);
});

test("empty paste sends nothing; Ctrl+V is left to the browser", () => {
  const { sent, cb } = setup();
  cb.onPaste({ clipboardData: { getData: () => "" }, preventDefault() {} });
  assert.equal(sent.length, 0);
  assert.ok(c.skipForClipboard({ code: "KeyV", ctrlKey: true } as any));
  assert.ok(!c.skipForClipboard({ code: "KeyC", ctrlKey: true } as any));
});

// Large pastes are paced under jdvd's 50 clipboard messages a second, and on `bufferedAmount`.
const paced = (t: { mock: { timers: { enable(o: object): void } } }) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 0 });
  const sock = { bufferedAmount: 0 };
  const log: { at: number; p: ReturnType<typeof parse> }[] = [];
  const cb = c.createClipboard((m) => log.push({ at: Date.now(), p: parse(m) }), { writeText: async () => {} },
    () => Date.now(), () => {}, { buffered: () => sock.bufferedAmount });
  const paste = (s: string) => cb.onPaste({ clipboardData: { getData: () => s }, preventDefault() {} });
  const clip = () => log.filter((l) => l.p.h.channel === CHANNEL.clipboard);
  const keys = () => log.filter((l) => l.p.h.message_type === 0x0300);
  return { sock, log, cb, paste, clip, keys };
};
const MB4 = 4 << 20;

const marked = (r: ReturnType<typeof paced>) => r.clip().filter((l) => "paste" in l.p.body);

test("a 4 MB paste never sends more than 40 clipboard messages in any second; every chunk in order, the last marked", (t) => {
  const r = paced(t);
  r.paste("y".repeat(MB4));
  assert.equal(r.clip().length, c.PER_SECOND); // the first second's budget at once
  for (let i = 0; i < 100 && marked(r).length === 0; i++) t.mock.timers.tick(100);
  const cl = r.clip();
  assert.equal(cl.length, 1 + MB4 / c.CHUNK);
  for (let i = 0; i + c.PER_SECOND < cl.length; i++) assert.ok(cl[i + c.PER_SECOND].at - cl[i].at >= 1000, `41 within a second at ${i}`);
  assert.equal(cl[0].p.h.message_type, MESSAGE_TYPE.clipboard_offer);
  cl.slice(1).forEach((l, i) => {
    assert.equal(l.p.h.message_type, MESSAGE_TYPE.clipboard_data);
    assert.equal(l.p.body.offset, i * c.CHUNK);
    assert.equal(l.p.body.last, i === MB4 / c.CHUNK - 1);
  });
  assert.deepEqual(marked(r), [cl[cl.length - 1]]);
  assert.equal(cl[cl.length - 1].p.body.paste, true);
  assert.equal(r.keys().length, 0);
});

test("a high bufferedAmount pauses a paste's chunks until it drops", (t) => {
  const r = paced(t);
  r.sock.bufferedAmount = 1048576; // files.ts's MAX_BUFFERED
  r.paste("z".repeat(3 * c.CHUNK));
  assert.equal(r.clip().length, 1); // the offer only
  t.mock.timers.tick(5000);
  assert.equal(r.clip().length, 1);
  assert.equal(marked(r).length, 0);
  r.sock.bufferedAmount = 1048575;
  t.mock.timers.tick(20);
  assert.equal(r.clip().length, 4);
  assert.equal(marked(r).length, 1);
  assert.equal(r.keys().length, 0);
});

test("a second paste during one sends no more of the first's chunks and no marked chunk for it", (t) => {
  const r = paced(t);
  r.paste("y".repeat(MB4));
  const first = r.clip().length;
  r.paste("b".repeat(c.CHUNK + 1));
  for (let i = 0; i < 100; i++) t.mock.timers.tick(100);
  const cl = r.clip().slice(first);
  assert.deepEqual(cl.map((l) => [l.p.h.message_type, l.p.body.id]), [[MESSAGE_TYPE.clipboard_offer, 3], [MESSAGE_TYPE.clipboard_data, 3], [MESSAGE_TYPE.clipboard_data, 3]]);
  assert.equal(cl[2].p.body.last, true);
  assert.deepEqual(marked(r).map((l) => [l.p.body.id, l.p.body.paste]), [[3, true]]); // none for the first
  assert.equal(r.keys().length, 0);
});

test("a small paste is sent at once, unchanged", (t) => {
  const r = paced(t);
  r.paste("x".repeat(c.CHUNK + 10));
  assert.deepEqual(r.log.map((l) => l.p.h.message_type), [MESSAGE_TYPE.clipboard_offer, MESSAGE_TYPE.clipboard_data, MESSAGE_TYPE.clipboard_data]);
  assert.ok(r.log.every((l) => l.at === 0));
});

// The paste gate reads the last console_state's `desktop` alone.
const gated = (state: { desktop: string } | null) => {
  const sent: Uint8Array[] = [];
  let notices = 0;
  const cb = c.createClipboard((m) => sent.push(m), { writeText: async () => {} }, Date.now, () => 0, {
    consoleState: () => state as any, onPasteBlocked: () => void notices++,
  });
  const paste = (t: string) => cb.onPaste({ clipboardData: { getData: () => t }, preventDefault: () => {} });
  return { sent, cb, paste, notices: () => notices };
};

for (const d of ["secure", "screensaver", "other"]) {
  test(`a_paste_on_a_secure_desktop_sends_no_clipboard_message (${d})`, () => {
    const g = gated({ desktop: d });
    g.paste("hello");
    assert.equal(g.sent.length, 0);
  });
  test(`the_notice_is_shown_for_that_paste (${d})`, () => {
    const g = gated({ desktop: d });
    g.paste("hello");
    assert.equal(g.notices(), 1);
  });
}

test("a_paste_on_default_is_unchanged", () => {
  const g = gated({ desktop: "default" });
  g.paste("hello");
  assert.equal(g.sent.length, 2);
  assert.equal(g.notices(), 0);
});

test("a_paste_with_no_state_is_unchanged", () => {
  const g = gated(null);
  g.paste("hello");
  assert.equal(g.sent.length, 2);
  assert.equal(g.notices(), 0);
});

// A locked console holds the paste back too (protocol §4, #1828).
test("a_paste_on_a_locked_default_sends_no_clipboard_message", () => {
  const g = gated({ desktop: "default", locked: true } as any);
  g.paste("hello");
  assert.equal(g.sent.length, 0);
});

test("the_notice_is_shown_for_that_paste", () => {
  const g = gated({ desktop: "default", locked: true } as any);
  g.paste("hello");
  assert.equal(g.notices(), 1);
});
