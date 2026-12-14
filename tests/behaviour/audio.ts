// The `audio` test's pure parts: the shell lines it types into xfce4-terminal and
// `judge`, its verdict on the samples of `window.__jdv.audio` it polls every 100 ms. The test needs `python3` and
// `paplay` (pulseaudio-utils) in the session.

/** One poll: the phase it fell in, the hook's `played` and `level`, and the Sound control's `aria-pressed`.
 *  `tone`: the first tone, Sound on; `muted`: the tone played again after Sound was switched off; `unmuted`:
 *  that same tone, after Sound was switched back on (the proof that the muted phase had a tone to silence). */
export type Phase = "tone" | "muted" | "unmuted";
export type AudioSample = { phase: Phase; played: number; level: number; pressed: string | null };

export const MIN_PLAYED = 200; // of the tone's 250 packets
export const MIN_LEVEL = 0.05;
export const MAX_MUTED = 0.005;
export const MIN_AGAIN = 25; // half a second of the tone, heard again once Sound is back on

/** Writes a 5 s, 440 Hz, amplitude 0.25, 48 kHz stereo 16-bit WAV to a new temp file `$f` and plays it. */
export const toneLine = () => "f=$(mktemp --suffix=.wav) && python3 -c \"import math,struct,sys,wave;" +
  "w=wave.open(sys.argv[1],'wb');w.setnchannels(2);w.setsampwidth(2);w.setframerate(48000);" +
  "w.writeframes(b''.join(struct.pack('<hh',v,v) for v in (round(0.25*32767*math.sin(2*math.pi*440*i/48000)) " +
  "for i in range(240000))));w.close()\" \"$f\" && paplay \"$f\"";
/** Plays the same file again: no generation delay, so the tone starts as the line runs. */
export const REPLAY_LINE = 'paplay "$f"';
export const CLEANUP_LINE = 'rm -f "$f"; exit';

/** One keyboard action: `keyboard.type` of a run that needs no Shift, or `keyboard.press` of a Shift chord. */
export type Stroke = { type: string } | { press: string };
/** The US layout's shifted characters and their keys: `keyboard.type` sends these with no Shift, and the page sends
 *  each key's physical position (keyboard.ts), so the shell would get the unshifted character. */
const SHIFTED: Record<string, string> = {
  "~": "Backquote", "!": "Digit1", "@": "Digit2", "#": "Digit3", "$": "Digit4", "%": "Digit5", "^": "Digit6",
  "&": "Digit7", "*": "Digit8", "(": "Digit9", ")": "Digit0", "_": "Minus", "+": "Equal", "{": "BracketLeft",
  "}": "BracketRight", "|": "Backslash", ":": "Semicolon", '"': "Quote", "<": "Comma", ">": "Period", "?": "Slash",
};

/** `text` as keyboard actions on a US layout: runs typed as they are, each shifted character as Shift and its key. */
export function strokes(text: string): Stroke[] {
  const out: Stroke[] = [];
  for (const c of text) {
    const key = SHIFTED[c] ?? (/^[A-Z]$/.test(c) ? `Key${c}` : undefined);
    const last = out.at(-1);
    if (key) out.push({ press: `Shift+${key}` });
    else if (last && "type" in last) last.type += c;
    else out.push({ type: c });
  }
  return out;
}

const grew = (s: AudioSample[]) => s.length ? Math.max(...s.map((x) => x.played)) - s[0].played : 0;
const peak = (s: AudioSample[]) => Math.max(0, ...s.map((x) => x.level));

/** The first condition the samples fail, or null when they pass. */
export function judge(samples: AudioSample[]): string | null {
  const of = (p: Phase) => samples.filter((x) => x.phase === p);
  const tone = of("tone"), muted = of("muted"), again = of("unmuted");
  if (!tone.length) return "no sample during the tone";
  if (grew(tone) < MIN_PLAYED) return `played grew by ${grew(tone)} during the tone, wanted at least ${MIN_PLAYED}`;
  if (peak(tone) < MIN_LEVEL) return `level peaked at ${peak(tone).toFixed(3)} during the tone, wanted at least ${MIN_LEVEL}`;
  if (!muted.length) return "no sample after Sound was switched off";
  const on = muted.find((x) => x.pressed !== "false");
  if (on) return `Sound reads aria-pressed ${on.pressed} after it was switched off, wanted false`;
  if (peak(muted) >= MAX_MUTED) return `level ${peak(muted).toFixed(3)} after Sound was switched off, wanted under ${MAX_MUTED}`;
  const played = muted.map((x) => x.played);
  const moved = Math.max(...played) - Math.min(...played);
  if (moved) return `played changed by ${moved} after Sound was switched off, wanted unchanged`;
  if (grew(again) < MIN_AGAIN || peak(again) < MIN_LEVEL) {
    return `the replayed tone was not heard after Sound was switched back on (played grew by ${grew(again)}, ` +
      `level peaked at ${peak(again).toFixed(3)})`;
  }
  return null;
}
