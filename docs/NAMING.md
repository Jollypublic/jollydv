# JollyDV naming

This page sets the rules for names in JollyDV: crates, modules, files, types, functions, wire names and the words
the docs use. It holds the rules, a glossary of the canonical terms, and the patterns that repeat on purpose.

## Why the rules exist

Most readers find their way through the code with a text search. A name is good when one search finds one concept,
in every layer: the spec, the Rust code, the web client and the docs. A word that names two things buries each among
the other's hits, and two words for one thing hide half of it. The rules below keep each concept under one term.

Parts of the tree still use terms that the glossary replaces. They are renamed in changes of their own. New code
uses the terms on this page. When a change needs a name this page lacks, choose one that follows the rules, and add
it to the glossary in the same change if it is a new term.

## The rules

| # | Rule |
|---|---|
| R1 | **One concept, one term.** No bare word names two things. The test: a whole-word search for the term over `crates/`, `web/`, `spec/` and `docs/` finds one concept. |
| R2 | **The same term in every layer.** The spec's name, the Rust item, the TypeScript item and the docs' word match: `frame_ack` in the spec and the web client, `FrameAck` in Rust. |
| R3 | **A file is named for its main item.** `web/src/lock_hint.ts` exports `createLockHint`. |
| R4 | **Parallel layout.** Platform code lives in directories named linux and windows, or under the name of its technology (`x11`, `dxgi`). No `win_` prefixes. |
| R5 | **No ad hoc abbreviations.** These are allowed: `ws`, `wt`, `tls`, `pam`, `sas`, `vdd`, `scm`, `dxgi`, `x11`, `cbor`, `bgra`, `id`, `seq`, `ack`, `max`, `min`, and the unit suffixes of R6. These are spelled out: `connection`, `message`, `clipboard`, `control_socket`, `protocol`. |
| R6 | **Numbers carry their unit:** `_us`, `_ms`, `_s`, `_bps`, `_per_s`. A `Duration` needs none. |
| R7 | **Role suffixes.** `*Request` and `*Reply` for the control socket; `*Error`; `*Config`; `*Plan`, made by a function named `decide`; `*Relay` for what `jdvd` passes between the client and the agent; `*Bridge` for what the agent connects between the protocol and the OS. |
| R8 | **One definition, one path.** No glob re-exports, and at most one `pub use` hop. Protocol numbers (message types and channel numbers) are defined once, in `jdv-proto`, and used from there by path. |
| R9 | **A public item cites the public spec section it implements,** as `crates/jdvd/src/tokens.rs` cites `spec/protocol.md` §3. |
| R10 | **Seams.** A trait's real implementations are `Win32<Trait>` and `X11<Trait>`, and its test implementation is `Fake<Trait>`. |
| R11 | **A function that returns `bool` reads as a statement,** as `is_core_channel` does. A verb that returns `bool`, such as `count`, `take` or `feed`, is renamed or returns an enum. |
| R12 | **Long tests sit in a sibling file.** Once a module has more than 300 lines of tests, they move beside it: the tests of foo.rs go in foo/tests.rs. |

Everything else follows the usual conventions of each language:

- Rust follows the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/naming.html): its casing, the
  `as_`, `to_` and `into_` conversions, and no `get_` prefix.
- TypeScript files are snake_case, types are UpperCamelCase and values are lowerCamelCase.
- Wire keys are written exactly as `spec/` writes them, in every language.
- Shell scripts are named as kebab-case verbs, as `build-deb.sh` is.

## Glossary

Each term has one meaning. The last column lists the words that the term replaces, so a search for an old word
leads here.

| Term | Meaning | Replaces |
|---|---|---|
| desktop session, session | a user's running desktop; it outlives connections | "session" for a connection |
| connection | one client's link to `jdvd` | `jdv_transport::Session`, the web client's `Session`, `conn` |
| transport | how a connection is carried: WebSocket or WebTransport | the web client's `Wire` |
| message header | the 8-byte prefix of every message | "frame" for the header |
| video frame / captured frame | an encoded picture / raw BGRA from capture | bare `Frame` |
| tile | a lossless 64×64 refinement block | — |
| region / damage rect / pixel rect | a rectangle on the wire (u16) / a change that capture found (u16) / grid arithmetic (u32) | bare `Rect` |
| control channel | channel 0 | `ctl` as an alias |
| control socket | the root-only socket the `jdv` CLI uses | `ctl`, `jdvd`'s `control.rs` |
| local channel | the socketpair between `jdvd` and the agent | `local` |
| agent / session worker | the unprivileged process of each session / the root helper of each session on Linux | bare "worker" |
| sign-in | the password step | login, signin; "logon" only in Win32 calls |
| auth | the token step on a connection | — |
| logind session | the systemd-logind session | "login session" |
| relay / bridge | `jdvd` passes a message on / the agent connects it to the OS | — |
| rate window / line throttle / failure budget | messages a second / log lines in a period / sign-in failures | `Rate`, `Limiter`, `Budget`, `Tally` |
| bitrate control | the encoder's target bitrate | the agent's `rate` |
| monitor / display | an output the protocol names (`monitor_id`) / the Windows virtual display | — |
| monotonic clock / clock sync | the time source / the message that matches the client's clock to the server's | bare `Clock` |
| console lock / sign-in reset | the Windows lock flag / clearing a failure budget | `unlock` for the budget |
| token method / hash method | in `tokens.rs`, a method such as `open_hash` takes a token's SHA-256 hash, which is all the store keeps, and its twin `open` takes the token itself | — |
| `jdv-platform-win-setup` | the crate that builds the Windows installer, `jdv-setup.exe`; the crate keeps its name | — |
| `jdv` / JollyDV | the code prefix / the product in prose | `JDV` as a word |

The `jdv` prefix stays on crates, binaries, paths, environment variables and the PAM service.

## Patterns that repeat on purpose

These patterns are written out more than once, and are not shared code. Sharing them would add indirection without
removing a way for the copies to disagree. Each is described once here, so a reader knows the repetition is meant.

- **Seams.** In the Windows crates, a trait comes with its `Win32<Trait>` and its `Fake<Trait>`. The repetition is
  the design: the fake lets a test drive the logic without the OS, and R10 makes each pair searchable.
- **Plans and `decide`.** A file named for a plan, such as `crates/jdv-platform-win/src/sas_plan.rs`, holds a pure
  function `decide` that makes the decision. The OS calls that carry it out live elsewhere.
- **"No I/O, the caller passes `now`".** The relays, limiters and budgets take the current time as an argument and do
  no I/O, so a test drives them with any clock. Their module comment says so.
- **The agent's bridges.** The audio, clipboard and file bridges each run a thread with bounded channels. Their
  commands and results differ, so they share no code.
- **The poison-tolerant lock.** A mutex is locked with `lock().unwrap_or_else(PoisonError::into_inner)`, a
  standard-library idiom. A helper would need a crate that every crate depends on.
- **Token and hash methods.** The methods of `tokens.rs` come in pairs, by token and by hash (see the glossary). They
  sit in one file, so a generic would cost more than it saves.
