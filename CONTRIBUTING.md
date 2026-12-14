# Contributing to JollyDV

Thank you for helping. This page says how to build JollyDV, which checks a change must pass, and the rules a change
follows. For how the parts fit together, read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) first.

## Prerequisites

You need an Ubuntu 24.04 machine and these tools:

- the Rust toolchain at 1.99.1, with `clippy` and `rustfmt`. That is the version CI pins and the minimum supported Rust
  version (`rust-version` in `Cargo.toml`);
- Node 22;
- `cargo-deny`, `shellcheck` and `jq` for the checks below;
- for the Windows check, the package `gcc-mingw-w64-x86-64` and the Rust target that
  `rustup target add x86_64-pc-windows-gnu` adds;
- the system packages `libvpx-dev`, `libclang-dev`, `pkg-config`, `xauth`, `libpulse-dev` and `cmake`:

```sh
sudo apt-get install -y libvpx-dev libclang-dev pkg-config xauth libpulse-dev cmake
```

## Building

Build the Rust workspace, then the web client:

```sh
cargo build --workspace
cd web
npm ci
npm run build
```

## The checks CI runs

Pull requests go to the `develop` branch. CI selects what to run from the paths a change touches (the map is
`.github/ci-areas`): a documentation-only change gets a green `ci` check with the heavy suites skipped, and a change
to the workflows, the toolchain, the lock file or a path the map does not know runs everything. `ci` is the check
that gathers the rest. A change must pass the checks of the areas it touches before review. To run them yourself, use
these from the repository root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p jdv-agent --features tiles-off --locked
cargo clippy -p jdvd --all-targets --features no-sign-in --locked -- -D warnings
cargo test -p jdvd --features no-sign-in --locked
cargo clippy -p jdv-transport --all-targets --features webtransport --locked -- -D warnings
cargo test -p jdv-transport --features webtransport --locked
cargo clippy -p jdvd --all-targets --features webtransport --locked -- -D warnings
cargo test -p jdvd --features webtransport --locked
cargo deny check
git ls-files -z '*.sh' | xargs -0 -r shellcheck -S warning
git ls-files -z '*.json' | xargs -0 -r -n1 jq -e . > /dev/null
```

WebTransport is behind the Cargo feature `webtransport` of `jdv-transport` and `jdvd`, which is off by default: the
packages and the release build leave it out, so the workspace commands above don't build it and the four
`--features webtransport` lines do.

The web client builds and tests in its own directory, and the behaviour suite's unit tests run in theirs:

```sh
cd web
npm ci --ignore-scripts
npm run build
npm test
npm audit --omit=dev --audit-level=low
cd ../tests/behaviour
npm run unit
```

The scripts in `.github/scripts/` that decide what CI does have their own tests, run as `.github/scripts/<name>.sh
test`: `changes.sh` (the area map), `release-tag.sh` and `promotion.sh`. CI also runs `.github/scripts/identifiers.sh`
over the whole tree, which finds account IDs, IP addresses, e-mail addresses and the like. Run it before you push.

### The workflows

| Workflow | What it does |
|---|---|
| `ci` | The aggregate check, `ci`: the jobs for the areas a change touches, and a nightly run of every area. |
| `package` | Builds and lints the `.deb`, installs it in a container, then tests the upgrade from the newest earlier release, and from v0.1.0 through the transitional package where the repository has that tag. |
| `fuzz` | Fuzzes the protocol, only when `crates/jdv-proto/` changes. |
| `windows` | The Windows build with the MSVC toolchain, on a pinned `windows-2025` runner, and the installer's round trip: a zip packed as a release packs it, installed, upgraded and uninstalled on the runner. |
| `release` | Builds the release assets from a version tag, and checks the version and the tag. |
| `repeat` | Runs the Rust test suite three times each night. A test that fails in one run and passes in another is a defect. |
| `audit` | Checks the dependencies for advisories every day. |
| `secrets` | Scans each change with gitleaks, and the repository every night. |
| `promotion` | Refuses a pull request to `main` unless it comes from `develop`. |

CI also checks the Windows build (`cargo check`, and `cargo clippy` on the crates that are clean there, for the
`x86_64-pc-windows-gnu` target), fails on a high or critical advisory in the web client's development dependencies
unless `web/audit-high.mjs` lists it with a reason, and counts a pull request's changed lines: at most 400, not
counting documentation and lock files, or lines that git marks as moved (moving code to another file, or
re-indenting it, counts only what the move changes); a promotion from `develop` to `main` is not counted, since each
of its changes was counted in its own pull request. The H.264 tests run when `JDV_OPENH264_LIB` names an OpenH264 library, as in
CI; without it they skip.

## Building the package

`crates/jdv-platform-linux/deb/build-deb.sh` builds the `.deb`. With `--src` it builds the Rust binaries and the web
client from a source tree, then packs them:

```sh
crates/jdv-platform-linux/deb/build-deb.sh --src . --sha <commit hash> --out <output directory>
```

`--sha` takes 7 to 40 hex digits. `--src` cannot be combined with `--bin-dir`, `--web-dir` or `--notices`. It builds
with cargo's release profile, so the Rust toolchain, Node and the system packages from "Prerequisites" must be installed. The
script also needs `dpkg-dev` and `python3` (it generates the package's notices with `notices.py`), and `lintian` to
lint the result with `deb/lint-deb.sh`. The container install and upgrade tests (`deb/run-install-test.sh` and
`deb/run-upgrade-test.sh`) need Docker.

To build a release package, add `--release VERSION`. The version must equal the workspace version in `Cargo.toml`, and
the script refuses any other.

## Rules for a change

- **Licence.** JollyDV is licensed under Apache-2.0. Your change comes under the same licence (see [LICENSE](LICENSE)).
- **Upstream code.** You may reuse code only if it is under MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC or Zlib.
  MPL-2.0 is allowed as an unmodified dependency only. No GPL, AGPL or LGPL code is copied into the tree. Keep the
  file's licence header and add an entry to [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md).
- **Dependencies.** Add permissively licensed dependencies through Cargo or npm only. `cargo-deny`'s allow-list in
  `deny.toml` decides what passes.
- **`unsafe`.** Only in the capture, input and platform crates and in `third_party/`. Every `unsafe` block carries a
  `// SAFETY:` comment.
- **Tests first.** Write the failing test, then the code that passes it.
- **Names.** Name things as [docs/NAMING.md](docs/NAMING.md) says, and use its glossary's terms.
- **Small changes.** Keep a change small enough to review in one sitting. Split a large one.
- **No secrets.** Never put a credential, token, account ID, instance ID or IP address in the tree.
- **Nothing from proprietary products.** No code, traffic captures or SDK material from any proprietary
  remote-desktop product.

## Reporting a security problem

Do not open a public issue. Use GitHub's private vulnerability reporting: on the repository page, open the
Security tab and choose "Report a vulnerability".

## Contributions

Contributions come under the Developer Certificate of Origin, with a `Signed-off-by` line on each commit
(`git commit -s` adds it). There is no CLA. The text of the DCO 1.1 is at <https://developercertificate.org/>.

The maintainer's own commits carry no `Signed-off-by` line: they end with the one `Assisted-by:` trailer. The DCO is
how outside contributors certify their work, so every commit from outside the project still needs the sign-off.

> By contributing you certify the Developer Certificate of Origin 1.1 (add "Signed-off-by"). You also confirm that
> your contribution does not use or derive from the source code, binaries, internal files, SDKs or confidential
> information of any proprietary remote-desktop product, and that no confidentiality or employment obligation
> prevents you from contributing it. AI-assisted contributions are welcome if you disclose the tool in an
> "Assisted-by:" trailer, have reviewed and tested the code yourself, and have not supplied third-party proprietary
> code to the tool.
