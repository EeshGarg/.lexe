# Changelog

All notable changes to `.lexe` are recorded here (format: *Keep a Changelog*).
Versioning follows [docs/ALPHA.md](docs/ALPHA.md): the **runtime** version is a
distinct axis from the **package format** (`0.1`, FORMAT-0.1) and the **Tux32**
baseline (`tux32-core-1`). Dates are UTC.

## [Unreleased] — Uninstall and purge, and evidence that can reject itself

### Changed — the double-click experience
- **Opening a `.lexe` opens a focused installer window, not the console.**
  Icon, name and publisher up top; the trust state in a sentence; what the app
  can and cannot do on this computer (from its permissions and the probed
  sandbox — never a claim the runtime does not enforce); the action pinned at
  the bottom; everything technical under Details.
- **Installing and opening are no longer confused.** An app whose version is
  already installed offers **Open** (Reinstall secondary) instead of Install;
  an older installed version offers **Update**; a newer one **Downgrade**
  behind its own consent. A launch reference starts the app and gets out of
  the way.
- **Updates that ask for new permissions, and downgrades, now work from the
  GUI.** It passed neither consent to the installer, so both failed at the end;
  each is now an explicit checkbox naming exactly what is being allowed.
- A package that fails verification shows a plain-language reason and none of
  its own claims (name as heading, capabilities) as fact.
- Console: your applications on Home with icons and one-click **Open**;
  "last opened 5 minutes ago" instead of ISO timestamps; one card style; the
  application page leads with its icon and Open. Dropping `.lexe` files on any
  window opens them (the README promised this; the current frontend had lost it).
- The uninstall button names what it does: "Uninstall…" for the safe choice,
  and a red "Purge everything…" only when you have chosen to delete your data
  (both read "Remove…" in one style before). Settings show choices by name
  ("Follow system", "When I ask") instead of their stored tokens, and the
  application page's section list uses the same accent-bar selection as the
  navigation pane instead of GTK's solid fill.

### Security — launch references (FORMAT-0.1 §9.8.1)
- **A launch reference made on another machine is refused everywhere, not only
  by `lexe open`.** `lexe verify` printed "verification: OK" for one (now:
  "REFUSED HERE", exit 7; `--json` keeps `ok` as the §6 verdict and adds
  `accepted: false`), and the double-click installer LAUNCHED it (now: an
  explanation and no launch). The independent validator, which holds no launch
  key, reports such a reference as "unverifiable here" (exit 4), never OK.
  Appendix A.7's last runtime question, decided.

### Fixed — services
- **`lexe service status` names the version actually running**, and says when
  it is not the installed one (after an update, until the service restarts),
  with the restart command. It used to probe only the CURRENT version's lease,
  so a copy still running the old version was reported as not running at all.
  A report, never a restart (FORMAT-0.1 Appendix A.7, decided).

### Security
- **Small-order Ed25519 keys and R values are now rejected on every build.**
  The vendored verifier (used whenever libsodium is absent) refused only the
  all-zero key, so a package whose `publicKey` was the identity point verified
  with the signature `01 00..00 || 00*32` over ANY manifest. libsodium's
  small-order blacklist is now applied before either backend. Found by the
  conformance corpus (`key-identity-point`), where the independent validator
  disagreed with `lexe verify`.

### Changed (FORMAT-0.1, decided from Appendix A.7)
- **Unsigned bytes inside records are rejected** (§2.2): extra fields, entry
  comments, bytes after a DEFLATE stream's end block (including on zero-length
  entries, which the reader previously never inflated), and output that differs
  from the declared size. Each made a signed package's SHA-256 malleable.
- **File/directory prefix conflicts are rejected** (§2.1): `payload/bin` beside
  `payload/bin/app`, compared case-folded.
- Encryption now names general-purpose bit 13 alongside 0 and 6 (§2.1).
- **`name` and `publisher.name` may not carry control, line-separator or bidi
  formatting characters** (§5.2). A newline in `name` forged a
  `Verification: PASSED` line; display escaping protected only this runtime.
- **`updates.manifest` transport is checked at verification** (§7.0.1): anything
  but `https://`, `file://` or a path makes the package invalid, instead of
  surfacing at the first update.
- `integration` members other than `desktopEntry` are explicitly ignored (§5.7).

### Fixed (Windows)
- **Locks were a no-op on Windows**: a permissive stand-in took no lock, so
  repair rewrote leased versions and the install/uninstall mutation lock
  excluded nobody. Replaced with a `LockFileEx` backend with the flock contract.
- `run_process` ignored stderr capture, tee and retention caps on Windows.
- `write_atomic` deleted the destination on a transient sharing violation, so
  concurrent readers saw no file; it now retries the atomic replace.
- `find_on_path` ignored `PATHEXT`; `source set C:\...` was refused as scheme `c:`;
  `lexe integrate` claimed to register XDG files on Windows (now: skipped).
- Windows CI: 20 failing tests → 0.

### Added
- 26 conformance corpus cases (225 total) and C++ regressions for each rule
  above, each shown to fail against the previous reader.
- **Prebuilt release archive and tag-driven release pipeline.** `install()` rules,
  `LEXE_STATIC_RUNTIME`, `scripts/package-release.sh` (reproducible tarball,
  glibc-only dependency, re-extracted and re-installed before it is digested) and
  `.github/workflows/release.yml` (tests the shipped build; SHA256SUMS, SBOM and
  build-provenance attestation; `-alpha`/`-rc` tags publish as pre-releases).

### Changed
- **`lexe remove` is replaced by `lexe uninstall` and `lexe purge`** and retired
  (exit 2, naming both). Uninstall keeps data, the trust decision, permission
  approvals (same key only), preferences and error history; purge makes .LEXE
  forget the application, is transactional and fails closed, and never touches
  files outside .LEXE's own storage. Contract: REFERENCE-POLICY "Uninstall and
  purge".
- **Permission approvals now survive uninstall for the same publisher key**, as
  FORMAT-0.1 §9.5.1 requires; they never transfer to another key or App ID.
- **CPU budget defined as a rolling 10-second average** (TESTING.md §10.2a); the
  resource meter verdicts on it and no longer loses short-lived children's CPU.

### Fixed
- An uninstall killed partway could leave an application listed as installed with
  its files gone (now an atomic detach).
- The Windows build (MSVC C3861): a portable function sat inside a POSIX-only
  block by accident.
- Test machinery: a stale corpus baseline, a resource meter that changed what it
  measured, a SKIP that should have been BLOCKED, and a model that pinned a
  superseded exit code.

## [Unreleased] — One engine, and claims that survive being checked

A consolidation-and-validation wave. Nothing here adds a payload kind or a format
feature; it makes the existing ones harder to doubt, and it fixed six defects
found by trying.

### Changed — one canonical implementation

- **`src/core` and `src/cli` are now `src/lexe`.** There were never two things:
  `core` was the implementation and `cli` a thin dispatch layer, and the split
  invited the mistake it looked like it prevented. The static library is
  `lexe_engine`; the `lexe` binary is its entry point rather than a peer.
- The eleven subsystems were not chosen for symmetry. They were chosen by running
  the include graph and looking for a grouping with no cycles in it, which took
  two attempts: the first left six upward edges, the worst being a foundation
  module reaching into installed state. `lock`, `registry` and `appconfig` turned
  out to be about installed state rather than foundations, and moving them into
  `state/` leaves the graph strictly layered with `base/` depending on nothing.
- **`tests/test_architecture.cpp` enforces that**, by reading the tree: an upward
  include fails, a subsystem on disk but not in the documented order fails, the
  engine including a frontend fails, and a frontend including anything but engine
  headers and `gui/*.hpp` fails.
- **`lexe-installer` is gone.** The alpha's third frontend was already documented
  as superseded and already being deleted on upgrade by `packaging/install.sh`,
  yet still built — and `lexe-ui` was reusing its install/consent view model by
  `#include`-ing its translation unit and defining a macro to suppress its
  `main()`. That logic is now `src/gui/package_view.hpp`, which both frontends
  include as a header and neither owns.

### Added — tooling

- **`scripts/test.sh`** — one entry point, nine lanes, `--list` to resolve
  availability on the current host. It reports four outcomes: PASS, FAIL, SKIP
  ("not applicable here") and **BLOCKED** ("this applies, it is expected to work,
  and this machine cannot show it"). A blocked lane is never counted as success.
- **`lexe runtime [list | show <id>]`** — the compatibility runtimes this host
  has, where each was found, and for one runtime every location searched in order
  with the winner marked.
- **`lexe sandbox`** — the isolation backend and the state of every control,
  reported per control rather than as one word, because a host can have a working
  backend that cannot establish a network namespace.
- **`docs/CAPABILITY-MATRIX.md`** — every capability, which tool reaches it, and
  what proves it. Its last column is the point: a row with an engine
  implementation, two frontends and an empty proof cell is a claim.
- **`docs/TESTING.md`**, **`docs/ROADMAP.md`** — and `handoff/` is deleted. The
  repository is its own source of truth now.
- **`tests/lifecycle/`** — the ordinary sequence with state checked between every
  step, the same operations killed halfway, and service behaviour. **83 checks.**
- **`tests/security/run_all.sh`** — hostile packages through the CLI, each
  rejection asked three things rather than one: that it failed, that the reason
  names the problem, and that it left no residue (including a canary outside the
  install root). **25 checks.**
- **`tests/acceptance/00_repository.sh`**, **`07_proton.sh`**,
  **`08_native_gui.sh`**, **`09_windows_gui.sh`**.
- **`scripts/lib/private-display.sh`** — a display the test owns and the user
  cannot see, which is what made the GUI suites possible.
- **`examples/`** is grouped by payload kind, with a Windows GUI PE and a service.

### Fixed

- **The Proton chain could never have run anything.** Three faults, none visible
  to a test that built a chain from a synthesized provider set: discovery was a
  `$PATH` lookup for a binary named `proton` (it is never on `$PATH`, so a machine
  with Proton installed reported "not installed on this host" and every Proton
  chain resolved as unavailable); the chain invoked `proton <exe>`, and Proton's
  entry point is a dispatcher that needs a VERB; and nothing set
  `STEAM_COMPAT_DATA_PATH` or `STEAM_COMPAT_CLIENT_INSTALL_PATH`, without either
  of which Proton exits 1.
- **A version with a space in it made an application unlaunchable.**
  `apps/<id>/current.txt` is read back through `trim_whitespace`, so a version of
  `"1.0.0 "` was written faithfully and read back as `"1.0.0"` — and the runtime
  then resolved a current version whose directory did not exist. The manifest and
  the registry both called the version free-form; the file that stores it could
  not represent it. One rule now, in `base/identity.hpp`.
- **Repair could not repair a rolled-back application.** `installation.json` has
  one `source` field, meaning "where the most recent install came from"; repair
  needs "where the CURRENT version came from". After install 1.0.0 → 2.0.0 →
  rollback, repair correctly refused the only package it knew about and reported
  the files unrepairable while the right package sat on disk. The source is now
  recorded per version.
- **The portable example was never in the repository.**
  `examples/.gitignore` said `*/payload/`, which was right when every payload was
  a compiled binary — and for a `portable` package the payload IS the source. So
  `05_portable_compile.sh`, the suite that proves the portable capability, could
  not have run on a fresh clone. It passed anyway, everywhere, because the files
  sat untracked in each working tree.
- **`lexe-builder` never declared a launch mode**, so every package it built took
  the manifest default of `gui` and was granted a display socket — including
  command-line tools — and a service could not be built with it at all. There is
  now an Application behaviour selector that states what each choice costs.
- **Three CLI help defects**: a corrupted `completion` line printing two spliced
  descriptions; five dispatched commands (`compat`, `doctor`, `errors`,
  `launch-ref`, `open`) absent from the help map, so `lexe compat --help` answered
  `unknown option "--help"` and `lexe help compat` answered
  `unknown command "compat" — did you mean "compat"?`; and no worked examples.
- **Both integration scripts had been failing since the `payload-role` stage
  landed**, and nobody knew, because nothing ran them. They declared a shell
  script as the entrypoint of a native package, and they ignored
  `LEXE_BUILD_DIR`.

### Added — capabilities newly demonstrated

- **Proton runs a real Windows PE** — `tests/acceptance/07_proton.sh`, against a
  real GE-Proton installation, with the execution report naming `proton` and the
  prefix landing in the application's own private data root.
- **A native GUI window maps under the sandbox** —
  `tests/acceptance/08_native_gui.sh`, witnessed by `xwininfo` and `xlsclients`.
  The previous session had recorded this as impossible on this machine, and the
  reasoning was sound as far as it went; the conclusion was not.
- **A Windows GUI window maps on Linux, through Wine and through Proton** —
  `tests/acceptance/09_windows_gui.sh`.
- **Service behaviour**: detach by declaration, a supervisor that outlives the
  launcher, a version lease that makes uninstalling a running service refuse
  rather than silently kill it, and a clean stop distinguishable from a kill.
- **The transactional invariant under interruption**: install, update and
  uninstall killed halfway, corrupted and deleted and unreadable payloads, an
  update while the application runs, a lease whose holder was killed — each
  leaving either the previous valid state or the new one.

### Corrected

One claim moved in the opposite direction. The notes said service behaviour could
not be demonstrated here because WSL has no systemd user session. WSL2 with
systemd enabled has a running one, and `grep -rl systemd src/lexe/` returns
nothing — so the gap was never the environment. Calling it an environment
limitation was comfortable and false.

### Totals

692 unit test cases / 8924 assertions, green and green again under ASan + UBSan.
10 acceptance suites, 3 lifecycle scripts, the security lane and 2 integration
scripts — all green. Zero first-party compiler warnings.

Still unproven, and reported as BLOCKED rather than skipped: the portable type on
a second ISA, ISA translation chains, the reboot boundary, and session-manager
integration.

## [Unreleased] — Definitive Architecture convergence

Moves the runtime from the alpha prototype onto the canonical
*.LEXE Definitive Architecture*. See
[docs/DEFINITIVE-ARCHITECTURE.md](docs/DEFINITIVE-ARCHITECTURE.md) for the full
description, including a plainly-stated list of what is still missing.

### Added
- **Portable code and host-ISA compilation** (`applicationType: "portable"`).
  The payload is source; the machine that installs the package compiles it, so
  one `.lexe` becomes native to whatever it lands on instead of carrying a
  binary per architecture. All four of the architecture's properties are
  implemented together, because three of them is remote code execution with
  extra steps:
  - **approval gates the operation** — `lexe install --approve-compile`,
    checked before a toolchain is even probed, never implied by `--yes`, and
    recorded with who authorized it and when;
  - **the build runs unprivileged and isolated** — the launcher's own sandbox
    with a writable build tree, no display, and the network denied
    *unconditionally* (a `network` permission describes the application, not
    its build). No sandbox means no build; there is no unconfined fallback;
  - **the output is verified** — the declared entrypoint must exist, be an ELF,
    be runnable, and target *this host's* ISA. A build exiting 0 proves nothing;
  - **approval grants no privilege.**

  The build runs inside the staged version directory, so a refused approval, a
  failed build or a rejected output all leave a previously installed version
  untouched. `meta/<version>/build.json` records the approval, the toolchain
  that actually ran and the SHA-256 of what was produced — the compiled
  entrypoint is not covered by the package's signed `hashes.json` because it did
  not exist when the package was signed. The launcher checks that record before
  exec and refuses to launch without it, and `lexe repair <id>
  --approve-compile` rebuilds an entrypoint that cannot be copied back out of a
  package it was never in. Worked example: `examples/portable-hello/`.
- **Foreign-OS payloads** (`applicationType: "windows"`). The resolver already
  knew the Wine/Proton chain shapes and probed for the providers; no package
  could *declare* a payload that needed them, so those chains were unreachable
  from a manifest. Now:
  - a new bounds-checked PE/COFF reader lets the `payload-role` stage prove the
    entrypoint is a runnable Windows executable for a declared architecture —
    not a DLL, not an ELF, not a 32-bit image the format has no id for. Without
    it, a foreign-OS type would reintroduce the alpha's defining bug one
    operating system over;
  - the manifest parser rejects a Windows payload that permits no foreign-OS
    chain, **including the default `["native"]`** — silence is not consent to
    run under a compatibility layer — and rejects `missionCritical` on one
    outright;
  - the resolved compatibility layer is bound read-only into the sandbox when
    it lives outside `/usr`, because a layer the sandbox cannot reach cannot
    run the application it was chosen for.

  A `.lexe` carrying a Windows program now runs it, end to end and headless —
  `tests/acceptance/06_foreign_os.sh` and `examples/windows-hello/`. Two things
  were needed that only trying it revealed: the compatibility layer has to be
  reachable inside the sandbox, and Wine aborts without a `/run/user/<uid>`
  (it computes that path from its own uid and ignores `XDG_RUNTIME_DIR`). The
  sandbox provides a **private, empty** one rather than the host's, which
  contains nothing of the user's session. Wine's prefix lands in the
  application's private data root.

  Proton has still never been exercised, and no GUI Windows application has
  been run.
- **`lexe-builder` builds all three payload kinds.** An Application type
  selector replaces the hard-coded `applicationType: "native"`, bringing only
  the fields each type uses: the build system, source directory and toolchain
  for `portable`, and the permitted Wine/Proton chains for `windows`. A
  portable package's entrypoint is the file the build must produce, so the
  wizard refuses one that already exists in the payload. It offers `make` and
  `cmake` but deliberately not `build.system: "command"` — an argv typed into a
  text field has to be split again, which is the quoting bug an argv avoids.
- **`launch.mode: "service"` detaches.** It was declared, parsed and carried
  through while behaving exactly like a foreground launch. A service now starts
  and the call returns: the sandbox is not tied to the process that started it,
  a supervisor holds the version's launch lease for the application's lifetime
  so its files cannot be removed underneath it, and no exit status is reported
  for a launch nothing waited for. It is a detached process, **not** a
  session-manager service — nothing restarts it, starts it at login or reports
  its status, and the runtime says so every time it starts one. `lexe run
  --wait` runs one in the foreground; `--detach` detaches any other mode.
- **`build` manifest block** (FORMAT-0.1 §5.8): `system` (`make`/`cmake`/
  `command`), `sourceDir`, an argv `command` (never a shell string) and a
  required non-empty `toolchain` of bare executable names, probed against the
  host *before* an approval is sought so an unbuildable package names the
  missing tool instead of failing part-way through a compile.
- **Package roles.** A `.lexe` is an installable `"application"` or a
  `"launch"` reference, decided by the SIGNED manifest rather than the file
  name. The two roles are structurally distinct: a launch reference may not
  declare `applicationType`/`architectures`/`entrypoint`/`install` and carries
  no payload; an application may not claim a launch target.
- **`payload-role` verification stage.** A native package's declared entrypoint
  must BE a runnable ELF for a declared architecture, checked before
  installation. This is the direct fix for the alpha package that declared a
  native application while its entrypoint was `helloworld.cpp`.
- **Execution policy.** `execution.missionCritical` (an execution restriction,
  not a safety certification) and `execution.allowedChains`. A strict resolver
  for mission-critical software that stops rather than falling back, and a
  normal resolver that prefers native and uses a compatibility chain only when
  needed, permitted and available.
- **Declared launch semantics.** `launch.mode` is `gui`, `console` or
  `service`. A console application launched without a terminal is given one by
  `.LEXE`; exit code 0 is success even when no window appears.
- **Durable desktop integration.** `integration.json` records every
  registration `.LEXE` owns with its content hash; `lexe doctor` names what is
  missing or modified and `lexe doctor --repair` re-establishes it from
  installed state, with no package file present. The default `.lexe`
  association is written to `mimeapps.list`, which is what actually survives a
  reboot.
- **Launch references.** `run.lexe` — a real, fully signed, fully verifiable
  `.lexe` with role `launch` and no payload, signed by a stable machine-local
  key. The installed ELF stays private inside the application store.
- **Structured diagnostics.** Typed `.lexe-error` records under
  `~/.local/state/lexe/errors/<id>/` carrying the failure stage, execution
  chain, host OS/ISA, runtime, exit code *or signal*, captured stream
  references and a timestamp. Bounded per-stream and per-app, with truncation
  disclosed.
- **Per-application overrides** under `~/.config/lexe/apps/<id>.json` that can
  narrow or reorder the publisher's permitted chains but never extend them, and
  never modify or invalidate the signed package.
- **Display access for a declared GUI launch mode**, reported truthfully in the
  isolation control map rather than silently claimed.
- **New commands:** `lexe open`, `lexe doctor`, `lexe errors`, `lexe compat`,
  `lexe launch-ref`, `lexe trust classes`, `lexe integrate --verify/--remove`,
  `lexe run --chain`.
- `lexe-ui` — the consumer and power-user frontend, and the registered `.lexe`
  handler, superseding `lexe-installer`.

### Changed
- The canonical MIME type is `application/vnd.usha.lexe`; the alpha's
  `application/x-lexe` is kept as an alias so existing files and registrations
  keep working.
- Runtime/dependency resolution happens once at install and repair and is
  recorded; a normal native launch only confirms the recorded state and execs.
- `packaging/install.sh` no longer hand-rolls MIME/desktop registration in
  shell; it installs the binaries and calls `lexe integrate`, so there is one
  implementation of registration and therefore one thing to repair.
- `core/desktop` is now pure content generation — the `.desktop` and
  shared-mime-info DOCUMENTS — and nothing else. Writing, registering,
  recording and repairing them belongs to `DesktopIntegration` alone.
- The strict (mission-critical) resolver accepts a portable package: compiled
  on this host, for this ISA, and checked before promotion is Linux-native,
  host-ISA-native and verified.

### Removed
- `core/desktop`'s parallel implementation of desktop registration
  (`integrate_runtime`, `integrate_app`, `remove_integration` and the runtime
  handler/MIME documents). Nothing in the runtime called it; it registered the
  handler under a MIME type the runtime no longer claims, naming a binary the
  packaging scripts now delete. Two engines for one job is how a machine ends
  up with whichever registration ran last, and `doctor --repair` cannot restore
  something a different implementation created.

### Fixed
- The freedesktop caches are no longer refreshed for a confined (`LEXE_HOME`)
  layout. No desktop reads that tree, so the refresh built a cache nobody
  consults and printed `update-mime-database`'s "not in the search path set by
  XDG_DATA_HOME" advice over `lexe integrate`'s own output.
- A package whose native entrypoint is source text is now rejected before
  installation instead of becoming a mysterious launch failure.
- Desktop integration that does not survive a reboot is now a detected, named,
  repairable condition rather than a silent failure.
- A console application launched from the desktop no longer looks like
  "nothing happened".
- `present_isolation()` no longer claims GUI forwarding is unavailable now that
  display access is implemented.

## [Unreleased] — 0.1.0-alpha (Alpha candidate)
## [0.1.0-alpha.1] — 2026-08-26

The first tagged Alpha. Everything below is implemented and green on Linux
(GCC) and Windows (MSVC); items marked *(CI)* are additionally proven by a
GitHub Actions job. Source-only: there are no prebuilt binaries in this line,
and the support contract is [docs/ALPHA.md](docs/ALPHA.md).

Verified on the tagged commit: 495 test cases / 6681 assertions on Linux,
475 / 6540 on Windows, headless GUI smoke green, and the cross-distribution
portability proof green.

### Platform
- Signed `.lexe` package format (FORMAT-0.1): deterministic ZIP, Ed25519 over
  exact bytes, per-file SHA-256, strict hardened parser.
- Runtime lifecycle in userspace: verify → install → launch → update → rollback
  → remove; transactional installs with crash recovery; atomic version activation.
- Linux **bubblewrap** isolation (read-only image; private data/cache/temp;
  sanitized environment; network denied unless the `network` permission is
  granted); the launcher **fails closed** and never runs an app unconfined.
- Local **trust-on-first-use** publisher trust (key continuity, changed-key
  refusal, local block/unblock); permission-expansion **consent** gate.
- OS-backed concurrency: operation locks, launch leases, and the launch TOCTOU
  closure.

### Developer experience
- Automatic ELF dependency analysis (direct ELF reading; typed classification;
  glibc aggregation); compatibility analysis; runtime profiles; build report.
- `lexe analyze`, `lexe build`, and the graphical Builder wizard.

### Tux32 Core 1 — cross-distribution portability
- Frozen `tux32-core-1` baseline (dynamically linked x86-64 ELF, `x86-64-v1`,
  glibc symbol ceiling `2.31`); machine-readable `profile.json` pinned to the
  compiled definition by a test.
- Typed verification engine and `lexe sdk verify` (typed verdict and exit codes)
  that reuse the dependency engine — no second analysis path.
- The Builder **hard-gates** the Core Portable profile on Core 1; the build
  report carries the typed Tux32 verdict.
- Minimal build-in-sysroot SDK (`sdk/tux32-core-1/`) and a dynamically linked
  reference application.
- End-to-end cross-distribution proof, `scripts/portability-demo.sh` *(CI)*: one
  unchanged signed package build → verify → install → sandboxed launch across a
  real distribution boundary, plus the above-ceiling negative proof.

### Developer & consumer experience (final Alpha polish)
- `lexe inspect` — a human-first package inspector (identity, verification,
  dependencies, checksum; `--json` / `--manifest` for raw).
- `lexe apps` — the installed-application manager (version, publisher, disk
  usage, install date, last run, local trust; `--json`).
- `lexe config` + `src/core/settings` — persisted preferences (theme,
  update-check, developer mode, diagnostics); cosmetic only, never a security
  toggle.
- CLI polish: grouped example-rich help, terminal styling (TTY-only, NO_COLOR
  aware), friendlier errors with actionable hints, `lexe completion bash`/`zsh`.
- Builder: a first-run welcome screen (remembered) and staged build progress.
- Installer: an "After install" plain-language section (where it goes, how to
  remove it, what happens to data). install.sh / uninstall.sh get a banner,
  step progress, and an up-front preservation guarantee.
- Consumer errors read as "what happened / why / how to fix it" (e.g. the
  permission-expansion prompt).
- New docs: FAQ, Troubleshooting; new `examples/` (cli-tool, bundled-library).

### Alpha stabilization
- Centralized version metadata (`src/core/version.hpp`); `lexe version`
  (`--version` / `-V`), human and `--json`, reporting the runtime, package-format
  and Tux32 axes distinctly; the runtime version is shown in the GUI titles.
- Headless, warning-clean, markup-safe GUI smoke test, `scripts/gui-smoke.sh`
  *(CI)*.
- CI hardening: `scripts/build.sh` made executable; the `linux` job installs
  bubblewrap and the GTK SVG loader and enables unprivileged user namespaces so
  the real isolation-launch tests run; the `portability` job runs under rootless
  podman.
- `packaging/install.sh` and `packaging/uninstall.sh` made executable so the
  README's install step works on a fresh clone.

### Alpha acceptance fixes
Found by driving the documented paths end to end on a real Linux host, rather
than by reading the code:
- **A directory or FIFO handed to a package command no longer crashes or
  hangs.** `util::slurp` refused nothing but missing files, so a directory —
  which opens successfully and reports `INT64_MAX` as its size — ended in
  `lexe: std::bad_alloc`, and a FIFO blocked forever waiting for a writer. Whole
  file reads now require a regular file and read to EOF rather than trusting a
  seek (which also fixes reading unseekable `/proc` entries). `PackageReader`
  additionally fails **closed**: the 2 GiB package bound used to be skipped
  entirely whenever the size could not be determined.
- **`lexe analyze` reported the build host's glibc requirement as the
  application's.** `max_glibc_version()` aggregated across the whole dependency
  graph, so the host's own `libc`/`libm` internals (`GLIBC_2.36` on Ubuntu
  24.04) were attributed to the package — contradicting the Tux32 verifier's
  answer for the same binary in the same output, and making the compatibility
  verdict depend on the machine that ran the analysis. It is now the package's
  own requirement (root executable + bundled libraries), matching Tux32, so the
  CLI, the build report and the Builder all agree.
- **Actionable hints are now accurate.** Errors can carry their own hint, and
  the ones that were wrong were fixed: "no update source configured" said to
  re-check the path instead of naming `lexe source set`; a malformed
  `update.json` said to re-download the package instead of pointing at the
  FORMAT-0.1 §7 shape; `analyze`/`build`/`inspect` path errors and a rollback
  with no previous version all suggested `lexe apps`. The permission-expansion
  refusal no longer prints its fix twice.

### Alpha acceptance polish
- `lexe <command> --help` / `-h` and `lexe help <command>` now print that
  command's own summary and usage, instead of "unknown option" (exit 2) or the
  full banner.
- `lexe completion zsh`, alongside bash; both scripts are generated from one
  shared command/subcommand table so they cannot drift.
- `scripts/gui-smoke.sh` tolerates the `gdk_seat_get_keyboard` assertion a
  just-started virtual X server produces — verified environmental (a stock GTK
  window reproduces it 3/3 against a cold Xvfb; both GUIs are clean 8/8 against
  a warm one), so the race no longer fails CI.

### GUI acceptance fixes
Found by capturing what the GUIs actually render, rather than only checking that
they render without warnings:
- **The Installer opened with its primary action off-screen.** The `[Close]
  [Install]` row was packed at the bottom of the *scrolled* content, so at the
  default 520x640 window a package with ordinary detail pushed `Install` below
  the fold — an installer whose install button you had to go looking for. The
  action bar is now pinned below the scroller and is visible on open.
- **A line came up highlighted for no reason.** Body labels are selectable so a
  fingerprint can be copied, and GTK's `gtk-label-select-on-focus` therefore
  made the first one select all of its text the moment the window opened. Turned
  off in both GUIs; the labels stay selectable by hand.
- **"Install size not specified"** where the size is knowable. The Installer
  showed the manifest's estimate or nothing, while `lexe info` falls back to the
  real uncompressed payload size. The Installer now applies the same fallback,
  so the CLI and the GUI cannot disagree about how much space an install takes.

### Test-fidelity fixes
- **The GUI smoke test was not headless on any Wayland host.** With
  `WAYLAND_DISPLAY` set — every WSLg session and most current desktops — GTK
  prefers Wayland and connected to *that*, silently ignoring the virtual X
  server `xvfb-run` had just created: the test passed while the GUIs rendered on
  the developer's real desktop. It now unsets `WAYLAND_DISPLAY` and pins
  `GDK_BACKEND=x11` before anything launches.
- **The smoke test now asserts each GUI MAPS a window**, not merely that it
  emitted no warnings — the failure above produced no output at all and passed
  for exactly that reason. Verified against a negative control (a process that
  starts and shows nothing now fails the test). CI installs `x11-utils` for the
  `xwininfo` this needs.
- The remaining wrong hints were swept: a missing signing key now names
  `lexe keygen`, an unreachable update source names `lexe source set`, and
  "no ELF executable found" explains what the command accepts instead of
  suggesting `lexe apps`.

### One wording, every surface
The CLI and the GTK Installer each carried their own copy of the code that turns a
package into words. The copies had drifted, so the same package was described
differently depending on where you looked:

| Fact | CLI said | Installer said |
|---|---|---|
| `user-files-selected` | "Access to files you choose" | "Access to files you select" |
| Application type | `Native Linux - x86_64` (hyphen) | `Native Linux — x86_64` (em dash) |
| Install scope (system) | "System-wide" | "All users (system-wide)" |
| No update source | "No automatic updates" | "Updates are disabled for this package." |
| Install size, no estimate | real payload size | "Install size not specified" |

`lexe info` was a third voice again, printing raw permission ids
(`user-files-selected`) and its own type format (`native (x86_64)`) where every
other surface printed human titles.

- `core/presentation` — which already existed to be the ONE place both frontends
  render trust, permission and isolation text — now also owns size, application
  type, install scope, source and update-policy wording. Both frontends call it;
  neither formats these itself any more.
- Where the two disagreed, **SPEC.md's "Opening a .lexe File" mock is the
  tie-breaker**: the em dash and "Access to files you select" (which also matches
  the permission's own id, `user-files-selected`) win. The frozen vocabulary's
  title was corrected to match — a title is display text, not part of the
  permission-set digest, so no consent record changes.
- The Installer no longer carries its own permission list. It had eleven entries,
  **nine of which name permissions that do not exist in the 0.1 vocabulary** and
  can never be reached (a manifest declaring them is rejected at parse time).
  Permission wording now comes from the frozen vocabulary, so a permission cannot
  be added to the runtime without the GUI naming it correctly.
- New regression tests lock this shut: the GUI's formatters are asserted equal to
  `core/presentation`'s, and every id in the vocabulary is asserted to render
  through the GUI exactly as the vocabulary titles it.
- `lexe build` now reports the Tux32 Core 1 verdict it never used to mention, the
  way the Builder reports it at the same moment. Advisory — `lexe build` takes no
  runtime profile, so there is no portability claim to gate — but a developer
  building from the CLI no longer has to know to run `lexe sdk verify` to find out.

### The Installer could not grant a permission it asked you to grant
An update that requests a permission you have not approved before was a **dead
end in the GUI**. The Installer showed "New permissions this update requests
(separate approval required)", offered no way to give that approval, and never
set `allow_permission_expansion` — so pressing Install failed with "requests
permissions you have not approved for it: network", and pressing it again failed
identically. The only way through was to abandon the GUI and run
`lexe install --accept-permissions`.

The window now shows a **"Grant the new permissions listed above"** checkbox
directly beneath the list, unticked, and keeps **Install disabled until it is
ticked** — so the failure cannot be reached at all rather than being explained
after the fact. Consent stays a separate, explicit act: ticking the box is what
grants the authority, never pressing Install, which is the same rule the CLI
follows by refusing to infer `--accept-permissions` from `--yes`.

Verified end to end through the GUI alone: 1.0.0 installed, an update adding
`network` opened, Install inert until the box was ticked, then 2.0.0 installed.
The view model reports the expansion, and a regression test asserts it is flagged
when the set grows and not flagged when it does not.

Also: the Installer no longer opens with a **text caret blinking in read-only
prose** (a selectable body label took focus). Focus starts on Close — which also
puts the dialog's default where a consent dialog's default belongs, matching
`lexe install`'s `[y/N]` prompt.

### The changed-key refusal told users to do something that does not work
Refusing a package signed by a different key is correct and deliberate — a
rotated key is indistinguishable from someone else publishing under the same App
ID. But the refusal said to "remove the application and its data to accept a new
publisher", and **that alone does not work**: `lexe remove --purge-data` leaves
the local trust record in place, so the next install is refused identically. A
user following the instructions exactly ends up back where they started with no
indication why.

Verified end to end: remove + purge alone is still refused; adding
`lexe trust forget <id>` succeeds. The refusal now names both commands with the
App ID filled in, warns that it deletes the application's data, and points at
`lexe trust show` for the full fingerprints. TROUBLESHOOTING.md carried the same
wrong advice ("only proceed if you understand why the key changed", implying a
way to proceed that did not exist) and now documents the verified sequence. A
test asserts the message names the step that actually works.

The same correction reached both surfaces that show it:
- The Installer's changed-key screen printed ONE fingerprint — the key in front
  of you — with nothing to compare it against and no way forward offered. It now
  labels both, "Expected (already installed)" against "Presented (this package)",
  and carries a "What you can do:" section with the verified procedure.
- `lexe install` printed the whole details screen, including "Refused — the
  signing key has changed", and then asked "Install …? [y/N]" anyway. Answering
  y produced the refusal that had already been decided before the screen was
  drawn. It now refuses immediately after rendering, with the same typed error
  and exit 7.

Also in this pass:
- Both fingerprints in that message are five-group PREFIXES of the sixteen-group
  fingerprint every other surface prints, and nothing said so — an unmarked
  prefix next to a full fingerprint reads as a different key, which is exactly
  the comparison the user is making. They end in "…" now.
- `lexe build` refuses to build a package requesting a permission outside the
  frozen 0.1 vocabulary. Build, verify and info all accepted one, so a developer
  could ship a package that signs, verifies and inspects perfectly and fails for
  every user at install with `unknown permission "camera"`.
- `lexe info` labels the payload figure "Install size", since the header line
  above it already prints the .lexe file size and two unlabelled figures that
  disagree invite the reader to assume one is wrong.

### Final acceptance pass — Builder, Installer, integration
Structural:
- **The Builder's chosen runtime profile is now recorded in the package.** It
  was not, so every reader re-judged every package against Core Portable and a
  package deliberately built as Native Capture — host-locked *by definition* —
  came back from `lexe inspect` as a hard portability failure, from the same
  runtime whose Builder had just accepted it. `runtimeProfile` is an optional
  manifest field (FORMAT-0.1 §5), which is exactly the forward-compatible
  mechanism the format documents: older runtimes ignore it, and a reader that
  cannot resolve the value MUST treat the package as declaring none rather than
  substituting a default.
- **Source detection no longer freezes the wizard.** It walked the folder, read
  every ELF and resolved the whole dependency graph on the UI thread, so
  choosing a folder of any size locked the window — no spinner, no message,
  nothing repainting — until it finished. It runs on a worker now, with Next and
  Back disabled and a message naming what is happening.

Builder:
- **"Generate a new signing key" no longer destroys an existing key** (see
  above), and the result screen names the key file and says whether it was
  reused or created.
- A folder with **no runnable executable** no longer auto-selects the first file
  alphabetically as the entrypoint and builds a signed package around it.
- **"Open output folder" reported nothing when it failed.** Both error paths were
  discarded, so on a machine with no file-manager handler the button silently did
  nothing forever. It now says so and prints the path.
- Only the **selected** signing option stays live; both inputs used to be enabled
  with nothing to say which one the build would read.
- A **version advisory** for versions that can never be superseded: FORMAT-0.1 §8
  orders any string, so none is invalid, but one whose first component is not
  numeric sorts after every numeric version and every update to it is refused as
  a downgrade.
- "No shared-library dependencies (a static or script app)" was also printed when
  **nothing had been analyzed at all** — a missing executable reported as a clean
  bill of health.
- The Description field says what actually happens to it (stored as
  forward-compatible metadata; no 0.1 surface displays it).

Installer:
- **A heading over an empty body.** An unreadable package rendered "Authenticity
  & local trust:" above four blank strings. It now states which of the two
  situations occurred — the file could not be decoded, or the local record could
  not be read — since those are different facts.
- **The progress screen reports the stage genuinely running**, read from the
  transaction journal the installer already writes, plus elapsed time. No bar, no
  percentage, no ETA: the installer publishes phases, not byte counts, and a
  fraction would be fabricated.
- **Closing the window mid-install was an unsafe cancel** — `[X]` quit the main
  loop with the worker still writing into `.txn-staging`. It is now vetoed while
  an install is in flight, with the reason on screen, and closes normally the
  moment it finishes. A real Cancel needs a cancellation token through
  `core/installer`; inviting a mid-flight abort is the failure HARDENING §A
  exists to survive, not to encourage.

CLI and integration:
- `lexe verify` / `lexe inspect` **warn when local trust will refuse the package**
  install would reject — you were told a package was fine and then refused at
  install. The §6 verdict and every exit code are unchanged; the note is
  additive, and `--json` states it either way.
- **`Source:` labelled two unrelated facts** — the package path in the CLI, the
  packaging mode in the Installer. The CLI's are now `Package file:` and
  `Installed from:`.
- **`lexe integrate` claimed to register a handler it had not registered.** With
  `LEXE_HOME` set the files land in a tree no desktop scans; the command said
  "Registered the Lexe runtime as the .lexe handler" regardless. It now
  distinguishes writing the files from registering them, and explains why
  double-clicking a `.lexe` will not work plus how to fix it.
- `packaging/uninstall.sh` no longer claims to have removed things it did not:
  it counts removals, only refreshes databases that exist, and cleans up the
  confined copies too.

### The GUIs got a design
Both frontends rendered in whatever the GTK theme handed them: a flat run of
bold-label-then-text, controls at default proportions, severity carried by a
coloured word. They now share one stylesheet (`src/gui/style.hpp`), so they
cannot drift apart visually the way their wording once did.

- **Cards** group related facts, **a type scale** carries hierarchy (26px title,
  muted section labels, 14px body — GTK's uniform 11px is itself a period
  detail), and **one solid accent** marks the single primary action per screen.
- **Flat, not glassy.** A first attempt took "Aero" literally — gradient strips,
  a bordered gradient button, hairline borders — which are exactly the cues that
  date a window to the late 2000s. Depth is now a two-layer shadow; that is the
  only thing from Aero worth keeping.
- **Buttons are pills** with a hover transition, the primary one wider than the
  quiet ones beside it.
- **Severity is a style class, not a colour in markup.** Tint, a 4px leading bar
  and text colour move together, so the three states stay distinguishable
  without relying on hue — the entire point of that banner being that a
  first-seen key must not read like a verified one.
- **Light and dark palettes**, chosen at runtime. `Theme{System,Light,Dark}`
  with System the default; `apply()` is re-appliable so the theme can change a
  live window, and it pushes the resolved mode into GtkSettings so GTK's own
  chooser dialogs and menus follow rather than opening light out of a dark
  window. `System` asks the desktop three ways — the prefer-dark setting, a
  theme name ending `-dark`, and `GTK_THEME=…:dark` — because any one alone
  leaves some sessions rendering the wrong way round.
- The Builder's **first-run welcome screen** was restyled too. It had been
  missed, so a first launch still looked entirely unchanged, and its empty step
  strip and action bar are now hidden rather than drawn blank.

### Repository
- **A security policy** ([SECURITY.md](SECURITY.md)) that routes reports to
  GitHub's private advisory channel and states scope in this project's own
  terms — a threat-model row, an ISOLATION guarantee, or a FORMAT-0.1 §6 stage.
  Its out-of-scope list is the documented non-guarantees, so a restated
  limitation gets a link rather than a fix.
- **A code of conduct**, **issue forms** for bugs, features and portability
  results, and a **pull-request template** whose checklist is the bar this
  project already holds: both platforms green, a test that fails without the
  change, HARDENING §I evidence where security-relevant, and an explicit check
  that nothing is described as enforced where it is advisory. Blank issues are
  disabled so a security finding is steered privately first.
- **Dependabot** scoped to GitHub Actions only; the C++ dependencies are
  pkg-config system libraries or pinned `third_party/` sources reviewed by hand
  against [SBOM.md](docs/SBOM.md).
- The README leads with the interface rather than describing it: a hero
  screenshot, the four GUI captures in `docs/images/`, and a real captured
  `lexe verify` transcript showing all six pipeline stages by name.

### Fixed
- **A mistyped path was told to re-download the package.** Every package
  command routes through `verify_package_or_throw`, and a verification report
  records stages as messages only — so a hint attached where the error was
  actually thrown never left the pipeline, and the CLI fell back to the hint for
  the *type* it throws. Pointing `lexe install` at a project folder, or at a
  path with a typo in it, produced "Re-download it from the original source and
  try again": advice for a corrupt download, given to someone whose download was
  fine. The folder hint had been written deliberately, with a comment saying it
  existed to prevent exactly this message, and a test covering it on
  `PackageReader` — the gap was that nothing tested it survived the pipeline, so
  it never reached a user.

  The Installer had the same defect independently: it appended "Re-download it
  from the original source" to *every* refusal, so dropping a project folder on
  it — an ordinary thing to do now that it accepts drops — gave the same wrong
  answer. Rather than fix the two surfaces separately, the remedy now rides on
  the failing stage itself (`VerificationStage::hint`), which is the one place
  both of them already read. A genuinely damaged archive still carries no hint,
  so the re-download advice keeps applying where it is the right advice — and
  the tests pin that fallback as well, because "attach a hint everywhere" would
  have fixed the two broken cases while quietly making the common one worse.

- **The headless GUI smoke test raced its own timeout.** It allowed a window 10
  seconds to appear but ran the whole check under a 6-second `timeout`, so on a
  runner slower than 6 seconds to first paint it reported "never mapped a
  window" — an accurate message and a wrong conclusion, since it was measuring
  runner speed rather than the GUI. Six of the last seven CI failures on `main`
  were this, and none was a defect. The budgets are now explicit and ordered
  (`MAP_WAIT`, `DWELL`, outer timeout derived from both), and a pass no longer
  depends on the timeout firing: a GUI still running after the dwell is closed
  and reported clean, while one that exits on its own has its status propagated
  so a crash is still a crash. Locally the check went from ~18s to 5s while
  tolerating a startup four times slower than the old ceiling.

### Known limitations
See [docs/ALPHA.md#known-limitations](docs/ALPHA.md#known-limitations) — most
notably: Linux-only isolation (Windows is a build/test host), isolation requires
a working bubblewrap + user-namespace backend, Core 1 is x86-64 + dynamic-ELF
only, and publisher trust is local (Tier 1) with no global revocation or
authenticated key rotation.
