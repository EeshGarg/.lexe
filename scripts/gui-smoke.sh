#!/bin/sh
# =============================================================================
# Headless GTK smoke test — the GUIs must render WARNING-CLEAN under a virtual
# X server, including markup-sensitive text.
#
# Regression guard for the "block screen" class of bug: a heading or a name
# containing Pango-markup metacharacters (& < > ") that is embedded in markup
# WITHOUT escaping makes Pango fail to parse it and render the label BLANK,
# emitting a Gtk-WARNING. This test feeds exactly those characters through the
# installer (app name, publisher name, and the "Authenticity & local trust:"
# heading) and fails if ANY Gtk/Gdk/Pango/GLib WARNING or CRITICAL, assertion
# failure, or crash appears. It also launches the builder, whose every section
# heading is built at startup.
#
# Usage:   scripts/gui-smoke.sh [BUILD_DIR]     (default: build)
# Env:     MAP_WAIT (seconds to wait for a window to appear; default 20)
#          DWELL    (seconds to hold it open once mapped;   default 2)
# Requires: xvfb-run, and the GUIs built in BUILD_DIR (Linux only).
# Exit:    0 only if both GUIs render clean; non-zero otherwise.
# =============================================================================
set -eu

BUILD_DIR="${1:-build}"
# A GUI gets MAP_WAIT seconds to put a window on screen, then is held DWELL
# seconds so late warnings still land in the log. The outer `timeout` is a
# backstop for a wedged process ONLY, so it must exceed the two budgets it
# supervises: it previously did not (a 10s poll under a 6s timeout), and a
# runner slower than 6s to first paint failed on a race rather than a defect.
MAP_WAIT="${MAP_WAIT:-20}"
DWELL="${DWELL:-2}"
MAP_TRIES=$(( MAP_WAIT * 2 ))            # the poll below sleeps 0.5s
TIMEOUT=$(( MAP_WAIT + DWELL + 10 ))
REPO=$(cd "$(dirname "$0")/.." && pwd)
LEXE="$BUILD_DIR/lexe"
UI="$BUILD_DIR/lexe-ui"
BUILDER="$BUILD_DIR/lexe-builder"

ok()  { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
die() { printf '  \033[31mFAIL\033[0m %s\n' "$1" >&2; exit 1; }

# HEADLESS ONLY. This smoke test renders real windows, so it MUST run on a
# synthetic display — never on the developer's session, where it would steal
# focus and where the result would depend on a live desktop.
command -v xvfb-run >/dev/null 2>&1 || die "xvfb-run is required (Fedora: sudo dnf install xorg-x11-server-Xvfb · Debian/Ubuntu: sudo apt install xvfb)"
# Sever the real session before xvfb-run supplies its own DISPLAY, so a bug in
# the invocation cannot fall back to the developer's screen.
unset WAYLAND_DISPLAY DISPLAY
export GDK_BACKEND=x11
command -v xwininfo >/dev/null 2>&1 || die "xwininfo is required (Fedora: sudo dnf install xorg-x11-utils · Debian/Ubuntu: sudo apt install x11-utils)"
# The GUIs this test smokes, and nothing else. There WAS a `[ -x "$INSTALLER" ]`
# check here, left over from before lexe-ui superseded lexe-installer — and
# because $INSTALLER was never assigned, `set -u` made it a fatal unbound
# variable on line 52 of a script that therefore could not run at all. It went
# unnoticed because no machine this was developed on had xvfb installed.
[ -x "$UI" ]      || die "no lexe-ui in $BUILD_DIR (build the GTK GUI first)"
[ -x "$BUILDER" ] || die "no lexe-builder in $BUILD_DIR"
[ -x "$LEXE" ]    || die "no lexe CLI in $BUILD_DIR"

# Force the X11 backend and hide any Wayland display BEFORE anything launches.
# On a host with a Wayland compositor — every WSLg session, and most current
# desktops — GTK prefers Wayland and connects to THAT, silently ignoring the
# virtual X server xvfb-run just created. The test then "passes" while the GUIs
# render on the developer's real desktop, proving nothing about headless
# behaviour and putting windows on their screen. Pinning the backend keeps this
# test genuinely headless wherever it runs.
unset WAYLAND_DISPLAY
export GDK_BACKEND=x11

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# "WARNING **" catches the GUIs' OWN g_warning() output, not just GTK's. The
# stylesheet loader reports CSS parse errors that way, and the domain-prefixed
# patterns below match "Gtk-WARNING" but not "** (lexe-installer:N): WARNING **"
# — so a stylesheet with an invalid selector sailed through this test while
# every window it produced was missing a rule.
#
# Lines that indicate a real GUI defect. The allowlist strips environment noise
# that a headless X server / missing a11y bus legitimately produces and that is
# NOT an application bug.
#
# On `gdk_seat_get_keyboard: assertion 'GDK_IS_SEAT (seat)' failed`: a virtual X
# server that has just started has no input devices yet, so GDK's default seat
# is briefly absent and any GTK program that touches it logs this. It was
# verified to be environmental rather than ours: a stock GTK window (one plain
# label, no lexe code at all) reproduces it 3/3 times against a freshly started
# Xvfb, while both lexe GUIs are clean 8/8 against a warm one. Allowlisting the
# assertion stops that race from failing CI without hiding any GTK warning the
# GUIs actually emit.
offending() {
    grep -aE \
      '(Gtk|Gdk|GLib|GLib-GObject|GdkPixbuf|Pango|Gnome)-(WARNING|CRITICAL|ERROR)|CRITICAL \*\*|WARNING \*\*|assertion .*failed|due to error parsing markup|Segmentation fault|core dumped|Trace/breakpoint trap' \
      "$1" 2>/dev/null \
      | grep -avE 'dbind-WARNING|AT-SPI|at-spi|atk-bridge|Failed to connect to|session (manager|bus)|Theme parsing error|Gtk-Message|accessibility bus|Unable to init server|cannot open display: after|Could not load a pixbuf|pixbuf from .*(theme|icon|symbolic|Adwaita)|Error loading (theme )?icon|gdk_seat_get_keyboard: assertion' \
      || true
}

# Run a GUI under Xvfb, hold it open once it has mapped a window, and assert it
# neither crashed nor emitted an offending line. A healthy GUI is still running
# after the dwell, so the harness closes it and reports 0; a GUI that exits on
# its own has its status propagated, and anything other than 0 (a crash signal,
# 128+N) is a failure. Nothing depends on the outer timeout firing any more.
# Counted, because a lane that reports no numbers cannot be audited. An evidence
# audit found this lane emitting nothing a summary could match, so it appeared in
# every run as a green row carrying no information -- indistinguishable from a
# lane that did nothing at all.
#
# These counters are incremented by the work itself, never set to a literal: a
# hardcoded total is exactly the failure being closed.
GUI_CASES_ATTEMPTED=0
GUI_CASES_PASSED=0

smoke() {
    GUI_CASES_ATTEMPTED=$((GUI_CASES_ATTEMPTED + 1))
    label="$1"; shift
    log="$WORK/$(echo "$label" | tr ' /' '__').log"
    code=0
    # Launch under Xvfb and, from INSIDE that display, wait for the GUI to map a
    # real toplevel window. Checking only for warnings is not enough: a GUI that
    # never shows a window, or one that connects to a different display
    # entirely, emits nothing at all and would "pass" silently.
    MAP_TRIES="$MAP_TRIES" DWELL="$DWELL" \
    timeout "$TIMEOUT" xvfb-run -a sh -c '
        "$@" &
        app=$!
        mapped=0
        i=0
        while [ "$i" -lt "$MAP_TRIES" ]; do
            # Stop polling the moment the process is gone: a GUI that died on
            # startup will never map anything, and waiting out the whole budget
            # only delays the report of its exit status.
            kill -0 "$app" 2>/dev/null || break
            if xwininfo -root -children 2>/dev/null                  | grep -qE "^ +0x[0-9a-f]+ \"[^\"]+\".*[0-9][0-9][0-9]+x[0-9][0-9][0-9]+"
            then
                echo "GUI-SMOKE: mapped a toplevel window"
                mapped=1
                break
            fi
            i=$((i + 1))
            sleep 0.5
        done
        [ "$mapped" = 1 ] && sleep "$DWELL"
        # Still alive after the dwell is the healthy outcome: close it and
        # report success. Otherwise it exited on its own -- propagate that, so
        # a crash is still reported as a crash.
        if kill -0 "$app" 2>/dev/null; then
            kill "$app" 2>/dev/null
            wait "$app" 2>/dev/null
            exit 0
        fi
        wait "$app"
    ' sh "$@" >"$log" 2>&1 || code=$?
    # 124 is NOT excused. The inner script closes a healthy GUI itself and exits
    # 0, so nothing legitimate depends on the outer `timeout` firing any more --
    # which means 124 can only mean the whole harness wedged: a GUI that hung
    # before mapping, an Xvfb that never answered, a kill that never took. This
    # check used to skip past it, so a hung application satisfied the crash
    # check, and only the separate "mapped a window" grep stood between a
    # deadlock and a green lane.
    if [ "$code" = 124 ]; then
        echo "---- $label output ----"; sed 's/^/    /' "$log" >&2
        die "$label was KILLED at the ${TIMEOUT}s timeout — it neither rendered nor crashed, so nothing was observed"
    fi
    if [ "$code" != 0 ]; then
        echo "---- $label output ----"; sed 's/^/    /' "$log" >&2
        die "$label exited $code (a crash, not a clean render)"
    fi
    if ! grep -q "GUI-SMOKE: mapped a toplevel window" "$log"; then
        echo "---- $label output ----"; sed 's/^/    /' "$log" >&2
        die "$label never mapped a window on the virtual display"
    fi
    bad=$(offending "$log")
    if [ -n "$bad" ]; then
        echo "---- $label offending lines ----"; printf '%s\n' "$bad" | sed 's/^/    /' >&2
        die "$label emitted GTK/Pango warnings"
    fi
    GUI_CASES_PASSED=$((GUI_CASES_PASSED + 1))
    ok "$label mapped a window and rendered clean (exit $code)"
}

printf 'Headless GTK smoke test\n  build dir: %s\n  budget:    %ss to map, %ss dwell (timeout %ss)\n' \
    "$BUILD_DIR" "$MAP_WAIT" "$DWELL" "$TIMEOUT"

# --- Build a markup-HOSTILE package: name/publisher carry & < > " ------------
mkdir -p "$WORK/proj/payload/bin"
cp /bin/true "$WORK/proj/payload/bin/app"   # any dynamically linked ELF
cat > "$WORK/proj/lexe.json" <<'JSON'
{
  "lexeVersion": "0.1",
  "id": "org.lexe.markup.smoke",
  "name": "Ampersand & <Angle> \"Quote\" & Co.",
  "version": "1.0.0",
  "publisher": { "name": "Bell & <Howell> \"Labs\"", "publicKey": "AUTO" },
  "applicationType": "native",
  "architectures": ["x86_64"],
  "entrypoint": { "executable": "bin/app", "arguments": [] },
  "install": { "scope": "user", "mode": "bundled" },
  "permissions": []
}
JSON
"$LEXE" keygen "$WORK/key.json" >/dev/null
"$LEXE" build "$WORK/proj" -o "$WORK/hostile.lexe" --key "$WORK/key.json" >/dev/null
ok "built a package whose name + publisher contain & < > \""

# --- The installer renders the markup-hostile package -------------------------
export LEXE_HOME="$WORK/home"
smoke "lexe-ui (markup-hostile package)" "$UI" --open "$WORK/hostile.lexe"

# --- The builder builds every section heading at startup ----------------------
smoke "builder (startup)" "$BUILDER"

# --- Dropping a .lexe on the console opens the installer ----------------------
# A real XDND drag, not a call into the handler: a stand-in file manager
# (tests/gui/dnd_source.c, compiled here with the GUIs' own GTK) offers the
# package as text/uri-list, xdotool drags it onto the console, and the
# assertion is that an INSTALLER window maps — witnessed by xwininfo, not by
# anything lexe-ui reports about itself. The README promised drag-and-drop for
# releases while the frontend had silently lost it; this keeps that from
# happening twice.
GUI_CASES_ATTEMPTED=$((GUI_CASES_ATTEMPTED + 1))
command -v xdotool >/dev/null 2>&1 || die "xdotool is required for the drag-and-drop case (Fedora: sudo dnf install xdotool · Debian/Ubuntu: sudo apt install xdotool)"
CC_BIN="${CC:-cc}"
command -v "$CC_BIN" >/dev/null 2>&1 || die "a C compiler is required to build the drag source (tests/gui/dnd_source.c)"
# shellcheck disable=SC2046
"$CC_BIN" -o "$WORK/dnd-source" "$REPO/tests/gui/dnd_source.c" \
    $(pkg-config --cflags --libs gtk+-3.0) 2>"$WORK/dnd-cc.log" \
    || { sed 's/^/    /' "$WORK/dnd-cc.log" >&2; die "could not build the drag source"; }
dnd_log="$WORK/dnd.log"
dnd_code=0
MAP_TRIES="$MAP_TRIES" timeout "$TIMEOUT" xvfb-run -a -s "-screen 0 1500x900x24" sh -c '
    src="$1"; ui="$2"; pkg="$3"
    "$src" "$pkg" & s=$!
    "$ui" & u=$!
    i=0
    console=""
    while [ "$i" -lt "$MAP_TRIES" ] && [ -z "$console" ]; do
        console=$(xdotool search --name "^Lexe [0-9]" 2>/dev/null | head -n1)
        i=$((i + 1)); sleep 0.5
    done
    [ -n "$console" ] || { echo "no console window"; kill $s $u; exit 3; }
    # Out from under the source (no window manager here: windows open at 0,0).
    xdotool windowmove "$console" 400 0; sleep 1
    xdotool mousemove 100 100 mousedown 1
    for x in 120 160 250 400 600 800; do xdotool mousemove "$x" 300; sleep 0.2; done
    xdotool mouseup 1
    i=0
    while [ "$i" -lt "$MAP_TRIES" ]; do
        if xwininfo -root -tree 2>/dev/null | grep -q "\"Install "; then
            echo "GUI-SMOKE: the drop opened the installer"
            break
        fi
        i=$((i + 1)); sleep 0.5
    done
    kill $s $u 2>/dev/null
    wait $u 2>/dev/null
    exit 0
' sh "$WORK/dnd-source" "$UI" "$WORK/hostile.lexe" >"$dnd_log" 2>&1 || dnd_code=$?
if [ "$dnd_code" != 0 ] || ! grep -q "GUI-SMOKE: the drop opened the installer" "$dnd_log"; then
    echo "---- drag-and-drop output ----"; sed 's/^/    /' "$dnd_log" >&2
    die "dropping a .lexe on the console did not open the installer (exit $dnd_code)"
fi
bad=$(offending "$dnd_log")
if [ -n "$bad" ]; then
    echo "---- drag-and-drop offending lines ----"; printf '%s\n' "$bad" | sed 's/^/    /' >&2
    die "the drag-and-drop case emitted GTK/Pango warnings"
fi
GUI_CASES_PASSED=$((GUI_CASES_PASSED + 1))
ok "dropping a .lexe on the console opened the installer"

# Zero cases is a failure, not a pass. A lane that discovered nothing to do has
# proved nothing, and saying "passed" over it is the ninth-instance pattern.
if [ "$GUI_CASES_ATTEMPTED" -eq 0 ]; then
    printf '\n\033[31mGUI smoke ran 0 cases: nothing was observed.\033[0m\n'
    printf '0 passed, 1 failed, 0 skipped, 0 blocked\n'
    exit 1
fi
printf '\n\033[1mGUI smoke test passed.\033[0m\n'
printf '%s passed, 0 failed, 0 skipped, 0 blocked\n' "$GUI_CASES_PASSED"
