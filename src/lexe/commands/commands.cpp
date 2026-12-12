// commands — the complete Lexe 0.1 command surface (ARCHITECTURE.md #CLI,
// SPEC #Command-Line Interface). Hand-rolled argument parsing (no deps),
// human output kept clean and aligned with no colour codes, errors to
// stderr (main.cpp prints exception text and maps to the exit codes
// 0 ok / 1 runtime error / 2 usage / 3 verification failure / 4 not found).

#include "lexe/commands/commands.hpp"

#include "lexe/runtime/buildreport.hpp"
#include "lexe/runtime/compat.hpp"
#include "lexe/package/crypto.hpp"
#include "lexe/analysis/depengine.hpp"
#include "lexe/state/appconfig.hpp"
#include "lexe/integration/desktop.hpp"
#include "lexe/diagnostics/diagnostics.hpp"
#include "lexe/runtime/execpolicy.hpp"
#include "lexe/runtime/hostbuild.hpp"
#include "lexe/integration/integration.hpp"
#include "lexe/integration/session.hpp"
#include "lexe/integration/session_manager.hpp"
#include "lexe/runtime/launchref.hpp"
#include "lexe/package/elf.hpp"
#include "lexe/base/error.hpp"
#include "lexe/base/http.hpp"
#include "lexe/install/installer.hpp"
#include "lexe/state/appstate.hpp"
#include "lexe/sandbox/isolation.hpp"
#include "lexe/base/json_strict.hpp"
#include "lexe/runtime/launcher.hpp"
#include "lexe/base/limits.hpp"
#include "lexe/state/lock.hpp"
#include "lexe/package/manifest.hpp"
#include "lexe/package/package.hpp"
#include "lexe/base/paths.hpp"
#include "lexe/sandbox/permissions.hpp"
#include "lexe/diagnostics/presentation.hpp"
#include "lexe/state/registry.hpp"
#include "lexe/runtime/runtime_profile.hpp"
#include "lexe/base/settings.hpp"
#include "lexe/verify/trust.hpp"
#include "lexe/analysis/tux32.hpp"
#include "lexe/base/version.hpp"
#include "lexe/install/updater.hpp"
#include "lexe/base/util.hpp"
#include "lexe/verify/verify.hpp"
#include "lexe/base/versioncmp.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

// For stdin_can_answer(): a prompt must know whether an answer can ever arrive
// on its input, which is a question about the file descriptor and not about C++.
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace lexe::cli {

namespace {

using nlohmann::ordered_json;

// ------------------------------------------------------------ usage strings

constexpr const char* kInstallUsage =
    "usage: lexe install <file.lexe> [--yes] [--trust] [--accept-permissions] "
    "[--allow-downgrade] "
    "[--approve-compile] [--channel <c>]";
constexpr const char* kRunUsage =
    "usage: lexe run <id> [--chain <id>] [--detach | --wait] "
    "[--attached-terminal] [--quiet-chain] [-- <args...>]";
constexpr const char* kUpdateUsage =
    "usage: lexe update <id> | --all [--check]";
constexpr const char* kUninstallUsage = "usage: lexe uninstall <id> [--yes]";
constexpr const char* kPurgeUsage = "usage: lexe purge <id> [--yes]";
constexpr const char* kRemoveRetiredUsage =
    "usage: lexe remove is retired -- use `lexe uninstall <id>` or "
    "`lexe purge <id>`";
constexpr const char* kRepairUsage =
    "usage: lexe repair <id> [--approve-compile]";
constexpr const char* kInfoUsage = "usage: lexe info <file.lexe | id> [--json]";
constexpr const char* kAnalyzeUsage =
    "usage: lexe analyze <binary | project-dir | payload-dir> [--json] "
    "[--profile <core-portable|forward-runtime|native-capture>]";
constexpr const char* kVerifyUsage = "usage: lexe verify <file.lexe> [--json]";
constexpr const char* kSourceUsage = "usage: lexe source set <id> <url>";
constexpr const char* kRollbackUsage = "usage: lexe rollback <id>";
constexpr const char* kGcUsage = "usage: lexe gc <id> [--keep <n>]";
constexpr const char* kTrustClassesUsage = "usage: lexe trust classes [--json]";
constexpr const char* kTrustUsage =
    "usage: lexe trust show <id> [--json]\n"
    "       lexe trust classes [--json]\n"
    "       lexe trust block <id>\n"
    "       lexe trust unblock <id>\n"
    "       lexe trust forget <id> [--force]";
constexpr const char* kListUsage = "usage: lexe list [--json]";
constexpr const char* kKeygenUsage = "usage: lexe keygen <keyfile.json>";
constexpr const char* kPackUsage =
    "usage: lexe pack <source-dir> --manifest <lexe.json> --key "
    "<keyfile.json> -o <out.lexe> [--icons <dir>] [--metadata <dir>]";
constexpr const char* kIntegrateUsage =
    "usage: lexe integrate [--verify | --remove]";
constexpr const char* kOpenUsage =
    "usage: lexe open <artifact.lexe> [--yes] [--trust] [--no-terminal] "
    "[--json]";
constexpr const char* kDoctorUsage = "usage: lexe doctor [--repair] [--json]";
constexpr const char* kErrorsUsage =
    "usage: lexe errors <id> [--json] [--latest] [--clear] [--path]";
constexpr const char* kRuntimeUsage =
    "usage: lexe runtime [list | show <id>] [--json]";
constexpr const char* kSandboxUsage = "usage: lexe sandbox [--json]";
constexpr const char* kServiceUsage =
    "usage: lexe service [status <id> | enable <id> [--now] | disable <id>] "
    "[--json]";
constexpr const char* kCompatUsage =
    "usage: lexe compat <id> [--set <chain> | --auto] [--json]";
constexpr const char* kLaunchRefUsage =
    "usage: lexe launch-ref <id> [-o <run.lexe>]";
constexpr const char* kSignUpdateUsage =
    "usage: lexe sign-update <update.json> --key <keyfile.json>";
constexpr const char* kBuildUsage =
    "usage: lexe build <project-dir> [-o <out.lexe>] [--key <keyfile.json>]";
constexpr const char* kSdkUsage =
    "usage: lexe sdk verify <binary | project-dir | payload-dir> [--json] "
    "[--profile <tux32-core-1>]";

// -------------------------------------------------------- argument parsing

/// Result of the hand-rolled per-command argument scan.
struct Parsed {
    std::vector<std::string> positionals;
    std::set<std::string> flags;                 // value-less options present
    std::map<std::string, std::string> options;  // valued options
    std::vector<std::string> passthrough;        // everything after "--"
};

/// Scan `args` against the sets of recognised value-less flags and valued
/// options. When `collect_passthrough` is true, everything after a literal
/// "--" is collected verbatim (used by `lexe run`); otherwise "--" ends
/// option parsing and the rest are positionals. Unknown options and options
/// missing their value are UsageErrors carrying the command's usage line.
Parsed parse_arguments(const std::vector<std::string>& args,
                       const std::set<std::string>& known_flags,
                       const std::set<std::string>& known_options,
                       bool collect_passthrough, const std::string& usage) {
    Parsed out;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--") {
            if (collect_passthrough) {
                out.passthrough.assign(args.begin() +
                                           static_cast<std::ptrdiff_t>(i) + 1,
                                       args.end());
            } else {
                out.positionals.insert(out.positionals.end(),
                                       args.begin() +
                                           static_cast<std::ptrdiff_t>(i) + 1,
                                       args.end());
            }
            return out;
        }
        if (arg.size() > 1 && arg.front() == '-') {
            if (known_flags.count(arg) != 0) {
                out.flags.insert(arg);
                continue;
            }
            if (known_options.count(arg) != 0) {
                if (i + 1 >= args.size()) {
                    throw UsageError("missing value for " + arg + "\n" + usage);
                }
                out.options[arg] = args[++i];
                continue;
            }
            throw UsageError("unknown option \"" + arg + "\"\n" + usage);
        }
        out.positionals.push_back(arg);
    }
    return out;
}

/// Exactly `count` positional arguments, or a UsageError with the usage line.
void require_positionals(const Parsed& parsed, std::size_t count,
                         const std::string& usage) {
    if (parsed.positionals.size() != count) {
        throw UsageError(parsed.positionals.size() < count
                             ? "missing argument\n" + usage
                             : "unexpected argument \"" +
                                   parsed.positionals[count] + "\"\n" + usage);
    }
}

/// Required valued option, or a UsageError naming it.
const std::string& require_option(const Parsed& parsed, const std::string& name,
                                  const std::string& usage) {
    const auto it = parsed.options.find(name);
    if (it == parsed.options.end()) {
        throw UsageError("missing required option " + name + "\n" + usage);
    }
    return it->second;
}

// ------------------------------------------------------------- formatting

std::string join(const std::vector<std::string>& parts,
                 const std::string& separator) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out += separator;
        out += parts[i];
    }
    return out;
}

// Size, scope and update wording come from core/presentation, the one place
// both this CLI and the GTK Installer render them. They each used to carry a
// private copy, and the copies drifted — the Installer wrote "All users
// (system-wide)" where this wrote "System-wide", and an em dash in the type
// line where this wrote a hyphen.
using lexe::presentation::format_size;

/// Sum of the package's payload/ entry sizes (shown when the manifest gives
/// no install.estimatedSize).
std::uint64_t payload_size(const PackageReader& reader) {
    std::uint64_t total = 0;
    for (const PackageEntry& entry : reader.entries()) {
        if (entry.path.rfind("payload/", 0) == 0) {
            total += entry.uncompressed_size;
        }
    }
    return total;
}

/// Total size (bytes) of a directory tree; defined with `lexe apps`, which is
/// where it is also used. Declared here so `lexe info` can report the SAME disk
/// figure for an installed application instead of the manifest's estimate.
std::uint64_t dir_size(const fs::path& dir);

/// The size shown for a package: manifest estimate when given, else the
/// uncompressed payload size.
std::uint64_t display_size(const Manifest& manifest,
                           const PackageReader& reader) {
    return manifest.install_estimated_size != 0
               ? manifest.install_estimated_size
               : payload_size(reader);
}

std::string install_scope_text(const Manifest& manifest) {
    return presentation::install_scope_line(manifest.install_scope);
}

std::string update_policy_text(const Manifest& manifest) {
    return presentation::updates_line(manifest.updates_enabled,
                                      manifest.updates_manifest_url,
                                      manifest.updates_channel);
}

/// Can standard input supply an answer to a prompt, without the risk of waiting
/// forever for one that is never coming?
///
/// Two things qualify, and nothing else does:
///
///   * a TERMINAL. There is a person there; that is what the prompt is for.
///   * a REGULAR FILE. Every byte already exists, so the read is bounded by the
///     file, and somebody deliberately wrote the answer down (`lexe install
///     app.lexe < answer.txt`, which is how the test suite drives this).
///
/// A pipe, a socket and a character device do not. A pipe in particular is the
/// hazard this function exists for: `lexe install` with stdin an OPEN pipe that
/// nothing ever writes to was still sitting in getline at 180 seconds, because
/// the prompt was purely EOF-driven and never asked whether an answer could
/// arrive. /dev/null and a closed pipe cancelled instantly, so the failure is
/// invisible in every obvious test of it. A CI job whose stdin is an inherited
/// pipe hangs until something kills the build.
///
/// The simpler rule -- prompt only at a TTY -- was the other candidate and is
/// tempting. It is rejected for a specific reason: it would make the consent
/// path unobservable to any automated check on this project, because the suite
/// has no pty and drives every prompt through a `<` file redirect. "A capability
/// is a claim until a test demonstrates it" is the standing rule here, and
/// trading a hang for an untestable accept path is not an improvement. A
/// regular file also cannot produce the unbounded wait, which is the whole
/// defect, so the stricter rule would buy nothing this one does not.
bool stdin_can_answer() {
#ifdef _WIN32
    if (_isatty(_fileno(stdin)) != 0) return true;
    const HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    return h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_DISK;
#else
    if (::isatty(STDIN_FILENO) == 1) return true;
    struct stat st {};
    if (::fstat(STDIN_FILENO, &st) != 0) return false;
    return S_ISREG(st.st_mode) != 0;
#endif
}

/// Ask on stdin. Only "y"/"yes" (any case) confirms; EOF declines.
bool confirm(const std::string& question) {
    if (!stdin_can_answer()) {
        // PermissionError -> exit 5, "permission or consent required", which is
        // literally what happened: consent was required and could not be
        // obtained. It matches the code a DECLINED install already returns, so
        // `lexe install app.lexe && systemctl restart svc` behaves the same way
        // whether the user said no or was never able to be asked.
        //
        // Refusing rather than assuming "no" is deliberate. Printing
        // "installation cancelled" would claim a person made a choice, and
        // nobody did; the sentence below says what is actually true and names
        // the documented non-interactive path.
        //
        // The throw-site hint matters here: the PermissionError type fallback
        // is "Review the requested permissions, then re-run with
        // --accept-permissions", which is about package capabilities and is
        // wrong for this. ERRORS.md §3 gives the throw site priority for
        // exactly this reason.
        throw PermissionError(
            "cannot ask for confirmation: standard input is not a terminal and "
            "is not a file holding an answer, so this would wait for input that "
            "may never arrive",
            "Re-run with --yes to confirm without a prompt, or run it from a "
            "terminal.");
    }
    std::cout << question << " [y/N] " << std::flush;
    std::string line;
    if (!std::getline(std::cin, line)) {
        std::cout << "\n";
        return false;
    }
    const std::size_t begin = line.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) return false;
    const std::size_t end = line.find_last_not_of(" \t\r\n");
    std::string answer = line.substr(begin, end - begin + 1);
    std::transform(answer.begin(), answer.end(), answer.begin(),
                   [](unsigned char c) {
                       return static_cast<char>(
                           (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
                   });
    return answer == "y" || answer == "yes";
}

/// A short label for the local key state of a trust record (query view — no
/// package/signature is involved, so this is the record's own standing).
std::string local_key_state_label(const std::optional<TrustRecord>& rec) {
    if (!rec.has_value()) return "no-record";
    if (rec->blocked) return "blocked";
    if (rec->explicitly_trusted) return "explicitly-trusted";
    return "known";
}

/// The data-owner marker's key for `id`, if persistent data is retained.
std::optional<std::string> retained_data_owner(const Registry& registry,
                                               const std::string& id) {
    const fs::path owner = registry.data_owner_marker(id);
    std::error_code ec;
    if (!fs::is_regular_file(owner, ec)) return std::nullopt;
    std::string prior = util::slurp_text(owner);
    while (!prior.empty() && (prior.back() == '\n' || prior.back() == '\r' ||
                              prior.back() == ' ')) {
        prior.pop_back();
    }
    if (prior.empty()) return std::nullopt;
    return prior;
}

/// Did this machine ever hold an installation of `id`?
///
/// Nothing records "was installed, now is not" directly, so this reads the two
/// residues an install leaves OUTSIDE the application directory and that
/// `uninstall` deliberately does not delete (`purge` deletes both, which is why
/// a purged App ID answers 4 like one never installed):
///
///   * the local trust record (`trust/<id>.json`) with a bound publisher key.
///     `TrustStore::record_accept` is called from exactly two places, both of
///     them AFTER a committed install, so a record carrying a key means this
///     App ID was installed here. A keyless record is NOT evidence: `lexe trust
///     block <id>` creates one for an App ID that was never installed.
///   * retained application data. `uninstall` leaves it on
///     purpose, and it only exists because an installed application wrote it.
///     Kept as a second witness because `lexe trust forget --force` can delete
///     the first.
///
/// A CORRUPT trust record answers false. It is evidence that something wrote a
/// record for this id, but not evidence of what — and inferring an install from
/// a document we could not read would be exactly the kind of claim this runtime
/// does not make. The caller then falls back to "not found", which is the
/// answer it gave before this function existed.
bool was_installed_here(const Paths& paths, const Registry& registry,
                        const std::string& id) {
    if (registry.has_retained_data(id)) return true;
    try {
        const std::optional<TrustRecord> rec = TrustStore(paths).read(id);
        return rec.has_value() && !rec->public_key.empty();
    } catch (const CorruptTrustError&) {
        return false;
    }
}

/// Whether `lexe install` would refuse an already-verified package for a purely
/// LOCAL reason, plus the shared wording for saying so.
///
/// `lexe verify` and `lexe inspect` report the FORMAT-0.1 §6 pipeline, which is
/// deliberately about the PACKAGE — structure, signatures, hashes — and never
/// about this machine. That must not change: making `verify` FAIL for a local
/// reason would collapse two different concepts into one, and its exit codes
/// (0/3) are a documented compatibility promise scripts already depend on. But
/// a package can pass §6 in full and still be refused outright by `lexe install`
/// (exit 7) because its App ID is already bound HERE to a different signing key.
/// A user who was told "verification: OK", then could not install, was misled by
/// an omission rather than by the verdict. So the verdict and the exit code stay
/// exactly as they are, and a clearly separated note is printed beside them.
struct LocalInstallConflict {
    std::string app_id;
    std::string key_state;  // to_string(PublisherKeyState)
    std::string detail;     // the core's typed reason (trust.cpp)
    bool refuses = false;   // install would refuse for this LOCAL reason
    presentation::AuthenticityView view; // shared wording — never re-typed here
};

/// Evaluate a package that PASSED §6 against this machine's trust state.
/// Returns nullopt when that state cannot be read at all: this is an advisory
/// note attached to a verdict that must not depend on local state, so an absent
/// or unreadable LEXE_HOME must never change what `lexe verify` prints about the
/// package, nor the code it exits with.
std::optional<LocalInstallConflict>
local_install_conflict(const Manifest& manifest) {
    try {
        const Paths paths = Paths::detect();
        const Registry registry(paths);
        // Only reached for a package whose signature already verified, so
        // evaluate() weighs the LOCAL key relationship alone — the same
        // evaluation, from the same store, that install will perform.
        const TrustEvaluation eval = TrustStore(paths).evaluate(
            manifest.id, manifest.decoded_public_key(), SignatureState::Valid,
            retained_data_owner(registry, manifest.id));
        LocalInstallConflict c;
        c.app_id = manifest.id;
        c.key_state = to_string(eval.key_state);
        c.detail = eval.detail;
        c.refuses = !eval.allowed();
        c.view =
            presentation::present_authenticity(eval, manifest.publisher_name);
        return c;
    } catch (const std::exception&) {
        return std::nullopt; // local state never perturbs the §6 verdict
    }
}

/// Print the note beside a PASSING verification verdict. Nothing is printed when
/// install would not refuse: this block exists to warn, and a "local trust is
/// fine" line on every `lexe verify` would blur the very boundary its heading is
/// drawing. `--json` states it either way, so a script never has to read an
/// absent field as consent.
void print_local_install_conflict(
    const std::optional<LocalInstallConflict>& conflict) {
    if (!conflict.has_value() || !conflict->refuses) return;
    const presentation::AuthenticityView& view = conflict->view;
    std::cout << "\nLocal trust on this machine (NOT part of the verification "
                 "result above):\n"
              << "  `lexe install` will refuse this package (exit 7).\n"
              << "  " << view.key_text << "\n";
    // Both fingerprints, under the labels the install screen already uses: one
    // fingerprint on a "the key is different" note gives nothing to compare it
    // against, and a second set of labels for the same two values would be a
    // third wording of one fact.
    if (!view.expected_fingerprint_grouped.empty()) {
        std::cout << "  Expected (already installed): "
                  << view.expected_fingerprint_grouped << "\n"
                  << "  Presented (this package):     "
                  << view.fingerprint_grouped << "\n";
    }
    // presentation::remedy verbatim — the SAME way out the Installer renders in
    // this same situation and the install refusal names. A pointer alone will
    // not do: no command prints this procedure, so `lexe trust show` would send
    // the reader somewhere that does not answer them. Re-typing it here is how
    // the copies drift apart, so it is rendered from the one shared source.
    if (!view.remedy.empty()) {
        std::istringstream remedy(view.remedy);
        std::string line;
        while (std::getline(remedy, line)) std::cout << "  " << line << "\n";
    }
    std::cout << "  See `lexe trust show " << conflict->app_id
              << "` for this App ID's local trust record.\n";
}

/// The same fact for `--json`. Emitted for every package that verified, refused
/// or not, so a script branches on a field instead of on an absence.
ordered_json local_install_conflict_json(const LocalInstallConflict& conflict) {
    ordered_json j;
    j["appId"] = conflict.app_id;
    j["keyState"] = conflict.key_state;
    // The one field to branch on. `ok` and the exit code stay about the PACKAGE;
    // this stays about this machine.
    j["installWouldRefuse"] = conflict.refuses;
    j["detail"] = conflict.detail;
    if (!conflict.view.expected_fingerprint_grouped.empty()) {
        j["expectedFingerprint"] = conflict.view.expected_fingerprint_grouped;
    }
    return j;
}

/// The install confirmation screen — a TRUTHFUL two-dimensional authenticity +
/// local-trust view (never a single "verified" line), truthful per-permission
/// enforcement, and the real isolation state for this platform. The signature
/// has already been validated by the caller, so it is presented as Valid.
/// Renders the screen and returns the trust evaluation behind it, so the caller
/// can refuse instead of asking a question whose answer cannot matter.
TrustEvaluation print_primary_screen(const Manifest& manifest,
                                     const fs::path& package,
                                     std::uint64_t size_bytes,
                                     const Paths& paths) {
    const Registry registry(paths);
    const TrustEvaluation eval = TrustStore(paths).evaluate(
        manifest.id, manifest.decoded_public_key(), SignatureState::Valid,
        retained_data_owner(registry, manifest.id));
    const presentation::AuthenticityView auth =
        presentation::present_authenticity(eval, manifest.publisher_name);

    const std::unique_ptr<IsolationBackend> backend =
        make_isolation_backend(paths);
    const IsolationCapabilities caps = backend->capabilities();
    const presentation::IsolationView iso = presentation::present_isolation(caps);
    const NormalizedPermissions perms = normalize_permissions(manifest.permissions);

    std::cout << util::display_safe(manifest.name) << "\n"
              << "Published by " << util::display_safe(manifest.publisher_name)
              << " (publisher identity not independently verified)\n"
              << "Version " << manifest.version << "\n\n"
              << "Authenticity & local trust:\n"
              << "  " << util::display_safe(auth.headline) << "\n"
              << "  " << util::display_safe(auth.signature_text) << "\n"
              << "  " << util::display_safe(auth.key_text) << "\n";
    // When the key CHANGED, both fingerprints, labelled — one fingerprint on a
    // "the signing key has changed" screen gives nothing to compare against.
    if (auth.expected_fingerprint_grouped.empty()) {
        std::cout << "  Signing key fingerprint: " << auth.fingerprint_grouped
                  << "\n";
    } else {
        std::cout << "  Expected (already installed): "
                  << auth.expected_fingerprint_grouped << "\n"
                  << "  Presented (this package):    "
                  << auth.fingerprint_grouped << "\n";
    }
    // "Package file:", not "Source:". The Installer's "Source:" block states the
    // packaging MODE — "Bundled package — all application files are contained in
    // <file>" (presentation::source_line, from SPEC "Opening a .lexe File") —
    // while this line is a filesystem PATH. One label on two unrelated facts
    // left a reader who had seen both screens unable to tell which one "Source"
    // meant, and SPEC fixes the GUI's meaning, so the CLI's label is the one
    // that moves. It also matches the "Package: <path>" header `lexe info` and
    // `lexe inspect` already print for the same value.
    std::cout << "  " << auth.identity_caveat << "\n\n"
              << "Package file:\n  " << package.string() << "\n\n"
              << "Application Type:\n  "
              << presentation::application_type_line(
                     manifest.application_type, manifest.architectures,
                     host_architecture())
              << "\n\n"
              << "Permissions:\n";
    if (perms.ids.empty()) {
        std::cout << "  (none requested)\n";
    } else {
        for (const presentation::PermissionView& row :
             presentation::present_permissions(perms.ids, caps)) {
            std::cout << "  - " << row.title << "  [" << row.enforcement << "]\n";
        }
    }
    if (registry.is_installed(manifest.id)) {
        try {
            const InstallationRecord rec = registry.read_record(manifest.id);
            const presentation::PermissionDeltaView dv =
                presentation::present_permission_delta(permission_delta(
                    normalized_from_ids(rec.approved_permissions), perms));
            if (dv.expands) {
                std::cout << "  New permissions this update requests (separate "
                             "approval required):\n";
                for (const std::string& a : dv.added) {
                    std::cout << "    + " << a << "\n";
                }
            }
        } catch (const Error&) {
        }
    }
    std::cout << "\nInstallation:\n  " << install_scope_text(manifest) << "\n  "
              << format_size(size_bytes) << "\n\n"
              << "Updates:\n  " << update_policy_text(manifest) << "\n\n"
              << "Isolation on this platform:\n  " << iso.headline << "\n";
    for (const std::pair<std::string, std::string>& c : iso.controls) {
        std::cout << "    " << c.first << ": " << c.second << "\n";
    }
    std::cout << "  " << iso.platform_caveat << "\n";
    // The remedy is deliberately NOT printed here. When this screen refuses,
    // the caller throws immediately and the typed error carries the same
    // procedure — and that error is also the only thing a `--yes` run sees, so
    // it has to stand alone anyway. Printing both put it on screen twice.
    // The Installer, which has no exception to show, renders auth.remedy.
    return eval;
}

constexpr int kLabelWidth = 15;

void print_kv(const std::string& label, const std::string& value) {
    std::cout << "  " << std::left << std::setw(kLabelWidth) << label << " "
              << util::display_safe(value) << "\n";
}

/// Shared manifest block of `lexe info` (package and installed modes).
/// `updates_override` replaces the manifest's update-policy line. An INSTALLED
/// application's effective policy lives in its registry record, not in the
/// manifest: `lexe source set` can add an update URL the manifest never had, and
/// without this the same screen printed "No automatic updates" four lines above
/// the configured "Update source:".
void print_manifest_info(const Manifest& manifest, std::uint64_t size_bytes,
                         const std::string& updates_override = "") {
    print_kv("Name:", manifest.name);
    print_kv("Id:", manifest.id);
    print_kv("Version:", manifest.version);
    print_kv("Publisher:", manifest.publisher_name);
    if (!manifest.publisher_website.empty()) {
        print_kv("Website:", manifest.publisher_website);
    }
    // The same "Native Linux — x86_64" the install screen and the Installer
    // show; this line used to invent a third format ("native (x86_64)") for the
    // one fact all three describe.
    print_kv("Type:", presentation::application_type_line(
                          manifest.application_type, manifest.architectures,
                          host_architecture()));
    print_kv("Entrypoint:", manifest.entrypoint_executable);
    print_kv("Install:",
             manifest.install_mode + ", " + manifest.install_scope + " scope");
    // "Install size", not "Size": the header line above already prints the
    // .lexe FILE size, and two unlabelled figures that disagree (11 KB
    // compressed, 27 KB installed) invite the reader to assume one of them is
    // wrong.
    print_kv("Install size:", format_size(size_bytes));
    // Human titles, as `lexe inspect` and the install screen show them — this
    // line used to print raw ids ("user-files-selected"), so the one command a
    // user runs to decide whether to trust a package named its permissions
    // differently from every other surface. Raw ids remain in `--json`.
    std::vector<std::string> permission_titles;
    permission_titles.reserve(manifest.permissions.size());
    for (const std::string& id : manifest.permissions) {
        permission_titles.push_back(presentation::describe_permission(id));
    }
    print_kv("Permissions:", permission_titles.empty()
                                 ? "(none)"
                                 : join(permission_titles, ", "));
    print_kv("Updates:", updates_override.empty()
                            ? update_policy_text(manifest)
                            : updates_override);
}

/// manifest.to_json() re-parsed so it can be embedded in --json documents.
ordered_json manifest_json(const Manifest& manifest) {
    return ordered_json::parse(manifest.to_json());
}

// ------------------------------------------------------------- commands

int cmd_install(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(
        args,
        {"--yes", "--accept-permissions", "--trust", "--approve-compile",
         "--allow-downgrade"},
        {"--channel"}, false, kInstallUsage);
    require_positionals(parsed, 1, kInstallUsage);
    const fs::path package(parsed.positionals[0]);
    const Paths paths = Paths::detect();

    // FORMAT-0.1 §6 pipeline including the architecture stage; a failing
    // package throws VerificationError (exit 3) before anything else happens.
    const Manifest manifest =
        verify_package_or_throw(package, /*check_architecture=*/true);

    // Say plainly that this REPLACES something, and whether it moves backwards.
    // `lexe update` refuses a downgrade outright (FORMAT-0.1 §7 check 7);
    // install allows one, because deliberately reinstalling an older build is a
    // reasonable thing to do — but it must not happen silently. `lexe rollback`
    // only ever moves to an OLDER retained version, so a downgrade nobody
    // noticed leaves the newer build retained on disk with no way to reach it.
    // Printed before the prompt AND under --yes, so it is in the transcript
    // either way.
    {
        const Registry registry(paths);
        if (registry.is_installed(manifest.id)) {
            const std::string installed = registry.current_version(manifest.id);
            if (installed == manifest.version) {
                std::cout << "Reinstalling " << util::display_safe(manifest.name) << " " << installed
                          << " over the same version.\n";
            } else if (version_less(manifest.version, installed)) {
                std::cout << "Downgrade: this replaces the installed version "
                          << installed << " with the older " << manifest.version
                          << ".\n"
                          << "  `lexe rollback` moves to an older version, so it "
                             "cannot bring "
                          << installed << " back afterwards.\n";
            } else {
                std::cout << "This replaces the installed version " << installed
                          << " with " << manifest.version << ".\n";
            }
        }
    }

    if (parsed.flags.count("--yes") == 0) {
        std::uint64_t size = manifest.install_estimated_size;
        if (size == 0) {
            const PackageReader reader(package);
            size = payload_size(reader);
        }
        const TrustEvaluation eval =
            print_primary_screen(manifest, package, size, paths);
        // Do not ask a question whose answer cannot matter. The trust decision
        // is already made at this point; installing would throw the same typed
        // error after the user had read the whole screen and typed "y".
        eval.throw_if_rejected();
        std::cout << "\n";
        if (!confirm("Install " + manifest.name + " " + manifest.version +
                     "?")) {
            // Declining is a valid user choice and still must not exit 0.
            //
            // docs/ERRORS.md section 6 rejected exit 0 for an
            // already-current install on the grounds that "exit 0 would
            // make `install` claim it had installed something it had not".
            // Declining is the same claim: `lexe install app.lexe &&
            // systemctl restart svc` proceeded to restart a service whose
            // new version the user had just refused.
            //
            // 5 is "permission or consent required", which is exactly what
            // happened -- consent was required and withheld. It is not an
            // error in the sense of something going wrong, and the
            // taxonomy already separates that from exit 1.
            std::cerr << "installation cancelled\n";
            return 5;
        }
    }

    Installer installer(paths);
    InstallOptions opts;
    const auto channel = parsed.options.find("--channel");
    if (channel != parsed.options.end()) opts.channel = channel->second;
    // Approving new permissions on an update is a separate, explicit act
    // (runtime-trust WS5) — never implied by --yes.
    opts.allow_permission_expansion =
        parsed.flags.count("--accept-permissions") != 0;
    // Deliberately NOT implied by --yes: confirming an action is not the same
    // as choosing a different one (FORMAT-0.1 §7.1).
    opts.allow_downgrade = parsed.flags.count("--allow-downgrade") != 0;
    // Explicitly TRUSTING the signing key locally is a separate act from
    // consenting to this install (runtime-trust WS4) — also never implied by
    // --yes. A plain install still records the App-ID/key binding as accepted.
    opts.explicit_trust = parsed.flags.count("--trust") != 0;
    // ADMIN COMPILE APPROVAL (Definitive Architecture §5/§7). Installing a
    // portable package COMPILES its source here; that is an operation the
    // owner of the installation authorizes on purpose, and --yes is consent to
    // an install, not to running a build. Announce what is about to happen
    // before it does, because "Installed" would otherwise be the first the
    // user hears of a compile.
    opts.approve_compile = parsed.flags.count("--approve-compile") != 0;
    if (manifest.application_kind == ApplicationType::Portable &&
        opts.approve_compile) {
        const ToolchainReport toolchain = probe_toolchain(manifest.build);
        std::cout << "This package carries source, not a program. Installing "
                     "it compiles\n"
                     "  " << manifest.build.source_dir << " for "
                  << host_architecture()
                  << " with `" << to_string(manifest.build.system)
                  << "`, unprivileged and\nisolated, with the network denied.\n"
                  << "  " << toolchain.summary << "\n\n";
    }

    const InstallResult result = installer.install(package, opts);

    std::cout << "Installed " << util::display_safe(manifest.name) << " " << result.version << " ("
              << result.id << ")\n"
              << "Location: " << result.app_dir.string() << "\n";
    if (manifest.application_kind == ApplicationType::Portable) {
        std::cout << "Compiled here for " << host_architecture()
                  << "; it runs natively from now on.\n";
    }
    return 0;
}

int cmd_run(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(
        args,
        {"--attached-terminal", "--no-terminal", "--detach", "--wait",
         "--quiet-chain"},
        {"--chain"}, true, kRunUsage);
    require_positionals(parsed, 1, kRunUsage);

    RunRequest request;
    request.id = parsed.positionals[0];
    request.args = parsed.passthrough;
    // Set by .LEXE itself when it re-enters inside the terminal it chose for a
    // console application (Definitive Architecture §14.4); prevents a loop.
    request.attached_terminal = parsed.flags.count("--attached-terminal") != 0;
    request.allow_terminal_spawn = parsed.flags.count("--no-terminal") == 0;
    request.detach = parsed.flags.count("--detach") != 0;
    request.wait_for_exit = parsed.flags.count("--wait") != 0;
    request.quiet_chain = parsed.flags.count("--quiet-chain") != 0;
    if (request.detach && request.wait_for_exit) {
        throw UsageError("--detach and --wait contradict each other");
    }
    if (const auto chain = parsed.options.find("--chain");
        chain != parsed.options.end()) {
        request.chain_override = chain->second;
    }

    // §5: a `service` detaches by declaration. `--wait` is how a developer
    // watches one run in the foreground without editing its manifest, and it
    // is deliberately the exception rather than the default — the manifest
    // says what the application IS.
    const Paths paths = Paths::detect();
    if (request.wait_for_exit) {
        try {
            const Manifest manifest = Registry(paths).read_manifest(request.id);
            if (manifest.launch_mode == LaunchMode::Service) {
                std::cout << "Running a service in the foreground because "
                             "--wait was given; it normally detaches.\n";
            }
        } catch (const Error&) {
            // Not installed, or an unreadable manifest: run_application below
            // reports that properly. Saying nothing here is not a failure.
        }
    }
    const ExecutionReport report = run_application(paths, request);

    if (report.detached) {
        // There is no exit code to propagate: nothing waited for it. Say that
        // rather than returning a 0 that looks like "it finished successfully".
        std::cout << report.id << " started in the background";
        if (report.launch_mode == "service") std::cout << " (service)";
        std::cout << ".\n"
                  << "Nothing supervises it: .LEXE does not restart it, does "
                     "not start it at login, and\nhas no status to report. "
                     "Stop it the way you would any process.\n";
        return 0;
    }
    // The child's exit code is propagated verbatim (SPEC "Installed
    // Application Representation").
    return report.exit_code;
}

int cmd_update(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(
        args, {"--all", "--check", "--accept-permissions"}, {}, false,
        kUpdateUsage);
    const bool all = parsed.flags.count("--all") != 0;
    const bool check_only = parsed.flags.count("--check") != 0;
    const bool accept_perms = parsed.flags.count("--accept-permissions") != 0;
    if (all) {
        require_positionals(parsed, 0, kUpdateUsage);
    } else {
        require_positionals(parsed, 1, kUpdateUsage);
    }

    const Paths paths = Paths::detect();
    Updater updater(paths);

    const auto update_one = [&](const std::string& id) {
        const UpdateCheck chk = updater.check(id);

        // FORMAT-0.1 §7.1: a runtime MUST NOT describe this state in a way that
        // implies more than was verified. "Up to date" is a claim about what
        // exists; what was verified is only what the SOURCE offered.
        //
        // `lexe update` used to say "up to date (1.0.0)" with no attribution at
        // all -- exactly the sentence §7.1 forbids, and on the command a user
        // actually runs rather than on `--check`.
        //
        // And a source offering a version LOWER than the installed one was
        // reported identically to the healthy case. That is the one externally
        // visible symptom of the freeze/rollback attack §7.1 documents as
        // undefended: a source that has started advertising older releases is
        // behaving anomalously, and saying "up to date" about it is the runtime
        // reassuring a user about the thing they should be suspicious of.
        // Detection costs nothing here, and it is the only detection 0.1 offers.
        const auto report_no_update = [&] {
            const int rel = compare_versions(chk.available_version,
                                             chk.installed_version);
            if (rel < 0) {
                std::cout << id << ": the update source offers "
                          << chk.available_version << ", which is OLDER than the "
                          << "installed " << chk.installed_version << "\n"
                          << "  This is not an update and was not applied. A "
                             "source that advertises an older\n"
                          << "  release than you have is behaving oddly: it may "
                             "be misconfigured, or it may\n"
                          << "  be holding you back from a newer one. Format 0.1 "
                             "does not protect update\n"
                          << "  freshness, so this report is the only signal "
                             "there is.\n";
                return;
            }
            // Attributed, not asserted: this says what the source offered.
            std::cout << id << ": no newer version offered by its update source "
                      << "(installed " << chk.installed_version
                      << ", source offers " << chk.available_version << ")\n";
        };

        if (check_only) {
            if (chk.update_available) {
                std::cout << id << ": update available: "
                          << chk.installed_version << " -> "
                          << chk.available_version << "\n";
            } else {
                report_no_update();
            }
            return;
        }
        if (!chk.update_available) {
            report_no_update();
            return;
        }
        const InstallResult result = updater.apply(id, accept_perms);
        std::cout << id << ": updated " << chk.installed_version << " -> "
                  << result.version << "\n";
    };

    if (!all) {
        update_one(parsed.positionals[0]);
        return 0;
    }

    const Registry registry(paths);
    const std::vector<std::string> ids = registry.list_installed();
    if (ids.empty()) {
        std::cout << "no applications installed\n";
        return 0;
    }
    bool failed = false;
    for (const std::string& id : ids) {
        try {
            if (registry.read_record(id).update_url.empty()) {
                std::cout << id << ": no update source configured (skipped)\n";
                continue;
            }
            update_one(id);
        } catch (const std::exception& e) {
            std::cerr << "lexe: " << id << ": " << e.what() << "\n";
            failed = true;
        }
    }
    return failed ? 1 : 0;
}

/// `lexe remove` is RETIRED, not aliased, and the reason is in the flag it had.
///
/// It had three modes: app-only (kept data AND cache), `--remove-cache`, and
/// `--purge-data`, which deleted data but deliberately KEPT the local trust
/// record. `lexe purge` deletes the trust record too -- that is its point. An
/// alias from `remove --purge-data` to `purge` would therefore start deleting
/// trust decisions under a name whose documented behaviour was to keep them,
/// and `remove` mapped to `uninstall` would change what happens to the cache.
/// Two verbs that mean what they say are the decision; a third that silently
/// means something new would undo it. docs/COMPATIBILITY.md promises exit codes,
/// not verb names, and this is a usage error (2) that names both replacements.
int cmd_remove_retired(const std::vector<std::string>& args) {
    (void)args;
    throw UsageError(
        "`lexe remove` has been replaced by two commands:\n"
        "  lexe uninstall <id>   remove the program; keep its data, its trust "
        "decision, its preferences and its error history\n"
        "  lexe purge <id>       make .LEXE forget it: the program, its data, its "
        "trust decision (including any local block), its preferences and its "
        "error history\n"
        "`remove --purge-data` used to KEEP the trust decision, and `purge` does "
        "not -- which is why neither is an alias for the old command.");
}

int cmd_uninstall(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--yes"}, {}, false, kUninstallUsage);
    require_positionals(parsed, 1, kUninstallUsage);
    const std::string& id = parsed.positionals[0];

    const Paths paths = Paths::detect();
    const Registry registry(paths);
    if (!registry.is_installed(id)) {
        // Two different facts shared one code AND one sentence. `uninstall
        // <typo>` and `uninstall <application this machine removed an hour
        // ago>` both exited 4 saying "application not installed: <id>", so a
        // caller could tell them apart on neither channel it can read. An
        // independent pass measured 4 in 40 of 40 forced `uninstall||uninstall`
        // races, where the loser is always in the second position.
        //
        // The second one is not an error about the argument: the App ID is
        // real, this machine knows it, and the state the command asks for
        // already holds. That is the operation conflict docs/ERRORS.md §6
        // describes -- the same category and the same argument used for
        // installing an already-current version (bdf3156) and for rolling back
        // with nowhere to go (28e174d).
        //
        // Not exit 0, for §6's reason: exit 0 from `uninstall` asserts that this
        // invocation removed the application, and `lexe uninstall app && rm -rf
        // /srv/app-data` should not be told a removal happened here that did
        // not. Not 4 either, which is what a mistyped id still gets, asserted
        // beside this in the tests -- and what a PURGED App ID gets, because a
        // purge leaves nothing that could show it was ever here.
        if (purge_pending(paths, id)) throw purge_unfinished_error(id);
        if (was_installed_here(paths, registry, id)) {
            throw BusyError(
                "nothing to uninstall: " + id +
                    " is not installed (this machine uninstalled it earlier)",
                "Nothing changed because the requested state already holds. "
                "What uninstall keeps for a returning installation -- data, "
                "trust decision, preferences, error history -- is still here; "
                "`lexe purge " + id + "` removes it. An App ID this machine "
                "has never installed would have exited 4.");
        }
        throw NotFoundError("application not installed: " + id);
    }
    if (parsed.flags.count("--yes") == 0) {
        if (!confirm("Uninstall " + id + "? Its data, trust decision and "
                     "preferences are kept for a later reinstall.")) {
            // Declining the prompt is a valid user choice, not an error.
            std::cerr << "uninstall cancelled\n";
            return 0;
        }
    }
    Installer(paths).uninstall(id);
    std::cout << "Uninstalled " << id << "\n";
    // Say what was kept, from the same table the installer used -- a reinstall
    // inherits exactly these, and the user should not have to guess which.
    std::vector<std::string> kept;
    for (const AppStateEntry& e : present_entries(app_state_table(paths, id))) {
        if (e.fate == StateFate::SurvivesUninstall) kept.push_back(e.what);
    }
    if (!kept.empty()) {
        std::cout << "  Kept for a later reinstall:\n";
        for (const std::string& k : kept) std::cout << "    - " << k << "\n";
        std::cout << "  `lexe purge " << id << "` removes these as well.\n";
    }
    return 0;
}

int cmd_purge(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--yes"}, {}, false, kPurgeUsage);
    require_positionals(parsed, 1, kPurgeUsage);
    const std::string& id = parsed.positionals[0];

    const Paths paths = Paths::detect();
    // FORMAT-0.1 §9.5: removing persistent data "MUST require an explicit,
    // separate instruction" and a confirmation of removal "MUST NOT be
    // interpreted as consent to discard data". `purge` IS that separate
    // instruction -- a different verb from `uninstall`, not a flag on it -- and
    // the question below names the data and the trust decision explicitly.
    if (parsed.flags.count("--yes") == 0) {
        if (!confirm("Purge " + id + "? .LEXE will forget it entirely: the "
                     "program, its data, its trust decision (including any "
                     "local block), its preferences and its error history. "
                     "This cannot be undone.")) {
            std::cerr << "purge cancelled\n";
            return 0;
        }
    }
    const Installer::PurgeReport report = Installer(paths).purge(id);
    std::cout << (report.finished_interrupted ? "Finished purging " : "Purged ")
              << id << "; .LEXE holds no state for it now\n";
    for (const std::string& r : report.removed) {
        std::cout << "  removed: " << r << "\n";
    }
    std::cout << "  Files the application wrote outside .LEXE's own storage, "
                 "if any, were not touched.\n";
    return 0;
}

int cmd_repair(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--approve-compile"}, {}, false, kRepairUsage);
    require_positionals(parsed, 1, kRepairUsage);
    const std::string& id = parsed.positionals[0];

    RepairOptions repair_opts;
    repair_opts.approve_compile = parsed.flags.count("--approve-compile") != 0;

    Installer installer(Paths::detect());
    const RepairReport report = installer.repair(id, std::nullopt, repair_opts);
    if (report.ok) {
        if (report.repaired_files.empty()) {
            std::cout << id << " is healthy; nothing to repair\n";
        } else {
            std::cout << "Repaired " << report.repaired_files.size()
                      << " file(s) of " << id << ":\n";
            for (const std::string& file : report.repaired_files) {
                std::cout << "  " << file << "\n";
            }
        }
        return 0;
    }
    // WHY, when repair knows why.
    //
    // This used to be one sentence for every failure, with the generic
    // package-verification hint attached — so a repair blocked by locally
    // TAMPERED digest records told the user to re-download a package that had
    // verified perfectly, and a `source.txt` redirected at a foreign-key package
    // said nothing about the key at all. The second is the fingerprint of
    // somebody having edited that file, and it is exactly the kind of event
    // reported well elsewhere in this runtime.
    std::string message = id + " has " +
                          std::to_string(report.corrupt_files.size()) +
                          " corrupt or missing file(s) that could not be "
                          "repaired: " +
                          join(report.corrupt_files, ", ");
    if (!report.blocked_reason.empty()) {
        message += "\n  repair could not proceed: " + report.blocked_reason;
    }
    throw VerificationError(
        message,
        !report.blocked_hint.empty()
            ? report.blocked_hint
            : (report.blocked_reason.empty()
                   ? "Reinstall from the original package to repair."
                   : "The reason above is why the repair stopped; it is not "
                     "necessarily a problem with the package itself."));
}

// A directory plus every subdirectory under it (bounded), used as dependency
// search paths so an app's own bundled libraries resolve first.
std::vector<fs::path> gather_dirs(const fs::path& root) {
    std::vector<fs::path> dirs{root};
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(root, ec);
         it != fs::recursive_directory_iterator() && dirs.size() < 4096;
         it.increment(ec)) {
        if (it->is_directory(ec)) dirs.push_back(it->path());
    }
    return dirs;
}

// The likely main executable in a payload directory: a dynamically linked ELF
// executable/PIE (has a program interpreter). Deterministic (first by path).
fs::path find_main_executable(const fs::path& dir) {
    std::error_code ec;
    std::vector<fs::path> found;
    for (auto it = fs::recursive_directory_iterator(dir, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const elf::ElfInfo info = elf::read(it->path());
        if (info.is_elf && info.has_interpreter) found.push_back(it->path());
    }
    std::sort(found.begin(), found.end());
    return found.empty() ? fs::path() : found.front();
}

// A CLI target resolved to the root binary and its dependency search paths.
// For a project folder, identity fields are filled from the manifest.
struct ResolvedTarget {
    fs::path root;
    std::vector<fs::path> search;
    std::string app_name, app_id, app_version;
    std::vector<std::string> permissions;
};

// Resolve a positional target — a binary, a project folder (lexe.json +
// payload/), or a payload directory — to its root executable and the search
// paths its bundled libraries resolve against. Shared by `analyze` and
// `sdk verify` so both walk the exact same discovery path. Throws
// NotFoundError; `noun` names the command in the "nothing found" message.
ResolvedTarget resolve_binary_target(const fs::path& target, const char* noun) {
    ResolvedTarget out;
    std::error_code ec;
    if (fs::is_regular_file(target, ec)) {
        out.root = target;
        if (target.has_parent_path()) {
            out.search = gather_dirs(target.parent_path());
        }
    } else if (fs::is_directory(target, ec)) {
        fs::path payload = target;
        const fs::path manifest_file = target / "lexe.json";
        if (fs::is_regular_file(manifest_file, ec) &&
            fs::is_directory(target / "payload", ec)) {
            payload = target / "payload";
            try {
                const Manifest m = Manifest::parse(util::slurp(manifest_file));
                out.app_name = m.name;
                out.app_id = m.id;
                out.app_version = m.version;
                out.permissions = m.permissions;
                out.root = payload / fs::path(m.entrypoint_executable);
            } catch (const Error&) {
                // Fall back to auto-detection below.
            }
        }
        out.search = gather_dirs(payload);
        if (out.root.empty() || !fs::is_regular_file(out.root, ec)) {
            out.root = find_main_executable(payload);
        }
        if (out.root.empty()) {
            throw NotFoundError(
                "no ELF executable found under " + payload.string(),
                "`lexe " + std::string(noun) +
                    "` takes a binary, a project folder, or a payload "
                    "directory. If this is a project folder, build its payload "
                    "first.");
        }
    } else {
        throw NotFoundError(
            "no such file or directory: " + target.string(),
            "Pass an executable, a project folder, or a payload folder to "
            "analyze.");
    }
    return out;
}

int cmd_analyze(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {"--profile"}, false, kAnalyzeUsage);
    require_positionals(parsed, 1, kAnalyzeUsage);
    const fs::path target(parsed.positionals[0]);

    RuntimeProfile profile = RuntimeProfile::CorePortable;
    const auto pf = parsed.options.find("--profile");
    if (pf != parsed.options.end()) {
        profile = runtime_profile_from_string(pf->second); // UsageError on bad id
    }

    const ResolvedTarget t = resolve_binary_target(target, "analyze");
    const fs::path& root = t.root;
    const std::string& app_name = t.app_name;
    const std::string& app_id = t.app_id;
    const std::string& app_version = t.app_version;
    const std::vector<std::string>& permissions = t.permissions;

    DependencyOptions opts;
    opts.payload_search_paths = t.search;
    DependencyReport deps = analyze_dependencies(root, opts);
    if (!deps.root_info.is_elf) {
        throw Error(root.string() +
                    " is not an ELF binary; `lexe analyze` inspects native "
                    "executables");
    }

    // Ask the SECOND question too, and say which one each answer belongs to.
    //
    // The analysis above is advisory — it searches the payload directly, which
    // is the right way to answer "what does this need and where would I get
    // it". It is the wrong way to answer "will this start", because the dynamic
    // loader does not know the payload exists; it reaches it only through an
    // $ORIGIN-relative rpath.
    //
    // Reporting only the first answer made this the pre-ship check that says
    // "0 unresolved" about a package the runtime then refuses to launch. A
    // publisher runs `lexe analyze` precisely to avoid shipping that, so the
    // one place it must not be silent is the one where it was.
    DependencyOptions contract_opts = opts;
    contract_opts.runtime_contract = true;
    std::vector<std::string> unreachable;
    bool contract_checked = false;
    try {
        const DependencyReport contract = analyze_dependencies(root, contract_opts);
        contract_checked = true;
        for (const Dependency* d : contract.of_kind(DependencyKind::Unresolved)) {
            unreachable.push_back(d->soname);
        }
        for (const Dependency& d : contract.dependencies) {
            if (d.origin != DependencyOrigin::Elsewhere) continue;
            if (d.kind == DependencyKind::Forbidden) continue;
            if (std::find(unreachable.begin(), unreachable.end(), d.soname) ==
                unreachable.end()) {
                unreachable.push_back(d.soname);
            }
        }
    } catch (const std::exception&) {
        // Leave contract_checked false. "We did not look" must never render as
        // "all clear" — which is why the report carries the flag as well as the
        // list.
    }

    BuildReport report = assemble_report(std::move(deps), profile);
    report.app_name = app_name;
    report.app_id = app_id;
    report.app_version = app_version;
    report.permissions = permissions;
    report.runtime_unreachable = std::move(unreachable);
    report.runtime_contract_checked = contract_checked;

    if (parsed.flags.count("--json") != 0) {
        std::cout << build_report_json(report).dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    } else {
        std::cout << render_build_report_text(report);
        if (!report.profile_assessment.warnings.empty()) {
            std::cout << "Profile notes (" << runtime_profile_info(profile).name
                      << "):\n";
            for (const std::string& w : report.profile_assessment.warnings) {
                std::cout << "  ! " << w << "\n";
            }
        }
    }
    // TYPED exit, matching `sdk verify`: 0 when the loader can reach every
    // dependency, 3 when it cannot.
    //
    // This used to return 0 unconditionally, on the reasoning that "analysis is
    // informational; the report content conveys issues". That is true of a human
    // reading the report and false of everything else. `analyze` is the pre-ship
    // gate — it is what a publisher and a CI job run precisely to avoid shipping
    // a package that cannot start — and exiting 0 meant every scripted
    // integration silently passed exactly those packages. REFERENCE-POLICY §3
    // says exit codes are the contract that tells a script what happened, and
    // "this will not start" is something a script needs told.
    //
    // 3 rather than a new code, because `sdk verify` already returns 3 for a
    // non-conformant verdict and `verify` returns 3 for a package not accepted.
    // A reader should not have to learn a third convention for the same shape of
    // answer.
    //
    // The obvious objection — that this breaks ordinary inspection of a loose
    // binary — was measured rather than assumed, and does not hold: a normal
    // dynamically linked program's libc is a host interface, reachable inside
    // the sandbox, so its contract is SATISFIED and this does not fire. It fires
    // for the case it is about: a library the loader cannot reach at launch.
    //
    // Note the deliberate asymmetry with the advisory count. An unsatisfied
    // contract is not the same as "unresolved dependencies", and changing what
    // `unresolved` means would collapse the two questions back into one, which
    // was the original defect.
    if (report.runtime_contract_checked && !report.runtime_unreachable.empty()) {
        return 3;
    }
    return 0;
}

// ---------------------------------------------------------------- sdk verify

// Resolve a `--profile <id>` to a Tux32 profile. Core 1 is the only shipped
// profile; an unknown id is a UsageError (speculative profiles are refused).
const Tux32Profile& sdk_profile_for(const std::string& id) {
    if (id == "tux32-core-1" || id == "core-1") return tux32_core_1();
    throw UsageError("unknown Tux32 profile \"" + id +
                     "\" (supported: tux32-core-1)");
}

// The sdk-verify result as JSON — a machine-consumable superset of the human
// report. Automation switches on "verdict"; "conformant" is the boolean gate.
ordered_json sdk_verify_json(const fs::path& target,
                             const Tux32Profile& profile,
                             const Core1VerifyResult& r) {
    ordered_json j;
    j["tool"] = "lexe sdk verify";
    j["profile"] = {
        {"id", profile.id},
        {"specVersion", profile.spec_version},
        {"executableFormat", profile.executable_format},
        {"cpuBaseline", profile.cpu_baseline},
        {"glibcCeiling", profile.glibc_ceiling()},
    };
    j["target"] = target.string();
    j["executable"] = r.selected_executable;
    j["architecture"] = r.architecture;
    j["verdict"] = to_string(r.verdict);
    j["conformant"] = r.conformant();
    j["requiredGlibc"] = r.required_glibc; // "" when nothing declares a need
    ordered_json offenders = ordered_json::array();
    for (const Core1Offender& o : r.symbol_offenders) {
        offenders.push_back({{"object", o.object}, {"version", o.version}});
    }
    j["symbolOffenders"] = std::move(offenders);
    j["bundle"] = r.bundle_candidates;
    j["hostInterfaces"] = r.host_interfaces;
    j["forbidden"] = r.forbidden;
    j["unresolved"] = r.unresolved;
    j["notes"] = r.notes;
    j["detail"] = r.detail;
    return j;
}

void render_sdk_verify_text(std::ostream& os, const Tux32Profile& profile,
                            const Core1VerifyResult& r) {
    const auto list = [&](const char* label,
                          const std::vector<std::string>& items) {
        if (items.empty()) return;
        os << label << ":\n";
        for (const std::string& s : items) os << "    " << s << "\n";
    };

    os << "Tux32 " << profile.id << " verification (spec " << profile.spec_version
       << ")\n";
    os << "  executable:    " << r.selected_executable << "\n";
    os << "  architecture:  "
       << (r.architecture.empty() ? std::string("unknown") : r.architecture)
       << "\n";
    os << "  cpu baseline:  " << profile.cpu_baseline << "\n";
    os << "  glibc ceiling: " << r.glibc_ceiling << "\n";
    if (!r.required_glibc.empty()) {
        os << "  requires glibc: " << r.required_glibc << "\n";
    }
    os << "\n  VERDICT: " << to_string(r.verdict) << "\n";
    os << "  " << r.detail << "\n\n";

    if (!r.symbol_offenders.empty()) {
        os << "Objects above the glibc ceiling:\n";
        for (const Core1Offender& o : r.symbol_offenders) {
            os << "    " << o.object << "  needs " << o.version << "\n";
        }
    }
    list("Libraries to bundle", r.bundle_candidates);
    list("Host-provided interfaces (not bundled)", r.host_interfaces);
    list("Forbidden (host driver) interfaces", r.forbidden);
    list("Unresolved dependencies", r.unresolved);
    if (!r.notes.empty()) {
        os << "Notes:\n";
        for (const std::string& n : r.notes) os << "  ! " << n << "\n";
    }
}

int cmd_sdk_verify(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {"--profile"}, false, kSdkUsage);
    require_positionals(parsed, 1, kSdkUsage);
    const fs::path target(parsed.positionals[0]);

    std::string profile_id = "tux32-core-1";
    const auto pf = parsed.options.find("--profile");
    if (pf != parsed.options.end()) profile_id = pf->second;
    const Tux32Profile& profile = sdk_profile_for(profile_id);

    // ONE dependency-analysis path: resolve exactly as `analyze` does, run the
    // shared dependency engine, then verify the resulting report — no second
    // analyzer, and the build host never becomes the compatibility target.
    const ResolvedTarget t = resolve_binary_target(target, "sdk verify");
    DependencyOptions opts;
    opts.payload_search_paths = t.search;
    const DependencyReport deps = analyze_dependencies(t.root, opts);
    const Core1VerifyResult r = verify_against_profile(deps, profile);

    if (parsed.flags.count("--json") != 0) {
        std::cout << sdk_verify_json(target, profile, r).dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    } else {
        render_sdk_verify_text(std::cout, profile, r);
    }

    // Typed exit: 0 = conformant (the ONLY case a build may claim the profile);
    // 3 = a non-conformant verdict (a verification failure, matching the tool's
    // exit-code model). The precise reason is the typed `verdict` in the output.
    return r.conformant() ? 0 : 3;
}

constexpr const char* kVersionUsage = "usage: lexe version [--json]";

// Report the platform's DISTINCT version axes: the runtime/CLI build version,
// the .lexe package-format version, and the Tux32 baseline. They evolve
// independently and are never conflated (Alpha requirement).
int cmd_version(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kVersionUsage);
    require_positionals(parsed, 0, kVersionUsage);
    const Tux32Profile& t = tux32_core_1();

    if (parsed.flags.count("--json") != 0) {
        ordered_json j;
        j["runtime"] = version::runtime_string();
        j["runtimeVersion"] = version::kRuntime;
        j["stage"] = version::kStage;
        j["packageFormat"] = version::kPackageFormat;
        j["tux32Baseline"] = {{"id", t.id}, {"specVersion", t.spec_version}};
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    } else {
        std::cout << "lexe " << version::runtime_string() << "\n";
        std::cout << "  runtime:        " << version::runtime_string() << "\n";
        std::cout << "  package format: " << version::kPackageFormat
                  << " (.lexe FORMAT-0.1)\n";
        std::cout << "  Tux32 baseline: " << t.id << " (spec " << t.spec_version
                  << ")\n";
    }
    return 0;
}

constexpr const char* kCompletionUsage =
    "usage: lexe completion [bash | zsh]";

// Shell completion (DX6): emit a minimal, dependency-free completion script
// for bash or zsh. `source <(lexe completion bash)`.
// The full top-level command surface — the single source of truth for the shell
// completion word lists, the "did you mean" suggester, and per-command help.
const std::vector<std::string>& known_commands() {
    static const std::vector<std::string> k = {
        "install",  "open",    "run",     "list",     "apps",     "info",
        "inspect",  "update",  "rollback", "repair",  "uninstall", "purge", "gc",
        "build",    "analyze", "sdk",     "pack",     "keygen",   "sign-update",
        "verify",   "trust",   "source",  "config",   "integrate", "doctor",
        "errors",   "compat",  "launch-ref", "completion", "version", "help",
        "runtime",  "sandbox", "service"};
    return k;
}

// Levenshtein distance (small strings only; used for typo suggestions).
std::size_t edit_distance(const std::string& a, const std::string& b) {
    std::vector<std::size_t> prev(b.size() + 1), cur(b.size() + 1);
    for (std::size_t j = 0; j <= b.size(); ++j) prev[j] = j;
    for (std::size_t i = 1; i <= a.size(); ++i) {
        cur[0] = i;
        for (std::size_t j = 1; j <= b.size(); ++j) {
            const std::size_t cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
        }
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

// The closest known command to `input`, or "" if none is within edit distance 2.
std::string suggest_command(const std::string& input) {
    std::string best;
    std::size_t best_d = 3;
    for (const std::string& c : known_commands()) {
        if (const std::size_t d = edit_distance(input, c); d < best_d) {
            best_d = d;
            best = c;
        }
    }
    return best;
}

/// The subcommand word list for each grouped command — the single source of
/// truth shared by every shell's completion script, so they cannot drift apart.
const std::vector<std::pair<std::string, std::string>>& subcommand_groups() {
    static const std::vector<std::pair<std::string, std::string>> k = {
        {"sdk", "verify"},
        {"trust", "show block unblock forget"},
        {"config", "list get set reset path"},
        {"source", "set"},
        {"completion", "bash zsh"},
    };
    return k;
}

/// The top-level command words, space-separated.
std::string command_words() {
    std::string cmds;
    for (const std::string& c : known_commands()) {
        cmds += (cmds.empty() ? "" : " ") + c;
    }
    return cmds;
}

std::string bash_completion_script() {
    std::string out =
        "# lexe bash completion. Load it with:\n"
        "#   source <(lexe completion bash)\n"
        "_lexe() {\n"
        "  local cur\n"
        "  cur=\"${COMP_WORDS[COMP_CWORD]}\"\n"
        "  if [ \"$COMP_CWORD\" -eq 1 ]; then\n"
        "    COMPREPLY=( $(compgen -W \"" +
        command_words() +
        "\" -- \"$cur\") ); return\n"
        "  fi\n"
        "  case \"${COMP_WORDS[1]}\" in\n";
    for (const auto& [group, subs] : subcommand_groups()) {
        out += "    " + group + ") COMPREPLY=( $(compgen -W \"" + subs +
               "\" -- \"$cur\") );;\n";
    }
    out +=
        "  esac\n"
        "}\n"
        "complete -F _lexe lexe\n";
    return out;
}

std::string zsh_completion_script() {
    std::string out =
        "#compdef lexe\n"
        "# lexe zsh completion. Load it with:\n"
        "#   source <(lexe completion zsh)\n"
        "# (or save it as _lexe in a directory on your $fpath)\n"
        "_lexe() {\n"
        "  if (( CURRENT == 2 )); then\n"
        "    compadd " +
        command_words() +
        "\n"
        "    return\n"
        "  fi\n"
        "  case \"${words[2]}\" in\n";
    for (const auto& [group, subs] : subcommand_groups()) {
        out += "    " + group + ") compadd " + subs + " ;;\n";
    }
    out +=
        "  esac\n"
        "}\n"
        "compdef _lexe lexe\n";
    return out;
}

int cmd_completion(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {}, {}, false, kCompletionUsage);
    const std::string shell =
        parsed.positionals.empty() ? "bash" : parsed.positionals[0];
    if (shell == "bash") {
        std::cout << bash_completion_script();
        return 0;
    }
    if (shell == "zsh") {
        std::cout << zsh_completion_script();
        return 0;
    }
    throw UsageError("unsupported shell \"" + shell +
                     "\" (supported: bash, zsh)\n" + kCompletionUsage);
}

constexpr const char* kConfigUsage =
    "usage: lexe config [list] [--json]     show current settings\n"
    "       lexe config get <key>           print one setting\n"
    "       lexe config set <key> <value>   change a setting (persisted)\n"
    "       lexe config reset               restore all defaults\n"
    "       lexe config path                print the settings file path";

// Runtime settings (DX5). Cosmetic/workflow preferences only — no setting can
// disable verification, consent, or isolation (those are always enforced).
int cmd_config(const std::vector<std::string>& args) {
    const bool as_json =
        std::find(args.begin(), args.end(), std::string("--json")) != args.end();
    std::vector<std::string> pos;
    for (const std::string& a : args) {
        if (a != "--json") pos.push_back(a);
    }
    const std::string sub = pos.empty() ? "list" : pos[0];
    const Paths paths = Paths::detect();

    if (sub == "list") {
        const Settings s = Settings::load(paths);
        if (as_json) {
            std::cout << s.to_json().dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        } else {
            std::cout << "Settings (" << Settings::file(paths).string()
                      << "):\n";
            for (const std::string& k : Settings::keys()) {
                print_kv(k + ":", s.get(k));
            }
            std::cout << "\n  Change one with:  lexe config set <key> <value>\n";
        }
        return 0;
    }
    if (sub == "path") {
        std::cout << Settings::file(paths).string() << "\n";
        return 0;
    }
    if (sub == "get") {
        if (pos.size() < 2) throw UsageError(kConfigUsage);
        std::cout << Settings::load(paths).get(pos[1]) << "\n"; // Error on bad key
        return 0;
    }
    if (sub == "set") {
        if (pos.size() < 3) throw UsageError(kConfigUsage);
        Settings s = Settings::load(paths);
        s.set(pos[1], pos[2]); // validates key + value
        s.save(paths);
        std::cout << pos[1] << " = " << s.get(pos[1]) << "\n";
        return 0;
    }
    if (sub == "reset") {
        Settings{}.save(paths);
        std::cout << "Settings reset to defaults.\n";
        return 0;
    }
    throw UsageError("unknown config subcommand \"" + sub + "\"\n" + kConfigUsage);
}

int cmd_sdk(const std::vector<std::string>& args) {
    if (args.empty()) throw UsageError(kSdkUsage);
    const std::string& sub = args[0];
    const std::vector<std::string> rest(args.begin() + 1, args.end());
    if (sub == "verify") return cmd_sdk_verify(rest);
    throw UsageError("unknown sdk subcommand \"" + sub + "\"\n" + kSdkUsage);
}

int cmd_info(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kInfoUsage);
    require_positionals(parsed, 1, kInfoUsage);
    const std::string& target = parsed.positionals[0];
    const bool as_json = parsed.flags.count("--json") != 0;

    std::error_code ec;
    if (fs::is_regular_file(target, ec)) {
        // Package mode: structure/§5 problems surface as VerificationError.
        const PackageReader reader(target);
        const Manifest manifest =
            Manifest::parse(reader.read_entry("lexe.json"));
        const std::uint64_t size = display_size(manifest, reader);

        const Fingerprint fp = key_fingerprint(manifest.decoded_public_key());
        // info shows the manifest's facts, so it must say whether they are
        // authentic: it used to print a FAILING package's name, publisher and
        // key -- under "(a valid signature proves consistency with this key)"
        // -- with no verdict at all. The exit code stays 0 (info describes;
        // verify and inspect are the commands whose exit code is a verdict).
        const VerificationReport vr =
            verify_package(target, /*check_architecture=*/false);
        if (as_json) {
            ordered_json j;
            j["authenticated"] = vr.ok();
            j["source"] = "package";
            j["package"] = {
                {"path", fs::path(target).string()},
                {"fileSize", static_cast<std::uint64_t>(fs::file_size(target))},
                {"payloadSize", payload_size(reader)},
            };
            j["signingKey"] = manifest.publisher_public_key;
            j["fingerprint"] = {
                {"full", fp.full}, {"grouped", fp.grouped}, {"short", fp.short_id}};
            j["identityVerified"] = false;
            j["manifest"] = manifest_json(manifest);
            std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        } else {
            std::cout << "Package: " << target << " ("
                      << format_size(
                             static_cast<std::uint64_t>(fs::file_size(target)))
                      << ")\n";
            if (!vr.ok()) {
                std::cout << "  NOT AUTHENTIC — this package failed verification. "
                             "Everything below is what the file CLAIMS, not what "
                             "was verified.\n";
            }
            print_manifest_info(manifest, size);
            print_kv("Verification:",
                     vr.ok() ? "PASSED" : "FAILED — run `lexe verify` for details");
            print_kv("Signing key:", fp.grouped);
            std::cout << "  (a valid signature proves consistency with this key, "
                         "not the publisher's real-world identity)\n";
        }
        return 0;
    }

    // Installed mode.
    //
    // `lexe info` documents its argument as `<file.lexe | id>`, so a path is a
    // documented argument form -- and a path that named no file fell through to
    // here, where `Registry::app_dir` validated it as an App ID and threw a
    // plain Error: `registry: invalid application id: "/tmp/no-such-file.lexe"`,
    // exit 1. That is the catch-all code, reported through an internal
    // component the user never named, for the single most ordinary mistake
    // anyone makes with this command. The shape is checked HERE so the answer
    // is the one ERRORS.md §2 gives -- "no such application, file or entry... a
    // mistyped path lands here too" -- and the same 4 that `inspect`, `analyze`
    // and `verify` give for the same typo.
    const Paths paths = Paths::detect();
    const Registry registry(paths);
    if (!app_id_is_valid(target) || !registry.is_installed(target)) {
        throw NotFoundError("no such package file or installed application: " +
                            target);
    }
    const Manifest manifest = registry.read_manifest(target);
    const InstallationRecord record = registry.read_record(target);
    const std::string current = registry.current_version(target);
    std::vector<std::string> versions = registry.installed_versions(target);
    std::sort(versions.begin(), versions.end(),
              [](const std::string& a, const std::string& b) {
                  return version_less(a, b);
              });

    // Local trust state (never presented as external identity verification).
    std::optional<TrustRecord> trust;
    std::string trust_state = "first-seen";
    try {
        trust = TrustStore(paths).read(target);
        trust_state = local_key_state_label(trust);
        if (trust_state == "no-record") trust_state = "first-seen";
    } catch (const CorruptTrustError&) {
        trust_state = "corrupt";
    }
    const Fingerprint fp = key_fingerprint(manifest.decoded_public_key());

    if (as_json) {
        ordered_json j;
        j["source"] = "installed";
        j["installed"] = {
            {"id", record.id},
            {"version", current},
            {"versions", versions},
            {"channel", record.channel},
            {"packageSource", record.source},
            {"updateUrl", record.update_url},
            {"installedAt", record.installed_at},
            {"lastRunAt", record.last_run_at},
            {"lastExitCode", record.last_exit_code},
            {"lastLaunchMode", record.last_launch_mode},
            // FORMAT-0.1 §9.5.2. Without this, an application that correctly
            // reported leaving a worker running could have it killed and still
            // exit 0, with nothing anywhere reconciling the two.
            {"lastDescendantsPreserved", record.last_descendants_preserved},
            // Same field name and same sum as `lexe apps --json`. The human
            // view reports a disk figure and this carried none at all, so a
            // script could not read what the terminal was showing it.
            {"diskBytes", dir_size(registry.app_dir(record.id)) +
                              dir_size(registry.app_data_dir(record.id)) +
                              dir_size(registry.app_cache_dir(record.id))},
        };
        j["signingKey"] = record.publisher_key;
        j["fingerprint"] = {
            {"full", fp.full}, {"grouped", fp.grouped}, {"short", fp.short_id}};
        j["localTrust"] = {
            {"state", trust_state},
            {"blocked", trust.has_value() && trust->blocked},
            {"explicitlyTrusted", trust.has_value() && trust->explicitly_trusted},
            {"identityVerified", false},
        };
        j["manifest"] = manifest_json(manifest);
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    } else {
        std::cout << "Installed application: " << record.id << "\n";
        // The size on disk, the same figure `lexe apps` reports — not the
        // manifest's estimate, which is 0 whenever a manifest omits it and
        // printed "Size: 0 B" for an application occupying real space.
        print_manifest_info(
            manifest,
            dir_size(registry.app_dir(record.id)) +
                dir_size(registry.app_data_dir(record.id)) +
                dir_size(registry.app_cache_dir(record.id)),
            presentation::updates_line(!record.update_url.empty(),
                                       record.update_url, record.channel));
        print_kv("Current:", current);
        print_kv("Versions:", join(versions, ", "));
        print_kv("Signing key:", fp.grouped);
        print_kv("Local trust:", presentation::local_trust_label(trust_state));
        print_kv("Channel:", record.channel);
        // "Installed from:", not "Source:" — the same collision the install
        // screen's label had (the Installer's "Source:" is the packaging mode,
        // not a location) and one this screen made worse: an unqualified
        // "Source:" sat directly above "Update source:", so the two lines read
        // as a pair describing one thing when they name two different
        // locations. `--json` has always called this field "packageSource"; the
        // human label now says the same thing it does.
        print_kv("Installed from:", record.source);
        print_kv("Update source:",
                 record.update_url.empty() ? "(none)" : record.update_url);
        print_kv("Installed at:", record.installed_at);
        print_kv("Last run:",
                 record.last_run_at.empty()
                     ? "(never)"
                     : record.last_run_at + " (exit " +
                           std::to_string(record.last_exit_code) + ")");
        // §9.5.2's teardown rule, on the surface a user would actually consult
        // after a launch that appeared to do nothing. Stated only once a launch
        // has happened, and phrased as what it is -- a property of the declared
        // launch mode, not an observation that anything was killed.
        if (!record.last_run_at.empty()) {
            print_kv("Background work:",
                     record.last_descendants_preserved
                         ? "preserved — this mode detaches, so work the "
                           "application left running outlived it"
                         : "not preserved — anything the application left "
                           "running was terminated when its entrypoint exited. "
                           "Declare launch.mode \"service\" if it must "
                           "survive.");
        }
    }
    return 0;
}

constexpr const char* kInspectUsage =
    "usage: lexe inspect <file.lexe> [--json] [--manifest]";

// Extract the payload to `scratch` and assemble the dependency / compatibility /
// Tux32 report — the same engine `analyze` and the Builder use, no second path.
BuildReport inspect_report(const PackageReader& reader, const Manifest& manifest,
                           const fs::path& scratch) {
    reader.extract_payload(scratch);
    DependencyOptions opts;
    opts.payload_search_paths = gather_dirs(scratch);
    DependencyReport deps =
        analyze_dependencies(scratch / fs::path(manifest.entrypoint_executable),
                             opts);
    // The profile the package DECLARES (§5.7). Absent or unknown is no profile
    // -- not Core Portable, which this used to assume for every package, so a
    // package built as native-capture reported as a portability failure.
    std::optional<RuntimeProfile> declared;
    if (!manifest.runtime_profile.empty()) {
        try {
            declared = runtime_profile_from_string(manifest.runtime_profile);
        } catch (const Error&) {
        }
    }
    BuildReport r = assemble_report(std::move(deps),
                                    declared.value_or(RuntimeProfile::CorePortable));
    if (!declared.has_value()) {
        r.profile_declared = false;
        r.core1.reset();
    }
    // Identity and permissions are already shown in the inspection header, so
    // leave them off the report to avoid duplicating them; keep architectures.
    if (r.architectures.empty()) r.architectures = manifest.architectures;
    return r;
}

// A dedicated, human-first package inspection (DX2). No raw JSON by default —
// the manifest is shown as fields; `--manifest` dumps it, `--json` the whole
// structured view. Exit 0 when the package verifies, 3 when it does not.
int cmd_inspect(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(args, {"--json", "--manifest"}, {},
                                          false, kInspectUsage);
    require_positionals(parsed, 1, kInspectUsage);
    const fs::path pkg(parsed.positionals[0]);
    std::error_code ec;
    if (!fs::is_regular_file(pkg, ec)) {
        throw NotFoundError(
            "no such package file: " + pkg.string(),
            "`lexe inspect` takes a .lexe file. Use `lexe info <id>` for an "
            "installed application.");
    }

    const PackageReader reader(pkg);
    const Manifest manifest = Manifest::parse(reader.read_entry("lexe.json"));
    const VerificationReport vr =
        verify_package(pkg, /*check_architecture=*/false);
    const Fingerprint fp = key_fingerprint(manifest.decoded_public_key());
    const std::string pkg_sha = crypto::sha256_file_hex(pkg);
    const auto file_size = static_cast<std::uint64_t>(fs::file_size(pkg, ec));

    if (parsed.flags.count("--manifest") != 0) { // the explicit raw-JSON path
        std::cout << manifest_json(manifest).dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        return vr.ok() ? 0 : 3;
    }

    // Passing §6 is not the same as being installable here. Gated on vr.ok()
    // because when §6 failed, that failure is the whole story and install would
    // refuse on authenticity long before it reached local trust.
    std::optional<LocalInstallConflict> conflict;
    if (vr.ok()) conflict = local_install_conflict(manifest);

    // Scratch extraction for the dependency/compatibility/Tux32 analysis. A
    // PRIVATE directory: the old name was derived from the package hash, which
    // the package's author knows, so another local user could plant it as a
    // link and receive the extraction (tests/test_cli_inspect.cpp).
    const fs::path scratch = util::make_private_temp_dir("lexe-inspect-");
    struct Scratch {
        fs::path p;
        ~Scratch() {
            std::error_code e;
            fs::remove_all(p, e);
        }
    } scratch_guard{scratch};
    BuildReport report;
    std::string analysis_error;
    // Analysis describes a BINARY, so it runs only when there is a verified
    // native one. Otherwise it used to report on content it never examined: a
    // portable package (source only) or a windows one (a PE) got "Tux32:
    // invalid-input" and "[ ok ]" for every distribution from an empty
    // dependency list; and a package that FAILED verification had its
    // unauthenticated bytes described as if they were the package.
    std::string not_analysed;
    if (!vr.ok()) {
        not_analysed = "the package failed verification, so its content is not "
                       "described";
    } else if (manifest.application_type != "native") {
        not_analysed = "a " + manifest.application_type +
                       " package ships no native binary to analyse" +
                       (manifest.application_type == "portable"
                            ? " (it is compiled on the installing machine)"
                            : "");
    }
    if (not_analysed.empty()) {
        try {
            report = inspect_report(reader, manifest, scratch);
        } catch (const Error& e) {
            analysis_error = e.what();
        }
    }

    if (parsed.flags.count("--json") != 0) {
        ordered_json j;
        // First, so no consumer reads "application"/"publisher" below without
        // passing it: false means those are the file's CLAIMS, unverified.
        j["authenticated"] = vr.ok();
        j["package"] = {{"path", pkg.string()},
                        {"fileSize", file_size},
                        {"payloadSize", payload_size(reader)},
                        {"sha256", pkg_sha}};
        j["application"] = {{"name", manifest.name},
                            {"id", manifest.id},
                            {"version", manifest.version}};
        j["publisher"] = {
            {"name", manifest.publisher_name},
            {"key", manifest.publisher_public_key},
            {"fingerprint",
             {{"full", fp.full}, {"grouped", fp.grouped}, {"short", fp.short_id}}},
            {"identityVerified", false}};
        j["architectures"] = manifest.architectures;
        j["permissions"] = manifest.permissions;
        ordered_json stages = ordered_json::array();
        for (const VerificationStage& s : vr.stages) {
            stages.push_back(
                {{"name", s.name}, {"ok", s.ok}, {"detail", s.detail}});
        }
        j["verification"] = {{"ok", vr.ok()}, {"stages", std::move(stages)}};
        // The package's contents as STRUCTURE, not prose: every entry, its
        // size and digest (computed here, from the stored bytes), and which
        // FORMAT §3 mechanism covers it. "coveredBy" is what the format says
        // covers the entry; whether that coverage HELD is "authenticated"
        // above (the hashes stage proves coverage is exact in both
        // directions). Nothing here is taken from metadata/hashes.json.
        ordered_json inventory = ordered_json::array();
        for (const PackageEntry& e : reader.entries()) {
            std::string covered_by = "metadata/hashes.json";
            if (e.path == "lexe.json") {
                covered_by = "signatures/manifest.sig";
            } else if (e.path == "metadata/hashes.json") {
                covered_by = "signatures/payload.sig";
            } else if (e.path.rfind("signatures/", 0) == 0) {
                covered_by = "(is a signature)";
            }
            inventory.push_back(
                {{"path", e.path},
                 {"size", e.uncompressed_size},
                 {"sha256", crypto::sha256_hex(reader.read_entry(e.path))},
                 {"coveredBy", covered_by}});
        }
        j["inventory"] = std::move(inventory);
        // Kept OUT of j["verification"]: this is local state, not a §6 stage,
        // and a script must not be able to mistake it for one.
        if (conflict.has_value()) {
            j["localTrust"] = local_install_conflict_json(*conflict);
        }
        if (!not_analysed.empty()) {
            j["analysis"] = {{"performed", false}, {"reason", not_analysed}};
        } else if (analysis_error.empty()) {
            j["analysis"] = {{"performed", true}};
            j["report"] = build_report_json(report);
        } else {
            j["analysis"] = {{"performed", false}, {"reason", analysis_error}};
            j["analysisError"] = analysis_error;
        }
        j["manifest"] = manifest_json(manifest);
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        return vr.ok() ? 0 : 3;
    }

    // ---- human, formatted ----
    std::cout << "Package: " << pkg.string() << " (" << format_size(file_size)
              << ")\n\n";
    if (!vr.ok()) {
        // BEFORE the manifest's facts, not after them: a reader who stops at
        // "Publisher:" must already know none of it is authenticated.
        std::cout << "  NOT AUTHENTIC — this package failed verification. "
                     "Everything below is what the file CLAIMS, not what was "
                     "verified.\n\n";
    }
    print_manifest_info(manifest, display_size(manifest, reader));
    std::cout << "\n";
    print_kv("Signing key:", fp.grouped);
    std::cout << "  (a valid signature proves consistency with this key, not the "
                 "publisher's real-world identity)\n";
    print_kv("Verification:",
             vr.ok() ? "PASSED — all checks succeeded"
                     : std::string("FAILED — ") +
                           (vr.first_failure() != nullptr
                                ? vr.first_failure()->name + ": " +
                                      vr.first_failure()->detail
                                : std::string("see `lexe verify`")));
    print_kv("Checksum:", "sha256:" + pkg_sha);
    // Directly under the verdict, where a reader who stops after "PASSED" still
    // sees that install will not accept this package here.
    print_local_install_conflict(conflict);

    // Permissions, explained (human titles; enforcement detail is shown at
    // install time, where the isolation backend is probed). "None requested" is
    // stated rather than left out: a package asking for nothing is worth saying
    // out loud, and every other surface says it — omitting the section made
    // "requests no permissions" indistinguishable from "this view forgot to
    // mention permissions".
    std::cout << "\nPermissions:\n";
    if (manifest.permissions.empty()) {
        std::cout << "  (none requested)\n";
    } else {
        for (const std::string& id : manifest.permissions) {
            std::cout << "  - " << presentation::describe_permission(id) << "\n";
        }
    }

    // Dependencies / compatibility / Tux32 — the shared build report.
    std::cout << "\n";
    if (!not_analysed.empty()) {
        std::cout << "Analysis:        not performed — " << not_analysed << "\n";
    } else if (analysis_error.empty()) {
        std::cout << render_build_report_text(report);
    } else {
        std::cout << "Dependency analysis unavailable: " << analysis_error
                  << "\n";
    }
    return vr.ok() ? 0 : 3;
}

int cmd_verify(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kVerifyUsage);
    require_positionals(parsed, 1, kVerifyUsage);
    const std::string& file = parsed.positionals[0];

    const VerificationReport report =
        verify_package(file, /*check_architecture=*/false);
    const SignatureState sig = signature_state_from_report(report);

    // The signing key + fingerprint, when the package parsed far enough to
    // expose it. This is AUTHENTICITY only — it says nothing about the
    // publisher's real-world identity or local trust for any App ID.
    std::optional<Fingerprint> fp;
    std::string signing_key;
    // Passing §6 is not the same as being installable here: `lexe install` can
    // still refuse this package (exit 7) over LOCAL trust state. The verdict and
    // the exit code below are unchanged by this — it is reported separately.
    std::optional<LocalInstallConflict> conflict;
    bool foreign_reference = false;
    std::string reference_target;
    std::error_code fec;
    if (fs::is_regular_file(file, fec)) {
        try {
            const Manifest m = Manifest::parse(PackageReader(file).read_entry("lexe.json"));
            signing_key = m.publisher_public_key;
            fp = key_fingerprint(m.decoded_public_key());
            // Only for a package that verified; a §6 failure is the whole story.
            if (report.ok()) conflict = local_install_conflict(m);
            // FORMAT-0.1 §9.8.1: a launch reference's signature claims only
            // "this machine made me". One made elsewhere MUST NOT be reported
            // as verified — `lexe open` already refused it; verify said OK.
            if (report.ok() && m.role == PackageRole::Launch &&
                !launch_reference_is_local(Paths::detect(), m,
                                           m.publisher_public_key)) {
                foreign_reference = true;
                reference_target = m.launch_application_id;
            }
        } catch (const Error&) {
        }
    }

    if (parsed.flags.count("--json") != 0) {
        ordered_json j;
        j["file"] = file;
        j["ok"] = report.ok();
        j["signatureState"] = to_string(sig);
        if (fp.has_value()) {
            j["signingKey"] = signing_key;
            j["fingerprint"] = {{"full", fp->full},
                                {"grouped", fp->grouped},
                                {"short", fp->short_id}};
        }
        j["identityVerified"] = false;
        j["note"] = "Verification checks package integrity and signature "
                    "(authenticity), NOT the publisher's real-world identity.";
        // A sibling of "ok", never a member of it: `ok` is the §6 verdict on the
        // package and must keep meaning exactly that.
        if (conflict.has_value()) {
            j["localTrust"] = local_install_conflict_json(*conflict);
        }
        if (foreign_reference) {
            // `ok` stays the §6 verdict on the bytes; `accepted` is whether
            // THIS machine accepts the artifact, which for a launch reference
            // is a different question with a different answer.
            j["accepted"] = false;
            j["launchReference"] = {
                {"local", false},
                {"detail", "this launch reference was made on another machine; "
                           "its signature attests only local provenance "
                           "(FORMAT-0.1 §9.8.1)"}};
        }
        ordered_json stages = ordered_json::array();
        for (const VerificationStage& stage : report.stages) {
            ordered_json entry{{"name", stage.name},
                               {"ok", stage.ok},
                               {"detail", stage.detail}};
            if (!stage.ok) {
                // WHY, as distinct from WHERE. A gate needs to tell "this
                // package is invalid, reject it" from "this package exceeds my
                // limits, which is my policy and not a fact about the package".
                entry["category"] = to_string(stage.category);
            }
            stages.push_back(std::move(entry));
        }
        j["stages"] = std::move(stages);
        if (const VerificationStage* failure = report.first_failure();
            failure != nullptr) {
            j["failure"] = {{"stage", failure->name},
                            {"category", to_string(failure->category)},
                            {"detail", failure->detail},
                            {"hint", failure->hint}};
        }
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    } else {
        std::cout << "Verifying " << file << "\n";
        for (const VerificationStage& stage : report.stages) {
            std::cout << "  " << (stage.ok ? "[ ok ]" : "[FAIL]") << " "
                      << std::left << std::setw(18) << stage.name << " "
                      << util::display_safe(stage.detail) << "\n";
        }
        if (report.ok() && foreign_reference) {
            std::cout << "verification: REFUSED HERE (a launch reference made "
                         "on another machine)\n"
                         "hint: a launch reference is a local shortcut; its "
                         "signature says only \"the machine\n"
                         "      that made me made me\". Install the application "
                         "package here, or recreate\n"
                         "      the shortcut with `lexe launch-ref "
                      << util::display_safe(reference_target) << "`.\n";
        } else if (report.ok()) {
            std::cout << "verification: OK (signature valid, Ed25519)\n";
            if (fp.has_value()) {
                std::cout << "signing key fingerprint: " << fp->grouped << "\n";
            }
            std::cout << "note: this proves package integrity + signature, NOT "
                         "the publisher's real-world identity.\n";
        } else {
            const VerificationStage* failure = report.first_failure();
            std::cout << "verification: FAILED ("
                      << (failure != nullptr ? failure->name : "unknown")
                      << ")\n";
            // Say which KIND of failure it was when it is not the usual one.
            // "This package is malformed" and "this package is larger than I am
            // willing to expand" send a reader to different places, and only
            // the first is a statement about the format.
            if (failure != nullptr &&
                failure->category == FailureCategory::ResourceLimit) {
                std::cout << "reason: a resource limit of THIS runtime, not a "
                             "defect in the package\n"
                             "        Format 0.1 does not fix these limits; "
                             "another implementation may accept it.\n";
            }
            // The actionable step, on the HUMAN surface too.
            //
            // VerificationStage has carried a `hint` all along and only
            // --json printed it, so a person running the pre-ship gate --
            // the exact audience a hint is written for -- got the
            // diagnosis and not the remedy.
            //
            // Found by RUNNING the documented developer walkthrough
            // rather than reading it: every other command in it offers a
            // next step, and this one did not.
            //
            // docs/ERRORS.md section 3 is the contract being restored: a
            // hint the detecting code attached wins, because it knows the
            // specific reason; a type-based fallback is only ever as good
            // as the type is specific.
            if (failure != nullptr && !failure->hint.empty()) {
                std::cout << "hint: " << failure->hint << "\n";
            } else if (failure != nullptr &&
                       failure->category == FailureCategory::FormatInvalid) {
                std::cout << "hint: this file is not a valid 0.1 package. "
                             "If a publisher sent it, re-download it;\n"
                             "      if you built it, `lexe inspect` names the "
                             "first rule it breaks.\n";
            }
        }
        print_local_install_conflict(conflict);
    }
    // Unchanged: 0/3 is the §6 verdict on the PACKAGE. A local conflict is a
    // note, never a failure — scripts treat these codes as a compatibility
    // promise, and `lexe install` is the command that owns exit 7.
    //
    // The one addition: a path that named nothing is 4, because there was no
    // package to render a verdict on. It kept the JSON document — a gate reads
    // `failure.category`, now "not-found" rather than "format-invalid", and
    // gets an answer instead of an empty stdout — but the exit code says which
    // question was answered. `--json` on a missing file is the case
    // docs/ERRORS.md §5 is about: `format-invalid` asserts that any conforming
    // implementation must reject these bytes, and there were no bytes.
    if (const VerificationStage* failure = report.first_failure();
        failure != nullptr && failure->category == FailureCategory::NotFound) {
        return 4;
    }
    if (report.ok() && foreign_reference) return 7; // a local trust refusal
    return report.ok() ? 0 : 3;
}

int cmd_source(const std::vector<std::string>& args) {
    if (args.empty() || args[0] != "set") {
        throw UsageError(std::string("unknown source subcommand\n") +
                         kSourceUsage);
    }
    const Parsed parsed = parse_arguments(
        std::vector<std::string>(args.begin() + 1, args.end()), {}, {}, false,
        kSourceUsage);
    require_positionals(parsed, 2, kSourceUsage);
    const std::string& id = parsed.positionals[0];
    const std::string& url = parsed.positionals[1];

    // Refused HERE as well as at fetch time. The fetch is the authoritative
    // check — a URL can also arrive from a manifest — but failing at the moment
    // somebody types it is the difference between an actionable error and a
    // mysterious update failure weeks later.
    //
    // …and a refusal HERE is exit 2, not 1. This is the argument that a URL
    // typed on the command line is the command line being wrong (ERRORS.md §1),
    // and the messages pass §3's test for a UsageError on the nose: each one
    // already is the remedy, which is why `lexe source set <id> ""` was 2 all
    // along while `lexe source set <id> ftp://…` was 1.
    //
    // The SAME check at fetch time keeps its Error and its exit 1, deliberately:
    // there the URL came out of a stored installation record or an update
    // manifest, and telling a user their `lexe update` command line was wrong
    // would be false. Same rule, two different provenances, two different
    // codes — which is the distinction the single shared type had erased.
    //
    // The hint survives the translation. `hint_for()` gives a throw-site hint
    // priority over every type fallback, and §3's "UsageError is deliberately
    // silent" is about the FALLBACK, not a gag order: the paragraph on why
    // plaintext lets anyone on the path hold you at an older signed version is
    // the most useful sentence in this command and is not derivable from the
    // type.
    try {
        http::require_secure_url(url);
    } catch (const UsageError&) {
        throw;
    } catch (const Error& e) {
        throw UsageError(e.what(), e.hint());
    }

    Updater(Paths::detect()).set_source(id, url);
    std::cout << "Update source for " << id << " set to " << url << "\n";
    return 0;
}

int cmd_rollback(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(args, {}, {}, false, kRollbackUsage);
    require_positionals(parsed, 1, kRollbackUsage);
    const std::string& id = parsed.positionals[0];

    const Paths paths = Paths::detect();
    Installer(paths).rollback(id);
    std::cout << "Rolled back " << id << " to "
              << Registry(paths).current_version(id) << "\n";
    return 0;
}

int cmd_gc(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {}, {"--keep"}, false, kGcUsage);
    require_positionals(parsed, 1, kGcUsage);
    const std::string& id = parsed.positionals[0];

    std::size_t keep = 1; // keep active + one rollback-reachable version
    const auto keep_opt = parsed.options.find("--keep");
    if (keep_opt != parsed.options.end()) {
        try {
            keep = static_cast<std::size_t>(std::stoul(keep_opt->second));
        } catch (const std::exception&) {
            throw UsageError(std::string("lexe gc: --keep expects a "
                                         "non-negative integer\n") +
                             kGcUsage);
        }
    }

    const Paths paths = Paths::detect();
    const GcReport report =
        Installer(paths).garbage_collect(id, keep); // NotFoundError

    std::cout << "Cleaned up " << id << ": " << report.removed.size()
              << " version(s) removed, " << report.retained.size()
              << " retained";
    if (!report.skipped_in_use.empty()) {
        std::cout << ", " << report.skipped_in_use.size() << " in use";
    }
    if (!report.failed.empty()) {
        std::cout << ", " << report.failed.size() << " failed";
    }
    std::cout << "\n";
    for (const std::string& v : report.removed) {
        std::cout << "  removed " << v << "\n";
    }
    for (const std::string& v : report.skipped_in_use) {
        std::cout << "  kept (in use) " << v << "\n";
    }
    for (const std::string& v : report.failed) {
        std::cout << "  could not remove " << v << "\n";
    }
    // A removal failure is a soft error: the active install is intact, but the
    // reclaim did not fully succeed.
    return report.failed.empty() ? 0 : 1;
}

// Acquire the per-app mutation lock for a trust mutation (runtime-trust WS9):
// trust writes serialize with install/update/rollback/remove of the same id.
// The returned AppLock owns the OS lock independently of the temporary manager.
AppLock trust_mutation_lock(const Paths& paths, const std::string& id) {
    return make_lock_manager(paths)->lock_app_mutation(
        id, "trust", WaitPolicy::bounded(std::chrono::seconds(10)));
}

int cmd_trust_show(const std::string& id, bool as_json) {
    const Paths paths = Paths::detect();
    const Registry registry(paths);
    const bool installed = registry.is_installed(id);
    const bool purging = purge_pending(paths, id);

    std::optional<TrustRecord> rec;
    std::string corrupt_reason;
    try {
        rec = TrustStore(paths).read(id);
    } catch (const CorruptTrustError& e) {
        corrupt_reason = e.what();
    }

    const char* kNote =
        "Local trust-on-first-use: a valid signature proves the package is "
        "consistent with this key, NOT the publisher's real-world identity.";

    if (as_json) {
        ordered_json j;
        j["appId"] = id;
        j["installed"] = installed;
        // Every trust record is scoped to ONE App ID. .LEXE has no
        // publisher-wide trust: two applications signed by the same key have
        // two records, and purging one never touches the other.
        j["scope"] = "app-id";
        j["purgePending"] = purging;
        if (!corrupt_reason.empty()) {
            j["localKeyState"] = "corrupt";
            j["detail"] = corrupt_reason;
        } else if (!rec.has_value()) {
            j["localKeyState"] = "first-seen"; // nothing recorded yet
        } else {
            j["localKeyState"] = local_key_state_label(rec);
            j["blocked"] = rec->blocked;
            j["explicitlyTrusted"] = rec->explicitly_trusted;
            if (!rec->public_key.empty()) {
                const Fingerprint fp = key_fingerprint(rec->public_key);
                j["signingKey"] = rec->public_key;
                j["fingerprint"] = {{"full", fp.full},
                                    {"grouped", fp.grouped},
                                    {"short", fp.short_id}};
            }
            j["firstSeen"] = rec->first_seen;
            j["lastSeen"] = rec->last_seen;
            if (rec->blocked) j["blockedAt"] = rec->blocked_at;
            if (rec->explicitly_trusted) j["trustProvenance"] = rec->trust_provenance;
        }
        j["identityVerified"] = false; // never externally verified
        j["note"] = kNote;
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        return 0;
    }

    std::cout << "Application: " << id << "\n";
    std::cout << "Installed:   " << (installed ? "yes" : "no") << "\n";
    std::cout << "Scope:       this App ID only (.LEXE keeps no "
                 "publisher-wide trust)\n";
    if (purging) {
        std::cout << "Purge:       INTERRUPTED and not finished -- this record "
                     "is about to be deleted; run `lexe purge " << id
                  << "`\n";
    }
    if (!corrupt_reason.empty()) {
        std::cout << "Local trust: CORRUPT — refusing to use it (fail closed)\n"
                  << "  " << corrupt_reason << "\n";
        return 0;
    }
    if (!rec.has_value()) {
        std::cout << "Local trust: no record — a package would be FIRST-SEEN "
                     "(publisher identity not independently verified)\n";
        return 0;
    }
    if (rec->blocked) {
        std::cout << "Local trust: BLOCKED locally"
                  << (rec->blocked_at.empty() ? "" : " since " + rec->blocked_at)
                  << " — install, update and launch are refused\n";
    } else if (rec->explicitly_trusted) {
        std::cout << "Local trust: explicitly trusted locally (a local decision, "
                     "not external identity verification)\n";
    } else {
        std::cout << "Local trust: known key, accepted for this App ID\n";
    }
    // The §4 signer class this state corresponds to. Shown alongside the local
    // state rather than instead of it: they answer different questions.
    {
        const presentation::SignerClass signer =
            rec->blocked ? presentation::SignerClass::InvalidSignature
            : rec->explicitly_trusted
                ? presentation::SignerClass::LocallyTrusted
                : presentation::SignerClass::DeveloperSigned;
        std::cout << "Signer class: "
                  << presentation::signer_class_info(signer).name
                  << "   (see `lexe trust classes`)\n";
    }
    if (!rec->public_key.empty()) {
        const Fingerprint fp = key_fingerprint(rec->public_key);
        std::cout << "Signing key fingerprint:\n  " << fp.grouped << "\n";
    }
    if (!rec->first_seen.empty()) std::cout << "First seen:  " << rec->first_seen << "\n";
    if (!rec->last_seen.empty()) std::cout << "Last seen:   " << rec->last_seen << "\n";
    std::cout << kNote << "\n";
    return 0;
}

/// Definitive Architecture §4 — show the signer vocabulary, including the
/// tiers this runtime CANNOT establish. Hiding those would let a user read
/// "Developer Signed" as the top of the scale when it is not.
int cmd_trust_classes(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kTrustClassesUsage);
    require_positionals(parsed, 0, kTrustClassesUsage);

    if (parsed.flags.count("--json") != 0) {
        ordered_json classes = ordered_json::array();
        for (const presentation::SignerClassInfo& info :
             presentation::signer_classes()) {
            classes.push_back({{"id", info.id},
                               {"name", info.name},
                               {"meaning", info.meaning},
                               {"available", info.available},
                               {"unavailableReason", info.unavailable_reason}});
        }
        std::cout << ordered_json{{"signerClasses", std::move(classes)}}.dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                  << "\n";
        return 0;
    }

    std::cout << "Signer classes\n\n"
              << "  Cryptographic validity and signer trust are SEPARATE. A "
                 "valid signature proves\n  provenance and integrity; it does "
                 "not by itself prove the software is safe.\n\n";
    for (const presentation::SignerClassInfo& info :
         presentation::signer_classes()) {
        std::cout << "  " << info.name
                  << (info.available ? "" : "   [not available here]") << "\n";
        std::cout << "      " << info.meaning << "\n";
        if (!info.available) {
            std::cout << "      " << info.unavailable_reason << "\n";
        }
        std::cout << "\n";
    }
    return 0;
}

int cmd_trust(const std::vector<std::string>& args) {
    if (args.empty()) {
        throw UsageError(std::string("missing trust subcommand\n") + kTrustUsage);
    }
    const std::string sub = args[0];
    const std::vector<std::string> rest(args.begin() + 1, args.end());
    const Paths paths = Paths::detect();

    if (sub == "classes") return cmd_trust_classes(rest);
    if (sub == "show") {
        const Parsed p = parse_arguments(rest, {"--json"}, {}, false, kTrustUsage);
        require_positionals(p, 1, kTrustUsage);
        return cmd_trust_show(p.positionals[0], p.flags.count("--json") != 0);
    }
    if (sub == "block") {
        const Parsed p = parse_arguments(rest, {}, {}, false, kTrustUsage);
        require_positionals(p, 1, kTrustUsage);
        const std::string& id = p.positionals[0];
        const AppLock lock = trust_mutation_lock(paths, id);
        // A trust change in the middle of an unfinished purge would be
        // undone (or half-undone) by the purge finishing. Refused, under
        // the same lock the purge takes, so the two cannot interleave.
        if (purge_pending(paths, id)) throw purge_unfinished_error(id);
        TrustStore(paths).block(id);
        std::cout << "Blocked " << id
                  << " locally — install, update and launch are now refused "
                     "(this is a LOCAL block, not a global revocation)\n";
        return 0;
    }
    if (sub == "unblock") {
        const Parsed p = parse_arguments(rest, {}, {}, false, kTrustUsage);
        require_positionals(p, 1, kTrustUsage);
        const std::string& id = p.positionals[0];
        const AppLock lock = trust_mutation_lock(paths, id);
        // A trust change in the middle of an unfinished purge would be
        // undone (or half-undone) by the purge finishing. Refused, under
        // the same lock the purge takes, so the two cannot interleave.
        if (purge_pending(paths, id)) throw purge_unfinished_error(id);
        TrustStore(paths).unblock(id); // NotFoundError when nothing to unblock
        std::cout << "Unblocked " << id << " locally\n";
        return 0;
    }
    if (sub == "forget") {
        const Parsed p =
            parse_arguments(rest, {"--force"}, {}, false, kTrustUsage);
        require_positionals(p, 1, kTrustUsage);
        const std::string& id = p.positionals[0];
        const bool force = p.flags.count("--force") != 0;
        const AppLock lock = trust_mutation_lock(paths, id);
        // A trust change in the middle of an unfinished purge would be
        // undone (or half-undone) by the purge finishing. Refused, under
        // the same lock the purge takes, so the two cannot interleave.
        if (purge_pending(paths, id)) throw purge_unfinished_error(id);
        const Registry registry(paths);
        const bool installed = registry.is_installed(id);
        const bool retained = registry.has_retained_data(id);
        if ((installed || retained) && !force) {
            throw UsageError(
                "refusing to forget local trust for " + id + " while it is " +
                (installed ? "still installed" : "holding retained data") +
                ". `lexe purge " + id + "` forgets the application "
                "entirely, trust included; or pass --force to forget only "
                "its trust and keep the rest.");
        }
        TrustStore(paths).forget(id);
        std::cout << "Forgot local trust history for " << id << "\n";
        return 0;
    }
    throw UsageError("unknown trust subcommand: " + sub + "\n" + kTrustUsage);
}

int cmd_list(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kListUsage);
    require_positionals(parsed, 0, kListUsage);

    const Paths paths = Paths::detect();
    const Registry registry(paths);
    const std::vector<std::string> ids = registry.list_installed();

    if (parsed.flags.count("--json") != 0) {
        ordered_json j = ordered_json::array();
        for (const std::string& id : ids) {
            const InstallationRecord record = registry.read_record(id);
            std::string name;
            try {
                name = registry.read_manifest(id).name;
            } catch (const Error&) {
                // manifest.json copy unreadable: list the app anyway.
            }
            j.push_back({{"id", id},
                         {"name", name},
                         {"version", record.version},
                         {"channel", record.channel},
                         {"updateUrl", record.update_url},
                         {"installedAt", record.installed_at}});
        }
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        return 0;
    }

    if (ids.empty()) {
        std::cout << "no applications installed\n";
        return 0;
    }
    std::size_t id_width = 2;      // "ID"
    std::size_t version_width = 7; // "VERSION"
    struct Row {
        std::string id, version, name;
    };
    std::vector<Row> rows;
    for (const std::string& id : ids) {
        const InstallationRecord record = registry.read_record(id);
        std::string name;
        try {
            name = registry.read_manifest(id).name;
        } catch (const Error&) {
        }
        id_width = std::max(id_width, id.size());
        version_width = std::max(version_width, record.version.size());
        rows.push_back({id, record.version, name});
    }
    std::cout << std::left << std::setw(static_cast<int>(id_width)) << "ID"
              << "  " << std::setw(static_cast<int>(version_width))
              << "VERSION"
              << "  "
              << "NAME"
              << "\n";
    for (const Row& row : rows) {
        std::cout << std::left << std::setw(static_cast<int>(id_width))
                  << row.id << "  "
                  << std::setw(static_cast<int>(version_width)) << row.version
                  << "  " << row.name << "\n";
    }
    return 0;
}

constexpr const char* kAppsUsage = "usage: lexe apps [--json]";

// Total size (bytes) of a directory tree; best-effort, a missing dir is 0.
std::uint64_t dir_size(const fs::path& dir) {
    std::error_code ec;
    std::uint64_t total = 0;
    for (auto it = fs::recursive_directory_iterator(
             dir, fs::directory_options::skip_permission_denied, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        std::error_code fec;
        if (it->is_regular_file(fec) && !fec) {
            total += static_cast<std::uint64_t>(it->file_size(fec));
        }
    }
    return total;
}

// A friendly LOCAL-trust label. Never presented as external identity.
std::string trust_label(const std::string& state) {
    return presentation::local_trust_label(state);
}

// The installed-application manager (DX4): a richer `list` — publisher, version,
// install date, last launch, disk usage, and local trust for every app. Actions
// are the existing verbs (run / update / repair / verify / uninstall / trust).
int cmd_apps(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(args, {"--json"}, {}, false, kAppsUsage);
    require_positionals(parsed, 0, kAppsUsage);
    const Paths paths = Paths::detect();
    const Registry registry(paths);
    const TrustStore trust_store(paths);

    struct App {
        std::string id, name, publisher, version, installed_at, last_run, trust;
        int last_exit = 0;
        std::uint64_t disk = 0;
    };
    std::vector<App> apps;
    for (const std::string& id : registry.list_installed()) {
        App a;
        a.id = id;
        const InstallationRecord rec = registry.read_record(id);
        a.version = rec.version;
        a.installed_at = rec.installed_at;
        a.last_run = rec.last_run_at;
        a.last_exit = rec.last_exit_code;
        try {
            const Manifest m = registry.read_manifest(id);
            a.name = m.name;
            a.publisher = m.publisher_name;
        } catch (const Error&) {
            // manifest copy unreadable; still list the app.
        }
        a.disk = dir_size(registry.app_dir(id)) +
                 dir_size(registry.app_data_dir(id)) +
                 dir_size(registry.app_cache_dir(id));
        std::string state = "first-seen";
        try {
            const std::optional<TrustRecord> t = trust_store.read(id);
            state = local_key_state_label(t);
            if (state == "no-record") state = "first-seen";
        } catch (const CorruptTrustError&) {
            state = "corrupt";
        }
        a.trust = trust_label(state);
        apps.push_back(std::move(a));
    }

    if (parsed.flags.count("--json") != 0) {
        ordered_json j = ordered_json::array();
        for (const App& a : apps) {
            j.push_back({{"id", a.id},
                         {"name", a.name},
                         {"publisher", a.publisher},
                         {"version", a.version},
                         {"installedAt", a.installed_at},
                         {"lastRunAt", a.last_run},
                         {"lastExitCode", a.last_exit},
                         {"diskBytes", a.disk},
                         {"trust", a.trust}});
        }
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        return 0;
    }

    if (apps.empty()) {
        std::cout << "No applications installed.\n\n"
                     "  Install one with:  lexe install <file.lexe>\n";
        return 0;
    }

    const auto row = [](const char* label, const std::string& value) {
        std::cout << "    " << std::left << std::setw(11) << label << util::display_safe(value)
                  << "\n";
    };
    std::cout << apps.size()
              << (apps.size() == 1 ? " application installed:\n\n"
                                   : " applications installed:\n\n");
    for (const App& a : apps) {
        std::cout << "  " << util::display_safe(a.name.empty() ? a.id : a.name) << "  "
                  << a.version << "\n";
        if (!a.name.empty()) row("id", a.id);
        if (!a.publisher.empty()) row("publisher", a.publisher);
        row("installed", a.installed_at.empty() ? "(unknown)" : a.installed_at);
        row("last run", a.last_run.empty()
                            ? "never"
                            : a.last_run + " (exit " +
                                  std::to_string(a.last_exit) + ")");
        row("disk", format_size(a.disk));
        row("trust", a.trust);
        std::cout << "\n";
    }
    std::cout << "Manage: lexe run|update|repair|verify|uninstall|purge <id>"
                 "  ·  lexe info <id>  ·  lexe trust show <id>\n";
    return 0;
}

int cmd_keygen(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(args, {}, {}, false, kKeygenUsage);
    require_positionals(parsed, 1, kKeygenUsage);
    const fs::path keyfile(parsed.positionals[0]);

    std::error_code ec;
    if (fs::exists(keyfile, ec)) {
        throw Error("refusing to overwrite existing key file: " +
                    keyfile.string());
    }
    const crypto::KeyPair key = crypto::generate_keypair();
    crypto::write_keyfile(keyfile, key);
    // The private seed is never printed (security invariant #5).
    std::cout << "Generated Ed25519 keypair.\n"
              << "Key file:   " << keyfile.string() << "\n"
              << "Public key: " << crypto::encode_public_key(key.public_key)
              << "\n";
    return 0;
}

int cmd_pack(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(
        args, {}, {"--manifest", "--key", "-o", "--icons", "--metadata"},
        false, kPackUsage);
    require_positionals(parsed, 1, kPackUsage);

    PackageWriter::Inputs inputs;
    inputs.payload_dir = fs::path(parsed.positionals[0]);
    inputs.manifest_file =
        fs::path(require_option(parsed, "--manifest", kPackUsage));
    const fs::path keyfile(require_option(parsed, "--key", kPackUsage));
    const fs::path out(require_option(parsed, "-o", kPackUsage));
    const auto icons = parsed.options.find("--icons");
    if (icons != parsed.options.end()) inputs.icons_dir = fs::path(icons->second);
    const auto metadata = parsed.options.find("--metadata");
    if (metadata != parsed.options.end()) {
        inputs.metadata_dir = fs::path(metadata->second);
    }

    const crypto::KeyPair key = crypto::read_keyfile(keyfile);
    // Full FORMAT-0.1 §5 validation is the CLI's job (the package module only
    // requires well-formed JSON), and a manifest whose publisher key is not
    // the signing key would produce a package that can never verify.
    const Manifest manifest = Manifest::parse(util::slurp(inputs.manifest_file));
    if (manifest.decoded_public_key() != key.public_key) {
        throw Error("manifest publisher.publicKey (" +
                    manifest.publisher_public_key +
                    ") does not match the signing key (" +
                    crypto::encode_public_key(key.public_key) +
                    "); the package would fail verification");
    }

    PackageWriter::write(inputs, key, out);
    std::cout << "Packed " << out.string() << " ("
              << format_size(static_cast<std::uint64_t>(fs::file_size(out)))
              << ")\n";
    return 0;
}

int cmd_build(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {}, {"-o", "--key"}, false, kBuildUsage);
    require_positionals(parsed, 1, kBuildUsage);
    const fs::path project(parsed.positionals[0]);

    if (!fs::is_directory(project)) {
        throw NotFoundError(
            "no such project directory: " + project.string(),
            "`lexe build` takes the folder that holds your lexe.json and "
            "payload/.");
    }
    // A Lexe project folder is: lexe.json + payload/ (+ optional icons/,
    // metadata/). "Drop your app files into payload/, describe them in
    // lexe.json, then `lexe build`."
    const fs::path manifest_file = project / "lexe.json";
    const fs::path payload_dir = project / "payload";
    if (!fs::is_regular_file(manifest_file)) {
        throw Error("project is missing lexe.json: " + manifest_file.string() +
                    "\n  a Lexe project folder holds lexe.json plus a payload/ "
                    "directory");
    }
    if (!fs::is_directory(payload_dir)) {
        throw Error("project is missing a payload/ directory: " +
                    payload_dir.string() +
                    "\n  put the application's files under payload/");
    }

    // Resolve the signing key: --key, else <project>/key.json, else generate
    // one there. The signing key is the application's durable identity — every
    // future update must be signed with it (FORMAT-0.1 §7.1).
    fs::path keyfile;
    bool generated_key = false;
    const auto key_opt = parsed.options.find("--key");
    if (key_opt != parsed.options.end()) {
        keyfile = fs::path(key_opt->second);
        if (!fs::is_regular_file(keyfile)) {
            throw NotFoundError(
                "no such key file: " + keyfile.string(),
                "Generate a signing keypair with `lexe keygen " +
                    keyfile.string() + "`.");
        }
    } else {
        keyfile = project / "key.json";
        if (!fs::exists(keyfile)) {
            crypto::write_keyfile(keyfile, crypto::generate_keypair());
            generated_key = true;
        }
    }
    const crypto::KeyPair key = crypto::read_keyfile(keyfile);
    const std::string pubkey = crypto::encode_public_key(key.public_key);

    // Fill in publisher.publicKey when it is blank or the literal "AUTO": the
    // manifest key must equal the signing key, and hand-copying a freshly
    // generated key is exactly the friction a builder should remove.
    // Strict parse (HARDENING.md §E): even on the authoring side, a manifest
    // with duplicate keys must be rejected rather than silently rewritten.
    ordered_json doc = json_strict::parse_ordered(
        util::slurp_text(manifest_file), "manifest", limits::kMaxManifestBytes);
    bool injected_key = false;
    if (doc.is_object()) {
        std::string existing;
        if (doc.contains("publisher") && doc["publisher"].is_object() &&
            doc["publisher"].contains("publicKey") &&
            doc["publisher"]["publicKey"].is_string()) {
            existing = doc["publisher"]["publicKey"].get<std::string>();
        }
        if (existing.empty() || existing == "AUTO") {
            doc["publisher"]["publicKey"] = pubkey;
            util::spit(manifest_file, std::string_view(doc.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) + "\n"));
            injected_key = true;
        }
    }

    // Validate the manifest (friendly early error) and confirm the publisher
    // key matches the signing key — otherwise the package can never verify.
    const Manifest manifest = Manifest::parse(util::slurp(manifest_file));

    // Refuse to BUILD a package nothing can install. The 0.1 permission
    // vocabulary is frozen and the installer rejects an id outside it, but
    // build, verify and info all accepted one — so a developer could ship a
    // package that signs, verifies and inspects perfectly, and fails for every
    // user at install with `unknown permission "camera"`. Catch it here, where
    // the developer can still fix the manifest.
    try {
        (void)normalize_permissions(manifest.permissions);
    } catch (const Error& e) {
        throw Error(
            std::string(e.what()) + " in " + manifest_file.string(),
            "The 0.1 permission vocabulary is frozen: only \"network\" and "
            "\"user-files-selected\" may be requested. A package asking for "
            "anything else is refused at install time.");
    }
    if (manifest.decoded_public_key() != key.public_key) {
        throw Error(
            "manifest publisher.publicKey (" + manifest.publisher_public_key +
            ") does not match the signing key (" + pubkey +
            "); set publicKey to \"AUTO\" (or remove it) to have `lexe build` "
            "fill it in from --key");
    }

    fs::path out;
    const auto out_opt = parsed.options.find("-o");
    if (out_opt != parsed.options.end()) {
        out = fs::path(out_opt->second);
    } else {
        std::string base = project.filename().string();
        if (base.empty() || base == ".") base = manifest.id;
        out = fs::path(base + ".lexe");
    }

    PackageWriter::Inputs inputs;
    inputs.payload_dir = payload_dir;
    inputs.manifest_file = manifest_file;
    const fs::path icons = project / "icons";
    if (fs::is_directory(icons)) inputs.icons_dir = icons;
    const fs::path metadata = project / "metadata";
    if (fs::is_directory(metadata)) inputs.metadata_dir = metadata;

    PackageWriter::write(inputs, key, out);

    // Verify what we just built (no architecture gate — a cross-arch build is
    // legitimate) and report.
    const VerificationReport report =
        verify_package(out, /*check_architecture=*/false);

    std::cout << "Built " << out.string() << " ("
              << format_size(static_cast<std::uint64_t>(fs::file_size(out)))
              << ")\n"
              << "  application:   " << util::display_safe(manifest.name) << " "
              << manifest.version << " (" << manifest.id << ")\n"
              << "  publisher key: " << pubkey << "\n"
              << "  verification:  " << (report.ok() ? "OK" : "FAILED");
    if (!report.ok()) {
        // Name the stage and the reason, the way `lexe verify` does.
        //
        // This printed "FAILED" and nothing else, so a developer whose package
        // did not verify learned only that something was wrong and had to go and
        // run `lexe verify` on the artefact to find out what. The information was
        // already in hand; it was being thrown away at the moment it was most
        // wanted.
        const VerificationStage* failed = nullptr;
        for (const VerificationStage& stage : report.stages) {
            if (!stage.ok) {
                failed = &stage;
                break;
            }
        }
        if (failed != nullptr) {
            std::cout << " (" << failed->name << ")\n"
                      << "                 " << failed->detail << "\n";
        } else {
            std::cout << "\n";
        }
    } else {
        std::cout << "\n";
    }
    // The Tux32 Core 1 verdict, reported the way the Builder reports it at the
    // same moment. ADVISORY here: `lexe build` takes no runtime profile, so
    // there is no portability claim to gate — but a developer who builds from
    // the CLI should still learn what the Builder would have told them, instead
    // of finding out only if they happen to run `lexe sdk verify`. Any payload
    // this cannot analyze (non-ELF, cross-arch, an interpreted app) simply gets
    // no line rather than a spurious failure.
    try {
        const ResolvedTarget t = resolve_binary_target(project, "build");
        DependencyOptions dopts;
        dopts.payload_search_paths = t.search;
        const DependencyReport deps = analyze_dependencies(t.root, dopts);
        if (deps.root_info.is_elf) {
            const Core1VerifyResult r =
                verify_against_profile(deps, tux32_core_1());
            std::cout << "  portability:   ";
            if (r.conformant()) {
                std::cout << "conformant with Tux32 " << r.profile_id << "\n";
            } else {
                std::cout << to_string(r.verdict) << " (not Core 1 portable)\n"
                          << "                 " << r.detail << "\n"
                          << "                 Details: `lexe sdk verify "
                          << project.string() << "`\n";
            }
        }
    } catch (const std::exception&) {
        // Not analyzable — say nothing rather than guess.
    }

    if (injected_key) {
        std::cout << "  filled in publisher.publicKey in "
                  << manifest_file.string() << "\n";
    }
    if (generated_key) {
        std::cout << "  generated a signing key at " << keyfile.string()
                  << " — keep it safe and out of version control; it is the "
                     "identity of every future update\n";
    }
    if (!report.ok()) {
        // Do not leave a package that failed its own verification lying around
        // under the name the developer asked for. It exited 3, so a script knows
        // — but a person who ran this by hand has a plausible-looking .lexe in
        // their output directory, and the next thing they do with it is send it
        // to someone. Removing it makes the failure impossible to ignore, which
        // is the whole point of having detected it.
        std::error_code remove_ec;
        if (fs::remove(out, remove_ec)) {
            std::cout << "  removed " << out.string()
                      << " — a package that fails its own verification is not "
                         "something to keep\n";
        }
    }
    return report.ok() ? 0 : 3;
}

int cmd_sign_update(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {}, {"--key"}, false, kSignUpdateUsage);
    require_positionals(parsed, 1, kSignUpdateUsage);
    const fs::path update_file(parsed.positionals[0]);
    const fs::path keyfile(require_option(parsed, "--key", kSignUpdateUsage));

    // Sign the EXACT bytes of update.json, matching what the updater verifies
    // (FORMAT-0.1 §7 check 1: detached raw 64-byte Ed25519 over the stored
    // update.json bytes). The document is signed as bytes, never re-serialized.
    const std::vector<std::uint8_t> bytes = util::slurp(update_file);
    const crypto::KeyPair key = crypto::read_keyfile(keyfile);
    const crypto::Signature signature = crypto::sign(bytes, key);

    const fs::path sig_file = update_file.string() + ".sig";
    util::spit(sig_file,
               std::vector<std::uint8_t>(signature.begin(), signature.end()));
    std::cout << "Signed " << update_file.string() << "\n"
              << "Signature: " << sig_file.string() << " (64 bytes, Ed25519)\n"
              << "Public key: " << crypto::encode_public_key(key.public_key)
              << "\n";
    return 0;
}

int cmd_doctor(const std::vector<std::string>& args);

int cmd_integrate(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(args, {"--verify", "--remove"}, {},
                                          false, kIntegrateUsage);
    require_positionals(parsed, 0, kIntegrateUsage);
    const Paths paths = Paths::detect();
    DesktopIntegration integration(paths);

    if (parsed.flags.count("--verify") != 0) {
        return cmd_doctor({});
    }
    if (parsed.flags.count("--remove") != 0) {
        integration.remove_runtime_handler();
        std::cout << "Deregistered .LEXE as the .lexe handler.\n"
                     "Installed applications and their data are untouched.\n";
        return 0;
    }

#ifdef _WIN32
    // The handler is an XDG desktop entry + shared-mime-info declaration: Linux
    // desktop state. Writing those files on Windows registers nothing, and
    // "Registered .LEXE as the persistent handler" would claim a double-click
    // that no Windows shell will ever perform. Say what is true instead.
    std::cout << "Desktop integration skipped: the .lexe handler is XDG desktop "
                 "state (Linux only); nothing was registered on this host.\n";
    (void)paths;
    return 0;
#else
    const IntegrationReport result = integration.install_runtime_handler();
    if (!result.ok) {
        for (const std::string& problem : result.unrepaired) {
            std::cout << "  ! " << problem << "\n";
        }
        return 1;
    }

    // "Registered" is a claim about the DESKTOP, not about writing files.
    // With LEXE_HOME set the files land in a tree no desktop environment
    // scans, so announcing a registration there would claim something that
    // registered nothing — and double-clicking a .lexe would still do
    // nothing. Say which of the two actually happened.
    const bool visible = paths.desktop_scope() == DesktopScope::xdg;
    std::cout << (visible ? "Registered .LEXE as the persistent handler for "
                          : "Wrote the .LEXE handler files for ")
              << DesktopIntegration::canonical_mime_type() << ":\n";
    for (const ArtifactCheck& check : result.checks) {
        std::cout << "  " << check.artifact.path << "\n";
    }
    for (const std::string& note : result.notes) {
        std::cout << "  " << note << "\n";
    }
    if (visible) {
        std::cout << "\nThis registration is persistent: it survives logout, "
                     "reboot and a\ndesktop restart. Verify it any time with "
                     "`lexe doctor`.\n";
    } else {
        std::cout << "\nLEXE_HOME is set, so these went to a private tree no "
                     "desktop scans —\nnothing is registered for "
                     "double-clicking. To register for real:\n"
                     "  env -u LEXE_HOME lexe integrate\n";
    }
    return 0;
#endif
}

// ---------------------------------------------------------------- open
//
// Definitive Architecture §7 / §15.1: the persistent `.LEXE handler` reads the
// artifact's SIGNED ROLE and performs the correct operation. `lexe open` is
// that dispatcher in the CLI — the source of truth the consumer frontend is a
// frontend TO. It never decides anything from the file name.

int cmd_open(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(
        args, {"--json", "--yes", "--trust", "--no-terminal"}, {}, false,
        kOpenUsage);
    require_positionals(parsed, 1, kOpenUsage);
    const bool as_json = parsed.flags.count("--json") != 0;
    const fs::path artifact(parsed.positionals[0]);

    // The role lives in the SIGNED manifest, so it is only trustworthy after
    // the artifact verifies. Verification therefore comes first, always.
    const VerificationReport report = verify_package(artifact, false);
    if (!report.ok()) {
        const VerificationStage* failure = report.first_failure();
        // A path that names nothing never verified or failed to verify; there
        // was nothing there. Saying "this .lexe artifact did not verify" about
        // a typo (exit 3) told the user to distrust a file rather than to check
        // the path, which is the mistake they actually made.
        if (failure != nullptr &&
            failure->category == FailureCategory::NotFound) {
            throw NotFoundError(failure->detail, failure->hint);
        }
        throw VerificationError(
            "this .lexe artifact did not verify (stage \"" +
            (failure != nullptr ? failure->name : std::string("unknown")) +
            "\"): " + (failure != nullptr ? failure->detail : std::string()));
    }
    const PackageReader reader(artifact);
    const Manifest manifest = Manifest::parse(reader.read_entry("lexe.json"));

    if (manifest.role == PackageRole::Launch) {
        const std::string target = manifest.launch_application_id;
        // A launch reference must have been made on THIS machine.
        //
        // Its signature's only claim is local provenance -- launchref.hpp
        // documents the machine-local key -- and nothing verified that claim, so
        // a reference signed by any key at all verified OK and ran the
        // application it named. See launch_reference_is_local for why this is
        // enforced despite a small blast radius today.
        {
            const Paths key_paths = Paths::detect();
            if (!launch_reference_is_local(key_paths, manifest,
                                           manifest.publisher_public_key)) {
                throw TrustError(
                    "this launch reference was not created on this machine: it "
                    "is signed with " + manifest.publisher_public_key +
                        ", not this machine's launch key",
                    "A launch reference is a local shortcut, not a distributable "
                    "package -- its signature says only \"this machine made "
                    "me\". Recreate it here with `lexe launch-ref " + target +
                        "`, or install the application package itself.");
            }
        }
        if (as_json) {
            std::cout << ordered_json{{"role", "launch"},
                                      {"applicationId", target},
                                      {"action", "run"}}
                             .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                      << "\n";
        }
        const Paths paths = Paths::detect();
        if (!Registry(paths).is_installed(target)) {
            throw NotFoundError(
                "this launch reference points at " + target +
                ", which is not installed on this machine. Install the "
                "application package first.");
        }
        RunRequest request;
        request.id = target;
        request.allow_terminal_spawn = parsed.flags.count("--no-terminal") == 0;
        return run_application(paths, request).exit_code;
    }

    // role "application": install it. Delegating keeps ONE install path.
    std::vector<std::string> install_args = {artifact.string()};
    if (parsed.flags.count("--yes") != 0) install_args.push_back("--yes");
    if (parsed.flags.count("--trust") != 0) install_args.push_back("--trust");
    return cmd_install(install_args);
}

// -------------------------------------------------------------- doctor
//
// Definitive Architecture §14.1 / §15.1: "If they are missing or stale, lexe
// should be able to verify and repair them." This is the command that makes
// the reboot test of §15.1 a diagnosable, fixable property instead of a hope.

void print_integration_report(const IntegrationReport& report) {
    for (const ArtifactCheck& check : report.checks) {
        if (check.health == ArtifactHealth::Ok) continue;
        std::cout << "  [" << to_string(check.health) << "] "
                  << to_string(check.artifact.kind) << "  "
                  << check.artifact.path << "\n";
        if (!check.detail.empty()) {
            std::cout << "        " << check.detail << "\n";
        }
    }
    for (const std::string& id : report.unregistered_apps) {
        std::cout << "  [missing] " << id
                  << " is installed but has no desktop integration\n";
    }
    for (const std::string& path : report.orphaned) {
        std::cout << "  [orphaned] " << path
                  << " belongs to an application that is no longer installed\n";
    }
}

ordered_json integration_report_json(const IntegrationReport& report) {
    ordered_json checks = ordered_json::array();
    for (const ArtifactCheck& check : report.checks) {
        checks.push_back({{"kind", to_string(check.artifact.kind)},
                          {"path", check.artifact.path},
                          {"app", check.artifact.owner_app},
                          {"health", to_string(check.health)},
                          {"detail", check.detail}});
    }
    return ordered_json{{"ok", report.ok},
                        {"problems", report.problem_count()},
                        {"artifacts", std::move(checks)},
                        {"unregisteredApps", report.unregistered_apps},
                        {"orphaned", report.orphaned},
                        {"repaired", report.repaired},
                        {"unrepaired", report.unrepaired},
                        {"notes", report.notes}};
}

int cmd_doctor(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--repair", "--json"}, {}, false, kDoctorUsage);
    require_positionals(parsed, 0, kDoctorUsage);
    const bool repair = parsed.flags.count("--repair") != 0;
    const bool as_json = parsed.flags.count("--json") != 0;

    const Paths paths = Paths::detect();
    DesktopIntegration integration(paths);
    const IntegrationReport report =
        repair ? integration.repair() : integration.verify();

    if (as_json) {
        ordered_json j = integration_report_json(report);
        j["repaired"] = report.repaired;
        j["mimeType"] = DesktopIntegration::canonical_mime_type();
        j["isolation"] = [&] {
            const std::unique_ptr<IsolationBackend> backend =
                make_isolation_backend(paths);
            const IsolationCapabilities caps = backend->capabilities();
            return ordered_json{{"backend", backend->name()},
                                {"status", to_string(caps.status)},
                                {"detail", caps.detail}};
        }();
        j["terminal"] = detect_terminal_emulator();
        ordered_json providers = ordered_json::array();
        for (const Provider& provider : probe_providers().providers) {
            providers.push_back({{"id", provider.id},
                                 {"name", provider.name},
                                 {"kind", to_string(provider.kind)},
                                 {"available", provider.available},
                                 {"detail", provider.detail}});
        }
        j["compatibilityProviders"] = std::move(providers);
        std::cout << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        return report.ok ? 0 : 1;
    }

    std::cout << ".LEXE system check\n\n";
    if (report.ok) {
        std::cout << "  Desktop integration is healthy — .lexe artifacts open "
                     "through .LEXE,\n  and every installed application is "
                     "registered.\n";
    } else {
        std::cout << "  Problems found (" << report.problem_count() << "):\n";
        print_integration_report(report);
    }
    if (!report.repaired.empty()) {
        std::cout << "\n  Re-established " << report.repaired.size()
                  << " registration(s).\n";
    }
    for (const std::string& problem : report.unrepaired) {
        std::cout << "  ! " << problem << "\n";
    }

    // The rest of the host picture a user actually needs when something is odd.
    std::cout << "\nHost\n";
    {
        const std::unique_ptr<IsolationBackend> backend =
            make_isolation_backend(paths);
        const IsolationCapabilities caps = backend->capabilities();
        print_kv("  Isolation:", backend->name() + " (" +
                                    to_string(caps.status) +
                                    (caps.detail.empty()
                                         ? std::string()
                                         : " — " + caps.detail) +
                                    ")");
    }
    {
        const std::string terminal = detect_terminal_emulator();
        print_kv("  Terminal:", terminal.empty()
                                    ? "none found (console applications will "
                                      "have their output captured instead)"
                                    : terminal);
    }
    {
        std::string available;
        for (const Provider& provider : probe_providers().providers) {
            if (!provider.available) continue;
            if (!available.empty()) available += ", ";
            available += provider.name;
        }
        print_kv("  Compatibility:",
                 available.empty()
                     ? "no compatibility providers installed (native only)"
                     : available);
    }
    std::cout << "\nLocations\n";
    print_kv("  Applications:", paths.apps_dir().string());
    print_kv("  Launch refs:", paths.launch_dir().string());
    print_kv("  Diagnostics:", paths.errors_dir().string());
    print_kv("  Preferences:", paths.apps_config_dir().string());

    if (!report.ok && !repair) {
        std::cout << "\nRun `lexe doctor --repair` to re-establish the "
                     "missing registrations.\n";
    }
    return report.ok ? 0 : 1;
}

// -------------------------------------------------------------- errors
//
// Definitive Architecture §9: the error view's data, in the CLI. The actions
// named there — Copy Error Path, Open Error Folder, Copy Error Details — are
// the same values this command prints.

int cmd_errors(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(
        args, {"--json", "--latest", "--clear", "--path"}, {}, false,
        kErrorsUsage);
    const Paths paths = Paths::detect();
    const ErrorStore store(paths);

    if (parsed.positionals.empty()) {
        // No id: list applications that currently have diagnostics.
        const std::vector<std::string> ids = store.applications_with_errors();
        if (parsed.flags.count("--json") != 0) {
            std::cout << ordered_json{{"applications", ids}}.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
            return 0;
        }
        if (ids.empty()) {
            std::cout << "No .LEXE error records on this machine.\n";
            return 0;
        }
        std::cout << "Applications with recorded errors:\n\n";
        for (const std::string& id : ids) {
            const std::optional<ErrorRecord> latest = store.latest(id);
            std::cout << "  " << id;
            if (latest.has_value()) {
                std::cout << "\n      " << latest->timestamp << "  "
                          << to_string(latest->stage) << ": "
                          << latest->summary;
            }
            std::cout << "\n";
        }
        std::cout << "\nDetails: lexe errors <id>\n";
        return 0;
    }

    require_positionals(parsed, 1, kErrorsUsage);
    const std::string id = parsed.positionals[0];

    if (parsed.flags.count("--clear") != 0) {
        const std::size_t removed = store.clear(id);
        std::cout << "Cleared " << removed << " error record(s) for " << id
                  << ".\n";
        return 0;
    }
    if (parsed.flags.count("--path") != 0) {
        // "Open Error Folder" / "Copy Error Path", for scripts and frontends.
        std::cout << store.app_dir(id).string() << "\n";
        return 0;
    }

    const std::vector<ErrorRecord> history =
        store.history(id, parsed.flags.count("--latest") != 0 ? 1 : 20);
    if (parsed.flags.count("--json") != 0) {
        ordered_json records = ordered_json::array();
        for (const ErrorRecord& record : history) {
            records.push_back(ordered_json::parse(record.to_json()));
        }
        std::cout << ordered_json{{"applicationId", id},
                                  {"directory", store.app_dir(id).string()},
                                  {"records", std::move(records)}}
                         .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                  << "\n";
        return 0;
    }

    if (history.empty()) {
        // An UNKNOWN application id is exit 4, like every other command
        // that takes one. "No error records" and "no such application"
        // are different facts and only one of them is good news: a
        // monitoring script asking after a typo was told, cheerfully,
        // that there was nothing wrong.
        //
        // An installed application with a clean history keeps exit 0,
        // which is the answer that sentence is actually for.
        if (!Registry(paths).is_installed(id)) {
            throw NotFoundError(
                "application not installed: " + id,
                "There are no error records because there is no such "
                "application. `lexe apps` lists what is installed.");
        }
        std::cout << "No error records for " << id << ".\n";
        return 0;
    }
    for (const ErrorRecord& record : history) {
        std::cout << record.to_details_text() << "\n";
    }
    std::cout << "Error folder: " << store.app_dir(id).string() << "\n";
    std::cout << "Retry: lexe run " << id
              << "   ·   Change execution: lexe compat " << id << "\n";
    return 0;
}

// -------------------------------------------------------------- compat
//
// Definitive Architecture §8 + §10: show the execution chain .LEXE would use
// and why, the alternatives the PACKAGE POLICY allows, and let a power user
// pick one. The preference is stored OUTSIDE the signed package, so changing
// it never modifies or invalidates the application.

/// `lexe runtime` - what this host can execute through, and where it lives.
///
/// This command exists because provider discovery was silently wrong and nothing
/// surfaced it. Proton is never on $PATH, so a PATH-only probe answered "not
/// installed on this host" on a machine with Proton installed: every Proton
/// chain resolved as unavailable, and the failure read as policy rather than as
/// a bug. Printing the search path turns "why can it not find mine?" into
/// something a user can answer without reading the source.
int cmd_runtime(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kRuntimeUsage);
    const bool json = parsed.flags.count("--json") != 0;

    std::string mode = "list";
    std::string which;
    if (!parsed.positionals.empty()) {
        mode = parsed.positionals[0];
        if (mode == "show") {
            if (parsed.positionals.size() < 2) {
                throw UsageError(std::string("lexe runtime show needs a runtime "
                                             "id\n\n") + kRuntimeUsage);
            }
            which = parsed.positionals[1];
        } else if (mode != "list") {
            throw UsageError("unknown subcommand \"" + mode +
                             "\" - expected \"list\" or \"show\"\n\n" +
                             kRuntimeUsage);
        }
    }

    const ProviderSet providers = probe_providers();
    const HostFacts host = detect_host();

    if (mode == "show") {
        const Provider* provider = providers.find(which);
        if (provider == nullptr) {
            std::string known;
            for (const Provider& candidate : providers.providers) {
                if (!known.empty()) known += ", ";
                known += candidate.id;
            }
            // With a throw-site hint, because the NotFoundError type fallback
            // is "Check the path, or run `lexe apps` to see installed
            // applications." — and this question is about neither a path nor an
            // installed application. The error already names the five runtimes
            // it knows, so the hint was the only wrong sentence on the screen,
            // and it sent the reader to a command that cannot answer them.
            // ERRORS.md §3: a hint the throw site attached wins, precisely
            // because the type fallback knows only the category.
            throw NotFoundError("no such compatibility runtime \"" + which +
                                    "\". Known: " + known,
                                "`lexe runtime list` shows each of these and "
                                "whether it is installed on this host.");
        }
        const std::vector<std::string> searched = provider_search_paths(which);
        if (json) {
            std::cout << ordered_json{{"id", provider->id},
                                      {"name", provider->name},
                                      {"available", provider->available},
                                      {"executable", provider->executable},
                                      {"origin", provider->origin},
                                      {"guestIsa", provider->guest_isa},
                                      {"detail", provider->detail},
                                      {"searched", searched}}
                             .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                      << "\n";
            return provider->available ? 0 : 4;
        }
        std::cout << provider->name << " (" << provider->id << ")\n";
        print_kv("  Status:", provider->available
                                  ? std::string("available")
                                  : std::string("not available"));
        if (provider->available) {
            print_kv("  Path:", provider->executable);
            if (!provider->origin.empty()) {
                print_kv("  Found via:", provider->origin);
            }
        }
        if (!provider->guest_isa.empty()) {
            print_kv("  Executes:", provider->guest_isa + " instructions");
        }
        print_kv("  Detail:", provider->detail);
        if (!searched.empty()) {
            std::cout << "\n  Candidates considered, in order:\n";
            for (const std::string& candidate : searched) {
                const bool chosen = candidate == provider->executable;
                std::cout << "    " << (chosen ? "* " : "  ") << candidate
                          << "\n";
            }
        }
        // When there are no candidates the ROOTS are the useful answer: they say
        // where it looked, which is what someone asking "why can it not find
        // mine?" actually needs.
        const std::vector<std::string> roots =
            provider_search_roots(provider->id);
        if (!roots.empty() && searched.empty()) {
            std::cout << "\n  Searched these locations (none exist here):\n";
            for (const std::string& dir : roots) {
                std::cout << "      " << dir << "\n";
            }
        }
        if (provider->id == "proton") {
            std::cout << "\n  Set LEXE_PROTON to a proton script to choose a "
                         "specific build.\n";
        }
        return provider->available ? 0 : 4;
    }

    if (json) {
        ordered_json list = ordered_json::array();
        for (const Provider& provider : providers.providers) {
            list.push_back(ordered_json{{"id", provider.id},
                                        {"name", provider.name},
                                        {"available", provider.available},
                                        {"executable", provider.executable},
                                        {"origin", provider.origin},
                                        {"guestIsa", provider.guest_isa},
                                        {"detail", provider.detail}});
        }
        std::cout << ordered_json{{"hostOs", host.os},
                                  {"hostIsa", host.isa},
                                  {"knownChains", known_chain_ids()},
                                  {"runtimes", list}}
                         .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                  << "\n";
        return 0;
    }

    print_kv("This host:", host.os + " / " + host.isa);
    std::cout << "\nCompatibility runtimes\n";
    for (const Provider& provider : providers.providers) {
        std::cout << "  " << (provider.available ? "yes" : " no") << "  "
                  << provider.name;
        if (!provider.guest_isa.empty()) {
            std::cout << " (executes " << provider.guest_isa << ")";
        }
        std::cout << "\n      " << provider.detail << "\n";
    }
    std::cout << "\nNative execution needs none of these: this host runs its "
                 "own "
              << host.isa
              << " Linux\nbinaries directly, with nothing in the execution "
                 "path. Everything above\nis for payloads that are not "
                 "that.\n";
    std::cout << "\n`lexe runtime show <id>` lists every location searched for "
                 "one runtime.\n";
    return 0;
}

/// `lexe sandbox` - is confinement available on this host, and what does it
/// actually cover?
///
/// Reported per control rather than as one word, because "sandboxed" is not a
/// boolean: a host can have a working backend that cannot establish a network
/// namespace, and an application launched there is confined in some ways and not
/// others. Saying which is the difference between a security claim and a
/// security fact.
///
/// The wording comes from presentation::present_isolation, which is the same
/// source both graphical frontends render. A second description of what the
/// sandbox does is a second thing that can be wrong.
// ---------------------------------------------------------------- service
//
// The session-manager boundary as a command (docs/SERVICES.md). Three
// subcommands, and the shape of them is the design:
//
//   status    reports what BOTH supervisors believe, including when they
//             disagree, because a disagreement is the thing worth being told
//   enable    hands lifetime to the host's session manager
//   disable   takes it back
//
// There is no `start` or `stop` here, and their absence is deliberate rather
// than unfinished. Once a unit exists, `systemctl --user start` is the correct
// way to start it: wrapping it would add a second name for an operation the host
// already names, and the wrapper would be the thing that drifts. What .LEXE owns
// is the BOUNDARY -- generating a correct unit, recording it, retracting it --
// not the day-to-day verbs on the other side of it.
int cmd_service(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json", "--now"}, {}, false, kServiceUsage);
    const bool json = parsed.flags.count("--json") != 0;
    const Paths paths = Paths::detect();
    const std::unique_ptr<session::SessionManager> manager =
        session::make_session_manager(paths);

    // No arguments: report the HOST's capability, not an application's. "Can
    // anything be a service here" precedes every per-application question, and
    // it is the one a developer on an unfamiliar machine actually has.
    if (parsed.positionals.empty()) {
        const session::ManagerCapabilities caps = manager->capabilities();
        if (json) {
            std::cout << ordered_json{
                             {"status", session::to_string(caps.status)},
                             {"detail", caps.detail},
                             {"managerVersion", caps.manager_version}}
                             .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                      << "\n";
        } else {
            print_kv("Session manager:", session::to_string(caps.status));
            if (!caps.manager_version.empty()) {
                print_kv("  Version:", caps.manager_version);
            }
            print_kv("  Detail:", caps.detail);
            if (caps.status != session::ManagerStatus::Available) {
                std::cout << "\n.LEXE will supervise detached applications "
                             "itself here; it cannot start them at login.\n";
            }
        }
        return caps.status == session::ManagerStatus::Available ? 0 : 4;
    }

    const std::string mode = parsed.positionals[0];
    if (mode != "status" && mode != "enable" && mode != "disable") {
        throw UsageError("unknown subcommand \"" + mode +
                         "\" - expected \"status\", \"enable\" or "
                         "\"disable\"\n\n" +
                         kServiceUsage);
    }
    if (parsed.positionals.size() < 2) {
        throw UsageError(std::string("lexe service ") + mode +
                         " needs an application id\n\n" + kServiceUsage);
    }
    const std::string id = parsed.positionals[1];
    const Registry registry(paths);

    if (mode == "status") {
        const session::SessionState st = manager->state(id);
        // The manifest is read for the manageability question but NOT required:
        // a unit can outlive a broken installation, and that is precisely a
        // state worth being able to inspect rather than one to refuse to look at.
        std::string manageable_reason;
        bool manageable = false;
        try {
            const Manifest manifest = registry.read_manifest(id);
            manageable = session::is_session_manageable(manifest);
            manageable_reason = session::session_unmanageable_reason(manifest);
        } catch (const std::exception& e) {
            manageable_reason =
                std::string("the installed manifest could not be read: ") +
                e.what();
        }

        if (json) {
            std::cout << ordered_json{
                             {"id", id},
                             {"sessionManageable", manageable},
                             {"reason", manageable_reason},
                             {"unitName", st.unit_name},
                             {"unitPath", st.unit_path},
                             {"unitPresent", st.unit_present},
                             {"unitRecorded", st.unit_recorded},
                             {"enabled", st.enabled},
                             {"active", st.active},
                             {"lexeSupervisedRunning",
                              st.lexe_supervised_running},
                             {"installedVersion", st.installed_version},
                             {"runningVersions", st.running_versions},
                             {"runningStaleVersion",
                              session::runs_stale_version(st)},
                             {"supervisor",
                              st.active
                                  ? "session-manager"
                                  : (st.lexe_supervised_running ? "lexe"
                                                                : "none")},
                             {"detail", st.detail}}
                             .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                      << "\n";
            return 0;
        }

        std::cout << id << "\n";
        print_kv("  Session-manageable:",
                 manageable ? std::string("yes")
                            : std::string("no") +
                                  (manageable_reason.empty()
                                       ? ""
                                       : " - " + manageable_reason));
        // WHICH supervisor, named first and once. Two supervisors for one
        // process is the failure this module exists to prevent, so the status
        // says which one owns it instead of leaving a reader to infer it from
        // four booleans.
        print_kv("  Supervised by:",
                 st.active ? "the session manager"
                           : (st.lexe_supervised_running
                                  ? "lexe (a detached run, not the unit)"
                                  : "nothing - it is not running"));
        print_kv("  Unit:", st.unit_name);
        print_kv("  Unit file:",
                 st.unit_present ? st.unit_path : st.unit_path + " (absent)");
        if (st.unit_present && !st.unit_recorded) {
            // Present but unrecorded: `lexe doctor` will not watch it and an
            // uninstall will not retract it. Worth saying plainly.
            std::cout << "  Note: this unit is not recorded in .LEXE "
                         "integration state, so it will not be repaired or "
                         "removed with the application.\n";
        }
        print_kv("  Starts at login:", st.enabled ? "yes" : "no");
        print_kv("  Running now:", st.active ? "yes" : "no");
        if (!st.installed_version.empty()) {
            print_kv("  Installed version:", st.installed_version);
        }
        if (!st.running_versions.empty()) {
            std::string running;
            for (const std::string& v : st.running_versions) {
                if (!running.empty()) running += ", ";
                running += v;
            }
            print_kv("  Running version:", running);
        }
        if (session::runs_stale_version(st)) {
            // A REPORT, not a restart (FORMAT-0.1 Appendix A.7): replacing a
            // running service's program because a file changed is the user's
            // call. What the runtime owes them is not to call it healthy.
            std::cout << "  Note: the running copy is not the installed "
                         "version. It switches to "
                      << st.installed_version
                      << " the next time it starts:\n"
                         "        systemctl --user restart "
                      << st.unit_name << "\n";
        }
        if (st.active && st.lexe_supervised_running) {
            std::cout << "  Note: a lexe-supervised copy also appears to hold "
                         "the version lease.\n";
        }
        if (!st.detail.empty()) print_kv("  systemd says:", st.detail);
        return 0;
    }

    if (mode == "enable") {
        const Manifest manifest = registry.read_manifest(id); // NotFoundError
        // Refuse a non-service here, with the reason, rather than generating a
        // unit that would fight the user: session.hpp explains why a GUI
        // application restarted on exit is worse than no unit at all.
        if (!session::is_session_manageable(manifest)) {
            throw Error(id + " cannot be session-managed: " +
                            session::session_unmanageable_reason(manifest),
                        "Only an application declaring launch.mode \"service\" "
                        "has a lifetime for a service manager to own. Run it "
                        "with `lexe run " +
                            id + "`.");
        }
        const std::optional<std::filesystem::path> self =
            util::self_executable();
        if (!self.has_value()) {
            throw Error("cannot determine the path of the running lexe binary",
                        "A systemd --user unit inherits no PATH, so the unit "
                        "must name the runtime absolutely. A unit written "
                        "without that path would fail to start with status "
                        "203/EXEC.");
        }
        const bool now = parsed.flags.count("--now") != 0;
        const std::string path = manager->enable(manifest, self->string(), now);
        if (json) {
            std::cout << ordered_json{{"id", id},
                                      {"enabled", true},
                                      {"started", now},
                                      {"unitName", session::unit_name(id)},
                                      {"unitPath", path}}
                             .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                      << "\n";
            return 0;
        }
        std::cout << id
                  << " will start at login, supervised by the session "
                     "manager.\n";
        print_kv("  Unit:", path);
        if (now) {
            std::cout << "  It is running now.\n";
        } else {
            std::cout << "  It is not running yet. Start it with `systemctl "
                         "--user start "
                      << session::unit_name(id)
                      << "`, or re-run this with --now.\n";
        }
        return 0;
    }

    // disable. Deliberately does NOT require the application to still be
    // installed: retracting a unit left behind by a half-removed application is
    // exactly when this is most needed.
    // Ask what was TRUE before acting, so the report can describe what
    // actually happened rather than what was requested.
    //
    // This printed "its unit has been stopped, disabled and removed" for an
    // application that never had a unit -- and, worse, for one that is not
    // installed at all -- and exited 0 both times. An independent taxonomy
    // sweep found it and named it correctly: docs/ERRORS.md section 7 is
    // about machinery reporting success over work it did not do, and every
    // instance so far had been in the test harness. This one is in the
    // shipped CLI, which is worse, because a user has no second observer.
    //
    // disable() stays idempotent -- the end state is what was asked for, and
    // retracting a unit left by a half-removed application is exactly when
    // this is most needed. Only the sentence changes, and only to be true.
    const session::SessionState before = manager->state(id);
    const bool had_unit = before.unit_present || before.unit_recorded;
    manager->disable(id);
    if (json) {
        std::cout << ordered_json{{"id", id},
                                  {"enabled", false},
                                  {"hadUnit", had_unit},
                                  {"unitName", session::unit_name(id)}}
                         .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                  << "\n";
        return 0;
    }
    if (had_unit) {
        std::cout << id
                  << " is no longer session-managed: its unit has been "
                     "stopped, disabled and removed.\n";
        std::cout << "  Run it with `lexe run " << id
                  << "` when you want it.\n";
    } else {
        std::cout << id << " had no session unit, so nothing to disable.\n";
        if (before.lexe_supervised_running) {
            std::cout << "  Note: a .LEXE-supervised copy IS running. That "
                         "is a detached `lexe run`, not a unit,\n"
                         "  and disabling a unit that does not exist has "
                         "not stopped it.\n";
        }
    }
    return 0;
}

int cmd_sandbox(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {"--json"}, {}, false, kSandboxUsage);
    require_positionals(parsed, 0, kSandboxUsage);
    const Paths paths = Paths::detect();
    const std::unique_ptr<IsolationBackend> backend =
        make_isolation_backend(paths);
    const IsolationCapabilities caps = backend->capabilities();
    const presentation::IsolationView view = presentation::present_isolation(caps);
    const bool available = caps.status == CapabilityStatus::Available;

    if (parsed.flags.count("--json") != 0) {
        ordered_json controls = ordered_json::array();
        for (const auto& [label, state] : view.controls) {
            controls.push_back(ordered_json{{"control", label}, {"state", state}});
        }
        std::cout << ordered_json{
                         {"backend", backend->name()},
                         {"status", to_string(caps.status)},
                         {"available", available},
                         {"headline", view.headline},
                         {"detail", view.detail},
                         {"platformCaveat", view.platform_caveat},
                         {"probe",
                          ordered_json{
                              {"backendPresent", caps.backend_present},
                              {"userNamespaces", caps.user_namespaces},
                              {"networkNamespaces", caps.network_namespaces},
                              {"bindMounts", caps.bind_mounts}}},
                         {"controls", controls}}
                         .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                  << "\n";
        return available ? 0 : 1;
    }

    std::cout << view.headline << "\n";
    print_kv("  Backend:", backend->name() + " (" + to_string(caps.status) + ")");
    if (!view.detail.empty()) print_kv("  Detail:", view.detail);
    if (!view.controls.empty()) {
        std::cout << "\nControls\n";
        for (const auto& [label, state] : view.controls) {
            print_kv("  " + label + ":", state);
        }
    }
    std::cout << "\nProbe\n";
    const auto yes_no = [](bool ok) {
        return std::string(ok ? "yes" : "no");
    };
    print_kv("  Backend executable:", yes_no(caps.backend_present));
    print_kv("  User namespaces:", yes_no(caps.user_namespaces));
    print_kv("  Network namespaces:", yes_no(caps.network_namespaces));
    print_kv("  Bind mounts:", yes_no(caps.bind_mounts));
    if (!view.platform_caveat.empty()) {
        std::cout << "\n" << view.platform_caveat << "\n";
    }
    if (!available) {
        std::cout << "\nA launch that needs confinement this host cannot "
                     "establish FAILS rather\nthan running unconfined.\n";
    }
    return available ? 0 : 1;
}

int cmd_compat(const std::vector<std::string>& args) {
    const Parsed parsed = parse_arguments(args, {"--json", "--auto"},
                                          {"--set"}, false, kCompatUsage);
    require_positionals(parsed, 1, kCompatUsage);
    const std::string id = parsed.positionals[0];
    const Paths paths = Paths::detect();

    const Registry registry(paths);
    const Manifest manifest = registry.read_manifest(id); // NotFoundError

    if (parsed.flags.count("--auto") != 0) {
        AppConfig config = AppConfig::load(paths, id);
        config.id = id;
        config.compatibility_mode = CompatibilityMode::Automatic;
        config.preferred_chain.clear();
        config.save(paths);
        std::cout << id << ": compatibility is now automatic.\n";
    } else if (const auto set = parsed.options.find("--set");
               set != parsed.options.end()) {
        const std::string& chain = set->second;
        // "There is no such chain" and "this application forbids that chain"
        // are different facts, and they used to produce the same exit 1 and the
        // same sentence:
        //
        //   compat <id> --set frobnicate  ->  1  "this application's execution
        //                                         policy does not permit the
        //                                         "frobnicate" chain"
        //   compat <id> --set wine        ->  1  (identical, with "wine")
        //   runtime show frobnicate       ->  4  "no such compatibility runtime"
        //
        // The first is a diagnosis of something that did not happen. This
        // application's execution policy has no opinion about `frobnicate`,
        // because `frobnicate` is not a chain — and `lexe runtime show`, in
        // this same binary, says so correctly. Someone who mistyped `box64` was
        // told their package forbids a chain, and went looking at the manifest.
        //
        // So the vocabulary check comes FIRST and answers 4, matching `runtime
        // show` for the identical argument. `known_chain_ids()` is the one
        // list, already documented in execpolicy.hpp as being "for help text
        // and validation" — this is the validation half, which had no caller.
        {
            const std::vector<std::string> known = known_chain_ids();
            if (std::find(known.begin(), known.end(), chain) == known.end()) {
                throw NotFoundError(
                    "no such execution chain \"" + chain +
                        "\". Known: " + join(known, ", "),
                    "These are the chains this runtime understands, whatever "
                    "any package permits. `lexe runtime list` shows which of "
                    "them are actually installed here.");
            }
        }
        // §6/§8: a preference can only ever narrow or reorder what the PACKAGE
        // permits. Refusing here — rather than silently ignoring it at launch
        // — is what keeps the policy honest.
        //
        // UsageError -> 2, where this was a plain Error -> 1. A real chain that
        // this application's signed policy excludes is the command line being
        // wrong for this application (ERRORS.md §1), and the message passes §3's
        // test exactly: "Permitted: native, box64" already IS the remedy, which
        // is why it needs no hint. `lexe trust forget <id>` while the
        // application is installed is the same shape and has always been a
        // UsageError — a refusal that depends on state rather than on syntax,
        // whose message names the way out.
        //
        // 1 was the other candidate and is what this returned; it is rejected
        // because §1 defines 1 as "no more specific code" and there is one. The
        // load-bearing part is not which of 2 or 1 this is, but that it is no
        // longer the SAME answer as a chain that does not exist.
        if (!manifest.chain_allowed(chain)) {
            std::string allowed;
            for (const std::string& c : manifest.effective_allowed_chains()) {
                if (!allowed.empty()) allowed += ", ";
                allowed += c;
            }
            throw UsageError(
                "this application's execution policy does not permit the \"" +
                chain + "\" chain" +
                (manifest.mission_critical
                     ? " — it is mission-critical, so only strict native "
                       "execution is allowed"
                     : "") +
                ". Permitted: " + allowed);
        }
        AppConfig config = AppConfig::load(paths, id);
        config.id = id;
        config.compatibility_mode = CompatibilityMode::Manual;
        config.preferred_chain = {chain};
        config.save(paths);
        std::cout << id << ": compatibility preference set to \"" << chain
                  << "\".\n";
    }

    const ChainResolution resolution = resolve_application_chain(paths, id);
    const AppConfig config = AppConfig::load(paths, id);

    if (parsed.flags.count("--json") != 0) {
        ordered_json alternatives = ordered_json::array();
        for (const ExecutionChain& chain : resolution.alternatives) {
            alternatives.push_back(
                {{"id", chain.id}, {"explanation", chain.explanation}});
        }
        ordered_json rejected = ordered_json::array();
        for (const RejectedChain& chain : resolution.rejected) {
            rejected.push_back({{"id", chain.id}, {"reason", chain.reason}});
        }
        std::cout << ordered_json{
                         {"applicationId", id},
                         {"missionCritical", resolution.mission_critical},
                         {"strictResolver", resolution.strict_resolver},
                         {"mode", to_string(config.compatibility_mode)},
                         {"preferredChain", config.preferred_chain},
                         {"allowedByPackage",
                          manifest.effective_allowed_chains()},
                         {"resolved", resolution.ok},
                         {"chain", resolution.chain.id},
                         {"reason", resolution.reason},
                         {"alternatives", std::move(alternatives)},
                         {"rejected", std::move(rejected)},
                         {"configFile", AppConfig::file(paths, id).string()}}
                         .dump(2, ' ', false, nlohmann::json::error_handler_t::replace)
                  << "\n";
        return resolution.ok ? 0 : 1;
    }

    std::cout << util::display_safe(manifest.name) << "  (" << id << ")\n\n";
    if (resolution.mission_critical) {
        std::cout << "  This application is MISSION-CRITICAL. That is an "
                     "execution restriction,\n  not a safety certification: "
                     "only Linux-native, host-ISA-native execution\n  of a "
                     "verified package is allowed. ISA translation, "
                     "Wine/Proton, foreign-OS\n  execution, compatibility "
                     "fallback and \"run anyway\" are all forbidden.\n\n";
    }
    if (resolution.ok) {
        print_kv("  Execution chain:", resolution.chain.id);
        print_kv("  Why:", resolution.reason);
    } else {
        print_kv("  Execution chain:", "none available");
        print_kv("  Why:", resolution.reason);
    }
    print_kv("  Mode:", std::string(to_string(config.compatibility_mode)));

    if (!resolution.alternatives.empty()) {
        std::cout << "\n  Also available for this application:\n";
        for (const ExecutionChain& chain : resolution.alternatives) {
            std::cout << "    " << chain.id << "  — " << chain.explanation
                      << "\n";
        }
    }
    if (!resolution.rejected.empty()) {
        std::cout << "\n  Not available:\n";
        for (const RejectedChain& chain : resolution.rejected) {
            std::cout << "    " << chain.id << "  — " << chain.reason << "\n";
        }
    }
    if (!resolution.mission_critical) {
        std::cout << "\n  Change it:  lexe compat " << id
                  << " --set <chain>   ·   lexe compat " << id << " --auto\n";
        std::cout << "  Your preference is stored in "
                  << AppConfig::file(paths, id).string()
                  << "\n  and never modifies the signed application.\n";
    }
    return resolution.ok ? 0 : 1;
}

// ---------------------------------------------------------- launch-ref

int cmd_launch_ref(const std::vector<std::string>& args) {
    const Parsed parsed =
        parse_arguments(args, {}, {"-o", "--output"}, false, kLaunchRefUsage);
    require_positionals(parsed, 1, kLaunchRefUsage);
    const std::string id = parsed.positionals[0];
    const Paths paths = Paths::detect();
    const Manifest manifest = Registry(paths).read_manifest(id);

    fs::path destination = launch_reference_path(paths, id);
    if (const auto out = parsed.options.find("-o");
        out != parsed.options.end()) {
        destination = fs::path(out->second);
    } else if (const auto out2 = parsed.options.find("--output");
               out2 != parsed.options.end()) {
        destination = fs::path(out2->second);
    }
    // A destination that names a directory gets the conventional file name.
    std::error_code ec;
    if (fs::is_directory(destination, ec)) destination /= "run.lexe";

    const fs::path written =
        write_launch_reference(paths, manifest, destination);
    std::cout << "Wrote a .LEXE launch reference for " << util::display_safe(manifest.name)
              << ":\n  " << written.string() << "\n\n"
              << "Double-clicking it launches the installed application "
                 "through .LEXE.\nIt contains no payload — only the "
                 "application id and the launch role.\n";
    return 0;
}


} // namespace

/// The .lexe wordmark, shown atop `lexe help`. Kept tasteful and small.
const char* banner_text() {
    return "      __\n"
           "     / /__  _  _____\n"
           "    / / _ \\| |/_/ _ \\\n"
           "   / /  __/>  </  __/\n"
           "  /_/\\___/_/|_|\\___/   Linux applications, made simple.\n";
}

std::string usage_text() {
    return std::string(banner_text()) +
           "\n"
           "usage: lexe <command> [arguments]        (run a command with no "
           "arguments to see its usage)\n"
           "\n"
           "Applications\n"
           "  open <artifact.lexe>                     open any .lexe: install "
           "a package, launch a run.lexe\n"
           "  install <file.lexe> [--yes] [--trust]    verify and install a "
           "package\n"
           "  run <id> [--chain <c>] [-- <args...>]    launch an installed "
           "application (sandboxed)\n"
           "  compat <id> [--set <chain> | --auto]     show or change how an "
           "application is executed\n"
           "  errors [<id>] [--latest|--clear|--path]  structured diagnostics "
           "for a failed launch\n"
           "  apps [--json]                            manage installed apps "
           "(version, disk, trust, last run)\n"
           "  list [--json]                            list installed "
           "applications (compact)\n"
           "  info <file.lexe | id> [--json]           show package or "
           "application details\n"
           "  inspect <file.lexe> [--json|--manifest]  inspect a package in "
           "full (identity, deps, checks)\n"
           "  update <id> | --all [--check]            apply (or check for) "
           "updates\n"
           "  rollback <id>                            return to the previous "
           "version\n"
           "  repair <id>                              verify and repair "
           "installed files\n"
           "  uninstall <id> [--yes]                   remove the program; "
           "keep data, trust and preferences\n"
           "  purge <id> [--yes]                       make .LEXE forget an "
           "application entirely\n"
           "  gc <id> [--keep <n>]                     reclaim old versions "
           "(keeps active + n)\n"
           "\n"
           "Developer\n"
           "  build <project-dir> [-o <out.lexe>] [--key <keyfile.json>]\n"
           "                                           build a signed .lexe from "
           "a project folder\n"
           "  analyze <binary | dir> [--json] [--profile <p>]\n"
           "                                           inspect dependencies and "
           "runtime compatibility\n"
           "  sdk verify <binary | dir> [--json]       check Tux32 Core 1 "
           "portability (typed verdict/exit)\n"
           "  pack <source-dir> --manifest <m> --key <k> -o <out.lexe>\n"
           "                                           build a signed package "
           "(low-level)\n"
           "  keygen <keyfile.json>                    generate a signing "
           "keypair\n"
           "  sign-update <update.json> --key <keyfile.json>\n"
           "                                           sign an update manifest "
           "(writes <update.json>.sig)\n"
           "\n"
           "Trust & verification\n"
           "  verify <file.lexe> [--json]              run the verification "
           "pipeline\n"
           "  trust show|classes|block|unblock|forget  inspect signer classes "
           "or set local publisher trust\n"
           "  source set <id> <url>                    set the update source\n"
           "\n"
           "System\n"
           "  runtime [list | show <id>] [--json]      the compatibility "
           "runtimes this host has, and where\n"
           "  sandbox [--json]                         the isolation backend "
           "and every control it enforces\n"
           "  config [get|set|reset] ...               view or change runtime "
           "settings\n"
           "  doctor [--repair] [--json]               check (and repair) "
           ".LEXE desktop integration\n"
           "  integrate [--verify]                     register .lexe handling "
           "for the runtime\n"
           "  launch-ref <id> [-o <run.lexe>]          write a .LEXE launch "
           "reference for an installed app\n"
           "  completion [bash | zsh]                  print a shell-completion "
           "script\n"
           "  version [--json]                         show runtime, format and "
           "Tux32 versions\n"
           "  help                                     show this help\n"
           "\n"
           "Examples\n"
           "  lexe install ./app.lexe        install a package (shows what it is "
           "and asks first)\n"
           "  lexe run com.example.app       launch it under the sandbox\n"
           "  lexe build ./my-project        package a project folder into a "
           "signed .lexe\n"
           "  lexe sdk verify ./my-app       check Tux32 Core 1 portability\n"
           "\n"
           "Learn more: docs/TUTORIAL.md and docs/README.md\n";
}

// ------------------------------------------------------- per-command help

/// One line of "what this command is for", plus its usage. Every entry in
/// known_commands() has a row here (asserted by tests/test_cli_ux.cpp), so
/// `lexe <command> --help` can never fall through to the full banner.
struct CommandHelp {
    const char* summary;
    const char* usage;
    /// Worked invocations, newline-separated, each already indented. Optional: a
    /// command whose usage line says everything needs none, and an invented
    /// example is worse than no example.
    const char* examples = nullptr;
};

const std::map<std::string, CommandHelp>& command_help() {
    static const std::map<std::string, CommandHelp> k = {
        {"install",
         {"Verify a .lexe package and install it for the current user.",
          kInstallUsage}},
        {"run",
         {"Launch an installed application under the isolation sandbox.",
          kRunUsage}},
        {"list", {"List installed applications, one compact line each.",
                  kListUsage}},
        {"apps",
         {"Manage installed applications (version, disk, trust, last run).",
          kAppsUsage}},
        {"info",
         {"Show what a package or installed application is, before you trust it.",
          kInfoUsage}},
        {"inspect",
         {"Inspect a package in full: identity, dependencies and every check.",
          kInspectUsage}},
        {"update", {"Apply, or check for, updates to an installed application.",
                    kUpdateUsage}},
        {"rollback",
         {"Return an application to its previous installed version.",
          kRollbackUsage}},
        {"repair",
         {"Re-verify an installation and restore any file that fails its hash.",
          kRepairUsage}},
        {"uninstall",
         {"Remove the installed program. Its data, local trust decision, "
          "compatibility preferences and error history are kept, so a "
          "reinstall is a returning one.",
          kUninstallUsage,
          "  lexe uninstall com.example.app\n"
          "  lexe uninstall com.example.app --yes   no prompt (scripts)"}},
        {"purge",
         {"Make .LEXE forget an application: program, data, trust decision "
          "(including a local block), preferences and error history. A later "
          "install is a first install. Files the application wrote outside "
          ".LEXE's own storage are never touched.",
          kPurgeUsage,
          "  lexe purge com.example.app\n"
          "  lexe purge com.example.app --yes       no prompt (scripts)"}},
        {"remove", {"Retired: replaced by `uninstall` and `purge`.",
                    kRemoveRetiredUsage}},
        {"gc", {"Reclaim disk from old versions (keeps the active one plus n).",
                kGcUsage}},
        {"build",
         {"Build a signed .lexe from a project folder containing lexe.json.",
          kBuildUsage}},
        {"analyze",
         {"Read an ELF binary's dependencies and explain its host compatibility.",
          kAnalyzeUsage}},
        {"sdk",
         {"Check a binary against the Tux32 Core 1 portability contract.",
          kSdkUsage}},
        {"pack",
         {"Build a signed package from an explicit manifest (low-level).",
          kPackUsage}},
        {"keygen", {"Generate an Ed25519 signing keypair into a key file.",
                    kKeygenUsage}},
        {"sign-update",
         {"Sign an update manifest, writing <update.json>.sig beside it.",
          kSignUpdateUsage}},
        {"verify",
         {"Run the FORMAT-0.1 verification pipeline over a package and report "
          "each stage.",
          kVerifyUsage}},
        {"trust",
         {"Inspect or set the LOCAL publisher-trust record for an application.",
          kTrustUsage}},
        {"source", {"Set where an installed application looks for updates.",
                    kSourceUsage}},
        {"config", {"View or change persisted runtime settings.", kConfigUsage}},
        {"integrate",
         {"Register .lexe file handling and desktop entries for this user.",
          kIntegrateUsage}},
        {"open",
         {"Open any .lexe artifact: install a package, or launch a run.lexe.",
          kOpenUsage,
          "  lexe open ./app.lexe     install a package (it asks first)\n"
          "  lexe open ~/App.lexe     launch what a launch reference names"}},
        {"compat",
         {"Show or change how an installed application is executed.",
          kCompatUsage,
          "  lexe compat com.example.app              what runs it, and what\n"
          "                                           else could\n"
          "  lexe compat com.example.app --set wine   pin a chain the package\n"
          "                                           permits\n"
          "  lexe compat com.example.app --auto       back to automatic"}},
        {"doctor",
         {"Check - and with --repair, re-establish - this runtime desktop "
          "integration.",
          kDoctorUsage,
          "  lexe doctor              name every registration that is missing\n"
          "  lexe doctor --repair     put them back from installed state"}},
        {"errors",
         {"Show the structured diagnostic records a failed launch left behind.",
          kErrorsUsage,
          "  lexe errors                             every app with a record\n"
          "  lexe errors com.example.app --latest    the most recent failure\n"
          "  lexe errors com.example.app --path      where the record lives"}},
        {"launch-ref",
         {"Write a signed .LEXE launch reference for an installed application.",
          kLaunchRefUsage,
          "  lexe launch-ref com.example.app                        default\n"
          "  lexe launch-ref com.example.app -o ~/Desktop/App.lexe"}},
        {"runtime",
         {"Show the compatibility runtimes this host has, and where they were "
          "found.",
          kRuntimeUsage,
          "  lexe runtime                 what this host can run, at a glance\n"
          "  lexe runtime show proton     every location searched, which won\n"
          "  lexe runtime list --json     the same, for a script"}},
        {"service",
         {"Hand an application's lifetime to the host session manager, or take "
          "it back.",
          kServiceUsage,
          "  lexe service                          can this host supervise at "
          "all\n"
          "  lexe service status com.example.svc   which supervisor owns it\n"
          "  lexe service enable com.example.svc --now\n"
          "  lexe service disable com.example.svc"}},
        {"sandbox",
         {"Show the isolation backend and the state of every control it "
          "enforces.",
          kSandboxUsage,
          "  lexe sandbox             is confinement available, what it covers\n"
          "  lexe sandbox --json      the same, for a script"}},
        {"completion", {"Print a shell-completion script for bash or zsh.",
                        kCompletionUsage}},
        {"version",
         {"Show the runtime, package-format and Tux32 baseline versions.",
          kVersionUsage}},
        {"help", {"Show the command list, or the help for one command.",
                  "usage: lexe help [command]"}},
    };
    return k;
}

/// Print the help for one command. An unrecognised name is a usage error that
/// suggests the closest real command, exactly like dispatch() does.
int print_command_help(const std::string& command) {
    const auto it = command_help().find(command);
    if (it == command_help().end()) {
        std::string msg = "unknown command \"" + command + "\"";
        if (const std::string sug = suggest_command(command); !sug.empty()) {
            msg += " — did you mean \"" + sug + "\"?";
        }
        throw UsageError(msg + "\n\n" + usage_text());
    }
    std::cout << it->second.summary << "\n\n" << it->second.usage << "\n";
    if (it->second.examples != nullptr) {
        std::cout << "\nexamples:\n" << it->second.examples << "\n";
    }
    return 0;
}

/// Whether the user asked for this command's help. Only tokens BEFORE a literal
/// "--" count, so `lexe run <id> -- --help` still passes --help to the
/// application rather than printing our own help.
bool asked_for_help(const std::vector<std::string>& rest) {
    for (const std::string& a : rest) {
        if (a == "--") break;
        if (a == "--help" || a == "-h") return true;
    }
    return false;
}

int dispatch(const std::vector<std::string>& args) {
    if (args.empty()) {
        throw UsageError(usage_text());
    }
    const std::string& command = args[0];
    const std::vector<std::string> rest(args.begin() + 1, args.end());

    if (command == "help" || command == "--help" || command == "-h") {
        // `lexe help <command>` answers about that one command; `lexe help
        // --help` asks about `help` itself rather than treating its own flag
        // as a topic name.
        if (!rest.empty() && rest[0] != "--") {
            const bool self = rest[0] == "--help" || rest[0] == "-h";
            return print_command_help(self ? "help" : rest[0]);
        }
        std::cout << usage_text();
        return 0;
    }
    // `lexe <command> --help` / `-h` — the affordance every CLI is expected to
    // have. Handled before the command runs so it never becomes "unknown
    // option", and only for real commands so a typo still gets a suggestion.
    if (command_help().count(command) != 0 && asked_for_help(rest)) {
        return print_command_help(command);
    }
    if (command == "version" || command == "--version" || command == "-V") {
        return cmd_version(rest);
    }
    if (command == "install") return cmd_install(rest);
    if (command == "run") return cmd_run(rest);
    if (command == "update") return cmd_update(rest);
    if (command == "uninstall") return cmd_uninstall(rest);
    if (command == "purge") return cmd_purge(rest);
    if (command == "remove") return cmd_remove_retired(rest);
    if (command == "repair") return cmd_repair(rest);
    if (command == "info") return cmd_info(rest);
    if (command == "inspect") return cmd_inspect(rest);
    if (command == "analyze") return cmd_analyze(rest);
    if (command == "sdk") return cmd_sdk(rest);
    if (command == "verify") return cmd_verify(rest);
    if (command == "source") return cmd_source(rest);
    if (command == "rollback") return cmd_rollback(rest);
    if (command == "gc") return cmd_gc(rest);
    if (command == "trust") return cmd_trust(rest);
    if (command == "list") return cmd_list(rest);
    if (command == "apps") return cmd_apps(rest);
    if (command == "keygen") return cmd_keygen(rest);
    if (command == "pack") return cmd_pack(rest);
    if (command == "build") return cmd_build(rest);
    if (command == "sign-update") return cmd_sign_update(rest);
    if (command == "integrate") return cmd_integrate(rest);
    if (command == "open") return cmd_open(rest);
    if (command == "doctor") return cmd_doctor(rest);
    if (command == "errors") return cmd_errors(rest);
    if (command == "compat") return cmd_compat(rest);
    if (command == "runtime") return cmd_runtime(rest);
    if (command == "sandbox") return cmd_sandbox(rest);
    if (command == "service") return cmd_service(rest);
    if (command == "launch-ref") return cmd_launch_ref(rest);
    if (command == "config") return cmd_config(rest);
    if (command == "completion") return cmd_completion(rest);

    std::string msg = "unknown command \"" + command + "\"";
    if (const std::string s = suggest_command(command); !s.empty()) {
        msg += " — did you mean \"" + s + "\"?";
    }
    throw UsageError(msg + "\n\n" + usage_text());
}

} // namespace lexe::cli
