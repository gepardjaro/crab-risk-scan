"""Discover, install and run pinned third-party engines in a restricted subprocess.

Engines parse untrusted repositories. Every run gets an allow-listed environment, a private
working directory and HOME, closed stdin, a timeout, POSIX resource limits where available,
and writes its report to a private directory outside the scanned tree.
"""
import contextlib
import errno
import functools
import io
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import __version__, checkov_wheel, enginepolicy, integrity, netpolicy
from .evidence import token
from .reports.files import UnsafeOutputError, checked_parent, normalize
from .rules import is_dockerfile

PACKAGE = Path(__file__).resolve().parent
LOCK_FILE = PACKAGE / "engines.lock.json"
RULE_PACK = PACKAGE / "opengrep-v1.yml"
PSSA_SCRIPT = PACKAGE / "engines" / "psscriptanalyzer.ps1"
# Runs the packaged exporter under the host's execution policy. A refusal by PowerShell's script
# authorization raises PSSecurityException; a fixed exit status reports it without reading localized stderr.
PSSA_POLICY_EXIT = 3
PSSA_COMMAND = ("try { & $env:CRAB_PSSA_SCRIPT -SourceDirectory $env:CRAB_PSSA_SOURCE "
                "-ReportFile $env:CRAB_PSSA_REPORT -Rules $env:CRAB_PSSA_RULES -ModuleManifest $env:CRAB_PSSA_MANIFEST } "
                f"catch [System.Management.Automation.PSSecurityException] {{ exit {PSSA_POLICY_EXIT} }}")
POWERSHELL_CONFIG_LIMIT = 1024 * 1024
SHELL_FOLDERS = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"

# Lock entries and --engine-path keys. psscriptanalyzer runs through PowerShell 7 (pwsh).
TOOLS = ("opengrep", "bandit", "gitleaks", "checkov", "shellcheck", "psscriptanalyzer", "trivy",
         "osv-scanner", "syft")
EXECUTABLES = {"psscriptanalyzer": "pwsh"}
# Runnable engines in report order. trivy and trivy-image share the trivy executable.
ENGINES = ("opengrep", "bandit", "gitleaks", "checkov", "shellcheck", "psscriptanalyzer", "trivy",
           "trivy-image", "osv-scanner")
# Selection aliases for --engines and job options: producer names that differ from the engine name.
# Lock entries and --engine-path keep the tool names.
ALIASES = {"osv": "osv-scanner"}
PLATFORMS = ("linux-x86_64", "linux-aarch64", "darwin-x86_64", "darwin-arm64", "windows-x86_64")
EXCLUDE = {".git", ".hg", ".svn"}
FILE_LIMIT = 200_000
DOWNLOAD_LIMIT = 2 * 1024 * 1024 * 1024
WRITE_LIMIT = 4 * 1024 * 1024 * 1024
ARCHIVE_MEMBERS = 100_000
STOP_SIGNALS = frozenset({signal.SIGTERM, signal.SIGINT})
GUARD = Path(__file__).with_name("engine_guard.py")
# Seconds a guard gets to kill and reap its engine once the scan asks it to stop.
GUARD_STOP_WAIT = 10
GUARD_STATUS = re.compile(rb"([XE])(-?[0-9]{1,6})\n")
SHELLCHECK_BATCH = 200

PASS_ENV = {"PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "LANG", "LC_ALL", "TZ",
            "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROGRAMFILES", "PROGRAMFILES(X86)",
            "PROGRAMW6432", "PROGRAMDATA", "COMMONPROGRAMFILES"}
NETWORK_ENV = {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"}
QUIET_ENV = {"POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off",
             "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "SEMGREP_SEND_METRICS": "off",
             "OPENGREP_SEND_METRICS": "off", "SYFT_CHECK_FOR_APP_UPDATE": "false",
             "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false", "PYTHONDONTWRITEBYTECODE": "1",
             "NO_COLOR": "1"}

LOCKFILES = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "bun.lock": "npm", "Pipfile.lock": "PyPI", "poetry.lock": "PyPI", "pdm.lock": "PyPI", "uv.lock": "PyPI",
    "pylock.toml": "PyPI", "Cargo.lock": "crates.io", "go.mod": "Go", "Gemfile.lock": "RubyGems",
    "gems.locked": "RubyGems", "composer.lock": "Packagist", "pom.xml": "Maven", "gradle.lockfile": "Maven",
    "buildscript-gradle.lockfile": "Maven", "verification-metadata.xml": "Maven",
    "packages.lock.json": "NuGet", "packages.config": "NuGet", "mix.lock": "Hex", "pubspec.lock": "Pub",
    "renv.lock": "CRAN", "Package.resolved": "SwiftURL", "conan.lock": "ConanCenter",
    "cabal.project.freeze": "Hackage", "stack.yaml.lock": "Hackage",
}
OSV_DEFAULT_ECOSYSTEMS = ("npm", "PyPI", "crates.io", "Go", "Maven", "NuGet", "RubyGems", "Packagist",
                          "Pub", "Hex")
OSV_DATABASE_URL = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
PYPI_INDEX = "https://pypi.org/simple"
LANGUAGE_SUFFIXES = {
    "python": (".py", ".pyw", ".pyi"), "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx", ".mts", ".cts"), "rust": (".rs",), "go": (".go",), "java": (".java",),
    "kotlin": (".kt", ".kts"), "ruby": (".rb",), "php": (".php",), "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh"), "csharp": (".cs",), "bash": (".sh", ".bash"),
    "sh": (".sh",), "scala": (".scala",), "swift": (".swift",), "terraform": (".tf",), "hcl": (".hcl", ".tf"),
    "yaml": (".yml", ".yaml"), "json": (".json",), "dockerfile": ("Dockerfile",), "html": (".html", ".htm"),
}
PSSA_RULES = ("PSAvoidUsingPlainTextForPassword", "PSAvoidUsingConvertToSecureStringWithPlainText",
              "PSAvoidUsingUsernameAndPasswordParams", "PSUsePSCredentialType", "PSAvoidUsingInvokeExpression",
              "PSAvoidUsingComputerNameHardcoded", "PSAvoidUsingAllowUnencryptedAuthentication",
              "PSAvoidUsingBrokenHashAlgorithms")


class EngineError(Exception):
    """A user-facing engine management failure."""


# ---------------------------------------------------------------------------
# Locations, lock file and discovery


def default_cache_dir():
    if os.environ.get("CRAB_CACHE_DIR"):
        return Path(os.environ["CRAB_CACHE_DIR"])
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Caches"
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "crab-risk-scan"


def checked_cache_dir(cache_dir=None, directory=None, *, untrusted=()):
    """The engine cache (`cache_dir`, else the default), resolved only after its path as spelled was checked.

    Below the scanned directory, the CI workspace and the working directory no folder on the path may be a
    symbolic link, junction or other reparse point, the rule for output paths. Resolving first would let a
    checkout plant `cache -> /elsewhere` and pass the not-inside-target checks, which compare resolved paths.
    Nothing is created. Raises EngineError."""
    spelled = Path(os.path.abspath(cache_dir or default_cache_dir()))
    roots = tuple(path for path in (directory, *untrusted) if path)
    try:
        with checked_parent(normalize(spelled / "cache"), untrusted=roots, create=False):
            pass
    except FileNotFoundError:
        pass  # the walk stopped at the first missing folder; nothing below it exists, so nothing is a link
    except UnsafeOutputError as exc:
        raise EngineError(f"unsafe engine cache: {exc}") from None
    except OSError as exc:
        raise EngineError(f"the engine cache folder cannot be checked: {type(exc).__name__}") from None
    try:
        return spelled.resolve()
    except (OSError, RuntimeError):
        raise EngineError("the engine cache folder cannot be resolved") from None


def load_lock(path=LOCK_FILE):
    with open(path, "rb") as stream:
        lock = json.load(stream)
    if lock.get("version") != 1 or not isinstance(lock.get("engines"), dict):
        raise EngineError("unsupported engine lock file")
    return lock


def current_platform():
    system = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}.get(platform.system())
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "x64": "x86_64", "aarch64": "aarch64",
            "arm64": "arm64" if system == "darwin" else "aarch64"}.get(machine)
    key = f"{system}-{arch}"
    if key not in PLATFORMS:
        raise EngineError(f"unsupported platform {platform.system()} {platform.machine()}")
    return key


def executable_name(tool):
    name = EXECUTABLES.get(tool, tool)
    return name + ".exe" if os.name == "nt" else name


def _inside(path, target):
    if target is None:
        return False
    with contextlib.suppress(OSError):
        if Path(path).resolve().is_relative_to(target):
            return True
    return Path(os.path.abspath(path)).is_relative_to(target)


def _usable(path, target):
    path = Path(path)
    try:
        if not path.is_absolute() or not path.is_file() or _inside(path, target):
            return False
    except OSError:
        return False
    return os.name == "nt" and path.suffix.lower() == ".exe" or os.name != "nt" and os.access(path, os.X_OK)


def engine_dirs():
    """CRAB_ENGINE_DIR, then absolute PATH entries."""
    dirs = []
    configured = os.environ.get("CRAB_ENGINE_DIR")
    if configured and Path(configured).is_absolute():
        dirs.append(Path(configured))
    dirs.extend(Path(p) for p in os.get_exec_path() if p and Path(p).is_absolute())
    return dirs


def discover(tool, explicit=None, target=None, policy=enginepolicy.NO_POLICY):
    """Return (path, None) or (None, reason). Executables inside the target are always rejected.

    Under a managed or strict policy, see `_discover_managed`: PATH and CRAB_ENGINE_DIR are never used."""
    target = Path(target).resolve() if target is not None else None
    if policy.restricts:
        return _discover_managed(tool, explicit, target, policy)
    if explicit is not None:
        return (Path(explicit), None) if _usable(explicit, target) else (None, "invalid_engine_path")
    name = executable_name(tool)
    for folder in engine_dirs():
        candidate = folder / name
        if _usable(candidate, target):
            return candidate, None
    return None, "not_installed"


def _layouts(tool):
    """Where a managed installation root holds `tool`: bin/<executable>; pwsh also at the root of its archive."""
    name = executable_name(tool)
    return (f"bin/{name}", name) if tool == "psscriptanalyzer" else (f"bin/{name}",)


def _candidate_reason(tool, path, target, policy):
    """Approve one candidate before it is chosen. A pip engine's virtual environment next to its launcher's
    bin folder (CRAB's layout) must be approved as well when it exists."""
    reason = policy.approve(os.fspath(path))
    if reason is None and load_lock()["engines"].get(tool, {}).get("install") == "pip":
        venv = Path(path).parent.parent / "venvs" / tool
        if os.path.lexists(venv):
            reason = enginepolicy.UNAPPROVED if _inside(venv, target) else policy.approve(str(venv), "directory")
    return reason


def _discover_managed(tool, explicit, target, policy):
    """An explicit path is used only if approved, never replaced by a search. Otherwise the per-tool layouts
    under the approved roots are searched in policy order and every candidate is approved before it is
    chosen, so a candidate that fails cannot hide a later approved one. When none is approved, the reason
    is the first refusal, engine_location_unapproved when only PATH or CRAB_ENGINE_DIR hold the tool (that
    candidate is never run), or not_installed."""
    if explicit is not None:
        if not _usable(explicit, target):
            return None, "invalid_engine_path"
        reason = _candidate_reason(tool, explicit, target, policy)
        return (None, reason) if reason else (Path(explicit), None)
    refused = None
    for candidate in policy.candidates(_layouts(tool)):
        if not _usable(candidate, target):
            continue
        reason = _candidate_reason(tool, candidate, target, policy)
        if reason is None:
            return candidate, None
        refused = refused or reason
    if refused:
        return None, refused
    return None, enginepolicy.UNAPPROVED if discover(tool, None, target)[0] else "not_installed"


def _managed_module(target, policy):
    """(PSScriptAnalyzer manifest, None) from <root>/modules/PSScriptAnalyzer/<pinned>/ under the approved roots,
    or (None, reason). The user's and the system's module folders are never searched."""
    version = load_lock()["engines"]["psscriptanalyzer"]["version"]
    refused = None
    for candidate in policy.candidates((f"modules/PSScriptAnalyzer/{version}/PSScriptAnalyzer.psd1",)):
        if not candidate.is_file() or _inside(candidate, target) or \
                target is not None and target.is_relative_to(candidate.parent):
            continue
        reason = policy.approve(str(candidate), "module")
        if reason is None:
            return candidate, None
        refused = refused or reason
    return None, refused or "not_installed"


def _approved(tool, executable, module, target, policy):
    if reason := _candidate_reason(tool, executable, target, policy) or (
            module is not None and policy.approve(str(module), "module")):
        raise enginepolicy.Blocked(tool, reason)


def managed_engine(tool, explicit, target, policy):
    """Resolve `tool` under a managed policy without an engine manifest.

    Returns (executable, module manifest, guard, None) for an approved installation, where the guard approves
    it again before every launch, or (None, None, None, reason). Nothing that is refused is ever run."""
    target = Path(target).resolve() if target is not None else None
    executable, reason = discover(tool, explicit, target, policy)
    module = None
    if executable is not None and tool == "psscriptanalyzer":
        module, reason = _managed_module(target, policy)
    if reason is not None:
        return None, None, None, reason
    guard = policy.guard(functools.partial(_approved, tool, executable, module, target, policy))
    return executable, module, guard, None


def _verify_approved(manifest, tool, target, policy):
    trusted = verify_engine(manifest, tool, target)
    if reason := policy.manifest_reason(manifest, tool):
        raise enginepolicy.Blocked(tool, reason)
    pinned = load_lock()["engines"][tool]["version"]
    if manifest.engines[tool]["version"] != pinned:
        raise integrity.IntegrityError("manifest_invalid", f"engine manifest: the {tool} record names another "
                                                           "version than the pinned engine")
    if reason := policy.version_reason(tool, pinned):
        raise enginepolicy.Blocked(tool, reason)
    return trusted


def trusted_engine(manifest, tool, target, policy=enginepolicy.NO_POLICY):
    """(integrity.Trusted, guard) for an engine recorded in an engine manifest. Raises integrity.IntegrityError.

    Under a managed or strict policy the installation must also be approved, the record's version must be
    the pinned one, and a `versions` policy must approve it, all before any probe and again before each launch."""
    if not policy.restricts:
        return verify_engine(manifest, tool, target), functools.partial(verify_engine, manifest, tool, target)
    check = functools.partial(_verify_approved, manifest, tool, target, policy)
    return check(), policy.guard(check)


def version_block(policy, tool, version, manifest=None):
    """The reason a probed version blocks an engine under a managed or strict policy, or None: with a manifest
    it must be the pinned version, otherwise every `versions` policy must approve it."""
    if not policy.restricts:
        return None
    if manifest is not None:
        return None if version == load_lock()["engines"][tool]["version"] else enginepolicy.MISMATCH
    return policy.version_reason(tool, version)


def pssa_manifest(target):
    """Find the pinned manifest in an operator installation, outside the scanned directory."""
    roots = []
    engine_bin = os.environ.get("CRAB_ENGINE_DIR")
    if engine_bin and Path(engine_bin).is_absolute():
        roots.append(Path(engine_bin).parent / "modules")
    if os.name == "nt":
        roots.append(Path.home() / "Documents" / "PowerShell" / "Modules")
        if program_files := os.environ.get("ProgramFiles"):
            roots.append(Path(program_files) / "PowerShell" / "Modules")
    else:
        data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        roots.extend([data / "powershell" / "Modules", Path("/usr/local/share/powershell/Modules")])
    version = load_lock()["engines"]["psscriptanalyzer"]["version"]
    target = Path(target).resolve()
    for root in roots:
        if not root.is_absolute() or _inside(root, target):
            continue
        try:
            module = root / "PSScriptAnalyzer" / version
            manifest = module / "PSScriptAnalyzer.psd1"
            resolved = manifest.resolve(strict=True)
            if (manifest.is_file() and resolved == root.resolve() / manifest.relative_to(root)
                    and not _inside(resolved, target) and not target.is_relative_to(resolved.parent)):
                return resolved
        except (OSError, RuntimeError):
            continue
    return None


def _documents_folder(env):
    """The Documents folder Windows resolves for a process with environment `env`, or None.

    PowerShell keeps its CurrentUser configuration in Documents\\PowerShell\\powershell.config.json.
    """
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, SHELL_FOLDERS) as key:
            value, kind = winreg.QueryValueEx(key, "Personal")
    except OSError:
        value, kind = r"%USERPROFILE%\Documents", winreg.REG_EXPAND_SZ
    if not isinstance(value, str):
        return None
    if kind == winreg.REG_EXPAND_SZ:
        names = {key.upper(): text for key, text in env.items()}
        value = re.sub(r"%([^%]+)%", lambda match: names.get(match[1].upper(), match[0]), value)
    path = Path(value)
    return path if path.is_absolute() else None


def provide_powershell_policy(work, target):
    """Give an isolated pwsh run the operator's CurrentUser execution policy. Returns False if it cannot.

    The private USERPROFILE hides the operator's Documents folder, where pwsh reads that scope. Only the
    policy entries are copied, unchanged, so pwsh applies its own validation and scope precedence.
    An existing configuration that cannot be read safely fails the engine instead of being ignored.
    """
    if os.name != "nt":
        return True
    documents = _documents_folder(os.environ)
    if documents is None:
        return True
    config = documents / "PowerShell" / "powershell.config.json"
    if _inside(documents, target) or _inside(config, target):
        return False
    try:
        with config.open("rb") as stream:
            data = stream.read(POWERSHELL_CONFIG_LIMIT + 1)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        settings = json.loads(data.decode("utf-8-sig")) if len(data) <= POWERSHELL_CONFIG_LIMIT else None
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    if not isinstance(settings, dict):
        return False
    entries = {}
    for key, value in settings.items():
        if key.lower() == "microsoft.powershell:executionpolicy":
            entries[key] = value
        elif key.lower() == "powershellpolicies" and isinstance(value, dict):
            entries[key] = {name: rule for name, rule in value.items() if name.lower() == "scriptexecution"}
    if not entries:
        return True
    private = _documents_folder(isolated_env(work, target=target))
    if private == documents:
        return True  # An absolute Documents path: pwsh reads the operator's file itself.
    if private is None or not _inside(private, work.home.resolve()):
        return False
    try:
        (private / "PowerShell").mkdir(parents=True, exist_ok=True)
        (private / "PowerShell" / "powershell.config.json").write_text(json.dumps(entries), encoding="utf-8")
    except OSError:
        return False
    return True


# ---------------------------------------------------------------------------
# Isolated execution


@dataclass
class Workspace:
    root: Path

    @property
    def home(self):
        return self.root / "home"

    @property
    def tmp(self):
        return self.root / "tmp"

    @property
    def cwd(self):
        return self.root / "cwd"

    @property
    def output(self):
        return self.root / "out"


@contextlib.contextmanager
def private_workspace(target=None, parent=None):
    """A private directory tree outside the target for one engine run."""
    root = Path(tempfile.mkdtemp(prefix="crab-engine-", dir=parent))
    try:
        if target is not None and _inside(root, Path(target).resolve()):
            raise EngineError("the temporary directory is inside the scanned directory")
        work = Workspace(root)
        for folder in (work.home, work.tmp, work.cwd, work.output):
            folder.mkdir(mode=0o700)
        yield work
    finally:
        with deferred_stop():
            shutil.rmtree(root, ignore_errors=True)


@contextlib.contextmanager
def temporary_directory(prefix):
    """tempfile.TemporaryDirectory whose removal a stop signal cannot cut short."""
    folder = tempfile.TemporaryDirectory(prefix=prefix)
    try:
        yield folder.name
    finally:
        with deferred_stop():
            folder.cleanup()


@dataclass
class Outcome:
    returncode: int | None
    timed_out: bool = False


def isolated_env(work, *, target=None, online=False, extra=None, search_path=None):
    """The allow-listed environment of an engine child. `search_path` replaces the inherited PATH."""
    env = {}
    allowed = PASS_ENV | (NETWORK_ENV if online else set())
    for key, value in os.environ.items():
        if key.upper() in allowed:
            env[key] = value
    if search_path is not None:
        for key in [k for k in env if k.upper() == "PATH"]:
            del env[key]
        env["PATH"] = search_path
    for key in [k for k in env if k.upper() == "PATH"]:
        target_root = Path(target).resolve() if target is not None else None
        env[key] = os.pathsep.join(p for p in env[key].split(os.pathsep)
                                   if p and Path(p).is_absolute() and not _inside(p, target_root))
    home, tmp = str(work.home), str(work.tmp)
    env.update({"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": home, "XDG_CACHE_HOME": home,
                "XDG_DATA_HOME": home, "APPDATA": home, "LOCALAPPDATA": home, "TMP": tmp, "TEMP": tmp,
                "TMPDIR": tmp})
    env.update(QUIET_ENV)
    env.update(extra or {})
    return env


def _limits(cpu_seconds, write_limit):
    def apply():
        import resource

        # run_isolated holds stop signals while it spawns; the engine must not inherit that mask.
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)

        def lower(kind, soft, hard):
            # Never raise an inherited hard limit; an unprivileged process cannot.
            current = resource.getrlimit(kind)[1]
            if current != resource.RLIM_INFINITY:
                soft, hard = min(soft, current), min(hard, current)
            resource.setrlimit(kind, (soft, hard))

        lower(resource.RLIMIT_CORE, 0, 0)
        lower(resource.RLIMIT_CPU, cpu_seconds, cpu_seconds + 5)
        if write_limit:
            lower(resource.RLIMIT_FSIZE, write_limit, write_limit)
    return apply


def kill_tree(process):
    """Kill a process and its process group; on Windows, its whole process tree.

    On POSIX, run_isolated uses this only as a last resort on an engine guard that does not stop:
    the engine runs in a process group of its own under the guard and is not reached."""
    if os.name == "nt":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run([str(taskkill), "/PID", str(process.pid), "/T", "/F"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    else:
        with contextlib.suppress(OSError):
            os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        process.kill()


def run_isolated(command, work, *, timeout, target=None, env=None, stdout=None, online=False,
                 write_limit=WRITE_LIMIT, guard=None):
    """Run one engine command. Diagnostics are discarded because they can quote target source.

    In strict mode, `guard` verifies the installation before any child is started. Under a managed or
    strict engine policy it is an enginepolicy.Guard, which also sets the engine's PATH.

    On POSIX the engine runs under engine_guard.py, which holds a socket whose other end only
    this process holds. Closing it, on a stop or because this process died by any route,
    makes the guard kill the engine's process group. The engine survives the scan only if the
    guard itself is killed, or if the engine moves processes out of its group."""
    search_path = guard.search_path if isinstance(guard, enginepolicy.Guard) else None
    engine_env = isolated_env(work, target=target, online=online, extra=env, search_path=search_path)
    options = {"cwd": work.cwd, "env": engine_env, "stdin": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    link = end = None
    with contextlib.ExitStack() as stack:
        options["stdout"] = stack.enter_context(open(stdout, "wb")) if stdout else subprocess.DEVNULL
        if guard is not None:
            guard()
        if os.name == "nt":
            options["creationflags"] = subprocess.CREATE_NO_WINDOW
        else:
            import fcntl

            link, guard_end = socket.socketpair()
            stack.callback(link.close)
            # Above the standard descriptors: with them closed, the child's stdio set-up would
            # otherwise overwrite the guard's end of the link.
            with guard_end:
                end = fcntl.fcntl(guard_end.fileno(), fcntl.F_DUPFD_CLOEXEC, 3)
            # The guard starts with CRAB's own environment, so its interpreter starts wherever CRAB
            # does; it receives the engine's environment over the link.
            command = [sys.executable, "-I", "-S", str(GUARD), str(end), *command]
            options.update(env=None, start_new_session=True, pass_fds=(end,),
                           preexec_fn=_limits(timeout + 30, write_limit))
        # A stop signal during the spawn would leave a started engine that nothing kills.
        held = stack.enter_context(contextlib.ExitStack())
        held.enter_context(deferred_stop())
        try:
            process = subprocess.Popen(command, **options)
        finally:
            if end is not None:
                os.close(end)  # the guard must see end of file once this process lets go of `link`
        try:
            held.close()  # a stop signal that arrived during the spawn is raised here
            if link is not None:
                link.settimeout(timeout)
                with contextlib.suppress(OSError):  # a guard that is gone reports nothing below
                    link.sendall(json.dumps(engine_env).encode() + b"\n")
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop(process, link)
            return Outcome(None, timed_out=True)
        except BaseException:
            # SIGTERM or SIGINT (see stop_on_signals): the engine runs in its own session and would
            # not see the signal, so stop it before its workspace is removed under it.
            _stop(process, link)
            raise
        return _guard_outcome(process, link)


def _stop(process, link):
    """Have the guard kill and reap the engine; kill the guard if it does not stop."""
    if link is not None:
        with contextlib.suppress(OSError):
            link.shutdown(socket.SHUT_WR)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=GUARD_STOP_WAIT)
            return
    kill_tree(process)
    process.wait()


def _guard_outcome(process, link):
    """The engine's return code as the guard reported it; the guard's own on Windows."""
    if link is None:
        return Outcome(process.returncode)
    try:
        link.setblocking(False)
        message = link.recv(64)
    except OSError:
        message = b""
    match = GUARD_STATUS.fullmatch(message)
    if match and match[1] == b"X":
        return Outcome(int(match[2]))
    if match:
        code = int(match[2])
        raise OSError(code, os.strerror(code))
    if process.returncode < 0:
        return Outcome(process.returncode)  # the guard itself was killed, for example by RLIMIT_CPU
    # A guard that failed must not pass for an engine exit status: 1 would mean "findings".
    raise OSError(errno.ECHILD, f"the engine guard exited with status {process.returncode} without reporting")


@contextlib.contextmanager
def stop_on_signals():
    """Turn SIGTERM into SystemExit(143), and SIGINT into KeyboardInterrupt, while a command runs engines.

    Without a handler SIGTERM ends Python at once: the running engine keeps going and the
    crab-run-* and crab-engine-* workspaces, which hold raw engine reports, stay behind. The
    exception kills the engine (run_isolated) and removes the workspaces on the way out. Later
    stop signals are ignored so that they cannot interrupt that cleanup."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum, _frame):
        for each in STOP_SIGNALS:
            signal.signal(each, signal.SIG_IGN)
        if signum == signal.SIGINT:
            raise KeyboardInterrupt
        raise SystemExit(128 + signum)

    previous = {each: signal.signal(each, stop) for each in STOP_SIGNALS}
    try:
        yield
    finally:
        for each, handler in previous.items():
            signal.signal(each, signal.SIG_DFL if handler is None else handler)


@contextlib.contextmanager
def deferred_stop():
    """Hold SIGTERM and SIGINT until the block ends; a pending one is raised when it ends.

    POSIX only. The mask is per thread: this relies on the scan CLI running in a single thread."""
    if os.name == "nt" or threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def probe(command, *, target=None, env=None, timeout=60, guard=None):
    """Run a version command in isolation and return its stdout text, or None."""
    with private_workspace(target) as work:
        out = work.output / "version.txt"
        try:
            outcome = run_isolated(command, work, timeout=timeout, target=target, env=env, stdout=out, guard=guard)
        except OSError:
            return None
        if outcome.returncode != 0:
            return None
        with out.open("rb") as stream:
            return stream.read(64 * 1024).decode("utf-8", "replace")


def _first_version(text):
    match = re.search(r"\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?", text or "")
    if not match:
        return None
    try:
        return token(match[0])
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Target inventory and applicability


# ShellCheck input selection. Files without a shell suffix are probed for a shell shebang (issue #163),
# except for extensions that name another language, data, documents, media or archives.
SHELL_SUFFIXES = (".sh", ".bash", ".ksh", ".bats")
NOT_SHELL_SUFFIXES = frozenset({
    ".py", ".pyw", ".pyi", ".rb", ".pl", ".pm", ".php", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".lua",
    ".java", ".kt", ".scala", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".r",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".zsh", ".fish", ".csh", ".tcsh",
    ".json", ".yaml", ".yml", ".toml", ".xml", ".ini", ".cfg", ".conf", ".lock", ".csv", ".tsv", ".sql",
    ".md", ".rst", ".txt", ".adoc", ".html", ".htm", ".css", ".scss", ".svg", ".pdf", ".doc", ".docx",
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp", ".mp3", ".mp4", ".woff", ".woff2", ".ttf",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".tar", ".jar", ".whl", ".so", ".dll", ".exe", ".bin",
    ".o", ".a", ".class", ".pyc", ".map", ".7z", ".rar", ".wasm", ".dylib", ".tif", ".tiff", ".wav", ".mov",
    ".otf", ".xls", ".xlsx", ".sqlite", ".db", ".parquet",
} | {suffix for suffixes in LANGUAGE_SUFFIXES.values() for suffix in suffixes if suffix.startswith(".")}) - set(SHELL_SUFFIXES)
SHELL_INTERPRETERS = frozenset({"sh", "bash", "dash", "ksh"})
SHEBANG_LIMIT = 256  # CRAB policy: a first line longer than this is not treated as a shebang
_HEAD_READ = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


@dataclass
class Files:
    paths: list = field(default_factory=list)
    names: set = field(default_factory=set)
    suffixes: set = field(default_factory=set)
    truncated: bool = False
    root: Path | None = None
    _shell: list | None = field(default=None, init=False, repr=False, compare=False)

    def has_suffix(self, *suffixes):
        return any(s in self.suffixes for s in suffixes)

    def matching(self, *suffixes):
        return [p for p in self.paths if PurePosixPath(p).suffix.lower() in suffixes]


def inventory(root):
    files = Files(root=Path(root))
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE and not (Path(folder) / d).is_symlink())
        for name in sorted(names):
            path = Path(folder) / name
            if path.is_symlink():
                continue
            if len(files.paths) >= FILE_LIMIT:
                files.truncated = True
                return files
            rel = path.relative_to(root).as_posix()
            files.paths.append(rel)
            files.names.add(name)
            files.suffixes.add(PurePosixPath(name).suffix.lower())
            if is_dockerfile(path):
                files.names.add("Dockerfile")
    return files


def ecosystems(files):
    found = {LOCKFILES[name] for name in files.names if name in LOCKFILES}
    if any(re.fullmatch(r"requirements.*\.txt", name) for name in files.names):
        found.add("PyPI")
    if any(name.endswith(".deps.json") for name in files.names):
        found.add("NuGet")
    return found


def rule_pack_suffixes(path=RULE_PACK):
    suffixes = set()
    text = Path(path).read_text(encoding="utf-8")
    for match in re.finditer(r"^\s*languages:\s*\[([^\]]*)\]", text, re.M):
        for language in match[1].split(","):
            suffixes.update(LANGUAGE_SUFFIXES.get(language.strip().strip("'\"").lower(), ()))
    return suffixes


def checkov_frameworks(files, *, online=False):
    frameworks = []
    if files.has_suffix(".tf") or any(p.endswith(".tf.json") for p in files.paths):
        frameworks.append("terraform")
    if files.has_suffix(".bicep"):
        frameworks.append("bicep")
    if "Dockerfile" in files.names:
        frameworks.append("dockerfile")
    if online and "Chart.yaml" in files.names:
        # Checkov renders charts with `helm template --dependency-update`, which downloads chart
        # dependencies from repositories the chart names and writes them into the target.
        frameworks.append("helm")
    if any(re.match(r"\.github/workflows/[^/]+\.ya?ml$", p) for p in files.paths):
        frameworks.append("github_actions")
    if files.has_suffix(".yml", ".yaml"):
        frameworks.extend(["kubernetes", "cloudformation"])
    elif files.has_suffix(".json"):
        frameworks.append("cloudformation")
    if files.has_suffix(".json"):
        frameworks.append("arm")
    return frameworks


# ---------------------------------------------------------------------------
# Engine definitions


@dataclass
class Context:
    engine: str
    executable: Path
    target: Path
    work: Workspace
    report: Path
    files: Files
    cache_dir: Path
    offline: bool
    image: str | None
    version: str | None
    module_manifest: Path | None = None
    selected_frameworks: list | None = None
    guard: object = None
    archive: Path | None = None


@dataclass
class Launch:
    """What to run for a prepared engine, and the strict-mode check before each launch."""
    executable: Path
    module_manifest: Path | None = None
    guard: object = None


@dataclass
class Command:
    argv: list
    stdout: Path | None = None


def _read_head(path, limit):
    """Up to `limit` leading bytes of a regular, non-symlink file, or None.

    Special files are never opened; a file swapped after lstat is caught by O_NOFOLLOW,
    O_NONBLOCK and the fstat type and inode check. Only the final path component is
    protected against symlinks."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    try:
        fd = os.open(path, _HEAD_READ)
    except OSError:
        return None
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            return None
        chunks, size = [], 0
        while size < limit:
            chunk = os.read(fd, limit - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _env_command(tokens):
    """The command name `env` would run for its argument tokens, or None."""
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token == "--":
            break
        if token in ("--unset", "--chdir"):
            index += 1
        elif token == "--split-string":
            continue
        elif token.startswith("--split-string="):
            tokens = [*token.partition("=")[2].split(), *tokens[index:]]
            index = 0
        elif token == "-" or token.startswith("--"):
            continue
        elif token.startswith("-") and len(token) > 1:
            cluster = token[1:]
            for position, option in enumerate(cluster):
                rest = cluster[position + 1:]
                if option in "uCP":
                    if not rest:
                        index += 1
                    break
                if option == "S":
                    if rest:
                        tokens = [*rest.split(), *tokens[index:]]
                        index = 0
                    break
        elif "=" in token:
            continue
        else:
            return token.rsplit("/", 1)[-1]
    return tokens[index].rsplit("/", 1)[-1] if index < len(tokens) else None


def _shell_shebang(path):
    """Whether the first line of `path` is a sh, bash, dash or ksh shebang, directly or via env.

    The line is never logged, stored or returned."""
    head = _read_head(path, SHEBANG_LIMIT)
    if not head or not head.startswith(b"#!"):
        return False
    line, newline, _ = head.partition(b"\n")
    if not newline and len(head) >= SHEBANG_LIMIT:
        return False
    tokens = line[2:].decode("latin-1").split()
    if not tokens:
        return False
    name = tokens[0].rsplit("/", 1)[-1]
    if name == "env":
        name = _env_command(tokens[1:])
    return name in SHELL_INTERPRETERS


def _shellcheck_files(files):
    """ShellCheck inputs in inventory order: shell suffixes plus shell-shebang files without a shell suffix.

    The probe runs lazily, once per inventory, so scans that never evaluate ShellCheck read no content."""
    if files._shell is None:
        files._shell = [p for p in files.paths
                        if (suffix := PurePosixPath(p).suffix.lower()) in SHELL_SUFFIXES
                        or (suffix not in NOT_SHELL_SUFFIXES and files.root is not None
                            and _shell_shebang(files.root / p))]
    return files._shell


def _powershell_files(files):
    return files.matching(".ps1", ".psm1", ".psd1")


def _trivy_common(ctx):
    # Empty configuration files in the private cwd replace any trivy.yaml or .trivyignore.
    config, ignore = ctx.work.cwd / "trivy.yaml", ctx.work.cwd / ".trivyignore"
    config.write_text("{}\n", encoding="utf-8")
    ignore.write_text("", encoding="utf-8")
    argv = ["--scanners", "vuln", "--format", "json", "--output", str(ctx.report),
            "--cache-dir", str(ctx.cache_dir / "trivy"), "--quiet", "--skip-version-check",
            "--disable-telemetry", "--config", str(config), "--ignorefile", str(ignore)]
    if ctx.offline:
        argv += ["--skip-db-update", "--skip-java-db-update", "--offline-scan"]
    return argv


def build_opengrep(ctx):
    # Opengrep prefixes rule IDs with the config file's folder relative to cwd, so the pack is copied into cwd.
    shutil.copyfile(RULE_PACK, ctx.work.cwd / RULE_PACK.name)
    return [Command([str(ctx.executable), "scan", "--config", RULE_PACK.name, "--json",
                     "--enable-interfile", "--project-root", str(ctx.target),
                     "--output", str(ctx.report), "--no-git-ignore", "--disable-nosem",
                     "--x-ignore-semgrepignore-files", "--verbose", str(ctx.target)])]


def build_bandit(ctx):
    ini = ctx.work.cwd / "bandit.ini"
    ini.write_text("[bandit]\n", encoding="utf-8")
    return [Command([str(ctx.executable), "-r", str(ctx.target), "-f", "json", "-o", str(ctx.report), "-q",
                     "--ini", str(ini), "--ignore-nosec"])]


def build_gitleaks(ctx):
    config = ctx.work.cwd / "gitleaks.toml"
    config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
    return [Command([str(ctx.executable), "dir", str(ctx.target), "--config", str(config), "--redact",
                     "--no-banner", "--no-color", "--log-level", "error", "--ignore-gitleaks-allow",
                     "--gitleaks-ignore-path", str(ctx.work.cwd), "--exit-code", "99",
                     "--report-format", "json", "--report-path", str(ctx.report)])]


def build_checkov(ctx):
    # Checkov adds DIR/.checkov.yaml to its default config files only when it sees a separate
    # "--directory" token. The single "--directory=DIR" form keeps the target's config file out.
    config = ctx.work.cwd / "checkov.yaml"
    config.write_text("{}\n", encoding="utf-8")
    frameworks = ctx.selected_frameworks
    if frameworks is None:
        frameworks = checkov_frameworks(ctx.files, online=not ctx.offline)
    return [Command([str(ctx.executable), f"--directory={ctx.target}", "--config-file", str(config),
                     "--framework", *frameworks, "--output", "json",
                     "--quiet", "--compact", "--soft-fail", "--skip-download", "--skip-results-upload",
                     "--download-external-modules", "false"], stdout=ctx.report)]


def build_shellcheck(ctx):
    paths = [str(ctx.target / p) for p in _shellcheck_files(ctx.files)]
    commands = []
    for index in range(0, len(paths), SHELLCHECK_BATCH):
        commands.append(Command([str(ctx.executable), "--norc", "--format=json", "--", *paths[index:index + SHELLCHECK_BATCH]],
                                stdout=ctx.work.output / f"shellcheck-{index // SHELLCHECK_BATCH}.json"))
    return commands


def build_psscriptanalyzer(ctx):
    # No -ExecutionPolicy: the host's policy decides whether pwsh may load the packaged exporter.
    return [Command([str(ctx.executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", PSSA_COMMAND])]


def build_trivy(ctx):
    return [Command([str(ctx.executable), "filesystem", *_trivy_common(ctx), "--pkg-types", "library",
                     "--include-dev-deps", str(ctx.target)])]


def build_trivy_image(ctx):
    argv = [str(ctx.executable), "image", *_trivy_common(ctx), "--pkg-types", "os,library"]
    if ctx.archive:
        return [Command(argv + ["--input", str(ctx.archive)])]
    if ctx.offline:
        argv += ["--image-src", "docker,containerd,podman"]
    return [Command(argv + ["--", ctx.image])]


def build_osv(ctx):
    config = ctx.work.cwd / "osv-scanner.toml"
    config.write_text("", encoding="utf-8")
    # Include clean lockfiles in the comparison scope, even when a checkout ignores them.
    argv = [str(ctx.executable), "scan", "source", "--recursive", "--no-ignore", "--all-packages",
            "--format", "json", "--output-file", str(ctx.report), "--config", str(config)]
    if ctx.offline:
        argv += ["--offline-vulnerabilities", "--no-resolve"]
    return [Command(argv + [str(ctx.target)])]


def exit_zero(code):
    return "complete" if code == 0 else "failed"


def exit_findings(code):
    # Bandit, ShellCheck and Checkov: 0 clean, 1 findings reported.
    return "complete" if code in (0, 1) else "failed"


def exit_gitleaks(code):
    # Leaks use the --exit-code value 99; Gitleaks reports errors with status 1.
    return "complete" if code in (0, 99) else "failed"


def exit_shellcheck(code):
    # 2 means some files could not be processed; the others were checked.
    return {0: "complete", 1: "complete", 2: "partial"}.get(code, "failed")


def exit_osv(code):
    # 0 clean, 1-126 vulnerabilities found, 128 no packages found, 127 and 129-255 errors.
    if code == 128:
        return "skipped"
    return "complete" if 0 <= code <= 126 else "failed"


def env_osv(ctx):
    # OSV-Scanner reads and stores its offline databases under this folder.
    return {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(ctx.cache_dir / "osv")}


def env_psscriptanalyzer(ctx):
    # Arguments travel as variables, so no target path is quoted into the PowerShell command text.
    env = {"CRAB_PSSA_SCRIPT": str(PSSA_SCRIPT), "CRAB_PSSA_SOURCE": str(ctx.target),
           "CRAB_PSSA_REPORT": str(ctx.report), "CRAB_PSSA_RULES": ",".join(PSSA_RULES),
           "CRAB_PSSA_MANIFEST": str(ctx.module_manifest)}
    # The operator's Process-scope execution policy, passed unchanged for pwsh to interpret.
    if (policy := os.environ.get("PSExecutionPolicyPreference")) is not None:
        env["PSExecutionPolicyPreference"] = policy
    return env


@dataclass(frozen=True)
class Engine:
    name: str
    producer: str
    tool: str
    rule_pack: str
    build: object
    classify: object
    applicable: object
    env: object = None
    failure_reasons: dict | None = None  # exit status -> reason for statuses classified as failed


def _applicable_opengrep(files, options):
    suffixes = rule_pack_suffixes()
    return any(s in files.suffixes or s in files.names for s in suffixes)


REGISTRY = {
    "opengrep": Engine("opengrep", "opengrep", "opengrep", "crab-opengrep-v3", build_opengrep, exit_zero,
                       _applicable_opengrep),
    "bandit": Engine("bandit", "bandit", "bandit", "bandit-default", build_bandit, exit_findings,
                     lambda files, options: files.has_suffix(".py", ".pyw")),
    "gitleaks": Engine("gitleaks", "gitleaks", "gitleaks", "gitleaks-default", build_gitleaks, exit_gitleaks,
                       lambda files, options: bool(files.paths)),
    "checkov": Engine("checkov", "checkov", "checkov", "checkov-default", build_checkov, exit_zero,
                      lambda files, options: checkov_frameworks(files, online=not options.offline)),
    "shellcheck": Engine("shellcheck", "shellcheck", "shellcheck", "crab-shellcheck-v2", build_shellcheck,
                         exit_shellcheck, lambda files, options: bool(_shellcheck_files(files))),
    "psscriptanalyzer": Engine("psscriptanalyzer", "psscriptanalyzer", "psscriptanalyzer", "crab-pssa-v2",
                               build_psscriptanalyzer, exit_zero,
                               lambda files, options: bool(_powershell_files(files)), env_psscriptanalyzer,
                               {PSSA_POLICY_EXIT: "execution_policy"}),
    "trivy": Engine("trivy", "trivy", "trivy", "trivy-db-v2", build_trivy, exit_zero,
                    lambda files, options: bool(ecosystems(files))),
    "trivy-image": Engine("trivy-image", "trivy-image", "trivy", "trivy-db", build_trivy_image, exit_zero,
                          lambda files, options: bool(options.image)),
    "osv-scanner": Engine("osv-scanner", "osv", "osv-scanner", "osv-offline-v2", build_osv, exit_osv,
                          lambda files, options: bool(ecosystems(files)), env_osv),
}


def normalize_names(value):
    """Check an engine selection against the registry without image checks. Returns auto, all, none or
    the named engines with aliases resolved and duplicates removed, in input order."""
    value = (value or "auto").strip()
    if value in ("auto", "all", "none"):
        return value
    names = [part.strip() for part in value.split(",") if part.strip()]
    if any(name in ("auto", "all", "none") for name in names):
        raise ValueError("auto, all and none cannot be combined with engine names")
    names = [ALIASES.get(name, name) for name in names]
    unknown = [n for n in names if n not in REGISTRY]
    if not names or unknown:
        aliases = ", ".join(f"{alias} is accepted for {name}" for alias, name in ALIASES.items())
        raise ValueError(f"unknown engine {', '.join(unknown) or value!r}; choose from {', '.join(ENGINES)}"
                         f" ({aliases})")
    return ",".join(dict.fromkeys(names))


def parse_selection(value, *, image=None):
    """Validate --engines. Returns auto, all, none or a normalized comma-separated list."""
    names = normalize_names(value)
    if "trivy-image" in names.split(",") and not image:
        raise ValueError("the trivy-image engine requires --image")
    return names


def selected(selection):
    if selection == "none":
        return []
    if selection in ("auto", "all"):
        return list(ENGINES)
    return [name for name in ENGINES if name in selection.split(",")]


def tool_version(tool, executable, *, target=None, cache_dir=None, module_manifest=None, guard=None):
    """Detected version of an installed tool, or None."""
    if tool == "psscriptanalyzer":
        if module_manifest is None:
            return None
        script = "(Import-PowerShellDataFile -LiteralPath $env:CRAB_PSSA_MANIFEST -ErrorAction Stop).ModuleVersion"
        return _first_version(probe([str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                                     script], target=target, env={"CRAB_PSSA_MANIFEST": str(module_manifest)},
                                    guard=guard))
    command = {"gitleaks": ["version"], "syft": ["version"]}.get(tool, ["--version"])
    return _first_version(probe([str(executable), *command], target=target, guard=guard))


def trivy_rule_pack(executable, cache_dir, target, pack, guard=None):
    text = probe([str(executable), "version", "--format", "json", "--cache-dir", str(cache_dir / "trivy")],
                 target=target, guard=guard)
    try:
        updated = json.loads(text)["VulnerabilityDB"]["UpdatedAt"][:10]
        return token(f"{pack}@{updated}") if re.fullmatch(r"\d{4}-\d{2}-\d{2}", updated) else pack
    except (TypeError, KeyError, ValueError):
        return pack


def trivy_database_present(cache_dir):
    return (cache_dir / "trivy" / "db" / "trivy.db").is_file()


def osv_database_present(cache_dir, files):
    wanted = ecosystems(files)
    return bool(wanted) and all((osv_database_dir(cache_dir) / eco / "all.zip").is_file() for eco in wanted)


def osv_database_dir(cache_dir):
    """OSV-Scanner 2.7 stores offline databases in OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>."""
    return cache_dir / "osv" / "osv-scalibr"


def _merge_shellcheck(ctx, commands):
    rows = []
    for command in commands:
        with command.stdout.open("rb") as stream:
            data = json.loads(stream.read(16 * 1024 * 1024 + 1))
        if not isinstance(data, list):
            raise ValueError("unexpected ShellCheck output")
        rows.extend(data)
    ctx.report.write_text(json.dumps(rows), encoding="utf-8")


def run_engine(engine, ctx, timeout):
    """Run one engine. Returns (status, reason). `timeout` bounds all of the engine's commands together."""
    commands = engine.build(ctx)
    env = engine.env(ctx) if engine.env else None
    deadline = time.monotonic() + timeout
    statuses, failures = [], []
    for command in commands:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "failed", "timeout"
        try:
            outcome = run_isolated(command.argv, ctx.work, timeout=max(1, int(remaining)), target=ctx.target,
                                   env=env, stdout=command.stdout, online=not ctx.offline, guard=ctx.guard)
        except integrity.IntegrityError as exc:
            print(f"crab-risk-scan: {exc}", file=sys.stderr)
            return "failed", exc.reason
        except OSError:
            return "failed", "launch_failed"
        if outcome.timed_out:
            return "failed", "timeout"
        status = engine.classify(outcome.returncode)
        if status == "failed":
            failures.append((engine.failure_reasons or {}).get(outcome.returncode, "exit_status"))
        statuses.append(status)
    if failures:
        return "failed", failures[0]
    if "skipped" in statuses:
        return "skipped", "no_packages"
    try:
        if engine.name == "shellcheck":
            _merge_shellcheck(ctx, commands)
        if not ctx.report.is_file():
            return "failed", "missing_report"
    except (OSError, ValueError, RecursionError):
        return "failed", "invalid_report"
    return ("partial" if "partial" in statuses else "complete"), None


def _prepare(engine, options, target, files, cache_dir, module_manifest=None, *, cache_refused=False):
    """Resolve one engine. Returns (meta, Launch) or (meta with status and reason, None).

    With an engine manifest the engine runs only from its verified installation, each launch is verified
    again, and an applicable recorded engine that fails verification or its probe fails, even in `auto`.
    Under a managed or strict engine policy only approved installations are probed and run (see
    `managed_engine` and `trusted_engine`); one that the policy refuses for its link, protection or
    version fails even in `auto`, and a probed version the policy refuses never reaches a scan."""
    meta = {"origin": "engine", "version": None, "rule_pack": engine.rule_pack}
    applicable = engine.applicable(files, options)
    if engine.name == "checkov":
        meta["selected_frameworks"] = applicable
        meta["offline_helm"] = options.offline and "Chart.yaml" in files.names
    if not applicable:
        return dict(meta, status="skipped", reason="not_applicable"), None
    manifest, guard, reason = options.engine_manifest, None, None
    policy = options.engine_policy or enginepolicy.NO_POLICY
    try:
        if manifest is not None:
            trusted, guard = trusted_engine(manifest, engine.tool, target, policy)
            executable, module_manifest = trusted.executable, trusted.module_manifest
        elif policy.restricts:
            executable, module_manifest, guard, reason = managed_engine(
                engine.tool, options.engine_paths.get(engine.tool), target, policy)
        else:
            executable, reason = discover(engine.tool, options.engine_paths.get(engine.tool), target)
        version = tool_version(engine.tool, executable, target=target, module_manifest=module_manifest,
                               guard=guard) if executable else None
    except integrity.IntegrityError as exc:
        if exc.reason == "not_in_manifest" and options.engines == "auto":
            return dict(meta, status="skipped", reason=exc.reason), None
        print(f"crab-risk-scan: {exc}", file=sys.stderr)
        return dict(meta, status="failed", reason=exc.reason), None
    if version is None:
        if manifest is not None or (executable is not None and policy.versions):
            return dict(meta, status="failed", reason="version_unknown"), None
        # `auto` records missing engines as skipped; `all` and explicit names treat them as failures.
        status = "skipped" if options.engines == "auto" and reason not in enginepolicy.FAILURES else "failed"
        return dict(meta, status=status, reason=reason or "not_installed"), None
    meta["version"] = version
    if blocked := version_block(policy, engine.tool, version, manifest):
        return dict(meta, status="failed", reason=blocked), None
    if cache_refused or _inside(cache_dir, target):
        return dict(meta, status="failed", reason="cache_inside_target"), None
    if engine.tool == "trivy":
        if options.offline and not trivy_database_present(cache_dir):
            return dict(meta, status="failed", reason="database_missing"), None
        try:
            meta["rule_pack"] = trivy_rule_pack(executable, cache_dir, target, engine.rule_pack, guard=guard)
        except integrity.IntegrityError as exc:
            print(f"crab-risk-scan: {exc}", file=sys.stderr)
            return dict(meta, status="failed", reason=exc.reason), None
    if engine.name == "osv-scanner":
        if not options.offline:
            meta["rule_pack"] = "osv-online-v2"
        if options.offline and not osv_database_present(cache_dir, files):
            return dict(meta, status="failed", reason="database_missing"), None
    return meta, Launch(executable, module_manifest, guard)


def run_engines(options, work_root, *, archive=None, omit_image=False, into=None):
    """Run the selected engines for a scan. Returns collect() inputs with origin "engine".

    With `into`, each input is appended to that list as its engine finishes, so a caller that is
    interrupted still holds the engines that completed (--keep-raw copies them)."""
    names = selected(options.engines)
    if omit_image:
        names = [name for name in names if name != "trivy-image"]
    if not names:
        return []
    target = Path(options.directory).resolve()
    files = inventory(target)
    try:
        cache_dir, cache_refused = checked_cache_dir(options.cache_dir, options.directory,
                                                     untrusted=(options.ci_workspace,)), False
    except EngineError as exc:
        print(f"crab-risk-scan: {exc}", file=sys.stderr)
        cache_dir, cache_refused = Path(os.path.abspath(options.cache_dir or default_cache_dir())), True
    unsafe = _inside(work_root, target)
    results = [] if into is None else into
    for name in names:
        engine = REGISTRY[name]
        truncated = files.truncated and name != "trivy-image"
        # Strict mode takes the module from the manifest, and a managed policy from the approved roots;
        # discovery would search other module folders.
        manifest = pssa_manifest(target) if engine.tool == "psscriptanalyzer" and options.engine_manifest is None \
            and not (options.engine_policy or enginepolicy.NO_POLICY).restricts else None
        meta, launch = _prepare(engine, options, target, files, cache_dir, manifest, cache_refused=cache_refused)
        if launch is not None and unsafe:
            meta, launch = dict(meta, status="failed", reason="work_dir_inside_target"), None
        if launch is None:
            if truncated:
                meta.update(status="failed", reason="inventory_truncated")
            results.append((engine.producer, None, meta))
            continue
        work = Workspace(Path(tempfile.mkdtemp(prefix=name + "-", dir=work_root)))
        for sub in (work.home, work.tmp, work.cwd, work.output):
            sub.mkdir(mode=0o700)
        ctx = Context(name, launch.executable, target, work, work.root / "report.json", files, cache_dir,
                      options.offline, options.image, meta["version"], launch.module_manifest,
                      meta.get("selected_frameworks"), launch.guard, archive)
        if engine.tool == "psscriptanalyzer" and not provide_powershell_policy(work, target):
            status, reason = "failed", "execution_policy_unreadable"
        else:
            status, reason = run_engine(engine, ctx, options.engine_timeout)
        if name in {"trivy", "osv-scanner"} and status in {"complete", "skipped"}:
            # Start with lockfiles supported by both live scanners. Saved imports can cover a subset.
            expected = [path for path in files.paths if PurePosixPath(path).name in {"uv.lock", "package-lock.json"}]
            if expected and status == "skipped" and reason == "no_packages":
                status, reason = "failed", "lockfile_not_reported"
            elif expected:
                meta["expected_lockfiles"] = expected
        if truncated and status in {"complete", "partial", "skipped"}:
            status, reason = ("partial" if ctx.report.is_file() else "failed"), "inventory_truncated"
        meta["status"] = status
        if reason:
            meta["reason"] = reason
        if getattr(options, "keep_raw", None):
            # --keep-raw: the report as the engine left it, plus ShellCheck's batches when merging failed.
            batches = sorted(work.output.glob("shellcheck-*.json"), key=lambda p: int(p.stem.rpartition("-")[2]))
            meta["raw_files"] = [("", ctx.report)] + [
                (f".batch-{index}", path) for index, path in enumerate(batches)
                if engine.name == "shellcheck" and status == "failed"]
        results.append((engine.producer, ctx.report if status in ("complete", "partial") else None, meta))
    return results


# ---------------------------------------------------------------------------
# Listing


def describe(engine_paths=None, manifest=None, policy=enginepolicy.NO_POLICY):
    """One record per tool: pinned version, resolved path and detected version.

    With a manifest every recorded engine is verified before its version probe. Under a managed or strict
    policy only approved installations are probed, and the status names why the policy refuses a tool."""
    lock = load_lock()["engines"]
    rows = []
    for tool in TOOLS:
        entry = lock.get(tool, {})
        path = module = guard = version = None
        try:
            if manifest is not None:
                trusted, guard = trusted_engine(manifest, tool, None, policy)
                path, module = trusted.executable, trusted.module_manifest
            elif policy.restricts:
                path, module, guard, reason = managed_engine(tool, (engine_paths or {}).get(tool), None, policy)
            else:
                path, reason = discover(tool, (engine_paths or {}).get(tool))
                module = pssa_manifest(Path.cwd()) if tool == "psscriptanalyzer" and path else None
            version = tool_version(tool, path, module_manifest=module, guard=guard) if path else None
        except integrity.IntegrityError as exc:
            if exc.reason != "not_in_manifest":
                print(f"crab-risk-scan: {exc}", file=sys.stderr)
            path, reason = None, exc.reason
        if path is None:
            status = reason
        elif version is None:
            status = "not_installed" if tool == "psscriptanalyzer" and manifest is None else "version_unknown"
        else:
            status = version_block(policy, tool, version, manifest) or (
                "ok" if version == entry.get("version") else "version_mismatch")
        rows.append({"name": tool, "pinned": entry.get("version"), "path": str(path) if path else None,
                     "version": version, "status": status,
                     "engines": [name for name in ENGINES if REGISTRY[name].tool == tool]
                     or (["sbom"] if tool == "syft" else [])})
    return rows


def engine_layout(tool, entry, platform_key):
    """The files and trees that CRAB's installer writes for `tool`. A manifest must record exactly these,
    so it cannot leave out the code a launcher runs (a venv, a module, native sidecars)."""
    name = executable_name(tool)
    if entry["install"] == "pip":
        return {"files": {f"bin/{name}"}, "trees": {f"venvs/{tool}"}, "runtime": False,
                "executable": f"bin/{name}", "module": None}
    if entry["install"] == "module":
        folder = f"modules/{entry['module']}/{entry['version']}"
        return {"files": set(), "trees": {folder}, "runtime": True, "executable": None,
                "module": f"{folder}/{entry['module']}.psd1"}
    asset = entry["assets"].get(platform_key) or entry["assets"].get("any") or {}
    files = {f"bin/{name}"} | {f"bin/{PurePosixPath(extra).name}" for extra in asset.get("files", [])}
    return {"files": files, "trees": set(), "runtime": False, "executable": f"bin/{name}", "module": None}


def lock_digest(tool, entry):
    """SHA-256 of the pinned lock entry, and of the requirement lock for pip engines."""
    digest = hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode())
    if entry.get("install") == "pip":
        digest.update(pip_requirements(entry).read_bytes())
    return digest.hexdigest()


def verify_engine(manifest, tool, target=None, *, entries=None, check_bin=True):
    """Verify one engine against an engine manifest before it runs. Returns integrity.Trusted."""
    entries = entries or load_lock()["engines"]
    if tool not in entries:
        raise integrity.IntegrityError("not_in_manifest", f"engine integrity: {tool} is not a pinned engine")
    entry = entries[tool]
    return manifest.verify(tool, engine_layout(tool, entry, current_platform()), lock_digest(tool, entry),
                           target, check_bin=check_bin)


# ---------------------------------------------------------------------------
# Installation of pinned engines


def _safe_name(name):
    """Reject absolute, drive-qualified and parent-traversing archive member names."""
    if not name or "\x00" in name:
        raise EngineError("unsafe archive member")
    posix = PurePosixPath(name.replace("\\", "/"))
    if posix.is_absolute() or PureWindowsPath(name).drive or ".." in posix.parts or name.startswith(("/", "\\")):
        raise EngineError(f"unsafe archive member: {name}")
    return posix


def download(url, sha256, destination, *, limit=DOWNLOAD_LIMIT, opener=urllib.request.urlopen):
    """Download to `destination` and verify SHA-256 before the file is used."""
    if not url.startswith(("https://", "http://")):
        raise EngineError(f"unsupported URL scheme: {url}")
    digest = hashlib.sha256()
    size = 0
    try:
        with opener(url, timeout=120) as response, open(destination, "wb") as stream:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise EngineError(f"download exceeds the size limit: {url}")
                digest.update(chunk)
                stream.write(chunk)
    except OSError as exc:
        raise EngineError(f"download failed: {url} ({type(exc).__name__})") from None
    if digest.hexdigest() != sha256.lower():
        Path(destination).unlink(missing_ok=True)
        raise EngineError(f"SHA-256 mismatch for {url}")
    return destination


def _archive_members(archive, fmt):
    """Yield (name, reader) for regular files after validating every member of the archive."""
    if fmt == "zip":
        with zipfile.ZipFile(archive) as bundle:
            infos = bundle.infolist()
            _archive_limits(len(infos), sum(info.file_size for info in infos))
            for info in infos:
                _safe_name(info.filename)
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise EngineError(f"archive member is a link: {info.filename}")
            for info in infos:
                if not info.is_dir():
                    with bundle.open(info) as stream:
                        yield _safe_name(info.filename).as_posix(), stream
        return
    mode = {"tar.gz": "r:gz", "tar.xz": "r:xz"}.get(fmt)
    if mode is None:
        raise EngineError(f"unsupported archive format {fmt}")
    with tarfile.open(archive, mode) as bundle:
        members = []
        for member in bundle:
            members.append(member)
            _archive_limits(len(members), sum(item.size for item in members))
        for member in members:
            _safe_name(member.name)
            if not (member.isfile() or member.isdir()):
                raise EngineError(f"archive member is not a regular file: {member.name}")
        for member in members:
            if member.isfile():
                with bundle.extractfile(member) as stream:
                    yield _safe_name(member.name).as_posix(), stream


def _archive_limits(count, size):
    if count > ARCHIVE_MEMBERS or size > WRITE_LIMIT:
        raise EngineError("archive exceeds the member or expanded size limit")


def _make_folders(path):
    """Create missing folders without group or other write access, whatever the umask: strict mode refuses
    installation folders that others can change."""
    missing = []
    while not path.exists():
        missing.append(path)
        path = path.parent
    for folder in reversed(missing):
        folder.mkdir(mode=0o755, exist_ok=True)


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)  # REPARSE_POINT


def _installation_folders(dest, relative):
    """Check DEST/relative and every folder between it and DEST without following links. Returns whether
    DEST/relative exists. `mkdir`, writes and `rmtree` below a folder that is a link, junction or other
    reparse point would reach outside DEST, so such a folder is refused."""
    path, parts = dest, PurePosixPath(relative).parts
    for index, name in enumerate(parts):
        path = path / name
        shown = "/".join(parts[:index + 1])
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return False
        if _is_link(info):
            raise EngineError(f"{shown} in the installation folder is a link, junction or reparse point; "
                              "remove it or choose another --dest")
        if not stat.S_ISDIR(info.st_mode):
            raise EngineError(f"{shown} in the installation folder is not a folder")
    return True


def _discard(dest, relative):
    """Remove the folder DEST/relative that an earlier installation left, after _installation_folders.

    The folder is first renamed into a new private folder beside it, so `rmtree` walks only that folder and
    the rename stays on one file system even when `venvs` or `modules` is a separate mount. On POSIX every
    step goes through descriptors opened without following links, so a folder replaced by a link after the
    check makes the rename fail instead of moving a directory from elsewhere."""
    if not _installation_folders(dest, relative):
        return
    parts = PurePosixPath(relative).parts
    if os.name != "posix":
        parent = dest.joinpath(*parts[:-1])
        trash = Path(tempfile.mkdtemp(prefix=".crab-old-", dir=parent))
        try:
            os.rename(parent / parts[-1], trash / "old")
        finally:
            shutil.rmtree(trash)
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    trash = f".crab-old-{secrets.token_hex(8)}"
    fds = [os.open(dest, flags)]
    try:
        for name in parts[:-1]:
            fds.append(os.open(name, flags | os.O_NOFOLLOW, dir_fd=fds[-1]))
        parent = fds[-1]
        os.mkdir(trash, 0o700, dir_fd=parent)
        try:
            fds.append(os.open(trash, flags | os.O_NOFOLLOW, dir_fd=parent))
            os.rename(parts[-1], "old", src_dir_fd=parent, dst_dir_fd=fds[-1])
        finally:
            shutil.rmtree(trash, dir_fd=parent)
    finally:
        for fd in fds:
            os.close(fd)


def _write_file(path, stream, mode):
    """Write atomically and return the manifest record of the bytes written."""
    _make_folders(path.parent)
    handle, temp = tempfile.mkstemp(dir=path.parent, prefix=".crab-")
    digest, size = hashlib.sha256(), 0
    try:
        with os.fdopen(handle, "wb") as out:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                out.write(chunk)
        os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
    return {"type": "file", "sha256": digest.hexdigest(), "size": size}


def extract(archive, fmt, wanted, destination):
    """Extract `wanted` {member name: destination file name}, or every file when wanted is None.
    Returns {written path relative to destination: record}."""
    found, written = set(), {}
    for name, stream in _archive_members(archive, fmt):
        if wanted is None:
            written[PurePosixPath(name).as_posix()] = _write_file(destination / PurePosixPath(name), stream, 0o644)
            found.add(name)
        elif name in wanted:
            written[wanted[name]] = _write_file(destination / wanted[name], stream, 0o755)
            found.add(name)
    missing = set(wanted or ()) - found
    if missing:
        raise EngineError(f"archive is missing {', '.join(sorted(missing))}")
    return written


def _install_download(tool, entry, asset, dest, opener):
    binary = dest / "bin" / executable_name(tool)
    fmt = asset.get("format", "binary")
    with tempfile.TemporaryDirectory(dir=dest) as scratch:
        archive = download(asset["url"], asset["sha256"], Path(scratch) / "download", opener=opener)
        if fmt == "binary":
            with open(archive, "rb") as stream:
                written = {binary.name: _write_file(binary, stream, 0o755)}
        else:
            wanted = {asset["member"]: binary.name}
            wanted.update({name: PurePosixPath(name).name for name in asset.get("files", [])})
            written = extract(archive, fmt, wanted, dest / "bin")
    return binary, {"files": {f"bin/{name}": record for name, record in written.items()}, "trees": {}}


def _install_module(tool, entry, asset, dest, opener):
    relative = PurePosixPath("modules", entry["module"], entry["version"])
    folder = dest.joinpath(*relative.parts)
    with tempfile.TemporaryDirectory(dir=dest) as scratch:
        archive = download(asset["url"], asset["sha256"], Path(scratch) / "download", opener=opener)
        # Stage beside the version folder, so the final rename never crosses into another file system.
        _installation_folders(dest, relative.parent)
        _make_folders(folder.parent)
        staging = Path(tempfile.mkdtemp(prefix=".crab-new-", dir=folder.parent))
        try:
            os.chmod(staging, 0o755)
            written = extract(archive, asset.get("format", "zip"), None, staging)
            _discard(dest, relative)
            os.rename(staging, folder)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    tree = dict(written)
    for relative in written:
        for parent in PurePosixPath(relative).parents:
            if parent != PurePosixPath("."):
                tree[parent.as_posix()] = {"type": "dir"}
    return folder, {"files": {}, "trees": {folder.relative_to(dest).as_posix(): tree}}


def pip_requirements(entry):
    """The packaged hash-locked requirement set for a pip engine. Every pin carries SHA-256 hashes."""
    path = Path(__file__).with_name("engines") / entry["requirements"]
    if path.parent != Path(__file__).with_name("engines") or not path.is_file():
        raise ValueError(f"missing requirement lock for {entry['package']}")
    return path


def pip_environment(policy):
    """Under a network policy pip reads no configuration file and no PIP_* variable, so neither can add an
    index, a find-links location or other options. Without a policy the environment is inherited."""
    if not policy.active:
        return None
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("PIP_")}
    env["PIP_CONFIG_FILE"] = os.devnull
    return env


def _install_pip(tool, entry, dest, opener=urllib.request.urlopen, policy=netpolicy.NO_POLICY, record=False):
    if tool == "checkov" and sys.version_info < (3, 11, 5):
        raise EngineError("Checkov requires Python 3.11.5 or newer. Run engines install with a supported interpreter.")
    # pip opens its own connections: under a policy it is an engine, decided before the old venv is removed.
    policy.require_engine_network(f"installing {tool} with pip")
    requirements = pip_requirements(entry)
    venv = dest / "venvs" / tool
    _discard(dest, f"venvs/{tool}")
    _make_folders(venv.parent)
    # On POSIX the venv stays private until it is recorded, so nobody else can add files to it meanwhile.
    venv.mkdir(mode=0o700 if os.name == "posix" else 0o777)
    # -I and a private working directory keep a checkout in the current directory off sys.path,
    # so its venv/, pip/ or ensurepip/ folders cannot replace the standard modules.
    subprocess.run([sys.executable, "-I", "-m", "venv", str(venv)], check=True, stdin=subprocess.DEVNULL, cwd=dest)
    scripts = venv / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    index = ["--index-url", PYPI_INDEX] if policy.active else []
    # Hash-locked wheels only: a compromised index or transitive release cannot change what runs.
    with tempfile.TemporaryDirectory(dir=dest) as scratch:
        links = []
        if "upstream_wheel" in entry:
            asset = entry["upstream_wheel"]
            directory = Path(scratch)
            source = download(asset["url"], asset["sha256"], directory / "upstream", opener=opener)
            checkov_wheel.prepare(source, directory)
            links = ["--find-links", scratch]
        subprocess.run([str(python), "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
                        "--no-input", *index, *links, "--require-hashes", "--no-deps", "--only-binary", ":all:",
                        "-r", str(requirements)],
                       check=True, stdin=subprocess.DEVNULL, cwd=dest, env=pip_environment(policy))
    shim = dest / "bin" / executable_name(tool)
    _make_folders(shim.parent)
    if os.name == "nt":
        launcher = scripts / executable_name(tool)
        if launcher.is_file():
            # pip's console-script launchers embed the absolute interpreter path, so a copy stays bound to the venv.
            with open(launcher, "rb") as stream:
                written = _write_file(shim, stream, 0o755)
        else:
            written = _write_file(shim, io.BytesIO(_windows_launcher(venv, python, scripts / tool)), 0o755)
    else:
        script = f"#!/bin/sh\nexec '{scripts / tool}' \"$@\"\n"
        if "'" in str(scripts):
            raise EngineError("the destination path must not contain single quotes")
        written = _write_file(shim, io.BytesIO(script.encode()), 0o755)
    try:
        if os.name == "posix":
            _drop_shared_write(venv)
        tree = integrity.snapshot(venv) if record else None
    except ValueError:
        raise EngineError("the virtual environment holds links or files that cannot be recorded") from None
    finally:
        if os.name == "posix":
            os.chmod(venv, 0o755)
    return shim, {"files": {f"bin/{shim.name}": written}, "trees": {f"venvs/{tool}": tree}}


def _drop_shared_write(root):
    """`venv` and pip create files and folders under the umask, and some interpreter builds ship scripts
    world-writable. Strict mode refuses anything group or other users can write. The tree is still private
    here, so clearing the bits leaves nothing others changed."""
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022:
                os.chmod(path, stat.S_IMODE(info.st_mode) & ~0o022)


def _windows_launcher(venv, python, script):
    """Build a console launcher for a plain Python script, the same way pip builds console-script .exe files:
    distlib's launcher stub, a shebang naming the venv interpreter and a zip archive with __main__.py."""
    machine = platform.machine().lower()
    stub = venv / "Lib" / "site-packages" / "pip" / "_vendor" / "distlib" / (
        "t64-arm.exe" if machine in ("arm64", "aarch64") else "t64.exe")
    main = f"import runpy\nrunpy.run_path({str(script)!r}, run_name='__main__')\n"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("__main__.py", main)
    return stub.read_bytes() + f'#!"{python}"\r\n'.encode() + archive.getvalue()


def install(dest, names=None, platform_key=None, *, lock=None, opener=None, policy=netpolicy.NO_POLICY, log=print,
            manifest=None, pwsh=None):
    """Install pinned engines into DEST. Returns a list of (tool, status, detail).

    Downloads go through the network policy (purpose `engines`); pip engines need `engine_network: allow`.
    With `manifest`, also record what the installer wrote in an engine manifest for strict mode. A
    manifest that cannot be verified completely is not written, and a previous one stays in place."""
    opener = opener or policy.opener("engines")
    dest = Path(dest).resolve()
    lock = (lock or load_lock())["engines"]
    platform_key = platform_key or current_platform()
    if platform_key not in PLATFORMS:
        raise EngineError(f"unknown platform {platform_key}; choose from {', '.join(PLATFORMS)}")
    names = list(names or TOOLS)
    unknown = [n for n in names if n not in lock]
    if unknown:
        raise EngineError(f"unknown engine {', '.join(unknown)}")
    # Only DEST itself is resolved: the folders the installer writes into or replaces below it must be real.
    for folder in ("bin", "venvs", "modules"):
        _installation_folders(dest, folder)
    _make_folders(dest / "bin")
    previous = None
    if manifest is not None:
        manifest = Path(os.path.abspath(manifest))
        _manifest_preflight(dest, manifest, platform_key, pwsh)
        previous = _previous_manifest(manifest, platform_key)
    results, records = [], {}
    for tool in names:
        entry = lock[tool]
        try:
            kind = entry["install"]
            if kind == "pip":
                if platform_key != current_platform():
                    raise EngineError("pip engines install only for the current platform")
                path, record = _install_pip(tool, entry, dest, opener, policy, record=manifest is not None)
            else:
                asset = entry["assets"].get(platform_key) or entry["assets"].get("any")
                if asset is None:
                    raise EngineError(f"no {platform_key} release asset")
                installer = _install_module if kind == "module" else _install_download
                path, record = installer(tool, entry, asset, dest, opener)
            records[tool] = record
            detail = f"{entry['version']} -> {path}"
            if entry.get("requires") and discover(entry["requires"])[0] is None:
                detail += f" (requires {entry['requires']} on PATH)"
            results.append((tool, "installed", detail))
        except (EngineError, OSError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile,
                tarfile.TarError, netpolicy.PolicyDenied) as exc:
            results.append((tool, "failed", str(exc) or type(exc).__name__))
        log(f"{results[-1][0]}: {results[-1][1]} {results[-1][2]}")
    if manifest is not None:
        if any(status != "installed" for _, status, _ in results):
            log("manifest: not written, because an installation failed; the previous manifest is unchanged")
        else:
            _write_manifest(dest, manifest, platform_key, lock, records, previous, pwsh, log)
    return results


def _manifest_preflight(dest, output, platform_key, pwsh):
    if platform_key != current_platform():
        raise EngineError("--manifest records a native installation: --platform must match this host")
    if not integrity.local_path(dest) or not integrity.local_path(output):
        raise EngineError("the installation folder and the manifest must be local paths")
    if any(Path(os.path.realpath(output)).is_relative_to(dest / folder) for folder in ("bin", "venvs", "modules")):
        raise EngineError("the manifest must not be inside the bin, venvs or modules folder of the installation")
    if not integrity.protected(dest):
        raise EngineError("the installation folder or a folder above it can be changed by other users, so a manifest "
                          "could not protect it")
    _manifest_location(output)
    if pwsh is not None:
        pwsh = Path(pwsh)
        if not pwsh.is_absolute() or not integrity.local_path(pwsh) or not pwsh.is_file():
            raise EngineError("--pwsh must be the absolute path of an installed PowerShell executable")
        runtime = Path(os.path.realpath(pwsh)).parent
        if not integrity.disjoint(runtime, dest) or Path(os.path.realpath(output)).is_relative_to(runtime):
            raise EngineError("the PowerShell folder must be separate from the installation and the manifest")


def _unsafe_manifest(exc):
    """A fixed message for an UnsafeOutputError on the manifest path, by its reason."""
    return {"link": "the manifest must not pass through a link or junction inside the working directory",
            "changed": "a folder on the manifest path changed while it was checked",
            "not_directory": "a folder on the manifest path is not a directory",
            "not_regular_file": "the manifest path exists and is not a regular file",
            "path": "the manifest must be a local path"}.get(exc.reason, "the manifest path is unsafe")


def _manifest_location(output):
    """Refuse, before anything is downloaded, a manifest path that the write would refuse: a link inside the
    working directory, a missing folder or an existing entry that is not a regular file."""
    from .reports.files import UnsafeOutputError, checked_parent, normalize

    try:
        target = normalize(output)
        with checked_parent(target, create=False) as parent:
            existing = parent.lstat(target.name)
    except UnsafeOutputError as exc:
        raise EngineError(_unsafe_manifest(exc)) from None
    except OSError as exc:
        raise EngineError(f"the manifest folder cannot be used: {type(exc).__name__}") from None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise EngineError("the manifest path exists and is not a regular file")


def _previous_manifest(output, platform_key):
    if not os.path.lexists(output):
        return None
    try:
        return integrity.load(output, platform=platform_key)
    except integrity.IntegrityError as exc:
        raise EngineError(f"the existing manifest cannot be refreshed: {exc}") from None


def _write_manifest(dest, output, platform_key, entries, records, previous, pwsh, log):
    """Record this run's installations plus previously recorded engines that still verify, then verify the
    complete result against the files on disk before replacing the manifest."""
    recorded = {}
    if previous is not None:
        if previous.installation != str(dest):
            raise EngineError("manifest not written: the existing manifest describes another installation folder")
        for tool, record in previous.engines.items():
            if tool in records:
                continue
            try:
                verify_engine(previous, tool, entries=entries, check_bin=False)
            except integrity.IntegrityError:
                raise EngineError(f"manifest not written: the installed {tool} no longer matches the existing "
                                  "manifest; reinstall it") from None
            recorded[tool] = record
    runtime = None
    if pwsh is not None:
        real = Path(os.path.realpath(pwsh))
        try:
            runtime = {"root": str(real.parent), "executable": real.name, "tree": integrity.snapshot(real.parent)}
        except (OSError, ValueError):
            raise EngineError("manifest not written: the PowerShell folder holds links or files that cannot be "
                              "recorded") from None
    for tool, record in records.items():
        entry = entries[tool]
        if entry["install"] == "module":
            if runtime is None:
                log(f"manifest: {tool} not recorded; pass --pwsh with the PowerShell executable that runs it")
                continue
            record = dict(record, runtime=runtime)
        recorded[tool] = {"version": entry["version"], "lock": lock_digest(tool, entry), **record}
    document = {"kind": integrity.KIND, "version": integrity.VERSION, "platform": platform_key,
                "installation": str(dest), "generator": f"crab-risk-scan {__version__}",
                "bin": sorted(key.removeprefix("bin/") for record in recorded.values() for key in record["files"]),
                "engines": recorded}
    from .reports.files import UnsafeOutputError

    try:
        manifest = integrity.Manifest(integrity.validate(document, platform_key), str(output))
        for tool in recorded:
            verify_engine(manifest, tool, entries=entries)
        integrity.write(output, document)
    except integrity.IntegrityError as exc:
        raise EngineError(f"manifest not written: {exc}") from None
    except UnsafeOutputError as exc:
        raise EngineError(f"manifest not written: {_unsafe_manifest(exc)}") from None
    except ValueError as exc:
        raise EngineError(f"manifest not written: {exc}") from None
    except OSError as exc:
        raise EngineError(f"manifest not written: {type(exc).__name__}") from None
    log(f"manifest: written {output} ({len(recorded)} engines)")


# ---------------------------------------------------------------------------
# Offline databases


def update_databases(cache_dir=None, directory=None, *, engine_paths=None, timeout=1800,
                     opener=None, policy=netpolicy.NO_POLICY, log=print, manifest=None,
                     engine_policy=enginepolicy.NO_POLICY, untrusted=()):
    """Download the Trivy and OSV databases into the cache (networked).

    OSV archives go through the network policy (purpose `databases`). Trivy contacts registries that
    CRAB cannot check, so under a policy it runs only with `engine_network: allow`. With an engine
    manifest, Trivy runs only from its verified installation, checked before each launch. Under a managed
    or strict engine policy Trivy runs only from an approved installation, and a version restriction is
    checked with a probe before the download starts. The cache path may not pass through a link inside
    DIRECTORY, the `untrusted` folders (the CI workspace) or the working directory."""
    opener = opener or policy.opener("databases")
    cache_dir = checked_cache_dir(cache_dir, directory, untrusted=untrusted)
    target = Path(directory).resolve() if directory else None
    if target is not None and (not target.is_dir() or _inside(cache_dir, target)):
        raise EngineError("DIRECTORY must be a directory that does not contain the cache")
    results = []
    guard = None
    try:
        if manifest is not None:
            trusted, guard = trusted_engine(manifest, "trivy", target, engine_policy)
            trivy, reason = trusted.executable, None
        elif engine_policy.restricts:
            trivy, _, guard, reason = managed_engine("trivy", (engine_paths or {}).get("trivy"), target,
                                                     engine_policy)
        else:
            trivy, reason = discover("trivy", (engine_paths or {}).get("trivy"), target)
        if trivy is not None and engine_policy.restricts and (manifest is not None or engine_policy.versions) \
                and not (policy.active and not policy.engine_network):
            version = tool_version("trivy", trivy, target=target, guard=guard)
            reason = "version_unknown" if version is None else version_block(engine_policy, "trivy", version, manifest)
            trivy = None if reason else trivy
    except integrity.IntegrityError as exc:
        print(f"crab-risk-scan: {exc}", file=sys.stderr)
        trivy, reason = None, exc.reason
    if policy.active and not policy.engine_network:
        results.append(("trivy", "failed", "refused by the network policy: Trivy contacts registries that CRAB "
                                           "cannot check (engine_network is deny)"))
    elif trivy is None:
        results.append(("trivy", "failed", reason))
    else:
        (cache_dir / "trivy").mkdir(parents=True, exist_ok=True)
        status, detail = "updated", str(cache_dir / "trivy")
        for flag in ("--download-db-only", "--download-java-db-only"):
            with private_workspace(target) as work:
                try:
                    outcome = run_isolated([str(trivy), "image", flag, "--cache-dir", str(cache_dir / "trivy"),
                                            "--quiet", "--skip-version-check", "--disable-telemetry"],
                                           work, timeout=timeout, target=target, online=True, write_limit=None,
                                           guard=guard)
                except integrity.IntegrityError as exc:
                    print(f"crab-risk-scan: {exc}", file=sys.stderr)
                    status, detail = "failed", exc.reason
                    break
            if outcome.timed_out or outcome.returncode != 0:
                status = "failed"
        results.append(("trivy", status, detail))
    wanted = sorted(ecosystems(inventory(target))) if target else list(OSV_DEFAULT_ECOSYSTEMS)
    failed, denied = [], None
    for eco in wanted:
        folder = osv_database_dir(cache_dir) / eco
        folder.mkdir(parents=True, exist_ok=True)
        handle, temp = tempfile.mkstemp(dir=folder, prefix=".crab-")
        os.close(handle)
        try:
            _download_unverified(OSV_DATABASE_URL.format(urllib.request.quote(eco)), Path(temp), opener)
            if not zipfile.is_zipfile(temp):
                raise EngineError("not a zip archive")
            os.replace(temp, folder / "all.zip")
        except netpolicy.PolicyDenied as exc:
            failed.append(eco)
            denied = str(exc)
        except (EngineError, OSError):
            failed.append(eco)
        finally:
            Path(temp).unlink(missing_ok=True)
    detail = f"{len(wanted) - len(failed)}/{len(wanted)} ecosystems ({', '.join(wanted) or 'none'})"
    results.append(("osv", "failed" if failed else "updated", f"{detail}; {denied}" if denied else detail))
    for name, status, info in results:
        log(f"{name}: {status} {info}")
    return results


def _download_unverified(url, destination, opener):
    """OSV publishes rolling database archives without fixed digests; the content is validated as a zip."""
    size = 0
    with opener(url, timeout=300) as response, open(destination, "wb") as stream:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > DOWNLOAD_LIMIT:
                raise EngineError("download exceeds the size limit")
            stream.write(chunk)
