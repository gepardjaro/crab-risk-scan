"""Distributed scan worker: claims jobs from a CRAB server and runs the CLI in a subprocess.

Standard library only, so the stock scanner image can run workers without server dependencies.
"""
import contextlib
import http.client
import ipaddress
import math
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, enginepolicy, engines, integrity, netpolicy
from .server.config import parse_git_hosts
from .server.safety import blocked_address, host_allowed, resolve_contained, unc_or_device, valid_snapshot_label, within

LOG_LIMIT = 64 * 1024
ERROR_LIMIT = 2000
# Largest server response body the worker reads; worker endpoints answer with a few hundred bytes.
RESPONSE_LIMIT = 1024 * 1024
# Longest lease the worker honours. A longer lease from the server counts as this long, which keeps the
# heartbeat's waits far below threading.TIMEOUT_MAX.
LEASE_LIMIT = 7 * 24 * 3600
# Consecutive jobs failed by an error of the worker itself (not of the job) before the worker exits 1.
MAX_WORKER_ERRORS = 3
GIT_TIMEOUT = 600
# Seconds a cancelled or timed-out scan gets to stop its engine and remove its workspaces.
STOP_GRACE = 15
# Most seconds between two cancellation checks of a running job, whatever the lease.
CANCEL_POLL = 10.0
GIT_REF = re.compile(r"[A-Za-z0-9._/][A-Za-z0-9._/-]{0,199}")
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
ENGINES = re.compile(r"auto|all|none|[a-z][a-z-]{0,31}(,[a-z][a-z-]{0,31}){0,15}")
LEVELS = ("critical", "high", "medium", "low", "info", "unknown", "none")
NAME = re.compile(r"[^A-Za-z0-9._-]+")
# Applied to every git command: no credential helpers, redirects, LFS filters, submodules, hooks
# or protocols other than http(s).
GIT_SAFE_CONFIG = ("credential.helper=", "http.followRedirects=false", "filter.lfs.smudge=", "filter.lfs.process=",
                   "filter.lfs.required=false", "submodule.recurse=false", "protocol.allow=never",
                   "protocol.http.allow=always", "protocol.https.allow=always", "core.symlinks=false",
                   "core.fsmonitor=false", "core.hooksPath=" + os.devnull)
# Job logs carry a category, never raw git stderr (it can echo URLs, hosts and server messages).
GIT_FAILURES = (
    ("timed out", ("timed out", "timeout")),
    ("reference not found", ("couldn't find remote ref", "not our ref", "unknown revision", "invalid refspec",
                             "no such ref", "pathspec")),
    ("authentication required or repository not found", ("could not read username", "could not read password",
                                                          "authentication", "terminal prompts disabled",
                                                          "repository not found", "not found",
                                                          "returned error: 401", "returned error: 403",
                                                          "returned error: 404")),
    ("could not connect", ("could not resolve", "failed to connect", "couldn't connect", "connection refused",
                           "connection reset", "network is unreachable", "unable to access", "ssl", "tls",
                           "redirect")),
)


class ServerError(Exception):
    def __init__(self, status, detail):
        super().__init__(f"HTTP {status}: {detail}" if status else detail)
        self.status = status
        self.detail = detail


class InvalidResponse(ServerError):
    """A response the worker cannot use: a body that is not a JSON object (a proxy page, a captive
    portal) or a malformed HTTP response (status 0). The message is fixed and never quotes the body."""

    def __init__(self, status, detail="response is not a JSON object"):
        super().__init__(status, detail)


class JobError(Exception):
    def __init__(self, message, log=""):
        super().__init__(message)
        self.log = log


def http_url(value):
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return isinstance(value, str) and parts.scheme in ("http", "https") and bool(parts.hostname)


def tail(text, limit=LOG_LIMIT):
    return text[-limit:]


def git_failure(stderr, code):
    """Map git stderr to a fixed category."""
    text = (stderr or "").lower()
    for category, needles in GIT_FAILURES:
        if any(needle in text for needle in needles):
            return category
    return f"git failed with status {code}"


def git_environment(home):
    """Minimal environment for git: no inherited credentials, proxies, config or prompts."""
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_ALLOW_PROTOCOL": "http:https"}
    if os.name == "nt":
        for name in ("SYSTEMROOT", "TEMP", "TMP"):
            if os.environ.get(name):
                env[name] = os.environ[name]
    return env


class Client:
    """Minimal JSON client for the worker endpoints of API v1."""

    def __init__(self, server, token, timeout=120, policy=netpolicy.NO_POLICY):
        self.base = server.rstrip("/") + "/api/v1"
        self.token = token
        self.timeout = timeout
        self.policy = policy

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
            "Accept": "application/json", "User-Agent": f"crab-risk-scan-worker/{__version__}"})
        try:
            with self.policy.open(request, "server", timeout=self.timeout) as response:
                status = response.status
                payload = response.read(RESPONSE_LIMIT + 1)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = json.loads(exc.read(65536) or b"{}").get("detail", "")
            except (ValueError, AttributeError, RecursionError, OSError, http.client.HTTPException):
                pass
            raise ServerError(exc.code, str(detail).replace(self.token, "[redacted]")[:500]) from None
        except http.client.HTTPException:
            # A bad status line, truncated body or similar: never quote it, it may echo the request.
            raise InvalidResponse(0, "malformed HTTP response") from None
        if not payload:
            # Only 204 (an empty queue) has no body; any other empty answer is not a JSON object.
            if status == 204:
                return status, None
            raise InvalidResponse(status)
        if len(payload) > RESPONSE_LIMIT:
            raise InvalidResponse(status)
        try:
            parsed = json.loads(payload)
        except (ValueError, RecursionError):
            raise InvalidResponse(status) from None
        if not isinstance(parsed, dict):
            raise InvalidResponse(status)
        return status, parsed


def lease_value(value):
    """A lease duration from the server as a positive finite float of at most LEASE_LIMIT, or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        value = float(value)
    except OverflowError:  # an integer too large for a float: cap it like a huge float
        return float(LEASE_LIMIT) if value > 0 else None
    return min(value, LEASE_LIMIT) if math.isfinite(value) and value > 0 else None


def heartbeat_interval(lease_seconds):
    """A third of the lease keeps it alive; the cap bounds how late the worker sees a cancel."""
    return max(1.0, min(lease_seconds / 3, CANCEL_POLL))


class Heartbeat(threading.Thread):
    """Extends the job lease until stopped; flags cancellation or a lost lease.

    A failed heartbeat is logged and retried. A heartbeat succeeds only when the server answers with
    a lease duration or a cancellation flag. When no heartbeat has succeeded for a whole lease, the
    server refuses the lease (it requeues the job, or fails it on the final attempt), so the lease
    counts as lost without waiting for the 409 that the server would answer once it is reachable
    again. Logging never ends the thread, even when the log stream fails."""

    def __init__(self, client, job_id, worker, lease_seconds, stream, attempt=None):
        super().__init__(name=f"crab-heartbeat-{job_id}", daemon=True)
        self.client = client
        self.job_id = job_id
        self.claim_identity = {"worker": worker}
        if attempt is not None:
            self.claim_identity["attempt"] = attempt
        self.worker = worker
        self.set_lease(lease_seconds)
        # Started after the claim response arrived, so it never runs ahead of the server's lease.
        self.renewed = time.monotonic()
        self.stream = stream
        self.cancelled = threading.Event()
        self.lost = False
        # Not `_stop`: threading.Thread defines a private _stop() method before Python 3.13.
        self._halt = threading.Event()

    def check(self):
        """Send one heartbeat and return its outcome without touching shared state, so it is safe
        to call while the thread may still run: ("cancelled", None), ("lost", None),
        ("ok", lease_seconds or None) or ("error", message). A heartbeat succeeds only when the
        server answers with a lease duration or a cancellation flag."""
        try:
            status, body = self.client.request("POST", f"/jobs/{self.job_id}/heartbeat", self.claim_identity)
        except ServerError as exc:
            if exc.status in (401, 403, 404, 409):
                return "lost", None
            return "error", str(exc)
        except OSError as exc:
            return "error", type(exc).__name__
        except (ValueError, RecursionError) as exc:  # Client raises InvalidResponse; kept for other clients
            return "error", f"unreadable answer ({type(exc).__name__})"
        if not isinstance(body, dict):
            return "error", str(InvalidResponse(status))
        if body.get("cancelled"):
            return "cancelled", None
        lease = lease_value(body.get("lease_seconds"))
        if lease is None and not isinstance(body.get("cancelled"), bool):
            # Some other JSON object, such as a gateway's error: the lease was not extended.
            return "error", str(InvalidResponse(status, "response is not a heartbeat answer"))
        return "ok", lease

    def run(self):
        while not self._halt.wait(self.interval):
            try:
                if not self.beat():
                    return
            except Exception as exc:  # noqa: BLE001 - the thread must never die silently
                self.failed(type(exc).__name__)
            if time.monotonic() - self.renewed >= self.lease:
                self.lose()
                self.log(f"no heartbeat for job {self.job_id} succeeded within its lease; stopping")
                return

    def beat(self):
        """Send one heartbeat and apply its outcome. Returns False when the job must stop."""
        outcome, value = self.check()
        if outcome == "lost":
            self.lose()
            return False
        if outcome == "cancelled":
            self.cancelled.set()
            return False
        if outcome == "error":
            self.failed(value)
            return True
        self.renewed = time.monotonic()
        if value is not None:
            self.set_lease(value)
        return True

    def set_lease(self, seconds):
        self.lease = min(seconds, LEASE_LIMIT)
        self.interval = heartbeat_interval(self.lease)

    def log(self, message):
        try:
            print(f"worker: {message}", file=self.stream, flush=True)
        except (OSError, ValueError):
            pass

    def failed(self, reason):
        self.log(f"heartbeat for job {self.job_id} failed: {reason}")

    def lose(self):
        self.lost = True
        self.cancelled.set()

    def stop(self):
        self._halt.set()
        if self.is_alive():
            self.join(timeout=5)


class Worker:
    def __init__(self, client, name, *, allow_git=False, scan_roots=(), git_hosts=(), timeout=3600, stream=None,
                 policy=netpolicy.NO_POLICY, policy_files=(), engine_manifest=None, engine_policies=()):
        self.client = client
        self.name = name
        self.allow_git = allow_git
        self.scan_roots = tuple(scan_roots)
        self.git_hosts = tuple(git_hosts)
        self.timeout = timeout
        self.stream = stream or sys.stderr
        self.engine_manifest = engine_manifest
        self.policy = policy
        self.policy_files = tuple(policy_files)
        self.engine_policies = tuple(engine_policies)

    def say(self, message):
        print(f"worker {self.name}: {message}", file=self.stream, flush=True)

    def claim(self):
        status, body = self.client.request("POST", "/workers/claim",
                                           {"worker": self.name, "capabilities": {"git": self.allow_git}})
        if status == 204:
            return None
        job = body.get("job") if isinstance(body, dict) else None
        if not isinstance(job, dict) or type(job.get("id")) is not int:
            raise InvalidResponse(status)
        if body.get("lease_seconds") is not None and lease_value(body["lease_seconds"]) is None:
            raise InvalidResponse(status)
        return body

    # Sources ----------------------------------------------------------------------------------

    def resolve_path(self, path, *, project_root=None):
        """Lexical checks first (UNC/device paths, containment), realpath only afterwards, so a
        job can never make the worker open a network path."""
        if not self.scan_roots:
            raise JobError("path sources are disabled on this worker; pass --scan-root or set CRAB_SCAN_ROOTS")
        if not isinstance(path, str) or not path or "\x00" in path:
            raise JobError("source path must be absolute")
        if unc_or_device(path):
            raise JobError("source path must not be a UNC or device path")
        if not os.path.isabs(path):
            raise JobError("source path must be absolute")
        try:
            resolved = resolve_contained(path, self.scan_roots)
        except (OSError, ValueError):
            raise JobError("source path is not accessible on this worker") from None
        if resolved is None:
            raise JobError("source path is outside this worker's scan roots")
        real = Path(resolved)
        # The server supplies its canonical project boundary. Resolving that boundary
        # again here would let a retargeted project directory authorize its sibling.
        if project_root is not None and not within(real, project_root):
            raise JobError("source path is outside the project's scan_path")
        try:
            directory = real.is_dir()
        except (OSError, ValueError):
            # A name too long or a directory the worker cannot search is the job's problem, not a
            # worker error: it must not count towards the worker's exit after repeated errors.
            raise JobError("source path is not accessible on this worker") from None
        if not directory:
            raise JobError("source path is not a directory on this worker")
        return real

    def git_target(self, parts):
        """Check the host against --git-host, resolve it once and return the curl resolve entry
        that pins git to the checked address. Every resolved address must be public."""
        try:
            port = parts.port
        except ValueError:
            raise JobError("git source URL has an invalid port") from None
        default = 443 if parts.scheme == "https" else 80
        host = parts.hostname
        if self.git_hosts and not host_allowed(host, port, default, self.git_hosts):
            raise JobError("git host is not allowed by this worker's --git-host list")
        port = port or default
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise JobError("git fetch failed: could not connect") from None
        addresses = []
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(info[4][0].split("%")[0]))
            except ValueError:
                continue
        if not addresses or any(blocked_address(address) for address in addresses):
            raise JobError("git host resolves to a loopback, link-local, multicast or reserved address")
        address = addresses[0]
        pinned = f"[{address}]" if address.version == 6 else str(address)
        return f"{host}:{port}:{pinned}"

    def checkout(self, url, ref, directory, heartbeat):
        if not self.allow_git:
            raise JobError("git sources need a worker started with --allow-git")
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or not http_url(url) or parts.username or parts.password:
            raise JobError("git source URL must be http or https without credentials")
        if ref is not None and (not isinstance(ref, str) or not GIT_REF.fullmatch(ref) or ".." in ref):
            raise JobError("git ref is not a valid branch, tag or commit name")
        git = shutil.which("git")
        if git is None:
            raise JobError("git is not installed on this worker")
        # Resolve, pin and fetch exactly the destination that the policy checked: its canonical
        # lowercase IDNA host and port, never a second interpretation of the job's URL.
        try:
            url = self.policy.check(url, "git")
        except netpolicy.PolicyDenied as exc:
            raise JobError(f"git source refused: {exc}") from None
        parts = urlsplit(url)
        resolve = self.git_target(parts)
        home = Path(directory).parent / "git-home"
        home.mkdir(exist_ok=True)
        env = git_environment(home)
        safe = []
        for setting in (*GIT_SAFE_CONFIG, "http.curloptResolve=" + resolve):
            safe += ["-c", setting]
        steps = [("init", [git, *safe, "init", "--quiet", str(directory)]),
                 ("fetch", [git, "-C", str(directory), *safe, "fetch", "--depth", "1", "--no-tags", "--quiet",
                            "--", url, ref or "HEAD"]),
                 ("checkout", [git, "-C", str(directory), *safe, "checkout", "--quiet", "--detach", "FETCH_HEAD"])]
        for name, step in steps:
            if heartbeat.cancelled.is_set():
                raise JobError("cancelled")
            try:
                result = subprocess.run(step, env=env, capture_output=True, text=True, errors="replace",
                                        timeout=GIT_TIMEOUT, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                raise JobError(f"git {name} failed: timed out") from None
            if result.returncode != 0:
                raise JobError(f"git {name} failed: {git_failure(result.stderr, result.returncode)}")
        try:
            revision = subprocess.run([git, "-C", str(directory), *safe, "rev-parse", "HEAD"], env=env,
                                      capture_output=True, text=True, errors="replace", timeout=60,
                                      stdin=subprocess.DEVNULL).stdout.strip()
        except subprocess.TimeoutExpired:
            raise JobError("git rev-parse failed: timed out") from None
        return revision if COMMIT.fullmatch(revision) else None

    # Scan -------------------------------------------------------------------------------------

    def command(self, directory, output, options, revision=None, branch=None, repository=None):
        command = [sys.executable, "-m", "crab_risk_scan", "scan", str(directory),
                   "--output", str(output / "report.json")]
        if options.get("sbom"):
            command += ["--sbom", "--output", str(output / "sbom.cdx.json")]
        selection = options.get("engines")
        if selection:
            if not ENGINES.fullmatch(selection):
                raise JobError("invalid engines option")
            try:
                selection = engines.normalize_names(selection)
            except ValueError as exc:
                raise JobError(f"invalid engines option: {exc}") from None
            if "trivy-image" in selection.split(","):
                raise JobError("invalid engines option: trivy-image needs an image reference, "
                               "which jobs do not accept")
            command += ["--engines", selection]
        if options.get("fail_on"):
            if options["fail_on"] not in LEVELS:
                raise JobError("invalid fail_on option")
            command += ["--fail-on", options["fail_on"]]
        if revision:
            command += ["--revision", revision]
        if branch:
            command += ["--branch", branch]
        if repository and http_url(repository) and not urlsplit(repository).password:
            command += ["--repository", repository]
        if self.engine_manifest:
            # The scan verifies the manifest again against the job's target before any engine starts.
            command += ["--engine-manifest", str(self.engine_manifest)]
        # The child scan loads the system policy and CRAB_NETWORK_POLICY itself; the worker's own
        # --network-policy files must reach it explicitly.
        for path in self.policy_files:
            command += ["--network-policy", str(path)]
        # Likewise the system engine policy and CRAB_ENGINE_POLICY; the scan checks every policy file again
        # against the job's target.
        for path in self.engine_policies:
            command += ["--engine-policy", str(path)]
        return command

    def run_scan(self, command, workdir, heartbeat):
        """Run the CLI with the private temp directory as cwd, so the target never lands on sys.path.

        The CLI's own temporary files (crab-run-*, crab-engine-*) go to workdir/tmp, so removing the
        job directory also removes raw engine reports that a killed scan could not clean up."""
        log_path = workdir / "scan.log"
        scratch = workdir / "tmp"
        scratch.mkdir(mode=0o700)
        # The child stays in the worker's process group, so signals sent to the group reach it too.
        options = {"cwd": workdir, "stdin": subprocess.DEVNULL, "stderr": subprocess.STDOUT,
                   "env": scan_environment(scratch)}
        deadline = time.monotonic() + self.timeout
        with log_path.open("wb") as log:
            process = subprocess.Popen(command, stdout=log, **options)
            try:
                while True:
                    try:
                        code = process.wait(timeout=1)
                        break
                    except subprocess.TimeoutExpired:
                        if heartbeat.cancelled.is_set():
                            raise JobError("cancelled") from None
                        if time.monotonic() > deadline:
                            raise JobError(f"scan timed out after {self.timeout} seconds") from None
            finally:
                if process.poll() is None:
                    stop_scan(process)
        return code, tail(log_path.read_bytes().decode("utf-8", "replace"))

    def execute(self, job, workdir, heartbeat):
        source, options = job.get("source") or {}, job.get("options") or {}
        if not isinstance(source, dict) or not isinstance(options, dict):
            raise JobError("job source or options are not objects")
        revision = branch = None
        repository = job.get("repository_url")
        if source.get("type") == "project_path":
            root = source.get("root")
            if not isinstance(root, str) or not os.path.isabs(root) or unc_or_device(root):
                raise JobError("path job needs a project scan_path")
            directory = self.resolve_path(source.get("path"), project_root=root)
        elif source.get("type") == "path":
            if source.get("scope") != "worker":
                raise JobError("path job needs a server that supplies its authorized scope")
            directory = self.resolve_path(source.get("path"))
        elif source.get("type") == "git":
            directory = workdir / "checkout"
            revision = self.checkout(source.get("url"), source.get("ref"), directory, heartbeat)
            ref = source.get("ref")
            branch = ref if ref and not COMMIT.fullmatch(ref) else None
            repository = source.get("url")
        else:
            raise JobError("unsupported source type")
        if source["type"] in ("path", "project_path"):
            revision, branch = options.get("revision"), options.get("branch")
            for field in ("revision", "branch"):
                if field in options and not valid_snapshot_label(field, options[field]):
                    raise JobError("invalid path job revision or branch")
        output = workdir / "out"
        output.mkdir(mode=0o700)
        code, log = self.run_scan(self.command(directory, output, options, revision, branch, repository),
                                  workdir, heartbeat)
        report_path = output / "report.json"
        if code not in (0, 1, 2) or not report_path.is_file():
            raise JobError(f"scan exited with status {code} without a report", log)
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            sbom_path = output / "sbom.cdx.json"
            sbom = json.loads(sbom_path.read_text(encoding="utf-8")) if sbom_path.is_file() else None
        except (OSError, ValueError, RecursionError):
            raise JobError("scan produced an unreadable report", log) from None
        if isinstance(report, dict) and isinstance(report.get("errors"), list) and isinstance(report.get("findings"), list):
            status = "incomplete" if code == 2 or report["errors"] else "complete"
            summary = f"Scan {status}, {len(report['findings'])} findings, {len(report['errors'])} errors (exit {code})"
            log = tail(f"{log.rstrip()}\n{summary}" if log else summary)
        return report, sbom, log

    def send(self, path, body, attempts=3, check=None):
        """POST with retries. `check` validates a 2xx answer; an answer it rejects is retried."""
        for attempt in range(attempts):
            try:
                status, response = self.client.request("POST", path, body)
                if check is not None and not check(response):
                    raise InvalidResponse(status, "response is not the expected answer")
                return status, response
            except ServerError as exc:
                # A retry may reach a server that stored the first attempt and now refuses the job.
                exc.retried = attempt > 0
                # An invalid response is retried like a 5xx: /complete replays a stored result, and a
                # /fail that went through answers the retry with 409.
                if (exc.status < 500 and not isinstance(exc, InvalidResponse)) or attempt == attempts - 1:
                    raise
            except OSError:
                if attempt == attempts - 1:
                    raise
            time.sleep(2 ** attempt)

    def process(self, claim):
        """Run one claimed job (validated by claim()). Returns "succeeded", "failed", "cancelled" or
        "error": the job failed because of the worker itself, such as an unwritable scratch directory."""
        job = claim["job"]
        job_id = job["id"]
        self.say(f"claimed job {job_id} for project {job.get('project')}")
        heartbeat = Heartbeat(self.client, job_id, self.name, lease_value(claim.get("lease_seconds")) or 300.0,
                              self.stream, attempt=job.get("attempts") if claim.get("lease_protocol") == 2 else None)
        heartbeat.start()
        result = error = workspace = None
        outcome = "failed"
        try:
            # An engine that outlived its scan may still write here: report leftovers instead of crashing.
            workspace = tempfile.TemporaryDirectory(prefix="crab-job-", ignore_cleanup_errors=True)
            with workspace as tmp:
                try:
                    result = self.execute(job, Path(tmp), heartbeat)
                except JobError as exc:
                    error = exc
        except Exception as exc:  # noqa: BLE001 - report the job instead of leaving it to its lease
            # Only the type: messages of OS errors and the like carry paths.
            error = JobError(f"worker error: {type(exc).__name__}")
            outcome = "error"
        finally:
            heartbeat.stop()
        if workspace is not None and os.path.lexists(workspace.name):
            self.say(f"could not remove the workspace of job {job_id}: {workspace.name}")
        if heartbeat.cancelled.is_set():
            self.say(f"job {job_id} {cancel_reason(heartbeat)}; stopped")
            return "cancelled"
        try:
            if result is not None:
                report, sbom, log = result
                body = {"report": report, "log": log, **heartbeat.claim_identity}
                if sbom is not None:
                    body["sbom"] = sbom
                try:
                    # Retrying is safe: a duplicate completion answers with the stored scan ID.
                    _, response = self.send(f"/jobs/{job_id}/complete", body, check=scan_answer)
                except ServerError as exc:
                    if exc.status != 413:
                        raise
                    error = JobError("report exceeds the server upload limit", log)
                except OSError:
                    raise
                except Exception as exc:  # noqa: BLE001 - e.g. a report too deeply nested to send
                    error = JobError(f"could not send the report: {type(exc).__name__}", log)
                else:
                    self.say(f"job {job_id} completed as scan {response['scan_id']}")
                    return "succeeded"
            self.send(f"/jobs/{job_id}/fail", {"error": str(error)[:ERROR_LIMIT], "log": tail(error.log) or None,
                                               **heartbeat.claim_identity})
            self.say(f"job {job_id} failed: {str(error)[:200]}")
        except (ServerError, OSError) as exc:
            # The server refuses a result for a job cancelled after the last heartbeat, so ask it why.
            reason = cancel_reason(heartbeat) if isinstance(exc, ServerError) and exc.status == 409 else None
            # After a retry the job may have ended through our own first attempt, which also reads
            # as a lost lease; only a cancel is unambiguous then.
            if reason == "lease was lost" and getattr(exc, "retried", False):
                reason = None
            if reason is None:
                self.say(f"could not report the result of job {job_id}: {exc}")
                return outcome
            self.say(f"job {job_id} {reason}; result discarded")
            return "cancelled"
        except Exception as exc:  # noqa: BLE001 - the lease returns the job to the queue
            self.say(f"could not report the result of job {job_id}: {type(exc).__name__}")
        return outcome


def scan_answer(response):
    """True for the answer of /complete: a JSON object with an integer scan ID."""
    return isinstance(response, dict) and type(response.get("scan_id")) is int


def cancel_reason(heartbeat):
    """Why the job ended under the worker: "was cancelled", "lease was lost" or None (unknown).

    Uses the heartbeat thread's verdict when it has one, else one probe that sets no shared state,
    since the thread may still be running after stop() gave up waiting for it."""
    if heartbeat.cancelled.is_set():
        lost = heartbeat.lost
    else:
        try:
            outcome, _ = heartbeat.check()
        except Exception:  # noqa: BLE001 - the probe only refines a message
            return None
        if outcome not in ("cancelled", "lost"):
            return None
        lost = outcome == "lost"
    return "lease was lost" if lost else "was cancelled"


def scan_environment(scratch):
    env = dict(os.environ)
    for name in ("TMPDIR", "TMP", "TEMP"):
        env[name] = str(scratch)
    return env


def stop_scan(process):
    """Stop a scan child: SIGTERM lets it stop its engine and remove its workspaces; then kill.

    Windows has no SIGTERM for a child, so the whole tree, engines included, is killed at once
    and the job directory cleanup removes what the scan left in its TEMP. Any interruption of
    the grace period, such as a second Ctrl-C, kills the child at once."""
    try:
        if os.name != "nt":
            with contextlib.suppress(OSError):
                process.send_signal(signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=STOP_GRACE)
    finally:
        if process.poll() is None:
            if os.name == "nt":
                engines.kill_tree(process)
            else:
                process.kill()
            process.wait()


def default_name():
    return (NAME.sub("-", socket.gethostname()).strip("-.") or "worker")[:64]


def plaintext_server(url):
    """Apply the same plain HTTP restrictions as connected CI."""
    return netpolicy.plaintext_remote(url)


def add_arguments(parser):
    parser.add_argument("--server", required=True, metavar="URL", help="CRAB server base URL")
    parser.add_argument("--token", metavar="TOKEN",
                        help="worker-scope API token (default: the CRAB_WORKER_TOKEN environment variable, "
                             "which keeps the token out of process listings)")
    parser.add_argument("--allow-insecure-server", action="store_true",
                        help="send the worker token over plain http to a non-loopback server; only for a "
                             "trusted private network such as the Compose worker network")
    parser.add_argument("--name", help="worker name shown in the queue (default: host name)")
    parser.add_argument("--once", action="store_true", help="process at most one job, then exit")
    parser.add_argument("--poll-interval", type=float, default=10.0, metavar="SECONDS",
                        help="wait between empty claims (default 10)")
    parser.add_argument("--allow-git", action="store_true", help="accept jobs that clone git repositories")
    parser.add_argument("--scan-root", action="append", default=[], type=Path, metavar="DIR",
                        help="directory that path sources must resolve inside (repeatable; default: CRAB_SCAN_ROOTS)")
    parser.add_argument("--git-host", action="append", default=[], metavar="HOST[:PORT]",
                        help="host that git sources must use (repeatable; default: CRAB_GIT_HOSTS; "
                             "no restriction beyond the address checks when empty)")
    parser.add_argument("--timeout", type=int, default=3600, metavar="SECONDS",
                        help="maximum duration of one scan subprocess (default 3600)")
    parser.add_argument("--engine-manifest", type=Path, metavar="FILE",
                        help="strict mode for every scan: verify engines against this manifest "
                             "(default: CRAB_ENGINE_MANIFEST)")
    parser.add_argument("--network-policy", action="append", default=[], type=Path, metavar="FILE",
                        help="network policy for the server, git sources and the scan subprocess (repeatable)")
    parser.add_argument("--engine-policy", action="append", default=[], type=Path, metavar="FILE",
                        help="engine discovery policy for every scan subprocess (repeatable; added to the system "
                             "policy and CRAB_ENGINE_POLICY)")


def scan_roots(values):
    if not values:
        values = [Path(part) for part in os.environ.get("CRAB_SCAN_ROOTS", "").split(os.pathsep) if part.strip()]
    roots = []
    for value in values:
        if not value.is_absolute():
            raise ValueError(f"scan roots must be absolute paths: {value}")
        # Keep the configured form: containment also compares against the resolved form.
        roots.append(Path(os.path.normpath(value)))
    return roots


def run(args):
    token = args.token or os.environ.get("CRAB_WORKER_TOKEN")
    if not token:
        print("worker: pass --token or set CRAB_WORKER_TOKEN", file=sys.stderr)
        return 2
    if not http_url(args.server):
        print("worker: --server must be an http or https URL", file=sys.stderr)
        return 2
    server_url = urlsplit(args.server)
    if server_url.username is not None or server_url.password is not None:
        print("worker: --server expects an http(s) URL without credentials", file=sys.stderr)
        return 2
    plaintext = plaintext_server(args.server)
    if plaintext and not args.allow_insecure_server:
        print("worker: --server must use https unless it is a loopback address: the token would be sent "
              "unencrypted (pass --allow-insecure-server for a trusted private network)", file=sys.stderr)
        return 2
    name = args.name or default_name()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        print("worker: --name must be 1-64 letters, digits, '.', '_' or '-'", file=sys.stderr)
        return 2
    try:
        roots = scan_roots(args.scan_root)
        git_hosts = parse_git_hosts(",".join(args.git_host) if args.git_host else os.environ.get("CRAB_GIT_HOSTS"))
        # Scans run in a private working directory: policy files become absolute paths now.
        engine_policies = [Path(os.path.abspath(path)) for path in args.engine_policy]
        engine_policy = enginepolicy.load(engine_policies)
        manifest = args.engine_manifest or os.environ.get(integrity.ENVIRONMENT) or None
        if manifest:
            manifest = os.path.abspath(manifest)
        # An unusable manifest or engine policy is a configuration error: refuse to claim jobs that would all fail.
        effective = engine_policy.manifest_path(manifest)
        if effective:
            engine_policy.check_manifest(integrity.load(effective, platform=engines.current_platform()))
        policy = netpolicy.load(args.network_policy)
        # A refused server is a configuration error: fail at startup instead of retrying forever.
        policy.check(args.server.rstrip("/") + "/api/v1", "server")
    except ValueError as exc:
        print(f"worker: {exc}", file=sys.stderr)
        return 2
    if plaintext:
        print("worker: warning: --allow-insecure-server is set; the worker token travels unencrypted over plain "
              "http", file=sys.stderr)
    worker = Worker(Client(args.server, token, policy=policy), name, allow_git=args.allow_git, scan_roots=roots,
                    git_hosts=git_hosts, timeout=max(1, args.timeout), policy=policy,
                    policy_files=[path.absolute() for path in args.network_policy], engine_manifest=manifest,
                    engine_policies=engine_policies)
    stopping = threading.Event()
    if threading.current_thread() is threading.main_thread():
        def stop(signum, _frame):
            worker.say("stopping after the current job")
            stopping.set()
        signal.signal(signal.SIGTERM, stop)
    # Only the origin: a path or query can carry a secret such as a reverse-proxy access key.
    origin = server_url._replace(path="", query="", fragment="").geturl()
    worker.say(f"polling {origin} (git {'enabled' if args.allow_git else 'disabled'})")
    backoff = args.poll_interval
    # A broken worker host (full disk, unwritable scratch) would fail every job at once: slow down,
    # then exit so a supervisor can restart or replace the worker.
    errors, error_backoff = 0, args.poll_interval
    while not stopping.is_set():
        try:
            claim = worker.claim()
        except (ServerError, OSError) as exc:
            worker.say(f"claim failed: {exc}")
            if args.once or isinstance(exc, ServerError) and exc.status in (401, 403):
                return 1
            stopping.wait(min(backoff, 300))
            backoff = min(backoff * 2, 300)
            continue
        backoff = args.poll_interval
        if claim is None:
            if args.once:
                return 0
            stopping.wait(args.poll_interval)
            continue
        try:
            outcome = worker.process(claim)
        except Exception as exc:  # noqa: BLE001 - a lost job comes back to the queue when its lease expires
            worker.say(f"job processing failed: {type(exc).__name__}")
            outcome = "error"
        if args.once:
            return 0 if outcome == "succeeded" else 1
        if outcome != "error":
            errors, error_backoff = 0, args.poll_interval
            continue
        errors += 1
        if errors >= MAX_WORKER_ERRORS:
            worker.say(f"stopping after {errors} consecutive worker errors")
            return 1
        stopping.wait(min(error_backoff, 300))
        error_backoff = min(error_backoff * 2, 300)
    return 0
