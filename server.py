import argparse
import asyncio
import contextvars
import ctypes
import fnmatch
import functools
import http.client
import json
import logging
import os
import re
import socket
import ssl
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import uvicorn
import yaml
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

logger = logging.getLogger("gorpe-mcp")

# Current authenticated user, set per-request by _ClientLogMiddleware.
_current_user: contextvars.ContextVar[str] = contextvars.ContextVar("current_user", default="-")

# access_policy from config: {username: [glob_pattern, ...]}
# Users absent from this dict are unrestricted.
_access_policy: dict[str, list[str]] = {}


def _check_access(user: str, host: str) -> str | None:
    """Return None if access is permitted, or an error string if denied."""
    patterns = _access_policy.get(user)
    if patterns is None:
        return None
    if any(fnmatch.fnmatch(host, p) for p in patterns):
        return None
    return (
        f"Access denied: user '{user}' is restricted to hosts matching "
        + ", ".join(patterns)
        + f" — '{host}' does not match."
    )


# hostname_filters from config: [(glob_pattern, info_message), ...]
# Hosts matching a pattern are rejected immediately without any network call.
_hostname_filters: list[tuple[str, str]] = []


def _parse_hostname_filters(entries) -> list[tuple[str, str]]:
    """Convert the hostname_filters config list into (pattern, message) tuples."""
    return [(entry["pattern"], entry.get("message", "")) for entry in (entries or [])]


def _check_hostname_filter(host: str) -> dict | None:
    """Return a result dict if host matches a configured filter, else None."""
    for pattern, message in _hostname_filters:
        if fnmatch.fnmatch(host, pattern):
            result: dict = {"exit_code": 3, "output": "matches hostname filter"}
            if message:
                result["info"] = message
            return result
    return None


# IP → hostname cache; populated on first request from each client.
_dns_cache: dict[str, str] = {}


def _resolve_client(ip: str) -> str:
    if ip not in _dns_cache:
        try:
            _dns_cache[ip] = socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror):
            _dns_cache[ip] = ip
    return _dns_cache[ip]


class _ClientLogMiddleware:
    """Pure ASGI middleware: logs each HTTP request with the resolved client hostname.

    Reads X-Forwarded-For (set by a reverse proxy) so the log shows
    the real caller's IP/name, not the proxy's own address.
    """

    def __init__(self, app):
        self._app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = {k: v for k, v in scope.get("headers", [])}
            xff = headers.get(b"x-forwarded-for", b"").decode()
            ip = xff.split(",")[0].strip() if xff else (scope.get("client") or ("-",))[0]
            name = _resolve_client(ip)
            label = f"{ip} ({name})" if name != ip else ip
            user = headers.get(b"x-remote-user", b"-").decode()
            token = _current_user.set(user)
            logger.info("[%s @ %s] %s %s", user, label, scope["method"], scope["path"])
            try:
                await self._app(scope, receive, send)
            finally:
                _current_user.reset(token)
        else:
            await self._app(scope, receive, send)


DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yaml")

_cfg = {}
_cert = ""
_key = ""
_ca = ""


def _load_config(path: str) -> dict:
    if not os.path.exists(path):
        print(f"Config not found: {path}. Copy config.example.yaml to config.yaml.", file=sys.stderr)
        sys.exit(1)
    with open(path) as f:
        return yaml.safe_load(f) or {}


def _resolve_paths(config: dict) -> tuple[str, str, str]:
    cert = config.get("cert", "/etc/gorpe/ssl/cert.pem")
    key = config.get("key", "/etc/gorpe/ssl/key.pem")
    ca = config.get("ca", "/etc/gorpe/ssl/ca.pem")
    return cert, key, ca


GORPE_PORT = 5667

# Seconds to wait for the TCP connection (config: connect_timeout). Firewalls that
# silently drop packets would otherwise block a call for the kernel's ~2 minutes.
_connect_timeout: float = 5
# The TLS handshake gets longer: a badly overloaded host still accepts TCP
# connections at once, but its gorpe daemon may take a while to answer.
TLS_TIMEOUT = 20
# Longest wait for the command itself; puppet runs can take many minutes.
READ_TIMEOUT = 620
# Largest answer of a single call. Decoding, filtering and splitting it needs about
# five times as much memory for a moment.
MAX_RESPONSE = 64 * 1024 * 1024


class _TransportError(Exception):
    """No usable response from gorpe. `unreachable`: no TCP connection was possible."""

    def __init__(self, message: str, unreachable: bool = False):
        super().__init__(message)
        self.unreachable = unreachable


def _connect(host: str, port: int) -> http.client.HTTPSConnection:
    """Open an mTLS connection, with separate time limits for TCP and TLS."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        # gorpe daemons may use self-signed certs; match check_gorpe's
        # InsecureSkipVerify = true behaviour and rely on mTLS for authentication.
        ctx.verify_mode = ssl.CERT_NONE
        ctx.load_cert_chain(_cert, _key)
    except OSError as e:
        raise _TransportError(f"error: cannot load the client certificate: {e}") from e

    try:
        sock = socket.create_connection((host, port), timeout=_connect_timeout)
    except socket.gaierror as e:
        raise _TransportError(f"connection error: cannot resolve {host}: {e}") from e
    except TimeoutError as e:
        raise _TransportError(
            f"connection error: no TCP connection to {host}:{port} within {_connect_timeout:g}s", unreachable=True) from e
    except OSError as e:
        raise _TransportError(f"connection error: {host}:{port}: {e}", unreachable=True) from e

    try:
        sock.settimeout(TLS_TIMEOUT)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn = http.client.HTTPSConnection(host, port, context=ctx)
        conn.sock = ctx.wrap_socket(sock, server_hostname=host)
        return conn
    except (OSError, ValueError) as e:
        sock.close()
        raise _TransportError(f"connection error: TLS handshake with {host}:{port} failed: {e}") from e


def _gorpe_request(host: str, port: int, command: str, arg: str,
                   read_timeout: float = READ_TIMEOUT, max_response: int = MAX_RESPONSE) -> tuple[int, str, str]:
    """Make a direct mTLS HTTPS request to a gorpe daemon, requesting JSON output.

    Falls back to parsing the legacy text protocol ("Result Code: N") if the
    daemon has not yet been updated to support Accept: application/json.
    Returns (exit_code, output, stderr); stderr is "" unless the daemon sends it
    separately (gorpe JSON mode, newer daemons only).
    Raises _TransportError when there is no usable response.
    """
    conn = _connect(host, port)
    try:
        conn.sock.settimeout(read_timeout)
        req_headers = {"Accept": "application/json"}

        if arg:
            body = urllib.parse.urlencode({"arg1": arg})
            req_headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request("POST", f"/{command}", body=body, headers=req_headers)
        else:
            conn.request("GET", f"/{command}", headers=req_headers)

        resp = conn.getresponse()
        content_type = resp.getheader("Content-Type", "")
        body_bytes = resp.read(max_response + 1)
        if len(body_bytes) > max_response:
            raise _TransportError(f"error: the answer is larger than {max_response / 1024 / 1024:g} MiB; "
                                  "narrow the command itself, e.g. with -n for log lines")

        if "application/json" in content_type:
            data = json.loads(body_bytes.decode())
            return data["exit_code"], data["output"].rstrip("\n"), (data.get("stderr") or "").rstrip("\n")

        # Fallback: old-style text protocol — "...\nResult Code: N\n"
        text = body_bytes.decode()
        lines = text.rstrip("\n").split("\n")
        if len(lines) >= 1 and lines[-1].startswith("Result Code: "):
            rc = int(lines[-1].split(": ", 1)[1].strip())
            output = "\n".join(lines[:-1])
        else:
            rc = 3
            output = text
        return rc, output.strip(), ""

    except _TransportError:
        raise
    except TimeoutError as e:
        raise _TransportError(
            f"error: no response from {host} within {read_timeout:g}s; the command may still be running there") from e
    except OSError as e:
        raise _TransportError(f"connection error: {e}") from e
    except Exception as e:
        raise _TransportError(f"error: {e}") from e
    finally:
        conn.close()


def _run(host: str, command: str, arg: str | None, proxy: str | None,
         read_timeout: float = READ_TIMEOUT, max_response: int = MAX_RESPONSE) -> tuple[int, str, str]:
    """Run a gorpe command, optionally via a run_gorpe_proxy hop."""
    if proxy:
        proxy_arg = f"{host} {command}"
        if arg:
            proxy_arg += f" {arg}"
        return _gorpe_request(proxy, GORPE_PORT, "run_gorpe_proxy", proxy_arg, read_timeout, max_response)
    return _gorpe_request(host, GORPE_PORT, command, arg or "", read_timeout, max_response)


_PUPPET_EXIT = {
    0: "no changes (catalog already applied)",
    2: "changes applied successfully",
    4: "resource failures during run",
    6: "changes applied AND some failures",
}

_PUPPET_CMDS = {"run_puppet_agent", "run_puppet_agent_noop", "run_puppet_agent_wild"}


DEFAULT_MAX_BYTES = 64 * 1024


def _shape_output(output: str, grep: str, exclude: str, head_lines: int, tail_lines: int,
                  max_bytes: int, keep: str) -> dict:
    """Filter and bound command output so large journals don't flood the caller's context.

    Applied in order: grep (keep matching lines), exclude (drop matching lines),
    head_lines/tail_lines, then max_bytes (keeping the start or end per `keep`).
    """
    lines = output.split("\n") if output else []
    info: dict = {"total_lines": len(lines), "total_bytes": len(output.encode())}
    try:
        if grep:
            rx = re.compile(grep)
            lines = [line for line in lines if rx.search(line)]
        if exclude:
            rx = re.compile(exclude)
            lines = [line for line in lines if not rx.search(line)]
    except re.error as e:
        info["filter_error"] = f"invalid regex: {e}"
        return {"output": "", **info}
    if head_lines > 0:
        lines = lines[:head_lines]
    if tail_lines > 0:
        lines = lines[-tail_lines:]
    shaped = "\n".join(lines)
    truncated = False
    if max_bytes > 0:
        raw = shaped.encode()
        if len(raw) > max_bytes:
            truncated = True
            raw = raw[:max_bytes] if keep == "start" else raw[-max_bytes:]
            shaped = raw.decode(errors="ignore")
    info["truncated"] = truncated
    return {"output": shaped, **info}


def _make_result(rc: int, output: str, command: str, grep: str = "", exclude: str = "",
                 head_lines: int = 0, tail_lines: int = 0, max_bytes: int = DEFAULT_MAX_BYTES,
                 keep: str = "end", stderr: str = "") -> dict:
    result: dict = {"exit_code": rc}
    if command in _PUPPET_CMDS and rc in _PUPPET_EXIT:
        result["exit_meaning"] = _PUPPET_EXIT[rc]
    result.update(_shape_output(output or "", grep, exclude, head_lines, tail_lines, max_bytes, keep))
    if stderr:
        # stderr is already part of "output"; repeat it on its own (exclude and
        # max_bytes applied, no grep/line limits) so errors aren't lost to filtering.
        err = _shape_output(stderr, "", exclude, 0, 0, max_bytes, keep)
        result["stderr"] = err["output"]
        if err.get("truncated"):
            result["stderr_truncated"] = True
    return result



_HINT_DIRECT = ("The host may be behind a firewall: retry via a monitoring server, "
                "see the proxy routing in gorpe_list_commands().")
_HINT_PROXY = "The monitoring server itself is unreachable from here; the target host was not contacted."


# --- memory ---------------------------------------------------------------
# glibc gives every thread a malloc heap of its own and rarely shrinks it. Command
# output of a few MB in many threads would leave hundreds of MB allocated for good.
_libc = None
TRIM_ABOVE = 256 * 1024


def _limit_malloc_heaps() -> None:
    """Let all threads share two malloc heaps and enable _trim_memory (glibc only)."""
    global _libc
    try:
        libc = ctypes.CDLL(None)
        libc.malloc_trim.argtypes = [ctypes.c_size_t]
        libc.mallopt(-8, 2)  # M_ARENA_MAX
        _libc = libc
    except (OSError, AttributeError, TypeError):
        logger.info("no glibc: malloc settings unchanged")


def _trim_memory(handled: int) -> None:
    """Return freed memory to the system after an output of `handled` characters."""
    if _libc is not None and handled > TRIM_ABOVE:
        _libc.malloc_trim(0)


def _run_and_shape(host: str, command: str, arg: str | None, proxy: str | None, cmd_name: str,
                   *shaping) -> dict:
    """Run the gorpe call and shape its output in the worker thread, so a big
    output or slow regex never blocks the event loop for other callers."""
    try:
        rc, output, stderr = _run(host, command, arg, proxy)
    except _TransportError as e:
        # Not shaped: a grep must not hide why there is no output.
        result = {"exit_code": 3, "output": str(e)}
        if e.unreachable:
            result["hint"] = _HINT_PROXY if proxy else _HINT_DIRECT
        return result
    result = _make_result(rc, output, cmd_name, *shaping, stderr=stderr)
    handled = len(output)
    del output, stderr
    _trim_memory(handled)
    return result


# The worker threads almost only wait for the network, so their number doesn't
# depend on the CPU count (asyncio's default pool has just CPUs + 4 threads: a few
# slow hosts would block every caller). gorpe_run_many has a pool of its own, so a
# large batch never delays the single calls of other users.
WORKER_THREADS = 64
BATCH_THREADS = 32
_executor = ThreadPoolExecutor(WORKER_THREADS, thread_name_prefix="gorpe")
_batch_executor = ThreadPoolExecutor(BATCH_THREADS, thread_name_prefix="gorpe-batch")


_HOST_RX = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]*")
_COMMAND_RX = re.compile(r"[A-Za-z0-9_]+")


def _check_host_syntax(host: str) -> dict | None:
    """Return a result dict if host isn't a plain hostname or IP, else None.

    The proxy hop sends "<host> <command> <arg>" as one string, so a space in the
    host would change the command and get past the access policy.
    """
    if _HOST_RX.fullmatch(host):
        return None
    return {"exit_code": 3, "output": f"invalid host name: {host!r}"}


def _check_command(command: str) -> dict | None:
    """Return a result dict if the command must not be passed on, else None.

    The name becomes the URL path, so only plain names are allowed. run_gorpe_proxy
    names its real target in the argument, where access_policy and hostname_filters
    don't look; gorpe_run_via_proxy does the same hop with those checks.
    """
    if not _COMMAND_RX.fullmatch(command):
        return {"exit_code": 3, "output": f"invalid command name: {command!r}"}
    if command == "run_gorpe_proxy":
        return {"exit_code": 3, "output": "run_gorpe_proxy can't be called directly, use gorpe_run_via_proxy"}
    return None


# --- gorpe_run_many: read-only commands only -------------------------------

MAX_BATCH_HOSTS = 300
MAX_BATCH_BYTES = 256 * 1024
# Largest answer per host. All BATCH_THREADS hosts can answer at the same time, so
# this bounds the memory of a batch (single calls have no limit).
MAX_BATCH_RESPONSE = 2 * 1024 * 1024
DEFAULT_BATCH_TIMEOUT = 60

# Generic commands that only read, whatever their argument is. Besides these, every
# check_* command is allowed without an argument, the way the monitoring runs it. With
# one, a check could be told to send data or write a file, so those need to be listed.
# Sites add their own with `read_only_commands`.
_READ_ONLY_COMMANDS = frozenset("""
    run_uptime run_free run_lscpu run_ps run_dmesg run_glances
    run_df run_df_wild run_lsblk run_iostat_wild run_vmstat_wild
    run_ip_addr run_ip_route run_iptables_list run_nft_list
    run_systemctl_list run_journalctl_unit_1h run_journalctl_wild
    run_ls_wild run_stat_wild run_cat_wild run_tail_wild run_grep_wild
    run_zgrep_wild run_ztail_wild run_bzgrep_wild run_bztail_wild
    check_journalctl_unit check_journalctl_instance_unit check_systemctl_status_unit
    check_systemd_service check_systemd_service_uptime check_service check_fail2ban_jail
    check_disk check_diskio check_network check_mount check_mount_ro check_linux_bonding
    check_ps check_procs check_lsof check_lsmod
""".split())
_site_read_only_commands: frozenset[str] = frozenset()

# journalctl options that change something (or write a file).
_JOURNALCTL_CHANGING = (
    "--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush", "--sync", "--relinquish-var",
    "--smart-relinquish-var", "--cursor-file", "--setup-keys", "--update-catalog",
)


def _never_batch(command: str) -> bool:
    """Commands that are refused even if the config lists them as read-only:
    puppet runs, and run_gorpe_proxy because it can start any other command."""
    return command.startswith("run_puppet_agent") or command == "run_gorpe_proxy"


def _parse_read_only_commands(entries) -> frozenset[str]:
    """Validate the read_only_commands config list (exact command names)."""
    names = set()
    for name in entries or []:
        if not _COMMAND_RX.fullmatch(str(name)) or _never_batch(str(name)):
            logger.warning("read_only_commands: ignoring %r", name)
        else:
            names.add(str(name))
    return frozenset(names)


def _check_read_only(command: str, arg: str) -> str | None:
    """Return None if gorpe_run_many may run the command, or the reason why not."""
    # The name becomes the URL path, so "check_w/../run_x" must not get through.
    if not _COMMAND_RX.fullmatch(command):
        return f"invalid command name: {command!r}"
    allowed = (
        command in _READ_ONLY_COMMANDS
        or command in _site_read_only_commands
        or (command.startswith("check_") and not arg.strip())
    )
    if not allowed or _never_batch(command):
        if command.startswith("check_"):
            return (f"gorpe_run_many accepts '{command}' only without an argument. "
                    "Use gorpe_run or gorpe_run_via_proxy for one host at a time.")
        return (f"'{command}' is not on the list of read-only commands for gorpe_run_many. "
                "Use gorpe_run or gorpe_run_via_proxy for one host at a time.")
    # Quotes and backslashes don't separate options, so drop them before looking.
    for token in re.sub(r"[\"'\\]", "", arg).split():
        option = token.split("=", 1)[0]
        if "journalctl" in command and option.startswith("--") and option not in ("--", "--cursor"):
            # getopt accepts abbreviations: --vac is --vacuum-...
            if any(changing.startswith(option) for changing in _JOURNALCTL_CHANGING):
                return f"option {option} is not allowed in gorpe_run_many: it can change the journal or write a file"
        if command.startswith("run_ss") and re.match(r"-[^-]*[KD]|--k|--di", option):
            return f"option {option} is not allowed in gorpe_run_many: it can close sockets or write a file"
    return None


def _fit_outputs(results: list[dict], max_bytes: int, keep: str) -> None:
    """Shorten the longest outputs until all of them together fit into max_bytes.

    Short outputs stay complete; only hosts above the common limit are cut.
    """
    left, limit = max_bytes, max_bytes
    sizes = sorted(len(r["output"].encode()) for r in results)
    for i, size in enumerate(sizes):
        limit = left // (len(sizes) - i)
        if size > limit:
            break
        left -= size
    else:
        return
    for r in results:
        raw = r["output"].encode()
        if len(raw) > limit:
            raw = raw[:limit] if keep == "start" else raw[len(raw) - limit:]
            r["output"] = raw.decode(errors="ignore")
            r["truncated"] = True


def _run_batch_host(host: str, command: str, arg: str | None, proxy: str | None, timeout: float,
                    shaping: tuple) -> tuple[dict, bool]:
    """Run the command on one host of a batch. Returns (result, unreachable) and
    never raises, so one bad host can't spoil the results of the others."""
    try:
        rc, output, stderr = _run(host, command, arg, proxy, timeout, MAX_BATCH_RESPONSE)
        shaped = _shape_output(output or "", *shaping)
    except _TransportError as e:
        return {"exit_code": 3, "output": str(e)}, e.unreachable
    except Exception as e:
        logger.exception("gorpe_run_many host=%s command=%s", host, command)
        return {"exit_code": 3, "output": f"error: {e}"}, False
    result = {"exit_code": rc, "output": shaped["output"]}
    if shaped["truncated"]:
        result["truncated"] = True
    if rc != 0 and stderr and not shaped["output"]:
        # The filters removed everything: still say why the command failed.
        result["stderr"] = stderr[-500:]
    handled = len(output)
    del output, stderr
    _trim_memory(handled)
    return result, False


mcp = FastMCP("gorpe-mcp")

# Built-in catalog of generic gorpe commands. Sites with their own command set
# replace it with `catalog` or `catalog_file` in config.yaml.
_COMMAND_CATALOG = """\
# Gorpe command catalog

Call gorpe_list_commands() whenever you are unsure which command to use.
Use gorpe_run() for direct access; gorpe_run_via_proxy() when the host is
behind a firewall (try direct first — only fall back to proxy on connection error).
Same read-only command on several hosts: one gorpe_run_many(hosts=[...]) call, which
runs them in parallel. Repeat it with monitoring_server=... for the "unreachable" hosts.

## Proxy routing (use gorpe_run_via_proxy monitoring_server=...)
  Set monitoring_server to the FQDN of any host that has port 5667 access to
  the target and has run_gorpe_proxy in its gorpe.yaml commands list.

## Intent → command mapping (start here)
  "is the host up / reachable"              → check_w
  "server health / quick overview"          → run_glances  (cpu,mem,swap,load,diskio,fs,network in one shot)
  "full health check"                       → check_linux  (the most comprehensive: covers load, mem, disk,
                                               swap, zombie procs, inode usage, NTP, and more in one call)
  "what services are running"               → run_systemctl_list
  "is <svc> running / status of <svc>"     → check_systemctl_status_unit  arg=<svc>
  "show logs / tail logs for <svc>"        → check_journalctl_unit  arg=<svc>
  "what is using disk"                      → run_df  then run_df_wild  arg=<mount>
  "disk usage check (nagios)"               → check_disk  arg="<warn_pct> <crit_pct>"
  "show network / what ports are open"      → check_listening_ports
  "run puppet"                              → run_puppet_agent
  "dry run puppet / noop"                   → run_puppet_agent_noop
  "show last puppet run result"             → check_journalctl_puppet + check_journalctl_puppet_agent (always both)
  "show kernel messages / dmesg"            → run_dmesg
  "read config file <path>"                 → run_stat_wild (size check first) then run_cat_wild  arg=<path>
  "I/O stats / disk I/O"                    → run_iostat_wild  arg="-xd 1 3"
  "ceph cluster health"                     → check_ceph_health
  "ceph OSD status"                         → check_ceph_osd
  "check TLS/SSL cert expiry"               → check_ssl_cert_wild  arg=<flags>
  "is puppet stale / when did puppet last run" → check_puppet

## Server health (nagios-style OK/WARN/CRIT checks)
  check_linux         — THE comprehensive Linux health check (load, mem, disk, swap, zombies, inodes, NTP, ...)
                        no arg; use this as the primary "is the server healthy" check
  check_w             — logged-in users; fastest liveness probe
  check_puppet        — time since last puppet run; WARN at 3700s, CRIT at 86400s
  check_reboot        — whether a reboot is pending (kernel update not yet applied)
  check_linux_bonding — network bonding state; arg=optional iface filter
  check_listening_ports — all listening sockets (ss -tulpn); no arg
  check_systemctl_status_unit — systemctl status <unit>; arg=unit name
  run_systemctl_list  — all systemd units (list-units --all)
  check_sssd          — SSSD/LDAP authentication daemon health
  check_chrony        — NTP sync status
  check_sockets       — custom socket count check

## Quick resource overview
  run_glances         — one-shot glances snapshot: cpu, mem, memswap, load, diskio, fs, network
                        the fastest way to see overall resource state at a glance; no arg
  run_glances_wild    — same but override plugin list; arg e.g. "cpu,diskio"
  run_uptime          — load average (uptime output)
  run_free            — free -h (RAM and swap)
  run_lscpu           — CPU topology and frequency info
  run_ps              — ps auxf (full process tree)
  run_dmesg           — dmesg -T (kernel ring buffer with timestamps)

## Disk & filesystem
  run_df              — df -h (all mounts)
  run_df_wild         — df with custom path or flags; arg e.g. "/var" or "-i" (inodes)
  run_lsblk           — block device tree
  check_disk          — nagios disk check; arg="<warn_pct> <crit_pct>"
  check_disk_wild     — nagios disk check with custom flags; arg=full check_disk flag string
  check_diskio        — disk I/O utilisation (nagios); arg=hostname

## I/O performance
  run_iostat_wild     — iostat with flags; arg e.g. "-xd 1 3" (3 samples, 1s apart, extended)
  run_vmstat_wild     — vmstat with flags; arg e.g. "1 3" (3 samples, 1s apart)

## Puppet operations
  run_puppet_agent            — full puppet run; exit 0=no-change 2=changes 4=failures 6=changes+failures
  run_puppet_agent_noop       — dry-run (--noop); same exit codes
  run_puppet_agent_wild       — puppet run with custom flags; arg=full flag string e.g. "--tags profile::foo"
  run_facter_wild             — facter with args; arg e.g. "networking.fqdn" or "-j"
  run_puppet_lookup_wild      — puppet lookup with args; arg e.g. "profile::foo::bar --node host.fqdn"

## Puppet log retrieval
  check_journalctl_puppet       — last 300 lines of puppet.service journal (daemon cgroup only)
  check_journalctl_puppet_agent — last 300 lines via -t puppet-agent; catches interactive runs invisible
                                  to check_journalctl_puppet. ALWAYS retrieve both when asked about puppet.
  check_puppet_debian           — EL-compatible puppet check for Debian hosts

## Journal / log access
  check_journalctl_unit         — last 300 lines of journalctl -u <unit>; arg=unit name
  check_journalctl_instance_unit — template/instance units e.g. ceph-mds@foo; arg="<template> <instance>"
  run_journalctl_unit_1h        — last 1 hour of a unit's journal (up to 500 lines); arg=unit name
  run_journalctl_wild           — journalctl with arbitrary flags; arg e.g. "-u postfix -n 200 --since '1 hour ago'"

## File reading & text processing
  Path restrictions for run_cat/tail/grep/awk/sed/z*/bz*: file must be absolute, no ..,
  within /etc/ /var/log/ /proc/ /run/ /sys/ /opt/ /usr/lib/systemd/ /lib/systemd/ /usr/share/
  Denied: /etc/shadow /etc/gshadow.
  CHECK SIZE FIRST with run_stat_wild before run_cat_wild on any log file.

  run_cat_wild   — cat a file; arg=absolute path
  run_tail_wild  — tail; arg e.g. "-n 200 /var/log/syslog"
  run_grep_wild  — grep; exit 1 = no matches (expected for debug use, not an alert)
  run_awk_wild   — awk on a file
  run_sed_wild   — sed (read-only; -i/--in-place blocked)

## Compressed log reading (same path restrictions as run_cat_wild)
  run_zgrep_wild  — zgrep inside .gz log; file path must be last arg
  run_ztail_wild  — zcat | tail on .gz log; use -n to bound output; file path must be last arg
  run_bzgrep_wild — bzgrep inside .bz2 log
  run_bztail_wild — bzcat | tail on .bz2 log

## Directory & file metadata (no path restrictions)
  run_ls_wild    — sudo ls with flags; arg e.g. "-la /etc/nginx/"
  run_stat_wild  — sudo stat; arg=path; use to check file size before run_cat_wild

## Networking
  run_ip_addr    — ip addr show (all interfaces)
  run_ip_route   — ip route show
  run_ip_wild    — any ip subcommand; arg e.g. "neigh show" or "link show eth0"
  run_ss_wild    — sudo ss with flags; arg e.g. "-tulpn" or "-tnp state established"
  run_iptables_list — iptables -L -n -v (empty on nft-only hosts)
  run_nft_list   — nft list ruleset
  check_tcp_wild        — TCP reachability check; arg="-H <host> -p <port>"
  check_tcp_wild_sudo   — same with sudo (run on monitoring server via proxy to test from monitoring VLAN)
  check_http_wild       — HTTP check; arg=full check_http flag string
  check_http_wild_sudo  — same with sudo
  check_bgp_state       — BGP session state (sudo)
  check_ifconfig_wild   — ifconfig-based interface check; arg=flags
  check_ip_wild         — ip-based interface check; arg=flags
  check_network         — network utilisation (nagios); arg=hostname

## Process checks
  check_procs           — process count check; arg="<warn> <crit> <process-pattern>"
  check_procs_wild      — check_procs with arbitrary flags; arg=full flag string
  check_ps              — process presence check; arg=process name

## TLS / certificate checks
  check_ssl_cert        — check_ssl_cert with sudo; arg=flags
  check_ssl_cert_wild   — check_ssl_cert with arbitrary flags; arg=full flag string

## Ceph cluster (run on ceph nodes or monitoring hosts with keyring access)
  check_ceph_health     — overall cluster health (excludes MDS_SLOW_REQUEST)
  check_ceph_mds_slow_request — MDS slow request check
  check_ceph_mon        — monitor health; arg=optional flags
  check_ceph_mgr        — manager health
  check_ceph_df         — cluster disk usage (WARN 70%, CRIT 85%)
  check_ceph_osd_df     — per-OSD disk usage
  check_ceph_osd        — OSD health; arg=optional flags
  check_ceph_mds        — MDS health; arg=optional flags
  check_ceph_read_balance — read balance; arg=optional flags
  run_ceph_wild         — read-only ceph CLI; arg e.g. "osd df" "pg stat" "health detail"
                          "osd tree" "fs status" "log last 50" "tell osd.0 dump_ops_in_flight"
  check_ceph_mounts     — ceph mount health; arg=optional flags
  check_nfs_onode       — NFS onode check (WARN at 90% disk)
  check_mtu_ceph        — all non-loopback, non-subinterface ifaces are MTU 9000

## DRBD
  check_drbd   — DRBD replication state
  check_drbd9  — DRBD9 replication state (newer kernel module)

## Database
  check_psql_tablesize     — PostgreSQL table size check
  check_postgres_wild      — check_postgres.pl with custom flags; arg=full flag string
  check_postgres_connections — PostgreSQL connection count; arg=threshold
  check_db_connection      — generic DB connectivity check (sudo); arg=flags

## Web / application servers
  check_apache        — Apache status check
  check_apache_port   — Apache on a specific port; arg=port number
  check_apache_wild   — Apache with custom flags; arg=full flag string
  check_http_proxy    — HTTP proxy check; arg=flags
  check_logstash      — Logstash queue health; arg=host
  check_elasticsearch — Elasticsearch cluster health; arg="<host> <node>"
  check_elasticsearch_wild — same with arbitrary flags

## Miscellaneous service checks
  check_haproxy         — HAProxy stats (sudo); arg=flags
  check_fail2ban_jail   — fail2ban jail status (sudo); arg=jail name
  check_mount           — mount point check; arg=path
  check_mount_ro        — read-only mount check; arg=path
  check_raid            — software RAID status (sudo)
  check_ipmi            — IPMI sensor status
  check_ipmi_sdr_ok     — IPMI SDR sensor OK check (sudo)
  check_idrac_status    — iDRAC hardware health
  check_kvm             — KVM virtualisation check (sudo)
  check_syncthing       — Syncthing replication status (sudo); arg=flags
  check_service         — systemd service check (sudo); arg=service name
  check_systemd_service — systemd service check; arg=service name
  check_systemd_service_uptime — service uptime check; arg=service name
  check_updates         — pending package updates
  check_yum             — YUM/RPM pending updates (EL)
  check_backup          — backup recency check (sudo)
  check_fileage         — file age check (sudo)
  check_file_age        — file age check; arg=flags
  check_lsof            — open file count per process (sudo); arg=process name
  check_lsmod           — kernel module presence; arg=module name
  check_connections     — TCP connection count check; arg=threshold
  check_lsi_raid        — LSI/MegaRAID RAID status (sudo); arg=flags
  check_prometheus      — Prometheus health
  check_prometheus_targets — Prometheus scrape target health
  check_icinga          — Icinga2 process health
  check_iptables        — iptables rule validation
  run_gorpe_proxy       — used internally by gorpe_run_via_proxy, can't be called directly
"""


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def gorpe_list_commands() -> str:
    """Return the full catalog of available gorpe commands with descriptions and usage guidance.

    Call this when you are unsure which gorpe command to use for a given task,
    or when the user asks about available commands or server health checks.
    Returns plain text with intent→command mappings, arg usage, and proxy routing info.
    """
    return _COMMAND_CATALOG


@mcp.tool()
async def gorpe_run(host: str, command: str, arg: str = "", grep: str = "", exclude: str = "",
                    head_lines: int = 0, tail_lines: int = 0, max_bytes: int = DEFAULT_MAX_BYTES,
                    keep: str = "end") -> dict:
    """Run a gorpe command on a remote host using the server's mTLS client certificate.

    Call gorpe_list_commands() first if you are unsure which command to use.
    host: FQDN or IP of the target host.
    command: gorpe command name — see gorpe_list_commands() for the full catalog.
      Common: run_puppet_agent, run_puppet_agent_noop, check_journalctl_puppet,
      check_journalctl_puppet_agent, check_journalctl_unit, check_systemctl_status_unit,
      check_listening_ports, check_w, run_df, run_free, run_ps, run_journalctl_wild,
      run_cat_wild, run_tail_wild, run_grep_wild, run_ls_wild, run_stat_wild,
      run_ss_wild, run_ip_addr, run_nft_list, run_dmesg.
    arg: argument for commands that take $ARG$ (e.g. unit name for check_journalctl_unit).
      Leave empty for arg-less commands.

    Output shaping (applied by gorpe-mcp after the command runs, in this order):
      grep: regex; keep only matching lines (Python re syntax, e.g. "error|warn").
        Use this instead of trying to pipe to grep — gorpe never runs a shell, and it rejects
        | ' " etc. in arg except for run_journalctl_wild/run_grep_wild/run_gorpe_proxy on
        gorpe > v2.4.0. A rejection names the offending character.
      exclude: regex; drop matching lines (e.g. "sudo\\[" to hide gorpe's own sudo audit lines).
      head_lines / tail_lines: keep only the first / last N lines (0 = all).
      max_bytes: cap on returned output (default 65536; 0 = unlimited).
      keep: "end" (default, keeps the newest log lines / puppet errors) or "start".

    Returns {"exit_code": N, "output": "...", "exit_meaning": "..." (puppet only),
      "truncated": bool, "total_lines": N, "total_bytes": N, "filter_error": "..." (bad regex only),
      "stderr": "..." (only when non-empty and the target gorpe is new enough; not via proxy)}.
      total_* describe the raw output before shaping. "output" is stdout+stderr interleaved;
      "stderr" repeats just the stderr part (unaffected by grep/head_lines/tail_lines).
    Exit code notes for run_puppet_agent:
      0 = no changes (catalog already applied)
      2 = changes applied successfully (NOT an error)
      4 = resource failures
      6 = changes applied AND failures
    exit_code 3 for any command = transport/connection error. If the host can't be reached
      within a few seconds, "hint" says what to try next.
    For the same read-only command on several hosts use gorpe_run_many.
    """
    user = _current_user.get()
    invalid = _check_host_syntax(host) or _check_command(command)
    if invalid:
        logger.warning("[%s] gorpe_run REFUSED host=%r command=%r: %s", user, host, command, invalid["output"])
        return invalid
    filtered = _check_hostname_filter(host)
    if filtered:
        logger.info("[%s] gorpe_run host=%s command=%s matches hostname filter", user, host, command)
        return filtered
    denied = _check_access(user, host)
    if denied:
        logger.warning("[%s] gorpe_run DENIED host=%s command=%s: %s", user, host, command, denied)
        return {"exit_code": 3, "output": denied}
    logger.info("[%s] gorpe_run host=%s command=%s arg=%r", user, host, command, arg or "")
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(_executor, functools.partial(
        _run_and_shape, host, command, arg or None, None, command, grep, exclude, head_lines, tail_lines, max_bytes, keep))
    rc = result["exit_code"]
    logger.info("[%s] gorpe_run host=%s command=%s -> exit %d", user, host, command, rc)
    return result


@mcp.tool()
async def gorpe_run_via_proxy(monitoring_server: str, target_host: str, command: str, arg: str = "",
                              grep: str = "", exclude: str = "", head_lines: int = 0, tail_lines: int = 0,
                              max_bytes: int = DEFAULT_MAX_BYTES, keep: str = "end") -> dict:
    """Run a gorpe command via a monitoring-server proxy (run_gorpe_proxy hop).

    Use when direct port 5667 access from this server to the target is blocked by a firewall.
    The request hops: this server → monitoring server gorpe → target gorpe.

    monitoring_server: FQDN of a host that has port 5667 access to the target and has
      run_gorpe_proxy in its gorpe.yaml commands list (see gorpe_list_commands for
      site-specific proxy routing).
    target_host: FQDN or IP of the actual target.
    command: gorpe command on the target (same options as gorpe_run).
    arg: optional argument for the target command.

    Output shaping (applied by gorpe-mcp after the command runs, in this order):
      grep: regex; keep only matching lines (Python re syntax, e.g. "error|warn").
        Use this instead of trying to pipe to grep — gorpe never runs a shell, and it rejects
        | ' " etc. in arg except for run_journalctl_wild/run_grep_wild/run_gorpe_proxy on
        gorpe > v2.4.0. A rejection names the offending character.
      exclude: regex; drop matching lines (e.g. "sudo\\[" to hide gorpe's own sudo audit lines).
      head_lines / tail_lines: keep only the first / last N lines (0 = all).
      max_bytes: cap on returned output (default 65536; 0 = unlimited).
      keep: "end" (default, keeps the newest log lines / puppet errors) or "start".

    Returns {"exit_code": N, "output": "...", "exit_meaning": "..." (puppet only),
      "truncated": bool, "total_lines": N, "total_bytes": N, "filter_error": "..." (bad regex only),
      "stderr": "..." (only when non-empty and the target gorpe is new enough; not via proxy)}.
      total_* describe the raw output before shaping. "output" is stdout+stderr interleaved;
      "stderr" repeats just the stderr part (unaffected by grep/head_lines/tail_lines).
    """
    user = _current_user.get()
    invalid = _check_host_syntax(target_host) or _check_host_syntax(monitoring_server) or _check_command(command)
    if invalid:
        logger.warning("[%s] gorpe_run_via_proxy REFUSED host=%r command=%r: %s",
                       user, target_host, command, invalid["output"])
        return invalid
    filtered = _check_hostname_filter(target_host)
    if filtered:
        logger.info("[%s] gorpe_run_via_proxy host=%s command=%s matches hostname filter", user, target_host, command)
        return filtered
    denied = _check_access(user, target_host)
    if denied:
        logger.warning("[%s] gorpe_run_via_proxy DENIED host=%s command=%s: %s", user, target_host, command, denied)
        return {"exit_code": 3, "output": denied}
    logger.info("[%s] gorpe_run_via_proxy proxy=%s host=%s command=%s arg=%r",
                user, monitoring_server, target_host, command, arg or "")
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(_executor, functools.partial(
        _run_and_shape, target_host, command, arg or None, monitoring_server, command, grep, exclude, head_lines, tail_lines, max_bytes, keep))
    rc = result["exit_code"]
    logger.info("[%s] gorpe_run_via_proxy proxy=%s host=%s command=%s -> exit %d",
                user, monitoring_server, target_host, command, rc)
    return result


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
async def gorpe_run_many(hosts: list[str], command: str, arg: str = "", monitoring_server: str = "",
                         grep: str = "", exclude: str = "", head_lines: int = 0, tail_lines: int = 0,
                         max_bytes: int = DEFAULT_MAX_BYTES, keep: str = "end",
                         timeout: int = DEFAULT_BATCH_TIMEOUT) -> dict:
    """Run one read-only gorpe command on many hosts in parallel.

    Use this instead of repeated gorpe_run calls whenever the same check is needed on
    more than one host. Only commands that don't change anything are accepted: every check_*
    without arg, the common ones with arg (check_journalctl_unit, check_systemctl_status_unit,
    check_disk, check_mount, check_ps, ...), the usual run_* readers (run_uptime, run_df, run_ip_addr,
    run_systemctl_list, run_journalctl_wild, run_cat_wild, run_grep_wild, run_ls_wild, ...)
    and those the site has added. Puppet runs are refused, noop included.

    hosts: list of FQDNs or IPs, at most 300; duplicates are ignored.
    command, arg: as for gorpe_run, the same for every host.
    monitoring_server: if set, reach all hosts through this server (see gorpe_run_via_proxy).
      Try without it first, then repeat the call with it for the hosts in "unreachable".
    grep, exclude, head_lines, tail_lines, keep: applied to each host's output, as for gorpe_run.
      Use them to keep the result small.
    max_bytes: limit for the output of all hosts together (default 65536). If it is exceeded,
      the longest outputs are cut and marked "truncated".
    timeout: seconds to wait for each host's answer (default 60, at most 620).

    Returns {"summary": {"hosts": N, "exit_codes": {"0": N, ...}},
      "unreachable": [hosts without a TCP connection] and "hint" (only if there are any),
      "results": {"<host>": {"exit_code": N, "output": "...", "truncated": true (only if cut),
        "stderr": "..." (only if the command failed and the filters left no output)}}}.
      An answer of more than 2 MiB from one host is an error; limit log queries with -n.
    A call that is refused as a whole returns {"exit_code": 3, "output": "<reason>"}.
    """
    user = _current_user.get()
    hosts = list(dict.fromkeys(h.strip() for h in hosts))
    refused = _check_read_only(command, arg)
    if not refused and not hosts:
        refused = "no hosts given"
    if not refused and len(hosts) > MAX_BATCH_HOSTS:
        refused = f"too many hosts: {len(hosts)}, at most {MAX_BATCH_HOSTS} per call"
    if not refused and monitoring_server and _check_host_syntax(monitoring_server):
        refused = f"invalid host name: {monitoring_server!r}"
    if not refused:
        try:
            re.compile(grep)
            re.compile(exclude)
        except re.error as e:
            refused = f"invalid regex: {e}"
    if refused:
        logger.warning("[%s] gorpe_run_many REFUSED command=%s hosts=%d: %s", user, command, len(hosts), refused)
        return {"exit_code": 3, "output": refused}

    total_bytes = min(max_bytes, MAX_BATCH_BYTES) if max_bytes > 0 else MAX_BATCH_BYTES
    timeout = max(1, min(timeout, READ_TIMEOUT))
    shaping = (grep, exclude, head_lines, tail_lines, total_bytes, keep)
    loop = asyncio.get_running_loop()
    logger.info("[%s] gorpe_run_many hosts=%d proxy=%s command=%s arg=%r",
                user, len(hosts), monitoring_server or "-", command, arg)

    async def run_one(host: str) -> tuple[dict, bool]:
        rejected = _check_host_syntax(host) or _check_hostname_filter(host)
        denied = None if rejected else _check_access(user, host)
        if denied:
            rejected = {"exit_code": 3, "output": denied}
        if rejected:
            logger.warning("[%s] gorpe_run_many DENIED host=%r command=%s: %s", user, host, command, rejected["output"])
            return rejected, False
        result, unreachable = await loop.run_in_executor(
            _batch_executor, _run_batch_host, host, command, arg or None, monitoring_server or None, timeout, shaping)
        logger.info("[%s] gorpe_run_many host=%s command=%s arg=%r -> exit %d",
                    user, host, command, arg, result["exit_code"])
        return result, unreachable

    outcomes = await asyncio.gather(*(run_one(h) for h in hosts))
    results = [result for result, _ in outcomes]
    _fit_outputs(results, total_bytes, keep)

    exit_codes: dict[str, int] = {}
    for r in results:
        code = str(r["exit_code"])
        exit_codes[code] = exit_codes.get(code, 0) + 1
    answer: dict = {"summary": {"hosts": len(hosts), "exit_codes": exit_codes}}
    unreachable = [h for h, (_, u) in zip(hosts, outcomes) if u]
    if unreachable:
        answer["unreachable"] = unreachable
        answer["hint"] = _HINT_PROXY if monitoring_server else _HINT_DIRECT
    answer["results"] = dict(zip(hosts, results))
    return answer


def _load_catalog(config: dict, default: str) -> str:
    """Return the command catalog: `catalog` (inline text) or `catalog_file`
    from the config, else the built-in generic catalog."""
    if config.get("catalog"):
        logger.info("using command catalog from config")
        return config["catalog"]
    path = config.get("catalog_file")
    if path:
        try:
            with open(path) as f:
                logger.info("using command catalog: %s", path)
                return f.read()
        except OSError as e:
            logger.warning("catalog_file %s not readable (%s), using built-in catalog", path, e)
    return default


def _apply_tuning(config: dict) -> None:
    """Set the timeout, thread pools and extra read-only commands from the config."""
    global _connect_timeout, _executor, _batch_executor, _site_read_only_commands
    _connect_timeout = float(config.get("connect_timeout", _connect_timeout))
    _executor = ThreadPoolExecutor(int(config.get("worker_threads", WORKER_THREADS)), thread_name_prefix="gorpe")
    _batch_executor = ThreadPoolExecutor(
        int(config.get("batch_threads", BATCH_THREADS)), thread_name_prefix="gorpe-batch")
    _site_read_only_commands = _parse_read_only_commands(config.get("read_only_commands"))


def main():
    parser = argparse.ArgumentParser(description="Gorpe MCP server")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--transport", default="streamable-http")
    parser.add_argument("--port", type=int, default=8083)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    config = _load_config(args.config)

    global _cert, _key, _ca, _access_policy, _hostname_filters, _COMMAND_CATALOG
    _cert, _key, _ca = _resolve_paths(config)
    _COMMAND_CATALOG = _load_catalog(config, _COMMAND_CATALOG)
    _access_policy = {
        user: entry["allowed_hosts"]
        for user, entry in config.get("access_policy", {}).items()
    }
    _hostname_filters = _parse_hostname_filters(config.get("hostname_filters"))
    _apply_tuning(config)
    _limit_malloc_heaps()
    if _access_policy:
        for user, patterns in _access_policy.items():
            logger.info("access policy: %s restricted to %s", user, ", ".join(patterns))

    for path, label in [(_cert, "cert"), (_key, "key"), (_ca, "ca")]:
        if not os.path.exists(path):
            logger.warning("%s path not found: %s", label, path)
        else:
            logger.info("using %s: %s", label, path)

    host = config.get("host", args.host)
    port = config.get("port", args.port)

    app = _ClientLogMiddleware(mcp.streamable_http_app())
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
