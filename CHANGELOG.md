# Changelog

All notable changes to this project will be documented in this file.

## [v0.4.0] - 2026-12-30

### Added

- **`gorpe_run_many`**: run one read-only command on up to 300 hosts in parallel. Returns a summary, the result of every host and the list of unreachable hosts, which can be retried with `monitoring_server`. Only commands from an allowlist are accepted; puppet runs and `run_gorpe_proxy` are always refused.
- Config keys `connect_timeout`, `worker_threads`, `batch_threads` and `read_only_commands`.
- `hint` in the result when a host can't be reached, pointing to the monitoring server.
- `readOnlyHint` annotation for `gorpe_run_many` and `gorpe_list_commands`.

### Changed

- **Unreachable hosts fail after 5 s** (`connect_timeout`) instead of about 2 minutes. The TLS handshake is limited to 20 s, the command itself still to 620 s.
- Up to 64 calls run at the same time, independent of the CPU count. Before, it was CPUs + 4, so a few hanging hosts blocked all callers.
- An answer of more than 64 MiB (2 MiB per host in `gorpe_run_many`) is reported as an error instead of being loaded into memory.
- Transport errors are returned without `truncated`, `total_lines` and `total_bytes`, and `grep` no longer hides them.
- Requires `mcp` 1.22 or newer: older versions fail to import with current pydantic releases.

### Fixed

- Host names with spaces or other invalid characters are rejected. With `gorpe_run_via_proxy` they could change the command and get past `access_policy`.
- **Access policy bypass:** `run_gorpe_proxy` can no longer be called directly. It names its real target in the argument, which `access_policy` and `hostname_filters` don't check. Use `gorpe_run_via_proxy`. Command names with characters other than letters, digits and `_` are rejected.
- **Memory use:** large outputs left hundreds of MB allocated for good, because glibc keeps a separate malloc heap for each thread. The threads now share two heaps, and freed memory goes back to the system after large outputs.
- An unreadable client certificate is reported as a result instead of an exception.

## [v0.3.0] - 2026-11-17

### Added

- **`hostname_filters`** config option: hosts matching a glob pattern (e.g. `*foo*.domain.tld`) return `matches hostname filter` plus a custom `info` message immediately, without any network call. Applies to the target host of `gorpe_run` and `gorpe_run_via_proxy` and is checked before `access_policy`.
- Unit tests for the hostname filter (`tests/test_hostname_filter.py`).

## [v0.2.0] - 2026-11-11

### Added

- **Output shaping** for `gorpe_run` and `gorpe_run_via_proxy`: `grep`, `exclude`, `head_lines`, `tail_lines`, `max_bytes` (default 64 KiB) and `keep`, applied after the command ran. The result reports `truncated`, `total_lines`, `total_bytes` and, for an invalid regex, `filter_error`.
- **Separate `stderr`** in the result when the target gorpe sends stdout and stderr separately (JSON mode).
- **Site-specific command catalog**: `catalog` (inline) or `catalog_file` in `config.yaml` replaces the built-in catalog returned by `gorpe_list_commands()`.

### Changed

- Tools return a plain object instead of a JSON-encoded string, so callers no longer get JSON inside a string.

### Fixed

- `pyproject.toml` uses the `setuptools.build_meta` backend; the previous `setuptools.backends.legacy:build` doesn't exist, so the package couldn't be built or installed.
- Pin `mcp<2.0`: mcp 2.0 removed `FastMCP`.

## [v0.1.0] - 2026-09-18

### Added

- Initial release: `gorpe_run`, `gorpe_run_via_proxy` and `gorpe_list_commands` over mTLS HTTPS, per-user `access_policy`, caller logging behind a reverse proxy.
