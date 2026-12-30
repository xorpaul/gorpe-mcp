# gorpe-mcp — Claude Code instructions

## What this is

A FastMCP server (`streamable-http` transport) that talks to [gorpe](https://github.com/xorpaul/gorpe) daemons over mTLS HTTPS, so MCP clients can trigger puppet runs, tail journals and run ad-hoc checks on fleet hosts. Tools: `gorpe_run` (direct), `gorpe_run_via_proxy` (via a `run_gorpe_proxy` hop when a firewall blocks direct access) `gorpe_run_many` (one read-only command on many hosts in parallel) and `gorpe_list_commands` (command catalog). All gorpe calls use the MCP server's own client cert, not the caller's.

## Repository layout

- `server.py` — the entire server (FastMCP, tools, config loading, main)
- `pyproject.toml` — package config; registers the `gorpe-mcp` console script pointing at `server:main`
- `config.example.yaml` — annotated example; copy to `config.yaml` to run locally
- `requirements.txt` — mirrors `pyproject.toml` dependencies
- `CHANGELOG.md` — Keep a Changelog; add entries under `[Unreleased]`

No sub-packages. `py-modules = ["server"]` in pyproject.toml covers the flat layout.

## Public repository

This repo is public. Use generic examples only (`web01.example.com`, `alice`), never real hostnames, usernames, internal URLs or site-specific command names. Site-specific command sets belong in the deployment's `catalog` / `catalog_file` config, not in the built-in `_COMMAND_CATALOG`.

## Adding or changing tools

All tools live directly in `server.py`. The pattern:

```python
@mcp.tool()
async def my_tool(host: str, command: str, arg: str = "") -> dict:
    """Docstring is what the MCP client sees as the tool description — keep it precise."""
    return await asyncio.get_running_loop().run_in_executor(
        _executor, functools.partial(_run_and_shape, host, command, arg or None, None, command))
```

`_run()` makes the mTLS request to the gorpe daemon. `_make_result()` returns a plain dict (FastMCP serialises it — don't `json.dumps` it yourself, or callers get JSON inside a string), adds `exit_meaning` for commands in `_PUPPET_CMDS`, and applies the output shaping (`grep`, `exclude`, `head_lines`, `tail_lines`, `max_bytes` default 64 KiB, `keep`) via `_shape_output()`. Add a command to `_PUPPET_CMDS` if it uses puppet's `--detailed-exitcodes` semantics.

Rules for new tools:

- Pass `_executor` (or `_batch_executor` for multi-host work) to `run_in_executor`, never `None`: asyncio's default pool only has CPUs + 4 threads, so a few slow hosts would block all callers.
- Check every host with `_check_host_syntax()`, `_check_hostname_filter()` and `_check_access()`, and the command with `_check_command()` (or `_check_read_only()`).
- Call `_trim_memory()` after handling an output, once nothing refers to it any more. Without it and `_limit_malloc_heaps()`, more threads mean more memory that is never given back.
- `_gorpe_request()` raises `_TransportError` when there is no usable response; turn it into a result with `exit_code` 3.
- Set `readOnlyHint` only if the server enforces it. `gorpe_run_many` does that with `_check_read_only()`: an allowlist, because a denylist would miss site-specific commands. `check_*` commands outside the list are accepted only without an argument. Before adding a command to `_READ_ONLY_COMMANDS`, check that no argument makes it change something.

## Tests

`python -m pytest` (needs `pytest` and the `openssl` command). `tests/conftest.py` has a small TLS gorpe daemon for tests with real connections.

## Command catalog

`_COMMAND_CATALOG` is a curated, human-readable description of generic gorpe commands with an intent → command mapping at the top — not a raw dump of a gorpe.yaml. Keep that structure when editing it. `catalog` (inline) or `catalog_file` in the config replaces it at startup (`_load_catalog()`).
