import asyncio
import threading
import time

import pytest

import server


def _many(*args, **kwargs):
    return asyncio.run(server.gorpe_run_many(*args, **kwargs))


@pytest.fixture
def calls(monkeypatch):
    """Replace the network with a recorder that answers with the host name."""
    seen = []

    def fake(host, port, command, arg, read_timeout=0, max_response=None):
        seen.append((host, command, arg, read_timeout))
        if host.startswith("down"):
            raise server._TransportError(f"no TCP connection to {host}", unreachable=True)
        if host.startswith("broken"):
            raise RuntimeError("boom")
        return (1 if host.startswith("warn") else 0), f"{host} ok\nsecond line", ""

    monkeypatch.setattr(server, "_gorpe_request", fake)
    return seen


def test_real_requests(gorpe):
    out = _many(["127.0.0.1", "localhost"], "run_df_wild", "/var")
    assert out == {
        "summary": {"hosts": 2, "exit_codes": {"0": 2}},
        "results": {h: {"exit_code": 0, "output": "run_df_wild|/var"} for h in ("127.0.0.1", "localhost")},
    }


def test_one_bad_host_does_not_affect_the_others(calls):
    out = _many(["ok1", "down1", "broken1", "warn1", "ok1", " ok2 "], "check_w")
    assert list(out["results"]) == ["ok1", "down1", "broken1", "warn1", "ok2"]
    assert out["summary"] == {"hosts": 5, "exit_codes": {"0": 2, "3": 2, "1": 1}}
    assert out["unreachable"] == ["down1"]
    assert out["hint"] == server._HINT_DIRECT
    assert out["results"]["broken1"]["output"] == "error: boom"
    assert len(calls) == 5


def test_via_monitoring_server(calls):
    _many(["web01"], "run_df_wild", "/var", monitoring_server="mon", timeout=7)
    assert calls == [("mon", "run_gorpe_proxy", "web01 run_df_wild /var", 7)]


def test_unreachable_monitoring_server(calls):
    assert _many(["web01"], "check_w", monitoring_server="down-mon")["hint"] == server._HINT_PROXY


def test_timeout_is_limited(calls):
    _many(["a"], "check_w", timeout=99999)
    _many(["a"], "check_w", timeout=0)
    assert [c[3] for c in calls] == [server.READ_TIMEOUT, 1]


@pytest.mark.parametrize("command", [
    "run_puppet_agent", "run_puppet_agent_noop", "run_puppet_agent_wild", "run_gorpe_proxy", "run_facter_wild",
    "run_unknown", "check_w/../run_puppet_agent", "check_w?x", "check w", "",
])
def test_commands_that_are_not_read_only_are_refused(calls, command):
    out = _many(["a"], command)
    assert out["exit_code"] == 3 and "results" not in out
    assert calls == []


@pytest.mark.parametrize("command", ["check_w", "check_linux", "run_ip_addr", "run_journalctl_wild", "run_cat_wild"])
def test_read_only_commands_are_accepted(calls, command):
    assert _many(["a"], command)["summary"]["exit_codes"] == {"0": 1}


def test_site_commands_can_be_added_but_not_puppet_or_proxy(calls, monkeypatch):
    assert _many(["a"], "run_site_info")["exit_code"] == 3
    monkeypatch.setattr(server, "_site_read_only_commands", server._parse_read_only_commands(
        ["run_site_info", "run_puppet_agent_noop", "run_gorpe_proxy", "run_*", 5]))
    assert server._site_read_only_commands == {"run_site_info", "5"}
    assert _many(["a"], "run_site_info")["summary"]["hosts"] == 1
    assert _many(["a"], "run_gorpe_proxy", "b run_puppet_agent")["exit_code"] == 3


@pytest.mark.parametrize("command", ["check_http_wild", "check_http_wild_sudo", "check_ssl_cert", "check_unknown"])
def test_unlisted_checks_are_only_accepted_without_an_argument(calls, command):
    assert "only without an argument" in _many(["a"], command, "-H example.com -P data")["output"]
    assert calls == []
    assert _many(["a"], command, " ")["summary"]["exit_codes"] == {"0": 1}


def test_listed_checks_are_accepted_with_an_argument(calls):
    assert _many(["a"], "check_systemctl_status_unit", "nginx")["summary"]["exit_codes"] == {"0": 1}


def test_too_large_answer_is_an_error_for_that_host_only(gorpe, monkeypatch):
    monkeypatch.setattr(server, "MAX_BATCH_RESPONSE", 200)
    ok = _many(["127.0.0.1"], "run_df_wild", "/var")["results"]["127.0.0.1"]
    assert ok["exit_code"] == 0
    out = _many(["127.0.0.1"], "run_df_wild", "x" * 300)
    assert "larger than" in out["results"]["127.0.0.1"]["output"] and "unreachable" not in out
    assert asyncio.run(server.gorpe_run("127.0.0.1", "run_df_wild", "x" * 300))["exit_code"] == 0


def test_failure_reason_survives_the_filters(monkeypatch):
    monkeypatch.setattr(server, "_gorpe_request", lambda *a: (2, "no such file", "no such file"))
    assert _many(["a"], "run_cat_wild", "/etc/x", grep="nomatch")["results"]["a"] == {
        "exit_code": 2, "output": "", "stderr": "no such file"}
    assert "stderr" not in _many(["a"], "run_cat_wild", "/etc/x")["results"]["a"]


@pytest.mark.parametrize("command,arg", [
    ("run_journalctl_wild", "--vacuum-size=1M"),
    ("run_journalctl_wild", "-u nginx --vac'uum'-time=1s"),
    ("run_journalctl_wild", "--vacuum-t 1s"),
    ("run_journalctl_wild", "--rotate"),
    ("run_journalctl_wild", "--cursor-file=/etc/x"),
    ("check_journalctl_unit", "nginx --rot"),
    ("run_journalctl_unit_1h", "nginx --flush"),
])
def test_journalctl_options_that_change_something_are_refused(calls, command, arg):
    assert "not allowed" in _many(["a"], command, arg)["output"]
    assert calls == []


@pytest.mark.parametrize("arg", [
    "-u nginx -n 100 --since '1 hour ago'", "-b -r --no-pager -o short-iso", "--unit=ssh --until=-5min",
    "--reverse --field=_SYSTEMD_UNIT", "--cursor=abc --file=/var/log/journal/x", "-g 'a|--'",
])
def test_normal_journalctl_options_are_accepted(calls, arg):
    assert "results" in _many(["a"], "run_journalctl_wild", arg)


@pytest.mark.parametrize("arg,allowed", [("-tulpn", True), ("-tnp state established", True), ("-K dst 192.0.2.1", False),
                                         ("-tK", False), ("--kill", False), ("-tD /etc/x", False), ("--diag=/etc/x", False)])
def test_ss_kill_is_refused_even_if_the_site_allows_ss(calls, monkeypatch, arg, allowed):
    monkeypatch.setattr(server, "_site_read_only_commands", frozenset({"run_ss_wild"}))
    assert ("results" in _many(["a"], "run_ss_wild", arg)) is allowed


def test_batch_limits(calls):
    assert "no hosts" in _many([], "check_w")["output"]
    assert "too many" in _many([f"h{i}" for i in range(server.MAX_BATCH_HOSTS + 1)], "check_w")["output"]
    assert "invalid regex" in _many(["a"], "check_w", grep="(")["output"]
    assert "invalid host" in _many(["a"], "check_w", monitoring_server="mon run_x")["output"]
    assert calls == []


def test_policy_filter_and_host_syntax_apply_per_host(calls, monkeypatch):
    monkeypatch.setattr(server, "_access_policy", {"alice": ["*.example.com"]})
    monkeypatch.setattr(server, "_hostname_filters", [("nogorpe*", "no daemon there")])
    token = server._current_user.set("alice")
    try:
        out = _many(["web01.example.com", "db.example.net", "nogorpe.example.com",
                     "db.example.net run_puppet_agent .example.com"], "check_w", monitoring_server="mon")
    finally:
        server._current_user.reset(token)
    results = list(out["results"].values())
    assert results[0]["exit_code"] == 0
    assert "Access denied" in results[1]["output"]
    assert results[2] == {"exit_code": 3, "output": "matches hostname filter", "info": "no daemon there"}
    assert "invalid host name" in results[3]["output"]
    assert "unreachable" not in out
    assert [c[2] for c in calls] == ["web01.example.com check_w"]


def test_every_host_is_logged_with_the_user(calls, caplog):
    caplog.set_level("INFO", logger="gorpe-mcp")
    token = server._current_user.set("alice")
    try:
        _many(["a", "b"], "run_df_wild", "/var")
    finally:
        server._current_user.reset(token)
    for host in "ab":
        assert f"[alice] gorpe_run_many host={host} command=run_df_wild arg='/var' -> exit 0" in caplog.messages


def test_shaping_applies_per_host(calls):
    out = _many(["a", "b"], "check_w", grep="second")
    assert {r["output"] for r in out["results"].values()} == {"second line"}


def test_total_output_is_limited_and_short_outputs_stay_complete(monkeypatch):
    monkeypatch.setattr(server, "_gorpe_request",
                        lambda host, *a: (0, "x" * 50 + host if host != "big" else "y" * 100_000 + "END", ""))
    hosts = [f"h{i}" for i in range(10)] + ["big"]
    out = _many(hosts, "run_ps", max_bytes=2000)["results"]
    assert sum(len(r["output"]) for r in out.values()) <= 2000
    assert all(out[h] == {"exit_code": 0, "output": "x" * 50 + h} for h in hosts[:-1])
    assert out["big"]["truncated"] and out["big"]["output"].endswith("END")
    assert len(out["big"]["output"]) > 1400
    assert _many(["big"], "run_ps", max_bytes=10, keep="start")["results"]["big"]["output"] == "y" * 10
    tiny = _many(hosts, "run_ps", max_bytes=5)["results"]
    assert len(tiny) == 11 and all(r["exit_code"] == 0 and r["output"] == "" for r in tiny.values())


def test_hosts_run_in_parallel(monkeypatch):
    def slow(*args):
        time.sleep(0.3)
        return 0, "", ""

    monkeypatch.setattr(server, "_gorpe_request", slow)
    start = time.monotonic()
    _many([f"h{i}" for i in range(server.BATCH_THREADS)], "check_w")
    assert time.monotonic() - start < 2


def test_a_full_batch_does_not_delay_single_calls(monkeypatch):
    release = threading.Event()

    def fake(host, *args):
        if host.startswith("slow"):
            release.wait(10)
        return 0, host, ""

    monkeypatch.setattr(server, "_gorpe_request", fake)

    async def scenario():
        batch = asyncio.create_task(server.gorpe_run_many([f"slow{i}" for i in range(300)], "check_w"))
        await asyncio.sleep(0.1)
        try:
            return await asyncio.wait_for(server.gorpe_run("fast", "check_w"), 3)
        finally:
            release.set()
            await batch

    assert asyncio.run(scenario())["output"] == "fast"


def test_only_tools_that_change_nothing_are_marked_read_only():
    tools = {t.name: bool(t.annotations and t.annotations.readOnlyHint) for t in asyncio.run(server.mcp.list_tools())}
    assert tools == {"gorpe_list_commands": True, "gorpe_run_many": True,
                     "gorpe_run": False, "gorpe_run_via_proxy": False}


def test_tuning_from_config(monkeypatch):
    for name in ("_connect_timeout", "_executor", "_batch_executor", "_site_read_only_commands"):
        monkeypatch.setattr(server, name, getattr(server, name))
    server._apply_tuning({"connect_timeout": 2, "worker_threads": 7, "batch_threads": 3,
                          "read_only_commands": ["run_site_info"]})
    assert server._connect_timeout == 2
    assert (server._executor._max_workers, server._batch_executor._max_workers) == (7, 3)
    assert server._site_read_only_commands == {"run_site_info"}
    server._apply_tuning({})
    assert (server._executor._max_workers, server._batch_executor._max_workers) == (64, 32)
    assert server._site_read_only_commands == frozenset()
