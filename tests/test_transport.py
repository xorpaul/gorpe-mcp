import asyncio
import socket
import threading
import time

import pytest

import server


def _run(*args, **kwargs):
    return asyncio.run(server.gorpe_run(*args, **kwargs))


def _tcp_timeout(*args, **kwargs):
    raise TimeoutError("timed out")


def test_request_and_arg(gorpe):
    assert _run("127.0.0.1", "check_w")["output"] == "check_w|"
    assert _run("127.0.0.1", "run_df_wild", "/var -h")["output"] == "run_df_wild|/var -h"


def test_legacy_text_protocol(gorpe):
    out = _run("127.0.0.1", "check_legacy")
    assert (out["exit_code"], out["output"]) == (1, "legacy output")


def test_connect_timeout_does_not_limit_the_command(gorpe, monkeypatch):
    monkeypatch.setattr(server, "_connect_timeout", 0.2)
    monkeypatch.setattr(server, "TLS_TIMEOUT", 0.5)
    assert _run("127.0.0.1", "check_slow", "1.0")["exit_code"] == 0


def test_connect_timeout_is_passed_to_the_socket(monkeypatch, client_cert):
    seen = {}

    def fake(address, timeout):
        seen.update(address=address, timeout=timeout)
        raise TimeoutError

    monkeypatch.setattr(server, "_cert", client_cert[0])
    monkeypatch.setattr(server, "_key", client_cert[1])
    monkeypatch.setattr(socket, "create_connection", fake)
    out = _run("web01.example.com", "check_w")
    assert seen == {"address": ("web01.example.com", 5667), "timeout": 5}
    assert out["exit_code"] == 3
    assert "within 5s" in out["output"]
    assert out["hint"] == server._HINT_DIRECT


def test_timeout_via_proxy_blames_the_monitoring_server(monkeypatch, client_cert):
    monkeypatch.setattr(server, "_cert", client_cert[0])
    monkeypatch.setattr(server, "_key", client_cert[1])
    monkeypatch.setattr(socket, "create_connection", _tcp_timeout)
    out = asyncio.run(server.gorpe_run_via_proxy("mon.example.com", "web01.example.com", "check_w"))
    assert "mon.example.com" in out["output"]
    assert out["hint"] == server._HINT_PROXY


def test_refused_connection_has_a_hint(silent_port):
    silent_port.close()
    out = _run("127.0.0.1", "check_w")
    assert out["exit_code"] == 3 and "refused" in out["output"] and "hint" in out


def test_unknown_host_has_no_proxy_hint(monkeypatch, client_cert):
    def fail(*args, **kwargs):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(server, "_cert", client_cert[0])
    monkeypatch.setattr(server, "_key", client_cert[1])
    monkeypatch.setattr(socket, "create_connection", fail)
    out = _run("nope.example.com", "check_w")
    assert "cannot resolve nope.example.com" in out["output"] and "hint" not in out


def test_hanging_tls_handshake_gives_up(silent_port, monkeypatch):
    monkeypatch.setattr(server, "TLS_TIMEOUT", 0.3)
    start = time.monotonic()
    out = _run("127.0.0.1", "check_w")
    assert time.monotonic() - start < 3
    assert "TLS handshake" in out["output"] and "hint" not in out


def test_read_timeout_says_the_command_may_still_run(gorpe):
    with pytest.raises(server._TransportError, match="may still be running") as e:
        server._gorpe_request("127.0.0.1", server.GORPE_PORT, "check_slow", "2", read_timeout=0.3)
    assert not e.value.unreachable


def test_missing_client_cert_and_bad_answer_are_reported(gorpe, monkeypatch):
    assert _run("127.0.0.1", "check_garbage")["output"].startswith("error:")
    monkeypatch.setattr(server, "_cert", "/nonexistent.pem")
    assert "client certificate" in _run("127.0.0.1", "check_w")["output"]


def test_grep_does_not_hide_a_connection_error(silent_port):
    silent_port.close()
    assert "refused" in _run("127.0.0.1", "run_ps", grep="nginx")["output"]


@pytest.mark.parametrize("host", ["web01.example.com run_puppet_agent x.example.com", "", "-H", "a/b", "a\nb"])
def test_host_that_is_not_a_plain_name_is_rejected(monkeypatch, host):
    def no_network(*args, **kwargs):
        raise AssertionError("network call must not happen")

    monkeypatch.setattr(server, "_gorpe_request", no_network)
    assert "invalid host name" in _run(host, "check_w")["output"]
    assert "invalid host name" in asyncio.run(
        server.gorpe_run_via_proxy("mon.example.com", host, "check_w"))["output"]


def test_more_hanging_calls_than_cpus_do_not_block_others(monkeypatch):
    release = threading.Event()

    def fake(host, port, command, arg, read_timeout=0, max_response=None):
        if host.startswith("slow"):
            release.wait(10)
        return 0, host, ""

    monkeypatch.setattr(server, "_gorpe_request", fake)

    async def scenario():
        slow = [asyncio.create_task(server.gorpe_run(f"slow{i}", "check_w")) for i in range(server.WORKER_THREADS - 1)]
        await asyncio.sleep(0.1)
        try:
            return await asyncio.wait_for(server.gorpe_run("fast", "check_w"), 3)
        finally:
            release.set()
            await asyncio.gather(*slow)

    assert asyncio.run(scenario())["output"] == "fast"


@pytest.mark.parametrize("command", ["run_gorpe_proxy", "x/../run_gorpe_proxy", "run_gorpe_proxy?a=b", "check w", ""])
def test_proxy_command_and_odd_names_are_refused(monkeypatch, command):
    def no_network(*args, **kwargs):
        raise AssertionError("network call must not happen")

    monkeypatch.setattr(server, "_gorpe_request", no_network)
    for out in (_run("mon.example.com", command, "db01.example.com run_puppet_agent"),
                asyncio.run(server.gorpe_run_via_proxy("mon.example.com", "web01.example.com", command, "db01 check_w"))):
        assert out["exit_code"] == 3 and ("directly" in out["output"] or "invalid command" in out["output"])


def test_via_proxy_still_works(monkeypatch):
    seen = []
    monkeypatch.setattr(server, "_gorpe_request", lambda *a: seen.append(a[:4]) or (0, "ok", ""))
    assert asyncio.run(server.gorpe_run_via_proxy("mon", "web01", "run_df_wild", "/var"))["output"] == "ok"
    assert seen == [("mon", 5667, "run_gorpe_proxy", "web01 run_df_wild /var")]


def test_too_large_answer_is_an_error(gorpe, monkeypatch):
    with pytest.raises(server._TransportError, match="larger than"):
        server._gorpe_request("127.0.0.1", server.GORPE_PORT, "run_df_wild", "x" * 300, max_response=200)


def test_memory_is_trimmed_after_large_outputs_only(monkeypatch):
    class Libc:
        trims = 0

        def malloc_trim(self, pad):
            self.trims += 1

    libc = Libc()
    monkeypatch.setattr(server, "_libc", libc)
    size = 10
    monkeypatch.setattr(server, "_gorpe_request", lambda *a: (0, "x" * size, ""))
    _run("web01", "run_ps")
    assert libc.trims == 0
    size = server.TRIM_ABOVE + 1
    assert _run("web01", "run_ps")["truncated"]
    asyncio.run(server.gorpe_run_many(["web01"], "run_ps"))
    assert libc.trims == 2


def test_malloc_setup_without_glibc(monkeypatch):
    monkeypatch.setattr(server, "_libc", None)
    monkeypatch.setattr(server.ctypes, "CDLL", lambda name: object())
    server._limit_malloc_heaps()
    assert server._libc is None
    server._trim_memory(10**9)
