"""Comprehensive v97 Test Suite — Aether Multi-Instance Pool, Reverse Proxy->Aether Cleaner, --exit-loc & Standalone Aether Direct VPN:
1) aether_core: normalize_aether_exit_loc / is_valid_aether_exit_loc, AetherConfig --exit-loc & --stats CLI/env, live_stats log parsing
2) aether_pool: LocalTcpPoolBalancer real multi-backend load-balancing + automatic failover on dead slot, reverse config builders
3) vpn_client: Iran-direct & ad-block CSV builders + standalone connect_aether_direct() with mock aether binary & clean disconnect
4) Live WebDashboardServer: /api/bootstrap, /api/aether/pool/status, /api/aether/pool/use-as-upstream, /api/aether/reverse/status & settings round-trip
5) web/index.html & config.py: v97 version parity, minimal v97 UI controls, BOOL_KEYS/VAL_KEYS & 0 duplicate HTML IDs
"""
from __future__ import annotations

import asyncio
import collections
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import ENGINE_USER_AGENT, ENGINE_VERSION
from utils import json_compat as orjson
from utils.aether_core import (
    AetherConfig,
    AetherProcessManager,
    is_valid_aether_exit_loc,
    normalize_aether_exit_loc,
)
from utils.aether_pool import (
    AetherPoolConfig,
    LocalTcpPoolBalancer,
    _PoolBackendSlot,
    build_reverse_aether_config,
    build_reverse_underlay_xray_config,
)
from utils.settings_store import SettingsStore
from utils.vpn_client import (
    DeviceVpnClientManager,
    VpnClientConfig,
    build_aether_ad_block_route_csv,
    build_aether_iran_direct_route_csv,
)
from web_server import WebDashboardServer


def test_1_exit_loc_stats_and_log_parser() -> None:
    assert ENGINE_VERSION.startswith("v") and int(ENGINE_VERSION[1:]) >= 97
    assert ENGINE_USER_AGENT == f"XrayProxyEngine/{ENGINE_VERSION[1:]}"

    assert normalize_aether_exit_loc(" de , se , de ") == "DE,SE"
    assert normalize_aether_exit_loc(" !ir, az, ru ") == "!IR,AZ,RU"
    assert is_valid_aether_exit_loc("DE,NL") is True
    assert is_valid_aether_exit_loc("!IR,AZ,RU") is True
    assert is_valid_aether_exit_loc("INVALID_123") is False

    cfg = AetherConfig(protocol="gool", masque_carrier="h2", exit_loc="!IR,AZ,RU", enable_stats=True)
    assert cfg.validate() == []
    argv = cfg.build_cli_args("bin/aether")
    assert "--exit-loc" in argv and argv[argv.index("--exit-loc") + 1] == "!IR,AZ,RU"
    assert "--stats" in argv
    env = cfg.build_env_map()
    assert env["AETHER_EXIT_LOC"] == "!IR,AZ,RU" and env["AETHER_STATS"] == "1"

    bad_cfg = AetherConfig(exit_loc="123")
    assert any("--exit-loc" in e for e in bad_cfg.validate())

    with tempfile.TemporaryDirectory() as td:
        mgr = AetherProcessManager(project_root=Path(td))
        mgr._push_log("info", "[+] Selected gateway 162.159.198.10:443")
        mgr._push_log("info", "[+] Switched gateway 162.159.197.20:8443 loc=DE colo=FRA")
        mgr._push_log("info", "[STATS] rx=12.4 MB tx=3.1 MB")
        st = mgr.status(cfg=cfg)
        ls = st["live_stats"]
        assert st["connected_peer"] == "162.159.197.20:8443"
        assert ls["gateway_swaps"] == 1
        assert ls["exit_country"] == "DE" and ls["exit_colo"] == "FRA"
        assert "12.4" in ls["rx_text"] and "3.1" in ls["tx_text"]
    print("[OK] 1 (aether_core --exit-loc validation/CLI/env & --stats live_stats parser) PASSED!")


async def test_2_tcp_pool_balancer_and_reverse_builders() -> None:
    # Start 2 real echo servers + 1 dead port to verify least-conns distribution & automatic failover
    hits = {"b1": 0, "b2": 0}

    async def _mk_echo(name: str):
        async def _h(r: asyncio.StreamReader, w: asyncio.StreamWriter):
            hits[name] += 1
            data = await r.read(128)
            w.write(name.encode("ascii") + b":" + data)
            await w.drain()
            w.close()
        srv = await asyncio.start_server(_h, "127.0.0.1", 0)
        return srv, srv.sockets[0].getsockname()[1]

    s1, p1 = await _mk_echo("b1")
    s2, p2 = await _mk_echo("b2")
    # Allocate and immediately close a port so it is guaranteed refused (dead slot)
    s_dead, p_dead = await _mk_echo("dead")
    s_dead.close()
    await s_dead.wait_closed()

    slots = [
        _PoolBackendSlot(slot_id=1, host="127.0.0.1", port=p_dead, peer="162.159.196.1:443"),
        _PoolBackendSlot(slot_id=2, host="127.0.0.1", port=p1, peer="162.159.197.1:8443"),
        _PoolBackendSlot(slot_id=3, host="127.0.0.1", port=p2, peer="162.159.198.1:4443"),
    ]
    bal = LocalTcpPoolBalancer(slots, listen_host="127.0.0.1", listen_port=0)
    bport = await bal.start()
    try:
        replies = []
        for i in range(6):
            r, w = await asyncio.open_connection("127.0.0.1", bport)
            w.write(f"ping{i}".encode("ascii"))
            await w.drain()
            rep = await r.read(128)
            w.close()
            replies.append(rep.decode("ascii"))
        assert len(replies) == 6
        assert hits["b1"] >= 2 and hits["b2"] >= 2, f"Expected balanced traffic across b1 & b2, got {hits}"
        st_b = bal.stats_dict()
        assert st_b["total_forwarded"] == 6 and st_b["total_failovers"] >= 1
    finally:
        await bal.stop()
        s1.close()
        s2.close()
        await s1.wait_closed()
        await s2.wait_closed()

    # Reverse Proxy -> Aether config builders
    xr_u = build_reverse_underlay_xray_config({"protocol": "vless", "settings": {}}, 1840)
    assert xr_u["inbounds"][0]["port"] == 1840 and xr_u["outbounds"][0]["tag"] == "underlay-proxy"
    ae_rev = build_reverse_aether_config(1840, protocol="gool", exit_loc="DE,NL", out_socks_port=1842, out_http_port=1843)
    assert ae_rev.protocol == "gool" and ae_rev.masque_carrier == "h2"
    assert ae_rev.aether_upstream == "socks5://127.0.0.1:1840"
    assert ae_rev.exit_loc == "DE,NL" and ae_rev.enable_stats is True

    print("[OK] 2 (LocalTcpPoolBalancer multi-backend balancing + automatic failover & reverse builders) PASSED!")


async def test_3_standalone_aether_direct_vpn_client() -> None:
    ir_csv = build_aether_iran_direct_route_csv("custom.ir,bank.local")
    assert "private" in ir_csv and "ir" in ir_csv and "bank.local" in ir_csv
    ad_csv = build_aether_ad_block_route_csv("tracker.test")
    assert "port:25" in ad_csv and "tracker.test" in ad_csv

    if os.name != "nt":
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            out_d = td_p / "output"
            out_d.mkdir(parents=True)
            # Create a lightweight Python-based fake Aether binary that binds --bind port and logs stats
            fake_ae = td_p / "bin" / "aether"
            fake_ae.parent.mkdir(parents=True, exist_ok=True)
            fake_script = "\n".join([
                f"#!{sys.executable}",
                "import socket, sys, time",
                "bind = '127.0.0.1:1891'",
                "for i, a in enumerate(sys.argv):",
                "    if a == '--bind' and i + 1 < len(sys.argv): bind = sys.argv[i + 1]",
                "h, p = bind.rsplit(':', 1)",
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
                "s.bind((h, int(p)))",
                "s.listen(5)",
                "print('[+] Selected gateway 162.159.198.10:443 loc=DE colo=FRA', flush=True)",
                "print('[STATS] rx=4.2 MB tx=1.1 MB', flush=True)",
                "try:",
                "    while True: time.sleep(0.5)",
                "except KeyboardInterrupt:",
                "    pass",
                "",
            ])
            fake_ae.write_text(fake_script, encoding="utf-8")
            fake_ae.chmod(fake_ae.stat().st_mode | stat.S_IXUSR)

            mgr = DeviceVpnClientManager(project_root=td_p)
            c_cfg = VpnClientConfig(mode="proxy", socks_port=1891, http_port=1892, routing_mode="iran-smart", block_ads=True)
            ae_cfg = AetherConfig(protocol="masque", masque_carrier="h2", exit_loc="DE", enable_stats=True)
            st = await mgr.connect_aether_direct(c_cfg, ae_cfg, output_dir=out_d, explicit_aether_bin=fake_ae)
            try:
                assert st["connected"] is True and st["engine"] == "aether_direct"
                assert st["aether_direct"]["active"] is True
                assert st["aether_direct"]["iran_direct"] is True
                assert st["aether_direct"]["exit_loc"] == "DE"
            finally:
                st_off = await mgr.disconnect()
                assert st_off["connected"] is False and st_off["aether_direct"] is None
    print("[OK] 3 (Standalone Aether Direct VPN client w/ Iran-Direct, Ad-Block & live stats) PASSED!")


async def test_4_live_web_v97_routes_and_ui() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        store = SettingsStore(project_root=td_p)
        srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
        await srv.start()
        try:
            async def _req(method: str, path: str, body_obj=None):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                try:
                    raw = orjson.dumps(body_obj) if body_obj is not None else b""
                    w.write(
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(raw)}\r\nConnection: close\r\n\r\n".encode("ascii") + raw
                    )
                    await w.drain()
                    resp = await r.read()
                    hdr, _, b = resp.partition(b"\r\n\r\n")
                    return int(hdr.split(b" ", 2)[1]), orjson.loads(b)
                finally:
                    w.close()

            st1, j1 = await _req("GET", "/api/bootstrap")
            assert st1 == 200 and "aether_pool" in j1 and "aether_reverse" in j1
            assert j1["engine_version"] == ENGINE_VERSION

            st2, j2 = await _req("GET", "/api/aether/pool/status")
            assert st2 == 200 and j2["ok"] is True and j2["pool"]["running"] is False

            st3, j3 = await _req("POST", "/api/aether/pool/use-as-upstream", {"upstream_mode": "dual"})
            assert st3 == 200 and j3["ok"] is True and j3["upstream"].startswith("socks5://127.0.0.1:")

            st4, j4 = await _req("GET", "/api/aether/reverse/status")
            assert st4 == 200 and j4["ok"] is True and j4["reverse"]["running"] is False

            st5, j5 = await _req("POST", "/api/settings", {
                "aether_exit_loc": "!IR,AZ,RU",
                "aether_enable_stats": True,
                "aether_pool_count": 4,
                "aether_reverse_protocol": "gool",
            })
            assert st5 == 200 and j5["settings"]["aether_exit_loc"] == "!IR,AZ,RU"
            assert j5["settings"]["aether_pool_count"] == 4 and j5["settings"]["aether_reverse_protocol"] == "gool"
        finally:
            await srv.stop()

    html = (ROOT / "web/index.html").read_text(encoding="utf-8")
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', html)
    dups = [k for k, v in collections.Counter(ids).items() if v > 1]
    assert not dups, f"Duplicate HTML IDs: {dups}"
    for tok in (
        f"Xray Proxy Engine {ENGINE_VERSION}",
        'id="cfg_aether_exit_loc"',
        'id="cfg_aether_enable_stats"',
        'id="aePoolCard"',
        'id="aeReverseCard"',
        'id="btnClConnectAetherDirect"',
        'id="clAetherDirectStrip"',
        "startAetherPoolUI()",
        "startReverseAetherUI()",
        "connectAetherDirectClientUI()",
    ):
        assert tok in html, f"Missing v97 UI token: {tok}"
    print("[OK] 4 (Live WebDashboardServer v97 routes + minimal UI controls & 0 dup IDs) PASSED!")


def main() -> None:
    test_1_exit_loc_stats_and_log_parser()
    asyncio.run(test_2_tcp_pool_balancer_and_reverse_builders())
    asyncio.run(test_3_standalone_aether_direct_vpn_client())
    asyncio.run(test_4_live_web_v97_routes_and_ui())
    print("\n[ALL PASS] v97 Aether Pool + Reverse Cleaner + --exit-loc + Standalone Direct VPN Suite PASSED!")


if __name__ == "__main__":
    main()
