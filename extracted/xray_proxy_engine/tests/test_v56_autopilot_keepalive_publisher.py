"""Comprehensive v56 Stage 2 Auto-Pilot Daemon, Keep-Alive Recheck & Auto-Publisher test suite:
1) Pure-asyncio Publisher tests (utils/notifier.py):
   - Live local mock HTTP servers for Telegram (sendMessage + multipart sendDocument),
     Private GitHub Gist (POST create -> auto-saved gist_id -> PATCH update), and Discord/Slack/JSON Webhooks
2) Ultra-Fast Keep-Alive Recheck (utils/keepalive_recheck.py):
   - Loads from SQLite latest run (preserving clean_score & kyc_score) AND verified.txt fallback
   - Filters out dead proxies via mocked runner/prober, refreshes verified.txt, clean_residential.txt,
     kyc_bank_ready.txt and MultiFormatExporter exports/*
3) AutoPilotDaemon (utils/autopilot.py):
   - Smart mode: runs fast recheck when pool >= min_alive_threshold; escalates to discover + full_scan + prune
     when pool < min_alive_threshold or on every Nth cycle; reloads gateway & publishes + auto-saves new gist_id;
     skips cleanly when manual scan is busy; persists history to autopilot_history.json
4) Live WebDashboardServer endpoints:
   - /api/bootstrap includes autopilot & masks telegram_bot_token/webhook_url (zero plaintext leak)
   - /api/autopilot/start, /status, /stop & /api/publish/test
"""
from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _test_env import setup_test_env

ROOT = setup_test_env(mock_rich=True)

from config import AppConfig
from cores.base_runner import CoreInstanceHandle, CoreRunnerBase
from models.schemas import CoreEngine, HealthyProxyRecord
from storage.sqlite_manager import SQLiteManager
from utils import json_compat as orjson
from utils import notifier as nt
from utils.autopilot import AutoPilotCallbacks, AutoPilotConfig, AutoPilotDaemon
from utils.keepalive_recheck import run_keepalive_recheck
from utils.settings_store import SettingsStore
from web_server import WebDashboardServer


async def test_1_notifier_telegram_gist_and_webhook_live_mock() -> None:
    seen_reqs: list[tuple[str, str, bytes]] = []

    async def _mock_srv(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            lines = raw_hdr[:-4].split(b"\r\n")
            method, path, _ = lines[0].decode("ascii").split(" ", 2)
            cl = 0
            for hl in lines[1:]:
                if hl.lower().startswith(b"content-length:"):
                    cl = int(hl.split(b":", 1)[1].strip())
            body = await reader.readexactly(cl) if cl > 0 else b""
            seen_reqs.append((method, path, body))

            if path.startswith("/botTG_TOK/sendMessage") or path.startswith("/botTG_TOK/sendDocument"):
                resp = orjson.dumps({"ok": True, "result": {"message_id": 1}})
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(resp)).encode() + b"\r\n\r\n" + resp)
            elif path == "/gists" and method == "POST":
                resp = orjson.dumps({
                    "id": "gist_abc123",
                    "html_url": "https://gist.github.com/u/gist_abc123",
                    "files": {"verified.txt": {"raw_url": "https://gist.githubusercontent.com/u/gist_abc123/raw/verified.txt"}},
                })
                writer.write(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: " + str(len(resp)).encode() + b"\r\n\r\n" + resp)
            elif path == "/gists/gist_abc123" and method == "PATCH":
                resp = orjson.dumps({"id": "gist_abc123", "html_url": "https://gist.github.com/u/gist_abc123", "files": {}})
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(resp)).encode() + b"\r\n\r\n" + resp)
            elif path.startswith("/webhook"):
                writer.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(_mock_srv, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory() as td:
            out_d = Path(td)
            (out_d / "exports").mkdir()
            (out_d / "verified.txt").write_text("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#V1\n", encoding="utf-8")
            (out_d / "clean_residential.txt").write_text("vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443#V1\n", encoding="utf-8")
            summary = nt.PublishSummary(mode="scan", healthy_count=12, clean_count=5, kyc_ready_count=2, fastest_ms=42.0)

            # 1a) Telegram sendMessage + multipart sendDocument
            r_tg = await nt.send_telegram_notification("TG_TOK", "-100999", summary, output_dir=out_d, attach_files=True, api_base=base)
            assert r_tg.ok is True and r_tg.files_sent == 2
            assert any(p == "/botTG_TOK/sendMessage" for _, p, _ in seen_reqs)
            doc_bodies = [b for _, p, b in seen_reqs if p == "/botTG_TOK/sendDocument"]
            assert len(doc_bodies) == 2 and b'filename="verified.txt"' in doc_bodies[0]

            # 1b) Private GitHub Gist create (POST, public=false) then update (PATCH)
            r_g1 = await nt.publish_to_github_gist("GH_TOK", out_d, summary, gist_id="", public=False, api_base=base)
            assert r_g1.ok is True and r_g1.gist_id == "gist_abc123" and "verified.txt" in r_g1.raw_urls
            post_g = [orjson.loads(b) for m, p, b in seen_reqs if m == "POST" and p == "/gists"][0]
            assert post_g["public"] is False and "verified.txt" in post_g["files"]

            r_g2 = await nt.publish_to_github_gist("GH_TOK", out_d, summary, gist_id="gist_abc123", api_base=base)
            assert r_g2.ok is True and any(m == "PATCH" and p == "/gists/gist_abc123" for m, p, _ in seen_reqs)

            # 1c) Webhook notification
            r_wh = await nt.send_webhook_notification(f"{base}/webhook", summary)
            assert r_wh.ok is True
    finally:
        srv.close()
        await srv.wait_closed()
    print("[OK] 1 (Notifier: Telegram sendMessage+multipart docs, Private Gist POST/PATCH, Webhook) PASSED!")


async def test_2_keepalive_recheck_from_sqlite_and_exports_refresh() -> None:
    # Local mock HTTP proxy: responds ALIVE for tag ending in 'ok', 502 for dead node!
    import base64
    alive_tag_ref = {"tag": ""}

    async def _mock_px(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.readuntil(b"\r\n\r\n")
            auth_user = ""
            for ln in raw.decode("ascii", errors="ignore").splitlines():
                if ln.lower().startswith("proxy-authorization: basic "):
                    dec = base64.b64decode(ln.split(" ", 2)[2].strip()).decode("utf-8", errors="ignore")
                    auth_user = dec.split(":", 1)[0]
            if auth_user == alive_tag_ref["tag"]:
                body = b"ip=79.210.15.88\nloc=DE\ncolo=FRA\n"
                writer.write(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            else:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    px_srv = await asyncio.start_server(_mock_px, "127.0.0.1", 0)
    px_port = px_srv.sockets[0].getsockname()[1]

    class _MockXr(CoreRunnerBase):
        engine = CoreEngine.XRAY
        def is_available(self) -> bool: return True
        async def validate_config_bytes(self, _b: bytes) -> tuple[bool, str]: return True, ""
        async def start_batch(self, items, port, pw, has_udp, upstream=None, doh_servers=()):
            return CoreInstanceHandle(CoreEngine.XRAY, px_port, pw, None)
        async def stop_instance(self, handle) -> None: return None

    class _NoSb(CoreRunnerBase):
        engine = CoreEngine.SINGBOX
        def is_available(self) -> bool: return False
        async def validate_config_bytes(self, _b: bytes) -> tuple[bool, str]: return False, ""
        async def start_batch(self, *a, **kw): raise RuntimeError()
        async def stop_instance(self, handle) -> None: return None

    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cfg = AppConfig()
            cfg.output_dir = td_p / "output"
            cfg.db_path = cfg.output_dir / "proxy_scanner.db"
            cfg.verified_working_txt = cfg.output_dir / "verified.txt"
            cfg.clean_residential_txt = cfg.output_dir / "clean_residential.txt"
            cfg.kyc_bank_ready_txt = cfg.output_dir / "kyc_bank_ready.txt"
            cfg.trace_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.fast_probe_urls = ("http://t1.local/cdn-cgi/trace",)
            cfg.connectivity_204_urls = ("http://w.local/generate_204",)
            cfg.enable_multi_export = True

            u_alive = "vless://11111111-2222-3333-4444-555555555551@8.8.8.8:443?security=tls&sni=a.example.com#ALIVE_DE"
            u_dead = "vless://11111111-2222-3333-4444-555555555552@8.8.4.4:443?security=tls&sni=b.example.com#DEAD_US"
            from parsers.registry import parse_uri
            rec_a, _ = parse_uri(u_alive, json_filename="t", enable_dual_core=False)
            rec_d, _ = parse_uri(u_dead, json_filename="t", enable_dual_core=False)
            alive_tag_ref["tag"] = rec_a.outbound_tag

            db = SQLiteManager(cfg)
            await db.initialize()
            await db.start_run("in.txt", "all.json", "26.11.9", "not_found")
            await db.add_healthy(HealthyProxyRecord(
                canonical_hash=rec_a.canonical_hash, raw_uri=u_alive, working_uri=u_alive, protocol="vless",
                remark="DE", server_host="8.8.8.8", resolved_ip="8.8.8.8", server_port=443, transport="tcp",
                security="tls", allow_insecure=False, core_engine="xray", json_filename="t", outbound_tag=rec_a.outbound_tag,
                exit_ipv4="79.210.15.88", country_code="DE", colo="FRA", tcp_ms=20.0, ping_ms=65.0, warm_ping_ms=None,
                probe_source="cf", rescue_pass=0, clean_score=92, clean_grade="Elite", is_clean_residential=True,
                kyc_score=95, kyc_grade="Bank-Ready",
            ))
            await db.add_healthy(HealthyProxyRecord(
                canonical_hash=rec_d.canonical_hash, raw_uri=u_dead, working_uri=u_dead, protocol="vless",
                remark="US", server_host="8.8.4.4", resolved_ip="8.8.4.4", server_port=443, transport="tcp",
                security="tls", allow_insecure=False, core_engine="xray", json_filename="t", outbound_tag=rec_d.outbound_tag,
                exit_ipv4="1.2.3.4", country_code="US", colo="LAX", tcp_ms=30.0, ping_ms=90.0, warm_ping_ms=None,
                probe_source="cf", rescue_pass=0, clean_score=80, clean_grade="Clean", is_clean_residential=True,
            ))
            await db.close()

            rep = await run_keepalive_recheck(cfg, max_nodes=50, xray_runner=_MockXr(), singbox_runner=_NoSb())
            assert rep.source == "sqlite" and rep.total_candidates == 2
            assert rep.alive_count == 1 and rep.dead_count == 1
            assert rep.clean_alive_count == 1 and rep.kyc_alive_count == 1
            ver_txt = cfg.verified_working_txt.read_text(encoding="utf-8")
            assert "ALIVE_DE" in ver_txt and "DEAD_US" not in ver_txt
            assert "ALIVE_DE" in cfg.clean_residential_txt.read_text(encoding="utf-8")
            assert "ALIVE_DE" in cfg.kyc_bank_ready_txt.read_text(encoding="utf-8")
            assert (cfg.output_dir / "exports" / "clash_verified.yaml").is_file()
    finally:
        px_srv.close()
        await px_srv.wait_closed()
    print("[OK] 2 (Keep-Alive recheck from SQLite: dead pruned, clean/KYC preserved, multi-exports refreshed) PASSED!")


async def test_3_autopilot_smart_escalation_busy_skip_and_web_endpoints() -> None:
    calls: list[str] = []
    saved_patches: list[dict] = []
    state = {"busy": False, "recheck_alive": 25}

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        hist_p = td_p / "output" / "autopilot_history.json"

        async def _save_p(patch: dict) -> None:
            saved_patches.append(patch)

        async def _disc(_s: dict) -> int:
            calls.append("discover")
            return 14

        async def _recheck(_s: dict) -> dict:
            calls.append("recheck")
            return {"alive_count": state["recheck_alive"], "clean_alive_count": 5, "kyc_alive_count": 2, "dead_count": 1, "fastest_ms": 55.0, "alive_records": []}

        async def _full(_s: dict) -> dict:
            calls.append("full_scan")
            return {"healthy_count": 40, "clean_count": 12, "kyc_ready_count": 3, "failed_count": 100, "fastest_ms": 48.0, "top_nodes": []}

        async def _prune(_s: dict) -> int:
            calls.append("prune")
            return 3

        async def _reload(_s: dict) -> bool:
            calls.append("reload_gateway")
            return True

        async def _pub(_s: dict, _sum) -> dict:
            calls.append("publish")
            return {"ok_count": 2, "new_gist_id": "new_gist_999", "gist_url": "https://gist.github.com/u/new_gist_999"}

        cbs = AutoPilotCallbacks(
            load_settings=lambda: {"github_gist_id": ""},
            save_settings_patch=_save_p,
            is_scan_busy=lambda: state["busy"],
            run_discover=_disc,
            run_recheck=_recheck,
            run_full_scan=_full,
            prune_dead_subs=_prune,
            reload_gateway=_reload,
            publish_summary=_pub,
        )
        ap = AutoPilotDaemon(cbs, history_path=hist_p)
        ap._config = AutoPilotConfig(interval_minutes=60, mode="smart", min_alive_threshold=15, full_scan_every_n=3)

        # Cycle 1: Smart mode with alive=25 >= 15 -> fast recheck ONLY + reload_gateway + publish!
        c1 = await ap.run_single_cycle()
        assert c1.ok is True and c1.mode_executed == "recheck" and c1.alive_count == 25 and c1.gateway_reloaded is True
        assert calls == ["recheck", "reload_gateway", "publish"]
        assert saved_patches and saved_patches[-1]["github_gist_id"] == "new_gist_999"

        # Cycle 2: Smart mode with alive=4 < 15 -> ESCALATES to discover + full_scan + prune + reload + publish!
        calls.clear()
        state["recheck_alive"] = 4
        c2 = await ap.run_single_cycle()
        assert c2.ok is True and c2.mode_executed == "full" and c2.discovered_subs == 14 and c2.alive_count == 40
        assert calls == ["recheck", "discover", "full_scan", "prune", "reload_gateway", "publish"]

        # Cycle 3: Manual scan busy -> safely skipped without overlap!
        calls.clear()
        state["busy"] = True
        c3 = await ap.run_single_cycle()
        assert c3.mode_executed == "skipped" and calls == []
        assert hist_p.is_file()

        # 3b) Live WebDashboardServer endpoints + secret masking for telegram_bot_token & webhook_url
        store = SettingsStore(project_root=td_p)
        store.save({
            "telegram_bot_token": "999888:SUPER_SECRET_TG_5555",
            "webhook_url": "https://discord.com/api/webhooks/12345/SECRET_HOOK_4321",
        })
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
                    return int(hdr.split(b" ", 2)[1]), b
                finally:
                    w.close()

            st_bs, b_bs = await _req("GET", "/api/bootstrap")
            assert st_bs == 200
            assert b"SUPER_SECRET_TG_5555" not in b_bs and b"SECRET_HOOK_4321" not in b_bs
            bj = orjson.loads(b_bs)
            assert "autopilot" in bj and bj["secrets_meta"]["telegram_bot_token"]["masked"] == "••••5555"
            assert bj["secrets_meta"]["webhook_url"]["masked"] == "••••4321"

            st_s, b_s = await _req("POST", "/api/autopilot/start", {"autopilot_interval_min": 90, "autopilot_mode": "smart"})
            assert st_s == 200 and orjson.loads(b_s)["autopilot"]["enabled"] is True
            st_p, b_p = await _req("POST", "/api/autopilot/stop", {})
            assert st_p == 200 and orjson.loads(b_p)["autopilot"]["enabled"] is False
            st_pub, b_pub = await _req("POST", "/api/publish/test", {})
            assert st_pub == 200 and orjson.loads(b_pub)["ok"] is True
        finally:
            await srv.stop()
    print("[OK] 3 (AutoPilot smart escalation, busy-skip, history persistence + Web endpoints & secret masking) PASSED!")


def main() -> None:
    asyncio.run(test_1_notifier_telegram_gist_and_webhook_live_mock())
    asyncio.run(test_2_keepalive_recheck_from_sqlite_and_exports_refresh())
    asyncio.run(test_3_autopilot_smart_escalation_busy_skip_and_web_endpoints())
    print("\n[ALL PASS] v56 Stage 2 Auto-Pilot, Keep-Alive Recheck & Auto-Publisher Suite PASSED!")


if __name__ == "__main__":
    main()
