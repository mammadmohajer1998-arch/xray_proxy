"""Comprehensive v54 Auto Subscription Discovery & Web Crawler test suite:
1) Pure helpers: GitHub blob/raw/jsDelivr -> raw.githubusercontent.com normalization, repo ref parsing,
   GitHub file-tree heuristic scoring (subscriptions PASS, code/docs/CI REJECT), HTML/Markdown/Telegram extraction
2) Full async end-to-end run_sub_discovery() with mocked GitHub Search, Git Trees, README, Gist/Web & fetcher:
   verifies live proxy count filtering, SHA-256 content-duplicate mirror removal, rate-limit resilience,
   and automatic sub.txt merge/replace + discovered_subs.json + discovered_direct_proxies.txt export
3) Live WebDashboardServer HTTP endpoints: /api/bootstrap, /api/sub-discover/start, /status, /apply & .env GITHUB_TOKEN sync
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

import utils.sub_discoverer as sd
from utils import json_compat as orjson
from utils.settings_store import SettingsStore
from utils.sub_fetcher import SubscriptionFetchItem, SubscriptionFetchSummary
from web_server import WebDashboardServer


def test_1_pure_normalizer_tree_scorer_and_extractor() -> None:
    # 1a) URL normalization (blob, raw, jsDelivr -> canonical raw.githubusercontent.com)
    u_blob = sd.normalize_github_or_sub_url("https://github.com/barry-far/V2ray-Config/blob/main/All_Configs_Sub.txt)")
    assert u_blob == "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt"
    u_jsd = sd.normalize_github_or_sub_url("https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/All_Configs_Sub.txt")
    assert u_jsd == u_blob

    # 1b) Repo ref parsing
    assert sd.parse_github_repo_ref("barry-far/V2ray-Config") == ("barry-far", "V2ray-Config", "")
    assert sd.parse_github_repo_ref("https://github.com/yebekhe/TVC/tree/main") == ("yebekhe", "TVC", "main")
    assert sd.parse_github_repo_ref("https://github.com/topics/v2ray") is None

    # 1c) Repo tree path heuristic scoring
    assert sd.score_repo_file_path("All_Configs_Sub.txt", size_bytes=20480) > 40
    assert sd.score_repo_file_path("sub/clash_meta.yaml", size_bytes=12000) > 30
    assert sd.score_repo_file_path("singbox/vless_sub.json", size_bytes=8000) > 20
    # Code, docs, CI, images, metadata MUST score 0
    for bad_path in (
        "README.md",
        "LICENSE",
        "scripts/collector.py",
        ".github/workflows/update.yml",
        "package.json",
        "requirements.txt",
        "assets/banner.png",
        "tests/sample_sub.txt",
    ):
        assert sd.score_repo_file_path(bad_path, size_bytes=4096) == 0, f"Should reject {bad_path}"

    # 1d) HTML / Markdown / Telegram extraction
    sample_html = """
    <div>
      <a href="https://github.com/demo/v2-repo/blob/main/sub/all.txt">Sub1</a>
      <a href="https://my-worker.workers.dev/sub?token=abc&amp;format=v2ray">WorkerSub</a>
      <a href="https://github.com/linked-owner/linked-v2ray-repo">RepoLink</a>
      <img src="https://img.shields.io/badge/v2ray-ok-green.svg">
      <p>Direct: vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?security=tls#Test1</p>
    </div>
    """
    cands, linked, inline = sd.extract_candidates_from_text(sample_html, origin="t.me/s/demo", source_type="telegram")
    c_urls = {c.url for c in cands}
    assert "https://raw.githubusercontent.com/demo/v2-repo/main/sub/all.txt" in c_urls
    assert "https://my-worker.workers.dev/sub?token=abc&format=v2ray" in c_urls
    assert not any("shields.io" in u for u in c_urls)
    assert "linked-owner/linked-v2ray-repo" in linked
    assert len(inline) == 1 and inline[0].startswith("vless://")
    print("[OK] 1 (URL normalization, GitHub tree scorer & HTML/Markdown/Telegram extractor) PASSED!")


async def test_2_end_to_end_discovery_dedup_and_sub_builder() -> None:
    orig_http = sd._http_fetch_raw
    orig_fetch = sd.fetch_subscriptions_detailed

    async def _fake_http(url: str, **_kw):
        if "api.github.com/search/repositories" in url:
            return 200, {"x-ratelimit-remaining": "40"}, orjson.dumps(
                {"items": [{"full_name": "alpha/free-v2ray", "default_branch": "main", "archived": False}]}
            )
        if "api.github.com/repos/alpha/free-v2ray/git/trees/main" in url:
            return 200, {}, orjson.dumps(
                {
                    "tree": [
                        {"type": "blob", "path": "All_Configs_Sub.txt", "size": 5000},
                        {"type": "blob", "path": "mirror_same.txt", "size": 5000},
                        {"type": "blob", "path": "tiny.txt", "size": 200},
                        {"type": "blob", "path": "collector.py", "size": 3000},
                    ]
                }
            )
        if "raw.githubusercontent.com/alpha/free-v2ray/main/README.md" in url:
            return 200, {}, b"External sub: https://proxy-sub.pages.dev/v2ray.txt\nDirect: trojan://pw@1.2.3.4:443#Inline1"
        if "example-index.org/page" in url:
            return 200, {}, b'<a href="https://github.com/beta/clash-subs/blob/main/clash.yaml">Clash</a>'
        return 404, {}, b""

    async def _fake_fetch(urls: list[str], **_kw):
        items = []
        for u in urls:
            if u.endswith("All_Configs_Sub.txt"):
                uris = [f"vless://11111111-2222-3333-4444-55555555555{i}@1.1.1.{i}:443#A{i}" for i in range(1, 6)]
                items.append(SubscriptionFetchItem(u, u, True, len(uris), "ok", 120.0, uris))
            elif u.endswith("mirror_same.txt"):
                # Identical content mirror (slower!) -> MUST be flagged as duplicate_content
                uris = [f"vless://11111111-2222-3333-4444-55555555555{i}@1.1.1.{i}:443#A{i}" for i in range(1, 6)]
                items.append(SubscriptionFetchItem(u, u, True, len(uris), "ok", 450.0, uris))
            elif u.endswith("tiny.txt"):
                # Below min_proxies_per_sub (3) -> MUST be rejected
                uris = ["vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@9.9.9.9:443#Tiny"]
                items.append(SubscriptionFetchItem(u, u, True, 1, "ok", 90.0, uris))
            elif u.endswith("v2ray.txt"):
                uris = [f"trojan://secret{i}@8.8.4.{i}:443#W{i}" for i in range(1, 5)]
                items.append(SubscriptionFetchItem(u, u, True, len(uris), "ok", 180.0, uris))
            elif u.endswith("clash.yaml"):
                uris = [f"vmess://dummy{i}" for i in range(1, 4)]
                items.append(SubscriptionFetchItem(u, u, True, len(uris), "ok", 210.0, uris))
            else:
                items.append(SubscriptionFetchItem(u, u, False, 0, "http_404", 100.0, []))
        return SubscriptionFetchSummary(items=items, total_urls=len(urls))

    sd._http_fetch_raw = _fake_http  # type: ignore[assignment]
    sd.fetch_subscriptions_detailed = _fake_fetch  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sub_p = td_p / "sub.txt"
            sub_p.write_text("https://existing.example.com/old_sub.txt\n", encoding="utf-8")
            out_dir = td_p / "output"

            opts = sd.DiscoverOptions(
                use_github_search=True,
                use_curated_repos=False,
                keywords=["v2ray-configs"],
                custom_sources=["https://example-index.org/page"],
                min_proxies_per_sub=3,
                dedup_by_content=True,
                auto_save_sub=True,
                save_mode="merge",
            )
            res = await sd.run_sub_discovery(opts, sub_file_path=sub_p, output_dir=out_dir)
            assert res.repos_scanned == 1 and res.pages_scanned == 1
            assert res.verified_count == 3, f"Expected 3 unique valid subs, got {res.verified_count}: {res.items}"
            assert res.duplicate_content_skipped == 1
            assert res.total_proxies_discovered == 12  # 5 + 4 + 3
            assert res.saved_total_urls == 4 and res.saved_new_urls == 3  # 1 existing + 3 new

            saved_txt = sub_p.read_text(encoding="utf-8")
            assert "https://existing.example.com/old_sub.txt" in saved_txt
            assert "https://raw.githubusercontent.com/alpha/free-v2ray/main/All_Configs_Sub.txt" in saved_txt
            assert "https://proxy-sub.pages.dev/v2ray.txt" in saved_txt
            assert "https://raw.githubusercontent.com/beta/clash-subs/main/clash.yaml" in saved_txt
            assert "mirror_same.txt" not in saved_txt and "tiny.txt" not in saved_txt

            assert (out_dir / "discovered_subs.json").is_file()
            assert (out_dir / "discovered_direct_proxies.txt").is_file()

            # Replace mode overwrites cleanly
            tot_r, new_r = sd.save_discovered_to_sub_file(sub_p, res.verified_urls(), mode="replace")
            assert tot_r == 3 and new_r == 3
            assert "old_sub.txt" not in sub_p.read_text(encoding="utf-8")
    finally:
        sd._http_fetch_raw = orig_http  # type: ignore[assignment]
        sd.fetch_subscriptions_detailed = orig_fetch  # type: ignore[assignment]
    print("[OK] 2 (Async end-to-end discovery, content dedup, min_proxies, merge/replace sub.txt) PASSED!")


async def test_3_web_server_discover_endpoints_and_github_token_env() -> None:
    orig_run = sd.run_sub_discovery

    async def _fake_run(opts, *, sub_file_path=None, output_dir=None, upstream=None, progress_callback=None):
        if progress_callback:
            progress_callback({"phase": "verifying", "message": "mock verify", "done": 1, "total": 1})
        out = sd.SubDiscoveryResult(
            repos_scanned=2,
            candidates_found=2,
            verified_count=2,
            total_proxies_discovered=42,
            items=[
                sd.DiscoveredSubItem("https://raw.githubusercontent.com/u/r/main/s1.txt", "https://raw.githubusercontent.com/u/r/main/s1.txt", "u/r", "github_tree", True, 25, "ok", 100.0),
                sd.DiscoveredSubItem("https://raw.githubusercontent.com/u/r/main/s2.txt", "https://raw.githubusercontent.com/u/r/main/s2.txt", "u/r", "github_readme", True, 17, "ok", 140.0),
            ],
        )
        if opts.auto_save_sub and sub_file_path is not None:
            tot, added = sd.save_discovered_to_sub_file(sub_file_path, out.verified_urls(), mode=opts.save_mode)
            out.saved_sub_path = str(sub_file_path)
            out.saved_total_urls = tot
            out.saved_new_urls = added
        return out

    sd.run_sub_discovery = _fake_run  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store = SettingsStore(project_root=td_p)
            srv = WebDashboardServer(host="127.0.0.1", port=0, project_root=td_p, web_dir=ROOT / "web", settings_store=store)
            await srv.start()
            try:
                async def _req(method: str, path: str, body_obj=None):
                    reader, writer = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                    raw_b = orjson.dumps(body_obj) if body_obj is not None else b""
                    req = (
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        f"Content-Type: application/json\r\nContent-Length: {len(raw_b)}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii") + raw_b
                    writer.write(req)
                    await writer.drain()
                    resp = await reader.read()
                    writer.close()
                    hdr, _, bdy = resp.partition(b"\r\n\r\n")
                    st = int(hdr.split(b" ", 2)[1])
                    return st, orjson.loads(bdy)

                # 1) Start discovery via Web API (also persists GITHUB_TOKEN to .env)
                st1, j1 = await _req(
                    "POST", "/api/sub-discover/start",
                    {"github_token": "ghp_TEST_TOKEN_XYZ", "discover_auto_save": True, "discover_save_mode": "replace"},
                )
                assert st1 == 200 and j1["ok"] is True
                assert "GITHUB_TOKEN=ghp_TEST_TOKEN_XYZ" in (td_p / ".env").read_text(encoding="utf-8")

                # Wait briefly for mocked background task to complete
                for _ in range(30):
                    st2, j2 = await _req("GET", "/api/sub-discover/status")
                    if not j2["discover"]["running"]:
                        break
                    await asyncio.sleep(0.05)
                assert st2 == 200 and j2["discover"]["phase"] == "done"
                assert j2["discover"]["verified_count"] == 2
                assert (td_p / "sub.txt").is_file()

                # 2) Apply custom subset via /api/sub-discover/apply
                st3, j3 = await _req(
                    "POST", "/api/sub-discover/apply",
                    {"urls": ["https://raw.githubusercontent.com/u/r/main/s1.txt"], "mode": "replace"},
                )
                assert st3 == 200 and j3["ok"] is True and j3["total_urls"] == 1
                assert "s1.txt" in j3["sub_content"] and "s2.txt" not in j3["sub_content"]

                # 3) Bootstrap includes sub_discover state
                st4, j4 = await _req("GET", "/api/bootstrap")
                assert st4 == 200 and "sub_discover" in j4 and j4["sub_discover"]["verified_count"] == 2

                # 4) Deleting github_token cleans .env
                store.save({"github_token": ""})
                assert "ghp_TEST_TOKEN_XYZ" not in (td_p / ".env").read_text(encoding="utf-8")
            finally:
                await srv.stop()
    finally:
        sd.run_sub_discovery = orig_run  # type: ignore[assignment]
    print("[OK] 3 (WebDashboardServer /api/sub-discover/{start,status,apply} + .env GITHUB_TOKEN sync) PASSED!")


def main() -> None:
    test_1_pure_normalizer_tree_scorer_and_extractor()
    asyncio.run(test_2_end_to_end_discovery_dedup_and_sub_builder())
    asyncio.run(test_3_web_server_discover_endpoints_and_github_token_env())
    print("\n[ALL PASS] v54 Auto Subscription Discovery & Web Crawler Suite PASSED!")


if __name__ == "__main__":
    main()
