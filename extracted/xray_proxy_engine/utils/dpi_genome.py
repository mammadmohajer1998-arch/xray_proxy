"""Evolutionary Anti-DPI Genome Optimizer & ISP DNA Recipe (v87).

Models anti-censorship parameters as a compact evolvable chromosome:
  (packets, len_min, len_max, int_min, int_max, utls_fp, alpn, tls_record_split)
Runs a fast 3-generation genetic search (elitism + crossover + mutation) against
the user's live ISP DPI, scores each candidate on 64KB survival + TTFB + zero-RST,
and emits a shareable compact `ISP DNA Recipe` (`dna1:<isp>:...`) saved per ISP.
"""
from __future__ import annotations

import asyncio
import random
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from config import AppConfig
from utils import json_compat as orjson
from utils.io_helpers import atomic_write_bytes, utc_now_iso
from utils.isp_survival_profiler import sanitize_isp_key
from utils.isp_tuner import DpiProfile
from utils.port_pool import PortPool

VALID_PACKETS: tuple[str, ...] = ("tlshello", "1-3", "1-2", "1-1")
VALID_FPS: tuple[str, ...] = ("chrome", "firefox", "safari", "ios", "edge", "randomized")
VALID_ALPNS: tuple[str, ...] = ("h2,http/1.1", "http/1.1", "h2")
_DNA_PREFIX = "dna1"


@dataclass(frozen=True, slots=True)
class DpiGenome:
    packets: str = "tlshello"
    len_min: int = 12
    len_max: int = 32
    int_min: int = 2
    int_max: int = 8
    utls_fp: str = "chrome"
    alpn: str = "h2,http/1.1"
    tls_record_split: bool = False

    def normalized(self) -> DpiGenome:
        pk = self.packets if self.packets in VALID_PACKETS else "tlshello"
        l_lo = max(2, min(180, int(self.len_min)))
        l_hi = max(l_lo + 2, min(220, int(self.len_max)))
        i_lo = max(0, min(60, int(self.int_min)))
        i_hi = max(i_lo + 1, min(80, int(self.int_max)))
        fp = self.utls_fp if self.utls_fp in VALID_FPS else "chrome"
        al = self.alpn if self.alpn in VALID_ALPNS else "h2,http/1.1"
        return DpiGenome(
            packets=pk,
            len_min=l_lo,
            len_max=l_hi,
            int_min=i_lo,
            int_max=i_hi,
            utls_fp=fp,
            alpn=al,
            tls_record_split=bool(self.tls_record_split),
        )

    def key(self) -> str:
        n = self.normalized()
        return f"{n.packets}:{n.len_min}-{n.len_max}:{n.int_min}-{n.int_max}:{n.utls_fp}:{n.alpn}:{int(n.tls_record_split)}"

    def to_dpi_profile(self, *, name: str = "") -> DpiProfile:
        n = self.normalized()
        pname = name or f"dna_{n.packets}_{n.len_min}_{n.len_max}_{n.utls_fp}"
        return DpiProfile(
            name=pname,
            tcp_finalmask={
                "type": "fragment",
                "settings": {
                    "packets": n.packets,
                    "length": f"{n.len_min}-{n.len_max}",
                    "interval": f"{n.int_min}-{n.int_max}",
                },
            },
            udp_finalmask={
                "type": "noise",
                "settings": {
                    "reset": 0,
                    "noise": [{"rand": "16-64", "delay": "5-15"}],
                },
            },
            utls_fp=n.utls_fp,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self.normalized())


@dataclass(slots=True)
class GenomeEvalResult:
    genome: DpiGenome
    passed_64kb: bool
    ttfb_ms: float | None
    rst_occurred: bool
    bytes_read: int
    fitness: float
    generation: int = 1
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "genome": self.genome.to_dict(),
            "passed_64kb": self.passed_64kb,
            "ttfb_ms": round(self.ttfb_ms, 1) if self.ttfb_ms is not None else None,
            "rst_occurred": self.rst_occurred,
            "bytes_read": self.bytes_read,
            "fitness": round(self.fitness, 2),
            "generation": self.generation,
            "error": self.error,
        }


def encode_isp_dna(genome: DpiGenome, *, isp_key: str = "default") -> str:
    """کدگذاری ژنوم برنده به رشته کوتاه و قابل اشتراک ISP DNA Recipe."""
    n = genome.normalized()
    sk = sanitize_isp_key(isp_key)
    alpn_tok = "h1" if n.alpn == "http/1.1" else ("h2" if n.alpn == "h2" else "h2h1")
    return f"{_DNA_PREFIX}:{sk}:{n.packets}:{n.len_min}-{n.len_max}:{n.int_min}-{n.int_max}:{n.utls_fp}:{alpn_tok}:{int(n.tls_record_split)}"


def decode_isp_dna(recipe: str) -> tuple[str, DpiGenome]:
    """دیکود رشته ISP DNA Recipe به (isp_key, DpiGenome)."""
    parts = (recipe or "").strip().split(":")
    if len(parts) != 8 or parts[0] != _DNA_PREFIX:
        raise ValueError(f"فرمت ISP DNA نامعتبر است (انتظار dna1:<isp>:<pk>:<len>:<int>:<fp>:<alpn>:<split>): {recipe!r}")
    _, isp_k, pk, len_r, int_r, fp, alpn_t, split_s = parts
    m_l = re.match(r"^(\d+)-(\d+)$", len_r)
    m_i = re.match(r"^(\d+)-(\d+)$", int_r)
    if not m_l or not m_i:
        raise ValueError(f"بازه عددی نامعتبر در ISP DNA: {recipe!r}")
    alpn_map = {"h1": "http/1.1", "h2": "h2", "h2h1": "h2,http/1.1"}
    alpn = alpn_map.get(alpn_t, "h2,http/1.1")
    g = DpiGenome(
        packets=pk,
        len_min=int(m_l.group(1)),
        len_max=int(m_l.group(2)),
        int_min=int(m_i.group(1)),
        int_max=int(m_i.group(2)),
        utls_fp=fp,
        alpn=alpn,
        tls_record_split=(split_s == "1"),
    ).normalized()
    return sanitize_isp_key(isp_k), g


def compute_genome_fitness(
    *,
    passed_64kb: bool,
    ttfb_ms: float | None,
    rst_occurred: bool,
    bytes_read: int = 0,
) -> float:
    """تابع برازندگی ضد-DPI (۰ تا ۱۰۰): اولویت مطلق با عبور کامل از ۶۴KB + کمترین TTFB + صفر RST."""
    score = 0.0
    if passed_64kb:
        score += 65.0
    else:
        score += min(30.0, (max(0, bytes_read) / 65536.0) * 30.0)
    if not rst_occurred:
        score += 10.0
    else:
        score -= 15.0
    if ttfb_ms is not None and ttfb_ms > 0:
        # هرچه TTFB کمتر باشد پاداش سرعت تا +25 امتیاز
        speed_bonus = max(0.0, min(25.0, 25.0 * (1.0 - (ttfb_ms / 1800.0))))
        score += speed_bonus if passed_64kb else (speed_bonus * 0.35)
    return round(max(0.0, min(100.0, score)), 2)


def seed_initial_population() -> list[DpiGenome]:
    """جمعیت اولیه متنوع نسل ۱ (پوشش طیف میکرو-فرگمنت، متوسط، درشت و اثرانگشت‌های مختلف)."""
    return [
        DpiGenome("tlshello", 5, 14, 1, 4, "chrome", "h2,http/1.1", False),
        DpiGenome("tlshello", 15, 35, 3, 10, "firefox", "http/1.1", False),
        DpiGenome("tlshello", 40, 80, 1, 5, "safari", "h2,http/1.1", True),
        DpiGenome("1-3", 8, 22, 4, 12, "randomized", "http/1.1", False),
        DpiGenome("1-2", 20, 50, 8, 20, "ios", "h2,http/1.1", True),
        DpiGenome("tlshello", 70, 140, 2, 8, "edge", "h2", False),
    ]


def crossover_genomes(a: DpiGenome, b: DpiGenome, rng: random.Random) -> DpiGenome:
    """ترکیب دو ژنوم برنده برای تولید نسل جدید."""
    l_min = int((a.len_min + b.len_min) / 2) if rng.random() < 0.5 else rng.choice([a.len_min, b.len_min])
    l_max = int((a.len_max + b.len_max) / 2) if rng.random() < 0.5 else rng.choice([a.len_max, b.len_max])
    i_min = int((a.int_min + b.int_min) / 2) if rng.random() < 0.5 else rng.choice([a.int_min, b.int_min])
    i_max = int((a.int_max + b.int_max) / 2) if rng.random() < 0.5 else rng.choice([a.int_max, b.int_max])
    return DpiGenome(
        packets=rng.choice([a.packets, b.packets]),
        len_min=min(l_min, l_max),
        len_max=max(l_min + 2, l_max),
        int_min=min(i_min, i_max),
        int_max=max(i_min + 1, i_max),
        utls_fp=rng.choice([a.utls_fp, b.utls_fp]),
        alpn=rng.choice([a.alpn, b.alpn]),
        tls_record_split=rng.choice([a.tls_record_split, b.tls_record_split]),
    ).normalized()


def mutate_genome(g: DpiGenome, rng: random.Random, *, rate: float = 0.45) -> DpiGenome:
    """جهش کنترل‌شده روی بازه‌های طول، تأخیر، uTLS و ALPN برای کشف نقطه ضعف جدید DPI."""
    pk = rng.choice(VALID_PACKETS) if rng.random() < rate * 0.4 else g.packets
    l_min = g.len_min + (rng.randint(-12, 12) if rng.random() < rate else 0)
    l_max = g.len_max + (rng.randint(-20, 24) if rng.random() < rate else 0)
    i_min = g.int_min + (rng.randint(-3, 5) if rng.random() < rate else 0)
    i_max = g.int_max + (rng.randint(-5, 8) if rng.random() < rate else 0)
    fp = rng.choice(VALID_FPS) if rng.random() < rate * 0.5 else g.utls_fp
    alpn = rng.choice(VALID_ALPNS) if rng.random() < rate * 0.4 else g.alpn
    split = (not g.tls_record_split) if rng.random() < rate * 0.35 else g.tls_record_split
    return DpiGenome(pk, l_min, l_max, i_min, i_max, fp, alpn, split).normalized()


async def _default_live_evaluate_genome(
    genome: DpiGenome,
    config: AppConfig,
    port_pool: PortPool | None,
    *,
    timeout_sec: float = 4.5,
) -> GenomeEvalResult:
    """ارزیابی زنده ژنوم روی اینترنت واقعی کاربر با Xray-core Fragment (یا Fallback سبک بدون Xray)."""
    from utils.isp_tuner import _calibrate_single_dpi_profile

    if port_pool is None or not config.xray_bin.is_file():
        return GenomeEvalResult(
            genome=genome,
            passed_64kb=False,
            ttfb_ms=None,
            rst_occurred=False,
            bytes_read=0,
            fitness=compute_genome_fitness(passed_64kb=False, ttfb_ms=None, rst_occurred=False, bytes_read=0),
            error="xray_binary_missing",
        )
    prof = genome.to_dpi_profile()
    ms = await _calibrate_single_dpi_profile(config, prof, port_pool, timeout=timeout_sec)
    ok = ms is not None and ms > 0
    fit = compute_genome_fitness(
        passed_64kb=ok,
        ttfb_ms=ms,
        rst_occurred=not ok,
        bytes_read=65536 if ok else 0,
    )
    return GenomeEvalResult(
        genome=genome,
        passed_64kb=ok,
        ttfb_ms=ms,
        rst_occurred=not ok,
        bytes_read=65536 if ok else 0,
        fitness=fit,
        error="" if ok else "probe_failed",
    )


def save_isp_dna_recipe(output_dir: Path, payload: dict[str, Any], *, isp_key: str = "default") -> Path:
    sk = sanitize_isp_key(isp_key)
    isp_dir = output_dir / "isp_profiles"
    isp_dir.mkdir(parents=True, exist_ok=True)
    raw = orjson.dumps(payload, option=orjson.OPT_INDENT_2)
    p_isp = isp_dir / f"dpi_dna_{sk}.json"
    atomic_write_bytes(p_isp, raw, fsync=False)
    atomic_write_bytes(output_dir / "dpi_dna_latest.json", raw, fsync=False)
    return p_isp


def load_isp_dna_recipe(output_dir: Path, *, isp_key: str = "default") -> dict[str, Any] | None:
    sk = sanitize_isp_key(isp_key)
    for cand in (output_dir / "isp_profiles" / f"dpi_dna_{sk}.json", output_dir / "dpi_dna_latest.json"):
        if cand.is_file():
            try:
                obj = orjson.loads(cand.read_bytes())
                if isinstance(obj, dict):
                    return obj
            except Exception:
                continue
    return None


async def run_evolutionary_dpi_lab(
    config: AppConfig,
    port_pool: PortPool | None = None,
    *,
    isp_key: str = "default",
    generations: int = 3,
    pop_size: int = 6,
    seed: int | None = None,
    evaluate_fn: Callable[[DpiGenome], Awaitable[GenomeEvalResult]] | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """
    اجرای آزمایشگاه تکامل ژنتیکی ضد-DPI (۳ نسل موازی زیر ۱۵ ثانیه):
    - هر نسل ۲ ژنوم برتر (Elitism) حفظ شده و ۴ فرزند جدید با Crossover + Mutation تولید و موازی تست می‌شوند.
    - ژنوم برنده به کد قابل اشتراک `ISP DNA Recipe` تبدیل و در پروفایل اپراتور ذخیره می‌شود.
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    gens = max(1, min(6, int(generations)))
    psz = max(4, min(12, int(pop_size)))
    sk = sanitize_isp_key(isp_key)

    async def _eval(g: DpiGenome, gen_idx: int) -> GenomeEvalResult:
        if evaluate_fn is not None:
            r = await evaluate_fn(g)
            r.generation = gen_idx
            return r
        r = await _default_live_evaluate_genome(g, config, port_pool)
        r.generation = gen_idx
        return r

    population = seed_initial_population()[:psz]
    while len(population) < psz:
        population.append(mutate_genome(rng.choice(population), rng, rate=0.6))

    cache: dict[str, GenomeEvalResult] = {}
    history: list[dict[str, Any]] = []
    all_evals: list[GenomeEvalResult] = []

    for gen_idx in range(1, gens + 1):
        to_eval = [g for g in population if g.key() not in cache]
        if to_eval:
            sem = asyncio.Semaphore(min(4, len(to_eval)))

            async def _bounded(g_item: DpiGenome) -> GenomeEvalResult:
                async with sem:
                    return await _eval(g_item, gen_idx)

            batch_res = await asyncio.gather(*(_bounded(g) for g in to_eval))
            for r in batch_res:
                cache[r.genome.key()] = r
                all_evals.append(r)

        gen_results = [cache[g.key()] for g in population]
        gen_results.sort(key=lambda r: (-r.fitness, r.ttfb_ms if r.ttfb_ms is not None else 99999.0))
        history.append(
            {
                "generation": gen_idx,
                "best_fitness": gen_results[0].fitness,
                "best_ttfb_ms": gen_results[0].ttfb_ms,
                "passed_count": sum(1 for r in gen_results if r.passed_64kb),
                "best_recipe": encode_isp_dna(gen_results[0].genome, isp_key=sk),
            }
        )

        if gen_idx < gens:
            elites = [gen_results[0].genome, gen_results[min(1, len(gen_results) - 1)].genome]
            next_pop: list[DpiGenome] = list(elites)
            attempts = 0
            while len(next_pop) < psz and attempts < 40:
                attempts += 1
                p1, p2 = rng.choice(elites), rng.choice(gen_results[: max(2, psz // 2)]).genome
                child = mutate_genome(crossover_genomes(p1, p2, rng), rng, rate=0.55)
                if child.key() not in {x.key() for x in next_pop}:
                    next_pop.append(child)
            population = next_pop

    all_evals.sort(key=lambda r: (-r.fitness, r.ttfb_ms if r.ttfb_ms is not None else 99999.0))
    best = all_evals[0]
    dna_recipe = encode_isp_dna(best.genome, isp_key=sk)
    result_doc: dict[str, Any] = {
        "isp_key": sk,
        "updated_at": utc_now_iso(),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "generations": gens,
        "evaluated_genomes": len(all_evals),
        "dna_recipe": dna_recipe,
        "best": best.to_dict(),
        "dpi_profile": {
            "name": best.genome.to_dpi_profile().name,
            "tcp_finalmask": best.genome.to_dpi_profile().tcp_finalmask,
            "utls_fp": best.genome.utls_fp,
            "alpn": best.genome.alpn,
        },
        "generation_history": history,
        "top_candidates": [r.to_dict() for r in all_evals[:8]],
    }
    if output_dir is not None:
        save_isp_dna_recipe(output_dir, result_doc, isp_key=sk)
    return result_doc
