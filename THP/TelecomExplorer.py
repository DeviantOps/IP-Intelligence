#!/usr/bin/env python3
"""
TelecomExplorer.py — Exploration des Opérateurs Telecom Mondiaux
Esprit CAIDA / RIPEstat / BGPView — Cartographie ASN, réputation, pairs, et topologie.

Usage autorisé uniquement : lab, recherche, OSINT défensif.
Inspiré par : CAIDA AS Rank, RIPEstat, BGPView.io

Auteur : Fork IP-Intelligence — Spirit Cold Chisel 🎸
"""
from __future__ import annotations
import argparse
import asyncio
import csv
import json
import socket
import sqlite3
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, List, Set
from urllib.parse import quote

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    import requests
except ImportError:
    requests = None

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.rule import Rule
    from rich.align import Align
    from rich.progress import (Progress, SpinnerColumn, BarColumn, TextColumn,
                                TimeElapsedColumn, MofNCompleteColumn)
    from rich import box
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTES & CONFIGURATION DÉFAUT
# ═══════════════════════════════════════════════════════════════════════════
VERSION = "1.0.0"
TOOL_NAME = "TelecomExplorer"

# APIs utilisées
RIPESTAT_PREFIX_URL = "https://stat.ripe.net/data/prefix-overview/data.json?resource={resource}"
RIPESTAT_AS_URL = "https://stat.ripe.net/data/as-overview/data.json?resource={resource}"
CAIDA_GRAPHQL_URL = "https://api.asrank.caida.org/v2/graphql"
BGPVIEW_ASN_URL = "https://api.bgpview.io/asn/{asn}"
BGPVIEW_PREFIX_URL = "https://api.bgpview.io/asn/{asn}/prefixes"

# Pays à risque (configurable via --risk-countries)
DEFAULT_HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "IR", "SY", "BY", "VE", "CU"}

# Seuils de scoring (configurables via CLI)
DEFAULT_SCORES = {
    "micro_asn": 20,           # +20 si cone_size < seuil
    "high_risk_country": 15,   # +15 si pays à risque
    "no_rank": 10,             # +10 si non classé CAIDA
    "high_rank": 5,            # +5 si rank > 50000
    "many_upstreams": -5,      # -5 si > 10 upstreams (signe de légitimité)
    "transit_tier1": -15,      # -15 si Tier-1 identifié
    "bulletproof_keywords": 25 # +25 si mots-clés suspects dans le nom
}

# Mots-clés suspects dans les noms d'AS (bulletproof / offshore)
SUSPICIOUS_AS_KEYWORDS = (
    "bulletproof", "offshore", "anonymous", "privacy", "shield",
    "dark", "ghost", "hidden", "secure", "private", "vpn",
    "hosting", "vps", "dedicated", "datacenter", "colocation",
)

# Tier-1 connus (transit légitime)
TIER1_ASNAMES = {
    3356,  # Lumen (ex-Level3)
    2914,  # NTT
    1299,  # Telia
    6453,  # Tata
    6762,  # Seabone (TIM)
    701,   # Verizon
    3549,  # GTT (ex-Level3)
    3320,  # DTAG
    12956, # Telxius (Telefonica)
    7922,  # Comcast
    7018,  # AT&T
    6461,  # Zayo
}

TIMEOUT = 10
CONCURRENCY = 20
CACHE_TTL = 86400  # 24h

# ═══════════════════════════════════════════════════════════════════════════
# BANNIÈRE CYBER-FENGSHUI 🎨
# ═══════════════════════════════════════════════════════════════════════════
BANNER = r"""
╔══════════════════════════════════════════════════════════════════════╗
║  ▀█▀ █▀▀ █▀▀ █▀█ █▀▄ █▀▀    ▄▀█ █░█ █▄▀ █▀▀ █▀█ ▄▀█ █▀▀ █░█    ║
║  ░█░ ██▄ █▄▄ █▄█ █▀▄ ██▄    █▀█ █▀█ █░█ ██▄ █▀▄ █▀█ █▄▄ █▄█    ║
║                                                                      ║
║     🌐  TELECOM EXPLORER  ·  Cartographie ASN & Réputation  🌐      ║
╚══════════════════════════════════════════════════════════════════════╝
"""

def gradient_text(text: str, colors: list[str]) -> Text:
    """Applique un gradient de couleurs caractère par caractère."""
    t = Text()
    n = max(1, len(colors) - 1)
    for i, ch in enumerate(text):
        c = colors[min(int(i * n / max(1, len(text) - 1)), n)]
        t.append(ch, style=c)
    return t

def build_banner() -> Table:
    """Bannière ASCII avec gradient cyan → magenta."""
    colors = ["bright_cyan", "cyan", "deep_sky_blue1", "medium_spring_green",
              "spring_green2", "medium_orchid1", "magenta1"]
    banner_table = Table.grid(expand=True)
    banner_table.add_row(Align.center(gradient_text(BANNER, colors)))
    subtitle = gradient_text(
        f"─── {TOOL_NAME} v{VERSION} · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ───",
        ["bright_cyan", "magenta1"])
    banner_table.add_row(Align.center(subtitle))
    return banner_table

# ═══════════════════════════════════════════════════════════════════════════
# CACHE SQLITE
# ═══════════════════════════════════════════════════════════════════════════
class CacheDB:
    def __init__(self, path: Path, ttl: int = CACHE_TTL):
        self.path = path
        self.ttl = ttl
        self.conn = sqlite3.connect(str(path))
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY,
                data TEXT,
                fetched_at INTEGER
            )
        """)
        self.conn.commit()

    def get(self, key: str) -> Optional[Any]:
        row = self.conn.execute(
            "SELECT data, fetched_at FROM cache WHERE key=?", (key,)
        ).fetchone()
        if not row:
            return None
        data, fetched_at = row
        if time.time() - fetched_at > self.ttl:
            return None
        try:
            return json.loads(data)
        except Exception:
            return None

    def set(self, key: str, data: Any) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO cache (key, data, fetched_at) VALUES (?,?,?)",
            (key, json.dumps(data), int(time.time()))
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

# ═══════════════════════════════════════════════════════════════════════════
# CLIENTS API
# ═══════════════════════════════════════════════════════════════════════════
class TelecomClient:
    def __init__(self, cache: CacheDB, timeout: int = TIMEOUT, use_tor: bool = False):
        self.cache = cache
        self.timeout = timeout
        self.use_tor = use_tor
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            if self.use_tor:
                # Tor via SOCKS5
                try:
                    import aiohttp_socks
                    connector = aiohttp_socks.ProxyConnector(
                        host="127.0.0.1", port=9050, rdns=True
                    )
                    self._session = aiohttp.ClientSession(
                        timeout=timeout, connector=connector
                    )
                except ImportError:
                    if RICH:
                        console.print("[yellow]⚠ aiohttp-socks absent, fallback direct[/]")
                    self._session = aiohttp.ClientSession(timeout=timeout)
            else:
                self._session = aiohttp.ClientSession(timeout=timeout)
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def _get_json(self, url: str, cache_key: Optional[str] = None) -> Optional[Dict]:
        if cache_key:
            cached = self.cache.get(cache_key)
            if cached is not None:
                return cached
        try:
            session = await self._get_session()
            async with session.get(url) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
                if cache_key:
                    self.cache.set(cache_key, data)
                return data
        except Exception as e:
            return None

    async def _post_json(self, url: str, payload: Dict, cache_key: Optional[str] = None) -> Optional[Dict]:
        if cache_key:
            cached = self.cache.get(cache_key)
            if cached is not None:
                return cached
        try:
            session = await self._get_session()
            async with session.post(url, json=payload) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
                if cache_key:
                    self.cache.set(cache_key, data)
                return data
        except Exception:
            return None

    # ─────────────────────────────────────────────────────────────────────
    # RIPEstat
    # ─────────────────────────────────────────────────────────────────────
    async def ripe_prefix_overview(self, ip: str) -> Optional[Dict]:
        url = RIPESTAT_PREFIX_URL.format(resource=quote(ip))
        data = await self._get_json(url, cache_key=f"ripe:prefix:{ip}")
        if not data or data.get("status") != "ok":
            return None
        return data.get("data", {})

    async def ripe_as_overview(self, asn: str) -> Optional[Dict]:
        url = RIPESTAT_AS_URL.format(resource=quote(asn))
        data = await self._get_json(url, cache_key=f"ripe:as:{asn}")
        if not data or data.get("status") != "ok":
            return None
        return data.get("data", {})

    # ─────────────────────────────────────────────────────────────────────
    # CAIDA AS Rank (GraphQL)
    # ─────────────────────────────────────────────────────────────────────
    async def caida_as_rank(self, asn: int) -> Optional[Dict]:
        query = """
        query ($asn: Int!) {
          asn(asn: $asn) {
            rank
            asnName
            organization {
              orgName
              country
            }
            cone {
              numberAsns
              numberPrefixes
              numberAddresses
            }
            asnDegree {
              provider
              peer
              customer
              total
            }
            announcing {
              numberPrefixes
              numberAddresses
            }
          }
        }
        """
        payload = {"query": query, "variables": {"asn": asn}}
        data = await self._post_json(
            CAIDA_GRAPHQL_URL, payload, cache_key=f"caida:asn:{asn}"
        )
        if not data or "data" not in data:
            return None
        return data["data"].get("asn")

    # ─────────────────────────────────────────────────────────────────────
    # BGPView (upstreams, downstreams, peers)
    # ─────────────────────────────────────────────────────────────────────
    async def bgpview_asn_info(self, asn: int) -> Optional[Dict]:
        url = BGPVIEW_ASN_URL.format(asn=asn)
        data = await self._get_json(url, cache_key=f"bgpview:asn:{asn}")
        if not data or data.get("status") != "ok":
            return None
        return data.get("data", {})

    async def bgpview_asn_prefixes(self, asn: int) -> Optional[List[Dict]]:
        url = BGPVIEW_PREFIX_URL.format(asn=asn)
        data = await self._get_json(url, cache_key=f"bgpview:prefixes:{asn}")
        if not data or data.get("status") != "ok":
            return None
        return data.get("data", {}).get("ipv4_prefixes", [])

# ═══════════════════════════════════════════════════════════════════════════
# ANALYSE & SCORING
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class ASNAnalysis:
    asn: int
    name: str = ""
    org_name: str = ""
    country: str = ""
    rank: Optional[int] = None
    cone_size: int = 0
    cone_asns: int = 0
    cone_prefixes: int = 0
    cone_addresses: int = 0
    providers: int = 0
    peers: int = 0
    customers: int = 0
    upstreams: List[Dict] = field(default_factory=list)
    downstreams: List[Dict] = field(default_factory=list)
    peer_list: List[Dict] = field(default_factory=list)
    prefixes_count: int = 0
    addresses_count: int = 0
    is_tier1: bool = False
    is_micro_asn: bool = False
    risk_score: int = 0
    risk_level: str = "INCONNU"
    risk_factors: List[str] = field(default_factory=list)
    source_ip: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asn": self.asn,
            "name": self.name,
            "org_name": self.org_name,
            "country": self.country,
            "rank": self.rank,
            "cone_size": self.cone_size,
            "cone_asns": self.cone_asns,
            "cone_prefixes": self.cone_prefixes,
            "cone_addresses": self.cone_addresses,
            "providers": self.providers,
            "peers": self.peers,
            "customers": self.customers,
            "upstreams_count": len(self.upstreams),
            "downstreams_count": len(self.downstreams),
            "peers_count": len(self.peer_list),
            "prefixes_count": self.prefixes_count,
            "addresses_count": self.addresses_count,
            "is_tier1": self.is_tier1,
            "is_micro_asn": self.is_micro_asn,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "risk_factors": self.risk_factors,
            "source_ip": self.source_ip,
        }


def analyze_asn(
    asn: int,
    ripe_data: Optional[Dict],
    caida_data: Optional[Dict],
    bgpview_data: Optional[Dict],
    risk_countries: Set[str],
    scores: Dict[str, int],
    micro_threshold: int,
    source_ip: Optional[str] = None,
) -> ASNAnalysis:
    """Analyse complète d'un ASN à partir des 3 sources."""
    result = ASNAnalysis(asn=asn, source_ip=source_ip)

    # ── RIPEstat ──
    if ripe_data:
        result.name = ripe_data.get("holder", "") or ""
        result.country = (ripe_data.get("country") or "").upper()

    # ── CAIDA AS Rank ──
    if caida_data:
        result.rank = caida_data.get("rank")
        result.name = result.name or caida_data.get("asnName", "")
        org = caida_data.get("organization") or {}
        result.org_name = org.get("orgName", "")
        result.country = result.country or (org.get("country") or "").upper()
        cone = caida_data.get("cone") or {}
        result.cone_asns = cone.get("numberAsns", 0) or 0
        result.cone_prefixes = cone.get("numberPrefixes", 0) or 0
        result.cone_addresses = cone.get("numberAddresses", 0) or 0
        result.cone_size = result.cone_asns  # métrique principale CAIDA
        degree = caida_data.get("asnDegree") or {}
        result.providers = degree.get("provider", 0) or 0
        result.peers = degree.get("peer", 0) or 0
        result.customers = degree.get("customer", 0) or 0
        announcing = caida_data.get("announcing") or {}
        result.prefixes_count = announcing.get("numberPrefixes", 0) or 0
        result.addresses_count = announcing.get("numberAddresses", 0) or 0

    # ── BGPView (topologie) ──
    if bgpview_data:
        result.upstreams = bgpview_data.get("upstreams") or []
        result.downstreams = bgpview_data.get("downstreams") or []
        result.peer_list = bgpview_data.get("peers") or []
        if not result.name:
            result.name = bgpview_data.get("name", "")
        if not result.country:
            country_list = bgpview_data.get("lookup_country") or {}
            result.country = (country_list.get("code") or "").upper()

    # ── Détection Tier-1 ──
    result.is_tier1 = asn in TIER1_ASNAMES

    # ── Détection Micro-ASN ──
    result.is_micro_asn = (
        result.cone_size < micro_threshold
        and result.customers == 0
        and result.rank is not None
        and result.rank > 20000
    )

    # ── SCORING ──
    score = 0
    factors: List[str] = []

    # Micro-ASN
    if result.is_micro_asn:
        score += scores["micro_asn"]
        factors.append(f"micro-ASN (cone={result.cone_size})")

    # Pays à risque
    if result.country in risk_countries:
        score += scores["high_risk_country"]
        factors.append(f"pays à risque ({result.country})")

    # Non classé CAIDA
    if result.rank is None:
        score += scores["no_rank"]
        factors.append("non classé CAIDA")
    elif result.rank > 50000:
        score += scores["high_rank"]
        factors.append(f"rank élevé ({result.rank})")

    # Beaucoup d'upstreams = signe de légitimité
    if len(result.upstreams) > 10:
        score += scores["many_upstreams"]
        factors.append(f"multi-homing ({len(result.upstreams)} upstreams)")

    # Tier-1 = très légitime
    if result.is_tier1:
        score += scores["transit_tier1"]
        factors.append("Tier-1 transit")

    # Mots-clés suspects dans le nom
    name_lower = (result.name + " " + result.org_name).lower()
    if any(kw in name_lower for kw in SUSPICIOUS_AS_KEYWORDS):
        score += scores["bulletproof_keywords"]
        factors.append("mots-clés suspects")

    result.risk_score = max(0, min(100, score))
    result.risk_factors = factors

    if result.risk_score < 15:
        result.risk_level = "FAIBLE"
    elif result.risk_score < 35:
        result.risk_level = "MODÉRÉ"
    elif result.risk_score < 60:
        result.risk_level = "ÉLEVÉ"
    else:
        result.risk_level = "CRITIQUE"

    return result

# ═══════════════════════════════════════════════════════════════════════════
# PIPELINE D'EXPLORATION
# ═══════════════════════════════════════════════════════════════════════════
async def explore_target(
    client: TelecomClient,
    target: str,
    risk_countries: Set[str],
    scores: Dict[str, int],
    micro_threshold: int,
    sem: asyncio.Semaphore,
    progress: Optional[Progress],
    task_id: Optional[int],
    skip_bgpview: bool = False,
    skip_caida: bool = False,
    skip_ripe: bool = False,
) -> Optional[ASNAnalysis]:
    """Explore une IP ou un ASN et retourne l'analyse complète."""
    async with sem:
        target = target.strip()
        if not target:
            if progress and task_id is not None:
                progress.advance(task_id)
            return None

        source_ip: Optional[str] = None
        asn_num: Optional[int] = None

        # ── Détection du type d'entrée ──
        if target.upper().startswith("AS") or target.isdigit():
            # C'est un ASN
            asn_str = target.upper().replace("AS", "")
            try:
                asn_num = int(asn_str)
            except ValueError:
                if progress and task_id is not None:
                    progress.advance(task_id)
                return None
        else:
            # C'est une IP → on cherche l'ASN via RIPE
            source_ip = target
            if not skip_ripe:
                ripe = await client.ripe_prefix_overview(target)
                if ripe and ripe.get("asns"):
                    first_asn = ripe["asns"][0]
                    asn_str = str(first_asn.get("asn", "")).replace("AS", "")
                    try:
                        asn_num = int(asn_str)
                    except (ValueError, TypeError):
                        pass

        if asn_num is None:
            if progress and task_id is not None:
                progress.advance(task_id)
            return None

        # ── Requêtes parallèles vers les 3 APIs ──
        tasks = []
        if not skip_ripe:
            tasks.append(client.ripe_as_overview(f"AS{asn_num}"))
        else:
            tasks.append(asyncio.sleep(0))
        if not skip_caida:
            tasks.append(client.caida_as_rank(asn_num))
        else:
            tasks.append(asyncio.sleep(0))
        if not skip_bgpview:
            tasks.append(client.bgpview_asn_info(asn_num))
        else:
            tasks.append(asyncio.sleep(0))

        ripe_data, caida_data, bgpview_data = await asyncio.gather(*tasks)

        # ── Analyse & scoring ──
        analysis = analyze_asn(
            asn=asn_num,
            ripe_data=ripe_data if not skip_ripe else None,
            caida_data=caida_data if not skip_caida else None,
            bgpview_data=bgpview_data if not skip_bgpview else None,
            risk_countries=risk_countries,
            scores=scores,
            micro_threshold=micro_threshold,
            source_ip=source_ip,
        )

        if progress and task_id is not None:
            progress.advance(task_id)
        return analysis

async def run_exploration(args) -> List[ASNAnalysis]:
    """Pipeline principal : lit les cibles, explore, retourne les analyses."""
    # ── Lecture des cibles ──
    input_path = Path(args.input)
    if not input_path.exists():
        if RICH:
            console.print(f"[red]✘ fichier introuvable : {input_path}[/]")
        else:
            print(f"✘ fichier introuvable : {input_path}", file=sys.stderr)
        return []

    raw_lines = input_path.read_text(encoding="utf-8").splitlines()
    targets = sorted({
        line.strip() for line in raw_lines
        if line.strip() and not line.strip().startswith("#")
    })

    if not targets:
        if RICH:
            console.print("[red]✘ aucune cible valide[/]")
        return []

    # ── Config ──
    risk_countries = set(args.risk_countries.upper().split(",")) if args.risk_countries else DEFAULT_HIGH_RISK_COUNTRIES
    scores = DEFAULT_SCORES.copy()
    if args.score_micro_asn is not None:
        scores["micro_asn"] = args.score_micro_asn
    if args.score_risk_country is not None:
        scores["high_risk_country"] = args.score_risk_country
    if args.score_bulletproof is not None:
        scores["bulletproof_keywords"] = args.score_bulletproof

    # ── Cache ──
    cache_path = Path(args.cache)
    cache = CacheDB(cache_path, ttl=args.cache_ttl)

    # ── Client ──
    client = TelecomClient(cache, timeout=args.timeout, use_tor=args.tor)

    # ── Progress ──
    progress: Optional[Progress] = None
    task_id: Optional[int] = None
    if RICH and not args.quiet:
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[cyan]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        )
        progress.start()
        task_id = progress.add_task("Exploration", total=len(targets))

    # ── Exploration ──
    sem = asyncio.Semaphore(args.concurrency)
    tasks = [
        explore_target(
            client=client,
            target=t,
            risk_countries=risk_countries,
            scores=scores,
            micro_threshold=args.micro_threshold,
            sem=sem,
            progress=progress,
            task_id=task_id,
            skip_bgpview=args.skip_bgpview,
            skip_caida=args.skip_caida,
            skip_ripe=args.skip_ripe,
        )
        for t in targets
    ]
    results_raw = await asyncio.gather(*tasks)
    results: List[ASNAnalysis] = [r for r in results_raw if r is not None]

    if progress:
        progress.stop()
    await client.close()
    cache.close()

    return results

# ═══════════════════════════════════════════════════════════════════════════
# EXPORTS
# ═══════════════════════════════════════════════════════════════════════════
def export_json(results: List[ASNAnalysis], path: Path) -> None:
    data = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "tool": f"{TOOL_NAME} v{VERSION}",
        "count": len(results),
        "results": [r.to_dict() for r in results],
    }
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

def export_jsonl(results: List[ASNAnalysis], path: Path) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")

def export_csv(results: List[ASNAnalysis], path: Path) -> None:
    if not results:
        return
    fieldnames = list(results[0].to_dict().keys())
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        w.writeheader()
        for r in results:
            row = r.to_dict()
            row["risk_factors"] = " | ".join(row["risk_factors"])
            w.writerow(row)

def export_markdown(results: List[ASNAnalysis], path: Path) -> None:
    lines = [
        f"# {TOOL_NAME} — Rapport d'Exploration",
        f"*Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}*",
        "",
        f"**Total ASNs analysés :** {len(results)}",
        "",
        "| ASN | Nom | Pays | Rank | Cône | Risque | Score |",
        "|-----|-----|------|------|------|--------|-------|",
    ]
    for r in sorted(results, key=lambda x: -x.risk_score):
        name = (r.name or "?")[:30]
        lines.append(
            f"| AS{r.asn} | {name} | {r.country or '—'} | "
            f"{r.rank or '—'} | {r.cone_size} | {r.risk_level} | {r.risk_score} |"
        )
    lines.append("")
    lines.append("## Détails des ASNs à risque")
    lines.append("")
    for r in sorted(results, key=lambda x: -x.risk_score):
        if r.risk_score >= 35:
            lines.append(f"### AS{r.asn} — {r.name}")
            lines.append(f"- **Pays :** {r.country or '—'}")
            lines.append(f"- **Organisation :** {r.org_name or '—'}")
            lines.append(f"- **Rank CAIDA :** {r.rank or '—'}")
            lines.append(f"- **Cône client :** {r.cone_size} ASNs")
            lines.append(f"- **Upstreams :** {len(r.upstreams)}")
            lines.append(f"- **Downstreams :** {len(r.downstreams)}")
            lines.append(f"- **Peers :** {len(r.peer_list)}")
            lines.append(f"- **Score de risque :** {r.risk_score}/100 ({r.risk_level})")
            if r.risk_factors:
                lines.append(f"- **Facteurs :** {', '.join(r.risk_factors)}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")

# ═══════════════════════════════════════════════════════════════════════════
# UI RICH — AFFICHAGE CYBER-FENGSHUI 🎨
# ═══════════════════════════════════════════════════════════════════════════
def build_stats_panel(results: List[ASNAnalysis]) -> Panel:
    """Panel de statistiques globales."""
    counts = {"CRITIQUE": 0, "ÉLEVÉ": 0, "MODÉRÉ": 0, "FAIBLE": 0, "INCONNU": 0}
    countries: Dict[str, int] = defaultdict(int)
    tier1_count = 0
    micro_count = 0
    for r in results:
        counts[r.risk_level] += 1
        if r.country:
            countries[r.country] += 1
        if r.is_tier1:
            tier1_count += 1
        if r.is_micro_asn:
            micro_count += 1

    total = max(1, len(results))

    def bar(label: str, n: int, color: str) -> str:
        width = 30
        filled = int(width * n / total)
        return f"[{color}]{label:10}[/{color}] [{'█' * filled}{'░' * (width - filled)}] {n:>4} ({100*n/total:5.1f}%)"

    top_countries = sorted(countries.items(), key=lambda x: -x[1])[:5]
    country_str = "  ".join(f"[cyan]{c}[/]({n})" for c, n in top_countries)

    lines = [
        f"[bold]ASNs[/] analysés      : [bright_cyan]{len(results)}[/]",
        f"[bold]Tier-1[/] détectés     : [green]{tier1_count}[/]",
        f"[bold]Micro-ASNs[/] détectés : [orange3]{micro_count}[/]",
        "",
        "[bold underline]DISTRIBUTION DU RISQUE[/]",
        bar("CRITIQUE", counts["CRITIQUE"], "bright_red"),
        bar("ÉLEVÉ", counts["ÉLEVÉ"], "orange3"),
        bar("MODÉRÉ", counts["MODÉRÉ"], "yellow"),
        bar("FAIBLE", counts["FAIBLE"], "green"),
        "",
        f"[bold]TOP PAYS[/]  {country_str}",
    ]
    return Panel(
        "\n".join(lines),
        title="[bold bright_cyan]🌐 MISSION STATUS — TELECOM EXPLORER[/]",
        border_style="bright_cyan",
        box=box.HEAVY_EDGE,
    )

def build_results_table(results: List[ASNAnalysis], limit: int = 50) -> Table:
    """Table des résultats avec gradient de risque."""
    title = "[bold]🎯 ASN INTELLIGENCE RESULTS[/]"
    t = Table(
        title=title,
        box=box.HEAVY_EDGE,
        border_style="bright_cyan",
        header_style="bold magenta1",
        show_lines=True,
        expand=True,
    )
    t.add_column("#", style="dim", width=4, justify="right")
    t.add_column("ASN", style="bright_cyan", width=8)
    t.add_column("Opérateur", style="magenta1", ratio=3)
    t.add_column("Pays", justify="center", width=5)
    t.add_column("Rank", justify="right", width=7)
    t.add_column("Cône", justify="right", width=7)
    t.add_column("Up/Dw/Pr", justify="center", width=10)
    t.add_column("Risque", justify="center", ratio=2)

    color_map = {
        "FAIBLE": "green",
        "MODÉRÉ": "yellow",
        "ÉLEVÉ": "orange3",
        "CRITIQUE": "bright_red",
        "INCONNU": "dim",
    }

    sorted_results = sorted(results, key=lambda x: -x.risk_score)
    for i, r in enumerate(sorted_results[:limit], 1):
        col = color_map.get(r.risk_level, "dim")
        risque = f"[bold {col}]{r.risk_level}[/] ({r.risk_score})"
        name = r.name or "—"
        if len(name) > 35:
            name = name[:33] + "…"
        up_dw_pr = f"{len(r.upstreams)}/{len(r.downstreams)}/{len(r.peer_list)}"
        tier1_mark = " [bold green]★[/]" if r.is_tier1 else ""
        micro_mark = " [bold orange3]⚠[/]" if r.is_micro_asn else ""
        t.add_row(
            str(i),
            f"AS{r.asn}",
            name + tier1_mark + micro_mark,
            r.country or "—",
            str(r.rank) if r.rank else "—",
            str(r.cone_size),
            up_dw_pr,
            risque,
        )
    return t

def build_high_risk_panel(results: List[ASNAnalysis]) -> Optional[Panel]:
    """Panel dédié aux ASNs à risque élevé/critique."""
    high_risk = [r for r in results if r.risk_score >= 35]
    if not high_risk:
        return None
    t = Table.grid(padding=(0, 2), expand=True)
    t.add_column("ASN", style="bold bright_red", ratio=1)
    t.add_column("OPÉRATEUR", style="magenta1", ratio=3)
    t.add_column("PAYS", justify="center", width=5)
    t.add_column("SCORE", justify="right", width=6)
    t.add_column("FACTEURS", style="yellow", ratio=4)

    for r in sorted(high_risk, key=lambda x: -x.risk_score)[:15]:
        factors = ", ".join(r.risk_factors[:3])
        if len(r.risk_factors) > 3:
            factors += f" [dim](+{len(r.risk_factors)-3})[/]"
        t.add_row(
            f"AS{r.asn}",
            (r.name or "—")[:30],
            r.country or "—",
            str(r.risk_score),
            factors,
        )
    return Panel(
        t,
        title="[bold bright_red]⚠️  ASNs À HAUT RISQUE — INVESTIGATION RECOMMANDÉE[/]",
        subtitle="[dim]Micro-ASN, pays à risque, mots-clés suspects, non classés CAIDA[/]",
        border_style="bright_red",
        box=box.DOUBLE_EDGE,
    )

def show_results(results: List[ASNAnalysis], out_path: Path, quiet: bool) -> None:
    if quiet or not RICH:
        for r in sorted(results, key=lambda x: -x.risk_score)[:20]:
            print(f"AS{r.asn:8} {r.risk_level:10} ({r.risk_score:3}) {r.name[:40]}")
        return
    console.print(build_banner())
    console.print(Rule(style="bright_cyan"))
    console.print(build_stats_panel(results))
    console.print()
    high_risk_panel = build_high_risk_panel(results)
    if high_risk_panel:
        console.print(high_risk_panel)
        console.print()
    console.print(build_results_table(results, limit=50))
    if len(results) > 50:
        console.print(f"[dim]… {len(results) - 50} ASNs supplémentaires dans le fichier exporté[/]")
    console.print()
    footer = Panel(
        f"[green]✔[/] {len(results)} ASNs analysés → [bold bright_cyan]{out_path}[/]\n"
        f"[dim]Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} · {TOOL_NAME} v{VERSION}[/]",
        border_style="green",
        box=box.ROUNDED,
    )
    console.print(footer)

# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{VERSION} — Exploration des Opérateurs Telecom Mondiaux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  %(prog)s targets.txt
  %(prog)s targets.txt -o rapport.json --format json
  %(prog)s asns.txt --skip-bgpview --micro-threshold 50
  %(prog)s mixed.txt --tor --concurrency 10 --risk-countries RU,CN,KP
  %(prog)s ips.txt --format csv -o rapport.csv
  %(prog)s ips.txt --format markdown -o rapport.md

Formats de fichier d'entrée supportés :
  - Une IP par ligne (ex: 8.8.8.8)
  - Un ASN par ligne (ex: AS13335 ou 13335)
  - Mixte IP + ASN
  - Commentaires avec #
""",
    )

    # ── Entrée / Sortie ──
    p.add_argument("input", help="Fichier de cibles (IPs et/ou ASNs, un par ligne)")
    p.add_argument("-o", "--output", default=None,
                   help="Fichier de sortie (défaut: <input>.telecom.json)")
    p.add_argument("-f", "--format", choices=["json", "jsonl", "csv", "markdown", "md"],
                   default="json", help="Format de sortie (défaut: json)")
    p.add_argument("--quiet", action="store_true", help="Mode silencieux (pas d'UI Rich)")

    # ── Sources de données ──
    p.add_argument("--skip-ripe", action="store_true", help="Désactive RIPEstat")
    p.add_argument("--skip-caida", action="store_true", help="Désactive CAIDA AS Rank")
    p.add_argument("--skip-bgpview", action="store_true", help="Désactive BGPView (topologie)")

    # ── Performance ──
    p.add_argument("-c", "--concurrency", type=int, default=CONCURRENCY,
                   help=f"Requêtes simultanées (défaut: {CONCURRENCY})")
    p.add_argument("-t", "--timeout", type=int, default=TIMEOUT,
                   help=f"Timeout par requête en secondes (défaut: {TIMEOUT})")
    p.add_argument("--tor", action="store_true",
                   help="Route le trafic via Tor (SOCKS5 127.0.0.1:9050)")

    # ── Cache ──
    p.add_argument("--cache", default=".telecom_explorer_cache.sqlite",
                   help="Fichier cache SQLite (défaut: .telecom_explorer_cache.sqlite)")
    p.add_argument("--cache-ttl", type=int, default=CACHE_TTL,
                   help=f"TTL du cache en secondes (défaut: {CACHE_TTL}, 24h)")

    # ── Analyse & Scoring ──
    p.add_argument("--risk-countries", default=None,
                   help="Pays à risque (CSV, ex: RU,CN,KP,IR). Défaut: liste interne")
    p.add_argument("--micro-threshold", type=int, default=100,
                   help="Seuil de cône client pour 'micro-ASN' (défaut: 100)")
    p.add_argument("--score-micro-asn", type=int, default=None,
                   help=f"Score + pour micro-ASN (défaut: {DEFAULT_SCORES['micro_asn']})")
    p.add_argument("--score-risk-country", type=int, default=None,
                   help=f"Score + pour pays à risque (défaut: {DEFAULT_SCORES['high_risk_country']})")
    p.add_argument("--score-bulletproof", type=int, default=None,
                   help=f"Score + pour mots-clés suspects (défaut: {DEFAULT_SCORES['bulletproof_keywords']})")

    return p

def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if aiohttp is None:
        print("⚠ aiohttp requis : pip install aiohttp", file=sys.stderr)
        return 1

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"✘ fichier introuvable : {input_path}", file=sys.stderr)
        return 1

    # ── Détermination du fichier de sortie ──
    if args.output:
        out_path = Path(args.output)
    else:
        fmt_ext = {"json": ".json", "jsonl": ".jsonl", "csv": ".csv",
                   "markdown": ".md", "md": ".md"}
        out_path = input_path.with_suffix(
            f".telecom{fmt_ext.get(args.format, '.json')}"
        )

    # ── Lancement ──
    if RICH and not args.quiet:
        console.print(build_banner())
        console.print(Rule(style="bright_cyan"))
        console.print(f"[cyan]⏳[/] Exploration de [bold]{input_path}[/]...")
        if args.tor:
            console.print("[yellow]🧅[/] Mode TOR actif (SOCKS5 127.0.0.1:9050)")
        console.print()

    try:
        results = asyncio.run(run_exploration(args))
    except KeyboardInterrupt:
        print("\n⚠ Interruption utilisateur", file=sys.stderr)
        return 130

    if not results:
        if RICH and not args.quiet:
            console.print("[yellow]⚠ Aucune donnée collectée[/]")
        return 0

    # ── Export ──
    fmt = args.format.lower()
    if fmt == "json":
        export_json(results, out_path)
    elif fmt == "jsonl":
        export_jsonl(results, out_path)
    elif fmt == "csv":
        export_csv(results, out_path)
    elif fmt in ("markdown", "md"):
        export_markdown(results, out_path)

    # ── Affichage ──
    show_results(results, out_path, quiet=args.quiet)

    return 0

if __name__ == "__main__":
    sys.exit(main())