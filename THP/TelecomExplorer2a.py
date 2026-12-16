#!/usr/bin/env python3
"""
TelecomExplorer.py v2.0.0 — Exploration des Opérateurs Telecom Mondiaux
+ Détection d'anomalies : RPKI ROA, MOAS, ASPA, cohérence DNS multi-résolveurs.

Usage autorisé uniquement : lab, recherche, OSINT défensif.
Inspiré par : CAIDA AS Rank, RIPEstat, BGPView.io, Cloudflare Radar.

Auteur : Fork IP-Intelligence — Spirit Cold Chisel 🎸
"""
from __future__ import annotations
import argparse
import asyncio
import csv
import json
import os
import random
import socket
import sqlite3
import struct
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, List, Set, Tuple
from urllib.parse import quote

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    import dns.asyncresolver
    import dns.resolver
    DNSPYTHON = True
except ImportError:
    DNSPYTHON = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.rule import Rule
    from rich.align import Align
    from rich.progress import (Progress, SpinnerColumn, BarColumn, TextColumn,
                                TimeElapsedColumn, TimeRemainingColumn,
                                MofNCompleteColumn, TaskProgressColumn)
    from rich.live import Live
    from rich.layout import Layout
    from rich import box
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTES & CONFIGURATION DÉFAUT
# ═══════════════════════════════════════════════════════════════════════════
VERSION = "2.0.0"
TOOL_NAME = "TelecomExplorer"

# APIs utilisées
RIPESTAT_PREFIX_URL = "https://stat.ripe.net/data/prefix-overview/data.json?resource={resource}"
RIPESTAT_AS_URL = "https://stat.ripe.net/data/as-overview/data.json?resource={resource}"
RIPESTAT_RPKI_URL = "https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}"
CAIDA_GRAPHQL_URL = "https://api.asrank.caida.org/v2/graphql"
BGPVIEW_ASN_URL = "https://api.bgpview.io/asn/{asn}"
BGPVIEW_PREFIX_URL = "https://api.bgpview.io/asn/{asn}/prefixes"
CLOUDFLARE_ASPA_URL = "https://api.cloudflare.com/client/v4/radar/bgp/rpki/aspa/timeseries"

# DNS
DNS_RESOLVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"]
DNS_TIMEOUT = 3

# Pays à risque (configurable via --risk-countries)
DEFAULT_HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "IR", "SY", "BY", "VE", "CU"}

# Seuils de scoring (configurables via CLI)
DEFAULT_SCORES = {
    "micro_asn": 20,
    "high_risk_country": 15,
    "no_rank": 10,
    "high_rank": 5,
    "many_upstreams": -5,
    "transit_tier1": -15,
    "bulletproof_keywords": 25,
}

# Pondération des anomalies (s'ajoute au score existant)
ANOMALY_SCORES = {
    "rpki_invalid": 25,
    "moas_detected": 20,
    "dns_inconsistent": 30,
    "aspa_invalid": 15,
    "aspa_not_deployed": 0,
}

# Mots-clés suspects dans les noms d'AS
SUSPICIOUS_AS_KEYWORDS = (
    "bulletproof", "offshore", "anonymous", "privacy", "shield",
    "dark", "ghost", "hidden", "secure", "private", "vpn",
    "hosting", "vps", "dedicated", "datacenter", "colocation",
)

# Tier-1 connus
TIER1_ASNAMES = {
    3356, 2914, 1299, 6453, 6762, 701, 3549, 3320, 12956, 7922, 7018, 6461,
}

TIMEOUT = 10
CONCURRENCY = 20
CACHE_TTL = 86400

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
    t = Text()
    n = max(1, len(colors) - 1)
    for i, ch in enumerate(text):
        c = colors[min(int(i * n / max(1, len(text) - 1)), n)]
        t.append(ch, style=c)
    return t

def build_banner() -> Table:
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
# CLIENT API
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

    async def _get_json(self, url: str, cache_key: Optional[str] = None,
                        headers: Optional[Dict] = None) -> Optional[Dict]:
        if cache_key:
            cached = self.cache.get(cache_key)
            if cached is not None:
                return cached
        try:
            session = await self._get_session()
            async with session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json(content_type=None)
                if cache_key:
                    self.cache.set(cache_key, data)
                return data
        except Exception:
            return None

    async def _post_json(self, url: str, payload: Dict,
                         cache_key: Optional[str] = None) -> Optional[Dict]:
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

    async def ripe_rpki_validation(self, asn: int, prefix: str) -> Optional[Dict]:
        url = RIPESTAT_RPKI_URL.format(asn=asn, prefix=quote(prefix, safe=""))
        data = await self._get_json(url, cache_key=f"rpki:{asn}:{prefix}")
        if not data or data.get("status") != "ok":
            return None
        return data.get("data", {})

    # ─────────────────────────────────────────────────────────────────────
    # CAIDA AS Rank
    # ─────────────────────────────────────────────────────────────────────
    async def caida_as_rank(self, asn: int) -> Optional[Dict]:
        query = """
        query ($asn: Int!) {
          asn(asn: $asn) {
            rank
            asnName
            organization { orgName country }
            cone { numberAsns numberPrefixes numberAddresses }
            asnDegree { provider peer customer total }
            announcing { numberPrefixes numberAddresses }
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
    # BGPView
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
# DÉTECTION D'ANOMALIES — RPKI / MOAS / ASPA / DNS
# ═══════════════════════════════════════════════════════════════════════════

async def _resolve_dns_raw(domain: str, resolver: str) -> Optional[List[str]]:
    """Fallback sans dnspython : requête DNS UDP minimale pour A records."""
    try:
        txid = random.randint(0, 65535)
        flags = 0x0100
        qname = b"".join(
            bytes([len(p)]) + p.encode() for p in domain.split(".")
        ) + b"\x00"
        query = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

        loop = asyncio.get_event_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(DNS_TIMEOUT)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, query, (resolver, 53))
            data, _ = await asyncio.wait_for(
                loop.sock_recvfrom(sock, 512), timeout=DNS_TIMEOUT
            )
        finally:
            sock.close()

        # Parsing minimal des A records
        ancount = struct.unpack("!H", data[6:8])[0]
        if ancount == 0:
            return None
        # Skip header + question
        idx = 12
        while idx < len(data) and data[idx] != 0:
            idx += data[idx] + 1
        idx += 5  # null + qtype + qclass
        ips = []
        for _ in range(ancount):
            # Skip name (pointer or labels)
            if idx >= len(data):
                break
            if (data[idx] & 0xC0) == 0xC0:
                idx += 2
            else:
                while idx < len(data) and data[idx] != 0:
                    idx += data[idx] + 1
                idx += 1
            if idx + 10 > len(data):
                break
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[idx:idx+10])
            idx += 10
            if rtype == 1 and rdlength == 4:
                ip = ".".join(str(b) for b in data[idx:idx+4])
                ips.append(ip)
            idx += rdlength
        return ips if ips else None
    except Exception:
        return None


async def _resolve_dns(domain: str, resolver: str) -> Optional[List[str]]:
    """Résolution A via dnspython si disponible, sinon fallback raw UDP."""
    if DNSPYTHON:
        try:
            res = dns.asyncresolver.Resolver(configure=False)
            res.nameservers = [resolver]
            res.timeout = DNS_TIMEOUT
            res.lifetime = DNS_TIMEOUT
            answers = await res.resolve(domain, "A")
            ips = sorted(str(r) for r in answers)
            return ips if ips else None
        except Exception:
            return None
    return await _resolve_dns_raw(domain, resolver)


async def detect_dns_consistency(domain: str) -> Tuple[str, Dict]:
    """Compare les réponses A de 4 résolveurs publics."""
    tasks = [_resolve_dns(domain, r) for r in DNS_RESOLVERS]
    results = await asyncio.gather(*tasks)

    valid = {r: ips for r, ips in zip(DNS_RESOLVERS, results) if ips}
    if len(valid) < 2:
        return "UNKNOWN", {"resolvers": valid, "reason": "too_few_responses"}

    sets = {r: set(ips) for r, ips in valid.items()}
    baseline = sets[next(iter(sets))]
    inconsistent = {r: sorted(ips) for r, ips in sets.items() if ips != baseline}

    if inconsistent:
        return "INCONSISTENT", {
            "resolvers": {r: sorted(ips) for r, ips in sets.items()},
            "divergent": inconsistent,
        }
    return "CONSISTENT", {"resolvers": {r: sorted(ips) for r, ips in sets.items()}}


async def check_rpki(client: TelecomClient, asn: int, prefix: str) -> Tuple[str, List[Dict]]:
    """Interroge RIPE Stat pour l'état RPKI d'un couple (ASN, préfixe)."""
    data = await client.ripe_rpki_validation(asn, prefix)
    if not data:
        return "UNKNOWN", []
    status = (data.get("status") or "UNKNOWN").upper()
    roas = data.get("validating_roas", []) or []
    return status, roas


async def check_aspa(client: TelecomClient, asn: int,
                     cf_token: Optional[str] = None) -> str:
    """Vérifie l'existence d'un objet ASPA pour un ASN via Cloudflare Radar.
    Sans token : retourne UNKNOWN (état normal en 2026, ASPA peu déployé)."""
    if not cf_token:
        return "UNKNOWN"
    try:
        url = f"{CLOUDFLARE_ASPA_URL}?asn={asn}"
        headers = {"Authorization": f"Bearer {cf_token}"}
        data = await client._get_json(url, cache_key=f"aspa:{asn}", headers=headers)
        if not data:
            return "UNKNOWN"
        result = data.get("result", {})
        if not result:
            return "NOT-DEPLOYED"
        # Si des données ASPA existent pour cet ASN
        if result.get("aspa") or result.get("data"):
            return "PRESENT"
        return "NOT-DEPLOYED"
    except Exception:
        return "UNKNOWN"


async def detect_anomalies(
    client: TelecomClient,
    asn: int,
    prefix: Optional[str],
    domain: Optional[str],
    cf_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Détection combinée : RPKI + MOAS + ASPA + DNS."""
    result = {
        "rpki_status": "UNKNOWN",
        "rpki_details": [],
        "moas_detected": False,
        "moas_origins": [],
        "aspa_status": "UNKNOWN",
        "dns_consistency": "UNKNOWN",
        "dns_details": {},
        "anomaly_score": 0,
        "anomaly_factors": [],
    }

    # ── RPKI ──
    if prefix:
        rpki_status, roas = await check_rpki(client, asn, prefix)
        result["rpki_status"] = rpki_status
        result["rpki_details"] = roas
        if rpki_status == "INVALID":
            result["anomaly_score"] += ANOMALY_SCORES["rpki_invalid"]
            result["anomaly_factors"].append(f"RPKI invalid ({prefix})")

    # ── MOAS ──
    if prefix:
        try:
            url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={quote(prefix, safe='')}"
            data = await client._get_json(url, cache_key=f"moas:{prefix}")
            if data and data.get("status") == "ok":
                asns = data.get("data", {}).get("asns", [])
                origins = [str(a.get("asn")) for a in asns if a.get("asn")]
                if len(origins) > 1:
                    result["moas_detected"] = True
                    result["moas_origins"] = origins
                    result["anomaly_score"] += ANOMALY_SCORES["moas_detected"]
                    result["anomaly_factors"].append(f"MOAS: {', '.join(origins)}")
        except Exception:
            pass

    # ── ASPA ──
    result["aspa_status"] = await check_aspa(client, asn, cf_token)
    if result["aspa_status"] == "INVALID":
        result["anomaly_score"] += ANOMALY_SCORES["aspa_invalid"]
        result["anomaly_factors"].append("ASPA invalid")

    # ── DNS ──
    if domain:
        consistency, details = await detect_dns_consistency(domain)
        result["dns_consistency"] = consistency
        result["dns_details"] = details
        if consistency == "INCONSISTENT":
            result["anomaly_score"] += ANOMALY_SCORES["dns_inconsistent"]
            result["anomaly_factors"].append(f"DNS inconsistent ({domain})")

    return result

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

    # ── Anomalies (v2) ──
    rpki_status: str = "UNKNOWN"
    rpki_details: List[Dict] = field(default_factory=list)
    moas_detected: bool = False
    moas_origins: List[str] = field(default_factory=list)
    aspa_status: str = "UNKNOWN"
    dns_consistency: str = "UNKNOWN"
    dns_details: Dict[str, Any] = field(default_factory=dict)
    anomaly_factors: List[str] = field(default_factory=list)
    anomaly_score: int = 0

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
            # v2
            "rpki_status": self.rpki_status,
            "moas_detected": self.moas_detected,
            "moas_origins": self.moas_origins,
            "aspa_status": self.aspa_status,
            "dns_consistency": self.dns_consistency,
            "anomaly_score": self.anomaly_score,
            "anomaly_factors": self.anomaly_factors,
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
    result = ASNAnalysis(asn=asn, source_ip=source_ip)

    if ripe_data:
        result.name = ripe_data.get("holder", "") or ""
        result.country = (ripe_data.get("country") or "").upper()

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
        result.cone_size = result.cone_asns
        degree = caida_data.get("asnDegree") or {}
        result.providers = degree.get("provider", 0) or 0
        result.peers = degree.get("peer", 0) or 0
        result.customers = degree.get("customer", 0) or 0
        announcing = caida_data.get("announcing") or {}
        result.prefixes_count = announcing.get("numberPrefixes", 0) or 0
        result.addresses_count = announcing.get("numberAddresses", 0) or 0

    if bgpview_data:
        result.upstreams = bgpview_data.get("upstreams") or []
        result.downstreams = bgpview_data.get("downstreams") or []
        result.peer_list = bgpview_data.get("peers") or []
        if not result.name:
            result.name = bgpview_data.get("name", "")
        if not result.country:
            country_list = bgpview_data.get("lookup_country") or {}
            result.country = (country_list.get("code") or "").upper()

    result.is_tier1 = asn in TIER1_ASNAMES
    result.is_micro_asn = (
        result.cone_size < micro_threshold
        and result.customers == 0
        and result.rank is not None
        and result.rank > 20000
    )

    score = 0
    factors: List[str] = []

    if result.is_micro_asn:
        score += scores["micro_asn"]
        factors.append(f"micro-ASN (cone={result.cone_size})")

    if result.country in risk_countries:
        score += scores["high_risk_country"]
        factors.append(f"pays à risque ({result.country})")

    if result.rank is None:
        score += scores["no_rank"]
        factors.append("non classé CAIDA")
    elif result.rank > 50000:
        score += scores["high_rank"]
        factors.append(f"rank élevé ({result.rank})")

    if len(result.upstreams) > 10:
        score += scores["many_upstreams"]
        factors.append(f"multi-homing ({len(result.upstreams)} upstreams)")

    if result.is_tier1:
        score += scores["transit_tier1"]
        factors.append("Tier-1 transit")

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
# UI DE PROGRESSION ENRICHIE
# ═══════════════════════════════════════════════════════════════════════════

class LiveMonitor:
    """Panneau live affichant progression + compteurs d'anomalies + dernières alertes."""
    def __init__(self, total: int):
        self.total = total
        self.done = 0
        self.rpki_invalid = 0
        self.moas = 0
        self.dns_inconsistent = 0
        self.aspa_present = 0
        self.alerts: List[str] = []
        self.start_time = time.time()
        self.layout = Layout()
        self.progress = Progress(
            SpinnerColumn(style="bright_cyan"),
            TextColumn("[bold bright_cyan]{task.description}"),
            BarColumn(bar_width=40, complete_style="bright_cyan",
                      finished_style="green", pulse_style="magenta1"),
            MofNCompleteColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
            transient=False,
        )
        self.task_id = self.progress.add_task("Exploration", total=total)
        self.layout.split_column(
            Layout(name="progress", size=3),
            Layout(name="counters", size=5),
            Layout(name="alerts", size=8),
        )

    def advance(self, anomaly_factors: Optional[List[str]] = None,
                rpki: str = "UNKNOWN", moas: bool = False,
                dns: str = "UNKNOWN", aspa: str = "UNKNOWN",
                asn: int = 0, name: str = ""):
        self.done += 1
        if rpki == "INVALID":
            self.rpki_invalid += 1
        if moas:
            self.moas += 1
        if dns == "INCONSISTENT":
            self.dns_inconsistent += 1
        if aspa == "PRESENT":
            self.aspa_present += 1
        if anomaly_factors:
            for f in anomaly_factors:
                self.alerts.append(f"[bold bright_red]AS{asn}[/] {(name or '')[:20]} — {f}")
            if len(self.alerts) > 6:
                self.alerts = self.alerts[-6:]
        self.progress.advance(self.task_id)

    def _counters_panel(self) -> Panel:
        elapsed = time.time() - self.start_time
        rate = self.done / elapsed if elapsed > 0 else 0
        remaining = (self.total - self.done) / rate if rate > 0 else 0
        lines = [
            f"[bold]Progression[/] : [bright_cyan]{self.done}/{self.total}[/]  "
            f"[dim]({rate:.1f} cibles/s, ETA {remaining:.0f}s)[/]",
            f"[bold bright_red]RPKI invalid[/] : {self.rpki_invalid}   "
            f"[bold orange3]MOAS[/] : {self.moas}   "
            f"[bold magenta1]DNS inconsistent[/] : {self.dns_inconsistent}   "
            f"[bold green]ASPA present[/] : {self.aspa_present}",
        ]
        return Panel("\n".join(lines), border_style="bright_cyan", box=box.ROUNDED)

    def _alerts_panel(self) -> Panel:
        if not self.alerts:
            body = "[dim]Aucune anomalie détectée pour l'instant…[/]"
        else:
            body = "\n".join(reversed(self.alerts[-6:]))
        return Panel(body, title="[bold bright_red]⚠ DERNIÈRES ANOMALIES[/]",
                     border_style="bright_red", box=box.ROUNDED)

    def render(self) -> Layout:
        self.layout["progress"].update(self.progress)
        self.layout["counters"].update(self._counters_panel())
        self.layout["alerts"].update(self._alerts_panel())
        return self.layout

# ═══════════════════════════════════════════════════════════════════════════
# PIPELINE D'EXPLORATION
# ═══════════════════════════════════════════════════════════════════════════

def _is_domain(target: str) -> bool:
    t = target.strip().lower()
    if t.startswith("as") or t.replace(".", "").isdigit():
        return False
    return "." in t and not t.replace(".", "").isdigit()


async def explore_target(
    client: TelecomClient,
    target: str,
    risk_countries: Set[str],
    scores: Dict[str, int],
    micro_threshold: int,
    sem: asyncio.Semaphore,
    monitor: Optional[LiveMonitor],
    skip_bgpview: bool = False,
    skip_caida: bool = False,
    skip_ripe: bool = False,
    cf_token: Optional[str] = None,
) -> Optional[ASNAnalysis]:
    async with sem:
        target = target.strip()
        if not target:
            if monitor:
                monitor.advance()
            return None

        source_ip: Optional[str] = None
        asn_num: Optional[int] = None
        domain_for_dns: Optional[str] = None

        if target.upper().startswith("AS") or target.isdigit():
            asn_str = target.upper().replace("AS", "")
            try:
                asn_num = int(asn_str)
            except ValueError:
                if monitor:
                    monitor.advance()
                return None
        elif _is_domain(target):
            domain_for_dns = target
            # On tente de récupérer un ASN via la résolution DNS puis RIPE
            try:
                loop = asyncio.get_event_loop()
                infos = await loop.getaddrinfo(target, None)
                if infos:
                    ip = infos[0][4][0]
                    source_ip = ip
                    if not skip_ripe:
                        ripe = await client.ripe_prefix_overview(ip)
                        if ripe and ripe.get("asns"):
                            first_asn = ripe["asns"][0]
                            asn_str = str(first_asn.get("asn", "")).replace("AS", "")
                            try:
                                asn_num = int(asn_str)
                            except (ValueError, TypeError):
                                pass
            except Exception:
                pass
        else:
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

        if asn_num is None and domain_for_dns is None:
            if monitor:
                monitor.advance()
            return None

        # ── Requêtes parallèles vers les APIs ──
        tasks = []
        if not skip_ripe and asn_num is not None:
            tasks.append(client.ripe_as_overview(f"AS{asn_num}"))
        else:
            tasks.append(asyncio.sleep(0))
        if not skip_caida and asn_num is not None:
            tasks.append(client.caida_as_rank(asn_num))
        else:
            tasks.append(asyncio.sleep(0))
        if not skip_bgpview and asn_num is not None:
            tasks.append(client.bgpview_asn_info(asn_num))
        else:
            tasks.append(asyncio.sleep(0))

        ripe_data, caida_data, bgpview_data = await asyncio.gather(*tasks)

        if asn_num is None:
            # Domaine sans ASN résolu : on crée une analyse minimale
            analysis = ASNAnalysis(asn=0, source_ip=source_ip)
        else:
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

        # ── Anomalies (v2) ──
        prefix_for_rpki: Optional[str] = None
        if source_ip and not skip_ripe:
            ripe_pfx = await client.ripe_prefix_overview(source_ip)
            if ripe_pfx and ripe_pfx.get("prefix"):
                prefix_for_rpki = ripe_pfx["prefix"]
        elif asn_num is not None and not skip_bgpview:
            prefixes = await client.bgpview_asn_prefixes(asn_num)
            if prefixes:
                prefix_for_rpki = prefixes[0].get("prefix")

        anomalies = await detect_anomalies(
            client=client,
            asn=asn_num or 0,
            prefix=prefix_for_rpki,
            domain=domain_for_dns,
            cf_token=cf_token,
        )

        analysis.rpki_status = anomalies["rpki_status"]
        analysis.rpki_details = anomalies["rpki_details"]
        analysis.moas_detected = anomalies["moas_detected"]
        analysis.moas_origins = anomalies["moas_origins"]
        analysis.aspa_status = anomalies["aspa_status"]
        analysis.dns_consistency = anomalies["dns_consistency"]
        analysis.dns_details = anomalies["dns_details"]
        analysis.anomaly_factors = anomalies["anomaly_factors"]
        analysis.anomaly_score = anomalies["anomaly_score"]
        analysis.risk_score = min(100, analysis.risk_score + analysis.anomaly_score)
        if analysis.anomaly_factors:
            analysis.risk_factors.extend(analysis.anomaly_factors)

        if monitor:
            monitor.advance(
                anomaly_factors=anomalies["anomaly_factors"],
                rpki=anomalies["rpki_status"],
                moas=anomalies["moas_detected"],
                dns=anomalies["dns_consistency"],
                aspa=anomalies["aspa_status"],
                asn=asn_num or 0,
                name=analysis.name,
            )
        return analysis


async def run_exploration(args) -> List[ASNAnalysis]:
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

    risk_countries = (
        set(args.risk_countries.upper().split(","))
        if args.risk_countries else DEFAULT_HIGH_RISK_COUNTRIES
    )
    scores = DEFAULT_SCORES.copy()
    if args.score_micro_asn is not None:
        scores["micro_asn"] = args.score_micro_asn
    if args.score_risk_country is not None:
        scores["high_risk_country"] = args.score_risk_country
    if args.score_bulletproof is not None:
        scores["bulletproof_keywords"] = args.score_bulletproof

    cache = CacheDB(Path(args.cache), ttl=args.cache_ttl)
    client = TelecomClient(cache, timeout=args.timeout, use_tor=args.tor)

    monitor: Optional[LiveMonitor] = None
    live: Optional[Live] = None
    if RICH and not args.quiet:
        monitor = LiveMonitor(total=len(targets))
        live = Live(monitor.render(), console=console, refresh_per_second=8,
                    screen=False)
        live.start()

    sem = asyncio.Semaphore(args.concurrency)
    tasks = [
        explore_target(
            client=client,
            target=t,
            risk_countries=risk_countries,
            scores=scores,
            micro_threshold=args.micro_threshold,
            sem=sem,
            monitor=monitor,
            skip_bgpview=args.skip_bgpview,
            skip_caida=args.skip_caida,
            skip_ripe=args.skip_ripe,
            cf_token=args.cf_token,
        )
        for t in targets
    ]

    if live:
        # Boucle de rafraîchissement pendant l'exécution
        async def _refresh():
            while True:
                live.update(monitor.render())
                await asyncio.sleep(0.15)

        refresh_task = asyncio.create_task(_refresh())
        try:
            results_raw = await asyncio.gather(*tasks)
        finally:
            refresh_task.cancel()
            try:
                await refresh_task
            except asyncio.CancelledError:
                pass
            live.stop()
    else:
        results_raw = await asyncio.gather(*tasks)

    results = [r for r in results_raw if r is not None]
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
            row["anomaly_factors"] = " | ".join(row["anomaly_factors"])
            row["moas_origins"] = " | ".join(row["moas_origins"])
            w.writerow(row)

def export_markdown(results: List[ASNAnalysis], path: Path) -> None:
    lines = [
        f"# {TOOL_NAME} v{VERSION} — Rapport d'Exploration",
        f"*Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}*",
        "",
        f"**Total ASNs analysés :** {len(results)}",
        "",
        "| ASN | Nom | Pays | Rank | Cône | RPKI | MOAS | DNS | Risque | Score |",
        "|-----|-----|------|------|------|------|------|-----|--------|-------|",
    ]
    for r in sorted(results, key=lambda x: -x.risk_score):
        name = (r.name or "?")[:30]
        lines.append(
            f"| AS{r.asn} | {name} | {r.country or '—'} | "
            f"{r.rank or '—'} | {r.cone_size} | {r.rpki_status} | "
            f"{'OUI' if r.moas_detected else '—'} | {r.dns_consistency} | "
            f"{r.risk_level} | {r.risk_score} |"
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
            lines.append(f"- **RPKI :** {r.rpki_status}")
            lines.append(f"- **MOAS :** {'OUI — ' + ', '.join(r.moas_origins) if r.moas_detected else 'NON'}")
            lines.append(f"- **ASPA :** {r.aspa_status}")
            lines.append(f"- **DNS consistency :** {r.dns_consistency}")
            lines.append(f"- **Score de risque :** {r.risk_score}/100 ({r.risk_level})")
            if r.risk_factors:
                lines.append(f"- **Facteurs :** {', '.join(r.risk_factors)}")
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")

# ═══════════════════════════════════════════════════════════════════════════
# UI RICH — AFFICHAGE FINAL
# ═══════════════════════════════════════════════════════════════════════════
def build_stats_panel(results: List[ASNAnalysis]) -> Panel:
    counts = {"CRITIQUE": 0, "ÉLEVÉ": 0, "MODÉRÉ": 0, "FAIBLE": 0, "INCONNU": 0}
    countries: Dict[str, int] = defaultdict(int)
    tier1_count = 0
    micro_count = 0
    rpki_invalid = 0
    moas_count = 0
    dns_inconsistent = 0
    aspa_present = 0
    for r in results:
        counts[r.risk_level] += 1
        if r.country:
            countries[r.country] += 1
        if r.is_tier1:
            tier1_count += 1
        if r.is_micro_asn:
            micro_count += 1
        if r.rpki_status == "INVALID":
            rpki_invalid += 1
        if r.moas_detected:
            moas_count += 1
        if r.dns_consistency == "INCONSISTENT":
            dns_inconsistent += 1
        if r.aspa_status == "PRESENT":
            aspa_present += 1

    total = max(1, len(results))

    def bar(label: str, n: int, color: str) -> str:
        width = 30
        filled = int(width * n / total)
        return (f"[{color}]{label:10}[/{color}] "
                f"[{'█' * filled}{'░' * (width - filled)}] {n:>4} ({100*n/total:5.1f}%)")

    top_countries = sorted(countries.items(), key=lambda x: -x[1])[:5]
    country_str = "  ".join(f"[cyan]{c}[/]({n})" for c, n in top_countries)

    lines = [
        f"[bold]ASNs[/] analysés      : [bright_cyan]{len(results)}[/]",
        f"[bold]Tier-1[/] détectés     : [green]{tier1_count}[/]",
        f"[bold]Micro-ASNs[/] détectés : [orange3]{micro_count}[/]",
        f"[bold bright_red]RPKI invalid[/]      : {rpki_invalid}   "
        f"[bold orange3]MOAS[/] : {moas_count}   "
        f"[bold magenta1]DNS inconsistent[/] : {dns_inconsistent}   "
        f"[bold green]ASPA present[/] : {aspa_present}",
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
        title="[bold bright_cyan]🌐 MISSION STATUS — TELECOM EXPLORER v2[/]",
        border_style="bright_cyan",
        box=box.HEAVY_EDGE,
    )

def build_results_table(results: List[ASNAnalysis], limit: int = 50) -> Table:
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
    t.add_column("Anomalies", justify="center", width=14)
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
        anomalies = []
        if r.rpki_status == "INVALID":
            anomalies.append("[bright_red]RPKI✗[/]")
        if r.moas_detected:
            anomalies.append(f"[orange3]MOAS({len(r.moas_origins)})[/]")
        if r.dns_consistency == "INCONSISTENT":
            anomalies.append("[magenta1]DNS✗[/]")
        anom_str = " ".join(anomalies) if anomalies else "—"
        t.add_row(
            str(i),
            f"AS{r.asn}",
            name + tier1_mark + micro_mark,
            r.country or "—",
            str(r.rank) if r.rank else "—",
            str(r.cone_size),
            up_dw_pr,
            anom_str,
            risque,
        )
    return t

def build_high_risk_panel(results: List[ASNAnalysis]) -> Optional[Panel]:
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
        subtitle="[dim]Micro-ASN, pays à risque, RPKI invalid, MOAS, DNS inconsistant, mots-clés suspects[/]",
        border_style="bright_red",
        box=box.DOUBLE_EDGE,
    )

def show_results(results: List[ASNAnalysis], out_path: Path, quiet: bool) -> None:
    if quiet or not RICH:
        for r in sorted(results, key=lambda x: -x.risk_score)[:20]:
            anom = ""
            if r.rpki_status == "INVALID":
                anom += "RPKI-INVALID "
            if r.moas_detected:
                anom += f"MOAS({len(r.moas_origins)}) "
            if r.dns_consistency == "INCONSISTENT":
                anom += "DNS-INCONSISTENT "
            print(f"AS{r.asn:8} {r.risk_level:10} ({r.risk_score:3}) {anom}{r.name[:40]}")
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
        f"[dim]Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} · "
        f"{TOOL_NAME} v{VERSION}[/]",
        border_style="green",
        box=box.ROUNDED,
    )
    console.print(footer)

# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=f"{TOOL_NAME} v{VERSION} — Exploration des Opérateurs Telecom Mondiaux + Détection d'anomalies",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  %(prog)s targets.txt
  %(prog)s targets.txt -o rapport.json --format json
  %(prog)s mixed.txt --cf-token $CF_TOKEN
  %(prog)s ips.txt --format csv -o rapport.csv
  %(prog)s domains.txt --skip-caida --skip-bgpview

Formats d'entrée supportés :
  - IP par ligne (ex: 8.8.8.8)
  - ASN par ligne (ex: AS13335 ou 13335)
  - Domaine par ligne (ex: example.com) → check DNS consistency
  - Mixte IP + ASN + domaine
  - Commentaires avec #
""",
    )

    p.add_argument("input", help="Fichier de cibles (IP, ASN, domaine)")
    p.add_argument("-o", "--output", default=None,
                   help="Fichier de sortie (défaut: <input>.telecom.json)")
    p.add_argument("-f", "--format",
                   choices=["json", "jsonl", "csv", "markdown", "md"],
                   default="json", help="Format de sortie (défaut: json)")
    p.add_argument("--quiet", action="store_true",
                   help="Mode silencieux (pas d'UI Rich)")

    p.add_argument("--skip-ripe", action="store_true", help="Désactive RIPEstat")
    p.add_argument("--skip-caida", action="store_true", help="Désactive CAIDA AS Rank")
    p.add_argument("--skip-bgpview", action="store_true", help="Désactive BGPView")

    p.add_argument("-c", "--concurrency", type=int, default=CONCURRENCY,
                   help=f"Requêtes simultanées (défaut: {CONCURRENCY})")
    p.add_argument("-t", "--timeout", type=int, default=TIMEOUT,
                   help=f"Timeout par requête en secondes (défaut: {TIMEOUT})")
    p.add_argument("--tor", action="store_true",
                   help="Route le trafic via Tor (SOCKS5 127.0.0.1:9050)")

    p.add_argument("--cache", default=".telecom_explorer_cache.sqlite",
                   help="Fichier cache SQLite")
    p.add_argument("--cache-ttl", type=int, default=CACHE_TTL,
                   help=f"TTL du cache en secondes (défaut: {CACHE_TTL}, 24h)")

    p.add_argument("--risk-countries", default=None,
                   help="Pays à risque (CSV). Défaut: liste interne")
    p.add_argument("--micro-threshold", type=int, default=100,
                   help="Seuil de cône client pour 'micro-ASN' (défaut: 100)")
    p.add_argument("--score-micro-asn", type=int, default=None)
    p.add_argument("--score-risk-country", type=int, default=None)
    p.add_argument("--score-bulletproof", type=int, default=None)

    # v2 : ASPA
    p.add_argument("--cf-token", default=os.environ.get("CF_RADAR_TOKEN"),
                   help="Token Cloudflare Radar pour ASPA (env: CF_RADAR_TOKEN)")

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

    if args.output:
        out_path = Path(args.output)
    else:
        fmt_ext = {"json": ".json", "jsonl": ".jsonl", "csv": ".csv",
                   "markdown": ".md", "md": ".md"}
        out_path = input_path.with_suffix(
            f".telecom{fmt_ext.get(args.format, '.json')}"
        )

    if RICH and not args.quiet:
        console.print(build_banner())
        console.print(Rule(style="bright_cyan"))
        console.print(f"[cyan]⏳[/] Exploration de [bold]{input_path}[/]...")
        if args.tor:
            console.print("[yellow]🧅[/] Mode TOR actif (SOCKS5 127.0.0.1:9050)")
        if DNSPYTHON:
            console.print("[green]✔[/] dnspython détecté — résolution DNS native")
        else:
            console.print("[yellow]⚠[/] dnspython absent — fallback UDP brut (pip install dnspython pour meilleure fiabilité)")
        if args.cf_token:
            console.print("[green]✔[/] Token Cloudflare Radar fourni — ASPA actif")
        else:
            console.print("[dim]ℹ ASPA désactivé (pas de token CF_RADAR_TOKEN) — statut UNKNOWN[/]")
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

    fmt = args.format.lower()
    if fmt == "json":
        export_json(results, out_path)
    elif fmt == "jsonl":
        export_jsonl(results, out_path)
    elif fmt == "csv":
        export_csv(results, out_path)
    elif fmt in ("markdown", "md"):
        export_markdown(results, out_path)

    show_results(results, out_path, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    sys.exit(main())
