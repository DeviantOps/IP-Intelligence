#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TelecomExplorer v2 « Sentinel » — Détection d'anomalies Internet (BGP · DNS · pannes · censure · DDoS)

Objectif : passer d'un *scoreur statique d'ASN* (v1) à une *plateforme de veille et de
corrélation d'anomalies* alimentée uniquement par des données PUBLIQUES et passives :

  explore   Réputation d'ASN/IP (v1 corrigée : RPKI, ROA, PeeringDB, ASN-DROP, C2, âge de l'ASN…)
  watch-bgp Surveillance BGP temps réel (RIPE RIS Live) : hijack d'origine / sous-préfixe,
            forged-origin, nouveau upstream, fuites de route (Tier-1 sandwich), bogons, tempêtes
            de withdrawals, détour par transit surveillé
  dns       Intégrité DNS : divergence résolveur local vs DoH, NS modifiés, bogons, DNSSEC, fast-flux
  feeds     Événements Cloudflare Radar (hijacks, leaks, outages, anomalies de trafic)
  outages   Coupures/shutdowns : IODA + Radar + OONI (censure) + détection statistique
  ddos      Séries d'attaques L3/L7 (Radar) + détecteur local de flux (CSV)
  fragility Dépendance de transit d'un pays (HHI, part étrangère, mono-hébergement)
  patrol    Tout en continu + corrélation en incidents
  report    Incidents corrélés (Markdown/JSON) depuis la base locale
  doctor    Teste chaque source de données
  selftest  Tests hors-ligne des détecteurs

Usage autorisé : défense, recherche, OSINT passif. Aucune requête active vers des tiers
(hors APIs publiques) : aucun scan, aucune exploitation.

Auteur v1 : Fork IP-Intelligence — Spirit Cold Chisel 🎸
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import socket
import sqlite3
import statistics
import sys
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path
from typing import Any, Awaitable, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlencode, urlparse

try:
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None
try:
    import websockets
except ImportError:  # pragma: no cover
    websockets = None
try:
    from rich import box
    from rich.align import Align
    from rich.console import Console
    from rich.panel import Panel
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text
    RICH = True
    console = Console()
except ImportError:  # pragma: no cover
    RICH = False
    console = None

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTES
# ═══════════════════════════════════════════════════════════════════════════
VERSION = "2.0.0"
TOOL_NAME = "TelecomExplorer"
CODENAME = "Sentinel"
SOURCEAPP = "telecomexplorer-sentinel"
UA = f"{TOOL_NAME}/{VERSION} (passive defensive monitoring)"

URL_RIPESTAT = "https://stat.ripe.net/data/{ep}/data.json"
URL_CAIDA = "https://api.asrank.caida.org/v2/graphql"
URL_PEERINGDB = "https://www.peeringdb.com/api/net"
URL_RADAR = "https://api.cloudflare.com/client/v4/radar"
URL_IODA = "https://api.ioda.inetintel.cc.gatech.edu/v2"
URL_OONI = "https://api.ooni.org/api/v1"
URL_DROP4 = "https://www.spamhaus.org/drop/drop_v4.json"
URL_DROP6 = "https://www.spamhaus.org/drop/drop_v6.json"
URL_ASNDROP = "https://www.spamhaus.org/drop/asndrop.json"
URL_FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
URL_RIS_LIVE = "wss://ris-live.ripe.net/v1/ws/?client=" + SOURCEAPP
DOH_PROVIDERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/resolve",
    "quad9": "https://dns.quad9.net:5053/dns-query",
}

# Limites de débit par hôte : (requêtes/s, rafale). Respecte les conditions d'usage des API publiques.
HOST_RATES: Dict[str, Tuple[float, float]] = {
    "stat.ripe.net": (8, 8), "api.asrank.caida.org": (5, 5), "www.peeringdb.com": (1, 2),
    "api.cloudflare.com": (4, 4), "api.ioda.inetintel.cc.gatech.edu": (4, 4),
    "api.ooni.org": (3, 3), "www.spamhaus.org": (0.2, 1), "feodotracker.abuse.ch": (0.2, 1),
    "cloudflare-dns.com": (20, 20), "dns.google": (20, 20), "dns.quad9.net": (10, 10),
}
DEFAULT_RATE = (5, 5)

# Clique « Tier-1 » approximative (transit sans achat de transit). Surchargeable via --config.
TIER1 = {174, 701, 1239, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956}

_V4_BOGONS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/3")]
_V6_GLOBAL = ipaddress.ip_network("2000::/3")
_V6_DOC = ipaddress.ip_network("2001:db8::/32")

# Profils de contexte : listes de départ MODIFIABLES pour prioriser la surveillance (sensibilité
# accrue), ce qui n'est PAS un jugement sur les pays concernés. À adapter à votre contexte.
CONTEXT_PROFILES: Dict[str, Dict[str, Any]] = {
    "europe-est": {"desc": "Théâtre Europe de l'Est / mer Noire", "countries": ["UA", "RU", "BY", "MD", "GE", "AM", "AZ", "RO", "PL"]},
    "moyen-orient": {"desc": "Moyen-Orient / Golfe", "countries": ["IL", "PS", "LB", "SY", "IQ", "IR", "JO", "SA", "AE", "QA", "YE", "TR"]},
    "mer-rouge": {"desc": "Chokepoint câbles Mer Rouge / Bab-el-Mandeb", "countries": ["EG", "SA", "YE", "DJ", "ER", "SO", "OM", "SD"]},
    "baltique": {"desc": "Câbles sous-marins mer Baltique / Nordiques", "countries": ["EE", "LV", "LT", "FI", "SE", "DK", "PL", "DE", "NO"]},
    "indo-pacifique": {"desc": "Détroit de Taïwan / mer de Chine", "countries": ["TW", "CN", "HK", "JP", "KR", "KP", "PH", "VN"]},
    "afrique-sahel": {"desc": "Coupures fréquentes / câbles côtiers Afrique", "countries": ["ET", "SD", "SS", "ML", "NE", "TD", "CD", "SO", "NG", "ZA"]},
}

BOGON_ASN_NAMES = "bogon"


class Sev(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, s: Any) -> "Sev":
        if isinstance(s, cls):
            return s
        try:
            return cls[str(s).upper()]
        except KeyError:
            return cls.MEDIUM


SEV_COLOR = {Sev.INFO: "cyan", Sev.LOW: "green", Sev.MEDIUM: "yellow", Sev.HIGH: "orange3", Sev.CRITICAL: "bright_red"}

PLAYBOOK: Dict[str, List[str]] = {
    "BGP_ORIGIN_HIJACK": ["Vérifier ROA/RPKI de votre préfixe et l'origine fautive (PeeringDB, whois)",
                          "Contacter l'ASN fautif et ses upstreams (abuse/NOC) pour filtrage",
                          "Mitigation : annoncer des more-specifics (/24 v4, /48 v6) si votre politique le permet"],
    "BGP_SUBPREFIX_HIJACK": ["Annoncer immédiatement les more-specifics légitimes (même longueur ou plus long)",
                             "Contacter l'upstream de l'origine fautive ; vérifier maxLength des ROA"],
    "BGP_NEW_UPSTREAM": ["Vérifier s'il s'agit d'un nouveau transitaire légitime (contrat, changement)",
                         "Sinon : forged-origin hijack probable (le ROA reste VALIDE) → envisager ASPA/filtrage"],
    "BGP_ROUTE_LEAK": ["Identifier l'ASN qui fuit (entité) et le notifier ; filtrer par prefix-list/ASPA/OTC",
                       "Vérifier vos propres sessions (max-prefix, filtres entrants IRR/RPKI)"],
    "BGP_TRANSIT_DETOUR": ["Comparer le chemin à la baseline ; évaluer l'exposition du trafic à ce transit",
                           "Chiffrement bout-en-bout (TLS/QUIC) ; envisager un filtrage/préférence de chemin"],
    "BGP_WITHDRAWAL_STORM": ["Vérifier vos routeurs/sessions ; corréler avec OUTAGE_* (IODA/Radar)",
                             "Si volontaire (coupure étatique) : documenter, basculer sur chemins alternatifs"],
    "BGP_BOGON_PREFIX": ["Filtrer les bogons en entrée ; notifier l'annonceur"],
    "DNS_NS_CHANGE": ["Vérifier chez le registrar (verrou, 2FA, journaux) — piste de détournement de domaine",
                      "Auditer les certificats récents (CT logs) pour ce domaine"],
    "DNS_RESOLVER_DIVERGENCE": ["Comparer avec un résolveur de confiance ; changer de résolveur/DoH",
                                "Inspecter le réseau local (captive portal, DNS hijack, malware routeur)"],
    "DNS_BOGON_ANSWER": ["Réponse DNS publique pointant vers une IP privée/réservée : empoisonnement ou split-horizon"],
    "DNS_DNSSEC_FAILURE": ["Échec de validation DNSSEC : tampering ou erreur de signature (rotation KSK/DS)"],
    "OUTAGE_COUNTRY": ["Corréler avec BGP (withdrawals), IODA, OONI ; documenter une éventuelle coupure ordonnée"],
    "CENSOR_SPIKE": ["Croiser avec OONI Explorer par domaine/ASN pour la technique de blocage (DNS/TCP/TLS)"],
    "DDOS_SURGE": ["Activer la mitigation amont (scrubbing/anycast), limiter les amplificateurs (UDP 53/123/11211)"],
}

ENTITY_KEYS = ("asn", "origin_asn", "hijacker_asn", "victim_asn", "leaker_asn", "prefix", "country", "domain")


# ═══════════════════════════════════════════════════════════════════════════
# UTILITAIRES
# ═══════════════════════════════════════════════════════════════════════════
def utc(ts: Optional[float] = None, fmt: str = "%Y-%m-%d %H:%M:%S UTC") -> str:
    return datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc).strftime(fmt)


def jdump(o: Any) -> str:
    return json.dumps(o, ensure_ascii=False, default=str)


def sha1(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8", "ignore")).hexdigest()


def parse_asn(x: Any) -> Optional[int]:
    s = str(x).strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    return int(s) if s.isdigit() and int(s) <= 4294967295 else None


def parse_prefix(p: str):
    try:
        return ipaddress.ip_network(str(p).strip(), strict=False)
    except ValueError:
        return None


def is_bogon_asn(a: int) -> bool:
    return (a == 0 or a == 23456 or 64496 <= a <= 64511 or 64512 <= a <= 65534 or a == 65535
            or 65536 <= a <= 65551 or 65552 <= a <= 131071 or 4200000000 <= a <= 4294967295)


def is_private_asn(a: int) -> bool:
    return 64512 <= a <= 65534 or 4200000000 <= a <= 4294967294


def prefix_bogon_reason(net) -> Optional[str]:
    if net.version == 4:
        if any(net.subnet_of(b) for b in _V4_BOGONS):
            return "bogon IPv4 (RFC 6890)"
        if net.prefixlen < 8:
            return "préfixe trop court (<8) — route par défaut/fuite"
    else:
        if not net.subnet_of(_V6_GLOBAL) or net.subnet_of(_V6_DOC):
            return "bogon IPv6 (hors 2000::/3 ou documentation)"
        if net.prefixlen < 16:
            return "préfixe IPv6 trop court (<16)"
    return None


def too_specific(net) -> bool:
    return net.prefixlen > (24 if net.version == 4 else 48)


def parse_path(raw: Any) -> Tuple[List[int], Optional[int]]:
    """Chemin RIS (entiers ou AS_SET imbriqués) → (chemin sans prepending, origine ou None si AS_SET final)."""
    seq: List[int] = []
    tail_set = False
    raw = raw or []
    for i, el in enumerate(raw):
        if isinstance(el, list):
            seq.extend(int(x) for x in el if str(x).isdigit())
            tail_set = tail_set or i == len(raw) - 1
        elif str(el).isdigit():
            seq.append(int(el))
    out: List[int] = []
    for a in seq:
        if not out or out[-1] != a:
            out.append(a)
    return out, (None if tail_set or not out else out[-1])


def tier1_sandwich(path: List[int], tier1: Set[int]) -> Optional[Tuple[int, int, int]]:
    """Signature de fuite : T1a – X(non-T1) – T1b. Retourne (T1a, leaker, T1b)."""
    idx = [i for i, a in enumerate(path) if a in tier1]
    for i, j in zip(idx, idx[1:]):
        if j - i >= 2 and path[i] != path[j]:
            return path[i], path[i + 1], path[j]
    return None


def has_loop(path: List[int]) -> bool:
    return len(set(path)) != len(path)


def ndjson(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    text = (text or "").strip()
    if not text:
        return out
    try:  # tableau JSON complet ?
        d = json.loads(text)
        if isinstance(d, list):
            return [x for x in d if isinstance(x, dict)]
        if isinstance(d, dict):
            for v in d.values():
                if isinstance(v, list) and v and isinstance(v[0], dict):
                    return v
    except ValueError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def say(msg: str, quiet: bool = False) -> None:
    if quiet:
        return
    if RICH and console:
        console.print(msg)
    else:
        print(re.sub(r"\[/?[a-z0-9_ #]+\]", "", msg))


def warn(msg: str) -> None:
    say(f"[yellow]⚠ {msg}[/]") if RICH else print(f"! {msg}", file=sys.stderr)


# ═══════════════════════════════════════════════════════════════════════════
# STATISTIQUES ROBUSTES (médiane/MAD, EWMA-free, CUSUM) — base de toutes les détections de séries
# ═══════════════════════════════════════════════════════════════════════════
def median(xs: Iterable[float]) -> float:
    xs = list(xs)
    return statistics.median(xs) if xs else 0.0


def robust_z(x: float, hist: Iterable[float]) -> Tuple[float, float, float]:
    """z-score robuste (médiane/MAD×1.4826). Retourne (z, médiane, échelle)."""
    h = list(hist)
    med = median(h)
    mad = median(abs(v - med) for v in h)
    scale = 1.4826 * mad
    if scale < 1e-9:  # série quasi constante : échelle plancher pour éviter les z infinis
        scale = max(1.0, 0.05 * abs(med))
    return (x - med) / scale, med, scale


def shannon_entropy(counter: Counter) -> float:
    n = sum(counter.values())
    if n <= 0:
        return 0.0
    return -sum((c / n) * math.log2(c / n) for c in counter.values() if c > 0)


class SeriesDetector:
    """Détecteur en ligne : z robuste + écart absolu + écart relatif minimaux (anti faux positifs)."""

    def __init__(self, window: int = 96, z_thresh: float = 4.0, min_abs: float = 0.0,
                 min_rel: float = 0.5, min_n: int = 12, direction: str = "both"):
        self.hist: Deque[float] = deque(maxlen=window)
        self.z_thresh, self.min_abs, self.min_rel, self.min_n, self.direction = z_thresh, min_abs, min_rel, min_n, direction

    def update(self, x: float) -> Optional[Dict[str, Any]]:
        res = None
        if len(self.hist) >= self.min_n:
            z, med, scale = robust_z(x, self.hist)
            rel = (x - med) / max(abs(med), 1e-9)
            up = x > med
            dir_ok = self.direction == "both" or (self.direction == "up") == up
            if abs(z) >= self.z_thresh and abs(x - med) >= self.min_abs and abs(rel) >= self.min_rel and dir_ok:
                res = {"z": round(z, 2), "median": med, "value": x, "rel": round(rel, 2), "direction": "up" if up else "down"}
            # winsorisation : une anomalie n'empoisonne pas la baseline
            self.hist.append(x if res is None else med + math.copysign(min(abs(x - med), 3 * scale), x - med))
        else:
            self.hist.append(x)
        return res


class Cusum:
    """CUSUM bilatéral pour les dérives lentes et persistantes (ex. visibilité d'un pays qui s'érode)."""

    def __init__(self, k: float = 0.5, h: float = 5.0, warm: int = 20):
        self.k, self.h, self.warm = k, h, warm
        self.buf: List[float] = []
        self.mu = self.sigma = 0.0
        self.sp = self.sn = 0.0

    def update(self, x: float) -> Optional[str]:
        if len(self.buf) < self.warm:
            self.buf.append(x)
            if len(self.buf) == self.warm:
                self.mu = statistics.fmean(self.buf)
                self.sigma = max(statistics.pstdev(self.buf), 0.05 * abs(self.mu), 1e-6)
            return None
        z = (x - self.mu) / self.sigma
        self.sp = max(0.0, self.sp + z - self.k)
        self.sn = max(0.0, self.sn - z - self.k)
        if self.sp > self.h:
            self.sp = 0.0
            return "up"
        if self.sn > self.h:
            self.sn = 0.0
            return "down"
        return None


# ═══════════════════════════════════════════════════════════════════════════
# STOCKAGE SQLITE (cache HTTP, baselines, séries, alertes)
# ═══════════════════════════════════════════════════════════════════════════
class Store:
    def __init__(self, path: str = ".sentinel.sqlite"):
        self.path = path
        self.conn = sqlite3.connect(path, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY, data TEXT, fetched_at INTEGER);
            CREATE TABLE IF NOT EXISTS kv(ns TEXT, k TEXT, v TEXT, updated INTEGER, PRIMARY KEY(ns, k));
            CREATE TABLE IF NOT EXISTS series(name TEXT, ts INTEGER, value REAL);
            CREATE INDEX IF NOT EXISTS idx_series ON series(name, ts);
            CREATE TABLE IF NOT EXISTS alerts(
                id INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT, kind TEXT, severity INTEGER,
                ts_first REAL, ts_last REAL, count INTEGER, title TEXT, summary TEXT,
                entities TEXT, evidence TEXT, confidence REAL, sources TEXT, recommendations TEXT);
            CREATE INDEX IF NOT EXISTS idx_alert_key ON alerts(dedup_key, ts_last);
        """)
        self.conn.commit()

    # cache
    def cache_get(self, key: str, ttl: int) -> Optional[Any]:
        row = self.conn.execute("SELECT data, fetched_at FROM cache WHERE key=?", (key,)).fetchone()
        if not row or time.time() - row[1] > ttl:
            return None
        try:
            return json.loads(row[0])
        except ValueError:
            return None

    def cache_set(self, key: str, data: Any) -> None:
        self.conn.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (key, jdump(data), int(time.time())))
        self.conn.commit()

    # kv
    def kv_get(self, ns: str, k: str, default: Any = None) -> Any:
        row = self.conn.execute("SELECT v FROM kv WHERE ns=? AND k=?", (ns, k)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row[0])
        except ValueError:
            return default

    def kv_set(self, ns: str, k: str, v: Any) -> None:
        self.conn.execute("INSERT OR REPLACE INTO kv VALUES (?,?,?,?)", (ns, k, jdump(v), int(time.time())))
        self.conn.commit()

    # séries
    def series_add(self, name: str, value: float, ts: Optional[float] = None) -> None:
        self.conn.execute("INSERT INTO series VALUES (?,?,?)", (name, int(ts or time.time()), float(value)))
        self.conn.commit()

    def series_get(self, name: str, limit: int = 500) -> List[float]:
        rows = self.conn.execute("SELECT value FROM series WHERE name=? ORDER BY ts DESC LIMIT ?", (name, limit)).fetchall()
        return [r[0] for r in reversed(rows)]

    # alertes
    def alert_recent(self, dedup_key: str, since: float) -> Optional[Tuple[int, int, int]]:
        return self.conn.execute(
            "SELECT id, severity, count FROM alerts WHERE dedup_key=? AND ts_last>=? ORDER BY ts_last DESC LIMIT 1",
            (dedup_key, since)).fetchone()

    def alert_insert(self, a: "Alert") -> None:
        self.conn.execute(
            "INSERT INTO alerts(dedup_key,kind,severity,ts_first,ts_last,count,title,summary,entities,evidence,confidence,sources,recommendations)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a.dedup_key, a.kind, int(a.severity), a.ts, a.ts, 1, a.title, a.summary, jdump(a.entities),
             jdump(a.evidence), a.confidence, jdump(a.sources), jdump(a.recommendations)))
        self.conn.commit()

    def alert_bump(self, rid: int, a: "Alert", count: int, sev: int) -> None:
        self.conn.execute("UPDATE alerts SET ts_last=?, count=?, severity=?, evidence=? WHERE id=?",
                          (a.ts, count, sev, jdump(a.evidence), rid))
        self.conn.commit()

    def alerts_since(self, since: float) -> List["Alert"]:
        rows = self.conn.execute(
            "SELECT dedup_key,kind,severity,ts_first,ts_last,count,title,summary,entities,evidence,confidence,sources,recommendations"
            " FROM alerts WHERE ts_last>=? ORDER BY ts_first", (since,)).fetchall()
        out = []
        for r in rows:
            out.append(Alert(kind=r[1], severity=Sev(r[2]), title=r[6], summary=r[7], entities=json.loads(r[8] or "{}"),
                             evidence=json.loads(r[9] or "{}"), confidence=r[10], sources=json.loads(r[11] or "[]"),
                             recommendations=json.loads(r[12] or "[]"), ts=r[3], dedup_key=r[0], count=r[5], ts_last=r[4]))
        return out

    def close(self) -> None:
        self.conn.close()


# ═══════════════════════════════════════════════════════════════════════════
# ALERTES, DÉDUPLICATION, SORTIES, CORRÉLATION
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Alert:
    kind: str
    severity: Sev
    title: str
    summary: str = ""
    entities: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    sources: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    ts: float = field(default_factory=time.time)
    dedup_key: str = ""
    count: int = 1
    ts_last: float = 0.0

    @property
    def category(self) -> str:
        return self.kind.split("_")[0]

    def make_key(self) -> str:
        parts = [self.kind]
        for k in ENTITY_KEYS:
            v = self.entities.get(k)
            if v is not None:
                parts.append(f"{k}={','.join(map(str, sorted(v))) if isinstance(v, (list, set, tuple)) else v}")
        return sha1("|".join(parts))

    def tokens(self) -> Set[str]:
        """Jetons d'entités normalisés pour la corrélation."""
        t: Set[str] = set()
        for k in ENTITY_KEYS:
            v = self.entities.get(k)
            if v is None:
                continue
            for x in (v if isinstance(v, (list, set, tuple)) else [v]):
                if k.endswith("asn"):
                    t.add(f"asn:{x}")
                elif k == "prefix":
                    t.add(f"pfx:{x}")
                elif k == "country":
                    t.add(f"cc:{str(x).upper()}")
                elif k == "domain":
                    t.add(f"dom:{str(x).lower()}")
        return t

    def to_dict(self) -> Dict[str, Any]:
        return {"time": utc(self.ts), "kind": self.kind, "severity": self.severity.name, "confidence": round(self.confidence, 2),
                "title": self.title, "summary": self.summary, "entities": self.entities, "evidence": self.evidence,
                "sources": self.sources, "recommendations": self.recommendations, "count": self.count}


class AlertManager:
    def __init__(self, store: Store, cooldown: int = 900, min_sev: Sev = Sev.LOW, jsonl_path: Optional[str] = None,
                 webhook_url: Optional[str] = None, webhook_min: Sev = Sev.HIGH, quiet: bool = False):
        self.store, self.cooldown, self.min_sev = store, cooldown, min_sev
        self.jsonl_path, self.webhook_url, self.webhook_min, self.quiet = jsonl_path, webhook_url, webhook_min, quiet
        self.recent: Deque[Alert] = deque(maxlen=5000)
        self.suppressed = 0
        self._wh: List[Alert] = []

    def emit(self, a: Alert) -> Optional[Alert]:
        if a.severity < self.min_sev:
            return None
        a.recommendations = a.recommendations or PLAYBOOK.get(a.kind, [])
        a.dedup_key = a.dedup_key or a.make_key()
        row = self.store.alert_recent(a.dedup_key, a.ts - self.cooldown)
        if row:
            rid, old_sev, cnt = row
            self.store.alert_bump(rid, a, cnt + 1, max(old_sev, int(a.severity)))
            if int(a.severity) <= old_sev:
                self.suppressed += 1
                return None
        else:
            self.store.alert_insert(a)
        self.recent.append(a)
        self._print(a)
        if self.jsonl_path:
            with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                fh.write(jdump(a.to_dict()) + "\n")
        if self.webhook_url and a.severity >= self.webhook_min:
            self._wh.append(a)
        return a

    def _print(self, a: Alert) -> None:
        if self.quiet:
            return
        ent = " ".join(f"{k}={v}" for k, v in a.entities.items() if v not in (None, "", []))
        if RICH and console:
            t = Text()
            t.append(f"[{utc(a.ts, '%H:%M:%S')}] ", style="dim")
            t.append(f" {a.severity.name:8} ", style=f"bold black on {SEV_COLOR[a.severity]}")
            t.append(f" {a.kind} ", style="bold")
            t.append(f"{a.title}", style="white")
            console.print(t)
            if a.summary:
                console.print(Text(f"    ↳ {a.summary}", style="dim"))
            if ent:
                console.print(Text(f"    ◇ {ent}  (confiance {a.confidence:.0%})", style="cyan"))
        else:
            print(f"[{utc(a.ts, '%H:%M:%S')}] {a.severity.name:8} {a.kind} {a.title} | {ent} | conf={a.confidence:.0%}")

    async def flush(self, http: "Http") -> None:
        pend, self._wh = self._wh, []
        for a in pend:
            host = urlparse(self.webhook_url or "").netloc
            text = f"[{a.severity.name}] {a.kind} — {a.title}\n{a.summary}\n" + ", ".join(f"{k}={v}" for k, v in a.entities.items())
            body: Dict[str, Any]
            if "slack" in host:
                body = {"text": text}
            elif "discord" in host:
                body = {"content": text[:1900]}
            else:
                body = a.to_dict()
            await http.request("POST", self.webhook_url or "", json_body=body, expect="text", ok_statuses=(200, 201, 202, 204))


@dataclass
class Incident:
    alerts: List[Alert]
    severity: Sev
    confidence: float
    categories: Set[str]
    tokens: Set[str]
    first: float
    last: float

    @property
    def title(self) -> str:
        kinds = sorted({a.kind for a in self.alerts})
        ents = sorted(self.tokens)[:4]
        return f"{' + '.join(kinds[:4])}{' …' if len(kinds) > 4 else ''} · {', '.join(ents)}"


def correlate(alerts: List[Alert], window: float = 3600.0) -> List[Incident]:
    """Regroupe les alertes partageant une entité (ASN, préfixe, pays, domaine) dans une fenêtre de temps.
    La corroboration entre sources indépendantes (BGP + panne + DNS…) élève la sévérité."""
    alerts = sorted(alerts, key=lambda a: a.ts)
    parent = list(range(len(alerts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    by_tok: Dict[str, List[int]] = defaultdict(list)
    for i, a in enumerate(alerts):
        for tk in a.tokens():
            for j in by_tok[tk]:
                if abs(a.ts - alerts[j].ts) <= window:
                    parent[find(i)] = find(j)
            by_tok[tk].append(i)
    groups: Dict[int, List[Alert]] = defaultdict(list)
    for i, a in enumerate(alerts):
        groups[find(i)].append(a)
    out: List[Incident] = []
    for g in groups.values():
        cats = {a.category for a in g}
        sev = max(a.severity for a in g)
        if len(cats) >= 2 and sev < Sev.CRITICAL:
            sev = Sev(sev + 1)
        conf = 1.0
        for a in g:
            conf *= 1 - min(0.95, a.confidence)
        toks: Set[str] = set()
        for a in g:
            toks |= a.tokens()
        out.append(Incident(g, sev, 1 - conf, cats, toks, g[0].ts, max(a.ts_last or a.ts for a in g)))
    return sorted(out, key=lambda i: (-int(i.severity), -i.last))


# ═══════════════════════════════════════════════════════════════════════════
# CLIENT HTTP : limitation de débit par hôte, retries/backoff, Retry-After, cache, erreurs tracées
# (la v1 avalait toutes les erreurs en silence → impossible de distinguer « rien trouvé » de « API cassée »)
# ═══════════════════════════════════════════════════════════════════════════
class RateLimiter:
    def __init__(self, rate: float, burst: float):
        self.rate, self.cap, self.tokens, self.t = rate, burst, burst, time.monotonic()
        self._lock: Optional[asyncio.Lock] = None

    async def acquire(self) -> None:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            while True:
                n = time.monotonic()
                self.tokens = min(self.cap, self.tokens + (n - self.t) * self.rate)
                self.t = n
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


class Http:
    def __init__(self, store: Store, timeout: float = 20, proxy: Optional[str] = None, retries: int = 3, concurrency: int = 20):
        self.store, self.timeout, self.proxy, self.retries, self.concurrency = store, timeout, proxy, retries, concurrency
        self._session: Optional["aiohttp.ClientSession"] = None
        self._sem: Optional[asyncio.Semaphore] = None
        self._limiters: Dict[str, RateLimiter] = {}
        self.stats: Counter = Counter()
        self.last_error: Dict[str, str] = {}

    def _limiter(self, host: str) -> RateLimiter:
        if host not in self._limiters:
            r, b = HOST_RATES.get(host, DEFAULT_RATE)
            self._limiters[host] = RateLimiter(r, b)
        return self._limiters[host]

    async def _sess(self):
        if self._session is None or self._session.closed:
            connector = None
            if self.proxy and self.proxy.startswith(("socks4", "socks5")):
                try:
                    from aiohttp_socks import ProxyConnector
                    connector = ProxyConnector.from_url(self.proxy)
                except ImportError:
                    warn("aiohttp-socks absent : proxy ignoré (pip install aiohttp-socks)")
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout),
                                                  headers={"User-Agent": UA}, connector=connector)
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def request(self, method: str, url: str, *, params: Optional[Dict] = None, json_body: Any = None,
                      headers: Optional[Dict] = None, cache_ttl: int = 0, expect: str = "json",
                      ok_statuses: Tuple[int, ...] = (200,)) -> Optional[Any]:
        host = urlparse(url).netloc
        ckey = None
        if cache_ttl > 0 and method == "GET":
            ckey = "http:" + sha1(url + "?" + urlencode(sorted((params or {}).items()), doseq=True) + expect)
            hit = self.store.cache_get(ckey, cache_ttl)
            if hit is not None:
                self.stats[f"{host}:cache"] += 1
                return hit
        if self._sem is None:
            self._sem = asyncio.Semaphore(self.concurrency)
        err = "?"
        for attempt in range(self.retries + 1):
            delay: Optional[float] = None
            await self._limiter(host).acquire()
            try:
                async with self._sem:
                    s = await self._sess()
                    kw: Dict[str, Any] = {"params": params, "headers": headers}
                    if json_body is not None:
                        kw["json"] = json_body
                    if self.proxy and not self.proxy.startswith("socks"):
                        kw["proxy"] = self.proxy
                    async with s.request(method, url, **kw) as r:
                        if r.status in (429, 502, 503, 504):
                            ra = r.headers.get("Retry-After", "")
                            delay = min(60.0, float(ra)) if ra.replace(".", "", 1).isdigit() else min(30.0, 2 ** attempt + random.random())
                            err = f"HTTP {r.status}"
                            self.stats[f"{host}:retry"] += 1
                        elif r.status not in ok_statuses:
                            err = f"HTTP {r.status}"
                            self.stats[f"{host}:err"] += 1
                            self.last_error[host] = err
                            return None
                        else:
                            data = await r.json(content_type=None) if expect == "json" else await r.text()
                            self.stats[f"{host}:ok"] += 1
                            if ckey:
                                self.store.cache_set(ckey, data)
                            return data
            except (asyncio.TimeoutError, OSError) as e:
                err = f"{type(e).__name__}: {e}"
                delay = min(15.0, 1.5 ** attempt + random.random())
            except Exception as e:  # JSON invalide, etc. : inutile de réessayer
                err = f"{type(e).__name__}: {e}"
                self.stats[f"{host}:err"] += 1
                self.last_error[host] = err
                return None
            if delay is not None and attempt < self.retries:
                await asyncio.sleep(delay)
        self.stats[f"{host}:err"] += 1
        self.last_error[host] = err
        return None

    async def get_json(self, url: str, params: Optional[Dict] = None, headers: Optional[Dict] = None, cache_ttl: int = 0):
        return await self.request("GET", url, params=params, headers=headers, cache_ttl=cache_ttl)

    async def get_text(self, url: str, params: Optional[Dict] = None, cache_ttl: int = 0):
        return await self.request("GET", url, params=params, cache_ttl=cache_ttl, expect="text")

    async def post_json(self, url: str, body: Any, headers: Optional[Dict] = None):
        return await self.request("POST", url, json_body=body, headers=headers)


# ═══════════════════════════════════════════════════════════════════════════
# SOURCES DE DONNÉES
# ═══════════════════════════════════════════════════════════════════════════
class RIPEstat:
    def __init__(self, http: Http):
        self.http = http

    async def data(self, ep: str, ttl: int = 3600, **params) -> Optional[Dict]:
        params.setdefault("sourceapp", SOURCEAPP)
        d = await self.http.get_json(URL_RIPESTAT.format(ep=ep), params=params, cache_ttl=ttl)
        if not isinstance(d, dict) or d.get("status") != "ok":
            return None
        return d.get("data") or {}

    async def announced_prefixes(self, asn: int) -> List[str]:
        d = await self.data("announced-prefixes", 6 * 3600, resource=f"AS{asn}")
        return [p["prefix"] for p in (d or {}).get("prefixes", []) if isinstance(p, dict) and p.get("prefix")]

    async def neighbours(self, asn: int) -> Dict[str, Dict[int, int]]:
        """up = upstreams (type 'left'), down = downstreams ('right'), valeur = « power » (nb de pairs RIS)."""
        d = await self.data("asn-neighbours", 6 * 3600, resource=f"AS{asn}")
        out: Dict[str, Dict[int, int]] = {"up": {}, "down": {}, "uncertain": {}}
        for n in (d or {}).get("neighbours", []):
            a = parse_asn(n.get("asn"))
            key = {"left": "up", "right": "down"}.get(n.get("type"), "uncertain")
            if a is not None:
                out[key][a] = int(n.get("power") or 0)
        return out

    async def routing_status(self, prefix: str) -> Dict[str, Any]:
        d = await self.data("routing-status", 600, resource=prefix) or {}
        origins = []
        for o in d.get("origins", []):
            a = parse_asn(o.get("origin"))
            if a is not None:
                origins.append(a)
        return {"origins": origins, "visibility": d.get("visibility", {})}

    async def rpki_status(self, asn: int, prefix: str) -> str:
        d = await self.data("rpki-validation", 1800, resource=f"AS{asn}", prefix=prefix)
        if not d:
            return "error"
        st = str(d.get("status", "unknown")).lower()
        return "invalid" if st.startswith("invalid") else st

    async def as_overview(self, asn: int) -> Dict[str, Any]:
        return await self.data("as-overview", 86400, resource=f"AS{asn}") or {}

    async def prefix_overview(self, res: str) -> Dict[str, Any]:
        return await self.data("prefix-overview", 3600, resource=res) or {}

    async def country_asns(self, cc: str) -> List[int]:
        d = await self.data("country-resource-list", 86400, resource=cc.lower()) or {}
        raw = (d.get("resources") or {}).get("asn") or []
        out: List[int] = []
        for x in raw:
            s = str(x).upper().replace("AS", "")
            if "-" in s:
                a, _, b = s.partition("-")
                if a.isdigit() and b.isdigit() and int(b) - int(a) <= 256:
                    out.extend(range(int(a), int(b) + 1))
            elif s.isdigit():
                out.append(int(s))
        return out


_CAIDA_FIELDS = [
    "asn asnName rank cliqueMember country{iso name} organization{orgName} cone{numberAsns numberPrefixes numberAddresses}"
    " asnDegree{provider peer customer total} announcing{numberPrefixes numberAddresses}",
    "asn asnName rank cliqueMember organization{orgName} cone{numberAsns numberPrefixes numberAddresses}"
    " asnDegree{provider peer customer total}",
    "asn asnName rank cone{numberAsns}",
    "asnName rank",
]


class Caida:
    """AS Rank GraphQL. NB : le paramètre `asn` est une *String* dans le schéma CAIDA (la v1 envoyait un Int → requête rejetée).
    On dégrade progressivement les champs demandés si le schéma évolue."""

    def __init__(self, http: Http, store: Store):
        self.http, self.store, self._variant = http, store, 0

    async def asn(self, asn: int) -> Optional[Dict[str, Any]]:
        ck = f"caida:v2:{asn}"
        hit = self.store.cache_get(ck, 86400)
        if hit is not None:
            return hit or None
        for i in range(self._variant, len(_CAIDA_FIELDS)):
            body = {"query": "query($asn: String!){ asn(asn:$asn){ %s } }" % _CAIDA_FIELDS[i], "variables": {"asn": str(asn)}}
            d = await self.http.post_json(URL_CAIDA, body)
            if not isinstance(d, dict):
                return None
            if d.get("errors"):
                self.http.last_error["api.asrank.caida.org"] = str(d["errors"][0].get("message", ""))[:160]
                self._variant = max(self._variant, i + 1)
                continue
            node = (d.get("data") or {}).get("asn")
            res = self._norm(node) if node else {}
            self.store.cache_set(ck, res)
            return res or None
        return None

    @staticmethod
    def _norm(n: Dict[str, Any]) -> Dict[str, Any]:
        c = n.get("country")
        cone, deg, ann = n.get("cone") or {}, n.get("asnDegree") or {}, n.get("announcing") or {}
        return {"rank": n.get("rank"), "name": n.get("asnName") or "", "clique": bool(n.get("cliqueMember")),
                "country": (c.get("iso") if isinstance(c, dict) else c or "") or "",
                "org": (n.get("organization") or {}).get("orgName") or "",
                "cone_asns": cone.get("numberAsns") or 0, "cone_prefixes": cone.get("numberPrefixes") or 0,
                "cone_addresses": cone.get("numberAddresses") or 0, "providers": deg.get("provider") or 0,
                "peers": deg.get("peer") or 0, "customers": deg.get("customer") or 0,
                "prefixes": ann.get("numberPrefixes") or 0, "addresses": ann.get("numberAddresses") or 0}


class DoH:
    """Résolution DNS-over-HTTPS (JSON). Compare plusieurs résolveurs publics indépendants."""

    def __init__(self, http: Http):
        self.http = http

    async def query(self, name: str, rtype: str = "A", provider: str = "cloudflare", ttl: int = 0, dnssec: bool = False) -> Optional[Dict[str, Any]]:
        params = {"name": name, "type": rtype}
        if dnssec:
            params["do"] = "1"
        d = await self.http.get_json(DOH_PROVIDERS[provider], params=params, headers={"accept": "application/dns-json"}, cache_ttl=ttl)
        if not isinstance(d, dict) or "Status" not in d:
            return None
        ans = [{"name": a.get("name", ""), "type": a.get("type"), "ttl": a.get("TTL"), "data": str(a.get("data", "")).strip()}
               for a in d.get("Answer", []) or []]
        return {"provider": provider, "status": d.get("Status"), "ad": bool(d.get("AD")), "answers": ans}


class Cymru:
    """Team Cymru IP→ASN et ASN→(pays, RIR, date d'allocation) via DNS (TXT), ici sur DoH."""

    def __init__(self, doh: DoH):
        self.doh = doh

    async def _txt(self, name: str) -> Optional[List[str]]:
        r = await self.doh.query(name, "TXT", "cloudflare", ttl=86400)
        if not r or r["status"] != 0 or not r["answers"]:
            return None
        return [p.strip() for p in r["answers"][0]["data"].strip('"').split("|")]

    async def asn_info(self, asn: int) -> Dict[str, str]:
        f = await self._txt(f"AS{asn}.asn.cymru.com")
        if not f or len(f) < 5:
            return {}
        return {"asn": f[0], "cc": f[1].upper(), "rir": f[2], "allocated": f[3], "name": f[4]}

    async def ip_origin(self, ip: str) -> Dict[str, str]:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return {}
        rev = a.reverse_pointer
        name = (rev[: -len(".in-addr.arpa")] + ".origin.asn.cymru.com") if a.version == 4 else (rev[: -len(".ip6.arpa")] + ".origin6.asn.cymru.com")
        f = await self._txt(name)
        if not f or len(f) < 3:
            return {}
        return {"asn": f[0].split()[0], "prefix": f[1], "cc": f[2].upper(), "rir": f[3] if len(f) > 3 else "", "allocated": f[4] if len(f) > 4 else ""}


class PeeringDB:
    def __init__(self, http: Http):
        self.http = http

    async def net(self, asn: int) -> Optional[Dict[str, Any]]:
        d = await self.http.get_json(URL_PEERINGDB, params={"asn": asn}, cache_ttl=86400)
        rows = (d or {}).get("data") if isinstance(d, dict) else None
        return rows[0] if rows else None


class Radar:
    """Cloudflare Radar (jeton gratuit « User Details: Read » requis, variable CLOUDFLARE_API_TOKEN)."""

    def __init__(self, http: Http, token: Optional[str]):
        self.http, self.token = http, token

    @property
    def enabled(self) -> bool:
        return bool(self.token)

    async def get(self, path: str, params: Dict[str, Any], ttl: int = 300) -> Optional[Dict[str, Any]]:
        if not self.token:
            return None
        params = {**params, "format": "json"}
        d = await self.http.get_json(URL_RADAR + path, params=params, headers={"Authorization": f"Bearer {self.token}"}, cache_ttl=ttl)
        if not isinstance(d, dict) or d.get("success") is False:
            return None
        return d.get("result") or {}

    async def hijacks(self, date_range: str = "1d", min_conf: int = 5, per_page: int = 100, **extra) -> List[Dict]:
        r = await self.get("/bgp/hijacks/events", {"dateRange": date_range, "minConfidence": min_conf, "per_page": per_page,
                                                    "sortBy": "TIME", "sortOrder": "DESC", **extra}, 300)
        return (r or {}).get("events", [])

    async def leaks(self, date_range: str = "1d", per_page: int = 100, **extra) -> List[Dict]:
        r = await self.get("/bgp/leaks/events", {"dateRange": date_range, "per_page": per_page, **extra}, 300)
        return (r or {}).get("events", [])

    async def outages(self, date_range: str = "1d", limit: int = 100) -> List[Dict]:
        r = await self.get("/annotations/outages", {"dateRange": date_range, "limit": limit}, 300)
        return (r or {}).get("annotations", [])

    async def traffic_anomalies(self, date_range: str = "1d", limit: int = 100) -> List[Dict]:
        r = await self.get("/traffic_anomalies", {"dateRange": date_range, "limit": limit}, 300)
        return (r or {}).get("trafficAnomalies", [])

    async def attacks(self, layer: int, location: Optional[str] = None, date_range: str = "7d", agg: str = "1h",
                      direction: str = "TARGET") -> Tuple[List[str], List[float]]:
        p: Dict[str, Any] = {"dateRange": date_range, "aggInterval": agg}
        if location:
            p["location"] = location
        if layer == 3:
            p["direction"] = direction
        r = await self.get(f"/attacks/layer{layer}/timeseries", p, 900)
        s = (r or {}).get("serie_0") or {}
        return s.get("timestamps", []), [float(v) for v in s.get("values", [])]


class IODA:
    async def events(self, http: Http, since: int, until: int, entity_type: Optional[str] = None,
                     entity_code: Optional[str] = None, source: Optional[str] = None, limit: int = 100) -> List[Dict]:
        p: Dict[str, Any] = {"from": since, "until": until, "limit": limit}
        if entity_type:
            p["entityType"] = entity_type
        if entity_code:
            p["entityCode"] = entity_code
        if source:
            p["source"] = source
        d = await http.get_json(URL_IODA + "/outages/events", params=p, cache_ttl=300)
        if isinstance(d, dict):
            d = d.get("data", d)
            if isinstance(d, dict):
                d = d.get("events", [])
        return [e for e in d if isinstance(e, dict)] if isinstance(d, list) else []


class OONI:
    def __init__(self, http: Http):
        self.http = http

    async def daily(self, cc: str, tests: str = "web_connectivity", days: int = 30) -> List[Dict[str, Any]]:
        until = datetime.now(timezone.utc).date()
        since = until.fromordinal(until.toordinal() - days)
        d = await self.http.get_json(URL_OONI + "/aggregation", params={
            "probe_cc": cc, "test_name": tests, "since": since.isoformat(), "until": until.isoformat(),
            "axis_x": "measurement_start_day", "time_grain": "day"}, cache_ttl=1800)
        rows = d.get("result", d) if isinstance(d, dict) else d
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


class Intel:
    """Listes publiques : Spamhaus DROP/ASN-DROP (réseaux/AS criminels ou détournés), Feodo Tracker (C2 de botnets)."""

    def __init__(self, http: Http):
        self.http = http
        self.drop: Set[str] = set()
        self.asn_drop: Dict[int, Dict[str, Any]] = {}
        self.c2_by_asn: Counter = Counter()
        self.loaded = False

    async def load(self) -> None:
        t4, t6, ta, tf = await asyncio.gather(
            self.http.get_text(URL_DROP4, cache_ttl=6 * 3600), self.http.get_text(URL_DROP6, cache_ttl=6 * 3600),
            self.http.get_text(URL_ASNDROP, cache_ttl=6 * 3600), self.http.get_text(URL_FEODO, cache_ttl=3 * 3600))
        for t in (t4, t6):
            for r in ndjson(t or ""):
                if r.get("cidr"):
                    self.drop.add(str(parse_prefix(r["cidr"]) or r["cidr"]))
        for r in ndjson(ta or ""):
            a = parse_asn(r.get("asn"))
            if a is not None:
                self.asn_drop[a] = r
        for r in ndjson(tf or ""):
            a = parse_asn(r.get("as_number"))
            if a is not None:
                self.c2_by_asn[a] += 1
        self.loaded = bool(self.drop or self.asn_drop)

    def drop_match(self, prefix: str) -> Optional[str]:
        net = parse_prefix(prefix)
        if net is None or not self.drop:
            return None
        lo = 8 if net.version == 4 else 16
        for ln in range(net.prefixlen, lo - 1, -1):
            s = str(net.supernet(new_prefix=ln))
            if s in self.drop:
                return s
        return None


# ═══════════════════════════════════════════════════════════════════════════
# MOTEUR BGP — baseline + analyse de chaque UPDATE (RIS Live)
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Asset:
    prefix: str
    net: Any
    origins: Set[int]
    upstreams: Set[int] = field(default_factory=set)
    path_asns: Set[int] = field(default_factory=set)
    declared: bool = False  # origines déclarées par l'opérateur (plus fiable qu'observées)


async def build_baseline(ripe: RIPEstat, cfg: Dict[str, Any]) -> Dict[str, Asset]:
    """Construit la baseline des actifs à protéger. Préférez DÉCLARER origines/upstreams dans la config :
    une baseline *observée* est empoisonnée si un hijack est déjà en cours au moment de l'initialisation."""
    assets: Dict[str, Asset] = {}
    spec = cfg.get("assets", {})
    for a in spec.get("asns", []):
        asn = parse_asn(a)
        if asn is None:
            continue
        ngh = await ripe.neighbours(asn)
        for p in await ripe.announced_prefixes(asn):
            net = parse_prefix(p)
            if net is not None:
                assets[p] = Asset(p, net, {asn}, set(ngh["up"]), set(ngh["up"]) | set(ngh["down"]))
    for item in spec.get("prefixes", []):
        d = item if isinstance(item, dict) else {"prefix": item}
        net = parse_prefix(d.get("prefix", ""))
        if net is None:
            continue
        declared = {parse_asn(x) for x in d.get("origins", [])} - {None}
        ups = {parse_asn(x) for x in d.get("upstreams", [])} - {None}
        origins = set(declared)
        if not origins:
            origins = set((await ripe.routing_status(str(net)))["origins"])
        if not ups:
            for o in origins:
                ups |= set((await ripe.neighbours(o))["up"])
        assets[str(net)] = Asset(str(net), net, origins, ups, set(ups), declared=bool(declared))
    return assets


@dataclass
class Cand:
    kind: str
    key: Tuple
    sev: Sev
    title: str
    summary: str
    entities: Dict[str, Any]
    evidence: Dict[str, Any]
    min_peers: int
    first: float
    last: float
    peers: Dict[str, float] = field(default_factory=dict)
    prefixes: Set[str] = field(default_factory=set)
    level: int = 0
    check_rpki: Optional[Tuple[int, str]] = None
    rpki_gate: bool = False  # n'émettre que si RPKI = invalid (mode global anti-bruit)


class BGPAnalyzer:
    """Analyse sans I/O (testable hors-ligne). Les candidats exigent la corroboration de ≥ min_peers pairs RIS
    d'AS distincts avant alerte : un seul pair qui se trompe n'est pas un hijack."""

    def __init__(self, assets: Dict[str, Asset], alerts: AlertManager, *, tier1: Set[int] = TIER1,
                 transit_watch: Optional[Set[int]] = None, min_peers: int = 3, confirm_window: float = 300.0,
                 storm_window: float = 120.0, global_mode: bool = False, learn_seconds: float = 3600.0,
                 max_state: int = 2_000_000,
                 rpki: Optional[Callable[[int, str], Awaitable[str]]] = None,
                 as_info: Optional[Callable[[int], Awaitable[Dict[str, str]]]] = None,
                 intel: Optional[Intel] = None):
        self.assets, self.alerts, self.tier1 = assets, alerts, tier1
        self.transit_watch = transit_watch or set()
        self.min_peers, self.window, self.storm_window = min_peers, confirm_window, storm_window
        self.global_mode, self.learn_seconds, self.max_state = global_mode, learn_seconds, max_state
        self.rpki, self.as_info, self.intel = rpki, as_info, intel
        self.by_ver: Dict[int, List[Asset]] = {4: [], 6: []}
        for a in assets.values():
            self.by_ver[a.net.version].append(a)
        self.cands: Dict[Tuple, Cand] = {}
        self.ready: List[Cand] = []
        self.peers_seen: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.wd: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)
        self.bucket: Counter = Counter()
        self.rate_det: Dict[str, SeriesDetector] = {}
        self.last_tick = 0.0
        self.origin_state: Dict[str, Dict[int, float]] = {}
        self.t0: Optional[float] = None
        self.stats: Counter = Counter()

    # ── entrée ────────────────────────────────────────────────────────────
    def handle(self, data: Dict[str, Any]) -> None:
        if data.get("type") != "UPDATE":
            return
        ts = float(data.get("timestamp") or time.time())
        self.t0 = self.t0 or ts
        peer = str(data.get("peer_asn") or data.get("peer") or "?")  # diversité de vue = pairs d'AS distincts
        path, origin = parse_path(data.get("path"))
        self.stats["updates"] += 1
        for ann in data.get("announcements") or []:
            for pfx in ann.get("prefixes") or []:
                self._announce(pfx, path, origin, peer, ts)
        for pfx in data.get("withdrawals") or []:
            self._withdraw(pfx, peer, ts)
        if ts - self.last_tick >= 60:
            self.tick(ts)

    # ── annonces ──────────────────────────────────────────────────────────
    def _announce(self, pfx: str, path: List[int], origin: Optional[int], peer: str, ts: float) -> None:
        net = parse_prefix(pfx)
        if net is None:
            return
        self.stats["announcements"] += 1
        self._sanity(pfx, net, path, origin, peer, ts)
        for asset in self.by_ver[net.version]:
            if net == asset.net or net.subnet_of(asset.net):
                rel = "exact" if net == asset.net else "more"
                self.bucket[asset.prefix] += 1
                if rel == "exact":
                    self.peers_seen[asset.prefix][peer] = ts
                self._asset_check(asset, rel, pfx, path, origin, peer, ts)
        if self.global_mode and origin is not None:
            self._learn_origin(pfx, origin, path, peer, ts)

    def _sanity(self, pfx, net, path, origin, peer, ts) -> None:
        why = prefix_bogon_reason(net)
        if why:
            self._cand("BGP_BOGON_PREFIX", (pfx,), Sev.MEDIUM, f"Préfixe bogon annoncé : {pfx}", why,
                       {"prefix": pfx, "origin_asn": origin}, {"sample_path": path[-8:]}, peer, ts, pfx)
        elif too_specific(net):
            self.stats["too_specific"] += 1  # RTBH /32 légitimes très fréquents : compté, pas alerté
        if origin is not None and is_bogon_asn(origin):
            self._cand("BGP_BOGON_ASN", (origin,), Sev.MEDIUM, f"Origine ASN réservée/privée : AS{origin}", f"Préfixe {pfx}",
                       {"origin_asn": origin, "prefix": pfx}, {"sample_path": path[-8:]}, peer, ts, pfx)
        elif origin is not None and self.intel and origin in self.intel.asn_drop:
            meta = self.intel.asn_drop[origin]
            self._cand("BGP_DROP_ASN_ORIGIN", (origin,), Sev.MEDIUM, f"AS{origin} listé Spamhaus ASN-DROP annonce {pfx}",
                       str(meta.get("asname", "")), {"origin_asn": origin, "prefix": pfx}, {"asndrop": meta}, peer, ts, pfx)
        if len(path) > 4 and has_loop(path):
            self._cand("BGP_PATH_LOOP", (tuple(path[-4:]),), Sev.LOW, f"Boucle dans le chemin AS pour {pfx}", "Empoisonnement de chemin ou erreur",
                       {"prefix": pfx}, {"sample_path": path}, peer, ts, pfx)
        if len(path) > 50:
            self._cand("BGP_PATH_LENGTH", (pfx,), Sev.LOW, f"Chemin AS anormalement long ({len(path)})", pfx,
                       {"prefix": pfx}, {"len": len(path)}, peer, ts, pfx)
        sw = tier1_sandwich(path, self.tier1)
        if sw:
            t1a, leaker, t1b = sw
            self._cand("BGP_ROUTE_LEAK", (leaker, t1a, t1b), Sev.MEDIUM,
                       f"Fuite probable : AS{leaker} transite entre Tier-1 AS{t1a} et AS{t1b}",
                       "Signature « valley » (client entre deux Tier-1)", {"leaker_asn": leaker, "origin_asn": origin},
                       {"sample_path": path, "t1": [t1a, t1b]}, peer, ts, pfx)
        if origin is not None and self.transit_watch and not self.assets:
            pass  # détour : évalué par actif (nécessite une baseline de chemins)

    def _asset_check(self, asset: Asset, rel: str, pfx: str, path: List[int], origin: Optional[int], peer: str, ts: float) -> None:
        if origin is None:
            self.stats["as_set_skipped"] += 1
            return
        ent = {"prefix": pfx, "victim_asn": sorted(asset.origins), "hijacker_asn": origin}
        if origin not in asset.origins:
            kind = "BGP_ORIGIN_HIJACK" if rel == "exact" else "BGP_SUBPREFIX_HIJACK"
            what = "origine inattendue" if rel == "exact" else f"sous-préfixe de {asset.prefix} par une origine inattendue"
            c = self._cand(kind, (asset.prefix, pfx, origin), Sev.HIGH, f"{pfx} annoncé par AS{origin} ({what})",
                           f"Attendu : {', '.join('AS%d' % o for o in sorted(asset.origins))}", ent,
                           {"expected_origins": sorted(asset.origins), "sample_path": path, "baseline": "déclarée" if asset.declared else "observée"},
                           peer, ts, pfx)
            if c is not None:
                c.check_rpki = (origin, pfx)
            return
        if len(path) >= 2 and asset.upstreams and path[-2] not in asset.upstreams and path[-2] not in asset.origins:
            c = self._cand("BGP_NEW_UPSTREAM", (asset.prefix, path[-2]), Sev.MEDIUM,
                           f"{pfx} : origine légitime mais voisin inédit AS{path[-2]}",
                           "Possible forged-origin hijack (le ROA reste valide) ou nouveau transitaire",
                           {"prefix": pfx, "origin_asn": origin, "asn": path[-2]},
                           {"sample_path": path, "known_upstreams": sorted(asset.upstreams)[:20]}, peer, ts, pfx)
        tw = (set(path) & self.transit_watch) - asset.path_asns
        if tw:
            self._cand("BGP_TRANSIT_DETOUR", (asset.prefix, tuple(sorted(tw))), Sev.MEDIUM,
                       f"{pfx} : transit par {', '.join('AS%d' % a for a in sorted(tw))} (surveillé, absent de la baseline)",
                       "Détour de trafic potentiel", {"prefix": pfx, "asn": sorted(tw)}, {"sample_path": path}, peer, ts, pfx)

    def _learn_origin(self, pfx: str, origin: int, path: List[int], peer: str, ts: float) -> None:
        st = self.origin_state.get(pfx)
        if st is None:
            if len(self.origin_state) >= self.max_state:
                for k in list(self.origin_state)[: self.max_state // 10]:
                    del self.origin_state[k]
            self.origin_state[pfx] = {origin: ts}
            return
        if origin in st:
            return
        learned = (self.t0 is not None) and (ts - self.t0 > self.learn_seconds)
        if len(st) < 8:
            st[origin] = ts
        if learned:
            c = self._cand("BGP_NEW_ORIGIN", (pfx, origin), Sev.HIGH, f"{pfx} : nouvelle origine AS{origin} (déjà vu : {', '.join('AS%d' % o for o in list(st)[:3])})",
                           "Nouvelle origine pour un préfixe stable ; filtrée par RPKI-invalid (anti-bruit)",
                           {"prefix": pfx, "hijacker_asn": origin, "victim_asn": [o for o in st if o != origin][:3]},
                           {"sample_path": path}, peer, ts, pfx)
            if c is not None:
                c.check_rpki, c.rpki_gate = (origin, pfx), True

    # ── retraits ──────────────────────────────────────────────────────────
    def _withdraw(self, pfx: str, peer: str, ts: float) -> None:
        net = parse_prefix(pfx)
        if net is None:
            return
        for asset in self.by_ver[net.version]:
            if net == asset.net:
                self.bucket[asset.prefix] += 1
                dq = self.wd[asset.prefix]
                dq.append((ts, peer))
                while dq and ts - dq[0][0] > self.storm_window:
                    dq.popleft()
                n = len({p for _, p in dq})
                seen = len([1 for t in self.peers_seen[asset.prefix].values() if ts - t < 3600]) or n
                if n >= max(self.min_peers, math.ceil(0.6 * seen)):
                    sev = Sev.CRITICAL if (n >= 5 and n >= 0.9 * seen) else Sev.HIGH
                    self.alerts.emit(Alert("BGP_WITHDRAWAL_STORM", sev, f"{asset.prefix} : {n}/{seen} pairs RIS ont retiré la route",
                                           f"En {int(self.storm_window)} s — coupure, hijack sur-spécifique ou incident opérateur",
                                           {"prefix": asset.prefix, "victim_asn": sorted(asset.origins)},
                                           {"withdrawing_peers": n, "peers_seen": seen}, 0.6 + 0.3 * min(1, n / max(seen, 1)),
                                           ["RIPE RIS Live"], ts=ts))

    # ── candidats corroborés ──────────────────────────────────────────────
    def _cand(self, kind, key, sev, title, summary, ent, evid, peer, ts, pfx, min_peers=None) -> Optional[Cand]:
        k = (kind,) + tuple(key)
        c = self.cands.get(k)
        if c is None:
            c = Cand(kind, key, sev, title, summary, ent, dict(evid), min_peers or self.min_peers, ts, ts)
            self.cands[k] = c
        c.peers[peer] = ts
        c.last = ts
        if len(c.prefixes) < 25:
            c.prefixes.add(pfx)
        n = len(c.peers)
        if c.level == 0 and n >= c.min_peers:
            c.level = 1
            self.ready.append(c)
        elif c.level == 1 and n >= max(10, 3 * c.min_peers):
            c.level = 2
            self.ready.append(c)
        return c

    async def drain(self) -> int:
        """Enrichit (RPKI, info AS) et émet les candidats corroborés. Appelé régulièrement par la boucle d'E/S."""
        ready, self.ready = self.ready, []
        n = 0
        for c in ready:
            sev, conf, rpki = c.sev, 0.5 + 0.06 * min(8, len(c.peers) - c.min_peers + 1), None
            ev = dict(c.evidence, peers=len(c.peers), prefixes_sample=sorted(c.prefixes)[:10], first_seen=utc(c.first))
            if c.check_rpki and self.rpki:
                rpki = await self.rpki(*c.check_rpki)
                ev["rpki"] = rpki
                if rpki == "invalid":
                    sev, conf = Sev(min(4, sev + 1)), conf + 0.2
                elif rpki == "valid" and c.kind in ("BGP_ORIGIN_HIJACK", "BGP_SUBPREFIX_HIJACK", "BGP_NEW_ORIGIN"):
                    sev, conf = Sev(max(1, sev - 1)), conf - 0.2
                    ev["note"] = "ROA valide pour cette origine : baseline incomplète ? sinon forged-origin"
            if c.rpki_gate and rpki != "invalid":
                self.stats["rpki_gate_suppressed"] += 1
                continue
            if c.level == 2:
                sev = Sev(min(4, sev + 1))
            ent = dict(c.entities)
            if self.as_info and ent.get("hijacker_asn") is not None:
                info = await self.as_info(int(ent["hijacker_asn"]))
                if info:
                    ev["hijacker_info"] = {"name": info.get("name"), "cc": info.get("cc"), "allocated": info.get("allocated")}
            if self.intel and ent.get("hijacker_asn") in self.intel.asn_drop:
                sev, conf = Sev(min(4, sev + 1)), conf + 0.1
                ev["asn_drop"] = True
            if self.intel:
                m = self.intel.drop_match(c.entities.get("prefix", "")) if c.entities.get("prefix") else None
                if m:
                    ev["drop_match"] = m
            if self.alerts.emit(Alert(c.kind, sev, c.title, c.summary, ent, ev, max(0.05, min(0.99, conf)), ["RIPE RIS Live"] + (["RIPEstat RPKI"] if rpki else []), ts=c.last)):
                n += 1
        return n

    def tick(self, ts: float) -> None:
        """Toutes les 60 s : taux d'updates par actif (anomalie statistique) + purge des candidats expirés."""
        self.last_tick = ts
        for pfx, cnt in list(self.bucket.items()):
            det = self.rate_det.setdefault(pfx, SeriesDetector(window=120, z_thresh=5, min_abs=20, min_rel=2.0, direction="up"))
            r = det.update(float(cnt))
            if r:
                self.alerts.emit(Alert("BGP_UPDATE_STORM", Sev.MEDIUM, f"{pfx} : tempête d'updates ({int(cnt)}/min, médiane {r['median']:.0f})",
                                       "Instabilité, flapping ou attaque sur la table de routage", {"prefix": pfx}, r, 0.6, ["RIPE RIS Live"], ts=ts))
        self.bucket.clear()
        for k in [k for k, c in self.cands.items() if ts - c.last > self.window]:
            del self.cands[k]


# ═══════════════════════════════════════════════════════════════════════════
# INTÉGRITÉ DNS — résolveurs multiples, baseline NS/ASN, DNSSEC, bogons
# ═══════════════════════════════════════════════════════════════════════════
class DNSInspector:
    def __init__(self, doh: DoH, cymru: Cymru, store: Store, alerts: AlertManager, providers: Tuple[str, ...] = ("cloudflare", "google", "quad9"),
                 use_system: bool = True, intel: Optional[Intel] = None):
        self.doh, self.cymru, self.store, self.alerts = doh, cymru, store, alerts
        self.providers, self.use_system, self.intel = providers, use_system, intel

    # points d'extension (surchargés par les tests hors-ligne)
    async def _q(self, prov: str, name: str, rtype: str) -> Optional[Dict[str, Any]]:
        return await self.doh.query(name, rtype, prov, dnssec=(rtype in ("A", "DS")))

    async def _sys(self, name: str) -> Optional[Set[str]]:
        try:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(loop.getaddrinfo(name, None, type=socket.SOCK_STREAM), 6)
            return {i[4][0] for i in infos}
        except (socket.gaierror, asyncio.TimeoutError, OSError):
            return None

    async def _asn_of(self, ip: str) -> Optional[int]:
        info = await self.cymru.ip_origin(ip)
        return parse_asn(info.get("asn")) if info else None

    @staticmethod
    def _ips(r: Optional[Dict[str, Any]]) -> Set[str]:
        return {a["data"] for a in (r or {}).get("answers", []) if a.get("type") in (1, 28)}

    async def check(self, domain: str) -> Dict[str, Any]:
        rep: Dict[str, Any] = {"domain": domain, "issues": [], "providers": {}}
        now = time.time()
        tasks = {(p, t): self._q(p, domain, t) for p in self.providers for t in ("A", "AAAA", "NS")}
        tasks[(self.providers[0], "DS")] = self._q(self.providers[0], domain, "DS")
        done = dict(zip(tasks.keys(), await asyncio.gather(*tasks.values())))
        ok_provs = [p for p in self.providers if done.get((p, "A")) is not None]
        ips: Dict[str, Set[str]] = {p: self._ips(done.get((p, "A"))) | self._ips(done.get((p, "AAAA"))) for p in ok_provs}
        status = {p: done[(p, "A")]["status"] for p in ok_provs}
        rep["providers"] = {p: {"status": status[p], "ips": sorted(ips[p])[:8]} for p in ok_provs}
        sys_ips = await self._sys(domain) if self.use_system else None
        rep["system"] = sorted(sys_ips) if sys_ips else ([] if self.use_system else None)
        ent = {"domain": domain}

        def issue(kind: str, sev: Sev, title: str, summary: str, evid: Dict[str, Any], conf: float = 0.6) -> None:
            rep["issues"].append(kind)
            self.alerts.emit(Alert(kind, sev, title, summary, dict(ent), evid, conf, ["DoH", "Cymru"], ts=now))

        # 1) divergences de statut entre résolveurs publics (NXDOMAIN vs NOERROR…)
        if len(set(status.values())) > 1:
            issue("DNS_PROVIDER_DIVERGENCE", Sev.MEDIUM, f"{domain} : statuts DNS divergents entre résolveurs publics", "",
                  {"status": status}, 0.55)
        good = [p for p in ok_provs if status[p] == 0 and ips[p]]
        union = set().union(*[ips[p] for p in good]) if good else set()
        # 2) bogons dans des réponses publiques ou locales
        for p in good:
            bad = [i for i in ips[p] if not ipaddress.ip_address(i).is_global]
            if bad:
                issue("DNS_BOGON_ANSWER", Sev.HIGH, f"{domain} : {p} renvoie une IP non publique {bad[0]}", "Empoisonnement ou configuration interne exposée",
                      {"provider": p, "ips": bad}, 0.7)
        if sys_ips:
            bad = [i for i in sys_ips if not ipaddress.ip_address(i).is_global]
            if bad and not union.intersection(bad):
                issue("DNS_BOGON_ANSWER", Sev.MEDIUM, f"{domain} : résolveur LOCAL renvoie {bad[0]} (non publique)",
                      "Captive portal, filtrage, split-horizon ou hijack DNS", {"ips": bad, "scope": "system"}, 0.5)
        # 3) résolveur local vs consensus DoH (comparaison au niveau ASN : tolère le GeoDNS/CDN)
        asn_cache: Dict[str, Optional[int]] = {}

        async def asns(s: Iterable[str]) -> Set[int]:
            out: Set[int] = set()
            for ip in list(s)[:6]:
                if ip not in asn_cache:
                    asn_cache[ip] = await self._asn_of(ip)
                if asn_cache[ip] is not None:
                    out.add(asn_cache[ip])
            return out

        doh_asns = await asns(union) if union else set()
        base = self.store.kv_get("dns", domain, {}) or {}
        if self.use_system and good:
            if sys_ips is None:
                issue("DNS_NXDOMAIN_DIVERGENCE", Sev.HIGH, f"{domain} : NXDOMAIN/échec local alors que les résolveurs publics répondent",
                      "Blocage DNS (censure/filtrage) ou résolveur local défaillant", {"public": sorted(union)[:6]}, 0.65)
            else:
                sys_asns = await asns(sys_ips)
                if sys_asns and doh_asns and not (sys_asns & (doh_asns | set(base.get("asns", [])))):
                    issue("DNS_RESOLVER_DIVERGENCE", Sev.HIGH, f"{domain} : le résolveur local pointe vers des ASN jamais vus via DoH",
                          "Détournement DNS local probable (hijack, résolveur malveillant)",
                          {"system_ips": sorted(sys_ips)[:6], "system_asns": sorted(sys_asns), "doh_asns": sorted(doh_asns)}, 0.75)
        # 4) NS : changement vs baseline (détournement de registrar / de zone)
        ns_sets = [{a["data"].lower().rstrip(".") for a in (done.get((p, "NS")) or {}).get("answers", []) if a.get("type") == 2} for p in ok_provs]
        ns_sets = [s for s in ns_sets if s]
        ns = set.intersection(*ns_sets) if ns_sets else set()
        ns_changed = False
        if ns and base.get("ns"):
            old = set(base["ns"])
            if not (ns & old):
                ns_changed = True
                issue("DNS_NS_CHANGE", Sev.HIGH, f"{domain} : jeu de serveurs NS entièrement remplacé", "Piste : compromission du registrar/DNS provider",
                      {"old": sorted(old), "new": sorted(ns)}, 0.7)
            elif ns != old:
                issue("DNS_NS_CHANGE", Sev.LOW, f"{domain} : NS modifiés partiellement", "", {"added": sorted(ns - old), "removed": sorted(old - ns)}, 0.4)
        # 5) hébergement : nouvel ASN consensuel
        if doh_asns and base.get("asns") and not (doh_asns <= set(base["asns"])):
            new = sorted(doh_asns - set(base["asns"]))
            sev = Sev.MEDIUM if ns_changed else Sev.LOW
            if self.intel and any(a in self.intel.asn_drop for a in new):
                sev = Sev.HIGH
            issue("DNS_ANSWER_ASN_CHANGE", sev, f"{domain} : hébergement dans un nouvel ASN {', '.join('AS%d' % a for a in new)}",
                  "Migration légitime ou détournement", {"new_asns": new, "known": base["asns"]}, 0.45)
        # 6) DNSSEC
        ds = done.get((self.providers[0], "DS"))
        if ds and ds["answers"]:
            rep["dnssec"] = "signé"
            fails = [p for p in ok_provs if status[p] == 2]
            if fails and len(fails) < len(ok_provs):
                issue("DNS_DNSSEC_FAILURE", Sev.HIGH, f"{domain} : SERVFAIL (validation DNSSEC) chez {', '.join(fails)} seulement", "Tampering ou signature rompue",
                      {"failing": fails}, 0.7)
            elif good and not any(done[(p, "A")]["ad"] for p in good):
                rep["issues"].append("DNSSEC_NOT_VALIDATED")
        # 7) fast-flux
        ttls = [a["ttl"] for p in good for a in done[(p, "A")]["answers"] if a.get("type") == 1 and a.get("ttl") is not None]
        if ttls and min(ttls) <= 60 and (len(union) >= 8 or len(doh_asns) >= 4):
            issue("DNS_FAST_FLUX", Sev.LOW, f"{domain} : TTL ≤ 60 s avec {len(union)} IP / {len(doh_asns)} ASN", "Fast-flux (ou CDN très dynamique)",
                  {"min_ttl": min(ttls), "ips": len(union), "asns": sorted(doh_asns)}, 0.3)
        # 8) listes criminelles
        if self.intel:
            hit = [ip for ip in union if self.intel.drop_match(ip + ("/32" if ":" not in ip else "/128"))]
            if hit:
                issue("DNS_ANSWER_IN_DROP", Sev.HIGH, f"{domain} résout vers un réseau Spamhaus DROP ({hit[0]})", "", {"ips": hit}, 0.8)
        # apprentissage de la baseline uniquement sur consensus propre (anti-empoisonnement)
        if good and len(good) == len(ok_provs) and not rep["issues"] and (ns or doh_asns):
            self.store.kv_set("dns", domain, {"ns": sorted(ns) or base.get("ns", []),
                                              "asns": sorted(set(base.get("asns", [])) | doh_asns)[-30:], "updated": now})
        elif not base and (ns or doh_asns):
            self.store.kv_set("dns", domain, {"ns": sorted(ns), "asns": sorted(doh_asns), "updated": now})
        rep["asns"] = sorted(doh_asns)
        rep["ns"] = sorted(ns)
        return rep


# ═══════════════════════════════════════════════════════════════════════════
# PANNES / SHUTDOWNS / CENSURE / FEEDS DE DÉTECTION TIERS
# ═══════════════════════════════════════════════════════════════════════════
class OutageMonitor:
    def __init__(self, http: Http, radar: Radar, ooni: OONI, alerts: AlertManager, store: Store, context_cc: Set[str]):
        self.http, self.radar, self.ooni, self.alerts, self.store, self.context_cc = http, radar, ooni, alerts, store, context_cc
        self.ioda = IODA()

    def _boost(self, sev: Sev, ccs: Iterable[str]) -> Sev:
        return Sev(min(4, sev + 1)) if any(c in self.context_cc for c in ccs) and sev >= Sev.MEDIUM else sev

    async def poll_ioda(self, hours: int = 6, countries: Optional[List[str]] = None) -> int:
        until = int(time.time())
        evs: List[Dict] = []
        if countries:
            for cc in countries:
                evs += await self.ioda.events(self.http, until - hours * 3600, until, "country", cc)
        else:
            evs = await self.ioda.events(self.http, until - hours * 3600, until, "country")
        groups: Dict[str, List[Dict]] = defaultdict(list)
        for e in evs:
            loc = str(e.get("location") or (e.get("entity") or {}).get("code") or e.get("entityCode") or "?")
            groups[loc.split("/")[-1].upper()].append(e)
        n = 0
        for cc, es in groups.items():
            srcs = {str(e.get("datasource") or e.get("source") or e.get("method") or "?") for e in es}
            sev = Sev.HIGH if len(srcs) >= 2 else Sev.MEDIUM
            if self.alerts.emit(Alert("OUTAGE_COUNTRY", self._boost(sev, [cc]), f"IODA : coupure détectée — {cc} ({len(es)} événement(s), sources {', '.join(sorted(srcs))})",
                                      "Signaux indépendants (BGP / sondes actives / télescope) : plus il y en a, plus la coupure est réelle",
                                      {"country": cc}, {"events": es[:3], "sources": sorted(srcs)}, 0.5 + 0.15 * min(3, len(srcs)), ["IODA"], ts=time.time())):
                n += 1
        return n

    async def poll_radar(self, date_range: str = "1d") -> int:
        n = 0
        if not self.radar.enabled:
            return 0
        for a in await self.radar.outages(date_range):
            ccs = [str(x).upper() for x in (a.get("locations") or [])]
            asns = [parse_asn(x) for x in (a.get("asns") or [])]
            cause = (a.get("outage") or {}).get("outageCause", "")
            sev = Sev.MEDIUM if a.get("endDate") else Sev.HIGH
            if cause in ("GOVERNMENT_DIRECTED", "POWER_OUTAGE", "CABLE_CUT", "MILITARY_ACTION"):
                sev = Sev.HIGH
            ent: Dict[str, Any] = {"country": ccs or None, "asn": [x for x in asns if x] or None}
            if self.alerts.emit(Alert("OUTAGE_COUNTRY" if ccs else "OUTAGE_ASN", self._boost(sev, ccs), f"Radar : {a.get('description') or 'coupure'} {','.join(ccs)}",
                                      f"Cause : {cause or 'inconnue'} · début {a.get('startDate')} · fin {a.get('endDate') or 'en cours'}",
                                      {k: v for k, v in ent.items() if v}, {"id": a.get("id"), "outage": a.get("outage"), "link": a.get("linkedUrl")}, 0.7, ["Cloudflare Radar"], ts=time.time())):
                n += 1
        for t in await self.radar.traffic_anomalies(date_range):
            loc = (t.get("locationDetails") or {}).get("code")
            asn = parse_asn((t.get("asnDetails") or {}).get("asn")) if t.get("asnDetails") else None
            ent = {k: v for k, v in {"country": loc, "asn": asn}.items() if v}
            if ent and self.alerts.emit(Alert("OUTAGE_TRAFFIC", self._boost(Sev.MEDIUM, [loc or ""]), f"Radar : anomalie de trafic {loc or ''} {('AS%s' % asn) if asn else ''}",
                                              f"Statut {t.get('status')} · {t.get('startDate')} → {t.get('endDate') or 'en cours'}", ent,
                                              {"uuid": t.get("uuid"), "type": t.get("type")}, 0.55, ["Cloudflare Radar"], ts=time.time())):
                n += 1
        return n

    async def poll_ooni(self, countries: List[str], days: int = 30) -> int:
        """Pic d'anomalies/blocages web (z robuste sur le taux quotidien). OONI = mesures de volontaires : lire avec prudence."""
        n = 0
        for cc in countries:
            rows = await self.ooni.daily(cc, "web_connectivity", days)
            rows = [r for r in rows if (r.get("measurement_count") or 0) > 0]
            if len(rows) < 12:
                continue
            rows.sort(key=lambda r: str(r.get("measurement_start_day", "")))
            rates = [((r.get("anomaly_count") or 0) + (r.get("confirmed_count") or 0)) / r["measurement_count"] for r in rows]
            det = SeriesDetector(window=60, z_thresh=4, min_abs=0.05, min_rel=0.4, min_n=10, direction="up")
            res = None
            for r_, row in zip(rates[:-1], rows[:-1]):
                det.update(r_)
            if rows[-1]["measurement_count"] >= 100:
                res = det.update(rates[-1])
            if res and self.alerts.emit(Alert("CENSOR_SPIKE", self._boost(Sev.MEDIUM, [cc]), f"OONI : pic d'anomalies web au {cc} ({rates[-1]:.0%} vs médiane {res['median']:.0%})",
                                              "Blocage DNS/TCP/TLS, shutdown partiel ou simple bruit de mesure", {"country": cc}, res, 0.5, ["OONI"], ts=time.time())):
                n += 1
        return n


class FeedPoller:
    """Événements BGP déjà qualifiés par Cloudflare Radar (hijacks/leaks), filtrés selon VOTRE contexte."""

    def __init__(self, radar: Radar, alerts: AlertManager, my_asns: Set[int], context_cc: Set[str], min_conf: int = 6):
        self.radar, self.alerts, self.my_asns, self.context_cc, self.min_conf = radar, alerts, my_asns, context_cc, min_conf

    async def poll(self, date_range: str = "1d") -> int:
        n = 0
        for e in await self.radar.hijacks(date_range, self.min_conf):
            conf = int(e.get("confidence_score") or 0)
            victims = [x for x in e.get("victim_asns", []) if x]
            hj = e.get("hijacker_asn")
            sev = Sev.HIGH if conf >= 8 else Sev.MEDIUM
            mine = bool(self.my_asns & (set(victims) | {hj}))
            if mine:
                sev = Sev.CRITICAL
            elif set(e.get("victim_countries") or []) & self.context_cc or e.get("hijacker_country") in self.context_cc:
                sev = Sev(min(4, sev + 1))
            tags = ", ".join(t.get("name", "") for t in e.get("tags") or [])
            ev = {k: e.get(k) for k in ("id", "confidence_score", "hijack_msgs_count", "min_hijack_ts", "max_hijack_ts", "peer_ip_count", "is_stale")}
            if self.alerts.emit(Alert("BGP_ORIGIN_HIJACK", sev, f"Radar #{e.get('id')} : AS{hj} ({e.get('hijacker_country')}) détourne {len(e.get('prefixes', []))} préfixe(s) d'AS{','.join(map(str, victims[:3]))}",
                                      f"Confiance Radar {conf}/10 · tags : {tags or '—'} · {'terminé' if e.get('is_stale') else 'en cours'}",
                                      {"hijacker_asn": hj, "victim_asn": victims, "prefix": (e.get("prefixes") or [None])[0]}, ev,
                                      min(0.95, 0.35 + conf / 15), ["Cloudflare Radar"], dedup_key=f"radar-hij-{e.get('id')}", ts=time.time())):
                n += 1
        for e in await self.radar.leaks("1d" if date_range == "1d" else date_range):
            leaker = e.get("leak_asn")
            sev = Sev.HIGH if (e.get("peer_count") or 0) >= 20 or (e.get("prefix_count") or 0) >= 500 else Sev.MEDIUM
            if leaker in self.my_asns:
                sev = Sev.CRITICAL
            ccs = e.get("countries") or []
            if set(ccs) & self.context_cc:
                sev = Sev(min(4, sev + 1))
            if self.alerts.emit(Alert("BGP_ROUTE_LEAK", sev, f"Radar : fuite de route par AS{leaker} (préfixes {e.get('prefix_count')}, pairs {e.get('peer_count')})",
                                      f"Origines touchées : {e.get('origin_count')} · pays : {','.join(ccs[:6])}", {"leaker_asn": leaker, "country": ccs[:6] or None},
                                      {k: e.get(k) for k in ("id", "detected_ts", "finished", "prefix_count", "peer_count", "origin_count")}, 0.6,
                                      ["Cloudflare Radar"], dedup_key=f"radar-leak-{e.get('id')}", ts=time.time())):
                n += 1
        return n


# ═══════════════════════════════════════════════════════════════════════════
# DDoS : séries Radar L3/L7 + détecteur local de flux
# ═══════════════════════════════════════════════════════════════════════════
def detect_series(values: List[float], z: float = 4.0, min_rel: float = 0.8, window: int = 96) -> List[Tuple[int, Dict[str, Any]]]:
    det = SeriesDetector(window=window, z_thresh=z, min_rel=min_rel, min_n=min(24, max(8, len(values) // 4)), direction="up")
    return [(i, r) for i, v in enumerate(values) if (r := det.update(v))]


async def ddos_radar(radar: Radar, alerts: AlertManager, countries: List[str], context_cc: Set[str]) -> int:
    n = 0
    for cc in countries or [None]:  # type: ignore[list-item]
        for layer in (3, 7):
            ts, vals = await radar.attacks(layer, cc, "7d", "1h")
            if len(vals) < 48:
                continue
            hits = detect_series(vals)
            if hits and hits[-1][0] >= len(vals) - 3:  # anomalie dans les 3 dernières heures
                i, r = hits[-1]
                sev = Sev.HIGH if r["z"] > 8 else Sev.MEDIUM
                if cc and cc in context_cc:
                    sev = Sev(min(4, sev + 1))
                if alerts.emit(Alert("DDOS_SURGE", sev, f"Radar L{layer} : pic d'attaques {'vers ' + cc if cc else 'mondial'} (×{1 + r['rel']:.1f} vs médiane)",
                                     "Série normalisée Radar (part du trafic atténué)", {"country": cc} if cc else {}, {**r, "ts": ts[i] if i < len(ts) else None},
                                     0.6, ["Cloudflare Radar"], ts=time.time())):
                    n += 1
    return n


AMPLIFIERS = {53: "DNS", 123: "NTP", 161: "SNMP", 389: "CLDAP", 1900: "SSDP", 11211: "memcached", 19: "CharGen", 3702: "WS-Discovery", 5353: "mDNS"}


def analyze_flows(path: str, window_s: int = 10, z: float = 5.0) -> List[Dict[str, Any]]:
    """Détecteur local sur export de flux CSV (colonnes : ts,src,dst,sport,dport,proto,bytes,pkts — noms flexibles).
    Signale : surge volumétrique, botnet (beaucoup de sources + forte entropie), DoS mono-source, réflexion/amplification."""
    def col(row: Dict[str, str], *names: str, default: str = "") -> str:
        for n in names:
            if n in row and row[n] != "":
                return row[n]
        return default

    wins: Dict[int, Dict[str, Any]] = defaultdict(lambda: {"bytes": 0.0, "pkts": 0.0, "src": Counter(), "sport": Counter(), "dport": Counter()})
    with open(path, newline="", encoding="utf-8") as fh:
        rd = csv.DictReader(fh)
        rd.fieldnames = [f.strip().lower() for f in (rd.fieldnames or [])]
        for row in rd:
            try:
                t = float(col(row, "ts", "time", "timestamp", "start"))
            except ValueError:
                continue
            w = wins[int(t // window_s)]
            b, p = float(col(row, "bytes", "byt", "octets", default="0") or 0), float(col(row, "pkts", "packets", "pkt", default="1") or 1)
            w["bytes"] += b
            w["pkts"] += p
            w["src"][col(row, "src", "srcaddr", "sa")] += p
            w["sport"][col(row, "sport", "srcport", "sp")] += p
            w["dport"][col(row, "dport", "dstport", "dp")] += p
    keys = sorted(wins)
    out: List[Dict[str, Any]] = []
    d_pps, d_src = SeriesDetector(60, z, 50, 1.0, 10, "up"), SeriesDetector(60, z, 20, 1.0, 10, "up")
    for k in keys:
        w = wins[k]
        pps, uniq = w["pkts"] / window_s, len(w["src"])
        r1, r2 = d_pps.update(pps), d_src.update(float(uniq))
        if not (r1 or r2):
            continue
        ent = shannon_entropy(w["src"])
        top_sp, top_sp_n = (w["sport"].most_common(1) or [("", 0)])[0]
        sp_share = top_sp_n / max(1, sum(w["sport"].values()))
        label = "Surge volumétrique"
        if r2 and ent > 6:
            label = "DDoS distribué (botnet) : explosion de sources, haute entropie"
        elif r1 and uniq <= 3:
            label = "DoS mono/multi-source concentré (entropie source faible)"
        if str(top_sp).isdigit() and int(top_sp) in AMPLIFIERS and sp_share > 0.6:
            label = f"Réflexion/amplification {AMPLIFIERS[int(top_sp)]} (sport {top_sp} = {sp_share:.0%} du trafic)"
        out.append({"time": utc(k * window_s), "label": label, "pps": round(pps), "bps": round(w["bytes"] * 8 / window_s),
                    "unique_src": uniq, "src_entropy_bits": round(ent, 2), "top_dport": (w["dport"].most_common(1) or [("", 0)])[0][0],
                    "z_pps": (r1 or {}).get("z"), "z_src": (r2 or {}).get("z")})
    return out


# ═══════════════════════════════════════════════════════════════════════════
# FRAGILITÉ GÉOPOLITIQUE DU TRANSIT D'UN PAYS
# ═══════════════════════════════════════════════════════════════════════════
async def country_fragility(cc: str, ripe: RIPEstat, cymru: Cymru, top: int = 25) -> Dict[str, Any]:
    """Mesure la dépendance de transit d'un pays (formulation neutre : dépendance ≠ menace).
    Score 0–100 = 40·HHI(upstreams) + 25·mono-hébergés + 20·part du 1er pays étranger de transit + 15·faible nombre d'AS."""
    all_asns = await ripe.country_asns(cc)
    sized = []
    for a in all_asns[:400]:
        sized.append((len(await ripe.announced_prefixes(a)), a))
    sized = [t for t in sorted(sized, reverse=True) if t[0] > 0][:top]
    if not sized:
        return {"country": cc, "error": "aucun AS routé trouvé (source RIPEstat indisponible ?)"}
    up_count: Counter = Counter()
    single = 0
    for _, a in sized:
        ups = (await ripe.neighbours(a))["up"]
        if len(ups) <= 1:
            single += 1
        for u in ups:
            up_count[u] += 1
    total = sum(up_count.values()) or 1
    hhi = sum((c / total) ** 2 for c in up_count.values())
    countries: Counter = Counter()
    top_up = up_count.most_common(8)
    info: Dict[int, Dict[str, str]] = {}
    for u, _ in up_count.most_common(40):
        info[u] = await cymru.asn_info(u)
    for u, c in up_count.items():
        ucc = (info.get(u) or {}).get("cc")
        if ucc:
            countries[ucc] += c
    foreign = {k: v for k, v in countries.items() if k != cc.upper()}
    fsum = sum(foreign.values())
    top_foreign = max(foreign.values()) / total if foreign else 0.0
    score = 40 * min(1, hhi * 2) + 25 * single / len(sized) + 20 * top_foreign + 15 * max(0, 1 - len(sized) / 25)
    return {"country": cc.upper(), "as_analyzed": len(sized), "hhi": round(hhi, 3), "single_homed_share": round(single / len(sized), 2),
            "foreign_transit_share": round(fsum / total, 2), "top_foreign_jurisdictions": [(k, round(v / total, 2)) for k, v in sorted(foreign.items(), key=lambda kv: -kv[1])[:5]],
            "top_upstreams": [(u, (info.get(u) or {}).get("name", "?"), (info.get(u) or {}).get("cc", "?"), c) for u, c in top_up],
            "fragility_score": round(score, 1)}


# ═══════════════════════════════════════════════════════════════════════════
# RÉPUTATION ASN v2 (« explore ») — scoring à base de preuves, pas de mots-clés génériques ni de nationalité
# ═══════════════════════════════════════════════════════════════════════════
DEFAULT_SCORES = {
    "micro_asn": 15, "no_rank": 8, "high_rank": 4, "context_country": 5, "bulletproof_kw": 20,
    "young_year": 8, "young_90d": 15, "rpki_invalid": 15, "rpki_absent": 4, "asn_drop": 60, "drop_prefix": 40,
    "c2_each": 5, "c2_max": 30, "peeringdb": -8, "many_upstreams": -5, "tier1": -20,
}
# v1 flaggait « hosting », « vpn », « datacenter », « private »… → OVH, Hetzner, DigitalOcean = « bulletproof ». Liste resserrée :
SUSPICIOUS_KEYWORDS = ("bulletproof", "bullet-proof", "offshore", "abuse-immune", "no-abuse", "anonymous hosting", "anon-host")


@dataclass
class ASNAnalysis:
    asn: int
    name: str = ""
    org_name: str = ""
    country: str = ""
    rir: str = ""
    allocated: str = ""
    age_days: Optional[int] = None
    rank: Optional[int] = None
    clique: bool = False
    cone_asns: int = 0
    cone_prefixes: int = 0
    cone_addresses: int = 0
    providers: int = 0
    peers: int = 0
    customers: int = 0
    upstreams: int = 0
    downstreams: int = 0
    prefixes_count: int = 0
    rpki: Dict[str, int] = field(default_factory=dict)
    peeringdb: bool = False
    asn_drop: bool = False
    drop_prefixes: List[str] = field(default_factory=list)
    c2_count: int = 0
    is_tier1: bool = False
    is_micro_asn: bool = False
    risk_score: int = 0
    risk_level: str = "INCONNU"
    risk_factors: List[str] = field(default_factory=list)
    data_gaps: List[str] = field(default_factory=list)
    source_ip: Optional[str] = None

    @property
    def cone_size(self) -> int:
        return self.cone_asns

    def to_dict(self) -> Dict[str, Any]:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d["cone_size"] = self.cone_asns
        return d


def score_asn(a: ASNAnalysis, w: Dict[str, int], risk_cc: Set[str], micro_threshold: int, tier1: Set[int]) -> None:
    s, f = 0, []

    def add(p: int, why: str) -> None:
        nonlocal s
        s += p
        f.append(f"{p:+d} {why}")

    a.is_tier1 = a.asn in tier1 or a.clique
    a.is_micro_asn = a.rank is not None and a.cone_asns < micro_threshold and a.customers == 0 and a.rank > 20000
    if a.asn_drop:
        add(w["asn_drop"], "ASN listé Spamhaus ASN-DROP")
    if a.drop_prefixes:
        add(w["drop_prefix"], f"annonce {len(a.drop_prefixes)} préfixe(s) Spamhaus DROP")
    if a.c2_count:
        add(min(w["c2_max"], w["c2_each"] * a.c2_count), f"{a.c2_count} C2 botnet actifs (Feodo)")
    if a.rpki.get("invalid"):
        add(w["rpki_invalid"], f"{a.rpki['invalid']}/{sum(a.rpki.values())} préfixes RPKI-invalides")
    elif a.rpki and a.rpki.get("valid", 0) == 0 and sum(a.rpki.values()) >= 5:
        add(w["rpki_absent"], "aucun ROA sur l'échantillon")
    if a.age_days is not None:
        if a.age_days < 90:
            add(w["young_90d"], f"ASN alloué il y a {a.age_days} j")
        elif a.age_days < 365:
            add(w["young_year"], f"ASN alloué il y a {a.age_days} j")
    if a.is_micro_asn:
        add(w["micro_asn"], f"micro-ASN (cône={a.cone_asns}, rang {a.rank})")
    if a.rank is None and "caida" not in a.data_gaps:
        add(w["no_rank"], "non classé CAIDA")
    elif a.rank and a.rank > 50000:
        add(w["high_rank"], f"rang élevé ({a.rank})")
    if a.country in risk_cc:
        add(w["context_country"], f"pays du contexte de surveillance ({a.country}) — contexte, pas culpabilité")
    if any(k in f"{a.name} {a.org_name}".lower() for k in SUSPICIOUS_KEYWORDS):
        add(w["bulletproof_kw"], "mot-clé « bulletproof/offshore » dans le nom")
    if a.peeringdb:
        add(w["peeringdb"], "présent dans PeeringDB")
    if a.upstreams > 10:
        add(w["many_upstreams"], f"multi-homing ({a.upstreams} upstreams)")
    if a.is_tier1:
        add(w["tier1"], "Tier-1 / clique CAIDA")
    a.risk_score = max(0, min(100, s))
    a.risk_factors = f
    known = bool(a.name or a.org_name or a.country or a.rank)
    a.risk_level = "INCONNU" if not known else "FAIBLE" if a.risk_score < 15 else "MODÉRÉ" if a.risk_score < 35 else "ÉLEVÉ" if a.risk_score < 60 else "CRITIQUE"


# ═══════════════════════════════════════════════════════════════════════════
# CONTEXTE D'EXÉCUTION
# ═══════════════════════════════════════════════════════════════════════════
class Ctx:
    def __init__(self, args: argparse.Namespace, cfg: Dict[str, Any], memory: bool = False):
        self.args, self.cfg = args, cfg
        self.store = Store(":memory:" if memory else getattr(args, "db", ".sentinel.sqlite"))
        self.http = Http(self.store, timeout=getattr(args, "timeout", 20), proxy=getattr(args, "proxy", None) or cfg.get("proxy"),
                         concurrency=getattr(args, "concurrency", 20))
        wh = cfg.get("webhook", {}) or {}
        self.alerts = AlertManager(self.store, cooldown=getattr(args, "cooldown", 900), min_sev=Sev.parse(getattr(args, "min_severity", "LOW")),
                                   jsonl_path=getattr(args, "jsonl", None), webhook_url=getattr(args, "webhook", None) or wh.get("url"),
                                   webhook_min=Sev.parse(wh.get("min_severity", "HIGH")), quiet=getattr(args, "quiet", False))
        token = getattr(args, "radar_token", None) or os.environ.get(cfg.get("radar_token_env", "CLOUDFLARE_API_TOKEN"))
        self.ripe, self.caida, self.doh = RIPEstat(self.http), Caida(self.http, self.store), DoH(self.http)
        self.cymru, self.pdb, self.radar = Cymru(self.doh), PeeringDB(self.http), Radar(self.http, token)
        self.ooni, self.intel = OONI(self.http), Intel(self.http)
        profs = list(getattr(args, "context", None) or cfg.get("context_profiles", []))
        self.watch_cc = [c.upper() for c in (getattr(args, "countries", None) or cfg.get("countries", []))]
        self.context_cc: Set[str] = set(self.watch_cc)
        for p in profs:
            self.context_cc |= set(CONTEXT_PROFILES.get(p, {}).get("countries", []))
        self.tier1 = set(cfg.get("tier1", TIER1))

    async def close(self) -> None:
        await self.http.close()
        self.store.close()


def load_config(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        warn(f"config illisible ({path}) : {e}")
        return {}


CONFIG_TEMPLATE = {
    "assets": {"asns": [], "prefixes": [{"prefix": "193.0.0.0/21", "origins": [3333], "upstreams": []}]},
    "domains": ["example.org"], "countries": ["FR"], "context_profiles": ["europe-est", "baltique"],
    "transit_watch": [], "tier1": sorted(TIER1),
    "webhook": {"url": "", "min_severity": "HIGH"}, "radar_token_env": "CLOUDFLARE_API_TOKEN",
    "_notes": "Déclarez origines/upstreams attendus : une baseline observée est empoisonnée si un hijack est déjà en cours.",
}


# ═══════════════════════════════════════════════════════════════════════════
# EXPLORE (v1 améliorée)
# ═══════════════════════════════════════════════════════════════════════════
async def explore_target(ctx: Ctx, target: str, sem: asyncio.Semaphore, a: argparse.Namespace, risk_cc: Set[str],
                         weights: Dict[str, int]) -> Optional[ASNAnalysis]:
    async with sem:
        target = target.strip()
        asn, src_ip = parse_asn(target) if (target.upper().startswith("AS") or target.isdigit()) else None, None
        if asn is None:
            src_ip = target
            info = await ctx.cymru.ip_origin(target)
            asn = parse_asn(info.get("asn")) if info else None
            if asn is None and not a.skip_ripe:
                po = await ctx.ripe.prefix_overview(target)
                asn = parse_asn((po.get("asns") or [{}])[0].get("asn")) if po.get("asns") else None
        if asn is None:
            return None
        res = ASNAnalysis(asn=asn, source_ip=src_ip)
        coros = {"cymru": ctx.cymru.asn_info(asn)}
        if not a.skip_ripe:
            coros.update(ov=ctx.ripe.as_overview(asn), ngh=ctx.ripe.neighbours(asn), pfx=ctx.ripe.announced_prefixes(asn))
        if not a.skip_caida:
            coros["caida"] = ctx.caida.asn(asn)
        if not a.skip_peeringdb:
            coros["pdb"] = ctx.pdb.net(asn)
        got = dict(zip(coros.keys(), await asyncio.gather(*coros.values())))
        cy, ov, ca, pdb = got.get("cymru") or {}, got.get("ov") or {}, got.get("caida"), got.get("pdb")
        res.name = ov.get("holder") or cy.get("name") or (ca or {}).get("name", "")
        res.country, res.rir, res.allocated = cy.get("cc", ""), cy.get("rir", ""), cy.get("allocated", "")
        try:
            res.age_days = (datetime.now(timezone.utc).date() - datetime.strptime(res.allocated, "%Y-%m-%d").date()).days
        except ValueError:
            pass
        if ca:
            res.rank, res.clique, res.org_name = ca.get("rank"), ca.get("clique", False), ca.get("org", "")
            res.country = res.country or ca.get("country", "")
            for k in ("cone_asns", "cone_prefixes", "cone_addresses", "providers", "peers", "customers"):
                setattr(res, k, ca.get(k) or 0)
            res.prefixes_count = ca.get("prefixes") or 0
            if res.rank is not None:
                res.rank = int(res.rank)
        elif not a.skip_caida:
            res.data_gaps.append("caida")
        if "ngh" in got:
            res.upstreams, res.downstreams = len(got["ngh"]["up"]), len(got["ngh"]["down"])
        else:
            res.data_gaps.append("ripe")
        prefixes = got.get("pfx") or []
        res.prefixes_count = res.prefixes_count or len(prefixes)
        res.peeringdb = bool(pdb)
        if not a.skip_rpki and prefixes:
            sample = sorted(prefixes, key=lambda p: (ipaddress.ip_network(p).prefixlen, p))[: a.rpki_sample]
            st = await asyncio.gather(*(ctx.ripe.rpki_status(asn, p) for p in sample))
            res.rpki = dict(Counter(s for s in st if s != "error"))
        if ctx.intel.loaded:
            res.asn_drop = asn in ctx.intel.asn_drop
            res.c2_count = ctx.intel.c2_by_asn.get(asn, 0)
            res.drop_prefixes = [p for p in prefixes[:3000] if ctx.intel.drop_match(p)][:10]
        score_asn(res, weights, risk_cc, a.micro_threshold, ctx.tier1)
        return res


def export_results(results: List[ASNAnalysis], path: Path, fmt: str) -> None:
    rows = [r.to_dict() for r in results]
    if fmt == "json":
        path.write_text(json.dumps({"generated": utc(), "tool": f"{TOOL_NAME} v{VERSION}", "count": len(rows), "results": rows}, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "jsonl":
        path.write_text("\n".join(jdump(r) for r in rows) + "\n", encoding="utf-8")
    elif fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), delimiter=";")
            w.writeheader()
            for r in rows:
                w.writerow({k: (" | ".join(map(str, v)) if isinstance(v, (list, dict)) else v) for k, v in r.items()})
    else:
        lines = [f"# {TOOL_NAME} — Rapport d'exploration", f"*{utc()}* — {len(results)} ASN", "",
                 "| ASN | Nom | Pays | Rang | Cône | Risque | Score |", "|---|---|---|---|---|---|---|"]
        for r in sorted(results, key=lambda x: -x.risk_score):
            lines.append(f"| AS{r.asn} | {(r.name or '?')[:30]} | {r.country or '—'} | {r.rank or '—'} | {r.cone_asns} | {r.risk_level} | {r.risk_score} |")
        lines += ["", "## ASN à risque (≥ 35)", ""]
        for r in sorted(results, key=lambda x: -x.risk_score):
            if r.risk_score >= 35:
                lines += [f"### AS{r.asn} — {r.name}", f"- Score **{r.risk_score}** ({r.risk_level}) · Pays {r.country or '—'} · Âge {r.age_days if r.age_days is not None else '—'} j"] + [f"  - {x}" for x in r.risk_factors] + [""]
        path.write_text("\n".join(lines), encoding="utf-8")


def show_explore(results: List[ASNAnalysis], out: Path, quiet: bool, gaps: Counter) -> None:
    ranked = sorted(results, key=lambda x: -x.risk_score)
    if quiet or not RICH:
        for r in ranked[:30]:
            print(f"AS{r.asn:<10} {r.risk_level:9} ({r.risk_score:3}) {r.country or '--':2} {r.name[:40]}  {'; '.join(r.risk_factors[:3])}")
        return
    t = Table(title="🎯 ASN INTELLIGENCE", box=box.HEAVY_EDGE, border_style="bright_cyan", header_style="bold magenta1", show_lines=True, expand=True)
    for h, kw in (("#", {"width": 3, "justify": "right"}), ("ASN", {}), ("Opérateur", {"ratio": 3}), ("Pays", {"width": 5}), ("Rang", {"justify": "right"}),
                  ("Âge(j)", {"justify": "right"}), ("Up/Dw", {}), ("RPKI ✔/✘", {}), ("Risque", {}), ("Facteurs", {"ratio": 4})):
        t.add_column(h, **kw)
    col = {"FAIBLE": "green", "MODÉRÉ": "yellow", "ÉLEVÉ": "orange3", "CRITIQUE": "bright_red", "INCONNU": "dim"}
    for i, r in enumerate(ranked[:50], 1):
        t.add_row(str(i), f"AS{r.asn}", Text((r.name or "—")[:34] + (" ★" if r.is_tier1 else "") + (" ⚠" if r.is_micro_asn else "")), r.country or "—",
                  str(r.rank or "—"), str(r.age_days if r.age_days is not None else "—"), f"{r.upstreams}/{r.downstreams}",
                  f"{r.rpki.get('valid', 0)}/{r.rpki.get('invalid', 0)}", Text(f"{r.risk_level} ({r.risk_score})", style=f"bold {col[r.risk_level]}"),
                  Text("; ".join(r.risk_factors[:3]), style="yellow"))
    console.print(t)
    if gaps:
        console.print(Text(f"⚠ Sources indisponibles (scores moins fiables) : {dict(gaps)} — lancez `doctor`", style="yellow"))
    console.print(Panel(f"[green]✔[/] {len(results)} ASN → [bold bright_cyan]{out}[/]", border_style="green", box=box.ROUNDED))


async def cmd_explore(ctx: Ctx, a: argparse.Namespace) -> int:
    p = Path(a.input)
    if not p.exists():
        print(f"✘ fichier introuvable : {p}", file=sys.stderr)
        return 1
    targets = sorted({ln.strip() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")})
    if not targets:
        print("✘ aucune cible", file=sys.stderr)
        return 1
    if not a.skip_intel:
        await ctx.intel.load()
    weights = dict(DEFAULT_SCORES)
    risk_cc = set(a.risk_countries.upper().split(",")) if a.risk_countries else set(ctx.context_cc)
    sem = asyncio.Semaphore(a.concurrency)
    say(f"[cyan]⏳[/] Exploration de {len(targets)} cibles…", a.quiet)
    res = [r for r in await asyncio.gather(*(explore_target(ctx, t, sem, a, risk_cc, weights) for t in targets)) if r]
    if not res:
        say("[yellow]⚠ aucune donnée collectée[/]", a.quiet)
        return 0
    out = Path(a.output) if a.output else p.with_suffix(f".telecom.{ {'markdown': 'md'}.get(a.format, a.format) }")
    export_results(res, out, "markdown" if a.format == "md" else a.format)
    show_explore(res, out, a.quiet, Counter(g for r in res for g in r.data_gaps))
    return 0


# ═══════════════════════════════════════════════════════════════════════════
# WATCH-BGP (RIS Live)
# ═══════════════════════════════════════════════════════════════════════════
def ris_subscriptions(assets: Dict[str, Asset], firehose: bool, host: Optional[str]) -> List[Dict[str, Any]]:
    base = {"type": "UPDATE", "socketOptions": {"includeRaw": False}}
    if host:
        base["host"] = host
    if firehose or not assets:
        return [{"type": "ris_subscribe", "data": {**base, "require": "announcements"} if not assets else base}]
    # les souscriptions s'additionnent (OU) sur une même socket ; moreSpecific explicite (valeur par défaut = true côté serveur)
    return [{"type": "ris_subscribe", "data": {**base, "prefix": p, "moreSpecific": True, "lessSpecific": False}} for p in assets]


async def run_ris(an: BGPAnalyzer, ctx: Ctx, assets: Dict[str, Asset], firehose: bool, host: Optional[str], stop: asyncio.Event) -> None:
    if websockets is None:
        warn("module `websockets` requis pour le temps réel : pip install websockets")
        return
    backoff = 2
    while not stop.is_set():
        try:
            async with websockets.connect(URL_RIS_LIVE, max_size=None, ping_interval=30, open_timeout=20) as ws:
                for s in ris_subscriptions(assets, firehose, host):
                    await ws.send(json.dumps(s))
                say(f"[green]● RIS Live connecté[/] ({len(assets)} actif(s), {'firehose' if firehose or not assets else 'filtré'})", ctx.alerts.quiet)
                backoff, last = 2, time.time()
                while not stop.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=5)
                    except asyncio.TimeoutError:
                        raw = None
                    if raw:
                        m = json.loads(raw)
                        if m.get("type") == "ris_message":
                            an.handle(m["data"])
                        elif m.get("type") == "ris_error":
                            warn(f"RIS Live : {m.get('data', {}).get('message')}")
                    if time.time() - last > 2:
                        last = time.time()
                        if an.last_tick and time.time() - an.last_tick > 90:
                            an.tick(time.time())
                        await an.drain()
                        await ctx.alerts.flush(ctx.http)
        except Exception as e:  # reconnexion automatique avec backoff exponentiel
            warn(f"RIS Live déconnecté ({type(e).__name__}: {e}) — reconnexion dans {backoff}s")
            await asyncio.sleep(backoff)
            backoff = min(60, backoff * 2)


def _dump_assets(assets: Dict[str, Asset]) -> Dict[str, Any]:
    return {p: {"origins": sorted(a.origins), "upstreams": sorted(a.upstreams), "path_asns": sorted(a.path_asns), "declared": a.declared} for p, a in assets.items()}


def _load_assets(d: Dict[str, Any]) -> Dict[str, Asset]:
    out = {}
    for p, v in d.items():
        net = parse_prefix(p)
        if net is not None:
            out[p] = Asset(p, net, set(v["origins"]), set(v["upstreams"]), set(v["path_asns"]), v.get("declared", False))
    return out


async def prepare_bgp(ctx: Ctx, a: argparse.Namespace, rebuild: bool = False) -> Tuple[Optional[BGPAnalyzer], Dict[str, Asset]]:
    cached = ctx.store.kv_get("baseline", "assets")
    assets = _load_assets(cached["assets"]) if cached and not rebuild and time.time() - cached["built"] < 86400 else {}
    if not assets and (ctx.cfg.get("assets") or {}).get("asns") or (ctx.cfg.get("assets") or {}).get("prefixes"):
        assets = await build_baseline(ctx.ripe, ctx.cfg)
        ctx.store.kv_set("baseline", "assets", {"built": time.time(), "assets": _dump_assets(assets)})
    if not assets and not getattr(a, "global_mode", False):
        warn("Aucun actif à surveiller : renseignez assets.asns / assets.prefixes dans --config, ou utilisez --global")
        return None, {}
    await ctx.intel.load()
    an = BGPAnalyzer(assets, ctx.alerts, tier1=ctx.tier1, transit_watch={x for x in map(parse_asn, ctx.cfg.get("transit_watch", [])) if x},
                     min_peers=getattr(a, "min_peers", 3), global_mode=getattr(a, "global_mode", False),
                     rpki=ctx.ripe.rpki_status, as_info=ctx.cymru.asn_info, intel=ctx.intel)
    return an, assets


async def cmd_watch_bgp(ctx: Ctx, a: argparse.Namespace) -> int:
    an, assets = await prepare_bgp(ctx, a, a.rebuild_baseline)
    if an is None:
        return 1
    if RICH and not a.quiet:
        t = Table(title="Baseline des actifs", box=box.SIMPLE_HEAVY)
        for h in ("Préfixe", "Origines attendues", "Upstreams connus", "Source"):
            t.add_column(h)
        for p, s in list(assets.items())[:25]:
            t.add_row(p, ",".join(f"AS{x}" for x in sorted(s.origins)), str(len(s.upstreams)), "déclarée" if s.declared else "observée")
        console.print(t)
    stop = asyncio.Event()
    try:
        await run_ris(an, ctx, assets, a.firehose or a.global_mode, a.host, stop)
    except asyncio.CancelledError:
        pass
    return 0


# ═══════════════════════════════════════════════════════════════════════════
# AUTRES COMMANDES
# ═══════════════════════════════════════════════════════════════════════════
async def cmd_dns(ctx: Ctx, a: argparse.Namespace) -> int:
    domains = a.domains or ctx.cfg.get("domains") or ["cloudflare.com", "wikipedia.org", "europa.eu", "un.org"]
    await ctx.intel.load()
    insp = DNSInspector(ctx.doh, ctx.cymru, ctx.store, ctx.alerts, use_system=not a.no_system, intel=ctx.intel)
    reps = await asyncio.gather(*(insp.check(d.strip().lower()) for d in domains))
    if RICH and not a.quiet:
        t = Table(title="🧭 Intégrité DNS", box=box.HEAVY_EDGE, border_style="bright_cyan")
        for h in ("Domaine", "ASN (DoH)", "NS", "DNSSEC", "Anomalies"):
            t.add_column(h)
        for r in reps:
            t.add_row(r["domain"], ",".join(f"AS{x}" for x in r["asns"][:4]) or "—", str(len(r["ns"])), r.get("dnssec", "non signé"),
                      Text(", ".join(sorted(set(r["issues"]))) or "RAS", style="red" if r["issues"] else "green"))
        console.print(t)
    await ctx.alerts.flush(ctx.http)
    return 0


async def poll_cycle(ctx: Ctx, a: argparse.Namespace, my_asns: Set[int]) -> None:
    om = OutageMonitor(ctx.http, ctx.radar, ctx.ooni, ctx.alerts, ctx.store, ctx.context_cc)
    fp = FeedPoller(ctx.radar, ctx.alerts, my_asns, ctx.context_cc)
    await asyncio.gather(om.poll_ioda(6, ctx.watch_cc or None), om.poll_radar("1d"), om.poll_ooni(ctx.watch_cc) if ctx.watch_cc else asyncio.sleep(0),
                         fp.poll("1d"), ddos_radar(ctx.radar, ctx.alerts, ctx.watch_cc, ctx.context_cc))
    await ctx.alerts.flush(ctx.http)


def _my_asns(ctx: Ctx) -> Set[int]:
    s = {x for x in map(parse_asn, (ctx.cfg.get("assets") or {}).get("asns", [])) if x}
    for item in (ctx.cfg.get("assets") or {}).get("prefixes", []):
        if isinstance(item, dict):
            s |= {x for x in map(parse_asn, item.get("origins", [])) if x}
    return s


async def cmd_feeds(ctx: Ctx, a: argparse.Namespace) -> int:
    if not ctx.radar.enabled:
        warn("Jeton Cloudflare Radar absent (CLOUDFLARE_API_TOKEN ou --radar-token) : hijacks/leaks/outages Radar ignorés.")
    n = await FeedPoller(ctx.radar, ctx.alerts, _my_asns(ctx), ctx.context_cc, a.min_confidence).poll(a.range)
    say(f"[green]✔[/] {n} nouvelle(s) alerte(s) depuis les feeds", a.quiet)
    await ctx.alerts.flush(ctx.http)
    return 0


async def cmd_outages(ctx: Ctx, a: argparse.Namespace) -> int:
    om = OutageMonitor(ctx.http, ctx.radar, ctx.ooni, ctx.alerts, ctx.store, ctx.context_cc)
    n = await om.poll_ioda(a.hours, ctx.watch_cc or None) + await om.poll_radar(a.range)
    if ctx.watch_cc:
        n += await om.poll_ooni(ctx.watch_cc)
    say(f"[green]✔[/] {n} alerte(s) de coupure/censure", a.quiet)
    await ctx.alerts.flush(ctx.http)
    return 0


async def cmd_ddos(ctx: Ctx, a: argparse.Namespace) -> int:
    if not ctx.radar.enabled:
        warn("Jeton Radar requis pour les séries d'attaques L3/L7.")
    n = await ddos_radar(ctx.radar, ctx.alerts, ctx.watch_cc, ctx.context_cc)
    say(f"[green]✔[/] {n} pic(s) d'attaque détecté(s)", a.quiet)
    return 0


async def cmd_flow(ctx: Ctx, a: argparse.Namespace) -> int:
    hits = analyze_flows(a.csv, a.window, a.z)
    for h in hits:
        ctx.alerts.emit(Alert("DDOS_SURGE", Sev.HIGH if (h.get("z_pps") or 0) > 8 else Sev.MEDIUM, f"{h['time']} : {h['label']}",
                              f"{h['pps']} pps · {h['bps']} bps · {h['unique_src']} sources · entropie {h['src_entropy_bits']} bits",
                              {}, h, 0.7, ["flux locaux"], dedup_key=sha1(h["time"] + a.csv)))
    say(f"[green]✔[/] {len(hits)} fenêtre(s) anormale(s)", a.quiet)
    return 0


async def cmd_fragility(ctx: Ctx, a: argparse.Namespace) -> int:
    for cc in a.countries_pos or ctx.watch_cc:
        r = await country_fragility(cc, ctx.ripe, ctx.cymru, a.top)
        if "error" in r:
            warn(f"{cc}: {r['error']}")
            continue
        hist = ctx.store.series_get(f"fragility:{cc}")
        ctx.store.series_add(f"fragility:{cc}", r["fragility_score"])
        if hist and r["fragility_score"] - median(hist) >= 10:
            ctx.alerts.emit(Alert("CABLE_DEPENDENCY", Sev.MEDIUM, f"{cc} : fragilité de transit en hausse ({median(hist):.0f} → {r['fragility_score']})",
                                  "Perte de diversité de transit (câble coupé, retrait d'un opérateur ?)", {"country": cc}, r, 0.5, ["RIPEstat", "Cymru"]))
        if RICH and not a.quiet:
            body = (f"Score de fragilité [bold]{r['fragility_score']}/100[/]  ·  AS analysés {r['as_analyzed']}  ·  HHI upstreams {r['hhi']}\n"
                    f"Mono-hébergés {r['single_homed_share']:.0%}  ·  Transit étranger {r['foreign_transit_share']:.0%}\n"
                    f"Juridictions de transit : " + ", ".join(f"{k} {v:.0%}" for k, v in r["top_foreign_jurisdictions"]) + "\n"
                    + "\n".join(f"  AS{u} {n[:32]} ({c}) — {k} clients" for u, n, c, k in r["top_upstreams"][:5]))
            console.print(Panel(body, title=f"🌍 Dépendance de transit — {cc}", border_style="bright_cyan"))
        else:
            print(jdump(r))
    return 0


async def cmd_patrol(ctx: Ctx, a: argparse.Namespace) -> int:
    an, assets = await prepare_bgp(ctx, a, False)
    stop = asyncio.Event()
    tasks = [asyncio.create_task(run_ris(an, ctx, assets, a.global_mode, a.host, stop))] if an else []
    insp = DNSInspector(ctx.doh, ctx.cymru, ctx.store, ctx.alerts, intel=ctx.intel)
    domains = ctx.cfg.get("domains", [])
    try:
        while True:
            t0 = time.time()
            await poll_cycle(ctx, a, _my_asns(ctx))
            if domains:
                await asyncio.gather(*(insp.check(d) for d in domains))
            inc = correlate(ctx.store.alerts_since(time.time() - 6 * 3600))
            top = [i for i in inc if i.severity >= Sev.HIGH][:5]
            say(f"[bold]── cycle {utc()} · {len(inc)} incident(s) sur 6 h · {len(top)} ≥ HIGH ──[/]", a.quiet)
            for i in top:
                say(f"  [{SEV_COLOR[i.severity]}]{i.severity.name}[/] {i.title}  (confiance {i.confidence:.0%}, {len(i.alerts)} alertes, {len(i.categories)} source(s) indépendante(s))", a.quiet)
            await ctx.alerts.flush(ctx.http)
            await asyncio.sleep(max(5, a.interval * 60 - (time.time() - t0)))
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        stop.set()
        for t in tasks:
            t.cancel()
    return 0


async def cmd_report(ctx: Ctx, a: argparse.Namespace) -> int:
    alerts = ctx.store.alerts_since(time.time() - a.hours * 3600)
    inc = [i for i in correlate(alerts, a.window * 60) if i.severity >= Sev.parse(a.min_sev)]
    if a.format == "json":
        data = [{"severity": i.severity.name, "confidence": round(i.confidence, 2), "title": i.title, "categories": sorted(i.categories),
                 "first": utc(i.first), "last": utc(i.last), "alerts": [x.to_dict() for x in i.alerts]} for i in inc]
        txt = json.dumps({"generated": utc(), "hours": a.hours, "incidents": data}, indent=2, ensure_ascii=False)
    else:
        L = [f"# Rapport d'incidents — {utc()}", f"Fenêtre : {a.hours} h · {len(alerts)} alertes → {len(inc)} incident(s)", ""]
        for n, i in enumerate(inc, 1):
            L += [f"## {n}. [{i.severity.name}] {i.title}", f"- Période : {utc(i.first)} → {utc(i.last)} · confiance {i.confidence:.0%} · sources : {', '.join(sorted(i.categories))}", ""]
            L += [f"  - `{utc(x.ts, '%H:%M')}` **{x.kind}** ({x.severity.name}) — {x.title}" for x in i.alerts[:15]]
            recs = []
            for x in i.alerts:
                recs += [r for r in x.recommendations if r not in recs]
            L += ["", "**Actions recommandées**"] + [f"- {r}" for r in recs[:6]] + [""]
        txt = "\n".join(L)
    if a.output:
        Path(a.output).write_text(txt, encoding="utf-8")
        say(f"[green]✔[/] rapport → {a.output}", a.quiet)
    else:
        print(txt)
    return 0


async def _up(ctx: Ctx, asn: int):
    return (await ctx.ripe.neighbours(asn))["up"]


async def cmd_doctor(ctx: Ctx, a: argparse.Namespace) -> int:
    checks: List[Tuple[str, Callable[[], Awaitable[Any]], str]] = [
        ("RIPEstat as-overview", lambda: ctx.ripe.as_overview(3333), "stat.ripe.net"),
        ("RIPEstat asn-neighbours", lambda: _up(ctx, 3333), "stat.ripe.net"),
        ("RIPEstat announced-prefixes", lambda: ctx.ripe.announced_prefixes(3333), "stat.ripe.net"),
        ("RIPEstat rpki-validation", lambda: ctx.ripe.rpki_status(3333, "193.0.0.0/21"), "stat.ripe.net"),
        ("RIPEstat country-resource-list", lambda: ctx.ripe.country_asns("LU"), "stat.ripe.net"),
        ("CAIDA AS Rank (GraphQL)", lambda: ctx.caida.asn(3356), "api.asrank.caida.org"),
        ("DoH Cloudflare", lambda: ctx.doh.query("example.com", "A", "cloudflare"), "cloudflare-dns.com"),
        ("DoH Google", lambda: ctx.doh.query("example.com", "A", "google"), "dns.google"),
        ("DoH Quad9", lambda: ctx.doh.query("example.com", "A", "quad9"), "dns.quad9.net"),
        ("Team Cymru (ASN info)", lambda: ctx.cymru.asn_info(3333), "cloudflare-dns.com"),
        ("PeeringDB", lambda: ctx.pdb.net(3333), "www.peeringdb.com"),
        ("IODA v2", lambda: IODA().events(ctx.http, int(time.time()) - 7200, int(time.time()), "country"), "api.ioda.inetintel.cc.gatech.edu"),
        ("OONI aggregation", lambda: ctx.ooni.daily("FR", "web_connectivity", 14), "api.ooni.org"),
        ("Spamhaus DROP / ASN-DROP", lambda: ctx.http.get_text(URL_ASNDROP, cache_ttl=0), "www.spamhaus.org"),
        ("Feodo Tracker", lambda: ctx.http.get_text(URL_FEODO, cache_ttl=0), "feodotracker.abuse.ch"),
    ]
    if ctx.radar.enabled:
        checks += [("Radar hijacks", lambda: ctx.radar.get("/bgp/hijacks/events", {"dateRange": "1d", "per_page": 1}), "api.cloudflare.com"),
                   ("Radar attacks L7", lambda: ctx.radar.attacks(7, None, "1d", "1h"), "api.cloudflare.com")]
    rows = []
    ctx.http.retries = 1
    for name, fn, host in checks:
        t0 = time.time()
        try:
            r = await fn()
        except Exception as e:  # noqa: BLE001
            r, ctx.http.last_error[host] = None, f"{type(e).__name__}: {e}"
        ok = bool(r) and r != "error"
        rows.append((name, ok, f"{(time.time() - t0) * 1000:.0f} ms", "" if ok else ctx.http.last_error.get(host, "vide/schéma inattendu")))
        say(f"{'[green]✔[/]' if ok else '[red]✘[/]'} {name:34} {rows[-1][2]:>8}  {rows[-1][3]}")
    if websockets is None:
        rows.append(("RIS Live (websockets)", False, "-", "pip install websockets"))
    else:
        try:
            async with websockets.connect(URL_RIS_LIVE, open_timeout=10) as ws:
                await ws.send(json.dumps({"type": "ris_subscribe", "data": {"type": "UPDATE", "host": "rrc00", "socketOptions": {"includeRaw": False}}}))
                await asyncio.wait_for(ws.recv(), 15)
            rows.append(("RIS Live", True, "-", ""))
        except Exception as e:  # noqa: BLE001
            rows.append(("RIS Live", False, "-", f"{type(e).__name__}: {e}"))
    for name, ok, lat, err in rows[len(checks):]:
        say(f"{'[green]✔[/]' if ok else '[red]✘[/]'} {name:34} {lat:>8}  {err}")
    if not ctx.radar.enabled:
        rows.append(("Cloudflare Radar", False, "-", "pas de jeton (gratuit) : CLOUDFLARE_API_TOKEN — hijacks/leaks/outages/attacks désactivés"))
        say("[yellow]✘ Cloudflare Radar : pas de jeton (gratuit) — CLOUDFLARE_API_TOKEN ; hijacks/leaks/outages/attacks désactivés[/]")
    return 0 if all(r[1] for r in rows if "Radar" not in r[0]) else 2


# ═══════════════════════════════════════════════════════════════════════════
# SELFTEST HORS-LIGNE (données synthétiques)
# ═══════════════════════════════════════════════════════════════════════════
def selftest() -> int:
    ok = fail = 0

    def check(cond: bool, label: str) -> None:
        nonlocal ok, fail
        ok, fail = (ok + 1, fail) if cond else (ok, fail + 1)
        print(f"  {'✔' if cond else '✘'} {label}")

    print("— primitives")
    check(parse_path([3333, 1103, 1103, [64500, 64501]]) == ([3333, 1103, 64500, 64501], None), "chemin avec prepending + AS_SET final")
    check(parse_path([100, 200, 300])[1] == 300, "origine = dernier AS")
    check(tier1_sandwich([6939, 3356, 12345, 1299, 64500], TIER1) == (3356, 12345, 1299), "sandwich Tier-1 (fuite)")
    check(tier1_sandwich([6939, 3356, 1299, 64500], TIER1) is None, "Tier-1 adjacents = normal")
    check(prefix_bogon_reason(parse_prefix("10.1.0.0/16")) is not None and prefix_bogon_reason(parse_prefix("8.8.8.0/24")) is None, "bogons IPv4")
    check(prefix_bogon_reason(parse_prefix("2001:db8::/32")) is not None and prefix_bogon_reason(parse_prefix("2a00:1450::/32")) is None, "bogons IPv6")
    check(is_bogon_asn(64512) and is_bogon_asn(23456) and not is_bogon_asn(3333), "ASN réservés")

    print("— séries temporelles")
    rnd = random.Random(7)
    det = SeriesDetector(min_n=20)
    base = [100 + rnd.gauss(0, 5) for _ in range(60)]
    check(all(det.update(v) is None for v in base), "bruit normal : 0 faux positif")
    check(det.update(110) is None, "variation modérée ignorée")
    check(bool(det.update(900)) and det.update(100 + rnd.gauss(0, 5)) is None, "pic détecté puis retour au calme")
    cu = Cusum(warm=20)
    res = [cu.update(100 + rnd.gauss(0, 3)) for _ in range(30)] + [cu.update(112 + rnd.gauss(0, 3)) for _ in range(15)]
    check("up" in res, "CUSUM détecte une dérive persistante")
    hits = detect_series([100 + rnd.gauss(0, 8) for _ in range(160)] + [900.0])
    check(bool(hits) and hits[-1][0] == 160, "série Radar : pic final détecté")

    print("— moteur BGP")
    store = Store(":memory:")
    am = AlertManager(store, quiet=True)
    asset = Asset("193.0.0.0/21", parse_prefix("193.0.0.0/21"), {3333}, {1103}, {1103}, True)

    async def rpki_stub(asn: int, pfx: str) -> str:
        return "invalid" if asn == 12345 else "valid"

    an = BGPAnalyzer({asset.prefix: asset}, am, min_peers=3, rpki=rpki_stub)

    def upd(peer: int, path: List[int], pfx: str, ts: float) -> Dict[str, Any]:
        return {"type": "UPDATE", "timestamp": ts, "peer_asn": peer, "path": path, "announcements": [{"prefixes": [pfx]}]}

    async def run_bgp() -> None:
        t = 1_000_000.0
        for p in (1000, 1001):
            an.handle(upd(p, [p, 174, 12345], "193.0.0.0/21", t))
        await an.drain()
        check(not am.recent, "2 pairs < min_peers : pas d'alerte (anti-faux-positif)")
        an.handle(upd(1002, [1002, 174, 12345], "193.0.0.0/21", t))
        await an.drain()
        h = [x for x in am.recent if x.kind == "BGP_ORIGIN_HIJACK"]
        check(len(h) == 1 and h[0].severity == Sev.CRITICAL and h[0].evidence.get("rpki") == "invalid", "hijack d'origine corroboré + RPKI invalid → CRITICAL")
        for p in (1000, 1001, 1002):
            an.handle(upd(p, [p, 174, 12345], "193.0.1.0/24", t + 1))
        await an.drain()
        check(any(x.kind == "BGP_SUBPREFIX_HIJACK" for x in am.recent), "hijack de sous-préfixe détecté")
        for p in (1000, 1001, 1002):
            an.handle(upd(p, [p, 1103, 3333], "193.0.0.0/21", t + 2))
        await an.drain()
        check(sum(1 for x in am.recent if x.kind.startswith("BGP_") and x.entities.get("hijacker_asn") == 3333) == 0, "annonce légitime : silence")
        for p in (1000, 1001, 1002):
            an.handle(upd(p, [p, 9999, 3333], "193.0.0.0/21", t + 3))
        await an.drain()
        check(any(x.kind == "BGP_NEW_UPSTREAM" for x in am.recent), "forged-origin / nouvel upstream signalé")
        for p in (2000, 2001, 2002):
            an.handle(upd(p, [p, 3356, 4444, 1299, 5555], "8.8.0.0/16", t + 4))
        await an.drain()
        check(any(x.kind == "BGP_ROUTE_LEAK" for x in am.recent), "fuite de route Tier-1 sandwich")
        for p in (3000, 3001, 3002):
            an.handle(upd(p, [p, 1103, 3333], "193.0.0.0/21", t + 10))
        for p in (1000, 1001, 1002, 3000, 3001, 3002):
            an.handle({"type": "UPDATE", "timestamp": t + 20, "peer_asn": p, "withdrawals": ["193.0.0.0/21"]})
        check(any(x.kind == "BGP_WITHDRAWAL_STORM" for x in am.recent), "tempête de withdrawals")
        for p in (4000, 4001, 4002):
            an.handle(upd(p, [p, 1103, 3333], "10.20.0.0/16", t + 30))
        await an.drain()
        check(any(x.kind == "BGP_BOGON_PREFIX" for x in am.recent), "préfixe bogon corroboré")

    asyncio.run(run_bgp())
    check(len(ris_subscriptions({asset.prefix: asset}, False, None)) == 1 and ris_subscriptions({asset.prefix: asset}, False, None)[0]["data"]["moreSpecific"] is True, "souscription RIS (moreSpecific explicite)")

    print("— alertes / corrélation")
    a1 = Alert("X_TEST", Sev.MEDIUM, "t", ts=1000.0, entities={"prefix": "p"})
    check(am.emit(a1) is not None and am.emit(Alert("X_TEST", Sev.MEDIUM, "t", ts=1001.0, entities={"prefix": "p"})) is None, "déduplication dans le cooldown")
    check(am.emit(Alert("X_TEST", Sev.CRITICAL, "t", ts=1002.0, entities={"prefix": "p"})) is not None, "escalade de sévérité ré-émise")
    inc = correlate([Alert("BGP_ORIGIN_HIJACK", Sev.HIGH, "h", ts=100.0, entities={"victim_asn": [3333]}, confidence=0.6),
                     Alert("OUTAGE_ASN", Sev.MEDIUM, "o", ts=200.0, entities={"asn": 3333}, confidence=0.6),
                     Alert("DNS_NS_CHANGE", Sev.LOW, "d", ts=300.0, entities={"domain": "x.org"})])
    check(len(inc) == 2 and inc[0].severity == Sev.CRITICAL, "BGP + panne sur même ASN → 1 incident, sévérité relevée")

    print("— DNS")

    class FakeCymru(Cymru):
        def __init__(self) -> None:
            pass

    class FakeDNS(DNSInspector):
        script: Dict[str, Any] = {}

        async def _q(self, prov, name, rtype):
            s = self.script
            ans = {"A": [(1, s["a"])], "AAAA": [], "NS": [(2, n) for n in s["ns"]], "DS": []}[rtype]
            return {"provider": prov, "status": 0, "ad": True, "answers": [{"name": name, "type": t, "ttl": 300, "data": d} for t, d in ans]}

        async def _sys(self, name):
            return self.script["sys"]

        async def _asn_of(self, ip):
            return {"104": 13335, "45": 9999, "66": 666}.get(ip.split(".")[0])

    dns = FakeDNS(None, FakeCymru(), Store(":memory:"), AlertManager(Store(":memory:"), quiet=True), use_system=True)
    dns.script = {"a": "104.16.1.1", "ns": ["a.ns.cloudflare.com."], "sys": {"104.16.1.1"}}
    asyncio.run(dns.check("t.example"))
    check(not dns.alerts.recent, "DNS sain : baseline apprise, aucune alerte")
    dns.script = {"a": "104.16.1.1", "ns": ["ns1.evil-dns.net."], "sys": {"104.16.1.1"}}
    asyncio.run(dns.check("t.example"))
    check(any(x.kind == "DNS_NS_CHANGE" and x.severity == Sev.HIGH for x in dns.alerts.recent), "NS entièrement remplacés → HIGH")
    dns.script = {"a": "104.16.1.1", "ns": ["a.ns.cloudflare.com."], "sys": {"45.9.9.9"}}
    asyncio.run(dns.check("t.example"))
    check(any(x.kind == "DNS_RESOLVER_DIVERGENCE" for x in dns.alerts.recent), "résolveur local vers ASN inconnu → divergence")
    dns.script = {"a": "10.0.0.5", "ns": ["a.ns.cloudflare.com."], "sys": {"104.16.1.1"}}
    asyncio.run(dns.check("t.example"))
    check(any(x.kind == "DNS_BOGON_ANSWER" and x.severity == Sev.HIGH for x in dns.alerts.recent), "réponse DoH privée → bogon HIGH")

    print("— flux / DDoS local")
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ts", "src", "dst", "sport", "dport", "proto", "bytes", "pkts"])
        for win in range(40):
            for j in range(20):
                w.writerow([win * 10 + j * 0.4, f"10.0.0.{j % 5}", "9.9.9.9", 50000, 443, 6, 1000, 10])
        for win in range(40, 43):
            for j in range(300):
                w.writerow([win * 10 + j * 0.03, f"198.51.{j // 250}.{j % 250}", "9.9.9.9", 53, 33333, 17, 3000, 30])
    fl = analyze_flows(fh.name)
    os.unlink(fh.name)
    check(len(fl) >= 1 and "amplification DNS" in fl[0]["label"], "réflexion DNS détectée (sport 53, explosion de sources)")

    print("— réputation ASN / feeds / intel")
    a = ASNAnalysis(asn=64999, name="X", rank=60000, cone_asns=1, customers=0, asn_drop=True, c2_count=3, age_days=30, country="ZZ")
    score_asn(a, DEFAULT_SCORES, set(), 100, TIER1)
    check(a.risk_level == "CRITIQUE" and a.risk_score == 100, "ASN-DROP + C2 + jeune + micro → CRITIQUE")
    b = ASNAnalysis(asn=3356, name="LUMEN", rank=1, cone_asns=30000, clique=True, peeringdb=True, upstreams=0)
    score_asn(b, DEFAULT_SCORES, set(), 100, TIER1)
    check(b.risk_level == "FAIBLE", "Tier-1 / PeeringDB → FAIBLE")
    g = ASNAnalysis(asn=1, name="HOSTING VPS DATACENTER", rank=100, data_gaps=["caida"])
    score_asn(g, DEFAULT_SCORES, set(), 100, TIER1)
    check(g.risk_score == 0, "« hosting/vps » seul ne déclenche plus ; API indisponible ≠ « non classé »")
    it = Intel(None)  # type: ignore[arg-type]
    it.drop = {"203.0.113.0/24"}
    check(it.drop_match("203.0.113.128/25") == "203.0.113.0/24" and it.drop_match("8.8.8.0/24") is None, "correspondance DROP (supernets)")

    class FakeRadar:
        enabled = True

        async def hijacks(self, *a, **k):
            return [{"id": 1, "confidence_score": 9, "hijacker_asn": 666, "hijacker_country": "XX", "victim_asns": [3333], "prefixes": ["193.0.0.0/21"], "tags": [{"name": "x"}]}]

        async def leaks(self, *a, **k):
            return []

    fa = AlertManager(Store(":memory:"), quiet=True)
    asyncio.run(FeedPoller(FakeRadar(), fa, {3333}, set()).poll())  # type: ignore[arg-type]
    check(bool(fa.recent) and fa.recent[0].severity == Sev.CRITICAL, "événement Radar touchant VOTRE ASN → CRITICAL")
    st = Store(":memory:")
    st.kv_set("a", "b", {"x": 1})
    st.series_add("s", 3.0)
    check(st.kv_get("a", "b") == {"x": 1} and st.series_get("s") == [3.0], "stockage SQLite")
    print(f"\n{ok} OK / {fail} échec(s)")
    return 0 if fail == 0 else 1


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════
BANNER = r"""
╔══════════════════════════════════════════════════════════════════════╗
║   ▀█▀ █▀▀ █░░ █▀▀ █▀▀ █▀█ █▀▄▀█   █▀ █▀▀ █▄░█ ▀█▀ █ █▄░█ █▀▀ █░░   ║
║   ░█░ ██▄ █▄▄ ██▄ █▄▄ █▄█ █░▀░█   ▄█ ██▄ █░▀█ ░█░ █ █░▀█ ██▄ █▄▄   ║
║        🌐  Détection d'anomalies Internet · BGP · DNS · DDoS  🌐     ║
╚══════════════════════════════════════════════════════════════════════╝
"""
COMMANDS = ("explore", "watch-bgp", "dns", "feeds", "outages", "ddos", "flow", "fragility", "patrol", "report", "doctor", "selftest", "init-config", "profiles")


def build_parser() -> argparse.ArgumentParser:
    com = argparse.ArgumentParser(add_help=False)
    g = com.add_argument_group("options communes")
    g.add_argument("--config", help="Fichier JSON (actifs, domaines, pays, webhook… — cf. init-config)")
    g.add_argument("--db", default=".sentinel.sqlite", help="Base SQLite (cache, baselines, alertes)")
    g.add_argument("--jsonl", help="Ajoute chaque alerte à ce fichier JSONL (intégration SIEM)")
    g.add_argument("--webhook", help="URL webhook Slack/Discord/générique (alertes ≥ HIGH)")
    g.add_argument("--min-severity", default="LOW", choices=[s.name for s in Sev])
    g.add_argument("--cooldown", type=int, default=900, help="Anti-doublon des alertes (s)")
    g.add_argument("--countries", type=lambda s: s.upper().split(","), help="Pays à surveiller (ISO2, CSV)")
    g.add_argument("--context", type=lambda s: s.split(","), help=f"Profils de contexte (CSV) : {', '.join(CONTEXT_PROFILES)}")
    g.add_argument("--radar-token", help="Jeton Cloudflare Radar (sinon $CLOUDFLARE_API_TOKEN)")
    g.add_argument("--proxy", help="Proxy http(s):// ou socks5:// (ex. Tor socks5://127.0.0.1:9050)")
    g.add_argument("-t", "--timeout", type=int, default=20)
    g.add_argument("-c", "--concurrency", type=int, default=20)
    g.add_argument("--quiet", action="store_true")

    p = argparse.ArgumentParser(prog="TelecomExplorer", description=f"{TOOL_NAME} v{VERSION} « {CODENAME} » — veille d'anomalies Internet", formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Rétro-compatible : `TelecomExplorer.py cibles.txt` ≡ `TelecomExplorer.py explore cibles.txt`.\nPremier lancement conseillé : `doctor`, puis `init-config`.")
    sp = p.add_subparsers(dest="cmd", required=True)
    e = sp.add_parser("explore", parents=[com], help="Réputation d'ASN/IP (v1 corrigée)")
    e.add_argument("input")
    e.add_argument("-o", "--output")
    e.add_argument("-f", "--format", choices=["json", "jsonl", "csv", "markdown", "md"], default="json")
    e.add_argument("--risk-countries", help="Pays du contexte (CSV) ; défaut : profils/--countries")
    e.add_argument("--micro-threshold", type=int, default=100)
    e.add_argument("--rpki-sample", type=int, default=8, help="Nb de préfixes validés RPKI par ASN")
    for s in ("ripe", "caida", "peeringdb", "rpki", "intel"):
        e.add_argument(f"--skip-{s}", action="store_true")
    e.add_argument("--skip-bgpview", action="store_true", help=argparse.SUPPRESS)
    w = sp.add_parser("watch-bgp", parents=[com], help="Surveillance BGP temps réel (RIS Live)")
    w.add_argument("--min-peers", type=int, default=3, help="Pairs RIS d'AS distincts requis pour confirmer (défaut 3)")
    w.add_argument("--global", dest="global_mode", action="store_true", help="Firehose mondial (apprentissage MOAS + RPKI-invalid ; lourd)")
    w.add_argument("--firehose", action="store_true")
    w.add_argument("--host", help="Limiter à un collecteur RIS (ex. rrc00)")
    w.add_argument("--rebuild-baseline", action="store_true")
    d = sp.add_parser("dns", parents=[com], help="Intégrité DNS multi-résolveurs")
    d.add_argument("domains", nargs="*")
    d.add_argument("--no-system", action="store_true", help="Ignorer le résolveur système")
    f = sp.add_parser("feeds", parents=[com], help="Hijacks/leaks qualifiés par Cloudflare Radar")
    f.add_argument("--range", default="1d")
    f.add_argument("--min-confidence", type=int, default=6)
    o = sp.add_parser("outages", parents=[com], help="Pannes/shutdowns/censure (IODA, Radar, OONI)")
    o.add_argument("--hours", type=int, default=6)
    o.add_argument("--range", default="1d")
    dd = sp.add_parser("ddos", parents=[com], help="Pics d'attaques L3/L7 (Radar)")
    fl = sp.add_parser("flow", parents=[com], help="Détecteur DDoS local sur CSV de flux")
    fl.add_argument("csv")
    fl.add_argument("--window", type=int, default=10)
    fl.add_argument("--z", type=float, default=5.0)
    fr = sp.add_parser("fragility", parents=[com], help="Dépendance de transit d'un pays")
    fr.add_argument("countries_pos", nargs="*", metavar="CC")
    fr.add_argument("--top", type=int, default=25)
    pa = sp.add_parser("patrol", parents=[com], help="Mode continu : BGP live + feeds + DNS + corrélation")
    pa.add_argument("--interval", type=int, default=10, help="Minutes entre cycles de polling")
    pa.add_argument("--min-peers", type=int, default=3)
    pa.add_argument("--global", dest="global_mode", action="store_true")
    pa.add_argument("--host")
    r = sp.add_parser("report", parents=[com], help="Incidents corrélés depuis la base")
    r.add_argument("--hours", type=int, default=24)
    r.add_argument("--window", type=int, default=60, help="Fenêtre de corrélation (min)")
    r.add_argument("--min-sev", default="LOW")
    r.add_argument("-f", "--format", choices=["md", "json"], default="md")
    r.add_argument("-o", "--output")
    sp.add_parser("doctor", parents=[com], help="Teste chaque source de données")
    sp.add_parser("selftest", help="Tests hors-ligne des détecteurs")
    ic = sp.add_parser("init-config", help="Écrit un modèle de configuration")
    ic.add_argument("path", nargs="?", default="sentinel.json")
    sp.add_parser("profiles", help="Liste les profils de contexte")
    return p


HANDLERS = {"explore": cmd_explore, "watch-bgp": cmd_watch_bgp, "dns": cmd_dns, "feeds": cmd_feeds, "outages": cmd_outages, "ddos": cmd_ddos,
            "flow": cmd_flow, "fragility": cmd_fragility, "patrol": cmd_patrol, "report": cmd_report, "doctor": cmd_doctor}


async def amain(args: argparse.Namespace) -> int:
    cfg = load_config(getattr(args, "config", None))
    ctx = Ctx(args, cfg, memory=(args.cmd == "doctor"))
    try:
        if RICH and not getattr(args, "quiet", False) and args.cmd in ("watch-bgp", "patrol", "explore"):
            console.print(Align.center(Text(BANNER, style="bold bright_cyan")))
            console.print(Rule(style="bright_cyan"))
        return await HANDLERS[args.cmd](ctx, args)
    finally:
        await ctx.close()


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv = ["explore"] + argv  # compatibilité v1
    args = build_parser().parse_args(argv)
    if args.cmd == "selftest":
        return selftest()
    if args.cmd == "init-config":
        Path(args.path).write_text(json.dumps(CONFIG_TEMPLATE, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"✔ modèle écrit : {args.path}")
        return 0
    if args.cmd == "profiles":
        for k, v in CONTEXT_PROFILES.items():
            print(f"{k:16} {v['desc']}\n{'':16} {', '.join(v['countries'])}")
        return 0
    if aiohttp is None:
        print("⚠ aiohttp requis : pip install aiohttp  (optionnels : websockets rich aiohttp-socks)", file=sys.stderr)
        return 1
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        print("\n⚠ interruption utilisateur", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
