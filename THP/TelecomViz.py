#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TelecomViz v1 « Prisme » — Visualisation des données de TelecomExplorer v2 « Sentinel »

Lit les sorties de Sentinel (explore JSON/JSONL/CSV, alertes JSONL, base SQLite .sentinel.sqlite,
rapports d'incidents, exports de flux CSV, listes d'arêtes au format CAIDA as-rel) et produit plus de
40 visualisations, dont des vues inspirées des DataViz CAIDA (AS core polaire, carte de Hilbert de
l'espace IPv4, distributions CCDF, cônes clients, diagramme ternaire fournisseurs/pairs/clients…).

  python TelecomViz.py demo demo/            # jeu de données synthétique complet
  python TelecomViz.py list                  # catalogue des visualisations
  python TelecomViz.py asn-polar demo/explore.json demo/alerts.jsonl --angle-by country-lon
  python TelecomViz.py gallery demo/*        # TOUT générer + index.html
  python TelecomViz.py <viz> --help          # options propres à chaque visualisation

Dépendances : numpy, matplotlib (obligatoires) ; optionnelles : plotly (HTML interactif),
networkx (layouts de graphe supplémentaires), scipy (clustering).
Aucune requête réseau, sauf la commande explicite `fetch-links`.
"""
from __future__ import annotations

import argparse
import base64
import copy
import csv
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import sqlite3
import struct
import sys
import tempfile
import textwrap
import time
import traceback
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import numpy as np
import matplotlib

if "--show" not in sys.argv:
    matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import colors as mcolors
from matplotlib.collections import LineCollection
from matplotlib.colors import LogNorm, Normalize, to_rgba
from matplotlib.lines import Line2D
from matplotlib.patches import Circle, PathPatch, Polygon, Rectangle, Wedge
from matplotlib.path import Path as MPath

VERSION = "1.0.0"
TOOL_NAME = "TelecomViz"
CODENAME = "Prisme"

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTES : sévérités, risques, géographie, thèmes
# ═══════════════════════════════════════════════════════════════════════════
SEV_NAMES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_COL = {"INFO": "#38bdf8", "LOW": "#4ade80", "MEDIUM": "#facc15", "HIGH": "#fb923c", "CRITICAL": "#ef4444"}
RISK_ORDER = ["INCONNU", "FAIBLE", "MODÉRÉ", "ÉLEVÉ", "CRITIQUE"]
RISK_COL = {"INCONNU": "#7a7a7a", "FAIBLE": "#4ade80", "MODÉRÉ": "#facc15", "ÉLEVÉ": "#fb923c", "CRITIQUE": "#ef4444"}
CONT_NAMES = {"EU": "Europe", "AS": "Asie", "AF": "Afrique", "NA": "Amérique N.", "SA": "Amérique S.", "OC": "Océanie", "AN": "Antarctique", "??": "Inconnu"}
CONT_COL = {"EU": "#4aa3ff", "AS": "#ff6b6b", "AF": "#ffd166", "NA": "#06d6a0", "SA": "#c77dff", "OC": "#f78c6b", "AN": "#9ad1d4", "??": "#888888"}
REL_COL = {"p2c": "#4aa3ff", "p2p": "#9aa0a6", "hijack": "#ef4444", "leak": "#fb923c", "path": "#22d3ee", "unk": "#888888"}
CLASS_COL = {"Tier-1": "#ff4d6d", "Transit majeur": "#ff9f1c", "Transit": "#ffd166", "Contenu/Peering": "#06d6a0",
             "Stub": "#4aa3ff", "Listé (DROP/C2)": "#c77dff"}

_GEO = """AD 42.5 1.5 EU;AE 24 54 AS;AF 33.9 67.7 AS;AG 17.1 -61.8 NA;AL 41.2 20.2 EU;AM 40.1 45 AS;AO -11.2 17.9 AF;AR -38.4 -63.6 SA;
AT 47.5 14.6 EU;AU -25.3 133.8 OC;AZ 40.1 47.6 AS;BA 43.9 17.7 EU;BB 13.2 -59.5 NA;BD 23.7 90.4 AS;BE 50.5 4.5 EU;BF 12.2 -1.6 AF;
BG 42.7 25.5 EU;BH 26 50.6 AS;BI -3.4 29.9 AF;BJ 9.3 2.3 AF;BN 4.5 114.7 AS;BO -16.3 -63.6 SA;BR -14.2 -51.9 SA;BS 25 -77.4 NA;
BT 27.5 90.4 AS;BW -22.3 24.7 AF;BY 53.7 27.9 EU;BZ 17.2 -88.5 NA;CA 56.1 -106.3 NA;CD -4 21.8 AF;CF 6.6 20.9 AF;CG -0.2 15.8 AF;
CH 46.8 8.2 EU;CI 7.5 -5.5 AF;CL -35.7 -71.5 SA;CM 7.4 12.4 AF;CN 35.9 104.2 AS;CO 4.6 -74.3 SA;CR 9.7 -83.8 NA;CU 21.5 -77.8 NA;
CV 16 -24 AF;CY 35.1 33.4 EU;CZ 49.8 15.5 EU;DE 51.2 10.5 EU;DJ 11.8 42.6 AF;DK 56.3 9.5 EU;DO 18.7 -70.2 NA;DZ 28 1.7 AF;
EC -1.8 -78.2 SA;EE 58.6 25 EU;EG 26.8 30.8 AF;ER 15.2 39.8 AF;ES 40.5 -3.7 EU;ET 9.1 40.5 AF;FI 61.9 25.7 EU;FJ -17.7 178.1 OC;
FR 46.6 2.2 EU;GA -0.8 11.6 AF;GB 55.4 -3.4 EU;GE 42.3 43.4 AS;GH 7.9 -1 AF;GM 13.4 -15.3 AF;GN 9.9 -9.7 AF;GQ 1.7 10.3 AF;
GR 39.1 21.8 EU;GT 15.8 -90.2 NA;GW 11.8 -15.2 AF;GY 4.9 -58.9 SA;HK 22.3 114.2 AS;HN 15.2 -86.2 NA;HR 45.1 15.2 EU;HT 18.9 -72.3 NA;
HU 47.2 19.5 EU;ID -0.8 113.9 AS;IE 53.4 -8.2 EU;IL 31 34.9 AS;IN 20.6 79 AS;IQ 33.2 43.7 AS;IR 32.4 53.7 AS;IS 65 -19 EU;
IT 41.9 12.6 EU;JM 18.1 -77.3 NA;JO 30.6 36.2 AS;JP 36.2 138.3 AS;KE 0 37.9 AF;KG 41.2 74.8 AS;KH 12.6 104.9 AS;KP 40.3 127.5 AS;
KR 35.9 127.8 AS;KW 29.3 47.5 AS;KZ 48 66.9 AS;LA 19.9 102.5 AS;LB 33.9 35.9 AS;LI 47.2 9.6 EU;LK 7.9 80.8 AS;LR 6.4 -9.4 AF;
LS -29.6 28.2 AF;LT 55.2 23.9 EU;LU 49.8 6.1 EU;LV 56.9 24.6 EU;LY 26.3 17.2 AF;MA 31.8 -7.1 AF;MC 43.7 7.4 EU;MD 47.4 28.4 EU;
ME 42.7 19.4 EU;MG -18.8 46.9 AF;MK 41.6 21.7 EU;ML 17.6 -4 AF;MM 21.9 96 AS;MN 46.9 103.8 AS;MO 22.2 113.5 AS;MR 21 -10.9 AF;
MT 35.9 14.4 EU;MU -20.3 57.6 AF;MV 3.2 73.2 AS;MW -13.3 34.3 AF;MX 23.6 -102.6 NA;MY 4.2 102 AS;MZ -18.7 35.5 AF;NA -23 18.5 AF;
NE 17.6 8.1 AF;NG 9.1 8.7 AF;NI 12.9 -85.2 NA;NL 52.1 5.3 EU;NO 60.5 8.5 EU;NP 28.4 84.1 AS;NZ -40.9 174.9 OC;OM 21.5 55.9 AS;
PA 8.5 -80.8 NA;PE -9.2 -75 SA;PG -6.3 144 OC;PH 12.9 121.8 AS;PK 30.4 69.3 AS;PL 51.9 19.1 EU;PR 18.2 -66.6 NA;PS 31.9 35.2 AS;
PT 39.4 -8.2 EU;PY -23.4 -58.4 SA;QA 25.4 51.2 AS;RO 45.9 25 EU;RS 44 21 EU;RU 61.5 105.3 EU;RW -1.9 29.9 AF;SA 23.9 45.1 AS;
SD 12.9 30.2 AF;SE 60.1 18.6 EU;SG 1.35 103.8 AS;SI 46.2 15 EU;SK 48.7 19.7 EU;SL 8.5 -11.8 AF;SN 14.5 -14.5 AF;SO 5.2 46.2 AF;
SR 3.9 -56 SA;SS 6.9 31.3 AF;SV 13.8 -88.9 NA;SY 34.8 39 AS;SZ -26.5 31.5 AF;TD 15.5 18.7 AF;TG 8.6 0.8 AF;TH 15.9 101 AS;
TJ 38.9 71.3 AS;TL -8.9 125.7 AS;TM 39 59.6 AS;TN 33.9 9.5 AF;TR 39 35.2 AS;TT 10.7 -61.2 NA;TW 23.7 121 AS;TZ -6.4 34.9 AF;
UA 48.4 31.2 EU;UG 1.4 32.3 AF;US 37.1 -95.7 NA;UY -32.5 -55.8 SA;UZ 41.4 64.6 AS;VE 6.4 -66.6 SA;VN 14.1 108.3 AS;XK 42.6 20.9 EU;
YE 15.6 48.5 AS;ZA -30.6 22.9 AF;ZM -13.1 27.8 AF;ZW -19 29.2 AF;GL 71.7 -42.6 NA;FO 61.9 -6.9 EU;JE 49.2 -2.1 EU;GG 49.5 -2.6 EU;
IM 54.2 -4.5 EU;GI 36.1 -5.35 EU;BM 32.3 -64.8 NA;KY 19.3 -81.25 NA;NC -20.9 165.6 OC;PF -17.7 -149.4 OC;RE -21.1 55.5 AF;
GU 13.4 144.8 OC;SC -4.7 55.5 AF;CW 12.2 -69 NA;AW 12.5 -70 NA;EU 50 10 EU;AQ -75 0 AN"""
COUNTRY: Dict[str, Tuple[float, float, str]] = {}
for _it in _GEO.replace("\n", " ").split(";"):
    _p = _it.split()
    if len(_p) == 4:
        COUNTRY[_p[0]] = (float(_p[1]), float(_p[2]), _p[3])

TIER1 = {174, 701, 1239, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956}
AMPLIFIERS = {53: "DNS", 123: "NTP", 161: "SNMP", 389: "CLDAP", 1900: "SSDP", 11211: "memcached", 19: "CharGen", 3702: "WS-Discovery", 5353: "mDNS"}

PALETTES = {
    "neon": ["#00e5ff", "#ff2e93", "#b6ff00", "#ffb000", "#9b5cff", "#00ffa3", "#ff6b3d", "#4d7cff", "#f5f500", "#ff7de9", "#2ee6d6", "#c0c0ff"],
    "okabe": ["#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#56B4E9", "#F0E442", "#999999"],
    "tableau": ["#4e79a7", "#f28e2b", "#e15759", "#76b7b2", "#59a14f", "#edc948", "#b07aa1", "#ff9da7", "#9c755f", "#bab0ac"],
    "pastel": ["#a6cee3", "#b2df8a", "#fb9a99", "#fdbf6f", "#cab2d6", "#ffff99", "#8dd3c7", "#fccde5", "#bebada", "#80b1d3"],
    "caida": ["#3b82f6", "#f97316", "#22c55e", "#eab308", "#a855f7", "#ef4444", "#14b8a6", "#ec4899", "#84cc16", "#6366f1"],
    "mono": ["#111111", "#555555", "#888888", "#bbbbbb", "#333333", "#777777", "#aaaaaa", "#dddddd"],
    "fire": ["#fcffa4", "#f98e09", "#bc3754", "#57106e", "#000004", "#ed6925", "#8a226a", "#dd513a"],
}
THEMES = {
    "caida-dark": dict(bg="#000000", panel="#07090d", fg="#e8e8e8", grid="#2a2f38", muted="#8b93a1", cmap="turbo", palette="caida"),
    "caida-light": dict(bg="#ffffff", panel="#ffffff", fg="#1a1a1a", grid="#dddddd", muted="#666666", cmap="viridis", palette="tableau"),
    "midnight": dict(bg="#0b1020", panel="#10172b", fg="#dbe4ff", grid="#26304f", muted="#8d9bc4", cmap="plasma", palette="neon"),
    "paper": dict(bg="#fbf7ef", panel="#fbf7ef", fg="#2b2b2b", grid="#d9d2c3", muted="#776f60", cmap="YlOrRd", palette="okabe"),
    "solarized": dict(bg="#002b36", panel="#073642", fg="#93a1a1", grid="#0f4b59", muted="#657b83", cmap="viridis", palette="tableau"),
    "terminal": dict(bg="#000000", panel="#020a02", fg="#33ff66", grid="#0b3d1a", muted="#1e9e45", cmap="Greens", palette="neon"),
    "neon": dict(bg="#0d0221", panel="#150535", fg="#f5e9ff", grid="#2b1055", muted="#9b7fd1", cmap="cool", palette="neon"),
    "mono": dict(bg="#ffffff", panel="#ffffff", fg="#000000", grid="#cccccc", muted="#555555", cmap="Greys", palette="mono"),
}
THEME: Dict[str, Any] = dict(THEMES["caida-dark"])

FIELD_LABELS = {
    "risk_score": "Score de risque", "rank": "Rang CAIDA", "cone_asns": "Cône client (AS)", "cone_prefixes": "Cône (préfixes)",
    "cone_addresses": "Cône (adresses)", "providers": "Fournisseurs", "peers": "Pairs", "customers": "Clients", "upstreams": "Upstreams (RIS)",
    "downstreams": "Downstreams (RIS)", "prefixes_count": "Préfixes annoncés", "age_days": "Âge de l'ASN (jours)", "c2_count": "C2 actifs",
    "rpki_invalid": "Préfixes RPKI invalides", "rpki_valid_pct": "% RPKI valides", "alerts_n": "Nb d'alertes", "degree": "Degré", "sev_max": "Sévérité max",
}
NUM_FIELDS = ["rank", "cone_asns", "cone_prefixes", "cone_addresses", "providers", "peers", "customers", "upstreams", "downstreams",
              "prefixes_count", "age_days", "c2_count", "risk_score"]
METRICS_DEFAULT = ["risk_score", "rank", "cone_asns", "cone_prefixes", "cone_addresses", "providers", "peers", "customers", "upstreams",
                   "downstreams", "prefixes_count", "age_days", "c2_count", "rpki_invalid", "rpki_valid_pct", "alerts_n", "degree"]


# ═══════════════════════════════════════════════════════════════════════════
# UTILITAIRES
# ═══════════════════════════════════════════════════════════════════════════
def say(msg: str) -> None:
    print(msg, flush=True)


def warn(msg: str) -> None:
    print(f"⚠ {msg}", file=sys.stderr, flush=True)


def opt(A: Any, name: str, default: Any = None) -> Any:
    v = getattr(A, name, None)
    return default if v is None else v


def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        return list(v)
    return [v]


def parse_asn(x: Any) -> Optional[int]:
    if isinstance(x, bool):
        return None
    s = str(x).strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    try:
        return int(float(s)) if re.fullmatch(r"\d+(\.0+)?", s) and int(float(s)) <= 4294967295 else None
    except ValueError:
        return None


def _num(x: Any, default: float = float("nan")) -> float:
    if x is None or x == "":
        return default
    if isinstance(x, bool):
        return float(x)
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def _bool(x: Any) -> bool:
    return x if isinstance(x, bool) else str(x).strip().lower() in ("true", "1", "yes", "oui")


def parse_time(s: Any) -> Optional[float]:
    if s is None or s == "":
        return None
    if isinstance(s, (int, float)):
        return float(s)
    s = str(s).strip()
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return float(s)
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def parse_when(s: Optional[str], now: float) -> Optional[float]:
    """'24h', '7d', '90m' (relatif à maintenant ; ou à la dernière alerte via now) ou date absolue."""
    if not s:
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhdw])", s.strip())
    if m:
        return now - float(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    return parse_time(s)


def parse_dur(s: Any, default: float = 3600.0) -> float:
    if s is None:
        return default
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhdw]?)", str(s).strip())
    if not m:
        return default
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]


def fmt_ts(ts: float, fmt: str = "%Y-%m-%d %H:%M") -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(fmt)


def stable_hash(x: Any) -> float:
    """Valeur pseudo-aléatoire stable dans [0,1) (jitter reproductible)."""
    return int(hashlib.md5(str(x).encode()).hexdigest()[:8], 16) / 0x100000000


def csv_list(s: Optional[str]) -> List[str]:
    return [x.strip() for x in (s or "").split(",") if x.strip()]


def try_import(name: str):
    try:
        return __import__(name)
    except Exception:
        return None


def ip_to_top32(ip: str) -> Optional[Tuple[int, int]]:
    """IP → (valeur 32 bits utile, famille). IPv6 : 32 bits de poids fort."""
    try:
        if ":" in ip:
            return int(ipaddress.IPv6Address(ip.split("/")[0])) >> 96, 6
        return struct.unpack("!I", socket.inet_aton(ip.split("/")[0]))[0], 4
    except (OSError, ValueError, ipaddress.AddressValueError):
        return None


def prefix_to_range(p: str) -> Optional[Tuple[int, int, int]]:
    """CIDR/IP → (valeur 32 bits du réseau, longueur effective ≤ 32, famille)."""
    try:
        n = ipaddress.ip_network(p.strip(), strict=False)
    except ValueError:
        r = ip_to_top32(p)
        return (r[0], 32, r[1]) if r else None
    if n.version == 4:
        return int(n.network_address), n.prefixlen, 4
    return int(n.network_address) >> 96, min(n.prefixlen, 32), 6


# ═══════════════════════════════════════════════════════════════════════════
# NORMALISATION DES DONNÉES
# ═══════════════════════════════════════════════════════════════════════════
def asn_class(r: Dict[str, Any]) -> str:
    if r.get("is_tier1") or r.get("clique"):
        return "Tier-1"
    if r.get("asn_drop") or r.get("c2_count", 0) > 0 or r.get("drop_prefixes"):
        return "Listé (DROP/C2)"
    if r.get("cone_asns", 0) >= 50:
        return "Transit majeur"
    if r.get("customers", 0) > 0 or r.get("cone_asns", 0) > 1:
        return "Transit"
    if r.get("peers", 0) >= 5 or r.get("peeringdb"):
        return "Contenu/Peering"
    return "Stub"


def norm_asn(d: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    a = parse_asn(d.get("asn"))
    if a is None:
        return None
    r = dict(d)
    r["asn"] = a
    for k in NUM_FIELDS:
        r[k] = _num(d.get(k))
    for k in NUM_FIELDS:
        if k not in ("rank", "age_days") and math.isnan(r[k]):
            r[k] = 0.0
    r["name"] = str(d.get("name") or d.get("org_name") or "")
    r["country"] = str(d.get("country") or "").upper()
    r["rir"] = str(d.get("rir") or "?").upper() or "?"
    r["risk_level"] = str(d.get("risk_level") or "INCONNU").upper()
    for k in ("is_tier1", "is_micro_asn", "clique", "peeringdb", "asn_drop"):
        r[k] = _bool(d.get(k, False))
    rp = d.get("rpki") or {}
    if isinstance(rp, str):
        try:
            rp = json.loads(rp.replace("'", '"'))
        except ValueError:
            rp = {}
    rp = rp if isinstance(rp, dict) else {}
    r["rpki_valid"] = float(rp.get("valid", 0))
    r["rpki_invalid"] = float(rp.get("invalid", 0))
    r["rpki_unknown"] = float(sum(v for k, v in rp.items() if k not in ("valid", "invalid")))
    tot = r["rpki_valid"] + r["rpki_invalid"] + r["rpki_unknown"]
    r["rpki_total"] = tot
    r["rpki_valid_pct"] = 100 * r["rpki_valid"] / tot if tot else float("nan")
    fac = d.get("risk_factors") or []
    if isinstance(fac, str):
        fac = [x for x in fac.split(" | ") if x]
    parsed = []
    for f in fac:
        m = re.match(r"^\s*([+-]\d+)\s+(.*)$", str(f))
        parsed.append((int(m.group(1)), m.group(2)) if m else (0, str(f)))
    r["factors"] = parsed
    r["n_factors"] = len(parsed)
    geo = COUNTRY.get(r["country"])
    r["lat"], r["lon"], r["continent"] = (geo[0], geo[1], geo[2]) if geo else (float("nan"), float("nan"), "??")
    r["degree"] = max(r["providers"] + r["peers"] + r["customers"], r["upstreams"] + r["downstreams"])
    r["class"] = asn_class(r)
    r["alerts_n"] = 0.0
    r["sev_max"] = float("nan")
    r["ghost"] = False
    return r


def norm_alert(d: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ts = parse_time(d.get("time") or d.get("ts") or d.get("ts_first"))
    if ts is None:
        return None
    sv = str(d.get("severity", "MEDIUM")).upper()
    sev = SEV_NAMES.index(sv) if sv in SEV_NAMES else (int(sv) if sv.isdigit() and int(sv) < 5 else 2)

    def js(x: Any, default: Any) -> Any:
        if isinstance(x, str):
            try:
                return json.loads(x)
            except ValueError:
                return default
        return x if x is not None else default

    ent = js(d.get("entities"), {}) or {}
    ev = js(d.get("evidence"), {}) or {}
    kind = str(d.get("kind", "?"))
    roles: List[Tuple[int, str]] = []
    for k, role in (("asn", "asn"), ("origin_asn", "origin"), ("hijacker_asn", "hijacker"), ("victim_asn", "victim"), ("leaker_asn", "leaker")):
        for x in as_list(ent.get(k)):
            n = parse_asn(x)
            if n:
                roles.append((n, role))
    paths = []
    sp = ev.get("sample_path") if isinstance(ev, dict) else None
    if isinstance(sp, list) and sp:
        paths.append([n for n in (parse_asn(x) for x in sp) if n])
    ccs = [str(c).upper() for c in as_list(ent.get("country")) if c]
    hi = (ev.get("hijacker_info") or {}) if isinstance(ev, dict) else {}
    return {
        "ts": ts, "ts_last": parse_time(d.get("ts_last")) or ts, "kind": kind, "category": kind.split("_")[0], "sev": sev,
        "severity": SEV_NAMES[sev], "conf": _num(d.get("confidence"), 0.5), "title": str(d.get("title", "")), "summary": str(d.get("summary", "")),
        "entities": ent, "evidence": ev, "sources": as_list(js(d.get("sources"), [])), "count": int(_num(d.get("count"), 1)),
        "roles": roles, "asns": {n for n, _ in roles}, "prefixes": [str(p) for p in as_list(ent.get("prefix")) if p],
        "countries": ccs, "domains": [str(x).lower() for x in as_list(ent.get("domain")) if x], "paths": paths,
        "hijacker_cc": str(hi.get("cc") or "").upper() if isinstance(hi, dict) else "",
    }


def alert_tokens(a: Dict[str, Any]) -> Set[str]:
    t = {f"asn:{n}" for n in a["asns"]} | {f"pfx:{p}" for p in a["prefixes"]} | {f"cc:{c}" for c in a["countries"]} | {f"dom:{d}" for d in a["domains"]}
    return t


@dataclass
class Flows:
    ts: np.ndarray
    src_i: np.ndarray
    fam: np.ndarray
    sport: np.ndarray
    dport: np.ndarray
    bytes: np.ndarray
    pkts: np.ndarray
    src: List[str]
    dst: List[str]

    def __len__(self) -> int:
        return len(self.ts)


class Dataset:
    def __init__(self) -> None:
        self.asns: List[Dict[str, Any]] = []
        self.alerts: List[Dict[str, Any]] = []
        self.flows: Optional[Flows] = None
        self.edges: List[Dict[str, Any]] = []
        self.series: Dict[str, List[Tuple[float, float]]] = {}
        self.fragility: List[Dict[str, Any]] = []
        self.prefixes: List[Tuple[str, float]] = []
        self.dns: Dict[str, Dict[str, Any]] = {}
        self.assets: Dict[str, Any] = {}
        self.files: List[str] = []
        self._akeys: Set[Tuple] = set()

    # ── ajouts ────────────────────────────────────────────────────────────
    def add_asn(self, d: Dict[str, Any]) -> None:
        r = norm_asn(d)
        if r:
            self.asns.append(r)

    def add_alert(self, d: Dict[str, Any]) -> None:
        a = norm_alert(d)
        if not a:
            return
        key = (a["kind"], round(a["ts"]), a["title"])
        if key in self._akeys:
            return
        self._akeys.add(key)
        self.alerts.append(a)

    def add_edge(self, a: Any, b: Any, rel: str = "unk", w: float = 1.0) -> None:
        x, y = parse_asn(a), parse_asn(b)
        if x and y and x != y:
            self.edges.append({"a": x, "b": y, "rel": rel, "w": w, "kind": None})

    def has(self, what: str) -> bool:
        return {"asns": bool(self.asns), "alerts": bool(self.alerts), "flows": self.flows is not None and len(self.flows) > 0,
                "series": bool(self.series), "fragility": bool(self.fragility), "prefixes": bool(self.prefixes or self.assets or self.alerts),
                "dns": bool(self.dns), "edges": bool(self.edges or self.alerts)}.get(what, False)

    # ── finalisation : jointures alertes ↔ ASN ────────────────────────────
    def finalize(self) -> "Dataset":
        self.alerts.sort(key=lambda a: a["ts"])
        stats: Dict[int, Dict[str, Any]] = defaultdict(lambda: {"n": 0, "sev": -1, "roles": Counter()})
        for a in self.alerts:
            for n, role in a["roles"]:
                s = stats[n]
                s["n"] += 1
                s["sev"] = max(s["sev"], a["sev"])
                s["roles"][role] += 1
        self.alert_stats = stats
        for r in self.asns:
            s = stats.get(r["asn"])
            if s:
                r["alerts_n"] = float(s["n"])
                r["sev_max"] = float(s["sev"])
        self.asns.sort(key=lambda r: -r["risk_score"])
        self.series = {k: sorted(v) for k, v in self.series.items()}
        return self

    def asn_index(self) -> Dict[int, Dict[str, Any]]:
        return {r["asn"]: r for r in self.asns}

    def time_range(self) -> Tuple[float, float]:
        ts = [a["ts"] for a in self.alerts]
        if self.flows is not None and len(self.flows):
            ts += [float(self.flows.ts.min()), float(self.flows.ts.max())]
        for v in self.series.values():
            ts += [v[0][0], v[-1][0]] if v else []
        return (min(ts), max(ts)) if ts else (time.time() - 86400, time.time())


# ═══════════════════════════════════════════════════════════════════════════
# CHARGEURS : détection automatique du format
# ═══════════════════════════════════════════════════════════════════════════
def load_json_obj(o: Any, ds: Dataset) -> None:
    if isinstance(o, list):
        for x in o:
            load_json_obj(x, ds)
        return
    if not isinstance(o, dict):
        return
    if isinstance(o.get("results"), list):
        for x in o["results"]:
            ds.add_asn(x)
    elif isinstance(o.get("incidents"), list):
        for inc in o["incidents"]:
            for x in inc.get("alerts", []):
                ds.add_alert(x)
    elif isinstance(o.get("edges"), list):
        for e in o["edges"]:
            if isinstance(e, dict):
                ds.add_edge(e.get("a", e.get("source")), e.get("b", e.get("target")), str(e.get("rel", "unk")), _num(e.get("w"), 1.0))
    elif "fragility_score" in o:
        ds.fragility.append(o)
    elif "kind" in o and "severity" in o:
        ds.add_alert(o)
    elif "asn" in o and any(k in o for k in ("risk_score", "risk_level", "rank", "cone_asns")):
        ds.add_asn(o)
    elif "prefix" in o:
        ds.prefixes.append((str(o["prefix"]), _num(o.get("weight"), 1.0)))


def load_sqlite(path: Path, ds: Dataset) -> None:
    tmpdir = None
    try:
        con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=10)
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.Error:
        tmpdir = tempfile.mkdtemp(prefix="tviz_")
        for suf in ("", "-wal", "-shm"):
            if Path(str(path) + suf).exists():
                shutil.copy(str(path) + suf, Path(tmpdir) / (path.name + suf))
        con = sqlite3.connect(str(Path(tmpdir) / path.name))
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "alerts" in tables:
        for r in con.execute("SELECT kind,severity,ts_first,ts_last,count,title,summary,entities,evidence,confidence,sources FROM alerts ORDER BY ts_first"):
            ds.add_alert({"kind": r[0], "severity": SEV_NAMES[int(r[1])] if 0 <= int(r[1]) < 5 else "MEDIUM", "ts": r[2], "ts_last": r[3], "count": r[4],
                          "title": r[5], "summary": r[6], "entities": r[7], "evidence": r[8], "confidence": r[9], "sources": r[10]})
    if "series" in tables:
        for name, ts, v in con.execute("SELECT name,ts,value FROM series ORDER BY ts"):
            ds.series.setdefault(name, []).append((float(ts), float(v)))
    if "kv" in tables:
        for ns, k, v in con.execute("SELECT ns,k,v FROM kv WHERE ns IN ('dns','baseline')"):
            try:
                val = json.loads(v)
            except ValueError:
                continue
            if ns == "dns":
                ds.dns[k] = val
            elif ns == "baseline" and isinstance(val, dict):
                ds.assets.update(val.get("assets", {}))
    con.close()
    if tmpdir:
        shutil.rmtree(tmpdir, ignore_errors=True)


def load_flows_csv(rd: csv.DictReader, max_rows: int) -> Flows:
    def col(row: Dict[str, str], *names: str, default: str = "") -> str:
        for n in names:
            if n in row and row[n] not in ("", None):
                return row[n]
        return default

    ts, si, fam, sp, dp, by, pk, src, dst = [], [], [], [], [], [], [], [], []
    for i, row in enumerate(rd):
        if i >= max_rows:
            warn(f"flux tronqué à {max_rows} lignes (--max-flows)")
            break
        try:
            t = float(col(row, "ts", "time", "timestamp", "start"))
        except ValueError:
            continue
        s = col(row, "src", "srcaddr", "sa")
        r = ip_to_top32(s)
        if r is None:
            continue
        ts.append(t)
        si.append(r[0])
        fam.append(r[1])
        src.append(s)
        dst.append(col(row, "dst", "dstaddr", "da"))
        sp.append(int(_num(col(row, "sport", "srcport", "sp"), 0)))
        dp.append(int(_num(col(row, "dport", "dstport", "dp"), 0)))
        by.append(_num(col(row, "bytes", "byt", "octets", default="0"), 0))
        pk.append(_num(col(row, "pkts", "packets", "pkt", default="1"), 1))
    return Flows(np.array(ts), np.array(si, dtype=np.uint64), np.array(fam, dtype=np.int8), np.array(sp), np.array(dp),
                 np.array(by, float), np.array(pk, float), src, dst)


def load_csv(p: Path, ds: Dataset, max_flows: int) -> None:
    with p.open(newline="", encoding="utf-8-sig", errors="replace") as fh:
        head = fh.readline()
        fh.seek(0)
        delim = ";" if head.count(";") > head.count(",") else ("\t" if head.count("\t") > head.count(",") else ",")
        rd = csv.DictReader(fh, delimiter=delim)
        rd.fieldnames = [(f or "").strip().lower() for f in (rd.fieldnames or [])]
        names = set(rd.fieldnames)
        if "asn" in names and ("risk_score" in names or "risk_level" in names):
            for row in rd:
                ds.add_asn(row)
        elif names & {"src", "srcaddr", "sa"} and names & {"ts", "time", "timestamp", "start"}:
            fl = load_flows_csv(rd, max_flows)
            if ds.flows is None:
                ds.flows = fl
            else:
                o = ds.flows
                ds.flows = Flows(*(np.concatenate([getattr(o, f), getattr(fl, f)]) for f in ("ts", "src_i", "fam", "sport", "dport", "bytes", "pkts")), o.src + fl.src, o.dst + fl.dst)
        else:
            pairs = [("a", "b"), ("asn1", "asn2"), ("provider", "customer"), ("source", "target"), ("from", "to"), ("src_asn", "dst_asn")]
            pr = next((x for x in pairs if set(x) <= names), None)
            if pr:
                for row in rd:
                    rel = row.get("rel") or row.get("type") or row.get("relationship") or ("p2c" if pr[0] == "provider" else "unk")
                    rel = {"-1": "p2c", "0": "p2p"}.get(str(rel), str(rel))
                    ds.add_edge(row[pr[0]], row[pr[1]], rel, _num(row.get("w") or row.get("weight"), 1.0))
            elif "prefix" in names or "cidr" in names or "ip" in names:
                k = "prefix" if "prefix" in names else "cidr" if "cidr" in names else "ip"
                for row in rd:
                    ds.prefixes.append((row[k], _num(row.get("weight") or row.get("count"), 1.0)))
            else:
                warn(f"{p.name} : colonnes non reconnues ({', '.join(sorted(names)[:8])}…)")


def load_textlines(text: str, ds: Dataset) -> None:
    n_e = n_p = 0
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r"^(\d+)\|(\d+)\|(-?\d+)", ln)  # CAIDA as-rel / as-rel2
        if m:
            ds.add_edge(m.group(1), m.group(2), {"-1": "p2c", "0": "p2p"}.get(m.group(3), "unk"))
            n_e += 1
        elif re.match(r"^[0-9a-fA-F:.]+(/\d+)?$", ln):
            ds.prefixes.append((ln, 1.0))
            n_p += 1


def load_any(path: str, ds: Dataset, max_flows: int = 2_000_000) -> None:
    p = Path(path)
    if not p.exists():
        warn(f"introuvable : {path}")
        return
    ds.files.append(str(p))
    with p.open("rb") as fh:
        head = fh.read(16)
    suf = p.suffix.lower()
    if head.startswith(b"SQLite format 3"):
        load_sqlite(p, ds)
    elif suf in (".csv", ".tsv"):
        load_csv(p, ds, max_flows)
    elif suf == ".md":
        warn(f"{p.name} : le Markdown n'est pas exploitable, relancez explore avec -f json")
    else:
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        st = text.lstrip()
        if st[:1] in "{[":
            try:
                load_json_obj(json.loads(text), ds)
                return
            except ValueError:
                pass
            for ln in text.splitlines():
                ln = ln.strip()
                if ln.startswith("{"):
                    try:
                        load_json_obj(json.loads(ln), ds)
                    except ValueError:
                        continue
        else:
            load_textlines(text, ds)


def discover_inputs() -> List[str]:
    out = []
    for pat in (".sentinel.sqlite", "alerts.jsonl", "*.telecom.json", "*.telecom.jsonl", "incidents.json"):
        out += [str(x) for x in Path(".").glob(pat)]
    return out


def load_dataset(A: Any) -> Dataset:
    ds = Dataset()
    files = list(opt(A, "inputs", []) or [])
    files += list(opt(A, "edges", []) or []) + list(opt(A, "prefix_file", []) or [])
    if not files:
        files = discover_inputs()
        if files:
            say(f"ℹ entrées détectées automatiquement : {', '.join(files)}")
    for f in files:
        load_any(f, ds, opt(A, "max_flows", 2_000_000))
    return apply_filters(ds.finalize(), A)


# ═══════════════════════════════════════════════════════════════════════════
# FILTRES COMMUNS
# ═══════════════════════════════════════════════════════════════════════════
def apply_filters(ds: Dataset, A: Any) -> Dataset:
    cc = set(x.upper() for x in csv_list(opt(A, "country")))
    xcc = set(x.upper() for x in csv_list(opt(A, "exclude_country")))
    cont = set(x.upper() for x in csv_list(opt(A, "continent")))
    lev = set(x.upper() for x in csv_list(opt(A, "level")))
    asnf: Set[int] = set()
    for x in csv_list(opt(A, "asn")):
        if Path(x).exists():
            asnf |= {n for n in (parse_asn(t) for t in Path(x).read_text().split()) if n}
        else:
            n = parse_asn(x)
            if n:
                asnf.add(n)
    mn, mx = opt(A, "min_score"), opt(A, "max_score")
    klass = set(csv_list(opt(A, "as_class")))
    out = ds
    out.asns = [r for r in ds.asns if (not cc or r["country"] in cc) and r["country"] not in xcc and (not cont or r["continent"] in cont)
                and (not lev or r["risk_level"] in lev) and (not asnf or r["asn"] in asnf) and (mn is None or r["risk_score"] >= mn)
                and (mx is None or r["risk_score"] <= mx) and (not klass or r["class"] in klass)]
    # alertes
    t0, t1 = ds.time_range()
    since = parse_when(opt(A, "since"), t1)
    until = parse_when(opt(A, "until"), t1)
    last = parse_when(opt(A, "last"), t1)
    since = last if last else since
    kre = re.compile(opt(A, "kind"), re.I) if opt(A, "kind") else None
    sre = re.compile(opt(A, "source"), re.I) if opt(A, "source") else None
    ere = re.compile(opt(A, "entity_re"), re.I) if opt(A, "entity_re") else None
    cats = set(x.upper() for x in csv_list(opt(A, "category")))
    smin = SEV_NAMES.index(str(opt(A, "severity_min", "INFO")).upper())
    mconf = opt(A, "min_confidence", 0.0) or 0.0

    def ok(a: Dict[str, Any]) -> bool:
        if since and a["ts"] < since or until and a["ts"] > until:
            return False
        if a["sev"] < smin or a["conf"] < mconf or (cats and a["category"] not in cats):
            return False
        if kre and not kre.search(a["kind"]):
            return False
        if sre and not sre.search(" ".join(map(str, a["sources"]))):
            return False
        if ere and not any(ere.search(t) for t in alert_tokens(a)):
            return False
        if asnf and not (a["asns"] & asnf):
            return False
        if cc and not (set(a["countries"]) & cc or a["hijacker_cc"] in cc):
            return False
        return True

    out.alerts = [a for a in ds.alerts if ok(a)]
    if out.flows is not None and (since or until):
        f = out.flows
        m = np.ones(len(f), bool)
        if since:
            m &= f.ts >= since
        if until:
            m &= f.ts <= until
        if m.sum() and m.sum() < len(f):
            idx = np.nonzero(m)[0]
            out.flows = Flows(f.ts[m], f.src_i[m], f.fam[m], f.sport[m], f.dport[m], f.bytes[m], f.pkts[m], [f.src[i] for i in idx], [f.dst[i] for i in idx])
    return out.finalize()


def select_asns(ds: Dataset, A: Any, default_top: int = 50) -> List[Dict[str, Any]]:
    key = opt(A, "sort", "risk_score")
    top = opt(A, "top", default_top)
    rows = list(ds.asns)
    rev = not opt(A, "reverse", False)
    def kf(r: Dict[str, Any]) -> float:
        v = r.get(key) if key != "asn" else r["asn"]
        v = _num(v, -1e18)
        if key == "rank" and math.isnan(v):
            return 1e18
        return -1e18 if math.isnan(v) else v
    rows.sort(key=kf, reverse=rev if key != "rank" else not rev)
    return rows[:top] if top and top > 0 else rows


def attr(r: Dict[str, Any], key: str) -> Any:
    if key == "asn":
        return f"AS{r['asn']}"
    if key == "continent_name":
        return CONT_NAMES.get(r.get("continent", "??"), "?")
    v = r.get(key)
    if key in ("country", "rir") and not v:
        return "?"
    return v


def is_numeric_field(key: str) -> bool:
    return key in FIELD_LABELS or key in ("cone_size", "rpki_valid", "rpki_unknown", "rpki_total", "lat", "lon", "n_factors")


def flabel(k: str) -> str:
    return FIELD_LABELS.get(k, k)


# ═══════════════════════════════════════════════════════════════════════════
# THÈME, FIGURES, COULEURS
# ═══════════════════════════════════════════════════════════════════════════
def palette(A: Any, n: int = 0) -> List[str]:
    pal = PALETTES.get(opt(A, "palette") or THEME["palette"], PALETTES["caida"])
    if n > len(pal):
        pal = [pal[i % len(pal)] for i in range(n)]
    return pal


def apply_theme(A: Any) -> None:
    global THEME
    THEME = dict(THEMES.get(opt(A, "theme", "caida-dark"), THEMES["caida-dark"]))
    if opt(A, "bg"):
        THEME["bg"] = THEME["panel"] = A.bg
    if opt(A, "fg"):
        THEME["fg"] = A.fg
    rc = plt.rcParams
    rc.update({
        "figure.facecolor": THEME["bg"], "axes.facecolor": THEME["panel"], "savefig.facecolor": THEME["bg"], "axes.edgecolor": THEME["grid"],
        "axes.labelcolor": THEME["fg"], "text.color": THEME["fg"], "xtick.color": THEME["muted"], "ytick.color": THEME["muted"],
        "grid.color": THEME["grid"], "legend.facecolor": THEME["bg"], "legend.edgecolor": THEME["grid"], "legend.labelcolor": THEME["fg"],
        "font.size": opt(A, "font_size", 9), "axes.titlecolor": THEME["fg"], "axes.grid": not opt(A, "no_grid", False),
        "grid.alpha": 0.5, "grid.linewidth": 0.5, "axes.spines.top": False, "axes.spines.right": False,
        "axes.prop_cycle": plt.cycler(color=PALETTES.get(opt(A, "palette") or THEME["palette"], PALETTES["caida"])),
        "figure.max_open_warning": 0,
    })
    if opt(A, "font"):
        rc["font.family"] = A.font


def size_in(A: Any, w: float, h: float) -> Tuple[float, float]:
    s = opt(A, "size")
    if s:
        m = re.fullmatch(r"(\d+(?:\.\d+)?)[x×,](\d+(?:\.\d+)?)", s.strip())
        if m:
            return float(m.group(1)), float(m.group(2))
    return w, h


def new_fig(A: Any, w: float = 11, h: float = 7, **kw: Any):
    fig = plt.figure(figsize=size_in(A, w, h), **kw)
    return fig


def fig_ax(A: Any, w: float = 11, h: float = 7, polar: bool = False, equal: bool = False, **kw: Any):
    fig = plt.figure(figsize=size_in(A, w, h), layout="constrained")
    ax = fig.add_subplot(projection="polar" if polar else None, **kw)
    if equal:
        ax.set_aspect("equal")
    return fig, ax


def titled(fig: Any, A: Any, title: str, sub: str = "") -> None:
    if opt(A, "no_title", False):
        return
    t = opt(A, "title") or title
    s = opt(A, "subtitle") or sub
    fig.suptitle(t, x=0.01, ha="left", fontsize=opt(A, "font_size", 9) + 6, fontweight="bold", color=THEME["fg"])
    if s:
        fig.text(0.01, 0.945, s, ha="left", va="top", fontsize=opt(A, "font_size", 9) + 1, color=THEME["muted"])


def stamp(fig: Any, A: Any, ds: Optional[Dataset] = None) -> None:
    if opt(A, "no_watermark", False):
        return
    txt = opt(A, "watermark") or f"{TOOL_NAME} v{VERSION} · {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}"
    fig.text(0.995, 0.005, txt, ha="right", va="bottom", fontsize=6.5, color=THEME["muted"], alpha=0.8)


def get_cmap(A: Any, default: Optional[str] = None):
    name = opt(A, "cmap") or default or THEME["cmap"]
    try:
        cm = plt.get_cmap(name)
    except ValueError:
        warn(f"colormap inconnue : {name} → viridis")
        cm = plt.get_cmap("viridis")
    return cm.reversed() if opt(A, "cmap_reverse", False) else cm


def numeric_array(vals: Sequence[Any]) -> Optional[np.ndarray]:
    try:
        if all(isinstance(v, (int, float, np.number)) and not isinstance(v, bool) for v in vals):
            return np.array(vals, float)
    except Exception:
        pass
    return None


def fixed_color(key: str, v: Any) -> Optional[str]:
    if key in ("risk_level",):
        return RISK_COL.get(str(v))
    if key in ("severity",):
        return SEV_COL.get(str(v))
    if key in ("continent",):
        return CONT_COL.get(str(v))
    if key in ("class",):
        return CLASS_COL.get(str(v))
    return None


def colorize(vals: Sequence[Any], A: Any, key: str = "", default_cmap: Optional[str] = None, log: bool = False,
             vmin: Optional[float] = None, vmax: Optional[float] = None, nan_color: str = "#666666"):
    """→ (couleurs RGBA, légende). Légende = ('cont', ScalarMappable, label) ou ('cat', [Line2D], label)."""
    arr = numeric_array(vals) if (is_numeric_field(key) or key == "") else None
    if arr is not None and len(arr):
        fin = arr[np.isfinite(arr)]
        lo = vmin if vmin is not None else (fin.min() if len(fin) else 0)
        hi = vmax if vmax is not None else (fin.max() if len(fin) else 1)
        if hi <= lo:
            hi = lo + 1
        use_log = (log or opt(A, "color_log", False)) and lo > 0
        norm = LogNorm(lo, hi) if use_log else Normalize(lo, hi)
        cmap = get_cmap(A, default_cmap)
        cols = np.array([to_rgba(nan_color) if not np.isfinite(v) else cmap(norm(v)) for v in arr])
        sm = plt.cm.ScalarMappable(norm=norm, cmap=cmap)
        return cols, ("cont", sm, flabel(key))
    keys = [str(v) for v in vals]
    order = sorted(set(keys), key=lambda k: (RISK_ORDER.index(k) if key == "risk_level" and k in RISK_ORDER else
                                             SEV_NAMES.index(k) if key == "severity" and k in SEV_NAMES else 0, k))
    pal = palette(A, len(order))
    cmap_c = {}
    for i, k in enumerate(order):
        cmap_c[k] = fixed_color(key, k) or pal[i % len(pal)]
    cols = np.array([to_rgba(cmap_c[k]) for k in keys])
    handles = [Line2D([], [], marker="o", ls="", color=cmap_c[k], markersize=6, label=(CONT_NAMES.get(k, k) if key == "continent" else k)) for k in order]
    return cols, ("cat", handles, flabel(key))


def draw_legend(fig: Any, ax: Any, leg: Any, A: Any, ncol_max: int = 2, loc: Optional[str] = None) -> None:
    if leg is None or opt(A, "no_legend", False):
        return
    kind, obj, label = leg
    if kind == "cont":
        cb = fig.colorbar(obj, ax=ax, shrink=0.6, pad=0.01, aspect=30)
        cb.set_label(label, color=THEME["fg"])
        cb.outline.set_edgecolor(THEME["grid"])
        cb.ax.tick_params(colors=THEME["muted"])
    else:
        if not obj:
            return
        n = len(obj)
        ax.legend(handles=obj[:40], title=label, loc=opt(A, "legend_loc") or loc or "upper right", fontsize=7, title_fontsize=8,
                  ncol=1 if n <= 14 else ncol_max, framealpha=0.7)


def scale_sizes(vals: Sequence[float], smin: float, smax: float, log: bool = True) -> np.ndarray:
    v = np.array([0.0 if not np.isfinite(x) else x for x in vals], float)
    if len(v) == 0:
        return v
    t = np.log10(np.maximum(v, 0) + 1) if log else v
    rng = t.max() - t.min()
    t = (t - t.min()) / rng if rng > 0 else np.zeros_like(t)
    return smin + (smax - smin) * t ** 0.9


def size_legend(ax: Any, vals: Sequence[float], smin: float, smax: float, log: bool, A: Any, label: str) -> None:
    if opt(A, "no_legend", False) or len(vals) == 0:
        return
    v = np.array([x for x in vals if np.isfinite(x)], float)
    if not len(v) or v.max() == v.min():
        return
    picks = np.unique(np.quantile(v, [0.1, 0.5, 0.95]))
    sz = scale_sizes(list(v) + list(picks), smin, smax, log)[len(v):]
    handles = [Line2D([], [], marker="o", ls="", markerfacecolor="none", markeredgecolor=THEME["muted"],
                      markersize=math.sqrt(s), label=f"{p:,.0f}") for p, s in zip(picks, sz)]
    lg = ax.legend(handles=handles, title=label, loc="lower left", fontsize=7, title_fontsize=8, framealpha=0.6, labelspacing=1.2)
    ax.add_artist(lg)


def node_label(r: Dict[str, Any], A: Any) -> str:
    f = opt(A, "label_field", "asn")
    nm = (r.get("name") or "")[:18]
    return {"asn": f"AS{r['asn']}", "name": nm or f"AS{r['asn']}", "both": f"AS{r['asn']} {nm}".strip(), "cc": r.get("country") or f"AS{r['asn']}"}.get(f, f"AS{r['asn']}")


def halo(txt: Any, A: Any) -> None:
    import matplotlib.patheffects as pe
    txt.set_path_effects([pe.withStroke(linewidth=2.2, foreground=THEME["bg"])])


# ═══════════════════════════════════════════════════════════════════════════
# REGISTRE DES VISUALISATIONS
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Viz:
    name: str
    func: Callable
    needs: Tuple[str, ...]
    group: str
    doc: str
    args: Optional[Callable] = None
    plotly: Optional[Callable] = None


VIZ: Dict[str, Viz] = {}


def viz(name: str, needs: Sequence[str], group: str, doc: str, args: Optional[Callable] = None):
    def deco(fn: Callable) -> Callable:
        VIZ[name] = Viz(name, fn, tuple(needs), group, doc, args)
        return fn
    return deco


def plotly_version(name: str):
    def deco(fn: Callable) -> Callable:
        VIZ[name].plotly = fn
        return fn
    return deco


def viz_available(v: Viz, ds: Dataset) -> bool:
    return all(any(ds.has(x) for x in need.split("|")) for need in v.needs)


# ═══════════════════════════════════════════════════════════════════════════
# GRAPHE D'ASN (explore + arêtes + alertes) ET LAYOUTS
# ═══════════════════════════════════════════════════════════════════════════
def build_graph(ds: Dataset, A: Any) -> Tuple[Dict[int, Dict[str, Any]], List[Dict[str, Any]]]:
    src = opt(A, "edges_from", "all")
    ghosts_mode = opt(A, "ghosts", "auto")
    nodes: Dict[int, Dict[str, Any]] = {r["asn"]: dict(r) for r in ds.asns}
    had_explore = bool(nodes)
    edges: Dict[Tuple[int, int, str], Dict[str, Any]] = {}

    def ghost(asn: int, cc: str = "") -> None:
        if asn in nodes:
            return
        n = norm_asn({"asn": asn, "country": cc, "risk_level": "INCONNU"})
        n["ghost"] = True
        st = getattr(ds, "alert_stats", {}).get(asn)
        if st:
            n["alerts_n"], n["sev_max"] = float(st["n"]), float(st["sev"])
        nodes[asn] = n

    def add(a: int, b: int, rel: str, w: float = 1.0, kind: Optional[str] = None, allow_ghost: bool = True) -> None:
        if a == b:
            return
        if not allow_ghost and (a not in nodes or b not in nodes):
            return
        ghost(a)
        ghost(b)
        k = (min(a, b), max(a, b), rel)
        e = edges.get(k)
        if e is None:
            edges[k] = {"a": a, "b": b, "rel": rel, "w": w, "kinds": {kind} if kind else set()}
        else:
            e["w"] += w
            if kind:
                e["kinds"].add(kind)

    if src in ("all", "file"):
        allow = ghosts_mode == "yes" or (ghosts_mode == "auto" and not had_explore)
        file_edges = ds.edges
        if allow and len(file_edges) > 20000:  # as-rel complet : on garde les AS les plus connectés
            deg = Counter()
            for e in file_edges:
                deg[e["a"]] += 1
                deg[e["b"]] += 1
            keep = {n for n, _ in deg.most_common(opt(A, "max_nodes", 1500))}
            file_edges = [e for e in file_edges if e["a"] in keep and e["b"] in keep]
        for e in file_edges:
            add(e["a"], e["b"], e["rel"], e["w"], None, allow_ghost=allow)
    if src in ("all", "paths", "alerts"):
        for a in ds.alerts:
            for p in a["paths"]:
                for x, y in zip(p, p[1:]):
                    add(x, y, "path", 1.0, a["kind"])
            hj = [n for n, r in a["roles"] if r == "hijacker"]
            vc = [n for n, r in a["roles"] if r in ("victim",)]
            lk = [n for n, r in a["roles"] if r == "leaker"]
            og = [n for n, r in a["roles"] if r == "origin"]
            for h in hj:
                if h not in nodes and a["hijacker_cc"]:
                    ghost(h, a["hijacker_cc"])
                for v in vc:
                    add(h, v, "hijack", 1.0, a["kind"])
            for l in lk:
                for o in og:
                    add(l, o, "leak", 1.0, a["kind"])
    mx = opt(A, "max_nodes", 1500)
    if len(nodes) > mx:
        keep = {r["asn"] for r in sorted(nodes.values(), key=lambda r: (-r["alerts_n"], -r["degree"], -r["cone_asns"]))[:mx]}
        nodes = {k: v for k, v in nodes.items() if k in keep}
    el = [e for e in edges.values() if e["a"] in nodes and e["b"] in nodes]
    me = opt(A, "max_edges", 6000)
    if len(el) > me:
        el.sort(key=lambda e: -e["w"])
        el = el[:me]
    deg = Counter()
    for e in el:
        deg[e["a"]] += 1
        deg[e["b"]] += 1
    for n, r in nodes.items():
        r["gdeg"] = float(deg.get(n, 0))
        if r.get("degree", 0) == 0:
            r["degree"] = float(deg.get(n, 0))
    return nodes, el


def _sector_theta(groups: List[str], sec: List[float], weights: Optional[Dict[str, float]] = None, gap: float = 0.012) -> np.ndarray:
    cnt = Counter(groups)
    order = sorted(cnt)
    tot = sum(cnt.values())
    avail = 2 * math.pi - gap * len(order) * 2 * math.pi
    start, bounds = 0.0, {}
    for g in order:
        w = avail * cnt[g] / tot
        bounds[g] = (start, start + w)
        start += w + gap * 2 * math.pi
    th = np.zeros(len(groups))
    for i, g in enumerate(groups):
        a, b = bounds[g]
        th[i] = a + (b - a) * (0.03 + 0.94 * sec[i])
    return th


def polar_layout(nodes: List[Dict[str, Any]], A: Any) -> Tuple[np.ndarray, np.ndarray]:
    """θ (radians, 0 = Est, sens trigo) et r ∈ [0,1] pour chaque nœud (convention CAIDA : angle = longitude, centre = cœur)."""
    n = len(nodes)
    by = opt(A, "angle_by", "country-lon")
    jit = math.radians(opt(A, "jitter", 4.0))
    h = [stable_hash(r["asn"]) for r in nodes]
    if by == "country-lon":
        th = np.array([math.radians(r["lon"]) if np.isfinite(r["lon"]) else 2 * math.pi * stable_hash("cc" + r["country"]) - math.pi for r in nodes])
        th = th + (np.array(h) - 0.5) * 2 * jit
    elif by == "country-alpha":
        th = _sector_theta([r["country"] or "?" for r in nodes], h)
    elif by == "continent":
        th = _sector_theta([r["continent"] for r in nodes], [(r["lon"] + 180) / 360 if np.isfinite(r["lon"]) else x for r, x in zip(nodes, h)])
    elif by == "rir":
        th = _sector_theta([r["rir"] for r in nodes], h)
    elif by == "class":
        th = _sector_theta([r["class"] for r in nodes], h)
    elif by == "risk":
        th = _sector_theta([r["risk_level"] for r in nodes], [min(1, r["risk_score"] / 100) for r in nodes])
    elif by == "asn":
        o = np.argsort(np.argsort([r["asn"] for r in nodes]))
        th = 2 * math.pi * (o + 0.5) / max(n, 1)
    elif by == "rank":
        rk = np.array([r["rank"] if np.isfinite(r["rank"]) else 1e9 for r in nodes])
        th = 2 * math.pi * (np.argsort(np.argsort(rk)) + 0.5) / max(n, 1)
    elif by == "name":
        o = np.argsort(np.argsort([(r["name"] or "~").lower() for r in nodes]))
        th = 2 * math.pi * (o + 0.5) / max(n, 1)
    else:
        th = 2 * math.pi * np.array(h)
    rf = opt(A, "radius_by", "degree")
    vals = np.array([_num(r.get(rf), np.nan) for r in nodes], float)
    if rf == "rank":
        m = -np.log10(np.where(vals > 0, vals, np.nan))
    elif rf == "age_days":
        m = -vals  # les plus anciens au centre
    else:
        scale0 = opt(A, "radius_scale", "log")
        m = np.log10(np.maximum(vals, 0) + 1) if scale0 == "log" else vals
    if opt(A, "radius_scale", "log") == "rank":
        mm = np.where(np.isfinite(m), m, np.nanmin(m) if np.isfinite(m).any() else 0)
        m = np.argsort(np.argsort(mm)) / max(n - 1, 1)
    fill = np.nanmin(m) if np.isfinite(m).any() else 0
    m = np.where(np.isfinite(m), m, fill)
    t = (m - m.min()) / (np.ptp(m) or 1)
    t = 1 - t if not opt(A, "radius_invert", False) else t
    rmin = opt(A, "rmin", 0.05)
    r = rmin + (1 - rmin) * t
    r = np.clip(r + (np.array([stable_hash("r" + str(x["asn"])) for x in nodes]) - 0.5) * opt(A, "radial_jitter", 0.03), 0.01, 1.0)
    return th, r


def bezier_pts(p0: np.ndarray, p1: np.ndarray, pull: float = 0.35, n: int = 14) -> np.ndarray:
    c = (p0 + p1) / 2 * (1 - pull)
    t = np.linspace(0, 1, n)[:, None]
    return (1 - t) ** 2 * p0 + 2 * (1 - t) * t * c + t ** 2 * p1


def force_layout(ids: List[Any], edges: List[Tuple[Any, Any, float]], A: Any, iters: int = 200, init: Optional[np.ndarray] = None) -> np.ndarray:
    """Fruchterman-Reingold en numpy (aucune dépendance)."""
    n = len(ids)
    rng = np.random.default_rng(opt(A, "seed", 7))
    pos = init.copy() if init is not None else rng.uniform(-1, 1, (n, 2))
    if n < 2:
        return pos
    idx = {k: i for i, k in enumerate(ids)}
    E = np.array([(idx[a], idx[b], w) for a, b, w in edges if a in idx and b in idx], float).reshape(-1, 3)
    k = opt(A, "spread", 1.0) * math.sqrt(4.0 / n)
    temp = 0.2
    for it in range(iters):
        d = pos[:, None, :] - pos[None, :, :]
        dist = np.sqrt((d ** 2).sum(-1)) + 1e-9
        disp = (d / dist[..., None] * (k * k / dist)[..., None]).sum(1)
        if len(E):
            i, j = E[:, 0].astype(int), E[:, 1].astype(int)
            dd = pos[i] - pos[j]
            dl = np.sqrt((dd ** 2).sum(-1)) + 1e-9
            f = (dd / dl[:, None]) * (dl ** 2 / k)[:, None] * np.log1p(E[:, 2])[:, None]
            np.add.at(disp, i, -f)
            np.add.at(disp, j, f)
        ln = np.sqrt((disp ** 2).sum(-1)) + 1e-9
        pos += disp / ln[:, None] * np.minimum(ln, temp)[:, None]
        temp = max(0.002, temp * 0.97)
    return pos


def graph_layout(name: str, ids: List[Any], edges: List[Tuple[Any, Any, float]], A: Any) -> np.ndarray:
    nx = try_import("networkx")
    if name in ("spring", "force") or nx is None and name not in ("circular", "random"):
        return force_layout(ids, edges, A)
    if name == "circular":
        t = np.linspace(0, 2 * math.pi, len(ids), endpoint=False)
        return np.c_[np.cos(t), np.sin(t)]
    if name == "random":
        return np.random.default_rng(opt(A, "seed", 7)).uniform(-1, 1, (len(ids), 2))
    G = nx.Graph()
    G.add_nodes_from(ids)
    G.add_weighted_edges_from([(a, b, w) for a, b, w in edges])
    fn = {"kamada": nx.kamada_kawai_layout, "spectral": nx.spectral_layout, "shell": nx.shell_layout, "spiral": nx.spiral_layout}.get(name)
    try:
        p = fn(G) if fn else nx.spring_layout(G, seed=opt(A, "seed", 7))
    except Exception as e:  # noqa: BLE001
        warn(f"layout {name} impossible ({e}) → spring")
        return force_layout(ids, edges, A)
    return np.array([p[i] for i in ids])


# ═══════════════════════════════════════════════════════════════════════════
# ALGORITHMES GÉOMÉTRIQUES : treemap, packing, hiérarchie, alluvial, chord, Hilbert
# ═══════════════════════════════════════════════════════════════════════════
def squarify(values: Sequence[float], x: float, y: float, dx: float, dy: float) -> List[Tuple[float, float, float, float]]:
    tot = float(sum(values))
    if tot <= 0 or not values:
        return []
    vals = [v * dx * dy / tot for v in values]
    rects: List[Tuple[float, float, float, float]] = []

    def worst(row: List[float], side: float) -> float:
        s = sum(row)
        return max(max(side * side * r / (s * s), s * s / (side * side * r)) for r in row)

    while vals:
        side = min(dx, dy)
        row = [vals[0]]
        i = 1
        while i < len(vals) and worst(row + [vals[i]], side) <= worst(row, side):
            row.append(vals[i])
            i += 1
        s = sum(row)
        if dx >= dy:
            w = s / dy
            yy = y
            for v in row:
                h = v / w
                rects.append((x, yy, w, h))
                yy += h
            x += w
            dx -= w
        else:
            h = s / dx
            xx = x
            for v in row:
                w = v / h
                rects.append((xx, y, w, h))
                xx += w
            y += h
            dy -= h
        vals = vals[i:]
    return rects


@dataclass
class HNode:
    name: str
    value: float = 0.0
    rows: List[Dict[str, Any]] = field(default_factory=list)
    children: List["HNode"] = field(default_factory=list)
    leaf: Optional[Dict[str, Any]] = None


def build_hierarchy(rows: List[Dict[str, Any]], levels: List[str], size_fn: Callable[[Dict[str, Any]], float]) -> HNode:
    root = HNode("root", rows=rows)

    def rec(node: HNode, rws: List[Dict[str, Any]], lv: List[str]) -> None:
        if not lv:
            return
        k = lv[0]
        grp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in rws:
            grp[str(attr(r, k))].append(r)
        for g, rs in grp.items():
            ch = HNode(CONT_NAMES.get(g, g) if k == "continent" else g, rows=rs)
            if k == "asn" or len(lv) == 1 and k == "asn":
                ch.leaf = rs[0]
                ch.value = max(size_fn(rs[0]), 1e-9)
            else:
                rec(ch, rs, lv[1:])
                ch.value = sum(c.value for c in ch.children) if ch.children else sum(max(size_fn(r), 1e-9) for r in rs)
            node.children.append(ch)
        node.children.sort(key=lambda c: -c.value)
        node.value = sum(c.value for c in node.children)

    rec(root, rows, levels)
    return root


def pack_circles(radii: Sequence[float], pad: float = 0.0) -> Tuple[np.ndarray, float]:
    n = len(radii)
    if n == 0:
        return np.zeros((0, 2)), 0.0
    order = sorted(range(n), key=lambda i: -radii[i])
    cen = np.zeros((n, 2))
    placed = [order[0]]
    for i in order[1:]:
        r = radii[i]
        P = cen[placed]
        R = np.array([radii[j] for j in placed])
        step = max(min(radii) * 0.4, r * 0.15, 1e-6)
        rad = 0.0
        while True:
            m = max(8, int(2 * math.pi * max(rad, step) / step))
            ang = np.linspace(0, 2 * math.pi, m, endpoint=False) + rad * 0.37
            cand = np.c_[rad * np.cos(ang), rad * np.sin(ang)]
            d = np.sqrt(((cand[:, None, :] - P[None, :, :]) ** 2).sum(-1))
            ok = (d >= (R[None, :] + r + pad) - 1e-9).all(1)
            if ok.any():
                cen[i] = cand[np.argmax(ok)]
                break
            rad += step
        placed.append(i)
    enc = max(np.hypot(*cen[i]) + radii[i] for i in range(n))
    return cen, float(enc)




def _bezier_band(x0: float, y0a: float, y0b: float, x1: float, y1a: float, y1b: float) -> MPath:
    xm = (x0 + x1) / 2
    v = [(x0, y0a), (xm, y0a), (xm, y1a), (x1, y1a), (x1, y1b), (xm, y1b), (xm, y0b), (x0, y0b), (x0, y0a)]
    c = [MPath.MOVETO, MPath.CURVE4, MPath.CURVE4, MPath.CURVE4, MPath.LINETO, MPath.CURVE4, MPath.CURVE4, MPath.CURVE4, MPath.CLOSEPOLY]
    return MPath(v, c)


def alluvial(ax: Any, cols: List[List[str]], w: np.ndarray, A: Any, col_names: Sequence[str], color_col: int = 0,
             top: int = 12, color_map: Optional[Dict[str, str]] = None) -> None:
    ncol = len(cols)
    n = len(w)
    cols = [list(c) for c in cols]
    for c in range(ncol):  # regroupe les catégories rares
        tot: Counter = Counter()
        for lab, ww in zip(cols[c], w):
            tot[lab] += ww
        keep = {k for k, _ in tot.most_common(top)}
        cols[c] = [l if l in keep else "…autres" for l in cols[c]]
    nodes: List[Dict[str, float]] = []
    pos: List[Dict[str, Tuple[float, float]]] = []
    gap = 0.015
    for c in range(ncol):
        tot = Counter()
        for lab, ww in zip(cols[c], w):
            tot[lab] += ww
        labs = [k for k, _ in tot.most_common()]
        T = sum(tot.values()) or 1
        avail = 1 - gap * (len(labs) - 1)
        y = 1.0
        d = {}
        for lab in labs:
            h = avail * tot[lab] / T
            d[lab] = (y - h, h)
            y -= h + gap
        pos.append(d)
    base = color_map or {}
    pal = palette(A, 40)
    clabs = list(pos[color_col])
    cmap_c = {l: base.get(l) or fixed_color(col_names[color_col], l) or pal[i % len(pal)] for i, l in enumerate(clabs)}
    nw = 0.025
    # flux
    for c in range(ncol - 1):
        agg: Dict[Tuple[str, str, str], float] = defaultdict(float)
        for i in range(n):
            agg[(cols[c][i], cols[c + 1][i], cols[color_col][i])] += w[i]
        out_off = {l: 0.0 for l in pos[c]}
        in_off = {l: 0.0 for l in pos[c + 1]}
        T_out = {l: sum(v for (a, b, _), v in agg.items() if a == l) for l in pos[c]}
        T_in = {l: sum(v for (a, b, _), v in agg.items() if b == l) for l in pos[c + 1]}
        for (a, b, cc), v in sorted(agg.items(), key=lambda kv: (-pos[c + 1][kv[0][1]][0], -pos[c][kv[0][0]][0])):
            ya, ha = pos[c][a]
            yb, hb = pos[c + 1][b]
            ha_f = ha * v / T_out[a]
            hb_f = hb * v / T_in[b]
            y0t = ya + ha - out_off[a]
            out_off[a] += ha_f
            y1t = yb + hb - in_off[b]
            in_off[b] += hb_f
            col = cmap_c.get(cc, "#888888") if True else "#888"
            ax.add_patch(PathPatch(_bezier_band(c + nw / 2, y0t, y0t - ha_f, c + 1 - nw / 2, y1t, y1t - hb_f), fc=col, ec="none", alpha=opt(A, "alpha", 0.55)))
    for c in range(ncol):
        for lab, (y, h) in pos[c].items():
            ax.add_patch(Rectangle((c - nw / 2, y), nw, h, fc=cmap_c.get(lab, THEME["muted"]) if c == color_col else THEME["fg"], ec="none"))
            if h > 0.012:
                t = ax.text(c - nw if c < ncol - 1 or ncol == 1 else c + nw, y + h / 2, lab[:26], ha="right" if (c < ncol - 1 or ncol == 1) else "left",
                            va="center", fontsize=7, color=THEME["fg"])
                halo(t, A)
        ax.text(c, 1.03, col_names[c], ha="center", fontsize=9, color=THEME["muted"], fontweight="bold")
    ax.set_xlim(-0.55, ncol - 0.45)
    ax.set_ylim(-0.02, 1.08)
    ax.axis("off")


def chord_diagram(ax: Any, labels: List[str], M: np.ndarray, colors: List[str], A: Any, gap_deg: float = 2.0, R: float = 1.0) -> None:
    n = len(labels)
    tot = M.sum(0) + M.sum(1)
    tot = np.where(tot == 0, 1e-9, tot)
    scale = (360 - gap_deg * n) / tot.sum()
    start = {}
    a0 = 0.0
    for i in range(n):
        start[i] = a0
        a0 += tot[i] * scale + gap_deg

    def pt(ang: float, rr: float) -> Tuple[float, float]:
        return rr * math.cos(math.radians(ang)), rr * math.sin(math.radians(ang))

    segs: Dict[Tuple[int, int, str], Tuple[float, float]] = {}
    for i in range(n):
        cur = start[i]
        for j in range(n):
            if M[i, j] > 0:
                segs[(i, j, "o")] = (cur, cur + M[i, j] * scale)
                cur += M[i, j] * scale
        for j in range(n):
            if M[j, i] > 0:
                segs[(j, i, "i")] = (cur, cur + M[j, i] * scale)
                cur += M[j, i] * scale
    for i in range(n):
        ax.add_patch(Wedge((0, 0), R * 1.06, start[i], start[i] + tot[i] * scale, width=R * 0.06, fc=colors[i], ec="none"))
        mid = start[i] + tot[i] * scale / 2
        x, y = pt(mid, R * 1.1)
        rot = mid if -90 <= (mid % 360 if mid % 360 < 270 else mid % 360 - 360) <= 90 else mid + 180
        t = ax.text(x, y, labels[i][:22], rotation=rot % 360 if True else 0, ha="left" if math.cos(math.radians(mid)) >= 0 else "right",
                    va="center", rotation_mode="anchor", fontsize=7, color=THEME["fg"])
    for (i, j, _), (a1, a2) in [(k, v) for k, v in segs.items() if k[2] == "o"]:
        if i == j:
            continue
        b1, b2 = segs[(i, j, "i")]
        pa = [pt(a, R) for a in np.linspace(a1, a2, 8)]
        pb = [pt(a, R) for a in np.linspace(b1, b2, 8)]
        verts = pa + [(0, 0), pb[0]] + pb[1:] + [(0, 0), pa[0]]
        codes = [MPath.MOVETO] + [MPath.LINETO] * 7 + [MPath.CURVE3, MPath.CURVE3] + [MPath.LINETO] * 7 + [MPath.CURVE3, MPath.CURVE3]
        ax.add_patch(PathPatch(MPath(verts, codes), fc=colors[i], ec="none", alpha=opt(A, "alpha", 0.5)))
    ax.set_xlim(-1.45, 1.45)
    ax.set_ylim(-1.45, 1.45)
    ax.set_aspect("equal")
    ax.axis("off")


# ── courbe de Hilbert ────────────────────────────────────────────────────
def hilbert_d2xy(order: int, d: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    n = 1 << order
    t = d.astype(np.int64).copy()
    x = np.zeros_like(t)
    y = np.zeros_like(t)
    s = 1
    while s < n:
        rx = 1 & (t >> 1)
        ry = 1 & (t ^ rx)
        flip = ry == 0
        sw = flip & (rx == 1)
        x = np.where(sw, s - 1 - x, x)
        y = np.where(sw, s - 1 - y, y)
        x, y = np.where(flip, y, x), np.where(flip, x, y)
        x = x + s * rx
        y = y + s * ry
        t >>= 2
        s <<= 1
    return x, y


def hilbert_cells(entries: Iterable[Tuple[int, int, float]], order: int, cap: int = 4_000_000) -> np.ndarray:
    """entries = (valeur32bits, longueur de préfixe, poids) → grille 2^order × 2^order cumulée."""
    n = 1 << order
    grid = np.zeros((n, n), float)
    ds_, ws_ = [], []
    shift = 32 - 2 * order
    for val, plen, w in entries:
        d0 = val >> shift
        if plen >= 2 * order:
            ds_.append(np.array([d0], np.int64))
            ws_.append(np.array([w]))
        else:
            cnt = 1 << (2 * order - plen)
            if cnt > cap:
                continue
            d0 = (val >> (32 - plen) << (2 * order - plen)) if plen > 0 else 0
            ds_.append(np.arange(d0, d0 + cnt, dtype=np.int64))
            ws_.append(np.full(cnt, w))
    if not ds_:
        return grid
    d = np.concatenate(ds_)
    w = np.concatenate(ws_)
    x, y = hilbert_d2xy(order, d)
    np.add.at(grid, (y, x), w)
    return grid


def hilbert_grid8(ax: Any, order: int, A: Any, label: bool = True) -> None:
    if order < 4:
        return
    side = 1 << (order - 4)
    ks = np.arange(256, dtype=np.int64)
    x, y = hilbert_d2xy(order, ks << (2 * order - 8))
    for k, xx, yy in zip(ks, x, y):
        bx, by = (xx // side) * side, (yy // side) * side
        ax.add_patch(Rectangle((bx - 0.5, by - 0.5), side, side, fill=False, ec=THEME["muted"], lw=0.3, alpha=0.5))
        if label and side >= 24:
            ax.text(bx + side / 2 - 0.5, by + side / 2 - 0.5, str(int(k)), ha="center", va="center", fontsize=max(5, min(9, side / 6)), color=THEME["muted"], alpha=0.22)


# ═══════════════════════════════════════════════════════════════════════════
# STATISTIQUES : détecteurs de séries, corrélation d'alertes
# ═══════════════════════════════════════════════════════════════════════════
def robust_band(x: np.ndarray, window: int = 48, k: float = 4.0) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """médiane glissante ± k·MAD (fenêtre précédente) → (médiane, bas, haut, masque anomalies)."""
    n = len(x)
    med, lo, hi = np.zeros(n), np.zeros(n), np.zeros(n)
    flag = np.zeros(n, bool)
    for i in range(n):
        h = x[max(0, i - window):i]
        if len(h) < 8:
            med[i], lo[i], hi[i] = x[i], x[i], x[i]
            continue
        m = np.median(h)
        sc = 1.4826 * np.median(np.abs(h - m))
        if sc < 1e-9:
            sc = max(1.0, 0.05 * abs(m))
        med[i], lo[i], hi[i] = m, m - k * sc, m + k * sc
        flag[i] = abs(x[i] - m) > k * sc and abs(x[i] - m) >= 0.3 * max(abs(m), 1e-9)
    return med, lo, hi, flag


def cusum_flags(x: np.ndarray, k: float = 0.5, h: float = 5.0, warm: int = 20) -> np.ndarray:
    flag = np.zeros(len(x), bool)
    if len(x) <= warm:
        return flag
    mu = x[:warm].mean()
    sg = max(x[:warm].std(), 0.05 * abs(mu), 1e-6)
    sp = sn = 0.0
    for i in range(warm, len(x)):
        z = (x[i] - mu) / sg
        sp = max(0.0, sp + z - k)
        sn = max(0.0, sn - z - k)
        if sp > h or sn > h:
            flag[i] = True
            sp = sn = 0.0
    return flag


def ewma_flags(x: np.ndarray, alpha: float = 0.3, k: float = 3.5, warm: int = 12) -> Tuple[np.ndarray, np.ndarray]:
    s = np.zeros(len(x))
    flag = np.zeros(len(x), bool)
    if not len(x):
        return s, flag
    s[0] = x[0]
    var = 0.0
    for i in range(1, len(x)):
        e = x[i] - s[i - 1]
        if i > warm and var > 0 and abs(e) > k * math.sqrt(var):
            flag[i] = True
        var = (1 - alpha) * (var + alpha * e * e)
        s[i] = s[i - 1] + alpha * e
    return s, flag


def correlate_alerts(alerts: List[Dict[str, Any]], window: float = 3600.0) -> List[Dict[str, Any]]:
    """Même logique que Sentinel : alertes partageant une entité dans la fenêtre → incident ; corroboration ≥ 2 catégories → sévérité +1."""
    al = sorted(alerts, key=lambda a: a["ts"])
    par = list(range(len(al)))

    def find(i: int) -> int:
        while par[i] != i:
            par[i] = par[par[i]]
            i = par[i]
        return i

    by_tok: Dict[str, List[int]] = defaultdict(list)
    for i, a in enumerate(al):
        for tk in alert_tokens(a):
            for j in by_tok[tk]:
                if abs(a["ts"] - al[j]["ts"]) <= window:
                    par[find(i)] = find(j)
            by_tok[tk].append(i)
    groups: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for i, a in enumerate(al):
        groups[find(i)].append(a)
    out = []
    for g in groups.values():
        cats = {a["category"] for a in g}
        sev = max(a["sev"] for a in g)
        if len(cats) >= 2 and sev < 4:
            sev += 1
        conf = 1.0
        for a in g:
            conf *= 1 - min(0.95, a["conf"])
        toks: Set[str] = set()
        for a in g:
            toks |= alert_tokens(a)
        out.append({"alerts": g, "sev": sev, "conf": 1 - conf, "cats": cats, "tokens": toks, "first": g[0]["ts"], "last": max(a["ts_last"] for a in g),
                    "kinds": sorted({a["kind"] for a in g})})
    return sorted(out, key=lambda i: (-i["sev"], -i["last"]))


# ═══════════════════════════════════════════════════════════════════════════
# VISUALISATIONS — FAMILLE « ASN » (sorties de `explore`) ET STYLE CAIDA
# ═══════════════════════════════════════════════════════════════════════════
class NoData(Exception):
    pass


def _cs_args(g: argparse.ArgumentParser, color: str = "risk_level", size: str = "cone_asns", smin: float = 6, smax: float = 400) -> None:
    g.add_argument("--color-by", default=color, help=f"champ de couleur (défaut {color}) : risk_level, risk_score, continent, country, rir, class, sev_max, degree, cone_asns…")
    g.add_argument("--size-by", default=size, help=f"champ de taille (défaut {size}) ; 'none' = taille fixe")
    g.add_argument("--size-min", type=float, default=smin)
    g.add_argument("--size-max", type=float, default=smax)
    g.add_argument("--size-linear", action="store_true", help="échelle de taille linéaire (défaut : logarithmique)")
    g.add_argument("--color-log", action="store_true", help="normalisation logarithmique des couleurs continues")


def _sizes(rows: List[Dict[str, Any]], A: Any, default_key: str = "cone_asns") -> Tuple[np.ndarray, str]:
    k = opt(A, "size_by", default_key)
    smin, smax = opt(A, "size_min", 6), opt(A, "size_max", 400)
    if k == "none":
        return np.full(len(rows), (smin + smax) / 3), ""
    vals = [_num(r.get(k), 0) for r in rows]
    return scale_sizes(vals, smin, smax, not opt(A, "size_linear", False)), k


def _label_nodes(ax: Any, rows: List[Dict[str, Any]], X: np.ndarray, Y: np.ndarray, sizes: np.ndarray, A: Any, default_n: int = 15, dy: float = 0.0) -> None:
    n = opt(A, "label_top", default_n)
    if not n:
        return
    for i in np.argsort(-sizes)[:n]:
        t = ax.annotate(node_label(rows[i], A), (X[i], Y[i]), xytext=(4, 4), textcoords="offset points", fontsize=opt(A, "label_size", 7), color=THEME["fg"])
        halo(t, A)


# ── 1. AS CORE (CAIDA) ───────────────────────────────────────────────────
def _a_polar(g: argparse.ArgumentParser) -> None:
    g.add_argument("--angle-by", default="country-lon", choices=["country-lon", "country-alpha", "continent", "rir", "class", "risk", "asn", "rank", "name", "random"])
    g.add_argument("--radius-by", default="degree", help="champ du rayon (centre = valeur forte) : degree, cone_asns, customers, peers, rank, age_days, risk_score…")
    g.add_argument("--radius-scale", default="log", choices=["log", "linear", "rank"])
    g.add_argument("--radius-invert", action="store_true", help="inverse : valeurs fortes en périphérie")
    g.add_argument("--rmin", type=float, default=0.05)
    g.add_argument("--jitter", type=float, default=4.0, help="dispersion angulaire (degrés) en mode country-lon")
    g.add_argument("--radial-jitter", type=float, default=0.03)
    _cs_args(g)
    g.add_argument("--edges-from", default="all", choices=["all", "file", "paths", "alerts"])
    g.add_argument("--edge-style", default="curve", choices=["curve", "line", "none"])
    g.add_argument("--edge-color-by", default="rel", choices=["rel", "kind", "node", "uniform"])
    g.add_argument("--edge-alpha", type=float, default=0.28)
    g.add_argument("--edge-width", type=float, default=0.7)
    g.add_argument("--edge-pull", type=float, default=0.35, help="courbure vers le centre (0 = droit)")
    g.add_argument("--max-nodes", type=int, default=1500)
    g.add_argument("--max-edges", type=int, default=6000)
    g.add_argument("--ghosts", default="auto", choices=["auto", "yes", "no"], help="créer des nœuds pour les AS présents seulement dans les arêtes")
    g.add_argument("--hide-ghosts", action="store_true")
    g.add_argument("--rings", type=int, default=4)
    g.add_argument("--no-spokes", action="store_true")
    g.add_argument("--spoke-min", type=int, default=2)
    g.add_argument("--no-meridians", action="store_true")


@viz("asn-polar", ["asns|alerts"], "CAIDA", "AS core : angle = longitude du pays, rayon = degré (centre = cœur), taille = cône client", _a_polar)
def v_asn_polar(ds: Dataset, A: Any):
    nodes, edges = build_graph(ds, A)
    rows = [r for r in nodes.values() if not (opt(A, "hide_ghosts", False) and r["ghost"])]
    if not rows:
        raise NoData("aucun AS (ni explore, ni alertes avec chemins)")
    th, rr = polar_layout(rows, A)
    X, Y = rr * np.cos(th), rr * np.sin(th)
    idx = {r["asn"]: i for i, r in enumerate(rows)}
    fig, ax = fig_ax(A, 11, 10, equal=True)
    ax.axis("off")
    ax.set_xlim(-1.32, 1.32)
    ax.set_ylim(-1.32, 1.32)
    for k in range(1, opt(A, "rings", 4) + 1):
        ax.add_patch(Circle((0, 0), k / opt(A, "rings", 4), fill=False, ec=THEME["grid"], lw=0.6, ls=":", zorder=0))
    by = opt(A, "angle_by", "country-lon")
    if by == "country-lon" and not opt(A, "no_meridians", False):
        for d in range(-180, 180, 30):
            t = math.radians(d)
            ax.plot([0, math.cos(t)], [0, math.sin(t)], color=THEME["grid"], lw=0.4, alpha=0.6, zorder=0)
            tx = ax.text(1.03 * math.cos(t), 1.03 * math.sin(t), f"{abs(d)}°{'E' if d > 0 else 'W' if d < 0 else ''}", fontsize=5.5, color=THEME["muted"], ha="center", va="center")
    cb = opt(A, "color_by", "risk_level")
    if all(r["ghost"] for r in rows) and cb == "risk_level":
        cb = "sev_max"
    colors, leg = colorize([attr(r, cb) for r in rows], A, cb)
    sizes, sk = _sizes(rows, A, "cone_asns")
    if sk and sizes.max() == sizes.min():
        sizes, sk = _sizes(rows, A, "degree")
    # arêtes
    present = set()
    if edges and opt(A, "edge_style", "curve") != "none":
        segs, ecols, lws = [], [], []
        pal = palette(A, 30)
        kinds: Dict[str, str] = {}
        for e in edges:
            i, j = idx.get(e["a"]), idx.get(e["b"])
            if i is None or j is None:
                continue
            p0, p1 = np.array([X[i], Y[i]]), np.array([X[j], Y[j]])
            segs.append(bezier_pts(p0, p1, opt(A, "edge_pull", 0.35)) if opt(A, "edge_style", "curve") == "curve" else np.array([p0, p1]))
            ec = opt(A, "edge_color_by", "rel")
            if ec == "rel":
                ecols.append(REL_COL.get(e["rel"], "#888888"))
                present.add(e["rel"])
            elif ec == "kind":
                k = sorted(e["kinds"])[0] if e["kinds"] else e["rel"]
                kinds.setdefault(k, pal[len(kinds) % len(pal)])
                ecols.append(kinds[k])
            elif ec == "node":
                ecols.append(colors[i])
            else:
                ecols.append(THEME["fg"])
            lws.append(opt(A, "edge_width", 0.7) * (1 + 0.4 * math.log1p(e["w"])))
        if segs:
            ax.add_collection(LineCollection(segs, colors=ecols, linewidths=lws, alpha=opt(A, "edge_alpha", 0.28), zorder=1))
    o = np.argsort(-sizes)
    ax.scatter(X[o], Y[o], s=sizes[o], c=colors[o], edgecolors=THEME["bg"], linewidths=0.4, alpha=min(1.0, opt(A, "alpha", 0.9)), zorder=3)
    # étiquettes de secteurs
    gk = {"country-lon": "country", "country-alpha": "country", "continent": "continent", "rir": "rir", "class": "class", "risk": "risk_level"}.get(by)
    if gk and not opt(A, "no_spokes", False):
        grp: Dict[str, List[int]] = defaultdict(list)
        for i, r in enumerate(rows):
            grp[str(attr(r, gk))].append(i)
        for g, ii in sorted(grp.items(), key=lambda kv: -len(kv[1]))[:45]:
            if len(ii) < opt(A, "spoke_min", 2) or g in ("", "?", "??"):
                continue
            m = math.atan2(np.mean(np.sin(th[ii])), np.mean(np.cos(th[ii])))
            d = math.degrees(m)
            flip = d > 90 or d < -90
            tx = ax.text(1.1 * math.cos(m), 1.1 * math.sin(m), CONT_NAMES.get(g, g) if gk == "continent" else g, rotation=d + 180 if flip else d, ha="center", va="center",
                         fontsize=7, color=THEME["muted"], rotation_mode="anchor")
    _label_nodes(ax, rows, X, Y, sizes, A, 15)
    draw_legend(fig, ax, leg, A, loc="upper left")
    if sk:
        size_legend(ax, [_num(r.get(sk), 0) for r in rows], opt(A, "size_min", 6), opt(A, "size_max", 400), not opt(A, "size_linear", False), A, flabel(sk))
    if present and not opt(A, "no_legend", False):
        h = [Line2D([], [], color=REL_COL[k], lw=2, label={"p2c": "fournisseur→client", "p2p": "pair", "hijack": "hijack (alerte)", "leak": "fuite (alerte)", "path": "chemin AS (alerte)", "unk": "?"}[k]) for k in present]
        ax.add_artist(ax.legend(handles=h, loc="lower right", fontsize=7, title="Arêtes", title_fontsize=8, framealpha=0.6))
    titled(fig, A, "Cœur de l'Internet observé", f"{len(rows)} AS · {len(edges)} liens · angle = {by} · rayon = {flabel(opt(A, 'radius_by', 'degree'))} (centre = fort)")
    stamp(fig, A)
    return fig


# ── 2. SCATTER / HEXBIN GÉNÉRIQUE ────────────────────────────────────────
PRESETS = {"rank-cone": ("rank", "cone_asns", True, True), "degree-cone": ("degree", "cone_asns", True, True), "age-risk": ("age_days", "risk_score", False, False),
           "rpki": ("prefixes_count", "rpki_valid_pct", True, False), "upstream-cone": ("upstreams", "cone_asns", True, True),
           "peers-customers": ("peers", "customers", True, True), "alerts-risk": ("risk_score", "alerts_n", False, False)}


def _a_scatter(g: argparse.ArgumentParser) -> None:
    g.add_argument("--preset", default="rank-cone", choices=list(PRESETS))
    g.add_argument("--x", help="champ X (écrase le preset)")
    g.add_argument("--y", help="champ Y (écrase le preset)")
    g.add_argument("--log-x", action="store_true")
    g.add_argument("--log-y", action="store_true")
    g.add_argument("--lin-x", action="store_true")
    g.add_argument("--lin-y", action="store_true")
    g.add_argument("--plot-kind", default="scatter", choices=["scatter", "hexbin", "hist2d"])
    g.add_argument("--gridsize", type=int, default=30)
    g.add_argument("--fit", action="store_true", help="droite de régression (en log si axes log) + pente")
    g.add_argument("--marginals", action="store_true", help="histogrammes marginaux")
    _cs_args(g, "class", "none", 14, 140)


@viz("asn-scatter", ["asns"], "CAIDA", "Nuage X/Y libre (AS Rank vs cône client, âge vs risque…), hexbin, marginales, régression", _a_scatter)
def v_asn_scatter(ds: Dataset, A: Any):
    px, py, lx, ly = PRESETS[opt(A, "preset", "rank-cone")]
    kx, ky = opt(A, "x", px), opt(A, "y", py)
    lx = (lx or opt(A, "log_x", False)) and not opt(A, "lin_x", False)
    ly = (ly or opt(A, "log_y", False)) and not opt(A, "lin_y", False)
    rows = select_asns(ds, A, 0)
    xs = np.array([_num(r.get(kx)) for r in rows])
    ys = np.array([_num(r.get(ky)) for r in rows])
    ok = np.isfinite(xs) & np.isfinite(ys)
    if lx:
        ok &= xs > 0
    if ly:
        ok &= ys > 0
    rows = [r for r, k in zip(rows, ok) if k]
    xs, ys = xs[ok], ys[ok]
    if len(rows) < 2:
        raise NoData(f"pas assez de points pour {kx}/{ky}")
    fig = plt.figure(figsize=size_in(A, 10, 7.5), layout="constrained")
    if opt(A, "marginals", False):
        gs = fig.add_gridspec(2, 2, width_ratios=[4, 1], height_ratios=[1, 4])
        ax = fig.add_subplot(gs[1, 0])
        axt, axr = fig.add_subplot(gs[0, 0], sharex=ax), fig.add_subplot(gs[1, 1], sharey=ax)
    else:
        ax = fig.add_subplot()
        axt = axr = None
    cb = opt(A, "color_by", "class")
    colors, leg = colorize([attr(r, cb) for r in rows], A, cb)
    sizes, sk = _sizes(rows, A, "none")
    kind = opt(A, "plot_kind", "scatter")
    if kind == "scatter":
        ax.scatter(xs, ys, s=sizes, c=colors, alpha=opt(A, "alpha", 0.75), edgecolors="none")
        draw_legend(fig, ax, leg, A)
    elif kind == "hexbin":
        hb = ax.hexbin(xs, ys, gridsize=opt(A, "gridsize", 30), bins="log", cmap=get_cmap(A), xscale="log" if lx else "linear", yscale="log" if ly else "linear", mincnt=1)
        fig.colorbar(hb, ax=ax, label="nb d'AS (log)", shrink=0.6)
    else:
        bx = np.logspace(np.log10(xs.min()), np.log10(xs.max()), opt(A, "gridsize", 30)) if lx else opt(A, "gridsize", 30)
        by_ = np.logspace(np.log10(ys.min()), np.log10(ys.max()), opt(A, "gridsize", 30)) if ly else opt(A, "gridsize", 30)
        h = ax.hist2d(xs, ys, bins=[bx, by_], cmap=get_cmap(A), norm=LogNorm())
        fig.colorbar(h[3], ax=ax, label="nb d'AS", shrink=0.6)
    if lx:
        ax.set_xscale("log")
    if ly:
        ax.set_yscale("log")
    if kx == "rank":
        ax.invert_xaxis() if False else None
    if opt(A, "fit", False) and len(xs) > 3:
        fx, fy = (np.log10(xs) if lx else xs), (np.log10(ys) if ly else ys)
        s, b = np.polyfit(fx, fy, 1)
        xx = np.linspace(fx.min(), fx.max(), 50)
        yy = s * xx + b
        ax.plot(10 ** xx if lx else xx, 10 ** yy if ly else yy, color=THEME["fg"], ls="--", lw=1.2, label=f"pente {s:.2f}")
        ax.legend(loc="lower left", fontsize=8)
    if axt is not None:
        axt.hist(xs, bins=np.logspace(np.log10(xs.min()), np.log10(xs.max()), 40) if lx else 40, color=THEME["muted"], alpha=0.8)
        axr.hist(ys, bins=np.logspace(np.log10(ys.min()), np.log10(ys.max()), 40) if ly else 40, color=THEME["muted"], alpha=0.8, orientation="horizontal")
        axt.tick_params(labelbottom=False)
        axr.tick_params(labelleft=False)
    _label_nodes(ax, rows, xs, ys, sizes if sk else np.array([_num(r.get("cone_asns"), 0) for r in rows]), A, 10)
    ax.set_xlabel(flabel(kx) + (" (log)" if lx else ""))
    ax.set_ylabel(flabel(ky) + (" (log)" if ly else ""))
    titled(fig, A, f"{flabel(ky)} en fonction de {flabel(kx)}", f"{len(rows)} AS · preset {opt(A, 'preset', 'rank-cone')}")
    stamp(fig, A)
    return fig


# ── 3. CCDF (distributions à queue lourde) ───────────────────────────────
def _a_ccdf(g: argparse.ArgumentParser) -> None:
    g.add_argument("--fields", default="cone_asns,degree,prefixes_count,cone_addresses", help="champs (CSV)")
    g.add_argument("--group-by", help="un courbe par groupe (continent, country, class, rir, risk_level) — utilise le 1er champ")
    g.add_argument("--min-group", type=int, default=5)
    g.add_argument("--linear-y", action="store_true")
    g.add_argument("--points", action="store_true", help="points au lieu de lignes en escalier")


@viz("asn-ccdf", ["asns"], "CAIDA", "Distributions complémentaires cumulées log-log (degré, cône, préfixes…), par groupe possible", _a_ccdf)
def v_asn_ccdf(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 0)
    fields = csv_list(opt(A, "fields", "cone_asns,degree,prefixes_count,cone_addresses"))
    def ccdf(v: np.ndarray):
        v = np.sort(v[np.isfinite(v) & (v > 0)])
        if len(v) < 3:
            return None
        return v, 1 - np.arange(len(v)) / len(v)
    gb = opt(A, "group_by")
    if gb:
        fig, ax = fig_ax(A, 9, 6.5)
        grp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in rows:
            grp[str(attr(r, gb))].append(r)
        pal = palette(A, 20)
        i = 0
        for g, rs in sorted(grp.items(), key=lambda kv: -len(kv[1])):
            if len(rs) < opt(A, "min_group", 5) or i >= 14:
                continue
            c = ccdf(np.array([_num(r.get(fields[0])) for r in rs]))
            if c:
                (ax.plot if not opt(A, "points", False) else ax.scatter)(*c, **({"drawstyle": "steps-post", "label": f"{g} ({len(rs)})", "color": fixed_color(gb, g) or pal[i % len(pal)], "lw": 1.6} if not opt(A, "points", False) else {"s": 8, "label": f"{g} ({len(rs)})", "color": fixed_color(gb, g) or pal[i % len(pal)]}))
                i += 1
        ax.set_xscale("log")
        ax.set_yscale("linear" if opt(A, "linear_y", False) else "log")
        ax.set_xlabel(flabel(fields[0]))
        ax.set_ylabel("P(X ≥ x)")
        ax.legend(fontsize=7, ncol=2)
    else:
        n = len(fields)
        fig = plt.figure(figsize=size_in(A, 4.6 * min(n, 3), 4.2 * math.ceil(n / 3) + 1), layout="constrained")
        pal = palette(A, n)
        for k, f in enumerate(fields):
            ax = fig.add_subplot(math.ceil(n / 3), min(n, 3), k + 1)
            c = ccdf(np.array([_num(r.get(f)) for r in rows]))
            if c:
                if opt(A, "points", False):
                    ax.scatter(*c, s=8, color=pal[k])
                else:
                    ax.plot(*c, drawstyle="steps-post", color=pal[k], lw=1.8)
            ax.set_xscale("log")
            ax.set_yscale("linear" if opt(A, "linear_y", False) else "log")
            ax.set_xlabel(flabel(f))
            ax.set_ylabel("P(X ≥ x)")
    titled(fig, A, "Distributions CCDF", f"{len(rows)} AS")
    stamp(fig, A)
    return fig


# ── 4. TREEMAP ───────────────────────────────────────────────────────────
def _a_hier(g: argparse.ArgumentParser, levels: str = "continent,country,asn") -> None:
    g.add_argument("--levels", default=levels, help="hiérarchie (CSV) parmi continent,country,rir,risk_level,class,asn")
    g.add_argument("--size-by", default="cone_asns", help="champ de surface ('count' = 1 par AS)")
    g.add_argument("--color-by", default="risk_score")
    g.add_argument("--color-log", action="store_true")


def _hsize(A: Any) -> Callable[[Dict[str, Any]], float]:
    k = opt(A, "size_by", "cone_asns")
    if k == "count":
        return lambda r: 1.0
    return lambda r: max(_num(r.get(k), 0), 0) + 1.0


def _hcolor(rows_leaf: List[Dict[str, Any]], A: Any):
    k = opt(A, "color_by", "risk_score")
    return colorize([attr(r, k) for r in rows_leaf], A, k)


def _node_val(n: HNode, key: str) -> Any:
    vals = [attr(r, key) for r in n.rows]
    arr = numeric_array(vals) if is_numeric_field(key) else None
    if arr is not None:
        f = arr[np.isfinite(arr)]
        return float(f.mean()) if len(f) else float("nan")
    return Counter(map(str, vals)).most_common(1)[0][0]


@viz("asn-treemap", ["asns"], "Hiérarchies", "Treemap continent > pays > AS (surface = cône/nombre, couleur = risque)", lambda g: _a_hier(g))
def v_asn_treemap(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 400)
    if not rows:
        raise NoData("pas d'AS")
    levels = csv_list(opt(A, "levels", "continent,country,asn"))
    root = build_hierarchy(rows, levels, _hsize(A))
    W, H = 100.0, 62.0
    leaves: List[Tuple[HNode, float, float, float, float]] = []
    groups: List[Tuple[HNode, float, float, float, float, int]] = []

    def lay(node: HNode, x: float, y: float, w: float, h: float, d: int) -> None:
        if not node.children:
            return
        for c, (rx, ry, rw, rh) in zip(node.children, squarify([c.value for c in node.children], x, y, w, h)):
            if c.children:
                groups.append((c, rx, ry, rw, rh, d))
                pad = max(0.0, min(0.5, rw / 12, rh / 12))
                lay(c, rx + pad, ry + pad, max(rw - 2 * pad, 1e-6), max(rh - 2 * pad, 1e-6), d + 1)
            else:
                leaves.append((c, rx, ry, rw, rh))

    lay(root, 0, 0, W, H, 0)
    ck = opt(A, "color_by", "risk_score")
    vals = [_node_val(n, ck) if n.leaf is None else attr(n.leaf, ck) for n, *_ in leaves]
    colors, leg = colorize(vals, A, ck)
    fig, ax = fig_ax(A, 12, 8)
    for (n, x, y, w, h), c in zip(leaves, colors):
        ax.add_patch(Rectangle((x, y), w, h, fc=c, ec=THEME["bg"], lw=0.6))
        if w > 3.2 and h > 1.8:
            t = ax.text(x + w / 2, y + h / 2, n.name if n.leaf is None else f"AS{n.leaf['asn']}\n{(n.leaf['name'] or '')[:14]}" if h > 3.5 and w > 6 else n.name,
                        ha="center", va="center", fontsize=min(8, max(4.5, w / 2.2)), color="white" if np.mean(c[:3]) < 0.55 else "black")
    for n, x, y, w, h, d in groups:
        ax.add_patch(Rectangle((x, y), w, h, fill=False, ec=THEME["fg"], lw=1.4 - 0.4 * d, alpha=0.8))
        if w > 6 and h > 3:
            t = ax.text(x + 0.5, y + h - 0.4, n.name, ha="left", va="top", fontsize=8 - d, fontweight="bold", color=THEME["fg"])
            halo(t, A)
    ax.set_xlim(0, W)
    ax.set_ylim(H, 0)
    ax.axis("off")
    draw_legend(fig, ax, leg, A)
    titled(fig, A, "Treemap des AS", f"{' › '.join(levels)} · surface = {opt(A, 'size_by', 'cone_asns')}")
    stamp(fig, A)
    return fig


@viz("asn-sunburst", ["asns"], "Hiérarchies", "Sunburst concentrique (continent › pays › AS)", lambda g: (_a_hier(g), g.add_argument("--hole", type=float, default=0.25)))
def v_asn_sunburst(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 150)
    if not rows:
        raise NoData("pas d'AS")
    levels = csv_list(opt(A, "levels", "continent,country,asn"))
    root = build_hierarchy(rows, levels, _hsize(A))
    fig, ax = fig_ax(A, 10, 10, polar=True)
    ax.set_axis_off()
    nl = len(levels)
    hole = opt(A, "hole", 0.25)
    dr = (1 - hole) / nl
    top_names = [c.name for c in root.children]
    pal = palette(A, len(top_names))
    ck = opt(A, "color_by", "risk_score")
    use_leaf_color = ck not in ("none", "")
    allleaf: List[HNode] = []

    def collect(n: HNode) -> None:
        if not n.children:
            allleaf.append(n)
        for c in n.children:
            collect(c)
    collect(root)
    lv = [_node_val(n, ck) if n.leaf is None else attr(n.leaf, ck) for n in allleaf]
    lcols, leg = colorize(lv, A, ck)
    leafcol = {id(n): c for n, c in zip(allleaf, lcols)}

    def draw(n: HNode, a0: float, a1: float, d: int, base: str) -> None:
        for c in n.children:
            span = (a1 - a0) * c.value / n.value
            col = leafcol.get(id(c)) if (not c.children and use_leaf_color) else to_rgba(base, 0.45 + 0.5 * (1 - d / max(nl, 1)))
            ax.bar((a0 + a0 + span) / 2, dr * 0.96, width=span * 0.995, bottom=hole + d * dr, color=col, edgecolor=THEME["bg"], linewidth=0.3)
            if span > 0.16:
                mid = (a0 + span / 2)
                deg = math.degrees(mid) % 360
                rot = deg if deg < 90 or deg > 270 else deg + 180
                ax.text(mid, hole + d * dr + dr / 2, c.name[:12], rotation=rot, rotation_mode="anchor", ha="center", va="center", fontsize=6 if d else 7.5,
                        color="white" if d == 0 else THEME["fg"], fontweight="bold" if d == 0 else "normal")
            draw(c, a0, a0 + span, d + 1, base)
            a0 += span

    a = 0.0
    for i, c in enumerate(root.children):
        span = 2 * math.pi * c.value / root.value
        base = CONT_COL.get(next((k for k, v in CONT_NAMES.items() if v == c.name), ""), pal[i % len(pal)]) if levels[0] == "continent" else pal[i % len(pal)]
        ax.bar(a + span / 2, dr * 0.96, width=span * 0.995, bottom=hole, color=base, edgecolor=THEME["bg"], linewidth=0.3)
        if span > 0.16:
            deg = math.degrees(a + span / 2) % 360
            ax.text(a + span / 2, hole + dr / 2, c.name[:12], rotation=deg if deg < 90 or deg > 270 else deg + 180, rotation_mode="anchor", ha="center", va="center", fontsize=7.5, fontweight="bold", color="white")
        draw(c, a, a + span, 1, base)
        a += span
    ax.set_ylim(0, 1)
    if use_leaf_color and not opt(A, "no_legend", False) and leg[0] == "cont":
        fig.colorbar(leg[1], ax=ax, shrink=0.5, label=leg[2], pad=0.02)
    titled(fig, A, "Sunburst des AS", f"{' › '.join(levels)} · angle = {opt(A, 'size_by', 'cone_asns')}")
    stamp(fig, A)
    return fig


def _a_pack(g: argparse.ArgumentParser) -> None:
    g.add_argument("--group-by", default="country", help="groupe englobant : country, continent, rir, class, risk_level")
    g.add_argument("--size-by", default="cone_asns")
    g.add_argument("--color-by", default="risk_level")
    g.add_argument("--color-log", action="store_true")
    g.add_argument("--pad", type=float, default=0.03)


@viz("asn-circlepack", ["asns"], "Hiérarchies", "Circle packing : un cercle par AS regroupé par pays/continent", _a_pack)
def v_asn_circlepack(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 250)
    if not rows:
        raise NoData("pas d'AS")
    gk = opt(A, "group_by", "country")
    sf = _hsize(A)
    grp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grp[str(attr(r, gk))].append(r)
    glist = sorted(grp.items(), key=lambda kv: -len(kv[1]))
    ck = opt(A, "color_by", "risk_level")
    cols_all, leg = colorize([attr(r, ck) for r in rows], A, ck)
    colmap = {r["asn"]: c for r, c in zip(rows, cols_all)}
    inner = []
    for g, rs in glist:
        rad = [math.sqrt(sf(r)) for r in rs]
        cen, enc = pack_circles(rad, opt(A, "pad", 0.03) * max(rad))
        inner.append((g, rs, rad, cen, enc))
    cen_g, _ = pack_circles([e[4] * 1.05 for e in inner], 0.0)
    fig, ax = fig_ax(A, 11, 10, equal=True)
    ax.axis("off")
    for (g, rs, rad, cen, enc), (gx, gy) in zip(inner, cen_g):
        ax.add_patch(Circle((gx, gy), enc * 1.05, fill=False, ec=THEME["muted"], lw=0.6, alpha=0.6))
        for r, rd, (cx, cy) in zip(rs, rad, cen):
            ax.add_patch(Circle((gx + cx, gy + cy), rd, fc=colmap[r["asn"]], ec=THEME["bg"], lw=0.3, alpha=0.92))
        if enc > 0:
            t = ax.text(gx, gy + enc * 1.08, CONT_NAMES.get(g, g), ha="center", va="bottom", fontsize=7, color=THEME["fg"])
            halo(t, A)
    ax.autoscale_view()
    ax.relim()
    ext = max(np.hypot(gx, gy) + e[4] * 1.1 for (gx, gy), e in zip(cen_g, inner))
    ax.set_xlim(-ext, ext)
    ax.set_ylim(-ext, ext)
    draw_legend(fig, ax, leg, A)
    titled(fig, A, "Circle packing des AS", f"groupe = {gk} · surface = {opt(A, 'size_by', 'cone_asns')}")
    stamp(fig, A)
    return fig


# ── 5. MATRICES : heatmap, radar, parallèles, paires, corrélation ────────
def _a_metrics(g: argparse.ArgumentParser, default: str) -> None:
    g.add_argument("--metrics", default=default, help="champs (CSV)")
    g.add_argument("--norm", default="percentile", choices=["percentile", "minmax", "zscore", "log"], help="normalisation par colonne")


def _normalize(M: np.ndarray, how: str) -> np.ndarray:
    out = np.zeros_like(M, float)
    for j in range(M.shape[1]):
        c = M[:, j].astype(float)
        f = np.isfinite(c)
        if not f.any():
            continue
        if how == "log":
            c = np.log10(np.maximum(c, 0) + 1)
        if how == "percentile":
            ranks = np.zeros(len(c))
            ranks[f] = (np.argsort(np.argsort(c[f])) + 0.5) / f.sum()
            out[:, j] = np.where(f, ranks, 0)
        elif how == "zscore":
            s = c[f].std() or 1
            out[:, j] = np.where(f, (c - c[f].mean()) / s, 0)
        else:
            rng = np.ptp(c[f]) or 1
            out[:, j] = np.where(f, (c - c[f].min()) / rng, 0)
    return out


def _matrix(rows: List[Dict[str, Any]], metrics: List[str]) -> np.ndarray:
    return np.array([[_num(r.get(m)) for m in metrics] for r in rows], float)


def _a_heat(g: argparse.ArgumentParser) -> None:
    _a_metrics(g, "risk_score,rank,cone_asns,cone_prefixes,customers,peers,providers,upstreams,prefixes_count,age_days,c2_count,rpki_invalid,alerts_n")
    g.add_argument("--cluster", action="store_true", help="réordonner les lignes par clustering hiérarchique (scipy)")
    g.add_argument("--annotate", action="store_true", help="afficher les valeurs brutes")
    g.add_argument("--strip-by", default="continent", help="bandeau de couleur à gauche")


@viz("asn-heatmap", ["asns"], "Matrices", "Heatmap AS × métriques normalisées, clustering optionnel, bandeau continent", _a_heat)
def v_asn_heatmap(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 40)
    metrics = csv_list(opt(A, "metrics"))
    if not rows or not metrics:
        raise NoData("pas d'AS")
    raw = _matrix(rows, metrics)
    N = _normalize(raw, opt(A, "norm", "percentile"))
    order = list(range(len(rows)))
    if opt(A, "cluster", False):
        sp = try_import("scipy")
        if sp:
            from scipy.cluster.hierarchy import leaves_list, linkage
            order = list(leaves_list(linkage(N, "average"))) if len(rows) > 2 else order
        else:
            warn("scipy absent : clustering ignoré")
    rows = [rows[i] for i in order]
    N, raw = N[order], raw[order]
    fig = plt.figure(figsize=size_in(A, 12, 0.32 * len(rows) + 3), layout="constrained")
    gs = fig.add_gridspec(1, 2, width_ratios=[0.25, 12], wspace=0.01)
    axs, ax = fig.add_subplot(gs[0]), fig.add_subplot(gs[1])
    sk = opt(A, "strip_by", "continent")
    sc, _ = colorize([attr(r, sk) for r in rows], A, sk)
    axs.imshow(sc[:, None, :], aspect="auto")
    axs.axis("off")
    im = ax.imshow(N, aspect="auto", cmap=get_cmap(A, "magma"), vmin=None if opt(A, "norm", "percentile") == "zscore" else 0, vmax=None if opt(A, "norm") == "zscore" else 1)
    ax.set_xticks(range(len(metrics)))
    ax.set_xticklabels([flabel(m) for m in metrics], rotation=45, ha="left")
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([f"AS{r['asn']} {(r['name'] or '')[:22]} [{r['country'] or '?'}]" for r in rows], fontsize=7)
    ax.grid(False)
    for s in ax.spines.values():
        s.set_visible(False)
    if opt(A, "annotate", False):
        for i in range(raw.shape[0]):
            for j in range(raw.shape[1]):
                v = raw[i, j]
                if np.isfinite(v):
                    ax.text(j, i, f"{v:,.0f}" if abs(v) >= 10 else f"{v:.1f}", ha="center", va="center", fontsize=6, color="white" if N[i, j] < 0.6 else "black")
    if not opt(A, "no_legend", False):
        fig.colorbar(im, ax=ax, shrink=0.5, label=f"normalisation : {opt(A, 'norm', 'percentile')}")
    titled(fig, A, "Profil des AS — heatmap multi-métriques", f"{len(rows)} AS")
    stamp(fig, A)
    return fig


def _a_radar(g: argparse.ArgumentParser) -> None:
    _a_metrics(g, "risk_score,cone_asns,customers,peers,upstreams,prefixes_count,age_days,rpki_invalid")
    g.add_argument("--ncols", type=int, default=4)
    g.add_argument("--fill-alpha", type=float, default=0.35)


@viz("asn-radar", ["asns"], "Matrices", "Petits multiples radar : empreinte de chaque AS (rangs percentiles)", _a_radar)
def v_asn_radar(ds: Dataset, A: Any):
    allrows = list(ds.asns)
    metrics = csv_list(opt(A, "metrics"))
    if not allrows:
        raise NoData("pas d'AS")
    N_all = _normalize(_matrix(allrows, metrics), "percentile" if opt(A, "norm", "percentile") in ("percentile", "zscore") else opt(A, "norm"))
    pos = {r["asn"]: i for i, r in enumerate(allrows)}
    rows = select_asns(ds, A, 12)
    nc = min(opt(A, "ncols", 4), len(rows))
    nr = math.ceil(len(rows) / nc)
    fig = plt.figure(figsize=size_in(A, 3.1 * nc, 3.1 * nr + 0.8), layout="constrained")
    ang = np.linspace(0, 2 * math.pi, len(metrics), endpoint=False)
    for k, r in enumerate(rows):
        ax = fig.add_subplot(nr, nc, k + 1, projection="polar")
        v = N_all[pos[r["asn"]]]
        col = RISK_COL.get(r["risk_level"], THEME["muted"])
        ax.plot(np.r_[ang, ang[0]], np.r_[v, v[0]], color=col, lw=1.5)
        ax.fill(ang, v, color=col, alpha=opt(A, "fill_alpha", 0.35))
        ax.set_xticks(ang)
        ax.set_xticklabels([flabel(m).split(" (")[0][:12] for m in metrics], fontsize=5.5)
        ax.set_yticks([0.25, 0.5, 0.75])
        ax.set_yticklabels([])
        ax.set_ylim(0, 1)
        ax.set_title(f"AS{r['asn']} · {r['risk_level']} ({r['risk_score']:.0f})\n{(r['name'] or '')[:24]}", fontsize=7, color=THEME["fg"])
    titled(fig, A, "Empreintes des AS (radar)", "axes = rang percentile parmi tous les AS chargés")
    stamp(fig, A)
    return fig


def _a_par(g: argparse.ArgumentParser) -> None:
    _a_metrics(g, "risk_score,rank,cone_asns,customers,peers,upstreams,prefixes_count,age_days")
    g.add_argument("--color-by", default="risk_score")
    g.add_argument("--color-log", action="store_true")
    g.add_argument("--curved", action="store_true", help="courbes lissées")


@viz("asn-parallel", ["asns"], "Matrices", "Coordonnées parallèles multi-métriques, colorées par risque", _a_par)
def v_asn_parallel(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 300)
    metrics = csv_list(opt(A, "metrics"))
    if not rows:
        raise NoData("pas d'AS")
    N = _normalize(_matrix(rows, metrics), "minmax" if opt(A, "norm", "percentile") == "percentile" else opt(A, "norm"))
    if opt(A, "norm", "percentile") == "percentile":
        N = _normalize(_matrix(rows, metrics), "percentile")
    ck = opt(A, "color_by", "risk_score")
    cols, leg = colorize([attr(r, ck) for r in rows], A, ck)
    fig, ax = fig_ax(A, 12, 6.5)
    x = np.arange(len(metrics))
    o = sorted(range(len(rows)), key=lambda i: rows[i]["risk_score"])
    for i in o:
        if opt(A, "curved", False) and len(metrics) > 2:
            xs = np.linspace(0, len(metrics) - 1, 100)
            ys = np.interp(xs, x, N[i])
            k = np.ones(9) / 9
            ys = np.convolve(np.pad(ys, 4, mode="edge"), k, mode="valid")
            ax.plot(xs, ys, color=cols[i], alpha=opt(A, "alpha", 0.5), lw=1.1)
        else:
            ax.plot(x, N[i], color=cols[i], alpha=opt(A, "alpha", 0.5), lw=1.1)
    for xi in x:
        ax.axvline(xi, color=THEME["muted"], lw=0.8)
    ax.set_xticks(x)
    ax.set_xticklabels([flabel(m) for m in metrics], rotation=20, ha="right")
    ax.set_yticks([])
    ax.grid(False)
    for s in ax.spines.values():
        s.set_visible(False)
    draw_legend(fig, ax, leg, A)
    titled(fig, A, "Coordonnées parallèles", f"{len(rows)} AS · normalisation {opt(A, 'norm', 'percentile')}")
    stamp(fig, A)
    return fig


def _a_pairs(g: argparse.ArgumentParser) -> None:
    _a_metrics(g, "risk_score,cone_asns,degree,prefixes_count,age_days")
    g.add_argument("--color-by", default="risk_level")
    g.add_argument("--log", action="store_true", help="axes log (champs > 0)")
    g.add_argument("--size-by", default="none")
    g.add_argument("--size-min", type=float, default=6)
    g.add_argument("--size-max", type=float, default=30)
    g.add_argument("--size-linear", action="store_true")
    g.add_argument("--color-log", action="store_true")


@viz("asn-pairs", ["asns"], "Matrices", "Matrice de nuages (scatter-matrix) avec histogrammes diagonaux", _a_pairs)
def v_asn_pairs(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 600)
    metrics = csv_list(opt(A, "metrics"))
    if len(rows) < 3:
        raise NoData("pas assez d'AS")
    n = len(metrics)
    M = _matrix(rows, metrics)
    ck = opt(A, "color_by", "risk_level")
    cols, leg = colorize([attr(r, ck) for r in rows], A, ck)
    fig = plt.figure(figsize=size_in(A, 2.6 * n + 1, 2.6 * n + 1), layout="constrained")
    axs = fig.subplots(n, n, squeeze=False)
    sizes, _ = _sizes(rows, A, "none")
    for i in range(n):
        for j in range(n):
            ax = axs[i, j]
            xi, yi = M[:, j], M[:, i]
            use_log = opt(A, "log", False)
            if i == j:
                v = xi[np.isfinite(xi)]
                if use_log and (v > 0).any():
                    v = v[v > 0]
                    ax.hist(v, bins=np.logspace(np.log10(v.min()), np.log10(v.max() + 1e-9), 25), color=THEME["muted"])
                    ax.set_xscale("log")
                else:
                    ax.hist(v, bins=25, color=THEME["muted"])
            else:
                ok = np.isfinite(xi) & np.isfinite(yi)
                ax.scatter(xi[ok], yi[ok], s=sizes[ok] if len(sizes) else 8, c=cols[ok], alpha=opt(A, "alpha", 0.6), edgecolors="none")
                if use_log:
                    if (xi[ok] > 0).any():
                        ax.set_xscale("log")
                    if (yi[ok] > 0).any():
                        ax.set_yscale("log")
            if i == n - 1:
                ax.set_xlabel(flabel(metrics[j]), fontsize=7)
            else:
                ax.tick_params(labelbottom=False)
            if j == 0:
                ax.set_ylabel(flabel(metrics[i]), fontsize=7)
            else:
                ax.tick_params(labelleft=False)
            ax.tick_params(labelsize=6)
    if leg[0] == "cat" and not opt(A, "no_legend", False):
        fig.legend(handles=leg[1][:12], loc="upper right", fontsize=7, title=leg[2])
    titled(fig, A, "Matrice de nuages", f"{len(rows)} AS")
    stamp(fig, A)
    return fig


def _a_corr(g: argparse.ArgumentParser) -> None:
    g.add_argument("--metrics", default=",".join(m for m in METRICS_DEFAULT))
    g.add_argument("--method", default="spearman", choices=["pearson", "spearman"])
    g.add_argument("--no-annotate", action="store_true")


@viz("asn-corr", ["asns"], "Matrices", "Matrice de corrélation entre métriques (Pearson/Spearman)", _a_corr)
def v_asn_corr(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 0)
    metrics = csv_list(opt(A, "metrics"))
    M = _matrix(rows, metrics)
    keep = [j for j in range(M.shape[1]) if np.isfinite(M[:, j]).sum() > 3 and np.nanstd(M[:, j]) > 0]
    metrics = [metrics[j] for j in keep]
    M = M[:, keep]
    if len(metrics) < 2:
        raise NoData("pas assez de métriques variables")
    M = np.where(np.isfinite(M), M, np.nanmedian(M, axis=0))
    if opt(A, "method", "spearman") == "spearman":
        M = np.argsort(np.argsort(M, axis=0), axis=0).astype(float)
    C = np.corrcoef(M.T)
    fig, ax = fig_ax(A, 9, 8)
    im = ax.imshow(C, cmap=get_cmap(A, "coolwarm"), vmin=-1, vmax=1)
    ax.set_xticks(range(len(metrics)))
    ax.set_yticks(range(len(metrics)))
    ax.set_xticklabels([flabel(m) for m in metrics], rotation=45, ha="right", fontsize=7)
    ax.set_yticklabels([flabel(m) for m in metrics], fontsize=7)
    ax.grid(False)
    if not opt(A, "no_annotate", False):
        for i in range(len(metrics)):
            for j in range(len(metrics)):
                ax.text(j, i, f"{C[i, j]:.2f}", ha="center", va="center", fontsize=6, color="black" if abs(C[i, j]) < 0.6 else "white")
    fig.colorbar(im, ax=ax, shrink=0.7)
    titled(fig, A, f"Corrélations ({opt(A, 'method', 'spearman')})", f"{len(rows)} AS")
    stamp(fig, A)
    return fig


# ── 6. CAIDA : diagramme ternaire fournisseurs / pairs / clients ─────────
def _a_tern(g: argparse.ArgumentParser) -> None:
    _cs_args(g, "class", "cone_asns", 8, 260)
    g.add_argument("--ticks", type=int, default=5)


@viz("asn-ternary", ["asns"], "CAIDA", "Diagramme ternaire fournisseurs/pairs/clients (profil de connectivité, style AS Rank)", _a_tern)
def v_asn_ternary(ds: Dataset, A: Any):
    rows = [r for r in select_asns(ds, A, 0) if r["providers"] + r["peers"] + r["customers"] > 0]
    if not rows:
        raise NoData("aucune donnée fournisseurs/pairs/clients (CAIDA AS Rank indisponible ?)")
    P = np.array([[r["providers"], r["peers"], r["customers"]] for r in rows], float)
    P = P / P.sum(1, keepdims=True)
    VA, VB, VC = np.array([0.0, 0.0]), np.array([1.0, 0.0]), np.array([0.5, math.sqrt(3) / 2])
    pts = P[:, [0]] * VA + P[:, [1]] * VB + P[:, [2]] * VC
    pts = pts + (np.random.default_rng(opt(A, "seed", 7)).uniform(-1, 1, pts.shape) * 0.004)
    fig, ax = fig_ax(A, 9, 8.2, equal=True)
    ax.axis("off")
    ax.add_patch(Polygon([VA, VB, VC], closed=True, fill=False, ec=THEME["fg"], lw=1.2))
    nt = opt(A, "ticks", 5)
    for k in range(1, nt):
        f = k / nt
        for a, b in ((VA, VB), (VB, VC), (VC, VA)):
            pass
        ax.plot(*zip(f * VB + (1 - f) * VA, f * VC + (1 - f) * VA), color=THEME["grid"], lw=0.5)
        ax.plot(*zip(f * VA + (1 - f) * VB, f * VC + (1 - f) * VB), color=THEME["grid"], lw=0.5)
        ax.plot(*zip(f * VA + (1 - f) * VC, f * VB + (1 - f) * VC), color=THEME["grid"], lw=0.5)
        ax.text(*(f * VB + (1 - f) * VA + np.array([0, -0.035])), f"{int(f * 100)}%", ha="center", fontsize=6, color=THEME["muted"])
    ax.text(*(VA + [-0.03, -0.04]), "100 % fournisseurs", ha="left", fontsize=9, fontweight="bold")
    ax.text(*(VB + [0.03, -0.04]), "100 % pairs", ha="right", fontsize=9, fontweight="bold")
    ax.text(*(VC + [0, 0.04]), "100 % clients", ha="center", fontsize=9, fontweight="bold")
    cb = opt(A, "color_by", "class")
    cols, leg = colorize([attr(r, cb) for r in rows], A, cb)
    sizes, sk = _sizes(rows, A, "cone_asns")
    o = np.argsort(-sizes)
    ax.scatter(pts[o, 0], pts[o, 1], s=sizes[o], c=cols[o], alpha=opt(A, "alpha", 0.75), edgecolors=THEME["bg"], linewidths=0.3)
    _label_nodes(ax, rows, pts[:, 0], pts[:, 1], sizes, A, 12)
    ax.set_xlim(-0.12, 1.12)
    ax.set_ylim(-0.1, 0.98)
    draw_legend(fig, ax, leg, A, loc="upper left")
    titled(fig, A, "Profil de connectivité des AS", f"{len(rows)} AS")
    stamp(fig, A)
    return fig


# ── 7. ÂGE, RPKI, RISQUE ─────────────────────────────────────────────────
def _a_age(g: argparse.ArgumentParser) -> None:
    g.add_argument("--y", default="risk_score")
    g.add_argument("--year-bins", type=int, default=0, help="nb de barres du marginal (0 = 1 par an)")
    _cs_args(g, "risk_level", "cone_asns", 10, 160)


@viz("asn-age", ["asns"], "Risque", "Date d'allocation des ASN vs risque (ASN jetables = jeunes) + histogramme annuel", _a_age)
def v_asn_age(ds: Dataset, A: Any):
    rows = [r for r in select_asns(ds, A, 0) if np.isfinite(r["age_days"])]
    if len(rows) < 2:
        raise NoData("pas de date d'allocation (Team Cymru indisponible ?)")
    now = datetime.now(timezone.utc)
    dates = np.array([(now - timedelta(days=float(r["age_days"]))).year + ((now - timedelta(days=float(r["age_days"]))).timetuple().tm_yday / 366) for r in rows])
    ky = opt(A, "y", "risk_score")
    ys = np.array([_num(r.get(ky), 0) for r in rows])
    fig = plt.figure(figsize=size_in(A, 11, 7.5), layout="constrained")
    gs = fig.add_gridspec(2, 1, height_ratios=[1, 3.2])
    axt, ax = fig.add_subplot(gs[0]), fig.add_subplot(gs[1], sharex=None)
    cb = opt(A, "color_by", "risk_level")
    cols, leg = colorize([attr(r, cb) for r in rows], A, cb)
    sizes, sk = _sizes(rows, A, "cone_asns")
    ax.scatter(dates, ys, s=sizes, c=cols, alpha=opt(A, "alpha", 0.75), edgecolors="none")
    ax.axvline(now.year + now.timetuple().tm_yday / 366 - 90 / 365, color=SEV_COL["HIGH"], ls="--", lw=0.8)
    ax.text(now.year + now.timetuple().tm_yday / 366 - 90 / 365, ax.get_ylim()[1], " < 90 j", color=SEV_COL["HIGH"], fontsize=7, va="top")
    ax.set_xlabel("date d'allocation")
    ax.set_ylabel(flabel(ky))
    nb = opt(A, "year_bins", 0) or int(max(5, dates.max() - dates.min() + 1))
    axt.hist(dates, bins=nb, color=THEME["muted"], alpha=0.85)
    axt.set_xlim(ax.get_xlim())
    axt.set_ylabel("AS / an")
    axt.tick_params(labelbottom=False)
    draw_legend(fig, ax, leg, A)
    _label_nodes(ax, rows, dates, ys, ys, A, 8)
    titled(fig, A, "Âge des ASN et risque", f"{len(rows)} AS")
    stamp(fig, A)
    return fig


@viz("asn-rpki", ["asns"], "Risque", "Couverture RPKI : barres valid/invalid/unknown par AS + anneau global", lambda g: g.add_argument("--rpki-sort", default="invalid", choices=["invalid", "total", "valid_pct"]))
def v_asn_rpki(ds: Dataset, A: Any):
    rows = [r for r in ds.asns if r["rpki_total"] > 0]
    if not rows:
        raise NoData("aucune donnée RPKI (lancez explore sans --skip-rpki, format JSON)")
    s = opt(A, "rpki_sort", "invalid")
    key = {"invalid": lambda r: (-r["rpki_invalid"], -r["rpki_total"]), "total": lambda r: -r["rpki_total"], "valid_pct": lambda r: r["rpki_valid_pct"]}[s]
    rows.sort(key=key)
    rows = rows[: opt(A, "top", 30)]
    fig = plt.figure(figsize=size_in(A, 12, 0.3 * len(rows) + 2.5), layout="constrained")
    gs = fig.add_gridspec(1, 2, width_ratios=[3, 1])
    ax, ad = fig.add_subplot(gs[0]), fig.add_subplot(gs[1])
    y = np.arange(len(rows))
    v = np.array([r["rpki_valid"] for r in rows])
    i_ = np.array([r["rpki_invalid"] for r in rows])
    u = np.array([r["rpki_unknown"] for r in rows])
    ax.barh(y, v, color="#4ade80", label="valid")
    ax.barh(y, u, left=v, color="#7a7a7a", label="sans ROA (unknown)")
    ax.barh(y, i_, left=v + u, color="#ef4444", label="invalid")
    ax.set_yticks(y)
    ax.set_yticklabels([f"AS{r['asn']} {(r['name'] or '')[:20]}" for r in rows], fontsize=7)
    ax.invert_yaxis()
    ax.set_xlabel("préfixes échantillonnés")
    ax.legend(fontsize=7, loc="lower right")
    allr = [sum(r["rpki_valid"] for r in ds.asns), sum(r["rpki_unknown"] for r in ds.asns), sum(r["rpki_invalid"] for r in ds.asns)]
    ad.pie(allr, colors=["#4ade80", "#7a7a7a", "#ef4444"], wedgeprops=dict(width=0.38, edgecolor=THEME["bg"]), startangle=90, autopct=lambda p: f"{p:.0f}%" if p > 3 else "", textprops={"fontsize": 7, "color": THEME["fg"]})
    ad.set_title("tous AS", fontsize=8)
    titled(fig, A, "Validation RPKI des préfixes", f"{len(rows)} AS affichés · tri : {s}")
    stamp(fig, A)
    return fig


def _a_risk(g: argparse.ArgumentParser) -> None:
    g.add_argument("--min-points", type=int, default=1, help="ignore les facteurs de moins de N points (en valeur absolue)")


@viz("asn-risk", ["asns"], "Risque", "Décomposition du score de risque facteur par facteur (barres empilées) + fréquence des facteurs", _a_risk)
def v_asn_risk(ds: Dataset, A: Any):
    rows = [r for r in select_asns(ds, A, 25) if r["factors"]]
    if not rows:
        raise NoData("aucun facteur de risque (explore JSON requis)")
    def short(l: str) -> str:
        l = re.sub(r"\d+", "N", l)
        return re.sub(r"\(.*?\)", "", l).strip()[:34]
    labels: List[str] = []
    for r in rows:
        for p, l in r["factors"]:
            if abs(p) >= opt(A, "min_points", 1) and short(l) not in labels:
                labels.append(short(l))
    pal = palette(A, len(labels))
    cmap_c = {l: pal[i % len(pal)] for i, l in enumerate(labels)}
    fig = plt.figure(figsize=size_in(A, 13, 0.34 * len(rows) + 3), layout="constrained")
    gs = fig.add_gridspec(1, 2, width_ratios=[3, 1.2])
    ax, af = fig.add_subplot(gs[0]), fig.add_subplot(gs[1])
    y = np.arange(len(rows))
    for i, r in enumerate(rows):
        pos = neg = 0.0
        for p, l in r["factors"]:
            if abs(p) < opt(A, "min_points", 1):
                continue
            sl = short(l)
            if p >= 0:
                ax.barh(i, p, left=pos, color=cmap_c[sl], edgecolor=THEME["bg"], lw=0.4)
                pos += p
            else:
                ax.barh(i, p, left=neg, color=cmap_c[sl], edgecolor=THEME["bg"], lw=0.4, hatch="//", alpha=0.7)
                neg += p
    ax.axvline(0, color=THEME["fg"], lw=0.6)
    ax.set_yticks(y)
    ax.set_yticklabels([f"AS{r['asn']} {(r['name'] or '')[:18]}" for r in rows], fontsize=7)
    ax.invert_yaxis()
    ax.set_xlabel("points (hachuré = facteur atténuant)")
    cnt = Counter(short(l) for r in select_asns(ds, A, 0) for p, l in r["factors"])
    top = cnt.most_common(14)
    af.barh(range(len(top)), [c for _, c in top], color=[cmap_c.get(l, THEME["muted"]) for l, _ in top])
    af.set_yticks(range(len(top)))
    af.set_yticklabels([l for l, _ in top], fontsize=6.5)
    af.invert_yaxis()
    af.set_xlabel("nb d'AS concernés")
    titled(fig, A, "Pourquoi ce score ? Décomposition des facteurs de risque", f"{len(rows)} AS les plus risqués")
    stamp(fig, A)
    return fig


def _a_dist(g: argparse.ArgumentParser) -> None:
    g.add_argument("--field", default="risk_score")
    g.add_argument("--group-by", default="risk_level")
    g.add_argument("--min-group", type=int, default=3)
    g.add_argument("--bins", type=int, default=30)
    g.add_argument("--log-x", action="store_true")


@viz("asn-dist", ["asns"], "Risque", "Distribution d'un champ par groupe : histogramme + ECDF + violons", _a_dist)
def v_asn_dist(ds: Dataset, A: Any):
    rows = select_asns(ds, A, 0)
    f, gb = opt(A, "field", "risk_score"), opt(A, "group_by", "risk_level")
    grp: Dict[str, List[float]] = defaultdict(list)
    for r in rows:
        v = _num(r.get(f))
        if np.isfinite(v) and (not opt(A, "log_x", False) or v > 0):
            grp[str(attr(r, gb))].append(v)
    grp = {k: v for k, v in grp.items() if len(v) >= opt(A, "min_group", 3)}
    if not grp:
        raise NoData("pas de groupe assez grand")
    names = sorted(grp, key=lambda k: (RISK_ORDER.index(k) if gb == "risk_level" and k in RISK_ORDER else -len(grp[k])))[:12]
    fig = plt.figure(figsize=size_in(A, 14, 5.2), layout="constrained")
    a1, a2, a3 = fig.subplots(1, 3)
    pal = palette(A, len(names))
    allv = np.concatenate([grp[k] for k in names])
    bins = np.logspace(np.log10(allv.min()), np.log10(allv.max()), opt(A, "bins", 30)) if opt(A, "log_x", False) else np.linspace(allv.min(), allv.max(), opt(A, "bins", 30))
    for i, k in enumerate(names):
        c = fixed_color(gb, k) or pal[i]
        a1.hist(grp[k], bins=bins, histtype="stepfilled", alpha=0.35, color=c, label=f"{k} ({len(grp[k])})")
        a1.hist(grp[k], bins=bins, histtype="step", color=c, lw=1.2)
        v = np.sort(grp[k])
        a2.step(v, np.arange(1, len(v) + 1) / len(v), color=c, lw=1.6, where="post")
    if opt(A, "log_x", False):
        a1.set_xscale("log")
        a2.set_xscale("log")
    a1.legend(fontsize=7)
    a1.set_xlabel(flabel(f))
    a1.set_ylabel("nb d'AS")
    a2.set_xlabel(flabel(f))
    a2.set_ylabel("ECDF")
    vp = a3.violinplot([grp[k] for k in names], showmedians=True, showextrema=False)
    for i, b in enumerate(vp["bodies"]):
        b.set_facecolor(fixed_color(gb, names[i]) or pal[i])
        b.set_alpha(0.65)
    vp["cmedians"].set_color(THEME["fg"])
    a3.set_xticks(range(1, len(names) + 1))
    a3.set_xticklabels(names, rotation=30, ha="right", fontsize=7)
    if opt(A, "log_x", False):
        a3.set_yscale("log")
    titled(fig, A, f"Distribution de {flabel(f)}", f"par {gb}")
    stamp(fig, A)
    return fig


# ── 8. GÉOGRAPHIE ────────────────────────────────────────────────────────
def _country_stats(ds: Dataset) -> Dict[str, Dict[str, float]]:
    st: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
    idx = ds.asn_index()
    for r in ds.asns:
        c = r["country"]
        if not c:
            continue
        s = st[c]
        s["count"] += 1
        s["risk_sum"] += r["risk_score"]
        s["risk_max"] = max(s["risk_max"], r["risk_score"])
        s["cone_sum"] += r["cone_asns"]
        s["customers"] += r["customers"]
        s["bad"] += r["risk_score"] >= 35
    for a in ds.alerts:
        ccs = set(a["countries"])
        if a["hijacker_cc"]:
            ccs.add(a["hijacker_cc"])
        for n in a["asns"]:
            if n in idx and idx[n]["country"]:
                ccs.add(idx[n]["country"])
        for c in ccs:
            st[c]["alerts"] += 1
            st[c]["sev_max"] = max(st[c]["sev_max"], a["sev"])
    for c, s in st.items():
        s["risk_mean"] = s["risk_sum"] / s["count"] if s["count"] else 0
    return st


def _slerp(lat1: float, lon1: float, lat2: float, lon2: float, n: int = 40) -> Tuple[np.ndarray, np.ndarray]:
    p1, p2 = np.radians([lat1, lon1]), np.radians([lat2, lon2])
    v1 = np.array([math.cos(p1[0]) * math.cos(p1[1]), math.cos(p1[0]) * math.sin(p1[1]), math.sin(p1[0])])
    v2 = np.array([math.cos(p2[0]) * math.cos(p2[1]), math.cos(p2[0]) * math.sin(p2[1]), math.sin(p2[0])])
    om = math.acos(max(-1, min(1, float(v1 @ v2))))
    if om < 1e-6:
        return np.array([lat1, lat2]), np.array([lon1, lon2])
    t = np.linspace(0, 1, n)[:, None]
    v = (np.sin((1 - t) * om) * v1 + np.sin(t * om) * v2) / math.sin(om)
    return np.degrees(np.arcsin(np.clip(v[:, 2], -1, 1))), np.degrees(np.arctan2(v[:, 1], v[:, 0]))


def _a_map(g: argparse.ArgumentParser) -> None:
    g.add_argument("--projection", default="hammer", choices=["equirect", "mollweide", "hammer", "aitoff", "lambert"])
    g.add_argument("--metric", default="count", choices=["count", "risk_mean", "risk_max", "cone_sum", "alerts", "customers", "bad"], help="taille des bulles")
    g.add_argument("--color-metric", default="risk_mean", choices=["count", "risk_mean", "risk_max", "cone_sum", "alerts", "customers", "bad", "sev_max"])
    g.add_argument("--size-min", type=float, default=15)
    g.add_argument("--size-max", type=float, default=1600)
    g.add_argument("--arcs", action="store_true", help="arcs hijacker → victime issus des alertes")
    g.add_argument("--arc-alpha", type=float, default=0.55)


@viz("world-map", ["asns|alerts"], "Géographie", "Carte du monde en bulles par pays (centroïdes), projections, arcs hijacker→victime", _a_map)
def v_world_map(ds: Dataset, A: Any):
    st = _country_stats(ds)
    st = {c: s for c, s in st.items() if c in COUNTRY}
    if not st:
        raise NoData("aucun pays connu")
    proj = opt(A, "projection", "hammer")
    fig = plt.figure(figsize=size_in(A, 13, 7), layout="constrained")
    rad = proj != "equirect"
    ax = fig.add_subplot(projection=proj if rad else None)
    cs = list(st)
    lat = np.array([COUNTRY[c][0] for c in cs])
    lon = np.array([COUNTRY[c][1] for c in cs])
    conv = (lambda a: np.radians(a)) if rad else (lambda a: a)
    mv = np.array([st[c][opt(A, "metric", "count")] for c in cs])
    cv = [st[c][opt(A, "color_metric", "risk_mean")] for c in cs]
    cols, leg = colorize(cv, A, "risk_score", log=False)
    sizes = scale_sizes(mv, opt(A, "size_min", 15), opt(A, "size_max", 1600), False)
    if opt(A, "arcs", False):
        idx = ds.asn_index()
        pal = palette(A, 5)
        for a in ds.alerts:
            hj = a["hijacker_cc"] or next((idx[n]["country"] for n, r in a["roles"] if r in ("hijacker", "leaker") and n in idx), "")
            vic = list(a["countries"]) + [idx[n]["country"] for n, r in a["roles"] if r in ("victim", "origin") and n in idx]
            for v in {x for x in vic if x}:
                if hj in COUNTRY and v in COUNTRY and hj != v:
                    la, lo = _slerp(COUNTRY[hj][0], COUNTRY[hj][1], COUNTRY[v][0], COUNTRY[v][1])
                    brk = np.nonzero(np.abs(np.diff(lo)) > 180)[0] + 1
                    for la_s, lo_s in zip(np.split(la, brk), np.split(lo, brk)):
                        if len(la_s) > 1:
                            ax.plot(conv(lo_s), conv(la_s), color=SEV_COL[a["severity"]], alpha=opt(A, "arc_alpha", 0.55), lw=0.9, zorder=2)
    o = np.argsort(-sizes)
    ax.scatter(conv(lon[o]), conv(lat[o]), s=sizes[o], c=cols[o], alpha=opt(A, "alpha", 0.8), edgecolors=THEME["bg"], linewidths=0.5, zorder=3)
    for i in np.argsort(-mv)[: opt(A, "label_top", 14)]:
        t = ax.annotate(cs[i], (conv(lon[i]), conv(lat[i])), xytext=(0, 0), textcoords="offset points", fontsize=7, ha="center", va="center", color=THEME["fg"], zorder=4)
        halo(t, A)
    ax.grid(True, alpha=0.4)
    if not rad:
        ax.set_xlim(-180, 180)
        ax.set_ylim(-60, 85)
        ax.set_xlabel("longitude")
        ax.set_ylabel("latitude")
        ax.set_aspect("equal")
    else:
        ax.tick_params(labelleft=False, labelbottom=False)
    if leg and not opt(A, "no_legend", False):
        sm = leg[1]
        sm.set_norm(Normalize(min(cv), max(cv) if max(cv) > min(cv) else min(cv) + 1))
        cb = fig.colorbar(sm, ax=ax, shrink=0.5, pad=0.02)
        cb.set_label(opt(A, "color_metric", "risk_mean"), color=THEME["fg"])
    titled(fig, A, "Carte des AS et alertes", f"bulle = {opt(A, 'metric', 'count')} · couleur = {opt(A, 'color_metric', 'risk_mean')} · {len(st)} pays · projection {proj}")
    stamp(fig, A)
    return fig


def _a_cbar(g: argparse.ArgumentParser) -> None:
    g.add_argument("--metric", default="count", choices=["count", "alerts", "risk_mean", "cone_sum", "customers"])
    g.add_argument("--stack", default="risk_level", choices=["risk_level", "class", "severity", "none"])
    g.add_argument("--vertical", action="store_true")


@viz("country-bars", ["asns|alerts"], "Géographie", "Barres par pays empilées par niveau de risque / classe / sévérité d'alerte", _a_cbar)
def v_country_bars(ds: Dataset, A: Any):
    stack = opt(A, "stack", "risk_level")
    data: Dict[str, Counter] = defaultdict(Counter)
    if stack == "severity" or (not ds.asns and ds.alerts):
        idx = ds.asn_index()
        for a in ds.alerts:
            ccs = set(a["countries"]) | ({a["hijacker_cc"]} if a["hijacker_cc"] else set()) | {idx[n]["country"] for n in a["asns"] if n in idx and idx[n]["country"]}
            for c in ccs:
                data[c][a["severity"]] += 1
        stack = "severity"
    else:
        for r in ds.asns:
            if r["country"]:
                data[r["country"]][str(attr(r, stack)) if stack != "none" else "AS"] += 1
    if not data:
        raise NoData("aucune donnée par pays")
    top = sorted(data, key=lambda c: -sum(data[c].values()))[: opt(A, "top", 25)]
    cats = SEV_NAMES if stack == "severity" else sorted({k for c in top for k in data[c]}, key=lambda k: RISK_ORDER.index(k) if stack == "risk_level" and k in RISK_ORDER else k)
    pal = palette(A, len(cats))
    fig, ax = fig_ax(A, 10, 0.3 * len(top) + 2.5 if not opt(A, "vertical", False) else 8)
    pos = np.arange(len(top))
    left = np.zeros(len(top))
    for i, k in enumerate(cats):
        v = np.array([data[c].get(k, 0) for c in top], float)
        col = fixed_color("severity" if stack == "severity" else stack, k) or pal[i % len(pal)]
        if opt(A, "vertical", False):
            ax.bar(pos, v, bottom=left, color=col, label=k, edgecolor=THEME["bg"], lw=0.4)
        else:
            ax.barh(pos, v, left=left, color=col, label=k, edgecolor=THEME["bg"], lw=0.4)
        left += v
    if opt(A, "vertical", False):
        ax.set_xticks(pos)
        ax.set_xticklabels(top)
    else:
        ax.set_yticks(pos)
        ax.set_yticklabels(top)
        ax.invert_yaxis()
    if not opt(A, "no_legend", False):
        ax.legend(fontsize=7, title=stack)
    titled(fig, A, "Répartition par pays", f"top {len(top)} · empilement = {stack}")
    stamp(fig, A)
    return fig


# ═══════════════════════════════════════════════════════════════════════════
# VISUALISATIONS — ALERTES, INCIDENTS, GRAPHES, SÉRIES, DNS, HILBERT, FLUX
# ═══════════════════════════════════════════════════════════════════════════
import matplotlib.dates as mdates  # noqa: E402


def dts(ts: Iterable[float]) -> List[datetime]:
    return [datetime.fromtimestamp(float(t), tz=timezone.utc) for t in ts]


def time_axis(ax: Any, which: str = "x") -> None:
    loc = mdates.AutoDateLocator(minticks=4, maxticks=9)
    f = mdates.ConciseDateFormatter(loc)
    (ax.xaxis if which == "x" else ax.yaxis).set_major_locator(loc)
    (ax.xaxis if which == "x" else ax.yaxis).set_major_formatter(f)


def alert_attr(a: Dict[str, Any], key: str) -> str:
    if key in ("kind", "category", "severity"):
        return str(a[key])
    if key == "source":
        return str(a["sources"][0]) if a["sources"] else "?"
    if key == "country":
        return (a["countries"] or [a["hijacker_cc"] or "?"])[0]
    if key == "asn":
        return f"AS{sorted(a['asns'])[0]}" if a["asns"] else "—"
    if key == "prefix":
        return a["prefixes"][0] if a["prefixes"] else "—"
    if key == "domain":
        return a["domains"][0] if a["domains"] else "—"
    if key == "conf":
        return "<50 %" if a["conf"] < 0.5 else "50-80 %" if a["conf"] < 0.8 else "≥ 80 %"
    if key == "hour":
        return f"{datetime.fromtimestamp(a['ts'], tz=timezone.utc).hour:02d}h"
    if key == "day":
        return fmt_ts(a["ts"], "%Y-%m-%d")
    if key == "role":
        return a["roles"][0][1] if a["roles"] else "—"
    return "?"


ALERT_KEYS = ["kind", "category", "severity", "source", "country", "asn", "prefix", "domain", "conf", "hour", "day", "role"]


def _need_alerts(ds: Dataset) -> List[Dict[str, Any]]:
    if not ds.alerts:
        raise NoData("aucune alerte (fournissez alerts.jsonl ou .sentinel.sqlite)")
    return ds.alerts


def _akey_color(key: str, labels: List[str], A: Any) -> Dict[str, str]:
    pal = palette(A, len(labels))
    return {l: fixed_color("severity" if key == "severity" else key, l) or pal[i % len(pal)] for i, l in enumerate(labels)}


# ── timeline en couloirs ─────────────────────────────────────────────────
def _a_tl(g: argparse.ArgumentParser) -> None:
    g.add_argument("--lane", default="kind", choices=ALERT_KEYS, help="critère des couloirs")
    g.add_argument("--color-by", default="severity", choices=ALERT_KEYS)
    g.add_argument("--marker-size", default="confidence", choices=["confidence", "count", "fixed"])
    g.add_argument("--spans", action="store_true", help="trace la durée (ts→ts_last) des alertes")
    g.add_argument("--max-lanes", type=int, default=24)
    g.add_argument("--connect", action="store_true", help="relie les alertes d'un même couloir")


@viz("alert-timeline", ["alerts"], "Alertes", "Timeline en couloirs (par type, pays, ASN, source…) colorée par sévérité", _a_tl)
def v_alert_timeline(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    lane = opt(A, "lane", "kind")
    cnt = Counter(alert_attr(a, lane) for a in al)
    lanes = [k for k, _ in cnt.most_common(opt(A, "max_lanes", 24))]
    ypos = {k: i for i, k in enumerate(lanes)}
    ck = opt(A, "color_by", "severity")
    clabs = sorted({alert_attr(a, ck) for a in al}, key=lambda k: SEV_NAMES.index(k) if ck == "severity" and k in SEV_NAMES else k)
    cmap_c = _akey_color(ck, clabs, A)
    fig, ax = fig_ax(A, 13, 0.3 * len(lanes) + 3.5)
    xs, ys, ss, cs = [], [], [], []
    for a in al:
        k = alert_attr(a, lane)
        if k not in ypos:
            continue
        xs.append(a["ts"])
        ys.append(ypos[k])
        ms = opt(A, "marker_size", "confidence")
        ss.append(20 + 160 * a["conf"] if ms == "confidence" else 20 + 25 * math.log1p(a["count"]) * 3 if ms == "count" else 50)
        cs.append(cmap_c[alert_attr(a, ck)])
        if opt(A, "spans", False) and a["ts_last"] > a["ts"]:
            ax.plot(dts([a["ts"], a["ts_last"]]), [ypos[k]] * 2, color=cmap_c[alert_attr(a, ck)], lw=3, alpha=0.5, solid_capstyle="round")
    if opt(A, "connect", False):
        for k, y in ypos.items():
            t = sorted(a["ts"] for a in al if alert_attr(a, lane) == k)
            if len(t) > 1:
                ax.plot(dts(t), [y] * len(t), color=THEME["grid"], lw=0.8, zorder=0)
    ax.scatter(dts(xs), ys, s=ss, c=cs, alpha=opt(A, "alpha", 0.85), edgecolors=THEME["bg"], linewidths=0.4, zorder=3)
    ax.set_yticks(range(len(lanes)))
    ax.set_yticklabels([f"{l}  ({cnt[l]})" for l in lanes], fontsize=7)
    ax.invert_yaxis()
    time_axis(ax)
    ax.grid(axis="x", alpha=0.3)
    ax.grid(axis="y", alpha=0.2)
    if not opt(A, "no_legend", False):
        ax.legend(handles=[Line2D([], [], marker="o", ls="", color=cmap_c[l], label=l) for l in clabs], title=ck, fontsize=7, loc="upper left", ncol=min(5, len(clabs)), bbox_to_anchor=(0, 1.08))
    titled(fig, A, "Chronologie des alertes", f"{len(al)} alertes · couloirs = {lane}")
    stamp(fig, A)
    return fig


# ── empilé / stream ──────────────────────────────────────────────────────
def _a_stack(g: argparse.ArgumentParser) -> None:
    g.add_argument("--stack-by", default="severity", choices=["severity", "category", "kind", "source", "country", "asn"])
    g.add_argument("--bin", default="auto", help="largeur de classe : 10m, 1h, 1d… (auto)")
    g.add_argument("--style", default="area", choices=["area", "bars", "stream", "line", "step"])
    g.add_argument("--cumulative", action="store_true")
    g.add_argument("--max-groups", type=int, default=10)
    g.add_argument("--normalize-stack", action="store_true", help="parts relatives (100 %%)")


@viz("alert-stack", ["alerts"], "Alertes", "Volume d'alertes dans le temps : aires empilées, barres, streamgraph, lignes, cumul", _a_stack)
def v_alert_stack(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    sb = opt(A, "stack_by", "severity")
    t0, t1 = min(a["ts"] for a in al), max(a["ts"] for a in al)
    span = max(t1 - t0, 60)
    b = opt(A, "bin", "auto")
    binw = span / 60 if b == "auto" else parse_dur(b)
    binw = max(binw, 60)
    t0 = math.floor(t0 / binw) * binw
    edges = np.arange(t0, t1 + 2 * binw, binw)
    cnt = Counter(alert_attr(a, sb) for a in al)
    labs = [k for k, _ in cnt.most_common(opt(A, "max_groups", 10))]
    if sb == "severity":
        labs = [s for s in SEV_NAMES if s in cnt]
    cmap_c = _akey_color(sb, labs, A)
    Y = np.zeros((len(labs), len(edges) - 1))
    for i, l in enumerate(labs):
        Y[i] = np.histogram([a["ts"] for a in al if alert_attr(a, sb) == l], bins=edges)[0]
    if opt(A, "normalize_stack", False):
        Y = Y / np.maximum(Y.sum(0), 1)
    if opt(A, "cumulative", False):
        Y = np.cumsum(Y, axis=1)
    x = dts((edges[:-1] + edges[1:]) / 2)
    fig, ax = fig_ax(A, 13, 6)
    st = opt(A, "style", "area")
    cols = [cmap_c[l] for l in labs]
    if st in ("area", "stream"):
        ax.stackplot(x, Y, colors=cols, labels=labs, alpha=opt(A, "alpha", 0.9), baseline="wiggle" if st == "stream" else "zero")
    elif st == "bars":
        bottom = np.zeros(Y.shape[1])
        w = (mdates.date2num(x[1]) - mdates.date2num(x[0])) * 0.95 if len(x) > 1 else 0.01
        for l, y, c in zip(labs, Y, cols):
            ax.bar(x, y, width=w, bottom=bottom, color=c, label=l)
            bottom += y
    else:
        for l, y, c in zip(labs, Y, cols):
            ax.plot(x, y, color=c, label=l, lw=1.6, drawstyle="steps-mid" if st == "step" else "default")
    time_axis(ax)
    ax.set_ylabel("alertes / classe" if not opt(A, "cumulative", False) else "cumul")
    if not opt(A, "no_legend", False):
        ax.legend(fontsize=7, ncol=min(len(labs), 5), loc="upper left")
    titled(fig, A, "Volume d'alertes", f"{len(al)} alertes · classes de {int(binw)} s · empilement = {sb}")
    stamp(fig, A)
    return fig


# ── heatmaps temporelles ─────────────────────────────────────────────────
def _a_ah(g: argparse.ArgumentParser) -> None:
    g.add_argument("--mode", default="kind-time", choices=["kind-time", "hour-dow", "day-hour", "calendar", "country-time", "asn-time"])
    g.add_argument("--bins", type=int, default=48, help="nb de colonnes temporelles")
    g.add_argument("--linear", action="store_true", help="couleur linéaire (défaut : log)")
    g.add_argument("--max-rows", type=int, default=25)


@viz("alert-heatmap", ["alerts"], "Alertes", "Heatmaps : type×temps, heure×jour de semaine, jour×heure, calendrier façon GitHub", _a_ah)
def v_alert_heatmap(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    mode = opt(A, "mode", "kind-time")
    norm = Normalize() if opt(A, "linear", False) else LogNorm(vmin=1)
    cm = get_cmap(A, "magma")
    fig, ax = fig_ax(A, 13, 7)
    if mode in ("kind-time", "country-time", "asn-time"):
        key = {"kind-time": "kind", "country-time": "country", "asn-time": "asn"}[mode]
        cnt = Counter(alert_attr(a, key) for a in al)
        rows = [k for k, _ in cnt.most_common(opt(A, "max_rows", 25))]
        t0, t1 = min(a["ts"] for a in al), max(a["ts"] for a in al) + 1
        edges = np.linspace(t0, t1, opt(A, "bins", 48) + 1)
        M = np.array([np.histogram([a["ts"] for a in al if alert_attr(a, key) == r], bins=edges)[0] for r in rows], float)
        M = np.where(M == 0, np.nan, M) if isinstance(norm, LogNorm) else M
        xe = mdates.date2num(dts(edges))
        im = ax.pcolormesh(xe, np.arange(len(rows) + 1), M, cmap=cm, norm=norm)
        ax.set_yticks(np.arange(len(rows)) + 0.5)
        ax.set_yticklabels(rows, fontsize=7)
        ax.invert_yaxis()
        ax.xaxis_date()
        time_axis(ax)
    elif mode in ("hour-dow", "day-hour"):
        if mode == "hour-dow":
            M = np.zeros((7, 24))
            for a in al:
                d = datetime.fromtimestamp(a["ts"], tz=timezone.utc)
                M[d.weekday(), d.hour] += 1
            ylab = ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"]
        else:
            days = sorted({fmt_ts(a["ts"], "%Y-%m-%d") for a in al})[-opt(A, "max_rows", 40):]
            M = np.zeros((len(days), 24))
            di = {d: i for i, d in enumerate(days)}
            for a in al:
                k = fmt_ts(a["ts"], "%Y-%m-%d")
                if k in di:
                    M[di[k], datetime.fromtimestamp(a["ts"], tz=timezone.utc).hour] += 1
            ylab = days
        Mp = np.where(M == 0, np.nan, M) if isinstance(norm, LogNorm) else M
        im = ax.pcolormesh(np.arange(25), np.arange(len(ylab) + 1), Mp, cmap=cm, norm=norm)
        ax.set_xticks(np.arange(24) + 0.5)
        ax.set_xticklabels([f"{h:02d}" for h in range(24)], fontsize=7)
        ax.set_yticks(np.arange(len(ylab)) + 0.5)
        ax.set_yticklabels(ylab, fontsize=7)
        ax.invert_yaxis()
        ax.set_xlabel("heure UTC")
    else:  # calendrier
        days = Counter(fmt_ts(a["ts"], "%Y-%m-%d") for a in al)
        d0 = datetime.strptime(min(days), "%Y-%m-%d").date()
        d1 = datetime.strptime(max(days), "%Y-%m-%d").date()
        d0 -= timedelta(days=d0.weekday())
        nweeks = (d1 - d0).days // 7 + 1
        M = np.full((7, nweeks), np.nan)
        for k, v in days.items():
            d = datetime.strptime(k, "%Y-%m-%d").date()
            M[d.weekday(), (d - d0).days // 7] = v
        im = ax.pcolormesh(np.arange(nweeks + 1), np.arange(8), M, cmap=cm, norm=norm, edgecolors=THEME["bg"], linewidth=2)
        ax.set_yticks(np.arange(7) + 0.5)
        ax.set_yticklabels(["lun", "mar", "mer", "jeu", "ven", "sam", "dim"], fontsize=7)
        ax.invert_yaxis()
        ax.set_xticks(np.arange(0, nweeks, max(1, nweeks // 12)) + 0.5)
        ax.set_xticklabels([(d0 + timedelta(weeks=int(i))).strftime("%d %b") for i in np.arange(0, nweeks, max(1, nweeks // 12))], fontsize=7)
        ax.set_aspect("equal")
    ax.grid(False)
    for s in ax.spines.values():
        s.set_visible(False)
    if not opt(A, "no_legend", False):
        fig.colorbar(im, ax=ax, shrink=0.6, label="alertes")
    titled(fig, A, "Intensité des alertes", f"mode {mode} · {len(al)} alertes")
    stamp(fig, A)
    return fig


# ── sankey / alluvial ────────────────────────────────────────────────────
def _a_sk(g: argparse.ArgumentParser) -> None:
    g.add_argument("--flow", default="category,kind,severity", help=f"colonnes (CSV, 2 à 5) parmi : {','.join(ALERT_KEYS)}")
    g.add_argument("--weight", default="alerts", choices=["alerts", "count", "confidence"])
    g.add_argument("--color-col", type=int, default=0, help="index de la colonne qui colore les flux")
    g.add_argument("--top-per-col", type=int, default=12)


@viz("alert-sankey", ["alerts"], "Alertes", "Diagramme alluvial/Sankey entre colonnes (catégorie → type → sévérité → pays → ASN…)", _a_sk)
def v_alert_sankey(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    keys = csv_list(opt(A, "flow", "category,kind,severity"))
    if len(keys) < 2:
        raise NoData("--flow demande au moins 2 colonnes")
    cols = [[alert_attr(a, k) for a in al] for k in keys]
    wk = opt(A, "weight", "alerts")
    w = np.array([1.0 if wk == "alerts" else float(a["count"]) if wk == "count" else a["conf"] for a in al])
    fig, ax = fig_ax(A, 13, 8)
    alluvial(ax, cols, w, A, keys, min(opt(A, "color_col", 0), len(keys) - 1), opt(A, "top_per_col", 12))
    titled(fig, A, "Flux d'alertes", " → ".join(keys) + f" · poids = {wk}")
    stamp(fig, A)
    return fig


# ── chord ────────────────────────────────────────────────────────────────
def _a_chord(g: argparse.ArgumentParser) -> None:
    g.add_argument("--nodes", default="asn", choices=["asn", "country", "kind"], help="type de nœuds du diagramme")
    g.add_argument("--max-nodes", type=int, default=16)
    g.add_argument("--include-paths", action="store_true", help="ajoute les adjacences des chemins AS")
    g.add_argument("--gap", type=float, default=2.5)


@viz("alert-chord", ["alerts"], "Alertes", "Diagramme en cordes : qui détourne/fuit vers qui (AS ou pays), co-occurrences sinon", _a_chord)
def v_alert_chord(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    nk = opt(A, "nodes", "asn")
    idx = ds.asn_index()
    pairs: Counter = Counter()

    def cc_of(n: int) -> str:
        return idx[n]["country"] if n in idx and idx[n]["country"] else ""
    for a in al:
        hj = [n for n, r in a["roles"] if r in ("hijacker", "leaker")]
        vc = [n for n, r in a["roles"] if r in ("victim", "origin")]
        if nk == "asn":
            for h in hj:
                for v in vc:
                    pairs[(f"AS{h}", f"AS{v}")] += 1
            if not hj and len(a["asns"]) > 1:
                s = sorted(a["asns"])
                for x, y in zip(s, s[1:]):
                    pairs[(f"AS{x}", f"AS{y}")] += 1
            if opt(A, "include_paths", False):
                for p in a["paths"]:
                    for x, y in zip(p, p[1:]):
                        pairs[(f"AS{x}", f"AS{y}")] += 1
        elif nk == "country":
            src = [a["hijacker_cc"]] if a["hijacker_cc"] else [cc_of(n) for n in hj]
            dst = list(a["countries"]) + [cc_of(n) for n in vc]
            for s_ in {x for x in src if x}:
                for d_ in {x for x in dst if x}:
                    if s_ != d_:
                        pairs[(s_, d_)] += 1
            if not src:
                ccs = sorted({c for c in a["countries"] + [cc_of(n) for n in a["asns"]] if c})
                for x, y in zip(ccs, ccs[1:]):
                    pairs[(x, y)] += 1
        else:
            pairs[(a["category"], a["kind"])] += 1
    if not pairs:
        raise NoData("aucune relation entre entités dans les alertes")
    tot: Counter = Counter()
    for (x, y), v in pairs.items():
        tot[x] += v
        tot[y] += v
    keep = [k for k, _ in tot.most_common(opt(A, "max_nodes", 16))]
    ix = {k: i for i, k in enumerate(keep)}
    M = np.zeros((len(keep), len(keep)))
    for (x, y), v in pairs.items():
        if x in ix and y in ix and x != y:
            M[ix[x], ix[y]] += v
    if M.sum() == 0:
        raise NoData("relations vides après filtrage")
    pal = palette(A, len(keep))
    colors = []
    for i, k in enumerate(keep):
        if nk == "country" and k in COUNTRY:
            colors.append(CONT_COL.get(COUNTRY[k][2], pal[i]))
        else:
            colors.append(pal[i % len(pal)])
    fig, ax = fig_ax(A, 10, 10)
    chord_diagram(ax, keep, M, colors, A, opt(A, "gap", 2.5))
    titled(fig, A, "Diagramme en cordes", f"nœuds = {nk} · {int(M.sum())} relations · sens : source → cible")
    stamp(fig, A)
    return fig


# ── réseau d'entités ─────────────────────────────────────────────────────
def _a_net(g: argparse.ArgumentParser) -> None:
    g.add_argument("--layout", default="spring", choices=["spring", "kamada", "spectral", "circular", "shell", "random", "spiral"])
    g.add_argument("--max-nodes", type=int, default=120)
    g.add_argument("--alert-nodes", action="store_true", help="ajoute un nœud par alerte (graphe biparti)")
    g.add_argument("--edge-color-by", default="severity", choices=["severity", "kind", "uniform"])
    g.add_argument("--edge-alpha", type=float, default=0.45)
    g.add_argument("--spread", type=float, default=1.0)
    g.add_argument("--iterations", type=int, default=200)
    g.add_argument("--size-min", type=float, default=30)
    g.add_argument("--size-max", type=float, default=700)


TOKEN_COL = {"asn": "#3b82f6", "pfx": "#22c55e", "cc": "#f59e0b", "dom": "#ec4899", "alert": "#9ca3af"}


@viz("alert-network", ["alerts"], "Alertes", "Graphe des entités (ASN, préfixes, pays, domaines) reliées par les alertes ; layouts multiples", _a_net)
def v_alert_network(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    cnt: Counter = Counter()
    edges: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for i, a in enumerate(al):
        tk = sorted(alert_tokens(a))
        if opt(A, "alert_nodes", False):
            tk2 = [f"alert:{i}"]
            for t in tk:
                cnt[t] += 1
                e = edges.setdefault((tk2[0], t), {"w": 0, "sev": 0, "kinds": Counter()})
                e["w"] += 1
                e["sev"] = max(e["sev"], a["sev"])
                e["kinds"][a["kind"]] += 1
            cnt[tk2[0]] += 1
        else:
            for t in tk:
                cnt[t] += 1
            for x in range(len(tk)):
                for y in range(x + 1, len(tk)):
                    e = edges.setdefault((tk[x], tk[y]), {"w": 0, "sev": 0, "kinds": Counter()})
                    e["w"] += 1
                    e["sev"] = max(e["sev"], a["sev"])
                    e["kinds"][a["kind"]] += 1
    if not edges:
        raise NoData("aucune co-occurrence d'entités")
    deg: Counter = Counter()
    for (x, y), e in edges.items():
        deg[x] += e["w"]
        deg[y] += e["w"]
    keep = {k for k, _ in deg.most_common(opt(A, "max_nodes", 120))}
    ids = sorted(keep)
    el = [(x, y, e["w"]) for (x, y), e in edges.items() if x in keep and y in keep]
    spread_a = copy.copy(A)
    pos = graph_layout(opt(A, "layout", "spring"), ids, el, A) if opt(A, "layout", "spring") != "spring" else force_layout(ids, el, A, opt(A, "iterations", 200))
    pi = {k: i for i, k in enumerate(ids)}
    fig, ax = fig_ax(A, 12, 9, equal=True)
    ax.axis("off")
    pal = palette(A, 30)
    kinds: Dict[str, str] = {}
    segs, cols, lws = [], [], []
    for (x, y), e in edges.items():
        if x in keep and y in keep:
            segs.append([pos[pi[x]], pos[pi[y]]])
            ec = opt(A, "edge_color_by", "severity")
            if ec == "severity":
                cols.append(SEV_COL[SEV_NAMES[e["sev"]]])
            elif ec == "kind":
                k = e["kinds"].most_common(1)[0][0]
                kinds.setdefault(k, pal[len(kinds) % len(pal)])
                cols.append(kinds[k])
            else:
                cols.append(THEME["muted"])
            lws.append(0.6 + 0.6 * math.log1p(e["w"]))
    ax.add_collection(LineCollection(segs, colors=cols, linewidths=lws, alpha=opt(A, "edge_alpha", 0.45), zorder=1))
    vals = [cnt[k] for k in ids]
    sz = scale_sizes(vals, opt(A, "size_min", 30), opt(A, "size_max", 700), False)
    types = [k.split(":")[0] for k in ids]
    ax.scatter(pos[:, 0], pos[:, 1], s=sz, c=[TOKEN_COL.get(t, "#999") for t in types], edgecolors=THEME["bg"], linewidths=0.6, zorder=3, alpha=0.95)
    for i in np.argsort(-np.array(vals))[: opt(A, "label_top", 25)]:
        if types[i] == "alert":
            continue
        t = ax.annotate(ids[i].split(":", 1)[1] if types[i] != "asn" else "AS" + ids[i].split(":")[1], pos[i], xytext=(4, 4), textcoords="offset points", fontsize=7, color=THEME["fg"])
        halo(t, A)
    ax.autoscale_view()
    if not opt(A, "no_legend", False):
        names = {"asn": "ASN", "pfx": "préfixe", "cc": "pays", "dom": "domaine", "alert": "alerte"}
        ax.legend(handles=[Line2D([], [], marker="o", ls="", color=c, label=names[k]) for k, c in TOKEN_COL.items() if k in set(types)], loc="upper left", fontsize=8, title="entités")
        if opt(A, "edge_color_by", "severity") == "severity":
            ax.add_artist(ax.legend(handles=[Line2D([], [], color=c, lw=2, label=s) for s, c in SEV_COL.items()], loc="lower left", fontsize=7, title="sévérité max"))
    titled(fig, A, "Réseau des entités liées par les alertes", f"{len(ids)} entités · {len(segs)} liens · layout {opt(A, 'layout', 'spring')}")
    stamp(fig, A)
    return fig


# ── chemins BGP en couches ───────────────────────────────────────────────
def _a_paths(g: argparse.ArgumentParser) -> None:
    g.add_argument("--max-paths", type=int, default=60)
    g.add_argument("--direction", default="lr", choices=["lr", "rl"], help="lr : origine à droite")
    g.add_argument("--edge-width", type=float, default=1.2)


@viz("alert-paths", ["alerts"], "BGP", "Chemins AS observés dans les alertes en couches (origine → pairs), hijackers/victimes/fuiteurs surlignés", _a_paths)
def v_alert_paths(ds: Dataset, A: Any):
    al = [a for a in _need_alerts(ds) if a["paths"]][: opt(A, "max_paths", 60)]
    if not al:
        raise NoData("aucune alerte avec chemin (evidence.sample_path)")
    idx = ds.asn_index()
    hops: Dict[int, List[int]] = defaultdict(list)
    E: Dict[Tuple[int, int], Dict[str, Any]] = {}
    role: Dict[int, str] = {}
    prio = {"hijacker": 3, "leaker": 3, "victim": 2, "origin": 1}
    for a in al:
        for n, r in a["roles"]:
            if prio.get(r, 0) > prio.get(role.get(n, ""), 0):
                role[n] = r
        for p in a["paths"]:
            L = len(p)
            for i, n in enumerate(p):
                hops[n].append(L - 1 - i)
            for x, y in zip(p, p[1:]):
                e = E.setdefault((x, y), {"w": 0, "sev": 0})
                e["w"] += 1
                e["sev"] = max(e["sev"], a["sev"])
    layer = {n: int(round(np.mean(v))) for n, v in hops.items()}
    maxl = max(layer.values())
    byl: Dict[int, List[int]] = defaultdict(list)
    for n, l in layer.items():
        byl[l].append(n)
    ypos: Dict[int, float] = {}
    for l in range(maxl + 1):
        for i, n in enumerate(sorted(byl[l])):
            ypos[n] = i - (len(byl[l]) - 1) / 2
    for _ in range(6):  # barycentre
        for l in range(maxl + 1):
            def bary(n: int) -> float:
                nb = [ypos[m] for (x, y_), e in E.items() for m in ((y_,) if x == n else (x,) if y_ == n else ()) if m in ypos]
                return float(np.mean(nb)) if nb else ypos[n]
            order = sorted(byl[l], key=bary)
            for i, n in enumerate(order):
                ypos[n] = i - (len(order) - 1) / 2
    sign = 1 if opt(A, "direction", "lr") == "rl" else -1
    xp = {n: sign * layer[n] for n in layer}
    fig, ax = fig_ax(A, 13, 8)
    ax.axis("off")
    for (x, y), e in E.items():
        ax.add_patch(PathPatch(MPath([(xp[x], ypos[x]), ((xp[x] + xp[y]) / 2, ypos[x]), ((xp[x] + xp[y]) / 2, ypos[y]), (xp[y], ypos[y])], [MPath.MOVETO, MPath.CURVE4, MPath.CURVE4, MPath.CURVE4]),
                               fc="none", ec=SEV_COL[SEV_NAMES[e["sev"]]], lw=opt(A, "edge_width", 1.2) * (1 + 0.5 * math.log1p(e["w"])), alpha=0.6))
    rc = {"hijacker": "#ef4444", "leaker": "#fb923c", "victim": "#4ade80", "origin": "#4ade80"}
    for n in layer:
        c = rc.get(role.get(n, ""), THEME["muted"])
        ax.scatter([xp[n]], [ypos[n]], s=160 if n in TIER1 else 90, c=c, edgecolors=THEME["fg"] if n in TIER1 else THEME["bg"], linewidths=1.6 if n in TIER1 else 0.5, zorder=3)
        nm = idx.get(n, {}).get("name", "")
        t = ax.annotate(f"AS{n}" + (f"\n{nm[:14]}" if nm else ""), (xp[n], ypos[n]), xytext=(0, 9), textcoords="offset points", ha="center", fontsize=6.5, color=THEME["fg"])
        halo(t, A)
    ax.set_xlim(min(xp.values()) - 0.6, max(xp.values()) + 0.6)
    ax.set_ylim(min(ypos.values()) - 1, max(ypos.values()) + 1)
    if not opt(A, "no_legend", False):
        ax.legend(handles=[Line2D([], [], marker="o", ls="", color=c, label=l) for l, c in (("hijacker / fuiteur", "#ef4444"), ("victime / origine", "#4ade80"), ("transit", THEME["muted"]))] +
                  [Line2D([], [], marker="o", ls="", mfc="none", mec=THEME["fg"], label="Tier-1")], loc="upper left", fontsize=7)
    titled(fig, A, "Chemins AS des alertes", f"{len(al)} alertes · colonnes = distance à l'origine · couleur de lien = sévérité")
    stamp(fig, A)
    return fig


# ── incidents (Gantt) ────────────────────────────────────────────────────
def _a_inc(g: argparse.ArgumentParser) -> None:
    g.add_argument("--window", default="60m", help="écart max entre alertes d'un même incident")
    g.add_argument("--min-sev", default="LOW", choices=SEV_NAMES)
    g.add_argument("--max-incidents", type=int, default=30)
    g.add_argument("--only-multi", action="store_true", help="incidents corroborés (≥ 2 catégories) uniquement")


@viz("alert-incidents", ["alerts"], "Alertes", "Gantt des incidents corrélés (mêmes règles que `report`) avec les alertes en points", _a_inc)
def v_alert_incidents(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    inc = [i for i in correlate_alerts(al, parse_dur(opt(A, "window", "60m"), 3600)) if i["sev"] >= SEV_NAMES.index(opt(A, "min_sev", "LOW"))]
    if opt(A, "only_multi", False):
        inc = [i for i in inc if len(i["cats"]) >= 2]
    inc = inc[: opt(A, "max_incidents", 30)]
    if not inc:
        raise NoData("aucun incident au-dessus du seuil")
    kinds = sorted({a["kind"] for i in inc for a in i["alerts"]})
    pal = palette(A, len(kinds))
    kc = {k: pal[i % len(pal)] for i, k in enumerate(kinds)}
    fig, ax = fig_ax(A, 13, 0.4 * len(inc) + 3)
    span = max(i["last"] for i in inc) - min(i["first"] for i in inc)
    minw = max(span * 0.004, 30)
    for y, i in enumerate(inc):
        ax.barh(y, (max(i["last"] - i["first"], minw)) / 86400, left=mdates.date2num(datetime.fromtimestamp(i["first"], tz=timezone.utc)), height=0.55,
                color=SEV_COL[SEV_NAMES[i["sev"]]], alpha=0.35, edgecolor=SEV_COL[SEV_NAMES[i["sev"]]])
        for a in i["alerts"]:
            ax.scatter([mdates.date2num(datetime.fromtimestamp(a["ts"], tz=timezone.utc))], [y], s=28, c=kc[a["kind"]], edgecolors=THEME["bg"], linewidths=0.3, zorder=3)
    ax.set_yticks(range(len(inc)))
    ax.set_yticklabels([f"[{SEV_NAMES[i['sev']]}] " + ", ".join(sorted(i["tokens"])[:3]) + f"  ({len(i['alerts'])})" for i in inc], fontsize=7)
    ax.invert_yaxis()
    ax.xaxis_date()
    time_axis(ax)
    ax2 = ax.secondary_yaxis("right")
    ax2.set_yticks(range(len(inc)))
    ax2.set_yticklabels([f"{i['conf']:.0%}" for i in inc], fontsize=7)
    ax2.set_ylabel("confiance combinée")
    if not opt(A, "no_legend", False):
        ax.legend(handles=[Line2D([], [], marker="o", ls="", color=c, label=k) for k, c in kc.items()][:18], fontsize=6.5, loc="upper left", ncol=3, bbox_to_anchor=(0, 1.1))
    titled(fig, A, "Incidents corrélés", f"{len(inc)} incidents · {len(al)} alertes · fenêtre {opt(A, 'window', '60m')}")
    stamp(fig, A)
    return fig


# ── confiance, top entités, rose, spirale, treemap ───────────────────────
def _a_conf(g: argparse.ArgumentParser) -> None:
    g.add_argument("--by", default="severity", choices=["severity", "kind", "category", "source", "country"])


@viz("alert-confidence", ["alerts"], "Alertes", "Confiance des alertes par sévérité/type (strip + boîtes)", _a_conf)
def v_alert_conf(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    by = opt(A, "by", "severity")
    grp: Dict[str, List[float]] = defaultdict(list)
    for a in al:
        grp[alert_attr(a, by)].append(a["conf"])
    labs = sorted(grp, key=lambda k: SEV_NAMES.index(k) if by == "severity" and k in SEV_NAMES else -len(grp[k]))[:20]
    cm = _akey_color(by, labs, A)
    fig, ax = fig_ax(A, 11, 6)
    rng = np.random.default_rng(opt(A, "seed", 7))
    for i, l in enumerate(labs):
        v = np.array(grp[l])
        ax.scatter(i + rng.uniform(-0.28, 0.28, len(v)), v, s=14, color=cm[l], alpha=0.6, edgecolors="none")
        if len(v) > 3:
            bp = ax.boxplot([v], positions=[i], widths=0.5, showfliers=False, patch_artist=True)
            for b in bp["boxes"]:
                b.set(facecolor="none", edgecolor=THEME["fg"], lw=1)
            for k in ("whiskers", "caps", "medians"):
                for x in bp[k]:
                    x.set(color=THEME["fg"], lw=1)
    ax.set_xticks(range(len(labs)))
    ax.set_xticklabels([f"{l}\n(n={len(grp[l])})" for l in labs], fontsize=7, rotation=0 if len(labs) < 8 else 40, ha="center" if len(labs) < 8 else "right")
    ax.set_ylabel("confiance")
    ax.set_ylim(0, 1.02)
    titled(fig, A, "Confiance des alertes", f"par {by}")
    stamp(fig, A)
    return fig


def _a_top(g: argparse.ArgumentParser) -> None:
    g.add_argument("--entity", default="asn", choices=["asn", "prefix", "country", "domain", "kind", "source", "role"])
    g.add_argument("--stack-sev", action="store_true", default=True)


@viz("alert-top", ["alerts"], "Alertes", "Top des entités les plus citées (ASN, préfixes, pays, domaines…) empilé par sévérité", _a_top)
def v_alert_top(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    ent = opt(A, "entity", "asn")
    tab: Dict[str, Counter] = defaultdict(Counter)
    for a in al:
        vals = ([f"AS{n}" for n in sorted(a["asns"])] if ent == "asn" else a["prefixes"] if ent == "prefix" else (a["countries"] + ([a["hijacker_cc"]] if a["hijacker_cc"] else [])) if ent == "country"
                else a["domains"] if ent == "domain" else [alert_attr(a, ent)])
        for v in set(vals):
            tab[v][a["severity"]] += 1
    if not tab:
        raise NoData(f"aucune entité '{ent}' dans les alertes")
    top = sorted(tab, key=lambda k: -sum(tab[k].values()))[: opt(A, "top", 25)]
    fig, ax = fig_ax(A, 10, 0.3 * len(top) + 2.5)
    left = np.zeros(len(top))
    for s in SEV_NAMES:
        v = np.array([tab[k].get(s, 0) for k in top], float)
        ax.barh(range(len(top)), v, left=left, color=SEV_COL[s], label=s, edgecolor=THEME["bg"], lw=0.4)
        left += v
    ax.set_yticks(range(len(top)))
    ax.set_yticklabels(top, fontsize=7)
    ax.invert_yaxis()
    ax.set_xlabel("alertes")
    if not opt(A, "no_legend", False):
        ax.legend(fontsize=7, ncol=5, loc="lower right")
    titled(fig, A, f"Entités les plus citées ({ent})", f"{len(al)} alertes")
    stamp(fig, A)
    return fig


def _a_rose(g: argparse.ArgumentParser) -> None:
    g.add_argument("--mode", default="hour", choices=["hour", "dow", "month"])
    g.add_argument("--stack-by", default="severity", choices=["severity", "category", "kind"])


@viz("alert-rose", ["alerts"], "Alertes", "Rose polaire des alertes (heure du jour / jour de semaine / mois) empilée", _a_rose)
def v_alert_rose(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    mode, sb = opt(A, "mode", "hour"), opt(A, "stack_by", "severity")
    nb = {"hour": 24, "dow": 7, "month": 12}[mode]
    def bucket(a: Dict[str, Any]) -> int:
        d = datetime.fromtimestamp(a["ts"], tz=timezone.utc)
        return d.hour if mode == "hour" else d.weekday() if mode == "dow" else d.month - 1
    cnt = Counter(alert_attr(a, sb) for a in al)
    labs = [s for s in SEV_NAMES if s in cnt] if sb == "severity" else [k for k, _ in cnt.most_common(8)]
    cm = _akey_color(sb, labs, A)
    fig, ax = fig_ax(A, 8, 8, polar=True)
    ax.set_theta_zero_location("N")
    ax.set_theta_direction(-1)
    bottom = np.zeros(nb)
    th = np.arange(nb) * 2 * math.pi / nb
    for l in labs:
        v = np.zeros(nb)
        for a in al:
            if alert_attr(a, sb) == l:
                v[bucket(a)] += 1
        ax.bar(th, v, width=2 * math.pi / nb * 0.9, bottom=bottom, color=cm[l], label=l, edgecolor=THEME["bg"], lw=0.3)
        bottom += v
    labels = [f"{h:02d}h" for h in range(24)] if mode == "hour" else ["lun", "mar", "mer", "jeu", "ven", "sam", "dim"] if mode == "dow" else ["jan", "fév", "mar", "avr", "mai", "juin", "juil", "août", "sep", "oct", "nov", "déc"]
    ax.set_xticks(th)
    ax.set_xticklabels(labels, fontsize=7)
    ax.set_yticklabels([])
    if not opt(A, "no_legend", False):
        ax.legend(loc="upper right", bbox_to_anchor=(1.25, 1.05), fontsize=7)
    titled(fig, A, "Rose des alertes", f"mode {mode} (UTC)")
    stamp(fig, A)
    return fig


def _a_spiral(g: argparse.ArgumentParser) -> None:
    g.add_argument("--period", default="1d", help="durée d'un tour de spirale (1d, 12h, 1w…)")
    g.add_argument("--color-by", default="severity", choices=ALERT_KEYS)
    g.add_argument("--marker-size", default="confidence", choices=["confidence", "count", "fixed"])


@viz("alert-spiral", ["alerts"], "Alertes", "Spirale temporelle : 1 tour = 1 jour (ou autre période), rayon = temps écoulé — repère les récurrences", _a_spiral)
def v_alert_spiral(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    per = parse_dur(opt(A, "period", "1d"), 86400)
    t0 = min(a["ts"] for a in al)
    ck = opt(A, "color_by", "severity")
    cm = _akey_color(ck, sorted({alert_attr(a, ck) for a in al}), A)
    fig, ax = fig_ax(A, 9, 9, polar=True)
    ax.set_theta_zero_location("N")
    ax.set_theta_direction(-1)
    th = np.array([((a["ts"] - t0) % per) / per * 2 * math.pi for a in al])
    r = np.array([(a["ts"] - t0) / per for a in al]) + 0.5
    n = opt(A, "marker_size", "confidence")
    sz = [18 + 90 * a["conf"] if n == "confidence" else 18 + 30 * math.log1p(a["count"]) if n == "count" else 40 for a in al]
    tt = np.linspace(0, r.max(), 800)
    ax.plot((tt * 2 * math.pi) % (2 * math.pi * 1000), tt + 0.5, color=THEME["grid"], lw=0.5, zorder=0)
    ax.scatter(th, r, s=sz, c=[cm[alert_attr(a, ck)] for a in al], alpha=0.85, edgecolors=THEME["bg"], linewidths=0.3, zorder=3)
    nt = 24 if per == 86400 else 12
    ax.set_xticks(np.arange(nt) * 2 * math.pi / nt)
    ax.set_xticklabels([f"{int(i * per / 3600 / nt):02d}h" if per <= 86400 else f"{i * 360 // nt}°" for i in range(nt)], fontsize=7)
    ax.set_yticklabels([])
    if not opt(A, "no_legend", False):
        ax.legend(handles=[Line2D([], [], marker="o", ls="", color=c, label=l) for l, c in cm.items()][:14], loc="upper right", bbox_to_anchor=(1.25, 1.05), fontsize=7, title=ck)
    titled(fig, A, "Spirale des alertes", f"1 tour = {opt(A, 'period', '1d')} · départ {fmt_ts(t0)} UTC")
    stamp(fig, A)
    return fig


def _a_atm(g: argparse.ArgumentParser) -> None:
    g.add_argument("--levels", default="category,kind,severity", help=f"hiérarchie (CSV) parmi {','.join(ALERT_KEYS)}")


@viz("alert-treemap", ["alerts"], "Alertes", "Treemap des alertes (catégorie › type › sévérité)", _a_atm)
def v_alert_treemap(ds: Dataset, A: Any):
    al = _need_alerts(ds)
    levels = csv_list(opt(A, "levels", "category,kind,severity"))
    rows = [{**{k: alert_attr(a, k) for k in levels}, "sev": a["sev"], "_n": 1.0} for a in al]
    root = HNode("root")

    def rec(node: HNode, rws: List[Dict[str, Any]], lv: List[str]) -> None:
        grp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in rws:
            grp[r[lv[0]]].append(r)
        for g, rs in grp.items():
            c = HNode(g, rows=rs)
            if len(lv) > 1:
                rec(c, rs, lv[1:])
                c.value = sum(x.value for x in c.children)
            else:
                c.value = float(len(rs))
            node.children.append(c)
        node.children.sort(key=lambda c: -c.value)
        node.value = sum(c.value for c in node.children)
    rec(root, rows, levels)
    fig, ax = fig_ax(A, 12, 8)
    leaves, groups = [], []

    def lay(node: HNode, x: float, y: float, w: float, h: float, d: int) -> None:
        for c, (rx, ry, rw, rh) in zip(node.children, squarify([c.value for c in node.children], x, y, w, h)):
            if c.children:
                groups.append((c, rx, ry, rw, rh, d))
                pad = max(0.0, min(0.5, rw / 14, rh / 14))
                lay(c, rx + pad, ry + pad, max(rw - 2 * pad, 1e-6), max(rh - 2 * pad, 1e-6), d + 1)
            else:
                leaves.append((c, rx, ry, rw, rh))
    lay(root, 0, 0, 100, 62, 0)
    top = {c.name: i for i, c in enumerate(root.children)}
    pal = palette(A, len(top))
    for c, x, y, w, h in leaves:
        col = SEV_COL.get(c.name) if levels[-1] == "severity" else None
        if col is None:
            col = pal[hash(c.name) % len(pal)]
        ax.add_patch(Rectangle((x, y), w, h, fc=col, ec=THEME["bg"], lw=0.6, alpha=0.85))
        if w > 5 and h > 2.5:
            ax.text(x + w / 2, y + h / 2, f"{c.name}\n{int(c.value)}", ha="center", va="center", fontsize=6.5, color="black")
    for c, x, y, w, h, d in groups:
        ax.add_patch(Rectangle((x, y), w, h, fill=False, ec=THEME["fg"], lw=1.3 - 0.4 * d))
        if w > 8 and h > 4:
            t = ax.text(x + 0.5, y + 0.4, f"{c.name} ({int(c.value)})", va="top", fontsize=8 - d, fontweight="bold", color=THEME["fg"])
            halo(t, A)
    ax.set_xlim(0, 100)
    ax.set_ylim(62, 0)
    ax.axis("off")
    titled(fig, A, "Treemap des alertes", " › ".join(levels))
    stamp(fig, A)
    return fig


# ── séries temporelles (SQLite) avec détecteurs ──────────────────────────
def _a_series(g: argparse.ArgumentParser) -> None:
    g.add_argument("--filter", default="", help="regex sur le nom des séries (ex. ^fragility:)")
    g.add_argument("--detector", default="robust", choices=["robust", "cusum", "ewma", "none"])
    g.add_argument("--z", type=float, default=4.0, help="seuil du détecteur robuste")
    g.add_argument("--window", type=int, default=48, help="fenêtre de la médiane glissante")
    g.add_argument("--ncols", type=int, default=3)
    g.add_argument("--overlay", action="store_true", help="toutes les séries sur un seul axe (normalisées)")
    g.add_argument("--max-series", type=int, default=12)


@viz("series", ["series"], "Séries", "Séries de la base (ex. fragilité par pays) avec bande médiane±MAD et anomalies (robuste/CUSUM/EWMA)", _a_series)
def v_series(ds: Dataset, A: Any):
    rx = re.compile(opt(A, "filter", ""), re.I)
    names = [n for n in ds.series if rx.search(n) and len(ds.series[n]) >= 2][: opt(A, "max_series", 12)]
    if not names:
        raise NoData("aucune série (la base doit contenir la table series : commande `fragility` répétée)")
    pal = palette(A, len(names))
    det = opt(A, "detector", "robust")

    def analyse(y: np.ndarray):
        if det == "robust":
            m, lo, hi, f = robust_band(y, opt(A, "window", 48), opt(A, "z", 4.0))
            return m, lo, hi, f
        if det == "cusum":
            return None, None, None, cusum_flags(y)
        if det == "ewma":
            s, f = ewma_flags(y)
            return s, None, None, f
        return None, None, None, np.zeros(len(y), bool)
    if opt(A, "overlay", False):
        fig, ax = fig_ax(A, 12, 6)
        for i, n in enumerate(names):
            t, y = zip(*ds.series[n])
            y = np.array(y)
            yn = (y - y.min()) / (np.ptp(y) or 1)
            ax.plot(dts(t), yn, color=pal[i], label=n, lw=1.4)
            f = analyse(y)[3]
            ax.scatter([d for d, k in zip(dts(t), f) if k], yn[f], s=40, c=SEV_COL["CRITICAL"], zorder=4)
        time_axis(ax)
        ax.legend(fontsize=7, ncol=2)
    else:
        nc = min(opt(A, "ncols", 3), len(names))
        nr = math.ceil(len(names) / nc)
        fig = plt.figure(figsize=size_in(A, 4.8 * nc, 3.2 * nr + 0.8), layout="constrained")
        for i, n in enumerate(names):
            ax = fig.add_subplot(nr, nc, i + 1)
            t, y = zip(*ds.series[n])
            y = np.array(y)
            x = dts(t)
            m, lo, hi, f = analyse(y)
            if lo is not None:
                ax.fill_between(x, lo, hi, color=pal[i], alpha=0.15)
            if m is not None:
                ax.plot(x, m, color=pal[i], lw=0.8, ls="--", alpha=0.8)
            ax.plot(x, y, color=pal[i], lw=1.6, marker="o" if len(y) < 40 else None, ms=3)
            ax.scatter([d for d, k in zip(x, f) if k], y[f], s=45, c=SEV_COL["CRITICAL"], zorder=4, edgecolors=THEME["bg"])
            ax.set_title(f"{n}  ({int(f.sum())} anomalie(s))", fontsize=8)
            time_axis(ax)
            ax.tick_params(labelsize=6)
    titled(fig, A, "Séries temporelles et anomalies", f"détecteur : {det}")
    stamp(fig, A)
    return fig


# ── fragilité de transit ─────────────────────────────────────────────────
@viz("fragility", ["fragility|series"], "Séries", "Fragilité de transit par pays : score, juridictions de transit, HHI vs mono-hébergés (JSONL de `fragility`)", lambda g: g.add_argument("--sort-by", default="fragility_score"))
def v_fragility(ds: Dataset, A: Any):
    recs = [r for r in ds.fragility if "country" in r]
    if not recs:
        sers = {n.split(":", 1)[1]: v for n, v in ds.series.items() if n.startswith("fragility:")}
        if not sers:
            raise NoData("aucune donnée de fragilité (redirigez la sortie JSON de `fragility` ou utilisez la base)")
        fig, ax = fig_ax(A, 11, 6)
        for i, (cc, v) in enumerate(sorted(sers.items())):
            t, y = zip(*v)
            ax.plot(dts(t), y, marker="o", ms=3, label=cc)
        time_axis(ax)
        ax.set_ylabel("score de fragilité")
        ax.legend(fontsize=7, ncol=3)
        titled(fig, A, "Évolution de la fragilité de transit")
        stamp(fig, A)
        return fig
    recs.sort(key=lambda r: -_num(r.get(opt(A, "sort_by", "fragility_score")), 0))
    fig = plt.figure(figsize=size_in(A, 15, 6.5), layout="constrained")
    a1, a2, a3 = fig.subplots(1, 3, gridspec_kw={"width_ratios": [1.1, 1.4, 1.1]})
    cc = [r["country"] for r in recs]
    sc = np.array([r["fragility_score"] for r in recs])
    cols, leg = colorize(list(sc), A, "risk_score", default_cmap="YlOrRd", vmin=0, vmax=100)
    a1.barh(range(len(cc)), sc, color=cols)
    a1.set_yticks(range(len(cc)))
    a1.set_yticklabels(cc)
    a1.invert_yaxis()
    a1.set_xlabel("score de fragilité /100")
    juris = Counter()
    for r in recs:
        for k, v in r.get("top_foreign_jurisdictions", []):
            juris[k] += v
    jl = [k for k, _ in juris.most_common(10)]
    pal = palette(A, len(jl) + 1)
    left = np.zeros(len(recs))
    for i, k in enumerate(jl):
        v = np.array([dict(r.get("top_foreign_jurisdictions", [])).get(k, 0) for r in recs])
        a2.barh(range(len(cc)), v, left=left, color=pal[i], label=k, edgecolor=THEME["bg"], lw=0.4)
        left += v
    a2.set_yticks(range(len(cc)))
    a2.set_yticklabels([])
    a2.invert_yaxis()
    a2.set_xlabel("part du transit par juridiction étrangère")
    a2.legend(fontsize=7, ncol=2)
    a3.scatter([r["hhi"] for r in recs], [r["single_homed_share"] for r in recs], s=[40 + 400 * r["foreign_transit_share"] for r in recs], c=cols, edgecolors=THEME["bg"])
    for r in recs:
        a3.annotate(r["country"], (r["hhi"], r["single_homed_share"]), xytext=(4, 4), textcoords="offset points", fontsize=7)
    a3.set_xlabel("HHI des upstreams")
    a3.set_ylabel("part d'AS mono-hébergés")
    titled(fig, A, "Dépendance de transit", f"{len(recs)} pays · bulles = part de transit étranger")
    stamp(fig, A)
    return fig


@viz("dns-sankey", ["dns"], "Séries", "Baselines DNS de la base : domaine → fournisseur NS → ASN d'hébergement", None)
def v_dns_sankey(ds: Dataset, A: Any):
    rec: List[Tuple[str, str, str]] = []
    for dom, v in ds.dns.items():
        nss = sorted({".".join(n.rstrip(".").split(".")[-2:]) for n in v.get("ns", [])}) or ["?"]
        for ns in nss:
            for asn in (v.get("asns") or [0]):
                rec.append((dom, ns, f"AS{asn}"))
    if not rec:
        raise NoData("pas de baseline DNS")
    cols = [[r[i] for r in rec] for i in range(3)]
    fig, ax = fig_ax(A, 12, 7)
    alluvial(ax, cols, np.ones(len(rec)), A, ["domaine", "fournisseur NS", "ASN d'hébergement"], 0, 20)
    titled(fig, A, "Dépendances DNS", f"{len(ds.dns)} domaines")
    stamp(fig, A)
    return fig


# ── carte de Hilbert ─────────────────────────────────────────────────────
def hilbert_points(vals: np.ndarray, w: np.ndarray, order: int) -> np.ndarray:
    n = 1 << order
    grid = np.zeros((n, n))
    if len(vals) == 0:
        return grid
    d = (vals.astype(np.uint64) >> np.uint64(32 - 2 * order)).astype(np.int64)
    x, y = hilbert_d2xy(order, d)
    np.add.at(grid, (y, x), w)
    return grid


def _hil_args(g: argparse.ArgumentParser) -> None:
    g.add_argument("--order", type=int, default=10, help="ordre de la courbe (8 = /16 par pixel, 10 = /20, 12 = /24)")
    g.add_argument("--family", type=int, default=4, choices=[4, 6], help="IPv6 : 32 bits de poids fort")
    g.add_argument("--grid8", action="store_true", help="quadrillage et numéros des /8 (façon xkcd)")
    g.add_argument("--smooth", action="store_true", help="interpolation bicubique")
    g.add_argument("--linear", action="store_true", help="couleur linéaire (défaut : log)")
    g.add_argument("--dilate", type=int, default=None, metavar="R", help="épaissit les points de R pixels (défaut : automatique selon la densité ; 0 = brut)")


def _a_hil(g: argparse.ArgumentParser) -> None:
    _hil_args(g)
    g.add_argument("--weight", default="count", choices=["count", "severity", "confidence"])
    g.add_argument("--hcolor", default="heat", choices=["heat", "severity"], help="densité ou sévérité maximale par cellule")
    g.add_argument("--no-assets", action="store_true")


def dilate_grid(g: np.ndarray, r: int) -> np.ndarray:
    """Dilatation (maximum glissant carré de rayon r) : rend visibles les cellules isolées."""
    if r <= 0:
        return g
    n0, n1 = g.shape
    P = np.pad(g, r)
    out = g.copy()
    for dy in range(-r, r + 1):
        for dx in range(-r, r + 1):
            out = np.maximum(out, P[r + dy:r + dy + n0, r + dx:r + dx + n1])
    return out


def auto_dilate(g: np.ndarray, A: Any) -> int:
    d = opt(A, "dilate")
    if d is not None and d >= 0:
        return int(d)
    dens = float((g > 0).mean())
    n = g.shape[0]
    base = 3 if n >= 1024 else 2 if n >= 256 else 1
    return base if dens < 2e-4 else max(0, base - 1) if dens < 3e-3 else 0


def _hilbert_draw(ax: Any, grid: np.ndarray, order: int, A: Any, label: str = "", cmap_name: str = "inferno") -> Any:
    n = 1 << order
    grid = dilate_grid(grid, auto_dilate(grid, A))
    m = np.ma.masked_where(grid <= 0, grid)
    ax.set_facecolor(THEME["panel"])
    im = None
    if m.count():
        norm = Normalize(0, grid.max()) if opt(A, "linear", False) else LogNorm(max(grid[grid > 0].min(), 1e-9), max(grid.max(), 2e-9))
        im = ax.imshow(m, cmap=get_cmap(A, cmap_name), norm=norm, origin="upper", interpolation="bicubic" if opt(A, "smooth", False) else "nearest", extent=(-0.5, n - 0.5, n - 0.5, -0.5))
    ax.set_xlim(-0.5, n - 0.5)
    ax.set_ylim(n - 0.5, -0.5)
    ax.set_aspect("equal")
    ax.set_xticks([])
    ax.set_yticks([])
    ax.grid(False)
    for s in ax.spines.values():
        s.set_visible(True)
        s.set_edgecolor(THEME["grid"])
    if opt(A, "grid8", False) and opt(A, "family", 4) == 4:
        hilbert_grid8(ax, order, A)
    if label:
        ax.set_title(label, fontsize=9)
    return im


@viz("hilbert", ["prefixes"], "CAIDA", "Carte de Hilbert de l'espace d'adresses : préfixes des alertes, actifs surveillés, listes de préfixes", _a_hil)
def v_hilbert(ds: Dataset, A: Any):
    order = opt(A, "order", 10)
    fam = opt(A, "family", 4)
    wmode = opt(A, "weight", "count")
    ent_alert: List[Tuple[int, int, float, int]] = []
    for a in ds.alerts:
        for p in a["prefixes"]:
            r = prefix_to_range(p)
            if r and r[2] == fam:
                ent_alert.append((r[0], r[1], 1.0 if wmode == "count" else a["sev"] + 1.0 if wmode == "severity" else a["conf"], a["sev"]))
    ent_list = [(r[0], r[1], w) for p, w in ds.prefixes for r in [prefix_to_range(p)] if r and r[2] == fam]
    ent_assets = [(r[0], r[1], 1.0) for p in ds.assets for r in [prefix_to_range(p)] if r and r[2] == fam and not opt(A, "no_assets", False)]
    if not (ent_alert or ent_list or ent_assets):
        raise NoData(f"aucun préfixe IPv{fam} (alertes avec entities.prefix, baseline, ou liste de préfixes)")
    n = 1 << order
    fig, ax = fig_ax(A, 10, 10, equal=True)
    base = np.zeros((n, n, 4))
    if ent_list:
        g = hilbert_cells(ent_list, order)
        m = dilate_grid(g, auto_dilate(g, A)) > 0
        base[m] = to_rgba("#3a4252")
    if ent_assets:
        g = hilbert_cells(ent_assets, order)
        base[dilate_grid(g, max(2, auto_dilate(g, A))) > 0] = to_rgba("#06b6d4", 0.7)
    ax.imshow(base, origin="upper", interpolation="nearest", extent=(-0.5, n - 0.5, n - 0.5, -0.5))
    im = None
    if ent_alert:
        if opt(A, "hcolor", "heat") == "severity":
            img = np.zeros((n, n, 4))
            for lv in range(5):
                g = hilbert_cells([(v, l, 1.0) for v, l, w, s in ent_alert if s == lv], order)
                img[dilate_grid(g, max(2, auto_dilate(g, A))) > 0] = to_rgba(SEV_COL[SEV_NAMES[lv]])
            ax.imshow(img, origin="upper", interpolation="nearest", extent=(-0.5, n - 0.5, n - 0.5, -0.5))
        else:
            im = _hilbert_draw(ax, hilbert_cells([(v, l, w) for v, l, w, s in ent_alert], order), order, A, cmap_name="inferno")
    _hilbert_draw(ax, np.zeros((n, n)), order, A)
    if im is not None and not opt(A, "no_legend", False):
        fig.colorbar(im, ax=ax, shrink=0.6, label=f"alertes ({wmode})")
    if opt(A, "hcolor", "heat") == "severity" and not opt(A, "no_legend", False):
        ax.legend(handles=[Line2D([], [], marker="s", ls="", color=SEV_COL[s], label=s) for s in SEV_NAMES], loc="lower left", fontsize=7)
    titled(fig, A, f"Carte de Hilbert IPv{fam}", f"ordre {order} (1 pixel = /{2 * order}) · gris = liste de préfixes · cyan = actifs surveillés · couleur = alertes")
    stamp(fig, A)
    return fig


# ── flux locaux ──────────────────────────────────────────────────────────
def _need_flows(ds: Dataset) -> Flows:
    if ds.flows is None or len(ds.flows) == 0:
        raise NoData("aucun flux (CSV : ts,src,dst,sport,dport,proto,bytes,pkts)")
    return ds.flows


def flow_windows(fl: Flows, win: float) -> Dict[str, np.ndarray]:
    k = np.floor(fl.ts / win).astype(np.int64)
    k0 = k.min()
    kk = (k - k0).astype(np.int64)
    nW = int(kk.max()) + 1
    pk = np.bincount(kk, weights=fl.pkts, minlength=nW)
    by = np.bincount(kk, weights=fl.bytes, minlength=nW)
    pair = (kk.astype(np.uint64) << np.uint64(33)) | fl.src_i.astype(np.uint64)
    up, pinv = np.unique(pair, return_inverse=True)
    wsrc = np.bincount(pinv, weights=fl.pkts)
    wop = (up >> np.uint64(33)).astype(np.int64)
    uniq = np.bincount(wop, minlength=nW).astype(float)
    p = wsrc / np.maximum(pk[wop], 1e-9)
    H = np.bincount(wop, weights=-p * np.log2(np.maximum(p, 1e-12)), minlength=nW)
    return {"t": (np.arange(nW) + k0) * win, "pps": pk / win, "bps": by * 8 / win, "uniq": uniq, "entropy": H, "kk": kk, "nW": np.array([nW])}


def _a_ft(g: argparse.ArgumentParser) -> None:
    g.add_argument("--window", type=float, default=10.0, help="fenêtre d'agrégation (s)")
    g.add_argument("--z", type=float, default=5.0)
    g.add_argument("--log-y", action="store_true")
    g.add_argument("--det-window", type=int, default=60)


@viz("flow-timeline", ["flows"], "Flux", "Flux locaux : pps, bps, sources uniques, entropie, anomalies et signature réflexion/botnet", _a_ft)
def v_flow_timeline(ds: Dataset, A: Any):
    fl = _need_flows(ds)
    win = opt(A, "window", 10.0)
    W = flow_windows(fl, win)
    _, lo, hi, flag = robust_band(W["pps"], opt(A, "det_window", 60), opt(A, "z", 5.0))
    fig = plt.figure(figsize=size_in(A, 13, 9), layout="constrained")
    axs = fig.subplots(4, 1, sharex=True)
    x = dts(W["t"])
    pal = palette(A, 4)
    for ax, (k, lab), c in zip(axs, (("pps", "paquets/s"), ("bps", "bits/s"), ("uniq", "sources uniques"), ("entropy", "entropie sources (bits)")), pal):
        ax.plot(x, W[k], color=c, lw=1.3)
        ax.fill_between(x, W[k], color=c, alpha=0.15)
        ax.set_ylabel(lab, fontsize=8)
        if opt(A, "log_y", False) and k != "entropy":
            ax.set_yscale("log")
        for xi in np.nonzero(flag)[0]:
            ax.axvspan(x[max(xi - 1, 0)], x[min(xi + 1, len(x) - 1)], color=SEV_COL["CRITICAL"], alpha=0.12, lw=0)
    time_axis(axs[-1])
    sub = ""
    if flag.any():
        sel = np.isin(W["kk"], np.nonzero(flag)[0])
        ports = Counter()
        for sp, pk in zip(fl.sport[sel], fl.pkts[sel]):
            ports[int(sp)] += pk
        if ports:
            p, v = ports.most_common(1)[0]
            share = v / sum(ports.values())
            sub = f" · pendant les anomalies, sport {p} = {share:.0%} du trafic" + (f" → réflexion/amplification {AMPLIFIERS[p]}" if p in AMPLIFIERS and share > 0.6 else "")
        axs[0].plot([x[i] for i in np.nonzero(flag)[0]], W["pps"][flag], "o", color=SEV_COL["CRITICAL"], ms=5)
    titled(fig, A, "Analyse des flux locaux", f"{len(fl):,} flux · {int(flag.sum())} fenêtre(s) anormale(s) sur {len(flag)}{sub}")
    stamp(fig, A)
    return fig


def _a_fp(g: argparse.ArgumentParser) -> None:
    g.add_argument("--window", type=float, default=10.0)
    g.add_argument("--port-kind", default="sport", choices=["sport", "dport"])
    g.add_argument("--ports", type=int, default=16)
    g.add_argument("--linear", action="store_true")


@viz("flow-ports", ["flows"], "Flux", "Spectre des ports × temps (empreinte d'amplification : 53, 123, 11211…)", _a_fp)
def v_flow_ports(ds: Dataset, A: Any):
    fl = _need_flows(ds)
    win = opt(A, "window", 10.0)
    W = flow_windows(fl, win)
    arr = fl.sport if opt(A, "port_kind", "sport") == "sport" else fl.dport
    tot = Counter()
    up, inv = np.unique(arr, return_inverse=True)
    s = np.bincount(inv, weights=fl.pkts)
    order = np.argsort(-s)[: opt(A, "ports", 16)]
    nW = int(W["nW"][0])
    M = np.zeros((len(order), nW))
    pos = {int(o): i for i, o in enumerate(order)}
    sel = np.isin(inv, order)
    ridx = np.array([pos[int(i)] for i in inv[sel]])
    np.add.at(M, (ridx, W["kk"][sel]), fl.pkts[sel])
    M = M / win
    fig, ax = fig_ax(A, 13, 0.35 * len(order) + 3)
    Mp = np.where(M == 0, np.nan, M)
    xe = mdates.date2num(dts(np.r_[W["t"], W["t"][-1] + win]))
    norm = Normalize() if opt(A, "linear", False) else LogNorm(vmin=max(np.nanmin(Mp), 1e-3), vmax=np.nanmax(Mp))
    im = ax.pcolormesh(xe, np.arange(len(order) + 1), Mp, cmap=get_cmap(A, "inferno"), norm=norm)
    ax.set_yticks(np.arange(len(order)) + 0.5)
    ax.set_yticklabels([f"{int(up[o])}" + (f" ({AMPLIFIERS[int(up[o])]})" if int(up[o]) in AMPLIFIERS else "") for o in order], fontsize=7)
    ax.invert_yaxis()
    ax.xaxis_date()
    time_axis(ax)
    ax.grid(False)
    if not opt(A, "no_legend", False):
        fig.colorbar(im, ax=ax, shrink=0.7, label="paquets/s")
    titled(fig, A, f"Spectre des {opt(A, 'port_kind', 'sport')}", f"top {len(order)} ports · fenêtre {win:g} s")
    stamp(fig, A)
    return fig


def _a_fh(g: argparse.ArgumentParser) -> None:
    _hil_args(g)
    g.add_argument("--weight", default="pkts", choices=["pkts", "bytes", "flows"])
    g.add_argument("--compare", action="store_true", help="deux panneaux : fenêtres normales vs fenêtres anormales")
    g.add_argument("--window", type=float, default=10.0)
    g.add_argument("--z", type=float, default=5.0)


@viz("flow-hilbert", ["flows"], "Flux", "Carte de Hilbert des sources d'un flux (botnet = poussière diffuse, réflecteurs = blocs concentrés) ; --compare avant/pendant", _a_fh)
def v_flow_hilbert(ds: Dataset, A: Any):
    fl = _need_flows(ds)
    order = opt(A, "order", 10)
    fam = opt(A, "family", 4)
    m = fl.fam == fam
    if not m.any():
        raise NoData(f"aucune source IPv{fam}")
    w = {"pkts": fl.pkts, "bytes": fl.bytes, "flows": np.ones(len(fl))}[opt(A, "weight", "pkts")]
    if opt(A, "compare", False):
        W = flow_windows(fl, opt(A, "window", 10.0))
        flag = robust_band(W["pps"], 60, opt(A, "z", 5.0))[3]
        if not flag.any():
            raise NoData("aucune fenêtre anormale pour --compare")
        bad = flag[W["kk"]]
        fig = plt.figure(figsize=size_in(A, 15, 7.5), layout="constrained")
        a1, a2 = fig.subplots(1, 2)
        for ax, sel, lab in ((a1, m & ~bad, "trafic normal"), (a2, m & bad, "fenêtres anormales")):
            im = _hilbert_draw(ax, hilbert_points(fl.src_i[sel], w[sel], order), order, A, lab)
        titled(fig, A, f"Sources par espace d'adresses IPv{fam}", f"ordre {order}")
    else:
        fig, ax = fig_ax(A, 10, 10, equal=True)
        im = _hilbert_draw(ax, hilbert_points(fl.src_i[m], w[m], order), order, A)
        if im is not None and not opt(A, "no_legend", False):
            fig.colorbar(im, ax=ax, shrink=0.6, label=opt(A, "weight", "pkts"))
        titled(fig, A, f"Sources des flux — Hilbert IPv{fam}", f"ordre {order} · {int(m.sum()):,} flux")
    stamp(fig, A)
    return fig


def _a_fto(g: argparse.ArgumentParser) -> None:
    g.add_argument("--weight", default="pkts", choices=["pkts", "bytes", "flows"])
    g.add_argument("--by", default="src", choices=["src", "dst"])


@viz("flow-top", ["flows"], "Flux", "Pareto des plus gros émetteurs/destinataires + répartition des ports", _a_fto)
def v_flow_top(ds: Dataset, A: Any):
    fl = _need_flows(ds)
    w = {"pkts": fl.pkts, "bytes": fl.bytes, "flows": np.ones(len(fl))}[opt(A, "weight", "pkts")]
    names = fl.src if opt(A, "by", "src") == "src" else fl.dst
    u, inv = np.unique(np.array(names), return_inverse=True)
    s = np.bincount(inv, weights=w)
    o = np.argsort(-s)
    n = opt(A, "top", 25)
    fig = plt.figure(figsize=size_in(A, 14, 6.5), layout="constrained")
    a1, a2 = fig.subplots(1, 2, gridspec_kw={"width_ratios": [1.6, 1]})
    a1.barh(range(min(n, len(o))), s[o][:n], color=palette(A)[0])
    a1.set_yticks(range(min(n, len(o))))
    a1.set_yticklabels(u[o][:n], fontsize=7)
    a1.invert_yaxis()
    a1.set_xlabel(opt(A, "weight", "pkts"))
    twin = a1.twiny()
    twin.plot(np.cumsum(s[o])[:n] / s.sum() * 100, range(min(n, len(o))), color=SEV_COL["HIGH"], marker="o", ms=3)
    twin.set_xlabel("cumul (%)", color=SEV_COL["HIGH"])
    twin.set_xlim(0, 100)
    up, pinv = np.unique(fl.dport, return_inverse=True)
    sp = np.bincount(pinv, weights=w)
    oo = np.argsort(-sp)[:10]
    a2.pie(sp[oo], labels=[str(int(up[i])) + (f"\n{AMPLIFIERS[int(up[i])]}" if int(up[i]) in AMPLIFIERS else "") for i in oo], wedgeprops=dict(width=0.45, edgecolor=THEME["bg"]),
           colors=palette(A, 10), textprops={"fontsize": 7, "color": THEME["fg"]})
    a2.set_title("ports de destination", fontsize=9)
    titled(fig, A, "Principaux émetteurs", f"{len(u):,} adresses distinctes · top {min(n, len(o))} = {s[o][:n].sum() / s.sum():.0%}")
    stamp(fig, A)
    return fig


def _a_fsk(g: argparse.ArgumentParser) -> None:
    g.add_argument("--prefix-len", type=int, default=16, choices=[8, 16, 24])
    g.add_argument("--weight", default="pkts", choices=["pkts", "bytes", "flows"])
    g.add_argument("--top-per-col", type=int, default=12)


@viz("flow-sankey", ["flows"], "Flux", "Alluvial source (/16) → port source → port destination, pondéré par paquets/octets", _a_fsk)
def v_flow_sankey(ds: Dataset, A: Any):
    fl = _need_flows(ds)
    pl = opt(A, "prefix_len", 16)
    sh = 32 - pl
    pref = (fl.src_i >> np.uint64(sh)).astype(np.int64) << sh
    def lab(i: int, f: int) -> str:
        return (f"{(i >> 24) & 255}.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}/{pl}" if f == 4 else f"{i:08x}::/32")
    labels = [lab(int(p), int(f)) for p, f in zip(pref, fl.fam)]
    w = {"pkts": fl.pkts, "bytes": fl.bytes, "flows": np.ones(len(fl))}[opt(A, "weight", "pkts")]
    cols = [labels, [f"sport {int(p)}" + (f" {AMPLIFIERS[int(p)]}" if int(p) in AMPLIFIERS else "") for p in fl.sport], [f"dport {int(p)}" for p in fl.dport]]
    fig, ax = fig_ax(A, 13, 8)
    alluvial(ax, cols, w, A, ["source", "port source", "port destination"], 0, opt(A, "top_per_col", 12))
    titled(fig, A, "Flux : sources → ports", f"poids = {opt(A, 'weight', 'pkts')}")
    stamp(fig, A)
    return fig


# ═══════════════════════════════════════════════════════════════════════════
# MODE INTERACTIF (plotly) — sous-ensemble des visualisations, sortie HTML autonome
# ═══════════════════════════════════════════════════════════════════════════
def _go():
    try:
        import plotly.graph_objects as go
        return go
    except ImportError:
        raise NoData("plotly absent : pip install plotly")


def _hex(c: Any) -> str:
    return mcolors.to_hex(c)


def _pl_fig(go: Any, A: Any, title: str, sub: str = ""):
    f = go.Figure()
    dark = mcolors.rgb_to_hsv(mcolors.to_rgb(THEME["bg"]))[2] < 0.5
    sz = size_in(A, 12, 8)
    f.update_layout(title=dict(text=f"<b>{opt(A, 'title') or title}</b><br><sup>{opt(A, 'subtitle') or sub}</sup>", x=0.01), paper_bgcolor=THEME["bg"], plot_bgcolor=THEME["panel"],
                    font=dict(color=THEME["fg"]), template="plotly_dark" if dark else "plotly_white", width=int(sz[0] * 90), height=int(sz[1] * 90),
                    showlegend=not opt(A, "no_legend", False), margin=dict(l=40, r=20, t=80, b=40))
    return f


def _hover(r: Dict[str, Any]) -> str:
    return (f"<b>AS{r['asn']}</b> {r['name'][:30]}<br>{r['country'] or '?'} · {r['class']}<br>risque {r['risk_score']:.0f} ({r['risk_level']})"
            f"<br>cône {r['cone_asns']:.0f} · degré {r['degree']:.0f}<br>alertes {r['alerts_n']:.0f}")


@plotly_version("asn-polar")
def pl_asn_polar(ds: Dataset, A: Any):
    go = _go()
    nodes, edges = build_graph(ds, A)
    rows = list(nodes.values())
    if not rows:
        raise NoData("aucun AS")
    th, rr = polar_layout(rows, A)
    X, Y = rr * np.cos(th), rr * np.sin(th)
    idx = {r["asn"]: i for i, r in enumerate(rows)}
    cb = opt(A, "color_by", "risk_level")
    cols, _ = colorize([attr(r, cb) for r in rows], A, cb)
    sizes, _ = _sizes(rows, A, "cone_asns")
    f = _pl_fig(go, A, "Cœur de l'Internet observé", f"{len(rows)} AS · {len(edges)} liens")
    for rel in sorted({e["rel"] for e in edges}):
        xs, ys = [], []
        for e in edges:
            if e["rel"] == rel and e["a"] in idx and e["b"] in idx:
                p = bezier_pts(np.array([X[idx[e["a"]]], Y[idx[e["a"]]]]), np.array([X[idx[e["b"]]], Y[idx[e["b"]]]]), opt(A, "edge_pull", 0.35), 10)
                xs += list(p[:, 0]) + [None]
                ys += list(p[:, 1]) + [None]
        f.add_trace(go.Scatter(x=xs, y=ys, mode="lines", name=rel, line=dict(color=REL_COL.get(rel, "#888"), width=0.7), opacity=0.35, hoverinfo="skip"))
    f.add_trace(go.Scatter(x=X, y=Y, mode="markers", name="AS", marker=dict(size=np.sqrt(sizes) * 1.1, color=[_hex(c) for c in cols], line=dict(width=0.4, color=THEME["bg"])), text=[_hover(r) for r in rows], hoverinfo="text"))
    for k in range(1, opt(A, "rings", 4) + 1):
        f.add_shape(type="circle", x0=-k / 4, y0=-k / 4, x1=k / 4, y1=k / 4, line=dict(color=THEME["grid"], width=0.6, dash="dot"))
    f.update_xaxes(visible=False, scaleanchor="y")
    f.update_yaxes(visible=False)
    return f


@plotly_version("asn-scatter")
def pl_asn_scatter(ds: Dataset, A: Any):
    go = _go()
    px, py, lx, ly = PRESETS[opt(A, "preset", "rank-cone")]
    kx, ky = opt(A, "x", px), opt(A, "y", py)
    rows = [r for r in select_asns(ds, A, 0) if np.isfinite(_num(r.get(kx))) and np.isfinite(_num(r.get(ky)))]
    if len(rows) < 2:
        raise NoData("pas assez de points")
    cb = opt(A, "color_by", "class")
    cols, _ = colorize([attr(r, cb) for r in rows], A, cb)
    sizes, _ = _sizes(rows, A, "none")
    f = _pl_fig(go, A, f"{flabel(ky)} vs {flabel(kx)}")
    f.add_trace(go.Scatter(x=[r[kx] for r in rows], y=[r[ky] for r in rows], mode="markers", marker=dict(size=np.sqrt(sizes) * 1.3, color=[_hex(c) for c in cols], opacity=0.8),
                           text=[_hover(r) for r in rows], hoverinfo="text"))
    f.update_xaxes(title=flabel(kx), type="log" if (lx or opt(A, "log_x", False)) and not opt(A, "lin_x", False) else "linear")
    f.update_yaxes(title=flabel(ky), type="log" if (ly or opt(A, "log_y", False)) and not opt(A, "lin_y", False) else "linear")
    return f


@plotly_version("world-map")
def pl_world_map(ds: Dataset, A: Any):
    go = _go()
    st = {c: s for c, s in _country_stats(ds).items() if c in COUNTRY}
    if not st:
        raise NoData("aucun pays")
    cs = list(st)
    mv = np.array([st[c][opt(A, "metric", "count")] for c in cs])
    cv = [st[c][opt(A, "color_metric", "risk_mean")] for c in cs]
    f = _pl_fig(go, A, "Carte des AS et alertes")
    f.add_trace(go.Scattergeo(lat=[COUNTRY[c][0] for c in cs], lon=[COUNTRY[c][1] for c in cs], mode="markers", text=[f"{c}: " + ", ".join(f"{k}={v:.0f}" for k, v in st[c].items() if k in ("count", "alerts", "bad")) for c in cs],
                              marker=dict(size=np.sqrt(scale_sizes(mv, 15, 1600, False)) * 1.1, color=cv, colorscale="YlOrRd", showscale=True, colorbar=dict(title=opt(A, "color_metric", "risk_mean")), opacity=0.8), hoverinfo="text"))
    if opt(A, "arcs", False):
        idx = ds.asn_index()
        for a in ds.alerts:
            hj = a["hijacker_cc"] or next((idx[n]["country"] for n, r in a["roles"] if r in ("hijacker", "leaker") and n in idx), "")
            for v in {idx[n]["country"] for n, r in a["roles"] if r in ("victim", "origin") and n in idx and idx[n]["country"]} | set(a["countries"]):
                if hj in COUNTRY and v in COUNTRY and hj != v:
                    f.add_trace(go.Scattergeo(lat=[COUNTRY[hj][0], COUNTRY[v][0]], lon=[COUNTRY[hj][1], COUNTRY[v][1]], mode="lines", line=dict(width=1, color=SEV_COL[a["severity"]]), opacity=0.5, showlegend=False, hoverinfo="skip"))
    f.update_geos(projection_type="natural earth", showland=True, landcolor="#1b2030" if THEME["bg"] < "#888888" else "#e8e8e8", showcountries=True, countrycolor=THEME["grid"], bgcolor=THEME["bg"], showocean=True, oceancolor=THEME["bg"], showframe=False)
    return f


@plotly_version("alert-timeline")
def pl_alert_timeline(ds: Dataset, A: Any):
    go = _go()
    al = _need_alerts(ds)
    lane = opt(A, "lane", "kind")
    f = _pl_fig(go, A, "Chronologie des alertes", f"{len(al)} alertes")
    for s in SEV_NAMES:
        sub = [a for a in al if a["severity"] == s]
        if sub:
            f.add_trace(go.Scatter(x=dts([a["ts"] for a in sub]), y=[alert_attr(a, lane) for a in sub], mode="markers", name=s, marker=dict(color=SEV_COL[s], size=[8 + 14 * a["conf"] for a in sub], opacity=0.85),
                                   text=[f"<b>{a['kind']}</b> {a['severity']} ({a['conf']:.0%})<br>{html.escape(a['title'][:110])}" for a in sub], hoverinfo="text"))
    f.update_yaxes(categoryorder="total ascending")
    return f


def _pl_cols(cols: List[List[str]], w: np.ndarray, top: int) -> List[List[str]]:
    out = []
    for c in cols:
        tot: Counter = Counter()
        for l, ww in zip(c, w):
            tot[l] += ww
        keep = {k for k, _ in tot.most_common(top)}
        out.append([l if l in keep else "…autres" for l in c])
    return out


@plotly_version("alert-sankey")
def pl_alert_sankey(ds: Dataset, A: Any):
    go = _go()
    al = _need_alerts(ds)
    keys = csv_list(opt(A, "flow", "category,kind,severity"))
    cols = _pl_cols([[alert_attr(a, k) for a in al] for k in keys], np.ones(len(al)), opt(A, "top_per_col", 12))
    ids: Dict[Tuple[int, str], int] = {}
    for c, col in enumerate(cols):
        for l in col:
            ids.setdefault((c, l), len(ids))
    link: Counter = Counter()
    for i in range(len(al)):
        for c in range(len(cols) - 1):
            link[(ids[(c, cols[c][i])], ids[(c + 1, cols[c + 1][i])])] += 1
    pal = palette(A, len(ids))
    labels = [l for (c, l) in ids]
    ncol = [fixed_color(keys[c], l) or pal[i % len(pal)] for i, (c, l) in enumerate(ids)]
    f = _pl_fig(go, A, "Flux d'alertes", " → ".join(keys))
    f.add_trace(go.Sankey(node=dict(label=labels, color=ncol, pad=12, thickness=14), link=dict(source=[s for s, _ in link], target=[t for _, t in link], value=list(link.values()), color=[_hex(to_rgba(ncol[s], 0.4)) if False else "rgba(150,150,150,0.35)" for s, _ in link])))
    return f


def _pl_hier(ds: Dataset, A: Any, kind: str):
    go = _go()
    rows = select_asns(ds, A, 400 if kind == "treemap" else 150)
    if not rows:
        raise NoData("pas d'AS")
    levels = csv_list(opt(A, "levels", "continent,country,asn"))
    root = build_hierarchy(rows, levels, _hsize(A))
    ids, labels, parents, values, cvals = [], [], [], [], []
    ck = opt(A, "color_by", "risk_score")

    def rec(n: HNode, pid: str, path: str) -> None:
        for c in n.children:
            cid = f"{path}/{c.name}"
            ids.append(cid)
            labels.append(c.name)
            parents.append(pid)
            values.append(c.value)
            cvals.append(_node_val(c, ck) if c.leaf is None else attr(c.leaf, ck))
            rec(c, cid, cid)
    rec(root, "", "")
    f = _pl_fig(go, A, f"{'Treemap' if kind == 'treemap' else 'Sunburst'} des AS", " › ".join(levels))
    num = numeric_array(cvals)
    marker = dict(colors=list(np.nan_to_num(num)), colorscale="Turbo", showscale=True, colorbar=dict(title=flabel(ck))) if num is not None else dict(colors=[_hex(c) for c in colorize(cvals, A, ck)[0]])
    Cls = go.Treemap if kind == "treemap" else go.Sunburst
    f.add_trace(Cls(ids=ids, labels=labels, parents=parents, values=values, branchvalues="total", marker=marker))
    return f


@plotly_version("asn-treemap")
def pl_treemap(ds: Dataset, A: Any):
    return _pl_hier(ds, A, "treemap")


@plotly_version("asn-sunburst")
def pl_sunburst(ds: Dataset, A: Any):
    return _pl_hier(ds, A, "sunburst")


@plotly_version("asn-parallel")
def pl_parallel(ds: Dataset, A: Any):
    go = _go()
    rows = select_asns(ds, A, 300)
    metrics = csv_list(opt(A, "metrics"))
    if not rows:
        raise NoData("pas d'AS")
    f = _pl_fig(go, A, "Coordonnées parallèles", f"{len(rows)} AS")
    f.add_trace(go.Parcoords(line=dict(color=[r["risk_score"] for r in rows], colorscale="Turbo", showscale=True),
                             dimensions=[dict(label=flabel(m), values=[np.nan_to_num(_num(r.get(m))) for r in rows]) for m in metrics]))
    return f


@plotly_version("asn-heatmap")
def pl_heatmap(ds: Dataset, A: Any):
    go = _go()
    rows = select_asns(ds, A, 40)
    metrics = csv_list(opt(A, "metrics"))
    if not rows:
        raise NoData("pas d'AS")
    raw = _matrix(rows, metrics)
    f = _pl_fig(go, A, "Profil des AS", f"normalisation {opt(A, 'norm', 'percentile')}")
    f.add_trace(go.Heatmap(z=_normalize(raw, opt(A, "norm", "percentile")), x=[flabel(m) for m in metrics], y=[f"AS{r['asn']} {r['name'][:20]}" for r in rows], colorscale="Magma",
                           customdata=raw, hovertemplate="%{y}<br>%{x}: %{customdata:,.1f}<extra></extra>"))
    f.update_yaxes(autorange="reversed")
    return f


@plotly_version("alert-network")
def pl_alert_network(ds: Dataset, A: Any):
    go = _go()
    al = _need_alerts(ds)
    cnt: Counter = Counter()
    ed: Dict[Tuple[str, str], int] = Counter()
    for a in al:
        tk = sorted(alert_tokens(a))
        for t in tk:
            cnt[t] += 1
        for i in range(len(tk)):
            for j in range(i + 1, len(tk)):
                ed[(tk[i], tk[j])] += 1
    keep = {k for k, _ in cnt.most_common(opt(A, "max_nodes", 120))}
    ids = sorted(keep)
    el = [(x, y, w) for (x, y), w in ed.items() if x in keep and y in keep]
    pos = graph_layout(opt(A, "layout", "spring"), ids, el, A)
    pi = {k: i for i, k in enumerate(ids)}
    f = _pl_fig(go, A, "Réseau des entités", f"{len(ids)} entités")
    xs, ys = [], []
    for x, y, w in el:
        xs += [pos[pi[x]][0], pos[pi[y]][0], None]
        ys += [pos[pi[x]][1], pos[pi[y]][1], None]
    f.add_trace(go.Scatter(x=xs, y=ys, mode="lines", line=dict(width=0.6, color=THEME["muted"]), opacity=0.5, hoverinfo="skip", showlegend=False))
    for t, nm in (("asn", "ASN"), ("pfx", "préfixe"), ("cc", "pays"), ("dom", "domaine")):
        ii = [i for i, k in enumerate(ids) if k.startswith(t + ":")]
        if ii:
            f.add_trace(go.Scatter(x=pos[ii, 0], y=pos[ii, 1], mode="markers+text", name=nm, text=[ids[i].split(":", 1)[1] for i in ii], textposition="top center", textfont=dict(size=8),
                                   marker=dict(size=[8 + 4 * math.sqrt(cnt[ids[i]]) for i in ii], color=TOKEN_COL[t])))
    f.update_xaxes(visible=False)
    f.update_yaxes(visible=False)
    return f


@plotly_version("alert-stack")
def pl_alert_stack(ds: Dataset, A: Any):
    go = _go()
    al = _need_alerts(ds)
    sb = opt(A, "stack_by", "severity")
    t0, t1 = min(a["ts"] for a in al), max(a["ts"] for a in al)
    b = opt(A, "bin", "auto")
    binw = max(60.0, (t1 - t0) / 60 if b == "auto" else parse_dur(b))
    edges = np.arange(math.floor(t0 / binw) * binw, t1 + 2 * binw, binw)
    cnt = Counter(alert_attr(a, sb) for a in al)
    labs = [s for s in SEV_NAMES if s in cnt] if sb == "severity" else [k for k, _ in cnt.most_common(10)]
    cm = _akey_color(sb, labs, A)
    f = _pl_fig(go, A, "Volume d'alertes", f"classes de {int(binw)} s")
    for l in labs:
        y = np.histogram([a["ts"] for a in al if alert_attr(a, sb) == l], bins=edges)[0]
        f.add_trace(go.Scatter(x=dts(edges[:-1]), y=y, name=l, stackgroup="one", line=dict(width=0.5, color=cm[l]), mode="lines"))
    return f


# ═══════════════════════════════════════════════════════════════════════════
# PIPELINE DE RENDU
# ═══════════════════════════════════════════════════════════════════════════
KNOWN_EXT = (".png", ".svg", ".pdf", ".jpg", ".jpeg", ".html", ".gif", ".mp4", ".webp")


def targets(A: Any, name: str, suffix: str, exts: Sequence[str]) -> List[Path]:
    out = opt(A, "output")
    base = name + (f"-{suffix}" if suffix else "") + (opt(A, "name_suffix", "") or "")
    if out and Path(out).suffix.lower() in KNOWN_EXT:
        p = Path(out)
        if suffix:
            p = p.with_name(f"{p.stem}-{suffix}{p.suffix}")
        p.parent.mkdir(parents=True, exist_ok=True)
        return [p]
    d = Path(out) if out else Path("viz_out")
    d.mkdir(parents=True, exist_ok=True)
    return [d / f"{base}.{e}" for e in exts]


def save_fig(fig: Any, path: Path, A: Any) -> None:
    ext = path.suffix.lower().lstrip(".")
    if ext == "html":
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=opt(A, "dpi", 150), facecolor=fig.get_facecolor())
        b64 = base64.b64encode(buf.getvalue()).decode()
        path.write_text(f"<!doctype html><meta charset=utf-8><title>{path.stem}</title><body style='margin:0;background:{THEME['bg']}'><img style='max-width:100%;display:block;margin:auto' src='data:image/png;base64,{b64}'>", encoding="utf-8")
        return
    kw: Dict[str, Any] = {"dpi": opt(A, "dpi", 150), "transparent": opt(A, "transparent", False)}
    if not kw["transparent"]:
        kw["facecolor"] = fig.get_facecolor()
    fig.savefig(path, **kw)


def render_viz(v: Viz, ds: Dataset, A: Any, exts: Optional[Sequence[str]] = None) -> List[Path]:
    apply_theme(A)
    random.seed(opt(A, "seed", 7))
    np.random.seed(opt(A, "seed", 7))
    engine = opt(A, "engine", "mpl")
    paths: List[Path] = []
    if engine == "plotly":
        if v.plotly is None:
            warn(f"{v.name} : pas de version interactive, rendu matplotlib")
        else:
            fig = v.plotly(ds, A)
            p = targets(A, v.name, "", ["html"])[0]
            fig.write_html(str(p), include_plotlyjs=opt(A, "plotly_js", "cdn"))
            return [p]
    res = v.func(ds, A)
    figs = res if isinstance(res, list) else [(res, "")]
    for fig, suf in figs:
        for p in targets(A, v.name, suf, exts or csv_list(opt(A, "format", "png")) or ["png"]):
            save_fig(fig, p, A)
            paths.append(p)
        if opt(A, "show", False):
            plt.show()
        plt.close(fig)
    return paths


def render_bytes(v: Viz, ds: Dataset, A: Any, dpi: int = 110) -> np.ndarray:
    apply_theme(A)
    res = v.func(ds, A)
    fig = res[0][0] if isinstance(res, list) else res
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=dpi, facecolor=fig.get_facecolor())
    plt.close(fig)
    buf.seek(0)
    return plt.imread(buf)


# ═══════════════════════════════════════════════════════════════════════════
# JEU DE DONNÉES SYNTHÉTIQUE (même format que les sorties de Sentinel)
# ═══════════════════════════════════════════════════════════════════════════
def make_demo(outdir: str, seed: int = 7, n_as: int = 320) -> List[str]:
    rng = random.Random(seed)
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    t_end = math.floor(time.time() / 3600) * 3600
    t_start = t_end - 72 * 3600
    ccw = [("US", 20), ("DE", 8), ("FR", 6), ("GB", 7), ("NL", 6), ("RU", 9), ("CN", 7), ("BR", 6), ("IN", 6), ("JP", 4), ("UA", 5), ("SG", 3), ("ZA", 3), ("AU", 3), ("TR", 3), ("IR", 3),
           ("EG", 2), ("KE", 2), ("AR", 2), ("PL", 3), ("SE", 2), ("EE", 1), ("LV", 1), ("FI", 2), ("HK", 3), ("KR", 3), ("MX", 2), ("ID", 2), ("NG", 2), ("VN", 2), ("ES", 3), ("IT", 3), ("CA", 3)]
    cpool = [c for c, w in ccw for _ in range(w)]
    tier1 = [(3356, "LUMEN", "US"), (1299, "ARELION", "SE"), (174, "COGENT", "US"), (2914, "NTT-GIN", "US"), (3257, "GTT", "DE"), (6762, "SPARKLE", "IT"), (6453, "TATA-COMM", "IN"),
             (701, "VERIZON-BUSINESS", "US"), (3320, "DTAG", "DE"), (1239, "SPRINTLINK", "US"), (6461, "ZAYO", "US"), (7018, "ATT-INTERNET4", "US"), (3491, "PCCW-GLOBAL", "HK"),
             (5511, "ORANGE-OPENTRANSIT", "FR"), (12956, "TELXIUS", "ES"), (6830, "LIBERTY-GLOBAL", "NL")]
    used = {a for a, _, _ in tier1}
    nodes: List[Dict[str, Any]] = [{"asn": a, "name": n, "cc": c, "lvl": 0} for a, n, c in tier1]
    while len(nodes) < n_as:
        a = rng.randint(1200, 400000)
        if a in used:
            continue
        used.add(a)
        i = len(nodes) - len(tier1)
        lvl = 1 if i < n_as * 0.14 else 2 if i < n_as * 0.42 else 3
        c = rng.choice(cpool)
        nodes.append({"asn": a, "name": f"{['TRANSIT', 'REGIONAL', 'NET'][lvl - 1]}-{c}-{rng.randint(1, 99)}", "cc": c, "lvl": lvl})
    prov: Dict[int, List[int]] = defaultdict(list)
    cust: Dict[int, List[int]] = defaultdict(list)
    peers: Dict[int, List[int]] = defaultdict(list)
    degw: Counter = Counter({n["asn"]: 5 for n in nodes})
    for n in nodes:
        if n["lvl"] == 0:
            continue
        cands = [m for m in nodes if m["lvl"] < n["lvl"]]
        k = rng.choice([1, 1, 2, 2, 3])
        for _ in range(k):
            p = rng.choices(cands, [degw[m["asn"]] for m in cands])[0]["asn"]
            if p not in prov[n["asn"]]:
                prov[n["asn"]].append(p)
                cust[p].append(n["asn"])
                degw[p] += 1
    for lv in range(0, 3):
        same = [n["asn"] for n in nodes if n["lvl"] == lv]
        for _ in range(60 if lv else 30):
            a, b = rng.sample(same, 2)
            if b not in peers[a]:
                peers[a].append(b)
                peers[b].append(a)
    memo: Dict[int, Set[int]] = {}

    def cone(a: int) -> Set[int]:
        if a not in memo:
            s = {a}
            for c in cust[a]:
                s |= cone(c)
            memo[a] = s
        return memo[a]
    order = sorted(nodes, key=lambda n: (-len(cone(n["asn"])), -len(cust[n["asn"]]), n["asn"]))
    rank = {n["asn"]: i + 1 for i, n in enumerate(order)}
    stubs = [n for n in nodes if n["lvl"] == 3]
    bad = rng.sample(stubs, 18)
    badset = {b["asn"] for b in bad}
    ctx = {"UA", "RU", "BY", "IR", "EG", "TR"}
    rir_of = {"EU": "RIPENCC", "AS": "APNIC", "NA": "ARIN", "SA": "LACNIC", "AF": "AFRINIC", "OC": "APNIC"}
    results = []
    prefix_of: Dict[int, str] = {}
    for n in nodes:
        a, c = n["asn"], n["cc"]
        prefix_of[a] = f"{rng.choice([x for x in range(2, 223) if x not in (10, 127, 100, 172, 192, 198, 203)])}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.0/24"
        isb = a in badset
        age = rng.randint(20, 280) if isb else rng.randint(4000, 9000) if n["lvl"] == 0 else int(rng.expovariate(1 / 1800)) + 60
        cs = cone(a)
        npf = max(1, int(len(cs) * 1.5 + rng.expovariate(1 / 6)))
        rp = {"valid": 0, "invalid": 0, "unknown": 0}
        for _ in range(min(8, npf)):
            rp[rng.choices(["valid", "invalid", "unknown"], [0.2 if isb else 0.7, 0.3 if isb and rng.random() < 0.6 else 0.01, 0.3])[0]] += 1
        asn_drop = isb and rng.random() < 0.35
        c2 = rng.randint(1, 5) if isb and rng.random() < 0.4 else 0
        nm = n["name"] if not isb else rng.choice(["BULLETPROOF-HOSTING-%d" % rng.randint(1, 9), "OFFSHORE-VPS-%d" % rng.randint(1, 9), n["name"]])
        micro = len(cs) < 100 and not cust[a] and rank[a] > 20000 or (isb and rng.random() < 0.6)
        up, dw = len(prov[a]) + rng.randint(0, 3), len(cust[a]) + rng.randint(0, 3)
        s, f = 0, []

        def add(p: int, why: str) -> None:
            nonlocal s
            s += p
            f.append(f"{p:+d} {why}")
        if asn_drop:
            add(60, "ASN listé Spamhaus ASN-DROP")
        if c2:
            add(min(30, 5 * c2), f"{c2} C2 botnet actifs (Feodo)")
        if rp["invalid"]:
            add(15, f"{rp['invalid']}/{sum(rp.values())} préfixes RPKI-invalides")
        elif rp["valid"] == 0 and sum(rp.values()) >= 5:
            add(4, "aucun ROA sur l'échantillon")
        if age < 90:
            add(15, f"ASN alloué il y a {age} j")
        elif age < 365:
            add(8, f"ASN alloué il y a {age} j")
        if micro:
            add(15, f"micro-ASN (cône={len(cs)}, rang {rank[a] + 20000})")
        if c in ctx:
            add(5, f"pays du contexte de surveillance ({c}) — contexte, pas culpabilité")
        if any(k in nm.lower() for k in ("bulletproof", "offshore")):
            add(20, "mot-clé « bulletproof/offshore » dans le nom")
        if n["lvl"] <= 1:
            add(-8, "présent dans PeeringDB")
        if up > 10:
            add(-5, f"multi-homing ({up} upstreams)")
        if n["lvl"] == 0:
            add(-20, "Tier-1 / clique CAIDA")
        s = max(0, min(100, s))
        lvl = "FAIBLE" if s < 15 else "MODÉRÉ" if s < 35 else "ÉLEVÉ" if s < 60 else "CRITIQUE"
        geo = COUNTRY.get(c, (0, 0, "EU"))
        allocated = datetime.fromtimestamp(t_end - age * 86400, tz=timezone.utc).strftime("%Y-%m-%d")
        results.append({"asn": a, "name": nm, "org_name": nm, "country": c, "rir": rir_of.get(geo[2], "RIPENCC"), "allocated": allocated, "age_days": age, "rank": rank[a], "clique": n["lvl"] == 0,
                        "cone_asns": len(cs), "cone_prefixes": npf, "cone_addresses": npf * 2 ** rng.randint(8, 11), "providers": len(prov[a]), "peers": len(peers[a]), "customers": len(cust[a]),
                        "upstreams": up, "downstreams": dw, "prefixes_count": npf, "rpki": {k: v for k, v in rp.items() if v}, "peeringdb": n["lvl"] <= 1, "asn_drop": asn_drop,
                        "drop_prefixes": [prefix_of[a]] if asn_drop else [], "c2_count": c2, "is_tier1": n["lvl"] == 0, "is_micro_asn": bool(micro), "risk_score": s, "risk_level": lvl,
                        "risk_factors": f, "data_gaps": [], "source_ip": None, "cone_size": len(cs)})
    (out / "explore.json").write_text(json.dumps({"generated": fmt_ts(t_end, "%Y-%m-%d %H:%M:%S UTC"), "tool": "TelecomExplorer v2.0.0", "count": len(results), "results": results}, indent=1, ensure_ascii=False), encoding="utf-8")
    with (out / "edges.rel").open("w") as fh:
        fh.write("# démo, format CAIDA as-rel : provider|customer|-1 ; peer|peer|0\n")
        for p, cs_ in cust.items():
            for c_ in cs_:
                fh.write(f"{p}|{c_}|-1|demo\n")
        for a, bs in peers.items():
            for b in bs:
                if a < b:
                    fh.write(f"{a}|{b}|0|demo\n")
    # alertes
    al: List[Dict[str, Any]] = []
    byc: Dict[str, List[int]] = defaultdict(list)
    for n in nodes:
        byc[n["cc"]].append(n["asn"])
    t1 = [a for a, _, _ in tier1]
    mine = [n["asn"] for n in nodes if n["lvl"] == 2][:3]

    def mk(kind: str, sev: str, ts: float, title: str, ent: Dict[str, Any], ev: Dict[str, Any], conf: float, src: List[str], summ: str = "", count: int = 1) -> None:
        al.append({"time": fmt_ts(ts, "%Y-%m-%d %H:%M:%S UTC"), "kind": kind, "severity": sev, "confidence": round(conf, 2), "title": title, "summary": summ,
                   "entities": {k: v for k, v in ent.items() if v not in (None, "", [])}, "evidence": ev, "sources": src, "recommendations": [], "count": count})
    nm = {n["asn"]: n for n in nodes}
    for i in range(7):  # hijacks + conséquences corrélées
        t = t_start + rng.uniform(0.05, 0.95) * (t_end - t_start)
        hj = rng.choice(list(badset))
        vc = mine[i % 3] if i < 5 else rng.choice([n["asn"] for n in nodes if n["lvl"] == 2])
        pfx = prefix_of[vc]
        path = [rng.choice(t1), rng.choice(t1), hj]
        inval = rng.random() < 0.7
        sev = "CRITICAL" if inval and vc in mine else "HIGH"
        ev = {"expected_origins": [vc], "sample_path": path, "baseline": "déclarée", "rpki": "invalid" if inval else "valid", "peers": rng.randint(3, 14),
              "hijacker_info": {"name": nm[hj]["name"], "cc": nm[hj]["cc"], "allocated": results[[r["asn"] for r in results].index(hj)]["allocated"]}}
        mk("BGP_ORIGIN_HIJACK", sev, t, f"{pfx} annoncé par AS{hj} (origine inattendue)", {"prefix": pfx, "victim_asn": [vc], "hijacker_asn": hj}, ev, rng.uniform(0.7, 0.97), ["RIPE RIS Live", "RIPEstat RPKI"],
           f"Attendu : AS{vc}", rng.randint(1, 6))
        if rng.random() < 0.7:
            mk("BGP_WITHDRAWAL_STORM", "HIGH", t + rng.uniform(60, 600), f"{pfx} : {rng.randint(4, 9)} pairs RIS ont retiré la route", {"prefix": pfx, "victim_asn": [vc]}, {"withdrawing_peers": 6}, 0.8, ["RIPE RIS Live"])
        if rng.random() < 0.6:
            mk("OUTAGE_ASN", "MEDIUM", t + rng.uniform(300, 1500), f"Radar : anomalie de trafic AS{vc}", {"asn": vc}, {"type": "ORIGIN"}, 0.55, ["Cloudflare Radar"])
        if rng.random() < 0.5:
            mk("BGP_SUBPREFIX_HIJACK", "HIGH", t + 30, f"{pfx[:-3]}/25 par AS{hj}", {"prefix": pfx, "victim_asn": [vc], "hijacker_asn": hj}, {"sample_path": path}, 0.7, ["RIPE RIS Live"])
    for i in range(6):  # fuites
        t = t_start + rng.uniform(0, 1) * (t_end - t_start)
        lk = rng.choice([n["asn"] for n in nodes if n["lvl"] >= 2])
        a1, a2 = rng.sample(t1, 2)
        og = rng.choice(list(nm))
        mk("BGP_ROUTE_LEAK", "MEDIUM", t, f"Fuite probable : AS{lk} transite entre Tier-1 AS{a1} et AS{a2}", {"leaker_asn": lk, "origin_asn": og}, {"sample_path": [rng.choice(t1), a1, lk, a2, og], "t1": [a1, a2]}, 0.56, ["RIPE RIS Live"])
        if rng.random() < 0.6:
            mk("BGP_ROUTE_LEAK", "HIGH", t + 120, f"Radar : fuite de route par AS{lk}", {"leaker_asn": lk, "country": [nm[lk]["cc"]]}, {"prefix_count": rng.randint(20, 900)}, 0.6, ["Cloudflare Radar"])
    for cc, tt in (("IR", 0.3), ("UA", 0.55), ("EG", 0.8)):  # pannes pays
        t = t_start + tt * (t_end - t_start)
        mk("OUTAGE_COUNTRY", "CRITICAL" if cc in ("IR", "UA") else "HIGH", t, f"IODA : coupure détectée — {cc} (3 événement(s), sources bgp, ping-slash24, merit-nt)", {"country": cc}, {"sources": ["bgp", "ping", "merit"]}, 0.9, ["IODA"])
        mk("OUTAGE_COUNTRY", "HIGH", t + 120, f"Radar : coupure {cc}", {"country": cc}, {"outage": {"outageCause": "GOVERNMENT_DIRECTED"}}, 0.7, ["Cloudflare Radar"])
        for asn in byc[cc][:5]:
            mk("BGP_WITHDRAWAL_STORM", "HIGH", t - rng.uniform(0, 900), f"{prefix_of[asn]} : {rng.randint(5, 9)}/9 pairs RIS ont retiré la route", {"prefix": prefix_of[asn], "victim_asn": [asn], "country": cc}, {"withdrawing_peers": 7}, 0.8, ["RIPE RIS Live"])
    for cc in ("RU", "TR", "IR", "MM"):
        mk("CENSOR_SPIKE", "MEDIUM", t_start + rng.uniform(0.1, 0.9) * (t_end - t_start), f"OONI : pic d'anomalies web au {cc}", {"country": cc}, {"z": 6.1}, 0.5, ["OONI"])
    for dom in ("example.org", "mail.example.org", "bank.example"):
        t = t_start + rng.uniform(0.2, 0.9) * (t_end - t_start)
        mk("DNS_NS_CHANGE", "HIGH", t, f"{dom} : jeu de serveurs NS entièrement remplacé", {"domain": dom}, {"old": ["a.ns.cloudflare.com"], "new": ["ns1.evil-dns.net"]}, 0.7, ["DoH", "Cymru"])
        mk("DNS_ANSWER_ASN_CHANGE", "MEDIUM", t + 60, f"{dom} : hébergement dans un nouvel ASN", {"domain": dom}, {"new_asns": [rng.choice(list(badset))]}, 0.45, ["DoH", "Cymru"])
    mk("DNS_RESOLVER_DIVERGENCE", "HIGH", t_end - 4000, "bank.example : le résolveur local pointe vers des ASN jamais vus via DoH", {"domain": "bank.example"}, {"system_asns": [666]}, 0.75, ["DoH", "Cymru"])
    for cc in ("FR", "DE", "FR"):
        mk("DDOS_SURGE", "HIGH", t_start + rng.uniform(0.3, 1) * (t_end - t_start), f"Radar L7 : pic d'attaques vers {cc} (×4.2 vs médiane)", {"country": cc}, {"z": 9.4}, 0.6, ["Cloudflare Radar"])
    for cc in ("EE", "LV"):
        mk("CABLE_DEPENDENCY", "MEDIUM", t_end - rng.uniform(100, 40000), f"{cc} : fragilité de transit en hausse", {"country": cc}, {"fragility_score": 71}, 0.5, ["RIPEstat", "Cymru"])
    for _ in range(90):  # bruit de fond
        t = t_start + rng.random() * (t_end - t_start)
        k = rng.choices(["BGP_UPDATE_STORM", "BGP_BOGON_PREFIX", "BGP_PATH_LOOP", "BGP_DROP_ASN_ORIGIN", "DNS_FAST_FLUX", "BGP_NEW_UPSTREAM", "BGP_TRANSIT_DETOUR"], [5, 4, 3, 2, 2, 3, 2])[0]
        a = rng.choice(list(nm))
        pfx = prefix_of[a]
        if k == "BGP_UPDATE_STORM":
            mk(k, "MEDIUM", t, f"{pfx} : tempête d'updates ({rng.randint(40, 400)}/min)", {"prefix": pfx}, {"z": 7.2}, 0.6, ["RIPE RIS Live"])
        elif k == "BGP_BOGON_PREFIX":
            mk(k, "MEDIUM", t, "Préfixe bogon annoncé : 10.%d.0.0/16" % rng.randint(1, 250), {"prefix": "10.%d.0.0/16" % rng.randint(1, 250), "origin_asn": a}, {"sample_path": [rng.choice(t1), a]}, 0.5, ["RIPE RIS Live"])
        elif k == "BGP_PATH_LOOP":
            mk(k, "LOW", t, f"Boucle dans le chemin AS pour {pfx}", {"prefix": pfx}, {"sample_path": [rng.choice(t1), a, rng.choice(t1), a, a, rng.choice(t1)]}, 0.4, ["RIPE RIS Live"])
        elif k == "BGP_DROP_ASN_ORIGIN":
            hb = rng.choice(list(badset))
            mk(k, "HIGH", t, f"AS{hb} listé Spamhaus ASN-DROP annonce {prefix_of[hb]}", {"origin_asn": hb, "prefix": prefix_of[hb]}, {"sample_path": [rng.choice(t1), hb]}, 0.6, ["RIPE RIS Live"])
        elif k == "DNS_FAST_FLUX":
            mk(k, "LOW", t, "cdn%d.example : TTL ≤ 60 s avec 12 IP / 5 ASN" % rng.randint(1, 5), {"domain": "cdn%d.example" % rng.randint(1, 5)}, {"min_ttl": 30}, 0.3, ["DoH", "Cymru"])
        elif k == "BGP_NEW_UPSTREAM":
            mk(k, "MEDIUM", t, f"{pfx} : voisin inédit", {"prefix": pfx, "origin_asn": a, "asn": rng.choice(t1)}, {"sample_path": [rng.choice(t1), rng.choice(t1), a]}, 0.5, ["RIPE RIS Live"])
        else:
            mk(k, "MEDIUM", t, f"{pfx} : transit par un AS surveillé", {"prefix": pfx, "asn": [4134]}, {"sample_path": [4134, rng.choice(t1), a]}, 0.5, ["RIPE RIS Live"])
    al.sort(key=lambda a: a["time"])
    with (out / "alerts.jsonl").open("w", encoding="utf-8") as fh:
        for a in al:
            fh.write(json.dumps(a, ensure_ascii=False) + "\n")
    # flux
    T0 = t_end - 900
    rows = []
    clients = [f"{rng.randint(2, 222)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(120)]
    for w in range(50):
        for j in range(30):
            rows.append((T0 + w * 10 + j * 0.3, rng.choice(clients), "203.0.113.10", rng.randint(30000, 60000), 443, 6, rng.randint(400, 1500), rng.randint(1, 12)))
    blocks = [(rng.randint(2, 222), rng.randint(0, 255)) for _ in range(6)]
    for w in range(50, 54):
        for j in range(320):
            b = rng.choice(blocks)
            rows.append((T0 + w * 10 + j * 0.03, f"{b[0]}.{b[1]}.{rng.randint(0, 255)}.{rng.randint(1, 254)}", "203.0.113.10", 53, rng.randint(1024, 65535), 17, rng.randint(2500, 3500), 30))
    for w in range(54, 57):
        for j in range(400):
            rows.append((T0 + w * 10 + j * 0.025, f"{rng.randint(2, 222)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}", "203.0.113.10", rng.randint(1024, 65535), 80, 6, 120, 2))
    for w in range(57, 66):
        for j in range(30):
            rows.append((T0 + w * 10 + j * 0.3, rng.choice(clients), "203.0.113.10", rng.randint(30000, 60000), 443, 6, rng.randint(400, 1500), rng.randint(1, 12)))
    with (out / "flows.csv").open("w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["ts", "src", "dst", "sport", "dport", "proto", "bytes", "pkts"])
        wr.writerows(rows)
    pl = [prefix_of[a] for a in list(badset) + rng.sample(list(nm), 80)]
    for o1 in rng.sample([x for x in range(2, 223) if x not in (10, 127)], 38):  # « régions » d'espace alloué
        o2 = rng.randint(0, 255)
        for _ in range(rng.randint(30, 260)):
            L = rng.choice([16, 17, 18, 19, 20, 21, 22, 24])
            o2b = min(255, max(0, o2 + rng.randint(-24, 24)))
            pl.append(f"{o1}.{o2b}.{rng.randint(0, 255) & (0xFF << max(0, 24 - L) & 0xFF)}.0/{L}" if L > 16 else f"{o1}.{o2b}.0.0/16")
    (out / "prefixes.txt").write_text("# liste de préfixes (démo)\n" + "\n".join(pl) + "\n")
    # fragilité (sortie JSON brute de `fragility`)
    with (out / "fragility.jsonl").open("w", encoding="utf-8") as fh:
        for cc in ("EE", "LV", "LT", "FI", "UA", "MD", "GE"):
            js = [(k, round(rng.uniform(0.05, 0.4), 2)) for k in rng.sample(["SE", "DE", "RU", "RO", "GB", "NL", "US", "PL"], 4)]
            fh.write(json.dumps({"country": cc, "as_analyzed": 25, "hhi": round(rng.uniform(0.08, 0.35), 3), "single_homed_share": round(rng.uniform(0.1, 0.5), 2), "foreign_transit_share": round(rng.uniform(0.3, 0.85), 2),
                                 "top_foreign_jurisdictions": sorted(js, key=lambda x: -x[1]), "top_upstreams": [], "fragility_score": round(rng.uniform(30, 78), 1)}) + "\n")
    # SQLite façon Sentinel
    db = out / "sentinel.sqlite"
    if db.exists():
        db.unlink()
    con = sqlite3.connect(db)
    con.executescript("""CREATE TABLE cache(key TEXT PRIMARY KEY, data TEXT, fetched_at INTEGER);
        CREATE TABLE kv(ns TEXT, k TEXT, v TEXT, updated INTEGER, PRIMARY KEY(ns, k));
        CREATE TABLE series(name TEXT, ts INTEGER, value REAL);
        CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT, kind TEXT, severity INTEGER, ts_first REAL, ts_last REAL, count INTEGER, title TEXT, summary TEXT,
            entities TEXT, evidence TEXT, confidence REAL, sources TEXT, recommendations TEXT);""")
    for i, a in enumerate(al):
        ts = parse_time(a["time"])
        con.execute("INSERT INTO alerts(dedup_key,kind,severity,ts_first,ts_last,count,title,summary,entities,evidence,confidence,sources,recommendations) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (str(i), a["kind"], SEV_NAMES.index(a["severity"]), ts, ts + rng.randint(0, 1200), a["count"], a["title"], a["summary"], json.dumps(a["entities"]), json.dumps(a["evidence"]), a["confidence"], json.dumps(a["sources"]), "[]"))
    for cc, base in (("EE", 48), ("LV", 55), ("LT", 52), ("FI", 40), ("UA", 66)):
        v = base
        for k in range(70):
            v += rng.gauss(0, 1.2)
            val = v + (18 if cc == "EE" and k >= 66 else 0) + (14 if cc == "UA" and 35 <= k < 38 else 0)
            con.execute("INSERT INTO series VALUES (?,?,?)", (f"fragility:{cc}", int(t_end - (70 - k) * 21600), val))
    for dom, ns, asns in (("example.org", ["a.ns.cloudflare.com", "b.ns.cloudflare.com"], [13335]), ("mail.example.org", ["ns1.hoster.net", "ns2.hoster.net"], [64500, 13335]),
                          ("bank.example", ["ns1.gandi.net", "ns2.gandi.net"], [29169]), ("news.example", ["a.ns.cloudflare.com"], [13335, 16509])):
        con.execute("INSERT INTO kv VALUES ('dns',?,?,?)", (dom, json.dumps({"ns": ns, "asns": asns}), int(t_end)))
    con.execute("INSERT INTO kv VALUES ('baseline','assets',?,?)", (json.dumps({"built": t_end, "assets": {prefix_of[a]: {"origins": [a], "upstreams": prov[a]} for a in mine}}), int(t_end)))
    con.commit()
    con.close()
    return sorted(str(p) for p in out.iterdir())


# ═══════════════════════════════════════════════════════════════════════════
# OPTIONS PAR VISUALISATION, --set, ARGUMENTS COMPOSÉS
# ═══════════════════════════════════════════════════════════════════════════
SUBP: Dict[str, argparse.ArgumentParser] = {}
COMMON_DESTS: List[str] = []


def _conv(sp: Optional[argparse.ArgumentParser], key: str, val: str) -> Any:
    act = next((a for a in (sp._actions if sp else []) if a.dest == key), None)
    if act is not None:
        if isinstance(act, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
            return _bool(val)
        if act.nargs in ("+", "*") or (isinstance(act.nargs, int) and act.nargs > 1):
            parts = csv_list(val)
            return [act.type(p) if act.type else p for p in parts]
        if act.type:
            try:
                return act.type(val)
            except Exception:
                warn(f"--set {key}={val} : valeur invalide, ignorée")
                return getattr(act, "default", None)
        return val
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d*\.\d+(e-?\d+)?", val):
        return float(val)
    if val.lower() in ("true", "false", "yes", "no", "on", "off"):
        return _bool(val)
    return val


def parse_sets(items: Optional[Sequence[str]]) -> List[Tuple[Optional[str], str, str]]:
    out = []
    for it in items or []:
        if "=" not in it:
            warn(f"--set {it!r} : attendu [viz.]clé=valeur")
            continue
        k, v = it.split("=", 1)
        scope = None
        if "." in k and k.split(".", 1)[0] in VIZ:
            scope, k = k.split(".", 1)
        out.append((scope, k.strip().replace("-", "_"), v.strip()))
    return out


def vargs(A: Any, name: str, overrides: Optional[Dict[str, Any]] = None) -> argparse.Namespace:
    """Namespace complet pour la viz `name` : défauts de la viz + options communes de A + overrides + --set."""
    ns = SUBP[name].parse_args([])
    for d in COMMON_DESTS:
        if hasattr(A, d):
            setattr(ns, d, getattr(A, d))
    for k, v in (overrides or {}).items():
        setattr(ns, k, v)
    for scope, k, v in parse_sets(opt(A, "set")):
        if scope in (None, name):
            setattr(ns, k, _conv(SUBP[name], k, v))
    return ns


def apply_sets_inplace(A: Any, name: str) -> None:
    for scope, k, v in parse_sets(opt(A, "set")):
        if scope in (None, name):
            setattr(A, k, _conv(SUBP.get(name), k, v))


# ═══════════════════════════════════════════════════════════════════════════
# COMMANDES
# ═══════════════════════════════════════════════════════════════════════════
def cmd_list(A: Any) -> int:
    groups: Dict[str, List[Viz]] = defaultdict(list)
    for v in VIZ.values():
        groups[v.group].append(v)
    ds = None
    if opt(A, "inputs"):
        ds = load_dataset(A)
    for g, vs in groups.items():
        print(f"\n■ {g}")
        for v in vs:
            mark = ""
            if ds is not None:
                mark = " ✔" if viz_available(v, ds) else " ✘"
            pl = " [plotly]" if v.plotly else ""
            print(f"  {v.name:<18}{mark:<2} {v.doc}{pl}   (données : {', '.join(v.needs) or '—'})")
    print(f"\n{len(VIZ)} visualisations dont {sum(1 for v in VIZ.values() if v.plotly)} avec version interactive (--engine plotly).")
    print("Thèmes   : " + ", ".join(THEMES))
    print("Palettes : " + ", ".join(PALETTES))
    print("Cartes de couleurs : tout nom matplotlib (turbo, viridis, magma, Spectral, coolwarm…), avec --cmap / --cmap-reverse")
    return 0


def cmd_inspect(A: Any) -> int:
    ds = load_dataset(A)
    print("── Jeu de données ──")
    print(f"ASN (explore)  : {len(ds.asns)}")
    if ds.asns:
        lv = Counter(r["risk_level"] for r in ds.asns)
        cn = Counter(r["country"] for r in ds.asns)
        print("  niveaux      : " + ", ".join(f"{k}={v}" for k, v in lv.most_common()))
        print("  pays (top 8) : " + ", ".join(f"{k}={v}" for k, v in cn.most_common(8)))
        print("  champs       : " + ", ".join(sorted({k for r in ds.asns[:50] for k in r if not isinstance(r[k], (dict, list))})[:40]))
    print(f"Alertes        : {len(ds.alerts)}")
    if ds.alerts:
        t0, t1 = ds.alerts[0]["ts"], ds.alerts[-1]["ts"]
        print(f"  période      : {fmt_ts(t0)} → {fmt_ts(t1)}")
        print("  types        : " + ", ".join(f"{k}={v}" for k, v in Counter(a["kind"] for a in ds.alerts).most_common(8)))
        print("  sévérités    : " + ", ".join(f"{k}={v}" for k, v in Counter(SEV_NAMES[a["sev"]] for a in ds.alerts).most_common()))
    print(f"Arêtes AS      : {len(ds.edges)}")
    print(f"Préfixes       : {len(ds.prefixes)}")
    print(f"Flux           : {len(ds.flows) if ds.flows is not None else 0}")
    print(f"Séries         : {len(ds.series)} ({', '.join(list(ds.series)[:6])}{'…' if len(ds.series) > 6 else ''})")
    print(f"Fragilité      : {len(ds.fragility)} pays")
    print(f"DNS            : {len(ds.dns)} domaines")
    ok = [v.name for v in VIZ.values() if viz_available(v, ds)]
    ko = [v.name for v in VIZ.values() if not viz_available(v, ds)]
    print(f"\nVisualisations possibles ({len(ok)}) : {', '.join(ok)}")
    if ko:
        print(f"Non disponibles faute de données ({len(ko)}) : {', '.join(ko)}")
    return 0


def cmd_demo(A: Any) -> int:
    files = make_demo(A.outdir, A.seed, A.n_as)
    print(f"✔ jeu de démonstration écrit dans {A.outdir}/ :")
    for f in files:
        print(f"   {f}")
    print(f"\nEssayez :  python {Path(sys.argv[0]).name} gallery {A.outdir}/*")
    return 0


def _run_one(v: Viz, ds: Dataset, A: Any, interactive: bool = False) -> Tuple[str, List[Path], str]:
    """→ (statut, fichiers, message)  statut ∈ ok|skip|fail"""
    try:
        va = vargs(A, v.name)
        va.engine = "plotly" if interactive else "mpl"
        paths = render_viz(v, ds, va)
        return "ok", paths, ""
    except NoData as e:
        return "skip", [], str(e)
    except Exception as e:
        if opt(A, "debug"):
            traceback.print_exc()
        return "fail", [], f"{type(e).__name__}: {e}"


def cmd_gallery(A: Any) -> int:
    ds = load_dataset(A)
    out = Path(opt(A, "output") or "viz_out")
    out.mkdir(parents=True, exist_ok=True)
    only = set(csv_list(opt(A, "only")))
    skip = set(csv_list(opt(A, "skip")))
    grp = set(x.lower() for x in csv_list(opt(A, "group")))
    A.output = str(out)
    rows = []
    for v in VIZ.values():
        if only and v.name not in only or v.name in skip or grp and v.group.lower() not in grp:
            continue
        if not viz_available(v, ds):
            rows.append((v, "skip", [], "données absentes : " + ", ".join(v.needs)))
            continue
        t = time.time()
        st, ps, msg = _run_one(v, ds, A)
        extra: List[Path] = []
        if opt(A, "interactive") and v.plotly and st == "ok":
            st2, ps2, m2 = _run_one(v, ds, A, interactive=True)
            if st2 == "ok":
                extra = ps2
        rows.append((v, st, ps + extra, msg))
        sym = {"ok": "✔", "skip": "·", "fail": "✘"}[st]
        print(f"  {sym} {v.name:<18} {time.time() - t:5.1f}s {msg}")
    ok = sum(1 for r in rows if r[1] == "ok")
    bad = sum(1 for r in rows if r[1] == "fail")
    th = THEME
    h = [f"<!doctype html><meta charset=utf-8><title>TelecomViz — galerie</title><style>body{{background:{th['bg']};color:{th['fg']};font:14px system-ui,sans-serif;margin:24px}}"
         f"h1{{font-weight:600}} h2{{margin-top:32px;border-bottom:1px solid {th['grid']};padding-bottom:4px}} .g{{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:16px}}"
         f".c{{background:{th['panel']};border:1px solid {th['grid']};border-radius:8px;padding:8px}} .c img{{width:100%;border-radius:4px}} .m{{color:{th['muted']};font-size:12px}} a{{color:#6aa9ff}}"
         f".f{{color:#ff6b6b}}</style><h1>TelecomViz · galerie</h1><p class=m>{ok} visualisations générées, {bad} en échec, {len(rows) - ok - bad} ignorées · {fmt_ts(time.time())}</p>"]
    cur = None
    for v, st, ps, msg in rows:
        if v.group != cur:
            if cur is not None:
                h.append("</div>")
            h.append(f"<h2>{html.escape(v.group)}</h2><div class=g>")
            cur = v.group
        body = ""
        for p in ps:
            if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".svg", ".webp", ".gif"):
                body += f"<a href='{html.escape(p.name)}'><img loading=lazy src='{html.escape(p.name)}'></a>"
            else:
                body += f"<div><a href='{html.escape(p.name)}'>↗ {html.escape(p.name)}</a></div>"
        if st != "ok":
            body = f"<div class={'f' if st == 'fail' else 'm'}>{html.escape(msg)}</div>"
        h.append(f"<div class=c><b>{v.name}</b><div class=m>{html.escape(v.doc)}</div>{body}</div>")
    h.append("</div>")
    (out / "index.html").write_text("".join(h), encoding="utf-8")
    print(f"\n{ok} OK · {bad} échec(s) · {len(rows) - ok - bad} ignorée(s) → {out / 'index.html'}")
    return 1 if bad and opt(A, "strict") else 0


def cmd_dashboard(A: Any) -> int:
    ds = load_dataset(A)
    names = csv_list(A.panels) if A.panels else [v.name for v in VIZ.values() if viz_available(v, ds)][: A.max_panels]
    names = [n for n in names if n in VIZ]
    tiles: List[Tuple[str, np.ndarray]] = []
    for n in names:
        v = VIZ[n]
        if not viz_available(v, ds):
            warn(f"{n} : données absentes")
            continue
        try:
            va = vargs(A, n, {"title": None, "subtitle": None, "no_title": True, "watermark": None, "no_watermark": True})
            tiles.append((n, render_bytes(v, ds, va, dpi=A.tile_dpi)))
        except NoData as e:
            warn(f"{n} : {e}")
        except Exception as e:
            warn(f"{n} : {type(e).__name__}: {e}")
    if not tiles:
        warn("aucun panneau rendu")
        return 2
    apply_theme(A)
    cols = max(1, min(A.cols, len(tiles)))
    rws = math.ceil(len(tiles) / cols)
    fig = plt.figure(figsize=(A.cell_w * cols, A.cell_h * rws + 0.9), facecolor=THEME["bg"])
    gs = fig.add_gridspec(rws, cols, left=0.01, right=0.99, top=1 - 0.9 / (A.cell_h * rws + 0.9), bottom=0.01, wspace=0.02, hspace=0.08)
    for i, (n, img) in enumerate(tiles):
        ax = fig.add_subplot(gs[i // cols, i % cols])
        ax.imshow(img)
        ax.set_axis_off()
        ax.set_title(textwrap.shorten(f"{n} — {VIZ[n].doc}", 70, placeholder="…"), fontsize=8, color=THEME["muted"], loc="left")
    fig.suptitle(opt(A, "title") or "TelecomViz · tableau de bord", color=THEME["fg"], fontsize=16, x=0.012, ha="left", y=0.985)
    fig.text(0.012, 1 - 0.55 / (A.cell_h * rws + 0.9), f"{len(ds.asns)} ASN · {len(ds.alerts)} alertes · {fmt_ts(time.time())}", color=THEME["muted"], fontsize=9)
    A.output = opt(A, "output")
    paths = targets(A, "dashboard", "", csv_list(opt(A, "format", "png")) or ["png"])
    for p in paths:
        save_fig(fig, p, A)
        print(f"✔ {p}")
    plt.close(fig)
    return 0


def cmd_animate(A: Any) -> int:
    from PIL import Image
    raw = Dataset()
    files = list(opt(A, "inputs", []) or []) + list(opt(A, "edges", []) or []) + list(opt(A, "prefix_file", []) or []) or discover_inputs()
    for f in files:
        load_any(f, raw, opt(A, "max_flows", 2_000_000))
    raw.finalize()
    if A.view not in VIZ:
        warn(f"vue inconnue : {A.view} (voir `list`)")
        return 2
    v = VIZ[A.view]
    t0, t1 = raw.time_range()
    t0 = parse_when(opt(A, "since"), t1) or t0
    t1 = parse_when(opt(A, "until"), t1) or t1
    n = max(2, A.frames)
    trail = parse_dur(A.trail, 6 * 3600) if A.trail else (t1 - t0) / 4
    ov: Dict[str, Any] = {}
    if A.view in ("asn-polar", "world-map", "asn-scatter", "alert-network"):
        ov["color_by"] = "sev_max"
    imgs = []
    base = copy.deepcopy(raw)
    for i in range(n):
        t = t0 + (t1 - t0) * (i + 1) / n
        lo = t - trail if not A.cumulative else t0
        d = copy.deepcopy(base)
        d.alerts = [a for a in d.alerts if lo <= a["ts"] <= t]
        for r in d.asns:
            r["alerts_n"], r["sev_max"] = 0.0, -1.0
        if d.flows is not None and len(d.flows):
            m = (d.flows.ts >= lo) & (d.flows.ts <= t)
            if m.any():
                idx = np.nonzero(m)[0]
                f = d.flows
                d.flows = Flows(f.ts[m], f.src_i[m], f.fam[m], f.sport[m], f.dport[m], f.bytes[m], f.pkts[m], [f.src[j] for j in idx], [f.dst[j] for j in idx])
        d.finalize()
        d = apply_filters(d, argparse.Namespace(**{k: getattr(A, k, None) for k in COMMON_DESTS if k not in ("since", "until", "last")}))
        va = vargs(A, A.view, {**ov, "subtitle": f"{fmt_ts(lo)} → {fmt_ts(t)}", "since": None, "until": None, "last": None})
        try:
            arr = render_bytes(v, d, va, dpi=A.frame_dpi)
        except NoData as e:
            warn(f"image {i + 1}/{n} : {e}")
            continue
        imgs.append(Image.fromarray((arr[..., :3] * 255).astype("uint8")))
        print(f"\r  image {i + 1}/{n}", end="", flush=True)
    print()
    if not imgs:
        warn("aucune image produite")
        return 2
    w, h = imgs[0].size
    imgs = [im.resize((w, h)) if im.size != (w, h) else im for im in imgs]
    out = Path(opt(A, "output") or f"{A.view}-anim.gif")
    if out.suffix.lower() not in (".gif", ".mp4", ".webp"):
        out.mkdir(parents=True, exist_ok=True)
        out = out / f"{A.view}-anim.{A.anim_format}"
    out.parent.mkdir(parents=True, exist_ok=True)
    dur = int(1000 / max(1, A.fps))
    if out.suffix.lower() == ".mp4":
        ff = shutil.which("ffmpeg")
        if not ff:
            warn("ffmpeg introuvable : sortie GIF à la place")
            out = out.with_suffix(".gif")
        else:
            tmp = Path(tempfile.mkdtemp())
            for i, im in enumerate(imgs):
                im.save(tmp / f"f{i:04d}.png")
            os.system(f'"{ff}" -y -loglevel error -framerate {A.fps} -i "{tmp}/f%04d.png" -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" -pix_fmt yuv420p "{out}"')
            shutil.rmtree(tmp, ignore_errors=True)
            print(f"✔ {out}")
            return 0
    pal = [im.convert("P", palette=Image.ADAPTIVE, colors=128) for im in imgs] if out.suffix.lower() == ".gif" else imgs
    pal[0].save(out, save_all=True, append_images=pal[1:], duration=dur, loop=0 if not A.once else 1, **({"optimize": True} if out.suffix.lower() == ".gif" else {}))
    print(f"✔ {out}  ({len(imgs)} images, {A.fps} i/s)")
    return 0


def cmd_themes(A: Any) -> int:
    names = list(THEMES)
    fig = plt.figure(figsize=(12, 1.3 * len(names) + 0.4), facecolor="#222")
    for i, n in enumerate(names):
        th = THEMES[n]
        ax = fig.add_axes((0.01, 1 - (i + 1) / len(names), 0.98, 0.9 / len(names)))
        ax.set_facecolor(th["bg"])
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1)
        ax.set_xticks([])
        ax.set_yticks([])
        for s in ax.spines.values():
            s.set_color(th["grid"])
        ax.text(0.01, 0.62, n, color=th["fg"], fontsize=13, weight="bold", transform=ax.transAxes)
        ax.text(0.01, 0.2, f"palette {th['palette']} · cmap {th['cmap']}", color=th["muted"], fontsize=8, transform=ax.transAxes)
        for k, c in enumerate(PALETTES[th["palette"]][:10]):
            ax.add_patch(plt.Rectangle((0.28 + k * 0.035, 0.3), 0.03, 0.4, color=c))
        grad = np.linspace(0, 1, 256)[None, :]
        ax.imshow(grad, extent=(0.68, 0.98, 0.3, 0.7), aspect="auto", cmap=th["cmap"])
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1)
    out = Path(opt(A, "output") or "themes.png")
    if out.suffix.lower() not in KNOWN_EXT:
        out.mkdir(parents=True, exist_ok=True)
        out = out / "themes.png"
    fig.savefig(out, dpi=opt(A, "dpi", 110), facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"✔ {out}")
    return 0


def cmd_fetch_links(A: Any) -> int:
    """SEULE commande réseau : voisins BGP des ASN (RIPEstat asn-neighbours) → fichier as-rel."""
    import urllib.request
    asns: List[int] = []
    for x in A.targets:
        if Path(x).exists():
            ds = Dataset()
            load_any(x, ds)
            asns += [r["asn"] for r in ds.finalize().asns]
        else:
            n = parse_asn(x)
            if n:
                asns.append(n)
    asns = list(dict.fromkeys(asns))[: A.max_asn]
    if not asns:
        warn("aucun ASN (donnez des AS ou un fichier explore)")
        return 2
    lines = ["# généré par TelecomViz fetch-links (RIPEstat asn-neighbours) — format CAIDA as-rel : provider|customer|-1, peer|peer|0"]
    seen: Set[Tuple[int, int, int]] = set()
    for i, a in enumerate(asns):
        url = f"https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{a}&sourceapp=TelecomViz"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "TelecomViz/1.0"}), timeout=A.timeout) as r:
                data = json.load(r)
        except Exception as e:
            warn(f"AS{a} : {type(e).__name__}: {e}")
            time.sleep(A.delay)
            continue
        for nb in (data.get("data") or {}).get("neighbours", []):
            b, ty = nb.get("asn"), nb.get("type")
            if not isinstance(b, int):
                continue
            tup = (b, a, -1) if ty == "left" else (a, b, -1) if ty == "right" else (min(a, b), max(a, b), 0)
            if tup not in seen:
                seen.add(tup)
                lines.append(f"{tup[0]}|{tup[1]}|{tup[2]}")
        print(f"\r  {i + 1}/{len(asns)} AS{a}: {len(seen)} liens", end="", flush=True)
        time.sleep(A.delay)
    print()
    out = Path(A.out)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"✔ {out} ({len(seen)} liens) — utilisez-le avec  --edges {out}")
    return 0


def cmd_selftest(A: Any) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="prisme_"))
    try:
        files = make_demo(str(tmp / "demo"), seed=A.seed, n_as=A.n_as)
        print(f"✔ démo générée ({len(files)} fichiers)")
        ns = argparse.Namespace(**{d: None for d in COMMON_DESTS})
        ns.inputs, ns.output, ns.format, ns.dpi, ns.set, ns.seed = files, str(tmp / "out"), "png", 60, [], A.seed
        ns.max_flows = 2_000_000
        ds = load_dataset(ns)
        print(f"✔ chargement : {len(ds.asns)} ASN, {len(ds.alerts)} alertes, {len(ds.flows) if ds.flows is not None else 0} flux, {len(ds.edges)} arêtes, {len(ds.series)} séries")
        res = Counter()
        for v in VIZ.values():
            if not viz_available(v, ds):
                print(f"  · {v.name:<18} ignorée (données absentes)")
                res["skip"] += 1
                continue
            st, ps, msg = _run_one(v, ds, ns)
            res[st] += 1
            print(f"  {'✔' if st == 'ok' else '·' if st == 'skip' else '✘'} {v.name:<18} {msg}")
            if st == "ok" and v.plotly and try_import("plotly") is not None:
                st2, _, m2 = _run_one(v, ds, ns, interactive=True)
                res["pl_" + st2] += 1
                if st2 == "fail":
                    print(f"      ✘ plotly {v.name}: {m2}")
        print(f"\nRésultat : {res['ok']} OK · {res['fail']} échec(s) · {res['skip']} ignorée(s) · plotly {res['pl_ok']} OK / {res['pl_fail']} échec(s)")
        return 1 if res["fail"] or res["pl_fail"] else 0
    finally:
        if not A.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print(f"(fichiers conservés dans {tmp})")


# ═══════════════════════════════════════════════════════════════════════════
# ANALYSEUR D'ARGUMENTS
# ═══════════════════════════════════════════════════════════════════════════
def _common_parser() -> argparse.ArgumentParser:
    c = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    g = c.add_argument_group("Entrées")
    g.add_argument("inputs", nargs="*", help="fichiers de Sentinel : explore .json/.jsonl/.csv, alerts.jsonl, .sentinel.sqlite, incidents.json, flux .csv, as-rel (sans fichier : auto-détection dans le dossier courant)")
    g.add_argument("--edges", action="append", default=[], metavar="FICHIER", help="liste d'arêtes AS (CAIDA as-rel 'a|b|-1' ou CSV a,b,rel) ; répétable")
    g.add_argument("--prefix-file", action="append", default=[], metavar="FICHIER", help="liste de préfixes/IP (une par ligne ou CSV) pour les cartes IPv4 ; répétable")
    g.add_argument("--max-flows", type=int, default=2_000_000, help="nombre maximum de lignes de flux lues")
    g = c.add_argument_group("Filtres (ASN / alertes)")
    g.add_argument("--country", metavar="CC,CC", help="garder ces pays (ISO2)")
    g.add_argument("--exclude-country", metavar="CC,CC")
    g.add_argument("--continent", metavar="EU,AS,…", help="AF, AS, EU, NA, SA, OC, AN")
    g.add_argument("--level", metavar="LVL,LVL", help="niveaux de risque : FAIBLE, MODÉRÉ, ÉLEVÉ, CRITIQUE, INCONNU")
    g.add_argument("--asn", metavar="AS,AS|FICHIER", help="restreindre à ces ASN (liste ou fichier)")
    g.add_argument("--min-score", type=float, help="score de risque minimal")
    g.add_argument("--max-score", type=float)
    g.add_argument("--as-class", metavar="CLASSE", help="tier1, transit, stub… (voir `inspect`)")
    g.add_argument("--since", metavar="QUAND", help="alertes depuis : '24h', '3d', 'YYYY-MM-DD[ HH:MM]' ou epoch")
    g.add_argument("--until", metavar="QUAND")
    g.add_argument("--last", metavar="DURÉE", help="raccourci : dernières 6h, 2d…")
    g.add_argument("--kind", metavar="REGEX", help="filtre sur le type d'alerte (ex: '^BGP_|DNS_')")
    g.add_argument("--source", metavar="REGEX", help="filtre sur la source de l'alerte")
    g.add_argument("--match", dest="entity_re", metavar="REGEX", help="filtre sur les entités (asn:, pfx:, cc:, dom:)")
    g.add_argument("--category", metavar="BGP,DNS,…", help="catégories d'alertes")
    g.add_argument("--severity-min", metavar="NIV", help="INFO|LOW|MEDIUM|HIGH|CRITICAL")
    g.add_argument("--min-confidence", type=float, help="confiance minimale 0-1")
    g = c.add_argument_group("Style")
    g.add_argument("--theme", choices=list(THEMES), default="caida-dark")
    g.add_argument("--bg", metavar="COULEUR", help="fond (écrase le thème)")
    g.add_argument("--fg", metavar="COULEUR", help="couleur du texte")
    g.add_argument("--palette", choices=list(PALETTES), help="palette catégorielle")
    g.add_argument("--cmap", metavar="NOM", help="colormap matplotlib (turbo, magma, Spectral…)")
    g.add_argument("--cmap-reverse", action="store_true")
    g.add_argument("--dpi", type=int, default=150)
    g.add_argument("--size", metavar="LxH", help="taille de figure en pouces, ex. 12x8")
    g.add_argument("--title", help="titre personnalisé")
    g.add_argument("--subtitle", help="sous-titre")
    g.add_argument("--font", help="famille de police (DejaVu Sans, monospace…)")
    g.add_argument("--font-size", type=float, default=9)
    g.add_argument("--alpha", type=float, help="transparence des marques (0-1)")
    g.add_argument("--no-legend", action="store_true")
    g.add_argument("--legend-loc", default=None, metavar="LOC", help="best, upper right, lower left, outside…")
    g.add_argument("--no-title", action="store_true")
    g.add_argument("--no-grid", action="store_true")
    g.add_argument("--transparent", action="store_true", help="fond transparent à l'export")
    g.add_argument("--watermark", metavar="TEXTE")
    g.add_argument("--no-watermark", action="store_true")
    g.add_argument("--label-field", metavar="CHAMP", help="champ utilisé pour les étiquettes (asn, name, country…)")
    g.add_argument("--label-top", type=int, default=None, metavar="N", help="nombre d'étiquettes affichées")
    g.add_argument("--label-size", type=float, default=7)
    g.add_argument("--top", type=int, default=None, help="limiter aux N premiers (selon --sort)")
    g.add_argument("--sort", metavar="CHAMP", help="champ de tri (risk_score, cone_asns, degree, rank, alerts_n…)")
    g.add_argument("--reverse", action="store_true", help="inverser le tri")
    g.add_argument("--seed", type=int, default=7, help="graine aléatoire (layouts reproductibles)")
    g = c.add_argument_group("Sortie")
    g.add_argument("-o", "--output", metavar="CHEMIN", help="fichier (.png/.svg/.pdf/.html…) ou dossier (défaut viz_out/)")
    g.add_argument("--format", default="png", metavar="EXT,EXT", help="format(s) : png, svg, pdf, jpg, webp, html (plusieurs séparés par des virgules)")
    g.add_argument("--name-suffix", default="", help="suffixe ajouté au nom de fichier")
    g.add_argument("--engine", choices=["mpl", "plotly"], default="mpl", help="plotly = HTML interactif (si disponible pour la viz)")
    g.add_argument("--plotly-js", default="cdn", choices=["cdn", "directory", "True", "False"], help="inclusion de plotly.js dans le HTML")
    g.add_argument("--show", action="store_true", help="afficher la fenêtre matplotlib")
    g.add_argument("--set", action="append", default=[], metavar="[viz.]clé=val", help="surcharge n'importe quelle option, utile pour gallery/dashboard/animate ; répétable")
    g.add_argument("--debug", action="store_true", help="trace complète des erreurs")
    return c


def build_parser() -> argparse.ArgumentParser:
    global COMMON_DESTS
    common = _common_parser()
    COMMON_DESTS = [a.dest for a in common._actions if a.dest != "help"]
    P = argparse.ArgumentParser(prog="TelecomViz", allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
                                description="TelecomViz « Prisme » — visualisations des données de TelecomExplorer Sentinel (style CAIDA et plus).",
                                epilog="Options communes (filtres, style, sortie) : après le nom de la commande.  `TelecomViz <viz> --help` pour les options propres à chaque viz.")
    P.add_argument("--version", action="version", version=f"TelecomViz {VERSION}")
    sub = P.add_subparsers(dest="cmd", metavar="COMMANDE")

    def mk(name: str, help_: str, parents: Sequence[argparse.ArgumentParser] = ()) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=help_, parents=list(parents), allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter, description=help_)

    s = mk("list", "catalogue des visualisations, thèmes, palettes", [common])
    s = mk("inspect", "résumé du jeu de données et des visualisations possibles", [common])
    s = mk("demo", "génère un jeu de données synthétique au format Sentinel")
    s.add_argument("outdir", nargs="?", default="demo")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--n-as", type=int, default=320, help="nombre d'ASN simulés")
    s = mk("gallery", "génère TOUTES les visualisations possibles + index.html", [common])
    s.add_argument("--only", metavar="V,V", help="seulement ces visualisations")
    s.add_argument("--skip", metavar="V,V", help="exclure celles-ci")
    s.add_argument("--group", metavar="G,G", help="seulement ces groupes (ex: Alertes,Flux)")
    s.add_argument("--interactive", action="store_true", help="ajoute les versions plotly (HTML) quand elles existent")
    s.add_argument("--strict", action="store_true", help="code de sortie 1 s'il y a des échecs")
    s = mk("all", "alias de gallery", [common])
    s.add_argument("--only"); s.add_argument("--skip"); s.add_argument("--group"); s.add_argument("--interactive", action="store_true"); s.add_argument("--strict", action="store_true")
    s = mk("dashboard", "tableau de bord : plusieurs visualisations sur une seule image", [common])
    s.add_argument("--panels", metavar="V,V,…", help="visualisations à tuiler (défaut : les premières disponibles)")
    s.add_argument("--max-panels", type=int, default=6)
    s.add_argument("--cols", type=int, default=2)
    s.add_argument("--cell-w", type=float, default=7.5)
    s.add_argument("--cell-h", type=float, default=5.2)
    s.add_argument("--tile-dpi", type=int, default=100)
    s = mk("animate", "animation dans le temps (GIF/WebP/MP4) d'une visualisation", [common])
    s.add_argument("--view", default="asn-polar", help="visualisation animée (défaut asn-polar ; aussi world-map, hilbert, alert-network, alert-top…)")
    s.add_argument("--frames", type=int, default=24)
    s.add_argument("--fps", type=int, default=6)
    s.add_argument("--trail", metavar="DURÉE", help="fenêtre glissante (ex. 6h) ; défaut : un quart de la période")
    s.add_argument("--cumulative", action="store_true", help="cumul depuis le début au lieu d'une fenêtre glissante")
    s.add_argument("--frame-dpi", type=int, default=80)
    s.add_argument("--anim-format", choices=["gif", "webp", "mp4"], default="gif")
    s.add_argument("--once", action="store_true", help="ne boucle pas")
    s = mk("themes", "aperçu de tous les thèmes et palettes", [common])
    s = mk("fetch-links", "[RÉSEAU] télécharge les voisins BGP (RIPEstat) des ASN → fichier as-rel pour --edges")
    s.add_argument("targets", nargs="+", metavar="AS|FICHIER", help="AS123… ou fichier explore")
    s.add_argument("--out", default="links.rel")
    s.add_argument("--max-asn", type=int, default=60)
    s.add_argument("--delay", type=float, default=0.4, help="pause entre requêtes (s)")
    s.add_argument("--timeout", type=float, default=15)
    s = mk("selftest", "teste le chargement et toutes les visualisations sur des données synthétiques")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--n-as", type=int, default=160)
    s.add_argument("--keep", action="store_true", help="conserver les fichiers produits")
    for name, v in VIZ.items():
        sp = sub.add_parser(name, help=v.doc, parents=[common], allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
                            description=f"{v.doc}\n\nDonnées requises : {', '.join(v.needs) or '—'}" + ("\nVersion interactive : --engine plotly" if v.plotly else ""))
        if v.args:
            v.args(sp.add_argument_group("Options propres à cette visualisation"))
        SUBP[name] = sp
    return P


def main(argv: Optional[Sequence[str]] = None) -> int:
    P = build_parser()
    A = P.parse_args(argv)
    if not A.cmd:
        P.print_help()
        return 0
    c = A.cmd
    try:
        if c == "list":
            return cmd_list(A)
        if c == "inspect":
            return cmd_inspect(A)
        if c == "demo":
            return cmd_demo(A)
        if c in ("gallery", "all"):
            return cmd_gallery(A)
        if c == "dashboard":
            return cmd_dashboard(A)
        if c == "animate":
            return cmd_animate(A)
        if c == "themes":
            return cmd_themes(A)
        if c == "fetch-links":
            return cmd_fetch_links(A)
        if c == "selftest":
            return cmd_selftest(A)
        v = VIZ[c]
        apply_sets_inplace(A, c)
        ds = load_dataset(A)
        if not (ds.asns or ds.alerts or ds.flows is not None or ds.series or ds.fragility or ds.edges or ds.prefixes or ds.dns):
            warn("aucune donnée chargée. Donnez des fichiers Sentinel, ou générez une démo :  TelecomViz demo demo/")
            return 3
        if not viz_available(v, ds):
            warn(f"{c} : données requises absentes ({', '.join(v.needs)}). Voir `inspect`.")
            return 3
        paths = render_viz(v, ds, A)
        for p in paths:
            print(f"✔ {p}")
        return 0
    except NoData as e:
        warn(str(e))
        return 3
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        if opt(A, "debug"):
            raise
        warn(f"{type(e).__name__}: {e}   (--debug pour la trace)")
        return 1


if __name__ == "__main__":
    sys.exit(main())
