#!/usr/bin/env python3
"""herdscan.py - Herd Intelligence Scanner v2.0
Enrichissement hostnames : DNS (aiodns) + CT (crt.sh) + blocklist + RIPE networks.
Détection de "herds" : regroupements d'IPs dans le même netname.
"""
from __future__ import annotations
import argparse
import asyncio
import bisect
import csv
import json
import socket
import sqlite3
import struct
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    import aiodns
except ImportError:
    aiodns = None

try:
    from rich.console import Console, Group
    from rich.progress import (Progress, SpinnerColumn, BarColumn, TextColumn,
                               TimeElapsedColumn, MofNCompleteColumn)
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.rule import Rule
    from rich.align import Align
    from rich.columns import Columns
    from rich.live import Live
    from rich import box
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None

# ═══════════════════════════════════════════════════════════════════════════
# CONSTANTS & LOOKUP TABLES
# ═══════════════════════════════════════════════════════════════════════════
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS"]
CT_URL = "https://crt.sh/?q={domain}&output=json&include_subdomains=true"
CT_TIMEOUT = 30

# Netnames typiques d'hébergeurs "bulletproof" / à risque (non exhaustif)
SUSPICIOUS_NETNAME_PATTERNS = (
    "bulletproof", "offshore", "hosting", "vps", "dedicated", "server",
    "cloud", "datacenter", "data-center", "colocation", "flexible",
    "anonymous", "privacy", "shield", "dark", "ghost",
)
HIGH_RISK_COUNTRIES = {  # purement indicatif, à ajuster selon contexte
    "RU", "CN", "KP", "IR", "SY", "BY",
}

#
# ---------------------------------------------------------------- eTLD+1
# Suffixes multi-niveaux les plus fréquents dans le corpus URLHaus.
# Liste non exhaustive, mais suffisante pour un traitement massif :
# une erreur ici ne change que la granularité du lookup CT, jamais la
# résolution DNS du hostname lui-même.
MULTI_LEVEL_SUFFIXES = {
    # Europe
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk",
    "com.fr", "asso.fr", "gouv.fr", "tm.fr", "nom.fr", "prd.fr", "presse.fr",
    "com.be", "org.be", "net.be", "ac.be",
    "com.de", "org.de", "net.de",
    "co.it", "org.it",
    "com.es", "org.es", "nom.es", "gob.es",
    "com.pt", "org.pt", "edu.pt", "gov.pt",
    "com.nl", "org.nl",
    "com.ch", "org.ch",
    "co.at", "or.at",
    "com.pl", "org.pl", "net.pl",
    "com.ru", "org.ru", "net.ru", "msk.ru", "spb.ru",
    "com.ua", "org.ua", "net.ua", "kiev.ua",
    "com.ro", "org.ro",
    "com.gr", "org.gr",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr",
    "co.rs", "org.rs",
    "com.hr", "org.hr",
    "co.ba", "com.ba", "org.ba",
    "com.mk", "org.mk",
    "com.al", "org.al",
    "co.me", "com.me",
    # Afrique / Moyen-Orient
    "com.ma", "org.ma", "net.ma", "ac.ma", "gov.ma",
    "com.dz", "org.dz", "net.dz",
    "com.tn", "org.tn", "net.tn", "gov.tn", "edu.tn",
    "com.sn", "org.sn", "net.sn", "gouv.sn", "edu.sn",
    "com.ci", "org.ci", "net.ci", "gouv.ci",
    "com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg",
    "com.sa", "org.sa", "net.sa", "gov.sa", "edu.sa",
    "com.ae", "org.ae", "net.ae", "gov.ae", "ac.ae",
    "com.qa", "org.qa", "net.qa",
    "com.kw", "org.kw", "gov.kw",
    "com.bh", "org.bh",
    "com.om", "org.om",
    "com.jo", "org.jo",
    "com.lb", "org.lb",
    "com.sy", "org.sy",
    "com.iq", "org.iq", "gov.iq", "edu.iq",
    "com.ye", "org.ye",
    "com.sd", "org.sd", "gov.sd", "edu.sd",
    "com.ly", "org.ly",
    "com.pk", "org.pk", "net.pk", "gov.pk", "edu.pk",
    "com.bd", "org.bd", "net.bd", "gov.bd", "edu.bd",
    "com.np", "org.np", "net.np", "gov.np", "edu.np",
    "com.lk", "org.lk", "net.lk", "gov.lk", "edu.lk",
    "com.mu", "org.mu",
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke",
    "co.tz", "or.tz", "go.tz", "ac.tz",
    "co.ug", "or.ug", "go.ug", "ac.ug",
    "co.zw", "org.zw", "ac.zw",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "co.mz", "org.mz", "gov.mz", "edu.mz",
    "co.ao", "org.ao", "gov.ao", "edu.ao",
    "co.cm", "org.cm", "gov.cm",
    "com.ng", "org.ng", "net.ng", "gov.ng", "edu.ng",
    "com.gh", "org.gh", "gov.gh", "edu.gh",
    "com.bj", "org.bj", "gov.bj",
    "com.tg", "org.tg", "gov.tg",
    "com.bf", "org.bf", "gov.bf",
    "com.ml", "org.ml", "gov.ml",
    "com.ne", "org.ne", "gov.ne",
    "com.td", "org.td", "gov.td",
    "com.cf", "org.cf", "gov.cf",
    "com.cg", "org.cg", "gov.cg",
    "com.cd", "org.cd", "gov.cd",
    "com.ga", "org.ga", "gov.ga",
    "com.gq", "org.gq", "gov.gq",
    "com.gw", "org.gw", "gov.gw",
    "com.mg", "org.mg", "gov.mg",
    "com.mr", "org.mr", "gov.mr",
    "com.bi", "org.bi", "gov.bi",
    "com.rw", "org.rw", "gov.rw", "ac.rw",
    "com.et", "org.et", "gov.et", "edu.et",
    "com.so", "org.so", "gov.so",
    "com.dj", "org.dj", "gov.dj",
    "com.er", "org.er", "gov.er",
    # Amériques / Asie / Océanie
    "com.br", "org.br", "net.br", "gov.br", "edu.br",
    "com.ar", "org.ar", "net.ar", "gob.ar", "edu.ar",
    "com.mx", "org.mx", "net.mx", "gob.mx", "edu.mx",
    "com.co", "org.co", "net.co", "gov.co", "edu.co",
    "com.ec", "org.ec", "net.ec", "gob.ec", "edu.ec",
    "com.pe", "org.pe", "net.pe", "gob.pe", "edu.pe",
    "com.ve", "org.ve", "net.ve", "gob.ve", "edu.ve",
    "com.uy", "org.uy", "net.uy", "gub.uy", "edu.uy",
    "com.py", "org.py", "net.py", "gov.py", "edu.py",
    "com.bo", "org.bo", "net.bo", "gob.bo", "edu.bo",
    "com.cl", "org.cl", "net.cl", "gob.cl", "edu.cl",
    "com.do", "org.do", "net.do", "gob.do", "edu.do",
    "com.gt", "org.gt", "net.gt", "gob.gt", "edu.gt",
    "com.sv", "org.sv", "gob.sv", "edu.sv",
    "com.hn", "org.hn", "net.hn", "gob.hn", "edu.hn",
    "com.ni", "org.ni", "net.ni", "gob.ni", "edu.ni",
    "com.pa", "org.pa", "net.pa", "gob.pa", "edu.pa",
    "com.cu", "org.cu", "net.cu", "gov.cu", "edu.cu",
    "com.cn", "org.cn", "net.cn", "gov.cn", "edu.cn",
    "com.hk", "org.hk", "net.hk", "gov.hk", "edu.hk",
    "com.tw", "org.tw", "net.tw", "gov.tw", "edu.tw",
    "com.sg", "org.sg", "net.sg", "gov.sg", "edu.sg",
    "com.my", "org.my", "net.my", "gov.my", "edu.my",
    "com.id", "org.id", "net.id", "go.id", "ac.id",
    "com.ph", "org.ph", "net.ph", "gov.ph", "edu.ph",
    "com.vn", "org.vn", "net.vn", "gov.vn", "edu.vn",
    "com.th", "org.th", "net.th", "go.th", "ac.th",
    "com.kh", "org.kh", "net.kh", "gov.kh", "edu.kh",
    "com.la", "org.la", "net.la", "gov.la", "edu.la",
    "com.mm", "org.mm", "net.mm", "gov.mm", "edu.mm",
    "com.bn", "org.bn", "net.bn", "gov.bn", "edu.bn",
    "com.mv", "org.mv", "net.mv", "gov.mv", "edu.mv",
    "com.af", "org.af", "net.af", "gov.af", "edu.af",
    "com.au", "org.au", "net.au", "gov.au", "edu.au", "asn.au", "id.au",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz", "geek.nz",
    "com.fj", "org.fj", "net.fj", "gov.fj", "edu.fj",
}


def extract_base(hostname: str) -> str:
    parts = hostname.split(".")
    if len(parts) < 2:
        return hostname
    for n in (3, 2):
        if len(parts) > n:
            candidate = ".".join(parts[-n:])
            if candidate in MULTI_LEVEL_SUFFIXES:
                return ".".join(parts[-(n + 1):])
    return ".".join(parts[-2:])


# ═══════════════════════════════════════════════════════════════════════════
# NORMALISATION
# ═══════════════════════════════════════════════════════════════════════════
def normalize(line: str) -> str | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "://" in line:
        line = urlparse(line).hostname or ""
    line = line.split("/")[0].split("?")[0]
    if ":" in line and not line.startswith("["):
        line = line.split(":")[0]
    line = line.rstrip(".").lower()
    if not line or "." not in line:
        return None
    return line


# ═══════════════════════════════════════════════════════════════════════════
# IP UTILITIES
# ═══════════════════════════════════════════════════════════════════════════
def ip_to_int(ip: str) -> int | None:
    """IPv4 dotted → uint32. Retourne None si IPv6 ou invalide."""
    try:
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    except (OSError, struct.error):
        return None


def int_to_ip(n: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", n))


# ═══════════════════════════════════════════════════════════════════════════
# RIPE DATABASE
# ═══════════════════════════════════════════════════════════════════════════
class RipeIndex:
    """Index en mémoire des réseaux RIPE, trié par first_ip_int.
    Lookup O(log n) via bisect.
    """

    def __init__(self):
        self.firsts: list[int] = []        # trié
        self.records: list[tuple] = []     # (first_int, last_int, descr, netname, country)

    @classmethod
    def load(cls, path: Path) -> "RipeIndex | None":
        if not path or not path.exists():
            return None
        idx = cls()
        try:
            conn = sqlite3.connect(path)
            rows = conn.execute(
                "SELECT first_ip, last_ip, descr, netname, country "
                "FROM ripe_networks"
            ).fetchall()
            conn.close()
        except sqlite3.Error as e:
            console and console.print(f"[red]⚠ RIPE DB error: {e}[/]")
            return None

        for f_ip, l_ip, descr, netname, country in rows:
            f_int = ip_to_int(f_ip or "")
            l_int = ip_to_int(l_ip or "")
            if f_int is None or l_int is None:
                continue
            idx.records.append((f_int, l_int, descr or "", netname or "", (country or "").upper()))

        # Tri par first_ip pour recherche binaire
        idx.records.sort(key=lambda r: r[0])
        idx.firsts = [r[0] for r in idx.records]
        return idx

    def lookup(self, ip: str) -> dict | None:
        ip_int = ip_to_int(ip)
        if ip_int is None or not self.records:
            return None
        # bisect_right sur firsts, puis on recule d'un cran
        i = bisect.bisect_right(self.firsts, ip_int) - 1
        if i < 0:
            return None
        rec = self.records[i]
        if rec[0] <= ip_int <= rec[1]:
            return {
                "first_ip": int_to_ip(rec[0]),
                "last_ip": int_to_ip(rec[1]),
                "descr": rec[2],
                "netname": rec[3],
                "country": rec[4],
            }
        return None

    def __len__(self) -> int:
        return len(self.records)


# ═══════════════════════════════════════════════════════════════════════════
# CT PHASE
# ═══════════════════════════════════════════════════════════════════════════
def ct_cache_init(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE IF NOT EXISTS ct (
        domain TEXT PRIMARY KEY, fetched_at INTEGER, data TEXT)""")
    conn.commit()
    return conn


def aiodns_http_timeout():
    import aiohttp
    return aiohttp.ClientTimeout(total=CT_TIMEOUT)


async def ct_fetch(session, domain: str, conn: sqlite3.Connection,
                   cache_ttl: int) -> list[str]:
    now = int(time.time())
    row = conn.execute("SELECT fetched_at, data FROM ct WHERE domain=?",
                       (domain,)).fetchone()
    if row and now - row[0] < cache_ttl:
        return json.loads(row[1])
    try:
        async with session.get(CT_URL.format(domain=domain),
                               timeout=aiodns_http_timeout()) as resp:
            if resp.status != 200:
                return []
            payload = await resp.json(content_type=None)
    except Exception:
        return []
    names: set[str] = set()
    for entry in payload:
        for n in entry.get("name_value", "").split("\n"):
            n = n.strip().lower().rstrip(".")
            if n and "*" not in n and "." in n:
                names.add(n)
    conn.execute("INSERT OR REPLACE INTO ct VALUES (?,?,?)",
                 (domain, now, json.dumps(sorted(names))))
    conn.commit()
    return sorted(names)


# ═══════════════════════════════════════════════════════════════════════════
# DNS PHASE
# ═══════════════════════════════════════════════════════════════════════════
async def resolve_one(resolver, hostname: str, sem: asyncio.Semaphore,
                      rtype: str) -> list[str]:
    async with sem:
        try:
            answers = await resolver.query(hostname, rtype)
            out = []
            for a in answers:
                val = getattr(a, "host", None) or str(a)
                out.append(val)
            return out
        except Exception:
            return []


async def resolve_batch(hostnames, concurrency, rtype, progress):
    resolver = aiodns.DNSResolver()
    sem = asyncio.Semaphore(concurrency)
    results: dict[str, list[str]] = {}
    task_id = progress.add_task("DNS", total=len(hostnames)) if progress else None

    async def worker(h):
        res = await resolve_one(resolver, h, sem, rtype)
        results[h] = res
        if progress:
            progress.advance(task_id)

    await asyncio.gather(*[asyncio.create_task(worker(h)) for h in hostnames])
    return results


# ═══════════════════════════════════════════════════════════════════════════
# BLOCKLIST
# ═══════════════════════════════════════════════════════════════════════════
def load_blocklist(path: Path | None) -> set[str]:
    if not path or not path.exists():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            out.add(line.split()[0].rstrip("."))
    return out


def in_blocklist(hostname: str, bl: set[str]) -> bool:
    if not bl:
        return False
    if hostname in bl:
        return True
    parts = hostname.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in bl:
            return True
    return False


# ═══════════════════════════════════════════════════════════════════════════
# SCORING (enrichi RIPE)
# ═══════════════════════════════════════════════════════════════════════════
def score_threat(entry: dict) -> dict:
    score = 0
    factors = []

    if entry.get("blocklisted"):
        score += 40
        factors.append("blocklist")
    if not entry.get("addresses"):
        score += 15
        factors.append("non résolvable")

    ct = entry.get("ct_names") or []
    if ct:
        score += min(len(ct) // 10, 10)
        factors.append(f"{len(ct)} noms CT")

    # --- RIPE factors ---
    ripe = entry.get("ripe")
    if ripe:
        netname_l = (ripe.get("netname") or "").lower()
        if any(p in netname_l for p in SUSPICIOUS_NETNAME_PATTERNS):
            score += 15
            factors.append(f"netname suspect ({ripe['netname'][:24]})")
        if ripe.get("country") in HIGH_RISK_COUNTRIES:
            score += 10
            factors.append(f"pays à risque ({ripe['country']})")

    if entry.get("herd_size", 0) >= 2:
        bonus = min(25, 5 * entry["herd_size"])
        score += bonus
        factors.append(f"herd×{entry['herd_size']}")

    level = ("FAIBLE" if score < 20 else "MODÉRÉ" if score < 50 else
             "ÉLEVÉ" if score < 80 else "CRITIQUE")
    return {"score": min(score, 100), "niveau": level,
            "facteurs_contributifs": factors}


# ═══════════════════════════════════════════════════════════════════════════
# HERD DETECTION
# ═══════════════════════════════════════════════════════════════════════════
def detect_herds(results: list[dict], threshold: int) -> dict[str, list[dict]]:
    """Regroupe les résultats par netname RIPE. Retourne les herds ≥ threshold."""
    herds: dict[str, list[dict]] = defaultdict(list)
    for r in results:
        ripe = r.get("ripe")
        if ripe and ripe.get("netname"):
            herds[ripe["netname"]].append(r)
    return {k: v for k, v in herds.items() if len(v) >= threshold}


# ═══════════════════════════════════════════════════════════════════════════
# FUSION
# ═══════════════════════════════════════════════════════════════════════════
def merge_and_score(hostnames, dns, ct_map, blocklist,
                    ripe_idx: RipeIndex | None, herd_map: dict) -> list[dict]:
    out = []
    for h in hostnames:
        base = extract_base(h)
        addresses = dns.get(h, [])
        # lookup RIPE sur la première IPv4 résolue
        ripe_info = None
        if ripe_idx is not None:
            for a in addresses:
                ripe_info = ripe_idx.lookup(a)
                if ripe_info:
                    break

        entry = {
            "hostname": h,
            "base_domain": base,
            "addresses": addresses,
            "ct_names": ct_map.get(base, []),
            "blocklisted": in_blocklist(h, blocklist),
            "ripe": ripe_info,
        }
        out.append(entry)

    # Deuxième passe : herd_size
    for r in out:
        ripe = r.get("ripe")
        if ripe and ripe.get("netname") in herd_map:
            r["herd_size"] = len(herd_map[ripe["netname"]])
        else:
            r["herd_size"] = 0

    for r in out:
        r["threat_assessment"] = score_threat(r)
    return out


# ═══════════════════════════════════════════════════════════════════════════
# EXPORT
# ═══════════════════════════════════════════════════════════════════════════
def export(results: list[dict], path: Path, fmt: str) -> None:
    if fmt == "json":
        path.write_text(json.dumps({
            "generated": datetime.now(timezone.utc).isoformat(),
            "tool": "herdscan 2.0",
            "count": len(results),
            "results": results,
        }, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "jsonl":
        with path.open("w", encoding="utf-8") as fh:
            for r in results:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    elif fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, delimiter=";")
            w.writerow(["hostname", "base_domain", "addresses", "ct_count",
                        "blocklisted", "ripe_netname", "ripe_country",
                        "herd_size", "threat_score", "threat_level"])
            for r in results:
                ripe = r.get("ripe") or {}
                w.writerow([
                    r["hostname"], r["base_domain"],
                    ";".join(r["addresses"]), len(r["ct_names"]),
                    r["blocklisted"],
                    ripe.get("netname", ""), ripe.get("country", ""),
                    r.get("herd_size", 0),
                    r["threat_assessment"]["score"],
                    r["threat_assessment"]["niveau"],
                ])


# ═══════════════════════════════════════════════════════════════════════════
# UI OVERKILL  🎆
# ═══════════════════════════════════════════════════════════════════════════
HERDSCAN_BANNER = r"""
 ██░ ██  ▄▄▄       ▄████▄  ▒█████   █     █░███▄    █   ██████  ▄████▄  ▓█████▄
▓██░ ██▒▒████▄    ▒██▀ ▀█ ▒██▒  ██▒▓█░ █ ░█░██ ▀█   █ ▒██    ▒ ▒██▀ ▀█  ▒██▀ ██▌
▒██▀▀██░▒██  ▀█▄  ▒▓█    ▄▒██░  ██▒▒█░ █ ░█ ▓██  ▀█ ██░░ ▓██▄   ▒▓█    ▄ ░██   █▌
░▓█ ░██ ░██▄▄▄▄██ ▒▓▓▄ ▄██▒██   ██░░█░ █ ░█ ▓██▒  ▐▌██▒  ▒   ██▒▒▓▓▄ ▄██▒░▓█▄   ▌
░▓█▒░██▓ ▓█   ▓██▒▒ ▓███▀ ░ ████▓▒░░░██▒██▓ ▒██░   ▓██░▒██████▒▒▒ ▓███▀ ░░▒████▓
 ▒ ░░▒░▒ ▒▒   ▓▒█░░ ░▒ ▒  ░ ▒░▒░▒░ ░ ▓░▒ ▒  ░ ▒░   ▒ ▒▒ ▒▓▒ ▒ ░░ ░▒ ▒  ░ ▒▒▓  ▒
 ▒ ░▒░ ░  ▒   ▒▒ ░  ░  ▒    ░ ▒ ▒░   ▒ ░ ░  ░ ░░   ░ ▒░░ ░▒  ░ ░  ░  ▒    ░ ▒  ▒
 ░  ░░ ░  ░   ▒   ░       ░ ░ ░ ▒    ░   ░     ░   ░ ░ ░  ░  ░  ░         ░ ░  ░
 ░  ░  ░      ░  ░░ ░         ░ ░      ░             ░       ░  ░         ░
                  ░                                                  ▄▄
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
    banner_table.add_row(Align.center(gradient_text(HERDSCAN_BANNER, colors)))
    subtitle = gradient_text(
        "─── HERD INTELLIGENCE SCANNER · v2.0 · "
        f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ───",
        ["bright_cyan", "magenta1"])
    banner_table.add_row(Align.center(subtitle))
    return banner_table


def build_stats_panel(results: list[dict], herds: dict) -> Panel:
    """Panel de statistiques globales avec barres de distribution."""
    counts = {"CRITIQUE": 0, "ÉLEVÉ": 0, "MODÉRÉ": 0, "FAIBLE": 0}
    for r in results:
        counts[r["threat_assessment"]["niveau"]] += 1
    total = max(1, len(results))

    def bar(label: str, n: int, color: str) -> str:
        width = 30
        filled = int(width * n / total)
        return f"[{color}]{label:10}[/{color}] [{'█' * filled}{'░' * (width - filled)}] {n:>4} ({100*n/total:5.1f}%)"

    lines = [
        f"[bold]HOSTNAMES[/] analysés : [bright_cyan]{len(results)}[/]",
        f"[bold]HERDS[/] détectés    : [magenta1]{len(herds)}[/]",
        f"[bold]IPs[/] résolues      : [green]{sum(1 for r in results if r['addresses'])}[/]",
        "",
        "[bold underline]DISTRIBUTION DES MENACES[/]",
        bar("CRITIQUE", counts["CRITIQUE"], "bright_red"),
        bar("ÉLEVÉ", counts["ÉLEVÉ"], "orange3"),
        bar("MODÉRÉ", counts["MODÉRÉ"], "yellow"),
        bar("FAIBLE", counts["FAIBLE"], "green"),
    ]
    return Panel("\n".join(lines), title="[bold bright_cyan]📊 MISSION STATUS[/]",
                 border_style="bright_cyan", box=box.HEAVY_EDGE)


def build_herd_panel(herds: dict) -> Panel | None:
    if not herds:
        return None
    t = Table.grid(padding=(0, 2), expand=True)
    t.add_column("NETNAME", style="bold magenta1", ratio=2)
    t.add_column("IPs", justify="right", style="bright_red", ratio=1)
    t.add_column("HOSTNAMES", style="cyan", ratio=5)

    for netname, members in sorted(herds.items(), key=lambda kv: -len(kv[1]))[:15]:
        hosts = ", ".join(m["hostname"] for m in members[:5])
        if len(members) > 5:
            hosts += f" [dim](+{len(members)-5})[/]"
        t.add_row(netname, str(len(members)), hosts)

    return Panel(t, title="[bold bright_red]🐄 HERDS DÉTECTÉS — REGROUPEMENTS HOSTILES[/]",
                 subtitle="[dim]Plus un troupeau est grand, plus la probabilité d'infrastructure malveillante est élevée[/]",
                 border_style="bright_red", box=box.DOUBLE_EDGE)


def build_results_table(results: list[dict], with_ripe: bool) -> Table:
    title = "[bold]🎯 DOMAIN-INTELLIGENCE RESULTS[/]"
    t = Table(title=title, box=box.HEAVY_EDGE, border_style="bright_cyan",
              header_style="bold magenta1", show_lines=True, expand=True)

    t.add_column("#", style="dim", width=4, justify="right")
    t.add_column("Hostname", style="bright_cyan", ratio=3)
    t.add_column("Base", style="dim", ratio=2)
    t.add_column("IPs", justify="right", width=5)
    t.add_column("CT", justify="right", width=5)
    if with_ripe:
        t.add_column("RIPE Netname", style="magenta1", ratio=2)
        t.add_column("CC", justify="center", width=4)
        t.add_column("Herd", justify="right", width=5)
    t.add_column("Menace", justify="center", ratio=2)

    color_map = {"FAIBLE": "green", "MODÉRÉ": "yellow",
                 "ÉLEVÉ": "orange3", "CRITIQUE": "bright_red"}

    for i, r in enumerate(results[:100], 1):
        ta = r["threat_assessment"]
        col = color_map[ta["niveau"]]
        menace = f"[bold {col}]{ta['niveau']}[/] ({ta['score']})"
        row = [str(i), r["hostname"], r["base_domain"],
               str(len(r["addresses"])), str(len(r["ct_names"]))]
        if with_ripe:
            ripe = r.get("ripe") or {}
            netname = ripe.get("netname", "—") or "—"
            if len(netname) > 24:
                netname = netname[:22] + "…"
            cc = ripe.get("country", "—") or "—"
            herd = str(r.get("herd_size", 0)) or "—"
            if r.get("herd_size", 0) >= 3:
                herd = f"[bold bright_red]{herd} 🐄[/]"
            row += [netname, cc, herd]
        row.append(menace)
        t.add_row(*row)

    return t


def build_footer(out_path: Path, n: int) -> Panel:
    return Panel(
        f"[green]✔[/] {n} entrées enrichies → [bold bright_cyan]{out_path}[/]\n"
        f"[dim]Généré le {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} · herdscan v2.0[/]",
        border_style="green", box=box.ROUNDED)


def show_overkill(results: list[dict], herds: dict, out_path: Path, with_ripe: bool):
    if not RICH:
        # Fallback minimaliste
        for r in results[:50]:
            ta = r["threat_assessment"]
            print(f"{r['hostname']:40} {ta['niveau']} ({ta['score']})")
        return

    console.print(build_banner())
    console.print(Rule(style="bright_cyan"))
    console.print(build_stats_panel(results, herds))
    console.print()

    herd_panel = build_herd_panel(herds)
    if herd_panel:
        console.print(herd_panel)
        console.print()

    console.print(build_results_table(results, with_ripe))
    if len(results) > 100:
        console.print(f"[dim]… {len(results) - 100} lignes supplémentaires dans le fichier exporté[/]")
    console.print()
    console.print(build_footer(out_path, len(results)))


# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════
async def run(args) -> int:
    src = Path(args.input)
    if not src.exists():
        print(f"✘ fichier introuvable : {src}", file=sys.stderr)
        return 1
    raw = [normalize(l) for l in src.read_text(encoding="utf-8").splitlines()]
    hostnames = sorted({h for h in raw if h})
    if not hostnames:
        print("✘ aucune entrée valide", file=sys.stderr)
        return 1
    bases = sorted({extract_base(h) for h in hostnames})
    blocklist = load_blocklist(Path(args.blocklist) if args.blocklist else None)

    # --- RIPE ---
    ripe_idx = None
    if not args.no_ripe and args.ripe_db:
        if RICH:
            console.print(f"[bright_cyan]⏳[/] Chargement RIPE DB : [bold]{args.ripe_db}[/]")
        ripe_idx = RipeIndex.load(Path(args.ripe_db))
        if ripe_idx is None:
            if RICH:
                console.print("[yellow]⚠ RIPE DB introuvable ou illisible — RIPE désactivé[/]")
        elif RICH:
            console.print(f"[green]✔[/] RIPE DB : [bold]{len(ripe_idx)}[/] réseaux indexés")

    # --- Phase 1 : CT ---
    conn = ct_cache_init(Path(args.cache))
    ct_map: dict[str, list[str]] = {}
    if not args.no_ct:
        import aiohttp
        progress = Progress(
            SpinnerColumn(), TextColumn("[cyan]Certificats"),
            BarColumn(), MofNCompleteColumn(), TimeElapsedColumn(),
            console=console) if RICH else None
        if progress:
            progress.start()
            tid = progress.add_task("CT", total=len(bases))
        async with aiohttp.ClientSession() as session:
            async def one(b):
                names = await ct_fetch(session, b, conn, args.cache_ttl)
                ct_map[b] = names
                if progress:
                    progress.advance(tid)
            await asyncio.gather(*[one(b) for b in bases])
        if progress:
            progress.stop()
    conn.close()

    # --- Phase 2 : DNS ---
    dns: dict[str, list[str]] = {}
    if not args.no_dns:
        progress = Progress(
            SpinnerColumn(), TextColumn("[cyan]Résolution DNS"),
            BarColumn(), MofNCompleteColumn(), TimeElapsedColumn(),
            console=console) if RICH else None
        if progress:
            progress.start()
        dns = await resolve_batch(hostnames, args.concurrency, args.rtype, progress)
        if progress:
            progress.stop()

    # --- Fusion + scoring ---
    results = merge_and_score(hostnames, dns, ct_map, blocklist, ripe_idx, {})
    # --- Herd detection (deuxième passe après scoring initial) ---
    herds = detect_herds(results, args.herd_threshold) if ripe_idx else {}
    if herds:
        # Re-score avec herd_size renseigné
        for r in results:
            r["threat_assessment"] = score_threat(r)

    # --- Export ---
    out = Path(args.output) if args.output else src.with_suffix(".enriched.json")
    fmt = out.suffix.lstrip(".").lower()
    if fmt not in ("json", "jsonl", "csv"):
        fmt = "json"
    export(results, out, fmt)

    # --- Affichage overkill ---
    show_overkill(results, herds, out, with_ripe=(ripe_idx is not None))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(
        description="HerdScanner v2.0 — Enrichissement hostnames + RIPE + détection de herds")
    p.add_argument("input", help="fichier de hostnames (un par ligne)")
    p.add_argument("-o", "--output", help="sortie .json/.jsonl/.csv")
    p.add_argument("--blocklist", help="fichier de domaines bloqués")
    p.add_argument("--cache", default=".domainintel_cache.sqlite",
                   help="cache SQLite des réponses CT")
    p.add_argument("--cache-ttl", type=int, default=7 * 86400,
                   help="TTL du cache CT (secondes, défaut 7j)")
    p.add_argument("--concurrency", type=int, default=500,
                   help="résolutions DNS simultanées")
    p.add_argument("--ct-concurrency", type=int, default=8,
                   help="requêtes crt.sh simultanées")
    p.add_argument("--rtype", default="A", help="type d'enregistrement DNS")
    p.add_argument("--no-ct", action="store_true", help="désactive crt.sh")
    p.add_argument("--no-dns", action="store_true", help="désactive la résolution")
    # --- Nouveautés v2.0 ---
    p.add_argument("--ripe-db", help="chemin vers ripe.sqlite (table ripe_networks)")
    p.add_argument("--no-ripe", action="store_true", help="désactive le lookup RIPE")
    p.add_argument("--herd-threshold", type=int, default=3,
                   help="seuil de détection de herds (défaut: 3 IPs/netname)")
    args = p.parse_args()

    if aiodns is None and not args.no_dns:
        print("⚠ aiodns absent : pip install aiodns. Utilisez --no-dns.", file=sys.stderr)
        return 1
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        print("\ninterrompu", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
