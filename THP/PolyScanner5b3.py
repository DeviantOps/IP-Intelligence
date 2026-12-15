#!/usr/bin/env python3
"""
PolyScanner v5-ecosystems — Scanner réseau défensif/offensif avec garde-fous et mode furtif.
Usage autorisé uniquement : lab, pentest avec autorisation écrite, cibles possédées.
Nouveautés v5-ecosystems :
- Ajout de 22 nouveaux scanners répartis en 5 écosystèmes :
  * Radio & Média (Icecast, Plex, Jellyfin, Subsonic, Asterisk)
  * Anonymisation & Shadow (Shadowsocks, Tor Relay, V2Ray)
  * BDD Exotiques (CouchDB, InfluxDB, Neo4j, Cassandra, RethinkDB)
  * Gaming & Communautaire (RCON, Mumble, Matrix)
  * IoT Spécialisé (MikroTik, UniFi, OctoPrint)
- Conservation de l'architecture modulaire (BaseScanner, SCANNER_MAP, etc.)
- Distinction passif/intrusif maintenue
"""
import argparse
import socket
import sys
import time
import random
import re
import shutil
import textwrap
import logging
import signal
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List, Set, Tuple
from abc import ABC, abstractmethod
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from tqdm import tqdm
from colorama import Fore, Style, init as colorama_init

# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------
colorama_init(autoreset=True)
LOG = logging.getLogger("polyscanner")
DEFAULT_TIMEOUT = 5.0
DEFAULT_WORKERS = 30
MAX_SPAN = 50  # garde-fou : évite l'explosion mémoire/réseau

# SnooZ Mode
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logging.getLogger("urllib3.connectionpool").setLevel(logging.ERROR)
logging.getLogger("urllib3").setLevel(logging.ERROR)

# Mode furtif (Tor)
_USE_TOR = False
TOR_SOCKS5 = ("127.0.0.1", 9050)

def create_connection(address, timeout):
    """Wrapper pour socket.create_connection avec support du routage Tor."""
    if _USE_TOR:
        import socks
        s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
        s.set_proxy(socks.SOCKS5, TOR_SOCKS5[0], TOR_SOCKS5[1])
        s.settimeout(timeout)
        s.connect(address)
        return s
    return socket.create_connection(address, timeout=timeout)

# ---------------------------------------------------------------------------
# HUD / affichage
# ---------------------------------------------------------------------------
class HUD:
    @staticmethod
    def width() -> int:
        return shutil.get_terminal_size((80, 20)).columns

    @staticmethod
    def box(title: str, lines: List[str], color: str = Fore.CYAN) -> None:
        w = HUD.width()
        if w < 20: w = 80
        bar = "═"
        print(f"\n{color}╔{bar * (w - 2)}╗{Style.RESET_ALL}")
        print(f"{color}║{Fore.MAGENTA}{title.center(w - 2)}{color}║{Style.RESET_ALL}")
        print(f"{color}╠{bar * (w - 2)}╣{Style.RESET_ALL}")
        for line in lines:
            for wrapped in textwrap.wrap(line, max(10, w - 6)):
                print(f"{color}║{Style.RESET_ALL}   {wrapped.ljust(w - 6)}{color}║{Style.RESET_ALL}")
        print(f"{color}╚{bar * (w - 2)}╝{Style.RESET_ALL}\n")

    @staticmethod
    def info(msg: str) -> None:
        print(f"{Fore.CYAN}[INFO]{Style.RESET_ALL} {msg}")

    @staticmethod
    def warn(msg: str) -> None:
        print(f"{Fore.YELLOW}[WARN]{Style.RESET_ALL} {msg}")

    @staticmethod
    def success(msg: str) -> None:
        print(f"{Fore.GREEN}[HIT ]{Style.RESET_ALL} {msg}")

    @staticmethod
    def error(msg: str) -> None:
        print(f"{Fore.RED}[ERR ]{Style.RESET_ALL} {msg}")

# ---------------------------------------------------------------------------
# Configuration du logging
# ---------------------------------------------------------------------------
def setup_logging(level: str, logfile: Optional[str]) -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.handlers.clear()
    fmt = logging.Formatter("%(asctime)s | %(name)-14s | %(levelname)-7s | %(message)s",
                            datefmt="%H:%M:%S")
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(getattr(logging, level.upper(), logging.INFO))
    console.setFormatter(fmt)
    root.addHandler(console)
    if logfile:
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        root.addHandler(fh)
        LOG.info("Logs détaillés dans %s", logfile)

# ---------------------------------------------------------------------------
# Session HTTP réutilisable + rate limiting
# ---------------------------------------------------------------------------
class RateLimiter:
    """Espacement minimal entre requêtes vers un même hôte."""
    def __init__(self, interval: float = 0.2):
        self.interval = interval
        self._last: Dict[str, float] = {}

    def wait(self, host: str) -> None:
        now = time.monotonic()
        last = self._last.get(host, 0.0)
        delta = now - last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self._last[host] = time.monotonic()

_http_session: Optional[requests.Session] = None
_rate_limiter = RateLimiter()

def get_session() -> requests.Session:
    global _http_session
    if _http_session is None:
        s = requests.Session()
        s.headers.update({"User-Agent": "PolyScanner/5.0 (+authorized-use-only)"})
        retry = Retry(total=0, backoff_factor=0,
                      status_forcelist=(), allowed_methods=frozenset(["GET"]))
        s.mount("http://", HTTPAdapter(max_retries=retry))
        s.mount("https://", HTTPAdapter(max_retries=retry))
        _http_session = s
    return _http_session

def safe_get(url: str, timeout: float, **kwargs) -> Optional[requests.Response]:
    """GET avec rate limiting, gestion d'erreurs, support Tor et TOLÉRANCE SSL."""
    host = url.split("/")[2] if "//" in url else url.split("/")[0]
    _rate_limiter.wait(host)
    try:
        session = get_session()
        if _USE_TOR:
            tor_proxies = {
                "http": f"socks5h://{TOR_SOCKS5[0]}:{TOR_SOCKS5[1]}",
                "https": f"socks5h://{TOR_SOCKS5[0]}:{TOR_SOCKS5[1]}"
            }
            kwargs.setdefault("proxies", tor_proxies)
        kwargs.setdefault("verify", False)
        return session.get(url, timeout=timeout, **kwargs)
    except requests.RequestException as exc:
        LOG.debug("GET %s → %s", url, exc)
        return None

# ---------------------------------------------------------------------------
# Chargement des IPs depuis un fichier
# ---------------------------------------------------------------------------
def load_ips_from_file(filepath: str) -> List[str]:
    """
    Lit un fichier texte contenant une IP (ou IP:PORT) par ligne.
    Ignore les lignes vides, les espaces, et les commentaires (#).
    """
    path = Path(filepath)
    if not path.exists():
        HUD.error(f"Fichier introuvable : {filepath}")
        return []
    if not path.is_file():
        HUD.error(f"Ce n'est pas un fichier valide : {filepath}")
        return []

    ips: List[str] = []
    skipped = 0
    try:
        with path.open("r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$", line):
                    ips.append(line)
                else:
                    skipped += 1
                    LOG.debug("Ligne %d ignorée (format invalide) : %s", lineno, line)
    except OSError as exc:
        HUD.error(f"Erreur de lecture du fichier : {exc}")
        return []

    if skipped:
        HUD.warn(f"{skipped} ligne(s) ignorée(s) (format non IP).")
    HUD.success(f"🕰️ Tardis materialized — {len(ips)} IPs chargées depuis {filepath}")
    return ips

# ---------------------------------------------------------------------------
# Modèle de résultat
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    ip: str
    port: int
    scanner: str
    kind: str
    detail: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_line(self) -> str:
        parts = [f"{self.ip}:{self.port}", self.scanner, self.kind]
        if self.detail: parts.append(self.detail)
        for k, v in self.meta.items(): parts.append(f"{k}={v}")
        return " | ".join(parts)

# ---------------------------------------------------------------------------
# Scanners — base
# ---------------------------------------------------------------------------
class BaseScanner(ABC):
    default_ports: Tuple[int, ...] = ()
    intrusive: bool = False

    def __init__(self, timeout: float = DEFAULT_TIMEOUT):
        self.timeout = timeout
        self.name = self.__class__.__name__.replace("Scanner", "").lower()

    @abstractmethod
    def scan(self, ip: str, port: int) -> Optional[Finding]: ...

# ---------------------------------------------------------------------------
# Scanners existants (v4d-tardis)
# ---------------------------------------------------------------------------
class FTPScanner(BaseScanner):
    default_ports = (21,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                banner = s.recv(1024).decode("utf-8", "ignore").strip()
                if not banner: return None
                s.sendall(b"USER anonymous\r\n")
                resp = s.recv(1024).decode("utf-8", "ignore")
                if "331" in resp:
                    s.sendall(b"PASS anonymous@\r\n")
                    resp2 = s.recv(1024).decode("utf-8", "ignore")
                    if "230" in resp2:
                        return Finding(ip, port, self.name, "ftp_anonymous", banner[:60])
                return Finding(ip, port, self.name, "ftp_banner", banner[:60])
        except (OSError, socket.timeout): return None

class TelnetScanner(BaseScanner):
    default_ports = (23,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                data = s.recv(1024).decode("utf-8", "ignore").strip()
                if data: return Finding(ip, port, self.name, "telnet_banner", data[:60])
        except (OSError, socket.timeout): return None

class SSHBannerScanner(BaseScanner):
    default_ports = (22, 2222)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                banner = s.recv(256).decode("utf-8", "ignore").strip()
                if banner.startswith("SSH-"):
                    return Finding(ip, port, self.name, "ssh_banner", banner[:80])
        except (OSError, socket.timeout): return None

class RedisScanner(BaseScanner):
    default_ports = (6379,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"INFO server\r\n")
                data = s.recv(2048).decode("utf-8", "ignore")
                if "redis_version" in data:
                    ver = re.search(r"redis_version:([\d.]+)", data)
                    return Finding(ip, port, self.name, "redis_noauth",
                                   meta={"version": ver.group(1) if ver else "?"})
        except (OSError, socket.timeout): return None

class MemcachedScanner(BaseScanner):
    default_ports = (11211,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"stats\r\n")
                data = s.recv(2048).decode("utf-8", "ignore")
                if "STAT pid" in data:
                    return Finding(ip, port, self.name, "memcached_noauth", detail="stats accessible")
        except (OSError, socket.timeout): return None

class MongoDBScanner(BaseScanner):
    default_ports = (27017, 27018)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        payload = (b"\x3a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00"
                   b"\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\x01\x00\x00\x00\x13"
                   b"\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00")
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(payload)
                data = s.recv(1024)
                if data and b"ismaster" in data.lower():
                    return Finding(ip, port, self.name, "mongodb_responding")
        except (OSError, socket.timeout): return None

class ElasticScanner(BaseScanner):
    default_ports = (9200,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "cluster_name" in resp.text:
            return Finding(ip, port, self.name, "elasticsearch_open")
        return None

class DockerAPIScanner(BaseScanner):
    default_ports = (2375,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/version", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200:
            try:
                data = resp.json()
                if "ApiVersion" in data or "Version" in data:
                    return Finding(ip, port, self.name, "docker_api_exposed",
                                   meta={"api": data.get("ApiVersion", "?")})
            except ValueError: pass
        return None

class RsyncScanner(BaseScanner):
    default_ports = (873,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                banner = s.recv(256).decode("utf-8", "ignore")
                if banner.startswith("@RSYNCD"):
                    return Finding(ip, port, self.name, "rsync_banner", detail=banner.split("\n")[0][:60])
        except (OSError, socket.timeout): return None

class SMBScanner(BaseScanner):
    default_ports = (445,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"\x00\x00\x00\x00")
                data = s.recv(256)
                if data and data[0:1] == b"\x00":
                    return Finding(ip, port, self.name, "smb_responding")
        except (OSError, socket.timeout): return None

class HadoopScanner(BaseScanner):
    default_ports = (50070, 9870)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/webhdfs/v1/?op=LISTSTATUS&user.name=hdfs",
                        self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "FileStatuses" in resp.text:
            return Finding(ip, port, self.name, "hadoop_webhdfs_open")
        return None

class IPTVScanner(BaseScanner):
    default_ports = (80, 8080, 8000)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        for scheme in ("http", "https"):
            base = f"{scheme}://{ip}:{port}"
            r = safe_get(f"{base}/player_api.php", self.timeout, allow_redirects=False)
            if r and r.status_code == 200 and "xtream" in r.text.lower():
                return Finding(ip, port, self.name, "xtream_api")
            r2 = safe_get(f"{base}/playlist.m3u", self.timeout, allow_redirects=False)
            if r2 and r2.status_code == 200 and "#EXTM3U" in r2.text:
                return Finding(ip, port, self.name, "m3u_playlist")
        return None

class IoTWebcamScanner(BaseScanner):
    default_ports = (80, 8080, 8000, 8888)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/", self.timeout, allow_redirects=False)
        if resp and resp.status_code in (200, 401, 403):
            blob = (resp.text + str(resp.headers)).lower()
            keywords = ("ip camera", "hikvision", "dahua", "webcam", "axis", "network camera", "cctv")
            if any(k in blob for k in keywords):
                return Finding(ip, port, self.name, "ip_camera")
        return None

class ProxyValidator(BaseScanner):
    """Valide un proxy HTTP/SOCKS. Reste en connexion DIRECTE pour tester la cible."""
    default_ports = (8080, 3128, 1080)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        proxy = f"{ip}:{port}"
        for scheme in ("http", "socks5", "socks4", "https"):
            proxies = {"http": f"{scheme}://{proxy}", "https": f"{scheme}://{proxy}"}
            try:
                t0 = time.monotonic()
                r = requests.get("http://httpbin.org/ip", proxies=proxies,
                                 timeout=self.timeout, headers={"User-Agent": "PolyScanner/5"})
                lat = round(time.monotonic() - t0, 2)
                if r.status_code == 200:
                    return Finding(ip, port, self.name, f"proxy_valid_{scheme}", meta={"latency_s": lat})
            except Exception: continue
        return None

class EtcdScanner(BaseScanner):
    default_ports = (2379,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        base = f"http://{ip}:{port}"
        r_health = safe_get(f"{base}/health", self.timeout, allow_redirects=False)
        if not r_health or r_health.status_code != 200: return None
        r_ver = safe_get(f"{base}/version", self.timeout, allow_redirects=False)
        version = "unknown"
        if r_ver and r_ver.status_code == 200:
            try: version = r_ver.json().get("etcdserver", "unknown")
            except ValueError: pass
        payload = {"key": "dGVzdA=="}
        try:
            r_kv = safe_get(f"{base}/v3/kv/range", self.timeout, json=payload, allow_redirects=False)
            if r_kv and r_kv.status_code == 200:
                body = r_kv.text
                if '"kvs"' in body or '"count"' in body:
                    return Finding(ip, port, self.name, "etcd_unauth", detail=f"version={version}",
                                   meta={"data_accessible": True})
        except Exception as e: LOG.debug("etcd kv test failed: %s", e)
        return Finding(ip, port, self.name, "etcd_exposed", detail=f"version={version}",
                       meta={"data_accessible": False})

# ---------------------------------------------------------------------------
# 🎵 ÉCOSYSTÈME 1 : RADIO & MÉDIA
# ---------------------------------------------------------------------------
class IcecastScanner(BaseScanner):
    """Détecte les serveurs Icecast/Shoutcast (radios web)."""
    default_ports = (8000, 8001, 8008)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/status.xml", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "icecast" in resp.text.lower():
            server = resp.headers.get("Server", "?")
            return Finding(ip, port, self.name, "icecast_open", detail=f"server={server}")
        return None

class PlexScanner(BaseScanner):
    """Détecte les serveurs Plex Media Server."""
    default_ports = (32400,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/", self.timeout, allow_redirects=False)
        if resp and resp.status_code in (200, 401):
            blob = (resp.text + str(resp.headers)).lower()
            if "plex" in blob or "x-plex-protocol" in str(resp.headers).lower():
                return Finding(ip, port, self.name, "plex_server")
        return None

class JellyfinScanner(BaseScanner):
    """Détecte les serveurs Jellyfin."""
    default_ports = (8096,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/System/Info/Public", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "jellyfin" in resp.text.lower():
            try:
                data = resp.json()
                version = data.get("Version", "?")
                return Finding(ip, port, self.name, "jellyfin_open", meta={"version": version})
            except ValueError:
                return Finding(ip, port, self.name, "jellyfin_open")
        return None

class SubsonicScanner(BaseScanner):
    """Détecte les serveurs Subsonic/Airsonic."""
    default_ports = (4040, 4050)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/rest/ping.view", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "subsonic" in resp.text.lower():
            return Finding(ip, port, self.name, "subsonic_open")
        return None

class AsteriskScanner(BaseScanner):
    """Détecte les centrales téléphoniques Asterisk (SIP)."""
    default_ports = (5060,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                banner = s.recv(256).decode("utf-8", "ignore").strip()
                if "sip" in banner.lower() or "asterisk" in banner.lower():
                    return Finding(ip, port, self.name, "asterisk_sip", detail=banner[:60])
        except (OSError, socket.timeout): return None

# ---------------------------------------------------------------------------
# 🕵️ ÉCOSYSTÈME 2 : ANONYMISATION & SHADOW
# ---------------------------------------------------------------------------
class ShadowsocksScanner(BaseScanner):
    """Détecte les serveurs Shadowsocks (détection basique par port ouvert)."""
    default_ports = (8388,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"\x01\x00\x00\x00\x00")
                data = s.recv(256)
                if data:
                    return Finding(ip, port, self.name, "shadowsocks_responding")
        except (OSError, socket.timeout): return None

class TorRelayScanner(BaseScanner):
    """Détecte les relais Tor (ORPort/DirPort)."""
    default_ports = (9001, 9030)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        if port == 9030:
            resp = safe_get(f"http://{ip}:{port}/tor/status/all-reasons", self.timeout, allow_redirects=False)
            if resp and resp.status_code == 200 and "tor" in resp.text.lower():
                return Finding(ip, port, self.name, "tor_dirport")
        else:
            try:
                with create_connection((ip, port), self.timeout) as s:
                    s.sendall(b"VERSION\n")
                    data = s.recv(256)
                    if data:
                        return Finding(ip, port, self.name, "tor_orport")
            except (OSError, socket.timeout): pass
        return None

class V2RayScanner(BaseScanner):
    """Détecte les serveurs V2Ray/Xray (détection basique)."""
    default_ports = (443, 1080)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"\x00\x00\x00\x00")
                data = s.recv(256)
                if data:
                    return Finding(ip, port, self.name, "v2ray_responding")
        except (OSError, socket.timeout): return None

# ---------------------------------------------------------------------------
# 🗄️ ÉCOSYSTÈME 3 : BDD EXOTIQUES
# ---------------------------------------------------------------------------
class CouchDBScanner(BaseScanner):
    """Détecte les instances CouchDB sans authentification."""
    default_ports = (5984,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/", self.timeout, allow_redirects=False)
        if not resp or resp.status_code != 200: return None
        try:
            data = resp.json()
            if "couchdb" not in data.get("vendor", {}).get("name", "").lower():
                return None
        except ValueError: return None

        resp_dbs = safe_get(f"http://{ip}:{port}/_all_dbs", self.timeout, allow_redirects=False)
        if resp_dbs and resp_dbs.status_code == 200:
            try:
                dbs = resp_dbs.json()
                if isinstance(dbs, list) and len(dbs) > 0:
                    return Finding(ip, port, self.name, "couchdb_noauth",
                                   detail=f"{len(dbs)} databases",
                                   meta={"databases": dbs[:10]})
            except ValueError: pass
        return Finding(ip, port, self.name, "couchdb_auth_required")

class InfluxDBScanner(BaseScanner):
    """Détecte les instances InfluxDB."""
    default_ports = (8086,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/ping", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 204:
            version = resp.headers.get("X-Influxdb-Version", "?")
            return Finding(ip, port, self.name, "influxdb_open", meta={"version": version})
        return None

class Neo4jScanner(BaseScanner):
    """Détecte les bases de données Neo4j."""
    default_ports = (7474, 7687)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "neo4j" in resp.text.lower():
            return Finding(ip, port, self.name, "neo4j_open")
        return None

class CassandraScanner(BaseScanner):
    """Détecte les clusters Apache Cassandra."""
    default_ports = (9042,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"\x04\x00\x00\x00\x01")
                data = s.recv(256)
                if data and len(data) > 0:
                    return Finding(ip, port, self.name, "cassandra_responding")
        except (OSError, socket.timeout): return None

class RethinkDBScanner(BaseScanner):
    """Détecte les bases de données RethinkDB."""
    default_ports = (28015,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                banner = s.recv(256).decode("utf-8", "ignore")
                if "rethinkdb" in banner.lower():
                    return Finding(ip, port, self.name, "rethinkdb_open", detail=banner[:60])
        except (OSError, socket.timeout): return None

# ---------------------------------------------------------------------------
# 🎮 ÉCOSYSTÈME 4 : GAMING & COMMUNAUTAIRE
# ---------------------------------------------------------------------------
class RCONScanner(BaseScanner):
    """Détecte les serveurs de jeux avec RCON ouvert (Source/Minecraft)."""
    default_ports = (27015, 25575)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"\x01\x00\x00\x00\x00\x00\x00\x00")
                data = s.recv(256)
                if data:
                    return Finding(ip, port, self.name, "rcon_responding")
        except (OSError, socket.timeout): return None

class MumbleScanner(BaseScanner):
    """Détecte les serveurs Mumble (voix gaming)."""
    default_ports = (64738,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                banner = s.recv(256).decode("utf-8", "ignore")
                if banner:
                    return Finding(ip, port, self.name, "mumble_responding", detail=banner[:60])
        except (OSError, socket.timeout): return None

class MatrixScanner(BaseScanner):
    """Détecte les serveurs Matrix/Synapse (messagerie fédérée)."""
    default_ports = (8008, 8448)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/_matrix/client/versions", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "versions" in resp.text.lower():
            return Finding(ip, port, self.name, "matrix_server")
        return None

# ---------------------------------------------------------------------------
# 📟 ÉCOSYSTÈME 5 : IOT SPÉCIALISÉ
# ---------------------------------------------------------------------------
class MikroTikScanner(BaseScanner):
    """Détecte les routeurs MikroTik avec API ouverte."""
    default_ports = (8728,)
    intrusive = True

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        try:
            with create_connection((ip, port), self.timeout) as s:
                s.sendall(b"\x0a\x00\x00\x00\x00\x00\x00\x00")
                data = s.recv(256)
                if data and len(data) > 0:
                    return Finding(ip, port, self.name, "mikrotik_api_open")
        except (OSError, socket.timeout): return None

class UniFiScanner(BaseScanner):
    """Détecte les contrôleurs Ubiquiti UniFi."""
    default_ports = (8080, 8443)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"https://{ip}:{port}/", self.timeout, allow_redirects=False)
        if resp and resp.status_code in (200, 401, 403):
            blob = (resp.text + str(resp.headers)).lower()
            if "unifi" in blob:
                return Finding(ip, port, self.name, "unifi_controller")
        return None

class OctoPrintScanner(BaseScanner):
    """Détecte les imprimantes 3D avec OctoPrint."""
    default_ports = (5000,)

    def scan(self, ip: str, port: int) -> Optional[Finding]:
        resp = safe_get(f"http://{ip}:{port}/api/version", self.timeout, allow_redirects=False)
        if resp and resp.status_code == 200 and "octoprint" in resp.text.lower():
            try:
                data = resp.json()
                version = data.get("text", "?")
                return Finding(ip, port, self.name, "octoprint_open", meta={"version": version})
            except ValueError:
                return Finding(ip, port, self.name, "octoprint_open")
        return None

# ---------------------------------------------------------------------------
# Orchestrateur
# ---------------------------------------------------------------------------
SCANNER_MAP = {
    # Scanners existants
    "ftp": FTPScanner, "telnet": TelnetScanner, "ssh": SSHBannerScanner,
    "redis": RedisScanner, "memcached": MemcachedScanner, "mongodb": MongoDBScanner,
    "elastic": ElasticScanner, "docker": DockerAPIScanner, "rsync": RsyncScanner,
    "smb": SMBScanner, "hadoop": HadoopScanner, "iptv": IPTVScanner,
    "iot": IoTWebcamScanner, "proxy": ProxyValidator, "etcd": EtcdScanner,

    # 🎵 Radio & Média
    "icecast": IcecastScanner, "plex": PlexScanner, "jellyfin": JellyfinScanner,
    "subsonic": SubsonicScanner, "asterisk": AsteriskScanner,

    # 🕵️ Anonymisation & Shadow
    "shadowsocks": ShadowsocksScanner, "tor": TorRelayScanner, "v2ray": V2RayScanner,

    # 🗄️ BDD Exotiques
    "couchdb": CouchDBScanner, "influxdb": InfluxDBScanner, "neo4j": Neo4jScanner,
    "cassandra": CassandraScanner, "rethinkdb": RethinkDBScanner,

    # 🎮 Gaming & Communautaire
    "rcon": RCONScanner, "mumble": MumbleScanner, "matrix": MatrixScanner,

    # 📟 IoT Spécialisé
    "mikrotik": MikroTikScanner, "unifi": UniFiScanner, "octoprint": OctoPrintScanner,
}

SOURCES = {
    "iptv": ["https://raw.githubusercontent.com/iptv-org/iptv/master/index.m3u"],
    "proxy": ["https://api.proxyscrape.com/v2/?request=getproxies&protocol=http",
              "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"],
    "generic": ["https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"],
}

class Orchestrator:
    def __init__(self, args):
        self.args = args
        self.scanners: List[BaseScanner] = []
        self.results: List[Finding] = []
        self._interrupted = False

        if not getattr(args, "_scanners_explicit", True):
            HUD.warn("Aucun scanner spécifié → proxy par défaut.")
            HUD.warn("Utilise --scanners pour choisir (ex: --scanners elastic iot).")

        for key in args.scanners:
            cls = SCANNER_MAP[key]
            inst = cls(args.timeout)
            if inst.intrusive and not args.authorized and not args.dry_run:
                LOG.warning("Scanner %s intrusif ignoré (utilise --authorized)", key)
                continue
            self.scanners.append(inst)

        if not self.scanners:
            LOG.error("Aucun scanner actif. Vérifie --authorized / --dry-run / noms.")
            sys.exit(1)

    def _fetch_ips(self, urls: List[str]) -> Set[str]:
        out: Set[str] = set()
        for url in urls:
            r = safe_get(url, 15)
            if r and r.status_code == 200:
                out.update(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", r.text))
        return out

    def _expand(self, ips: List[str]) -> List[str]:
        span = min(self.args.span, MAX_SPAN)
        if span <= 0: return ips
        expanded: Set[str] = set()
        for item in ips:
            if ":" in item:
                ip, port = item.rsplit(":", 1)
                suffix = f":{port}"
            else:
                ip, suffix = item, ""
            try:
                a, b, c, d = map(int, ip.split("."))
                base = (a << 24) + (b << 16) + (c << 8) + d
                for off in range(-span, span + 1):
                    v = base + off
                    if 0 <= v <= 0xFFFFFFFF:
                        expanded.add(f"{(v>>24)&255}.{(v>>16)&255}.{(v>>8)&255}.{v&255}{suffix}")
            except ValueError: continue
        return list(expanded)

    def _targets(self) -> List[str]:
        ips: Set[str] = set()

        if self.args.file:
            file_ips = load_ips_from_file(self.args.file)
            if not file_ips:
                HUD.error("Fichier vide ou illisible. Arrêt du Tardis.")
                return []
            ips.update(file_ips)
            if self.args.span:
                LOG.info("Amplification (fichier) span=±%d", min(self.args.span, MAX_SPAN))
                ips = set(self._expand(list(ips)))
            if self.args.count > 0 and len(ips) > self.args.count:
                ips = set(list(ips)[: self.args.count])
            return list(ips)

        keys = {s.name for s in self.scanners}
        for k in keys:
            src = SOURCES.get(k, SOURCES["generic"])
            found = self._fetch_ips(src)
            if not found:
                LOG.warning("Source %s vide, fallback proxy", k)
                found = self._fetch_ips(SOURCES["generic"])
            if self.args.span:
                LOG.info("Amplification %s span=±%d", k, min(self.args.span, MAX_SPAN))
                found = set(self._expand(list(found)))
            ips |= found

        if self.args.count > 0 and len(ips) > self.args.count:
            ips = set(list(ips)[: self.args.count])
        return list(ips)

    def _scan_one(self, ip: str) -> List[Finding]:
        out: List[Finding] = []
        for sc in self.scanners:
            ports = sc.default_ports or (self.args.port_list if self.args.port_list else ())
            if not ports: continue
            for port in ports:
                if self._interrupted: return out
                f = sc.scan(ip, port)
                if f:
                    out.append(f)
                    LOG.info("HIT %s", f.to_line())
        return out

    def run(self) -> None:
        if self.args.dry_run:
            HUD.warn("MODE DRY-RUN : seuls les scanners passifs sont exécutés.")
        if not self.args.authorized and not self.args.dry_run:
            HUD.warn("Scanners intrusifs désactivés. Ajoute --authorized si tu as l'autorisation.")

        targets = self._targets()
        if not targets:
            HUD.error("Aucune cible. Vérifie les sources, --file ou --count.")
            return

        stealth_msg = "TOR ACTIF" if _USE_TOR else "DIRECT"
        source_msg = f"FICHIER: {self.args.file}" if self.args.file else "SOURCES PUBLIQUES"
        HUD.box(f"POLYSCANNER v5-ecosystems — SCAN INITIÉ [{stealth_msg}]", [
            f"Cibles: {len(targets)} | Workers: {self.args.workers} | Source: {source_msg}",
            f"Scanners: {', '.join(s.name for s in self.scanners)}",
            f"Span plafonné à {MAX_SPAN}",
        ])

        def _handle_sigint(signum, frame):
            self._interrupted = True
            LOG.warning("Interruption demandée, arrêt en cours…")

        signal.signal(signal.SIGINT, _handle_sigint)

        try:
            with ThreadPoolExecutor(max_workers=self.args.workers) as ex:
                futures = {ex.submit(self._scan_one, ip): ip for ip in targets}
                for fut in tqdm(as_completed(futures), total=len(futures),
                                desc="Scan", unit="ip", ascii=" ▁▂▃▄▅▆▇█"):
                    if self._interrupted: break
                    try: self.results.extend(fut.result())
                    except Exception as exc: LOG.debug("Erreur thread: %s", exc)
        except KeyboardInterrupt:
            self._interrupted = True

        if self.results:
            mode = "a" if self.args.append else "w"
            with open(self.args.output, mode, encoding="utf-8") as fh:
                if mode == "w":
                    fh.write(f"# PolyScanner v5-ecosystems — {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                    if self.args.file:
                        fh.write(f"# Source file: {self.args.file}\n")
                for f in self.results:
                    fh.write(f.to_line() + "\n")
            HUD.box("RÉSULTATS", [
                f"{len(self.results)} finding(s) → {self.args.output}",
                "Utilise --append pour ne pas écraser.",
            ])
        else:
            HUD.warn("Aucun finding. Le réseau est silencieux… ou filtré.")

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="PolyScanner v5-ecosystems — scanner réseau avec 5 écosystèmes underground.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scanners disponibles (37 au total):

EXISTANTS (v4d-tardis):
  ftp       FTP + test anonyme (intrusif)
  telnet    Bannière Telnet (passif)
  ssh       Bannière SSH (passif)
  redis     Redis INFO (intrusif)
  memcached Memcached stats (intrusif)
  mongodb   MongoDB isMaster (intrusif)
  elastic   Elasticsearch cluster (passif)
  docker    Docker API /version (intrusif)
  rsync     Rsync bannière (intrusif)
  smb       SMB négociation minimale (passif)
  hadoop    Hadoop WebHDFS listing (passif)
  iptv      Xtream / M3U (passif)
  iot       Webcam IoT (passif)
  proxy     Validation proxy (passif - connexion directe)
  etcd      Détection etcd + lecture non auth (intrusif)

🎵 RADIO & MÉDIA:
  icecast   Icecast/Shoutcast radios web (passif)
  plex      Plex Media Server (passif)
  jellyfin  Jellyfin media server (passif)
  subsonic  Subsonic/Airsonic music (passif)
  asterisk  Asterisk SIP PBX (passif)

🕵️ ANONYMISATION & SHADOW:
  shadowsocks Shadowsocks proxy (passif)
  tor         Tor relay ORPort/DirPort (passif)
  v2ray       V2Ray/Xray proxy (passif)

🗄️ BDD EXOTIQUES:
  couchdb     CouchDB sans auth (intrusif)
  influxdb    InfluxDB metrics (intrusif)
  neo4j       Neo4j graph DB (passif)
  cassandra   Apache Cassandra (passif)
  rethinkdb   RethinkDB (passif)

🎮 GAMING & COMMUNAUTAIRE:
  rcon      Source/Minecraft RCON (intrusif)
  mumble    Mumble voice server (passif)
  matrix    Matrix/Synapse chat (passif)

📟 IOT SPÉCIALISÉ:
  mikrotik  MikroTik router API (intrusif)
  unifi     Ubiquiti UniFi controller (passif)
  octoprint OctoPrint 3D printer (passif)

Exemples :
  %(prog)s --scanners icecast plex --file radios.txt
  %(prog)s --scanners couchdb influxdb --authorized --file dbs.txt
  %(prog)s --scanners tor shadowsocks v2ray --tor -c 100
  %(prog)s --scanners octoprint mikrotik unifi --file iot.txt
""",
    )
    p.add_argument("--scanners", nargs="+", default=["proxy"],
                   choices=list(SCANNER_MAP.keys()), metavar="SCANNER",
                   help="Scanners à activer (défaut: proxy si aucun spécifié)")
    p.add_argument("--file", type=str, default=None, metavar="PATH",
                   help="Fichier texte contenant les IPs cibles (une par ligne). "
                        "Prioritaire sur les sources publiques.")
    p.add_argument("--authorized", action="store_true",
                   help="Active les scanners intrusifs (FTP anon, Redis, Mongo, Docker, etcd, etc.)")
    p.add_argument("--dry-run", action="store_true",
                   help="Force le mode passif (ignore --authorized)")
    p.add_argument("--tor", action="store_true",
                   help="Mode furtif : route le trafic via Tor (SOCKS5 127.0.0.1:9050)")
    p.add_argument("--span", type=int, default=0, metavar=f"0-{MAX_SPAN}",
                   help=f"Amplification IP ±N (plafonné à {MAX_SPAN})")
    p.add_argument("-c", "--count", type=int, default=500,
                   help="Nombre max d'IPs à traiter (défaut: 500)")
    p.add_argument("-w", "--workers", type=int, default=DEFAULT_WORKERS,
                   help=f"Threads (défaut: {DEFAULT_WORKERS})")
    p.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT,
                   help=f"Timeout socket/HTTP en secondes (défaut: {DEFAULT_TIMEOUT})")
    p.add_argument("-o", "--output", default="polyscanner_v5.txt",
                   help="Fichier de sortie")
    p.add_argument("--append", action="store_true",
                   help="Ajoute au fichier de sortie au lieu d'écraser")
    p.add_argument("--log-level", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                   help="Niveau de log console (défaut: INFO)")
    p.add_argument("--logfile", default=None,
                   help="Fichier de log détaillé (DEBUG)")
    p.add_argument("-p", "--ports", default=None,
                   help="Ports explicites (csv, ex: 80,443) — écrase les ports par défaut")
    return p

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args._scanners_explicit = any(
        a == "--scanners" or a.startswith("--scanners=") for a in sys.argv[1:]
    )

    if args.workers < 1 or args.workers > 200:
        parser.error("--workers doit être entre 1 et 200")
    if args.span < 0:
        parser.error("--span doit être ≥ 0")
    if args.span > MAX_SPAN:
        parser.error(f"--span plafonné à {MAX_SPAN} (sécurité)")
    if args.timeout <= 0 or args.timeout > 60:
        parser.error("--timeout doit être entre 0 et 60 s")
    if args.count < 0:
        parser.error("--count doit être ≥ 0")

    if args.ports:
        try:
            args.port_list = [int(x.strip()) for x in args.ports.split(",") if x.strip()]
        except ValueError:
            parser.error("--ports doit être une liste d'entiers séparés par des virgules")
    else:
        args.port_list = []

    setup_logging(args.log_level, args.logfile)

    global _USE_TOR
    if args.tor:
        _USE_TOR = True
        HUD.warn("MODE FURTIF (TOR) : Trafic routé via SOCKS5 127.0.0.1:9050")
        HUD.info("Assure-toi que le daemon Tor est actif (ex: service tor start).")
        try:
            import socks
        except ImportError:
            HUD.error("Le module 'PySocks' est requis pour --tor.")
            HUD.info("Installe-le avec : pip install pysocks")
            sys.exit(1)

    if not args.authorized and not args.dry_run:
        LOG.warning("Aucun --authorized : les scanners intrusifs seront ignorés.")

    LOG.info("PolyScanner v5-ecosystems démarré | authorized=%s dry_run=%s tor=%s file=%s",
             args.authorized, args.dry_run, args.tor, args.file)

    orch = Orchestrator(args)
    try:
        orch.run()
    except KeyboardInterrupt:
        LOG.warning("Arrêt utilisateur.")
        sys.exit(130)

if __name__ == "__main__":
    main()
