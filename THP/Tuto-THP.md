# 🛰️ TUTORIEL COMPLET — TelecomExplorer, HerdScan2b & PolyScanner5b3

> **⚠️ Avertissement légal** : Ces trois outils sont destinés exclusivement au **laboratoire**, à la **recherche OSINT défensive**, au **pentest avec autorisation écrite**, et aux **cibles que vous possédez**. Toute utilisation contre des systèmes tiers sans consentement est illégale (art. 323-1 et suivants du Code pénal français, CFAA aux États-Unis, etc.). Les auteurs déclinent toute responsabilité.

---

## 📑 Table des matières

1. [Vue d'ensemble des trois outils](#1-vue-densemble-des-trois-outils)
2. [Prérequis & installation](#2-prérequis--installation)
3. [TelecomExplorer.py — Cartographie ASN & réputation](#3-telecomexplorerpy--cartographie-asn--réputation)
4. [HerdScan2b.py — Enrichissement hostnames & détection de herds](#4-herdscan2bpy--enrichissement-hostnames--détection-de-herds)
5. [PolyScanner5b3.py — Scanner réseau multi-écosystèmes](#5-polyscanner5b3py--scanner-réseau-multi-écosystèmes)
6. [Workflows combinés (pipeline OSINT complet)](#6-workflows-combinés-pipeline-osint-complet)
7. [Dépannage & bonnes pratiques](#7-dépannage--bonnes-pratiques)
8. [Annexes : formats de fichiers & tables de référence](#8-annexes--formats-de-fichiers--tables-de-référence)

---

## 1. Vue d'ensemble des trois outils

| Outil | Rôle principal | Entrée | Sortie | APIs / Sources |
|-------|----------------|--------|--------|----------------|
| **TelecomExplorer.py** | Cartographie des opérateurs telecom mondiaux : ASN, rang CAIDA, cône client, réputation, topologie | Liste d'IPs et/ou d'ASNs | JSON / JSONL / CSV / Markdown | RIPEstat, CAIDA AS Rank (GraphQL), BGPView |
| **HerdScan2b.py** | Enrichissement de hostnames : DNS, certificats CT (crt.sh), blocklist, réseaux RIPE, détection de « herds » | Liste de hostnames/URLs | JSON / JSONL / CSV | aiodns, crt.sh, base RIPE SQLite |
| **PolyScanner5b3.py** | Scanner réseau avec 37 scanners répartis en 5 écosystèmes (média, anonymisation, BDD exotiques, gaming, IoT) | Fichier d'IPs ou sources publiques | Texte ligne-par-ligne | Sockets bruts, HTTP, sources GitHub |

### Chaîne logique recommandée

```
┌─────────────┐    ┌──────────────┐    ┌────────────────┐
│  Hostnames  │───▶│  HerdScan2b  │───▶│  IPs résolues  │
└─────────────┘    └──────────────┘    └───────┬────────┘
                                               │
                     ┌─────────────────────────┼─────────────────────────┐
                     ▼                         ▼                         ▼
              ┌─────────────┐          ┌──────────────┐          ┌──────────────┐
              │ TelecomExpl.│          │ PolyScanner  │          │  Rapport     │
              │ (ASN/réput.)│          │ (services)   │          │  consolidé   │
              └─────────────┘          └──────────────┘          └──────────────┘
```

---

## 2. Prérequis & installation

### 2.1 Python

Python **3.9+** requis (usage intensif de `from __future__ import annotations`, `asyncio`, `dataclasses`).

```bash
python3 --version   # doit afficher 3.9 ou plus
```

### 2.2 Dépendances par outil

| Outil | Dépendances obligatoires | Dépendances optionnelles (pour l'UI Rich) |
|-------|--------------------------|-------------------------------------------|
| TelecomExplorer | `aiohttp` | `rich`, `aiohttp-socks` (pour `--tor`) |
| HerdScan2b | `aiodns`, `aiohttp` | `rich` |
| PolyScanner5b3 | `requests`, `tqdm`, `colorama` | `PySocks` (pour `--tor`) |

### 2.3 Installation complète (recommandée)

```bash
# Créer un venv propre
python3 -m venv venv-osi
source venv-osi/bin/activate        # Linux/macOS
# venv-osi\Scripts\activate         # Windows

# Dépendances communes
pip install --upgrade pip
pip install aiohttp aiodns requests tqdm colorama rich
pip install aiohttp-socks pysocks   # pour les modes --tor
```

### 2.4 Vérification rapide

```bash
python3 TelecomExplorer.py --help | head -5
python3 HerdScan2b.py --help | head -5
python3 PolyScanner5b3.py --help | head -5
```

### 2.5 Daemon Tor (optionnel mais recommandé pour les modes furtifs)

```bash
# Debian/Ubuntu
sudo apt install tor
sudo systemctl start tor
ss -tlnp | grep 9050        # doit montrer 127.0.0.1:9050
```

Les deux outils qui supportent `--tor` utilisent **SOCKS5 sur 127.0.0.1:9050** par défaut.

---

## 3. TelecomExplorer.py — Cartographie ASN & réputation

### 3.1 Ce que fait l'outil

Pour chaque cible (IP ou ASN), il interroge **trois sources en parallèle** :

1. **RIPEstat** (`stat.ripe.net`) : holder, pays, préfixes annoncés.
2. **CAIDA AS Rank** (`api.asrank.caida.org` GraphQL) : rang global, cône client (nombre d'ASNs, préfixes, adresses), degré (providers/peers/customers).
3. **BGPView** (`api.bgpview.io`) : listes d'upstreams, downstreams et peers.

Puis il calcule un **score de risque 0–100** selon une grille configurable.

### 3.2 Grille de scoring par défaut

| Facteur | Points | Justification |
|---------|--------|---------------|
| Micro-ASN (cône < 100 **et** 0 customer **et** rank > 20 000) | **+20** | Petite entité opaque |
| Pays à risque (RU, CN, KP, IR, SY, BY, VE, CU) | **+15** | Juridiction à risque |
| Non classé CAIDA | **+10** | Absence de traçabilité |
| Rang CAIDA > 50 000 | **+5** | Faible visibilité |
| > 10 upstreams | **−5** | Multi-homing = légitimité |
| Tier-1 identifié (3356, 2914, 1299…) | **−15** | Transit légitime |
| Mots-clés suspects dans le nom (`bulletproof`, `offshore`, `anonymous`, `vpn`, `hosting`…) | **+25** | Signal fort |

**Niveaux de risque** : `FAIBLE` (<15), `MODÉRÉ` (15–34), `ÉLEVÉ` (35–59), `CRITIQUE` (≥60).

### 3.3 Format du fichier d'entrée

Un fichier texte, **une cible par ligne**, commentaires `#` autorisés. Les entrées peuvent être **mixtes IP + ASN** :

```text
# cibles.txt — exemple
8.8.8.8
1.1.1.1
AS13335
AS15169
# commentaire ignoré
193.0.6.139
3356
```

### 3.4 Exemples d'utilisation

#### 3.4.1 Analyse minimale (JSON par défaut)

```bash
python3 TelecomExplorer.py cibles.txt
```

Sortie : `cibles.telecom.json` + tableau Rich dans le terminal.

#### 3.4.2 Export CSV pour analyse Excel/pandas

```bash
python3 TelecomExplorer.py cibles.txt -f csv -o rapport_asn.csv
```

Le CSV utilise `;` comme séparateur, et `risk_factors` est joint par ` | `.

#### 3.4.3 Export Markdown pour rapport lisible

```bash
python3 TelecomExplorer.py cibles.txt -f markdown -o rapport_asn.md
```

Le Markdown inclut un tableau récapitulatif + une section détaillée pour chaque ASN avec `risk_score ≥ 35`.

#### 3.4.4 Mode furtif via Tor

```bash
python3 TelecomExplorer.py cibles.txt --tor -c 10
```

> ⚠️ Nécessite `aiohttp-socks` et un daemon Tor actif. En cas d'absence, l'outil bascule silencieusement en direct (message d'avertissement si Rich est actif).

#### 3.4.5 Personnalisation du scoring

```bash
python3 TelecomExplorer.py cibles.txt \
  --micro-threshold 50 \
  --score-micro-asn 30 \
  --score-risk-country 20 \
  --risk-countries "RU,CN,KP,IR,SY,BY,VE,CU,AF"
```

#### 3.4.6 Désactiver une source lente ou indisponible

```bash
# Si CAIDA est en maintenance
python3 TelecomExplorer.py cibles.txt --skip-caida

# Mode ultra-rapide (RIPEstat uniquement)
python3 TelecomExplorer.py cibles.txt --skip-caida --skip-bgpview
```

#### 3.4.7 Cache et TTL

```bash
# Cache par défaut : .telecom_explorer_cache.sqlite, TTL 24h
python3 TelecomExplorer.py cibles.txt --cache ./mon_cache.sqlite --cache-ttl 3600
```

#### 3.4.8 Mode silencieux (scripts/CI)

```bash
python3 TelecomExplorer.py cibles.txt --quiet -o out.json
```

En mode `--quiet` ou si Rich n'est pas installé, l'outil affiche les 20 ASNs les plus risqués sur stdout.

### 3.5 Structure de sortie JSON

```json
{
  "generated": "2026-12-15T14:32:11.123456+00:00",
  "tool": "TelecomExplorer v1.0.0",
  "count": 3,
  "results": [
    {
      "asn": 13335,
      "name": "CLOUDFLARENET",
      "org_name": "Cloudflare, Inc.",
      "country": "US",
      "rank": 12,
      "cone_size": 8500,
      "cone_asns": 8500,
      "cone_prefixes": 4200,
      "cone_addresses": 15000000,
      "providers": 3,
      "peers": 1200,
      "customers": 8000,
      "upstreams_count": 3,
      "downstreams_count": 8000,
      "peers_count": 1200,
      "prefixes_count": 4200,
      "addresses_count": 15000000,
      "is_tier1": false,
      "is_micro_asn": false,
      "risk_score": 0,
      "risk_level": "FAIBLE",
      "risk_factors": [],
      "source_ip": null
    }
  ]
}
```

### 3.6 Lecture de l'UI Rich

L'interface affiche :

- **Bannière ASCII** avec gradient cyan → magenta.
- **Panel MISSION STATUS** : compteurs (ASNs analysés, Tier-1, micro-ASNs) + barres de distribution du risque + top 5 pays.
- **Panel ASNs À HAUT RISQUE** (si au moins un `risk_score ≥ 35`) : tableau des 15 pires.
- **Table principale** : 50 premiers ASNs triés par score décroissant, avec marqueurs `★` (Tier-1) et `⚠` (micro-ASN).
- **Footer** : chemin du fichier exporté + horodatage.

### 3.7 Cas d'usage typiques

- **Due diligence d'un fournisseur** : analyser les ASNs d'un hébergeur pour détecter micro-ASNs ou pays à risque.
- **Threat intel** : corréler des IPs malveillantes avec des ASNs connus pour du bulletproof hosting.
- **Cartographie d'un FAI** : obtenir le cône client d'un opérateur et ses relations de peering.
- **Enrichissement d'un SIEM** : exporter en CSV/JSONL et ingérer dans Splunk/Elastic.

### 3.8 Limites connues

- **Rate limiting** : les APIs publiques (BGPView surtout) peuvent renvoyer 429 ; l'outil retourne `None` silencieusement. Utilisez `-c 5` et le cache.
- **CAIDA AS Rank** : GraphQL peut être lent ou indisponible ; `--skip-caida` est un fallback utile.
- **IPv6** : le parsing d'entrée ne gère que l'IPv4 pour l'extraction d'ASN via RIPEstat ; passez directement l'ASN si vous avez l'info.

---

## 4. HerdScan2b.py — Enrichissement hostnames & détection de herds

### 4.1 Ce que fait l'outil

Pipeline en **deux phases** + **trois enrichissements** :

1. **Normalisation** : extrait le hostname depuis URLs, supprime ports/query, extrait l'eTLD+1 (avec table de 300+ suffixes multi-niveaux : `co.uk`, `com.fr`, `gouv.sn`, etc.).
2. **Phase CT** : interroge `crt.sh` pour chaque eTLD+1 → liste des sous-domaines certifiés.
3. **Phase DNS** : résout chaque hostname (type configurable, `A` par défaut) via `aiodns`.
4. **Blocklist** : vérifie chaque hostname (et ses suffixes) contre une liste fournie.
5. **RIPE** : lookup de la première IPv4 résolue dans un index SQLite de réseaux RIPE (netname, descr, country).
6. **Herd detection** : regroupe les hostnames par `netname` RIPE ; un herd est un netname avec ≥ `--herd-threshold` membres.
7. **Scoring** : score 0–100 + niveau (`FAIBLE`, `MODÉRÉ`, `ÉLEVÉ`, `CRITIQUE`).

### 4.2 Grille de scoring

| Facteur | Points |
|---------|--------|
| Hostname dans la blocklist | **+40** |
| Non résolvable (aucune A) | **+15** |
| Noms CT | **+min(len(ct)//10, 10)** |
| Netname RIPE suspect (`bulletproof`, `offshore`, `vps`, `anonymous`…) | **+15** |
| Pays RIPE à risque (RU, CN, KP, IR, SY, BY) | **+10** |
| Appartenance à un herd de taille N | **+min(25, 5×N)** |

### 4.3 Préparation de la base RIPE (optionnelle mais recommandée)

L'outil attend un fichier SQLite avec une table `ripe_networks` :

```sql
CREATE TABLE ripe_networks (
  first_ip TEXT,   -- ex: "1.0.0.0"
  last_ip  TEXT,   -- ex: "1.0.0.255"
  descr    TEXT,   -- description libre
  netname  TEXT,   -- ex: "APNIC-LABS"
  country  TEXT    -- code ISO-2, ex: "AU"
);
```

**Création rapide depuis un export RIPE** (exemple avec le fichier `delegated-ripencc-extended-latest` de `ftp.ripe.net` ou un dump IPASN) :

```python
# build_ripe_db.py — script utilitaire à exécuter une fois
import sqlite3, ipaddress, sys

conn = sqlite3.connect("ripe.sqlite")
conn.execute("""CREATE TABLE IF NOT EXISTS ripe_networks (
  first_ip TEXT, last_ip TEXT, descr TEXT, netname TEXT, country TEXT)""")
conn.execute("DELETE FROM ripe_networks")

# Exemple : parse d'un fichier "start_ip end_ip netname country descr"
with open(sys.argv[1], encoding="utf-8") as fh:
    for line in fh:
        if line.startswith("#") or not line.strip(): continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4: continue
        first, last, netname, country = parts[0], parts[1], parts[2], parts[3]
        descr = parts[4] if len(parts) > 4 else ""
        conn.execute("INSERT INTO ripe_networks VALUES (?,?,?,?,?)",
                     (first, last, descr, netname, country))
conn.commit()
conn.close()
print("ripe.sqlite généré")
```

> 💡 Pour un lab, vous pouvez aussi construire une base minimale manuellement pour tester :

```sql
INSERT INTO ripe_networks VALUES
  ('8.8.8.0','8.8.8.255','Google DNS','GOOGLE','US'),
  ('1.1.1.0','1.1.1.255','Cloudflare DNS','CLOUDFLARENET','US'),
  ('185.220.100.0','185.220.103.255','Tor exit nodes','TOR-EXIT','NL');
```

### 4.4 Format du fichier d'entrée

Une URL ou un hostname par ligne, commentaires `#` autorisés :

```text
# hostnames.txt
example.com
https://sub.example.org/path?x=1
WWW.Example.NET.
sub.domain.co.uk:8443
# ligne commentée
```

La fonction `normalize()` gère :
- Extraction du hostname depuis une URL (`urlparse`).
- Suppression du port (`:8443`).
- Suppression du point final (`example.com.`).
- Passage en minuscules.

### 4.5 Exemples d'utilisation

#### 4.5.1 Enrichissement complet avec RIPE et blocklist

```bash
python3 HerdScan2b.py hostnames.txt \
  --ripe-db ripe.sqlite \
  --blocklist blocklist.txt \
  -o rapport.json
```

#### 4.5.2 Sans CT (plus rapide, moins de noms)

```bash
python3 HerdScan2b.py hostnames.txt --no-ct --ripe-db ripe.sqlite -o out.json
```

#### 4.5.3 Sans DNS (analyse purement CT + RIPE sur IP fournie en entrée ? non — sans DNS, pas de RIPE)

```bash
python3 HerdScan2b.py hostnames.txt --no-dns -o out.json
```

> ⚠️ Sans DNS, `addresses` est vide → `ripe` reste `None` → pas de détection de herds ni de facteur RIPE.

#### 4.5.4 Changer le type d'enregistrement DNS

```bash
# Résolution AAAA (IPv6)
python3 HerdScan2b.py hostnames.txt --rtype AAAA -o out_v6.json

# Résolution MX (serveurs mail)
python3 HerdScan2b.py hostnames.txt --rtype MX -o out_mx.json
```

#### 4.5.5 Ajuster le seuil de herd

```bash
# Un herd = 5 hostnames ou plus sur le même netname
python3 HerdScan2b.py hostnames.txt --ripe-db ripe.sqlite --herd-threshold 5
```

#### 4.5.6 Réglage de la concurrence

```bash
# DNS très agressif, CT modéré
python3 HerdScan2b.py hostnames.txt --concurrency 1000 --ct-concurrency 4
```

> 💡 `crt.sh` est notoirement lent et rate-limited ; gardez `--ct-concurrency` bas (4–8). Le cache SQLite (`.domainintel_cache.sqlite`, TTL 7 jours par défaut) évite de re-interroger.

#### 4.5.7 Export CSV pour intégration SIEM

```bash
python3 HerdScan2b.py hostnames.txt --ripe-db ripe.sqlite -o enrichi.csv
```

Le format est déduit de l'extension (`.json`, `.jsonl`, `.csv`).

### 4.6 Structure de sortie JSON

```json
{
  "generated": "2026-12-15T14:40:00+00:00",
  "tool": "herdscan 2.0",
  "count": 2,
  "results": [
    {
      "hostname": "sub.example.com",
      "base_domain": "example.com",
      "addresses": ["93.184.216.34"],
      "ct_names": ["example.com", "www.example.com", "sub.example.com"],
      "blocklisted": false,
      "ripe": {
        "first_ip": "93.184.216.0",
        "last_ip": "93.184.216.255",
        "descr": "Example Corp",
        "netname": "EXAMPLE-NET",
        "country": "US"
      },
      "herd_size": 2,
      "threat_assessment": {
        "score": 10,
        "niveau": "FAIBLE",
        "facteurs_contributifs": ["3 noms CT"]
      }
    }
  ]
}
```

### 4.7 Lecture de l'UI Rich

- **Bannière ASCII** gradient cyan → magenta.
- **Panel MISSION STATUS** : hostnames analysés, herds détectés, IPs résolues, barres de distribution des menaces.
- **Panel HERDS DÉTECTÉS** : top 15 netnames par taille de troupeau, avec les 5 premiers hostnames.
- **Table principale** : 100 premiers hostnames avec colonnes `Hostname`, `Base`, `IPs`, `CT`, `RIPE Netname`, `CC`, `Herd` (marqueur 🐄 si ≥3), `Menace`.

### 4.8 Cas d'usage typiques

- **Enrichissement d'une liste de domaines suspects** (phishing, C2) : obtenir IPs, sous-domaines CT, hébergeur.
- **Détection d'infrastructure partagée** : un herd de 20 hostnames sur `BULLETPROOF-HOSTING` est un signal fort.
- **Cartographie d'un acteur** : croiser les netnames RIPE pour identifier des clusters.
- **Pré-filtrage avant PolyScanner** : HerdScan produit les IPs que PolyScanner scannera ensuite.

### 4.9 Limites connues

- **crt.sh** : peut renvoyer 502/503 ; l'outil retourne `[]` silencieusement. Le cache TTL 7j limite l'impact.
- **aiodns** : dépend de `pycares` ; sur certaines distros, `pip install aiodns` suffit, sinon `apt install libcares2`.
- **RIPE DB** : l'outil n'inclut pas de téléchargement automatique ; vous devez fournir le SQLite (voir §4.3).
- **IPv6** : `ip_to_int` ne gère que l'IPv4 ; les réponses AAAA sont stockées dans `addresses` mais ignorées pour le lookup RIPE.

---

## 5. PolyScanner5b3.py — Scanner réseau multi-écosystèmes

### 5.1 Ce que fait l'outil

Scanner réseau **multi-thread** avec **37 scanners** classés en 5 écosystèmes. Chaque scanner cible des ports par défaut et tente une détection **passive** (bannière, endpoint HTTP) ou **intrusive** (test d'auth anonyme, lecture de données).

### 5.2 Catalogue des scanners

#### 5.2.1 Scanners « historiques » (v4d-tardis)

| Nom | Ports par défaut | Intrusif | Détection |
|-----|------------------|----------|-----------|
| `ftp` | 21 | ✅ | Bannière + test `anonymous` |
| `telnet` | 23 | ❌ | Bannière |
| `ssh` | 22, 2222 | ❌ | Bannière `SSH-` |
| `redis` | 6379 | ✅ | `INFO server` sans auth |
| `memcached` | 11211 | ✅ | `stats` sans auth |
| `mongodb` | 27017, 27018 | ✅ | `isMaster` |
| `elastic` | 9200 | ❌ | `GET /` avec `cluster_name` |
| `docker` | 2375 | ✅ | `GET /version` |
| `rsync` | 873 | ✅ | Bannière `@RSYNCD` |
| `smb` | 445 | ❌ | Négociation minimale |
| `hadoop` | 50070, 9870 | ❌ | `LISTSTATUS` WebHDFS |
| `iptv` | 80, 8080, 8000 | ❌ | `player_api.php` / `playlist.m3u` |
| `iot` | 80, 8080, 8000, 8888 | ❌ | Mots-clés webcam dans HTML |
| `proxy` | 8080, 3128, 1080 | ❌ | Validation via `httpbin.org/ip` |
| `etcd` | 2379 | ✅ | `/health` + `/v3/kv/range` |

#### 5.2.2 🎵 Radio & Média

| Nom | Ports | Intrusif | Détection |
|-----|-------|----------|-----------|
| `icecast` | 8000, 8001, 8008 | ❌ | `/status.xml` avec `icecast` |
| `plex` | 32400 | ❌ | En-tête `X-Plex-Protocol` |
| `jellyfin` | 8096 | ❌ | `/System/Info/Public` |
| `subsonic` | 4040, 4050 | ❌ | `/rest/ping.view` |
| `asterisk` | 5060 | ❌ | Bannière SIP |

#### 5.2.3 🕵️ Anonymisation & Shadow

| Nom | Ports | Intrusif | Détection |
|-----|-------|----------|-----------|
| `shadowsocks` | 8388 | ❌ | Envoi `\x01\x00\x00\x00\x00` + réponse |
| `tor` | 9001, 9030 | ❌ | `VERSION` (ORPort) / `/tor/status/all-reasons` (DirPort) |
| `v2ray` | 443, 1080 | ❌ | Envoi `\x00\x00\x00\x00` + réponse |

#### 5.2.4 🗄️ BDD exotiques

| Nom | Ports | Intrusif | Détection |
|-----|-------|----------|-----------|
| `couchdb` | 5984 | ✅ | `/` + `/_all_dbs` sans auth |
| `influxdb` | 8086 | ✅ | `/ping` (204 + `X-Influxdb-Version`) |
| `neo4j` | 7474, 7687 | ❌ | HTML avec `neo4j` |
| `cassandra` | 9042 | ❌ | Envoi `\x04\x00\x00\x00\x01` + réponse |
| `rethinkdb` | 28015 | ❌ | Bannière `rethinkdb` |

#### 5.2.5 🎮 Gaming & Communautaire

| Nom | Ports | Intrusif | Détection |
|-----|-------|----------|-----------|
| `rcon` | 27015, 25575 | ✅ | Envoi paquet RCON + réponse |
| `mumble` | 64738 | ❌ | Bannière |
| `matrix` | 8008, 8448 | ❌ | `/_matrix/client/versions` |

#### 5.2.6 📟 IoT spécialisé

| Nom | Ports | Intrusif | Détection |
|-----|-------|----------|-----------|
| `mikrotik` | 8728 | ✅ | Envoi API + réponse |
| `unifi` | 8080, 8443 | ❌ | HTML avec `unifi` |
| `octoprint` | 5000 | ❌ | `/api/version` |

### 5.3 Garde-fous intégrés

- **`--authorized`** : sans ce flag, tous les scanners `intrusive=True` sont **ignorés** (log warning). `--dry-run` force le mode passif même avec `--authorized`.
- **`--span` plafonné à `MAX_SPAN=50`** : l'amplification IP ±N ne peut pas dépasser 50, pour éviter l'explosion réseau.
- **`--workers` entre 1 et 200**, **`--timeout` entre 0 et 60s**, **`--count ≥ 0`**.
- **Rate limiting** (`RateLimiter`, 0.2s par hôte) sur les requêtes HTTP.
- **SSL tolérant** (`verify=False`) pour les cibles à certificats auto-signés.
- **Signal SIGINT** géré proprement (arrêt en cours, pas de kill brutal).

### 5.4 Format du fichier d'entrée

Une IP (ou `IP:PORT`) par ligne, commentaires `#` autorisés, format strictement IPv4 :

```text
# cibles_ip.txt
192.0.2.10
198.51.100.42:8080
203.0.113.7
# ligne ignorée
```

> 💡 Si vous fournissez `IP:PORT`, le port est conservé dans l'expansion `--span` mais **les scanners utilisent leurs propres `default_ports`** (ou `--ports`). Le port dans le fichier n'est utilisé que si `--ports` est vide et que le scanner n'a pas de ports par défaut (cas rare).

### 5.5 Exemples d'utilisation

#### 5.5.1 Scan passif de médias sur un fichier

```bash
python3 PolyScanner5b3.py --scanners icecast plex jellyfin \
  --file radios.txt -o resultats_medias.txt
```

#### 5.5.2 Scan de BDD exotiques avec autorisation

```bash
python3 PolyScanner5b3.py --scanners couchdb influxdb neo4j \
  --authorized --file dbs.txt -o resultats_dbs.txt
```

#### 5.5.3 Scan anonymisation via Tor

```bash
python3 PolyScanner5b3.py --scanners tor shadowsocks v2ray \
  --tor -c 100 -w 20 -o resultats_anon.txt
```

> ⚠️ `--tor` route **tout** le trafic (sockets bruts et HTTP) via SOCKS5. Les scanners qui font des requêtes HTTP utilisent `socks5h://` (résolution DNS côté proxy).

#### 5.5.4 Scan IoT spécialisé

```bash
python3 PolyScanner5b3.py --scanners octoprint mikrotik unifi \
  --file iot.txt -w 50 -o resultats_iot.txt
```

#### 5.5.5 Dry-run pour tester la config

```bash
python3 PolyScanner5b3.py --scanners redis mongodb docker \
  --dry-run --file cibles.txt
```

Les scanners intrusifs sont ignorés, seuls les passifs tournent. Utile pour valider le pipeline avant un scan réel.

#### 5.5.6 Surcharge des ports

```bash
# Scanner uniquement le port 8080 pour tous les scanners actifs
python3 PolyScanner5b3.py --scanners elastic iot unifi \
  --ports 8080 --file cibles.txt
```

#### 5.5.7 Amplification IP (±10)

```bash
python3 PolyScanner5b3.py --scanners ssh telnet \
  --file une_ip.txt --span 10 -c 50
```

Chaque IP du fichier est étendue à ses 21 voisins (`base-10` à `base+10`), plafonné à `MAX_SPAN=50`.

#### 5.5.8 Mode append + log détaillé

```bash
python3 PolyScanner5b3.py --scanners proxy --file proxies.txt \
  --append --logfile polyscanner_debug.log --log-level DEBUG
```

### 5.6 Format de sortie

Fichier texte, une ligne par finding :

```
# PolyScanner v5-ecosystems — 2026-12-15 14:50:00
# Source file: cibles.txt
192.0.2.10:9200 | elastic | elasticsearch_open
198.51.100.42:6379 | redis | redis_noauth | version=7.2.4
203.0.113.7:8080 | proxy | proxy_valid_http | latency_s=0.42
```

Format : `IP:PORT | scanner | kind | [detail] | [meta...]`

### 5.7 Sources publiques (si `--file` absent)

Si vous ne fournissez pas `--file`, l'outil agrège des sources publiques selon les scanners actifs :

| Scanner(s) | Source |
|------------|--------|
| `iptv` | `iptv-org/iptv/master/index.m3u` |
| `proxy` | `proxyscrape.com`, `TheSpeedX/PROXY-List` |
| autres | fallback `TheSpeedX/PROXY-List` |

> ⚠️ En lab, préférez **toujours** `--file` avec des cibles que vous possédez ou êtes autorisé à tester. Les sources publiques contiennent des IPs tierces.

### 5.8 Cas d'usage typiques

- **Audit de son propre réseau** : scanner ses serveurs pour détecter des services exposés par erreur (Redis, Docker API, etcd).
- **Inventaire d'infrastructure** : identifier les médias/IoT/BDD sur un segment.
- **Threat hunting** : vérifier si des IPs suspectes exposent des services connus pour être abusés.
- **Recherche** : étudier la prévalence de services mal configurés (avec `--dry-run` et cibles autorisées).

### 5.9 Limites connues

- **Détection heuristique** : certains scanners (Shadowsocks, V2Ray, Cassandra) sont des détections **basiques par port + réponse** ; faux positifs possibles.
- **`proxy`** : la validation fait une requête vers `httpbin.org` (service tiers) ; en environnement isolé, ce scanner échoue.
- **`--tor` + sockets bruts** : `create_connection` utilise `socks.socksocket` ; certains scanners qui font des requêtes HTTP via `safe_get` utilisent aussi Tor. La combinaison peut ralentir fortement le scan.
- **Pas de bannière Rich** : l'UI est colorama + tqdm, plus sobre que les deux autres outils.

---

## 6. Workflows combinés (pipeline OSINT complet)

### 6.1 Pipeline « domaine → ASN → services »

```bash
# Étape 1 : enrichir les hostnames et obtenir les IPs
python3 HerdScan2b.py domaines_suspects.txt \
  --ripe-db ripe.sqlite \
  --blocklist blocklist.txt \
  -o etape1_enrichi.json

# Étape 2 : extraire les IPs uniques vers un fichier texte
python3 - <<'EOF'
import json
data = json.load(open("etape1_enrichi.json"))
ips = set()
for r in data["results"]:
    for a in r["addresses"]:
        ips.add(a)
with open("ips_pour_scan.txt", "w") as fh:
    for ip in sorted(ips):
        fh.write(ip + "\n")
print(f"{len(ips)} IPs extraites")
EOF

# Étape 3 : analyser les ASNs
python3 TelecomExplorer.py ips_pour_scan.txt \
  -f markdown -o etape3_asn.md

# Étape 4 : scanner les services passifs (dry-run)
python3 PolyScanner5b3.py \
  --scanners elastic iot iptv plex jellyfin tor \
  --file ips_pour_scan.txt \
  --dry-run -w 40 -o etape4_services.txt
```

### 6.2 Pipeline « ASN à risque → scan ciblé »

```bash
# 1. Identifier les ASNs critiques
python3 TelecomExplorer.py asns_cibles.txt -f csv -o asn_scores.csv

# 2. Filtrer les ASNs avec risk_level CRITIQUE et extraire leurs préfixes via BGPView
#    (manuel ou script annexe — l'outil n'exporte pas directement les préfixes)

# 3. Scanner les services sur les IPs échantillonnées (avec autorisation)
python3 PolyScanner5b3.py \
  --scanners redis mongodb docker etcd couchdb \
  --authorized --file ips_asn_echantillon.txt -o scan_asn.txt
```

### 6.3 Rapport consolidé

Vous pouvez fusionner les sorties JSON en un rapport unique :

```python
# merge_reports.py
import json, sys
from datetime import datetime, timezone

out = {"generated": datetime.now(timezone.utc).isoformat(), "sources": {}}
for path in sys.argv[1:]:
    out["sources"][path] = json.load(open(path))

json.dump(out, open("rapport_consolide.json", "w"), indent=2, ensure_ascii=False)
print("rapport_consolide.json écrit")
```

```bash
python3 merge_reports.py etape1_enrichi.json cibles.telecom.json
```

---

## 7. Dépannage & bonnes pratiques

### 7.1 Problèmes fréquents

| Symptôme | Cause probable | Solution |
|----------|----------------|----------|
| `aiohttp requis` (TelecomExplorer) | Module manquant | `pip install aiohttp` |
| `aiodns absent` (HerdScan) | Module manquant | `pip install aiodns` ou `--no-dns` |
| `Le module 'PySocks' est requis` | `--tor` sans PySocks | `pip install pysocks` |
| `aiohttp-socks absent, fallback direct` | `--tor` sans aiohttp-socks | `pip install aiohttp-socks` |
| Aucune donnée (TelecomExplorer) | APIs en panne / rate-limited | `--skip-caida`, `-c 5`, vérifier cache |
| CT vide en masse | crt.sh 502/503 | Attendre, baisser `--ct-concurrency`, cache TTL |
| `Aucun scanner actif` (PolyScanner) | Tous intrusifs sans `--authorized` | Ajouter `--authorized` ou `--dry-run` |
| `Fichier introuvable` | Chemin relatif incorrect | Utiliser chemin absolu ou `cd` au bon endroit |
| Herds non détectés | Pas de `--ripe-db` ou IP non résolue | Fournir `ripe.sqlite`, vérifier DNS |

### 7.2 Bonnes pratiques

1. **Toujours utiliser un cache** : les trois outils en ont un (SQLite). Ne le supprimez pas entre deux runs.
2. **Respecter les rate limits** : `-c` bas pour TelecomExplorer (5–20), `--ct-concurrency` bas pour HerdScan (4–8), `--workers` modéré pour PolyScanner (20–50).
3. **`--tor` avec parcimonie** : Tor est lent et certains services bloquent les exit nodes. Utilisez-le pour des scans discrets, pas pour du volume.
4. **Valider avant de scanner** : `--dry-run` sur PolyScanner, `--skip-*` sur TelecomExplorer pour tester la connectivité.
5. **Sauvegarder les rapports** : les sorties JSON/Markdown sont horodatées ; archivez-les pour comparaison temporelle.
6. **Ne jamais scanner sans autorisation** : `--authorized` est une **déclaration** que vous avez le droit. En cas de doute, abstenez-vous.
7. **Journaliser** : `--logfile` sur PolyScanner, cache SQLite sur les autres, pour audit trail.

### 7.3 Environnement isolé (lab)

Pour un lab totalement isolé (pas d'Internet), vous pouvez :

- **TelecomExplorer** : pré-remplir le cache SQLite avec des réponses JSON simulées (clés `ripe:as:AS123`, `caida:asn:123`, `bgpview:asn:123`).
- **HerdScan** : `--no-ct --no-dns --no-ripe` pour tester le pipeline de normalisation/export sans réseau.
- **PolyScanner** : `--file` avec des IPs de votre lab (ex: `127.0.0.1`, `192.168.1.0/24`) et `--dry-run`.

---

## 8. Annexes : formats de fichiers & tables de référence

### 8.1 Table des pays à risque par défaut

**TelecomExplorer** : `RU`, `CN`, `KP`, `IR`, `SY`, `BY`, `VE`, `CU` (configurable via `--risk-countries`).

**HerdScan** : `RU`, `CN`, `KP`, `IR`, `SY`, `BY` (constante `HIGH_RISK_COUNTRIES`, non configurable en CLI dans cette version).

### 8.2 Tier-1 ASNs reconnus par TelecomExplorer

| ASN | Opérateur |
|-----|-----------|
| 3356 | Lumen (ex-Level3) |
| 2914 | NTT |
| 1299 | Telia |
| 6453 | Tata |
| 6762 | Seabone (TIM) |
| 701 | Verizon |
| 3549 | GTT (ex-Level3) |
| 3320 | DTAG |
| 12956 | Telxius (Telefonica) |
| 7922 | Comcast |
| 7018 | AT&T |
| 6461 | Zayo |

### 8.3 Mots-clés suspects (TelecomExplorer & HerdScan)

**TelecomExplorer** (`SUSPICIOUS_AS_KEYWORDS`) :
`bulletproof`, `offshore`, `anonymous`, `privacy`, `shield`, `dark`, `ghost`, `hidden`, `secure`, `private`, `vpn`, `hosting`, `vps`, `dedicated`, `datacenter`, `colocation`.

**HerdScan** (`SUSPICIOUS_NETNAME_PATTERNS`) :
`bulletproof`, `offshore`, `hosting`, `vps`, `dedicated`, `server`, `cloud`, `datacenter`, `data-center`, `colocation`, `flexible`, `anonymous`, `privacy`, `shield`, `dark`, `ghost`.

### 8.4 Clés de cache SQLite

**TelecomExplorer** (`.telecom_explorer_cache.sqlite`, table `cache`) :
- `ripe:prefix:{ip}`
- `ripe:as:{asn}`
- `caida:asn:{asn}`
- `bgpview:asn:{asn}`
- `bgpview:prefixes:{asn}`

**HerdScan** (`.domainintel_cache.sqlite`, table `ct`) :
- `domain` (eTLD+1) → liste JSON des noms CT

### 8.5 Commandes de vérification rapide

```bash
# Vérifier que les APIs répondent
curl -s "https://stat.ripe.net/data/as-overview/data.json?resource=AS13335" | head -c 200
curl -s "https://api.bgpview.io/asn/13335" | head -c 200
curl -s -X POST "https://api.asrank.caida.org/v2/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ asn(asn:13335) { rank asnName } }"}' | head -c 200

# Vérifier crt.sh
curl -s "https://crt.sh/?q=example.com&output=json" | head -c 200

# Vérifier Tor
curl --socks5 127.0.0.1:9050 -s https://check.torproject.org/ | grep -o "Congratulations"
```

---

## 🎯 Résumé express

| Besoin | Outil | Commande type |
|--------|-------|---------------|
| Analyser des ASNs/IPs | TelecomExplorer | `python3 TelecomExplorer.py cibles.txt -f markdown -o rap.md` |
| Enrichir des domaines | HerdScan | `python3 HerdScan2b.py hosts.txt --ripe-db ripe.sqlite -o rap.json` |
| Scanner des services (passif) | PolyScanner | `python3 PolyScanner5b3.py --scanners elastic iot --file ips.txt --dry-run` |
| Scanner des services (intrusif autorisé) | PolyScanner | `python3 PolyScanner5b3.py --scanners redis mongodb --authorized --file ips.txt` |
| Mode furtif | TelecomExplorer / PolyScanner | ajouter `--tor` |
| Pipeline complet | les trois | voir §6.1 |

---

*Tutoriel généré pour les versions : TelecomExplorer 1.0.0, HerdScan 2.0, PolyScanner 5-ecosystems. Vérifiez toujours `--help` pour les options à jour.*
