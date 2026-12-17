# 🌐 TelecomExplorer v2 « Sentinel »

**Veille d'anomalies Internet : BGP · DNS · pannes & censure · DDoS · fragilité géopolitique du transit.**

Un seul fichier Python, uniquement des données **publiques et passives** (RIPE RIS Live, RIPEstat, Cloudflare Radar, IODA, OONI, Spamhaus, DNS-over-HTTPS…). Aucun scan, aucune requête active vers des tiers.

> Ce README est organisé par **scénarios** : trouvez la situation qui vous ressemble, copiez la commande.
> Les sorties affichées sont **illustratives** (format réel, données fictives).

---

## Sommaire

1. [Installation & premier lancement](#1-installation--premier-lancement)
2. [Les 14 commandes en un coup d'œil](#2-les-commandes-en-un-coup-dœil)
3. [Scénarios](#3-scénarios)
   - [A. « On détourne mes préfixes ? »](#scénario-a--on-détourne-mes-préfixes-)
   - [B. « Un chemin BGP bizarre passe par chez moi »](#scénario-b--chemins-bgp-suspects-fuite-forged-origin-détour)
   - [C. « Mon domaine / mon résolveur est-il détourné ? »](#scénario-c--mon-domaine--mon-résolveur-est-il-détourné-)
   - [D. « Un pays vient de disparaître d'Internet »](#scénario-d--un-pays-vient-de-disparaître-dinternet)
   - [E. « Est-ce de la censure ? »](#scénario-e--est-ce-de-la-censure-)
   - [F. « Je suis (peut-être) sous DDoS »](#scénario-f--je-suis-peut-être-sous-ddos)
   - [G. Contexte géopolitique : câbles, chokepoints, dépendances](#scénario-g--contexte-géopolitique-câbles-chokepoints-dépendances)
   - [H. Surveillance continue 24/7 + alertes Slack/SIEM](#scénario-h--surveillance-continue-247--alertes-slackssiem)
   - [I. Vue d'ensemble mondiale (mode global)](#scénario-i--vue-densemble-mondiale-mode-global)
   - [J. Évaluer un ASN avant de peerer / trier des IP de logs](#scénario-j--évaluer-un-asn-avant-de-peerer--trier-des-ip-de-logs)
   - [K. Post-mortem : rapport d'incidents corrélés](#scénario-k--post-mortem--rapport-dincidents-corrélés)
4. [Configuration complète](#4-configuration-complète)
5. [Catalogue des alertes](#5-catalogue-des-alertes)
6. [Régler la sensibilité (et les faux positifs)](#6-régler-la-sensibilité-et-les-faux-positifs)
7. [Sources de données](#7-sources-de-données)
8. [Dépannage](#8-dépannage)
9. [Limites & usage responsable](#9-limites--usage-responsable)

---

## 1. Installation & premier lancement

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install aiohttp websockets rich          # aiohttp obligatoire ; websockets = BGP temps réel ; rich = affichage
pip install aiohttp-socks                    # optionnel : proxy SOCKS5 / Tor
```

Python 3.9+ recommandé.

**Ordre conseillé la première fois :**

```bash
python TelecomExplorer.py selftest          # 1. tests hors-ligne des détecteurs (35 tests, ~1 s)
python TelecomExplorer.py doctor            # 2. teste CHAQUE source de données depuis votre réseau
python TelecomExplorer.py init-config       # 3. génère sentinel.json à adapter
```

`doctor` vous dit immédiatement ce qui marche chez vous :

```
✔ RIPEstat as-overview                 312 ms
✔ RIPEstat rpki-validation             280 ms
✔ CAIDA AS Rank (GraphQL)              640 ms
✔ DoH Cloudflare                        45 ms
✘ OONI aggregation                    2010 ms  HTTP 503
✔ RIS Live                                  -
✘ Cloudflare Radar : pas de jeton (gratuit) — CLOUDFLARE_API_TOKEN
```

> **Jeton Cloudflare Radar (gratuit)** : créez un token API avec la permission *Account → Radar : Read* (ou équivalent « User Details: Read » selon l'interface), puis :
> ```bash
> export CLOUDFLARE_API_TOKEN="xxxxxxxx"
> ```
> Sans lui, ces modules sont désactivés (le reste fonctionne) : `feeds`, `ddos`, et la partie Radar de `outages`.

> ⚠️ **Les options communes se placent APRÈS la sous-commande** :
> `python TelecomExplorer.py dns --config sentinel.json --quiet` ✅ — `python TelecomExplorer.py --config … dns` ❌.

---

## 2. Les commandes en un coup d'œil

| Commande | Question à laquelle elle répond | Temps réel ? |
|---|---|---|
| `watch-bgp` | Quelqu'un détourne/fuit/détourne le trafic de **mes** préfixes ? | ✅ (RIS Live) |
| `dns` | Mes domaines / mon résolveur local sont-ils intègres ? | ⏱ ponctuel (à planifier) |
| `feeds` | Que dit Cloudflare Radar des hijacks/leaks du moment ? | ⏱ |
| `outages` | Quels pays/ASN sont coupés ? Y a-t-il un pic de censure ? | ⏱ |
| `ddos` | Pic d'attaques L3/L7 mondial ou par pays ? | ⏱ |
| `flow` | Mon export de flux (CSV) contient-il une attaque ? | hors-ligne |
| `fragility` | De qui dépend le transit d'un pays ? Est-ce fragile ? | ⏱ |
| `patrol` | **Tout ça en continu**, avec corrélation en incidents | ✅ |
| `report` | Résume les incidents corrélés des dernières heures | hors-ligne (base locale) |
| `explore` | Réputation d'un ASN/IP (v1 corrigée et enrichie) | ⏱ |
| `doctor` | Mes sources de données répondent-elles ? | — |
| `selftest` | Les détecteurs fonctionnent-ils ? | — |
| `init-config` | Crée un modèle de configuration | — |
| `profiles` | Liste les profils de contexte géopolitique | — |

**Options communes** (après la sous-commande) : `--config`, `--db`, `--jsonl`, `--webhook`, `--min-severity`, `--cooldown`, `--countries`, `--context`, `--radar-token`, `--proxy`, `-t/--timeout`, `-c/--concurrency`, `--quiet`.

---

## 3. Scénarios

### Scénario A : « On détourne mes préfixes ? »

**Contexte** : vous êtes opérateur, hébergeur, ou RSSI d'une organisation qui possède des préfixes IP. Vous voulez être alerté en minutes d'un hijack.

**Étape 1 : déclarer ce que vous possédez** (`sentinel.json`)

```json
{
  "assets": {
    "prefixes": [
      { "prefix": "203.0.113.0/24", "origins": [64500], "upstreams": [3356, 1299] },
      { "prefix": "198.51.100.0/22", "origins": [64500] }
    ]
  },
  "webhook": { "url": "https://hooks.slack.com/services/XXX/YYY/ZZZ", "min_severity": "HIGH" }
}
```

*(les valeurs ci-dessus sont des exemples de documentation, remplacez-les par les vôtres)*

> 💡 **Pourquoi déclarer ?** Sans `origins`/`upstreams`, l'outil apprend la baseline depuis l'état actuel d'Internet (RIPEstat). Si un hijack est **déjà en cours** au lancement, la baseline est empoisonnée. Une baseline déclarée est la vérité terrain.
>
> Alternative paresseuse : `"assets": {"asns": [64500]}` → l'outil récupère tous les préfixes annoncés par l'ASN et ses upstreams observés.

**Étape 2 : lancer la veille**

```bash
python TelecomExplorer.py watch-bgp --config sentinel.json --jsonl alerts.jsonl
```

**Ce que vous voyez quand tout va bien** : rien, c'est le but. Sinon :

```
[14:02:11]  CRITICAL   BGP_ORIGIN_HIJACK 203.0.113.0/24 annoncé par AS12345 (origine inattendue)
    ↳ Attendu : AS64500
    ◇ prefix=203.0.113.0/24 victim_asn=[64500] hijacker_asn=12345  (confiance 91%)
```

**Étape 3 : lire l'alerte**

Chaque alerte porte un bloc `evidence` (dans le JSONL) :

```bash
tail -1 alerts.jsonl | jq '.evidence'
```
```json
{
  "expected_origins": [64500],
  "sample_path": [8283, 174, 12345],
  "baseline": "déclarée",
  "rpki": "invalid",
  "peers": 7,
  "hijacker_info": {"name": "EXAMPLE-NET", "cc": "XX", "allocated": "2025-11-02"}
}
```

**Comment l'interpréter :**

| Indice | Signification |
|---|---|
| `rpki: invalid` | Votre ROA interdit cette origine → hijack très probable, **sévérité +1** |
| `rpki: valid` alors que l'origine n'est pas la vôtre | Soit votre baseline est incomplète (autre ASN à vous ?), soit quelqu'un a obtenu un ROA ; sévérité **−1** et note explicative |
| `peers ≥ 10` | Propagation large → ré-émission **escaladée** d'un cran |
| `hijacker_info.allocated` très récent | ASN jeune : indice classique de structure jetable |
| `baseline: observée` | À prendre avec prudence ; déclarez vos origines |

**Étape 4 : réagir** (rappelé dans `recommendations` de l'alerte) : contacter l'ASN fautif et ses upstreams, annoncer vos *more-specifics* (/24 en IPv4) si votre politique le permet, vérifier `maxLength` de vos ROA.

**Réglages utiles pour ce scénario**

```bash
# Plus réactif (petit réseau, peu de pairs RIS voient vos préfixes)
python TelecomExplorer.py watch-bgp --config sentinel.json --min-peers 2

# Relire la baseline (après un changement de transitaire, par ex.)
python TelecomExplorer.py watch-bgp --config sentinel.json --rebuild-baseline

# Se limiter à un collecteur RIS
python TelecomExplorer.py watch-bgp --config sentinel.json --host rrc00
```

---

### Scénario B : chemins BGP suspects (fuite, forged-origin, détour)

Même commande (`watch-bgp`), trois familles d'alertes à savoir lire.

#### B1. Forged-origin : « l'origine est la bonne, mais le chemin est louche »

Un attaquant avisé **forge** l'origine (`… 9999 64500`) : votre ROA reste **valide**, la validation d'origine (ROV) ne voit rien. L'outil compare le voisin immédiat de l'origine à vos upstreams connus :

```
[09:41:07]  MEDIUM   BGP_NEW_UPSTREAM 203.0.113.0/24 : origine légitime mais voisin inédit AS9999
    ↳ Possible forged-origin hijack (le ROA reste valide) ou nouveau transitaire
```

→ Si vous venez de signer avec un nouveau transitaire : normal, relancez avec `--rebuild-baseline` (ou ajoutez-le dans `upstreams`). Sinon, c'est une piste sérieuse : l'ASPA est la contre-mesure de fond.

#### B2. Fuite de route (route leak)

Signature « valley » : un client (`X`) entre deux Tier-1.

```
[11:15:42]  MEDIUM   BGP_ROUTE_LEAK Fuite probable : AS4444 transite entre Tier-1 AS3356 et AS1299
    ◇ leaker_asn=4444  (confiance 56%)
```

Cette détection est **globale** (elle ne dépend pas de vos actifs) dès que le flux contient ce motif et qu'au moins `--min-peers` pairs le voient. Vous pouvez ajuster la liste des Tier-1 :

```json
{ "tier1": [174, 701, 1299, 2914, 3257, 3320, 3356, 6453, 6762, 7018] }
```

> ⚠️ Heuristique : certains Tier-1 ont des relations de transit atypiques ; la confiance reste modérée volontairement.

#### B3. Détour par un transit que vous voulez surveiller

Vous ne voulez pas que votre trafic transite par certains ASN (juridiction, politique interne…) ?

```json
{ "transit_watch": [4134, 4837] }
```
```
[16:30:55]  MEDIUM   BGP_TRANSIT_DETOUR 203.0.113.0/24 : transit par AS4134 (surveillé, absent de la baseline)
```

L'alerte ne se déclenche que si cet ASN **n'apparaissait pas** dans les chemins de la baseline : c'est un *changement*, pas un jugement.

---

### Scénario C : « Mon domaine / mon résolveur est-il détourné ? »

#### C1. Contrôle d'intégrité de vos domaines

```bash
python TelecomExplorer.py dns example.org mail.example.org --config sentinel.json
```

Sans arguments, l'outil utilise `domains` de la config, ou 4 domaines mondiaux par défaut (`cloudflare.com`, `wikipedia.org`, `europa.eu`, `un.org`).

```
        🧭 Intégrité DNS
 Domaine          ASN (DoH)   NS   DNSSEC     Anomalies
 example.org      AS13335     2    signé      RAS
 mail.example.org AS64500     2    non signé  RAS
```

**La première exécution *apprend* la baseline** (NS, ASN d'hébergement), uniquement si les résolveurs publics sont d'accord. **Planifiez-le** pour qu'il soit utile (cron, toutes les 15 min) :

```cron
*/15 * * * * cd /opt/sentinel && python TelecomExplorer.py dns --config sentinel.json --quiet --jsonl alerts.jsonl
```

**Ce qu'il détecte :**

| Alerte | Scénario réel typique |
|---|---|
| `DNS_NS_CHANGE` (HIGH) | Les NS ont été **entièrement remplacés** → compromission du compte registrar ou du fournisseur DNS |
| `DNS_ANSWER_ASN_CHANGE` | Le site est soudain hébergé dans un nouvel ASN (migration ? détournement ?). Monte à MEDIUM si les NS ont aussi changé, HIGH si l'ASN est dans Spamhaus ASN-DROP |
| `DNS_DNSSEC_FAILURE` | SERVFAIL chez certains résolveurs validants seulement → signature rompue ou tampering |
| `DNS_BOGON_ANSWER` | Un résolveur *public* renvoie une IP privée → empoisonnement ou fuite de config interne |
| `DNS_ANSWER_IN_DROP` | Le domaine résout vers un réseau Spamhaus DROP |

> Une alerte `DNS_NS_CHANGE` doit déclencher : verrouillage registrar, rotation des identifiants, et audit des certificats récemment émis pour ce domaine (CT logs).

#### C2. « Mon réseau local me ment-il ? » (hôtel, hotspot, filiale, pays à Internet filtré)

L'outil compare le **résolveur du système** à 3 résolveurs DoH indépendants (Cloudflare, Google, Quad9), **au niveau des ASN** pour tolérer les CDN :

```bash
python TelecomExplorer.py dns bank.example news.example webmail.example
```
```
[18:22:40]  HIGH   DNS_RESOLVER_DIVERGENCE bank.example : le résolveur local pointe vers des ASN jamais vus via DoH
    ↳ Détournement DNS local probable (hijack, résolveur malveillant)
    ◇ domain=bank.example  (confiance 75%)

[18:22:41]  HIGH   DNS_NXDOMAIN_DIVERGENCE news.example : NXDOMAIN/échec local alors que les résolveurs publics répondent
    ↳ Blocage DNS (censure/filtrage) ou résolveur local défaillant
```

Pour ignorer le résolveur local (serveur sans résolveur pertinent) : `--no-system`.

> ⚠️ Un *captive portal* d'hôtel ou un filtrage parental produisent légitimement ces divergences : c'est un **signal à investiguer**, pas une preuve d'attaque.

---

### Scénario D : « Un pays vient de disparaître d'Internet »

```bash
export CLOUDFLARE_API_TOKEN=xxxx
python TelecomExplorer.py outages --countries UA,RU,IR --hours 6 --range 1d
```

Sources croisées : **IODA** (BGP + sondes actives + télescope réseau), **Cloudflare Radar** (annotations de pannes + anomalies de trafic) et, pour les pays demandés, **OONI** (censure).

```
[07:12:03]  HIGH   OUTAGE_COUNTRY IODA : coupure détectée — IR (3 événement(s), sources bgp, ping-slash24, merit-nt)
    ↳ Signaux indépendants : plus il y en a, plus la coupure est réelle
[07:12:05]  HIGH   OUTAGE_COUNTRY Radar : coupure IR
    ↳ Cause : GOVERNMENT_DIRECTED · début 2026-12-17T06:40Z · fin en cours
```

**Comment lire :**

- **≥ 2 sources indépendantes** d'accord → sévérité HIGH ; une seule → MEDIUM.
- Un pays présent dans vos profils de contexte (`--context`) voit sa sévérité **+1**.
- La cause Radar (`GOVERNMENT_DIRECTED`, `CABLE_CUT`, `POWER_OUTAGE`, `MILITARY_ACTION`) est reprise dans le résumé.

**Corrélation BGP ↔ coupure** : lancez `watch-bgp` (ou `patrol`) en parallèle. Une alerte `BGP_WITHDRAWAL_STORM` sur un préfixe du pays + `OUTAGE_COUNTRY` sur le même pays dans l'heure sont **fusionnées en un incident** (voir [scénario K](#scénario-k--post-mortem--rapport-dincidents-corrélés)), de sévérité relevée.

---

### Scénario E : « Est-ce de la censure ? »

Une coupure *totale* se voit en BGP. La censure *ciblée* (blocage de Signal, de sites d'information, de VPN) se voit dans les **mesures utilisateurs** :

```bash
python TelecomExplorer.py outages --countries RU,TR,IN,MM
```
```
[10:05:12]  MEDIUM   CENSOR_SPIKE OONI : pic d'anomalies web au TR (31% vs médiane 12%)
    ↳ Blocage DNS/TCP/TLS, shutdown partiel ou simple bruit de mesure
```

Le détecteur applique un **z-score robuste** (médiane/MAD) sur le taux quotidien d'anomalies, avec garde-fous : ≥ 100 mesures ce jour-là, écart absolu ≥ 5 points, hausse ≥ 40 %.

**Pour qualifier la technique de blocage**, croisez avec :

1. `dns` depuis le réseau concerné → `DNS_NXDOMAIN_DIVERGENCE` indique un blocage DNS ;
2. OONI Explorer (par domaine / par ASN) pour la nature précise (DNS, TCP reset, SNI/TLS).

> OONI repose sur des volontaires : peu de mesures = bruit. Interprétez toujours avec prudence.

---

### Scénario F : « Je suis (peut-être) sous DDoS »

#### F1. Voir si l'écosystème est touché (vue mondiale / par pays)

```bash
python TelecomExplorer.py ddos --countries FR,DE --context europe-est
```
```
[13:47:01]  HIGH   DDOS_SURGE Radar L7 : pic d'attaques vers FR (×4.2 vs médiane)
    ↳ Série normalisée Radar (part du trafic atténué)
```

Le détecteur analyse 7 jours de séries horaires L3 et L7 et n'alerte que si le pic tombe dans **les 3 dernières heures**.
Sans `--countries`, c'est la série **mondiale**.

#### F2. Analyser VOS flux : détecteur local

Exportez vos flux (NetFlow/IPFIX/sFlow/pcap→CSV) au format :

```csv
ts,src,dst,sport,dport,proto,bytes,pkts
1765960000.2,198.51.100.7,203.0.113.10,53,33333,17,3000,30
```

- `ts` doit être un **timestamp epoch** (secondes) : convertissez les dates texte avant.
- Noms de colonnes alternatifs acceptés : `time`/`timestamp`/`start`, `srcaddr`/`sa`, `srcport`/`sp`, `dstport`/`dp`, `byt`/`octets`, `packets`/`pkt`.

```bash
python TelecomExplorer.py flow flux.csv --window 10 --z 5
```
```
[…]  HIGH   DDOS_SURGE 2026-12-17 13:40:00 UTC : Réflexion/amplification DNS (sport 53 = 100% du trafic)
    ↳ 900 pps · 216000 bps · 300 sources · entropie 8.2 bits
```

**Guide de lecture des étiquettes :**

| Étiquette | Indices | Action typique |
|---|---|---|
| **Réflexion/amplification** (DNS, NTP, SNMP, CLDAP, SSDP, memcached, CharGen, WS-Discovery, mDNS) | un *port source* d'amplificateur domine (> 60 %) | Filtrer ce port source en amont, demander du scrubbing |
| **DDoS distribué (botnet)** | explosion du nombre de sources + entropie élevée (> 6 bits) | Mitigation amont/anycast, rate-limit applicatif |
| **DoS concentré** | pps en hausse, ≤ 3 sources (entropie faible) | Blocage ciblé des sources |
| **Surge volumétrique** | pic de pps sans autre signature | À investiguer (événement légitime : lancement, soldes…) |

Affinez avec `--window` (secondes par fenêtre) et `--z` (seuil de sensibilité, défaut 5).

---

### Scénario G : Contexte géopolitique : câbles, chokepoints, dépendances

#### G1. Cartographier la dépendance de transit d'un pays

```bash
python TelecomExplorer.py fragility UA MD GE --top 30
```
```
╭─ 🌍 Dépendance de transit — MD ───────────────────────────╮
│ Score de fragilité 58.4/100 · AS analysés 25 · HHI 0.21   │
│ Mono-hébergés 32% · Transit étranger 71%                  │
│ Juridictions de transit : RO 38%, DE 14%, RU 9%           │
│   AS9002 RETN-AS (GB) — 12 clients                        │
│   AS8708 RCS-RDS (RO) — 9 clients                         │
╰───────────────────────────────────────────────────────────╯
```

| Métrique | Sens |
|---|---|
| **HHI** | Concentration des upstreams (1 = un seul fournisseur) |
| **Mono-hébergés** | Part des plus gros ASN du pays n'ayant qu'un seul upstream |
| **Transit étranger** | Part des liens de transit terminant hors du pays |
| **Juridictions de transit** | Pays dont dépend le transit (formulation neutre : *dépendance ≠ menace*) |

Score = 40·HHI(×2) + 25·mono-hébergés + 20·part du 1ᵉʳ pays étranger + 15·faible nombre d'AS (formule documentée dans le code).

**Suivi dans le temps** : chaque exécution mémorise le score. Si le score **monte de ≥ 10 points** par rapport à la médiane historique, une alerte `CABLE_DEPENDENCY` est émise : typiquement après la coupure d'un câble ou le retrait d'un opérateur.

```cron
0 */6 * * * cd /opt/sentinel && python TelecomExplorer.py fragility EE LV LT FI --quiet --jsonl alerts.jsonl
```

#### G2. Profils de contexte : prioriser sans accuser

```bash
python TelecomExplorer.py profiles
```
```
europe-est       Théâtre Europe de l'Est / mer Noire
                 UA, RU, BY, MD, GE, AM, AZ, RO, PL
mer-rouge        Chokepoint câbles Mer Rouge / Bab-el-Mandeb
                 EG, SA, YE, DJ, ER, SO, OM, SD
baltique         Câbles sous-marins mer Baltique / Nordiques
                 EE, LV, LT, FI, SE, DK, PL, DE, NO
…
```

Profils disponibles : `europe-est`, `moyen-orient`, `mer-rouge`, `baltique`, `indo-pacifique`, `afrique-sahel`.

```bash
python TelecomExplorer.py patrol --config sentinel.json --context europe-est,baltique,mer-rouge --countries UA,EE,EG
```

**Effet** : les alertes (pannes, hijacks Radar, leaks, DDoS, censure) touchant ces pays voient leur **sévérité +1**. C'est un réglage de *sensibilité*, pas un jugement : les listes sont des points de départ, **éditez-les** (`CONTEXT_PROFILES` dans le code) selon votre propre analyse de menace.

Différence entre les deux options :

- `--countries` : pays **interrogés activement** (IODA, OONI, Radar, fragilité).
- `--context` : pays qui **augmentent la sensibilité** des alertes.

#### G3. Scénario type « câble sous-marin coupé en mer Baltique / Rouge »

```bash
python TelecomExplorer.py patrol --config sentinel.json \
    --context baltique --countries EE,LV,LT,FI --interval 5
```

Attendu, dans cet ordre : `BGP_WITHDRAWAL_STORM` ou `BGP_UPDATE_STORM` (réroutage) → `OUTAGE_ASN`/`OUTAGE_COUNTRY` (Radar/IODA) → à l'exécution suivante de `fragility`, `CABLE_DEPENDENCY` (le transit se concentre sur moins de liens). `report` les regroupe.

---

### Scénario H : Surveillance continue 24/7 + alertes Slack/SIEM

```bash
python TelecomExplorer.py patrol --config sentinel.json \
    --interval 10 --jsonl alerts.jsonl --min-severity MEDIUM
```

`patrol` exécute en parallèle :

1. le flux BGP temps réel (si des actifs sont déclarés ou avec `--global`) ;
2. toutes les `--interval` minutes : IODA, Radar (pannes, anomalies, hijacks, leaks, attaques), OONI, et les contrôles DNS des `domains` de la config ;
3. un récapitulatif corrélé à chaque cycle :

```
── cycle 2026-12-17 14:10:00 UTC · 3 incident(s) sur 6 h · 1 ≥ HIGH ──
  CRITICAL BGP_ORIGIN_HIJACK + OUTAGE_ASN · asn:64500, pfx:203.0.113.0/24  (confiance 94%, 3 alertes, 2 source(s) indépendante(s))
```

**Webhooks**

```json
{ "webhook": { "url": "https://hooks.slack.com/services/…", "min_severity": "HIGH" } }
```

Slack et Discord sont reconnus automatiquement (selon le nom d'hôte) ; tout autre endpoint reçoit l'alerte au format JSON brut.
Option CLI équivalente : `--webhook URL`.

**Intégration SIEM** : chaque alerte est ajoutée en JSON Lines :

```bash
# Seulement les hijacks critiques
jq -c 'select(.severity=="CRITICAL" and (.kind|startswith("BGP_")))' alerts.jsonl

# Top des types d'alertes
jq -r .kind alerts.jsonl | sort | uniq -c | sort -rn
```

Champs : `time, kind, severity, confidence, title, summary, entities, evidence, sources, recommendations, count`.

**Service systemd** (`/etc/systemd/system/sentinel.service`)

```ini
[Unit]
Description=TelecomExplorer Sentinel
After=network-online.target

[Service]
WorkingDirectory=/opt/sentinel
Environment=CLOUDFLARE_API_TOKEN=xxxxxxxx
ExecStart=/opt/sentinel/.venv/bin/python TelecomExplorer.py patrol --config sentinel.json --jsonl alerts.jsonl --quiet
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Notes d'exploitation :

- La connexion RIS Live **se rétablit toute seule** (backoff exponentiel jusqu'à 60 s).
- `--cooldown` (défaut 900 s) évite les doublons : une alerte identique est comptée mais pas ré-émise, **sauf si sa sévérité augmente**.
- Tout est persisté dans `.sentinel.sqlite` (cache, baselines, alertes, séries) : un redémarrage ne perd rien.

---

### Scénario I : Vue d'ensemble mondiale (mode global)

```bash
python TelecomExplorer.py watch-bgp --global --host rrc00 --min-peers 5
```

Sans `--host`, vous consommez le **firehose complet** de RIS Live : très volumineux pour un script Python. Commencez par **un collecteur** (`rrc00`, `rrc01`, …).

Ce mode applique des contrôles qui ne dépendent d'aucun actif :

- préfixes et ASN **bogons / réservés**, boucles et longueurs de chemin aberrantes ;
- **fuites Tier-1** ;
- origines dans **Spamhaus ASN-DROP** ;
- **nouvelle origine** sur un préfixe stable. Pour limiter le bruit (le MOAS légitime est courant), cette alerte n'est émise **que si l'origine est RPKI-invalid** et après `3600 s` d'apprentissage (`BGP_NEW_ORIGIN`).

> Le mode global garde un état en mémoire par préfixe (plafond de 2 M d'entrées, purge automatique des plus anciens).

---

### Scénario J : Évaluer un ASN avant de peerer / trier des IP de logs

Fichier `cibles.txt` (une cible par ligne : `AS123`, `123`, ou une IP ; `#` = commentaire) :

```
# candidats peering
AS3356
AS64999
# IP vues dans mes logs d'authentification
203.0.113.77
2001:db8::1234
```

```bash
python TelecomExplorer.py explore cibles.txt -f markdown -o rapport.md
# ancienne syntaxe, toujours valide :
python TelecomExplorer.py cibles.txt
```

Formats : `json` (défaut), `jsonl`, `csv`, `markdown`/`md`.

Chaque ASN reçoit un score 0-100 **expliqué facteur par facteur** :

```
AS64999   CRITIQUE (100)  XX  EXAMPLE-HOSTING
  +60 ASN listé Spamhaus ASN-DROP
  +15 ASN alloué il y a 30 j
  +15 micro-ASN (cône=1, rang 60000)
  +15 3 C2 botnet actifs (Feodo)
```

| Niveau | Score |
|---|---|
| FAIBLE | < 15 |
| MODÉRÉ | 15 – 34 |
| ÉLEVÉ | 35 – 59 |
| CRITIQUE | ≥ 60 |
| INCONNU | aucune donnée collectée |

**Facteurs de risque** : ASN-DROP, préfixes DROP, C2 Feodo, préfixes RPKI-invalides, ASN jeune (< 1 an / < 90 j), micro-ASN, mot-clé « bulletproof/offshore », absence de ROA sur l'échantillon.
**Facteurs d'atténuation** : présence PeeringDB, multi-homing (> 10 upstreams), Tier-1 / clique CAIDA.

**Réglages**

```bash
# Moins d'appels (plus rapide, moins précis)
python TelecomExplorer.py explore cibles.txt --skip-rpki --skip-peeringdb

# Valider plus de préfixes en RPKI par ASN (défaut 8)
python TelecomExplorer.py explore cibles.txt --rpki-sample 20

# Contexte géopolitique : +5 aux ASN de ces pays (contexte, pas culpabilité)
python TelecomExplorer.py explore cibles.txt --risk-countries UA,RU
```

> Le tableau final signale les **sources indisponibles** : les scores sont alors moins fiables (une API en panne n'est plus confondue avec « ASN non classé »).

---

### Scénario K : Post-mortem : rapport d'incidents corrélés

```bash
python TelecomExplorer.py report --hours 48 --window 60 --min-sev MEDIUM -o incident.md
python TelecomExplorer.py report --hours 6 -f json -o incidents.json
```

- `--hours` : fenêtre d'historique.
- `--window` : écart maximal (minutes) entre deux alertes pour être rapprochées si elles partagent une **entité** (ASN, préfixe, pays ou domaine).
- **Règle de corroboration** : si les alertes d'un incident proviennent d'**au moins deux catégories indépendantes** (BGP + OUTAGE, BGP + DNS…), la sévérité est relevée d'un cran et la confiance combinée.

Extrait du rapport Markdown généré :

```markdown
## 1. [CRITICAL] BGP_ORIGIN_HIJACK + OUTAGE_ASN · asn:64500, pfx:203.0.113.0/24
- Période : 2026-12-17 14:02:11 UTC → 2026-12-17 14:19:48 UTC · confiance 94% · sources : BGP, OUTAGE

  - `14:02` **BGP_ORIGIN_HIJACK** (CRITICAL) — 203.0.113.0/24 annoncé par AS12345 (origine inattendue)
  - `14:11` **OUTAGE_ASN** (MEDIUM) — Radar : anomalie de trafic AS64500

**Actions recommandées**
- Vérifier ROA/RPKI de votre préfixe et l'origine fautive (PeeringDB, whois)
- Contacter l'ASN fautif et ses upstreams (abuse/NOC) pour filtrage
- Mitigation : annoncer des more-specifics (/24 v4, /48 v6) si votre politique le permet
```

---

## 4. Configuration complète

`python TelecomExplorer.py init-config [chemin]` génère ce modèle :

```json
{
  "assets": {
    "asns": [],
    "prefixes": [
      { "prefix": "193.0.0.0/21", "origins": [3333], "upstreams": [] }
    ]
  },
  "domains": ["example.org"],
  "countries": ["FR"],
  "context_profiles": ["europe-est", "baltique"],
  "transit_watch": [],
  "tier1": [174, 701, 1239, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956],
  "webhook": { "url": "", "min_severity": "HIGH" },
  "radar_token_env": "CLOUDFLARE_API_TOKEN",
  "proxy": ""
}
```

| Clé | Rôle |
|---|---|
| `assets.asns` | ASN à protéger : préfixes et upstreams appris automatiquement |
| `assets.prefixes` | Préfixes (chaîne simple **ou** objet avec `origins` / `upstreams` déclarés : recommandé) |
| `domains` | Domaines à contrôler (`dns`, `patrol`) |
| `countries` | Pays interrogés (IODA, OONI, Radar, fragilité) ; aussi ajoutés au contexte |
| `context_profiles` | Profils ajoutant de la sensibilité |
| `transit_watch` | ASN dont l'apparition dans un chemin vers vos préfixes est signalée |
| `tier1` | Clique utilisée pour la détection de fuites |
| `webhook` | URL + sévérité minimale |
| `radar_token_env` | Nom de la variable d'environnement contenant le jeton Radar |
| `proxy` | `http(s)://…` ou `socks5://…` |

Priorité : option CLI > config > défaut.

---

## 5. Catalogue des alertes

**Sévérités** : `INFO` < `LOW` < `MEDIUM` < `HIGH` < `CRITICAL`.

### BGP

| Type | Déclencheur | Notes / faux positifs fréquents |
|---|---|---|
| `BGP_ORIGIN_HIJACK` | Votre préfixe exact annoncé par une origine inattendue | ROA valide → sévérité réduite |
| `BGP_SUBPREFIX_HIJACK` | Sous-préfixe annoncé par une origine inattendue | Peut être une *de-aggregation* d'un autre de vos ASN |
| `BGP_NEW_UPSTREAM` | Origine légitime mais voisin jamais vu | Nouveau transitaire ; sinon forged-origin |
| `BGP_NEW_ORIGIN` | (global) nouvelle origine **RPKI-invalid** sur préfixe stable | MOAS légitimes filtrés par RPKI |
| `BGP_TRANSIT_DETOUR` | ASN de `transit_watch` apparu dans un chemin | Changement de chemin, pas une preuve |
| `BGP_ROUTE_LEAK` | Motif Tier-1 – X – Tier-1 | Heuristique, confiance modérée |
| `BGP_WITHDRAWAL_STORM` | ≥ 60 % des pairs qui voyaient le préfixe le retirent en 120 s | Coupure, maintenance ou hijack |
| `BGP_UPDATE_STORM` | Taux d'updates anormal (z robuste, ≥ 20/min) | Flapping, instabilité |
| `BGP_BOGON_PREFIX` / `BGP_BOGON_ASN` | Préfixe/ASN réservé ou documentation | Fuite de config privée |
| `BGP_DROP_ASN_ORIGIN` | Origine listée Spamhaus ASN-DROP | |
| `BGP_PATH_LOOP` / `BGP_PATH_LENGTH` | Chemin avec boucle / > 50 sauts | L'AS-path poisoning peut être volontaire (TE) |

### DNS

`DNS_NS_CHANGE`, `DNS_ANSWER_ASN_CHANGE`, `DNS_RESOLVER_DIVERGENCE`, `DNS_NXDOMAIN_DIVERGENCE`, `DNS_PROVIDER_DIVERGENCE`, `DNS_BOGON_ANSWER`, `DNS_DNSSEC_FAILURE`, `DNS_FAST_FLUX`, `DNS_ANSWER_IN_DROP` (voir [scénario C](#scénario-c--mon-domaine--mon-résolveur-est-il-détourné-)).

### Pannes, censure, DDoS, dépendances

`OUTAGE_COUNTRY`, `OUTAGE_ASN`, `OUTAGE_TRAFFIC`, `CENSOR_SPIKE`, `DDOS_SURGE`, `CABLE_DEPENDENCY`.

> `BGP_ORIGIN_HIJACK` et `BGP_ROUTE_LEAK` peuvent aussi provenir des **événements Radar** (`feeds`) : sévérité **CRITICAL** si l'un de *vos* ASN est impliqué.

---

## 6. Régler la sensibilité (et les faux positifs)

| Je veux… | Faire |
|---|---|
| Moins de bruit BGP | `--min-peers 5` ; déclarer origines/upstreams ; `--min-severity MEDIUM` |
| Détecter plus tôt (petit réseau) | `--min-peers 2` |
| Plus de rappels d'une alerte persistante | `--cooldown 300` |
| Ne garder que le sérieux | `--min-severity HIGH` |
| Surveiller une zone plus finement | `--context …` + `--countries …` |

**Mécanismes anti-faux-positifs intégrés :**

- **Corroboration multi-pairs** : une anomalie BGP n'est signalée que si ≥ `--min-peers` pairs RIS d'**AS différents** la voient (un seul pair défaillant ≠ hijack).
- **Baseline protégée** : le DNS n'apprend que sur des réponses cohérentes ; les séries statistiques « winsorisent » les anomalies pour ne pas se laisser empoisonner.
- **z-score robuste (médiane/MAD)** + écart absolu et relatif minimaux : un bruit normal ne déclenche rien.
- **RPKI comme arbitre** : invalid ⇒ sévérité ↑ ; valid ⇒ sévérité ↓ avec explication.
- **Les `/32` RTBH** (blackholing légitime) sont comptés, jamais alertés.

---

## 7. Sources de données

| Source | Usage | Authentification |
|---|---|---|
| RIPE **RIS Live** (WebSocket) | Mises à jour BGP temps réel | aucune |
| **RIPEstat** | Préfixes annoncés, voisins, validation RPKI, ressources par pays | aucune |
| **CAIDA AS Rank** | Rang, cône client, clique Tier-1 | aucune |
| **DoH** Cloudflare / Google / Quad9 | Intégrité DNS, DNSSEC | aucune |
| **Team Cymru** (via DNS) | IP→ASN, pays, date d'allocation | aucune |
| **PeeringDB** | Présence/légitimité d'un ASN | aucune |
| **IODA** (Georgia Tech) | Coupures pays/ASN (BGP + sondes + télescope) | aucune |
| **OONI** | Mesures de censure | aucune |
| **Spamhaus** DROP / ASN-DROP | Réseaux et AS criminels / détournés | aucune (respecter les CGU : cache de 6 h) |
| **Feodo Tracker** (abuse.ch) | C2 de botnets | aucune* |
| **Cloudflare Radar** | Hijacks, leaks, pannes, anomalies, attaques L3/L7 | jeton gratuit |

\* abuse.ch peut évoluer vers une clé d'API ; `doctor` vous le dira.

Chaque hôte est **limité en débit** (conforme aux CGU), avec retries/backoff et respect de `Retry-After`. Les erreurs sont tracées, jamais avalées.

---

## 8. Dépannage

| Symptôme | Cause probable / remède |
|---|---|
| `⚠ aiohttp requis` | `pip install aiohttp` |
| `watch-bgp` : « Aucun actif à surveiller » | Ajoutez `assets` dans `--config`, ou utilisez `--global` |
| `watch-bgp` ne reçoit rien | `pip install websockets` ; vérifiez que `wss://ris-live.ripe.net` est joignable (`doctor`) |
| Options ignorées | Elles se placent **après** la sous-commande |
| `explore` : tout en `INCONNU` | Sources injoignables : lancez `doctor` (réseau, proxy, pare-feu) |
| Modules Radar muets | Jeton manquant : `export CLOUDFLARE_API_TOKEN=…` |
| Tor / SOCKS | `pip install aiohttp-socks` puis `--proxy socks5://127.0.0.1:9050` (**le WebSocket RIS Live n'utilise pas le proxy**) |
| Alerte « baseline observée » | Déclarez `origins`/`upstreams` ; `--rebuild-baseline` après un changement légitime |
| `flow` : 0 résultat | `ts` pas en epoch, ou < 10 fenêtres de trafic « normal » avant l'attaque (le détecteur a besoin d'historique) |
| Repartir de zéro | Supprimez `.sentinel.sqlite` (ou changez `--db`) |

`doctor` retourne le code 2 si une source (hors Radar) est en échec : utilisable en supervision.

---

## 9. Limites & usage responsable

- **Un signal n'est pas un verdict.** Beaucoup d'événements BGP/DNS rares sont des erreurs de configuration, des migrations ou des maintenances. L'outil quantifie une *confiance* et fournit les *preuves* ; la décision reste humaine.
- **Un DDoS ne se voit pas globalement depuis l'extérieur.** Les séries Radar sont un *proxy* ; seul `flow` observe réellement le trafic que vous lui fournissez.
- **Les couvertures varient** : peu de pairs RIS voient certains préfixes ; OONI dépend du nombre de volontaires ; IODA/Radar ont leurs propres seuils.
- **Les profils géopolitiques** sont des listes de départ pour prioriser l'attention, pas une qualification des pays ou de leurs opérateurs.
- **Non testé en conditions réelles réseau par l'auteur de la v2** : les schémas de certaines APIs (IODA, `country-resource-list`, requêtes CAIDA…) peuvent différer légèrement. Lancez `doctor` ; le code est défensif et dégrade proprement.
- **Usage prévu** : défense, recherche, journalisme d'investigation, OSINT passif. L'outil n'effectue ni scan, ni exploitation, ni contournement. Respectez les CGU des sources.

---

*TelecomExplorer v2 « Sentinel » — fork de l'outil v1 d'IP-Intelligence · Spirit Cold Chisel 🎸*
