# 🎨 TelecomViz v1 « Prisme »

**Visualiser les données de TelecomExplorer « Sentinel » : 40 vues, dont les classiques des DataViz CAIDA (AS core polaire, Hilbert IPv4, CCDF, ternaire…).**

Un seul fichier Python. Aucune requête réseau (sauf la commande explicite `fetch-links`). Lit directement ce que produit Sentinel : `explore` (JSON/JSONL/CSV), `alerts.jsonl`, `.sentinel.sqlite`, rapports d'incidents, flux CSV, listes d'arêtes CAIDA `as-rel`.

> Organisé par **scénarios**. Les images sont des PNG/SVG/PDF/HTML écrits dans `viz_out/` (ou `-o`).

---

## 1. Installation & premier lancement

```bash
pip install numpy matplotlib              # obligatoires
pip install plotly networkx scipy pillow  # optionnels : HTML interactif, layouts, clustering, animations
```

```bash
python TelecomViz.py demo demo/           # jeu de données synthétique au format Sentinel
python TelecomViz.py gallery demo/*       # TOUT générer + viz_out/index.html
python TelecomViz.py selftest             # 40 vues + 11 versions plotly testées
python TelecomViz.py list                 # catalogue (groupes, données requises)
python TelecomViz.py inspect demo/*       # ce que contiennent vos fichiers, ce qui est traçable
```

> ⚠️ Comme Sentinel : les **options se placent APRÈS la commande** : `python TelecomViz.py asn-polar demo/* --theme neon`.
> `python TelecomViz.py <viz> --help` affiche les options propres à chaque vue.

Sans fichier donné, l'outil cherche dans le dossier courant `.sentinel.sqlite`, `alerts.jsonl`, `*.telecom.json`, `incidents.json`.

## 2. Les vues en un coup d'œil

| Groupe | Vues |
|---|---|
| **CAIDA** | `asn-polar` · `asn-scatter` · `asn-ccdf` · `asn-ternary` · `hilbert` |
| **Hiérarchies** | `asn-treemap` · `asn-sunburst` · `asn-circlepack` |
| **Matrices** | `asn-heatmap` · `asn-radar` · `asn-parallel` · `asn-pairs` · `asn-corr` |
| **Risque** | `asn-age` · `asn-rpki` · `asn-risk` · `asn-dist` |
| **Géographie** | `world-map` · `country-bars` |
| **Alertes** | `alert-timeline` · `alert-stack` · `alert-heatmap` · `alert-sankey` · `alert-chord` · `alert-network` · `alert-incidents` · `alert-confidence` · `alert-top` · `alert-rose` · `alert-spiral` · `alert-treemap` |
| **BGP** | `alert-paths` |
| **Séries** | `series` · `fragility` · `dns-sankey` |
| **Flux** | `flow-timeline` · `flow-ports` · `flow-hilbert` · `flow-top` · `flow-sankey` |

Commandes utilitaires : `list`, `inspect`, `demo`, `gallery` (alias `all`), `dashboard`, `animate`, `themes`, `fetch-links`, `selftest`.
Versions **interactives** (`--engine plotly`, HTML) : asn-polar, asn-scatter, world-map, alert-timeline, alert-sankey, alert-stack, alert-network, asn-treemap, asn-sunburst, asn-parallel, asn-heatmap.

---

## 3. Scénarios

### A. « Le cœur d'Internet » façon CAIDA

L'**AS core** : angle = longitude du pays, rayon = degré (les gros transitaires au centre), taille = cône client, couleur = niveau de risque ; les arêtes viennent d'un fichier CAIDA `as-rel`.

```bash
python TelecomViz.py asn-polar demo/explore.json demo/edges.rel demo/alerts.jsonl
python TelecomViz.py asn-polar demo/* --color-by sev_max --angle-by country-lon --edge-style curve
python TelecomViz.py asn-polar demo/* --engine plotly -o core.html      # zoom, survol, filtrage par légende
```

Autres classiques CAIDA :

```bash
python TelecomViz.py asn-ccdf demo/explore.json --group-by continent   # distributions log-log
python TelecomViz.py asn-ternary demo/explore.json                     # providers / peers / customers
python TelecomViz.py asn-scatter demo/explore.json --preset rank-cone  # nuage AS Rank vs cône
python TelecomViz.py asn-scatter demo/explore.json --plot-kind hexbin --fit
```

Données absentes de `explore` (degré, voisins) ? Récupérez-les : **seule commande réseau**, RIPEstat, poli (pause entre requêtes) :

```bash
python TelecomViz.py fetch-links demo/explore.json --max-asn 40 --out links.rel
python TelecomViz.py asn-polar demo/explore.json --edges links.rel
```

### B. Carte de Hilbert de l'espace IPv4

Chaque pixel est un bloc d'adresses, les préfixes voisins restent proches (courbe de Hilbert). Superpose : liste de préfixes (gris), actifs surveillés (cyan), alertes (chaleur ou sévérité).

```bash
python TelecomViz.py hilbert demo/alerts.jsonl demo/prefixes.txt demo/explore.json --grid8
python TelecomViz.py hilbert demo/* --order 12 --hcolor severity --dilate 2
```

| Option | Effet |
|---|---|
| `--order 8…12` | 8 = /16 par pixel · 10 = /20 · 12 = /24 |
| `--grid8` | quadrillage et numéros des /8 (façon xkcd) |
| `--dilate R` | épaissit les points isolés (auto par défaut) |
| `--hcolor severity` | couleur = sévérité max par cellule |
| `--family 6` | IPv6 (32 bits de poids fort) |

### C. Qui attaque qui ? (alertes BGP)

```bash
python TelecomViz.py alert-chord demo/alerts.jsonl                      # hijacker → victime / fuiteur → origine
python TelecomViz.py alert-chord demo/alerts.jsonl demo/explore.json --nodes country
python TelecomViz.py alert-sankey demo/alerts.jsonl --flow category,kind,severity,country
python TelecomViz.py alert-paths demo/alerts.jsonl                      # chemins AS en couches, hijackers surlignés
python TelecomViz.py alert-network demo/alerts.jsonl --layout spring    # graphe ASN–préfixes–pays–domaines
python TelecomViz.py world-map demo/* --arcs                            # arcs hijacker → victime sur la carte
```

### D. Chronologie, rythmes, incidents

```bash
python TelecomViz.py alert-timeline demo/alerts.jsonl --lane kind --spans
python TelecomViz.py alert-stack demo/alerts.jsonl --style stream --stack-by category
python TelecomViz.py alert-heatmap demo/alerts.jsonl --mode hour-dow     # heure × jour de semaine
python TelecomViz.py alert-spiral demo/alerts.jsonl --period 1d          # récurrences visibles en spirale
python TelecomViz.py alert-rose demo/alerts.jsonl
python TelecomViz.py alert-incidents demo/alerts.jsonl --window 60       # mêmes règles de corrélation que `report`
python TelecomViz.py alert-top demo/alerts.jsonl --entity prefix --top 15
```

Restreindre la période ou le type, valable pour **toutes** les vues :

```bash
… --since 24h --severity-min HIGH
… --kind "^BGP_" --country UA,RU,IR --category BGP,OUTAGE
… --match "AS3356|203\.0\.113" --min-confidence 0.7
```

### E. Qualité des ASN : risque, RPKI, âge

```bash
python TelecomViz.py asn-risk demo/explore.json --top 30       # +60 DROP, +15 jeune… facteur par facteur
python TelecomViz.py asn-rpki demo/explore.json --rpki-sort invalid
python TelecomViz.py asn-age demo/explore.json                 # ASN jetables = jeunes + risqués
python TelecomViz.py asn-heatmap demo/explore.json --cluster   # AS × métriques, clustering
python TelecomViz.py asn-radar demo/explore.json --top 12      # empreinte de chaque AS
python TelecomViz.py asn-parallel demo/explore.json
python TelecomViz.py asn-treemap demo/explore.json --levels continent,country,asn
python TelecomViz.py asn-sunburst demo/explore.json --engine plotly -o sun.html
python TelecomViz.py asn-circlepack demo/explore.json
```

### F. Pannes, fragilité, DNS (base SQLite)

```bash
python TelecomViz.py series demo/sentinel.sqlite --detector robust       # bande médiane ± MAD
python TelecomViz.py series demo/sentinel.sqlite --detector cusum
python TelecomViz.py fragility demo/fragility.jsonl
python TelecomViz.py dns-sankey demo/sentinel.sqlite                     # domaine → NS → ASN d'hébergement
```

### G. Mes flux : voir une attaque

CSV `ts,src,dst,sport,dport,proto,bytes,pkts` (comme pour `flow` de Sentinel).

```bash
python TelecomViz.py flow-timeline demo/flows.csv --window 10     # pps, bps, sources uniques, entropie + anomalies
python TelecomViz.py flow-ports demo/flows.csv                    # spectre des ports × temps (53, 123, 11211…)
python TelecomViz.py flow-hilbert demo/flows.csv --compare        # avant / pendant : botnet = poussière, réflecteurs = blocs
python TelecomViz.py flow-top demo/flows.csv
python TelecomViz.py flow-sankey demo/flows.csv
```

### H. Tableau de bord, galerie, animation

```bash
# plusieurs vues sur UNE image
python TelecomViz.py dashboard demo/* --panels asn-polar,alert-timeline,hilbert,asn-ternary --cols 2

# toutes les vues possibles + index.html (avec les versions interactives)
python TelecomViz.py gallery demo/* -o galerie --interactive
python TelecomViz.py gallery demo/* --group Alertes,Flux --skip alert-network

# film : l'AS core qui s'allume au fil des alertes (fenêtre glissante)
python TelecomViz.py animate demo/* --view asn-polar --frames 36 --fps 8 --trail 12h -o core.gif
python TelecomViz.py animate demo/* --view hilbert --cumulative -o hilbert.mp4     # mp4 si ffmpeg est installé
```

### I. Faire joli : thèmes, palettes, formats

```bash
python TelecomViz.py themes                                   # aperçu des 8 thèmes
python TelecomViz.py asn-polar demo/* --theme midnight --palette neon --cmap magma
python TelecomViz.py asn-polar demo/* --theme paper --format svg,pdf --size 14x10 --dpi 300
python TelecomViz.py asn-scatter demo/* --transparent --no-grid --title "Mon titre" --watermark "© moi"
```

- **Thèmes** : caida-dark (défaut) · caida-light · midnight · paper · solarized · terminal · neon · mono
- **Palettes** : neon · okabe (daltoniens) · tableau · pastel · caida · mono · fire
- **cmap** : tout nom matplotlib (turbo, viridis, magma, Spectral, coolwarm…), `--cmap-reverse`
- **Formats** : png, svg, pdf, jpg, webp, html (plusieurs : `--format png,svg`)

---

## 4. Options communes (après la commande)

| Famille | Options |
|---|---|
| **Entrées** | fichiers positionnels · `--edges` · `--prefix-file` · `--max-flows` |
| **Filtres ASN** | `--country` `--exclude-country` `--continent` `--level` `--asn` (liste ou fichier) `--min-score` `--max-score` `--as-class` |
| **Filtres alertes** | `--since` `--until` `--last` `--kind` `--source` `--match` `--category` `--severity-min` `--min-confidence` |
| **Style** | `--theme` `--bg` `--fg` `--palette` `--cmap` `--cmap-reverse` `--dpi` `--size` `--title` `--subtitle` `--font` `--font-size` `--alpha` `--no-legend` `--legend-loc` `--no-title` `--no-grid` `--transparent` `--watermark` `--no-watermark` |
| **Étiquettes / tri** | `--label-field` `--label-top` `--label-size` `--top` `--sort` `--reverse` `--seed` |
| **Sortie** | `-o` `--format` `--name-suffix` `--engine {mpl,plotly}` `--plotly-js` `--show` `--debug` |
| **Surcharge** | `--set [viz.]clé=valeur` (répétable) : pour `gallery`/`dashboard`/`animate` |

`--set` donne accès à **toutes** les options d'une vue depuis une commande multi-vues :

```bash
python TelecomViz.py gallery demo/* --set color_by=continent --set alert-top.top=5 --set asn-polar.edge_style=line
```

Options de coloration/taille communes aux vues d'ASN : `--color-by` (risk_level, risk_score, continent, country, rir, class, sev_max, degree, cone_asns…), `--size-by`, `--size-min/max`, `--size-linear`, `--color-log`.

---

## 5. Formats d'entrée reconnus automatiquement

| Fichier | Détection |
|---|---|
| `explore` JSON / JSONL / CSV (`;`) | clé `results`, ou colonnes `asn` + `risk_score` |
| Alertes JSONL / JSON / incidents | champs `kind`, `severity`, `entities`, `evidence` |
| `.sentinel.sqlite` | tables `alerts`, `series`, `kv` (baselines DNS/actifs) |
| Flux CSV | colonnes `ts, src, dst, sport, dport, proto, bytes, pkts` (+ alias de Sentinel) |
| Arêtes | CAIDA as-rel `a|b|-1` (fournisseur→client), `a|b|0` (pairs), ou CSV `a,b,rel` |
| Préfixes | une ligne par préfixe/IP, ou CSV `prefix` |
| Rapport Markdown | **non exploitable** : relancez Sentinel avec `-f json` |

Les ASN d'`explore` et ceux des alertes sont **joints** (nombre d'alertes et sévérité max par AS : `--color-by sev_max`) ; les AS vus uniquement dans les chemins d'alertes apparaissent comme « fantômes » (`--ghosts hide|show|auto`).

---

## 6. Dépannage

| Symptôme | Remède |
|---|---|
| `aucune donnée chargée` | donnez des fichiers, ou `demo` ; vérifiez avec `inspect` |
| `données requises absentes` | `inspect` montre ce qui est traçable ; `list fichiers…` marque ✔/✘ |
| Vue vide après filtre | filtres trop stricts (`--country`, `--kind`…) |
| Carte Hilbert presque vide | `--order 8`, ou `--dilate 3` ; ajoutez `--prefix-file` |
| Polar sans arêtes | ajoutez `--edges as-rel.txt` (CAIDA) ou `fetch-links` |
| `--engine plotly` ignoré | `pip install plotly` ; seules 11 vues ont une version interactive |
| MP4 impossible | installer `ffmpeg`, sinon GIF/WebP |
| Trace complète d'une erreur | `--debug` |

## 7. Limites

- Développé et testé sur **données synthétiques** au format Sentinel (`demo`) : si un de vos fichiers réels a un schéma légèrement différent, `inspect` le dira et `--debug` aidera à l'ajuster.
- Les positions « pays » utilisent des centroïdes (pas de fond de carte : pas de dépendance cartographique).
- Gros flux : `--max-flows` limite la lecture ; les cartes de Hilbert supportent plusieurs millions de lignes.

---

*TelecomViz v1 « Prisme » : compagnon de TelecomExplorer v2 « Sentinel » · Spirit Cold Chisel 🎸*
