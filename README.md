<div align="center">

# ATT&CK Groups Enriched

**Attribution, motivations and targeting for every active MITRE ATT&CK® threat group,<br>
as JSON, CSV and STIX 2.1. Free to use, rebuilt automatically on every ATT&CK release.**

[![Data: CC BY 4.0](https://img.shields.io/badge/data-CC%20BY%204.0-blue)](LICENSE-DATA.md)
[![Code: MIT](https://img.shields.io/badge/code-MIT-green)](LICENSE)
[![ATT&CK](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhellocyberlab%2Fattack-groups-enriched%2Fmain%2Fdata%2Fstats.json&query=%24.attack_version&label=ATT%26CK&color=red)](https://attack.mitre.org/)
[![Groups](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhellocyberlab%2Fattack-groups-enriched%2Fmain%2Fdata%2Fstats.json&query=%24.curated&label=curated%20groups&color=orange)](data/threat-groups.csv)
[![Validate](https://github.com/hellocyberlab/attack-groups-enriched/actions/workflows/validate.yml/badge.svg)](https://github.com/hellocyberlab/attack-groups-enriched/actions/workflows/validate.yml)

[Download](#download) · [Schema](#schema) · [Methodology](#methodology) · [Contribute](CONTRIBUTING.md) · [Explore in HC IntelLab](https://hellocyberlab.io/?utm_source=github&utm_medium=readme&utm_campaign=attack-groups-enriched)

</div>

---

MITRE ATT&CK describes each threat group in prose: *"a Russia-based group that has targeted
government and defense organizations in Europe…"*. That's great for reading but you can't
filter, chart or join prose. This dataset turns it into structured fields:

| Field | Example (APT28, G0007) |
|---|---|
| Attributed origin | `RU` Russia |
| Motivations (primary first) | Espionage, Influence Operations |
| Targeted regions | North America, Western Europe, Eastern Europe |
| Targeted countries | US, UA, GE, FR, DE, CH |
| Targeted industries | Government, Defense, Political Organizations, Diplomatic, Media, Energy, Non-Profit |
| Confidence | high |
| Sources | MITRE page, plus government advisories and vendor reports |

Each group also carries its ATT&CK context: aliases, matrices, the techniques it uses and its
software. So you can answer questions like *"which groups target healthcare in Western Europe,
and which techniques do they share?"* with a single query.

## At a glance

<!-- stats:start -->
**182 of 182** active groups curated (ATT&CK 20.1) · **110** with an attributed origin · confidence: 93 high, 74 medium, 15 low

<table><tr><td valign="top">

| Attributed origin | Groups |
|---|---:|
| Not attributed | 72 |
| China | 50 |
| Iran | 21 |
| Russia | 13 |
| North Korea | 8 |
| Lebanon | 3 |
| Pakistan | 3 |
| India | 2 |

</td><td valign="top">

| Primary motivation | Groups |
|---|---:|
| Espionage | 115 |
| Financial Gain | 50 |
| Sabotage | 7 |
| Surveillance | 7 |
| Unknown | 2 |
| Intellectual Property Theft | 1 |

</td><td valign="top">

| Most targeted industries | Groups |
|---|---:|
| Government | 92 |
| Defense | 59 |
| Technology | 50 |
| Financial Services | 44 |
| Telecommunications | 38 |
| Manufacturing | 32 |
| Education | 27 |
| Media | 27 |

</td></tr></table>
<!-- stats:end -->

## Download

Every file is in [`data/`](data/) and always matches the latest ATT&CK release.

| File | For | Link |
|---|---|---|
| `threat-groups.json` | scripts, apps, notebooks | [raw](https://raw.githubusercontent.com/hellocyberlab/attack-groups-enriched/main/data/threat-groups.json) |
| `threat-groups.csv` | Excel, Google Sheets, BI tools | [raw](https://raw.githubusercontent.com/hellocyberlab/attack-groups-enriched/main/data/threat-groups.csv) |
| `threat-groups.stix.json` | OpenCTI, MISP, any STIX 2.1 TIP | [raw](https://raw.githubusercontent.com/hellocyberlab/attack-groups-enriched/main/data/threat-groups.stix.json) |
| `stats.json` | counts and coverage | [raw](https://raw.githubusercontent.com/hellocyberlab/attack-groups-enriched/main/data/stats.json) |

To pin a version, use a [release](https://github.com/hellocyberlab/attack-groups-enriched/releases)
or replace `main` in the URL with a tag.

### Quick start

**jq**: the groups that target healthcare, with their origin

```bash
curl -s https://raw.githubusercontent.com/hellocyberlab/attack-groups-enriched/main/data/threat-groups.json \
  | jq -r '.groups[] | select(.targeted_industries | index("Healthcare")) | "\(.id)\t\(.name)\t\(.origin.name // "-")"'
```

**Python / pandas**: the most targeted industries by attributed origin

```python
import pandas as pd

url = "https://raw.githubusercontent.com/hellocyberlab/attack-groups-enriched/main/data/threat-groups.csv"
df = pd.read_csv(url)
df["industry"] = df["targeted_industries"].str.split("; ")
print(df.explode("industry").groupby(["origin", "industry"]).size().sort_values(ascending=False).head(20))
```

**OpenCTI / MISP**: import `threat-groups.stix.json` as a STIX 2.1 bundle (OpenCTI: *Data →
Import → STIX 2.1*). The intrusion-sets keep MITRE's STIX identifiers, so they merge with
the groups your ATT&CK connector already created instead of duplicating them.

## Schema

### JSON (`threat-groups.json`)

```jsonc
{
  "dataset_version": "1.0.0",
  "attack_version": "20.1",
  "license": "CC-BY-4.0",
  "groups": [
    {
      "id": "G0007",                       // ATT&CK group ID
      "name": "APT28",
      "aliases": ["Fancy Bear", "..."],
      "url": "https://attack.mitre.org/groups/G0007",
      "stix_id": "intrusion-set--...",     // MITRE's STIX id, for joining with ATT&CK data
      "domains": ["enterprise-attack"],    // ATT&CK matrices that list the group
      "curated": true,                     // false: new in ATT&CK, not reviewed yet (fields empty)
      "origin": { "code": "RU", "name": "Russia" },          // null when no source attributes it
      "motivations": ["Espionage", "Influence Operations"],  // primary first
      "targeted_regions": [{ "code": "WE", "name": "Western Europe" }],
      "targeted_countries": [{ "code": "UA", "name": "Ukraine" }],
      "targeted_industries": ["Government", "Defense"],
      "confidence": "high",                // high | medium | low
      "note": null,                        // analyst note, when the case needs one
      "sources": [{ "url": "https://...", "title": "..." }],
      "attack": {
        "techniques_count": 93,
        "techniques": ["T1003.001", "..."],
        "software": ["Mimikatz", "..."],
        "created": "2017-05-31T21:31:48.664Z",
        "modified": "2026-..."
      }
    }
  ]
}
```

### CSV (`threat-groups.csv`)

One row per group. List columns are separated by `; `. Columns: `id, name, aliases, origin_code,
origin, motivations, targeted_regions, targeted_countries, targeted_industries, confidence,
techniques_count, software_count, domains, curated, note, url`.

### STIX 2.1 (`threat-groups.stix.json`)

| Object | Meaning |
|---|---|
| `intrusion-set` | MITRE's group, with MITRE's id, name and aliases (unchanged) |
| `location` | countries (`country`) and regions (`region`, STIX region-ov) |
| `identity` (`identity_class: class`) | industry sectors, mapped to STIX industry-sector-ov where one exists |
| `relationship` `originates-from` | group → country of attribution |
| `relationship` `targets` | group → region, country or sector |
| `note` | motivations (`x_hc_motivations`), confidence, rationale and sources |

Relationships carry a STIX `confidence` of 85 / 50 / 15 for high / medium / low. Identifiers
are deterministic (UUIDv5), so re-importing a new release updates objects instead of
duplicating them.

### Vocabularies

All values come from fixed lists in [`curation/vocabulary.json`](curation/vocabulary.json):
12 regions, 33 industries, 8 motivations, ISO 3166-1 alpha-2 country codes. A build fails if a
value is not in the list, so you can rely on exact matching.

## Methodology

Each group gets one reviewed line in [`curation/threat-groups.json`](curation/threat-groups.json).
The line is based on:

1. the group's MITRE ATT&CK description and the references MITRE cites;
2. for groups whose description leaves origin or targeting open: government advisories (CISA,
   NCSC, ANSSI, BSI, ...) and established CTI vendors. Only the domains in
   `vocabulary.json → trusted_domains` count as sources.

Rules we follow:

- **Origin stays `null` unless a source attributes the group.** Language ("Russian-speaking")
  is not attribution, and neither is targeting.
- **Motivations are ordered.** The first one is the primary motivation.
- **Confidence covers attribution and targeting together.** `high` means several independent
  sources agree; `medium` means one solid source or partial agreement; `low` means little
  public reporting.
- **Sources are listed.** Extra sources are kept per group, and MITRE's references on
  trusted domains are added automatically.

### Limitations

Attribution is an assessment, not a fact. It reflects public reporting at the time of review
and may be wrong or out of date. Use this data for research, prioritization and context, not
as the sole basis for legal, policy or response decisions. Found an error?
[Open a correction](https://github.com/hellocyberlab/attack-groups-enriched/issues/new?template=correction.yml)
with a source.

## How it stays current

A [scheduled workflow](.github/workflows/attack-release.yml) checks MITRE's
[attack-stix-data](https://github.com/mitre-attack/attack-stix-data) every week. When ATT&CK
publishes a release, it rebuilds `data/` and opens a pull request. That pull request lists
any new group that has no curated line yet. New groups appear in the data right away with
`"curated": false` and are reviewed before the next tagged release.

Build it yourself (Node.js 20+, no dependencies):

```bash
node scripts/validate.mjs            # check the curation, no network
node scripts/build.mjs               # download the latest ATT&CK release and rebuild data/
node scripts/build.mjs --version 20.1
```

## Contributing

Corrections with a source are the most valuable contribution. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License and attribution

- **Data** (`curation/`, `data/`): [CC BY 4.0](LICENSE-DATA.md). Use it commercially or not,
  just credit *"ATT&CK Groups Enriched by HC IntelLab"* with a link to this repository.
- **Code** (`scripts/`): [MIT](LICENSE).
- Contains MITRE ATT&CK® data. See [NOTICE.md](NOTICE.md). This project is not affiliated
  with or endorsed by The MITRE Corporation.

If you use the dataset in research, please cite it (GitHub's *"Cite this repository"* button
uses [CITATION.cff](CITATION.cff)).

---

<div align="center">

Maintained by **[HC IntelLab](https://hellocyberlab.io/?utm_source=github&utm_medium=readme&utm_campaign=attack-groups-enriched)**, the threat-intelligence notebook for analysts.<br>
Capture research from the web, link it to threat actors, malware and ATT&CK techniques, and
explore every group in this dataset with your own notes.
Cloud or [self-hosted](https://hellocyberlab.io/on-prem?utm_source=github&utm_medium=readme&utm_campaign=attack-groups-enriched), free to start.

</div>
