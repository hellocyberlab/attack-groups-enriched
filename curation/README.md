# Curation

`threat-groups.json` is the source of truth: one line per active ATT&CK group, keyed by group
ID. Everything in `data/` is generated from it by `scripts/build.mjs`. Do not edit `data/` by hand.

| Field | Required | Values |
|---|---|---|
| `origin` | yes | ISO 3166-1 alpha-2 code of the country a source attributes the group to, or `null` |
| `motivations` | yes, 1+ | from `motivations` in `vocabulary.json`, primary first |
| `regions` | yes (may be empty) | codes from `regions` in `vocabulary.json` (`GL` = global, no specific region) |
| `countries` | yes (may be empty) | ISO 3166-1 alpha-2 codes of named targets |
| `industries` | yes (may be empty) | from `industries` in `vocabulary.json` |
| `confidence` | yes | `high`, `medium` or `low` (attribution and targeting together) |
| `note` | no | short rationale, when the case is not obvious from MITRE |
| `sources` | no | https URLs beyond MITRE's own references (MITRE's are added automatically) |

Rules:

- Origin stays `null` unless a source attributes the group. Language ("Russian-speaking")
  is not attribution.
- Use sources on the `trusted_domains` list: government agencies and established CTI vendors.
- Keep one group per line, sorted by ID, so diffs stay readable.
- Run `node scripts/validate.mjs` before committing.
