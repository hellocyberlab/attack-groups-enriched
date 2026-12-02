# Contributing

Thanks for helping keep this dataset accurate. The most useful contributions are
**corrections backed by a source**.

## Report an error (no Git needed)

[Open a correction](https://github.com/hellocyberlab/attack-groups-enriched/issues/new?template=correction.yml)
and include:

- the group ID (for example `G0007`),
- which field is wrong and what it should be,
- a public source: a government advisory or an established CTI vendor report.

Corrections without a source can't be accepted. Attribution claims need evidence.

## Send a pull request

1. Edit the group's line in [`curation/threat-groups.json`](curation/threat-groups.json). Keep one
   group per line. Field rules are in [`curation/README.md`](curation/README.md).
2. Add your source URL to the group's `sources`.
3. Run the checks (Node.js 20+, no install needed):

   ```bash
   node scripts/validate.mjs
   node scripts/build.mjs        # regenerates data/ and the README stats
   ```

4. Commit the curation change **and** the regenerated `data/` files, then open the pull request.

CI rejects a pull request if the curation is invalid or `data/` doesn't match it.

## What we will not merge

- Attribution based on language, targeting or tooling overlap alone
- Sources that are not public, or that come from anonymous blogs and social media posts
- New vocabulary values without a discussion first (they change the schema for every user)

## Code of conduct

Be respectful and assume good faith. Attribution is contested, so debate the sources, not the people.
