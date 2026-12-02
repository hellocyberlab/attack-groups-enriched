// Builds data/ from the curated dataset and a MITRE ATT&CK release.
//
//   node scripts/build.mjs                    latest ATT&CK release
//   node scripts/build.mjs --version 20.1     a specific release
//   node scripts/build.mjs --offline          reuse the release already in .cache/
//
// Downloads the Enterprise, Mobile and ICS STIX bundles from github.com/mitre-attack/attack-stix-data
// into .cache/<version>/, validates the curation, and writes:
//   data/threat-groups.json        every active group, curated fields + ATT&CK context
//   data/threat-groups.csv         one row per group, for spreadsheets
//   data/threat-groups.stix.json   STIX 2.1 bundle (intrusion-sets, locations, sectors, relationships)
//   data/stats.json                counts, and the groups that have no curated line yet
// and refreshes the "At a glance" block in README.md.
// Output is deterministic: the same inputs give byte-identical files.
import fs from 'node:fs';
import path from 'node:path';
import {
    ROOT, MITRE_IDENTITY, MITRE_MARKING, loadCuration, loadVocabulary, loadPackage, validateCuration,
    extractGroups, buildRecords, toCsv, toStix, buildStats
} from './lib.mjs';

const INDEX_URL = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json';
const DOMAINS = [
    { domain: 'enterprise-attack', collection: 'Enterprise ATT&CK' },
    { domain: 'mobile-attack', collection: 'Mobile ATT&CK' },
    { domain: 'ics-attack', collection: 'ICS ATT&CK' }
];
const CACHE = path.join(ROOT, '.cache');
const OUT = path.join(ROOT, 'data');

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const option = (name) => { const i = args.indexOf(name); return i === -1 ? undefined : args[i + 1]; };

const compareVersions = (a, b) => {
    const pa = a.split('.').map(Number);
    const pb = b.split('.').map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        const diff = (pa[i] || 0) - (pb[i] || 0);
        if (diff) return diff;
    }
    return 0;
};

async function fetchJson(url) {
    const { hostname, protocol } = new URL(url);
    if (protocol !== 'https:' || hostname !== 'raw.githubusercontent.com') throw new Error(`refusing to download ${url}`);
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    return response.json();
}

async function resolveVersion(requested) {
    const index = await fetchJson(INDEX_URL);
    const perDomain = DOMAINS.map(({ collection }) => {
        const entry = index.collections.find((c) => c.name === collection);
        if (!entry) throw new Error(`"${collection}" is missing from MITRE's index.json`);
        return entry.versions;
    });
    const common = perDomain.map((v) => new Set(v.map((x) => x.version))).reduce((a, b) => new Set([...a].filter((x) => b.has(x))));
    const version = requested || [...common].sort(compareVersions).pop();
    if (!common.has(version)) throw new Error(`ATT&CK ${version} is not published for all three domains`);
    return { version, urls: perDomain.map((v) => v.find((x) => x.version === version).url) };
}

async function loadBundles() {
    if (flag('--offline')) {
        const version = option('--version') || fs.readdirSync(CACHE).sort(compareVersions).pop();
        if (!version) throw new Error('nothing in .cache/: run once without --offline');
        const dir = path.join(CACHE, version);
        return { version, bundles: DOMAINS.map(({ domain }) => ({ domain, bundle: JSON.parse(fs.readFileSync(path.join(dir, `${domain}.json`), 'utf8')) })) };
    }

    const { version, urls } = await resolveVersion(option('--version'));
    const dir = path.join(CACHE, version);
    fs.mkdirSync(dir, { recursive: true });
    const bundles = [];
    for (const [i, { domain }] of DOMAINS.entries()) {
        const file = path.join(dir, `${domain}.json`);
        let bundle;
        if (fs.existsSync(file)) {
            bundle = JSON.parse(fs.readFileSync(file, 'utf8'));
        } else {
            console.log(`[build] downloading ${domain} ${version}`);
            bundle = await fetchJson(urls[i]);
            if (bundle.type !== 'bundle' || !Array.isArray(bundle.objects)) throw new Error(`${urls[i]} is not a STIX bundle`);
            fs.writeFileSync(file, JSON.stringify(bundle));
        }
        bundles.push({ domain, bundle });
    }
    return { version, bundles };
}

const README = path.join(ROOT, 'README.md');

/** Rewrites the block between the stats markers in README.md. */
function updateReadme(meta, stats) {
    const table = (title, rows, n = 8) => [
        `| ${title} | Groups |`, '|---|---:|',
        ...rows.slice(0, n).map(([name, count]) => `| ${name} | ${count} |`)
    ].join('\n');
    const block = [
        `**${stats.curated} of ${stats.groups}** active groups curated (ATT&CK ${meta.attack_version}) · `
            + `**${stats.attributed}** with an attributed origin · `
            + `confidence: ${stats.by_confidence.map(([c, n]) => `${n} ${c}`).join(', ')}`,
        '',
        '<table><tr><td valign="top">', '', table('Attributed origin', stats.by_origin), '',
        '</td><td valign="top">', '', table('Primary motivation', stats.by_primary_motivation), '',
        '</td><td valign="top">', '', table('Most targeted industries', stats.by_industry), '',
        '</td></tr></table>'
    ].join('\n');
    const text = fs.readFileSync(README, 'utf8');
    const next = text.replace(/<!-- stats:start -->[\s\S]*<!-- stats:end -->/, `<!-- stats:start -->\n${block}\n<!-- stats:end -->`);
    if (next !== text) fs.writeFileSync(README, next);
}

const writeJson = (name, value) => fs.writeFileSync(path.join(OUT, name), `${JSON.stringify(value, null, 2)}\n`);

async function main() {
    const curation = loadCuration();
    const vocabulary = loadVocabulary();
    const pkg = loadPackage();

    const problems = validateCuration(curation, vocabulary);
    if (problems.length) throw new Error(`invalid curation:\n  ${problems.join('\n  ')}`);

    const { version, bundles } = await loadBundles();
    const groups = extractGroups(bundles);
    const active = new Set(groups.map((g) => g.id));
    const records = buildRecords(groups, curation, vocabulary);
    const stats = buildStats(records);
    const stale = Object.keys(curation).filter((id) => !active.has(id));

    // STIX timestamps must not change between identical builds, so they come from the inputs:
    // the newer of the ATT&CK release (newest group change) and the last curation edit.
    const newestGroup = groups.map((g) => g.modified).sort().pop();
    const curationDate = new Date(`${pkg.dataset.curationUpdated}T00:00:00.000Z`).toISOString();
    const timestamp = [newestGroup, curationDate].sort().pop();

    const meta = {
        name: 'ATT&CK Groups Enriched',
        dataset_version: pkg.version,
        attack_version: version,
        license: 'CC-BY-4.0',
        publisher: pkg.dataset.publisher,
        homepage: pkg.homepage,
        groups: records.length,
        curated: stats.curated
    };

    fs.mkdirSync(OUT, { recursive: true });
    writeJson('threat-groups.json', { ...meta, groups: records });
    fs.writeFileSync(path.join(OUT, 'threat-groups.csv'), toCsv(records));
    const mitreObjects = [MITRE_IDENTITY, MITRE_MARKING].map((id) => {
        const object = bundles[0].bundle.objects.find((o) => o.id === id);
        if (!object) throw new Error(`${id} is missing from the Enterprise bundle`);
        return object;
    });
    writeJson('threat-groups.stix.json', toStix(records, { publisher: pkg.dataset.publisher, timestamp, mitreObjects }));
    writeJson('stats.json', { ...meta, ...stats, stale_curation: stale });
    updateReadme(meta, stats);

    console.log(`[build] ATT&CK ${version}: ${records.length} active groups, ${stats.curated} curated, ${stats.attributed} with an attributed origin`);
    if (stats.missing.length) console.log(`[build] no curated line yet for ${stats.missing.length}: ${stats.missing.join(', ')}`);
    if (stale.length) console.log(`[build] curated but no longer active in ATT&CK (revoked or deprecated): ${stale.join(', ')}`);
}

main().catch((error) => {
    console.error(`[build] failed: ${error.message}`);
    process.exit(1);
});
