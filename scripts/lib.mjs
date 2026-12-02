// Shared code for validate.mjs and build.mjs. Pure functions, no I/O except reading the
// curation files.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));

export const loadCuration = () => readJson('curation/threat-groups.json');
export const loadVocabulary = () => readJson('curation/vocabulary.json');
export const loadPackage = () => readJson('package.json');

const countryNames = new Intl.DisplayNames(['en'], { type: 'region' });
export const countryName = (code) => (code ? countryNames.of(code) : null);

const ENTRY_FIELDS = new Set(['origin', 'motivations', 'regions', 'countries', 'industries', 'confidence', 'note', 'sources']);

// ---------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------

/** Every problem in the curated dataset, as readable lines. Empty when valid. */
export function validateCuration(curation, vocabulary) {
    const problems = [];
    const countries = new Set(vocabulary.countries);
    const isList = (value) => Array.isArray(value);
    const dupes = (list) => list.filter((item, i) => list.indexOf(item) !== i);

    for (const [id, entry] of Object.entries(curation)) {
        const bad = (msg) => problems.push(`${id}: ${msg}`);
        if (!/^G\d{4}$/.test(id)) bad('key must be an ATT&CK group ID like G0007');
        if (!entry || typeof entry !== 'object') { bad('entry must be an object'); continue; }

        for (const field of Object.keys(entry)) if (!ENTRY_FIELDS.has(field)) bad(`unknown field "${field}"`);

        if (entry.origin !== null && !countries.has(entry.origin)) bad(`origin "${entry.origin}" is not an ISO 3166-1 alpha-2 code (or null)`);

        if (!isList(entry.motivations) || !entry.motivations.length) bad('motivations must be a non-empty list');
        for (const m of entry.motivations || []) if (!vocabulary.motivations.includes(m)) bad(`motivation "${m}" is not in the vocabulary`);

        for (const field of ['regions', 'countries', 'industries']) {
            if (!isList(entry[field])) bad(`${field} must be a list`);
            for (const d of dupes(entry[field] || [])) bad(`${field} lists "${d}" twice`);
        }
        for (const r of entry.regions || []) if (!vocabulary.regions[r]) bad(`region "${r}" is not in the vocabulary`);
        for (const c of entry.countries || []) if (!countries.has(c)) bad(`country "${c}" is not an ISO 3166-1 alpha-2 code`);
        for (const i of entry.industries || []) if (!vocabulary.industries.includes(i)) bad(`industry "${i}" is not in the vocabulary`);

        if (!vocabulary.confidence.includes(entry.confidence)) bad(`confidence must be one of ${vocabulary.confidence.join(', ')}`);
        if (entry.note !== undefined && (typeof entry.note !== 'string' || !entry.note.trim())) bad('note must be a non-empty string');
        if (entry.sources !== undefined) {
            if (!isList(entry.sources)) bad('sources must be a list');
            for (const url of entry.sources || []) if (!/^https:\/\/\S+$/.test(url)) bad(`source "${url}" must be an https URL`);
        }
    }
    return problems;
}

// ---------------------------------------------------------------------------------------------
// ATT&CK
// ---------------------------------------------------------------------------------------------

const isLive = (o) => !o.revoked && !o.x_mitre_deprecated;
const mitreRef = (o) => (o.external_references || []).find((r) => r.source_name.startsWith('mitre-'));

/**
 * Active groups merged across the Enterprise, Mobile and ICS bundles.
 * @param {Array<{ domain: string, bundle: object }>} bundles
 */
export function extractGroups(bundles) {
    const groups = new Map(); // stix id -> group
    const objects = new Map(); // stix id -> object, for relationship targets
    const relationships = [];

    for (const { domain, bundle } of bundles) {
        for (const o of bundle.objects) {
            if (o.type === 'relationship') {
                if (o.relationship_type === 'uses' && isLive(o)) relationships.push(o);
                continue;
            }
            if (!objects.has(o.id) || o.modified > objects.get(o.id).modified) objects.set(o.id, o);
            if (o.type !== 'intrusion-set' || !isLive(o)) continue;

            const existing = groups.get(o.id);
            const domains = new Set([...(existing?.domains || []), domain]);
            const aliases = new Set([...(existing?.aliases || []), ...(o.aliases || [])]);
            const newest = !existing || o.modified >= existing.object.modified ? o : existing.object;
            groups.set(o.id, { object: newest, domains, aliases, techniques: new Set(), software: new Set() });
        }
    }

    for (const r of relationships) {
        const group = groups.get(r.source_ref);
        const target = objects.get(r.target_ref);
        if (!group || !target || !isLive(target)) continue;
        if (target.type === 'attack-pattern') group.techniques.add(mitreRef(target)?.external_id);
        if (target.type === 'malware' || target.type === 'tool') group.software.add(target.name);
    }

    return [...groups.values()].map(({ object, domains, aliases, techniques, software }) => {
        const ref = mitreRef(object);
        return {
            id: ref.external_id,
            stix_id: object.id,
            name: object.name,
            aliases: [...aliases].filter((a) => a !== object.name).sort((a, b) => a.localeCompare(b)),
            url: ref.url || `https://attack.mitre.org/groups/${ref.external_id}/`,
            domains: [...domains].sort(),
            created: object.created,
            modified: object.modified,
            references: (object.external_references || []).filter((r) => r.url && !r.source_name.startsWith('mitre-')),
            techniques: [...techniques].filter(Boolean).sort(),
            software: [...software].sort((a, b) => a.localeCompare(b))
        };
    }).sort((a, b) => a.id.localeCompare(b.id));
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

const isTrusted = (url, domains) => {
    try {
        const host = new URL(url).hostname.toLowerCase();
        return domains.some((d) => host === d || host.endsWith(`.${d}`));
    } catch {
        return false;
    }
};

/** One output record per active ATT&CK group; `curated` is false when the dataset has no line yet. */
export function buildRecords(groups, curation, vocabulary) {
    return groups.map((g) => {
        const entry = curation[g.id];
        const sources = [
            { url: g.url, title: `MITRE ATT&CK ${g.id}` },
            ...((entry?.sources) || []).map((url) => ({ url, title: null })),
            ...g.references.filter((r) => isTrusted(r.url, vocabulary.trusted_domains)).map((r) => ({ url: r.url, title: r.source_name }))
        ].filter((s, i, all) => all.findIndex((o) => o.url === s.url) === i);

        return {
            id: g.id,
            name: g.name,
            aliases: g.aliases,
            url: g.url,
            stix_id: g.stix_id,
            domains: g.domains,
            curated: Boolean(entry),
            origin: entry?.origin ? { code: entry.origin, name: countryName(entry.origin) } : null,
            motivations: entry?.motivations || [],
            targeted_regions: (entry?.regions || []).map((code) => ({ code, name: vocabulary.regions[code] })),
            targeted_countries: (entry?.countries || []).map((code) => ({ code, name: countryName(code) })),
            targeted_industries: entry?.industries || [],
            confidence: entry?.confidence || null,
            note: entry?.note || null,
            sources,
            attack: {
                techniques_count: g.techniques.length,
                techniques: g.techniques,
                software: g.software,
                created: g.created,
                modified: g.modified
            }
        };
    });
}

// ---------------------------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------------------------

const csvCell = (value) => {
    const text = value === null || value === undefined ? '' : String(value);
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};

export function toCsv(records) {
    const columns = [
        ['id', (r) => r.id],
        ['name', (r) => r.name],
        ['aliases', (r) => r.aliases.join('; ')],
        ['origin_code', (r) => r.origin?.code],
        ['origin', (r) => r.origin?.name],
        ['motivations', (r) => r.motivations.join('; ')],
        ['targeted_regions', (r) => r.targeted_regions.map((x) => x.name).join('; ')],
        ['targeted_countries', (r) => r.targeted_countries.map((x) => x.code).join('; ')],
        ['targeted_industries', (r) => r.targeted_industries.join('; ')],
        ['confidence', (r) => r.confidence],
        ['techniques_count', (r) => r.attack.techniques_count],
        ['software_count', (r) => r.attack.software.length],
        ['domains', (r) => r.domains.join('; ')],
        ['curated', (r) => r.curated],
        ['note', (r) => r.note],
        ['url', (r) => r.url]
    ];
    const lines = [columns.map(([name]) => name).join(',')];
    for (const r of records) lines.push(columns.map(([, get]) => csvCell(get(r))).join(','));
    return `${lines.join('\r\n')}\r\n`;
}

// ---------------------------------------------------------------------------------------------
// STIX 2.1
// ---------------------------------------------------------------------------------------------

// Our own namespace for deterministic UUIDv5 identifiers (generated once, never change it).
const NAMESPACE = '8d5c1a4e-6f3b-5e1d-9c2a-7b4e3f1d0a6c';
export const MITRE_IDENTITY = 'identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5';
export const MITRE_MARKING = 'marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168';

function uuidv5(name) {
    const ns = Buffer.from(NAMESPACE.replace(/-/g, ''), 'hex');
    const hash = crypto.createHash('sha1').update(Buffer.concat([ns, Buffer.from(name, 'utf8')])).digest();
    hash[6] = (hash[6] & 0x0f) | 0x50;
    hash[8] = (hash[8] & 0x3f) | 0x80;
    const hex = hash.subarray(0, 16).toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
const stixId = (type, name) => `${type}--${uuidv5(`${type}:${name}`)}`;

// Our regions -> STIX region-ov. "Global" has no location object.
const REGION_OV = {
    NA: 'northern-america', LA: 'latin-america-caribbean', WE: 'western-europe', EE: 'eastern-europe',
    ME: 'western-asia', AF: 'africa', CA: 'central-asia', SA: 'southern-asia', EA: 'eastern-asia',
    SEA: 'south-eastern-asia', OC: 'oceania'
};

// Our industries -> STIX industry-sector-ov, where one exists.
const SECTOR_OV = {
    Government: 'government', Defense: 'defense', Aerospace: 'aerospace', Automotive: 'automotive',
    'Financial Services': 'financial-services', Energy: 'energy', Utilities: 'utilities', 'Oil and Gas': 'energy',
    Manufacturing: 'manufacturing', Healthcare: 'healthcare', Pharmaceuticals: 'pharmaceuticals',
    Telecommunications: 'telecommunications', Technology: 'technology', Media: 'entertainment',
    Education: 'education', Transportation: 'transportation', Aviation: 'transportation', Retail: 'retail',
    Hospitality: 'hospitality-leisure', Construction: 'construction',
    Agriculture: 'agriculture', 'Non-Profit': 'non-profit', 'Critical Infrastructure': 'infrastructure',
    Diplomatic: 'government-national'
};

const CONFIDENCE_SCORE = { high: 85, medium: 50, low: 15 };

/**
 * A STIX 2.1 bundle: MITRE's intrusion-sets (copied, unchanged identifiers), our locations and
 * sector identities, and `originates-from` / `targets` relationships plus one note per group.
 */
export function toStix(records, { publisher, timestamp, mitreObjects = [] }) {
    const marking = {
        type: 'marking-definition', spec_version: '2.1', id: stixId('marking-definition', 'cc-by-4.0'),
        created: timestamp, name: 'CC BY 4.0',
        definition_type: 'statement',
        definition: { statement: `Copyright ${publisher.name}. Licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Contains MITRE ATT&CK® data, © The MITRE Corporation.` }
    };
    const identity = {
        type: 'identity', spec_version: '2.1', id: stixId('identity', publisher.name),
        created: timestamp, modified: timestamp, name: publisher.name, identity_class: 'organization',
        contact_information: publisher.url
    };
    const ours = { created_by_ref: identity.id, object_marking_refs: [marking.id], created: timestamp, modified: timestamp };

    // MITRE's identity and copyright marking, which the copied intrusion-sets refer to
    const objects = [...mitreObjects, marking, identity];
    const seen = new Set();
    const once = (object) => { if (!seen.has(object.id)) { seen.add(object.id); objects.push(object); } return object.id; };

    const country = (code) => once({
        type: 'location', spec_version: '2.1', id: stixId('location', `country:${code}`), ...ours,
        name: countryName(code), country: code
    });
    const region = (code, name) => once({
        type: 'location', spec_version: '2.1', id: stixId('location', `region:${code}`), ...ours,
        name, region: REGION_OV[code]
    });
    const sector = (industry) => once({
        type: 'identity', spec_version: '2.1', id: stixId('identity', `sector:${industry}`), ...ours,
        name: industry, identity_class: 'class', ...(SECTOR_OV[industry] ? { sectors: [SECTOR_OV[industry]] } : {})
    });

    for (const r of records) {
        if (!r.curated) continue;
        objects.push({
            type: 'intrusion-set', spec_version: '2.1', id: r.stix_id,
            created_by_ref: MITRE_IDENTITY, object_marking_refs: [MITRE_MARKING],
            created: r.attack.created, modified: r.attack.modified, name: r.name,
            ...(r.aliases.length ? { aliases: r.aliases } : {}),
            external_references: [{ source_name: 'mitre-attack', external_id: r.id, url: r.url }]
        });

        const relationship = (type, target, description) => objects.push({
            type: 'relationship', spec_version: '2.1', id: stixId('relationship', `${r.id}:${type}:${target}`), ...ours,
            relationship_type: type, source_ref: r.stix_id, target_ref: target,
            confidence: CONFIDENCE_SCORE[r.confidence], ...(description ? { description } : {})
        });

        if (r.origin) relationship('originates-from', country(r.origin.code));
        for (const x of r.targeted_regions) if (REGION_OV[x.code]) relationship('targets', region(x.code, x.name));
        for (const x of r.targeted_countries) relationship('targets', country(x.code));
        for (const industry of r.targeted_industries) relationship('targets', sector(industry));

        objects.push({
            type: 'note', spec_version: '2.1', id: stixId('note', r.id), ...ours,
            abstract: `${r.name}: motivations and attribution`,
            content: [
                `Motivations: ${r.motivations.join(', ')}.`,
                `Attributed origin: ${r.origin ? r.origin.name : 'not attributed'}.`,
                `Confidence: ${r.confidence}.`,
                r.note
            ].filter(Boolean).join(' '),
            object_refs: [r.stix_id],
            confidence: CONFIDENCE_SCORE[r.confidence],
            x_hc_motivations: r.motivations,
            external_references: r.sources.map((s) => ({ source_name: s.title || new URL(s.url).hostname, url: s.url }))
        });
    }

    return { type: 'bundle', id: stixId('bundle', `${publisher.name}:${timestamp}`), objects };
}

// ---------------------------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------------------------

const tally = (values) => Object.entries(values.reduce((acc, v) => ({ ...acc, [v]: (acc[v] || 0) + 1 }), {}))
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

export function buildStats(records) {
    const curated = records.filter((r) => r.curated);
    return {
        groups: records.length,
        curated: curated.length,
        missing: records.filter((r) => !r.curated).map((r) => r.id),
        attributed: curated.filter((r) => r.origin).length,
        by_origin: tally(curated.map((r) => r.origin?.name || 'Not attributed')),
        by_primary_motivation: tally(curated.map((r) => r.motivations[0])),
        by_industry: tally(curated.flatMap((r) => r.targeted_industries)),
        by_region: tally(curated.flatMap((r) => r.targeted_regions.map((x) => x.name))),
        by_confidence: tally(curated.map((r) => r.confidence))
    };
}
