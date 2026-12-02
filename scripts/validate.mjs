// Checks curation/threat-groups.json against curation/vocabulary.json. No network.
//
//   node scripts/validate.mjs
import { loadCuration, loadVocabulary, validateCuration } from './lib.mjs';

const curation = loadCuration();
const problems = validateCuration(curation, loadVocabulary());

if (problems.length) {
    console.error(`${problems.length} problem(s) in curation/threat-groups.json:\n  ${problems.join('\n  ')}`);
    process.exit(1);
}
console.log(`curation/threat-groups.json: ${Object.keys(curation).length} entries, all valid`);
