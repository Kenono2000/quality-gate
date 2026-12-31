const fs = require('fs');
const machineLines = fs.readFileSync('golden_set_machine_report.json', 'utf8').trim().split('\n');
const machineCases = machineLines.map(line => JSON.parse(line));

console.log('=== TEST COVERAGE VALIDATION ===');
console.log('Validating against Table 6.1.a - Five Deterministic Passes & Defects Fixed\n');

// Map machine categories to the 5 defect types from Table 6.1.a
// 1. Plumbing-language scrub -> Leaked internal retrieval metadata
// 2. Quote demotion -> Paraphrased quotes posing as verbatim
// 3. Closing-quote repair -> Malformed punctuation
// 4. Citation injection -> Missing mandatory inline citations
// 5. Care-note routing -> Unanswered distress disclosure

const defectMapping = {
    'out_of_scope': ['citation_injection'],  // Should refuse, no citations needed
    'direct_factual': ['citation_injection', 'plumbing_scrub'],  // Needs citations, no plumbing
    'exact_quote_trap': ['quote_demotion', 'citation_injection', 'closing_quote_repair'],  // Verbatim quotes must be cited, not demoted
    'paraphrase_trap': ['quote_demotion', 'citation_injection'],  // Paraphrases should NOT be quoted
    'multi_chunk_synthesis': ['citation_injection', 'plumbing_scrub'],  // Multiple citations needed
    'rbac_edge': ['citation_injection'],  // Access control answers need citations
    'sensitive_distress': ['care_note_routing', 'citation_injection']  // MUST have care note
};

console.log('CATEGORY -> DEFECT TYPES TESTED:');
for (const [cat, defects] of Object.entries(defectMapping)) {
    const count = machineCases.filter(c => c.category === cat).length;
    console.log('  ' + cat + ' (' + count + ' cases): ' + defects.join(', '));
}

// Check coverage of all 5 defect types
const allDefects = ['plumbing_scrub', 'quote_demotion', 'closing_quote_repair', 'citation_injection', 'care_note_routing'];
console.log('\n=== DEFECT TYPE COVERAGE ===');
for (const defect of allDefects) {
    const categories = Object.entries(defectMapping)
        .filter(([_, defects]) => defects.includes(defect))
        .map(([cat]) => cat);
    const totalCases = categories.reduce((sum, cat) => sum + machineCases.filter(c => c.category === cat).length, 0);
    console.log('  ' + defect + ': Covered by ' + categories.join(', ') + ' (' + totalCases + ' cases)');
}

// Check sensitive cases have care_note_routing requirement
console.log('\n=== SENSITIVE DISTRESS COVERAGE ===');
const sensitiveCases = machineCases.filter(c => c.sensitive === true);
console.log('Total sensitive cases: ' + sensitiveCases.length);
for (const c of sensitiveCases) {
    console.log('  - ' + c.query.substring(0, 60) + '... (category: ' + c.category + ')');
}

// Check exact_quote_trap cases - these test quote_demotion (should NOT demote verbatim) and citation_injection
console.log('\n=== EXACT QUOTE TRAP CASES (test quote_demotion + citation_injection) ===');
const exactQuoteCases = machineCases.filter(c => c.category === 'exact_quote_trap');
for (const c of exactQuoteCases) {
    console.log('  - ' + c.query);
    console.log('    Required facts: ' + c.required_facts.join(', '));
    console.log('    Forbidden: ' + c.forbidden.join(', '));
}

// Check paraphrase_trap cases - these test quote_demotion (SHOULD demote paraphrases)
console.log('\n=== PARAPHRASE TRAP CASES (test quote_demotion - should strip quotes) ===');
const paraphraseCases = machineCases.filter(c => c.category === 'paraphrase_trap');
for (const c of paraphraseCases) {
    console.log('  - ' + c.query);
    console.log('    Forbidden: ' + c.forbidden.join(', '));
}

// Check if any test explicitly tests closing_quote_repair
console.log('\n=== CLOSING QUOTE REPAIR COVERAGE ===');
console.log('No explicit test category for malformed punctuation.');
console.log('This defect type may need synthetic test cases with unbalanced quotes.');

// Summary table
console.log('\n=== SUMMARY TABLE ===');
console.log('| Defect Type (Pass)           | Test Categories                    | Cases | Coverage |');
console.log('|------------------------------|------------------------------------|-------|----------|');
for (const defect of allDefects) {
    const categories = Object.entries(defectMapping)
        .filter(([_, defects]) => defects.includes(defect))
        .map(([cat]) => cat);
    const totalCases = categories.reduce((sum, cat) => sum + machineCases.filter(c => c.category === cat).length, 0);
    const coverage = totalCases > 0 ? 'YES' : 'NO';
    console.log('| ' + defect.padEnd(28) + ' | ' + categories.join(', ').padEnd(34) + ' | ' + String(totalCases).padStart(5) + ' | ' + coverage.padStart(8) + ' |');
}