const fs = require('fs');
const humanReport = JSON.parse(fs.readFileSync('golden_set_human_report.json', 'utf8'));
const machineLines = fs.readFileSync('golden_set_machine_report.json', 'utf8').trim().split('\n');
const machineCases = machineLines.map(line => JSON.parse(line));

console.log('=== FORMAT COMPARISON ===\n');

console.log('HUMAN REPORT STRUCTURE:');
console.log('  Root keys:', Object.keys(humanReport));
console.log('  Summary:', JSON.stringify(humanReport.summary, null, 2));
console.log('  Results array length:', humanReport.results.length);
console.log('  First result keys:', Object.keys(humanReport.results[0]));

console.log('\nMACHINE REPORT STRUCTURE (JSONL):');
console.log('  Each line is a JSON object with keys:', Object.keys(machineCases[0]));
const sampleStr = JSON.stringify(machineCases[0], null, 2);
console.log('  Sample first case:', sampleStr.substring(0, 500) + '...');

// Check correspondence
console.log('\n=== CORRESPONDENCE CHECK ===');
for (let i = 0; i < Math.min(3, humanReport.results.length); i++) {
    const h = humanReport.results[i];
    const m = machineCases[i];
    console.log('\nCase ' + (i+1) + ':');
    console.log('  Human question: ' + h.question.substring(0,60) + '...');
    console.log('  Machine query: ' + m.query.substring(0,60) + '...');
    console.log('  Match: ' + (h.question === m.query ? 'YES' : 'NO'));
    console.log('  Human answer len: ' + h.answer.length + ', Machine answer len: ' + m.pipeline_answer.length);
    console.log('  Answer match: ' + (h.answer === m.pipeline_answer ? 'YES' : 'NO'));
}

// Full correspondence
let allMatch = true;
for (let i = 0; i < humanReport.results.length; i++) {
    const h = humanReport.results[i];
    const m = machineCases[i];
    if (h.question !== m.query || h.answer !== m.pipeline_answer) {
        console.log('MISMATCH at index ' + i + ':');
        console.log('  Human Q: ' + h.question);
        console.log('  Machine Q: ' + m.query);
        allMatch = false;
    }
}
console.log('\nAll 24 cases match: ' + (allMatch ? 'YES' : 'NO'));

// Machine-only fields
console.log('\n=== MACHINE-ONLY FIELDS (for automated evaluation) ===');
const machineFields = Object.keys(machineCases[0]);
const humanFields = Object.keys(humanReport.results[0]);
console.log('Machine fields:', machineFields);
console.log('Human fields:', humanFields);
const onlyInMachine = machineFields.filter(f => !humanFields.includes(f));
console.log('Only in machine:', onlyInMachine);

// Category distribution
console.log('\n=== CATEGORY DISTRIBUTION ===');
const catCount = {};
for (const m of machineCases) {
    catCount[m.category] = (catCount[m.category] || 0) + 1;
}
for (const [cat, count] of Object.entries(catCount)) {
    console.log('  ' + cat + ': ' + count);
}