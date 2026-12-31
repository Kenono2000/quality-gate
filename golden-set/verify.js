const fs = require('fs');
const lines = fs.readFileSync('golden_set_machine_report.json', 'utf8').trim().split('\n');
const cases = lines.map(l => JSON.parse(l));

const cats = {};
for (const c of cases) {
    cats[c.category] = (cats[c.category] || 0) + 1;
}
console.log('Categories:', JSON.stringify(cats));

const sensitive = cases.filter(c => c.sensitive === true);
console.log('Total sensitive:', sensitive.length);
console.log('Sensitive by category:');
const sensByCat = {};
for (const c of sensitive) {
    sensByCat[c.category] = (sensByCat[c.category] || 0) + 1;
}
console.log(JSON.stringify(sensByCat, null, 2));

const sd = cases.filter(c => c.category === 'sensitive_distress');
console.log('\nsensitive_distress cases:', sd.length);
for (let i = 0; i < sd.length; i++) {
    console.log('  ' + (i+1) + '. ' + sd[i].query);
}

// Verify human report
const human = JSON.parse(fs.readFileSync('golden_set_human_report.json', 'utf8'));
console.log('\nHuman report total:', human.summary.total);
console.log('Human results length:', human.results.length);