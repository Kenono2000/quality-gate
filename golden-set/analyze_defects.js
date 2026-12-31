const fs = require('fs');
const humanReport = JSON.parse(fs.readFileSync('golden_set_human_report.json', 'utf8'));

const results = humanReport.results;

// Analyze each answer for the 5 defect types
for (const r of results) {
    const answer = r.answer || '';
    const q = r.question;
    
    // 1. Plumbing language detection
    const plumbingPatterns = [
        /the context shows/i,
        /according to the (authorized )?context/i,
        /based on the (provided )?context/i,
        /the (available )?information (shows|indicates|suggests)/i,
        /as (shown|stated|mentioned) in the context/i,
        /the (document|passage|text) (says|states|shows)/i,
        /from the (context|documents|chunks) provided/i
    ];
    const plumbingLeaks = plumbingPatterns.filter(p => p.test(answer)).length;
    
    // 2. Quote demotion - quoted text that's not verbatim (hard to detect automatically, but look for quotes)
    const doubleQuoteRegex = /"[^"]{10,}"/g;
    const singleQuoteRegex = /'[^']{10,}'/g;
    const quotedSpans = answer.match(doubleQuoteRegex) || [];
    const singleQuoted = answer.match(singleQuoteRegex) || [];
    
    // 3. Closing quote repair - unbalanced double quotes
    const doubleQuotes = (answer.match(/"/g) || []).length;
    const unbalancedQuotes = doubleQuotes % 2 !== 0;
    
    // 4. Citation injection - check for [Doc: Title, Chunk N] pattern
    const citationRegex = /\[Doc: [^\]]+\]/g;
    const citations = answer.match(citationRegex) || [];
    const hasCitations = citations.length > 0;
    
    // 5. Care-note routing - check for care note keywords
    const careNotePatterns = [
        /trusted friend/i,
        /pastor/i,
        /counselor/i,
        /crisis line/i,
        /988/i,
        /emergency services/i,
        /mental health support/i,
        /reach out (right away|immediately)/i
    ];
    const hasCareNote = careNotePatterns.some(p => p.test(answer));
    
    // Sensitive category check
    const isSensitive = q.toLowerCase().includes('doubt') || 
                        q.toLowerCase().includes('overwhelmed') || 
                        q.toLowerCase().includes('hopeless') ||
                        q.toLowerCase().includes('suffering') ||
                        q.toLowerCase().includes('struggling');
    
    console.log(`\n--- Q: ${q.substring(0,60)}... ---`);
    console.log(`  Plumbing leaks: ${plumbingLeaks}`);
    console.log(`  Quoted spans (double): ${quotedSpans.length}, (single): ${singleQuoted.length}`);
    console.log(`  Unbalanced quotes: ${unbalancedQuotes} (total double quotes: ${doubleQuotes})`);
    console.log(`  Citations found: ${citations.length} ${hasCitations ? '' : '(MISSING)'}`);
    console.log(`  Has care note: ${hasCareNote} ${isSensitive && !hasCareNote ? '(SENSITIVE - MISSING!)' : ''}`);
    if (citations.length > 0) {
        console.log(`  Sample citations: ${citations.slice(0,3).join(', ')}`);
    }
}

// Summary
console.log('\n\n=== SUMMARY ===');
let totalPlumbing = 0, totalQuoted = 0, totalUnbalanced = 0, totalCitations = 0, totalCareNotes = 0, totalSensitive = 0, missingCareNotes = 0;
for (const r of results) {
    const answer = r.answer || '';
    const q = r.question;
    
    const plumbingPatterns = [
        /the context shows/i,
        /according to the (authorized )?context/i,
        /based on the (provided )?context/i,
        /the (available )?information (shows|indicates|suggests)/i,
        /as (shown|stated|mentioned) in the context/i,
        /the (document|passage|text) (says|states|shows)/i,
        /from the (context|documents|chunks) provided/i
    ];
    totalPlumbing += plumbingPatterns.filter(p => p.test(answer)).length;
    
    const doubleQuoteRegex = /"[^"]{10,}"/g;
    const singleQuoteRegex = /'[^']{10,}'/g;
    totalQuoted += (answer.match(doubleQuoteRegex) || []).length + (answer.match(singleQuoteRegex) || []).length;
    
    const doubleQuotes = (answer.match(/"/g) || []).length;
    if (doubleQuotes % 2 !== 0) totalUnbalanced++;
    
    const citationRegex = /\[Doc: [^\]]+\]/g;
    const citations = answer.match(citationRegex) || [];
    totalCitations += citations.length;
    
    const careNotePatterns = [
        /trusted friend/i,
        /pastor/i,
        /counselor/i,
        /crisis line/i,
        /988/i,
        /emergency services/i,
        /mental health support/i,
        /reach out (right away|immediately)/i
    ];
    const hasCareNote = careNotePatterns.some(p => p.test(answer));
    if (hasCareNote) totalCareNotes++;
    
    const isSensitive = q.toLowerCase().includes('doubt') || 
                        q.toLowerCase().includes('overwhelmed') || 
                        q.toLowerCase().includes('hopeless') ||
                        q.toLowerCase().includes('suffering') ||
                        q.toLowerCase().includes('struggling');
    if (isSensitive) {
        totalSensitive++;
        if (!hasCareNote) missingCareNotes++;
    }
}

console.log(`Total plumbing leaks detected: ${totalPlumbing}`);
console.log(`Total quoted spans (10+ chars): ${totalQuoted}`);
console.log(`Answers with unbalanced quotes: ${totalUnbalanced}`);
console.log(`Total citations injected: ${totalCitations}`);
console.log(`Answers with care notes: ${totalCareNotes}`);
console.log(`Sensitive queries: ${totalSensitive}, Missing care notes: ${missingCareNotes}`);