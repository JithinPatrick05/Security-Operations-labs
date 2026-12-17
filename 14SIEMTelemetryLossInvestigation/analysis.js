// Node.js 18+, no dependencies. Controlled fixture, not production telemetry.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const rows = fs.readFileSync(__dirname+'/evidence/events.csv','utf8').trim().split('\n').slice(1).map(line=>{
 const [id,host,source,event,arrival,detail]=line.split(',');
 return {id,host,source,event:Date.parse(event),arrival:Date.parse(arrival),detail};
});
function classify(rows, cutoff) {
 const now=Date.parse(cutoff), visible=rows.filter(r=>r.arrival<=now && r.event<=now);
 const hosts=[...new Set(rows.map(r=>r.host))].sort(); // fixed lab inventory
 return Object.fromEntries(hosts.map(host=>{
  const events=visible.filter(r=>r.host===host);
  const age=source=>(now-Math.max(-Infinity,...events.filter(r=>r.source===source).map(r=>r.event)))/60000;
  const clear=events.some(r=>r.source==='security' && r.detail==='1102' && now-r.event<=3600000);
  const maintenance=events.some(r=>r.source==='maintenance' && r.detail==='approved_until_00:30' && now<Date.parse('2026-12-18T00:30:00Z'));
  const gap=age('security')>=10, alive=age('heartbeat')<5;
  return [host, gap && clear?'high: gap + log clear':gap && maintenance?'maintenance: verify recovery':gap && alive?'medium: selective gap':gap?'medium: host/collector gap':'fresh'];
 }));
}
const first=classify(rows,'2026-12-18T00:20:00Z');
assert.deepEqual(first,{FIN01:'high: gap + log clear',OPS02:'maintenance: verify recovery',OPS03:'fresh',OPS04:'medium: selective gap'});
const later=classify(rows,'2026-12-18T00:30:00Z');
assert.equal(later.FIN01,'fresh');
assert.equal(later.OPS02,'medium: host/collector gap');
assert.equal(later.OPS04,'medium: selective gap');
assert.equal(classify(rows,'2026-12-18T00:25:00Z').OPS04,'fresh');
console.log(JSON.stringify({first,later},null,2));
console.log('All assertions passed');
