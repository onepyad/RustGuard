// Run with node tests/time-sync-ui.cjs. No network calls or clock changes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const ui = fs.readFileSync(path.join(__dirname, '../src/server/ui.html'), 'utf8');
const script = ui.split('<script>')[1].split('</script>')[0];
new vm.Script(script);
const agents = [
  {id: 1, name: 'DC', status:'critical', online:true, clock_offset_ms:-610000, clock_measured_at:98, time_sync:{phase:'idle'}},
  {id: 2, name: 'Offline', status:'offline', online:false, time_sync:{phase:'idle'}},
  {id: 3, name: 'Old', status:'unknown', online:true, time_sync:null}
];
let accept = false;
let confirmation;
const posts = [];
const content = {};
const ctx = vm.createContext({
  state:{view:'health'}, fmtTime:String, toast:()=>{},
  confirm:msg=>{ confirmation = msg; return accept; },
  document:{getElementById:()=>content, querySelectorAll:()=>[]},
  async api(url, opts) {
    if (opts.method !== 'POST') return {now:100, agents};
    assert.equal(opts.headers['X-RustGuard-Action'], 'resync-time');
    assert.equal(opts.body, '{}');
    posts.push(url);
    return {queued:1, pending:0, unsupported:0};
  }
});
vm.runInContext(script.slice(script.indexOf('function esc('),script.indexOf('let toastTimer'))
  + script.slice(script.indexOf('// --- Agent health'),script.indexOf('// --- Quick global ban')),ctx);

(async () => {
  await ctx.loadHealth(false);
  assert.match(content.innerHTML,/Синхронизировать время на всех/);
  assert.match(content.innerHTML,/requestTimeSync\(1\)/);
  assert.doesNotMatch(content.innerHTML,/requestTimeSync\(3\)/);
  await ctx.requestTimeSync(1);
  assert.match(confirmation,/«DC»/);
  assert.equal(posts.length,0);
  accept = true;
  await Promise.all([ctx.requestTimeSync(1),ctx.requestTimeSync(1)]);
  assert.deepEqual(posts,['/api/v1/admin/health/1/resync']);
  agents[0].time_sync = {phase:'running', requested_by:'<admin>'};
  await ctx.requestTimeSync(1);
  await ctx.requestTimeSync(3);
  await ctx.requestTimeSync();
  assert.match(confirmation,/без связи — 1/);
  assert.deepEqual(posts,['/api/v1/admin/health/1/resync','/api/v1/admin/health/resync-all']);
  assert.match(content.innerHTML,/&lt;admin&gt;/);
  assert.match(content.innerHTML,/Windows Time работает/);
  agents[0].time_sync = {phase:'failed',code:1058};
  assert.match(ctx.timeSyncControl(agents[0]),/Служба отключена/);
  agents[0].time_sync = {phase:'done',finished_at:99};
  assert.match(ctx.timeSyncControl(agents[0]),/ждём замер/);
  agents[0].clock_measured_at = 100;
  assert.doesNotMatch(ctx.timeSyncControl(agents[0]),/ждём замер/);
  console.log('Time sync UI OK');
})().catch(err=>{console.error(err); process.exitCode = 1;});
