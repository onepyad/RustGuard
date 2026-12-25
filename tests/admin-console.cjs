
const {chromium}=require('playwright'), assert=require('node:assert/strict'), crypto=require('node:crypto'), cp=require('node:child_process'), path=require('node:path');
(async()=>{
 const id=crypto.randomUUID(), pwd=crypto.randomBytes(26).toString('hex'), port=31000+crypto.randomInt(4000);
 const srv=cp.spawn(process.env.RUSTGUARD_SERVER_BIN || path.resolve('target/debug/rustguard-server'+(process.platform==='win32'?'.exe':'')),['--listen','127.0.0.1:'+port,'--db',path.resolve('target/admin-smoke-'+id+'.sqlite3')],{windowsHide:true,env:{...process.env,RUSTGUARD_ADMIN_PASS:pwd,RUSTGUARD_ADMIN_USER:'admin'}});
 let browser;
 try {
  await new Promise((ok,fail)=>{srv.stdout.on('data',data=>{if(data.toString().includes('listening on'))ok()});srv.on('exit',()=>fail(Error("server exited")));srv.on('error',fail);setTimeout(()=>fail(Error('server timeout')),8000).unref()});
  browser=await chromium.launch({executablePath:process.env.CHROME_BIN || (process.platform==='win32'?'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe':undefined),headless:true});
  const p=await browser.newPage({viewport:{width:1440,height:940}});
  p.setDefaultTimeout(5000);
  await p.addInitScript(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async value=>{window.copied=value}}}));
  const errors=[];
  p.on('pageerror',e=>{errors.push(e.message);console.error(e.message)});
  await p.goto('http://127.0.0.1:'+port+'/');
  await p.locator('#login-pass').fill(pwd);
  await p.locator('#login-form button').click();

  p.setDefaultTimeout(9000);
  const tab=async view=>p.locator('[data-view="'+view+'"]').click();
  const url=`http://127.0.0.1:${port}/api/v1`;
  const api=async(method,uri,data)=>{
    const resp=await p.request.fetch(url+'/admin/'+uri,{method,data});
    assert.ok(resp.ok(),String(resp.status())+' '+uri);return resp.json()
  }
  await p.locator('.kpi').first().waitFor();
  const now=Math.floor(Date.now()/1000);
  const names=['WIN-DC','RDS-02','SRV-BACKUP','TS-04','APP-01','SRV-OFFICE'];
  const syncs=[];
  for(const [i,name] of names.entries()){
    const b=await api('POST','agents',{name,profile_id:1});
    const sync=async(rev=0,probe=null)=>{
      const r=await p.request.post(url+'/agent/sync',{headers:{authorization:'Bearer '+b.token},data:{
        hostname:name,agent_version:i===5?'0.5.10':'0.5.12',
        fleet:i===5?undefined:{leases:{},probe,effective:{poll_secs:i===0?11:2,retention_secs:604800},time_source:'dc.local',transfer_kind:'initial',transfer_bytes:650030,start_times:[130,8,701]},
        updater:{auto_check:true,auto_install:true,phase:i===5?'failed':'current',error:i===5?'archive':null},
         enforcement:i===5?undefined:{backend:i===0?'unavailable':i===1?'firewall':i===2?'observe':'wfp',applied:i===0||i===2?0:10,errors:i===0?2:i===1?1:0,current_error:i<2?'WFP init error':null,last_error:i===1?'WFP <test>':null,last_error_at:now},mode:i==2?'observe':'enforce',os_version:'Windows Server 2022 Standard (Build 20348)',desired_count:10,firewall_enabled:true,
        health:{sync_secs:30,successes:24+i,failures:0,consecutive_failures:0,rtt_ms:53+i,clock_offset_ms:i<2?-609300:0,network_ms:39,time_sync:{}},
        ban_status:{share_bans:true,pull_lists:true,pull_settings:true,local_applied:i==2?0:1,cloud_applied:i==2?0:5},
        ban_page:{manual:{}},policy_revision:rev,lists_revision:0,
        protocols:[{module:'Rdp',monitor_mode:'both',active_method:'raw_sockets',log_checks:[{name:"Security",status:'ok',checked_at:now},{name:'RDP NLA',status:'error',error:'<test-log>',checked_at:now}],enabled:true}],
        shared_bans:i==2?[]:[{ip:'198.51.100.'+(i+1),until:now+3600,protocol:'rdp'}],
        recent_events:[{at:now-i*60,ip:'198.51.100.'+(i+1),protocol:'rdp',decision:'would_block',username:'test-admin',seq:7,until:now+3600}]
      }}); if (r.status()!=200)throw Error('sync HTTP '+r.status()); return r.json()
    }
    const a=await sync();await sync(a.policy_revision);syncs.push({sync,rev:a.policy_revision});
  }
  const o=await api('GET','overview');
  console.log('desired=10*6,applied<=6*5,observe=1: overview',o.active_bans_fleet,o.blocks_24h);
  const switchTab=async view=>{
    const route={health:'health',agents:'agents',dashboard:'overview',lists:'lists/page',profiles:'profiles',events:'events',settings:'settings',feeds:'feeds'}[view];
    let res=p.waitForResponse(r=>r.url().includes('admin/'+route));
    await tab(view); await res;await p.waitForTimeout(140);
  }

  assert.deepEqual([o.desired_bans_fleet,o.active_bans_fleet,o.enforcement_reports,o.enforcement_errors],[60,30,5,3]);
  for(const width of [1440,1024,390]){
    await p.setViewportSize({width,height:width==390?844:900});
    for (const name of ['dashboard','health','agents']){
      await switchTab(name);
      if(name==='agents') {
        const toggle=p.locator('#toggle-2');
        if(await toggle.getAttribute('aria-expanded')!=='true') await toggle.click();
        const d=p.locator('.fleet-expanded');
        const t=await d.innerText();
        for(const v of ['Windows Firewall','WFP <test>','Security','RDP NLA','<test-log>','10 · 10 · 1']) assert.ok(t.includes(v),t+' missing '+v);
        assert.equal(await d.locator('test').count(),0);
        await d.scrollIntoViewIfNeeded();
        await p.screenshot({path:'target/ui512-'+width+'.png'});
      }
      const m = await p.evaluate(()=>({
         page:document.documentElement.scrollWidth-innerWidth,
         overflow:[...document.querySelectorAll('.content,.main,.topbar,.panel,.health,.kpi,.fleet-expanded td,.fleet-sources')].filter(e=>e.clientWidth>0&&e.scrollWidth>e.clientWidth+2).map(e=>[e.className,e.scrollWidth-e.clientWidth])}));
      console.log(width,name,JSON.stringify(m));
      assert.ok(m.page<=0);
    }
  }
  await p.setViewportSize({width:1366,height:900});
  await switchTab('agents');
  await p.locator('#status-attention').click();
  assert.ok(await p.locator('#fleet-rows tr.fleet-row').count()>0);
  await p.getByRole('button',{name:'Обновление…'}).click();
  await p.locator('#pilot-device').waitFor();
  await p.keyboard.press('Escape');
  await p.locator('#ops').waitFor({state:'hidden'});
  await switchTab('lists');
  await p.locator('#list-q').fill('198.51.100.1');
  await p.getByRole('button',{name:'Проверить IP на серверах'}).click();
  await p.locator('#pause-host').waitFor();
  const ask=await syncs[1].sync(syncs[1].rev);
  assert.equal(ask.fleet.probe.ip,'198.51.100.1');
  assert.deepEqual(Object.keys(ask.fleet.probe).sort(),['id','ip']);
  await syncs[1].sync(syncs[1].rev,{...ask.fleet.probe,state:'applied',via:'198.51.100.0/24',revision:ask.lists_revision});
  await p.getByText('Применили 1 из 6').waitFor({timeout:11000});
  await p.screenshot({path:'target/check-ip-512.png'});
  await p.locator('#pause-host').click();
  await p.locator('#pause-apply').click();
  await p.locator('#ops').waitFor({state:'hidden'});
  const reply=await syncs[1].sync(syncs[1].rev);
  assert.ok(reply.fleet.pauses['198.51.100.1']>now);
  await switchTab('profiles');
  await p.locator('#pf-poll').fill('7');
  await p.locator('#profile-editor button[type=submit]').click();
  await p.locator('#trial-profile').waitFor();
  await p.locator('#save-profile').click();
  await p.locator('#ops').waitFor({state:'hidden'});
  await p.getByRole('button',{name:'История профиля'}).click();
  await p.locator('#restore-profile').click();
  await p.locator('#ops').waitFor({state:'hidden'});
  assert.equal((await api('GET','profiles')).profiles[0].poll_secs,2);
  await switchTab('settings');
  await p.getByRole('button',{name:'Журнал администратора'}).click();
  await p.locator('#ops').getByText(/profiles.*rollback/).waitFor();
  await p.keyboard.press('Escape');
  await p.getByRole('button',{name:'Резервные копии'}).click();
  await p.locator('#create-copy').click();
  await p.locator('[data-backup]').first().click();
  await p.locator('#confirm-restore').fill('ВОССТАНОВИТЬ');
  await p.locator('#restore-copy').click();
  await p.locator('#ops').waitFor({state:'hidden'});
  await switchTab('agents');
  await p.route('**/api/v1/admin/agents',r=>r.abort('failed'));
  await p.evaluate(()=>loadCurrentView(true));
  assert.ok(await p.locator('#stale-data').isVisible());
  await p.unroute('**/api/v1/admin/agents');
  await p.evaluate(()=>loadCurrentView(true));
  assert.ok(!await p.locator('#stale-data').isVisible());
  assert.deepEqual(errors,[]);
  console.log('UI OK');
 }finally{if(browser)await browser.close();srv.kill()}
})().catch(err=>{console.error(err.stack);process.exitCode=1;});
