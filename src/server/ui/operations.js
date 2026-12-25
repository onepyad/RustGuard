// Dialogs are native so focus, Escape and the modal stack also work on small screens.
const opRoot=document.getElementById('ops');
const manage=(path,data)=>api('/api/v1/admin/manage/'+path,data===undefined?{}:{
  method:'POST',headers:{'Content-Type':'application/json','X-RustGuard-Action':'manage'},body:JSON.stringify(data)
});
let generation=0, refreshOperation=0;
opRoot.addEventListener('close',()=>{++generation;clearTimeout(refreshOperation);opRoot.replaceChildren()});
function operation(title,html,actions=''){
  ++generation;
  clearTimeout(refreshOperation);
  opRoot.innerHTML=`<header><h3 id="op-title">${esc(title)}</h3><button class="btn btn-sm" onclick="opRoot.close()" autofocus>Закрыть</button></header>
    <div class="op-body">${html}</div><div class="op-error" role="alert" hidden></div>${actions?`<footer>${actions}</footer>`:''}`;
  if(!opRoot.open)opRoot.showModal();
  else opRoot.querySelector('header button').focus({preventScroll:true});
  return generation;
}
function opError(e){
  const el=opRoot.querySelector('.op-error');
  if(!el||!opRoot.open){toast(e.message);return}
  el.hidden=false;el.textContent=e.message;
}
function opAction(id,fn){
  const btn=opRoot.querySelector('#'+id);
  if(!btn)return;
  btn.onclick=async()=>{
    if(btn.disabled)return;
    const seq=generation;btn.disabled=true;
    try{await fn()}catch(err){if(seq===generation)opError(err)}
    finally{if(seq===generation)btn.disabled=false}
  };
}
async function completed(message){opRoot.close();toast(message);await loadCurrentView()}
function healthMap(health){
  state.byAgent=new Map((health.agents||[]).map(h=>[h.id,h]));
}
function needsAttention(a){
  const h=state.byAgent?.get(a.id);
  return !!a.last_seen_at && (!!h && h.status!=='ok' || !a.online || a.updater?.phase==='failed' || protectionIssue(a));
}
function attentionPanel(){
  const rows=[...(state.byAgent?.values()||[])].filter(h=>h.last_seen_at && h.status!=='ok').sort((a,b)=>a.priority-b.priority);
  if(!rows.length)return '';
  return `<section class="panel attention"><div class="panel-head"><h3>Требуют внимания · ${rows.length}</h3>
    <button class="btn btn-sm" onclick="showIssues()">Все проблемы</button></div>
    ${rows.slice(0,4).map(h=>`<button class="issue-line" onclick="showIssues(${h.id})">
      <strong>${esc(agentName(h))}</strong><span>${esc((h.reasons||[]).slice(0,2).join(' · ') || 'Нет свежих данных')}</span>
      <span class="small muted">${esc(fmtRelative(h.last_seen_at))} ›</span></button>`).join('')}</section>`
}
function showIssues(id=null){
  Object.assign(fleet,{status:'attention',search:'',group:'',expanded:id});
  document.querySelector('[data-view="agents"]').click()
}
function fleetMeta(a){
  const h=state.byAgent?.get(a.id), f=a.fleet, d=a.updater?.details, out=[];
  if(h?.reasons?.length)out.push(['Требуют внимания',`<span class="failed">${h.reasons.map(esc).join('<br>')}</span>`]);
  if(f){
    const why={initial:'Первый обмен',reset:'Новая база сравнения',replace:'Полный список',restart:'Новая ревизия',delta:'Изменения',current:'Без изменений'};
    const size=f.transfer_bytes?new Intl.NumberFormat('ru-RU').format(f.transfer_bytes)+' Б':'—';
    out.push(['Получение базы',esc(`№${f.revision} · ${f.downloading?'Загрузка страниц':why[f.transfer_kind]||'Подтверждена'} · ${size}`)+
      `<div class="small muted">Последнее изменение · ${esc(fmtTime(f.last_change))}</div>`]);
    if(f.filter_latency?.[0])out.push(['Задержка блокировки',esc(`Последняя ${f.filter_latency[1]} мс · максимум ${f.filter_latency[2]} мс · замеров ${f.filter_latency[0]}`)]);
    if(f.start_times)out.push(['Запуск службы',esc(`Фильтры ${f.start_times[0]} мс · TCP ${f.start_times[1]} мс · готова за ${f.start_times[2]} мс`)]);
    if(f.time_source)out.push(['Время Windows',esc(f.time_source)+`<div class="small muted">${esc(f.last_time_sync||'Нет даты синхронизации')}</div>`]);
    if(f.drift?.length)out.push(['Сверка профиля',`<button class="icon-link" onclick="showDrift(${a.id})">Различий · ${f.drift.length}</button>`]);
  }
  if(d?.failed_at)out.push(['Последний сбой обновления',
    esc([fmtTime(d.failed_at),d.stage,d.file,d.windows_code,d.expected?'Ожидалась '+d.expected:'',d.actual?'Найдена '+d.actual:''].filter(Boolean).join(' · '))+
    (d.attempts && d.next_check?`<div class="small muted">Попыток ${esc(d.attempts)} · повтор ${esc(fmtTime(d.next_check))}</div>`:'')]);
  if(d?.succeeded_at)out.push(['Установка подтверждена',esc(fmtTime(d.succeeded_at))]);
  return out;
}

const stageNames={idle:'Нет активных заданий',pilot:'Проверяем пилота',rest:'Обновляем остальные серверы',done:'Завершено',partial:'Завершено с ошибками',stopped:'Рассылка остановлена',cancelled:'Дальнейшая отправка отменена',
  waiting:'Ожидает пилота',sent:'Отправлено',confirmed:'Подтверждено',failed:'Ошибка',legacy:'Обновите вручную',current:'Уже установлен'};
async function openRollout(poll=false){
  const seq=poll?generation:operation('Обновление серверов','Проверяем состояние служб…');
  try{
    const data=await manage('rollout');
    if(seq!==generation)return;
    const active=['pilot','rest'].includes(data.phase);
    const candidates=state.agents.filter(a=>a.online&&a.updater);
    const rows=data.targets||[];
    const status=rows.length?`<div class="op-note"><strong>${esc(stageNames[data.phase])} · v${esc(data.target)}</strong>
      <span>Готово ${rows.filter(t=>['confirmed','current'].includes(t.state)).length} из ${rows.length}</span></div>
      ${rows.map(t=>`<div class="op-row"><strong>${esc(agentName(t))}${data.pilot===t.id?' · пилот':''}</strong>
      <span>v${esc(t.version)} · ${esc(stageNames[t.state]||t.state)}${t.state==='sent'?` · ${t.confirmations}/2`:''}
      ${t.note?`<small>${esc(t.note)}</small>`:''}</span></div>`).join('')}`:'';
    const html=active?status+`<p class="muted small">После двух отчётов о работающей защите центр продолжит рассылку. Отмена не прерывает начатую установку.</p>`:
      `<p>Пилот получает обновление первым. Центр проверяет версию, работу службы, правила и источники событий по двум отчётам. При ошибке рассылка остановится.</p>
      <div class="field"><label for="pilot-device">Пилотный сервер${data.latest?' · релиз v'+esc(data.latest):''}</label>
      <select id="pilot-device">${candidates.map(a=>`<option value="${a.id}">${esc(agentName(a))} · v${esc(a.agent_version)}</option>`).join('')}</select></div>
      <p class="small muted">${!data.latest?'Центр ещё не получил версию с GitHub. ':''}Службы до 0.5.12 могут обновиться по собственному расписанию.</p>${status}`;
    if(poll&&active&&opRoot.querySelector('#stop-stage')){
      // Preserve keyboard focus, scroll position and the cancel action while polling.
      const body=opRoot.querySelector('.op-body'),top=body.scrollTop;
      body.innerHTML=html;body.scrollTop=top;
      opRoot.querySelector('.op-error').hidden=true;
      refreshOperation=setTimeout(()=>{if(generation===seq&&opRoot.open)openRollout(true)},10000);
      return;
    }
    const current=operation('Обновление серверов',html,active?
      '<button class="btn btn-danger" id="stop-stage">Остановить рассылку</button>':
      `<button class="btn" id="direct-all">Обновить все сразу</button><button class="btn btn-primary" id="start-stage" ${!data.latest||!candidates.length?'disabled':''}>Начать с пилота</button>`);
    opAction('direct-all',async()=>{opRoot.close();await queueUpdate()});
    opAction('start-stage',async()=>{
      await manage('rollout/start',{pilot:Number(document.getElementById('pilot-device').value),target:data.latest});
      return openRollout()
    });
    opAction('stop-stage',async()=>{
      if(confirm('Остановить выдачу новых заданий? Установки, которые уже начались, продолжатся.')){
        await manage('rollout/cancel',{});return openRollout()
      }
    });
    if(active)refreshOperation=setTimeout(()=>{if(generation===current&&opRoot.open)openRollout(true)},10000)
  }catch(e){
    if(seq!==generation)return;
    opError(e);
    if(poll)refreshOperation=setTimeout(()=>{if(generation===seq&&opRoot.open)openRollout(true)},15000)
  }
}

async function startIpCheck(ip){
  const seq=operation('Проверка IP на серверах',`<form id="check-form" class="inline-form">
      <div class="field"><label for="check-ip">Один адрес IPv4 или IPv6</label>
      <input type="text" id="check-ip" required maxlength="45" value="${esc((ip||'').trim())}" placeholder="203.0.113.42"></div>
      <button class="btn btn-primary" id="check-submit">Проверить</button>
    </form><div id="check-result" aria-live="polite"></div>`);
  const form=document.getElementById('check-form'),result=document.getElementById('check-result');
  let serial=0;
  const refresh=async(job,run)=>{
    try{
      const data=job?await manage('checks/'+job):await manage('checks',{ip:form.querySelector('input').value.trim()});
      if(seq!==generation||run!==serial)return;
      const labels={applied:'Применено',absent:'Правило не найдено',trusted:'Доверенный адрес',paused:'Временное исключение',disabled:'Получение базы выключено',observe:'Применение выключено',error:'Ошибка применения',waiting:'Ждём ответа',expired:'Нет свежих данных',offline:'Нет связи',legacy:'Нужен новый агент'};
      const rows=data.agents||[],count=k=>rows.filter(r=>r.state===k).length;
      const reasons=[...data.allow,...data.sources];
      const focusPause=document.activeElement?.id==='pause-host';
      result.innerHTML=`<div class="op-note"><strong>Применили ${count('applied')} из ${rows.length}</strong><span>Без отчёта · ${['legacy','offline','expired','waiting'].reduce((n,k)=>n+count(k),0)}</span></div>
        ${rows.map(r=>`<div class="op-row"><span><strong>${esc(agentName(r))}</strong><small>${esc(r.group)} · ${esc(({trusted:'Доверенный',paused:'Пауза',deny:'Назначен запрет',absent:'Нет запрета центра'})[r.expected])}</small></span><span>
        ${esc(labels[r.state]||'Нет данных')}${r.via?' · '+esc(r.via):''}
        <small>${r.received?'Проверено '+esc(fmtTime(r.received))+' · №'+esc(r.revision):r.previous?'Ранее · '+esc(labels[r.previous.state])+' · '+esc(fmtTime(r.previous.at)):'Последняя связь · '+esc(fmtTime(r.last_seen))}</small></span></div>`).join('')}
        <h4>Основания и исключения</h4>
        ${reasons.map(r=>`<div class="op-row"><strong>${r.allow?'Исключение':'Запрет'} · ${esc(r.address)}</strong>
          <span>${esc(senderLabel(r))} · ${esc(r.scope.startsWith('@agent:')?'Все группы':r.scope)}
          <small>${r.expires?'До '+esc(fmtTime(r.expires)):'Бессрочно'}${r.comment?' · '+esc(r.comment):''}</small></span></div>`).join('')||'<p class="small muted">В базе центра совпадений нет.</p>'}
        <div class="op-action"><button class="btn btn-sm" id="pause-host">Временно разрешить этот IP</button></div>`;
      document.getElementById('pause-host').onclick=()=>pauseHost(data.ip);
      if(focusPause)document.getElementById('pause-host').focus({preventScroll:true});
      if(data.waiting)refreshOperation=setTimeout(()=>refresh(data.job,run),4000)
    }catch(e){if(generation===seq&&serial===run){result.textContent=e.message}}
  };
  form.onsubmit=e=>{e.preventDefault();clearTimeout(refreshOperation);result.textContent='Запрашиваем отчёты служб…';refresh(null,++serial)};
  if(ip&&!ip.includes('/'))form.requestSubmit();else form.querySelector('input').focus()
}
function pauseHost(ip){
  const groups=[...new Set(state.agents.map(a=>a.group_name))];
  operation('Временное исключение',`<p>Службы 0.5.12 и новее временно разрешат <strong>${esc(ip)}</strong>. Соседние адреса останутся под защитой. После истечения срока запрет вернётся даже без связи с центром, если его основание ещё действует.</p>
  <div class="field"><label for="pause-duration">Срок исключения</label>${timeField('pause-duration',900,'Срок исключения')}</div>
  <div class="field"><label for="pause-group">Группа</label><select id="pause-group"><option value="global">Все группы</option>
  ${groups.map(g=>`<option>${esc(g)}</option>`).join('')}</select></div>`,'<button class="btn btn-primary" id="pause-apply">Разрешить временно</button>');
  bindTimeFields(opRoot);
  opAction('pause-apply',async()=>{
    const seconds=timeSeconds('pause-duration');
    if(!seconds||seconds>31536000)throw Error('Выберите срок до одного года');
    await api('/api/v1/admin/lists',{method:'POST',body:JSON.stringify({allow:true,address:ip,seconds,scope:document.getElementById('pause-group').value,comment:'Временное исключение'})});
    await completed('Исключение сохранено. Службы получат его при обмене.')
  });
}
