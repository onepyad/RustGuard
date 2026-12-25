// Compare only policy fields. Missing optional fields inherit the local value.
const fieldTitle={
  enabled:'Включён',threshold:'Порог',window:'Окно',duration:'Срок бана',path:'Путь',paths:'Журналы',ports:'Порты',pattern:'Шаблон',
  monitor_mode:'Источник',traffic_method:'Захват',server_type:'Тип сервера',exclusions:'Исключения',mode:'Режим защиты',name:'Название',
  poll_secs:'Интервал опроса',retention_secs:'Хранение',share_bans:'Обмен блокировками',geo_mode:'Режим GeoIP',online_lookup:'Онлайн-проверка',
  countries:'Страны',geo_db_path:'База GeoIP',actions_enabled:'Действия',timeout_secs:'Тайм-аут',blocking_rules:'Правила блокировки',
  instant_ban_users:'Пользователи мгновенной блокировки',subnet_threshold:'Порог подсети',subnet_window_secs:'Окно подсети'
};
function fieldLabel(key){
  const parts=key.split('.');
  return parts.map((v,i)=>i===0 && /^\d+$/.test(v)?(PROTOCOLS[Number(v)]?.label||v):
    v==='protection'?'Защита':fieldTitle[v]||v).join(' · ')
}
function diffValue(key,value){
  if(value==null)return 'Как на клиенте';
  if(typeof value==='boolean')return value?'Вкл.':'Выкл.';
  if(Array.isArray(value))return value.join(', ')||'Нет';
  if(typeof value==='object')return Object.entries(value).map(([k,v])=>fieldLabel(k)+' — '+diffValue(k,v)).join(' · ');
  if(typeof value==='number' && /(duration|window|_secs)$/.test(key) && value>0)return timeText(value);
  return ({enforce:'Применение',observe:'Наблюдение',cleanup:'Очистка',logs:'Журналы',traffic:'Трафик',both:'Оба источника'})[value]||String(value)
}
function compareProfiles(a,b){
  const diff=[];
  function walk(key,x,y){
    if(x==null&&y==null)return;
    if(x&&y&&typeof x==='object'&&typeof y==='object'&&!Array.isArray(x)&&!Array.isArray(y)){
      for(const field of new Set([...Object.keys(x),...Object.keys(y)])){
        if(!['revision','index','id','updated_at','agent_count','expected_revision'].includes(field))walk(key?key+'.'+field:field,x[field],y[field])
      }
    }else if(JSON.stringify(x)!==JSON.stringify(y))diff.push({key,expected:x,actual:y})
  }
  const clean=p=>{
    const {protocols,...other}=p;
    return Object.assign(other,Object.fromEntries((protocols||[]).map(r=>[r.index,r])))
  };
  walk('',clean(a),clean(b));return diff
}
function diffTable(items,left,right){
  if(!items.length)return '<p class="op-note">Значения совпадают.</p>';
  return `<div class="table-wrap op-diff"><table><thead><tr><th>Настройка</th><th>${esc(left)}</th><th>${esc(right)}</th></tr></thead>
  <tbody>${items.map(({key,expected,actual})=>`<tr><td>${esc(fieldLabel(key))}</td>
    <td>${esc(diffValue(key,expected))}</td><td>${esc(diffValue(key,actual))}</td></tr>`).join('')}</tbody></table></div>`
}
function showDrift(id){
  const a=state.agents.find(r=>r.id===id);
  if(!a)return;
  operation(agentName(a)+' · профиль №'+a.profile_revision,diffTable(a.fleet?.drift||[],'В профиле','На сервере'),
    '<button class="btn btn-primary" id="fix-drift">Применить профиль</button>');
  opAction('fix-drift',async()=>{opRoot.close();return applyProfile(a.profile_id,id)})
}
function previewProfile(saved,draft){
  const agents=state.agents.filter(a=>a.profile_id===saved.id);
  const pilots=agents.filter(a=>a.online&&a.fleet&&a.ban_status?.pull_settings);
  const changes=compareProfiles(saved,draft);
  operation('Проверить изменения',`<p>Профиль «${esc(saved.name)}» · редакция №${saved.revision} · серверов ${agents.length}</p>
    ${diffTable(changes,'Было','Будет')}
    ${pilots.length?`<div class="field"><label for="profile-pilot">Проверить на одном сервере</label>
      <select id="profile-pilot">${pilots.map(a=>`<option value="${a.id}">${esc(agentName(a))}</option>`).join('')}</select>
      <small>Результат и завершение проверки доступны в «Истории профиля».</small></div>`:''}`,
    `${pilots.length?'<button id="trial-profile" class="btn">Только на пилоте</button>':''}
    <button class="btn btn-primary" id="save-profile">${agents.length?'Применить на всех ('+agents.length+')':'Сохранить профиль'}</button>`);
  opAction('trial-profile',async()=>{
    await manage('profiles/'+saved.id+'/trial',{revision:saved.revision,agent_id:Number(document.getElementById('profile-pilot').value),profile:draft});
    await completed('Профиль отправлен пилоту. Остальные серверы сохранили прежние настройки.')
  });
  opAction('save-profile',async()=>{
    const result=await api('/api/v1/admin/profiles/'+saved.id,{method:'PUT',body:JSON.stringify({...draft,expected_revision:saved.revision})});
    await completed('Сохранена редакция №'+result.profile.revision+'. Хранение событий — '+timeText(result.profile.retention_secs)+'.')
  })
}
async function profileHistory(id){
  const seq=operation('История профиля','Загружаем редакции…');
  try{
    const [data,inventory]=await Promise.all([manage('profiles/'+id+'/history'),api('/api/v1/admin/agents')]);
    if(seq!==generation)return;
    const {trial,history,active}=data;
    const a=inventory.agents.find(r=>r.id===trial?.agent_id);
    const ready=a?.profile_confirmed&&a.online&&a.fleet?.drift?.length===0&&a.enforcement?.errors===0&&(a.mode!=='enforce'||a.enforcement?.applied===a.desired_count);
    operation('История · '+active.name,`<p>Действует редакция №${active.revision} · ${esc(fmtTime(active.updated_at))}</p>
      ${trial?`<h4>Пилот · ${esc(a?agentName(a):'Сервер недоступен')}</h4>
        <div class="op-note">${ready?'Профиль получен. Настройки совпадают.':a?.profile_confirmed?'Проверяем настройки и применение':'Ждём подтверждения службы'}
        <button class="btn btn-sm" onclick="profileHistory(${id})">Проверить</button></div>
        ${diffTable(compareProfiles(active,trial.profile),'Действует','На пилоте')}
        ${a?.fleet?.drift?.length?diffTable(a.fleet.drift,'Задано','Фактически'):''}`:
        history.length?`<div class="field"><label for="old-profile">Вернуть настройки из редакции</label>
        <select id="old-profile">${history.map(p=>`<option value="${p.revision}">№${p.revision} · ${esc(fmtTime(p.updated_at))} · ${esc(p.name)}</option>`).join('')}</select></div>
        <div id="return-diff"></div><p class="muted small">Будет создана новая редакция. Назначенные серверы получат её при следующем обмене.</p>`:
        '<p class="muted">Предыдущих редакций пока нет. История сохраняется с версии 0.5.12.</p>'}`,
      trial?`<button class="btn" id="trial-cancel">Вернуть пилоту прежний профиль</button>
        <button class="btn btn-primary" id="trial-commit" ${ready?'':'disabled'}>Применить на всех</button>`:
        history.length?'<button class="btn btn-primary" id="restore-profile">Вернуть настройки</button>':'');
    for(const action of ['commit','cancel'])opAction('trial-'+action,async()=>{
      await manage('profiles/'+id+'/'+action,{revision:active.revision,agent_id:trial.agent_id});
      await completed(action==='commit'?'Профиль сохранён для всех назначенных серверов':'Пилоту возвращён прежний профиль')
    });
    const select=document.getElementById('old-profile');
    if(select){
      const update=()=>{document.getElementById('return-diff').innerHTML=diffTable(compareProfiles(active,history.find(p=>p.revision===Number(select.value))),'Сейчас','После возврата')};
      select.onchange=update;update();
      opAction('restore-profile',async()=>{
        const result=await manage('profiles/'+id+'/rollback',{revision:active.revision,to:Number(select.value)});
        await completed('Возвращены настройки. Новая редакция №'+result.profile.revision)
      })
    }
  }catch(e){if(seq===generation)opError(e)}
}
