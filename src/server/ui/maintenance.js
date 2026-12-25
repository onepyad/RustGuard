// Maintenance is kept under settings. No backup paths or credentials are returned.
async function showAudit(before){
  const seq=operation('Журнал администратора','Получаем записи…');
  try{
    const {items}=await manage('audit'+(before?'?before='+before:''));
    if(generation!==seq)return;
    const translate={'auth/login':'Вход','auth/logout':'Выход','backups/daily':'Ежедневная копия','rollout/approved':'Пилот подтвердил защиту'};
    operation('Журнал администратора',`<p class="muted small">Показано последних записей · ${items.length}</p>
      ${items.map(i=>`<div class="op-row"><span><strong>${esc(i.actor)}</strong><small>${esc(fmtTime(i.at))}</small></span>
      <span>${esc(translate[i.action]||i.action)}<small>${esc(i.detail)}</small></span>
      <span class="badge badge-${i.status>=400?'red':'green'}">${i.status>=400?'Ошибка '+i.status:'Успешно'}</span></div>`).join('')}`,
      `${before?'<button class="btn" onclick="showAudit()">Последние записи</button>':''}${items.length===100?`<button class="btn" onclick="showAudit(${items.at(-1).id})">Раньше</button>`:''}`);
  }catch(e){if(seq===generation)opError(e)}
}
async function showBackups(){
  const seq=operation('Резервные копии','Загружаем список…');
  try{
    const {items}=await manage('backups');
    if(seq!==generation)return;
    const kind={manual:'Вручную',daily:'Ежедневная',before_restore:'Перед восстановлением'};
    operation('Резервные копии',`<p>Полные копии SQLite сохраняются на сервере. Центр проверяет целостность и хранит семь ежедневных копий. Ручные копии и снимки перед восстановлением сохраняются отдельно.</p>
    ${items.map((item,index)=>`<div class="op-row"><span><strong>${esc(fmtTime(item.created))}</strong><small>${esc(kind[item.kind])} · ${(item.bytes/1048576).toFixed(1)} МБ</small></span>
      <details><summary>SHA-256</summary><code>${esc(item.sha256)}</code></details>
      <button class="btn btn-sm" data-backup="${index}">Восстановить…</button></div>`).join('')||'<p class="muted">Проверенных копий пока нет.</p>'}`,
      '<button class="btn btn-primary" id="create-copy">Создать копию</button>');
    opRoot.querySelectorAll('[data-backup]').forEach(btn=>btn.onclick=()=>confirmRestore(items[Number(btn.dataset.backup)]));
    opAction('create-copy',async()=>{await manage('backups',{});await showBackups()})
  }catch(e){if(seq===generation)opError(e)}
}
function confirmRestore(item){
  operation('Вернуть настройки центра',`<p>Копия от <strong>${esc(fmtTime(item.created))}</strong></p>
  <p>Восстановятся профили, группы и назначения для сохранившихся подключений, ручные списки, внешние источники и параметры защиты. Серверы получат новые редакции при обмене.</p>
  <p>Пароли, токены, адреса уведомлений, журнал, действующие блокировки от агентов и продления центра сохранятся. Перед изменениями центр создаст ещё одну копию.</p>
  <div class="field"><label for="confirm-restore">Введите ВОССТАНОВИТЬ</label><input type="text" id="confirm-restore" autocomplete="off"></div>`,
  '<button class="btn" onclick="showBackups()">Назад</button><button class="btn btn-danger" id="restore-copy" disabled>Вернуть настройки</button>');
  const text=document.getElementById('confirm-restore'),btn=document.getElementById('restore-copy');
  text.oninput=()=>{btn.disabled=text.value!=='ВОССТАНОВИТЬ'};
  opAction('restore-copy',async()=>{
    text.readOnly=true;
    try{await manage('backups/'+item.id+'/restore',{confirm:text.value});await completed('Настройки восстановлены. Проверьте подтверждения серверов.')}
    finally{text.readOnly=false}
  });
}
function reviewFeed(id){
  const f=state.feeds.find(v=>v.id===id);
  if(!f?.review_token)return;
  operation('Проверить внешний список',`<h4>${esc(f.name)}</h4><div class="op-note">Действовало ${f.last_count} · получено ${f.review_count}</div>
    <p>Подтверждение заменит набор этого источника. Прочие основания блокировки сохранятся. Без подтверждения прежние записи действуют до своего срока.</p>`,
    '<button class="btn" onclick="opRoot.close()">Оставить прежний</button><button id="review-accept" class="btn btn-danger">Принять сокращение</button>');
  opAction('review-accept',async()=>{
    const result=await api('/api/v1/admin/feeds/'+id+'/approve',{method:'POST',body:JSON.stringify({token:f.review_token})});
    await completed('Список обновлён. Принято адресов и сетей · '+result.count)
  })
}
async function removeReason(id){
  const item=state.lists.items.find(i=>i.id===id);
  if(!item)return;
  const seq=operation('Удаление записи','Проверяем другие основания…');
  try{
    const {items}=await api('/api/v1/admin/lists/sources?ip='+encodeURIComponent(item.address));
    if(generation!==seq)return;
    const left=items.filter(i=>i.id!==id);
    operation(item.allow?'Удалить исключение?':'Снять это основание?',`<h4>${esc(item.address)} · ${esc(senderLabel(item))}</h4>
    <p>${item.allow?'После удаления исключения снова могут действовать запреты.':'Удалится только выбранная запись. Другие правила сохранятся.'}</p>
    ${left.length?`<strong>Другие основания · ${left.length}</strong>${left.map(i=>`<div class="op-row"><span>${esc(i.address)}</span>
      <span>${esc(senderLabel(i))} · ${esc(i.scope==='global'||i.scope.startsWith('@agent:')?'Все группы':i.scope)}
      <small>${i.expires?'До '+esc(fmtTime(i.expires)):'Бессрочно'}</small></span></div>`).join('')}`:'<p class="muted">Других совпадений в центре не найдено. На серверах могут быть локальные запреты.</p>'}
    ${item.source.startsWith('feed:')?'<p>Источник может вернуть запись при следующей загрузке.</p>':''}`,
    '<button class="btn" onclick="opRoot.close()">Отмена</button><button class="btn btn-danger" id="reason-delete">Удалить запись</button>');
    opAction('reason-delete',async()=>{
      await api('/api/v1/admin/lists/'+id,{method:'DELETE'});
      await completed('Запись удалена. Осталось оснований в центре · '+left.length)
    })
  }catch(e){if(seq===generation)opError(e)}
}
