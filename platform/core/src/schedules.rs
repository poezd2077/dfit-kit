//! Ограниченные повторения согласованного состава источников. Все разрешения по умолчанию выключены.
use super::*;
#[derive(Clone,Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct SchedulePolicy {revision:i64,enabled:bool,external_enabled:bool}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct SchedulePolicyIn {expected_revision:i64,enabled:bool,external_enabled:bool}
#[derive(Clone,sqlx::FromRow)]
pub(crate) struct Schedule {id:i64,owner_id:i64,kind:String,config:Value,interval_hours:i32,max_runs:i32,attempts:i32,enabled:bool,revision:i64,reason:Option<String>,expired:bool}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct ScheduleIn {kind:String,source_plan_id:Option<i64>,indicator_id:Option<i64>,interval_hours:i32,max_runs:i32,lifetime_days:i32,start_delay_minutes:i32}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct ScheduleToggleIn {expected_revision:i64,enabled:bool,#[serde(default)]accept_updated_sources:bool}
#[derive(Clone)]
pub(crate) struct ScheduledContext {schedule_id:i64,revision:i64,run_id:i64}
tokio::task_local! {static SCHEDULE_CONTEXT:ScheduledContext;}
fn schedule_columns()->&'static str{"id,owner_id,kind,config,interval_hours,max_runs,attempts,enabled,revision,reason,expires_at<=now() expired"}
async fn schedule(st:&AppState,id:i64)->Result<Schedule,ApiError>{sqlx::query_as(&format!("SELECT {} FROM schedules WHERE id=$1",schedule_columns())).bind(id).fetch_optional(&st.db).await?.ok_or_else(||ApiError::not_found("Расписание"))}
async fn schedule_policy(st:&AppState)->Result<SchedulePolicy,ApiError>{serde_json::from_str(&setting(&st.db,"schedules.policy").await?.ok_or_else(||ApiError::bad("Расписания не настроены"))?).map_err(|_|ApiError::bad("Неверная политика расписаний"))}
pub(crate) async fn response_value(response:Response)->Result<Value,ApiError>{let bytes=axum::body::to_bytes(response.into_body(),1024*1024).await.map_err(|_|ApiError::bad("Неверный ответ операции"))?;serde_json::from_slice(&bytes).map_err(|_|ApiError::bad("Неверный ответ операции"))}
async fn osint_schedule_template(st:&AppState,user:&AuthUser,xid:i64)->Result<Value,ApiError>{
 user.require_admin()?;user.require_permission("schedules.external")?;user.require_permission("osint.run")?;
 let row:Option<(i64,String,String,bool)>=sqlx::query_as(&format!("SELECT x.incident_id,x.type,x.value,(COALESCE(u.email,'') LIKE '%@tip-demo.test' OR COALESCE(array_to_string(i.tags,','),'') ~* '(^|,)(load[^,]*|нагруз[^,]*|synthetic[^,]*|demo)(,|$)' OR i.title ~* '^(нагруз|load.?test|synthetic|демо)' OR i.description ~* '^(синтетическ|нагрузочн|load.?test|demo)' OR i.merged_into IS NOT NULL) FROM indicators x JOIN incidents i ON i.id=x.incident_id JOIN users u ON u.id=i.created_by WHERE x.id=$1 AND {}",user.indicator_filter("x"))).bind(xid).fetch_optional(&st.db).await?;
 let(id,kind,value,demo)=row.ok_or_else(||ApiError::not_found("Индикатор"))?;if demo{return Err(ApiError::bad("Демо- и нагрузочные данные по расписанию не проверяются"));}
 if osint_target(&kind,&value).is_none(){return Err(ApiError::bad("Для этого индикатора расписание OSINT не поддерживается"));}
 Ok(json!({"indicator_id":xid,"incident_id":id,"type":kind,"value":value}))
}
async fn validate_schedule_config(st:&AppState,user:&AuthUser,s:&Schedule)->Result<(),ApiError>{
 user.require_permission("schedules.manage")?;if user.must_enroll_2fa{return Err(ApiError::forbidden());}
 let config=match s.kind.as_str(){"incident_agent"=>agent_schedule_template(st,user,s.config["source_plan_id"].as_i64().unwrap_or(0)).await?,"specialist_agent"=>specialist_schedule_template(st,user,s.config["source_plan_id"].as_i64().unwrap_or(0)).await?,"osint_mentions"=>osint_schedule_template(st,user,s.config["indicator_id"].as_i64().unwrap_or(0)).await?,_=>return Err(ApiError::bad("Операция по расписанию не разрешена"))};
 if config!=s.config{return Err(ApiError::new(StatusCode::CONFLICT,"schedule_source_changed","Состав или модель расписания изменились. Создайте новое расписание"));}Ok(())
}
fn schedule_owner(user:&AuthUser,s:&Schedule)->Result<(),ApiError>{user.require_permission("schedules.manage")?;if user.id!=s.owner_id{return Err(ApiError::not_found("Расписание"));}Ok(())}
async fn cancel_schedule_jobs(tx:&mut PgConnection,id:Option<i64>,external_only:bool)->Result<(),ApiError>{
 sqlx::query("UPDATE schedule_runs r SET status='cancelled',reason='stopped',job_id=COALESCE(job_id,(SELECT j.id FROM jobs j WHERE (j.payload->'schedule'->>'id')::bigint=r.schedule_id AND (j.payload->'schedule'->>'run_id')::bigint=r.id ORDER BY j.id DESC LIMIT 1)) WHERE status='claimed' AND ($1::bigint IS NULL OR schedule_id=$1) AND (NOT $2 OR EXISTS(SELECT 1 FROM schedules s WHERE s.id=r.schedule_id AND s.kind='osint_mentions'))").bind(id).bind(external_only).execute(&mut *tx).await?;
 sqlx::query("UPDATE jobs SET state=CASE WHEN state='queued' THEN 'cancelled' ELSE 'cancel_requested' END,finished_at=CASE WHEN state='queued' THEN now() ELSE finished_at END,budget_job=CASE WHEN state='queued' THEN false ELSE budget_job END,budget_tokens=CASE WHEN state='queued' THEN 0 ELSE budget_tokens END,budget_download=CASE WHEN state='queued' THEN 0 ELSE budget_download END,budget_embedding_chars=CASE WHEN state='queued' THEN 0 ELSE budget_embedding_chars END,budget_audio_seconds=CASE WHEN state='queued' THEN 0 ELSE budget_audio_seconds END WHERE payload ? 'schedule' AND state IN ('queued','running') AND ($1::bigint IS NULL OR (payload->'schedule'->>'id')::bigint=$1) AND (NOT $2 OR kind='osint_mentions')").bind(id).bind(external_only).execute(&mut *tx).await?;Ok(())
}
pub(crate) async fn get_schedule_policy(State(st):State<AppState>,user:AuthUser)->ApiResult{user.require_permission("schedules.manage")?;ok(json!({"success":true,"policy":schedule_policy(&st).await?,"limits":{"min_interval_hours":1,"max_interval_hours":168,"max_runs":100,"max_lifetime_days":90,"enabled_per_user":5}}))}
pub(crate) async fn set_schedule_policy(State(st):State<AppState>,user:AuthUser,ApiJson(input):ApiJson<SchedulePolicyIn>)->ApiResult{
 user.require_admin()?;let mut tx=st.db.begin().await?;sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;let actor=job_actor(&st,user.id).await?;actor.require_admin()?;if actor.must_enroll_2fa{return Err(ApiError::forbidden());}let raw:String=sqlx::query_scalar("SELECT value FROM settings WHERE key='schedules.policy' FOR UPDATE").fetch_one(&mut *tx).await?;let old:SchedulePolicy=serde_json::from_str(&raw).map_err(|_|ApiError::bad("Неверная политика"))?;
 if old.revision!=input.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"schedule_policy_conflict","Политика уже изменилась. Обновите страницу"));}
 if input.external_enabled&&!input.enabled{return Err(ApiError::bad("Сначала разрешите расписания"));}
 let p=SchedulePolicy{revision:old.revision+1,enabled:input.enabled,external_enabled:input.external_enabled};set_setting(&mut tx,"schedules.policy",&serde_json::to_string(&p).unwrap()).await?;
 if !p.enabled||!p.external_enabled{
  let external=p.enabled;sqlx::query("UPDATE schedules SET enabled=false,revision=revision+1,reason='policy_disabled',lease_until=NULL,active_run=NULL WHERE enabled AND (NOT $1 OR kind='osint_mentions')").bind(external).execute(&mut *tx).await?;cancel_schedule_jobs(&mut tx,None,external).await?;
 }
 audit(&mut tx,Some(user.id),"schedules.policy",&format!("Версия {}",p.revision)).await;tx.commit().await?;ok(json!({"success":true,"policy":p}))
}
pub(crate) async fn create_schedule(State(st):State<AppState>,user:AuthUser,ApiJson(input):ApiJson<ScheduleIn>)->ApiResult{
 user.require_permission("schedules.manage")?;
 if !(1..=168).contains(&input.interval_hours)||!(1..=100).contains(&input.max_runs)||!(1..=90).contains(&input.lifetime_days)||!(1..=10080).contains(&input.start_delay_minutes)||input.start_delay_minutes>=input.lifetime_days*1440{return Err(ApiError::bad("Интервал 1–168 часов, до 100 слотов, срок 1–90 дней, начало через 1 минуту–7 дней до окончания срока"));}
 let config=match input.kind.as_str(){"incident_agent"|"specialist_agent"=>{if input.indicator_id.is_some(){return Err(ApiError::bad("Выберите только план агента"));}let pid=input.source_plan_id.ok_or_else(||ApiError::bad("Выберите план агента"))?;if input.kind=="incident_agent"{agent_schedule_template(&st,&user,pid).await?}else{specialist_schedule_template(&st,&user,pid).await?}},"osint_mentions"=>{if input.source_plan_id.is_some(){return Err(ApiError::bad("Выберите только сохранённый индикатор"));}osint_schedule_template(&st,&user,input.indicator_id.ok_or_else(||ApiError::bad("Выберите сохранённый индикатор"))?).await?},_=>return Err(ApiError::bad("По расписанию доступны только агенты и OSINT сохранённого индикатора"))};
 if input.kind!="osint_mentions"{agent_model(&st,config["model"].as_str().unwrap(),config["model_digest"].as_str().unwrap()).await?;}
 let mut tx=st.db.begin().await?;sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE").bind(user.id).execute(&mut *tx).await?;
 let n:i64=sqlx::query_scalar("SELECT count(*) FROM schedules WHERE owner_id=$1").bind(user.id).fetch_one(&mut *tx).await?;if n>=100{return Err(ApiError::bad("Не более 100 сохранённых расписаний. Удалите ненужные"));}
 let id:i64=sqlx::query_scalar("INSERT INTO schedules(owner_id,kind,config,interval_hours,max_runs,next_run_at,expires_at) VALUES($1,$2,$3,$4,$5,now()+make_interval(mins=>$6),now()+make_interval(days=>$7)) RETURNING id").bind(user.id).bind(input.kind).bind(config).bind(input.interval_hours).bind(input.max_runs).bind(input.start_delay_minutes).bind(input.lifetime_days).fetch_one(&mut *tx).await?;
 audit(&mut tx,Some(user.id),"schedule.create",&format!("Расписание #{id}; выключено")).await;tx.commit().await?;ok(json!({"success":true,"schedule_id":id}))
}
async fn schedule_view(st:&AppState,user:&AuthUser,s:Schedule)->Result<Value,ApiError>{
 let visible=user.id==s.owner_id&&validate_schedule_config(st,user,&s).await.is_ok();
 let times:(String,String,String)=sqlx::query_as(&format!("SELECT {},{},{} FROM schedules WHERE id=$1",ts("next_run_at"),ts("expires_at"),ts("created_at"))).bind(s.id).fetch_one(&st.db).await?;
 Ok(json!({"id":s.id,"owner_id":s.owner_id,"kind":s.kind,"config":if visible{Some(s.config)}else{None},"sources_accessible":visible,"interval_hours":s.interval_hours,"max_runs":s.max_runs,"attempts":s.attempts,"enabled":s.enabled,"revision":s.revision,"reason":s.reason,"expired":s.expired,"next_run_at":times.0,"expires_at":times.1,"created_at":times.2}))
}
pub(crate) async fn list_schedules(State(st):State<AppState>,user:AuthUser)->ApiResult{
 user.require_permission("schedules.manage")?;let rows:Vec<Schedule>=sqlx::query_as(&format!("SELECT {} FROM schedules WHERE owner_id=$1 OR $2 ORDER BY id DESC LIMIT 100",schedule_columns())).bind(user.id).bind(user.role=="admin").fetch_all(&st.db).await?;let mut items=Vec::new();for s in rows{items.push(schedule_view(&st,&user,s).await?);}ok(json!({"success":true,"schedules":items}))
}
pub(crate) async fn get_schedule(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult{
 let s=schedule(&st,id).await?;user.require_permission("schedules.manage")?;if user.id!=s.owner_id&&user.role!="admin"{return Err(ApiError::not_found("Расписание"));}
 let runs:Vec<(i64,i32,String,Option<i64>,Option<String>,String,Option<String>)>=sqlx::query_as(&format!("SELECT r.id,r.ordinal,r.status,r.job_id,r.reason,{},j.state FROM schedule_runs r LEFT JOIN jobs j ON j.id=r.job_id WHERE r.schedule_id=$1 ORDER BY r.id DESC LIMIT 100",ts("r.created_at"))).bind(id).fetch_all(&st.db).await?;
 ok(json!({"success":true,"schedule":schedule_view(&st,&user,s).await?,"runs":runs.into_iter().map(|(id,ordinal,status,job_id,reason,at,job_state)|json!({"id":id,"ordinal":ordinal,"status":status,"job_id":job_id,"reason":reason,"created_at":at,"job_state":job_state})).collect::<Vec<_>>()}))
}
pub(crate) async fn toggle_schedule(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<ScheduleToggleIn>)->ApiResult{
 let s=schedule(&st,id).await?;user.require_permission("schedules.manage")?;if user.id!=s.owner_id&&(user.role!="admin"||input.enabled){return Err(ApiError::not_found("Расписание"));}
 if input.enabled{if s.enabled{return Err(ApiError::bad("Расписание уже включено"));}schedule_owner(&user,&s)?;if !input.accept_updated_sources{return Err(ApiError::bad("Подтвердите повторную обработку обновляемых сохранённых материалов в выбранном составе"));}if s.expired||s.attempts>=s.max_runs{return Err(ApiError::bad("Срок или число слотов исчерпаны. Создайте новое расписание"));}let p=schedule_policy(&st).await?;if !p.enabled||s.kind=="osint_mentions"&&!p.external_enabled{return Err(ApiError::bad("Администратор не разрешил этот вид расписаний"));}validate_schedule_config(&st,&user,&s).await?;if s.kind!="osint_mentions"{agent_model(&st,s.config["model"].as_str().unwrap(),s.config["model_digest"].as_str().unwrap()).await?;}}
 let mut tx=st.db.begin().await?;sqlx::query("SELECT id FROM users WHERE id=ANY($1) ORDER BY id FOR UPDATE").bind(vec![s.owner_id,user.id]).execute(&mut *tx).await?;let actor=job_actor(&st,user.id).await?;actor.require_permission("schedules.manage")?;if actor.must_enroll_2fa{return Err(ApiError::forbidden());}if actor.id!=s.owner_id{actor.require_admin()?;}
 let policy_raw:String=sqlx::query_scalar("SELECT value FROM settings WHERE key='schedules.policy' FOR SHARE").fetch_one(&mut *tx).await?;let policy:SchedulePolicy=serde_json::from_str(&policy_raw).map_err(|_|stopped_schedule())?;
 if input.enabled&&(!policy.enabled||s.kind=="osint_mentions"&&!policy.external_enabled){return Err(stopped_schedule());}
 let row:(i64,bool)=sqlx::query_as("SELECT revision,expires_at<=now() FROM schedules WHERE id=$1 FOR UPDATE").bind(id).fetch_one(&mut *tx).await?;if row.0!=input.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"schedule_conflict","Расписание уже изменилось. Обновите страницу"));}
 if input.enabled{let n:i64=sqlx::query_scalar("SELECT count(*) FROM schedules WHERE owner_id=$1 AND enabled AND id<>$2").bind(s.owner_id).bind(id).fetch_one(&mut *tx).await?;if n>=5{return Err(ApiError::bad("Не более пяти включённых расписаний на пользователя"));}let actor=job_actor(&st,user.id).await?;validate_schedule_config(&st,&actor,&s).await?;if row.1{return Err(ApiError::bad("Срок истёк"));}}
 sqlx::query("UPDATE schedules SET enabled=$2,revision=revision+1,reason=CASE WHEN $2 THEN NULL ELSE 'paused' END,lease_until=NULL,active_run=NULL,next_run_at=CASE WHEN $2 THEN greatest(next_run_at,now()+interval '1 minute') ELSE next_run_at END WHERE id=$1").bind(id).bind(input.enabled).execute(&mut *tx).await?;
 if !input.enabled{cancel_schedule_jobs(&mut tx,Some(id),false).await?;}
 audit(&mut tx,Some(user.id),if input.enabled{"schedule.enable"}else{"schedule.pause"},&format!("Расписание #{id}")).await;tx.commit().await?;ok(json!({"success":true}))
}
pub(crate) async fn delete_schedule(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult{
 let s=schedule(&st,id).await?;schedule_owner(&user,&s)?;let mut tx=st.db.begin().await?;sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;sqlx::query("SELECT id FROM schedules WHERE id=$1 FOR UPDATE").bind(id).execute(&mut *tx).await?;cancel_schedule_jobs(&mut tx,Some(id),false).await?;sqlx::query("DELETE FROM schedules WHERE id=$1").bind(id).execute(&mut *tx).await?;audit(&mut tx,Some(user.id),"schedule.delete",&format!("Расписание #{id}")).await;tx.commit().await?;ok(json!({"success":true}))
}

pub(crate) fn scheduled_payload(mut payload:Value)->Value{if let Ok(ctx)=SCHEDULE_CONTEXT.try_with(Clone::clone){payload["schedule"]=json!({"id":ctx.schedule_id,"revision":ctx.revision,"run_id":ctx.run_id});}payload}
pub(crate) fn scheduled_headers(headers:&HeaderMap)->HeaderMap{let mut headers=headers.clone();if let Ok(ctx)=SCHEDULE_CONTEXT.try_with(Clone::clone){headers.insert("idempotency-key",HeaderValue::from_str(&format!("schedule-{}-run-{}",ctx.schedule_id,ctx.run_id)).unwrap());}headers}
fn stopped_schedule()->ApiError{ApiError::new(StatusCode::CONFLICT,"schedule_stopped","Расписание остановлено, истекло или изменилось")}
pub(crate) async fn check_schedule_enqueue(tx:&mut PgConnection,user:&AuthUser,payload:&Value)->Result<(),ApiError>{
 let Some(ctx)=payload.get("schedule") else{return Ok(())};sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;user.require_permission("schedules.manage")?;if user.must_enroll_2fa{return Err(ApiError::forbidden());}
 let raw:String=sqlx::query_scalar("SELECT value FROM settings WHERE key='schedules.policy' FOR SHARE").fetch_one(&mut *tx).await?;let p:SchedulePolicy=serde_json::from_str(&raw).map_err(|_|stopped_schedule())?;
 let row:Option<(i64,String,Value,bool,i64,bool,Option<i64>)>=sqlx::query_as("SELECT owner_id,kind,config,enabled,revision,expires_at<=now(),active_run FROM schedules WHERE id=$1 FOR SHARE").bind(ctx["id"].as_i64().unwrap_or(0)).fetch_optional(&mut *tx).await?;
 let(owner,kind,config,enabled,revision,expired,active)=row.ok_or_else(stopped_schedule)?;
 if owner!=user.id||!p.enabled||!enabled||expired||ctx["revision"]!=revision||active!=ctx["run_id"].as_i64()||kind=="osint_mentions"&&!p.external_enabled{return Err(stopped_schedule());}
 if kind=="osint_mentions"{user.require_admin()?;user.require_permission("schedules.external")?;}else if payload["model_digest"]!=config["model_digest"]||payload["input"]["model"]!=config["model"]{return Err(ApiError::new(StatusCode::CONFLICT,"schedule_model_changed","Модель расписания изменилась"));}
 let claimed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM schedule_runs WHERE id=$1 AND schedule_id=$2 AND revision=$3 AND status='claimed')").bind(ctx["run_id"].as_i64().unwrap_or(0)).bind(ctx["id"].as_i64().unwrap_or(0)).bind(revision).fetch_one(&mut *tx).await?;if !claimed{return Err(stopped_schedule());}Ok(())
}
pub(crate) async fn authorize_scheduled_job(st:&AppState,user:&AuthUser,j:&Job)->Result<(),ApiError>{
 let Some(ctx)=j.payload.get("schedule") else{return Ok(())};
 if !["queued","running","cancel_requested"].contains(&j.state.as_str()){return Ok(())}
 user.require_permission("schedules.manage")?;
 let s=schedule(st,ctx["id"].as_i64().unwrap_or(0)).await?;let p=schedule_policy(st).await?;
 if user.id!=s.owner_id||!s.enabled||s.expired||ctx["revision"]!=s.revision||!p.enabled||s.kind=="osint_mentions"&&!p.external_enabled{return Err(stopped_schedule());}
 if s.kind=="osint_mentions"{user.require_admin()?;user.require_permission("schedules.external")?;let current=osint_schedule_template(st,user,s.config["indicator_id"].as_i64().unwrap_or(0)).await?;if current!=s.config{return Err(stopped_schedule());}}
 Ok(())
}
async fn dispatch_schedule(st:AppState,s:Schedule,ctx:ScheduledContext)->Result<i64,ApiError>{
 let user=job_actor(&st,s.owner_id).await?;validate_schedule_config(&st,&user,&s).await?;
 if s.kind!="osint_mentions"{agent_model(&st,s.config["model"].as_str().unwrap(),s.config["model_digest"].as_str().unwrap()).await?;}
 let result=SCHEDULE_CONTEXT.scope(ctx,async{
  match s.kind.as_str(){
   "incident_agent"=>dispatch_agent_schedule(st.clone(),user,&s.config).await,
   "specialist_agent"=>dispatch_specialist_schedule(st.clone(),user,&s.config).await,
   "osint_mentions"=>{let c=&s.config;let kind=c["type"].as_str().unwrap();let value=c["value"].as_str().unwrap();let(k,v)=osint_target(kind,value).ok_or_else(||ApiError::bad("Индикатор больше не поддерживается"))?;
    if service_url(&st,"osint-service").await.is_none(){return Err(ApiError::bad("OSINT Service недоступен"));}
    enqueue_job(&st,&user,"osint_mentions",c["incident_id"].as_i64(),json!({"input":{"type":kind,"value":value},"source_type":kind,"source_value":value,"target_type":k,"target_value":v}),0,0,&HeaderMap::new()).await
   },_=>Err(ApiError::bad("Операция расписания не разрешена"))
  }
 }).await?;
 response_value(result).await?["job_id"].as_i64().ok_or_else(||ApiError::bad("Не создано задание расписания"))
}
/// Один короткий проход: просроченные слоты не догоняются, потерянная отправка не повторяется.
pub async fn schedule_tick(st:&AppState)->Result<usize,ApiError>{
 let mut tx=st.db.begin().await?;if !sqlx::query_scalar::<_,bool>("SELECT pg_try_advisory_xact_lock(hashtext(current_schema()),73110423)").fetch_one(&mut *tx).await?{return Ok(0)}
 let raw:String=sqlx::query_scalar("SELECT value FROM settings WHERE key='schedules.policy' FOR SHARE").fetch_one(&mut *tx).await?;let policy:SchedulePolicy=serde_json::from_str(&raw).map_err(|_|ApiError::bad("Неверная политика расписаний"))?;
 let broken:Vec<i64>=sqlx::query_scalar("UPDATE schedules SET enabled=false,revision=revision+1,reason='interrupted',lease_until=NULL,active_run=NULL WHERE lease_until<now() RETURNING id").fetch_all(&mut *tx).await?;
 for id in broken{sqlx::query("UPDATE schedule_runs r SET status='interrupted',reason='interrupted',job_id=COALESCE(job_id,(SELECT j.id FROM jobs j WHERE (j.payload->'schedule'->>'id')::bigint=r.schedule_id AND (j.payload->'schedule'->>'run_id')::bigint=r.id ORDER BY j.id DESC LIMIT 1)) WHERE schedule_id=$1 AND status='claimed'").bind(id).execute(&mut *tx).await?;cancel_schedule_jobs(&mut tx,Some(id),false).await?;}
 let expired:Vec<i64>=sqlx::query_scalar("UPDATE schedules SET enabled=false,revision=revision+1,reason='expired',lease_until=NULL,active_run=NULL WHERE enabled AND expires_at<=now() RETURNING id").fetch_all(&mut *tx).await?;for id in expired{cancel_schedule_jobs(&mut tx,Some(id),false).await?;sqlx::query("UPDATE schedule_runs SET status='cancelled',reason='expired' WHERE schedule_id=$1 AND status='claimed'").bind(id).execute(&mut *tx).await?;}
 let failed:Vec<i64>=sqlx::query_scalar("UPDATE schedules s SET enabled=false,revision=revision+1,reason='previous_failed' WHERE enabled AND lease_until IS NULL AND EXISTS(SELECT 1 FROM schedule_runs r JOIN jobs j ON j.id=r.job_id WHERE r.schedule_id=s.id AND r.revision=s.revision AND r.id=(SELECT max(last.id) FROM schedule_runs last WHERE last.schedule_id=s.id AND last.job_id IS NOT NULL) AND j.state IN ('failed','cancelled','interrupted')) RETURNING s.id").fetch_all(&mut *tx).await?;for id in failed{cancel_schedule_jobs(&mut tx,Some(id),false).await?;}
 sqlx::query("UPDATE schedules s SET enabled=false,revision=revision+1,reason='completed' WHERE enabled AND attempts>=max_runs AND lease_until IS NULL AND NOT EXISTS(SELECT 1 FROM jobs j WHERE (j.payload->'schedule'->>'id')::bigint=s.id AND j.state IN ('queued','running','cancel_requested'))").execute(&mut *tx).await?;
 if !policy.enabled{tx.commit().await?;return Ok(0)}
 let rows:Vec<Schedule>=sqlx::query_as(&format!("SELECT {} FROM schedules WHERE enabled AND next_run_at<=now() AND lease_until IS NULL AND attempts<max_runs AND expires_at>now() ORDER BY next_run_at,id LIMIT 1 FOR UPDATE SKIP LOCKED",schedule_columns())).fetch_all(&mut *tx).await?;
 let mut claimed=Vec::new();for s in rows{
  if s.kind=="osint_mentions"&&!policy.external_enabled{sqlx::query("UPDATE schedules SET enabled=false,revision=revision+1,reason='policy_disabled' WHERE id=$1").bind(s.id).execute(&mut *tx).await?;continue;}
  let busy:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE (payload->'schedule'->>'id')::bigint=$1 AND state IN ('queued','running','cancel_requested'))").bind(s.id).fetch_one(&mut *tx).await?;
  let ordinal=s.attempts+1;let run_id:i64=sqlx::query_scalar("INSERT INTO schedule_runs(schedule_id,revision,ordinal,status,reason) VALUES($1,$2,$3,$4,$5) RETURNING id").bind(s.id).bind(s.revision).bind(ordinal).bind(if busy{"skipped"}else{"claimed"}).bind(if busy{Some("previous_running")}else{None}).fetch_one(&mut *tx).await?;
  sqlx::query("UPDATE schedules SET attempts=$2,next_run_at=now()+make_interval(hours=>interval_hours),lease_until=CASE WHEN $3 THEN NULL ELSE now()+interval '90 seconds' END,active_run=CASE WHEN $3 THEN NULL ELSE $4 END WHERE id=$1").bind(s.id).bind(ordinal).bind(busy).bind(run_id).execute(&mut *tx).await?;
  if !busy{let ctx=ScheduledContext{schedule_id:s.id,revision:s.revision,run_id};claimed.push((s,ctx));}
 }
 tx.commit().await?;let mut queued=0;
 for(s,ctx)in claimed{
  let outcome=tokio::time::timeout(Duration::from_secs(60),dispatch_schedule(st.clone(),s.clone(),ctx.clone())).await.unwrap_or_else(|_|Err(ApiError::new(StatusCode::GATEWAY_TIMEOUT,"schedule_dispatch_timeout","Не удалось подготовить запуск вовремя")));
  let mut tx=st.db.begin().await?;sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(s.owner_id).execute(&mut *tx).await?;
  match outcome{
   Ok(job_id)=>{sqlx::query("UPDATE schedule_runs SET status=CASE WHEN status='claimed' THEN 'queued' ELSE status END,job_id=$2 WHERE id=$1").bind(ctx.run_id).bind(job_id).execute(&mut *tx).await?;sqlx::query("UPDATE schedules SET lease_until=NULL,active_run=NULL,reason=NULL WHERE id=$1 AND revision=$2 AND active_run=$3").bind(s.id).bind(s.revision).bind(ctx.run_id).execute(&mut *tx).await?;queued+=1;},
   Err(e)=>{sqlx::query("UPDATE schedule_runs r SET status='failed',reason=$2,job_id=COALESCE(job_id,(SELECT j.id FROM jobs j WHERE (j.payload->'schedule'->>'id')::bigint=r.schedule_id AND (j.payload->'schedule'->>'run_id')::bigint=r.id ORDER BY j.id DESC LIMIT 1)) WHERE r.id=$1 AND status='claimed'").bind(ctx.run_id).bind(e.code).execute(&mut *tx).await?;sqlx::query("UPDATE schedules SET enabled=false,revision=revision+1,lease_until=NULL,active_run=NULL,reason=$2 WHERE id=$1 AND revision=$3 AND active_run=$4").bind(s.id).bind(e.code).bind(s.revision).bind(ctx.run_id).execute(&mut *tx).await?;cancel_schedule_jobs(&mut tx,Some(s.id),false).await?;}
  }
  audit(&mut tx,Some(s.owner_id),"schedule.dispatch",&format!("Расписание #{}; слот #{}",s.id,ctx.run_id)).await;tx.commit().await?;
 }
 Ok(queued)
}
pub async fn schedule_loop(st:AppState){loop{if schedule_tick(&st).await.is_err(){eprintln!("Не удалось обработать расписания");}tokio::time::sleep(Duration::from_secs(15)).await;}}
