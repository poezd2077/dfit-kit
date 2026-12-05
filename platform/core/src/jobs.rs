use super::*;
use axum::body::to_bytes;

const ACTIVE:&str="('queued','running','cancel_requested')";
const UTC_DAY:&str="(date_trunc('day',now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')";
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobLimits {
    revision:i64,max_running:i64,max_per_user:i64,max_queued:i64,max_user_queued:i64,
    daily_jobs:i64,daily_audio_seconds:i64,daily_embedding_chars:i64,daily_tokens:i64,daily_download_gib:i64,timeout_seconds:i64,history_days:i64,
}
async fn limits(st:&AppState)->Result<JobLimits,ApiError> {
    serde_json::from_str(&setting(&st.db,"jobs.policy").await?.ok_or_else(||ApiError::bad("Лимиты заданий не настроены"))?).map_err(|_|ApiError::bad("Неверные лимиты заданий"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobLimitsIn {expected_revision:i64,max_running:i64,max_per_user:i64,max_queued:i64,max_user_queued:i64,daily_jobs:i64,daily_audio_seconds:i64,daily_embedding_chars:i64,daily_tokens:i64,daily_download_gib:i64,timeout_seconds:i64,history_days:i64}
pub(crate) async fn get_job_limits(State(st):State<AppState>,user:AuthUser)->ApiResult {user.require_admin()?;ok(json!({"success":true,"limits":limits(&st).await?}))}
pub(crate) async fn set_job_limits(State(st):State<AppState>,user:AuthUser,ApiJson(v):ApiJson<JobLimitsIn>)->ApiResult {
    user.require_admin()?;
    if !(1..=2).contains(&v.max_running)||!(1..=v.max_running).contains(&v.max_per_user)||!(1..=2000).contains(&v.max_queued)||!(1..=100).contains(&v.max_user_queued)||!(1..=10000).contains(&v.daily_jobs)||!(300..=86400).contains(&v.daily_audio_seconds)||!(1000..=100000000).contains(&v.daily_embedding_chars)||!(512..=10000000).contains(&v.daily_tokens)||!(1..=500).contains(&v.daily_download_gib)||!(30..=7500).contains(&v.timeout_seconds)||!(1..=365).contains(&v.history_days){return Err(ApiError::bad("Проверьте диапазоны лимитов заданий"));}
    let mut tx=st.db.begin().await?;
    if !sqlx::query_scalar::<_,bool>("SELECT pg_try_advisory_xact_lock(hashtext(current_schema()),73110415)").fetch_one(&mut *tx).await?{return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS,"queue_busy","Очередь обновляется. Повторите запрос"));}
    let current=limits_conn(&mut tx).await?;if current.revision!=v.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"jobs_config_conflict","Лимиты уже изменились. Обновите страницу"));}
    let next=JobLimits{revision:current.revision+1,max_running:v.max_running,max_per_user:v.max_per_user,max_queued:v.max_queued,max_user_queued:v.max_user_queued,daily_jobs:v.daily_jobs,daily_audio_seconds:v.daily_audio_seconds,daily_embedding_chars:v.daily_embedding_chars,daily_tokens:v.daily_tokens,daily_download_gib:v.daily_download_gib,timeout_seconds:v.timeout_seconds,history_days:v.history_days};
    set_setting(&mut tx,"jobs.policy",&serde_json::to_string(&next).unwrap()).await?;
    audit(&mut tx,Some(user.id),"jobs.limits",&format!("Версия {}",next.revision)).await;tx.commit().await?;
    ok(json!({"success":true,"limits":next}))
}

#[derive(Clone,sqlx::FromRow)]
pub(crate) struct Job {
    pub(crate) id:i64,pub(crate) owner_id:i64,pub(crate) kind:String,pub(crate) incident_id:Option<i64>,pub(crate) payload:Value,
    pub(crate) state:String,pub(crate) progress:Value,pub(crate) result:Option<Value>,error_status:Option<i32>,error_code:Option<String>,pub(crate) error_message:Option<String>,
    budget_tokens:i64,budget_download:i64,resource_group:String,
}
fn columns()->&'static str {"id,owner_id,kind,incident_id,payload,state,progress,result,error_status,error_code,error_message,budget_tokens,budget_download,resource_group"}
pub(crate) async fn job(st:&AppState,id:i64)->Result<Job,ApiError>{sqlx::query_as(&format!("SELECT {} FROM jobs WHERE id=$1",columns())).bind(id).fetch_optional(&st.db).await?.ok_or_else(||ApiError::not_found("Задание"))}
fn required(kind:&str)->&'static str {match kind{"assistant_chat"=>"assistant.use","specialist_agent"=>"specialists.use","incident_agent"=>"agent.use","model_evaluate"=>"ai.evaluate","audio_transcribe"=>"audio.use","image_index"|"image_search"=>"images.compare","semantic_index"|"semantic_search"=>"semantic.use","complaint_analysis"=>"ai.use","model_action"=>"ai.manage",_=>"osint.run"}}
async fn authorize(st:&AppState,user:&AuthUser,j:&Job)->Result<(),ApiError>{
    user.require_permission(required(&j.kind))?;user.require_permission("jobs.view")?;
    if user.must_enroll_2fa{return Err(ApiError::forbidden());}
    authorize_scheduled_job(st,user,j).await?;
    if j.kind=="assistant_chat"{authorize_assistant_job(st,user,j).await?;}
    if j.kind=="audio_transcribe"{validate_audio_job(st,user,j).await?;}
    if j.kind.starts_with("image_"){validate_image_job(st,user,j).await?;}
    if j.kind=="model_evaluate"{user.require_admin()?;}
    if j.kind=="specialist_agent"{authorize_specialist_job(st,user,j).await?;}
    if j.kind=="incident_agent"{authorize_agent_job(st,user,j).await?;}
    if !["model_action","model_evaluate","specialist_agent","assistant_chat"].contains(&j.kind.as_str()) {
        let id=j.incident_id.ok_or_else(||ApiError::not_found("Инцидент"))?;user.check_incident(st,id).await?;
        if j.kind.starts_with("osint_") {
            let kind=j.payload["source_type"].as_str().unwrap_or("");let value=j.payload["source_value"].as_str().unwrap_or("");
            let present:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM indicators WHERE incident_id=$1 AND type=$2 AND value=$3)").bind(id).bind(kind).bind(value).fetch_one(&st.db).await?;
            if !present{return Err(ApiError::not_found("Индикатор"));}
            let demo:bool=sqlx::query_scalar("SELECT COALESCE(u.email,'') LIKE '%@tip-demo.test' OR COALESCE(array_to_string(i.tags,','),'') ~* '(^|,)(load[^,]*|нагруз[^,]*|synthetic[^,]*|demo)(,|$)' OR i.title ~* '^(нагруз|load.?test|synthetic|демо)' FROM incidents i JOIN users u ON u.id=i.created_by WHERE i.id=$1").bind(id).fetch_one(&st.db).await?;
            if demo{return Err(ApiError::bad("Демо- и нагрузочные индикаторы во внешние источники не отправляются"));}
        }
    }
    Ok(())
}
fn visibility(user:&AuthUser)->String {
    let kinds:[&str;13]=["assistant_chat","specialist_agent","incident_agent","model_evaluate","audio_transcribe","image_index","image_search","complaint_analysis","osint_mentions","osint_username","model_action","semantic_index","semantic_search"];
    let allowed:Vec<String>=kinds.into_iter().filter(|k|user.can(required(k))).map(|k|format!("'{k}'")).collect();
    if allowed.is_empty(){return "FALSE".into();}
    format!("j.kind IN ({}) AND (j.kind IN ('model_action','model_evaluate') OR (j.kind='assistant_chat' AND j.owner_id={assistant_owner}) OR (j.kind='specialist_agent' AND {specialist}) OR EXISTS(SELECT 1 FROM incidents i WHERE i.id=j.incident_id AND {}))",allowed.join(","),user.incident_filter("i"),specialist=specialist_visibility(user),assistant_owner=user.id)
}
async fn metadata(st:&AppState,j:&Job,include_result:bool)->Result<Value,ApiError>{
    let times:(String,Option<String>,Option<String>,Option<String>)=sqlx::query_as(&format!("SELECT {},{},{},{} FROM jobs WHERE id=$1",ts("created_at"),ts("started_at"),ts("finished_at"),ts("resource_until"))).bind(j.id).fetch_one(&st.db).await?;
    Ok(json!({"id":j.id,"owner_id":j.owner_id,"kind":j.kind,"incident_id":j.incident_id,"state":j.state,"progress":j.progress,
        "thread_id":j.payload["thread_id"],"schedule_id":j.payload["schedule"]["id"],"schedule_run_id":j.payload["schedule"]["run_id"],"topic":j.payload["input"]["topic"],"plan_id":j.payload["input"]["plan_id"],"task":j.payload["input"]["task"],"evidence_id":j.payload["input"]["eid"],"action":j.payload["input"]["action"],"model":j.payload["input"]["model"],"indicator_type":j.payload["source_type"],"indicator_value":j.payload["source_value"],
        "result":if include_result{j.result.clone()}else{None},"error":j.error_code.as_ref().map(|code|json!({"status":j.error_status,"code":code,"message":j.error_message})),
        "budget_tokens":j.budget_tokens,"budget_download":j.budget_download,"created_at":times.0,"started_at":times.1,"finished_at":times.2,"resource_until":times.3}))
}
#[derive(Deserialize)]
pub(crate) struct JobsQuery {kind:Option<String>,incident_id:Option<i64>,plan_id:Option<i64>,before:Option<i64>,mine:Option<bool>}
async fn usage(st:&AppState,id:i64)->Result<Value,ApiError>{
    let row:(i64,i64,i64,i64,i64)=sqlx::query_as(&format!("SELECT count(*) FILTER(WHERE budget_job),COALESCE(sum(budget_tokens),0)::bigint,COALESCE(sum(budget_download),0)::bigint,COALESCE(sum(budget_embedding_chars),0)::bigint,COALESCE(sum(budget_audio_seconds),0)::bigint FROM jobs WHERE owner_id=$1 AND created_at>={UTC_DAY}")).bind(id).fetch_one(&st.db).await?;
    Ok(json!({"jobs":row.0,"tokens":row.1,"audio_seconds":row.4,"embedding_chars":row.3,"download_bytes":row.2,"day_utc":sqlx::query_scalar::<_,String>("SELECT to_char(now() AT TIME ZONE 'UTC','YYYY-MM-DD')").fetch_one(&st.db).await?}))
}
pub(crate) async fn list_jobs(State(st):State<AppState>,user:AuthUser,Query(q):Query<JobsQuery>)->ApiResult {
    user.require_permission("jobs.view")?;
    let owner=if user.role=="admin" && q.mine!=Some(true){None}else{Some(user.id)};
    let rows:Vec<Job>=sqlx::query_as(&format!("SELECT {} FROM jobs j WHERE ($1::bigint IS NULL OR j.owner_id=$1) AND ($2::text IS NULL OR j.kind=$2) AND ($3::bigint IS NULL OR j.incident_id=$3) AND ($4::bigint IS NULL OR j.id<$4) AND ($5::bigint IS NULL OR (j.payload->'input'->>'plan_id')::bigint=$5) AND {} ORDER BY j.id DESC LIMIT 51",columns(),visibility(&user)))
        .bind(owner).bind(q.kind).bind(q.incident_id).bind(q.before).bind(q.plan_id).fetch_all(&st.db).await?;
    let next=if rows.len()>50{Some(rows[49].id)}else{None};let mut items=Vec::new();
    for j in rows.into_iter().take(50){items.push(metadata(&st,&j,false).await?);}
    ok(json!({"success":true,"jobs":items,"next_before":next,"usage":usage(&st,user.id).await?,"limits":limits(&st).await?}))
}
pub(crate) async fn get_job(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult {
    user.require_permission("jobs.view")?;let j=job(&st,id).await?;
    if j.owner_id!=user.id && user.role!="admin" {return Err(ApiError::not_found("Задание"));}
    authorize(&st,&user,&j).await.map_err(|_|ApiError::not_found("Задание"))?;
    let mut value=metadata(&st,&j,true).await?;
    if j.kind=="specialist_agent"{value["result"]=specialist_job_result(&st,&user,&j).await?;}
    if j.kind=="incident_agent"{value["result"]=agent_job_result(&st,&user,&j).await?;}
    if j.kind=="audio_transcribe"{value["result"]=audio_job_result(&st,&user,&j).await?;}
    if j.kind.starts_with("image_"){value["result"]=image_job_result(&st,&user,&j).await?;}
    if j.kind.starts_with("semantic_"){value["result"]=semantic_job_result(&st,&user,&j).await?;}
    ok(json!({"success":true,"job":value}))
}
pub(crate) async fn cancel_job(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult {
    user.require_permission("jobs.cancel")?;let mut tx=st.db.begin().await?;
    let row:Option<(i64,String)>=sqlx::query_as("SELECT owner_id,state FROM jobs WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let(owner,state)=row.ok_or_else(||ApiError::not_found("Задание"))?;
    if owner!=user.id && user.role!="admin"{return Err(ApiError::not_found("Задание"));}
    if state=="queued"{sqlx::query("UPDATE jobs SET state='cancelled',finished_at=now(),budget_job=false,budget_tokens=0,budget_download=0,budget_embedding_chars=0,budget_audio_seconds=0 WHERE id=$1").bind(id).execute(&mut *tx).await?;}
    else if state=="running" {sqlx::query("UPDATE jobs SET state='cancel_requested' WHERE id=$1").bind(id).execute(&mut *tx).await?;}
    audit(&mut tx,Some(user.id),"job.cancel",&format!("Задание #{id}")).await;tx.commit().await?;
    ok(json!({"success":true}))
}

async fn enqueue_job_budget(st:&AppState,user:&AuthUser,kind:&str,incident:Option<i64>,payload:Value,tokens:i64,download:i64,headers:&HeaderMap,embedding_chars:i64,audio_seconds:i64)->ApiResult {
    let payload=scheduled_payload(payload);let owned_headers=scheduled_headers(headers);let headers=&owned_headers;
    user.require_permission(required(kind))?;user.require_permission("jobs.view")?;
    let key=headers.get("idempotency-key").map(|v|v.to_str().map_err(|_|ApiError::bad("Некорректный Idempotency-Key"))).transpose()?;
    if key.is_some_and(|s|s.is_empty()||s.len()>128||!s.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b))){return Err(ApiError::bad("Некорректный Idempotency-Key"));}
    let dedup=sha256_hex(&format!("{kind}:{incident:?}:{payload}"));
    let mut tx=st.db.begin().await?;if !sqlx::query_scalar::<_,bool>("SELECT pg_try_advisory_xact_lock(hashtext(current_schema()),73110415)").fetch_one(&mut *tx).await?{return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS,"queue_busy","Очередь обновляется. Повторите запрос"));}
    check_schedule_enqueue(&mut tx,user,&payload).await?;
    if let Some(key)=key {
        let previous:Option<(i64,String)>=sqlx::query_as("SELECT job_id,dedup_key FROM job_requests WHERE owner_id=$1 AND request_key=$2").bind(user.id).bind(key).fetch_optional(&mut *tx).await?;
        if let Some((id,previous))=previous{
            if previous!=dedup{return Err(ApiError::new(StatusCode::CONFLICT,"idempotency_conflict","Этот ключ уже использован для другого запроса"));}
            tx.commit().await?;return accepted_job(st,id).await;
        }
    }
    let existing:Option<i64>=sqlx::query_scalar(&format!("SELECT id FROM jobs WHERE owner_id=$1 AND dedup_key=$2 AND state IN {ACTIVE} ORDER BY id DESC LIMIT 1"))
        .bind(user.id).bind(&dedup).fetch_optional(&mut *tx).await?;
    if let Some(id)=existing {
        if let Some(key)=key{sqlx::query("INSERT INTO job_requests(owner_id,request_key,dedup_key,job_id) VALUES($1,$2,$3,$4)").bind(user.id).bind(key).bind(&dedup).bind(id).execute(&mut *tx).await?;}
        tx.commit().await?;return accepted_job(st,id).await;
    }
    if kind=="assistant_chat" {
        let occupied:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='assistant_chat' AND owner_id=$1 AND payload->'thread_id'=$2 AND state IN ('queued','running','cancel_requested'))").bind(user.id).bind(&payload["thread_id"]).fetch_one(&mut *tx).await?;
        if occupied{return Err(ApiError::new(StatusCode::CONFLICT,"assistant_busy","Дождитесь ответа или отмените задание"));}
    }
    let limits=limits_conn(&mut tx).await?;let used=usage_conn(&mut tx,user.id).await?;
    let queued:(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE owner_id=$1) FROM jobs WHERE state='queued'").bind(user.id).fetch_one(&mut *tx).await?;
    if queued.0>=limits.max_queued||queued.1>=limits.max_user_queued{return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS,"queue_full","Очередь заданий заполнена"));}
    if used["audio_seconds"].as_i64().unwrap_or(0)+audio_seconds>limits.daily_audio_seconds||used["embedding_chars"].as_i64().unwrap_or(0)+embedding_chars>limits.daily_embedding_chars||used["jobs"].as_i64().unwrap_or(0)>=limits.daily_jobs||used["tokens"].as_i64().unwrap_or(0)+tokens>limits.daily_tokens||used["download_bytes"].as_i64().unwrap_or(0)+download>limits.daily_download_gib*1024*1024*1024{return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS,"job_budget","Суточный бюджет заданий исчерпан"));}
    let group=if kind=="audio_transcribe"{"audio"}else if kind.starts_with("image_"){"ocr"}else if kind.starts_with("osint_"){"osint"}else{"llm"};
    let id:i64=sqlx::query_scalar("INSERT INTO jobs(owner_id,kind,incident_id,payload,dedup_key,budget_tokens,budget_download,resource_group,budget_embedding_chars,budget_audio_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id")
        .bind(user.id).bind(kind).bind(incident).bind(payload).bind(&dedup).bind(tokens).bind(download).bind(group).bind(embedding_chars).bind(audio_seconds).fetch_one(&mut *tx).await?;
    if let Some(key)=key{sqlx::query("INSERT INTO job_requests(owner_id,request_key,dedup_key,job_id) VALUES($1,$2,$3,$4)").bind(user.id).bind(key).bind(&dedup).bind(id).execute(&mut *tx).await?;}
    audit(&mut tx,Some(user.id),"job.enqueue",&format!("Задание #{id}; тип {kind}")).await;tx.commit().await?;
    accepted_job(st,id).await
}

async fn limits_conn(c:&mut PgConnection)->Result<JobLimits,ApiError>{
    let raw:String=sqlx::query_scalar("SELECT value FROM settings WHERE key='jobs.policy'").fetch_one(c).await?;
    serde_json::from_str(&raw).map_err(|_|ApiError::bad("Неверные лимиты заданий"))
}
async fn usage_conn(c:&mut PgConnection,id:i64)->Result<Value,ApiError>{
    let row:(i64,i64,i64,i64,i64)=sqlx::query_as(&format!("SELECT count(*) FILTER(WHERE budget_job),COALESCE(sum(budget_tokens),0)::bigint,COALESCE(sum(budget_download),0)::bigint,COALESCE(sum(budget_embedding_chars),0)::bigint,COALESCE(sum(budget_audio_seconds),0)::bigint FROM jobs WHERE owner_id=$1 AND created_at>={UTC_DAY}")).bind(id).fetch_one(c).await?;
    Ok(json!({"jobs":row.0,"tokens":row.1,"audio_seconds":row.4,"embedding_chars":row.3,"download_bytes":row.2}))
}
pub(crate) async fn job_actor(st:&AppState,id:i64)->Result<AuthUser,ApiError>{
    let row:Option<(String,String,Option<String>,bool,i64,sqlx::types::Json<BTreeMap<String,bool>>,Option<Vec<String>>,Option<String>,Option<String>,Option<i64>)>=sqlx::query_as(
        "SELECT u.username,u.role,u.email,u.totp_enabled,u.permissions_revision,COALESCE(p.overrides,'{}'::jsonb),r.permissions,p.incident_scope,p.request_scope,u.department_id FROM users u LEFT JOIN user_permission_settings p ON p.user_id=u.id LEFT JOIN custom_roles r ON r.id=u.custom_role_id WHERE u.id=$1")
        .bind(id).fetch_optional(&st.db).await?;
    let(username,role,email,totp_enabled,permissions_revision,sqlx::types::Json(overrides),custom,inc,req,department_id)=row.ok_or_else(ApiError::unauthorized)?;
    let incident_scope=if role=="admin"{RecordScope::All}else{RecordScope::parse(inc.as_deref(),RecordScope::All)?};
    let request_scope=if role=="admin"{RecordScope::All}else if role=="user"{RecordScope::Own}else{RecordScope::parse(req.as_deref(),RecordScope::All)?};
    let mut permissions=effective_permissions_with_role(&role,&overrides,custom.as_deref());limit_scope_permissions(&mut permissions,incident_scope,request_scope);
    let must_enroll_2fa=st.require_2fa && (role=="admin"||role=="investigator") && !totp_enabled;
    Ok(AuthUser{id,username,role,email,totp_enabled,permissions_revision,permissions,incident_scope,request_scope,department_id,must_enroll_2fa,custom_role:None,token_hash:String::new()})
}
tokio::task_local! {static JOB_CONTEXT:(i64,String);}
pub(crate) fn current_job_id()->Option<i64>{JOB_CONTEXT.try_with(|v|v.0).ok()}
// Блокировка записи задания и исходного инцидента удерживается только при сохранении.
// Отмена и изменение прав получают блокировки после завершения этой короткой секции.
pub(crate) async fn job_guard(st:&AppState)->Result<Option<sqlx::Transaction<'static,sqlx::Postgres>>,ApiError>{
    let Some((id,lease))=JOB_CONTEXT.try_with(Clone::clone).ok() else{return Ok(None)};
    let j=job(st,id).await?;
    let mut tx=st.db.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(j.owner_id).execute(&mut *tx).await?;
    if j.kind=="assistant_chat"{lock_assistant_sources(&mut tx,&j).await?;}
    if j.kind=="specialist_agent"{lock_specialist_sources(&mut tx,&j).await?;}
    if let Some(id)=j.incident_id {sqlx::query("SELECT id FROM incidents WHERE id=$1 FOR SHARE").bind(id).execute(&mut *tx).await?;}
    if j.kind.starts_with("osint_") {sqlx::query("SELECT id FROM indicators WHERE incident_id=$1 AND type=$2 AND value=$3 FOR SHARE").bind(j.incident_id).bind(j.payload["source_type"].as_str().unwrap_or("")).bind(j.payload["source_value"].as_str().unwrap_or("")).execute(&mut *tx).await?;}
    let state:Option<String>=sqlx::query_scalar("SELECT state FROM jobs WHERE id=$1 AND lease_owner=$2 AND lease_until>now() FOR UPDATE").bind(id).bind(lease).fetch_optional(&mut *tx).await?;
    if state.as_deref()!=Some("running"){return Err(ApiError::new(StatusCode::CONFLICT,"job_stopped","Задание остановлено"));}
    let user=job_actor(st,j.owner_id).await?;authorize(st,&user,&j).await?;validate_source(st,&j).await?;
    Ok(Some(tx))
}
async fn validate_source(st:&AppState,j:&Job)->Result<(),ApiError>{
    if j.kind=="specialist_agent"{validate_specialist_job(st,j).await?;}
    if j.kind=="incident_agent"{validate_agent_job(st,j).await?;}
    if j.kind=="model_evaluate"{validate_evaluation_job(st,j).await?;}
    if j.kind.starts_with("semantic_"){validate_semantic_job(st,j).await?;}
    if j.kind=="complaint_analysis"{
        let source:Option<(String,String)>=sqlx::query_as("SELECT title,description FROM incidents WHERE id=$1").bind(j.incident_id).fetch_optional(&st.db).await?;
        let(t,d)=source.ok_or_else(||ApiError::not_found("Инцидент"))?;
        let model=setting(&st.db,"ai.model").await?.unwrap_or_default();
        if j.payload["source_hash"]!=sha256_hex(&format!("{t}\n{d}")) || j.payload["model"]!=model {return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Текст жалобы или выбранная модель изменились. Запустите новое задание"));}
    }
    Ok(())
}
pub(crate) async fn job_service_call(st:&AppState,name:&str,path:&str,body:&Value,timeout:Duration)->Result<Value,ApiError>{
    job_service_call_phase(st,name,path,body,timeout,None).await
}
pub(crate) async fn job_service_call_phase(st:&AppState,name:&str,path:&str,body:&Value,timeout:Duration,phase:Option<&str>)->Result<Value,ApiError>{
    let base=service_url(st,name).await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"service_unavailable","Сервис недоступен"))?;
    let health=st.http.get(format!("{base}/api/v1/health")).send().await.ok();
    let supports=if let Some(r)=health {r.json::<Value>().await.unwrap_or(Value::Null)["jobs_supported"]==true}else{false};
    let id=current_job_id();
    let operation_id=if let Some(phase)=phase{if !["assistant-plan","assistant-answer"].contains(&phase){return Err(ApiError::bad("Неверная фаза"));}format!("tip-job-{}-{phase}",id.unwrap_or(0))}else{format!("tip-job-{}",id.unwrap_or(0))};
    let (endpoint,payload)=if supports && id.is_some(){
        ("/jobs/execute",if name=="llm-service"{json!({"id":operation_id,"body":body,"operation":match path{"/evaluation/generate"=>"evaluate","/evaluation/embed"=>"evaluate_embed","/embed"=>"embed",_=>"generate"}})}else{json!({"id":operation_id,"path":format!("/api/v1{path}"),"body":body})})
    }else{(path,body.clone())};
    // Для автоматического задания ещё раз проверяем остановку после health, перед отправкой.
    if let Some(id)=id{let current=job(st,id).await?;if current.payload.get("schedule").is_some(){if current.state!="running"{return Err(ApiError::new(StatusCode::CONFLICT,"schedule_stopped","Задание расписания остановлено"));}let actor=job_actor(st,current.owner_id).await?;authorize_scheduled_job(st,&actor,&current).await?;}}
    if id.is_some()&&phase.is_some(){drop(job_guard(st).await?);}
    service_accepts(st,name).await?;
    let started=Instant::now();
    let sent=st.http.post(format!("{base}/api/v1{endpoint}")).header("x-service-token",st.service_token.as_str()).timeout(timeout).json(&payload).send().await;
    service_event(st,name,if sent.as_ref().is_ok_and(|r|r.status().is_success()){"job.ok"}else{"job.failed"},sent.as_ref().ok().map(|r|r.status().as_u16() as i32),Some(started.elapsed().as_millis() as i64)).await;
    let response=sent.map_err(|error|ApiError::new(if error.is_timeout(){StatusCode::GATEWAY_TIMEOUT}else{StatusCode::SERVICE_UNAVAILABLE},if error.is_timeout(){"service_timeout"}else{"service_unavailable"},"Сервис не ответил вовремя"))?;
    let status=response.status();let value:Value=response.json().await.map_err(|_|ApiError::new(StatusCode::BAD_GATEWAY,"service_response","Неверный ответ сервиса"))?;
    if !status.is_success() || value["success"]!=true{return Err(ApiError::new(status,"service_failed",value["error"]["message"].as_str().unwrap_or("Сервис не выполнил задание")));}
    Ok(value)
}
async fn stop_provider(st:&AppState,j:&Job)->bool{
    let name=if j.resource_group=="audio"{"ocr-service"}else if j.resource_group=="ocr"{"ocr-service"}else if j.resource_group=="osint"{"osint-service"}else{"llm-service"};
    let Some(base)=sqlx::query_scalar::<_,String>("SELECT url FROM services WHERE name=$1").bind(name).fetch_optional(&st.db).await.ok().flatten() else{return false};
    if j.kind=="assistant_chat"{
      let mut stopped=true;for suffix in ["","-assistant-plan","-assistant-answer"]{
        let result=st.http.post(format!("{base}/api/v1/jobs/cancel")).header("x-service-token",st.service_token.as_str()).timeout(Duration::from_secs(3)).json(&json!({"id":format!("tip-job-{}{suffix}",j.id)})).send().await;
        stopped &= result.is_ok_and(|r|r.status()==StatusCode::OK);
      }return stopped;
    }
    let(path,body)=if j.kind=="audio_transcribe"{("audio/cancel",json!({"id":format!("tip-job-{}",j.id)}))}else if j.kind=="model_action"{("models/cancel",json!({"operation_id":format!("tip-job-{}",j.id)}))}else{("jobs/cancel",json!({"id":format!("tip-job-{}",j.id)}))};
    st.http.post(format!("{base}/api/v1/{path}")).header("x-service-token",st.service_token.as_str()).timeout(Duration::from_secs(5)).json(&body).send().await.is_ok_and(|r|r.status()==StatusCode::OK)
}
async fn execute(st:AppState,j:Job)->ApiResult{
    let user=job_actor(&st,j.owner_id).await?;authorize(&st,&user,&j).await?;validate_source(&st,&j).await?;
    let input=j.payload["input"].clone();
    match j.kind.as_str(){
        "assistant_chat"=>execute_assistant(st,user,j).await,
        "specialist_agent"=>execute_specialist(st,user,j).await,
        "incident_agent"=>execute_agent(st,user,j).await,
        "model_evaluate"=>execute_evaluation(st,user,j).await,
        "audio_transcribe"=>execute_audio(st,user,j).await,
        "image_index"|"image_search"=>execute_images(st,user,j).await,
        "semantic_index"|"semantic_search"=>execute_semantic(st,user,j).await,
        "complaint_analysis"=>analyze_complaint_now(State(st),user,Path(j.incident_id.unwrap()),HeaderMap::new(),ApiJson(serde_json::from_value(input).map_err(|_|ApiError::bad("Неверное задание"))?)).await,
        "osint_mentions"=>osint_check_now(State(st),user,HeaderMap::new(),ApiJson(serde_json::from_value(input).map_err(|_|ApiError::bad("Неверное задание"))?)).await,
        "osint_username"=>username_check_now(State(st),user,HeaderMap::new(),ApiJson(serde_json::from_value(input).map_err(|_|ApiError::bad("Неверное задание"))?)).await,
        "model_action"=>{
            let result=start_model_action_now(State(st.clone()),user,HeaderMap::new(),ApiJson(serde_json::from_value(input).map_err(|_|ApiError::bad("Неверное задание"))?)).await?;
            let body=to_bytes(result.into_body(),1024*1024).await.map_err(|_|ApiError::bad("Неверный ответ"))?;
            let result:Value=serde_json::from_slice(&body).map_err(|_|ApiError::bad("Неверный ответ"))?;
            let provider=result["job"]["id"].as_str().ok_or_else(||ApiError::bad("Нет номера операции"))?.to_string();
            loop{
                let snapshot=model_management_call(&st,None).await?;
                let operation=snapshot["jobs"].as_array().and_then(|rows|rows.iter().find(|r|r["id"]==provider)).ok_or_else(||ApiError::new(StatusCode::CONFLICT,"job_interrupted","Сервис потерял операцию после перезапуска"))?;
                sqlx::query("UPDATE jobs SET progress=$2 WHERE id=$1 AND state='running'").bind(j.id).bind(operation).execute(&st.db).await?;
                match operation["state"].as_str() {
                    Some("succeeded") => return ok(json!({"success":true,"operation":operation})),
                    Some("failed" | "cancelled") => {
                        let message = operation["error"]["message"].as_str()
                            .unwrap_or("Операция с моделью завершилась ошибкой или была отменена");
                        return Err(ApiError::new(StatusCode::BAD_GATEWAY, "model_operation", message));
                    }
                    _ => {}
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        },
        _=>Err(ApiError::bad("Неизвестное задание")),
    }
}
async fn run_job(st:AppState,j:Job,lease:String,seconds:u64){
    let future=JOB_CONTEXT.scope((j.id,lease.clone()),execute(st.clone(),j.clone()));tokio::pin!(future);
    let deadline=tokio::time::sleep(Duration::from_secs(seconds));tokio::pin!(deadline);
    let mut poll=tokio::time::interval(Duration::from_secs(1));
    let outcome:Result<Value,ApiError>=loop{tokio::select!{
        result=&mut future=>{break match result {Ok(r)=>match to_bytes(r.into_body(),1024*1024).await {Ok(bytes)=>serde_json::from_slice(&bytes).map_err(|_|ApiError::bad("Неверный ответ задания")),Err(_)=>Err(ApiError::bad("Ответ задания слишком большой"))},Err(e)=>Err(e)};},
        _=&mut deadline=>{break Err(ApiError::new(StatusCode::GATEWAY_TIMEOUT,"job_timeout","Превышено время выполнения задания"));},
        _=poll.tick()=>{
            let alive=sqlx::query_scalar::<_,String>("UPDATE jobs SET lease_until=now()+interval '30 seconds' WHERE id=$1 AND lease_owner=$2 AND lease_until>now() RETURNING state").bind(j.id).bind(&lease).fetch_optional(&st.db).await;
            if !matches!(alive,Ok(Some(ref state)) if state=="running") {break Err(ApiError::new(StatusCode::CONFLICT,"job_cancelled","Задание отменено"));}
            let checked=if j.kind=="assistant_chat"{match job(&st,j.id).await{Ok(current)=>current,Err(_)=>break Err(ApiError::new(StatusCode::FORBIDDEN,"job_access_revoked","Не удалось проверить доступ к инструментам"))}}else{j.clone()};
            let access=match job_actor(&st,j.owner_id).await{Ok(user)=>authorize(&st,&user,&checked).await,Err(e)=>Err(e)};
            if access.is_err(){break Err(ApiError::new(StatusCode::FORBIDDEN,"job_access_revoked","Доступ к заданию отозван"));}
        }
    }};
    // Будущее сервиса прекращается при выходе из функции; после запроса отмены его результат не публикуется.
    let mut resource_hold=0i64;
    let requires_stop=outcome.as_ref().err().is_some_and(|e|matches!(e.code,"service_timeout"|"service_unavailable"|"osint_failed"|"job_timeout"|"job_cancelled"|"job_access_revoked"|"model_service_unavailable"|"job_interrupted"));
    if requires_stop && !stop_provider(&st,&j).await{resource_hold=if j.resource_group=="ocr"{35}else{seconds as i64};}
    let j=if j.kind=="assistant_chat"{match job(&st,j.id).await{Ok(current)=>current,Err(_)=>return}}else{j};
    let mut tx=match st.db.begin().await{Ok(t)=>t,Err(_)=>return};
    // Повторная проверка прав перед публикацией; блокировка пользователя сериализует отзыв доступа.
    if sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(j.owner_id).execute(&mut *tx).await.is_err(){return;}
    if j.kind=="assistant_chat" && lock_assistant_sources(&mut tx,&j).await.is_err(){return;}
    if j.kind=="specialist_agent" && lock_specialist_sources(&mut tx,&j).await.is_err(){return;}
    if let Some(id)=j.incident_id {let _=sqlx::query("SELECT id FROM incidents WHERE id=$1 FOR SHARE").bind(id).execute(&mut *tx).await;}
    let state=sqlx::query_scalar::<_,String>("SELECT state FROM jobs WHERE id=$1 AND lease_owner=$2 FOR UPDATE").bind(j.id).bind(&lease).fetch_optional(&mut *tx).await.ok().flatten();
    if !matches!(state.as_deref(),Some("running"|"cancel_requested")){return;}
    let access=match job_actor(&st,j.owner_id).await{Ok(user)=>authorize(&st,&user,&j).await.and_then(|_|Ok(())),Err(e)=>Err(e)};
    let outcome=if state.as_deref()==Some("cancel_requested"){Err(ApiError::new(StatusCode::CONFLICT,"job_cancelled","Задание отменено"))}else if access.is_err(){Err(ApiError::new(StatusCode::FORBIDDEN,"job_access_revoked","Доступ к заданию отозван"))}else if let Err(e)=validate_source(&st,&j).await{Err(e)}else{outcome};
    let(state,result,code,message,status)=match outcome{Ok(v)=>("succeeded",Some(v),None,None,None),Err(e)=>(if e.code=="job_cancelled"{"cancelled"}else{"failed"},None,Some(e.code),Some(e.message),Some(e.status.as_u16() as i32))};
    let _=sqlx::query("UPDATE jobs SET state=$3,result=$4,error_code=$5,error_message=$6,error_status=$8,finished_at=now(),lease_until=NULL,resource_until=now()+make_interval(secs=>$7::double precision) WHERE id=$1 AND lease_owner=$2").bind(j.id).bind(&lease).bind(state).bind(result).bind(code).bind(message).bind(resource_hold as f64).bind(status).execute(&mut *tx).await;
    audit(&mut tx,Some(j.owner_id),"job.finish",&format!("Задание #{}; {state}",j.id)).await;let _=tx.commit().await;
}
/// Один проход очереди; возвращает число запущенных заданий. Используется также локальными тестами.
pub async fn job_tick(st:&AppState)->Result<usize,ApiError>{
    let held:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='model_action' AND state IN ('cancelled','failed','interrupted') AND resource_until>now())").fetch_one(&st.db).await?;
    if held {
        if let Ok(snapshot)=model_management_call(st,None).await{
            if snapshot["busy"]==false {sqlx::query("UPDATE jobs SET resource_until=now() WHERE kind='model_action' AND state IN ('cancelled','failed','interrupted') AND resource_until>now()").execute(&st.db).await?;}
        }
    }
    let mut tx=st.db.begin().await?;sqlx::query("SELECT pg_advisory_xact_lock(hashtext(current_schema()),73110415)").execute(&mut *tx).await?;
    let cfg=limits_conn(&mut tx).await?;
    sqlx::query("UPDATE jobs SET state='interrupted',finished_at=now(),error_code='job_interrupted',error_message='Выполнение прервано перезапуском. Автоматического повтора нет',lease_until=NULL WHERE state IN ('running','cancel_requested') AND lease_until<now()").execute(&mut *tx).await?;
    // Сначала убираются результаты, затем метаданные; дневной бюджет не зависит от очистки истории.
    sqlx::query("DELETE FROM jobs WHERE state NOT IN ('queued','running','cancel_requested') AND created_at<now()-make_interval(days=>$1) AND COALESCE(resource_until,now())<=now()").bind(cfg.history_days as i32).execute(&mut *tx).await?;
    let rows:Vec<Job>=sqlx::query_as(&format!("SELECT {} FROM jobs j WHERE state='queued' ORDER BY id LIMIT 200 FOR UPDATE SKIP LOCKED",columns())).fetch_all(&mut *tx).await?;
    let mut started=Vec::new();
    for j in rows{
        let running:i64=sqlx::query_scalar("SELECT count(*) FROM jobs WHERE resource_until>now()").fetch_one(&mut *tx).await?;
        if running>=cfg.max_running {break;}
        let busy:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE resource_until>now() AND resource_group=$1) OR (SELECT count(*) FROM jobs WHERE resource_until>now() AND owner_id=$2)>=$3").bind(&j.resource_group).bind(j.owner_id).bind(cfg.max_per_user).fetch_one(&mut *tx).await?;
        if busy {continue;}
        let seconds=cfg.timeout_seconds.min(match j.kind.as_str(){"assistant_chat"=>180,"specialist_agent"=>180,"incident_agent"=>180,"model_evaluate"=>1800,"audio_transcribe"=>330,"image_search"=>60,"image_index"=>600,"semantic_search"=>180,"semantic_index"=>1800,"complaint_analysis"=>150,"osint_mentions"=>930,"osint_username"=>1250,_=>7500}) as u64;
        let lease=sha256_hex(&format!("{}:{:?}",j.id,Instant::now()));
        sqlx::query("UPDATE jobs SET state='running',started_at=now(),lease_owner=$2,lease_until=now()+interval '30 seconds',resource_until=now()+make_interval(secs=>$3::double precision) WHERE id=$1").bind(j.id).bind(&lease).bind((seconds+30) as f64).execute(&mut *tx).await?;
        started.push((j,lease,seconds));
    }
    tx.commit().await?;let count=started.len();
    for(j,lease,seconds)in started{tokio::spawn(run_job(st.clone(),j,lease,seconds));}Ok(count)
}
pub async fn job_loop(st:AppState){loop{if let Err(_)=job_tick(&st).await{eprintln!("Не удалось обработать очередь заданий");}tokio::time::sleep(Duration::from_secs(1)).await;}}

async fn accepted_job(st:&AppState,id:i64)->ApiResult {Ok((StatusCode::ACCEPTED,Json(json!({"success":true,"started":true,"job_id":id,"job":metadata(st,&job(st,id).await?,false).await?}))).into_response())}

pub(crate) async fn enqueue_job(st:&AppState,user:&AuthUser,kind:&str,incident:Option<i64>,payload:Value,tokens:i64,download:i64,headers:&HeaderMap)->ApiResult{enqueue_job_with_embedding(st,user,kind,incident,payload,tokens,download,headers,0).await}

pub(crate) async fn enqueue_job_with_embedding(st:&AppState,user:&AuthUser,kind:&str,incident:Option<i64>,payload:Value,tokens:i64,download:i64,headers:&HeaderMap,chars:i64)->ApiResult{enqueue_job_budget(st,user,kind,incident,payload,tokens,download,headers,chars,0).await}
pub(crate) async fn enqueue_audio_job(st:&AppState,user:&AuthUser,incident:Option<i64>,payload:Value,headers:&HeaderMap)->ApiResult{enqueue_job_budget(st,user,"audio_transcribe",incident,payload,0,0,headers,0,300).await}
