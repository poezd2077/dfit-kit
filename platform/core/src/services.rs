use super::*;

// ---------- вызовы микросервисов ----------

/// Адрес сервиса из реестра, если он не помечен как упавший.
pub(crate) async fn service_url(st: &AppState, name: &str) -> Option<String> {
    sqlx::query_scalar("SELECT url FROM services WHERE name = $1 AND enabled AND deleted_at IS NULL AND status <> 'down'")
        .bind(name)
        .fetch_optional(&st.db)
        .await
        .ok()
        .flatten()
}

/// POST к сервису по внутреннему API. None — сервиса нет или он не ответил:
/// ядро тогда справляется само.
pub(crate) async fn call_service(st: &AppState, name: &str, path: &str, body: &Value) -> Option<Value> {
    call_service_within(st, name, path, body, Duration::from_secs(2)).await
}

/// То же, но со своим пределом ожидания: разбор большого графа идёт дольше двух секунд.
pub(crate) async fn call_service_within(st: &AppState, name: &str, path: &str, body: &Value, limit: Duration) -> Option<Value> {
    let base = service_url(st, name).await?;
    let started=Instant::now();
    let response=st.http.post(format!("{base}/api/v1{path}")).header("x-service-token",st.service_token.as_str()).timeout(limit).json(body).send().await;
    let status=response.as_ref().ok().map(|r|r.status().as_u16() as i32);
    service_event(st,name,if status.is_some_and(|s|(200..300).contains(&s)){"request.ok"}else{"request.failed"},status,Some(started.elapsed().as_millis() as i64)).await;
    let res=response.ok()?.error_for_status().ok()?;
    let v:Value=res.json().await.ok()?;
    (v["success"]==true).then_some(v)
}

/// Отпечатки индикаторов: через Hash Service, а если его нет — тем же
/// алгоритмом внутри ядра, чтобы приём инцидентов не останавливался.
pub(crate) async fn hash_indicators(st: &AppState, items: &[(String, String)]) -> Vec<String> {
    if !items.is_empty() {
        let body = json!({
            "items": items.iter().map(|(k, v)| json!({ "type": k, "value": v })).collect::<Vec<_>>()
        });
        if let Some(v) = call_service(st, "hash-service", "/hash", &body).await {
            let hashes: Vec<String> = v["hashes"]
                .as_array()
                .map(|a| a.iter().filter_map(|h| h.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if hashes.len() == items.len() && hashes.iter().all(|h| h.len() == 64) {
                return hashes;
            }
            eprintln!("[hash-service] неожиданный ответ, считаю сам");
        }
    }
    items.iter().map(|(k, v)| sha256_hex(&format!("{k}:{v}"))).collect()
}

// ---------- реестр сервисов и журнал ----------

#[derive(Deserialize)]
pub(crate) struct ServiceIn {
    pub(crate) name: String,
    pub(crate) url: String,
    #[serde(default = "default_version")]
    pub(crate) api_version: String,
}
pub(crate) fn default_version() -> String {
    "v1".into()
}

fn validate_service(s:&ServiceIn)->Result<(String,String,String),ApiError>{
 let name=s.name.trim();let raw=s.url.trim().trim_end_matches('/');let version=s.api_version.trim();
 if name.is_empty()||name.len()>64||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){return Err(ApiError::bad("Имя сервиса: 1–64 латинских буквы, цифры, точка, дефис или подчёркивание"));}
 let parsed=reqwest::Url::parse(raw).map_err(|_|ApiError::bad("Неверный адрес сервиса"))?;
 if !["http","https"].contains(&parsed.scheme())||parsed.host_str().is_none()||!parsed.username().is_empty()||parsed.password().is_some()||parsed.query().is_some()||parsed.fragment().is_some()||parsed.path()!="/"{return Err(ApiError::bad("Нужен адрес http(s) без пути, пароля, параметров и фрагмента"));}
 if version.is_empty()||version.len()>16||!version.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){return Err(ApiError::bad("Неверная версия API"));}
 Ok((name.into(),raw.into(),version.into()))
}
pub(crate) async fn service_event(st:&AppState,name:&str,event:&str,status:Option<i32>,duration:Option<i64>){
 let _=sqlx::query("INSERT INTO service_events(service_name,event,status,duration_ms) VALUES($1,$2,$3,$4)").bind(name).bind(event).bind(status).bind(duration).execute(&st.db).await;
 // Ограниченный технический журнал без тел запросов, URL и токенов.
 let _=sqlx::query("DELETE FROM service_events WHERE service_name=$1 AND id < COALESCE((SELECT id FROM service_events WHERE service_name=$1 ORDER BY id DESC OFFSET 499 LIMIT 1),0)").bind(name).execute(&st.db).await;
}
pub(crate) async fn service_accepts(st:&AppState,name:&str)->Result<(),ApiError>{
 let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM services WHERE name=$1 AND (NOT enabled OR deleted_at IS NOT NULL))").bind(name).fetch_one(&st.db).await?;
 if blocked{Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"service_disabled","Сервис отключён администратором"))}else{Ok(())}
}
pub(crate) async fn list_services(State(st):State<AppState>,user:AuthUser)->ApiResult{
 user.require_permission("services.view")?;
 let rows:Vec<Value>=sqlx::query_scalar(&format!("SELECT jsonb_build_object('id',id,'name',name,'url',url,'api_version',api_version,'status',status,'enabled',enabled,'revision',revision,'managed',managed,'registered_at',{}) FROM services WHERE deleted_at IS NULL ORDER BY name",ts("registered_at"))).fetch_all(&st.db).await?;
 ok(json!({"success":true,"services":rows}))
}
pub(crate) async fn register_service(State(st):State<AppState>,user:AuthUser,ApiJson(input):ApiJson<ServiceIn>)->ApiResult{
 user.require_permission("services.manage")?;let(name,url,version)=validate_service(&input)?;let mut tx=st.db.begin().await?;
 sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;let actor=job_actor(&st,user.id).await?;actor.require_permission("services.manage")?;if actor.must_enroll_2fa{return Err(ApiError::forbidden());}
 let id:Option<i64>=sqlx::query_scalar("INSERT INTO services(name,url,api_version,managed) VALUES($1,$2,$3,true) ON CONFLICT(name) DO UPDATE SET url=excluded.url,api_version=excluded.api_version,managed=true,enabled=true,deleted_at=NULL,status='unknown',revision=services.revision+1 WHERE services.deleted_at IS NOT NULL RETURNING id").bind(&name).bind(url).bind(version).fetch_optional(&mut *tx).await?;
 let id=id.ok_or_else(||ApiError::new(StatusCode::CONFLICT,"service_exists","Сервис уже существует. Используйте редактирование"))?;
 audit(&mut tx,Some(user.id),"service.create",&name).await;tx.commit().await?;service_event(&st,&name,"service.created",None,None).await;created(json!({"success":true,"service_id":id}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub(crate) struct ServiceUpdate{url:String,api_version:String,enabled:bool,expected_revision:i64}
fn service_group(name:&str)->&str{match name{"llm-service"=>"llm","osint-service"=>"osint","ocr-service"=>"ocr",_=>"none"}}
pub(crate) async fn update_service(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<ServiceUpdate>)->ApiResult{
 user.require_permission("services.manage")?;let mut tx=st.db.begin().await?;
 sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;let actor=job_actor(&st,user.id).await?;actor.require_permission("services.manage")?;if actor.must_enroll_2fa{return Err(ApiError::forbidden());}
 let row:Option<(String,String,i64)>=sqlx::query_as("SELECT name,url,revision FROM services WHERE id=$1 AND deleted_at IS NULL FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
 let(name,old_url,revision)=row.ok_or_else(||ApiError::not_found("Сервис"))?;
 if revision!=input.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"service_conflict","Настройки сервиса уже изменились. Обновите страницу"));}
 let(_,url,version)=validate_service(&ServiceIn{name:name.clone(),url:input.url,api_version:input.api_version})?;
 if url!=old_url{let busy:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE (resource_group=$1 OR ($1='ocr' AND resource_group='audio')) AND state IN ('queued','running','cancel_requested'))").bind(service_group(&name)).fetch_one(&mut *tx).await?;if busy{return Err(ApiError::bad("Перед сменой адреса остановите задания сервиса"));}}
 sqlx::query("UPDATE services SET url=$2,api_version=$3,enabled=$4,managed=true,revision=revision+1,status=CASE WHEN url<>$2 THEN 'unknown' ELSE status END WHERE id=$1").bind(id).bind(url).bind(version).bind(input.enabled).execute(&mut *tx).await?;
 if !input.enabled{cancel_service_jobs(&mut tx,&name).await?;}
 audit(&mut tx,Some(user.id),if input.enabled{"service.update"}else{"service.disable"},&name).await;tx.commit().await?;service_event(&st,&name,if input.enabled{"service.enabled"}else{"service.disabled"},None,None).await;ok(json!({"success":true}))
}
async fn cancel_service_jobs(tx:&mut PgConnection,name:&str)->Result<(),ApiError>{
 sqlx::query("UPDATE jobs SET state=CASE WHEN state='queued' THEN 'cancelled' ELSE 'cancel_requested' END,finished_at=CASE WHEN state='queued' THEN now() ELSE finished_at END,budget_job=CASE WHEN state='queued' THEN false ELSE budget_job END,budget_tokens=CASE WHEN state='queued' THEN 0 ELSE budget_tokens END,budget_download=CASE WHEN state='queued' THEN 0 ELSE budget_download END,budget_embedding_chars=CASE WHEN state='queued' THEN 0 ELSE budget_embedding_chars END,budget_audio_seconds=CASE WHEN state='queued' THEN 0 ELSE budget_audio_seconds END WHERE (resource_group=$1 OR ($1='ocr' AND resource_group='audio')) AND state IN ('queued','running')").bind(service_group(name)).execute(tx).await?;Ok(())
}
#[derive(Deserialize)]pub(crate) struct ServiceDelete{expected_revision:i64}
pub(crate) async fn delete_service(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<ServiceDelete>)->ApiResult{
 user.require_permission("services.manage")?;let mut tx=st.db.begin().await?;
 sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;let actor=job_actor(&st,user.id).await?;actor.require_permission("services.manage")?;if actor.must_enroll_2fa{return Err(ApiError::forbidden());}
 let name:Option<String>=sqlx::query_scalar("UPDATE services SET enabled=false,deleted_at=now(),revision=revision+1 WHERE id=$1 AND revision=$2 AND deleted_at IS NULL RETURNING name").bind(id).bind(input.expected_revision).fetch_optional(&mut *tx).await?;
 let name=name.ok_or_else(||ApiError::new(StatusCode::CONFLICT,"service_conflict","Сервис удалён или уже изменился"))?;cancel_service_jobs(&mut tx,&name).await?;audit(&mut tx,Some(user.id),"service.delete",&name).await;tx.commit().await?;service_event(&st,&name,"service.deleted",None,None).await;ok(json!({"success":true}))
}
pub(crate) async fn service_logs(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult{
 user.require_permission("services.logs")?;
 let name:String=sqlx::query_scalar("SELECT name FROM services WHERE id=$1").bind(id).fetch_optional(&st.db).await?.ok_or_else(||ApiError::not_found("Сервис"))?;
 let entries:Vec<Value>=sqlx::query_scalar(&format!("SELECT jsonb_build_object('id',id,'event',event,'status',status,'duration_ms',duration_ms,'created_at',{}) FROM service_events WHERE service_name=$1 ORDER BY id DESC LIMIT 100",ts("created_at"))).bind(name).fetch_all(&st.db).await?;
 ok(json!({"success":true,"entries":entries,"scope":"core-integration"}))
}

/// Запрос пришёл от сервиса платформы: проверка общего токена без утечки по времени.
pub(crate) fn require_service(st: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let sent = headers.get("x-service-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let expected = st.service_token.as_str();
    let same = !expected.is_empty()
        && sent.len() == expected.len()
        && sent.bytes().zip(expected.bytes()).fold(0, |acc, (a, b)| acc | (a ^ b)) == 0;
    if same { Ok(()) } else { Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Нужен токен сервиса")) }
}

/// Внутреннее API: сервис сам сообщает ядру свой адрес. Доступ по общему токену.
pub(crate) async fn internal_register(
    State(st): State<AppState>,
    headers: HeaderMap,
    ApiJson(s): ApiJson<ServiceIn>,
) -> ApiResult {
    require_service(&st, &headers)?;
    let(name,url,version)=validate_service(&s)?;
    let mut db=st.db.acquire().await?;
    let stored:Option<String>=sqlx::query_scalar("INSERT INTO services(name,url,api_version,status) VALUES($1,$2,$3,'up') ON CONFLICT(name) DO UPDATE SET url=CASE WHEN services.managed THEN services.url ELSE excluded.url END,api_version=CASE WHEN services.managed THEN services.api_version ELSE excluded.api_version END,status=CASE WHEN services.managed AND services.url<>excluded.url THEN services.status ELSE 'up' END WHERE services.deleted_at IS NULL AND services.enabled RETURNING name").bind(&name).bind(url).bind(version).fetch_optional(&mut *db).await?;
    if stored.is_none(){return Err(ApiError::new(StatusCode::FORBIDDEN,"service_disabled","Сервис отключён или удалён администратором"));}
    ok(json!({"success":true}))
}

/// Раз в 10 секунд опрашивает /health каждого сервиса и обновляет состояние в реестре.
pub async fn health_loop(st: AppState) {
    loop {
        let list: Vec<(i64, String, String, String)> =
            sqlx::query_as("SELECT id, name, url, status FROM services WHERE enabled AND deleted_at IS NULL")
                .fetch_all(&st.db)
                .await
                .unwrap_or_default();
        for (id, name, url, old) in list {
            let up = matches!(
                st.http.get(format!("{url}/api/v1/health")).send().await,
                Ok(r) if r.status().is_success()
            );
            let new = if up { "up" } else { "down" };
            service_event(&st,&name,if up{"health.ok"}else{"health.failed"},None,None).await;
            if new != old {
                if let Ok(mut db) = st.db.acquire().await {
                    let _ = sqlx::query("UPDATE services SET status = $1 WHERE id = $2 AND enabled AND deleted_at IS NULL AND url=$3")
                        .bind(new)
                        .bind(id).bind(&url)
                        .execute(&mut *db)
                        .await;
                    audit(&mut db, None, if up { "service.up" } else { "service.down" }, &name).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

pub(crate) async fn list_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("audit.view")?;
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT a.id, {created}, COALESCE(u.username, '—'), a.action, a.details
         FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.id DESC LIMIT 100",
        created = ts("a.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, created_at, user, action, details)| {
            json!({ "id": id, "created_at": created_at, "user": user, "action": action, "details": details })
        })
        .collect();
    ok(json!({ "success": true, "entries": rows }))
}

/// Проверка журнала: каждая запись должна сходиться с отпечатком предыдущей.
pub(crate) async fn verify_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("audit.verify")?;
    let (total, broken, first): (i64, i64, Option<i64>) = sqlx::query_as(
        "WITH chain AS (
             SELECT seq, hash,
                    audit_hash(lag(hash) OVER (ORDER BY seq), seq, user_id, action, details, created_at) AS expected,
                    seq - lag(seq, 1, 0::bigint) OVER (ORDER BY seq) AS gap
             FROM audit_log)
         SELECT COUNT(*), COUNT(*) FILTER (WHERE hash IS DISTINCT FROM expected OR gap <> 1),
                MIN(seq) FILTER (WHERE hash IS DISTINCT FROM expected OR gap <> 1)
         FROM chain",
    )
    .fetch_one(&st.db)
    .await?;
    ok(json!({ "success": true, "records": total, "intact": broken == 0, "first_broken": first }))
}

