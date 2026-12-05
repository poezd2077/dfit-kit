use super::*;

// Только сохранённые настоящие жалобы; условие применяется до LIMIT и до отправки текста.
const ELIGIBLE: &str = "i.merged_into IS NULL AND btrim(i.description)<>'' AND char_length(i.title)+char_length(i.description)+1<=10000 AND COALESCE(u.email,'') NOT LIKE '%@tip-demo.test' AND COALESCE(array_to_string(i.tags,','),'') !~* '(^|,)(load[^,]*|нагруз[^,]*|synthetic[^,]*|demo)(,|$)' AND i.title !~* '^(нагруз|load.?test|synthetic|демо)' AND i.description !~* '^(синтетическ|нагрузочн|load.?test|demo)'";
const SOURCE_HASH: &str = "encode(sha256(convert_to(i.title||E'\\n'||i.description,'UTF8')),'hex')";
const CANDIDATES: i64 = 4000;

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmbeddingSettings { revision:i64, model:String, digest:String }
async fn config(st:&AppState)->Result<EmbeddingSettings,ApiError>{
    serde_json::from_str(&setting(&st.db,"ai.embedding").await?.unwrap_or_default()).map_err(|_|ApiError::bad("Неверные настройки смыслового поиска"))
}
async fn llm_call(st:&AppState,path:&str,body:Option<&Value>)->Result<Value,ApiError>{
    let base=service_url(st,"llm-service").await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"embedding_unavailable","LLM-сервис недоступен"))?;
    let request=if let Some(body)=body{st.http.post(format!("{base}/api/v1{path}")).json(body)}else{st.http.get(format!("{base}/api/v1{path}"))};
    let response=request.header("x-service-token",st.service_token.as_str()).timeout(Duration::from_secs(8)).send().await.map_err(|_|ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"embedding_unavailable","Сервис смыслового поиска недоступен"))?;
    let status=response.status();let value:Value=response.json().await.map_err(|_|ApiError::bad("Неверный ответ LLM-сервиса"))?;
    if !status.is_success()||value["success"]!=true{return Err(ApiError::new(if status.is_client_error(){status}else{StatusCode::SERVICE_UNAVAILABLE},"embedding_unavailable",value["error"]["message"].as_str().unwrap_or("Модель смыслового поиска недоступна")));}Ok(value)
}
pub(crate) async fn get_embedding_settings(State(st):State<AppState>,user:AuthUser)->ApiResult{
    user.require_admin()?;let cfg=config(&st).await?;
    let catalog=llm_call(&st,"/models",None).await.unwrap_or(json!({"models":[],"runtime_up":false}));
    ok(json!({"success":true,"settings":cfg,"models":catalog["models"],"runtime_up":catalog["runtime_up"]}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmbeddingSettingsIn {expected_revision:i64,model:String}
pub(crate) async fn set_embedding_settings(State(st):State<AppState>,user:AuthUser,ApiJson(input):ApiJson<EmbeddingSettingsIn>)->ApiResult{
    user.require_admin()?;
    let mut tx=st.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(73110411)").execute(&mut *tx).await?;
    let raw:String=sqlx::query_scalar("SELECT value FROM settings WHERE key='ai.embedding' FOR UPDATE").fetch_one(&mut *tx).await?;
    let old:EmbeddingSettings=serde_json::from_str(&raw).map_err(|_|ApiError::bad("Неверные настройки"))?;
    if old.revision!=input.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"embedding_config_conflict","Настройки уже изменились. Обновите страницу"));}
    let digest=if input.model.is_empty(){String::new()}else{
        let pending:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='model_action' AND state IN ('queued','running','cancel_requested'))").fetch_one(&mut *tx).await?;
        if pending{return Err(ApiError::new(StatusCode::CONFLICT,"model_busy","Дождитесь завершения операций с моделями"));}
        let checked=llm_call(&st,"/embedding/check",Some(&json!({"model":input.model}))).await?;
        checked["digest"].as_str().filter(|d|valid_digest(d)).ok_or_else(||ApiError::bad("Нет контрольной суммы модели"))?.to_string()
    };
    let next=EmbeddingSettings{revision:old.revision+1,model:input.model,digest};
    set_setting(&mut tx,"ai.embedding",&serde_json::to_string(&next).unwrap()).await?;
    audit(&mut tx,Some(user.id),"ai.embedding.settings",&format!("Версия {}",next.revision)).await;tx.commit().await?;
    ok(json!({"success":true,"settings":next}))
}
fn valid_digest(value:&str)->bool{let value=value.strip_prefix("sha256:").unwrap_or(value);value.len()==64&&value.bytes().all(|b|b.is_ascii_hexdigit())}
async fn source(st:&AppState,user:&AuthUser,id:i64)->Result<(String,String),ApiError>{
    user.require_permission("semantic.use")?;user.check_incident(st,id).await?;
    let row:Option<(String,String)>=sqlx::query_as(&format!("SELECT i.title||E'\\n'||i.description,{SOURCE_HASH} FROM incidents i JOIN users u ON u.id=i.created_by WHERE i.id=$1 AND {ELIGIBLE} AND {}",user.incident_filter("i"))).bind(id).fetch_optional(&st.db).await?;
    row.ok_or_else(||ApiError::bad("Для смыслового поиска нужна сохранённая жалоба до 10000 символов. Демо, нагрузочные и объединённые записи исключены"))
}
async fn coverage(st:&AppState,user:&AuthUser,cfg:&EmbeddingSettings)->Result<Value,ApiError>{
    let(total,prepared):(i64,i64)=sqlx::query_as(&format!("SELECT count(*),count(e.incident_id) FROM incidents i JOIN users u ON u.id=i.created_by LEFT JOIN complaint_embeddings e ON e.incident_id=i.id AND e.model=$1 AND e.digest=$2 WHERE {ELIGIBLE} AND {}",user.incident_filter("i")))
        .bind(&cfg.model).bind(&cfg.digest).fetch_one(&st.db).await?;
    Ok(json!({"total":total,"prepared":prepared}))
}
pub(crate) async fn semantic_status(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult{
    user.require_permission("semantic.use")?;user.check_incident(&st,id).await?;
    let cfg=config(&st).await?;let eligible=source(&st,&user,id).await.is_ok();
    ok(json!({"success":true,"configured":!cfg.model.is_empty(),"model":cfg.model,"eligible":eligible,"coverage":coverage(&st,&user,&cfg).await?}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SemanticIn { #[serde(default="default_score")] min_score:f64 }
fn default_score()->f64{0.65}
pub(crate) async fn start_semantic(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,headers:HeaderMap,ApiJson(input):ApiJson<SemanticIn>)->ApiResult{
    if !input.min_score.is_finite()||!(0.0..=1.0).contains(&input.min_score){return Err(ApiError::bad("Порог сходства — от 0 до 1"));}
    let(text,hash)=source(&st,&user,id).await?;let cfg=config(&st).await?;
    if cfg.model.is_empty(){return Err(ApiError::bad("Администратор должен выбрать модель смыслового поиска"));}
    enqueue_job_with_embedding(&st,&user,"semantic_search",Some(id),json!({"model":cfg.model,"digest":cfg.digest,"config_revision":cfg.revision,"source_hash":hash,"access_revision":user.permissions_revision,"input":{"min_score":input.min_score}}),0,0,&headers,text.chars().count() as i64).await
}
pub(crate) async fn start_semantic_index(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,headers:HeaderMap,ApiJson(_):ApiJson<EmptySemanticIn>)->ApiResult{
    let(_,hash)=source(&st,&user,id).await?;let cfg=config(&st).await?;
    if cfg.model.is_empty(){return Err(ApiError::bad("Администратор должен выбрать модель смыслового поиска"));}
    let rows:Vec<(i64,String,i32)>=sqlx::query_as(&format!("SELECT i.id,{SOURCE_HASH},char_length(i.title)+char_length(i.description)+1 FROM incidents i JOIN users u ON u.id=i.created_by LEFT JOIN complaint_embeddings e ON e.incident_id=i.id AND e.model=$1 AND e.digest=$2 WHERE {ELIGIBLE} AND {} AND e.incident_id IS NULL ORDER BY (i.id=$3) DESC,i.id LIMIT 100",user.incident_filter("i")))
        .bind(&cfg.model).bind(&cfg.digest).bind(id).fetch_all(&st.db).await?;
    if rows.is_empty(){return ok(json!({"success":true,"prepared":0}));}
    let chars:i64=rows.iter().map(|r|r.2 as i64).sum();
    let records:Vec<Value>=rows.into_iter().map(|(id,hash,chars)|json!({"id":id,"hash":hash,"chars":chars})).collect();
    enqueue_job_with_embedding(&st,&user,"semantic_index",Some(id),json!({"model":cfg.model,"digest":cfg.digest,"config_revision":cfg.revision,"source_hash":hash,"access_revision":user.permissions_revision,"input":{"records":records}}),0,0,&headers,chars).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptySemanticIn {}
pub(crate) async fn validate_semantic_job(st:&AppState,j:&Job)->Result<(),ApiError>{
    let cfg=config(st).await?;
    if cfg.model.is_empty()||j.payload["model"]!=cfg.model||j.payload["digest"]!=cfg.digest||j.payload["config_revision"]!=cfg.revision{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Модель смыслового поиска изменена. Запустите новое задание"));}
    let row:Option<String>=sqlx::query_scalar(&format!("SELECT {SOURCE_HASH} FROM incidents i JOIN users u ON u.id=i.created_by WHERE i.id=$1 AND {ELIGIBLE}")).bind(j.incident_id).fetch_optional(&st.db).await?;
    if row.as_ref().is_none_or(|h|j.payload["source_hash"]!=*h){return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Исходная жалоба изменилась. Запустите новое задание"));}Ok(())
}
fn normalized(vector:Vec<f32>)->Result<Vec<f32>,ApiError>{
    if !(16..=2048).contains(&vector.len())||vector.iter().any(|v|!v.is_finite()||v.abs()>1e20){return Err(ApiError::new(StatusCode::BAD_GATEWAY,"bad_embedding","Модель вернула неверный вектор"));}
    let norm=vector.iter().map(|v|(*v as f64).powi(2)).sum::<f64>().sqrt();
    if norm<1e-12{return Err(ApiError::new(StatusCode::BAD_GATEWAY,"bad_embedding","Модель вернула пустой вектор"));}
    Ok(vector.into_iter().map(|v|(v as f64/norm) as f32).collect())
}
// Восемь групп по 12 случайным гиперплоскостям с фиксированными коэффициентами.
// GIN ограничивает чтение векторов при большой базе; затем считается точный косинус.
fn buckets(vector:&[f32])->Vec<i32>{
    (0..8u32).map(|band|{
        let mut bits=0;
        for bit in 0..12u32{
            let mut seed=0x9e3779b9u32.wrapping_mul(1+band*12+bit);let mut dot=0.0f64;
            for _ in 0..32{seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;let index=(seed as usize)%vector.len();dot+=vector[index] as f64*if seed&0x80000000==0{1.0}else{-1.0};}
            if dot>=0.0{bits|=1<<bit;}
        }
        (band as i32)*4096+bits
    }).collect()
}
fn probes(signature:&[i32])->Vec<i32>{
    signature.iter().flat_map(|&b|std::iter::once(b).chain((0..12).map(move|bit|b^(1<<bit)))).collect()
}
async fn embedding(st:&AppState,user:&AuthUser,cfg:&EmbeddingSettings,id:i64,expected:&str)->Result<Vec<f32>,ApiError>{
    let(text,hash)=source(st,user,id).await?;
    if hash!=expected{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Жалоба изменилась во время подготовки"));}
    let cached:Option<Vec<f32>>=sqlx::query_scalar("SELECT vector FROM complaint_embeddings WHERE incident_id=$1 AND model=$2 AND digest=$3 AND source_hash=$4").bind(id).bind(&cfg.model).bind(&cfg.digest).bind(&hash).fetch_optional(&st.db).await?;
    if let Some(vector)=cached{return normalized(vector);}
    drop(job_guard(st).await?);
    let reply=job_service_call(st,"llm-service","/embed",&json!({"model":cfg.model,"digest":cfg.digest,"text":text}),Duration::from_secs(125)).await?;
    if reply["model"]!=cfg.model||reply["digest"]!=cfg.digest{return Err(ApiError::new(StatusCode::BAD_GATEWAY,"bad_embedding","Ответ модели относится к другой версии"));}
    let vector:Vec<f32>=serde_json::from_value(reply["vector"].clone()).map_err(|_|ApiError::new(StatusCode::BAD_GATEWAY,"bad_embedding","Неверный вектор модели"))?;let vector=normalized(vector)?;
    let Some(mut tx)=job_guard(st).await? else{return Err(ApiError::forbidden())};
    sqlx::query("SELECT id FROM incidents WHERE id=$1 FOR SHARE").bind(id).execute(&mut *tx).await?;
    let fresh=job_actor(st,user.id).await?;let(_,current)=source(st,&fresh,id).await?;
    if current!=hash{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Жалоба изменилась до сохранения вектора"));}
    let dimensions:Option<i32>=sqlx::query_scalar("SELECT cardinality(vector) FROM complaint_embeddings WHERE model=$1 AND digest=$2 LIMIT 1").bind(&cfg.model).bind(&cfg.digest).fetch_optional(&mut *tx).await?;
    if dimensions.is_some_and(|n|n as usize!=vector.len()){return Err(ApiError::new(StatusCode::BAD_GATEWAY,"bad_embedding","Размер векторов одной модели не совпадает"));}
    sqlx::query("INSERT INTO complaint_embeddings(incident_id,model,digest,source_hash,vector,buckets) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(incident_id) DO UPDATE SET model=$2,digest=$3,source_hash=$4,vector=$5,buckets=$6,prepared_at=now()")
        .bind(id).bind(&cfg.model).bind(&cfg.digest).bind(&hash).bind(&vector).bind(buckets(&vector)).execute(&mut *tx).await?;
    tx.commit().await?;Ok(vector)
}
pub(crate) async fn execute_semantic(st:AppState,user:AuthUser,j:Job)->ApiResult{
    validate_semantic_job(&st,&j).await?;let cfg=config(&st).await?;
    let checked=llm_call(&st,"/embedding/check",Some(&json!({"model":cfg.model}))).await?;
    if checked["digest"]!=cfg.digest{return Err(ApiError::new(StatusCode::CONFLICT,"embedding_changed","Модель обновлена. Администратор должен выбрать её заново"));}
    if j.kind=="semantic_index"{
        let records=j.payload["input"]["records"].as_array().ok_or_else(||ApiError::bad("Нет списка жалоб"))?;let mut processed=0;
        for record in records{
            let fresh=job_actor(&st,user.id).await?;
            embedding(&st,&fresh,&cfg,record["id"].as_i64().ok_or_else(||ApiError::bad("Неверный инцидент"))?,record["hash"].as_str().unwrap_or("")).await?;processed+=1;
            sqlx::query("UPDATE jobs SET progress=$2 WHERE id=$1 AND state='running'").bind(j.id).bind(json!({"completed":processed,"total":records.len()})).execute(&st.db).await?;
        }
        return ok(json!({"success":true,"prepared":processed}));
    }
    let vector=embedding(&st,&user,&cfg,j.incident_id.unwrap(),j.payload["source_hash"].as_str().unwrap_or("")).await?;
    let fresh=job_actor(&st,user.id).await?;let count=coverage(&st,&fresh,&cfg).await?;
    let all=count["prepared"].as_i64().unwrap_or(0)<=CANDIDATES;
    let rows:Vec<(i64,String,Vec<f32>)>=sqlx::query_as(&format!("SELECT e.incident_id,e.source_hash,e.vector FROM complaint_embeddings e JOIN incidents i ON i.id=e.incident_id JOIN users u ON u.id=i.created_by WHERE e.model=$1 AND e.digest=$2 AND i.id<>$3 AND cardinality(e.vector)=$4 AND ($5 OR e.buckets && $6) AND {ELIGIBLE} AND {} ORDER BY (SELECT count(*) FROM unnest(e.buckets) b WHERE b=ANY($6)) DESC,e.incident_id LIMIT {CANDIDATES}",fresh.incident_filter("i")))
        .bind(&cfg.model).bind(&cfg.digest).bind(j.incident_id).bind(vector.len() as i32).bind(all).bind(probes(&buckets(&vector))).fetch_all(&st.db).await?;
    let threshold=j.payload["input"]["min_score"].as_f64().unwrap_or(default_score());
    let matches=tokio::task::spawn_blocking(move||{
        let mut ranked:Vec<(i64,String,f64)>=rows.into_iter().filter_map(|(id,hash,candidate)|{
            if candidate.len()!=vector.len()||candidate.iter().any(|v|!v.is_finite()){return None;}
            let score=candidate.iter().zip(&vector).map(|(&a,&b)|a as f64*b as f64).sum::<f64>().clamp(-1.0,1.0);
            (score>=threshold).then_some((id,hash,score))
        }).collect();ranked.sort_by(|a,b|b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)));
        ranked.into_iter().take(10).map(|(id,hash,score)|json!({"id":id,"source_hash":hash,"score":score})).collect::<Vec<_>>()
    }).await.map_err(|_|ApiError::bad("Не удалось рассчитать сходство"))?;
    ok(json!({"success":true,"matches":matches,"min_score":threshold,"approximate":!all}))
}
// В сохранённом результате только ID/хеш/оценка; персональные поля читаются заново с текущей областью.
pub(crate) async fn semantic_job_result(st:&AppState,user:&AuthUser,j:&Job)->Result<Value,ApiError>{
    let cfg=config(st).await?;
    let stale=j.payload["config_revision"]!=cfg.revision||j.payload["access_revision"]!=user.permissions_revision;
    let Some(result)=&j.result else{return Ok(Value::Null)};
    if stale{return Ok(json!({"success":true,"stale":true,"matches":[]}));}
    if j.kind=="semantic_index"{return Ok(result.clone());}
    let(_,hash)=source(st,user,j.incident_id.unwrap()).await?;
    if j.payload["source_hash"]!=hash{return Ok(json!({"success":true,"stale":true,"matches":[]}));}
    let items=result["matches"].as_array().cloned().unwrap_or_default();let ids:Vec<i64>=items.iter().filter_map(|r|r["id"].as_i64()).collect();
    let rows:Vec<(i64,String,String,String)>=sqlx::query_as(&format!("SELECT i.id,i.title,i.description,e.source_hash FROM incidents i JOIN users u ON u.id=i.created_by JOIN complaint_embeddings e ON e.incident_id=i.id WHERE i.id=ANY($1) AND e.model=$2 AND e.digest=$3 AND {ELIGIBLE} AND {}",user.incident_filter("i")))
        .bind(ids).bind(&cfg.model).bind(&cfg.digest).fetch_all(&st.db).await?;
    let matches:Vec<Value>=items.iter().filter_map(|r|rows.iter().find(|row|r["id"]==row.0&&r["source_hash"]==row.3).map(|row|json!({"id":row.0,"title":row.1,"excerpt":row.2.chars().take(240).collect::<String>(),"score":r["score"]}))).collect();
    Ok(json!({"success":true,"matches":matches,"coverage":coverage(st,user,&cfg).await?,"min_score":result["min_score"],"approximate":result["approximate"],"model":cfg.model}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn vectors_and_signatures_are_bounded_and_deterministic(){
        assert!(normalized(vec![0.0;16]).is_err());assert!(normalized(vec![f32::NAN;16]).is_err());assert!(normalized(vec![1.0;2049]).is_err());
        let v=normalized(vec![1.0;16]).unwrap();let b=buckets(&v);assert_eq!(b.len(),8);assert_eq!(b,buckets(&v));
        let p=probes(&b);assert_eq!(p.len(),104);for n in b{assert!(p.contains(&n));}
        assert!((v.iter().map(|v|v*v).sum::<f32>()-1.0).abs()<1e-5);
    }
}
