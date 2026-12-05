use super::*;
use base64::Engine as _;

const MAX_EVIDENCE: usize = 5 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceMeta { filename: String, source: String, source_url: Option<String>, received_date: String }

pub(crate) fn received_date_valid(date: &str) -> bool {
    if date.len()!=10 || !date.is_ascii() || date.as_bytes()[4]!=b'-' || date.as_bytes()[7]!=b'-'
        || !date.bytes().enumerate().all(|(i,b)|i==4 || i==7 || b.is_ascii_digit()) {return false;}
    let (Ok(year),Ok(month),Ok(day))=(date[..4].parse::<u32>(),date[5..7].parse::<usize>(),date[8..].parse::<u32>()) else {return false;};
    if year==0 || !(1..=12).contains(&month) {return false;}
    let leap=year%4==0 && (year%100!=0 || year%400==0);
    let days=[31,if leap {29}else{28},31,30,31,30,31,31,30,31,30,31];
    (1..=days[month-1]).contains(&day)
}

fn metadata(headers: &HeaderMap) -> Result<EvidenceMeta,ApiError> {
    let invalid=||ApiError::bad("Нужны корректные имя файла, источник и дата получения YYYY-MM-DD");
    let encoded=headers.get("x-evidence-metadata").and_then(|h|h.to_str().ok()).filter(|s|s.len()<=6000).ok_or_else(invalid)?;
    let raw=base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|_|invalid())?;
    let mut meta:EvidenceMeta=serde_json::from_slice(&raw).map_err(|_|invalid())?;
    meta.filename=meta.filename.trim().to_string();meta.source=meta.source.trim().to_string();
    if meta.filename.is_empty() || meta.filename.chars().count()>160 || [".",".."].contains(&meta.filename.as_str())
        || meta.filename.chars().any(|c|c.is_control() || c=='/' || c=='\\')
        || meta.source.is_empty() || meta.source.chars().count()>300 || meta.source.chars().any(char::is_control)
        || !received_date_valid(&meta.received_date) {return Err(invalid());}
    meta.source_url=meta.source_url.map(|s|s.trim().to_string()).filter(|s|!s.is_empty());
    if let Some(source)=&meta.source_url {
        let url=reqwest::Url::parse(source).map_err(|_|invalid())?;
        if source.chars().count()>1000 || source.chars().any(char::is_control) || !["http","https"].contains(&url.scheme())
            || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {return Err(invalid());}
    }
    Ok(meta)
}

pub(crate) async fn upload_evidence(
    State(st):State<AppState>, user:AuthUser, Path(id):Path<i64>, headers:HeaderMap,
    body:Result<axum::body::Bytes,axum::extract::rejection::BytesRejection>,
)->ApiResult {
    user.require_permission("evidence.upload")?;
    let body=body.map_err(|_|ApiError::new(StatusCode::PAYLOAD_TOO_LARGE,"file_too_large","Материал больше 5 МиБ"))?;
    if body.is_empty() || body.len()>MAX_EVIDENCE {return Err(ApiError::bad("Материал: от 1 байта до 5 МиБ"));}
    let meta=metadata(&headers)?;
    let hash=format!("{:x}",Sha256::digest(&body));
    let mut tx=st.db.begin().await?;
    let locked:Option<i64>=sqlx::query_scalar("SELECT id FROM incidents WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    locked.ok_or_else(||ApiError::not_found("Инцидент"))?;
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM evidence WHERE incident_id=$1").bind(id).fetch_one(&mut *tx).await?;
    if count>=50 {return Err(ApiError::bad("Не больше 50 материалов на один исходный инцидент"));}
    let eid:i64=sqlx::query_scalar("INSERT INTO evidence(incident_id,filename,source,source_url,received_date,uploaded_by,byte_size,sha256,data)
        VALUES($1,$2,$3,$4,$5::text::date,$6,$7,$8,$9) RETURNING id")
        .bind(id).bind(&meta.filename).bind(&meta.source).bind(&meta.source_url).bind(&meta.received_date)
        .bind(user.id).bind(body.len() as i32).bind(&hash).bind(body.as_ref()).fetch_one(&mut *tx).await?;
    event(&mut tx,id,Some(user.id),"evidence_added",&eid.to_string()).await?;
    audit(&mut tx,Some(user.id),"evidence.upload",&format!("#{id}; материал #{eid}")).await;
    tx.commit().await?;
    created(json!({"success":true,"evidence_id":eid,"sha256":hash}))
}

#[derive(Deserialize)]
pub(crate) struct EvidencePage { before:Option<i64> }

type EvidenceRow=(i64,i64,String,String,Option<String>,String,String,String,i64,i32,String,Option<String>,Option<String>);
fn evidence_json(row:EvidenceRow)->Value {
    let(id,incident_id,filename,source,source_url,received_date,archived_at,uploaded_by,uploader_id,byte_size,sha256,image_mime,audio_mime)=row;
    json!({"id":id,"incident_id":incident_id,"filename":filename,"source":source,"source_url":source_url,
        "received_date":received_date,"archived_at":archived_at,"uploaded_by":uploaded_by,"uploader_id":uploader_id,"byte_size":byte_size,"sha256":sha256,"image_mime":image_mime,"audio_mime":audio_mime})
}
fn evidence_columns()->String {
    format!("e.id,e.incident_id,e.filename,e.source,e.source_url,to_char(e.received_date,'YYYY-MM-DD'),{},u.username,u.id,e.byte_size,e.sha256,e.image_mime,e.audio_mime",ts("e.archived_at"))
}
async fn evidence_metadata(st:&AppState,id:i64,eid:i64)->Result<Value,ApiError> {
    let row:Option<EvidenceRow>=sqlx::query_as(&format!("SELECT {} FROM evidence e JOIN users u ON u.id=e.uploaded_by WHERE e.incident_id=$1 AND e.id=$2",evidence_columns()))
        .bind(id).bind(eid).fetch_optional(&st.db).await?;
    row.map(evidence_json).ok_or_else(||ApiError::not_found("Материал"))
}

pub(crate) async fn list_evidence(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,Query(page):Query<EvidencePage>)->ApiResult {
    user.require_permission("evidence.view")?;
    let mut db=st.db.acquire().await?;incident_exists(&mut db,id).await?;drop(db);
    let rows:Vec<EvidenceRow>=sqlx::query_as(&format!("WITH RECURSIVE family(id) AS
        (SELECT id FROM incidents WHERE id=$1 UNION SELECT i.id FROM incidents i JOIN family f ON i.merged_into=f.id WHERE {scope})
        SELECT {} FROM evidence e JOIN family f ON f.id=e.incident_id JOIN users u ON u.id=e.uploaded_by
        WHERE ($2::bigint IS NULL OR e.id<$2) ORDER BY e.id DESC LIMIT 51",evidence_columns(),scope=user.incident_filter("i")))
        .bind(id).bind(page.before).fetch_all(&st.db).await?;
    let next=if rows.len()>50 {Some(rows[49].0)}else{None};
    let items:Vec<Value>=rows.into_iter().take(50).map(evidence_json).collect();
    ok(json!({"success":true,"items":items,"next_before":next}))
}

pub(crate) async fn checked_bytes(st:&AppState,user:&AuthUser,id:i64,eid:i64)->Result<Vec<u8>,ApiError> {
    let row:Option<(Vec<u8>,String)>=sqlx::query_as("SELECT data,sha256 FROM evidence WHERE incident_id=$1 AND id=$2")
        .bind(id).bind(eid).fetch_optional(&st.db).await?;
    let(data,stored)=row.ok_or_else(||ApiError::not_found("Материал"))?;
    if format!("{:x}",Sha256::digest(&data))!=stored {
        let mut db=st.db.acquire().await?;
        audit(&mut db,Some(user.id),"evidence.integrity_failed",&format!("#{id}; материал #{eid}")).await;
        return Err(ApiError::new(StatusCode::CONFLICT,"evidence_corrupt","SHA-256 материала не совпадает. Скачивание оригинала остановлено"));
    }
    Ok(data)
}
fn no_store(mut response:Response)->Response {response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));response}

pub(crate) async fn download_evidence(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>)->ApiResult {
    user.require_permission("evidence.view")?;
    let meta=evidence_metadata(&st,id,eid).await?;
    let data=checked_bytes(&st,&user,id,eid).await?;
    let mut response=file_response("application/octet-stream",&format!("evidence-{eid}.bin"),data);
    let filename=meta["filename"].as_str().unwrap_or("evidence.bin");
    let encoded:String=filename.bytes().map(|b|if b.is_ascii_alphanumeric() || b"-_.".contains(&b) {(b as char).to_string()}else{format!("%{b:02X}")}).collect();
    if let Ok(value)=HeaderValue::from_str(&format!("attachment; filename=\"evidence-{eid}.bin\"; filename*=UTF-8''{encoded}")) {response.headers_mut().insert(header::CONTENT_DISPOSITION,value);}
    let mut db=st.db.acquire().await?;audit(&mut db,Some(user.id),"evidence.download",&format!("#{id}; материал #{eid}")).await;
    Ok(no_store(response))
}

pub(crate) async fn evidence_manifest(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>)->ApiResult {
    user.require_permission("evidence.view")?;
    let meta=evidence_metadata(&st,id,eid).await?;
    let manifest=json!({"schema":"tip-evidence-v1","evidence":meta,"digest_algorithm":"SHA-256"});
    Ok(no_store(file_response("application/json",&format!("evidence-{eid}.json"),serde_json::to_vec_pretty(&manifest).unwrap())))
}

pub(crate) async fn verify_evidence(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>)->ApiResult {
    user.require_permission("evidence.verify")?;
    checked_bytes(&st,&user,id,eid).await?;
    let mut db=st.db.acquire().await?;audit(&mut db,Some(user.id),"evidence.verify",&format!("#{id}; материал #{eid}")).await;
    ok(json!({"success":true,"intact":true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn calendar_dates_are_checked_without_silent_correction() {
        assert!(received_date_valid("2024-02-29"));assert!(received_date_valid("2026-12-02"));
        for date in ["2023-02-29","2026-04-31","0000-01-01","2026-1-01","яяяя-12-12","+123-01-01"] {assert!(!received_date_valid(date));}
    }
}
