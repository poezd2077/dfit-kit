use super::*;

const ALGORITHM:&str="tip-image-v1";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImageAction {}
#[derive(Deserialize)]
struct Fingerprint {success:bool,algorithm:String,phash:String,dhash:String,pixels_sha256:String,width:i32,height:i32,informative:bool}
fn valid_fingerprint(v:&Fingerprint)->bool{
    v.success&&v.algorithm==ALGORITHM&&[&v.phash,&v.dhash].iter().all(|s|s.len()==64&&s.bytes().all(|b|b==b'0'||b==b'1'))
        &&v.pixels_sha256.len()==64&&v.pixels_sha256.bytes().all(|b|b.is_ascii_hexdigit())&&v.width>0&&v.height>0&&v.width<=20000&&v.height<=20000&&i64::from(v.width)*i64::from(v.height)<=20000000
}
async fn image_source(st:&AppState,user:&AuthUser,id:i64,eid:i64)->Result<(String,String),ApiError>{
    user.require_permission("images.compare")?;user.check_incident(st,id).await?;
    let row:Option<(String,Option<String>)>=sqlx::query_as("SELECT sha256,image_mime FROM evidence WHERE incident_id=$1 AND id=$2").bind(id).bind(eid).fetch_optional(&st.db).await?;
    let(hash,mime)=row.ok_or_else(||ApiError::not_found("Материал"))?;
    Ok((hash,mime.ok_or_else(||ApiError::bad("Для сравнения нужен сохранённый PNG или JPEG"))?))
}
async fn image_coverage(st:&AppState,user:&AuthUser)->Result<Value,ApiError>{
    let(total,prepared,invalid):(i64,i64,i64)=sqlx::query_as(&format!("SELECT count(*),count(*) FILTER(WHERE f.state='ready'),count(*) FILTER(WHERE f.state='invalid') FROM evidence e JOIN incidents i ON i.id=e.incident_id LEFT JOIN image_fingerprints f ON f.evidence_id=e.id AND f.sha256=e.sha256 WHERE e.image_mime IS NOT NULL AND {}",user.incident_filter("i"))).fetch_one(&st.db).await?;
    Ok(json!({"total":total,"prepared":prepared,"invalid":invalid}))
}
pub(crate) async fn image_status(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult{
    user.require_permission("images.compare")?;user.check_incident(&st,id).await?;
    ok(json!({"success":true,"coverage":image_coverage(&st,&user).await?}))
}
pub(crate) async fn prepare_images(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,headers:HeaderMap,ApiJson(_):ApiJson<ImageAction>)->ApiResult{
    user.require_permission("images.compare")?;user.check_incident(&st,id).await?;
    let rows:Vec<(i64,i64,String)>=sqlx::query_as(&format!("SELECT e.id,e.incident_id,e.sha256 FROM evidence e JOIN incidents i ON i.id=e.incident_id LEFT JOIN image_fingerprints f ON f.evidence_id=e.id AND f.sha256=e.sha256 WHERE e.image_mime IS NOT NULL AND f.evidence_id IS NULL AND {} ORDER BY (e.incident_id=$1) DESC,e.id LIMIT 20",user.incident_filter("i"))).bind(id).fetch_all(&st.db).await?;
    if rows.is_empty(){return ok(json!({"success":true,"prepared":0}));}
    let records:Vec<Value>=rows.into_iter().map(|(eid,id,hash)|json!({"id":id,"eid":eid,"hash":hash})).collect();
    enqueue_job(&st,&user,"image_index",Some(id),json!({"input":{"records":records}}),0,0,&headers).await
}
pub(crate) async fn start_image_search(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>,headers:HeaderMap,ApiJson(_):ApiJson<ImageAction>)->ApiResult{
    let(hash,_)=image_source(&st,&user,id,eid).await?;
    enqueue_job(&st,&user,"image_search",Some(id),json!({"input":{"eid":eid,"hash":hash}}),0,0,&headers).await
}
pub(crate) async fn validate_image_job(st:&AppState,user:&AuthUser,j:&Job)->Result<(),ApiError>{
    if j.kind=="image_search"{
        let(hash,_)=image_source(st,user,j.incident_id.unwrap(),j.payload["input"]["eid"].as_i64().unwrap_or(0)).await?;
        if j.payload["input"]["hash"]!=hash{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Исходный материал изменился"));}
    }Ok(())
}
async fn prepare_one(st:&AppState,user:&AuthUser,id:i64,eid:i64,expected:&str)->Result<bool,ApiError>{
    let(hash,mime)=image_source(st,user,id,eid).await?;
    if hash!=expected{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Материал изменился"));}
    let data=checked_bytes(st,user,id,eid).await?;
    let cached:Option<String>=sqlx::query_scalar("SELECT state FROM image_fingerprints WHERE evidence_id=$1 AND sha256=$2").bind(eid).bind(&hash).fetch_optional(&st.db).await?;
    if let Some(state)=cached{return Ok(state=="ready");}
    drop(job_guard(st).await?);
    let base=service_url(st,"ocr-service").await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"image_service_unavailable","Сервис обработки изображений недоступен"))?;
    let response=st.http.post(format!("{base}/api/v1/images/fingerprint")).header("x-service-token",st.service_token.as_str()).header(header::CONTENT_TYPE,mime).timeout(Duration::from_secs(20)).body(data).send().await.map_err(|_|ApiError::new(StatusCode::GATEWAY_TIMEOUT,"service_timeout","Обработка изображения не ответила вовремя"))?;
    let status=response.status();
    if !status.is_success()&&status!=StatusCode::UNPROCESSABLE_ENTITY{return Err(ApiError::new(if status.is_client_error(){status}else{StatusCode::SERVICE_UNAVAILABLE},"image_service_unavailable","Сервис не смог обработать изображение"));}
    let fp=if status==StatusCode::UNPROCESSABLE_ENTITY{None}else{
        let data:Fingerprint=response.json().await.map_err(|_|ApiError::new(StatusCode::BAD_GATEWAY,"image_invalid_result","Неверный отпечаток изображения"))?;
        if !valid_fingerprint(&data){return Err(ApiError::new(StatusCode::BAD_GATEWAY,"image_invalid_result","Неверный отпечаток изображения"));}Some(data)
    };
    let Some(mut tx)=job_guard(st).await? else{return Err(ApiError::forbidden())};
    sqlx::query("SELECT id FROM incidents WHERE id=$1 FOR SHARE").bind(id).execute(&mut *tx).await?;
    let fresh=job_actor(st,user.id).await?;let(current,_)=image_source(st,&fresh,id,eid).await?;
    if current!=hash{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Материал изменился до сохранения отпечатка"));}
    sqlx::query("INSERT INTO image_fingerprints(evidence_id,sha256,algorithm,state,phash,dhash,pixels_sha256,width,height,informative) VALUES($1,$2,$3,$4,$5::text::bit(64),$6::text::bit(64),$7,$8,$9,$10) ON CONFLICT(evidence_id) DO UPDATE SET sha256=$2,algorithm=$3,state=$4,phash=$5::text::bit(64),dhash=$6::text::bit(64),pixels_sha256=$7,width=$8,height=$9,informative=$10,prepared_at=now()")
        .bind(eid).bind(hash).bind(ALGORITHM).bind(if fp.is_some(){"ready"}else{"invalid"}).bind(fp.as_ref().map(|v|&v.phash)).bind(fp.as_ref().map(|v|&v.dhash)).bind(fp.as_ref().map(|v|&v.pixels_sha256)).bind(fp.as_ref().map(|v|v.width)).bind(fp.as_ref().map(|v|v.height)).bind(fp.as_ref().is_some_and(|v|v.informative)).execute(&mut *tx).await?;
    tx.commit().await?;Ok(fp.is_some())
}
pub(crate) async fn execute_images(st:AppState,user:AuthUser,j:Job)->ApiResult{
    if j.kind=="image_index"{
        let records=j.payload["input"]["records"].as_array().ok_or_else(||ApiError::bad("Нет списка материалов"))?;let(mut prepared,mut invalid)=(0,0);
        for r in records{
            let fresh=job_actor(&st,user.id).await?;
            if prepare_one(&st,&fresh,r["id"].as_i64().unwrap_or(0),r["eid"].as_i64().unwrap_or(0),r["hash"].as_str().unwrap_or("")).await?{prepared+=1;}else{invalid+=1;}
            sqlx::query("UPDATE jobs SET progress=$2 WHERE id=$1 AND state='running'").bind(j.id).bind(json!({"completed":prepared+invalid,"total":records.len()})).execute(&st.db).await?;
        }return ok(json!({"success":true,"prepared":prepared,"invalid":invalid}));
    }
    let ready=prepare_one(&st,&user,j.incident_id.unwrap(),j.payload["input"]["eid"].as_i64().unwrap_or(0),j.payload["input"]["hash"].as_str().unwrap_or("")).await?;
    if !ready{return Err(ApiError::bad("Изображение повреждено, анимировано или не поддерживается. Доступно сравнение точных копий"));}
    // История хранит только факт выполнения: выдача всегда пересчитывается по текущим правам.
    ok(json!({"success":true}))
}
pub(crate) async fn exact_image_matches(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>)->ApiResult{
    image_source(&st,&user,id,eid).await?;checked_bytes(&st,&user,id,eid).await?;
    ok(image_results(&st,&user,id,eid,false).await?)
}
async fn image_results(st:&AppState,user:&AuthUser,id:i64,eid:i64,perceptual:bool)->Result<Value,ApiError>{
    let(hash,_)=image_source(st,user,id,eid).await?;
    type Row=(i64,i64,String,String,String,String,Option<i64>,Option<i64>);
    let rows:Vec<Row>=sqlx::query_as(&format!("WITH candidates AS MATERIALIZED (
        SELECT e.id,e.incident_id,e.filename,i.title,e.sha256,e.data,
        CASE WHEN e.sha256=$2 THEN 'exact' WHEN f.pixels_sha256=s.pixels_sha256 THEN 'pixels' ELSE 'similar' END AS kind,
        bit_count(f.phash # s.phash) AS ph,bit_count(f.dhash # s.dhash) AS dh
        FROM evidence e JOIN incidents i ON i.id=e.incident_id
        LEFT JOIN image_fingerprints f ON f.evidence_id=e.id AND f.sha256=e.sha256 AND f.state='ready'
        LEFT JOIN image_fingerprints s ON s.evidence_id=$1 AND s.sha256=$2 AND s.state='ready'
        WHERE e.id<>$1 AND e.image_mime IS NOT NULL AND {scope} AND (e.sha256=$2 OR ($3 AND f.algorithm=s.algorithm AND
            (f.pixels_sha256=s.pixels_sha256 OR (f.informative AND s.informative AND bit_count(f.phash # s.phash)<=8 AND bit_count(f.dhash # s.dhash)<=10 AND abs((f.width::double precision/f.height)/(s.width::double precision/s.height)-1)<=0.1))))
        ORDER BY (e.sha256=$2) DESC,(f.pixels_sha256=s.pixels_sha256) DESC NULLS LAST,bit_count(f.phash # s.phash),e.id LIMIT 51)
        SELECT id,incident_id,filename,title,sha256,kind,ph,dh FROM candidates WHERE encode(sha256(data),'hex')=sha256",scope=user.incident_filter("i")))
        .bind(eid).bind(&hash).bind(perceptual).fetch_all(&st.db).await?;
    let more=rows.len()>50;
    let matches:Vec<Value>=rows.into_iter().take(50).map(|(eid,id,filename,title,hash,kind,ph,dh)|json!({"evidence_id":eid,"incident_id":id,"filename":filename,"title":title,"sha256":hash,"kind":kind,"phash_distance":ph,"dhash_distance":dh})).collect();
    Ok(json!({"success":true,"matches":matches,"more":more,"coverage":image_coverage(st,user).await?,"perceptual":perceptual}))
}
pub(crate) async fn image_job_result(st:&AppState,user:&AuthUser,j:&Job)->Result<Value,ApiError>{
    if j.result.is_none(){return Ok(Value::Null);}
    if j.kind=="image_index"{return Ok(json!({"success":true,"coverage":image_coverage(st,user).await?}));}
    let eid=j.payload["input"]["eid"].as_i64().unwrap_or(0);checked_bytes(st,user,j.incident_id.unwrap(),eid).await?;
    image_results(st,user,j.incident_id.unwrap(),eid,true).await
}
#[cfg(test)]mod tests{use super::*;#[test]fn malformed_fingerprints_are_rejected(){let mut fp=Fingerprint{success:true,algorithm:ALGORITHM.into(),phash:"0".repeat(64),dhash:"1".repeat(64),pixels_sha256:"a".repeat(64),width:100,height:100,informative:true};assert!(valid_fingerprint(&fp));fp.phash="z".repeat(64);assert!(!valid_fingerprint(&fp));}}
