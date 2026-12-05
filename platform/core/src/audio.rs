use super::*;

#[derive(Deserialize)]
struct AudioCapabilities {success:bool,available:bool,model_digest:Option<String>}
async fn audio_caps(st:&AppState)->Result<AudioCapabilities,ApiError>{
 let base=service_url(st,"ocr-service").await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"audio_unavailable","Сервис расшифровки недоступен"))?;
 let response=st.http.get(format!("{base}/api/v1/audio/capabilities")).header("x-service-token",st.service_token.as_str()).timeout(Duration::from_secs(5)).send().await.map_err(|_|ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"audio_unavailable","Сервис расшифровки недоступен"))?;
 response.error_for_status().map_err(|_|ApiError::bad("Сервис расшифровки недоступен"))?.json().await.map_err(|_|ApiError::bad("Неверное состояние сервиса расшифровки"))
}
pub(crate) async fn audio_capabilities(State(st):State<AppState>,user:AuthUser)->ApiResult{
 user.require_permission("audio.use")?;
 let available=audio_caps(&st).await.is_ok_and(|c|c.success&&c.available);
 ok(json!({"success":true,"available":available,"max_seconds":300,"max_file_bytes":5*1024*1024,"languages":["ru","kk","en"]}))
}
async fn audio_source(st:&AppState,user:&AuthUser,id:i64,eid:i64)->Result<(String,String),ApiError>{
 user.require_permission("audio.use")?;if user.must_enroll_2fa{return Err(ApiError::forbidden());}user.check_incident(st,id).await?;
 let row:Option<(String,Option<String>)>=sqlx::query_as("SELECT sha256,audio_mime FROM evidence WHERE incident_id=$1 AND id=$2").bind(id).bind(eid).fetch_optional(&st.db).await?;
 let(hash,mime)=row.ok_or_else(||ApiError::not_found("Материал"))?;
 Ok((hash,mime.ok_or_else(||ApiError::bad("Нужен сохранённый WAV, MP3, OGG или FLAC"))?))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AudioIn {language:String}
pub(crate) async fn start_audio(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>,headers:HeaderMap,ApiJson(input):ApiJson<AudioIn>)->ApiResult{
 if !["ru","kk","en"].contains(&input.language.as_str()){return Err(ApiError::bad("Язык аудио: ru/kk/en"));}
 let(hash,_)=audio_source(&st,&user,id,eid).await?;let caps=audio_caps(&st).await?;
 if !caps.success||!caps.available{return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"audio_unavailable","Не настроена локальная модель распознавания речи"));}
 let digest=caps.model_digest.filter(|d|d.len()==64&&d.bytes().all(|b|b.is_ascii_hexdigit())).ok_or_else(||ApiError::bad("Неизвестная версия модели распознавания"))?;
 enqueue_audio_job(&st,&user,Some(id),json!({"input":{"eid":eid,"hash":hash,"language":input.language,"model_digest":digest}}),&headers).await
}
pub(crate) async fn validate_audio_job(st:&AppState,user:&AuthUser,j:&Job)->Result<(),ApiError>{
 let(hash,_)=audio_source(st,user,j.incident_id.ok_or_else(||ApiError::not_found("Инцидент"))?,j.payload["input"]["eid"].as_i64().unwrap_or(0)).await?;
 if j.payload["input"]["hash"]!=hash{return Err(ApiError::new(StatusCode::CONFLICT,"job_source_changed","Исходное аудио изменилось"));}Ok(())
}
#[derive(Deserialize,Serialize)]
struct AudioSegment {start:f64,end:f64,text:String}
#[derive(Deserialize)]
struct AudioReply {success:bool,model_digest:String,engine:String,language:String,duration:f64,text:String,segments:Vec<AudioSegment>}
fn valid_audio_reply(v:&AudioReply,language:&str,digest:&str)->bool{
 if !v.success||v.model_digest!=digest||v.engine!="faster-whisper-1.2.1"||v.language!=language||!v.duration.is_finite()||v.duration<=0.0||v.duration>300.0||v.text.chars().any(|c|c.is_control()&&c!='\n'&&c!='\t')||v.text.chars().count()>50000||v.segments.len()>1000{return false;}
 let mut previous=0.0;
 for s in &v.segments{if !s.start.is_finite()||!s.end.is_finite()||s.start<previous||s.end<s.start||s.end>v.duration+0.25||s.text.trim().is_empty()||s.text.chars().count()>50000{return false;}previous=s.start;}
 v.segments.iter().map(|s|s.text.as_str()).collect::<Vec<_>>().join("\n")==v.text
}
pub(crate) async fn execute_audio(st:AppState,user:AuthUser,j:Job)->ApiResult{
 let id=j.incident_id.ok_or_else(||ApiError::not_found("Инцидент"))?;let input=&j.payload["input"];let eid=input["eid"].as_i64().unwrap_or(0);
 let(_,mime)=audio_source(&st,&user,id,eid).await?;let data=checked_bytes(&st,&user,id,eid).await?;drop(job_guard(&st).await?);
 let base=service_url(&st,"ocr-service").await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"audio_unavailable","Сервис расшифровки недоступен"))?;
 let language=input["language"].as_str().unwrap_or("");let digest=input["model_digest"].as_str().unwrap_or("");
 let mut response=st.http.post(format!("{base}/api/v1/audio/transcribe")).header("x-service-token",st.service_token.as_str()).header(header::CONTENT_TYPE,mime)
 .header("x-audio-language",language).header("x-audio-model",digest).header("x-job-id",format!("tip-job-{}",j.id)).timeout(Duration::from_secs(310)).body(data).send().await.map_err(|_|ApiError::new(StatusCode::GATEWAY_TIMEOUT,"service_timeout","Превышено время расшифровки"))?;
 if !response.status().is_success(){return Err(ApiError::new(if response.status().is_client_error(){response.status()}else{StatusCode::SERVICE_UNAVAILABLE},"audio_failed","Расшифровка не выполнена. Проверьте локальную модель, формат и длительность до 5 минут"));}
 let mut raw=Vec::new();while let Some(part)=response.chunk().await.map_err(|_|ApiError::bad("Неверный ответ аудиосервиса"))?{if raw.len()+part.len()>1024*1024{return Err(ApiError::bad("Расшифровка слишком большая"));}raw.extend_from_slice(&part);}
 let reply:AudioReply=serde_json::from_slice(&raw).map_err(|_|ApiError::new(StatusCode::BAD_GATEWAY,"audio_invalid_result","Неверный формат расшифровки"))?;
 if !valid_audio_reply(&reply,language,digest){return Err(ApiError::new(StatusCode::BAD_GATEWAY,"audio_invalid_result","Некорректный текст или отметки времени расшифровки"));}
 let Some(mut tx)=job_guard(&st).await?else{return Err(ApiError::forbidden())};
 let hash:Option<String>=sqlx::query_scalar("SELECT encode(sha256(data),'hex') FROM evidence WHERE incident_id=$1 AND id=$2 FOR SHARE").bind(id).bind(eid).fetch_optional(&mut *tx).await?;
 if hash.as_ref().is_none_or(|h|input["hash"]!=*h){return Err(ApiError::new(StatusCode::CONFLICT,"evidence_corrupt","Исходное аудио изменилось до сохранения результата"));}
 let tid:i64=sqlx::query_scalar("INSERT INTO audio_transcripts(evidence_id,source_sha256,language,model_digest,engine,duration,raw_text,segments,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id")
 .bind(eid).bind(hash.unwrap()).bind(language).bind(digest).bind(&reply.engine).bind(reply.duration).bind(&reply.text).bind(serde_json::to_value(&reply.segments).unwrap()).bind(user.id).fetch_one(&mut *tx).await?;
 audit(&mut tx,Some(user.id),"audio.transcribe",&format!("Материал #{eid}; расшифровка #{tid}")).await;tx.commit().await?;
 ok(json!({"success":true,"transcript_id":tid}))
}
async fn transcript(st:&AppState,user:&AuthUser,id:i64,eid:i64,tid:i64)->Result<Value,ApiError>{
 audio_source(st,user,id,eid).await?;
 let row:Option<Value>=sqlx::query_scalar("SELECT to_jsonb(t)-'created_by'-'reviewed_by'-'applied_by' FROM audio_transcripts t JOIN evidence e ON e.id=t.evidence_id WHERE t.id=$1 AND t.evidence_id=$2 AND t.source_sha256=e.sha256").bind(tid).bind(eid).fetch_optional(&st.db).await?;
 row.ok_or_else(||ApiError::not_found("Расшифровка"))
}
pub(crate) async fn list_audio(State(st):State<AppState>,user:AuthUser,Path((id,eid)):Path<(i64,i64)>)->ApiResult{
 audio_source(&st,&user,id,eid).await?;checked_bytes(&st,&user,id,eid).await?;
 let rows:Vec<i64>=sqlx::query_scalar("SELECT t.id FROM audio_transcripts t JOIN evidence e ON e.id=t.evidence_id WHERE t.evidence_id=$1 AND t.source_sha256=e.sha256 ORDER BY t.id DESC LIMIT 10").bind(eid).fetch_all(&st.db).await?;let mut items=Vec::new();
 for tid in rows{items.push(transcript(&st,&user,id,eid,tid).await?);}ok(json!({"success":true,"transcripts":items}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AudioReviewIn {expected_revision:i64,text:String}
pub(crate) async fn review_audio(State(st):State<AppState>,user:AuthUser,Path((id,eid,tid)):Path<(i64,i64,i64)>,ApiJson(input):ApiJson<AudioReviewIn>)->ApiResult{
 audio_source(&st,&user,id,eid).await?;checked_bytes(&st,&user,id,eid).await?;
 let text=input.text.trim();if text.is_empty()||text.chars().any(|c|c.is_control()&&c!='\n'&&c!='\t')||text.chars().count()>50000{return Err(ApiError::bad("Проверенный текст: от 1 до 50000 символов"));}
 let mut tx=st.db.begin().await?;
 sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;
 sqlx::query("SELECT id FROM incidents WHERE id=$1 FOR SHARE").bind(id).execute(&mut *tx).await?;
 let fresh=job_actor(&st,user.id).await?;audio_source(&st,&fresh,id,eid).await?;
 let changed=sqlx::query("UPDATE audio_transcripts SET reviewed_text=$1,reviewed_by=$2,reviewed_at=now(),revision=revision+1 WHERE id=$3 AND evidence_id=$4 AND revision=$5 AND applied_at IS NULL AND source_sha256=(SELECT sha256 FROM evidence WHERE id=$4)")
 .bind(text).bind(user.id).bind(tid).bind(eid).bind(input.expected_revision).execute(&mut *tx).await?.rows_affected();
 if changed==0{return Err(ApiError::new(StatusCode::CONFLICT,"audio_stale","Расшифровка изменена или уже добавлена в описание. Обновите страницу"));}
 audit(&mut tx,Some(user.id),"audio.review",&format!("Расшифровка #{tid}")).await;tx.commit().await?;ok(json!({"success":true,"transcript":transcript(&st,&user,id,eid,tid).await?}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AudioApplyIn {expected_revision:i64,expected_description:String}
pub(crate) async fn apply_audio(State(st):State<AppState>,user:AuthUser,Path((id,eid,tid)):Path<(i64,i64,i64)>,ApiJson(input):ApiJson<AudioApplyIn>)->ApiResult{
 user.require_permission("audio.apply")?;audio_source(&st,&user,id,eid).await?;checked_bytes(&st,&user,id,eid).await?;
 let mut tx=st.db.begin().await?;
 sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(user.id).execute(&mut *tx).await?;
 sqlx::query("SELECT id FROM incidents WHERE id=$1 FOR UPDATE").bind(id).execute(&mut *tx).await?;
 let fresh=job_actor(&st,user.id).await?;fresh.require_permission("audio.apply")?;audio_source(&st,&fresh,id,eid).await?;
 let row:Option<(Option<String>,i64,bool)>=sqlx::query_as("SELECT reviewed_text,revision,applied_at IS NOT NULL FROM audio_transcripts WHERE id=$1 AND evidence_id=$2 AND source_sha256=(SELECT sha256 FROM evidence WHERE id=$2) FOR UPDATE").bind(tid).bind(eid).fetch_optional(&mut *tx).await?;
 let(text,revision,applied)=row.ok_or_else(||ApiError::not_found("Расшифровка"))?;
 if revision!=input.expected_revision||applied{return Err(ApiError::new(StatusCode::CONFLICT,"audio_stale","Расшифровка изменена или уже добавлена"));}
 let text=text.filter(|v|!v.trim().is_empty()).ok_or_else(||ApiError::bad("Сначала проверьте и сохраните текст расшифровки"))?;
 let next=format!("{}{}[Расшифровка материала #{eid}, запись #{tid}]\n{text}",input.expected_description.trim_end(),if input.expected_description.trim().is_empty(){""}else{"\n\n"});
 if next.chars().count()>100000{return Err(ApiError::bad("Общее описание превышает 100000 символов"));}
 let changed=sqlx::query("UPDATE incidents SET description=$1 WHERE id=$2 AND description=$3").bind(next).bind(id).bind(&input.expected_description).execute(&mut *tx).await?.rows_affected();
 if changed==0{return Err(ApiError::new(StatusCode::CONFLICT,"audio_description_stale","Описание изменилось. Обновите карточку перед добавлением"));}
 sqlx::query("UPDATE audio_transcripts SET applied_at=now(),applied_by=$1,revision=revision+1 WHERE id=$2").bind(user.id).bind(tid).execute(&mut *tx).await?;
 event(&mut tx,id,Some(user.id),"audio_added",&format!("Материал #{eid}; расшифровка #{tid}")).await?;audit(&mut tx,Some(user.id),"audio.apply",&format!("#{id}; расшифровка #{tid}")).await;tx.commit().await?;
 ok(json!({"success":true}))
}
pub(crate) async fn audio_job_result(st:&AppState,user:&AuthUser,j:&Job)->Result<Value,ApiError>{
 let Some(value)=&j.result else{return Ok(Value::Null)};let id=j.incident_id.ok_or_else(||ApiError::not_found("Инцидент"))?;let eid=j.payload["input"]["eid"].as_i64().unwrap_or(0);checked_bytes(st,user,id,eid).await?;
 Ok(json!({"success":true,"transcript":transcript(st,user,id,eid,value["transcript_id"].as_i64().unwrap_or(0)).await?}))
}
