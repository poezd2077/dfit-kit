//! Шлюз инструментов агента: авторизация API, ограниченные сегменты, без произвольных HTTP/SQL.
use super::*;
fn tool_access(user:&AuthUser)->Result<(),ApiError>{user.require_permission("assistant.use")?;user.require_permission("data.personal")?;if user.must_enroll_2fa{return Err(ApiError::forbidden());}Ok(())}
fn tool_short(text:&str,n:usize)->String{text.chars().take(n).collect()}
fn query_words(query:&str)->String{
 let stop=["какие","какой","покажи","расскажи","найди","про","для","что","это","есть","about","show","what","the","найти","меня","этого","подробнее"];
 query.split(|c:char|!c.is_alphanumeric()).filter(|w|w.chars().count()>2&&!stop.contains(&w.to_lowercase().as_str())).take(8).map(|w|w.to_lowercase()).collect::<Vec<_>>().join(" | ")
}
pub(crate) async fn legacy_assistant_document(st:&AppState,user:&AuthUser,kind:&str,id:i64)->Result<Value,ApiError>{
 tool_access(user)?;
 if kind=="overview"{
  let mut counts=serde_json::Map::new();
  for(key,permission,table,alias,filter)in [("incidents","incidents.view","incidents","i",user.incident_filter("i")),("requests","requests.view","requests","r",user.request_filter("r")),("findings","findings.view","findings","f",user.finding_filter("f")),("services","services.view","services","s","s.deleted_at IS NULL".into())]{
   if user.can(permission){let count:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {table} {alias} WHERE {filter}")).fetch_one(&st.db).await?;counts.insert(key.into(),json!(count));}
  }
  let text=Value::Object(counts).to_string();return Ok(json!({"id":"overview:0","kind":"overview","record_id":0,"path":"/","hash":sha256_hex(&text),"text":text}));
 }
 let (permission,table,alias,fields,filter)=match kind{
 "incident"=>("incidents.view","incidents","i","jsonb_build_object('id',i.id,'title',i.title,'description',left(i.description,1800),'status',i.status,'priority',i.priority)",format!("{} AND i.merged_into IS NULL AND NOT (COALESCE(array_to_string(i.tags,','),'') ~* '(^|,)(load[^,]*|нагруз[^,]*|synthetic[^,]*|demo)(,|$)' OR i.title ~* '^(нагруз|load.?test|synthetic|демо)' OR i.description ~* '^(синтетическ|нагрузочн|load.?test|demo)' OR EXISTS(SELECT 1 FROM users u WHERE u.id=i.created_by AND u.email LIKE '%@tip-demo.test'))",user.incident_filter("i"))),
 "request"=>("requests.view","requests","r","jsonb_build_object('id',r.id,'title',r.title,'description',left(r.description,1800),'status',r.status,'indicators',r.indicators)",user.request_filter("r")),
 "finding"=>("findings.view","findings","f","jsonb_build_object('id',f.id,'type',f.type,'value',f.value,'context',left(f.context,1000),'source',f.source,'status',f.status)",user.finding_filter("f")),
 "service"=>("services.view","services","s","jsonb_build_object('id',s.id,'name',s.name,'status',s.status,'enabled',s.enabled,'api_version',s.api_version)","s.deleted_at IS NULL".into()),
 "user"=>("users.view","users","u","jsonb_build_object('id',u.id,'username',u.username,'role',u.role,'department_id',u.department_id)","TRUE".into()),
 "audit"=>("audit.view","audit_log","a","jsonb_build_object('id',a.id,'action',a.action,'created_at',a.created_at)","TRUE".into()),
 _=>return Err(ApiError::bad("Инструмент чтения не разрешён"))};
 user.require_permission(permission)?;
 let mut data:Value=sqlx::query_scalar(&format!("SELECT {fields} FROM {table} {alias} WHERE {alias}.id=$1 AND {filter}")).bind(id).fetch_optional(&st.db).await?.ok_or_else(||ApiError::not_found("Источник"))?;
 if kind=="incident"{
  if user.can("indicators.view"){let items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('type',type,'value',value) FROM indicators WHERE incident_id=$1 ORDER BY id LIMIT 20").bind(id).fetch_all(&st.db).await?;data["indicators"]=json!(items);}
  if user.can("osint.run")&&user.can("indicators.view"){
   let rows:Vec<(String,String)>=sqlx::query_as("SELECT type,value FROM indicators WHERE incident_id=$1 ORDER BY id LIMIT 5").bind(id).fetch_all(&st.db).await?;let mut saved=Vec::new();
   for(kind,value)in rows{let(k,v)=osint_target(&kind,&value).unwrap_or((kind,value));let cache:Option<Value>=sqlx::query_scalar("SELECT jsonb_build_object('type',type,'value',value,'offline',left(offline,600),'mentions',left(mentions,600),'offline_at',offline_at,'mentions_at',mentions_at) FROM indicator_osint WHERE type=$1 AND value=$2").bind(k).bind(v).fetch_optional(&st.db).await?;if let Some(cache)=cache{saved.push(cache);}}
   data["saved_osint"]=json!(saved);
  }
  if user.can("audio.use")&&user.can("evidence.view"){
   let texts:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',a.id,'evidence_id',a.evidence_id,'text',left(a.reviewed_text,600),'language',a.language) FROM audio_transcripts a JOIN evidence e ON e.id=a.evidence_id WHERE e.incident_id=$1 AND a.reviewed_text IS NOT NULL AND a.source_sha256=e.sha256 ORDER BY a.id DESC LIMIT 2").bind(id).fetch_all(&st.db).await?;data["reviewed_audio"]=json!(texts);
  }
  if user.can("networks.view")&&user.can("indicators.view"){
   let neighbors:Vec<i64>=sqlx::query_scalar(&format!("SELECT DISTINCT other.incident_id FROM indicators x JOIN indicators other ON other.type=x.type AND other.value=x.value JOIN incidents i ON i.id=other.incident_id WHERE x.incident_id=$1 AND other.incident_id<>$1 AND {} LIMIT 8",user.incident_filter("i"))).bind(id).fetch_all(&st.db).await?;data["neighbors_by_shared_indicators"]=json!(neighbors);
  }
  if user.can("evidence.view"){let items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'filename',filename,'sha256',sha256,'source',source) FROM evidence WHERE incident_id=$1 ORDER BY id DESC LIMIT 3").bind(id).fetch_all(&st.db).await?;data["evidence"]=json!(items);}
 }
 let text=serde_json::to_string(&data).map_err(|_|ApiError::bad("Неверный источник"))?;
 let path=match kind{"incident"=>format!("/incidents/{id}"),"request"=>"/requests".into(),"finding"=>"/findings".into(),"service"=>"/services".into(),"user"=>"/users".into(),_=>"/audit".into()};
 Ok(json!({"id":format!("{kind}:{id}"),"kind":kind,"record_id":id,"path":path,"text":tool_short(&text,3200),"hash":sha256_hex(&text)}))
}

#[derive(Clone,Deserialize,Serialize)]#[serde(deny_unknown_fields)]
pub(crate) struct AgentToolCall{pub(crate) tool:String,pub(crate) args:Value}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct ToolSearch{kind:String,query:String,before:Option<i64>}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct ToolRead{kind:String,id:i64,#[serde(default="summary_segment")]segment:String}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct ToolKind{kind:String}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]struct ToolIncident{incident_id:i64}
fn summary_segment()->String{"summary".into()}
fn collection(kind:&str)->Result<(&'static str,&'static str,&'static str,&'static str),ApiError>{
 match kind{
 "incident"=>Ok(("incidents.view","incidents","i","to_tsvector('simple',i.title||' '||i.description)")),
 "request"=>Ok(("requests.view","requests","r","to_tsvector('simple',r.title||' '||r.description)")),
 "finding"=>Ok(("findings.view","findings","f","to_tsvector('simple',f.value||' '||f.context)")),
 "service"=>Ok(("services.view","services","s","to_tsvector('simple',s.name)")),
 "user"=>Ok(("users.view","users","u","to_tsvector('simple',u.username)")),
 "audit"=>Ok(("audit.view","audit_log","a","to_tsvector('simple',a.action)")),
 _=>Err(ApiError::bad("Раздел инструмента не разрешён"))}
}
fn tool_filter(user:&AuthUser,kind:&str)->String{match kind{"incident"=>format!("{} AND i.merged_into IS NULL AND NOT(COALESCE(array_to_string(i.tags,','),'') ~* '(^|,)(load[^,]*|нагруз[^,]*|synthetic[^,]*|demo)(,|$)' OR i.title ~* '^(нагруз|load.?test|synthetic|демо)' OR i.description ~* '^(синтетическ|нагрузочн|load.?test|demo)' OR EXISTS(SELECT 1 FROM users owner WHERE owner.id=i.created_by AND owner.email LIKE '%@tip-demo.test'))",user.incident_filter("i")),"request"=>user.request_filter("r"),"finding"=>user.finding_filter("f"),"service"=>"s.deleted_at IS NULL".into(),_=>"TRUE".into()}}
pub(crate) fn agent_tool_catalog(user:&AuthUser)->Value{
 let kinds:Vec<&str>=["incident","request","finding","service","user","audit"].into_iter().filter(|k|collection(k).is_ok_and(|(p,_,_,_)|user.can(p))).collect();
 let mut segments=vec!["summary"];
 if user.can("incidents.view"){
  if user.can("indicators.view"){segments.push("indicators");if user.can("osint.view"){segments.push("osint");}}
  if user.can("evidence.view"){segments.push("evidence");if user.can("audio.use"){segments.push("audio");}}
 }
 let mut tools=vec![json!({"tool":"search","description":"Find at most 3 accessible records in ONE collection using words or #ID; no empty query. Use before for the next page.","args":{"kind":kinds,"query":"words or #ID","before":"optional positive integer"}}),json!({"tool":"read","description":"Read ONE record segment. summary is default; incident segments indicators, osint, evidence, audio require their own permissions.","args":{"kind":kinds,"id":"positive integer","segment":segments}}),json!({"tool":"count","description":"Read the accessible record count of ONE collection, without records.","args":{"kind":kinds}})];
 if user.can("networks.view")&&user.can("incidents.view")&&user.can("indicators.view"){tools.push(json!({"tool":"relationships","description":"Find possible connections for ONE incident using Search Service, within accessible candidates. Read only; no external search.","args":{"incident_id":"positive integer"}}));}
 json!({"tools":tools,"api":{"method":"POST","path":"/api/v1/assistant/tools"},"limits":{"calls":3,"sources":8,"context_chars":6000,"results_per_search":3,"candidates":64,"model_calls":2}})
}
pub(crate) async fn list_agent_tools(State(st):State<AppState>,user:AuthUser)->ApiResult{let actor=job_actor(&st,user.id).await?;tool_access(&actor)?;ok(json!({"success":true,"catalog":agent_tool_catalog(&actor)}))}
pub(crate) async fn call_agent_tool(State(st):State<AppState>,user:AuthUser,ApiJson(call):ApiJson<AgentToolCall>)->ApiResult{let result=execute_agent_tool(&st,user.id,&call).await?;ok(json!({"success":true,"result":result}))}
async fn segment_document(st:&AppState,user:&AuthUser,kind:&str,id:i64,segment:&str)->Result<Value,ApiError>{
 tool_access(user)?;
 if kind=="indicator"{
  if segment!="summary"{return Err(ApiError::bad("Неверный сегмент индикатора"));}
  user.require_permission("incidents.view")?;user.require_permission("indicators.view")?;
  let row:Option<(i64,Value)>=sqlx::query_as(&format!("SELECT i.id,jsonb_build_object('id',x.id,'type',x.type,'value',x.value) FROM indicators x JOIN incidents i ON i.id=x.incident_id WHERE x.id=$1 AND {}",tool_filter(user,"incident"))).bind(id).fetch_optional(&st.db).await?;
  let(parent,data)=row.ok_or_else(||ApiError::not_found("Индикатор"))?;let text=data.to_string();return Ok(json!({"version":2,"id":format!("indicator:{id}:summary"),"kind":"indicator","record_id":id,"incident_id":parent,"segment":"summary","path":format!("/incidents/{parent}"),"hash":sha256_hex(&text),"text":text}));
 }
 if id<=0{return Err(ApiError::bad("Нужен положительный ID"));}
 let(permission,table,alias,_)=collection(kind)?;user.require_permission(permission)?;
 let fields=match kind{"incident"=>"jsonb_build_object('id',i.id,'title',i.title,'description',left(i.description,1000),'status',i.status,'priority',i.priority)","request"=>"jsonb_build_object('id',r.id,'title',r.title,'description',left(r.description,1000),'status',r.status)","finding"=>"jsonb_build_object('id',f.id,'type',f.type,'value',f.value,'context',left(f.context,800),'status',f.status,'source',f.source)","service"=>"jsonb_build_object('id',s.id,'name',s.name,'enabled',s.enabled,'status',s.status)","user"=>"jsonb_build_object('id',u.id,'username',u.username,'role',u.role)",_=>"jsonb_build_object('id',a.id,'action',a.action,'created_at',a.created_at)"};
 let mut data:Value=sqlx::query_scalar(&format!("SELECT {fields} FROM {table} {alias} WHERE {alias}.id=$1 AND {}",tool_filter(user,kind))).bind(id).fetch_optional(&st.db).await?.ok_or_else(||ApiError::not_found("Источник"))?;
 if segment!="summary"{
  if kind!="incident"{return Err(ApiError::bad("Дополнительный сегмент доступен только для инцидента"));}
  data=match segment{
   "indicators"=>{user.require_permission("indicators.view")?;json!(sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'type',type,'value',value) FROM indicators WHERE incident_id=$1 ORDER BY id LIMIT 12").bind(id).fetch_all(&st.db).await?)},
   "evidence"=>{user.require_permission("evidence.view")?;json!(sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'filename',filename,'sha256',sha256) FROM evidence WHERE incident_id=$1 ORDER BY id DESC LIMIT 3").bind(id).fetch_all(&st.db).await?)},
   "audio"=>{user.require_permission("audio.use")?;user.require_permission("evidence.view")?;json!(sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',a.id,'text',left(a.reviewed_text,700)) FROM audio_transcripts a JOIN evidence e ON e.id=a.evidence_id WHERE e.incident_id=$1 AND a.reviewed_text IS NOT NULL AND a.source_sha256=e.sha256 ORDER BY a.id DESC LIMIT 2").bind(id).fetch_all(&st.db).await?)},
   "osint"=>{user.require_permission("osint.view")?;user.require_permission("indicators.view")?;let rows:Vec<(String,String)>=sqlx::query_as("SELECT type,value FROM indicators WHERE incident_id=$1 ORDER BY id LIMIT 3").bind(id).fetch_all(&st.db).await?;let mut saved=Vec::new();for(k,v)in rows{let(k,v)=osint_target(&k,&v).unwrap_or((k,v));let cache:Option<Value>=sqlx::query_scalar("SELECT jsonb_build_object('type',type,'value',value,'offline',left(offline,500),'mentions',left(mentions,500),'offline_at',offline_at,'mentions_at',mentions_at) FROM indicator_osint WHERE type=$1 AND value=$2").bind(k).bind(v).fetch_optional(&st.db).await?;if let Some(cache)=cache{saved.push(cache);}}json!(saved)},
   _=>return Err(ApiError::bad("Сегмент инструмента не разрешён"))};
 }
 let text=data.to_string();let path=match kind{"incident"=>format!("/incidents/{id}"),"request"=>"/requests".into(),"finding"=>"/findings".into(),"service"=>"/services".into(),"user"=>"/users".into(),_=>"/audit".into()};
 Ok(json!({"version":2,"id":format!("{kind}:{id}:{segment}"),"kind":kind,"record_id":id,"segment":segment,"path":path,"text":tool_short(&text,1800),"hash":sha256_hex(&text)}))
}
pub(crate) async fn validate_tool_source(st:&AppState,user:&AuthUser,source:&Value)->Result<Value,ApiError>{
 if source["version"]==2{if source["kind"]=="count"{tool_access(user)?;user.require_permission(collection(source["collection"].as_str().unwrap_or(""))?.0)?;return Ok(source.clone());}return segment_document(st,user,source["kind"].as_str().unwrap_or(""),source["record_id"].as_i64().unwrap_or(0),source["segment"].as_str().unwrap_or("summary")).await;}
 legacy_assistant_document(st,user,source["kind"].as_str().unwrap_or(""),source["record_id"].as_i64().unwrap_or(0)).await
}
pub(crate) async fn execute_agent_tool(st:&AppState,owner:i64,call:&AgentToolCall)->Result<Value,ApiError>{
 let _permit=st.agent_tool_slots.clone().try_acquire_owned().map_err(|_|ApiError::new(StatusCode::TOO_MANY_REQUESTS,"tool_busy","Инструменты заняты. Повторите позже"))?;
 tokio::time::timeout(Duration::from_secs(8),execute_agent_tool_inner(st,owner,call)).await.map_err(|_|ApiError::new(StatusCode::GATEWAY_TIMEOUT,"tool_timeout","Превышен срок инструмента"))?
}
async fn execute_agent_tool_inner(st:&AppState,owner:i64,call:&AgentToolCall)->Result<Value,ApiError>{
 if serde_json::to_vec(call).map_or(true,|v|v.len()>2048){return Err(ApiError::bad("Аргументы инструмента слишком большие"));}
 let actor=job_actor(st,owner).await?;actor.enforce_route("POST","/api/v1/assistant/tools")?;tool_access(&actor)?;
 // Та же граница авторизации используется HTTP-маршрутом и исполнителем агента.
 let mut tx=st.db.begin().await?;sqlx::query("SELECT id FROM users WHERE id=$1 FOR SHARE").bind(owner).execute(&mut *tx).await?;
 let actor=job_actor(st,owner).await?;tool_access(&actor)?;
 let result=match call.tool.as_str(){
  "search"=>{let a:ToolSearch=serde_json::from_value(call.args.clone()).map_err(|_|ApiError::bad("Неверные аргументы поиска"))?;if a.query.trim().is_empty()||a.query.chars().count()>200||a.before.is_some_and(|id|id<=0){return Err(ApiError::bad("Нужны слова или ID; не более 200 символов"));}let(p,table,alias,expr)=collection(&a.kind)?;actor.require_permission(p)?;let exact=a.query.trim().trim_start_matches('#').parse::<i64>().ok();let q=query_words(&a.query);if exact.is_none()&&q.is_empty(){return Err(ApiError::bad("Уточните слова поиска"));}
   let ids:Vec<i64>=sqlx::query_scalar(&format!("SELECT {alias}.id FROM {table} {alias} WHERE {} AND ($3::bigint IS NULL OR {alias}.id<$3) AND (($2::bigint IS NOT NULL AND {alias}.id=$2) OR ($2::bigint IS NULL AND {expr} @@ to_tsquery('simple',$1))) ORDER BY {alias}.id DESC LIMIT 4",tool_filter(&actor,&a.kind))).bind(q).bind(exact).bind(a.before).fetch_all(&st.db).await?;let next=if ids.len()>3{Some(ids[2])}else{None};let mut docs=Vec::new();for id in ids.into_iter().take(3){docs.push(segment_document(st,&actor,&a.kind,id,"summary").await?);}json!({"sources":docs,"next_before":next,"truncated":next.is_some()})},
  "read"=>{let a:ToolRead=serde_json::from_value(call.args.clone()).map_err(|_|ApiError::bad("Неверные аргументы чтения"))?;json!({"sources":[segment_document(st,&actor,&a.kind,a.id,&a.segment).await?]})},
  "count"=>{let a:ToolKind=serde_json::from_value(call.args.clone()).map_err(|_|ApiError::bad("Неверные аргументы счётчика"))?;let(p,table,alias,_)=collection(&a.kind)?;actor.require_permission(p)?;let count:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {table} {alias} WHERE {}",tool_filter(&actor,&a.kind))).fetch_one(&st.db).await?;let text=json!({"collection":a.kind,"count":count}).to_string();json!({"sources":[{"version":2,"id":format!("count:{}",a.kind),"kind":"count","collection":a.kind,"text":text,"path":"/assistant","hash":sha256_hex(&text)}]})},
  "relationships"=>{let a:ToolIncident=serde_json::from_value(call.args.clone()).map_err(|_|ApiError::bad("Неверные аргументы связей"))?;bounded_relationships(st,&actor,a.incident_id).await?},
  _=>return Err(ApiError::bad("Инструмент не разрешён. Произвольные URL, SQL и команды не принимаются"))};
 tx.commit().await?;Ok(result)
}
const AGENT_HOST:&str="lower(regexp_replace(split_part(split_part(regexp_replace(x.value,'^[A-Za-z]+://',''), '/',1),':',1),'^www\\.',''))";
fn web_host(kind:&str,value:&str)->Option<String>{if !["domain","url"].contains(&kind){return None;}let u=reqwest::Url::parse(&if kind=="domain"{format!("https://{value}")}else{value.into()}).ok()?;Some(u.host_str()?.trim_start_matches("www.").to_lowercase())}
fn near_domain(a:&str,b:&str)->bool{if a.len()>253||b.len()>253||a.len().min(b.len())<6{return false;}let mut row:Vec<usize>=(0..=b.chars().count()).collect();for(i,x)in a.chars().enumerate(){let mut next=vec![i+1];for(j,y)in b.chars().enumerate(){next.push((row[j]+usize::from(x!=y)).min(row[j+1]+1).min(next[j]+1));}row=next;}matches!(row.last(),Some(1|2))}
async fn bounded_relationships(st:&AppState,user:&AuthUser,id:i64)->Result<Value,ApiError>{
 user.require_permission("networks.view")?;user.require_permission("indicators.view")?;
 let seed=segment_document(st,user,"incident",id,"indicators").await?;
 let original:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'type',type,'value',value) FROM indicators WHERE incident_id=$1 ORDER BY id LIMIT 12").bind(id).fetch_all(&st.db).await?;
 let mut candidates=BTreeMap::new();
 for x in &original{
  let kind=x["type"].as_str().unwrap_or("");let value=x["value"].as_str().unwrap_or("");
  let rows:Vec<(i64,i64,String,String)>=sqlx::query_as(&format!("SELECT x.id,x.incident_id,x.type,x.value FROM indicators x JOIN incidents i ON i.id=x.incident_id WHERE x.incident_id<>$1 AND x.type=$2 AND x.value=$3 AND {} ORDER BY x.id LIMIT 16",tool_filter(user,"incident"))).bind(id).bind(kind).bind(value).fetch_all(&st.db).await?;
  for row in rows{if candidates.len()<64{candidates.insert(row.0,row);}}
  if let Some(host)=web_host(kind,value){
   let prefix:String=host.chars().take(4).collect();let rows:Vec<(i64,i64,String,String)>=sqlx::query_as(&format!("SELECT x.id,x.incident_id,x.type,x.value FROM indicators x JOIN incidents i ON i.id=x.incident_id WHERE x.incident_id<>$1 AND x.type IN ('domain','url') AND {AGENT_HOST} LIKE $2 AND {} ORDER BY x.id LIMIT 24",tool_filter(user,"incident"))).bind(id).bind(format!("{prefix}%")).fetch_all(&st.db).await?;
   for row in rows{if candidates.len()<64{candidates.insert(row.0,row);}}
  }
 }
 let candidate_json:Vec<Value>=candidates.values().map(|(_,incident,kind,value)|json!({"incident_id":incident,"type":kind,"value":value})).collect();
 let body=json!({"incident_id":id,"indicators":original,"candidates":candidate_json});
 let response=if candidates.is_empty(){None}else{call_service_within(st,"search-service","/search/matches",&body,Duration::from_secs(3)).await};
 let mut relations=Vec::new();let mut peers=BTreeSet::new();
 let raw=response.as_ref().and_then(|r|r["matches"].as_array()).cloned().unwrap_or_else(||{
  candidates.values().filter(|(_,_,k,v)|original.iter().any(|x|x["type"]==*k&&x["value"]==*v)).map(|(_,other,k,v)|json!({"incident_id":other,"shared":[{"type":k,"value":v,"matched":v,"reason":"exact"}]})).collect()
 });
 for m in raw.into_iter().take(16){let Some(peer)=m["incident_id"].as_i64() else{continue;};if peers.contains(&peer)||peers.len()>=2||!candidates.values().any(|(_,i,_,_)|*i==peer){continue;}
  let mut shared=Vec::new();for edge in m["shared"].as_array().unwrap_or(&Vec::new()).iter().take(8){let kind=edge["type"].as_str().unwrap_or("");let value=edge["value"].as_str().unwrap_or("");let matched=edge["matched"].as_str().unwrap_or("");let reason=edge["reason"].as_str().unwrap_or("");if !candidates.values().any(|(_,i,k,v)|*i==peer&&k==kind&&v==value){continue;}
   let valid=original.iter().any(|x|x["value"]==matched&&match reason{"exact"=>x["type"]==kind&&value==matched,"same_host"=>web_host(x["type"].as_str().unwrap_or(""),matched).zip(web_host(kind,value)).is_some_and(|(a,b)|a==b),"similar_domain"=>web_host(x["type"].as_str().unwrap_or(""),matched).zip(web_host(kind,value)).is_some_and(|(a,b)|near_domain(&a,&b)),_=>false});if valid{let proof=candidates.values().find(|(_,i,k,v)|*i==peer&&k==kind&&v==value).map(|r|r.0).unwrap();shared.push(json!({"type":kind,"value":value,"matched":matched,"reason":reason,"indicator_id":proof}));}}
  if !shared.is_empty(){peers.insert(peer);relations.push(json!({"source_incident_id":id,"incident_id":peer,"shared":shared.into_iter().take(2).collect::<Vec<_>>(),"status":"proposal"}));}
 }
 let mut docs=vec![seed];for peer in peers{docs.push(segment_document(st,user,"incident",peer,"summary").await?);}
 for r in &relations{for edge in r["shared"].as_array().unwrap_or(&Vec::new()){let doc=segment_document(st,user,"indicator",edge["indicator_id"].as_i64().unwrap_or(0),"summary").await?;if !docs.iter().any(|s|s["id"]==doc["id"]){docs.push(doc);}}}
 Ok(json!({"sources":docs,"relations":relations,"candidate_limit":64,"source":if response.is_some(){"search-service"}else{"core-exact-fallback"},"limitations":["Limited candidate selection; possible links require human review. No records were changed."]}))
}
