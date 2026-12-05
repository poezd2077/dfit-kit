use super::*;

const SUITE:&str=include_str!("../../evaluation/suite.v1.json");
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvaluateIn {model:String,task:String}
fn canonical_suite()->Value{serde_json::from_str(SUITE).expect("Набор оценки моделей")}
fn suite_digest(value:&Value)->String{sha256_hex(&value.to_string())}
async fn load_suite(st:&AppState)->Result<Value,ApiError>{
 let stored=setting(&st.db,"ai.eval.suite").await?.ok_or_else(||ApiError::bad("Набор оценки не установлен"))?;
 let value:Value=serde_json::from_str(&stored).map_err(|_|ApiError::bad("Неверный набор оценки"))?;
 if value!=canonical_suite(){return Err(ApiError::new(StatusCode::CONFLICT,"eval_suite_changed","Набор оценки отличается от версии приложения"));}Ok(value)
}
async fn evaluation_status(st:&AppState)->Result<Value,ApiError>{
 let base=service_url(st,"llm-service").await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"eval_unavailable","LLM-сервис недоступен"))?;
 st.http.get(format!("{base}/api/v1/evaluation/status")).header("x-service-token",st.service_token.as_str()).timeout(Duration::from_secs(3)).send().await.map_err(|_|ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"eval_unavailable","Состояние оценки недоступно"))?.json().await.map_err(|_|ApiError::bad("Неверное состояние оценки"))
}
pub(crate) async fn get_evaluation(State(st):State<AppState>,user:AuthUser)->ApiResult{
 user.require_admin()?;user.require_permission("ai.evaluate")?;
 let suite=load_suite(&st).await?;let status=evaluation_status(&st).await.unwrap_or(json!({"local_runtime":false}));
 ok(json!({"success":true,"suite":suite,"suite_digest":suite_digest(&suite),"local_runtime":status["local_runtime"]}))
}
pub(crate) async fn start_evaluation(State(st):State<AppState>,user:AuthUser,headers:HeaderMap,ApiJson(input):ApiJson<EvaluateIn>)->ApiResult{
 user.require_admin()?;user.require_permission("ai.evaluate")?;
 if !["complaints","retrieval"].contains(&input.task.as_str()){return Err(ApiError::bad("Тип оценки: complaints или retrieval"));}
 let suite=load_suite(&st).await?;let status=evaluation_status(&st).await?;
 if status["success"]!=true||status["local_runtime"]!=true{return Err(ApiError::bad("Оценка синтетических материалов разрешена только с Ollama на loopback-адресе LLM-сервиса"));}
 let models=installed_models(&st).await?;let model=models.models.iter().find(|m|m.name==input.model).ok_or_else(||ApiError::bad("Модель не установлена"))?;
 let digest=model.digest.as_ref().filter(|v|v.strip_prefix("sha256:").unwrap_or(v).len()==64 && v.strip_prefix("sha256:").unwrap_or(v).bytes().all(|b|b.is_ascii_hexdigit())).ok_or_else(||ApiError::bad("У модели нет контрольной суммы"))?;
 let tokens=if input.task=="complaints"{suite["cases"].as_array().unwrap().len() as i64*900}else{0};
 let chars=if input.task=="retrieval"{suite["documents"].as_array().unwrap().iter().chain(suite["queries"].as_array().unwrap()).map(|v|v["text"].as_str().unwrap().chars().count() as i64).sum()}else{0};
 enqueue_job_with_embedding(&st,&user,"model_evaluate",None,json!({"input":{"model":input.model,"task":input.task,"model_digest":digest,"suite_digest":suite_digest(&suite)}}),tokens,0,&headers,chars).await
}
pub(crate) async fn validate_evaluation_job(st:&AppState,j:&Job)->Result<(),ApiError>{
 let suite=load_suite(st).await?;
 if j.payload["input"]["suite_digest"]!=suite_digest(&suite){return Err(ApiError::new(StatusCode::CONFLICT,"eval_suite_changed","Версия набора оценки изменилась"));}Ok(())
}
fn indicator_set(value:&Value)->BTreeSet<(String,String)>{
 value.as_array().into_iter().flatten().take(100).filter_map(|item|{
  let kind=item["type"].as_str()?;let raw=item["value"].as_str()?;
  if raw.len()>2000{return Some((kind.to_string(),"<слишком длинное значение>".into()));}
  Some((kind.to_string(),normalize(kind,raw).unwrap_or_else(|_|raw.to_string())))
 }).collect()
}
fn grade(case:&Value,answer:Option<&Value>,truncated:bool)->Value{
 let title=case["title"].as_str().unwrap();let description=case["description"].as_str().unwrap();
 let normalized=answer.filter(|_|!truncated).and_then(|a|validated_analysis(a,title,description));
 let expected=indicator_set(&case["expected_indicators"]);let predicted=answer.map(|a|indicator_set(&a["indicators"])).unwrap_or_default();
 let tp=expected.intersection(&predicted).count();let fp=predicted.difference(&expected).count();let missed=expected.difference(&predicted).count();
 let mut quotes=0usize;let mut grounded=0usize;let mut actual_quotes=Vec::new();
 if let Some(answer)=answer{
  for key in ["facts","hypotheses","techniques","indicators"]{
   for item in answer[key].as_array().into_iter().flatten().take(100){
    quotes+=1;let source=item["source"].as_str().unwrap_or("");let quote=item["quote"].as_str().unwrap_or("");
    if !quote.trim().is_empty()&&quote.chars().count()<=500&&match source{"S1"=>title.contains(quote),"S2"=>description.contains(quote),_=>false}{grounded+=1;actual_quotes.push(quote);}
   }
  }
 }
 let anchors=case["anchors"].as_array().unwrap();
 let covered=anchors.iter().filter(|a|actual_quotes.iter().any(|q|q.contains(a.as_str().unwrap()))).count();
 json!({"id":case["id"],"language":case["language"],"contract_valid":normalized.is_some(),"truncated":truncated,
 "indicator_tp":tp,"indicator_fp":fp,"indicator_fn":missed,"quotes":quotes,"grounded_quotes":grounded,"anchors":anchors.len(),"covered_anchors":covered,
 "answer":normalized,"requires_human_review":true})
}
fn ratio(a:u64,b:u64)->Option<f64>{if b==0{None}else{Some(a as f64/b as f64)}}
fn aggregate(rows:&[Value],language:&str)->Value{
 let rows:Vec<&Value>=rows.iter().filter(|r|r["language"]==language).collect();
 let sum=|key:&str|rows.iter().map(|r|r[key].as_u64().unwrap_or(0)).sum::<u64>();
 let tp=sum("indicator_tp");let fp=sum("indicator_fp");let missed=sum("indicator_fn");
 json!({"cases":rows.len(),"contract_valid":rows.iter().filter(|r|r["contract_valid"]==true).count(),"indicator_tp":tp,"indicator_fp":fp,"indicator_fn":missed,
 "indicator_precision":ratio(tp,tp+fp),"indicator_recall":ratio(tp,tp+missed),"grounded_quotes":ratio(sum("grounded_quotes"),sum("quotes")),"anchor_coverage":ratio(sum("covered_anchors"),sum("anchors"))})
}
async fn progress(st:&AppState,id:i64,done:usize,total:usize)->Result<(),ApiError>{
 sqlx::query("UPDATE jobs SET progress=$2 WHERE id=$1 AND state='running'").bind(id).bind(json!({"completed":done,"total":total})).execute(&st.db).await?;Ok(())
}
async fn vector(st:&AppState,model:&str,digest:&str,text:&str)->Result<Vec<f64>,ApiError>{
 let result=job_service_call(st,"llm-service","/evaluation/embed",&json!({"model":model,"digest":digest,"text":text}),Duration::from_secs(125)).await?;
 if result["model"]!=model||result["digest"]!=digest{return Err(ApiError::bad("Изменилась версия оцениваемой модели"));}
 let mut vector:Vec<f64>=serde_json::from_value(result["vector"].clone()).map_err(|_|ApiError::bad("Неверный вектор при оценке"))?;
 if !(16..=2048).contains(&vector.len())||vector.iter().any(|v|!v.is_finite()||v.abs()>1e20){return Err(ApiError::bad("Неверный вектор при оценке"));}
 let norm=vector.iter().map(|v|v*v).sum::<f64>().sqrt();if norm<1e-12{return Err(ApiError::bad("Пустой вектор при оценке"));}for v in &mut vector{*v/=norm;}Ok(vector)
}
pub(crate) async fn execute_evaluation(st:AppState,user:AuthUser,j:Job)->ApiResult{
 user.require_admin()?;validate_evaluation_job(&st,&j).await?;
 let suite=load_suite(&st).await?;let input=&j.payload["input"];let model=input["model"].as_str().unwrap();let digest=input["model_digest"].as_str().unwrap();
 let mut rows=Vec::new();let started=Instant::now();
 if input["task"]=="complaints"{
  let cases=suite["cases"].as_array().unwrap();
  for (index,case) in cases.iter().enumerate(){
   drop(job_guard(&st).await?);
   let mut request=complaint_model_request(model,case["title"].as_str().unwrap(),case["description"].as_str().unwrap(),case["language"].as_str().unwrap(),300)?;
   let prompt_digest=sha256_hex(&request.to_string());
   request["expected_digest"]=json!(digest);
   let reply=job_service_call(&st,"llm-service","/evaluation/generate",&request,Duration::from_secs(125)).await?;
   if reply["model"]!=model{return Err(ApiError::bad("Неверная модель в ответе оценки"));}
   let parsed=reply["text"].as_str().filter(|s|s.len()<=128*1024).and_then(|s|serde_json::from_str::<Value>(s).ok());
   let mut scored=grade(case,parsed.as_ref(),reply["truncated"]!=false);scored["request_digest"]=json!(prompt_digest);rows.push(scored);progress(&st,j.id,index+1,cases.len()).await?;
  }
 }else{
  let documents=suite["documents"].as_array().unwrap();let queries=suite["queries"].as_array().unwrap();let total=documents.len()+queries.len();let mut vectors=Vec::new();
  for (index,document) in documents.iter().enumerate(){drop(job_guard(&st).await?);vectors.push(vector(&st,model,digest,document["text"].as_str().unwrap()).await?);progress(&st,j.id,index+1,total).await?;}
  for (index,query) in queries.iter().enumerate(){
   drop(job_guard(&st).await?);let v=vector(&st,model,digest,query["text"].as_str().unwrap()).await?;
   if vectors.iter().any(|d|d.len()!=v.len()){return Err(ApiError::bad("Размеры векторов модели не совпадают"));}
   let mut ranked:Vec<(usize,f64)>=vectors.iter().enumerate().map(|(i,d)|(i,d.iter().zip(&v).map(|(a,b)|a*b).sum::<f64>())).collect();ranked.sort_by(|a,b|b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
   let relevant=query["relevant"].as_array().unwrap();let ids:Vec<&Value>=ranked.iter().map(|r|&documents[r.0]["id"]).collect();
   let hits=ids.iter().take(3).filter(|id|relevant.contains(id)).count();let rr=ids.iter().position(|id|relevant.contains(id)).map(|n|1.0/(n+1) as f64).unwrap_or(0.0);
   rows.push(json!({"id":query["id"],"language":query["language"],"recall_at_3":hits as f64/relevant.len() as f64,"reciprocal_rank":rr,"ranking":ranked.iter().map(|(i,s)|json!({"id":documents[*i]["id"],"score":s})).collect::<Vec<_>>()}));progress(&st,j.id,documents.len()+index+1,total).await?;
  }
 }
 let mut languages=BTreeMap::new();for language in ["ru","kk"]{
  let summary=if input["task"]=="complaints"{aggregate(&rows,language)}else{
   let items:Vec<&Value>=rows.iter().filter(|r|r["language"]==language).collect();let n=items.len() as f64;
   json!({"cases":items.len(),"recall_at_3":items.iter().map(|r|r["recall_at_3"].as_f64().unwrap()).sum::<f64>()/n,"mrr":items.iter().map(|r|r["reciprocal_rank"].as_f64().unwrap()).sum::<f64>()/n})};languages.insert(language,summary);
 }
 ok(json!({"success":true,"report":{"schema":"tip-model-evaluation-v1","evaluator_digest":sha256_hex(include_str!("../../services/llm/service.py")),"task":input["task"],"model":model,"model_digest":digest,"suite_version":suite["version"],"suite_digest":suite_digest(&suite),"seed":42,"temperature":0.2,"max_words":300,"elapsed_ms":started.elapsed().as_millis(),"by_language":languages,"cases":rows,"requires_human_review":true}}))
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn references_are_grounded_and_cover_both_languages(){
  let suite=canonical_suite();assert_eq!(suite["cases"].as_array().unwrap().len(),12);
  for case in suite["cases"].as_array().unwrap(){let scored=grade(case,Some(&case["reference"]),false);assert_eq!(scored["contract_valid"],true,"{}",case["id"]);assert_eq!(scored["indicator_fp"],0);assert_eq!(scored["indicator_fn"],0);assert_eq!(scored["anchors"],scored["covered_anchors"]);}
 }
 #[test]fn empty_and_hallucinated_answers_are_not_perfect_scores(){
  let suite=canonical_suite();let case=&suite["cases"][1];let empty=json!({"facts":[],"hypotheses":[],"indicators":[],"techniques":[],"limitations":[]});let scored=grade(case,Some(&empty),false);assert_eq!(scored["covered_anchors"],0);assert_eq!(scored["indicator_fn"],1);
  let mut invented=case["reference"].clone();invented["indicators"][0]["value"]=json!("https://invented.invalid/");let scored=grade(case,Some(&invented),false);assert_eq!(scored["contract_valid"],false);assert_eq!(scored["indicator_fp"],1);assert_eq!(scored["indicator_fn"],1);assert!(scored["answer"].is_null());
 }
}
