use super::*;

#[derive(Default,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GraphTimeQuery {pub(crate) from:Option<String>,pub(crate) to:Option<String>,pub(crate) net:Option<i64>}
impl GraphTimeQuery {
 pub(crate) fn validate(&self)->Result<(),ApiError>{
  if self.from.iter().chain(self.to.iter()).any(|v|!crate::evidence::received_date_valid(v))||self.from.as_ref().zip(self.to.as_ref()).is_some_and(|(a,b)|a>b)||self.net.is_some_and(|v|v<=0){return Err(ApiError::bad("Период графа: даты YYYY-MM-DD от начала до конца, ID сети — положительный"));}Ok(())
 }
}
pub(crate) async fn graph_members(st:&AppState,user:&AuthUser,net:Option<i64>)->Result<Option<Vec<i64>>,ApiError>{
 if let Some(id)=net{let analysis=analysis_for(st,user).await?;let c=analysis.clusters.iter().find(|c|c.id==id).ok_or_else(||ApiError::not_found("Сеть"))?;Ok(Some(c.incidents.clone()))}else{Ok(None)}
}
pub(crate) async fn graph_timeline(State(st):State<AppState>,user:AuthUser,Query(q):Query<GraphTimeQuery>)->ApiResult{
 user.require_permission("networks.view")?;q.validate()?;let members=graph_members(&st,&user,q.net).await?;
 let bounds:(Option<String>,Option<String>,i64,i64,i32)=sqlx::query_as(&format!("SELECT to_char(min(x.observed_at) AT TIME ZONE 'UTC','YYYY-MM-DD'),to_char(max(x.observed_at) AT TIME ZONE 'UTC','YYYY-MM-DD'),count(*),count(*) FILTER(WHERE x.time_estimated),COALESCE((max(x.observed_at) AT TIME ZONE 'UTC')::date-(min(x.observed_at) AT TIME ZONE 'UTC')::date,0) FROM indicators x JOIN incidents i ON i.id=x.incident_id WHERE {} AND ($1::bigint[] IS NULL OR i.id=ANY($1))",user.incident_filter("i"))).bind(&members).fetch_one(&st.db).await?;
 // Не более 120 столбцов независимо от возраста базы. Все границы в UTC.
 let days=(i64::from(bounds.4)/120+1).max(1) as i32;
 let buckets:Vec<(String,i64,i64)>=sqlx::query_as(&format!("SELECT to_char((($2::text::date+(((x.observed_at AT TIME ZONE 'UTC')::date-$2::text::date)/$3)*$3)::timestamp),'YYYY-MM-DD'),count(*),count(*) FILTER(WHERE x.time_estimated) FROM indicators x JOIN incidents i ON i.id=x.incident_id WHERE {} AND ($1::bigint[] IS NULL OR i.id=ANY($1)) GROUP BY 1 ORDER BY 1",user.incident_filter("i")))
 .bind(members).bind(bounds.0.as_deref().unwrap_or("2000-01-01")).bind(days).fetch_all(&st.db).await?;
 ok(json!({"success":true,"min":bounds.0,"max":bounds.1,"total_edges":bounds.2,"estimated_edges":bounds.3,"bucket_days":days,"buckets":buckets.into_iter().map(|(date,count,estimated)|json!({"date":date,"count":count,"estimated":estimated})).collect::<Vec<_>>()}))
}
