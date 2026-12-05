use super::*;

#[derive(Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum RecordScope {Own,Assigned,Department,All}
impl RecordScope {
    pub(crate) fn parse(value:Option<&str>,default:Self)->Result<Self,ApiError> {
        match value {None=>Ok(default),Some("own")=>Ok(Self::Own),Some("assigned")=>Ok(Self::Assigned),Some("department")=>Ok(Self::Department),Some("all")=>Ok(Self::All),_=>Err(ApiError::bad("Область: own, assigned, department или all"))}
    }
}
fn record_path_id(segment:&str)->Result<i64,ApiError> {
    // Проверяем тот же декодированный ID, который получит axum::Path.
    let input=segment.as_bytes();let mut decoded=Vec::new();let mut i=0;
    while i<input.len() {
        if input[i]==b'%' {
            let hex=|b:u8|(b as char).to_digit(16).map(|n|n as u8);
            let high=input.get(i+1).and_then(|b|hex(*b));let low=input.get(i+2).and_then(|b|hex(*b));
            let(Some(high),Some(low))=(high,low)else{return Err(ApiError::bad("Некорректный номер записи"));};
            decoded.push(high*16+low);i+=3;
        }else{decoded.push(input[i]);i+=1;}
    }
    std::str::from_utf8(&decoded).ok().and_then(|s|s.parse().ok()).ok_or_else(||ApiError::bad("Некорректный номер записи"))
}

impl AuthUser {
    pub(crate) fn personal(&self)->bool {self.is_staff() && self.can("data.personal")}
    // В SQL попадают только внутренние псевдонимы, enum и числовые ID из сессии.
    fn scope_filter(&self,alias:&str,scope:RecordScope)->String {
        match scope {
            RecordScope::All=>"TRUE".into(),
            RecordScope::Own=>format!("{alias}.created_by={}",self.id),
            RecordScope::Assigned=>format!("{alias}.assignee_id={}",self.id),
            RecordScope::Department=>self.department_id.map(|id|format!("{alias}.department_id={id}")).unwrap_or_else(||"FALSE".into()),
        }
    }
    pub(crate) fn incident_filter(&self,alias:&str)->String {self.scope_filter(alias,self.incident_scope)}
    pub(crate) fn request_filter(&self,alias:&str)->String {self.scope_filter(alias,self.request_scope)}
    pub(crate) fn indicator_filter(&self,alias:&str)->String {format!("EXISTS(SELECT 1 FROM incidents access_i WHERE access_i.id={alias}.incident_id AND {})",self.incident_filter("access_i"))}
    pub(crate) fn finding_filter(&self,alias:&str)->String {format!("({alias}.incident_id IS NULL OR EXISTS(SELECT 1 FROM incidents access_i WHERE access_i.id={alias}.incident_id AND {}))",self.incident_filter("access_i"))}
    pub(crate) fn creation_ready(&self,request:bool)->Result<(),ApiError> {
        if (if request{self.request_scope}else{self.incident_scope})==RecordScope::Department && self.department_id.is_none(){Err(ApiError::bad("Сначала назначьте пользователю подразделение"))}else{Ok(())}
    }
    pub(crate) fn notice_filter(&self)->String {
        let inc=self.incident_filter("notice_i");let req=self.request_filter("notice_r");
        format!("(n.incident_id IS NULL OR EXISTS(SELECT 1 FROM incidents notice_i WHERE notice_i.id=n.incident_id AND {inc})) AND (n.request_id IS NOT NULL AND EXISTS(SELECT 1 FROM requests notice_r WHERE notice_r.id=n.request_id AND {req}) OR n.request_id IS NULL AND (n.incident_id IS NOT NULL OR {}))",if self.request_scope==RecordScope::All {"TRUE"}else{"FALSE"})
    }
    pub(crate) fn new_assignee(&self,requests:bool)->Option<i64> {if (if requests {self.request_scope}else{self.incident_scope})==RecordScope::Assigned && self.is_staff(){Some(self.id)}else{None}}
    pub(crate) async fn check_incident(&self,st:&AppState,id:i64)->Result<(),ApiError> {
        let exists:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM incidents i WHERE i.id=$1 AND {})",self.incident_filter("i"))).bind(id).fetch_one(&st.db).await?;
        if exists {Ok(())}else{Err(ApiError::not_found("Инцидент"))}
    }
    pub(crate) async fn check_request(&self,st:&AppState,id:i64)->Result<(),ApiError> {
        let exists:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM requests r WHERE r.id=$1 AND {})",self.request_filter("r"))).bind(id).fetch_one(&st.db).await?;
        if exists {Ok(())}else{Err(ApiError::not_found("Заявка"))}
    }
    pub(crate) async fn authorize_records(&self,st:&AppState,path:&str)->Result<(),ApiError> {
        let path=path.strip_prefix("/api/v1").unwrap_or(path);
        let s:Vec<&str>=path.trim_matches('/').split('/').collect();
        match s.as_slice() {
            ["incidents",id,..]=>self.check_incident(st,record_path_id(id)?).await?,
            ["requests",id,..]=>self.check_request(st,record_path_id(id)?).await?,
            _=>{}
        }
        Ok(())
    }
    pub(crate) async fn check_indicator(&self,st:&AppState,kind:&str,value:&str)->Result<(),ApiError> {
        let found:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM indicators x WHERE x.type=$1 AND x.value=$2 AND {})",self.indicator_filter("x")))
            .bind(kind).bind(value).fetch_one(&st.db).await?;
        if found {Ok(())}else{Err(ApiError::not_found("Индикатор"))}
    }
}

pub(crate) async fn departments(State(st):State<AppState>,user:AuthUser)->ApiResult {
    user.require_permission("departments.view")?;
    let rows:Vec<(i64,String,i64)>=sqlx::query_as("SELECT id,name,revision FROM departments ORDER BY lower(name),id").fetch_all(&st.db).await?;
    ok(json!({"success":true,"departments":rows.into_iter().map(|(id,name,revision)|json!({"id":id,"name":name,"revision":revision})).collect::<Vec<_>>()}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DepartmentIn {name:String,expected_revision:Option<i64>}
fn department_name(name:&str)->Result<&str,ApiError> {
    let name=name.trim();if name.is_empty()||name.chars().count()>80||name.chars().any(char::is_control){Err(ApiError::bad("Подразделение: название от 1 до 80 символов"))}else{Ok(name)}
}
pub(crate) async fn create_department(State(st):State<AppState>,user:AuthUser,ApiJson(input):ApiJson<DepartmentIn>)->ApiResult {
    user.require_admin()?;let name=department_name(&input.name)?;
    let mut tx=st.db.begin().await?;
    let id:Option<i64>=sqlx::query_scalar("INSERT INTO departments(name) VALUES($1) ON CONFLICT DO NOTHING RETURNING id").bind(name).fetch_optional(&mut *tx).await?;
    let id=id.ok_or_else(||ApiError::new(StatusCode::CONFLICT,"department_exists","Подразделение уже существует"))?;
    audit(&mut tx,Some(user.id),"department.create",&format!("Подразделение #{id}")).await;tx.commit().await?;
    created(json!({"success":true,"department_id":id}))
}
pub(crate) async fn update_department(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<DepartmentIn>)->ApiResult {
    user.require_admin()?;let name=department_name(&input.name)?;
    let mut tx=st.db.begin().await?;
    let revision:Option<i64>=sqlx::query_scalar("SELECT revision FROM departments WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let revision=revision.ok_or_else(||ApiError::not_found("Подразделение"))?;
    if Some(revision)!=input.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"department_conflict","Подразделение уже изменилось"));}
    let result=sqlx::query("UPDATE departments SET name=$1,revision=revision+1 WHERE id=$2").bind(name).bind(id).execute(&mut *tx).await;
    if result.as_ref().err().is_some_and(|e|e.as_database_error().is_some_and(|e|e.is_unique_violation())){return Err(ApiError::new(StatusCode::CONFLICT,"department_exists","Подразделение уже существует"));}
    result?;
    sqlx::query("UPDATE users SET permissions_revision=permissions_revision+1 WHERE department_id=$1").bind(id).execute(&mut *tx).await?;
    audit(&mut tx,Some(user.id),"department.update",&format!("Подразделение #{id}")).await;tx.commit().await?;ok(json!({"success":true}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DepartmentMemberIn {department_id:Option<i64>,expected_revision:i64}
pub(crate) async fn set_department(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<DepartmentMemberIn>)->ApiResult {
    user.require_admin()?;let mut tx=st.db.begin().await?;
    if let Some(dept)=input.department_id {let found:Option<i64>=sqlx::query_scalar("SELECT id FROM departments WHERE id=$1 FOR KEY SHARE").bind(dept).fetch_optional(&mut *tx).await?;found.ok_or_else(||ApiError::not_found("Подразделение"))?;}
    let revision:Option<i64>=sqlx::query_scalar("SELECT permissions_revision FROM users WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    if revision.ok_or_else(||ApiError::not_found("Пользователь"))?!=input.expected_revision{return Err(ApiError::new(StatusCode::CONFLICT,"permissions_conflict","Права пользователя уже изменились"));}
    sqlx::query("UPDATE users SET department_id=$1,permissions_revision=permissions_revision+1 WHERE id=$2").bind(input.department_id).bind(id).execute(&mut *tx).await?;
    audit(&mut tx,Some(user.id),"user.department",&format!("Пользователь #{id}; подразделение {:?}",input.department_id)).await;tx.commit().await?;ok(json!({"success":true}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordAssignmentIn {#[serde(default,deserialize_with="nullable")]assignee_id:Option<Option<i64>>,#[serde(default,deserialize_with="nullable")]department_id:Option<Option<i64>>}
pub(crate) async fn assign_request(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<RecordAssignmentIn>)->ApiResult {assign_record(&st,&user,id,input,true).await}
pub(crate) async fn assign_incident(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<RecordAssignmentIn>)->ApiResult {assign_record(&st,&user,id,input,false).await}
async fn assign_record(st:&AppState,user:&AuthUser,id:i64,input:RecordAssignmentIn,request:bool)->ApiResult {
    let table=if request{"requests"}else{"incidents"};
    if input.department_id.is_some(){user.require_admin()?;}
    let mut tx=st.db.begin().await?;
    if let Some(Some(uid))=input.assignee_id {
        let found:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND role IN ('admin','investigator'))").bind(uid).fetch_one(&mut *tx).await?;
        if !found{return Err(ApiError::bad("Назначить можно только сотрудника"));}
    }
    if let Some(Some(dept))=input.department_id {let found:Option<i64>=sqlx::query_scalar("SELECT id FROM departments WHERE id=$1 FOR KEY SHARE").bind(dept).fetch_optional(&mut *tx).await?;found.ok_or_else(||ApiError::not_found("Подразделение"))?;}
    if let Some(assignee)=input.assignee_id {sqlx::query(&format!("UPDATE {table} SET assignee_id=$1 WHERE id=$2")).bind(assignee).bind(id).execute(&mut *tx).await?;}
    if let Some(dept)=input.department_id {sqlx::query(&format!("UPDATE {table} SET department_id=$1 WHERE id=$2")).bind(dept).bind(id).execute(&mut *tx).await?;}
    audit(&mut tx,Some(user.id),"record.assignment",&format!("{table} #{id}")).await;tx.commit().await?;ok(json!({"success":true}))
}

pub(crate) fn limit_scope_permissions(permissions:&mut BTreeSet<String>,inc:RecordScope,req:RecordScope) {
    if inc!=RecordScope::All || req!=RecordScope::All {for id in ["audit.view","audit.verify","osint.configure","services.manage"]{permissions.remove(id);}}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn encoded_record_ids_are_checked_like_path_extractors() {
        assert_eq!(record_path_id("%31%32").unwrap(),12);
        assert_eq!(record_path_id("+12").unwrap(),12);
        for value in ["%","%gg","abc","%2F12","%0012"] {assert!(record_path_id(value).is_err());}
    }
}
