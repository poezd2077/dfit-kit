use super::*;

#[derive(Deserialize, Serialize)]
pub(crate) struct Permission {
    pub(crate) id: String,
    labels: BTreeMap<String, String>,
    defaults: Vec<String>,
    pub(crate) requires: Vec<String>,
    staff_only: bool,
    admin_only: bool,
}
pub(crate) fn permission_definitions() -> &'static Vec<Permission> {
    static CATALOG: std::sync::OnceLock<Vec<Permission>> = std::sync::OnceLock::new();
    CATALOG.get_or_init(|| serde_json::from_str(include_str!("../../permissions.json")).expect("Каталог прав"))
}
pub(crate) fn permission_eligible(role: &str, permission: &Permission) -> bool {
    role == "admin" || (!permission.admin_only && (!permission.staff_only || role == "investigator"))
}
#[cfg(test)]
pub(crate) fn effective_permissions(role: &str, overrides: &BTreeMap<String, bool>) -> BTreeSet<String> {
    effective_permissions_with_role(role,overrides,None)
}
pub(crate) fn effective_permissions_with_role(role:&str,overrides:&BTreeMap<String,bool>,custom:Option<&[String]>)->BTreeSet<String> {
    let mut result: BTreeSet<String> = permission_definitions().iter().filter(|p| permission_eligible(role,p) &&
        (role == "admin" || overrides.get(&p.id).copied().unwrap_or_else(|| custom.map(|values|values.contains(&p.id)).unwrap_or_else(||p.defaults.iter().any(|r|r==role)))))
        .map(|p|p.id.clone()).collect();
    // Запрет раздела закрывает зависимые действия, без неявного расширения прав.
    for _ in 0..permission_definitions().len() {
        let missing: Vec<String> = permission_definitions().iter().filter(|p| result.contains(&p.id) && p.requires.iter().any(|r|!result.contains(r))).map(|p|p.id.clone()).collect();
        if missing.is_empty() {break;}
        for id in missing {result.remove(&id);}
    }
    result
}
impl AuthUser {
    pub(crate) fn can(&self, permission: &str) -> bool {self.permissions.contains(permission)}
    pub(crate) fn require_permission(&self, permission: &str) -> Result<(),ApiError> {
        if self.can(permission) {Ok(())} else {Err(ApiError::forbidden())}
    }
    pub(crate) fn enforce_route(&self, method: &str, path: &str) -> Result<(),ApiError> {
        let method=if method=="HEAD" {"GET"}else{method};
        let path=path.strip_prefix("/api/v1").unwrap_or(path);
        let segments:Vec<&str>=path.trim_matches('/').split('/').collect();
        let required:&[&str]=match (method,segments.as_slice()) {
            (_, ["me"]) | (_, ["me","password"]) | (_, ["me","totp",_]) | (_, ["me","sessions"]) |
            (_, ["me","sessions",_]) | (_, ["auth","logout"]) | (_, ["notifications"]) | (_, ["notifications","read"]) => &[],
            (_, ["incidents",_,"images"]) | (_, ["incidents",_,"evidence",_,"image-matches"]) => &["images.compare"],
            (_, ["audio","capabilities"]) | (_, ["incidents",_,"evidence",_,"audio"]) | (_, ["incidents",_,"evidence",_,"audio",_]) => &["audio.use"],
            (_, ["incidents",_,"evidence",_,"audio",_,"apply"]) => &["audio.apply"],
            (_, ["assistant","tools"]) | (_, ["assistant","threads"]) | (_, ["assistant","threads",_]) | (_, ["assistant","threads",_,"messages"]) => &["assistant.use"],
            (_, ["settings","semantic"]) => &["ai.manage"],
            (_, ["incidents",_,"similar"]) | (_, ["incidents",_,"similar","index"]) => &["semantic.use"],
            (_, ["schedules"]) | (_, ["schedules",_]) | ("GET", ["settings","schedules"]) => &["schedules.manage"],
            (_, ["settings","schedules"]) => &["schedules.policy"],
            (_, ["settings","jobs"]) => &["ai.manage"],
            ("GET",["jobs"]) | ("GET",["jobs",_]) => &["jobs.view"],
            (_, ["jobs",_,"cancel"]) => &["jobs.cancel"],
            ("GET",["stats"]) => &["dashboard.view"],
            ("GET",["incidents"]) | ("GET",["incidents",_]) => &["incidents.view"],
            ("POST",["incidents"]) => &["incidents.create"],
            ("PATCH",["incidents",_]) => &["incidents.edit"],
            ("DELETE",["incidents",_]) => &["incidents.delete"],
            (_, ["incidents",_,"indicators"]) | (_, ["incidents",_,"indicators",_]) => &["indicators.manage"],
            (_, ["incidents",_,"assignment"]) => &["incidents.assign"],
            (_, ["requests",_,"assignment"]) => &["requests.assign"],
            ("GET",["departments"]) => &["departments.view"],
            (_, ["departments"]) | (_, ["departments",_]) | (_, ["users",_,"department"]) => &["departments.manage"],
            (_, ["incidents",_,"comments"]) => &["incidents.comment"],
            (_, ["incidents",_,"merge"]) => &["incidents.merge"],
            ("GET",["staff"]) => if self.can("incidents.assign") {&["incidents.assign"]}else{&["requests.assign"]},
            (_, ["incidents",_,"report.pdf"]) => &["reports.export"],
            (_, ["networks",_,"report.pdf"]) => &["reports.export","networks.view"],
            (_, ["export","incidents.csv"]) => &["reports.export"],
            (_, ["import","incidents"]) => &["incidents.import"],
            ("GET",["requests"]) => &["requests.view"],
            ("POST",["requests"]) => &["requests.create"],
            (_, ["requests",_,"accept"]) => &["requests.accept"],
            (_, ["requests",_,"reject"]) => &["requests.reject"],
            ("GET",["users"]) => &["users.view"],
            ("PATCH",["users",_]) | (_, ["users",_,"password"]) => &["users.manage"],
            (_, ["roles"]) | (_, ["roles",_]) | (_, ["users",_,"permissions"]) | (_, ["permissions"]) => &["permissions.manage"],
            ("GET",["services"]) | (_, ["version"]) => &["services.view"],
            (_, ["services",_,"logs"]) => &["services.logs"],
            (_, ["services",_]) => &["services.manage"],
            ("POST",["services"]) => &["services.manage"],
            (_, ["audit"]) => &["audit.view"],
            (_, ["audit","verify"]) => &["audit.verify"],
            (_, ["search"]) => &["search.view"],
            (_, ["indicator"]) => &["indicators.view","data.personal"],
            (_, ["indicator",_]) => &["osint.run"],
            ("GET",["findings"]) => &["findings.view"],
            (_, ["findings",_,"accept"]) => &["findings.accept"],
            (_, ["findings","reject"]) => &["findings.reject"],
            ("GET",["settings","collector"]) => &["collector.view"],
            (_, ["settings","collector"]) | (_, ["collector","run"]) => &["collector.manage"],
            (_, ["settings","osint"]) | (_, ["settings","osint","diagnostics"]) => &["osint.configure"],
            (_, ["settings","ai","evaluation"]) => &["ai.evaluate"],
            (_, ["settings","ai"]) | (_, ["settings","ai","models"]) => &["ai.manage"],
            (_, ["specialists","plans",_,"review"]) => &["specialists.review"],
            (_, ["specialists","plans"]) | (_, ["specialists","plans",_]) | (_, ["specialists","plans",_,"run"]) | (_, ["specialists","plans",_,"jobs",_,"export",_]) => &["specialists.use"],
            (_, ["incidents",_,"agent",_,"decisions"]) => &["agent.apply"],
            (_, ["incidents",_,"agent"]) | (_, ["incidents",_,"agent",_]) | (_, ["incidents",_,"agent",_,"run"]) => &["agent.use"],
            (_, ["incidents",_,"ai","analyze"]) => &["ai.use"],
            (_, ["incidents",_,"ocr"]) => &["ocr.use"],
            (_, ["ocr","capabilities"]) => if self.can("ocr.use") {&["ocr.use"]}else{&["faces.use"]},
            (_, ["incidents",_,"ocr","apply"]) => &["ocr.use","incidents.edit"],
            (_, ["incidents",_,"faces",_]) => &["faces.use"],
            (_, ["incidents",_,"evidence","upload"]) => &["evidence.upload"],
            (_, ["incidents",_,"evidence",_,"verify"]) => &["evidence.verify"],
            (_, ["incidents",_,"evidence"]) | (_, ["incidents",_,"evidence",_,_]) => &["evidence.view"],
            (_, ["extract"]) => if self.can("incidents.create") {&["incidents.create"]}else{&["requests.create"]},
            (_, ["graph","timeline"]) | (_, ["graph"]) | (_, ["networks"]) | (_, ["networks",_]) | (_, ["path"]) => &["networks.view"],
            _ => return Err(ApiError::forbidden()),
        };
        for permission in required {self.require_permission(permission)?;}
        Ok(())
    }
}

pub(crate) async fn permission_catalog(user: AuthUser) -> ApiResult {
    user.require_admin()?;
    ok(json!({"success":true,"permissions":permission_definitions()}))
}
async fn permission_snapshot(st:&AppState,id:i64)->Result<Value,ApiError> {
    let row:Option<(String,i64,sqlx::types::Json<BTreeMap<String,bool>>,Option<i64>,Option<String>,Option<i64>,Option<Vec<String>>,Option<String>,Option<String>,Option<i64>)>=sqlx::query_as(
        "SELECT u.role,u.permissions_revision,COALESCE(p.overrides,'{}'::jsonb),r.id,r.name,r.revision,r.permissions,p.incident_scope,p.request_scope,u.department_id FROM users u LEFT JOIN user_permission_settings p ON p.user_id=u.id LEFT JOIN custom_roles r ON r.id=u.custom_role_id WHERE u.id=$1")
        .bind(id).fetch_optional(&st.db).await?;
    let(role,revision,sqlx::types::Json(overrides),rid,name,rrevision,custom,inc_scope,req_scope,department_id)=row.ok_or_else(||ApiError::not_found("Пользователь"))?;
    let info=rid.map(|id|json!({"id":id,"name":name,"revision":rrevision}));
    let incident_scope=if role=="admin"{RecordScope::All}else{RecordScope::parse(inc_scope.as_deref(),RecordScope::All)?};
    let request_scope=if role=="admin"{RecordScope::All}else if role=="user"{RecordScope::Own}else{RecordScope::parse(req_scope.as_deref(),RecordScope::All)?};
    let mut effective=effective_permissions_with_role(&role,&overrides,custom.as_deref());
    limit_scope_permissions(&mut effective,incident_scope,request_scope);
    Ok(json!({"success":true,"incident_scope":incident_scope,"request_scope":request_scope,"scope_overrides":{"incidents":inc_scope,"requests":if role=="user"{None}else{req_scope}},"department_id":department_id,"role":role,"custom_role":info,"revision":revision,"permissions":effective,"overrides":overrides,"role_defaults":effective_permissions_with_role(&role,&BTreeMap::new(),custom.as_deref())}))
}
pub(crate) async fn get_user_permissions(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>)->ApiResult {
    user.require_admin()?;ok(permission_snapshot(&st,id).await?)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PermissionsIn { expected_revision:i64, overrides:BTreeMap<String,bool>,
    #[serde(default,deserialize_with="nullable")]incident_scope:Option<Option<String>>,
    #[serde(default,deserialize_with="nullable")]request_scope:Option<Option<String>>,
}
pub(crate) async fn set_user_permissions(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<PermissionsIn>)->ApiResult {
    user.require_admin()?;
    let mut tx=st.db.begin().await?;
    let row:Option<(String,i64)>=sqlx::query_as("SELECT role,permissions_revision FROM users WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let(role,revision)=row.ok_or_else(||ApiError::not_found("Пользователь"))?;
    if role=="admin" || id==user.id {return Err(ApiError::bad("Права администратора не ограничиваются"));}
    if revision!=input.expected_revision {return Err(ApiError::new(StatusCode::CONFLICT,"permissions_conflict","Права или роль уже изменились. Обновите данные перед сохранением"));}
    for scope in [&input.incident_scope,&input.request_scope].into_iter().flatten() {RecordScope::parse(scope.as_deref(),RecordScope::All)?;}
    if role=="user" && input.request_scope.as_ref().and_then(|s|s.as_deref()).is_some_and(|s|s!="own") {return Err(ApiError::bad("Обычный пользователь видит только свои заявки"));}
    for (id,allowed) in &input.overrides {
        let permission=permission_definitions().iter().find(|p|p.id==*id).ok_or_else(||ApiError::bad("Неизвестное разрешение"))?;
        if *allowed && !permission_eligible(&role,permission) {return Err(ApiError::bad("Разрешение недоступно этой роли"));}
    }
    sqlx::query("INSERT INTO user_permission_settings(user_id,overrides) VALUES($1,$2) ON CONFLICT(user_id) DO UPDATE SET overrides=excluded.overrides")
        .bind(id).bind(sqlx::types::Json(&input.overrides)).execute(&mut *tx).await?;
    if let Some(scope)=input.incident_scope {sqlx::query("UPDATE user_permission_settings SET incident_scope=$1 WHERE user_id=$2").bind(scope).bind(id).execute(&mut *tx).await?;}
    if let Some(scope)=input.request_scope {sqlx::query("UPDATE user_permission_settings SET request_scope=$1 WHERE user_id=$2").bind(scope).bind(id).execute(&mut *tx).await?;}
    sqlx::query("UPDATE users SET permissions_revision=permissions_revision+1 WHERE id=$1").bind(id).execute(&mut *tx).await?;
    audit(&mut tx,Some(user.id),"user.permissions",&format!("Пользователь #{id}; версия {}",revision+1)).await;
    tx.commit().await?;
    ok(permission_snapshot(&st,id).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_and_dependencies_are_consistent() {
        let ids:BTreeSet<&str>=permission_definitions().iter().map(|p|p.id.as_str()).collect();
        assert_eq!(ids.len(),permission_definitions().len());
        for p in permission_definitions() {for dependency in &p.requires {assert!(ids.contains(dependency.as_str()));}}
        assert_eq!(effective_permissions("admin",&BTreeMap::new()).len(),permission_definitions().len());
        let overrides=BTreeMap::from([("incidents.view".into(),false),("osint.run".into(),true),("services.view".into(),true),("services.manage".into(),true),("permissions.manage".into(),true)]);
        let actual=effective_permissions("investigator",&overrides);
        assert!(!actual.contains("osint.run"));assert!(!actual.contains("incidents.edit"));
        assert!(actual.contains("services.manage"));assert!(!actual.contains("permissions.manage"));
        assert!(!effective_permissions("user",&overrides).contains("osint.run"));
    }
    #[test]
    fn every_authenticated_route_has_an_explicit_policy() {
        let user=AuthUser {id:1,username:String::new(),email:None,role:"admin".into(),token_hash:String::new(),totp_enabled:true,must_enroll_2fa:false,permissions:effective_permissions("admin",&BTreeMap::new()),permissions_revision:0,custom_role:None,incident_scope:RecordScope::All,request_scope:RecordScope::All,department_id:None};
        for route in include_str!("lib.rs").split(".route(\"").skip(1) {
            let path=route.split('"').next().unwrap();
            if ["/health","/auth/register","/auth/login"].contains(&path) || path.starts_with("/internal/") {continue;}
            assert!(["GET","POST","PUT","PATCH","DELETE"].iter().any(|method|user.enforce_route(method,path).is_ok()),"Нет политики для {path}");
        }
        assert!(user.enforce_route("GET","/new-secret-route").is_err());
    }
}
