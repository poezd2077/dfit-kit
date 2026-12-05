use super::*;

#[derive(Clone, Serialize)]
pub(crate) struct CustomRoleInfo {
    pub(crate) id:i64,
    pub(crate) name:String,
    pub(crate) revision:i64,
}

pub(crate) async fn list_roles(State(st):State<AppState>,user:AuthUser)->ApiResult {
    user.require_admin()?;
    let rows:Vec<(i64,String,String,Vec<String>,i64,i64)>=sqlx::query_as(
        "SELECT r.id,r.name,r.base_role,r.permissions,r.revision,(SELECT count(*) FROM users u WHERE u.custom_role_id=r.id) FROM custom_roles r ORDER BY lower(r.name),r.id")
        .fetch_all(&st.db).await?;
    let roles:Vec<Value>=rows.into_iter().map(|(id,name,base_role,permissions,revision,members)|json!({"id":id,"name":name,"base_role":base_role,"permissions":permissions,"revision":revision,"members":members})).collect();
    ok(json!({"success":true,"roles":roles,"builtins":ROLES}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustomRoleIn {
    name:String,
    base_role:String,
    permissions:Vec<String>,
    expected_revision:Option<i64>,
}
fn role_name(value:&str)->Result<String,ApiError> {
    let value=value.trim();
    if value.is_empty() || value.chars().count()>80 || value.chars().any(char::is_control) {
        return Err(ApiError::bad("Название роли: от 1 до 80 символов, без управляющих символов"));
    }
    if ["admin","investigator","user","администратор","следователь","пользователь","administrator","әкімші","тергеуші","пайдаланушы"].contains(&value.to_lowercase().as_str()) {
        return Err(ApiError::bad("Название встроенной роли зарезервировано"));
    }
    Ok(value.to_string())
}
fn role_permissions(base:&str,values:&[String])->Result<BTreeSet<String>,ApiError> {
    if !["user","investigator"].contains(&base) {return Err(ApiError::bad("База роли: user или investigator"));}
    if values.len()>permission_definitions().len() {return Err(ApiError::bad("Слишком много разрешений"));}
    let mut selected=BTreeSet::new();
    for id in values {
        let permission=permission_definitions().iter().find(|p|p.id==*id).ok_or_else(||ApiError::bad("Неизвестное разрешение"))?;
        if !permission_eligible(base,permission) {return Err(ApiError::bad("Разрешение недоступно этой базовой роли"));}
        if !selected.insert(id.clone()) {return Err(ApiError::bad("Разрешения не должны повторяться"));}
    }
    for p in permission_definitions().iter().filter(|p|selected.contains(&p.id)) {
        if p.requires.iter().any(|id|!selected.contains(id)) {return Err(ApiError::bad(format!("Для {} нужны зависимые разрешения",p.id)));}
    }
    Ok(selected)
}
async fn unique_role_name(tx:&mut PgConnection,name:&str,except:Option<i64>)->Result<(),ApiError> {
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM custom_roles WHERE lower(name)=lower($1) AND ($2::bigint IS NULL OR id<>$2))")
        .bind(name).bind(except).fetch_one(tx).await?;
    if exists {return Err(ApiError::new(StatusCode::CONFLICT,"role_name_exists","Роль с таким названием уже существует"));}
    Ok(())
}
pub(crate) async fn create_role(State(st):State<AppState>,user:AuthUser,ApiJson(input):ApiJson<CustomRoleIn>)->ApiResult {
    user.require_admin()?;
    let name=role_name(&input.name)?;
    let permissions=role_permissions(&input.base_role,&input.permissions)?;
    if input.expected_revision.is_some() {return Err(ApiError::bad("При создании роли версия не передаётся"));}
    let mut tx=st.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(73110413)").execute(&mut *tx).await?;
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM custom_roles").fetch_one(&mut *tx).await?;
    if count>=100 {return Err(ApiError::bad("Не больше 100 пользовательских ролей"));}
    unique_role_name(&mut tx,&name,None).await?;
    let id:Option<i64>=sqlx::query_scalar("INSERT INTO custom_roles(name,base_role,permissions) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id")
        .bind(name).bind(input.base_role).bind(permissions.into_iter().collect::<Vec<_>>()).fetch_optional(&mut *tx).await?;
    let id=id.ok_or_else(||ApiError::new(StatusCode::CONFLICT,"role_name_exists","Роль с таким названием уже существует"))?;
    audit(&mut tx,Some(user.id),"role.create",&format!("Роль #{id}")).await;
    tx.commit().await?;
    created(json!({"success":true,"role_id":id,"revision":1}))
}
pub(crate) async fn update_role(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<CustomRoleIn>)->ApiResult {
    user.require_admin()?;
    let name=role_name(&input.name)?;
    let permissions=role_permissions(&input.base_role,&input.permissions)?;
    let mut tx=st.db.begin().await?;
    // Один порядок блокировок: роль, затем назначенные пользователи.
    let row:Option<(String,i64)>=sqlx::query_as("SELECT base_role,revision FROM custom_roles WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let(base,revision)=row.ok_or_else(||ApiError::not_found("Роль"))?;
    if input.expected_revision!=Some(revision) {return Err(ApiError::new(StatusCode::CONFLICT,"role_conflict","Роль уже изменилась. Обновите данные"));}
    if base!=input.base_role {return Err(ApiError::bad("Базу существующей роли изменить нельзя; создайте новую роль"));}
    unique_role_name(&mut tx,&name,Some(id)).await?;
    // Уникальный индекс защищает также от одновременного переименования разных ролей.
    let result=sqlx::query("UPDATE custom_roles SET name=$1,permissions=$2,revision=revision+1,updated_at=now() WHERE id=$3")
        .bind(name).bind(permissions.into_iter().collect::<Vec<_>>()).bind(id).execute(&mut *tx).await;
    if result.as_ref().err().is_some_and(|e|e.as_database_error().is_some_and(|e|e.is_unique_violation())) {return Err(ApiError::new(StatusCode::CONFLICT,"role_name_exists","Роль с таким названием уже существует"));}
    result?;
    sqlx::query("UPDATE users SET permissions_revision=permissions_revision+1 WHERE custom_role_id=$1").bind(id).execute(&mut *tx).await?;
    audit(&mut tx,Some(user.id),"role.update",&format!("Роль #{id}; версия {}",revision+1)).await;
    tx.commit().await?;
    ok(json!({"success":true,"revision":revision+1}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteRoleIn {expected_revision:i64}
pub(crate) async fn delete_role(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<DeleteRoleIn>)->ApiResult {
    user.require_admin()?;
    let mut tx=st.db.begin().await?;
    let revision:Option<i64>=sqlx::query_scalar("SELECT revision FROM custom_roles WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let revision=revision.ok_or_else(||ApiError::not_found("Роль"))?;
    if revision!=input.expected_revision {return Err(ApiError::new(StatusCode::CONFLICT,"role_conflict","Роль уже изменилась. Обновите данные"));}
    let used:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE custom_role_id=$1)").bind(id).fetch_one(&mut *tx).await?;
    if used {return Err(ApiError::new(StatusCode::CONFLICT,"role_in_use","Роль назначена пользователям. Сначала назначьте им другую роль"));}
    sqlx::query("DELETE FROM custom_roles WHERE id=$1").bind(id).execute(&mut *tx).await?;
    audit(&mut tx,Some(user.id),"role.delete",&format!("Роль #{id}")).await;
    tx.commit().await?;
    ok(json!({"success":true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custom_roles_cannot_bypass_categories_or_dependencies() {
        for name in ["", "ADMIN", " Администратор ", "bad\nname"] {assert!(role_name(name).is_err());}
        assert_eq!(role_name(" Аналитик ").unwrap(),"Аналитик");
        assert!(role_permissions("admin",&[]).is_err());
        assert!(role_permissions("investigator",&["permissions.manage".into()]).is_err());
        assert!(role_permissions("user",&["incidents.view".into(),"indicators.view".into()]).is_err());
        assert!(role_permissions("investigator",&["incidents.edit".into()]).is_err());
        assert!(role_permissions("user",&[]).unwrap().is_empty());
        let defaults=vec!["incidents.view".into(),"indicators.view".into()];
        assert_eq!(effective_permissions_with_role("investigator",&BTreeMap::new(),Some(&defaults)),role_permissions("investigator",&defaults).unwrap());
        let denied=BTreeMap::from([("incidents.view".into(),false)]);
        assert!(effective_permissions_with_role("investigator",&denied,Some(&defaults)).is_empty());
    }
}
