use super::*;

// ---------- пользователи ----------

pub(crate) async fn list_users(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("users.view")?;
    let rows: Vec<(i64,String,Option<String>,String,String,i64,Option<i64>,Option<String>,Option<i64>,Option<i64>)> = sqlx::query_as(&format!(
        "SELECT u.id,u.username,u.email,u.role,{},u.permissions_revision,r.id,r.name,r.revision,u.department_id FROM users u LEFT JOIN custom_roles r ON r.id=u.custom_role_id ORDER BY u.id",ts("u.created_at")))
        .fetch_all(&st.db).await?;
    let users:Vec<Value>=rows.into_iter().map(|(id,username,email,role,created_at,permissions_revision,rid,name,revision,department_id)| {
        let custom_role=rid.map(|id|json!({"id":id,"name":name,"revision":revision}));
        json!({"id":id,"username":username,"email":email,"role":role,"created_at":created_at,"permissions_revision":permissions_revision,"custom_role":custom_role,"department_id":department_id})
    }).collect();
    ok(json!({"success":true,"users":users}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoleIn {
    role:Option<String>,
    custom_role_id:Option<i64>,
    expected_revision:Option<i64>,
}

pub(crate) async fn set_role(State(st):State<AppState>,user:AuthUser,Path(id):Path<i64>,ApiJson(input):ApiJson<RoleIn>)->ApiResult {
    user.require_admin()?;
    if id==user.id {return Err(ApiError::bad("Свою роль изменить нельзя"));}
    if input.role.is_some()==input.custom_role_id.is_some() {return Err(ApiError::bad("Укажите встроенную роль или custom_role_id"));}
    let mut tx=st.db.begin().await?;
    let role=if let Some(custom)=input.custom_role_id {
        let role:Option<String>=sqlx::query_scalar("SELECT base_role FROM custom_roles WHERE id=$1 FOR UPDATE")
            .bind(custom).fetch_optional(&mut *tx).await?;
        role.ok_or_else(||ApiError::not_found("Роль"))?
    }else{
        let role=input.role.unwrap();
        if !ROLES.contains(&role.as_str()) {return Err(ApiError::bad(format!("Роль: {}",ROLES.join(", "))));}
        role
    };
    let target:Option<(String,Option<i64>,i64)>=sqlx::query_as("SELECT role,custom_role_id,permissions_revision FROM users WHERE id=$1 FOR UPDATE")
        .bind(id).fetch_optional(&mut *tx).await?;
    let(old_role,old_custom,revision)=target.ok_or_else(||ApiError::not_found("Пользователь"))?;
    if input.expected_revision.is_some_and(|r|r!=revision) {return Err(ApiError::new(StatusCode::CONFLICT,"permissions_conflict","Права или роль уже изменились. Обновите данные"));}
    if old_role!=role || old_custom!=input.custom_role_id {
        sqlx::query("UPDATE users SET role=$1,custom_role_id=$2,permissions_revision=permissions_revision+1 WHERE id=$3")
            .bind(&role).bind(input.custom_role_id).bind(id).execute(&mut *tx).await?;
        sqlx::query("UPDATE user_permission_settings SET overrides='{}'::jsonb WHERE user_id=$1").bind(id).execute(&mut *tx).await?;
    }
    audit(&mut tx,Some(user.id),"user.role",&format!("Пользователь #{id}; база {role}; роль {:?}",input.custom_role_id)).await;
    tx.commit().await?;
    ok(json!({"success":true}))
}
