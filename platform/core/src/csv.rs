use super::*;

// ---------- выгрузка и загрузка CSV ----------

/// Поле CSV: в кавычках, если внутри есть разделитель, кавычка или перевод строки.
pub(crate) fn csv_field(v: &str) -> String {
    if v.contains([',', '"', '\n', '\r', ';']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}

/// Разбор CSV: запятая как разделитель, кавычки и переводы строк внутри кавычек.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
        } else {
            match c {
                '"' => quoted = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' => {}
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|f| !f.trim().is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }
    row.push(field);
    if row.iter().any(|f| !f.trim().is_empty()) {
        rows.push(row);
    }
    rows
}

pub(crate) fn file_response(content_type: &'static str, name: &str, body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        body,
    )
        .into_response()
}

pub(crate) async fn export_incidents(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("reports.export")?;
    type Row = (i64, String, String, String, String, Option<String>, Option<String>, Vec<String>, String, String, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.description, i.status, i.priority, au.username, to_char(i.due_date, 'YYYY-MM-DD'),
                i.tags, {created}, u.username,
                (SELECT string_agg(x.type || ':' || x.value, '; ' ORDER BY x.id) FROM indicators x WHERE x.incident_id = i.id)
         FROM incidents i JOIN users u ON u.id = i.created_by
         LEFT JOIN users au ON au.id = i.assignee_id WHERE {scope} ORDER BY i.id",
        scope=user.incident_filter("i"),created = ts("i.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    // BOM в начале, чтобы Excel открыл кириллицу правильно.
    let mut out = String::from("\u{feff}id,title,description,status,priority,assignee,due_date,tags,created_at,created_by,indicators\n");
    for (id, title, description, status, priority, assignee, due, tags, created_at, created_by, indicators) in &rows {
        let cells = [
            id.to_string(), title.clone(), description.clone(), status.clone(), priority.clone(),
            assignee.clone().unwrap_or_default(), due.clone().unwrap_or_default(), tags.join("; "),
            created_at.clone(), created_by.clone(), indicators.clone().unwrap_or_default(),
        ];
        out.push_str(&cells.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "incident.export", &format!("{} строк", rows.len())).await;
    Ok(file_response("text/csv; charset=utf-8", "incidents.csv", out.into_bytes()))
}

/// Загрузка инцидентов из CSV. Столбцы: title (обязателен), description, indicators
/// («phone:+7…; domain:site.kz»), priority, tags («банк; звонок»). Строка с ошибкой
/// пропускается, остальные загружаются.
pub(crate) async fn import_incidents(State(st): State<AppState>, user: AuthUser, body: String) -> ApiResult {
    user.require_permission("incidents.import")?;
    user.creation_ready(false)?;
    let rows = parse_csv(&body);
    let Some(head) = rows.first() else {
        return Err(ApiError::bad("Файл пуст"));
    };
    let col = |name: &str| head.iter().position(|h| h.trim().eq_ignore_ascii_case(name));
    let Some(c_title) = col("title") else {
        return Err(ApiError::bad("В первой строке нужен столбец title"));
    };
    let (c_descr, c_ind, c_prio, c_tags) = (col("description"), col("indicators"), col("priority"), col("tags"));
    if rows.len() - 1 > MAX_IMPORT_ROWS {
        return Err(ApiError::bad(format!("Не больше {MAX_IMPORT_ROWS} строк за раз")));
    }
    let cell = |row: &[String], c: Option<usize>| c.and_then(|i| row.get(i)).map(|v| v.trim().to_string()).unwrap_or_default();

    let mut created_ids = Vec::new();
    let mut errors = Vec::new();
    for (n, row) in rows.iter().enumerate().skip(1) {
        let line = n + 1;
        let title = cell(row, Some(c_title));
        let parsed: Result<_, ApiError> = (|| {
            if title.is_empty() || title.chars().count() > 200 {
                return Err(ApiError::bad("Название: от 1 до 200 символов"));
            }
            let priority = match cell(row, c_prio).to_lowercase().as_str() {
                "" => "normal".to_string(),
                p if PRIORITIES.contains(&p) => p.to_string(),
                p => return Err(ApiError::bad(format!("Неизвестный приоритет «{p}»"))),
            };
            let tags = clean_tags(&cell(row, c_tags).split([';', '|']).map(String::from).collect::<Vec<_>>())?;
            let mut inds = Vec::new();
            for part in cell(row, c_ind).split(';').map(str::trim).filter(|p| !p.is_empty()) {
                let (kind, value) = part
                    .split_once(':')
                    .ok_or_else(|| ApiError::bad(format!("Индикатор «{part}»: нужен вид тип:значение")))?;
                inds.push(IndicatorIn { kind: kind.trim().to_lowercase(), value: value.trim().to_string() });
            }
            Ok((priority, tags, prepare(&inds)?))
        })();
        let (priority, tags, items) = match parsed {
            Ok(v) => v,
            Err(e) => {
                errors.push(json!({ "line": line, "message": e.message }));
                continue;
            }
        };
        let hashes = hash_indicators(&st, &items).await;
        let mut tx = st.db.begin().await?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO incidents (title, description, created_by, priority, tags,department_id,assignee_id) VALUES ($1, $2, $3, $4, $5,$6,$7) RETURNING id",
        )
        .bind(&title)
        .bind(cell(row, c_descr))
        .bind(user.id)
        .bind(&priority)
        .bind(&tags).bind(user.department_id).bind(user.new_assignee(false))
        .fetch_one(&mut *tx)
        .await?;
        for ((kind, value), hash) in items.iter().zip(&hashes) {
            insert_indicator(&mut tx, id, kind, value, hash).await?;
        }
        event(&mut tx, id, Some(user.id), "created", "загружен из CSV").await?;
        tx.commit().await?;
        created_ids.push(id);
    }
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "incident.import", &format!("создано {}, ошибок {}", created_ids.len(), errors.len())).await;
    ok(json!({ "success": true, "created": created_ids.len(), "ids": created_ids, "errors": errors }))
}

