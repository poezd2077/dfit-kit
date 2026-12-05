use super::*;

// ---------- PDF-отчёты ----------

pub(crate) fn status_ru(s: &str) -> &str {
    match s { "open" => "открыт", "closed" => "закрыт", other => other }
}
pub(crate) fn priority_ru(p: &str) -> &str {
    match p { "low" => "низкий", "normal" => "обычный", "high" => "высокий", "critical" => "критический", other => other }
}
pub(crate) fn reason_ru(r: &str) -> &str {
    match r { "exact" => "точное совпадение", "similar_domain" => "похожий домен", "same_host" => "тот же сайт", other => other }
}
pub(crate) fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// Событие ленты словами.
pub(crate) fn event_ru(kind: &str, body: &str) -> String {
    match kind {
        "created" if body.is_empty() => "Инцидент создан".into(),
        "created" => format!("Инцидент создан ({body})"),
        "comment" => format!("Комментарий: {body}"),
        "status" => format!("Статус: {}", status_ru(body)),
        "priority" => format!("Приоритет: {}", priority_ru(body)),
        "assignee" if body.is_empty() => "Следователь снят".into(),
        "assignee" => format!("Назначен следователь: {body}"),
        "due_date" if body.is_empty() => "Срок убран".into(),
        "due_date" => format!("Срок: {body}"),
        "tags" => format!("Теги: {}", if body.is_empty() { "нет" } else { body }),
        "title" => format!("Название изменено: {body}"),
        "description" => "Описание изменено".into(),
        "evidence_added" => format!("В архив добавлен материал #{body}"),
        "indicator_added" => format!("Добавлен индикатор: {body}"),
        "indicator_removed" => "Индикатор убран".into(),
        "merged_into" => format!("Влит в инцидент #{body}"),
        "merged_from" => format!("В него влит инцидент #{body}"),
        other => format!("{other} {body}"),
    }
}

pub(crate) const REPORT_NOTE: &str = "Связь между инцидентами — это совпадение признаков, а не доказательство. Вывод делает следователь.";

pub(crate) async fn render_report(st: &AppState, user: &AuthUser, report: report::Report, name: String, what: &str) -> ApiResult {
    // Сборка PDF грузит процессор: уводим её с потоков, которые принимают запросы.
    let pdf = tokio::task::spawn_blocking(move || report::render(&report))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось собрать PDF"))?;
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "report.pdf", what).await;
    Ok(file_response("application/pdf", &name, pdf))
}

pub(crate) async fn report_stamp(st: &AppState, user: &AuthUser) -> Result<String, ApiError> {
    let now: String = sqlx::query_scalar(&format!("SELECT {}", ts("now()"))).fetch_one(&st.db).await?;
    Ok(format!("Threat Intelligence Platform · отчёт от {now} UTC · сформировал {}", user.username))
}

pub(crate) async fn incident_report(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_permission("reports.export")?;
    let mut v = incident_view(&st, id,&user).await?;
    restrict_incident_sections(&user,&mut v);
    let inc = &v["incident"];
    let list = |key: &str| v[key].as_array().cloned().unwrap_or_default();
    let mut facts = vec![
        ("Статус".to_string(), status_ru(&text(&inc["status"])).to_string()),
        ("Приоритет".to_string(), priority_ru(&text(&inc["priority"])).to_string()),
        ("Следователь".to_string(), inc["assignee"]["username"].as_str().unwrap_or("не назначен").to_string()),
        ("Срок".to_string(), inc["due_date"].as_str().unwrap_or("не задан").to_string()),
        ("Создан".to_string(), format!("{} UTC, {}", text(&inc["created_at"]), text(&inc["created_by"]))),
    ];
    let tags: Vec<String> = inc["tags"].as_array().map(|a| a.iter().map(text).collect()).unwrap_or_default();
    if !tags.is_empty() {
        facts.push(("Теги".to_string(), tags.join(", ")));
    }
    if let Some(net) = v["network"]["id"].as_i64() {
        facts.push(("Сеть".to_string(), format!("#{net}, инцидентов в сети: {}", v["network"]["incidents"])));
    }
    if let Some(r) = inc["request_id"].as_i64() {
        facts.push(("Основание".to_string(), format!("заявка #{r}")));
    }

    let mut indicators = vec![vec!["Тип".to_string(), "Значение".to_string(), "Отпечаток SHA-256".to_string()]];
    indicators.extend(list("indicators").iter().map(|i| vec![text(&i["type"]), text(&i["value"]), text(&i["sha256"])]));
    let mut matches = vec![vec!["Инцидент".to_string(), "Уверенность".to_string(), "Общие признаки".to_string()]];
    matches.extend(list("matches").iter().map(|m| {
        let shared: Vec<String> = m["shared"]
            .as_array()
            .map(|a| a.iter().map(|s| format!("{}: {}", reason_ru(&text(&s["reason"])), text(&s["value"]))).collect())
            .unwrap_or_default();
        vec![
            format!("#{} {}", m["incident_id"], text(&m["title"])),
            format!("{}%", (m["confidence"].as_f64().unwrap_or(0.0) * 100.0).round()),
            shared.join("; "),
        ]
    }));
    let mut timeline = vec![vec!["Время (UTC)".to_string(), "Кто".to_string(), "Событие".to_string()]];
    timeline.extend(list("timeline").iter().map(|e| {
        vec![text(&e["created_at"]), e["user"].as_str().unwrap_or("—").to_string(), event_ru(&text(&e["kind"]), &text(&e["body"]))]
    }));

    let description = text(&inc["description"]);
    let found = matches.len() - 1;
    // В отчёт идут самые уверенные связи: длинный список остаётся в платформе.
    const MAX_REPORT_MATCHES: usize = 30;
    matches.truncate(MAX_REPORT_MATCHES + 1);
    let matches_note = if found == 0 {
        "Совпадений с другими инцидентами нет.".to_string()
    } else if found > MAX_REPORT_MATCHES {
        format!("{REPORT_NOTE} Показаны первые {MAX_REPORT_MATCHES} из {found}; полный список — в платформе.")
    } else {
        REPORT_NOTE.to_string()
    };
    let report = report::Report {
        title: format!("Инцидент #{id} · {}", text(&inc["title"])),
        subtitle: report_stamp(&st, &user).await?,
        facts,
        sections: vec![
            report::Section {
                title: "Описание".into(),
                note: if description.is_empty() { "Без описания.".into() } else { description },
                widths: vec![],
                rows: vec![],
            },
            report::Section {
                title: format!("Индикаторы ({})", indicators.len() - 1),
                note: if indicators.len() == 1 { "Индикаторов нет.".into() } else { String::new() },
                widths: vec![2, 6, 7],
                rows: indicators,
            },
            report::Section {
                title: format!("Возможные связи ({found})"),
                note: matches_note,
                widths: vec![5, 3, 8],
                rows: matches,
            },
            if user.can("osint.view") {report_data::osint_section(&st.db,id,&user).await?} else {report::Section {title:"OSINT".into(),note:"Нет разрешения на просмотр результатов OSINT.".into(),widths:vec![],rows:vec![]}},
            report::Section { title: "Лента событий".into(), note: String::new(), widths: vec![4, 3, 8], rows: timeline },
        ],
        footer: REPORT_NOTE.into(),
    };
    render_report(&st, &user, report, format!("incident-{id}.pdf"), &format!("инцидент #{id}")).await
}

pub(crate) async fn network_report(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_permission("reports.export")?;
    let analysis = analysis_for(&st,&user).await?;
    let cluster = analysis
        .clusters
        .iter()
        .find(|c| c.id == id && c.incidents.len() > 1)
        .ok_or_else(|| ApiError::not_found("Сеть"))?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(&format!(
        "SELECT id, title, status, {created} FROM incidents WHERE id = ANY($1) ORDER BY id",
        created = ts("created_at")
    ))
    .bind(&cluster.incidents)
    .fetch_all(&st.db)
    .await?;
    let titles: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    let title = common_title(&titles);
    let open = rows.iter().filter(|r| r.2 == "open").count();
    let scored = analysis.source == "graph-service";

    let mut indicators = vec![vec!["Тип".to_string(), "Значение".to_string(), "Инц.".to_string(), "Вес".to_string(), "Мост".to_string()]];
    indicators.extend(cluster.indicators.iter().map(|i| {
        vec![
            text(&i["type"]),
            text(&i["value"]),
            i["degree"].to_string(),
            if scored { format!("{}%", (i["betweenness"].as_f64().unwrap_or(0.0) * 100.0).round()) } else { "—".into() },
            if i["bridge"] == true { "да".into() } else { String::new() },
        ]
    }));
    let mut incidents = vec![vec!["№".to_string(), "Название".to_string(), "Статус".to_string(), "Создан (UTC)".to_string()]];
    let all_incidents = rows.len();
    const MAX_REPORT_INCIDENTS: usize = 60;
    incidents.extend(rows.iter().take(MAX_REPORT_INCIDENTS).map(|(id, t, s, c)| vec![format!("#{id}"), t.clone(), status_ru(s).to_string(), c.clone()]));

    let report = report::Report {
        title: format!("Сеть #{id} · {title}"),
        subtitle: report_stamp(&st, &user).await?,
        facts: vec![
            ("Инцидентов".to_string(), format!("{}, из них открыто {open}", rows.len())),
            ("Индикаторов".to_string(), cluster.indicators.len().to_string()),
            (
                "Как найдена".to_string(),
                if scored {
                    "Graph Engine: сообщество в графе «инцидент — индикатор» (алгоритм Louvain)".to_string()
                } else {
                    "запасной расчёт ядра: всё, что связано общими индикаторами".to_string()
                },
            ),
        ],
        sections: vec![
            report::Section {
                title: "Индикаторы сети".into(),
                note: "Инц. — в скольких инцидентах встречается. Вес — доля кратчайших цепочек сети, которые проходят через индикатор. Мост — индикатор встречается и в других сетях.".into(),
                widths: vec![2, 7, 2, 2, 2],
                rows: indicators,
            },
            report::Section {
                title: format!("Инциденты сети ({all_incidents})"),
                note: if all_incidents > MAX_REPORT_INCIDENTS {
                    format!("Показаны первые {MAX_REPORT_INCIDENTS} из {all_incidents}; полный список — в платформе.")
                } else {
                    String::new()
                },
                widths: vec![2, 8, 3, 5],
                rows: incidents,
            },
        ],
        footer: REPORT_NOTE.into(),
    };
    render_report(&st, &user, report, format!("network-{id}.pdf"), &format!("сеть #{id}")).await
}

