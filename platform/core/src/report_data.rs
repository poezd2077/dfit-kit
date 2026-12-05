//! Снимок сохранённых внешних сведений для отчёта. Никаких новых запросов наружу.
use super::*;

fn findings_rows(rows: &mut Vec<Vec<String>>, indicator: &str, raw: &str, at: &str, who: &str) {
    let v: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    for f in v["findings"].as_array().into_iter().flatten() {
        let value = f["value"].as_str().map(str::to_owned).unwrap_or_else(|| f["value"].to_string());
        rows.push(vec![format!("{indicator}\n{}: {value}", text(&f["attribute"])),
            f["source"].as_str().unwrap_or("OSINT Service").into(), text(&f["url"]), format!("{at} UTC\n{who}")]);
    }
    for p in v["profiles"].as_array().into_iter().flatten() {
        rows.push(vec![format!("{indicator}\nПрофиль ника"), text(&p["site"]), text(&p["url"]), format!("{at} UTC\n{who}")]);
    }
}

pub(crate) async fn osint_section(db: &PgPool, incident: i64,user:&AuthUser) -> Result<report::Section, ApiError> {
    let mut rows = vec![vec!["Индикатор и сведения".into(), "Источник".into(), "Ссылка".into(), "Дата проверки / кто".into()]];
    // Для URL история лежит под доменом, как и при вызове osint_target.
    let indicators: Vec<(String, String)> = sqlx::query_as("SELECT DISTINCT type, value FROM indicators WHERE incident_id = $1 ORDER BY type, value")
        .bind(incident).fetch_all(db).await?;
    let mut targets = HashSet::new();
    for (kind, value) in &indicators {
        let (k, v) = osint_target(kind, value).unwrap_or_else(|| (kind.clone(), value.clone()));
        if !targets.insert((k.clone(), v.clone())) { continue; }
        let label = format!("{k}: {v}");
        let saved: Option<(Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(&format!(
            "SELECT o.offline, {}, a.username, o.mentions, {}, b.username FROM indicator_osint o
             LEFT JOIN users a ON a.id = o.offline_by LEFT JOIN users b ON b.id = o.mentions_by WHERE o.type = $1 AND o.value = $2",
            ts("o.offline_at"), ts("o.mentions_at")))
            .bind(&k).bind(&v).fetch_optional(db).await?;
        if let Some((off, off_at, off_by, men, men_at, men_by)) = saved {
            if let (Some(raw), Some(at)) = (off, off_at) { findings_rows(&mut rows, &label, &raw, &at, off_by.as_deref().unwrap_or("автоматически / автор не зафиксирован")); }
            if let (Some(raw), Some(at)) = (men, men_at) { findings_rows(&mut rows, &label, &raw, &at, men_by.as_deref().unwrap_or("автоматически")); }
        }
        if k == "username" {
            let saved: Option<(String, String, Option<String>)> = sqlx::query_as(&format!(
                "SELECT o.result, {}, u.username FROM username_osint o LEFT JOIN users u ON u.id = o.checked_by WHERE o.username = $1", ts("o.checked_at")))
                .bind(&v).fetch_optional(db).await?;
            if let Some((raw, at, who)) = saved { findings_rows(&mut rows, &label, &raw, &at, who.as_deref().unwrap_or("автор не зафиксирован")); }
        }
    }
    // Совпадение с любым индикатором инцидента, в том числе с сайтом URL.
    let values: Vec<String> = indicators.iter().map(|(_, v)| v.clone()).collect();
    let hosts: Vec<String> = indicators.iter().filter_map(|(k, v)| host_of(k, v)).collect();
    let collected: Vec<(String, String, String, Option<String>, String, Option<String>, String)> = sqlx::query_as(&format!(
        "SELECT f.type, f.value, f.source, f.source_url, {at}, u.username, f.context FROM findings f
         LEFT JOIN users u ON u.id = f.reviewed_by
         WHERE (f.incident_id = $1 OR f.value = ANY($2) OR f.host = ANY($3)) AND {scope} ORDER BY f.id",scope=if user.can("findings.view"){user.finding_filter("f")}else{"FALSE".into()}, at=ts("COALESCE(f.reviewed_at, f.last_seen)")))
        .bind(incident).bind(&values).bind(&hosts).fetch_all(db).await?;
    for (kind, value, source, url, at, who, context) in collected {
        rows.push(vec![format!("{kind}: {value}\n{context}"), source, url.unwrap_or_default(), format!("{at} UTC\n{}", who.unwrap_or_else(|| "Collector, не проверено следователем".into()))]);
    }
    Ok(report::Section { title: "Результаты OSINT и находки Collector".into(),
        note: "Совпадение не доказывает принадлежность. Сведения получены из сохранённых результатов; автор автоматической проверки указан отдельно.".into(),
        widths: vec![5, 3, 6, 4], rows })
}
