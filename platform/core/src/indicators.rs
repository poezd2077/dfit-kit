use super::*;

// ---------- индикаторы ----------

/// Приводит индикатор к одному виду, чтобы одинаковые значения совпадали.
pub fn normalize(kind: &str, raw: &str) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Err("Пустое значение индикатора".into());
    }
    if v.chars().count() > 500 {
        return Err("Индикатор длиннее 500 символов".into());
    }
    match kind {
        "phone" => {
            let mut digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() == 11 && digits.starts_with('8') {
                digits.replace_range(0..1, "7");
            }
            if !(7..=15).contains(&digits.len()) {
                return Err(format!("Телефон «{v}»: нужно от 7 до 15 цифр"));
            }
            Ok(format!("+{digits}"))
        }
        "domain" => {
            let lower = v.to_lowercase();
            let no_scheme = lower.split("://").last().unwrap_or(&lower);
            let host = no_scheme.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.rsplit_once('@').map_or(host, |(_, h)| h); // user:pass@host
            let host = host.split(':').next().unwrap_or(""); // порт
            let host = host.strip_prefix("www.").unwrap_or(host);
            // Только буквы (в том числе не латинские — домены-подделки), цифры, «-» и «.»; части не пустые
            // и не начинаются с «-». Иначе значение вроде «--output=x.y» ушло бы во внешние программы как параметр.
            let ok = host.contains('.')
                && host.len() <= 253
                && host.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && l.chars().all(|c| c.is_alphanumeric() || c == '-'));
            if !ok {
                return Err(format!("Домен «{v}» выглядит неверно"));
            }
            Ok(host.to_string())
        }
        "url" => {
            if !(v.starts_with("http://") || v.starts_with("https://")) {
                return Err(format!("Ссылка «{v}» должна начинаться с http:// или https://"));
            }
            Ok(v.to_string())
        }
        "email" => {
            let lower = v.to_lowercase();
            if !lower.contains('@') || lower.contains(char::is_whitespace) {
                return Err(format!("Почта «{v}» выглядит неверно"));
            }
            Ok(lower)
        }
        "username" => {
            // Ник в мессенджере или соцсети: без «@», в нижнем регистре — сайты не различают регистр.
            let nick = v.trim_start_matches('@').to_lowercase();
            let ok = (2..=64).contains(&nick.len())
                && nick.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && nick.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
            if !ok {
                return Err(format!("Ник «{v}»: латиница, цифры, «_», «.», «-», от 2 до 64 символов"));
            }
            Ok(nick)
        }
        "name" => {
            // ФИО: слова с заглавной буквы через один пробел — «иванов  иван» и «Иванов Иван» одно и то же.
            let words: Vec<String> = v
                .split_whitespace()
                .map(|w| {
                    let mut out = String::new();
                    let mut start = true;
                    for c in w.chars() {
                        if start { out.extend(c.to_uppercase()); } else { out.extend(c.to_lowercase()); }
                        start = c == '-' || c == '\'';
                    }
                    out
                })
                .collect();
            let joined = words.join(" ");
            let ok = words.len() >= 2
                && joined.chars().count() <= 100
                && joined.chars().all(|c| c.is_alphabetic() || " -'.".contains(c));
            if !ok {
                return Err(format!("ФИО «{v}»: хотя бы фамилия и имя, только буквы, пробел, «-», «'», «.»"));
            }
            Ok(joined)
        }
        "card" | "iban" | "bitcoin" | "ethereum" | "tron" => crate::financial::normalize(kind, v),
        "other" => Ok(v.to_string()),
        _ => Err(format!(
            "Неизвестный тип индикатора «{kind}». Допустимые: {}",
            INDICATOR_TYPES.join(", ")
        )),
    }
}

#[derive(Deserialize, Clone)]
pub(crate) struct IndicatorIn {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) value: String,
}

/// Проверяет и нормализует индикаторы до обращения к базе и сервисам.
pub(crate) fn prepare(inds: &[IndicatorIn]) -> Result<Vec<(String, String)>, ApiError> {
    inds.iter()
        .map(|i| normalize(&i.kind, &i.value).map(|v| (i.kind.clone(), v)).map_err(ApiError::bad))
        .collect()
}

pub(crate) async fn insert_indicator(
    c: &mut PgConnection,
    incident_id: i64,
    kind: &str,
    value: &str,
    hash: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO indicators (incident_id, type, value, hash) VALUES ($1, $2, $3, $4)
         ON CONFLICT (incident_id, type, value) DO NOTHING",
    )
    .bind(incident_id)
    .bind(kind)
    .bind(value)
    .bind(hash)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Скрывает часть значения индикатора: видно, что это за признак, но не сам номер или адрес.
pub fn mask(kind: &str, value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let keep = |head: usize, tail: usize| -> String {
        if chars.len() <= head + tail {
            return "•••".to_string();
        }
        let start: String = chars[..head].iter().collect();
        let end: String = chars[chars.len() - tail..].iter().collect();
        format!("{start}•••{end}")
    };
    match kind {
        "card" => keep(0, 4),
        "iban" => keep(2, 4),
        "bitcoin" | "ethereum" | "tron" => keep(4, 4),
        "phone" => keep(5, 2),
        // ФИО обычный пользователь видит только по первым буквам: «И••• И•••».
        "name" => value.split_whitespace().map(|w| format!("{}•••", w.chars().next().unwrap_or('•'))).collect::<Vec<_>>().join(" "),
        "email" => match value.split_once('@') {
            Some((name, domain)) => {
                let zone = domain.rsplit('.').next().unwrap_or("");
                format!("{}•••@•••.{zone}", name.chars().next().unwrap_or('•'))
            }
            None => "•••".to_string(),
        },
        "domain" => {
            let zone = value.rsplit('.').next().unwrap_or("");
            format!("{}•••.{zone}", chars.iter().take(2).collect::<String>())
        }
        "url" => {
            let scheme = if value.starts_with("http://") { "http" } else { "https" };
            format!("{scheme}://•••")
        }
        _ => keep(2, 0),
    }
}

