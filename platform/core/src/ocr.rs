use super::*;

const OCR_MAX_FILE: usize = 5 * 1024 * 1024;
const OCR_MAX_TEXT: usize = 50000;

pub(crate) async fn ocr_capabilities(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    if !user.can("ocr.use") {user.require_permission("faces.use")?;}
    if let Some(base) = service_url(&st, "ocr-service").await {
        if let Ok(response) = st.http.get(format!("{base}/api/v1/capabilities"))
            .header("x-service-token", st.service_token.as_str()).timeout(Duration::from_secs(5)).send().await {
            if response.status().is_success() {
                if let Ok(mut body) = response.json::<Value>().await {
                    if body["success"] == true {
                        body["service_up"] = json!(true);
                        return ok(body);
                    }
                }
            }
        }
    }
    ok(json!({"success":true, "service_up":false, "available":false, "languages":[],
        "max_file_bytes":OCR_MAX_FILE, "max_pages":5, "max_text_chars":OCR_MAX_TEXT}))
}

#[derive(Deserialize)]
pub(crate) struct OcrQuery { language: String }

#[derive(Deserialize, Serialize)]
struct OcrPage { page: usize, text: String }

#[derive(Deserialize, Serialize)]
struct OcrReply { success: bool, language: String, text: String, pages: Vec<OcrPage> }

pub(crate) async fn ocr_extract(
    State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>, Query(query): Query<OcrQuery>,
    headers: HeaderMap, body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> ApiResult {
    user.require_permission("ocr.use")?;
    let body = body.map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "file_too_large", "Файл больше 5 МиБ"))?;
    if !["ru", "kk", "en"].contains(&query.language.as_str()) { return Err(ApiError::bad("Язык OCR: ru, kk или en")); }
    if body.is_empty() || body.len() > OCR_MAX_FILE { return Err(ApiError::bad("Файл должен быть от 1 байта до 5 МиБ")); }
    let mime = headers.get(header::CONTENT_TYPE).and_then(|s| s.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim();
    let valid = match mime {
        "application/pdf" => body.starts_with(b"%PDF-"),
        "image/png" => body.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => body.starts_with(b"\xff\xd8\xff"),
        _ => false,
    };
    if !valid { return Err(ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_file", "Нужен PDF, PNG или JPEG с корректной сигнатурой")); }
    let mut db = st.db.acquire().await?;
    incident_exists(&mut db, id).await?;
    drop(db);
    let base = service_url(&st, "ocr-service").await.ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "ocr_unavailable", "OCR-сервис недоступен"))?;
    let response = st.http.post(format!("{base}/api/v1/extract"))
        .header("x-service-token", st.service_token.as_str()).header(header::CONTENT_TYPE, mime)
        .header("x-ocr-language", &query.language).timeout(Duration::from_secs(65)).body(body).send().await
        .map_err(|e| ApiError::new(if e.is_timeout() { StatusCode::GATEWAY_TIMEOUT } else { StatusCode::SERVICE_UNAVAILABLE },
            "ocr_unavailable", "OCR-сервис не ответил вовремя"))?;
    if !response.status().is_success() {
        let (status, message) = match response.status().as_u16() {
            413 => (StatusCode::PAYLOAD_TOO_LARGE, "Файл больше 5 МиБ"),
            415 => (StatusCode::UNSUPPORTED_MEDIA_TYPE, "Формат файла не поддерживается"),
            422 => (StatusCode::UNPROCESSABLE_ENTITY, "Файл повреждён, защищён или превышает ограничения OCR: 5 страниц и 20 млн пикселей"),
            429 => (StatusCode::TOO_MANY_REQUESTS, "OCR занят, повторите позже"),
            504 => (StatusCode::GATEWAY_TIMEOUT, "Истекло время распознавания"),
            _ => (StatusCode::SERVICE_UNAVAILABLE, "OCR или языковые данные недоступны"),
        };
        return Err(ApiError::new(status, "ocr_error", message));
    }
    let invalid = || ApiError::new(StatusCode::BAD_GATEWAY, "ocr_invalid_result", "OCR вернул некорректный результат; описание не изменено");
    let reply: OcrReply = response.json().await.map_err(|_| invalid())?;
    if !reply.success || reply.language != query.language || reply.pages.is_empty() || reply.pages.len() > 5
        || reply.text.chars().count() > OCR_MAX_TEXT
        || reply.pages.iter().enumerate().any(|(i,p)| p.page != i+1 || p.text.chars().count() > OCR_MAX_TEXT)
        || reply.pages.iter().map(|p| p.text.as_str()).collect::<Vec<_>>().join("\n\n").trim() != reply.text {
        return Err(invalid());
    }
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "incident.ocr.extract", &format!("#{id}; страниц: {}", reply.pages.len())).await;
    ok(json!(reply))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OcrApplyIn { text: String, expected_description: String }

pub(crate) async fn ocr_apply(
    State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>, ApiJson(input): ApiJson<OcrApplyIn>,
) -> ApiResult {
    user.require_permission("ocr.use")?;
    let text = input.text.trim();
    if text.is_empty() || text.chars().count() > OCR_MAX_TEXT { return Err(ApiError::bad("Текст OCR: от 1 до 50000 символов")); }
    let next = if input.expected_description.trim().is_empty() { text.to_string() }
        else { format!("{}\n\n{text}", input.expected_description.trim_end()) };
    let mut tx = st.db.begin().await?;
    let updated = sqlx::query("UPDATE incidents SET description=$1 WHERE id=$2 AND description=$3")
        .bind(&next).bind(id).bind(&input.expected_description).execute(&mut *tx).await?.rows_affected();
    if updated == 0 {
        incident_exists(&mut tx, id).await?;
        return Err(ApiError::new(StatusCode::CONFLICT, "ocr_stale", "Описание изменилось. Обновите карточку и проверьте текст перед добавлением"));
    }
    event(&mut tx, id, Some(user.id), "description", "").await?;
    audit(&mut tx, Some(user.id), "incident.ocr.apply", &format!("#{id}")).await;
    tx.commit().await?;
    ok(json!({"success":true}))
}
