use super::*;

#[derive(Deserialize, Serialize)]
struct FaceRegions { success: bool, width: u32, height: u32, faces: Vec<[u32; 4]> }

async fn face_operation(
    st: AppState, user: AuthUser, id: i64, headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>, redact: bool,
) -> ApiResult {
    user.require_staff()?;
    let body = body.map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "file_too_large", "Файл больше 5 МиБ"))?;
    let mime = headers.get(header::CONTENT_TYPE).and_then(|h| h.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim();
    if body.is_empty() || body.len() > 5 * 1024 * 1024 { return Err(ApiError::bad("Файл: от 1 байта до 5 МиБ")); }
    if !(mime == "image/png" && body.starts_with(b"\x89PNG\r\n\x1a\n") || mime == "image/jpeg" && body.starts_with(b"\xff\xd8\xff")) {
        return Err(ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE,"unsupported_file","Для обработки лиц нужен PNG или JPEG"));
    }
    let mode = headers.get("x-face-mode").and_then(|h| h.to_str().ok()).unwrap_or("blur");
    if !["blur", "mask"].contains(&mode) { return Err(ApiError::bad("Способ скрытия: blur или mask")); }
    let regions: Vec<[u32; 4]> = if redact {
        let raw = headers.get("x-face-regions").and_then(|h| h.to_str().ok()).filter(|s| s.len() <= 8000)
            .ok_or_else(|| ApiError::bad("Выделите области для скрытия"))?;
        serde_json::from_str(raw).map_err(|_| ApiError::bad("Неверное выделение областей"))?
    } else { Vec::new() };
    if redact && (regions.is_empty() || regions.len() > 100 || regions.iter().any(|r|
        r[0] > 20000 || r[1] > 20000 || r[2] < 4 || r[3] < 4 || r[2] > 20000 || r[3] > 20000)) {
        return Err(ApiError::bad("Нужно от 1 до 100 областей размером не меньше 4 пикселей"));
    }
    let mut db = st.db.acquire().await?;
    incident_exists(&mut db, id).await?;
    drop(db);
    let base = service_url(&st,"ocr-service").await.ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"faces_unavailable","Сервис обработки изображений недоступен"))?;
    let action = if redact { "redact" } else { "detect" };
    let mut response = st.http.post(format!("{base}/api/v1/faces/{action}"))
        .header("x-service-token",st.service_token.as_str()).header(header::CONTENT_TYPE,mime)
        .header("x-face-mode",mode).header("x-face-regions",serde_json::to_string(&regions).unwrap())
        .timeout(Duration::from_secs(35)).body(body).send().await
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"faces_unavailable","Сервис не ответил вовремя"))?;
    if !response.status().is_success() {
        let status = match response.status().as_u16() {
            400 => StatusCode::BAD_REQUEST, 413 => StatusCode::PAYLOAD_TOO_LARGE,
            415 => StatusCode::UNSUPPORTED_MEDIA_TYPE, 422 => StatusCode::UNPROCESSABLE_ENTITY,
            429 => StatusCode::TOO_MANY_REQUESTS, 504 => StatusCode::GATEWAY_TIMEOUT,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
        return Err(ApiError::new(status,"faces_error","Не удалось обработать изображение. Проверьте формат, размер, выделения и доступность сервиса"));
    }
    let invalid = || ApiError::new(StatusCode::BAD_GATEWAY,"faces_invalid_result","Сервис вернул неверный результат обработки изображения");
    let (mut output, count) = if redact {
        if response.headers().get(header::CONTENT_TYPE).and_then(|h|h.to_str().ok()) != Some("image/png") {return Err(invalid());}
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_|invalid())? {
            if bytes.len()+chunk.len() > 32*1024*1024 {return Err(invalid());}
            bytes.extend_from_slice(&chunk);
        }
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {return Err(invalid());}
        (file_response("image/png","faces-redacted.png",bytes),regions.len())
    } else {
        let data: FaceRegions = response.json().await.map_err(|_|invalid())?;
        if !data.success || data.width == 0 || data.height == 0 || data.width > 20000 || data.height > 20000
            || u64::from(data.width)*u64::from(data.height) > 20000000 || data.faces.len()>100
            || data.faces.iter().any(|r|r[2]<4 || r[3]<4 || u64::from(r[0])+u64::from(r[2])>u64::from(data.width) || u64::from(r[1])+u64::from(r[3])>u64::from(data.height)) {return Err(invalid());}
        let count = data.faces.len();
        (ok(json!(data))?,count)
    };
    output.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
    let mut db = st.db.acquire().await?;
    audit(&mut db,Some(user.id),if redact {"incident.faces.redact"} else {"incident.faces.detect"}, &format!("#{id}; областей: {count}")).await;
    Ok(output)
}

pub(crate) async fn detect_faces(
    State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>, headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> ApiResult {face_operation(st,user,id,headers,body,false).await}

pub(crate) async fn redact_faces(
    State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>, headers: HeaderMap,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> ApiResult {face_operation(st,user,id,headers,body,true).await}
