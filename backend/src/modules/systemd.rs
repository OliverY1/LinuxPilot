use crate::error::{ApiError, ApiResult};
use serde_json::{Value, json};
use zbus::OwnedObjectPath;
pub async fn services() -> ApiResult<Value> {
    let c = zbus::Connection::system()
        .await
        .map_err(|_| ApiError::unsupported("System D-Bus is unavailable"))?;
    let proxy = zbus::Proxy::new(
        &c,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    .map_err(|_| ApiError::unsupported("systemd is unavailable"))?;
    type Unit = (
        String,
        String,
        String,
        String,
        String,
        String,
        OwnedObjectPath,
        u32,
        String,
        OwnedObjectPath,
    );
    let units: Vec<Unit> = proxy
        .call("ListUnits", &())
        .await
        .map_err(|_| ApiError::unsupported("systemd units could not be queried"))?;
    Ok(json!(
        units
            .into_iter()
            .filter(|u| u.0.ends_with(".service") || u.0.ends_with(".timer"))
            .map(|u| json!({"name":u.0,"description":u.1,"load":u.2,"active":u.3,"sub":u.4}))
            .collect::<Vec<_>>()
    ))
}
pub async fn details(name: &str) -> ApiResult<Value> {
    if !linuxpilot_shared::valid_unit(name) {
        return Err(ApiError::bad("Invalid systemd unit name"));
    }
    let c = zbus::Connection::system()
        .await
        .map_err(|_| ApiError::unsupported("System D-Bus is unavailable"))?;
    let manager = zbus::Proxy::new(
        &c,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    .map_err(|_| ApiError::unsupported("systemd is unavailable"))?;
    let path: OwnedObjectPath = manager.call("GetUnit", &(name,)).await.map_err(|e| {
        if e.to_string().contains("NoSuchUnit") {
            ApiError(
                axum::http::StatusCode::NOT_FOUND,
                "not_found",
                "Unit is not loaded".into(),
            )
        } else {
            ApiError::bad("Unit is not loaded")
        }
    })?;
    let unit = zbus::Proxy::new(
        &c,
        "org.freedesktop.systemd1",
        path.as_str(),
        "org.freedesktop.systemd1.Unit",
    )
    .await
    .map_err(|_| ApiError::unsupported("Unit properties unavailable"))?;
    let requires: Vec<String> = unit.get_property("Requires").await.unwrap_or_default();
    let after: Vec<String> = unit.get_property("After").await.unwrap_or_default();
    let state: String = unit.get_property("UnitFileState").await.unwrap_or_default();
    Ok(json!({"name":name,"requires":requires,"after":after,"unit_file_state":state}))
}
