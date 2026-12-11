//! Conformance-mode SUT interface v2 (contract `contract/sut-interface.md` §7).
//!
//! Everything here is reachable only in conformance mode: the server wires
//! [`ConformanceControls`] as `app_data` and registers the `/conformance/*`
//! routes **only** when conformance mode is on (after the production guard
//! and seed). With the mode off there is no state and no route, so the paths
//! are plain 404s and [`dpop_nonce_forced`] is always `false`.
//!
//! Capabilities are advertised only when actually implemented.

use std::sync::atomic::{AtomicBool, Ordering};

use actix_web::{web, HttpResponse};
use serde_json::{json, Value};

/// Process-local conformance state (contract §7: resets on restart).
#[derive(Debug, Default)]
pub struct ConformanceControls {
    dpop_nonce_required: AtomicBool,
    storage_unhealthy: AtomicBool,
}

impl ConformanceControls {
    pub fn dpop_nonce_required(&self) -> bool {
        self.dpop_nonce_required.load(Ordering::SeqCst)
    }

    pub fn set_dpop_nonce_required(&self, required: bool) {
        self.dpop_nonce_required.store(required, Ordering::SeqCst);
    }

    /// §7.9: true while the injected storage fault is enabled.
    pub fn storage_unhealthy(&self) -> bool {
        self.storage_unhealthy.load(Ordering::SeqCst)
    }

    pub fn set_storage_unhealthy(&self, enabled: bool) {
        self.storage_unhealthy.store(enabled, Ordering::SeqCst);
    }
}

/// True when the conformance DPoP-nonce toggle forces nonce enforcement.
/// Always `false` when `controls` is absent (i.e. outside conformance mode).
pub fn dpop_nonce_forced(controls: Option<&web::Data<ConformanceControls>>) -> bool {
    controls.is_some_and(|c| c.dpop_nonce_required())
}

/// True when the conformance storage fault is active. Always `false` outside
/// conformance mode, so production readiness is never affected.
pub fn storage_fault_active(controls: Option<&web::Data<ConformanceControls>>) -> bool {
    controls.is_some_and(|c| c.storage_unhealthy())
}

/// Capabilities this server implements. Keep in sync with the routes below;
/// `test-clock`, `restart`, `multi-instance` and `mtls` are not implemented
/// yet and therefore not advertised.
const CAPABILITIES: &[&str] = &["dpop-nonce-mode", "storage-fault"];

/// `GET /conformance/capabilities`
pub async fn capabilities() -> HttpResponse {
    HttpResponse::Ok().json(json!({
        "interface_version": 2,
        "capabilities": CAPABILITIES,
    }))
}

/// `POST /conformance/dpop-nonce` with `{"required": true|false}`.
pub async fn set_dpop_nonce(
    controls: web::Data<ConformanceControls>,
    body: web::Bytes,
) -> HttpResponse {
    let required = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("required").and_then(Value::as_bool));
    match required {
        Some(required) => {
            controls.set_dpop_nonce_required(required);
            HttpResponse::Ok().json(json!({ "required": required }))
        }
        None => HttpResponse::BadRequest()
            .json(json!({ "error": "invalid_request", "error_description": "body must be {\"required\": true|false}" })),
    }
}

/// `POST /conformance/storage-fault` (contract §7.9). Strict body: exactly
/// `{"enabled": <bool>}`; malformed input is 400 and changes nothing.
///
/// Deserialize into a typed, `deny_unknown_fields` struct rather than a raw
/// untyped JSON value: only the single documented boolean key is accepted.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageFaultBody {
    enabled: bool,
}

pub async fn set_storage_fault(
    controls: web::Data<ConformanceControls>,
    body: web::Bytes,
) -> HttpResponse {
    let enabled = serde_json::from_slice::<StorageFaultBody>(&body)
        .ok()
        .map(|b| b.enabled);
    match enabled {
        Some(enabled) => {
            controls.set_storage_unhealthy(enabled);
            HttpResponse::Ok().json(json!({ "enabled": enabled }))
        }
        None => HttpResponse::BadRequest().json(json!({
            "error": "invalid_request",
            "error_description": "body must be {\"enabled\": true|false}"
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_defaults_off_and_flips() {
        let c = ConformanceControls::default();
        assert!(!c.dpop_nonce_required());
        c.set_dpop_nonce_required(true);
        assert!(c.dpop_nonce_required());
    }

    #[test]
    fn nonce_never_forced_without_controls() {
        assert!(!dpop_nonce_forced(None));
        let on = web::Data::new(ConformanceControls::default());
        assert!(!dpop_nonce_forced(Some(&on)));
        on.set_dpop_nonce_required(true);
        assert!(dpop_nonce_forced(Some(&on)));
    }

    #[test]
    fn storage_fault_defaults_off_and_is_process_local() {
        assert!(!storage_fault_active(None));
        let c = web::Data::new(ConformanceControls::default());
        assert!(!c.storage_unhealthy());
        assert!(!storage_fault_active(Some(&c)));
        c.set_storage_unhealthy(true);
        assert!(storage_fault_active(Some(&c)));
        c.set_storage_unhealthy(false);
        assert!(!storage_fault_active(Some(&c)));
    }

    #[actix_web::test]
    async fn storage_fault_body_is_strict() {
        let controls = web::Data::new(ConformanceControls::default());
        for body in [
            br#"{"enabled":true}"#.as_slice(),
            br#"{"enabled":false}"#.as_slice(),
        ] {
            let resp = set_storage_fault(controls.clone(), web::Bytes::copy_from_slice(body)).await;
            assert_eq!(resp.status(), 200);
        }
        assert!(!controls.storage_unhealthy());
        for body in [
            br#"{}"#.as_slice(),
            br#"{"enabled":"yes"}"#.as_slice(),
            br#"{"enabled":true,"extra":1}"#.as_slice(),
            b"not json".as_slice(),
        ] {
            let resp = set_storage_fault(controls.clone(), web::Bytes::copy_from_slice(body)).await;
            assert_eq!(resp.status(), 400, "body {:?}", body);
        }
        assert!(
            !controls.storage_unhealthy(),
            "bad bodies must not change state"
        );
    }
}
