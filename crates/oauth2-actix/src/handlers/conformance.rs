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
use std::sync::RwLock;

use actix_web::{web, HttpResponse};
use serde_json::json;

/// Process-local conformance state (contract §7: resets on restart).
#[derive(Debug, Default)]
pub struct ConformanceControls {
    dpop_nonce_required: AtomicBool,
    storage_unhealthy: AtomicBool,
    provider_base_url_configurable: AtomicBool,
    mtls_base_url: RwLock<Option<String>>,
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

    /// §7.10: the server has a valid, conformance-mode provider endpoint
    /// override (runner-owned mock IdP) and can complete a code exchange.
    pub fn set_provider_base_url_configurable(&self, enabled: bool) {
        self.provider_base_url_configurable
            .store(enabled, Ordering::SeqCst);
    }

    /// §7.6: advertise the `mtls` capability and companion `mtls.base_url`
    /// only when the conformance mTLS listener is actually enabled.
    pub fn set_mtls_base_url(&self, base_url: Option<String>) {
        *self
            .mtls_base_url
            .write()
            .expect("conformance mtls_base_url lock poisoned") = base_url;
    }

    pub fn mtls_base_url(&self) -> Option<String> {
        self.mtls_base_url
            .read()
            .expect("conformance mtls_base_url lock poisoned")
            .clone()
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

/// §7.10: advertise the capability only inside conformance mode and only when
/// a valid provider endpoint override was configured at startup.
pub fn provider_base_url_configurable(controls: Option<&web::Data<ConformanceControls>>) -> bool {
    controls.is_some_and(|c| c.provider_base_url_configurable.load(Ordering::SeqCst))
}

/// Capabilities this server implements unconditionally in conformance mode.
/// `mtls` and `provider-base-url-configurable` are added conditionally when
/// their conformance listeners/overrides are configured.
const CAPABILITIES: &[&str] = &["dpop-nonce-mode", "storage-fault", "test-clock"];

/// `GET /conformance/capabilities`
pub async fn capabilities(controls: web::Data<ConformanceControls>) -> HttpResponse {
    let mut list: Vec<&str> = CAPABILITIES.to_vec();
    if provider_base_url_configurable(Some(&controls)) {
        list.push("provider-base-url-configurable");
    }
    let mtls_base_url = controls.mtls_base_url();
    if mtls_base_url.is_some() {
        list.push("mtls");
    }
    let mut body = json!({
        "interface_version": 2,
        "capabilities": list,
    });
    if let Some(base_url) = mtls_base_url {
        body["mtls"] = json!({ "base_url": base_url });
    }
    HttpResponse::Ok().json(body)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpopNonceBody {
    required: bool,
}

/// `POST /conformance/dpop-nonce` with `{"required": true|false}`.
pub async fn set_dpop_nonce(
    controls: web::Data<ConformanceControls>,
    body: web::Bytes,
) -> HttpResponse {
    let parsed = Some(body)
        .filter(|b| b.len() <= 1024 && b.trim_ascii_start().starts_with(b"{"))
        .and_then(|body| serde_json::from_slice::<DpopNonceBody>(&body).ok());
    if let Some(DpopNonceBody { required }) = parsed {
        controls.set_dpop_nonce_required(required);
        HttpResponse::Ok().json(json!({ "required": required }))
    } else {
        HttpResponse::BadRequest()
            .json(json!({ "error": "invalid_request", "error_description": "body must be {\"required\": true|false}" }))
    }
}

/// `POST /conformance/storage-fault` (contract §7.9). Strict body: exactly
/// `{"enabled": <bool>}`; malformed input is 400 and changes nothing.
///
/// Deserialize into a typed, `deny_unknown_fields` struct rather than a raw
/// untyped JSON value: only the single documented boolean key is accepted.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageFaultBody {
    enabled: bool,
}

pub async fn set_storage_fault(
    controls: web::Data<ConformanceControls>,
    body: web::Json<StorageFaultBody>,
) -> HttpResponse {
    let enabled = body.enabled;
    controls.set_storage_unhealthy(enabled);
    HttpResponse::Ok().json(json!({ "enabled": enabled }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockAdvanceBody {
    advance_seconds: i64,
}

/// `POST /conformance/clock` with `{"advance_seconds": <i64>}`. Advances the
/// process-local test clock and returns the new Unix time. Strict body:
/// exactly one integer field, 0..=31_536_000 (one year).
pub async fn advance_clock(body: web::Bytes) -> HttpResponse {
    let parsed = Some(body)
        .filter(|b| b.len() <= 1024 && b.trim_ascii_start().starts_with(b"{"))
        .and_then(|body| serde_json::from_slice::<ClockAdvanceBody>(&body).ok());
    match parsed {
        Some(ClockAdvanceBody { advance_seconds })
            if (0..=31_536_000).contains(&advance_seconds) =>
        {
            oauth2_core::clock::advance(advance_seconds);
            HttpResponse::Ok().json(json!({ "now": oauth2_core::clock::now_timestamp() }))
        }
        _ => HttpResponse::BadRequest().json(json!({
            "error": "invalid_request",
            "error_description": "body must be {\"advance_seconds\": <integer 0..=31536000>}"
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[actix_web::test]
    async fn nonce_requires_one_boolean_field() {
        let c = web::Data::new(ConformanceControls::default());
        let valid = r#" {"required":true}"#;
        let extra = r#"{"required":true,"extra":1}"#;
        let duplicate = r#"{"required":false,"required":true}"#;
        let wrong = r#"{"required":"true"}"#;
        let large = format!("{valid:1025}");
        for body in [extra, duplicate, wrong, "[true]", "{}", &large] {
            let resp = set_dpop_nonce(c.clone(), body.to_owned().into()).await;
            assert_eq!(resp.status(), 400, "{} bytes", body.len());
            let bytes = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
            let expected = json!({"error":"invalid_request","error_description":"body must be {\"required\": true|false}"});
            assert_eq!(bytes, expected.to_string());
            assert!(!c.dpop_nonce_required());
        }
        let resp = set_dpop_nonce(c.clone(), format!("{valid:1024}").into()).await;
        assert_eq!(resp.status(), 200);
        assert!(c.dpop_nonce_required());
    }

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
    fn capabilities_body_lists_provider_override_only_when_set() {
        let controls = web::Data::new(ConformanceControls::default());
        let base = futures::executor::block_on(capabilities(controls.clone()));
        let body =
            futures::executor::block_on(actix_web::body::to_bytes(base.into_body())).unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("provider-base-url-configurable"));
        controls.set_provider_base_url_configurable(true);
        let with = futures::executor::block_on(capabilities(controls));
        let body =
            futures::executor::block_on(actix_web::body::to_bytes(with.into_body())).unwrap();
        assert!(String::from_utf8_lossy(&body).contains("provider-base-url-configurable"));
    }

    #[test]
    fn provider_base_url_capability_is_opt_in() {
        let controls = web::Data::new(ConformanceControls::default());
        assert!(!provider_base_url_configurable(Some(&controls)));
        controls.set_provider_base_url_configurable(true);
        assert!(provider_base_url_configurable(Some(&controls)));
        // Advertise only in conformance mode.
        assert!(!provider_base_url_configurable(None));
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

    #[test]
    fn storage_fault_body_is_strict() {
        // `web::Json` uses this typed struct as its extractor: reject anything
        // other than exactly one boolean `enabled` field before the handler.
        for body in [
            br#"{"enabled":true}"#.as_slice(),
            br#"{"enabled":false}"#.as_slice(),
        ] {
            assert!(serde_json::from_slice::<StorageFaultBody>(body).is_ok());
        }
        for body in [
            br#"{}"#.as_slice(),
            br#"{"enabled":"yes"}"#.as_slice(),
            br#"{"enabled":true,"extra":1}"#.as_slice(),
            b"not json".as_slice(),
        ] {
            assert!(
                serde_json::from_slice::<StorageFaultBody>(body).is_err(),
                "body {:?} must be rejected",
                body
            );
        }

        let controls = web::Data::new(ConformanceControls::default());
        for enabled in [true, false] {
            let resp = futures::executor::block_on(set_storage_fault(
                controls.clone(),
                web::Json(StorageFaultBody { enabled }),
            ));
            assert_eq!(resp.status(), 200);
            assert_eq!(controls.storage_unhealthy(), enabled);
        }
    }
}
