//! Header contract helpers. The SDK rejects local header/envelope
//! disagreement before anything is sent (D-12 §3.1): the `Idempotency-Key`
//! and `X-SEM-Message-Id` headers must equal the corresponding envelope
//! fields, and the signed response correlation `X-SEM-Request-Id` must echo
//! the caller's `request_id` (never `message_id`).

use crate::error::SemSdkError;
use uuid::Uuid;

pub const IDEMPOTENCY_KEY: &str = "Idempotency-Key";
pub const MESSAGE_ID_HEADER: &str = "X-SEM-Message-Id";
pub const REQUEST_ID_RESPONSE_HEADER: &str = "X-SEM-Request-Id";
pub const SIGNATURE_HEADER: &str = "Signature";
pub const SIGNATURE_INPUT_HEADER: &str = "Signature-Input";
pub const CONTENT_DIGEST_HEADER: &str = "Content-Digest";
pub const ETAG_HEADER: &str = "ETag";
pub const IF_NONE_MATCH_HEADER: &str = "If-None-Match";
pub const CONTENT_TYPE_HEADER: &str = "Content-Type";
pub const CONTENT_TYPE_JSON: &str = "application/json";

/// Verifies that the two identity headers equal the envelope values. Must be
/// called before serialization is handed to the signer.
pub fn enforce_request_header_agreement(
    idempotency_key: Uuid,
    request_id: Uuid,
    message_id_header: Uuid,
    message_id: Uuid,
) -> Result<(), SemSdkError> {
    if idempotency_key != request_id {
        return Err(SemSdkError::Protocol(format!(
            "Idempotency-Key ({idempotency_key}) must equal the envelope request_id ({request_id})"
        )));
    }
    if message_id_header != message_id {
        return Err(SemSdkError::Protocol(format!(
            "X-SEM-Message-Id ({message_id_header}) must equal the envelope message_id ({message_id})"
        )));
    }
    Ok(())
}

/// Verifies the signed response correlation header echoes the originating
/// `request_id`.
pub fn enforce_response_correlation(
    x_sem_request_id: Option<&str>,
    request_id: Uuid,
) -> Result<(), SemSdkError> {
    let Some(value) = x_sem_request_id else {
        return Err(SemSdkError::Protocol(
            "authenticated response is missing X-SEM-Request-Id correlation".to_string(),
        ));
    };
    let parsed: Uuid = value
        .parse()
        .map_err(|_| SemSdkError::Protocol(format!("X-SEM-Request-Id is not a UUID: {value}")))?;
    if parsed != request_id {
        return Err(SemSdkError::Protocol(format!(
            "X-SEM-Request-Id ({parsed}) must echo the originating request_id ({request_id}); \
             it must never echo the message_id"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn agreement_holds_for_matching_ids() {
        let id = Uuid::new_v4();
        assert!(enforce_request_header_agreement(id, id, id, id).is_ok());
    }

    #[test]
    fn disagreement_is_rejected_before_send() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert!(enforce_request_header_agreement(a, b, a, a).is_err());
        assert!(enforce_request_header_agreement(a, a, a, b).is_err());
    }

    #[test]
    fn response_correlation_must_echo_request_id() {
        let request_id = Uuid::new_v4();
        let message_id = Uuid::new_v4();
        assert!(enforce_response_correlation(Some(&request_id.to_string()), request_id).is_ok());
        assert!(enforce_response_correlation(Some(&message_id.to_string()), request_id).is_err());
        assert!(enforce_response_correlation(None, request_id).is_err());
        assert!(enforce_response_correlation(Some("not-a-uuid"), request_id).is_err());
    }
}
