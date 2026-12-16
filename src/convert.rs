//! The conversion of the API's answers into the SDK's values.

use std::time::SystemTime;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::Error;
use crate::proto::identity;
use crate::types::{
    ActiveChallenge, AnswerMode, AuthStrength, Challenge, ChallengeExpression, ChallengeResult,
    ChallengeStatus, DeclineReason, Device, DevicePlatform, DeviceStatus, EnrollmentInvite,
    LocationAccuracy, LocationBucket, LocationConstraint, LocationEnforcement, LocationResult,
    OfflineAnswer, OfflineTarget, RecoveryInvite, TotpEnrollment, UnbanDeviceRequest, User,
    UserStatus, VerificationFailure,
};

/// Parses an RFC 3339 time the server always sends. An empty or malformed
/// value is an error that names the field.
pub(crate) fn required_time(field: &str, s: &str) -> Result<SystemTime, Error> {
    if s.is_empty() {
        return Err(Error::malformed(format!("{field} is empty")));
    }
    parse_time(field, s)
}

/// Parses an RFC 3339 time the server may leave empty: empty is `None`, and
/// a malformed value is an error that names the field.
pub(crate) fn optional_time(field: &str, s: &str) -> Result<Option<SystemTime>, Error> {
    if s.is_empty() {
        return Ok(None);
    }
    parse_time(field, s).map(Some)
}

/// Parses an RFC 3339 time in the form the server writes: a `T` between the
/// date and the time, a second from 00 to 59, and `Z` or a numeric offset
/// with a colon. The lenient forms of ISO 8601 are refused, and so is the
/// second 60 of a leap second, which the time library would read as the last
/// nanosecond of the second before.
fn parse_time(field: &str, s: &str) -> Result<SystemTime, Error> {
    let malformed = || Error::malformed(format!("{field}: {s:?} is not an RFC 3339 time"));
    if s.as_bytes().get(10) != Some(&b'T') || s.contains('z') || s.get(17..19) == Some("60") {
        return Err(malformed());
    }
    let t = OffsetDateTime::parse(s, &Rfc3339).map_err(|_| malformed())?;
    // A time the system's clock cannot hold is no time the server sends.
    to_system_time(t).ok_or_else(malformed)
}

/// Converts a time to the system's clock, or `None` when the clock cannot
/// hold it, as a time before 1601 on some systems.
pub(crate) fn to_system_time(t: OffsetDateTime) -> Option<SystemTime> {
    let secs = t.unix_timestamp();
    let whole = std::time::Duration::from_secs(secs.unsigned_abs());
    let nanos = std::time::Duration::from_nanos(u64::from(t.nanosecond()));
    if secs >= 0 {
        SystemTime::UNIX_EPOCH
            .checked_add(whole)?
            .checked_add(nanos)
    } else {
        SystemTime::UNIX_EPOCH
            .checked_sub(whole)?
            .checked_add(nanos)
    }
}

pub(crate) fn user(u: identity::GetUserResponse) -> Result<User, Error> {
    Ok(User {
        status: UserStatus::from(u.status),
        created_at: required_time("created_at", &u.created_at)?,
        last_authenticated_at: optional_time("last_authenticated_at", &u.last_authenticated_at)?,
        last_activity_at: optional_time("last_activity_at", &u.last_activity_at)?,
        totp_locked: u.totp_locked,
        opaque_id: u.opaque_id,
    })
}

/// The opaque IDs of a frame of a bulk create; the summary frame that ends
/// the stream carries none.
pub(crate) fn bulk_frame(frame: identity::BulkCreateUsersFrame) -> (Vec<String>, Option<Error>) {
    let ids = match frame.frame {
        Some(identity::bulk_create_users_frame::Frame::Chunk(chunk)) => chunk.opaque_ids,
        _ => Vec::new(),
    };
    (ids, None)
}

/// The users of a page of an export: those before one that cannot be read,
/// then that one's error, as the other SDKs return them.
pub(crate) fn export_page(page: identity::ExportUsersResponse) -> (Vec<User>, Option<Error>) {
    let mut users = Vec::with_capacity(page.users.len());
    for u in page.users {
        match user(u) {
            Ok(u) => users.push(u),
            Err(err) => return (users, Some(err)),
        }
    }
    (users, None)
}

/// The result of a frame of a challenge's wait, or the error of a frame that
/// cannot be read.
pub(crate) fn await_frame(
    frame: identity::AwaitChallengeFrame,
) -> (Vec<ChallengeResult>, Option<Error>) {
    match challenge_result(frame) {
        Ok(result) => (vec![result], None),
        Err(err) => (Vec::new(), Some(err)),
    }
}

pub(crate) fn device(d: identity::DeviceSummary) -> Result<Device, Error> {
    Ok(Device {
        platform: DevicePlatform::from(d.platform),
        status: DeviceStatus::from(d.status),
        created_at: required_time("created_at", &d.created_at)?,
        last_authenticated_at: optional_time("last_authenticated_at", &d.last_authenticated_at)?,
        device_id: d.device_id,
        permanent_id: d.permanent_id,
        name: d.name,
        model: d.device_model,
    })
}

/// Converts the answer to a request of the answer mode asked. An answer of
/// another mode, by its value on the wire, is refused as malformed; so are an
/// answer of [`AnswerMode::Offline`] with no target and a target whose
/// symbol is not the text of a request symbol.
pub(crate) fn challenge(
    r: identity::IssueAuthChallengeResponse,
    asked: AnswerMode,
) -> Result<Challenge, Error> {
    let mode = AnswerMode::from(r.answer_mode);
    if r.answer_mode != i32::from(asked) {
        return Err(Error::malformed(format!(
            "answer_mode: the server issued a challenge of answer mode {mode} for a request of answer mode {asked}"
        )));
    }
    let expires_at = required_time("expires_at", &r.expires_at)?;
    if mode == AnswerMode::Offline && r.offline_targets.is_empty() {
        return Err(Error::malformed(
            "offline_targets: the server issued a challenge of answer mode OFFLINE with no target",
        ));
    }
    if let Some(i) = r
        .offline_targets
        .iter()
        .position(|t| !is_request_text(&t.qr_encoded))
    {
        return Err(Error::malformed(format!(
            "offline_targets.{i}.qr_encoded: not {REQUEST_PREFIX:?} followed by Base45 characters"
        )));
    }
    Ok(Challenge {
        expires_at,
        challenge_id: r.challenge_id,
        answer_mode: mode,
        offline_targets: r
            .offline_targets
            .into_iter()
            .map(|t| {
                let device = t.device.unwrap_or_default();
                OfflineTarget {
                    device_id: device.device_id,
                    name: device.name,
                    model: device.device_model,
                    platform: DevicePlatform::from(device.platform),
                    qr_encoded: t.qr_encoded,
                }
            })
            .collect(),
    })
}

/// The length of a code: ASCII digits only.
const CODE_DIGITS: usize = 8;
/// The start of the text of a request symbol.
const REQUEST_PREFIX: &str = "YOC:";
/// The start of the text of an answer symbol.
const ANSWER_PREFIX: &str = "YOA:";
/// The length of the text of an answer symbol: the prefix and the Base45
/// encoding of 80 bytes.
const ANSWER_LEN: usize = ANSWER_PREFIX.len() + 120;
/// The alphabet of RFC 9285, section 4, in the order of its values.
const BASE45: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Reports whether `s` is the text of a request symbol: the prefix followed
/// by one or more characters of the Base45 alphabet.
fn is_request_text(s: &str) -> bool {
    s.strip_prefix(REQUEST_PREFIX)
        .is_some_and(|body| !body.is_empty() && body.bytes().all(|c| BASE45.contains(&c)))
}

/// Returns the answer member of a submission, the text of an answer symbol
/// without the carriage returns and line feeds at its end. An answer of the
/// wrong form is refused as a malformed offline answer, of the kind
/// `InvalidArgument`: a code that is not 8 ASCII digits, or a text that does
/// not begin with the prefix, is not 124 bytes, holds a character outside the
/// Base45 alphabet, or does not decode to 80 bytes.
pub(crate) fn offline_answer(
    answer: OfflineAnswer,
) -> Result<identity::submit_offline_answer_request::Answer, Error> {
    use identity::submit_offline_answer_request::Answer;
    match answer {
        OfflineAnswer::Code(code) => {
            if code.len() != CODE_DIGITS {
                return Err(Error::malformed_offline_answer(format!(
                    "the code is {} bytes, not {CODE_DIGITS} digits",
                    code.len()
                )));
            }
            if let Some(i) = code.bytes().position(|b| !b.is_ascii_digit()) {
                return Err(Error::malformed_offline_answer(format!(
                    "the code holds a byte that is not an ASCII digit at offset {i}"
                )));
            }
            Ok(Answer::Code(code))
        }
        OfflineAnswer::Text(text) => {
            let text = text.trim_end_matches(['\r', '\n']);
            check_answer_text(text)?;
            Ok(Answer::CounterQr(text.as_bytes().to_vec()))
        }
    }
}

/// Refuses the text of an answer symbol of the wrong form.
fn check_answer_text(text: &str) -> Result<(), Error> {
    let Some(body) = text.strip_prefix(ANSWER_PREFIX) else {
        return Err(Error::malformed_offline_answer(format!(
            "the answer text does not begin {ANSWER_PREFIX:?}"
        )));
    };
    if text.len() != ANSWER_LEN {
        return Err(Error::malformed_offline_answer(format!(
            "the answer text is {} bytes, not {ANSWER_LEN}",
            text.len()
        )));
    }
    // The body is 120 bytes, 40 groups of three: nothing is left over.
    let (groups, _) = body.as_bytes().as_chunks::<3>();
    for (group, &[a, b, c]) in groups.iter().enumerate() {
        let offset = ANSWER_PREFIX.len() + group * 3;
        let value = base45_digit(a, offset)?
            + 45 * base45_digit(b, offset + 1)?
            + 45 * 45 * base45_digit(c, offset + 2)?;
        if value > 0xFFFF {
            return Err(Error::malformed_offline_answer(format!(
                "the answer text is not Base45 at offset {offset}"
            )));
        }
    }
    Ok(())
}

/// Returns the value of a character of an answer text in the Base45
/// alphabet, or the refusal of a character outside it at `offset`.
fn base45_digit(c: u8, offset: usize) -> Result<usize, Error> {
    BASE45.iter().position(|&a| a == c).ok_or_else(|| {
        Error::malformed_offline_answer(format!(
            "the answer text holds a character outside the Base45 alphabet at offset {offset}"
        ))
    })
}

pub(crate) fn challenge_result(f: identity::AwaitChallengeFrame) -> Result<ChallengeResult, Error> {
    Ok(ChallengeResult {
        status: ChallengeStatus::from(f.status),
        expression: ChallengeExpression::from(f.expression),
        decline_reason: DeclineReason::from(f.decline_reason),
        verification_failure: VerificationFailure::from(f.verification_failure),
        location_result: f.location_result.map(|r| LocationResult {
            bucket: LocationBucket::from(r.bucket),
            accuracy: LocationAccuracy::from(r.accuracy),
        }),
        emitted_at: required_time("emitted_at", &f.emitted_at)?,
        auth_strength: AuthStrength::from(f.auth_strength),
        signature: f.signature,
    })
}

pub(crate) fn active_challenge(
    s: identity::ActiveChallengeSummary,
) -> Result<ActiveChallenge, Error> {
    Ok(ActiveChallenge {
        status: ChallengeStatus::from(s.status),
        location_constraint: s.location_constraint.map(|c| LocationConstraint {
            latitude: c.latitude,
            longitude: c.longitude,
            radius_meters: c.radius_m,
            enforcement: LocationEnforcement::from(c.enforcement),
        }),
        issued_at: required_time("issued_at", &s.issued_at)?,
        expires_at: required_time("expires_at", &s.expires_at)?,
        delivered_at: optional_time("delivered_at", &s.delivered_at)?,
        challenge_id: s.challenge_id,
        context: s.context,
    })
}

pub(crate) fn enrollment_invite(
    r: identity::IssueEnrollmentInviteResponse,
) -> Result<EnrollmentInvite, Error> {
    Ok(EnrollmentInvite {
        expires_at: required_time("expires_at", &r.expires_at)?,
        invite_token: r.invite_token,
        qr_payload: r.qr_payload,
    })
}

pub(crate) fn recovery_invite(
    r: identity::IssueRecoveryInviteResponse,
) -> Result<RecoveryInvite, Error> {
    Ok(RecoveryInvite {
        expires_at: required_time("expires_at", &r.expires_at)?,
        revoked_device_count: r.revoked_device_count,
        invite_token: r.invite_token,
        qr_payload: r.qr_payload,
    })
}

pub(crate) fn totp_enrollment(r: identity::IssueUserTotpEnrollmentResponse) -> TotpEnrollment {
    TotpEnrollment {
        qr_code_png_base64: r.qr_code_png_base64,
        totp_url: r.totp_url,
        secret_base32: r.secret_base32,
    }
}

pub(crate) fn location_constraint(c: LocationConstraint) -> identity::LocationConstraint {
    identity::LocationConstraint {
        latitude: c.latitude,
        longitude: c.longitude,
        radius_m: c.radius_meters,
        enforcement: i32::from(c.enforcement),
    }
}

/// Returns the count of a ban as the server sends it, unchecked. The
/// response's `success` is not read: status OK is success.
pub(crate) fn banned_count(r: identity::BanDeviceResponse) -> i32 {
    r.cascaded_device_count
}

/// Converts the parameters of an unban to the request, each field as given:
/// both `device_id` and `permanent_id`, or neither, are sent as they are, for
/// the server to judge.
pub(crate) fn unban_device_request(r: UnbanDeviceRequest) -> identity::UnbanDeviceRequest {
    identity::UnbanDeviceRequest {
        opaque_id: r.opaque_id,
        device_id: r.device_id,
        permanent_id: r.permanent_id,
    }
}

/// Returns a TTL in whole seconds, as the `uint32` field `ttl_seconds`
/// carries it; `None` is 0, the server's default. A TTL of 2^32 seconds or
/// more, which the field cannot carry, is refused.
pub(crate) fn ttl_seconds(ttl: Option<std::time::Duration>) -> Result<u32, Error> {
    let seconds = ttl.map_or(0, |t| t.as_secs());
    u32::try_from(seconds).map_err(|_| {
        Error::invalid_argument(format!(
            "the TTL of {seconds} seconds is not from 0 to {} seconds",
            u32::MAX
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn a_ban_count_is_returned_unchecked_and_success_is_not_read() {
        for (success, count) in [(true, 1), (false, 0), (false, -1), (true, i32::MIN)] {
            let r = identity::BanDeviceResponse {
                success,
                cascaded_device_count: count,
            };
            assert_eq!(banned_count(r), count);
        }
    }

    #[test]
    fn a_location_is_read_and_sent_as_given() {
        let wire = identity::LocationConstraint {
            latitude: 48.8566,
            longitude: 2.3522,
            radius_m: 500,
            enforcement: 2,
        };
        let constraint =
            LocationConstraint::new(48.8566, 2.3522, 500, LocationEnforcement::Required);
        assert_eq!(location_constraint(constraint), wire);
        let open = active_challenge(identity::ActiveChallengeSummary {
            location_constraint: Some(wire),
            issued_at: "2030-01-01T00:00:00Z".into(),
            expires_at: "2030-01-01T00:01:00Z".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(open.location_constraint, Some(constraint));
        let result = challenge_result(identity::AwaitChallengeFrame {
            status: 3,
            location_result: Some(identity::LocationResult {
                bucket: 2,
                accuracy: 1,
            }),
            emitted_at: "2030-01-01T00:00:00Z".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            result.location_result,
            Some(LocationResult {
                bucket: LocationBucket::Near,
                accuracy: LocationAccuracy::High,
            })
        );
    }

    #[test]
    fn an_unban_sends_both_ids_or_neither_as_given() {
        for (device_id, permanent_id) in [("d", ""), ("", "p"), ("d", "p"), ("", "")] {
            let request = UnbanDeviceRequest::new("u")
                .device_id(device_id)
                .permanent_id(permanent_id);
            assert_eq!(
                unban_device_request(request),
                identity::UnbanDeviceRequest {
                    opaque_id: "u".into(),
                    device_id: device_id.into(),
                    permanent_id: permanent_id.into(),
                }
            );
        }
        let request = UnbanDeviceRequest::new("u");
        assert!(request.device_id.is_empty());
        assert!(request.permanent_id.is_empty());
    }

    #[test]
    fn a_leap_second_is_not_an_rfc_3339_time_of_the_server() {
        for s in ["2016-12-31T23:59:60Z", "2017-01-01T00:59:60+01:00"] {
            let err = required_time("created_at", s).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MalformedResponse, "{s}");
            assert!(err.message().starts_with("created_at"), "{err}");
        }
        let t = required_time("created_at", "2016-12-31T23:59:59.999999999Z").unwrap();
        assert_eq!(
            t,
            UNIX_EPOCH + Duration::from_secs(1_483_228_799) + Duration::from_nanos(999_999_999)
        );
    }

    #[test]
    fn a_time_before_1970_is_read() {
        let t = required_time("created_at", "1969-12-31T23:59:59.5Z").unwrap();
        assert_eq!(t, UNIX_EPOCH - Duration::from_millis(500));
    }

    #[test]
    fn a_malformed_optional_time_names_its_field() {
        for field in ["last_authenticated_at", "last_activity_at"] {
            let mut u = identity::GetUserResponse {
                created_at: "2030-01-01T00:00:00Z".into(),
                ..Default::default()
            };
            if field == "last_authenticated_at" {
                u.last_authenticated_at = "yesterday".into();
            } else {
                u.last_activity_at = "yesterday".into();
            }
            let err = user(u).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MalformedResponse);
            assert!(err.to_string().contains(field), "{err}");
        }
    }

    #[test]
    fn sdk_073_a_time_is_read_as_utc() {
        let t = required_time("created_at", "2030-01-01T00:00:00Z").unwrap();
        assert_eq!(t, UNIX_EPOCH + Duration::from_secs(1_893_456_000));
        let t = required_time("created_at", "2030-01-01T02:00:00.5+02:00").unwrap();
        assert_eq!(t, UNIX_EPOCH + Duration::from_millis(1_893_456_000_500));
    }

    #[test]
    fn sdk_075_lenient_forms_are_malformed_and_name_the_field() {
        for s in [
            "yesterday",
            "2030-01-01",
            "2030-01-01T00:00:00",
            "20300101T000000Z",
            "2030-01-01 00:00:00Z",
            "2030-01-01T00:00:00+0000",
            "2030-01-01t00:00:00Z",
            "2030-01-01T00:00:00z",
        ] {
            let err = optional_time("expires_at", s).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MalformedResponse, "{s}");
            assert!(err.message().starts_with("expires_at"), "{err}");
            assert!(!err.is_status());
        }
    }

    #[test]
    fn sdk_075_an_empty_time_is_none_or_malformed_by_whether_the_server_always_sends_it() {
        assert_eq!(optional_time("last_activity_at", "").unwrap(), None);
        let err = required_time("created_at", "").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MalformedResponse);
        assert_eq!(err.message(), "created_at is empty");
    }

    #[test]
    fn a_ttl_is_sent_in_whole_seconds_and_refused_beyond_the_field() {
        assert_eq!(ttl_seconds(None).unwrap(), 0);
        assert_eq!(
            ttl_seconds(Some(Duration::from_millis(60_999))).unwrap(),
            60
        );
        assert_eq!(
            ttl_seconds(Some(Duration::from_secs(u64::from(u32::MAX)))).unwrap(),
            u32::MAX
        );
        let err = ttl_seconds(Some(Duration::from_secs(1 << 32))).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        assert!(!err.is_status());
        assert_eq!(err.reason(), crate::ErrorReason::Unspecified);
        assert_eq!(err.field(), None);
    }

    #[test]
    fn sdk_075_every_time_field_is_read_and_named_when_malformed() {
        let bad = "2030-01-01 00:00:00Z";
        let summary = identity::DeviceSummary {
            created_at: bad.into(),
            ..Default::default()
        };
        assert!(
            device(summary)
                .unwrap_err()
                .message()
                .starts_with("created_at")
        );
        let frame = identity::AwaitChallengeFrame {
            emitted_at: bad.into(),
            ..Default::default()
        };
        assert!(
            challenge_result(frame)
                .unwrap_err()
                .message()
                .starts_with("emitted_at")
        );
        let summary = identity::ActiveChallengeSummary {
            issued_at: "2030-01-01T00:00:00Z".into(),
            expires_at: "2030-01-01T00:01:00Z".into(),
            delivered_at: bad.into(),
            ..Default::default()
        };
        assert!(
            active_challenge(summary)
                .unwrap_err()
                .message()
                .starts_with("delivered_at")
        );
        let empty = identity::IssueEnrollmentInviteResponse::default();
        assert_eq!(
            enrollment_invite(empty).unwrap_err().message(),
            "expires_at is empty"
        );
        let empty = identity::IssueRecoveryInviteResponse::default();
        assert_eq!(
            recovery_invite(empty).unwrap_err().message(),
            "expires_at is empty"
        );
        let empty = identity::IssueAuthChallengeResponse::default();
        assert_eq!(
            challenge(empty, AnswerMode::Unspecified)
                .unwrap_err()
                .message(),
            "expires_at is empty"
        );
        let frame = identity::AwaitChallengeFrame {
            status: 1,
            ..Default::default()
        };
        let err = challenge_result(frame).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MalformedResponse);
        assert_eq!(err.message(), "emitted_at is empty");
        let frame = identity::AwaitChallengeFrame {
            status: 1,
            emitted_at: "2030-01-01T00:00:00Z".into(),
            ..Default::default()
        };
        let result = challenge_result(frame).unwrap();
        assert_eq!(
            (result.status, result.emitted_at, result.location_result),
            (
                ChallengeStatus::Pending,
                UNIX_EPOCH + Duration::from_secs(1_893_456_000),
                None,
            )
        );
    }

    #[test]
    fn a_challenge_of_another_answer_mode_is_refused_as_malformed() {
        for (asked, answered) in [
            (AnswerMode::Offline, 0),
            (AnswerMode::Unspecified, 1),
            (AnswerMode::Offline, 2),
        ] {
            let r = identity::IssueAuthChallengeResponse {
                challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                answer_mode: answered,
                ..Default::default()
            };
            let err = challenge(r, asked).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MalformedResponse, "{err}");
            assert!(
                !err.is_status() && err.message().starts_with("answer_mode"),
                "{err}"
            );
        }
    }

    /// The echo is compared with the mode asked by its value on the wire: a
    /// mode asked as `Unknown(n)` of a value the SDK names is the same mode.
    #[test]
    fn an_answer_mode_asked_by_its_value_is_the_mode_of_that_value() {
        for (asked, answered) in [(AnswerMode::Unknown(1), 1), (AnswerMode::Unknown(0), 0)] {
            let r = identity::IssueAuthChallengeResponse {
                challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                answer_mode: answered,
                offline_targets: if answered == 1 {
                    vec![identity::OfflineTarget {
                        device: None,
                        qr_encoded: "YOC:1".into(),
                    }]
                } else {
                    Vec::new()
                },
            };
            let c = challenge(r, asked).unwrap();
            assert_eq!(c.answer_mode, AnswerMode::from(answered));
        }
    }

    /// An offline challenge with no target, or with a target whose symbol is
    /// not `YOC:` followed by Base45 characters, gives the terminal nothing
    /// it may draw, and is refused as malformed.
    #[test]
    fn an_offline_challenge_without_a_usable_target_is_refused_as_malformed() {
        let cases: [(&[&str], &str); 8] = [
            (&[], "offline_targets:"),
            (&[""], "offline_targets.0.qr_encoded:"),
            (&["YOC:"], "offline_targets.0.qr_encoded:"),
            (
                &["YOC:1", "https://example.com/o#YOC:1"],
                "offline_targets.1.qr_encoded:",
            ),
            (&["yoc:1"], "offline_targets.0.qr_encoded:"),
            (&["YOC:1a"], "offline_targets.0.qr_encoded:"),
            (&["YOC:1\n"], "offline_targets.0.qr_encoded:"),
            (&["YOA:1"], "offline_targets.0.qr_encoded:"),
        ];
        for (symbols, named) in cases {
            let r = identity::IssueAuthChallengeResponse {
                challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                answer_mode: 1,
                offline_targets: symbols
                    .iter()
                    .map(|s| identity::OfflineTarget {
                        device: None,
                        qr_encoded: (*s).into(),
                    })
                    .collect(),
            };
            let err = challenge(r, AnswerMode::Offline).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MalformedResponse, "{symbols:?}");
            assert!(
                !err.is_status() && err.message().starts_with(named),
                "{symbols:?}: {err}"
            );
        }
        let every = identity::IssueAuthChallengeResponse {
            challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
            answer_mode: 1,
            offline_targets: vec![identity::OfflineTarget {
                device: None,
                qr_encoded: "YOC:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:".into(),
            }],
        };
        assert_eq!(
            challenge(every, AnswerMode::Offline)
                .unwrap()
                .offline_targets
                .len(),
            1
        );
    }

    #[test]
    fn an_offline_challenge_carries_its_targets() {
        let r = identity::IssueAuthChallengeResponse {
            challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
            answer_mode: 1,
            offline_targets: vec![
                identity::OfflineTarget {
                    device: Some(identity::OfflineTargetDevice {
                        device_id: "d1".into(),
                        name: "Work phone".into(),
                        device_model: "iPhone17,4".into(),
                        platform: 1,
                    }),
                    qr_encoded: "YOC:1".into(),
                },
                identity::OfflineTarget {
                    device: None,
                    qr_encoded: "YOC:2".into(),
                },
            ],
        };
        let c = challenge(r, AnswerMode::Offline).unwrap();
        assert_eq!(c.answer_mode, AnswerMode::Offline);
        assert_eq!(
            c.offline_targets,
            vec![
                OfflineTarget {
                    device_id: "d1".into(),
                    name: "Work phone".into(),
                    model: "iPhone17,4".into(),
                    platform: DevicePlatform::Ios,
                    qr_encoded: "YOC:1".into(),
                },
                OfflineTarget {
                    device_id: String::new(),
                    name: String::new(),
                    model: String::new(),
                    platform: DevicePlatform::Unspecified,
                    qr_encoded: "YOC:2".into(),
                },
            ]
        );
        let online = identity::IssueAuthChallengeResponse {
            challenge_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
            ..Default::default()
        };
        assert!(
            challenge(online, AnswerMode::Unspecified)
                .unwrap()
                .offline_targets
                .is_empty()
        );
    }

    /// The text of an answer symbol: the prefix and the Base45 encoding of
    /// 80 zero bytes.
    fn answer_text() -> String {
        format!("YOA:{}", "000".repeat(40))
    }

    /// Offline answers of the right form, by the forms that are sent: a code
    /// goes out as it is; an answer text goes out without
    /// the carriage returns and line feeds at its end, and with everything
    /// else, a space inside it included, as it is.
    #[test]
    fn an_offline_answer_goes_in_its_forms_member() {
        use identity::submit_offline_answer_request::Answer;
        for code in ["12345678", "00000000", "99999999", "01234567"] {
            assert_eq!(
                offline_answer(OfflineAnswer::Code(code.into())).unwrap(),
                Answer::Code(code.into())
            );
        }
        let spaced = format!("YOA: {}", "0".repeat(119));
        let groups = format!("YOA:{}", "FGW".repeat(40));
        for text in [answer_text(), spaced, groups] {
            for end in ["", "\n", "\r\n", "\r", "\r\n\r\n", "\n\n"] {
                assert_eq!(
                    offline_answer(OfflineAnswer::Text(format!("{text}{end}"))).unwrap(),
                    Answer::CounterQr(text.clone().into_bytes()),
                    "{text:?} with {end:?}"
                );
            }
        }
    }

    #[test]
    fn an_offline_answer_of_the_wrong_form_is_refused() {
        let text = answer_text();
        let refused = [
            OfflineAnswer::Code(String::new()),
            OfflineAnswer::Code("1234 5678".into()),
            OfflineAnswer::Code("1234567".into()),
            OfflineAnswer::Code("\u{FF11}".repeat(8)),
            OfflineAnswer::Text(format!("{text} ")),
            OfflineAnswer::Text(format!("\n{text}")),
            OfflineAnswer::Text(format!("ZOA:{}", &text[4..])),
            OfflineAnswer::Text(text[..123].to_owned()),
            OfflineAnswer::Text(format!("{}a", &text[..123])),
            OfflineAnswer::Text(format!("{}GGW", &text[..121])),
        ];
        for answer in refused {
            let err = offline_answer(answer.clone()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{answer:?}");
            assert!(err.is_malformed_offline_answer(), "{answer:?}");
            assert!(!err.is_status(), "{answer:?}");
        }
    }

    fn wire_user(n: u8, created_at: &str) -> identity::GetUserResponse {
        identity::GetUserResponse {
            opaque_id: format!("{n:02x}").repeat(32),
            status: 1,
            created_at: created_at.into(),
            ..Default::default()
        }
    }

    #[test]
    fn an_export_page_yields_its_readable_users_before_the_error() {
        let page = identity::ExportUsersResponse {
            users: vec![
                wire_user(1, "2030-01-01T00:00:00Z"),
                wire_user(2, "2030-01-01T00:00:00Z"),
                wire_user(3, "yesterday"),
                wire_user(4, "2030-01-01T00:00:00Z"),
            ],
        };
        let (users, err) = export_page(page);
        assert_eq!(
            users
                .iter()
                .map(|u| u.opaque_id.clone())
                .collect::<Vec<_>>(),
            ["01".repeat(32), "02".repeat(32)]
        );
        assert_eq!(err.unwrap().kind(), ErrorKind::MalformedResponse);
        let (users, err) = export_page(identity::ExportUsersResponse {
            users: vec![wire_user(5, "2030-01-01T00:00:00Z")],
        });
        assert_eq!((users.len(), err.is_none()), (1, true));
    }

    #[test]
    fn a_wait_frame_that_cannot_be_read_ends_the_stream_with_its_error() {
        let bad = identity::AwaitChallengeFrame {
            status: 3,
            emitted_at: "noon".into(),
            ..Default::default()
        };
        let (results, err) = await_frame(bad);
        assert!(results.is_empty());
        assert_eq!(err.unwrap().kind(), ErrorKind::MalformedResponse);
        let empty = identity::AwaitChallengeFrame {
            status: 3,
            ..Default::default()
        };
        let (results, err) = await_frame(empty);
        assert!(results.is_empty());
        let err = err.unwrap();
        assert_eq!(err.kind(), ErrorKind::MalformedResponse);
        assert!(err.message().starts_with("emitted_at"), "{err}");
        let good = identity::AwaitChallengeFrame {
            status: 3,
            emitted_at: "2030-01-01T00:00:00Z".into(),
            ..Default::default()
        };
        let (results, err) = await_frame(good);
        assert_eq!(
            (results[0].status, err.is_none()),
            (ChallengeStatus::Approved, true)
        );
    }

    #[test]
    fn a_bulk_frame_yields_its_chunk_and_the_summary_nothing() {
        use identity::bulk_create_users_frame::Frame;
        let chunk = identity::BulkCreateUsersFrame {
            frame: Some(Frame::Chunk(identity::BulkCreateUsersChunk {
                opaque_ids: vec!["a".into(), "b".into()],
                created_total: 2,
            })),
        };
        assert_eq!(bulk_frame(chunk).0, ["a", "b"]);
        let summary = identity::BulkCreateUsersFrame {
            frame: Some(Frame::Summary(identity::BulkCreateUsersSummary::default())),
        };
        assert!(bulk_frame(summary).0.is_empty());
    }

    #[test]
    fn a_user_is_converted() {
        let u = user(identity::GetUserResponse {
            opaque_id: "ab".repeat(32),
            status: 2,
            created_at: "2030-01-01T00:00:00Z".into(),
            last_authenticated_at: String::new(),
            last_activity_at: "2030-01-02T00:00:00Z".into(),
            totp_locked: true,
        })
        .unwrap();
        assert_eq!(u.status, UserStatus::Locked);
        assert_eq!(u.last_authenticated_at, None);
        assert_eq!(
            u.last_activity_at,
            Some(UNIX_EPOCH + Duration::from_secs(1_893_542_400))
        );
        assert!(u.totp_locked);
    }
}
