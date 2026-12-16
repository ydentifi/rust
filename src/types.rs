//! The values the API's calls return and take.

use std::fmt;
use std::time::{Duration, SystemTime};

use time::format_description::well_known::Rfc3339;

wire_enum! {
    /// The lifecycle state of a user.
    UserStatus {
        /// The wire zero. `update_user_status` refuses it.
        Unspecified = 0 => "UNSPECIFIED",
        /// A user who may sign in.
        Active = 1 => "ACTIVE",
        /// A user the server refuses challenges, TOTP checks and invites
        /// (reason `USER_LOCKED`).
        Locked = 2 => "LOCKED",
    }
}

wire_enum! {
    /// The mobile operating system of an enrolled device.
    DevicePlatform {
        /// The wire zero.
        Unspecified = 0 => "UNSPECIFIED",
        /// An iPhone.
        Ios = 1 => "IOS",
        /// An Android phone.
        Android = 2 => "ANDROID",
    }
}

wire_enum! {
    /// The state of an enrolled device.
    DeviceStatus {
        /// The wire zero.
        Unspecified = 0 => "UNSPECIFIED",
        /// A device that can sign in and approve.
        Active = 1 => "ACTIVE",
        /// A device revoked or replaced; the phone enrols again to be used.
        Inactive = 3 => "INACTIVE",
        /// A device whose phone [`ban_device`](crate::Client::ban_device)
        /// banned.
        Banned = 4 => "BANNED",
    }
}

wire_enum! {
    /// The state of a challenge. Only [`ChallengeStatus::Approved`]
    /// authorises access: a status a call returns is read, not dropped, since
    /// a call that succeeds may still return a refusal, such as
    /// [`ChallengeStatus::Rejected`] for a wrong offline answer.
    #[must_use = "only `ChallengeStatus::Approved` authorises access"]
    ChallengeStatus {
        /// The wire zero.
        Unspecified = 0 => "UNSPECIFIED",
        /// Issued and not yet delivered to a phone.
        Pending = 1 => "PENDING",
        /// Received by a phone and not yet answered.
        Delivered = 2 => "DELIVERED",
        /// The authentication passed every check. It is the only status that
        /// authorises access.
        Approved = 3 => "APPROVED",
        /// The user declined; [`ChallengeResult::decline_reason`] is the
        /// reason chosen. Terminal.
        Denied = 4 => "DENIED",
        /// The challenge expired unanswered. Terminal.
        Expired = 5 => "EXPIRED",
        /// The wait was replaced, as by another wait on the same challenge.
        /// Terminal for the stream it ends.
        Superseded = 6 => "SUPERSEDED",
        /// The user dismissed the challenge without approving or declining
        /// it. Terminal.
        Dismissed = 7 => "DISMISSED",
        /// The user approved, and a check refused the approval, such as a
        /// required location or the match code; or the answer submitted to a
        /// challenge of [`AnswerMode::Offline`] was not accepted, and the
        /// result has no expression.
        /// [`ChallengeResult::verification_failure`] names the check. It is
        /// not a decline. Terminal.
        Rejected = 8 => "REJECTED",
    }
}

impl ChallengeStatus {
    /// Reports whether the status ends a wait: approved, denied, rejected,
    /// expired or dismissed, which end the challenge, or superseded, which
    /// ends the wait while the challenge stays open.
    pub fn is_terminal(self) -> bool {
        matches!(
            Self::from(i32::from(self)),
            Self::Approved
                | Self::Denied
                | Self::Rejected
                | Self::Expired
                | Self::Superseded
                | Self::Dismissed
        )
    }
}

wire_enum! {
    /// The user's response to a challenge, apart from whether it passed
    /// verification: an approval that a check refused has the status
    /// [`ChallengeStatus::Rejected`] and the expression `Approved`; a wrong
    /// offline answer has the status `Rejected` and the expression
    /// `Unspecified`.
    ChallengeExpression {
        /// No response, as on a pending or expired challenge, or on a wrong
        /// offline answer.
        Unspecified = 0 => "UNSPECIFIED",
        /// The user approved.
        Approved = 1 => "APPROVED",
        /// The user declined.
        Declined = 2 => "DECLINED",
        /// The user dismissed the challenge without approving or declining.
        Dismissed = 3 => "DISMISSED",
    }
}

wire_enum! {
    /// The reason the user chose when declining a challenge.
    DeclineReason {
        /// No reason given.
        Unspecified = 0 => "UNSPECIFIED",
        /// The user did not start the request; it may indicate fraud.
        NotMe = 1 => "NOT_ME",
        /// A suspicion without a specific claim.
        SecurityConcern = 2 => "SECURITY_CONCERN",
        /// Unexpected details, such as a wrong amount or payee.
        WrongDetails = 3 => "WRONG_DETAILS",
        /// A cancellation or an accidental touch; it does not itself indicate
        /// fraud.
        Cancelled = 4 => "CANCELLED",
    }
}

wire_enum! {
    /// The check that refused an approval, set on a
    /// [`ChallengeStatus::Rejected`] result only.
    VerificationFailure {
        /// No check failed.
        Unspecified = 0 => "UNSPECIFIED",
        /// A required location was not met, including when the phone reported
        /// none.
        LocationMismatch = 1 => "LOCATION_MISMATCH",
        /// The number the user chose differs from the challenge's: the
        /// approval may belong to another session.
        WrongMatchCode = 2 => "WRONG_MATCH_CODE",
        /// The answer submitted to a challenge of [`AnswerMode::Offline`]
        /// was not accepted: a code that is not the code, an answer symbol
        /// that does not decode or whose signature does not verify, or a
        /// device that is not a target of the challenge or is not active.
        WrongOfflineAnswer = 3 => "WRONG_OFFLINE_ANSWER",
    }
}

wire_enum! {
    /// How the user answers a challenge, chosen at issuance.
    AnswerMode {
        /// The online ceremony: the challenge reaches the user's phones over
        /// their own connections, and a phone answers it with a signed
        /// response.
        Unspecified = 0 => "UNSPECIFIED",
        /// The offline ceremony, in which the phone needs no network
        /// connection. The answer returns to the terminal as a code or an
        /// answer symbol, and is submitted with
        /// [`submit_offline_answer`](crate::Client::submit_offline_answer).
        Offline = 1 => "OFFLINE",
    }
}

wire_enum! {
    /// A class of the phone's check of its user: the minimum a challenge
    /// asks for, and the class a phone reports reaching.
    AuthStrength {
        /// The wire zero; a challenge is refused without a minimum.
        Unspecified = 0 => "UNSPECIFIED",
        /// The phone unlocked, by biometrics or passcode.
        DeviceAccess = 1 => "DEVICE_ACCESS",
        /// Biometrics without the passcode fallback, the highest strength.
        Biometric = 2 => "BIOMETRIC",
    }
}

wire_enum! {
    /// Where the phone was, relative to a challenge's location radius. A
    /// result carries no coordinates.
    LocationBucket {
        /// The wire zero.
        Unspecified = 0 => "UNSPECIFIED",
        /// Inside the radius.
        WithinRadius = 1 => "WITHIN_RADIUS",
        /// Outside the radius, and near it.
        Near = 2 => "NEAR",
        /// Far outside the radius.
        Far = 3 => "FAR",
        /// The phone could not find its location.
        Unavailable = 4 => "UNAVAILABLE",
        /// The user refused the phone access to its location.
        DeniedByUser = 5 => "DENIED_BY_USER",
    }
}

wire_enum! {
    /// How precise the phone's location fix was.
    LocationAccuracy {
        /// The wire zero.
        Unspecified = 0 => "UNSPECIFIED",
        /// A precise fix.
        High = 1 => "HIGH",
        /// A fix of moderate precision.
        Medium = 2 => "MEDIUM",
        /// A coarse fix.
        Low = 3 => "LOW",
    }
}

wire_enum! {
    /// Whether a location outside a challenge's radius refuses an approval.
    LocationEnforcement {
        /// The wire zero; the server refuses it.
        Unspecified = 0 => "UNSPECIFIED",
        /// The phone reports where it was, and the approval stands.
        Advisory = 1 => "ADVISORY",
        /// An approval from outside the radius becomes
        /// [`ChallengeStatus::Rejected`] with
        /// [`VerificationFailure::LocationMismatch`].
        Required = 2 => "REQUIRED",
    }
}

/// A user: an anonymous identity of the calling relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct User {
    /// The user's opaque ID: 64 lowercase hexadecimal characters.
    pub opaque_id: String,
    /// Whether the user is active or locked.
    pub status: UserStatus,
    /// When the user was created.
    pub created_at: SystemTime,
    /// The UTC day, at midnight, of the user's last authentication: the day
    /// only, not the time. `None` until the first.
    pub last_authenticated_at: Option<SystemTime>,
    /// The UTC day, at midnight, of the user's last activity: the day only,
    /// not the time. `None` until the first.
    pub last_activity_at: Option<SystemTime>,
    /// Whether TOTP verification is locked after 100 consecutive incorrect
    /// codes. A new TOTP secret lifts the lock; the status is unchanged.
    pub totp_locked: bool,
}

/// An enrolled phone of a user, as the relying party sees it. `Debug` prints
/// every field, the permanent ID included.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Device {
    /// The enrolment's ID, a UUID, which
    /// [`revoke_device`](crate::Client::revoke_device),
    /// [`ban_device`](crate::Client::ban_device) and
    /// [`unban_device`](crate::Client::unban_device) take.
    pub device_id: String,
    /// The phone's ID for the user, the target of a ban for the user. It
    /// differs for every user, relying party and deployment, so relying
    /// parties that compare their lists cannot link one handset's users by
    /// it.
    pub permanent_id: String,
    /// The phone's operating system.
    pub platform: DevicePlatform,
    /// Whether the device is active, inactive or banned.
    pub status: DeviceStatus,
    /// When the device was enrolled.
    pub created_at: SystemTime,
    /// The UTC day, at midnight, of the device's last authentication: the
    /// day only, not the time. `None` until the first.
    pub last_authenticated_at: Option<SystemTime>,
    /// The device's display name, or empty.
    pub name: String,
    /// The hardware model the phone declared at enrolment, such as
    /// `iPhone17,4`, or empty. It is not verified. Neither `name` nor `model`
    /// is checked: each is shown as untrusted text, escaped for the page or
    /// screen that shows it.
    pub model: String,
}

/// A challenge, as [`issue_auth_challenge`](crate::Client::issue_auth_challenge)
/// returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Challenge {
    /// The challenge's ID, a 26-character ULID, which
    /// [`await_challenge`](crate::Client::await_challenge) and
    /// [`submit_offline_answer`](crate::Client::submit_offline_answer) take.
    pub challenge_id: String,
    /// When the challenge expires unanswered.
    pub expires_at: SystemTime,
    /// The challenge's answer mode, the one the request named.
    pub answer_mode: AnswerMode,
    /// One entry for each device that can answer a challenge of
    /// [`AnswerMode::Offline`], at most three, in enrolment order; empty for
    /// any other challenge.
    pub offline_targets: Vec<OfflineTarget>,
}

/// A device that can answer a challenge of [`AnswerMode::Offline`], with the
/// request symbol made for it. A symbol is made for one device, and only
/// that device can answer it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OfflineTarget {
    /// The device's ID, a UUID, passed unchanged to
    /// [`submit_offline_answer`](crate::Client::submit_offline_answer) when
    /// this target's symbol is the one shown.
    pub device_id: String,
    /// The device's display name, or empty.
    pub name: String,
    /// The hardware model the device declared at enrolment, or empty. It is
    /// not verified. Neither `name` nor `model` is checked by the server: the
    /// terminal shows each as untrusted text, escaped for the page or screen
    /// that shows it.
    pub model: String,
    /// The device's operating system.
    pub platform: DevicePlatform,
    /// The text of the request symbol: `YOC:` followed by Base45
    /// characters, drawn unchanged as one QR code in alphanumeric mode. It is
    /// not a URL.
    pub qr_encoded: String,
}

/// The answer to a challenge of [`AnswerMode::Offline`] that
/// [`submit_offline_answer`](crate::Client::submit_offline_answer) submits.
/// `Debug` shows the code and the text by their length only.
#[derive(Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OfflineAnswer {
    /// The code the user typed: 8 ASCII digits, leading zeros kept, without
    /// the space the phone shows between its two halves.
    Code(String),
    /// The text the terminal's reader returned for the phone's answer
    /// symbol: `YOA:` followed by 120 Base45 characters. Carriage returns
    /// and line feeds at its end, which a reader appends, are removed before
    /// it is checked and sent; nothing else is changed.
    Text(String),
}

/// A geofence the phone checks: where the user is to be when approving.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct LocationConstraint {
    /// The centre's latitude in degrees, from -90 to 90.
    pub latitude: f64,
    /// The centre's longitude in degrees, from -180 to 180.
    pub longitude: f64,
    /// The radius in metres, from 50 to 500,000.
    pub radius_meters: u32,
    /// Whether a location outside the radius refuses the approval.
    pub enforcement: LocationEnforcement,
}

impl LocationConstraint {
    /// Returns a geofence of `radius_meters` around a point.
    pub fn new(
        latitude: f64,
        longitude: f64,
        radius_meters: u32,
        enforcement: LocationEnforcement,
    ) -> Self {
        LocationConstraint {
            latitude,
            longitude,
            radius_meters,
            enforcement,
        }
    }
}

/// Where the phone found itself, relative to a challenge's geofence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LocationResult {
    /// Where the phone was, relative to the radius.
    pub bucket: LocationBucket,
    /// How precise the phone's fix was.
    pub accuracy: LocationAccuracy,
}

/// One frame of a challenge's wait stream: a state on the way, or the
/// outcome. Only [`ChallengeStatus::Approved`] authorises access. `Debug`
/// prints the signature's length only.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChallengeResult {
    /// The challenge's state.
    pub status: ChallengeStatus,
    /// The user's response, apart from verification.
    pub expression: ChallengeExpression,
    /// The phone's signature, on an approved, denied or rejected result of
    /// the online ceremony. It is kept as an opaque record: the phone's
    /// public key is not available through this API to verify it. For a
    /// challenge of [`AnswerMode::Offline`] it is the 64-byte ECDSA P-256
    /// signature, r then s, of an answer symbol, and it is empty for an
    /// approval by code and on a rejected result.
    pub signature: Vec<u8>,
    /// The reason the user chose, on a denied result.
    pub decline_reason: DeclineReason,
    /// The check that refused the approval, or `WrongOfflineAnswer` for a
    /// wrong offline answer, on a rejected result.
    pub verification_failure: VerificationFailure,
    /// Where the phone was, when it reported a location.
    pub location_result: Option<LocationResult>,
    /// When the server sent the frame. A frame without it ends the stream
    /// with `MalformedResponse`.
    pub emitted_at: SystemTime,
    /// The strength the phone reported, bound into its signed response; set
    /// on the phone's answers, declines included, and `Unspecified` on
    /// expiry or supersession. An approval by code of a challenge of
    /// [`AnswerMode::Offline`] is not signed: for it the server records
    /// `Biometric`, the check an offline answer always takes. Only an
    /// approved result confirms that the strength meets the challenge's
    /// minimum; a decline is accepted below it. The strength cannot be
    /// verified through this API.
    pub auth_strength: AuthStrength,
}

/// An open challenge, pending or delivered. `Debug` prints the context as
/// text, and the geofence's coordinates.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct ActiveChallenge {
    /// The challenge's ID.
    pub challenge_id: String,
    /// [`ChallengeStatus::Pending`] or [`ChallengeStatus::Delivered`].
    pub status: ChallengeStatus,
    /// The text the challenge asks the user to approve.
    pub context: Vec<u8>,
    /// The challenge's geofence, when it has one.
    pub location_constraint: Option<LocationConstraint>,
    /// When the challenge was issued.
    pub issued_at: SystemTime,
    /// When the challenge expires unanswered.
    pub expires_at: SystemTime,
    /// When a phone received the challenge; `None` while it is pending.
    pub delivered_at: Option<SystemTime>,
}

/// An invite to enrol a phone, shown to the user as a QR code. The token and
/// the payload are bearer secrets: `Debug` prints their lengths only, and
/// `expires_at` in RFC 3339 to the second, in UTC.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EnrollmentInvite {
    /// The invite's secret token.
    pub invite_token: Vec<u8>,
    /// What to show as a QR code for the Ydentifi app to scan.
    pub qr_payload: Vec<u8>,
    /// When the invite can no longer be scanned.
    pub expires_at: SystemTime,
}

/// An invite to enrol a new phone after a recovery, with the number of the
/// user's devices the recovery revoked. The token and the payload are bearer
/// secrets: `Debug` prints their lengths only, and `expires_at` in RFC 3339
/// to the second, in UTC.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoveryInvite {
    /// The invite's secret token.
    pub invite_token: Vec<u8>,
    /// What to show as a QR code for the Ydentifi app to scan.
    pub qr_payload: Vec<u8>,
    /// When the invite can no longer be scanned.
    pub expires_at: SystemTime,
    /// How many active devices the recovery revoked.
    pub revoked_device_count: u32,
}

/// The material of a user's TOTP setup. All three fields carry the TOTP
/// secret: `Debug` prints their lengths only.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TotpEnrollment {
    /// The TOTP URL as a 255 by 255 QR code: a PNG, base64-encoded.
    pub qr_code_png_base64: String,
    /// The `otpauth://totp/` URL. Its label may be changed, for example to
    /// show the user's name in an authenticator app.
    pub totp_url: String,
    /// The same secret in base32, the form an authenticator app takes as
    /// text.
    pub secret_base32: String,
}

/// The parameters of [`unban_device`](crate::Client::unban_device): a user,
/// and the phone whose ban is lifted, named by one of the user's devices or
/// by its permanent ID. The server takes exactly one of `device_id` and
/// `permanent_id`, and refuses a request with both or with neither; the
/// client sends the fields as given, and checks neither. `Debug` prints
/// every field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct UnbanDeviceRequest {
    pub(crate) opaque_id: String,
    pub(crate) device_id: String,
    pub(crate) permanent_id: String,
}

impl UnbanDeviceRequest {
    /// Returns the request of a user, with no phone named. With a permanent
    /// ID, the server checks only the form of the opaque ID and does not
    /// look the user up, so the opaque ID of a deleted user is accepted.
    pub fn new(opaque_id: impl Into<String>) -> Self {
        UnbanDeviceRequest {
            opaque_id: opaque_id.into(),
            device_id: String::new(),
            permanent_id: String::new(),
        }
    }

    /// Names the phone by the ID of one of the user's devices; empty unless
    /// set.
    #[must_use]
    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = device_id.into();
        self
    }

    /// Names the phone by its permanent ID, as
    /// [`list_devices_for_user`](crate::Client::list_devices_for_user)
    /// returned it; empty unless set. After
    /// [`delete_user`](crate::Client::delete_user), which deletes the devices
    /// and keeps their bans, it is the only way to name the phone.
    #[must_use]
    pub fn permanent_id(mut self, permanent_id: impl Into<String>) -> Self {
        self.permanent_id = permanent_id.into();
        self
    }
}

/// The parameters of [`issue_auth_challenge`](crate::Client::issue_auth_challenge).
/// `Debug` prints every field, the geofence's coordinates included.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct IssueAuthChallengeRequest {
    pub(crate) opaque_id: String,
    pub(crate) context: Vec<u8>,
    pub(crate) min_strength: AuthStrength,
    pub(crate) ttl: Option<Duration>,
    pub(crate) location_constraint: Option<LocationConstraint>,
    pub(crate) match_code: Option<u32>,
    pub(crate) challenge_id: Option<String>,
    pub(crate) answer_mode: AnswerMode,
}

impl IssueAuthChallengeRequest {
    /// Returns the request of a challenge to a user, with the text to sign
    /// and the minimum strength. The text is what the phone shows and the
    /// user signs: 16 to 256 bytes of UTF-8 in NFC, and at most 160 bytes
    /// for [`AnswerMode::Offline`]; the README lists the characters the
    /// server refuses. The minimum strength is the weakest unlock an
    /// approval may use; `Unspecified` is refused.
    pub fn new(
        opaque_id: impl Into<String>,
        context: impl Into<Vec<u8>>,
        min_strength: AuthStrength,
    ) -> Self {
        IssueAuthChallengeRequest {
            opaque_id: opaque_id.into(),
            context: context.into(),
            min_strength,
            ttl: None,
            location_constraint: None,
            match_code: None,
            challenge_id: None,
            answer_mode: AnswerMode::Unspecified,
        }
    }

    /// Sets how long the challenge stays open, from 30 to 300 seconds, sent
    /// in whole seconds. Unless set, it is 60 seconds, or 120 for
    /// [`AnswerMode::Offline`]. A TTL of 2^32 seconds or more is refused
    /// before any request is sent.
    #[must_use]
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Sets a geofence the phone checks. It is refused for
    /// [`AnswerMode::Offline`].
    #[must_use]
    pub fn location_constraint(mut self, constraint: LocationConstraint) -> Self {
        self.location_constraint = Some(constraint);
        self
    }

    /// Sets the number from 10 to 99 that the user picks on the phone; 0
    /// sets no number. A number is refused for [`AnswerMode::Offline`].
    #[must_use]
    pub fn match_code(mut self, code: u32) -> Self {
        self.match_code = Some(code);
        self
    }

    /// Sets the challenge's ID, a 26-character uppercase ULID that the
    /// relying party chooses. The same request again with the same ID is
    /// refused as already existing, and a different request with it as
    /// invalid; unless it is set, or when it is empty, the server makes the
    /// ID.
    #[must_use]
    pub fn challenge_id(mut self, challenge_id: impl Into<String>) -> Self {
        self.challenge_id = Some(challenge_id.into());
        self
    }

    /// Sets how the user answers: [`AnswerMode::Unspecified`], the online
    /// ceremony, unless set. [`AnswerMode::Offline`] issues a request symbol
    /// for each device that can answer offline.
    #[must_use]
    pub fn answer_mode(mut self, mode: AnswerMode) -> Self {
        self.answer_mode = mode;
        self
    }
}

/// The parameters of an enrolment or recovery invite.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InviteRequest {
    pub(crate) opaque_id: String,
    pub(crate) ttl: Option<Duration>,
    pub(crate) context: Vec<u8>,
}

impl InviteRequest {
    /// Returns the request of an invite for a user.
    pub fn new(opaque_id: impl Into<String>) -> Self {
        InviteRequest {
            opaque_id: opaque_id.into(),
            ttl: None,
            context: Vec::new(),
        }
    }

    /// Sets how long the invite can be scanned, from 60 to 600 seconds, sent
    /// in whole seconds; 300 seconds unless set. A TTL of 2^32 seconds or
    /// more is refused before any request is sent.
    #[must_use]
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Sets up to 256 bytes kept with the invite; empty unless set. The phone
    /// does not show them, and the enrolment does not sign them.
    #[must_use]
    pub fn context(mut self, context: impl Into<Vec<u8>>) -> Self {
        self.context = context.into();
        self
    }
}

/// How `Debug` shows a secret: its length only.
struct Redacted(usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} bytes>", self.0)
    }
}

/// How `Debug` shows an instant: in RFC 3339 to the second, in UTC, such as
/// `2026-10-07T12:00:00Z`. An instant outside the years 0000 to 9999 in UTC,
/// which RFC 3339 cannot write, is shown as `SystemTime` shows it.
pub(crate) struct Rfc3339Time(pub(crate) SystemTime);

impl fmt::Debug for Rfc3339Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The whole seconds since the epoch, rounded toward the past.
        let seconds = match self.0.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).ok(),
            Err(before) => {
                let before = before.duration();
                i64::try_from(before.as_secs())
                    .ok()
                    .map(|s| -s - i64::from(before.subsec_nanos() > 0))
            }
        };
        let text = seconds
            .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
            .and_then(|t| t.format(&Rfc3339).ok());
        match text {
            Some(text) => f.write_str(&text),
            None => fmt::Debug::fmt(&self.0, f),
        }
    }
}

/// A byte string shown by its length.
pub(crate) struct Length(pub(crate) usize);

impl fmt::Debug for Length {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

impl fmt::Debug for OfflineAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OfflineAnswer::Code(code) => {
                f.debug_tuple("Code").field(&Redacted(code.len())).finish()
            }
            OfflineAnswer::Text(text) => {
                f.debug_tuple("Text").field(&Redacted(text.len())).finish()
            }
        }
    }
}

impl fmt::Debug for ChallengeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeResult")
            .field("status", &self.status)
            .field("expression", &self.expression)
            .field("signature", &Length(self.signature.len()))
            .field("decline_reason", &self.decline_reason)
            .field("verification_failure", &self.verification_failure)
            .field("location_result", &self.location_result)
            .field("emitted_at", &self.emitted_at)
            .field("auth_strength", &self.auth_strength)
            .finish()
    }
}

impl fmt::Debug for ActiveChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveChallenge")
            .field("challenge_id", &self.challenge_id)
            .field("status", &self.status)
            .field("context", &String::from_utf8_lossy(&self.context))
            .field("location_constraint", &self.location_constraint)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("delivered_at", &self.delivered_at)
            .finish()
    }
}

impl fmt::Debug for EnrollmentInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentInvite")
            .field("invite_token", &Redacted(self.invite_token.len()))
            .field("qr_payload", &Redacted(self.qr_payload.len()))
            .field("expires_at", &Rfc3339Time(self.expires_at))
            .finish()
    }
}

impl fmt::Debug for RecoveryInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryInvite")
            .field("invite_token", &Redacted(self.invite_token.len()))
            .field("qr_payload", &Redacted(self.qr_payload.len()))
            .field("expires_at", &Rfc3339Time(self.expires_at))
            .field("revoked_device_count", &self.revoked_device_count)
            .finish()
    }
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field(
                "qr_code_png_base64",
                &Redacted(self.qr_code_png_base64.len()),
            )
            .field("totp_url", &Redacted(self.totp_url.len()))
            .field("secret_base32", &Redacted(self.secret_base32.len()))
            .finish()
    }
}

/// A status a call returns is not dropped unread: with `unused_must_use`
/// denied, this does not compile.
///
/// ```compile_fail
/// #![deny(unused_must_use)]
/// async fn run(client: &ydentifi::Client) -> Result<(), ydentifi::Error> {
///     let answer = ydentifi::OfflineAnswer::Code("48151623".to_owned());
///     client.submit_offline_answer("", "", answer).await?;
///     Ok(())
/// }
/// ```
#[cfg(doctest)]
struct AStatusIsRead;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offline_answer_is_printed_without_its_code_or_text() {
        let code = format!("{:?}", OfflineAnswer::Code("48151623".to_owned()));
        assert_eq!(code, "Code(<redacted 8 bytes>)");
        let text = format!("YOA:{}", "W50".repeat(40));
        let printed = format!("{:?}", OfflineAnswer::Text(text.clone()));
        assert_eq!(printed, "Text(<redacted 124 bytes>)");
        assert!(!printed.contains("W50"), "{printed}");
    }

    #[test]
    fn enum_names_are_the_api_names() {
        assert_eq!(UserStatus::Active.to_string(), "ACTIVE");
        assert_eq!(UserStatus::from(2), UserStatus::Locked);
        assert_eq!(UserStatus::from(7).to_string(), "UNKNOWN_7");
        assert_eq!(DeviceStatus::from(2).to_string(), "UNKNOWN_2");
        assert_eq!(i32::from(ChallengeStatus::Rejected), 8);
    }

    /// Checks that `Unknown(n)` made by hand prints the name of `n`, as the
    /// value read from the wire does.
    fn unknown_prints_the_name_of_its_value<T: fmt::Display>(
        from_value: fn(i32) -> T,
        unknown: fn(i32) -> T,
    ) {
        for n in (-2..=210).chain([i32::MIN, i32::MAX]) {
            assert_eq!(unknown(n).to_string(), from_value(n).to_string(), "{n}");
        }
    }

    #[test]
    fn a_value_prints_the_name_of_the_number_it_denotes() {
        assert_eq!(UserStatus::Unknown(1).to_string(), "ACTIVE");
        assert_eq!(DeviceStatus::Unknown(2).to_string(), "UNKNOWN_2");
        assert_eq!(UserStatus::Unknown(-3).to_string(), "UNKNOWN_-3");
        unknown_prints_the_name_of_its_value(UserStatus::from, UserStatus::Unknown);
        unknown_prints_the_name_of_its_value(DevicePlatform::from, DevicePlatform::Unknown);
        unknown_prints_the_name_of_its_value(DeviceStatus::from, DeviceStatus::Unknown);
        unknown_prints_the_name_of_its_value(ChallengeStatus::from, ChallengeStatus::Unknown);
        unknown_prints_the_name_of_its_value(
            ChallengeExpression::from,
            ChallengeExpression::Unknown,
        );
        unknown_prints_the_name_of_its_value(DeclineReason::from, DeclineReason::Unknown);
        unknown_prints_the_name_of_its_value(
            VerificationFailure::from,
            VerificationFailure::Unknown,
        );
        unknown_prints_the_name_of_its_value(AuthStrength::from, AuthStrength::Unknown);
        unknown_prints_the_name_of_its_value(LocationBucket::from, LocationBucket::Unknown);
        unknown_prints_the_name_of_its_value(LocationAccuracy::from, LocationAccuracy::Unknown);
        unknown_prints_the_name_of_its_value(
            LocationEnforcement::from,
            LocationEnforcement::Unknown,
        );
        unknown_prints_the_name_of_its_value(AnswerMode::from, AnswerMode::Unknown);
        unknown_prints_the_name_of_its_value(crate::ErrorReason::from, crate::ErrorReason::Unknown);
    }

    #[test]
    fn equality_follows_the_variant_a_match_sees() {
        assert_eq!(UserStatus::from(1), UserStatus::Active);
        assert_ne!(UserStatus::Unknown(1), UserStatus::Active);
        assert_eq!(UserStatus::Unknown(9), UserStatus::from(9));
        let set: std::collections::HashSet<UserStatus> =
            [UserStatus::from(1), UserStatus::Active].into();
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn terminal_statuses() {
        let terminal: Vec<i32> = (0..=9)
            .filter(|v| ChallengeStatus::from(*v).is_terminal())
            .collect();
        assert_eq!(terminal, [3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn sdk_072_secrets_are_not_printed() {
        let invite = EnrollmentInvite {
            invite_token: b"secret-invite-token".to_vec(),
            qr_payload: b"secret-qr-payload".to_vec(),
            expires_at: SystemTime::UNIX_EPOCH,
        };
        let totp = TotpEnrollment {
            qr_code_png_base64: "secret-png".into(),
            totp_url: "otpauth://totp/x?secret=SECRET".into(),
            secret_base32: "SECRETBASE32".into(),
        };
        let recovery = RecoveryInvite {
            invite_token: b"secret-recovery-token".to_vec(),
            qr_payload: b"secret-recovery-payload".to_vec(),
            expires_at: SystemTime::UNIX_EPOCH,
            revoked_device_count: 2,
        };
        let secrets = [
            "secret-recovery-token",
            "secret-recovery-payload",
            "secret-invite-token",
            "secret-qr-payload",
            "secret-png",
            "otpauth",
            "SECRETBASE32",
        ];
        for printed in [
            format!("{invite:?}"),
            format!("{invite:#?}"),
            format!("{totp:?}"),
            format!("{totp:#?}"),
            format!("{recovery:?}"),
            format!("{recovery:#?}"),
        ] {
            for secret in secrets {
                assert!(!printed.contains(secret), "{printed}");
            }
        }
        assert!(format!("{invite:?}").contains("<redacted 19 bytes>"));
    }

    #[test]
    fn an_invite_prints_its_expiry_in_rfc_3339_to_the_second() {
        let expires_at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_791_374_400_500);
        let invite = EnrollmentInvite {
            invite_token: vec![1; 32],
            qr_payload: vec![2; 96],
            expires_at,
        };
        assert_eq!(
            format!("{invite:?}"),
            "EnrollmentInvite { invite_token: <redacted 32 bytes>, \
             qr_payload: <redacted 96 bytes>, expires_at: 2026-10-07T12:00:00Z }"
        );
        let recovery = RecoveryInvite {
            invite_token: vec![1; 32],
            qr_payload: vec![2; 96],
            expires_at,
            revoked_device_count: 2,
        };
        assert_eq!(
            format!("{recovery:?}"),
            "RecoveryInvite { invite_token: <redacted 32 bytes>, \
             qr_payload: <redacted 96 bytes>, expires_at: 2026-10-07T12:00:00Z, \
             revoked_device_count: 2 }"
        );
        let before_epoch = SystemTime::UNIX_EPOCH - Duration::from_millis(500);
        assert_eq!(
            format!("{:?}", Rfc3339Time(before_epoch)),
            "1969-12-31T23:59:59Z"
        );
        assert_eq!(
            format!("{:?}", Rfc3339Time(SystemTime::UNIX_EPOCH)),
            "1970-01-01T00:00:00Z"
        );
        // The first instant of the year 10000, which RFC 3339 cannot write.
        let past_9999 = SystemTime::UNIX_EPOCH + Duration::from_secs(253_402_300_800);
        assert_eq!(
            format!("{:?}", Rfc3339Time(past_9999)),
            format!("{past_9999:?}")
        );
    }

    #[test]
    fn a_challenge_request_keeps_its_geofence_and_number() {
        let geofence = LocationConstraint::new(48.8566, 2.3522, 500, LocationEnforcement::Advisory);
        assert_eq!(
            geofence,
            LocationConstraint {
                latitude: 48.8566,
                longitude: 2.3522,
                radius_meters: 500,
                enforcement: LocationEnforcement::Advisory,
            }
        );
        let request =
            || IssueAuthChallengeRequest::new("u", "Approve sign-in", AuthStrength::Biometric);
        let set = request().location_constraint(geofence).match_code(42);
        assert_eq!(set.location_constraint, Some(geofence));
        assert_eq!(set.match_code, Some(42));
        let plain = request();
        assert_eq!(plain.location_constraint, None);
        assert_eq!(plain.match_code, None);
    }

    #[test]
    fn an_invite_request_keeps_its_context() {
        let request = InviteRequest::new("u").context(b"kiosk 7".to_vec());
        assert_eq!(request.context, b"kiosk 7");
        assert!(InviteRequest::new("u").context.is_empty());
    }

    #[test]
    fn a_signature_prints_as_its_length_and_a_context_as_text() {
        let result = ChallengeResult {
            status: ChallengeStatus::Approved,
            expression: ChallengeExpression::Unspecified,
            signature: vec![7; 3_000],
            decline_reason: DeclineReason::Unspecified,
            verification_failure: VerificationFailure::Unspecified,
            location_result: None,
            emitted_at: SystemTime::UNIX_EPOCH,
            auth_strength: AuthStrength::Biometric,
        };
        let printed = format!("{result:?}");
        assert!(printed.contains("signature: <3000 bytes>"), "{printed}");
        assert!(!printed.contains("7, 7"), "{printed}");
        let open = ActiveChallenge {
            challenge_id: "01JD3Z8Y9W0V1T2S3R4Q5P6N7M".into(),
            status: ChallengeStatus::Pending,
            context: b"Approve sign-in at ACME".to_vec(),
            location_constraint: None,
            issued_at: SystemTime::UNIX_EPOCH,
            expires_at: SystemTime::UNIX_EPOCH,
            delivered_at: None,
        };
        let printed = format!("{open:?}");
        assert!(
            printed.contains(r#"context: "Approve sign-in at ACME""#),
            "{printed}"
        );
    }
}
