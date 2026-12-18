//! The server's reasons for an error.

wire_enum! {
    /// The server's domain reason for an error, returned by
    /// [`Error::reason`](crate::Error::reason). The README lists the reasons
    /// each operation returns.
    ErrorReason {
        /// The answer carries no reason.
        Unspecified = 0 => "UNSPECIFIED",
        /// The user does not exist for the calling relying party.
        UserNotFound = 1 => "USER_NOT_FOUND",
        /// The user already exists.
        UserAlreadyExists = 2 => "USER_ALREADY_EXISTS",
        /// The user is locked.
        UserLocked = 3 => "USER_LOCKED",
        /// The relying party holds as many users as it may.
        MaxUsersReached = 4 => "MAX_USERS_REACHED",
        /// The device does not exist for the user.
        DeviceNotFound = 20 => "DEVICE_NOT_FOUND",
        /// The user has as many active devices as allowed.
        MaxDevicesReached = 21 => "MAX_DEVICES_REACHED",
        /// The phone is banned.
        DeviceBanned = 22 => "DEVICE_BANNED",
        /// The challenge does not exist for the calling relying party.
        ChallengeNotFound = 40 => "CHALLENGE_NOT_FOUND",
        /// The challenge has already ended.
        ChallengeAlreadyTerminal = 41 => "CHALLENGE_ALREADY_TERMINAL",
        /// The user has no active device.
        NoActiveDeviceForUser = 42 => "NO_ACTIVE_DEVICE_FOR_USER",
        /// A challenge with the requested ID already exists.
        ChallengeAlreadyExists = 43 => "CHALLENGE_ALREADY_EXISTS",
        /// The request gives no minimum strength.
        MinStrengthRequired = 44 => "MIN_STRENGTH_REQUIRED",
        /// No device of the user can reach the requested strength.
        DeviceIncapable = 45 => "DEVICE_INCAPABLE",
        /// A response carried no strength.
        AuthStrengthRequired = 46 => "AUTH_STRENGTH_REQUIRED",
        /// A response's strength is below the challenge's minimum.
        AuthStrengthInsufficient = 47 => "AUTH_STRENGTH_INSUFFICIENT",
        /// The user's newest challenge is still open and too recent.
        ChallengeTooSoon = 48 => "CHALLENGE_TOO_SOON",
        /// The challenge was not issued for offline answers.
        AnswerModeMismatch = 49 => "ANSWER_MODE_MISMATCH",
        /// No active device of the user holds an offline key.
        NoOfflineDeviceForUser = 50 => "NO_OFFLINE_DEVICE_FOR_USER",
        /// The user has no TOTP secret.
        TotpNotEnrolled = 60 => "TOTP_NOT_ENROLLED",
        /// The key that protects TOTP secrets is not available.
        TotpSecretKeyUnavailable = 61 => "TOTP_SECRET_KEY_UNAVAILABLE",
        /// The user's TOTP verification is locked.
        TotpLocked = 62 => "TOTP_LOCKED",
        /// The enrolment invite has expired.
        EnrollmentInviteExpired = 80 => "ENROLLMENT_INVITE_EXPIRED",
        /// An enrolment invite for the user is already open.
        EnrollmentInviteAlreadyExists = 81 => "ENROLLMENT_INVITE_ALREADY_EXISTS",
        /// A recovery invite for the user is already open.
        RecoveryInviteAlreadyExists = 82 => "RECOVERY_INVITE_ALREADY_EXISTS",
        /// The deployment holds as many users as its license allows.
        LicenseUserCapReached = 100 => "LICENSE_USER_CAP_REACHED",
        /// The deployment's license has expired.
        LicenseExpired = 101 => "LICENSE_EXPIRED",
        /// The server has no license loaded, or refuses the deployment's
        /// license for a reason other than its expiry and its licensed seats.
        LicenseViolated = 102 => "LICENSE_VIOLATED",
        /// A per-user limit is spent.
        RateLimitExceeded = 120 => "RATE_LIMIT_EXCEEDED",
        /// The server refused the client certificate.
        MtlsCertRefused = 140 => "MTLS_CERT_REFUSED",
        /// The client certificate has expired.
        MtlsCertExpired = 141 => "MTLS_CERT_EXPIRED",
        /// The relying party is not allowed the call.
        PermissionDenied = 142 => "PERMISSION_DENIED",
        /// A field of the request is invalid.
        InvalidArgument = 160 => "INVALID_ARGUMENT",
        /// The server does not implement the call.
        NotImplemented = 180 => "NOT_IMPLEMENTED",
        /// The server failed.
        ServerInternal = 181 => "SERVER_INTERNAL",
        /// The server is unavailable for the call.
        ServerUnavailable = 182 => "SERVER_UNAVAILABLE",
        /// The server's own work on the call ran past its bound.
        ServerTimeout = 183 => "SERVER_TIMEOUT",
        /// The phone's application is older than the server accepts.
        AppVersionTooOld = 200 => "APP_VERSION_TOO_OLD",
    }
}

#[cfg(test)]
mod tests {
    use super::ErrorReason;
    use crate::proto::identity;

    /// Every reason of the API is named, with the API's number and name: the
    /// API's names lose the ERROR_REASON_ prefix only on UNSPECIFIED.
    #[test]
    fn every_reason_of_the_api_is_named() {
        for value in 0..=255 {
            let Ok(api) = identity::ErrorReason::try_from(value) else {
                assert!(
                    matches!(ErrorReason::from(value), ErrorReason::Unknown(v) if v == value),
                    "{value} is not a reason of the API but is named"
                );
                continue;
            };
            let reason = ErrorReason::from(value);
            assert!(
                !matches!(reason, ErrorReason::Unknown(_)),
                "{} is not named",
                api.as_str_name()
            );
            let want = api.as_str_name().trim_start_matches("ERROR_REASON_");
            assert_eq!(reason.to_string(), want);
            assert_eq!(i32::from(reason), value);
        }
    }

    #[test]
    fn sdk_074_a_reason_newer_than_the_sdk_keeps_its_number() {
        let reason = ErrorReason::from(999);
        assert_eq!(reason, ErrorReason::Unknown(999));
        assert_eq!(reason.to_string(), "UNKNOWN_999");
        assert_eq!(i32::from(reason), 999);
    }
}
