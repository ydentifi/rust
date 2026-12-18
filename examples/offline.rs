//! Issues a challenge of the offline ceremony and submits the code the user
//! typed: `cargo run --example offline -- <opaque ID>`. The client is
//! configured from the environment, as in `quick_start.rs`.

use std::io::BufRead;
use std::process::ExitCode;

use ydentifi::{
    AnswerMode, AuthStrength, ChallengeStatus, ErrorReason, IssueAuthChallengeRequest,
    OfflineAnswer,
};

#[tokio::main]
async fn main() -> Result<ExitCode, ydentifi::Error> {
    let opaque_id = std::env::args().nth(1).expect("an opaque ID");
    let client = ydentifi::Client::builder().build()?;

    let request = IssueAuthChallengeRequest::new(
        opaque_id.as_str(),
        "Withdrawal of 200 EUR at terminal 4",
        AuthStrength::Biometric,
    )
    .answer_mode(AnswerMode::Offline);
    let challenge = match client.issue_auth_challenge(request).await {
        Ok(challenge) => challenge,
        Err(err) if err.reason() == ErrorReason::NoOfflineDeviceForUser => {
            // No attempt was spent, and the user is asked by the online
            // ceremony or by TOTP instead.
            eprintln!(
                "no device of the user can answer offline: the user is asked online or by TOTP instead"
            );
            client.close();
            return Ok(ExitCode::FAILURE);
        }
        Err(err) => return Err(err),
    };

    // An offline challenge has at least one target; with two or more, the
    // user picks the phone. The terminal shows the chosen target's symbol as
    // a QR code, and keeps the challenge and the target with the terminal's
    // own session.
    let target = &challenge.offline_targets[0];
    println!("{}", target.qr_encoded);

    // The code the user typed at the terminal, as the phone showed it.
    let mut code = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut code)
        .expect("a line of input");
    let answer = OfflineAnswer::Code(code.trim_end_matches(['\r', '\n']).to_owned());
    let status = match client
        .submit_offline_answer(&challenge.challenge_id, &target.device_id, answer)
        .await
    {
        Ok(status) => status,
        Err(err) if err.is_malformed_offline_answer() => {
            // Nothing was sent, and the challenge is still open.
            println!("the code is not 8 digits: {err}");
            client.close();
            return Ok(ExitCode::SUCCESS);
        }
        Err(err) => return Err(err),
    };
    if status == ChallengeStatus::Approved {
        println!("approved: access is granted");
    } else {
        println!("not approved: {status}");
    }

    client.close();
    Ok(ExitCode::SUCCESS)
}
