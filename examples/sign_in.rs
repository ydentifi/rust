//! Issues a challenge to a user's phones and waits for its outcome:
//! `cargo run --example sign_in -- <opaque ID>`. The client is configured
//! from the environment, as in `quick_start.rs`.

use std::time::Duration;

use futures_util::StreamExt;
use ydentifi::{AuthStrength, ChallengeStatus, ErrorKind, IssueAuthChallengeRequest};

#[tokio::main]
async fn main() -> Result<(), ydentifi::Error> {
    let opaque_id = std::env::args().nth(1).expect("an opaque ID");
    let client = ydentifi::Client::builder().build()?;

    let request = IssueAuthChallengeRequest::new(
        opaque_id.as_str(),
        "Approve sign-in at ACME",
        AuthStrength::DeviceAccess,
    );
    let challenge = match client.issue_auth_challenge(request).await {
        Ok(challenge) => challenge,
        Err(err) if err.is_challenge_too_soon() => {
            println!(
                "a challenge is already open; retry at {:?}",
                err.auto_expires_at()
            );
            return Ok(());
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            println!("no such user, or no enrolled phone: {}", err.reason());
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    // The default lifetime is 60 seconds; the server ends an unanswered
    // wait 5 seconds after the expiry. 70 seconds bound it.
    let mut frames = client
        .with_timeout(Duration::from_secs(70))
        .await_challenge(&challenge.challenge_id);
    while let Some(frame) = frames.next().await {
        let frame = frame?;
        match frame.status {
            ChallengeStatus::Approved => println!("approved: access is granted"),
            ChallengeStatus::Denied => println!("declined: {}", frame.decline_reason),
            ChallengeStatus::Rejected => {
                println!("refused by a check: {}", frame.verification_failure);
            }
            status if status.is_terminal() => println!("ended: {status}"),
            status => println!("{status}"),
        }
    }

    client.close();
    Ok(())
}
