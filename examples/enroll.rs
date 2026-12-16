//! Issues an enrollment invite for a user's phone:
//! `cargo run --example enroll -- <opaque ID>`. The invite's QR payload is
//! shown to the user as a QR code, which the Ydentifi app scans; this example
//! prints its length only, since it is a secret. The client is configured
//! from the environment, as in `quick_start.rs`.

use std::time::Duration;

use ydentifi::InviteRequest;

#[tokio::main]
async fn main() -> Result<(), ydentifi::Error> {
    let opaque_id = std::env::args().nth(1).expect("an opaque ID");
    let client = ydentifi::Client::builder().build()?;

    let request = InviteRequest::new(opaque_id.as_str()).ttl(Duration::from_secs(300));
    match client.issue_enrollment_invite(request).await {
        Ok(invite) => println!(
            "a QR payload of {} bytes, valid until {:?}",
            invite.qr_payload.len(),
            invite.expires_at
        ),
        Err(err) if err.is_device_limit_reached() => {
            // The user chooses a device to remove; it is revoked, and the
            // invite is issued again.
            for device in client.list_devices_for_user(&opaque_id).await? {
                println!("{} {} {}", device.device_id, device.model, device.status);
            }
        }
        Err(err) => return Err(err),
    }

    client.close();
    Ok(())
}
