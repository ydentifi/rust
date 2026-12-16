//! Creates a user and reads it back. The client is configured from the
//! environment: `YDFI_SERVER_ADDR`, `YDFI_TLS_CERT_PATH`, `YDFI_TLS_KEY_PATH`
//! and `YDFI_TLS_CA_PATH`, with `YDFI_SERVER_NAME` for an IP address.

#[tokio::main]
async fn main() -> Result<(), ydentifi::Error> {
    let client = ydentifi::Client::builder().build()?;

    let opaque_id = client.create_user().await?;
    let user = client.get_user(&opaque_id).await?;
    println!(
        "{} is {}, created at {:?}",
        user.opaque_id, user.status, user.created_at
    );

    client.close();
    Ok(())
}
