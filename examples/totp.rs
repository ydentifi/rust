//! Checks a TOTP code a user typed:
//! `cargo run --example totp -- <opaque ID> <code>`. A code works once, and a
//! wrong one spends an attempt. The client is configured from the
//! environment, as in `quick_start.rs`.

#[tokio::main]
async fn main() -> Result<(), ydentifi::Error> {
    let mut args = std::env::args().skip(1);
    let opaque_id = args.next().expect("an opaque ID");
    let code = args.next().expect("a six-digit code");
    let client = ydentifi::Client::builder().build()?;

    match client.verify_user_totp(&opaque_id, &code).await {
        Ok(true) => println!("the code is valid"),
        Ok(false) => println!("the code is wrong, or already used"),
        Err(err) if err.is_totp_locked() => {
            println!("codes are locked after 100 wrong codes; a new secret lifts the lock");
        }
        Err(err) => return Err(err),
    }

    client.close();
    Ok(())
}
