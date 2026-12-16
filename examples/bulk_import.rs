//! Creates users for an existing user base in one streamed call:
//! `cargo run --example bulk_import -- <count> <idempotency key>`. A repeated
//! run with the same key and count creates no user twice, and returns the IDs
//! the key already created first; the IDs are therefore kept as a set. The
//! client is configured from the environment, as in `quick_start.rs`.

use std::collections::BTreeSet;

use futures_util::StreamExt;

#[tokio::main]
async fn main() -> Result<(), ydentifi::Error> {
    let mut args = std::env::args().skip(1);
    let count: u32 = args.next().and_then(|c| c.parse().ok()).expect("a count");
    let key = args.next().expect("an idempotency key");
    let client = ydentifi::Client::builder().build()?;

    let mut ids = BTreeSet::new();
    let mut stream = client.bulk_create_users(count, &key);
    while let Some(id) = stream.next().await {
        ids.insert(id?);
    }
    // Fewer IDs than the count means the relying party's user cap stopped
    // the creation; once the cap is raised, the same key creates the rest.
    println!("{} of {count} users", ids.len());

    client.close();
    Ok(())
}
