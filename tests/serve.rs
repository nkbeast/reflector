//! The test application, left running for trying the binary by hand:
//!     cargo test --test serve -- --ignored --nocapture
//! prints the ports it listens on and stops when the file `target/serve.stop`
//! appears (or after an hour). Not part of the normal test run.

mod common;

use std::time::{Duration, Instant};

use common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn serve() {
    let (id, ca) = signed_by_private_ca();
    let app = App::new();
    let h1 = start_h1(app.clone()).await.port();
    let h2 = start_tls(app.clone(), &id, &[b"h2", b"http/1.1"]).await.port();
    let h3 = start_h3(app.clone(), &id).await;
    let other = start_h1(App::new()).await;
    app.set_other_origin(&format!("http://{other}"));

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::write(dir.join("serve-ca.pem"), ca).expect("write the CA");
    let ca = dir.join("serve-ca.pem");
    println!("READY h1={h1} h2={h2} h3={h3} other={} ca={}", other.port(), ca.display());

    let stop = dir.join("serve.stop");
    let _ = std::fs::remove_file(&stop);
    let started = Instant::now();
    while !stop.exists() && started.elapsed() < Duration::from_secs(3600) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
