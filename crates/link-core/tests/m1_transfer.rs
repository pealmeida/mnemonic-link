use anyhow::Result;
use link_core::{Config, LinkNode};

mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_peer_receives_an_offered_file() -> Result<()> {
    let (root, _cleanup) = common::temp_root();
    let a = LinkNode::start(Config::at(root.join("a"))).await?;
    let b = LinkNode::start(Config::at(root.join("b"))).await?;
    common::wait_for_peer(&a, &b.identity.node_id_string()).await?;

    // Mutual trust, as pairing would have established.
    a.trust.add(b.identity.node_id_string(), "b".into())?;
    b.trust.add(a.identity.node_id_string(), "a".into())?;

    let payload = root.join("hello.txt");
    std::fs::write(&payload, b"mnelink transfer works")?;
    let dest = root.join("b-inbox");
    std::fs::create_dir_all(&dest)?;

    let b_id = b.identity.node_id_string();
    let receiver = tokio::spawn(async move {
        link_core::transfer::accept_one(&b, &dest)
            .await
            .map(|_| dest)
    });

    link_core::transfer::send_file(&a, &b_id, &payload).await?;
    let dest = receiver.await??;

    let got = std::fs::read(dest.join("hello.txt"))?;
    assert_eq!(got, b"mnelink transfer works");
    Ok(())
}
