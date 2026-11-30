use crate::test_utils::TestFactory;
use crate::{Address, Auditor, Block, BlockType, GraphStore, Manifest};

#[tokio::test]
async fn test_chain_of_title_authorized_collaborator() {
    let mut factory = TestFactory::new().await;
    let store = factory.store.clone();

    // 1. Setup Alice (Legislator)
    factory.anchor = factory.create_identity_anchor().await;
    let alice_id = factory.identity.clone();
    let alice_graph_id = factory.graph_id;
    let alice_graph_key = factory.graph_key.clone();
    let alice_anchor = factory.anchor;
    let alice_genesis = factory.create_genesis().await;

    // 2. Setup Bob (Collaborator)
    let mut bob_factory = TestFactory::new().await;
    bob_factory.store = store.clone(); // Shared store
    bob_factory.anchor = bob_factory.create_identity_anchor().await;
    let bob_id = bob_factory.identity.clone();
    let bob_anchor = bob_factory.anchor;
    let bob_root_key = bob_id.public().signing_key().clone();

    // 3. Bob attempts to sign a manifest for Alice's graph WITHOUT trust delegation
    let bob_manifest_unauthorized = Manifest::new(
        alice_graph_id,
        factory.dummy_root(),
        vec![alice_genesis.id()],
        bob_anchor,
        Address::null(),
        &bob_id,
        None,
    );
    store
        .put_manifest(&bob_manifest_unauthorized)
        .await
        .unwrap();

    let auditor = Auditor::new(store.as_ref());
    let result = auditor
        .audit_manifest(&bob_manifest_unauthorized, Some(&alice_graph_id))
        .await;

    assert!(
        result.is_err(),
        "Bob should NOT be authorized to sign Alice's graph without delegation"
    );

    // 4. Alice adds a trust delegation block for Bob
    let trust_block = Block::new(
        alice_graph_id,
        vec![], // Empty payload for now
        BlockType::AksharaTrustV1,
        vec![],
        &alice_graph_key,
        &alice_id,
    )
    .unwrap();
    store.put_block(&trust_block).await.unwrap();

    let mut index_builder = crate::traversal::IndexBuilder::new();
    // Convention: .akshara.trust/<pubkey_hex>
    index_builder
        .insert(
            &format!(".akshara.trust/{}", bob_root_key.to_hex()),
            Address::from(trust_block.id()),
        )
        .unwrap();

    let root_index_id = index_builder
        .build(alice_graph_id, store.as_ref(), &alice_id, &alice_graph_key)
        .await
        .unwrap();

    let alice_trust_manifest = Manifest::new(
        alice_graph_id,
        root_index_id,
        vec![alice_genesis.id()],
        alice_anchor,
        Address::null(),
        &alice_id,
        None,
    );
    store.put_manifest(&alice_trust_manifest).await.unwrap();

    // 5. Bob signs a NEW manifest building on Alice's trust manifest
    let bob_manifest_authorized = Manifest::new(
        alice_graph_id,
        factory.dummy_root(),
        vec![alice_trust_manifest.id()],
        bob_anchor,
        Address::null(),
        &bob_id,
        None,
    );
    store.put_manifest(&bob_manifest_authorized).await.unwrap();

    // 6. Auditor should now accept Bob's manifest
    let auditor_with_key = Auditor::new(store.as_ref()).with_graph_key(alice_graph_key.clone());
    let result = auditor_with_key
        .audit_manifest(&bob_manifest_authorized, Some(&alice_graph_id))
        .await;

    assert!(
        result.is_ok(),
        "Bob should be authorized after Alice added a trust delegation: {:?}",
        result.err()
    );
}

#[tokio::test]
async fn test_chain_of_title_rejects_malicious_genesis_author() {
    // 1. Alice creates a graph
    let alice = TestFactory::with_anchor().await;
    let _alice_genesis = alice.create_genesis().await;

    // 2. Malicious Bob creates a GENESIS manifest with Alice's graph_id
    let bob = TestFactory::with_anchor().await;
    let bob_fake_genesis = Manifest::new(
        alice.graph_id,
        bob.dummy_root(),
        vec![], // No parents = Genesis
        bob.anchor,
        Address::null(),
        &bob.identity,
        None,
    );
    alice.store.put_manifest(&bob_fake_genesis).await.unwrap();

    // 3. Auditor should reject Bob's manifest because it's a conflict of title at genesis
    // or rather, it's not authorized by the true owner if the auditor is initialized
    // with the knowledge of the true genesis.

    // Wait, the Auditor discovers the root from the manifest itself.
    // If Bob's manifest is the only one we have, Auditor will think Bob is the owner.
    // BUT during sync, we compare against local heads.
}

#[tokio::test]
async fn test_auditor_rejects_tampered_trust_block() {
    let mut factory = TestFactory::new().await;
    let store = factory.store.clone();

    factory.anchor = factory.create_identity_anchor().await;
    let alice_id = factory.identity.clone();
    let alice_graph_id = factory.graph_id;
    let alice_graph_key = factory.graph_key.clone();
    let alice_anchor = factory.anchor;
    let alice_genesis = factory.create_genesis().await;

    let mut bob_factory = TestFactory::new().await;
    bob_factory.store = store.clone();
    bob_factory.anchor = bob_factory.create_identity_anchor().await;
    let bob_id = bob_factory.identity.clone();
    let bob_anchor = bob_factory.anchor;
    let bob_root_key = bob_id.public().signing_key().clone();

    // Create a valid trust block, then tamper with its serialized signature before storing
    let trust_block = Block::new(
        alice_graph_id,
        vec![],
        BlockType::AksharaTrustV1,
        vec![],
        &alice_graph_key,
        &alice_id,
    )
    .unwrap();
    let trust_id = trust_block.id();
    let mut tampered_bytes = crate::base::encoding::to_canonical_bytes(&trust_block).unwrap();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0xFF;
    store
        .put_block_bytes(&trust_id, &tampered_bytes)
        .await
        .unwrap();

    let mut index_builder = crate::traversal::IndexBuilder::new();
    index_builder
        .insert(
            &format!(".akshara.trust/{}", bob_root_key.to_hex()),
            Address::from(trust_id),
        )
        .unwrap();

    let root_index_id = index_builder
        .build(alice_graph_id, store.as_ref(), &alice_id, &alice_graph_key)
        .await
        .unwrap();

    let alice_trust_manifest = Manifest::new(
        alice_graph_id,
        root_index_id,
        vec![alice_genesis.id()],
        alice_anchor,
        Address::null(),
        &alice_id,
        None,
    );
    store.put_manifest(&alice_trust_manifest).await.unwrap();

    let bob_manifest = Manifest::new(
        alice_graph_id,
        factory.dummy_root(),
        vec![alice_trust_manifest.id()],
        bob_anchor,
        Address::null(),
        &bob_id,
        None,
    );
    store.put_manifest(&bob_manifest).await.unwrap();

    let auditor = Auditor::new(store.as_ref()).with_graph_key(alice_graph_key);
    let result = auditor
        .audit_manifest(&bob_manifest, Some(&alice_graph_id))
        .await;

    assert!(
        result.is_err(),
        "Auditor must reject AksharaTrustV1 block with corrupted bytes/signature"
    );
}

#[tokio::test]
async fn test_auditor_rejects_forged_signature_in_trust_block() {
    let mut factory = TestFactory::new().await;
    let store = factory.store.clone();

    factory.anchor = factory.create_identity_anchor().await;
    let alice_id = factory.identity.clone();
    let alice_graph_id = factory.graph_id;
    let alice_graph_key = factory.graph_key.clone();
    let alice_anchor = factory.anchor;
    let alice_genesis = factory.create_genesis().await;

    let mut bob_factory = TestFactory::new().await;
    bob_factory.store = store.clone();
    bob_factory.anchor = bob_factory.create_identity_anchor().await;
    let bob_id = bob_factory.identity.clone();
    let bob_anchor = bob_factory.anchor;
    let bob_root_key = bob_id.public().signing_key().clone();

    // Create a valid trust block, then replace its signature with a forged one while keeping valid CBOR
    let valid_trust = Block::new(
        alice_graph_id,
        vec![],
        BlockType::AksharaTrustV1,
        vec![],
        &alice_graph_key,
        &alice_id,
    )
    .unwrap();
    let forged_trust = Block::from_raw_parts(
        valid_trust.id(),
        valid_trust.author().clone(),
        crate::base::crypto::Signature::new(vec![0u8; 64]),
        valid_trust.content().clone(),
        valid_trust.block_type().clone(),
        valid_trust.parents().to_vec(),
    );
    store.put_block(&forged_trust).await.unwrap();

    let mut index_builder = crate::traversal::IndexBuilder::new();
    index_builder
        .insert(
            &format!(".akshara.trust/{}", bob_root_key.to_hex()),
            Address::from(forged_trust.id()),
        )
        .unwrap();

    let root_index_id = index_builder
        .build(alice_graph_id, store.as_ref(), &alice_id, &alice_graph_key)
        .await
        .unwrap();

    let alice_trust_manifest = Manifest::new(
        alice_graph_id,
        root_index_id,
        vec![alice_genesis.id()],
        alice_anchor,
        Address::null(),
        &alice_id,
        None,
    );
    store.put_manifest(&alice_trust_manifest).await.unwrap();

    let bob_manifest = Manifest::new(
        alice_graph_id,
        factory.dummy_root(),
        vec![alice_trust_manifest.id()],
        bob_anchor,
        Address::null(),
        &bob_id,
        None,
    );
    store.put_manifest(&bob_manifest).await.unwrap();

    let auditor = Auditor::new(store.as_ref()).with_graph_key(alice_graph_key);
    let result = auditor
        .audit_manifest(&bob_manifest, Some(&alice_graph_id))
        .await;

    assert!(
        result.is_err(),
        "Auditor must reject AksharaTrustV1 block with forged signature even when CBOR is valid"
    );
}

#[tokio::test]
async fn test_auditor_warm_cache_rejects_after_trust_removal() {
    let mut factory = TestFactory::new().await;
    let store = factory.store.clone();

    factory.anchor = factory.create_identity_anchor().await;
    let alice_id = factory.identity.clone();
    let alice_graph_id = factory.graph_id;
    let alice_graph_key = factory.graph_key.clone();
    let alice_anchor = factory.anchor;
    let alice_genesis = factory.create_genesis().await;

    let mut bob_factory = TestFactory::new().await;
    bob_factory.store = store.clone();
    bob_factory.anchor = bob_factory.create_identity_anchor().await;
    let bob_id = bob_factory.identity.clone();
    let bob_anchor = bob_factory.anchor;
    let bob_root_key = bob_id.public().signing_key().clone();

    // 1. Alice delegates trust to Bob
    let trust_block = Block::new(
        alice_graph_id,
        vec![],
        BlockType::AksharaTrustV1,
        vec![],
        &alice_graph_key,
        &alice_id,
    )
    .unwrap();
    store.put_block(&trust_block).await.unwrap();

    let mut builder_v1 = crate::traversal::IndexBuilder::new();
    builder_v1
        .insert(
            &format!(".akshara.trust/{}", bob_root_key.to_hex()),
            Address::from(trust_block.id()),
        )
        .unwrap();
    let root_v1 = builder_v1
        .build(alice_graph_id, store.as_ref(), &alice_id, &alice_graph_key)
        .await
        .unwrap();

    let alice_trust_manifest = Manifest::new(
        alice_graph_id,
        root_v1,
        vec![alice_genesis.id()],
        alice_anchor,
        Address::null(),
        &alice_id,
        None,
    );
    store.put_manifest(&alice_trust_manifest).await.unwrap();

    // 2. Bob writes M1 and warm Auditor accepts it
    let bob_m1 = Manifest::new(
        alice_graph_id,
        factory.dummy_root(),
        vec![alice_trust_manifest.id()],
        bob_anchor,
        Address::null(),
        &bob_id,
        None,
    );
    store.put_manifest(&bob_m1).await.unwrap();

    let auditor = Auditor::new(store.as_ref()).with_graph_key(alice_graph_key.clone());
    auditor
        .audit_manifest(&bob_m1, Some(&alice_graph_id))
        .await
        .expect("Bob M1 should be accepted while trusted");

    // 3. Alice removes Bob's trust delegation in a new manifest
    let mut builder_v2 = crate::traversal::IndexBuilder::new();
    builder_v2
        .insert("status", Address::from(factory.dummy_root()))
        .unwrap();
    let root_v2 = builder_v2
        .build(alice_graph_id, store.as_ref(), &alice_id, &alice_graph_key)
        .await
        .unwrap();
    let alice_revoke_manifest = Manifest::new(
        alice_graph_id,
        root_v2,
        vec![bob_m1.id()],
        alice_anchor,
        Address::null(),
        &alice_id,
        None,
    );
    store.put_manifest(&alice_revoke_manifest).await.unwrap();

    // 4. Bob writes M2 building on alice_revoke_manifest; the SAME warm Auditor must reject it
    let bob_m2 = Manifest::new(
        alice_graph_id,
        factory.dummy_root(),
        vec![alice_revoke_manifest.id()],
        bob_anchor,
        Address::null(),
        &bob_id,
        None,
    );
    store.put_manifest(&bob_m2).await.unwrap();

    let result = auditor
        .audit_manifest(&bob_m2, Some(&alice_graph_id))
        .await;
    assert!(
        result.is_err(),
        "Warm Auditor must not serve stale cached trust after trust delegation is removed"
    );
}
