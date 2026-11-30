//! Integration tests for the Akshara vault module.
//!
//! These tests verify vault behavior across multiple components.

use std::sync::Arc;

use akshara::vault::{EphemeralVault, Vault, VaultConfig, create_vault};
use akshara_aadhaara::GraphId;
use proptest::prelude::*;

// ============================================================================
// Property-Based Tests
// ============================================================================

proptest! {
    #[test]
    fn vault_sign_always_64_bytes(
        data in prop::collection::vec(any::<u8>(), 0..1000)
    ) {
        let vault = EphemeralVault::default();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            vault.initialize(None).await.unwrap();
            let graph_id = GraphId::new();
            let signature = vault.sign(&graph_id, &data).await.unwrap();
            assert_eq!(signature.as_bytes().len(), 64);
        });
    }
}

// ============================================================================
// Multi-Component Integration Tests
// ============================================================================

#[tokio::test]
async fn vault_derive_graph_key_deterministic() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let graph_id = GraphId::new();
    let key1 = vault.derive_graph_key(&graph_id).await.unwrap();
    let key2 = vault.derive_graph_key(&graph_id).await.unwrap();

    assert_eq!(key1.as_bytes(), key2.as_bytes());
}

#[tokio::test]
async fn vault_derive_graph_key_different_graphs() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let graph_id1 = GraphId::new();
    let graph_id2 = GraphId::new();

    let key1 = vault.derive_graph_key(&graph_id1).await.unwrap();
    let key2 = vault.derive_graph_key(&graph_id2).await.unwrap();

    assert_ne!(key1.as_bytes(), key2.as_bytes());
}

#[tokio::test]
async fn vault_sign_deterministic() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let graph_id = GraphId::new();
    let data = b"test message";
    let sig1 = vault.sign(&graph_id, data).await.unwrap();
    let sig2 = vault.sign(&graph_id, data).await.unwrap();

    assert_eq!(sig1, sig2);
}

#[tokio::test]
async fn vault_sign_different_data() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let graph_id = GraphId::new();
    let data1 = b"message 1";
    let data2 = b"message 2";

    let sig1 = vault.sign(&graph_id, data1).await.unwrap();
    let sig2 = vault.sign(&graph_id, data2).await.unwrap();

    assert_ne!(sig1, sig2);
}

#[tokio::test]
async fn vault_identity_consistency() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let identity1 = vault.get_identity(None).await.unwrap();
    let identity2 = vault.get_identity(None).await.unwrap();

    assert_eq!(
        identity1.public().signing_key().to_hex(),
        identity2.public().signing_key().to_hex()
    );
}

#[tokio::test]
async fn vault_clear_clears_sensitive_data() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    vault.clear();

    assert!(!vault.is_initialized());
}

#[test]
fn create_vault_ephemeral() {
    let vault = create_vault(VaultConfig::Ephemeral { passphrase: None }).unwrap();
    assert!(!vault.is_initialized());
}

#[test]
fn create_vault_custom() {
    let custom_vault = Arc::new(EphemeralVault::default());
    let vault = create_vault(VaultConfig::Custom {
        backend: custom_vault,
    })
    .unwrap();
    assert!(!vault.is_initialized());
}

#[tokio::test]
async fn vault_sign_empty_data() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let graph_id = GraphId::new();
    let data = b"";
    let signature = vault.sign(&graph_id, data).await.unwrap();
    assert_eq!(signature.as_bytes().len(), 64);
}

#[tokio::test]
async fn vault_sign_large_data() {
    let vault = EphemeralVault::default();
    vault.initialize(None).await.unwrap();

    let graph_id = GraphId::new();
    let data = vec![0u8; 1024];
    let signature = vault.sign(&graph_id, &data).await.unwrap();
    assert_eq!(signature.as_bytes().len(), 64);
}

#[tokio::test]
async fn vault_ephemeral_vs_branch_roundtrip_parity() {
    use akshara_aadhaara::SecretIdentity;

    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    let ephemeral = EphemeralVault::default();
    ephemeral
        .initialize(Some(mnemonic.to_string()))
        .await
        .unwrap();

    // Simulate PlatformVault's exact storage/load path: derive_branch_from_mnemonic -> to_bytes -> from_bytes
    let branch2 = SecretIdentity::from_bytes(
        &SecretIdentity::derive_branch_from_mnemonic(mnemonic, "", 2)
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let branch4 = SecretIdentity::from_bytes(
        &SecretIdentity::derive_branch_from_mnemonic(mnemonic, "", 4)
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let branch5 = SecretIdentity::from_bytes(
        &SecretIdentity::derive_branch_from_mnemonic(mnemonic, "", 5)
            .unwrap()
            .to_bytes(),
    )
    .unwrap();

    let gid = GraphId::new();

    assert_eq!(
        ephemeral.derive_graph_key(&gid).await.unwrap().as_bytes(),
        branch2.derive_graph_key(&gid).unwrap().as_bytes()
    );
    assert_eq!(
        ephemeral.derive_keyring_secret(0).await.unwrap().as_bytes(),
        branch4.derive_keyring_secret_key().as_bytes(),
        "EphemeralVault and PlatformVault branch-4 KeyringSecret must match"
    );
    assert_eq!(
        ephemeral.derive_discovery_id(&gid).await.unwrap(),
        branch5.derive_discovery_id(&gid).unwrap(),
        "EphemeralVault and PlatformVault branch-5 Lakshana must match"
    );
    assert_eq!(
        ephemeral.get_identity_lakshana().await.unwrap(),
        branch5.derive_identity_lakshana().unwrap(),
        "EphemeralVault and PlatformVault identity_lakshana must match"
    );
}
