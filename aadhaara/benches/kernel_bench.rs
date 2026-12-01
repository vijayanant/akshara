use akshara_aadhaara::{
    Address, AksharaSigner, Auditor, Block, BlockContent, BlockType, GraphId, GraphKey, GraphStore,
    Heads, InMemoryStore, IndexBuilder, Manifest, ManifestId, MasterIdentity, Reconciler,
    SecretIdentity, SyncMode,
};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rand::rngs::OsRng;
use tokio::runtime::Runtime;

fn bench_crypto_baseline(c: &mut Criterion) {
    let mut rng = OsRng;
    let key = GraphKey::generate(&mut rng);
    let identity = SecretIdentity::generate(&mut rng).unwrap();
    let nonce = [0x42u8; 24];
    let ad = b"akshara.bench.ad";

    let mut group = c.benchmark_group("crypto_baseline");
    for &size in &[1024usize, 64 * 1024, 1024 * 1024] {
        let payload = vec![0xABu8; size];
        let encrypted = BlockContent::encrypt(&payload, &key, nonce, ad).unwrap();
        let sig = identity.sign(&payload);
        let pubkey = identity.public().signing_key().clone();

        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            BenchmarkId::new("aead_encrypt", size),
            &payload,
            |b, data| {
                b.iter(|| BlockContent::encrypt(data, &key, nonce, ad).unwrap());
            },
        );
        group.bench_with_input(
            BenchmarkId::new("aead_decrypt", size),
            &encrypted,
            |b, ct| {
                b.iter(|| ct.decrypt(&key, ad).unwrap());
            },
        );
        group.bench_with_input(
            BenchmarkId::new("ed25519_sign", size),
            &payload,
            |b, data| {
                b.iter(|| identity.sign(data));
            },
        );
        group.bench_with_input(
            BenchmarkId::new("ed25519_verify", size),
            &payload,
            |b, data| {
                b.iter(|| pubkey.verify(data, &sig).unwrap());
            },
        );
    }
    group.finish();
}

fn setup_manifest_chain(
    rt: &Runtime,
    depth: usize,
) -> (InMemoryStore, GraphId, GraphKey, Manifest) {
    let mut rng = OsRng;
    let mnemonic = SecretIdentity::generate_mnemonic().unwrap();
    let master = MasterIdentity::from_mnemonic(&mnemonic, "").unwrap();
    let legislator = master.derive_child("m/44'/999'/0'/0'/0'", None).unwrap();
    let store = InMemoryStore::new();

    // Minimal Identity Graph genesis with /credentials/<legislator_hex>
    let id_gid = master.identity_id().unwrap();
    let id_key = akshara_aadhaara::IDENTITY_GRAPH_KEY;
    let id_auth = Block::new(
        id_gid,
        vec![],
        BlockType::AksharaAuthV1,
        vec![],
        &id_key,
        &legislator,
    )
    .unwrap();

    let gid = GraphId::new();
    let gkey = GraphKey::generate(&mut rng);

    let head = rt.block_on(async {
        store.put_block(&id_auth).await.unwrap();
        let mut id_builder = IndexBuilder::new();
        id_builder
            .insert(
                &format!("credentials/{}", legislator.public_key().to_hex()),
                Address::from(id_auth.id()),
            )
            .unwrap();
        let id_root = id_builder
            .build(id_gid, &store, &legislator, &id_key)
            .await
            .unwrap();
        let id_manifest = Manifest::new(
            id_gid,
            id_root,
            vec![],
            ManifestId::null(),
            Address::null(),
            &legislator,
            None,
        );
        store.put_manifest(&id_manifest).await.unwrap();

        let genesis_block = Block::new(
            gid,
            b"genesis".to_vec(),
            BlockType::AksharaDataV1,
            vec![],
            &gkey,
            &legislator,
        )
        .unwrap();
        store.put_block(&genesis_block).await.unwrap();

        let mut prev = Manifest::new(
            gid,
            genesis_block.id(),
            vec![],
            ManifestId::null(),
            Address::null(),
            &legislator,
            None,
        );
        store.put_manifest(&prev).await.unwrap();

        for i in 1..depth {
            let blk = Block::new(
                gid,
                format!("commit-{}", i).into_bytes(),
                BlockType::AksharaDataV1,
                vec![prev.content_root()],
                &gkey,
                &legislator,
            )
            .unwrap();
            store.put_block(&blk).await.unwrap();
            let m = Manifest::new(
                gid,
                blk.id(),
                vec![prev.id()],
                id_manifest.id(),
                Address::null(),
                &legislator,
                None,
            );
            store.put_manifest(&m).await.unwrap();
            prev = m;
        }
        prev
    });

    (store, gid, gkey, head)
}

fn bench_auditor_scaling(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("auditor_walk");

    for &depth in &[10usize, 100, 1000] {
        let (store, gid, gkey, head) = setup_manifest_chain(&rt, depth);

        group.bench_with_input(BenchmarkId::new("cold", depth), &depth, |b, _| {
            b.iter(|| {
                rt.block_on(async {
                    let auditor = Auditor::new(&store).with_graph_key(gkey.clone());
                    auditor.audit_manifest(&head, Some(&gid)).await.unwrap();
                });
            });
        });

        let warm_auditor = Auditor::new(&store).with_graph_key(gkey.clone());
        rt.block_on(async {
            warm_auditor
                .audit_manifest(&head, Some(&gid))
                .await
                .unwrap();
        });
        group.bench_with_input(BenchmarkId::new("warm", depth), &depth, |b, _| {
            b.iter(|| {
                rt.block_on(async {
                    warm_auditor
                        .audit_manifest(&head, Some(&gid))
                        .await
                        .unwrap();
                });
            });
        });
    }
    group.finish();
}

fn bench_reconcile_modes(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("reconciler");

    for &total in &[100usize, 500] {
        let mut rng = OsRng;
        let identity = SecretIdentity::generate(&mut rng).unwrap();
        let gid = GraphId::new();
        let gkey = GraphKey::generate(&mut rng);
        let store = InMemoryStore::new();

        let (local_head, peer_head) = rt.block_on(async {
            let split = (total * 8) / 10;
            let b0 = Block::new(
                gid,
                b"root".to_vec(),
                BlockType::AksharaDataV1,
                vec![],
                &gkey,
                &identity,
            )
            .unwrap();
            store.put_block(&b0).await.unwrap();
            let mut prev = Manifest::new(
                gid,
                b0.id(),
                vec![],
                ManifestId::null(),
                Address::null(),
                &identity,
                None,
            );
            store.put_manifest(&prev).await.unwrap();

            for i in 1..split {
                let b = Block::new(
                    gid,
                    format!("shared-{}", i).into_bytes(),
                    BlockType::AksharaDataV1,
                    vec![prev.content_root()],
                    &gkey,
                    &identity,
                )
                .unwrap();
                store.put_block(&b).await.unwrap();
                prev = Manifest::new(
                    gid,
                    b.id(),
                    vec![prev.id()],
                    ManifestId::null(),
                    Address::null(),
                    &identity,
                    None,
                );
                store.put_manifest(&prev).await.unwrap();
            }

            let mut local = prev.clone();
            let mut peer = prev;
            for i in split..total {
                let bl = Block::new(
                    gid,
                    format!("local-{}", i).into_bytes(),
                    BlockType::AksharaDataV1,
                    vec![local.content_root()],
                    &gkey,
                    &identity,
                )
                .unwrap();
                store.put_block(&bl).await.unwrap();
                local = Manifest::new(
                    gid,
                    bl.id(),
                    vec![local.id()],
                    ManifestId::null(),
                    Address::null(),
                    &identity,
                    None,
                );
                store.put_manifest(&local).await.unwrap();

                let bp = Block::new(
                    gid,
                    format!("peer-{}", i).into_bytes(),
                    BlockType::AksharaDataV1,
                    vec![peer.content_root()],
                    &gkey,
                    &identity,
                )
                .unwrap();
                store.put_block(&bp).await.unwrap();
                peer = Manifest::new(
                    gid,
                    bp.id(),
                    vec![peer.id()],
                    ManifestId::null(),
                    Address::null(),
                    &identity,
                    None,
                );
                store.put_manifest(&peer).await.unwrap();
            }
            (local.id(), peer.id())
        });

        let peer_heads = Heads::new(gid, vec![peer_head]);
        let local_heads = vec![local_head];
        let reconciler = Reconciler::new(&store);

        group.bench_with_input(BenchmarkId::new("reconcile_fast", total), &total, |b, _| {
            b.iter(|| {
                rt.block_on(async {
                    reconciler
                        .reconcile(&peer_heads, &local_heads, SyncMode::Fast)
                        .await
                        .unwrap()
                })
            });
        });
        group.bench_with_input(BenchmarkId::new("reconcile_full", total), &total, |b, _| {
            b.iter(|| {
                rt.block_on(async {
                    reconciler
                        .reconcile(&peer_heads, &local_heads, SyncMode::Full)
                        .await
                        .unwrap()
                })
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_crypto_baseline,
    bench_auditor_scaling,
    bench_reconcile_modes
);
criterion_main!(benches);
