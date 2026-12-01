use crate::fixtures::{init_sqlite_client, make_case};
use criterion::{BatchSize, Criterion};
use tempfile::TempDir;
use tokio::runtime::Runtime;

pub fn bench_storage(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("sdk_document");

    let case_50 = make_case(50);
    let wal_tmp = TempDir::new().unwrap();
    let wal_client = init_sqlite_client(&rt, &wal_tmp.path().join("bench.db"));

    group.bench_function("split_flush_sqlite_wal", |b| {
        b.iter_batched(
            || rt.block_on(async { wal_client.create_graph().await.unwrap() }),
            |g| {
                rt.block_on(async {
                    g.insert_document("/cases/alpha", &case_50).await.unwrap();
                    g.flush().await.unwrap()
                })
            },
            BatchSize::PerIteration,
        );
    });

    group.finish();
}
