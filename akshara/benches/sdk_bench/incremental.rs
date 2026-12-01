use crate::fixtures::{
    create_seeded_graph, init_in_memory_client, make_case, make_edited_summary, make_mono,
};
use criterion::{BatchSize, Criterion};
use tokio::runtime::Runtime;

pub fn bench_incremental(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("sdk_incremental");

    let initial_case = make_case(200);
    let mut edited_case = initial_case.clone();
    edited_case.clinical_summary = make_edited_summary(200, 100);

    let initial_mono = make_mono(200);
    let mut edited_mono = initial_mono.clone();
    edited_mono.clinical_summary = make_edited_summary(200, 100);

    let split_client = init_in_memory_client(&rt);
    group.bench_function("split_edit_1_of_200", |b| {
        b.iter_batched(
            || create_seeded_graph(&rt, &split_client, "/cases/alpha", &initial_case),
            |g| {
                rt.block_on(async {
                    g.insert_document("/cases/alpha", &edited_case)
                        .await
                        .unwrap();
                    g.flush().await.unwrap()
                })
            },
            BatchSize::PerIteration,
        );
    });

    let mono_client = init_in_memory_client(&rt);
    group.bench_function("mono_edit_1_of_200", |b| {
        b.iter_batched(
            || create_seeded_graph(&rt, &mono_client, "/cases/alpha", &initial_mono),
            |g| {
                rt.block_on(async {
                    g.insert_document("/cases/alpha", &edited_mono)
                        .await
                        .unwrap();
                    g.flush().await.unwrap()
                })
            },
            BatchSize::PerIteration,
        );
    });

    group.finish();
}
