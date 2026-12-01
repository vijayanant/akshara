use crate::fixtures::{
    MonolithicCase, PatientRecord, create_seeded_graph, init_in_memory_client, make_case, make_mono,
};
use criterion::{BatchSize, BenchmarkId, Criterion};
use tokio::runtime::Runtime;

pub fn bench_decomposition(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("sdk_document");

    for &sentences in &[5usize, 50, 200] {
        let case = make_case(sentences);
        let mono = make_mono(sentences);

        let split_client = init_in_memory_client(&rt);
        group.bench_with_input(
            BenchmarkId::new("split_flush_mem", sentences),
            &case,
            |b, doc| {
                b.iter_batched(
                    || rt.block_on(async { split_client.create_graph().await.unwrap() }),
                    |g| {
                        rt.block_on(async {
                            g.insert_document("/cases/alpha", doc).await.unwrap();
                            g.flush().await.unwrap()
                        })
                    },
                    BatchSize::PerIteration,
                );
            },
        );

        let mono_client = init_in_memory_client(&rt);
        group.bench_with_input(
            BenchmarkId::new("mono_flush_mem", sentences),
            &mono,
            |b, doc| {
                b.iter_batched(
                    || rt.block_on(async { mono_client.create_graph().await.unwrap() }),
                    |g| {
                        rt.block_on(async {
                            g.insert_document("/cases/alpha", doc).await.unwrap();
                            g.flush().await.unwrap()
                        })
                    },
                    BatchSize::PerIteration,
                );
            },
        );

        let split_graph = create_seeded_graph(&rt, &split_client, "/cases/alpha", &case);
        group.bench_with_input(
            BenchmarkId::new("split_load_mem", sentences),
            &sentences,
            |b, _| {
                b.iter(|| {
                    rt.block_on(async {
                        let _: PatientRecord =
                            split_graph.get_document("/cases/alpha").await.unwrap();
                    })
                });
            },
        );

        let mono_graph = create_seeded_graph(&rt, &mono_client, "/cases/alpha", &mono);
        group.bench_with_input(
            BenchmarkId::new("mono_load_mem", sentences),
            &sentences,
            |b, _| {
                b.iter(|| {
                    rt.block_on(async {
                        let _: MonolithicCase =
                            mono_graph.get_document("/cases/alpha").await.unwrap();
                    })
                });
            },
        );
    }

    group.finish();
}
