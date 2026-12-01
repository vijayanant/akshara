use crate::fixtures::{
    EagerCase, LazyCase, create_seeded_graph, init_in_memory_client, make_eager_case,
    make_lazy_case,
};
use criterion::Criterion;
use tokio::runtime::Runtime;

pub fn bench_lazy(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let mut group = c.benchmark_group("sdk_lazy");

    let payload_bytes = 1024 * 1024;
    let lazy_doc = make_lazy_case(payload_bytes);
    let eager_doc = make_eager_case(payload_bytes);

    let lazy_client = init_in_memory_client(&rt);
    let lazy_graph = create_seeded_graph(&rt, &lazy_client, "/cases/alpha", &lazy_doc);
    group.bench_function("lazy_load_1mb_deferred", |b| {
        b.iter(|| {
            rt.block_on(async {
                let doc: LazyCase = lazy_graph.get_document("/cases/alpha").await.unwrap();
                debug_assert!(doc.full_transcript.value().is_none());
                doc
            })
        });
    });

    let eager_client = init_in_memory_client(&rt);
    let eager_graph = create_seeded_graph(&rt, &eager_client, "/cases/alpha", &eager_doc);
    group.bench_function("eager_load_1mb", |b| {
        b.iter(|| {
            rt.block_on(async {
                let doc: EagerCase = eager_graph.get_document("/cases/alpha").await.unwrap();
                doc
            })
        });
    });

    group.finish();
}
