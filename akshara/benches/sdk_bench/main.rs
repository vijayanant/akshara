mod decomposition;
mod fixtures;
mod incremental;
mod lazy;
mod storage;

use criterion::{criterion_group, criterion_main};

criterion_group!(
    benches,
    decomposition::bench_decomposition,
    storage::bench_storage,
    incremental::bench_incremental,
    lazy::bench_lazy
);
criterion_main!(benches);
