use akshara::schema::{AksharaDocument, LazyField};
use akshara::{Client, ClientConfig, Graph};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio::runtime::Runtime;

#[derive(AksharaDocument, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PatientRecord {
    pub patient_id: String,

    #[chunked(sentences)]
    pub clinical_summary: String,

    #[chunked]
    pub imaging_scan: Vec<u8>,

    #[collection]
    pub notes: Vec<String>,
}

#[derive(AksharaDocument, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct MonolithicCase {
    pub patient_id: String,
    pub clinical_summary: String,
    pub imaging_scan: Vec<u8>,
    pub notes: Vec<String>,
}

#[derive(AksharaDocument, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LazyCase {
    pub patient_id: String,

    #[lazy]
    #[chunked]
    pub full_transcript: LazyField<Vec<u8>>,
}

#[derive(AksharaDocument, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EagerCase {
    pub patient_id: String,

    #[chunked]
    pub full_transcript: Vec<u8>,
}

pub fn make_sentences(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("Observation {} recorded during clinical examination.", i))
        .collect()
}

pub fn make_summary(count: usize) -> String {
    make_sentences(count).join(" ")
}

pub fn make_edited_summary(count: usize, index: usize) -> String {
    let mut sentences = make_sentences(count);
    sentences[index] = format!(
        "Observation {} updated after follow-up clinical review.",
        index
    );
    sentences.join(" ")
}

pub fn make_case(sentences: usize) -> PatientRecord {
    PatientRecord {
        patient_id: "PAT-2026-0042".to_string(),
        clinical_summary: make_summary(sentences),
        imaging_scan: vec![0x5Au8; 64 * 1024],
        notes: vec![
            "Initial triage completed.".to_string(),
            "Radiology scan attached.".to_string(),
        ],
    }
}

pub fn make_mono(sentences: usize) -> MonolithicCase {
    MonolithicCase {
        patient_id: "PAT-2026-0042".to_string(),
        clinical_summary: make_summary(sentences),
        imaging_scan: vec![0x5Au8; 64 * 1024],
        notes: vec![
            "Initial triage completed.".to_string(),
            "Radiology scan attached.".to_string(),
        ],
    }
}

pub fn make_lazy_case(payload_bytes: usize) -> LazyCase {
    LazyCase {
        patient_id: "PAT-2026-0042".to_string(),
        full_transcript: LazyField::with_value(
            "full_transcript".to_string(),
            vec![0x3Cu8; payload_bytes],
        ),
    }
}

pub fn make_eager_case(payload_bytes: usize) -> EagerCase {
    EagerCase {
        patient_id: "PAT-2026-0042".to_string(),
        full_transcript: vec![0x3Cu8; payload_bytes],
    }
}

pub fn init_in_memory_client(rt: &Runtime) -> Client {
    rt.block_on(async {
        Client::init(
            ClientConfig::new()
                .with_ephemeral_vault()
                .with_in_memory_storage(),
        )
        .await
        .unwrap()
    })
}

pub fn init_sqlite_client(rt: &Runtime, db_path: &Path) -> Client {
    rt.block_on(async {
        Client::init(
            ClientConfig::new()
                .with_ephemeral_vault()
                .with_sqlite_storage(db_path),
        )
        .await
        .unwrap()
    })
}

pub fn create_seeded_graph<D: AksharaDocument>(
    rt: &Runtime,
    client: &Client,
    path: &str,
    doc: &D,
) -> Graph {
    rt.block_on(async {
        let g = client.create_graph().await.unwrap();
        g.insert_document(path, doc).await.unwrap();
        g.flush().await.unwrap();
        g
    })
}
