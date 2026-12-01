use akshara_aadhaara::{Address, AksharaError, GraphId, GraphKey, GraphStore, IntegrityError};
use serde::{Deserialize, Serialize};

/// `LazyField` acts as a placeholder for document fields that are stored
/// in the graph and fetched/decrypted on demand.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LazyField<T> {
    /// The coordinate path where the data is located.
    path: String,
    /// The address of the block or sub-index if resolved, otherwise None.
    address: Option<Address>,
    /// Optional buffered value for staging/writing on `insert_document`.
    #[serde(skip)]
    value: Option<T>,
}

impl<T: PartialEq> PartialEq for LazyField<T> {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.address == other.address && self.value == other.value
    }
}

impl<T: Eq> Eq for LazyField<T> {}

impl<T> Default for LazyField<T> {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl<T> LazyField<T> {
    /// Creates a new lazy placeholder for the given path.
    pub fn new(path: String) -> Self {
        Self {
            path,
            address: None,
            value: None,
        }
    }

    /// Creates a lazy field holding an initial value to be written on `insert_document`.
    pub fn with_value(path: String, value: T) -> Self {
        Self {
            path,
            address: None,
            value: Some(value),
        }
    }

    /// Returns the coordinate path of the data.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the address of the data, if resolved.
    pub fn address(&self) -> Option<&Address> {
        self.address.as_ref()
    }

    /// Sets the resolved block address of this lazy field.
    pub fn set_address(&mut self, address: Address) {
        self.address = Some(address);
    }

    /// Returns the buffered value, if present.
    pub fn value(&self) -> Option<&T> {
        self.value.as_ref()
    }

    /// Fetches and decrypts the lazy field on demand using the specified layout adapter.
    pub async fn load<L, S>(
        &self,
        graph_id: &GraphId,
        key: &GraphKey,
        store: &S,
    ) -> Result<T, AksharaError>
    where
        L: crate::layout::BlockLayout<T>,
        S: GraphStore + ?Sized,
    {
        let addr = self
            .address
            .as_ref()
            .ok_or(AksharaError::Integrity(IntegrityError::MalformedId))?;
        L::deserialize(addr, graph_id, key, store).await
    }
}
