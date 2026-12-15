//! Unit tests: the commit transaction with RAII rollback (REQ-RAII-003, REQ-PROV-012).
//!
//! The device's NVS is replaced by an in-memory store that can be made to fail, so every way a
//! commit can end is exercised: success, an error half-way, a failed read-back (the caller simply
//! drops the transaction), an early return and a panic.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use esp32c6_embassy_demo::txn::{KeyValueStore, Transaction};

#[derive(Debug, PartialEq, Eq)]
struct StoreError(&'static str);

#[derive(Default)]
struct MemStore {
    map: RefCell<BTreeMap<String, Vec<u8>>>,
    /// Fail the n-th write (counting from 0), leaving a partial value behind.
    fail_write_number: Cell<Option<usize>>,
    writes: Cell<usize>,
    /// Keys whose removal fails.
    stuck_keys: RefCell<Vec<&'static str>>,
}

impl MemStore {
    fn with(entries: &[(&str, &str)]) -> Self {
        let store = Self::default();
        for (key, value) in entries {
            store
                .map
                .borrow_mut()
                .insert((*key).to_string(), value.as_bytes().to_vec());
        }
        store
    }

    fn keys(&self) -> Vec<String> {
        self.map.borrow().keys().cloned().collect()
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let number = self.writes.get();
        self.writes.set(number + 1);
        if self.fail_write_number.get() == Some(number) {
            // A write that fails after storing something, as a flash error can.
            self.map
                .borrow_mut()
                .insert(key.to_string(), b"part".to_vec());
            return Err(StoreError("write failed"));
        }
        self.map
            .borrow_mut()
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }
}

impl KeyValueStore for MemStore {
    type Error = StoreError;

    fn set_str(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.put(key, value.as_bytes())
    }

    fn set_raw(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        self.put(key, value)
    }

    fn remove(&self, key: &str) -> Result<(), StoreError> {
        if self.stuck_keys.borrow().iter().any(|stuck| *stuck == key) {
            return Err(StoreError("remove failed"));
        }
        self.map.borrow_mut().remove(key);
        Ok(())
    }
}

/// The write sequence of an enterprise commit, marker last.
fn write_commit(transaction: &mut Transaction<'_, MemStore>) -> Result<(), StoreError> {
    transaction.set_str("wifi_ssid", "lab-ap")?;
    transaction.set_str("wifi_mode", "wpa3-enterprise")?;
    transaction.set_raw("ent_chain", b"chain bytes")?;
    transaction.set_raw("ent_key", b"private key bytes")?;
    transaction.set_str("ent_kpass", "a passphrase")?;
    transaction.set_str("prov_done", "1")?;
    Ok(())
}

#[test]
fn req_raii_003_a_finished_transaction_keeps_everything() {
    let store = MemStore::default();
    let mut transaction = Transaction::new(&store);
    assert_eq!(write_commit(&mut transaction), Ok(()));
    assert_eq!(transaction.written_keys().len(), 6);
    transaction.finish();
    assert_eq!(store.keys().len(), 6);
    assert!(store.keys().contains(&"ent_key".to_string()));
    assert!(store.keys().contains(&"prov_done".to_string()));
}

#[test]
fn req_raii_003_an_unfinished_transaction_removes_everything_it_wrote() {
    // The caller found that the read-back differs and simply lets the transaction go.
    let store = MemStore::default();
    {
        let mut transaction = Transaction::new(&store);
        assert_eq!(write_commit(&mut transaction), Ok(()));
        assert_eq!(store.keys().len(), 6);
    }
    assert!(store.keys().is_empty(), "left behind: {:?}", store.keys());
}

#[test]
fn req_raii_003_an_error_half_way_leaves_no_key_and_no_marker() {
    for failing_write in 0..6 {
        let store = MemStore::default();
        store.fail_write_number.set(Some(failing_write));
        let result = {
            let mut transaction = Transaction::new(&store);
            write_commit(&mut transaction)
        };
        assert_eq!(
            result,
            Err(StoreError("write failed")),
            "write {failing_write}"
        );
        // Including the partial value of the write that failed.
        assert!(
            store.keys().is_empty(),
            "write {failing_write} left {:?}",
            store.keys()
        );
    }
}

#[test]
fn req_raii_003_an_early_return_rolls_back() {
    fn commit(store: &MemStore, give_up: bool) -> Result<(), &'static str> {
        let mut transaction = Transaction::new(store);
        transaction
            .set_str("ent_key", "secret")
            .map_err(|_| "write")?;
        if give_up {
            return Err("read-back mismatch");
        }
        transaction.set_str("prov_done", "1").map_err(|_| "write")?;
        transaction.finish();
        Ok(())
    }
    let store = MemStore::default();
    assert_eq!(commit(&store, true), Err("read-back mismatch"));
    assert!(store.keys().is_empty());
    assert_eq!(commit(&store, false), Ok(()));
    assert_eq!(
        store.keys(),
        vec!["ent_key".to_string(), "prov_done".to_string()]
    );
}

#[test]
fn req_raii_003_a_panic_rolls_back() {
    let store = MemStore::default();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut transaction = Transaction::new(&store);
        let _ = write_commit(&mut transaction);
        panic!("simulated failure after the key was written");
    }));
    assert!(outcome.is_err());
    assert!(store.keys().is_empty(), "left behind: {:?}", store.keys());
}

#[test]
fn req_raii_003_stale_keys_are_removed_for_good_and_not_restored() {
    // A personal configuration left a Wi-Fi passphrase; the enterprise commit removes it first.
    let store = MemStore::with(&[("wifi_pass", "old passphrase")]);
    {
        let mut transaction = Transaction::new(&store);
        assert_eq!(transaction.remove_stale("wifi_pass"), Ok(()));
        assert_eq!(transaction.set_str("ent_key", "secret"), Ok(()));
        // The commit is abandoned.
    }
    assert!(
        store.keys().is_empty(),
        "the stale value must not come back: {:?}",
        store.keys()
    );
}

#[test]
fn req_raii_003_values_that_were_there_before_are_not_touched_by_a_clean_commit() {
    let store = MemStore::with(&[("telem_url", "kept")]);
    let mut transaction = Transaction::new(&store);
    assert_eq!(transaction.set_str("ent_key", "secret"), Ok(()));
    transaction.finish();
    assert_eq!(
        store.keys(),
        vec!["ent_key".to_string(), "telem_url".to_string()]
    );
}

#[test]
fn req_raii_003_one_failed_removal_does_not_stop_the_others() {
    let store = MemStore::default();
    store.stuck_keys.borrow_mut().push("ent_chain");
    {
        let mut transaction = Transaction::new(&store);
        assert_eq!(write_commit(&mut transaction), Ok(()));
    }
    // Everything that could be removed was; only the stuck key remains.
    assert_eq!(store.keys(), vec!["ent_chain".to_string()]);
}

#[test]
fn req_raii_003_rollback_removes_the_newest_first() {
    // The marker is written last, so it must go first: a half-removed commit must never look
    // committed.
    struct Recorder {
        removed: RefCell<Vec<String>>,
    }
    impl KeyValueStore for Recorder {
        type Error = StoreError;
        fn set_str(&self, _key: &str, _value: &str) -> Result<(), StoreError> {
            Ok(())
        }
        fn set_raw(&self, _key: &str, _value: &[u8]) -> Result<(), StoreError> {
            Ok(())
        }
        fn remove(&self, key: &str) -> Result<(), StoreError> {
            self.removed.borrow_mut().push(key.to_string());
            Ok(())
        }
    }
    let recorder = Recorder {
        removed: RefCell::new(Vec::new()),
    };
    {
        let mut transaction = Transaction::new(&recorder);
        assert_eq!(transaction.set_str("a_first", "1"), Ok(()));
        assert_eq!(transaction.set_raw("b_second", b"2"), Ok(()));
        assert_eq!(transaction.set_str("prov_done", "1"), Ok(()));
    }
    assert_eq!(
        *recorder.removed.borrow(),
        vec![
            "prov_done".to_string(),
            "b_second".to_string(),
            "a_first".to_string()
        ]
    );
}

#[test]
fn req_raii_003_a_transaction_that_wrote_nothing_removes_nothing() {
    let store = MemStore::with(&[("telem_url", "kept")]);
    {
        let transaction = Transaction::new(&store);
        assert!(transaction.written_keys().is_empty());
    }
    assert_eq!(store.keys(), vec!["telem_url".to_string()]);
}
