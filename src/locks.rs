//! Locking that survives a panic elsewhere.
//!
//! A standard lock is poisoned when a thread panics while holding it. Every piece of state this
//! crate keeps under a lock is valid after each single update, so a panic in one caller is no reason
//! to fail every later one, these helpers take the lock either way.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Locks a [`Mutex`], recovering it if poisoned.
pub(crate) trait Lock<T: ?Sized> {
    /// The guard, whether or not another holder panicked.
    fn locked(&self) -> MutexGuard<'_, T>;
}

impl<T: ?Sized> Lock<T> for Mutex<T> {
    fn locked(&self) -> MutexGuard<'_, T> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Reads or writes an [`RwLock`], recovering it if poisoned.
pub(crate) trait Shared<T: ?Sized> {
    /// A read guard, whether or not another holder panicked.
    fn reading(&self) -> RwLockReadGuard<'_, T>;
    /// A write guard, whether or not another holder panicked.
    fn writing(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T: ?Sized> Shared<T> for RwLock<T> {
    fn reading(&self) -> RwLockReadGuard<'_, T> {
        self.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn writing(&self) -> RwLockWriteGuard<'_, T> {
        self.write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_while_locked_does_not_lock_everyone_out() {
        let value = std::sync::Arc::new(Mutex::new(1));
        let held = value.clone();
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison it");
        })
        .join();
        assert!(value.is_poisoned());
        *value.locked() += 1;
        assert_eq!(*value.locked(), 2);
    }
}
