//! The C API over [`rsocialbox::engine`]. `include/socialbox.h` declares and documents it; keep both the same.
//!
//! A panic cannot unwind into the caller: it aborts the process at the `extern "C"` boundary.

use rsocialbox::encoding::{Encoding, encode_typed};
use rsocialbox::engine::{ClientManager, Object, Response};
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::time::Duration;
use tokio::runtime::Runtime;

/// How long freeing a manager waits for work that cannot be interrupted.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// `socialbox_manager`: the engine and the runtime its clients run on.
pub struct Manager {
    engine: ClientManager,
    runtime: Runtime,
}

/// The library's version.
#[unsafe(no_mangle)]
pub extern "C" fn socialbox_version() -> *const c_char {
    const VERSION: &CStr =
        match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
            Ok(version) => version,
            Err(_) => panic!("the version holds a NUL"),
        };
    VERSION.as_ptr()
}

/// Makes a manager, or returns NULL when its threads cannot start.
#[unsafe(no_mangle)]
pub extern "C" fn socialbox_manager_new() -> *mut Manager {
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("socialbox")
        .build()
    else {
        return ptr::null_mut();
    };
    let engine = ClientManager::new(runtime.handle().clone());
    Box::into_raw(Box::new(Manager { engine, runtime }))
}

/// Stops and frees a manager.
///
/// # Safety
///
/// `manager` is NULL or came from [`socialbox_manager_new`], and no other call uses it now or later.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn socialbox_manager_free(manager: *mut Manager) {
    if manager.is_null() {
        return;
    }
    // SAFETY: the caller passes the pointer `socialbox_manager_new` made from a box, and gives it up
    let Manager { engine, runtime } = *unsafe { Box::from_raw(manager) };
    drop(engine);
    runtime.shutdown_timeout(SHUTDOWN_WAIT);
}

/// Makes a client and returns its id.
///
/// # Safety
///
/// `manager` is NULL or a manager that was not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn socialbox_client_new(manager: *const Manager) -> u32 {
    // SAFETY: the caller passes NULL or a live manager, which is only ever shared
    unsafe { manager.as_ref() }.map_or(0, |m| m.engine.create_client_id())
}

/// Sends a request in its JSON form.
///
/// # Safety
///
/// `manager` is NULL or a manager that was not freed, and `request` is NULL or a string that ends with a NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn socialbox_send(
    manager: *const Manager,
    client_id: u32,
    request_id: i64,
    request: *const c_char,
) -> bool {
    // SAFETY: the caller passes NULL or a live manager, which is only ever shared
    let manager = unsafe { manager.as_ref() };
    let (Some(manager), Ok(request_id @ 1..)) = (manager, u64::try_from(request_id)) else {
        return false;
    };
    if request.is_null() {
        return false;
    }
    // SAFETY: the caller passes a string that ends with a NUL, and it is read only during this call
    let request = unsafe { CStr::from_ptr(request) };
    manager
        .engine
        .send_json(client_id, request_id, request.to_bytes());
    true
}

/// Waits for the next response or update, and returns its JSON form or NULL.
///
/// # Safety
///
/// `manager` is NULL or a manager that was not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn socialbox_receive(
    manager: *const Manager,
    timeout_ms: u32,
) -> *mut c_char {
    // SAFETY: the caller passes NULL or a live manager, which is only ever shared
    let Some(manager) = (unsafe { manager.as_ref() }) else {
        return ptr::null_mut();
    };
    manager
        .engine
        .receive(Duration::from_millis(timeout_ms.into()))
        .map_or(ptr::null_mut(), |response| to_json(&response).into_raw())
}

/// Frees a string of [`socialbox_receive`].
///
/// # Safety
///
/// `string` is NULL or came from [`socialbox_receive`], and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn socialbox_string_free(string: *mut c_char) {
    if !string.is_null() {
        // SAFETY: the caller passes the pointer `socialbox_receive` made from a `CString`, and gives it up
        drop(unsafe { CString::from_raw(string) });
    }
}

fn to_json(response: &Response) -> CString {
    let json = encode_typed(Encoding::Json, response).unwrap_or_else(|e| {
        // the app still learns that its request ended
        let failed = Response {
            client_id: response.client_id,
            request_id: response.request_id,
            object: Object::error(&e),
        };
        encode_typed(Encoding::Json, &failed).expect("an error object has a JSON form")
    });
    CString::new(json).expect("JSON escapes NUL")
}
