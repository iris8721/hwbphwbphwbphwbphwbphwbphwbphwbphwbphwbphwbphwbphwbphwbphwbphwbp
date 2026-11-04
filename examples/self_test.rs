#![deny(unsafe_op_in_unsafe_fn)]

use std::sync::atomic::{AtomicU32, Ordering};

use hwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbp::{DrHook, HookId, ALL_THREADS};

static DETOUR_CALLS: AtomicU32 = AtomicU32::new(0);

#[no_mangle]
pub extern "system" fn target_add(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}

static DETOUR_ID: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn detour(a: u32, b: u32) -> u32 {
    DETOUR_CALLS.fetch_add(1, Ordering::SeqCst);
    let ctx = DrHook;
    let id = DETOUR_ID.load(Ordering::SeqCst);

    unsafe {
        let _guard = ctx.bypass(id);
        let original = ctx.original(id);
        assert_ne!(original, 0, "original address must resolve inside bypass");

        let f: unsafe extern "system" fn(u32, u32) -> u32 = std::mem::transmute(original);
        f(a, b)
    }
}

fn main() {
    let ctx = DrHook;

    assert_eq!(ctx.initialize(), hwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbp::Status::Success);

    let target_address = std::hint::black_box((target_add as *const ()) as usize);

    let id: HookId = unsafe { ctx.register_hook(target_address, (detour as *const ()) as usize) };
    assert_ne!(id, 0, "register_hook failed");
    DETOUR_ID.store(id, Ordering::SeqCst);
    assert_eq!(ctx.get_address(id), target_address);

    let target: unsafe extern "system" fn(u32, u32) -> u32 =
        unsafe { std::mem::transmute(target_address) };

    assert_eq!(ctx.enable_hook(id, ALL_THREADS), hwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbp::Status::Success);

    {
        let _bypass = ctx.bypass(id);

        assert_eq!(unsafe { target(1, 1) }, 2);
        assert_eq!(unsafe { target(2, 2) }, 4);
    }

    let result = unsafe { target(2, 3) };
    assert_eq!(result, 5, "hooked call must still return 2+3");
    assert_eq!(DETOUR_CALLS.load(Ordering::SeqCst), 1, "detour must run once");

    assert_eq!(ctx.disable_hook(id, ALL_THREADS), hwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbphwbp::Status::Success);
    ctx.unregister_hook(id);
    ctx.shutdown();

    let result = unsafe { target(2, 3) };
    assert_eq!(result, 5);
    assert_eq!(
        DETOUR_CALLS.load(Ordering::SeqCst),
        1,
        "detour must not run after shutdown"
    );

    println!(
        "self_test: OK (detour calls = {}, result = {})",
        DETOUR_CALLS.load(Ordering::SeqCst),
        result
    );
}
