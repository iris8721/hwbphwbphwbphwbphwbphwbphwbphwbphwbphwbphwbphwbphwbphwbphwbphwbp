#![deny(unsafe_op_in_unsafe_fn)]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use std::arch::x86_64::_rdtsc;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, GetThreadContext, RemoveVectoredExceptionHandler,
    SetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64, EXCEPTION_POINTERS,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThreadId, GetCurrentThread, OpenThread, ResumeThread,
    SuspendThread, THREAD_ALL_ACCESS,
};

pub const ALL_HOOKS: HookId = 0;
pub const ALL_THREADS: u32 = 0;
pub const MAX_CALL_HISTORY: usize = 255;

pub type HookId = u32;

const fn dr7_local_enable(slot: usize) -> u64 {
    1u64 << (slot * 2)
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success = 0,
    AlreadyInitialized,
    NotInitialized,
    InvalidId,
    HookAlreadyEnabled,
    HookNotEnabled,
    NoAvailableSlot,
    ThreadAccessFailed,
    ThreadContextFailed,
    VehRegistrationFailed,
    ThreadIterationFailed,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Status::Success => "success",
            Status::AlreadyInitialized => "already_initialized",
            Status::NotInitialized => "not_initialized",
            Status::InvalidId => "invalid_id",
            Status::HookAlreadyEnabled => "hook_already_enabled",
            Status::HookNotEnabled => "hook_not_enabled",
            Status::NoAvailableSlot => "no_available_slot",
            Status::ThreadAccessFailed => "thread_access_failed",
            Status::ThreadContextFailed => "thread_context_failed",
            Status::VehRegistrationFailed => "veh_registration_failed",
            Status::ThreadIterationFailed => "thread_iteration_failed",
        }
    }
}

#[derive(Clone, Copy)]
struct HookEntry {
    address: usize,
    callback: usize,
}

type CallRecord = Option<(HookId, u64)>;

struct ThreadState {

    hooks: Vec<HookId>,

    bypassed: HashSet<HookId>,

    call_history: [CallRecord; MAX_CALL_HISTORY],
    call_history_pos: usize,
    call_history_count: usize,

    window_pos: u32,

    slots: [HookId; 4],
    profiling: bool,
}

impl Default for ThreadState {
    fn default() -> Self {
        Self {
            hooks: Vec::new(),
            bypassed: HashSet::new(),
            call_history: [None; MAX_CALL_HISTORY],
            call_history_pos: 0,
            call_history_count: 0,
            window_pos: 0,
            slots: [0; 4],
            profiling: false,
        }
    }
}

struct Inner {
    hooks: HashMap<HookId, HookEntry>,
    threads: HashMap<u32, ThreadState>,
    next_id: HookId,

    veh_handle: usize,
    initialized: bool,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            hooks: HashMap::new(),
            threads: HashMap::new(),
            next_id: 0,
            veh_handle: 0,
            initialized: false,
        }
    }
}

static CONTEXT: Mutex<Option<Inner>> = Mutex::new(None);

fn lock_ctx() -> std::sync::MutexGuard<'static, Option<Inner>> {
    match CONTEXT.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

unsafe extern "system" fn veh_callback(exception_info: *mut EXCEPTION_POINTERS) -> i32 {

    let info = match unsafe { exception_info.as_ref() } {
        Some(info) => info,
        None => return EXCEPTION_CONTINUE_SEARCH,
    };

    let record = match unsafe { info.ExceptionRecord.as_ref() } {
        Some(r) => r,
        None => return EXCEPTION_CONTINUE_SEARCH,
    };
    if record.ExceptionCode.0 != EXCEPTION_SINGLE_STEP {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    let thread_ctx = match unsafe { info.ContextRecord.as_mut() } {
        Some(c) => c,
        None => return EXCEPTION_CONTINUE_SEARCH,
    };

    {
        let mut guard = lock_ctx();
        let inner = match guard.as_mut() {
            Some(inner) if inner.initialized => inner,
            _ => return EXCEPTION_CONTINUE_SEARCH,
        };

        let thread_id = unsafe { GetCurrentThreadId() };
        let thread_state = match inner.threads.get_mut(&thread_id) {
            Some(state) => state,
            None => return EXCEPTION_CONTINUE_SEARCH,
        };

        let mut triggered_slot: i32 = -1;
        for i in 0..4usize {
            if thread_ctx.Dr6 & (1u64 << i) != 0 {
                triggered_slot = i as i32;
                break;
            }
        }
        let triggered_slot = match usize::try_from(triggered_slot) {
            Ok(slot) => slot,
            Err(_) => return EXCEPTION_CONTINUE_SEARCH,
        };

        let triggered_id = thread_state.slots[triggered_slot];
        if triggered_id == 0 {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        if thread_state.bypassed.contains(&triggered_id) {
            thread_ctx.Dr6 = 0;
            thread_ctx.EFlags |= 1u32 << 16;
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        let triggered_entry = match inner.hooks.get(&triggered_id) {
            Some(entry) => *entry,
            None => return EXCEPTION_CONTINUE_SEARCH,
        };

        thread_ctx.Rip = triggered_entry.callback as u64;
        thread_ctx.Dr6 = 0;

        let cycle_count = unsafe { _rdtsc() };

        thread_state.call_history[thread_state.call_history_pos] =
            Some((triggered_id, cycle_count));
        thread_state.call_history_pos = (thread_state.call_history_pos + 1) % MAX_CALL_HISTORY;
        if thread_state.call_history_count < MAX_CALL_HISTORY {
            thread_state.call_history_count += 1;
        }

        let mut next_id: HookId = 0;
        let hook_count = thread_state.hooks.len();

        if !thread_state.profiling && thread_state.call_history_count > hook_count {
            let history = &thread_state.call_history;
            let pos = thread_state.call_history_pos;
            let count = thread_state.call_history_count;
            let mut best_cycle_diff = u64::MAX;

            for c in 1..count.saturating_sub(1) {
                let i = (pos + MAX_CALL_HISTORY - 1 - c) % MAX_CALL_HISTORY;
                let i_prev = (i + MAX_CALL_HISTORY - 1) % MAX_CALL_HISTORY;

                let prev_record = match history[i_prev] {
                    Some(rec) => rec,
                    None => continue,
                };
                if prev_record.0 != triggered_id {
                    continue;
                }
                let predicted = match history[i] {
                    Some(rec) => rec.0,
                    None => continue,
                };

                if thread_state.slots.contains(&predicted) {
                    continue;
                }

                let prev_cycle_count = history[i]
                    .map(|rec| rec.1.wrapping_sub(prev_record.1))
                    .unwrap_or(0);
                let current_cycle_count =
                    cycle_count.wrapping_sub(
                        history[(pos + MAX_CALL_HISTORY - 2) % MAX_CALL_HISTORY]
                            .map(|rec| rec.1)
                            .unwrap_or(0),
                    );
                let cycle_diff = current_cycle_count.abs_diff(prev_cycle_count);

                if cycle_diff < best_cycle_diff {
                    best_cycle_diff = cycle_diff;
                    next_id = predicted;
                }
            }
        }

        if next_id == 0 && hook_count > 0 {
            for i in 0..hook_count {
                let index = (thread_state.window_pos as usize + i) % hook_count;
                let candidate = thread_state.hooks[index];

                if candidate == triggered_id || thread_state.slots.contains(&candidate) {
                    continue;
                }

                next_id = candidate;
                thread_state.window_pos = ((index + 1) % hook_count) as u32;
                break;
            }
        }

        if next_id != 0 {
            if let Some(next_entry) = inner.hooks.get(&next_id) {
                thread_state.slots[triggered_slot] = next_id;
                let address = next_entry.address;
                match triggered_slot {
                    0 => thread_ctx.Dr0 = address as u64,
                    1 => thread_ctx.Dr1 = address as u64,
                    2 => thread_ctx.Dr2 = address as u64,
                    3 => thread_ctx.Dr3 = address as u64,
                    _ => unreachable!("slot bounded 0..4"),
                }
            }
        }
    }

    EXCEPTION_CONTINUE_EXECUTION
}

const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_SINGLE_STEP: i32 = 0x8000_0004u32 as i32;

pub fn initialize() -> Status {
    let mut guard = lock_ctx();
    let inner = guard.get_or_insert_with(Inner::default);

    if inner.initialized {
        return Status::AlreadyInitialized;
    }

    let handle = unsafe { AddVectoredExceptionHandler(1, Some(veh_callback)) };
    if handle.is_null() {
        return Status::VehRegistrationFailed;
    }

    inner.veh_handle = handle as usize;
    inner.initialized = true;
    inner.next_id = 1;
    Status::Success
}

pub fn shutdown() {
    {
        let guard = lock_ctx();
        if !matches!(guard.as_ref(), Some(inner) if inner.initialized) {
            return;
        }
    }

    let _ = disable_hook(ALL_HOOKS, ALL_THREADS);

    let mut guard = lock_ctx();
    if let Some(inner) = guard.as_mut() {
        if inner.veh_handle != 0 {

            unsafe { RemoveVectoredExceptionHandler(inner.veh_handle as *mut _) };
        }
        inner.hooks.clear();
        inner.threads.clear();
        inner.next_id = 0;
        inner.veh_handle = 0;
        inner.initialized = false;
    }
}

pub fn register_hook(address: usize, callback: usize) -> HookId {
    let mut guard = lock_ctx();
    let inner = match guard.as_mut() {
        Some(inner) if inner.initialized && address != 0 => inner,
        _ => return 0,
    };

    let id = inner.next_id;
    inner.next_id = inner.next_id.wrapping_add(1);
    inner.hooks.insert(id, HookEntry { address, callback });
    id
}

pub fn unregister_hook(id: HookId) {
    let mut guard = lock_ctx();
    let inner = match guard.as_mut() {
        Some(inner) if inner.initialized => inner,
        _ => return,
    };
    if !inner.hooks.contains_key(&id) {
        return;
    }

    let mut to_disarm: Vec<(u32, usize)> = Vec::new();
    let thread_ids: Vec<u32> = inner.threads.keys().copied().collect();
    for thread_id in thread_ids {
        let state = inner.threads.get_mut(&thread_id).expect("checked above");
        state.hooks.retain(|h| *h != id);
        state.bypassed.remove(&id);
        for slot in 0..4usize {
            if state.slots[slot] == id {
                state.slots[slot] = 0;
                to_disarm.push((thread_id, slot));
            }
        }
    }

    for (thread_id, slot) in to_disarm {

        let _ = apply_debug_register(thread_id, slot, 0, false);
    }

    inner.hooks.remove(&id);
}

pub fn enable_hook(id: HookId, thread_id: u32) -> Status {
    let mut guard = lock_ctx();
    let inner = match guard.as_mut() {
        Some(inner) if inner.initialized => inner,
        _ => return Status::NotInitialized,
    };

    if thread_id == ALL_THREADS {
        drop(guard);
        return iterate_process_threads(|tid| enable_hook(id, tid), |s| {
            s != Status::Success && s != Status::HookAlreadyEnabled
        });
    }

    if id == ALL_HOOKS {
        let id_snapshot: Vec<HookId> = inner.hooks.keys().copied().collect();
        drop(guard);
        for hook_id in id_snapshot {
            let status = enable_hook(hook_id, thread_id);
            if status != Status::Success && status != Status::HookAlreadyEnabled {
                return status;
            }
        }
        return Status::Success;
    }

    let address = match inner.hooks.get(&id) {
        Some(entry) => entry.address,
        None => return Status::InvalidId,
    };

    let state = inner.threads.entry(thread_id).or_default();
    if state.hooks.contains(&id) {
        return Status::HookAlreadyEnabled;
    }
    state.hooks.push(id);

    let current_slot = (0..4).find(|i| state.slots[*i] == 0);
    let current_slot = match current_slot {
        Some(slot) => {
            state.slots[slot] = id;
            slot
        }

        None => return Status::Success,
    };

    drop(guard);
    apply_debug_register(thread_id, current_slot, address, true)
}

pub fn disable_hook(id: HookId, thread_id: u32) -> Status {
    let mut guard = lock_ctx();
    let inner = match guard.as_mut() {
        Some(inner) if inner.initialized => inner,
        _ => return Status::NotInitialized,
    };

    if thread_id == ALL_THREADS {
        drop(guard);
        return iterate_process_threads(|tid| disable_hook(id, tid), |s| {
            s != Status::Success && s != Status::HookNotEnabled
        });
    }

    if id == ALL_HOOKS {
        let id_snapshot: Vec<HookId> = inner.hooks.keys().copied().collect();
        drop(guard);
        for hook_id in id_snapshot {
            let status = disable_hook(hook_id, thread_id);
            if status != Status::Success && status != Status::HookNotEnabled {
                return status;
            }
        }
        return Status::Success;
    }

    if !inner.hooks.contains_key(&id) {
        return Status::InvalidId;
    }

    let state = match inner.threads.get_mut(&thread_id) {
        Some(state) => state,
        None => return Status::HookNotEnabled,
    };

    let found = state.hooks.iter().position(|h| *h == id);
    match found {
        Some(pos) => {
            state.hooks.remove(pos);
        }
        None => return Status::HookNotEnabled,
    }

    let current_slot = (0..4).find(|i| state.slots[*i] == id);
    let current_slot = match current_slot {
        Some(slot) => {
            state.slots[slot] = 0;
            slot
        }
        None => return Status::Success,
    };

    drop(guard);
    apply_debug_register(thread_id, current_slot, 0, false)
}

fn apply_debug_register(thread_id: u32, slot: usize, address: usize, set: bool) -> Status {
    let is_self = thread_id == unsafe { GetCurrentThreadId() };
    let mut owned: Option<HANDLE> = None;
    let handle = if is_self {

        unsafe { GetCurrentThread() }
    } else {

        match unsafe { OpenThread(THREAD_ALL_ACCESS, false, thread_id) } {
            Ok(h) => {
                owned = Some(h);
                h
            }
            Err(_) => return Status::ThreadAccessFailed,
        }
    };

    let close = |owned: &Option<HANDLE>| {
        if let Some(h) = owned {

            let _ = unsafe { CloseHandle(*h) };
        }
    };

    if !is_self {

        let _ = unsafe { SuspendThread(handle) };
    }

    let mut thread_ctx = CONTEXT::default();
    thread_ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;

    if unsafe { GetThreadContext(handle, &mut thread_ctx) }.is_err() {
        if !is_self {

            let _ = unsafe { ResumeThread(handle) };
        }
        close(&owned);
        return Status::ThreadContextFailed;
    }

    match slot {
        0 => thread_ctx.Dr0 = address as u64,
        1 => thread_ctx.Dr1 = address as u64,
        2 => thread_ctx.Dr2 = address as u64,
        3 => thread_ctx.Dr3 = address as u64,
        _ => return Status::NoAvailableSlot,
    }
    if set {
        thread_ctx.Dr7 |= dr7_local_enable(slot);
    } else {
        thread_ctx.Dr7 &= !dr7_local_enable(slot);
    }

    if unsafe { SetThreadContext(handle, &thread_ctx) }.is_err() {
        if !is_self {

            let _ = unsafe { ResumeThread(handle) };
        }
        close(&owned);
        return Status::ThreadContextFailed;
    }

    if !is_self {

        let _ = unsafe { ResumeThread(handle) };
    }
    close(&owned);
    Status::Success
}

fn iterate_process_threads(
    mut f: impl FnMut(u32) -> Status,
    fail: impl Fn(Status) -> bool,
) -> Status {

    let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) } {
        Ok(h) => h,
        Err(_) => return Status::ThreadIterationFailed,
    };

    let mut entry = THREADENTRY32::default();
    entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;

    if unsafe { Thread32First(snapshot, &mut entry) }.is_err() {
        let _ = unsafe { CloseHandle(snapshot) };
        return Status::ThreadIterationFailed;
    }

    let current_process = unsafe { GetCurrentProcessId() };
    let mut status = Status::Success;
    loop {
        if entry.th32OwnerProcessID == current_process {
            let s = f(entry.th32ThreadID);
            if fail(s) {
                status = s;
                break;
            }
        }

        if unsafe { Thread32Next(snapshot, &mut entry) }.is_err() {
            break;
        }
    }

    let _ = unsafe { CloseHandle(snapshot) };
    status
}

pub fn start_bypass(id: HookId) {
    let mut guard = lock_ctx();
    if let Some(inner) = guard.as_mut() {
        let thread_id = unsafe { GetCurrentThreadId() };
        if let Some(state) = inner.threads.get_mut(&thread_id) {
            state.bypassed.insert(id);
        }
    }
}

pub fn end_bypass(id: HookId) {
    let mut guard = lock_ctx();
    if let Some(inner) = guard.as_mut() {
        let thread_id = unsafe { GetCurrentThreadId() };
        if let Some(state) = inner.threads.get_mut(&thread_id) {
            state.bypassed.remove(&id);
        }
    }
}

pub fn get_address(id: HookId) -> usize {
    let guard = lock_ctx();
    match guard.as_ref().and_then(|inner| inner.hooks.get(&id)) {
        Some(entry) => entry.address,
        None => 0,
    }
}

pub struct BypassGuard(HookId);

impl BypassGuard {
    pub fn new(id: HookId) -> Self {
        start_bypass(id);
        BypassGuard(id)
    }
}

impl Drop for BypassGuard {
    fn drop(&mut self) {
        end_bypass(self.0);
    }
}

#[derive(Default, Clone, Copy)]
pub struct DrHook;

impl DrHook {
    pub fn initialize(&self) -> Status {
        initialize()
    }
    pub fn shutdown(&self) {
        shutdown();
    }
    pub fn register_hook(&self, address: usize, callback: usize) -> HookId {
        register_hook(address, callback)
    }
    pub fn unregister_hook(&self, id: HookId) {
        unregister_hook(id);
    }
    pub fn enable_hook(&self, id: HookId, thread_id: u32) -> Status {
        enable_hook(id, thread_id)
    }
    pub fn disable_hook(&self, id: HookId, thread_id: u32) -> Status {
        disable_hook(id, thread_id)
    }

    pub fn bypass(&self, id: HookId) -> BypassGuard {
        BypassGuard::new(id)
    }

    pub fn original(&self, id: HookId) -> usize {
        get_address(id)
    }
    pub fn get_address(&self, id: HookId) -> usize {
        get_address(id)
    }
}
