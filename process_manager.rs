#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: Option<u64>,
    pub creation_time: Option<u64>,
}

pub fn list_processes() -> Result<Vec<ProcessInfo>, String> {
    #[cfg(windows)]
    {
        windows::list_processes()
            .map_err(|error| format!("Impossible de lister les processus Windows : {error}"))
    }

    #[cfg(not(windows))]
    {
        Err("Le gestionnaire de processus est disponible uniquement sous Windows.".to_owned())
    }
}

pub fn is_terminable(process: &ProcessInfo) -> bool {
    if process.pid <= 4 || process.pid == std::process::id() || process.creation_time.is_none() {
        return false;
    }

    !matches!(
        process.name.to_ascii_lowercase().as_str(),
        "registry" | "smss" | "csrss" | "wininit" | "services" | "lsass" | "svchost" | "winlogon"
    )
}

pub fn terminate_process(process: &ProcessInfo) -> Result<(), String> {
    if process.creation_time.is_none() {
        return Err(format!(
            "La date de création de {} (PID {}) est indisponible ; son identité ne peut pas être vérifiée.",
            process.name, process.pid
        ));
    }
    if !is_terminable(process) {
        return Err(format!(
            "La terminaison de ce processus est protégée : {} (PID {}).",
            process.name, process.pid
        ));
    }

    #[cfg(windows)]
    {
        windows::terminate_process(process).map_err(|error| {
            format!(
                "Impossible d’arrêter {} (PID {}) : {error}",
                process.name, process.pid
            )
        })
    }

    #[cfg(not(windows))]
    {
        Err("La terminaison de processus est disponible uniquement sous Windows.".to_owned())
    }
}

fn same_process_instance(expected: &ProcessInfo, current: &ProcessInfo) -> bool {
    expected.pid == current.pid
        && expected.name.eq_ignore_ascii_case(&current.name)
        && expected.creation_time.is_some()
        && expected.creation_time == current.creation_time
}

fn normalize_process_name(name: &str) -> String {
    if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") {
        name[..name.len() - 4].to_owned()
    } else {
        name.to_owned()
    }
}

#[cfg(windows)]
mod windows {
    use super::{normalize_process_name, same_process_instance, ProcessInfo};
    use std::ffi::c_void;
    use std::io;
    use std::mem::{size_of, zeroed};

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_NO_MORE_FILES: i32 = 18;

    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage_count: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        thread_count: u32,
        parent_process_id: u32,
        base_priority: i32,
        flags: u32,
        executable_file: [u16; 260],
    }

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ProcessMemoryCounters {
        size: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    struct OwnedHandle(Handle);

    impl OwnedHandle {
        fn open(pid: u32, access: u32) -> io::Result<Self> {
            let handle = unsafe { OpenProcess(access, 0, pid) };
            if handle.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(handle))
            }
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn GetProcessTimes(
            process: Handle,
            creation_time: *mut FileTime,
            exit_time: *mut FileTime,
            kernel_time: *mut FileTime,
            user_time: *mut FileTime,
        ) -> i32;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    #[link(name = "psapi")]
    unsafe extern "system" {
        fn GetProcessMemoryInfo(
            process: Handle,
            counters: *mut ProcessMemoryCounters,
            size: u32,
        ) -> i32;
    }

    pub(super) fn list_processes() -> io::Result<Vec<ProcessInfo>> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = OwnedHandle(snapshot);
        let mut entry: ProcessEntry32W = unsafe { zeroed() };
        entry.size = size_of::<ProcessEntry32W>() as u32;

        if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_FILES) {
                Ok(Vec::new())
            } else {
                Err(error)
            };
        }

        let mut processes = Vec::new();
        loop {
            let end = entry
                .executable_file
                .iter()
                .position(|character| *character == 0)
                .unwrap_or(entry.executable_file.len());
            let name = String::from_utf16_lossy(&entry.executable_file[..end]);
            processes.push(ProcessInfo {
                pid: entry.process_id,
                name: normalize_process_name(&name),
                memory_bytes: working_set_size(entry.process_id),
                creation_time: creation_time(entry.process_id),
            });

            if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_NO_MORE_FILES) {
                    return Err(error);
                }
                break;
            }
        }

        processes.sort_by(|left, right| {
            right
                .memory_bytes
                .cmp(&left.memory_bytes)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.pid.cmp(&right.pid))
        });
        Ok(processes)
    }

    pub(super) fn terminate_process(process: &ProcessInfo) -> io::Result<()> {
        let handle = OwnedHandle::open(
            process.pid,
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
        )?;
        let current = ProcessInfo {
            pid: process.pid,
            name: process.name.clone(),
            memory_bytes: None,
            creation_time: process_creation_time(handle.0),
        };
        if !same_process_instance(process, &current) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Le processus sélectionné a changé ou a été redémarré depuis l’actualisation.",
            ));
        }

        if unsafe { TerminateProcess(handle.0, 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn creation_time(pid: u32) -> Option<u64> {
        let handle = OwnedHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        process_creation_time(handle.0)
    }

    fn process_creation_time(handle: Handle) -> Option<u64> {
        let mut creation = FileTime { low: 0, high: 0 };
        let mut exit = FileTime { low: 0, high: 0 };
        let mut kernel = FileTime { low: 0, high: 0 };
        let mut user = FileTime { low: 0, high: 0 };
        let succeeded =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        (succeeded != 0).then_some((u64::from(creation.high) << 32) | u64::from(creation.low))
    }

    fn working_set_size(pid: u32) -> Option<u64> {
        let handle = OwnedHandle::open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ).ok()?;
        let mut counters: ProcessMemoryCounters = unsafe { zeroed() };
        counters.size = size_of::<ProcessMemoryCounters>() as u32;
        let succeeded = unsafe { GetProcessMemoryInfo(handle.0, &mut counters, counters.size) };
        (succeeded != 0).then_some(counters.working_set_size as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, name: &str, creation_time: Option<u64>) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_owned(),
            memory_bytes: Some(0),
            creation_time,
        }
    }

    #[test]
    fn protects_system_and_unverifiable_processes_from_termination() {
        for (pid, name) in [
            (0, "Idle"),
            (4, "System"),
            (std::process::id(), "app"),
            (200, "svchost"),
            (201, "LSASS"),
        ] {
            assert!(!is_terminable(&process(pid, name, Some(1))));
        }
        assert!(is_terminable(&process(202, "notepad", Some(1))));
        assert!(!is_terminable(&process(203, "notepad", None)));
    }

    #[test]
    fn detects_process_restarts_even_when_pid_and_name_are_reused() {
        let selected = process(202, "notepad", Some(10));
        let restarted = process(202, "notepad", Some(11));

        assert!(!same_process_instance(&selected, &restarted));
        assert!(same_process_instance(&selected, &selected));
    }

    #[test]
    fn normalizes_executable_names_for_system_process_protection() {
        assert_eq!(normalize_process_name("svchost.exe"), "svchost");
        assert_eq!(normalize_process_name("notepad.EXE"), "notepad");
        assert_eq!(normalize_process_name("notepad"), "notepad");
    }
}
