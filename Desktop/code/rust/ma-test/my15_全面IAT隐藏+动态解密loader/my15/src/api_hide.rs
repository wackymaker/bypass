#![allow(non_snake_case)]
#![allow(dead_code)]

use ntapi::ntpebteb::PEB;
use ntapi::{ntldr::LDR_DATA_TABLE_ENTRY, ntpsapi::PEB_LDR_DATA};
use winapi::shared::minwindef::{FARPROC, HMODULE};
use winapi::shared::ntdef::{LIST_ENTRY, NTSTATUS, UNICODE_STRING};
use winapi::um::winnt::{
    IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_EXPORT_DIRECTORY, IMAGE_NT_HEADERS64,
    IMAGE_NT_SIGNATURE,
};
use winapi::shared::windef::HWND;

use std::ffi::CStr;
use std::ptr::null_mut;
use std::mem;

use crate::consts;
use crate::NTDLL_HASH;
use crate::LDRLOADDLL_HASH;
// =======================
// Hash 参数
// =======================
const SEED: u32 = 5;
const KEY: u32 = consts::COMPILETIME_SEED;

// =======================
// ⭐ PEB 获取宏（可放模块）
// =======================
#[macro_export]
macro_rules! get_peb {
    () => {{
        unsafe {
            let peb: usize;
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));

            #[cfg(target_arch = "x86")]
            core::arch::asm!("mov {}, fs:[0x30]", out(reg) peb, options(nostack, preserves_flags));

            peb as *const ntapi::ntpebteb::PEB
        }
    }};
}

// =======================
// Hash
// =======================
pub const fn const_hash(s: &str) -> u32 {
    let bytes = s.as_bytes();
    let mut hash = KEY;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i].to_ascii_uppercase() as u32;
        hash = ((hash << SEED).wrapping_add(hash)).wrapping_add(c);
        i += 1;
    }
    hash
}

fn runtime_hash_bytes(ptr: *const u8, len: usize) -> u32 {
    let mut hash = KEY;
    for i in 0..len {
        unsafe {
            let c = *ptr.add(i);
            hash = ((hash << SEED).wrapping_add(hash))
                .wrapping_add(c.to_ascii_uppercase() as u32);
        }
    }
    hash
}

// =======================
// PEB 枚举模块
// =======================
pub fn get_module_handle_h(hash: u32) -> HMODULE {
    unsafe {
        let peb = get_peb!();
        if peb.is_null() {
            return null_mut();
        }

        let ldr = (*peb).Ldr as *mut PEB_LDR_DATA;
        if ldr.is_null() {
            return null_mut();
        }

        let list = &(*ldr).InLoadOrderModuleList as *const LIST_ENTRY;
        let mut cur = (*ldr).InLoadOrderModuleList.Flink;

        while cur != list as *mut _ {
            let ent = cur as *mut LDR_DATA_TABLE_ENTRY;
            let base = (*ent).BaseDllName;

            if !base.Buffer.is_null() {
                let len = base.Length as usize / 2;
                let w = std::slice::from_raw_parts(base.Buffer, len);

                let mut buf = [0u8; 260];
                let mut i = 0;
                for &c in w {
                    if c <= 0x7F {
                        buf[i] = c as u8;
                        i += 1;
                    }
                }

                if runtime_hash_bytes(buf.as_ptr(), i) == hash {
                    return (*ent).DllBase as HMODULE;
                }
            }
            cur = (*cur).Flink;
        }
        null_mut()
    }
}

// =======================
// 手动 GetProcAddress
// =======================
pub fn get_proc_address_h(h: HMODULE, hash: u32) -> Option<FARPROC> {
    unsafe {
        let base = h as *const u8;
        let dos = base as *const IMAGE_DOS_HEADER;
        if (*dos).e_magic != IMAGE_DOS_SIGNATURE as u16 {
            return None;
        }

        let nt = base.add((*dos).e_lfanew as usize) as *const IMAGE_NT_HEADERS64;
        let exp = base.add(
            (*nt).OptionalHeader.DataDirectory[0].VirtualAddress as usize,
        ) as *const IMAGE_EXPORT_DIRECTORY;

        let names = base.add((*exp).AddressOfNames as usize) as *const u32;
        let funcs = base.add((*exp).AddressOfFunctions as usize) as *const u32;
        let ords  = base.add((*exp).AddressOfNameOrdinals as usize) as *const u16;

        for i in 0..(*exp).NumberOfNames {
            let ptr = base.add(*names.add(i as usize) as usize) as *const i8;
            let s = CStr::from_ptr(ptr).to_str().ok()?;
            let up = s.to_ascii_uppercase();
            if runtime_hash_bytes(up.as_ptr(), up.len()) == hash {
                let ord = *ords.add(i as usize) as usize;
                return Some(base.add(*funcs.add(ord) as usize) as FARPROC);
            }
        }
        None
    }
}

// =======================
// LdrLoadDll
// =======================
type LdrLoadDllFn = unsafe extern "system" fn(
    *const u16,
    u32,
    *const UNICODE_STRING,
    *mut HMODULE,
) -> NTSTATUS;

pub fn load_module_h(dll_hash: u32, name: &str) {
    unsafe {
        if !get_module_handle_h(dll_hash).is_null() {
            return;
        }

        let ntdll = get_module_handle_h(NTDLL_HASH);
        let ldr: LdrLoadDllFn =
            mem::transmute(get_proc_address_h(ntdll, LDRLOADDLL_HASH).unwrap());

        let mut wide: Vec<u16> = name.encode_utf16().collect();
        let us = UNICODE_STRING {
            Length: (wide.len() * 2) as u16,
            MaximumLength: (wide.len() * 2) as u16,
            Buffer: wide.as_mut_ptr(),
        };

        let mut h = null_mut();
        let _ = ldr(null_mut(), 0, &us, &mut h);
    }
}


// =======================
// UTF16 工具
// =======================
pub fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
