// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#![allow(unsafe_code)] // Windows COM/loader boundary; callers use read().

use std::{collections::BTreeSet, ffi::c_void, fmt::Write, path::Path};

use microsoft_dia::{DiaSource, IDiaDataSource, IDiaSession, SymTagFunction, SymTagPublicSymbol};
use windows::{
    Win32::{
        Foundation::{FreeLibrary, HMODULE, S_FALSE},
        System::{
            Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize, IClassFactory},
            LibraryLoader::{
                GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
                LoadLibraryExW,
            },
        },
    },
    core::{Error, GUID, HRESULT, HSTRING, Interface, PCWSTR, Result, s},
};

struct Apartment;

impl Apartment {
    fn enter() -> Result<Self> {
        // SAFETY: The guard balances initialization on this same thread, including S_FALSE.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: Constructed only after successful CoInitializeEx.
        unsafe { CoUninitialize() };
    }
}

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: The handle comes from LoadLibraryExW; COM objects are dropped first.
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

pub fn read(dll: &Path, pdb: &Path) -> std::result::Result<String, String> {
    let dll = std::path::absolute(dll).map_err(|e| e.to_string())?;
    let pdb = std::path::absolute(pdb).map_err(|e| e.to_string())?;
    if !dll.is_file() {
        return Err(format!(
            "Microsoft DIA runtime not found: {}. Extract the complete release ZIP.",
            dll.display()
        ));
    }
    let dll_name = HSTRING::from(dll.as_os_str());
    let pdb_name = HSTRING::from(pdb.as_os_str());
    read_symbols(&dll_name, &pdb_name).map_err(|e| format!("DIA reading {}: {e}", pdb.display()))
}

fn read_symbols(dll: &HSTRING, pdb: &HSTRING) -> Result<String> {
    type Factory = unsafe extern "system" fn(*const GUID, *const GUID, *mut *mut c_void) -> HRESULT;

    // Drop the apartment before unloading DIA so COM cleanup can still use the DLL.
    // SAFETY: Both paths are owned wide strings and the DLL path is absolute. Its
    // COM export uses the standard DllGetClassObject ABI. All COM interfaces
    // are local to the apartment and out-parameters are valid for each call.
    unsafe {
        let library = Library(LoadLibraryExW(
            dll,
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )?);
        let _apartment = Apartment::enter()?;
        let export =
            GetProcAddress(library.0, s!("DllGetClassObject")).ok_or_else(Error::from_win32)?;
        let get_class: Factory = std::mem::transmute(export);
        let mut factory = std::ptr::null_mut();
        get_class(&DiaSource, &IClassFactory::IID, &mut factory).ok()?;
        if factory.is_null() {
            return Err(Error::from_hresult(HRESULT(0x80004003_u32 as i32)));
        }
        let factory = IClassFactory::from_raw(factory);
        let source: IDiaDataSource = factory.CreateInstance(None)?;
        source.loadDataFromPdb(pdb)?;
        let session = source.openSession()?;
        let global = session.globalScope()?;
        let guid = global.guid()?;
        let age = global.age()?;
        let mut entries = BTreeSet::new();
        for tag in [SymTagFunction, SymTagPublicSymbol] {
            let symbols = global.findChildren(tag, PCWSTR::null(), 0)?;
            loop {
                let mut slot = [None];
                let mut fetched = 0;
                let status = symbols.Next(&mut slot, &mut fetched);
                if status == S_FALSE {
                    break;
                }
                status.ok()?;
                let [Some(symbol)] = slot else { break };
                if tag == SymTagPublicSymbol && !symbol.function().is_ok_and(|v| v.as_bool()) {
                    continue;
                }
                if let Ok(rva) = symbol.relativeVirtualAddress() {
                    if rva != 0 {
                        entries.insert(rva);
                    }
                }
            }
        }

        let mut table = String::from("RSDS\t");
        for byte in guid
            .data1
            .to_le_bytes()
            .into_iter()
            .chain(guid.data2.to_le_bytes())
            .chain(guid.data3.to_le_bytes())
            .chain(guid.data4)
            .chain(age.to_le_bytes())
        {
            let _ = write!(table, "{byte:02x}");
        }
        table.push('\n');
        for rva in entries {
            let _ = write!(table, "{rva:x}");
            if let Some(path) = source_at(&session, rva) {
                let _ = write!(table, "\t{path}");
            }
            table.push('\n');
        }
        Ok(table)
    }
}

unsafe fn source_at(session: &IDiaSession, rva: u32) -> Option<String> {
    // SAFETY: Session is live in the calling COM apartment; Next receives one slot.
    unsafe {
        let lines = session.findLinesByRVA(rva, 1).ok()?;
        let mut path = None;
        loop {
            let mut line = None;
            let mut fetched = 0;
            if lines.Next(1, &mut line, &mut fetched).is_err() || fetched != 1 {
                break;
            }
            if let Some(name) = line
                .and_then(|line| line.sourceFile().ok())
                .and_then(|file| file.fileName().ok())
                .and_then(|name| String::from_utf16(&name).ok())
                .filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
            {
                if path.as_ref().is_some_and(|previous| *previous != name) {
                    return None;
                }
                path = Some(name);
            }
        }
        path
    }
}
