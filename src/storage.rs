use anyhow::{Context, Result};
use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};

fn path() -> Result<PathBuf> {
    let dir = env::var_os("LOCALAPPDATA").context("LOCALAPPDATA недоступен")?;
    Ok(PathBuf::from(dir).join("Zap").join("profile.bin"))
}

fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    crypt(data, protect, CRYPTPROTECT_UI_FORBIDDEN)
}

pub fn machine(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::CRYPTPROTECT_LOCAL_MACHINE;
    crypt(
        data,
        protect,
        CRYPTPROTECT_UI_FORBIDDEN
            | if protect {
                CRYPTPROTECT_LOCAL_MACHINE
            } else {
                0
            },
    )
}

fn crypt(data: &[u8], protect: bool, flags: u32) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into()?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    // Both DPAPI calls read the input and allocate the result with LocalAlloc.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, null(), null(), null(), null(), flags, &mut output)
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                flags,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let bytes = if output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        LocalFree(output.pbData.cast());
        Ok(bytes)
    }
}

pub fn save(data: &[u8]) -> Result<()> {
    let encrypted = dpapi(data, true)?;
    let destination = path()?;
    fs::create_dir_all(destination.parent().unwrap())?;
    let tmp = destination.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = fs::File::create_new(&tmp)?;
    let written = file.write_all(&encrypted).and_then(|_| file.sync_all());
    drop(file);
    if let Err(error) = written.and_then(|_| fs::rename(&tmp, destination)) {
        let _ = fs::remove_file(tmp);
        return Err(error.into());
    }
    Ok(())
}

pub fn load() -> Result<Option<Vec<u8>>> {
    match fs::read(path()?) {
        Ok(bytes) => Ok(Some(dpapi(&bytes, false)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[test]
fn dpapi_round_trip() {
    let input = b"example subscription";
    let encrypted = dpapi(input, true).unwrap();
    assert_ne!(encrypted.as_slice(), input);
    assert_eq!(dpapi(&encrypted, false).unwrap(), input);
    assert!(dpapi(b"broken profile", false).is_err());
}
