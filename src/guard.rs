//! Dynamic WFP session held by Zap across Xray exits and reconnects.
use std::{
    io,
    os::windows::ffi::OsStrExt,
    ptr::{null, null_mut},
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

pub struct Guard(isize);
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0 as _);
        }
    }
}

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
fn conditions(luid: &mut u64, app: *mut FWP_BYTE_BLOB) -> [FWPM_FILTER_CONDITION0; 3] {
    let condition = |key, op, kind, value| FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: op,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    };
    [
        condition(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_MATCH_NOT_EQUAL,
            FWP_UINT64,
            FWP_CONDITION_VALUE0_0 { uint64: luid },
        ),
        condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_NOT_EQUAL,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: app },
        ),
        condition(
            FWPM_CONDITION_FLAGS,
            FWP_MATCH_FLAGS_NONE_SET,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        ),
    ]
}

pub fn protect() -> io::Result<Guard> {
    let adapter = crate::system::adapter()
        .filter(|a| a.Type == 53)
        .ok_or_else(|| io::Error::other("Zap TUN"))?;
    let mut luid = unsafe { adapter.InterfaceLuid.Value };
    let path: Vec<_> = std::env::current_exe()?
        .with_file_name("xray.exe")
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut engine = null_mut();
    let session = FWPM_SESSION0 {
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        txnWaitTimeoutInMSec: 2000,
        ..Default::default()
    };
    unsafe {
        check(FwpmEngineOpen0(
            null(),
            windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT,
            null(),
            &session,
            &mut engine,
        ))?;
        let guard = Guard(engine as isize);
        check(FwpmTransactionBegin0(engine, 0))?;
        let mut app = null_mut();
        check(FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app))?;
        let mut conditions = conditions(&mut luid, app);
        let result = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ]
        .into_iter()
        .try_for_each(|layer| {
            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: windows_sys::core::w!("Zap Kill Switch").cast_mut(),
                    description: null_mut(),
                },
                layerKey: layer,
                subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            };
            check(FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()))
        });
        FwpmFreeMemory0((&mut app as *mut *mut FWP_BYTE_BLOB).cast());
        result?;
        check(FwpmTransactionCommit0(engine))?;
        Ok(guard)
    }
}

#[test]
fn filter_exceptions() {
    let mut luid = 42;
    let c = conditions(&mut luid, null_mut());
    assert_eq!(c[0].matchType, FWP_MATCH_NOT_EQUAL);
    assert_eq!(unsafe { *c[0].conditionValue.Anonymous.uint64 }, 42);
    assert_eq!(c[1].matchType, FWP_MATCH_NOT_EQUAL);
    assert_eq!(c[2].matchType, FWP_MATCH_FLAGS_NONE_SET);
    assert_eq!(
        unsafe { c[2].conditionValue.Anonymous.uint32 },
        FWP_CONDITION_FLAG_IS_LOOPBACK
    );
}
