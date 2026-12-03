use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JString},
    sys::jstring,
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};
use zeroize::Zeroizing;

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_spora_sec_Engine_nativeCall(
    mut env: JNIEnv,
    _class: JClass,
    root: JString,
    raw: JByteArray,
    command: JString,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<_> {
        let dir: String = env.get_string(&root)?.into();
        let data = Zeroizing::new(env.convert_byte_array(raw)?);
        anyhow::ensure!(data.len() == 32, "invalid profile key");
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&data);
        let input: String = env.get_string(&command)?.into();
        let output = crate::mobile::execute(Path::new(&dir), key, serde_json::from_str(&input)?)?;
        Ok(env.new_string(serde_json::to_string(&output)?)?.into_raw())
    }));
    match result {
        Ok(Ok(value)) => value,
        error => {
            let message = match error {
                Ok(Err(err)) => match err.to_string().as_str() {
                    "peer fingerprint mismatch" | "invalid peer fingerprint" => "PEER_FINGERPRINT",
                    "setup belongs to another device" | "activation belongs to another device" => {
                        "WRONG_DEVICE"
                    }
                    "contact already connected" => "ALREADY_CONNECTED",
                    "another ticket is already active" | "another setup is already bound" => {
                        "TICKET_BOUND"
                    }
                    "invalid pilot ticket" | "wrong pilot relays" => "INVALID_TICKET",
                    "wrong conversation" => "WRONG_CONVERSATION",
                    "open your activation link first" => "ACTIVATE_FIRST",
                    "invitation expired" => "INVITE_EXPIRED",
                    "access pool empty" => "ACCESS_POOL_EMPTY",
                    "connect all group contacts first" => "GROUP_CONTACTS",
                    "access code required" | "receiving queues required" => "ACCESS_REQUIRED",
                    "invalid access code" | "another access code is already bound" => {
                        "INVALID_ACCESS"
                    }
                    _ => "CLIENT_ERROR",
                }
                .to_owned(),
                _ => "native client failed".into(),
            };
            if !matches!(env.exception_check(), Ok(true)) {
                let _ = env.throw_new("java/lang/IllegalStateException", message);
            }
            std::ptr::null_mut()
        }
    }
}
