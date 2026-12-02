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
                    "peer fingerprint mismatch" => "peer fingerprint mismatch",
                    "setup belongs to another device" => "setup belongs to another device",
                    _ => "Не удалось выполнить операцию Spora. Проверьте профиль и подключение.",
                }
                .to_owned(),
                _ => "native client failed".into(),
            };
            if matches!(env.exception_check(), Ok(false)) {
                let _ = env.throw_new("java/lang/IllegalStateException", message);
            }
            std::ptr::null_mut()
        }
    }
}
