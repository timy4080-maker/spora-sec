package org.spora.sec;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class Engine {
    static { System.loadLibrary("spora_sec"); }
    private static final String ALIAS = "spora.profile.v1";
    private static final byte[] DOMAIN = ALIAS.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static native String nativeCall(String root, byte[] key, String command);

    private static byte[] profileKey(File root) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        AtomicFile wrapped = new AtomicFile(new File(root, "profile.key"));
        byte[] box = null;
        try { box = wrapped.readFully(); }
        catch (java.io.FileNotFoundException missing) {
            if (wrapped.getBaseFile().exists()) throw missing;
        }
        boolean exists = box != null;
        if (!exists && new File(root, "profile").exists())
            throw new IllegalStateException("Отсутствует ключ существующего профиля");
        if (!store.containsAlias(ALIAS)) {
            if (exists) throw new IllegalStateException("Android Keystore не содержит ключ этого профиля");
            KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            gen.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build());
            gen.generateKey();
        }
        SecretKey wrap = (SecretKey) store.getKey(ALIAS, null);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        if (exists) {
            if (box.length != 60) throw new IllegalStateException("Повреждён файл ключа");
            cipher.init(Cipher.DECRYPT_MODE, wrap, new GCMParameterSpec(128, box, 0, 12));
            cipher.updateAAD(DOMAIN);
            return cipher.doFinal(box, 12, box.length - 12);
        }
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        try {
            cipher.init(Cipher.ENCRYPT_MODE, wrap);
            cipher.updateAAD(DOMAIN);
            byte[] sealed = cipher.doFinal(key);
            FileOutputStream stream = wrapped.startWrite();
            try {
                stream.write(cipher.getIV());
                stream.write(sealed);
                wrapped.finishWrite(stream);
            } catch (Exception e) {
                wrapped.failWrite(stream);
                throw e;
            }
            return key;
        } catch (Exception e) {
            Arrays.fill(key, (byte)0);
            throw e;
        }
    }

    static synchronized JSONObject call(Context context, JSONObject command) throws Exception {
        File root = context.getNoBackupFilesDir();
        byte[] key = profileKey(root);
        try {
            String result = nativeCall(root.getAbsolutePath(), key, command.toString());
            if (result == null) throw new IllegalStateException("JNI_ERROR");
            return new JSONObject(result);
        } catch (IllegalStateException failure) {
            String code = String.valueOf(failure.getMessage());
            String message;
            switch (code) {
                case "PEER_FINGERPRINT": message = "Проверьте отпечаток собеседника"; break;
                case "WRONG_DEVICE": message = "Ссылка предназначена для другого устройства"; break;
                case "ALREADY_CONNECTED": message = "Собеседник уже подключён"; break;
                case "TICKET_BOUND": message = "К профилю уже привязана другая ссылка"; break;
                case "INVALID_TICKET": message = "Неверная ссылка участия"; break;
                case "WRONG_CONVERSATION": message = "Приглашение относится к другой переписке"; break;
                case "ACTIVATE_FIRST": message = "Сначала откройте свою ссылку участия"; break;
                case "INVITE_EXPIRED": message = "Приглашение просрочено. Попросите оператора выдать новые ссылки"; break;
                case "GROUP_CONTACTS": message = "Сначала добавьте всех участников группы в контакты"; break;
                case "ACCESS_REQUIRED": message = "Для первого подключения нужна ссылка с кодом доступа"; break;
                case "INVALID_ACCESS": message = "Этот код доступа нельзя использовать для текущего подключения"; break;
                case "ACCESS_POOL_EMPTY": message = "На телефоне нет свободных кодов доступа. Откройте ссылку с набором кодов"; break;
                default: message = "Проверьте профиль и подключение"; code = "CLIENT_ERROR";
            }
            throw new IllegalStateException(message + " (" + code + ")");
        } finally {
            Arrays.fill(key, (byte)0);
        }
    }

    static JSONObject command(String operation) throws Exception {
        return new JSONObject().put("op", operation);
    }
}
