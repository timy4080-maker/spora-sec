package org.spora.sec;

import android.util.Base64;
import org.json.JSONObject;
import java.io.*;
import java.util.zip.*;
import java.nio.charset.StandardCharsets;

final class PilotLinks {
    private static final String PREFIX = "spora://pilot/v1#";
    static String encode(JSONObject packet) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(bytes)) {
            gzip.write(packet.toString().getBytes(StandardCharsets.UTF_8));
        }
        return PREFIX + Base64.encodeToString(bytes.toByteArray(), Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }
    static JSONObject decode(String text) throws Exception {
        if (!text.startsWith(PREFIX) || text.length() > 90000) throw new IOException("Неверная ссылка Spora");
        byte[] zip = Base64.decode(text.substring(PREFIX.length()), Base64.URL_SAFE);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(zip))) {
            byte[] buf = new byte[4096]; int n;
            while ((n = in.read(buf)) != -1) {
                if (bytes.size()+n > 131072) throw new IOException("Слишком большое приглашение");
                bytes.write(buf,0,n);
            }
        }
        return new JSONObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
    }
}
