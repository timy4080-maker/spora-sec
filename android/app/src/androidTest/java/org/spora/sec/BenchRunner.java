package org.spora.sec;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import org.json.JSONObject;

/** Companion test APK. Commands and results stay in the target debug app's private cache. */
public final class BenchRunner extends Instrumentation {
    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }
    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            Context target = getTargetContext();
            File cache = target.getCacheDir();
            File input = new File(cache,"bench-command.json");
            String json = new String(Files.readAllBytes(input.toPath()), StandardCharsets.UTF_8);
            Files.delete(input.toPath());
            JSONObject output = Engine.call(target, new JSONObject(json));
            Files.write(new File(cache,"bench-result.json").toPath(),
                output.toString().getBytes(StandardCharsets.UTF_8));
            finish(Activity.RESULT_OK, result);
        } catch (Exception e) {
            result.putString("failure", e.toString());
            finish(Activity.RESULT_CANCELED, result);
        }
    }
}
