package org.spora.sec;

import android.app.*;
import android.app.job.*;
import android.content.*;
import android.net.ConnectivityManager;
import android.os.*;
import org.json.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

public final class DeliveryJob extends JobService {
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private static final int PERIODIC = 73, AFTER_CLOSE = 74;
    static boolean paused(Context c) {
        return c.getSharedPreferences("delivery", MODE_PRIVATE).getInt("failures",0)>=3;
    }
    static void resume(Context c) {
        c.getSharedPreferences("delivery", MODE_PRIVATE).edit().remove("failures").apply();
        schedule(c);
    }
    static void schedule(Context c) {
        if(paused(c)) return;
        JobScheduler scheduler = c.getSystemService(JobScheduler.class);
        if (scheduler.getPendingJob(PERIODIC) == null)
            scheduler.schedule(new JobInfo.Builder(PERIODIC,new ComponentName(c,DeliveryJob.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
                .setPeriodic(15 * 60 * 1000L).build());
    }
    static void scheduleAfterClose(Context c) {
        if (paused(c)) return;
        JobScheduler scheduler = c.getSystemService(JobScheduler.class);
        if (scheduler.getPendingJob(AFTER_CLOSE) == null)
            scheduler.schedule(new JobInfo.Builder(AFTER_CLOSE, new ComponentName(c, DeliveryJob.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setMinimumLatency(5_000).setOverrideDeadline(30_000).build());
    }
    @Override public boolean onStartJob(JobParameters p) {
        if (getSystemService(ConnectivityManager.class).getActiveNetwork() == null) return false;
        IO.execute(() -> {
            boolean stop = false;
            android.content.SharedPreferences prefs=getSharedPreferences("delivery",MODE_PRIVATE);
            try {
                if (!MessageNotifications.initialized(this))
                    MessageNotifications.baseline(this, Engine.call(this, Engine.command("chats")));
                JSONObject result = Engine.call(this, Engine.command("sync"));
                prefs.edit().remove("failures").apply();
                MessageNotifications.arrived(this, result);
            } catch(Exception e) {
                int failures=prefs.getInt("failures",0)+1;
                prefs.edit().putInt("failures",failures).apply();
                stop=failures>=3;
            }
            final boolean cancel=stop;
            new Handler(Looper.getMainLooper()).post(() -> {
                jobFinished(p, false);
                if (cancel) {
                    JobScheduler scheduler = getSystemService(JobScheduler.class);
                    scheduler.cancel(PERIODIC);
                    scheduler.cancel(AFTER_CLOSE);
                }
            });
        });
        return true;
    }
    @Override public boolean onStopJob(JobParameters p) { return true; }
}
