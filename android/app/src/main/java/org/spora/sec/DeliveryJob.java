package org.spora.sec;

import android.app.*;
import android.app.job.*;
import android.content.*;
import android.os.*;
import org.json.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

public final class DeliveryJob extends JobService {
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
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
        if (scheduler.getPendingJob(73) == null)
            scheduler.schedule(new JobInfo.Builder(73,new ComponentName(c,DeliveryJob.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
                .setPeriodic(15 * 60 * 1000L).build());
    }
    @Override public boolean onStartJob(JobParameters p) {
        IO.execute(() -> {
            boolean stop = false;
            android.content.SharedPreferences prefs=getSharedPreferences("delivery",MODE_PRIVATE);
            try {
                JSONArray rows=Engine.call(this, Engine.command("sync")).getJSONArray("messages");
                String last="";
                for(int i=0;i<rows.length();i++) {
                    JSONObject row=rows.getJSONObject(i);
                    if(!row.getBoolean("outgoing")) last=row.getString("id");
                }
                prefs.edit().remove("failures").apply();
                if(!last.isEmpty() && !last.equals(prefs.getString("latest",""))) {
                    NotificationManager n=getSystemService(NotificationManager.class);
                    n.createNotificationChannel(new NotificationChannel("messages","РЎРѕРѕР±С‰РµРЅРёСЏ",NotificationManager.IMPORTANCE_DEFAULT));
                    if(n.areNotificationsEnabled()) {
                        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,ChatActivity.class),PendingIntent.FLAG_IMMUTABLE);
                        n.notify(73,new Notification.Builder(this,"messages").setSmallIcon(android.R.drawable.sym_action_chat)
                            .setContentTitle("Spora").setContentText("Р’ РїРµСЂРµРїРёСЃРєРµ РµСЃС‚СЊ СЃРѕРѕР±С‰РµРЅРёРµ").setContentIntent(open)
                            .setVisibility(Notification.VISIBILITY_PRIVATE).setAutoCancel(true).build());
                    }
                    prefs.edit().putString("latest",last).apply();
                }
            } catch(Exception e) {
                int failures=prefs.getInt("failures",0)+1;
                prefs.edit().putInt("failures",failures).apply();
                stop=failures>=3;
            }
            final boolean cancel=stop;
            new Handler(Looper.getMainLooper()).post(() -> {jobFinished(p,false);if(cancel)getSystemService(JobScheduler.class).cancel(73);});
        });
        return true;
    }
    @Override public boolean onStopJob(JobParameters p) { return true; }
}
