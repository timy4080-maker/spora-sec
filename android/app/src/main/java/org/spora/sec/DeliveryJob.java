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
    static void schedule(Context c) {
        JobScheduler scheduler = c.getSystemService(JobScheduler.class);
        if (scheduler.getPendingJob(73) == null)
            scheduler.schedule(new JobInfo.Builder(73,new ComponentName(c,DeliveryJob.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
                .setPeriodic(15 * 60 * 1000L).build());
    }
    @Override public boolean onStartJob(JobParameters p) {
        IO.execute(() -> {
            boolean retry = false;
            try {
                JSONArray rows=Engine.call(this, Engine.command("sync")).getJSONArray("messages");
                String last="";
                for(int i=0;i<rows.length();i++) {
                    JSONObject row=rows.getJSONObject(i);
                    if(!row.getBoolean("outgoing")) last=row.getString("id");
                }
                android.content.SharedPreferences prefs=getSharedPreferences("delivery",MODE_PRIVATE);
                if(!last.isEmpty() && !last.equals(prefs.getString("latest",""))) {
                    NotificationManager n=getSystemService(NotificationManager.class);
                    n.createNotificationChannel(new NotificationChannel("messages","Сообщения",NotificationManager.IMPORTANCE_DEFAULT));
                    if(n.areNotificationsEnabled()) {
                        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,ChatActivity.class),PendingIntent.FLAG_IMMUTABLE);
                        n.notify(73,new Notification.Builder(this,"messages").setSmallIcon(android.R.drawable.sym_action_chat)
                            .setContentTitle("Spora").setContentText("В переписке есть сообщение").setContentIntent(open)
                            .setVisibility(Notification.VISIBILITY_PRIVATE).setAutoCancel(true).build());
                        prefs.edit().putString("latest",last).apply();
                    }
                }
            } catch(Exception e) { retry=true; }
            final boolean again=retry;
            new Handler(Looper.getMainLooper()).post(() -> jobFinished(p,again));
        });
        return true;
    }
    @Override public boolean onStopJob(JobParameters p) { return true; }
}
