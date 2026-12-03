package org.spora.sec;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.media.AudioAttributes;
import android.provider.Settings;

import org.json.JSONObject;

final class MessageNotifications {
    private static final String CHANNEL = "messages";
    private static final int ID = 73;
    private static final String REVISION = "notification_revision";

    private MessageNotifications() {}

    private static NotificationManager channel(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Сообщения", NotificationManager.IMPORTANCE_DEFAULT);
        channel.setDescription("Уведомления о новых сообщениях Spora");
        channel.setSound(Settings.System.DEFAULT_NOTIFICATION_URI, new AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_NOTIFICATION).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build());
        manager.createNotificationChannel(channel);
        return manager;
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences("delivery", Context.MODE_PRIVATE);
    }

    static boolean initialized(Context context) { return prefs(context).contains(REVISION); }

    static synchronized void baseline(Context context, JSONObject snapshot) {
        if (initialized(context)) return;
        prefs(context).edit().putString("latest", latest(snapshot)).putLong(REVISION, snapshot.optLong("revision", 0)).apply();
    }

    static synchronized void arrived(Context context, JSONObject snapshot) {
        SharedPreferences prefs = prefs(context);
        long revision = snapshot.optLong("revision", -1);
        if (revision <= prefs.getLong(REVISION, -1)) return;
        String latest = latest(snapshot);
        boolean changed = !latest.isEmpty() && !latest.equals(prefs.getString("latest", ""));
        prefs.edit().putString("latest", latest).putLong(REVISION, revision).apply();
        if (!changed) return;
        NotificationManager manager = channel(context);
        if (!manager.areNotificationsEnabled()) return;
        PendingIntent open = PendingIntent.getActivity(context, 0, new Intent(context, ChatActivity.class), PendingIntent.FLAG_IMMUTABLE);
        manager.notify(ID, new Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.sym_action_chat).setContentTitle("Spora")
            .setContentText("Пришло новое сообщение").setCategory(Notification.CATEGORY_MESSAGE)
            .setVisibility(Notification.VISIBILITY_SECRET).setAutoCancel(true).setContentIntent(open).build());
    }

    private static String latest(JSONObject snapshot) {
        return snapshot.isNull("latest_incoming") ? "" : snapshot.optString("latest_incoming", "");
    }

    static Intent settings(Context context) {
        NotificationManager manager = channel(context);
        if (!manager.areNotificationsEnabled()) {
            return new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.getPackageName());
        }
        return new Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.getPackageName())
            .putExtra(Settings.EXTRA_CHANNEL_ID, CHANNEL);
    }
}
