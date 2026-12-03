package org.spora.sec;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.Insets;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.ConnectivityManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.view.View;
import android.view.WindowInsets;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import android.widget.*;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class ChatActivity extends Activity {
    private static final int IDENTITY = 1, SETUP = 2, REPLY = 3;
    private static final int INK = ChatView.INK, TEAL = ChatView.TEAL, PAPER = ChatView.PAPER;
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private final Handler timer = new Handler(android.os.Looper.getMainLooper());
    private LinearLayout root;
    private ChatView chatView;
    private LinearLayout chatList;
    private TextView status;
    private OnBackInvokedCallback searchBack;
    private boolean connected, paired, visible, syncing, profileReady, setupBusy;
    private boolean active, offerReady, selfReady, groupChat, replyAvailable;
    private String ownFingerprint, legacyPeer, currentChat, previousList = "";
    private JSONArray conversations = new JSONArray();
    private AlertDialog linkDialog;
    private String sendId, sendText;
    private boolean draftDirty, restoringDraft;
    private int draftRevision;
    private final Runnable persistDraft = this::saveDraft;
    private record DraftState(String chat, String text, int cursor, String request, String requestedText) {}
    private final Runnable poll = new Runnable() {
        public void run() {
            if (visible && paired) sync();
            if (visible) timer.postDelayed(this, 8000);
        }
    };
    interface Work { JSONObject run() throws Exception; }
    interface Result { void accept(JSONObject value) throws Exception; }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        root = column();
        root.setBackgroundColor(PAPER);
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
        setContentView(root);
        getWindow().getDecorView().setSystemUiVisibility(
            View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        root.setOnApplyWindowInsetsListener((v, i) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets safe = i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(safe.left, safe.top, safe.right, safe.bottom);
            } else {
                v.setPadding(i.getSystemWindowInsetLeft(), i.getSystemWindowInsetTop(),
                    i.getSystemWindowInsetRight(), i.getSystemWindowInsetBottom());
            }
            return i;
        });
        status = label("Открываю профиль…", 14);
        status.setPadding(dp(18), dp(12), dp(18), dp(10));
        root.addView(status);
        job(() -> call("identity"), this::showProfile, null);
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        openIncomingLink();
    }

    private void openIncomingLink() {
        if (!profileReady || setupBusy || !visible) return;
        Intent intent = getIntent();
        Uri uri = intent.getData();
        if (uri == null || !Intent.ACTION_VIEW.equals(intent.getAction())) return;
        setIntent(new Intent(Intent.ACTION_MAIN));
        if (linkDialog != null) linkDialog.dismiss();
        openLink(uri.toString());
    }

    @Override protected void onResume() {
        super.onResume(); visible = true; timer.post(poll);
        openIncomingLink();
    }
    @Override protected void onPause() {
        visible = false;
        timer.removeCallbacks(poll);
        timer.removeCallbacks(persistDraft);
        saveDraft();
        super.onPause();
    }

    @Override protected void onStop() {
        if (paired && !isChangingConfigurations()) DeliveryJob.scheduleAfterClose(this);
        super.onStop();
    }

    @Override public Object onRetainNonConfigurationInstance() {
        if (chatView == null) return getLastNonConfigurationInstance();
        EditText draft = chatView.draft();
        return new DraftState(currentChat, draft.getText().toString(), draft.getSelectionStart(), sendId, sendText);
    }

    @android.annotation.SuppressLint("GestureBackNavigation") // Android 8–12 use this fallback.
    @Override public void onBackPressed() {
        if (Build.VERSION.SDK_INT < 33 && chatView != null) { leaveChat(); return; }
        super.onBackPressed();
    }

    private void searchChanged(boolean active) {
        if (Build.VERSION.SDK_INT < 33) return;
        if (active && searchBack == null) {
            searchBack = this::leaveChat;
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, searchBack);
        } else if (!active && searchBack != null) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(searchBack);
            searchBack = null;
        }
    }

    @Override protected void onDestroy() {
        searchChanged(false);
        super.onDestroy();
    }
    private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL); return l;
    }
    private TextView label(String text, int size) {
        TextView t = new TextView(this); t.setText(text); t.setTextColor(INK); t.setTextSize(size);
        t.setPadding(0, dp(4), 0, dp(4)); return t;
    }
    private TextView title(String text) {
        TextView t = label(text, 28); t.setTypeface(Typeface.DEFAULT, Typeface.BOLD); return t;
    }
    private Button button(String text, Runnable click) {
        Button b = new Button(this); b.setText(text); b.setAllCaps(false); b.setTextColor(TEAL);
        b.setOnClickListener(v -> click.run()); return b;
    }
    private Button primary(String text, Runnable click) {
        Button action = button(text, click);
        action.setBackgroundTintList(ColorStateList.valueOf(TEAL));
        action.setTextColor(Color.WHITE);
        return action;
    }
    private JSONObject call(String op) throws Exception {
        return Engine.call(this, Engine.command(op));
    }
    private JSONObject call(String op, String chat) throws Exception {
        return Engine.call(this, Engine.command(op).put("chat", chat));
    }
    private void job(Work work, Result done, Runnable cleanup) {
        IO.execute(() -> {
            try {
                JSONObject result = work.run();
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    try { done.accept(result); }
                    catch (Exception e) { error(e); }
                    finally { if (cleanup != null) cleanup.run(); }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    error(e);
                    if (cleanup != null) cleanup.run();
                });
            }
        });
    }
    private void error(Exception e) {
        String text = "Ошибка · " + e.getMessage();
        if (chatView != null) chatView.setNotice(text, true);
        else {
            status.setText(text);
            status.setTextColor(0xff9a3029);
        }
    }
    private void note(String text) {
        if (chatView != null) chatView.setNotice(text, false);
        else {
            status.setTextColor(TEAL);
            status.setText(text);
        }
    }
    private void showProfile(JSONObject identity) throws Exception {
        ownFingerprint = identity.getString("fingerprint");
        active = identity.getBoolean("active");
        offerReady = identity.getBoolean("offer_ready");
        legacyPeer = identity.optString("legacy_peer", "");
        selfReady = identity.optBoolean("self_ready");
        if (identity.getBoolean("paired")) showConnection(identity.optBoolean("reply_needed"));
        else if (selfReady && !active) listChats();
        else setupScreen();
        profileReady = true;
        openIncomingLink();
    }

    private void showConnection(boolean replyNeeded) {
        connected = true;
        if (replyNeeded && !getPreferences(MODE_PRIVATE).getBoolean("entered_chat", false)) replyScreen();
        else listChats();
    }

    private void setupWork(String progress, Work action, Result done) {
        if (setupBusy) return;
        setupBusy = true;
        note(progress);
        job(action, done, () -> {
            setupBusy = false;
            openIncomingLink();
        });
    }

    private boolean pilot() { return getPackageName().endsWith(".pilot"); }

    private LinearLayout setupPanel() {
        root.removeAllViews();
        ScrollView panel = new ScrollView(this);
        panel.setFillViewport(true);
        LinearLayout form = column();
        form.setPadding(dp(18), dp(12), dp(18), dp(10));
        panel.addView(form);
        root.addView(panel, new LinearLayout.LayoutParams(-1, -1));
        return form;
    }

    private void setupScreen() {
        LinearLayout form = setupPanel();
        if (!active) {
            form.addView(title("Подключиться к пилоту"));
            form.addView(label("Поделитесь отпечатком телефона с человеком, который вас приглашает. Откройте его ссылку в Spora.", 16));
            form.addView(primary("Поделиться отпечатком", () -> share(ownFingerprint)));
            form.addView(button("Вставить ссылку", this::paste));
        } else if (offerReady) {
            form.addView(title("Приглашение готово"));
            form.addView(label("Отправьте приглашение собеседнику. Когда он пришлёт ответную ссылку, откройте её здесь.", 16));
            form.addView(primary("Поделиться приглашением", this::shareOffer));
            form.addView(button("Вставить ответную ссылку", this::paste));
        } else {
            form.addView(title("Подключить собеседника"));
            form.addView(label("Если приглашение уже пришло, откройте его. Чтобы пригласить первым, сверьте отпечаток собеседника и создайте ссылку.", 16));
            form.addView(primary("Создать приглашение", () -> fingerprint(null)));
            form.addView(button("Вставить приглашение", this::paste));
        }
        status = label("", 14); form.addView(status);
        form.addView(label("Отпечаток этого телефона", 14));
        TextView fp = label(ownFingerprint, 15); fp.setTypeface(Typeface.MONOSPACE);
        fp.setTextIsSelectable(true); form.addView(fp);
        if (active) form.addView(button("Поделиться отпечатком", () -> share(ownFingerprint)));
        if (!pilot()) {
            form.addView(button("Сохранить идентификатор", () -> picker(IDENTITY)));
            form.addView(button("Открыть файл подключения", () -> picker(SETUP)));
        }
    }

    private void shareOffer() {
        setupWork("Открываю приглашение…", () -> call("offer-link"), result -> {
            note("");
            share(PilotLinks.encode(result));
        });
    }

    private void replyScreen() {
        LinearLayout form = setupPanel();
        form.addView(title("Отправить ответ"));
        form.addView(label("Передайте ответную ссылку тому, кто пригласил вас. Когда собеседник её откроет, оба телефона смогут обмениваться сообщениями.", 16));
        form.addView(primary("Поделиться ответом", () -> setupWork("Открываю ответ…", () -> call("contact-link"), result -> {
            note("");
            share(PilotLinks.encode(result));
        })));
        form.addView(button("Перейти в чат", () -> {
            getPreferences(MODE_PRIVATE).edit().putBoolean("entered_chat", true).apply();
            listChats();
        }));
        status = label("", 14); form.addView(status);
    }
    private void share(String value) {
        Intent send=new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,value);
        startActivity(Intent.createChooser(send,"Передать лично"));
    }
    private void paste() {
        if (setupBusy) return;
        EditText link = new EditText(this);
        link.setHint("spora://pilot/v1#…");
        link.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        linkDialog = new AlertDialog.Builder(this).setTitle("Открыть ссылку Spora").setView(link)
            .setNegativeButton("Отмена",null).setPositiveButton("Открыть",(d,w)->{
                openLink(link.getText().toString().trim());
            }).show();
    }
    private void openLink(String text) {
        JSONObject packet;
        try {
            packet = PilotLinks.decode(text);
        } catch (Exception malformed) {
            error(new IllegalArgumentException("Проверьте, что ссылка Spora скопирована целиком"));
            return;
        }
        try {
            String format = packet.optString("format");
            if (connected && !format.equals("spora-peer-2") && !format.equals("spora-group-1") && !format.equals("spora-access-2")
                    && !format.equals("spora-access-pool-2")) {
                linkDialog = new AlertDialog.Builder(this).setMessage("На этом телефоне уже подключён собеседник.")
                    .setPositiveButton("Понятно", null).show();
                return;
            }
            switch (format) {
                case "spora-access-pool-2":
                    linkDialog = new AlertDialog.Builder(this).setTitle("Добавить коды доступа?")
                        .setMessage("Spora сохранит коды на этом телефоне и добавит один код в приглашение для нового участника.")
                        .setNegativeButton("Отмена", null).setPositiveButton("Добавить", (d, w) ->
                            setupWork("Сохраняю коды…", () -> Engine.call(this, Engine.command("access-pool").put("packet", packet)),
                                result -> note("Доступно кодов: " + result.optInt("available")))).show();
                    break;
                case "spora-peer-2":
                    contactInvite(packet);
                    break;
                case "spora-access-2":
                    linkDialog = new AlertDialog.Builder(this).setTitle("Подключить этот телефон?")
                        .setMessage("Spora создаст входящие очереди на двух Relay стенда.")
                        .setNegativeButton("Отмена", null).setPositiveButton("Подключить", (d, w) ->
                            setupWork("Подключаю телефон…", () -> Engine.call(this, Engine.command("enroll").put("access", packet)), ok -> {
                                selfReady = true;
                                listChats();
                            })).show();
                    break;
                case "spora-group-1":
                    linkDialog = new AlertDialog.Builder(this).setTitle("Открыть приглашение в группу?")
                        .setMessage("Spora проверит подпись создателя и контакты участников.")
                        .setNegativeButton("Отмена", null).setPositiveButton("Открыть", (d, w) ->
                            setupWork("Проверяю приглашение…", () -> Engine.call(this, Engine.command("group-accept").put("packet", packet)),
                                ok -> listChats())).show();
                    break;
                case "spora-ticket-1":
                    linkDialog = new AlertDialog.Builder(this).setTitle("Активировать личную ссылку?")
                        .setMessage("Подтвердите, что получили ссылку от оператора пилота.")
                        .setNegativeButton("Отмена", null)
                        .setPositiveButton("Активировать", (dialog, button) -> setupWork("Активирую участие…",
                            () -> Engine.call(this, Engine.command("activate").put("ticket", packet)), ok -> {
                                active = true;
                                setupScreen();
                            })).show();
                    break;
                case "spora-contact-1":
                    if (!active) throw new IllegalStateException("Сначала откройте свою ссылку участия от оператора");
                    fingerprint(packet);
                    break;
                case "spora-android-1":
                    if (pilot()) throw new IllegalArgumentException("Для пилота нужна личная ссылка участия");
                    confirm(packet);
                    break;
                default:
                    throw new IllegalArgumentException("Неизвестный тип ссылки");
            }
        } catch (Exception e) {
            error(e);
        }
    }
    private void fingerprint(JSONObject packet) {
        if (setupBusy) return;
        EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setHint("Отпечаток собеседника");
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        linkDialog = new AlertDialog.Builder(this).setTitle("Сверить отпечаток")
            .setMessage("Вставьте или введите отпечаток, подтверждённый собеседником по независимому каналу.")
            .setView(input).setNegativeButton("Отмена", null)
            .setPositiveButton(packet == null ? "Создать" : "Подключить", null).show();
        AlertDialog prompt = linkDialog;
        prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String fingerprint = input.getText().toString().replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
            if (!fingerprint.matches("[0-9a-f]{64}") || fingerprint.equals(ownFingerprint)) {
                input.setError("Нужен отпечаток собеседника из 64 шестнадцатеричных знаков");
                return;
            }
            prompt.dismiss();
            setupWork("Проверяю связь с реле…",
                () -> Engine.call(this, Engine.command(packet == null ? "offer" : "accept")
                    .put("expected", fingerprint).put("packet", packet)), result -> {
                        if (packet == null) {
                            offerReady = true;
                            setupScreen();
                            share(PilotLinks.encode(result));
                        } else showConnection(result.optBoolean("reply_needed"));
                    });
        });
    }
    private void support(int which) {
        if(which==0) sync();
        if(which==1) {
            String chat = currentChat;
            job(()->call("retry", chat),r->{DeliveryJob.resume(this);MessageNotifications.arrived(this, r);render(r);note("Доставка возобновлена");},null);
        }
        if(which==2) job(()->call("contact-link"),r->share(PilotLinks.encode(r)),null);
        if(which==3) picker(REPLY);
        if(which==4) job(()->call("diagnostics"),r->share(r.toString()),null);
        if(which==5) new AlertDialog.Builder(this).setTitle("Удалить профиль с телефона?")
            .setMessage("История и ключи будут удалены. Для нового подключения понадобится новое приглашение. Для отзыва доступа сообщите оператору номер участия.")
            .setNegativeButton("Отмена",null).setPositiveButton("Удалить данные",(d,w)->getSystemService(android.app.ActivityManager.class).clearApplicationUserData()).show();
        if(which==6) {
            String chat = currentChat;
            job(() -> call("group-link", chat), packet -> share(PilotLinks.encode(packet)), null);
        }
        if(which==7) {
            String chat = currentChat;
            job(() -> call("peer-reply", chat), packet -> share(PilotLinks.encode(packet)), null);
        }
    }
    private void picker(int kind) {
        Intent i = new Intent(kind == SETUP ? Intent.ACTION_OPEN_DOCUMENT : Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(kind == SETUP ? "*/*" : "application/json");
        if (kind != SETUP) i.putExtra(Intent.EXTRA_TITLE,
            kind == IDENTITY ? "spora-android-id.json" : "spora-android-reply.json");
        startActivityForResult(i, kind);
    }
    @Override protected void onActivityResult(int kind, int result, Intent data) {
        super.onActivityResult(kind, result, data);
        if (result != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (kind == SETUP) {
            job(() -> {
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    if (in == null) throw new java.io.IOException("Не удалось открыть файл");
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buf = new byte[4096]; int n;
                    while ((n = in.read(buf)) != -1) {
                        if (out.size() + n > 131072) throw new java.io.IOException("Файл слишком большой");
                        out.write(buf, 0, n);
                    }
                    return new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
                }
            }, this::confirm, null);
        } else if (kind == IDENTITY || kind == REPLY) {
            job(() -> {
                JSONObject obj = call(kind == REPLY ? "reply" : "identity");
                try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                    if (out == null) throw new java.io.IOException("Не удалось записать файл");
                    out.write(obj.toString().getBytes(StandardCharsets.UTF_8));
                }
                return new JSONObject();
            }, ok -> new AlertDialog.Builder(this).setMessage(kind == REPLY
                ? "Передайте сохранённое приглашение оператору, чтобы Боб подключил этот телефон."
                : "Передайте сохранённый идентификатор оператору стенда.").setPositiveButton("Готово", null).show(), null);
        }
    }
    private void confirm(JSONObject setup) {
        EditText expected = new EditText(this);
        expected.setSingleLine(true); expected.setHint("Отпечаток собеседника");
        expected.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        new AlertDialog.Builder(this).setTitle("Проверить собеседника")
            .setMessage("Введите отпечаток, который Боб передал вам по отдельному доверенному каналу.")
            .setView(expected).setNegativeButton("Отмена", null)
            .setPositiveButton("Подключить", (d,w) -> {
                String fp = expected.getText().toString().trim();
                note("Проверяю приглашение и создаю очереди…");
                job(() -> Engine.call(this, Engine.command("pair").put("setup", setup).put("expected", fp)),
                    result -> { listChats(); picker(REPLY); }, null);
            }).show();
    }

    private String aliasKey(String id) { return id.equals(legacyPeer) ? "contact_alias" : "contact_alias:" + id; }

    private String chatName(JSONObject row) {
        if (row.optBoolean("group")) return row.optString("title", "Группа");
        String alias = getPreferences(MODE_PRIVATE).getString(aliasKey(row.optString("id")), "");
        if (!alias.isEmpty()) return alias;
        String fingerprint = row.optString("fingerprint");
        return fingerprint.length() >= 6 ? "Контакт · " + fingerprint.substring(0, 6) : "Собеседник";
    }

    private void leaveChat() {
        if (chatView != null && !chatView.closeSearch()) listChats();
    }

    private void listChats() {
        if (chatView != null) {
            timer.removeCallbacks(persistDraft);
            saveDraft();
        }
        searchChanged(false);
        chatView = null;
        currentChat = null;
        previousList = "";
        paired = connected;
        LinearLayout form = setupPanel();
        form.addView(title("Чаты"));
        form.addView(primary("Новый контакт", () -> contactInvite(null)));
        form.addView(button("Новая группа", this::newGroup));
        form.addView(button("Открыть ссылку", this::paste));
        form.addView(button("Поделиться отпечатком", () -> share(ownFingerprint)));
        form.addView(button("Настройки уведомлений", () -> startActivity(MessageNotifications.settings(this))));
        status = label("", 14);
        form.addView(status);
        chatList = column();
        form.addView(chatList);
        renderList();
        job(() -> call("chats"), result -> {
            MessageNotifications.baseline(this, result);
            render(result);
        }, null);
        if (paired) {
            DeliveryJob.schedule(this);
            sync();
        }
    }

    private void renderList() {
        if (chatView != null || chatList == null || previousList.equals(conversations.toString())) return;
        previousList = conversations.toString();
        chatList.removeAllViews();
        if (conversations.length() == 0) chatList.addView(label("Здесь появятся ваши диалоги", 16));
        for (int i = 0; i < conversations.length(); i++) {
            JSONObject row = conversations.optJSONObject(i);
            if (row == null) continue;
            LinearLayout card = column();
            GradientDrawable tile = new GradientDrawable();
            tile.setColor(Color.WHITE);
            tile.setCornerRadius(dp(14));
            card.setBackground(tile);
            card.setPadding(dp(14), dp(8), dp(14), dp(8));
            TextView name = label(chatName(row), 17);
            name.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            card.addView(name);
            String preview = row.optString("preview", row.optBoolean("group") ? "Групповой чат" : "Личный чат");
            TextView summary = label(preview, 14);
            summary.setSingleLine(true);
            summary.setEllipsize(android.text.TextUtils.TruncateAt.END);
            card.addView(summary);
            card.setOnClickListener(v -> chat(row));
            card.setFocusable(true);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
            params.bottomMargin = dp(8);
            chatList.addView(card, params);
        }
    }

    private void contactInvite(JSONObject received) {
        if (setupBusy) return;
        LinearLayout fields = column();
        fields.setPadding(dp(20), 0, dp(20), 0);
        EditText fingerprint = new EditText(this);
        fingerprint.setSingleLine(true);
        fingerprint.setHint("Отпечаток собеседника");
        fields.addView(fingerprint);
        EditText access = new EditText(this);
        access.setSingleLine(true);
        access.setHint("Код доступа для нового участника");
        CheckBox sponsor = new CheckBox(this);
        sponsor.setText("Подключается впервые");
        access.setVisibility(View.GONE);
        sponsor.setOnCheckedChangeListener((view, enabled) -> access.setVisibility(enabled ? View.VISIBLE : View.GONE));
        if (received == null) { fields.addView(sponsor); fields.addView(access); }
        AlertDialog prompt = new AlertDialog.Builder(this).setTitle(received == null ? "Новый контакт" : "Подключить контакт")
            .setMessage("Сверьте отпечаток по независимому каналу. Код нужен, если собеседник подключается к Spora впервые.")
            .setView(fields).setNegativeButton("Отмена", null).setPositiveButton(received == null ? "Создать ссылку" : "Подключить", null).show();
        linkDialog = prompt;
        prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            String expected = fingerprint.getText().toString().replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
            if (!expected.matches("[a-f0-9]{64}") || expected.equals(ownFingerprint)) {
                fingerprint.setError("Введите подтверждённый отпечаток собеседника");
                return;
            }
            JSONObject code = null;
            boolean firstTime = received == null && sponsor.isChecked();
            if (firstTime && !access.getText().toString().trim().isEmpty()) {
                try { code = PilotLinks.decode(access.getText().toString().trim()); }
                catch (Exception invalid) { access.setError("Вставьте полную ссылку доступа"); return; }
            }
            JSONObject grant = code;
            prompt.dismiss();
            setupWork("Проверяю подключение…", () -> Engine.call(this, Engine.command(received == null ? "peer-offer" : "peer-accept")
                .put("expected", expected).put("access", grant).put("sponsor", firstTime).put("packet", received)), result -> {
                    if (received == null) {
                        note("Приглашение готово");
                        share(PilotLinks.encode(result));
                        return;
                    }
                    connected = true;
                    selfReady = true;
                    listChats();
                    JSONObject reply = result.optJSONObject("reply");
                    if (reply != null) share(PilotLinks.encode(reply));
                });
        });
    }

    private void newGroup() {
        ArrayList<JSONObject> contacts = new ArrayList<>();
        for (int i = 0; i < conversations.length(); i++) {
            JSONObject row = conversations.optJSONObject(i);
            if (row != null && !row.optBoolean("group")) contacts.add(row);
        }
        if (contacts.size() < 2) { note("Для группы нужны хотя бы два контакта"); return; }
        String[] names = contacts.stream().map(this::chatName).toArray(String[]::new);
        boolean[] selected = new boolean[names.length];
        new AlertDialog.Builder(this).setTitle("Участники группы")
            .setMultiChoiceItems(names, selected, (d, index, checked) -> selected[index] = checked)
            .setNegativeButton("Отмена", null).setPositiveButton("Далее", (d, w) -> {
                JSONArray members = new JSONArray();
                for (int i = 0; i < selected.length; i++) if (selected[i]) members.put(contacts.get(i).optString("id"));
                if (members.length() < 2 || members.length() > 8) { note("Выберите от двух до восьми контактов"); return; }
                EditText title = new EditText(this);
                title.setSingleLine(true);
                title.setHint("Название группы");
                new AlertDialog.Builder(this).setTitle("Новая группа").setView(title)
                    .setMessage("Перед первым сообщением участники должны добавить друг друга и открыть приглашение в группу.")
                    .setNegativeButton("Отмена", null).setPositiveButton("Создать", (dialog, button) -> {
                        String groupTitle = title.getText().toString();
                        setupWork("Создаю группу…", () -> Engine.call(this, Engine.command("group-create")
                            .put("title", groupTitle).put("members", members)), packet -> {
                                listChats();
                                share(PilotLinks.encode(packet));
                            });
                    }).show();
            }).show();
    }

    private void chat(JSONObject row) {
        DeliveryJob.schedule(this);
        connected = true;
        paired = true;
        root.removeAllViews();
        String id = row.optString("id");
        currentChat = id;
        groupChat = row.optBoolean("group");
        replyAvailable = row.optBoolean("reply_available");
        sendId = null;
        sendText = null;
        draftDirty = false;
        draftRevision = 0;
        Map<String, String> participants = new HashMap<>();
        if (groupChat) for (int i = 0; i < conversations.length(); i++) {
            JSONObject peer = conversations.optJSONObject(i);
            if (peer != null && !peer.optBoolean("group")) participants.put(peer.optString("id"), chatName(peer));
        }
        ChatView view = new ChatView(this, groupChat ? null : aliasKey(id), chatName(row), participants,
            this::listChats, this::send, this::draftEdited, this::chatMenu, searching -> {});
        chatView = view;
        searchChanged(true);
        root.addView(chatView, new LinearLayout.LayoutParams(-1, -1));
        if (getLastNonConfigurationInstance() instanceof DraftState saved && id.equals(saved.chat())) {
            restoreDraft(saved);
        } else {
            int revision = draftRevision;
            job(() -> call("draft", id), result -> {
                JSONObject saved = result.optJSONObject("draft");
                if (chatView == view && saved != null && draftRevision == revision) {
                    String text = saved.getString("text");
                    restoreDraft(new DraftState(id, text, text.length(), saved.getString("request"), text));
                }
            }, null);
        }
        job(() -> call("timeline", id), this::render, null);
        sync();
        if (Build.VERSION.SDK_INT >= 33 && !getPreferences(MODE_PRIVATE).getBoolean("asked", false)) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked", true).apply();
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 73);
        }
    }

    private void restoreDraft(DraftState saved) {
        EditText draft = chatView.draft();
        restoringDraft = true;
        draft.setText(saved.text());
        draft.setSelection(Math.max(0, Math.min(saved.cursor(), draft.length())));
        sendId = saved.request();
        sendText = saved.requestedText();
        restoringDraft = false;
    }

    private void draftEdited() {
        if (restoringDraft) return;
        draftRevision++;
        if (!chatView.draft().getText().toString().equals(sendText)) {
            sendId = null;
            sendText = null;
        }
        draftDirty = true;
        timer.removeCallbacks(persistDraft);
        timer.postDelayed(persistDraft, 400);
    }

    private String requestFor(String text) {
        if (sendId == null || !text.equals(sendText)) {
            sendText = text;
            sendId = UUID.randomUUID().toString().replace("-", "");
        }
        return sendId;
    }

    private void saveDraft() {
        if (!draftDirty || chatView == null) return;
        draftDirty = false;
        String text = chatView.draft().getText().toString();
        String request = requestFor(text);
        String id = currentChat;
        int revision = draftRevision;
        boolean[] saved = {false};
        job(() -> Engine.call(this, Engine.command("save-draft").put("chat", id).put("text", text).put("request", request)),
            result -> saved[0] = true, () -> {
                if (!saved[0] && Objects.equals(id, currentChat) && revision == draftRevision) draftDirty = true;
            });
    }

    private void chatMenu(View anchor) {
        PopupMenu menu = new PopupMenu(this, anchor);
        menu.getMenu().add(0, 0, 0, "Проверить доставку");
        menu.getMenu().add(0, 1, 1, "Возобновить доставку");
        if (groupChat) menu.getMenu().add(0, 6, 2, "Поделиться ссылкой группы");
        else if (currentChat.equals(legacyPeer)) {
            if (active) menu.getMenu().add(0, 2, 2, "Поделиться ответной ссылкой");
            else menu.getMenu().add(0, 3, 2, "Сохранить ответ для оператора");
        }
        else if (replyAvailable) menu.getMenu().add(0, 7, 2, "Поделиться ответной ссылкой");
        menu.getMenu().add(0, 4, 3, "Отправить диагностику");
        menu.getMenu().add(0, 5, 4, "Удалить профиль");
        menu.setOnMenuItemClickListener(item -> { support(item.getItemId()); return true; });
        menu.show();
    }
    private void send() {
        ChatView view = chatView;
        String id = currentChat;
        EditText draft = view.draft();
        String text = draft.getText().toString();
        if (text.trim().isEmpty()) return;
        if (text.getBytes(StandardCharsets.UTF_8).length > 4096) {
            draft.setError("Сообщение слишком длинное. Разделите его на несколько частей");
            return;
        }
        final String request = requestFor(text);
        chatView.setSending(true);
        job(() -> Engine.call(this, Engine.command("send").put("chat",id).put("text",text).put("request",request)), sent -> {
            if (chatView != view) return;
            if (request.equals(sendId) && draft.getText().toString().equals(text)) draft.setText("");
            job(() -> call("timeline", id), result -> {
                render(result);
                if (chatView == view) view.scrollToEnd();
            }, null);
            sync();
        }, () -> view.setSending(false));
    }
    private void sync() {
        if (syncing) return;
        syncing = true;
        String id = currentChat;
        job(() -> call("sync", id), result -> {
            MessageNotifications.arrived(this, result);
            render(result);
            if (chatView == null || !Objects.equals(id, currentChat)) return;
            if (result.optInt("attention") > 0) chatView.setNotice("Доставка требует проверки · меню → Возобновить доставку", true);
            else if (DeliveryJob.paused(this)) chatView.setNotice("Фоновая доставка остановлена · меню → Возобновить доставку", true);
            else if (getSystemService(ConnectivityManager.class).getActiveNetwork() == null)
                note("Нет сети · сообщения сохраняются в очереди");
            else note("");
        }, () -> syncing = false);
    }
    private void render(JSONObject result) throws Exception {
        JSONArray incoming = result.optJSONArray("chats");
        if (incoming != null) conversations = incoming;
        renderList();
        if (chatView != null && currentChat.equals(result.optString("chat"))) {
            chatView.setMessages(result.getJSONArray("messages"));
        }
    }
}
