package org.spora.sec;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.Insets;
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
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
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
    private TextView status;
    private OnBackInvokedCallback searchBack;
    private boolean connected, paired, visible, syncing, profileReady, setupBusy;
    private boolean active, offerReady;
    private String ownFingerprint;
    private AlertDialog linkDialog;
    private String sendId, sendText;
    private boolean draftDirty, restoringDraft;
    private int draftRevision;
    private final Runnable persistDraft = this::saveDraft;
    private record DraftState(String text, int cursor, String request, String requestedText) {}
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

    @Override public Object onRetainNonConfigurationInstance() {
        if (chatView == null) return getLastNonConfigurationInstance();
        EditText draft = chatView.draft();
        return new DraftState(draft.getText().toString(), draft.getSelectionStart(), sendId, sendText);
    }

    @android.annotation.SuppressLint("GestureBackNavigation") // Android 8–12 use this fallback.
    @Override public void onBackPressed() {
        if (Build.VERSION.SDK_INT < 33 && chatView != null && chatView.closeSearch()) return;
        super.onBackPressed();
    }

    private void searchChanged(boolean active) {
        if (Build.VERSION.SDK_INT < 33) return;
        if (active && searchBack == null) {
            searchBack = () -> chatView.closeSearch();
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
        if (identity.getBoolean("paired")) showConnection(identity.optBoolean("reply_needed"));
        else setupScreen();
        profileReady = true;
        openIncomingLink();
    }

    private void showConnection(boolean replyNeeded) {
        connected = true;
        if (replyNeeded && !getPreferences(MODE_PRIVATE).getBoolean("entered_chat", false)) replyScreen();
        else chat();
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
            form.addView(label("Передайте оператору отпечаток телефона. Когда получите личную ссылку участия, откройте её в Spora.", 16));
            form.addView(primary("Поделиться отпечатком", () -> share(ownFingerprint)));
            form.addView(button("Вставить ссылку участия", this::paste));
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
            chat();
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
            if (connected) {
                linkDialog = new AlertDialog.Builder(this).setMessage("На этом телефоне уже подключён собеседник.")
                    .setPositiveButton("Понятно", null).show();
                return;
            }
            switch (packet.optString("format")) {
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
        if(which==1) job(()->call("retry"),r->{DeliveryJob.resume(this);render(r);note("Доставка возобновлена");},null);
        if(which==2) job(()->call("contact-link"),r->share(PilotLinks.encode(r)),null);
        if(which==3) picker(REPLY);
        if(which==4) job(()->call("diagnostics"),r->share(r.toString()),null);
        if(which==5) new AlertDialog.Builder(this).setTitle("Удалить профиль с телефона?")
            .setMessage("История и ключи будут удалены. Для нового подключения понадобится новое приглашение. Для отзыва доступа сообщите оператору номер участия.")
            .setNegativeButton("Отмена",null).setPositiveButton("Удалить данные",(d,w)->getSystemService(android.app.ActivityManager.class).clearApplicationUserData()).show();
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
                    result -> { chat(); picker(REPLY); }, null);
            }).show();
    }

    private void chat() {
        DeliveryJob.schedule(this);
        connected = true;
        paired = true;
        root.removeAllViews();
        chatView = new ChatView(this, this::send, this::draftEdited, this::chatMenu, this::searchChanged);
        root.addView(chatView, new LinearLayout.LayoutParams(-1, -1));
        if (getLastNonConfigurationInstance() instanceof DraftState saved) {
            restoreDraft(saved);
        } else {
            int revision = draftRevision;
            job(() -> call("draft"), result -> {
                JSONObject saved = result.optJSONObject("draft");
                if (saved != null && draftRevision == revision) {
                    String text = saved.getString("text");
                    restoreDraft(new DraftState(text, text.length(), saved.getString("request"), text));
                }
            }, null);
        }
        job(() -> call("timeline"), this::render, null);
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
        int revision = draftRevision;
        boolean[] saved = {false};
        job(() -> Engine.call(this, Engine.command("save-draft").put("text", text).put("request", request)),
            result -> saved[0] = true, () -> {
                if (!saved[0] && revision == draftRevision) draftDirty = true;
            });
    }

    private void chatMenu(View anchor) {
        PopupMenu menu = new PopupMenu(this, anchor);
        menu.getMenu().add(0, 0, 0, "Проверить доставку");
        menu.getMenu().add(0, 1, 1, "Возобновить доставку");
        if (active) menu.getMenu().add(0, 2, 2, "Поделиться ответной ссылкой");
        else menu.getMenu().add(0, 3, 2, "Сохранить ответ для оператора");
        menu.getMenu().add(0, 4, 3, "Отправить диагностику");
        menu.getMenu().add(0, 5, 4, "Удалить профиль");
        menu.setOnMenuItemClickListener(item -> { support(item.getItemId()); return true; });
        menu.show();
    }
    private void send() {
        EditText draft = chatView.draft();
        String text = draft.getText().toString();
        if (text.trim().isEmpty()) return;
        if (text.getBytes(StandardCharsets.UTF_8).length > 4096) {
            draft.setError("Сообщение слишком длинное. Разделите его на несколько частей");
            return;
        }
        final String request = requestFor(text);
        chatView.setSending(true);
        job(() -> Engine.call(this, Engine.command("send").put("text",text).put("request",request)), sent -> {
            if (request.equals(sendId) && draft.getText().toString().equals(text)) draft.setText("");
            job(() -> call("timeline"), result -> {
                render(result);
                chatView.scrollToEnd();
            }, null);
            sync();
        }, () -> chatView.setSending(false));
    }
    private void sync() {
        if (syncing) return;
        syncing = true;
        job(() -> call("sync"), result -> {
            render(result);
            if (result.optInt("attention") > 0) chatView.setNotice("Доставка требует проверки · меню → Возобновить доставку", true);
            else if (DeliveryJob.paused(this)) chatView.setNotice("Фоновая доставка остановлена · меню → Возобновить доставку", true);
            else if (getSystemService(ConnectivityManager.class).getActiveNetwork() == null)
                note("Нет сети · сообщения сохраняются в очереди");
            else note("");
        }, () -> syncing = false);
    }
    private void render(JSONObject result) throws Exception {
        chatView.setMessages(result.getJSONArray("messages"));
        String latest = chatView.latestIncoming();
        if (visible && !latest.isEmpty()) {
            android.content.SharedPreferences prefs = getSharedPreferences("delivery", MODE_PRIVATE);
            if (!latest.equals(prefs.getString("latest", ""))) prefs.edit().putString("latest", latest).apply();
        }
    }
}
