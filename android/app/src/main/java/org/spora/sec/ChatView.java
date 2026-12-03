package org.spora.sec;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.os.PersistableBundle;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.text.style.BackgroundColorSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodManager;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.text.DateFormat;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@android.annotation.SuppressLint("ViewConstructor") // Constructed in ChatActivity with UI callbacks.
final class ChatView extends LinearLayout {
    static final int PAPER = 0xfff1f5f2, INK = 0xff182c26, TEAL = 0xff176853;
    private static final int SURFACE = 0xfffcfdfc, MUTED = 0xff52675e, EDGE = 0xffdce7df;
    private static final int SENT = 0xffd9eee2, FOCUS = 0xffc7e4d3, WARN = 0xff8a4026;
    private static final Typeface MEDIUM = Typeface.create("sans-serif-medium", Typeface.NORMAL);
    private final Activity host;
    private final ListView history;
    private final ChatAdapter adapter = new ChatAdapter();
    private final LinearLayout toolbar, searchBar, composer;
    private final TextView avatar, contact, searchCount, notice, empty;
    private final EditText draft, query;
    private final ImageButton submit, previous, next, jump;
    private final Consumer<Boolean> searchState;
    private final DateFormat timeFormat, dateFormat;
    private final String aliasKey, fallbackTitle;
    private final Map<String, String> participants;
    private List<Message> messages = Collections.emptyList();
    private final ArrayList<Integer> matches = new ArrayList<>();
    private Pattern search;
    private int matchIndex = -1;
    private boolean sending, searching;

    ChatView(Activity host, String aliasKey, String fallbackTitle, Map<String, String> participants,
             Runnable back, Runnable send, Runnable draftChanged, Consumer<View> menu, Consumer<Boolean> searchState) {
        super(host);
        this.host = host;
        this.aliasKey = aliasKey;
        this.fallbackTitle = fallbackTitle;
        this.participants = participants;
        this.searchState = searchState;
        timeFormat = android.text.format.DateFormat.getTimeFormat(host);
        dateFormat = android.text.format.DateFormat.getMediumDateFormat(host);
        setOrientation(VERTICAL);
        setBackgroundColor(PAPER);
        setFocusableInTouchMode(true);

        toolbar = bar();
        toolbar.addView(icon(R.drawable.ic_back, "К списку чатов", INK, view -> back.run()), touch());
        avatar = text("", 17, TEAL);
        avatar.setTypeface(MEDIUM);
        avatar.setGravity(Gravity.CENTER);
        avatar.setBackground(shape(SENT, 24, 0));
        toolbar.addView(avatar, new LayoutParams(dp(42), dp(42)));
        contact = text("", 19, INK);
        contact.setTypeface(MEDIUM);
        contact.setSingleLine(true);
        contact.setEllipsize(TextUtils.TruncateAt.END);
        contact.setPadding(dp(12), dp(12), dp(4), dp(12));
        if (aliasKey != null) {
            contact.setOnClickListener(view -> renameContact());
            avatar.setContentDescription("Настроить имя собеседника");
            avatar.setOnClickListener(view -> renameContact());
        }
        toolbar.addView(contact, new LayoutParams(0, -2, 1));
        toolbar.addView(icon(R.drawable.ic_search, "Поиск по переписке", INK, view -> openSearch()), touch());
        toolbar.addView(icon(R.drawable.ic_more, "Меню переписки", INK, menu::accept), touch());
        updateContact();
        addView(toolbar);

        searchBar = bar();
        searchBar.setVisibility(GONE);
        searchBar.addView(icon(R.drawable.ic_close, "Закрыть поиск", INK, view -> closeSearch()), touch());
        query = field("Поиск по чату", false);
        query.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            | android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        query.setOnEditorActionListener((view, action, event) -> {
            if (action != android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH) return false;
            host.getSystemService(InputMethodManager.class).hideSoftInputFromWindow(query.getWindowToken(), 0);
            revealMatch();
            return true;
        });
        searchBar.addView(query, new LayoutParams(0, -2, 1));
        searchCount = text("", 12, MUTED);
        searchCount.setGravity(Gravity.CENTER);
        searchBar.addView(searchCount, new LayoutParams(-2, -2));
        previous = icon(R.drawable.ic_up, "Предыдущий результат", INK, view -> moveMatch(-1));
        next = icon(R.drawable.ic_down, "Следующий результат", INK, view -> moveMatch(1));
        searchBar.addView(previous, touch());
        searchBar.addView(next, touch());
        watch(query, this::updateQuery);
        addView(searchBar);
        divider();

        notice = text("", 13, TEAL);
        notice.setPadding(dp(16), dp(8), dp(16), dp(8));
        notice.setBackgroundColor(SENT);
        notice.setAccessibilityLiveRegion(ACCESSIBILITY_LIVE_REGION_POLITE);
        notice.setVisibility(GONE);
        addView(notice);

        FrameLayout body = new FrameLayout(host);
        history = new ListView(host);
        history.setDivider(null);
        history.setVerticalScrollBarEnabled(false);
        history.setSelector(android.R.color.transparent);
        history.setClipToPadding(false);
        history.setPadding(dp(12), dp(6), dp(12), dp(10));
        history.setStackFromBottom(true);
        history.setAdapter(adapter);
        history.setOnItemLongClickListener((parent, view, position, id) -> {
            messageActions(messages.get(position));
            return true;
        });
        body.addView(history, new FrameLayout.LayoutParams(-1, -1));

        LinearLayout emptyBox = new LinearLayout(host);
        emptyBox.setOrientation(VERTICAL);
        emptyBox.setGravity(Gravity.CENTER);
        ImageButton emptyIcon = icon(R.drawable.ic_chat, null, TEAL, null);
        emptyIcon.setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        emptyIcon.setBackground(shape(SENT, 28, 0));
        emptyBox.addView(emptyIcon, new LayoutParams(dp(52), dp(52)));
        empty = text("Начните разговор", 16, MUTED);
        empty.setPadding(dp(8), dp(10), dp(8), dp(8));
        emptyBox.addView(empty);
        body.addView(emptyBox, new FrameLayout.LayoutParams(-2, -2, Gravity.CENTER));
        history.setEmptyView(emptyBox);

        jump = icon(R.drawable.ic_down, "К последним сообщениям", TEAL, view -> scrollToEnd());
        jump.setBackground(shape(SURFACE, 24, EDGE));
        jump.setElevation(dp(2));
        jump.setVisibility(GONE);
        FrameLayout.LayoutParams jumpParams = new FrameLayout.LayoutParams(dp(48), dp(48), Gravity.BOTTOM | Gravity.END);
        jumpParams.setMarginEnd(dp(16));
        jumpParams.bottomMargin = dp(12);
        body.addView(jump, jumpParams);
        history.setOnScrollListener(new AbsListView.OnScrollListener() {
            @Override public void onScrollStateChanged(AbsListView view, int state) {}
            @Override public void onScroll(AbsListView view, int first, int visible, int total) {
                jump.setVisibility(!searching && total > 0 && !atEnd() ? VISIBLE : GONE);
            }
        });
        addView(body, new LayoutParams(-1, 0, 1));
        divider();

        composer = new LinearLayout(host);
        composer.setGravity(Gravity.BOTTOM);
        composer.setBackgroundColor(SURFACE);
        composer.setPadding(dp(12), dp(8), dp(12), dp(9));
        draft = field("Сообщение", true);
        draft.setFilters(new InputFilter[] { new InputFilter.LengthFilter(8192) });
        composer.addView(draft, new LayoutParams(0, -2, 1));
        submit = icon(R.drawable.ic_send, "Отправить", Color.WHITE, view -> send.run());
        LayoutParams submitParams = touch();
        submitParams.setMarginStart(dp(8));
        composer.addView(submit, submitParams);
        watch(draft, () -> {
            updateSubmit();
            draftChanged.run();
        });
        updateSubmit();
        addView(composer);
        // Opening a conversation leaves the keyboard closed until the user taps an input.
        requestFocus();
    }

    EditText draft() { return draft; }

    void setSending(boolean value) {
        sending = value;
        updateSubmit();
    }

    private void updateSubmit() {
        boolean enabled = !sending && !draft.getText().toString().trim().isEmpty();
        submit.setEnabled(enabled);
        submit.setImageTintList(ColorStateList.valueOf(enabled ? Color.WHITE : MUTED));
        submit.setBackground(ripple(shape(enabled ? TEAL : EDGE, 24, 0)));
    }

    void setNotice(String message, boolean warning) {
        notice.setVisibility(message.isEmpty() ? GONE : VISIBLE);
        if (TextUtils.equals(notice.getText(), message)) return;
        notice.setText(message);
        notice.setTextColor(warning ? WARN : TEAL);
        notice.setBackgroundColor(warning ? 0xfff9eee2 : SENT);
    }

    void setMessages(JSONArray data) throws JSONException {
        ArrayList<Message> incoming = new ArrayList<>(data.length());
        for (int i = 0; i < data.length(); ++i) {
            Message message = Message.parse(data.getJSONObject(i));
            incoming.add(message);
        }
        if (incoming.equals(messages)) return;
        boolean follow = !searching && atEnd();
        String anchor = firstMessageId();
        int top = history.getChildCount() == 0 ? 0 : history.getChildAt(0).getTop() - history.getPaddingTop();
        String selected = selectedMatchId();
        messages = incoming;
        rebuildMatches(selected);
        adapter.notifyDataSetChanged();
        if (follow) scrollToEnd();
        else restorePosition(anchor, top);
    }

    private String firstMessageId() {
        int position = history.getFirstVisiblePosition();
        return position >= 0 && position < messages.size() ? messages.get(position).id() : "";
    }

    private void restorePosition(String id, int top) {
        for (int i = 0; i < messages.size(); i++) {
            if (messages.get(i).id().equals(id)) {
                history.setSelectionFromTop(i, top);
                return;
            }
        }
    }

    private boolean atEnd() { return messages.isEmpty() || !history.canScrollVertically(1); }

    void scrollToEnd() {
        if (!searching && !messages.isEmpty()) history.setSelection(messages.size() - 1);
    }

    private void openSearch() {
        searching = true;
        toolbar.setVisibility(GONE);
        searchBar.setVisibility(VISIBLE);
        composer.setVisibility(GONE);
        jump.setVisibility(GONE);
        updateQuery();
        query.requestFocus();
        query.post(() -> host.getSystemService(InputMethodManager.class).showSoftInput(query, InputMethodManager.SHOW_IMPLICIT));
        searchState.accept(true);
    }

    boolean closeSearch() {
        if (!searching) return false;
        host.getSystemService(InputMethodManager.class).hideSoftInputFromWindow(query.getWindowToken(), 0);
        searching = false;
        searchBar.setVisibility(GONE);
        toolbar.setVisibility(VISIBLE);
        composer.setVisibility(VISIBLE);
        requestFocus();
        query.setText("");
        searchState.accept(false);
        return true;
    }

    private void updateQuery() {
        String term = query.getText().toString().trim();
        search = term.isEmpty() ? null : Pattern.compile(Pattern.quote(term), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
        rebuildMatches("");
        adapter.notifyDataSetChanged();
        revealMatch();
    }

    private String selectedMatchId() { return matchIndex < 0 ? "" : messages.get(matches.get(matchIndex)).id(); }

    private void rebuildMatches(String selected) {
        matches.clear();
        int index = -1;
        if (search != null) {
            for (int i = 0; i < messages.size(); i++) {
                Message message = messages.get(i);
                if (!search.matcher(message.text()).find()) continue;
                if (message.id().equals(selected)) index = matches.size();
                matches.add(i);
            }
        }
        matchIndex = index < 0 ? matches.size() - 1 : index;
        showMatchCount();
    }

    private void moveMatch(int direction) {
        int candidate = matchIndex + direction;
        if (candidate < 0 || candidate >= matches.size()) return;
        matchIndex = candidate;
        showMatchCount();
        adapter.notifyDataSetChanged();
        revealMatch();
    }

    private void showMatchCount() {
        searchCount.setText(search == null ? "" : matches.isEmpty() ? "0" : (matchIndex + 1) + "/" + matches.size());
        searchCount.setContentDescription(search == null ? null : matches.isEmpty() ? "Совпадений нет"
            : "Результат " + (matchIndex + 1) + " из " + matches.size());
        previous.setEnabled(matchIndex > 0);
        next.setEnabled(matchIndex >= 0 && matchIndex + 1 < matches.size());
        previous.setAlpha(previous.isEnabled() ? 1f : .45f);
        next.setAlpha(next.isEnabled() ? 1f : .45f);
    }

    private void revealMatch() {
        if (matchIndex >= 0) history.setSelectionFromTop(matches.get(matchIndex), dp(12));
    }

    private void renameContact() {
        EditText name = field("Имя на этом телефоне", false);
        name.setFilters(new InputFilter[] { new InputFilter.LengthFilter(48) });
        name.setText(contactAlias());
        name.setSelection(name.length());
        FrameLayout container = new FrameLayout(host);
        container.setPadding(dp(20), dp(8), dp(20), 0);
        container.addView(name, new FrameLayout.LayoutParams(-1, -2));
        new AlertDialog.Builder(host).setTitle("Имя собеседника").setView(container)
            .setNegativeButton("Отмена", null).setPositiveButton("Сохранить", (d, w) -> {
                host.getPreferences(Activity.MODE_PRIVATE).edit().putString(aliasKey, name.getText().toString().trim()).apply();
                updateContact();
            }).show();
    }

    private String contactAlias() {
        return aliasKey == null ? "" : host.getPreferences(Activity.MODE_PRIVATE).getString(aliasKey, "");
    }

    private void updateContact() {
        String name = contactAlias();
        if (name.isEmpty()) name = fallbackTitle;
        contact.setText(name);
        String initial = new String(Character.toChars(name.codePointAt(0)));
        avatar.setText(initial.toUpperCase(Locale.ROOT));
    }

    private void messageActions(Message message) {
        String[] actions = message.outgoing() ? new String[] {"Копировать текст", "Сведения о доставке"}
            : new String[] {"Копировать текст"};
        new AlertDialog.Builder(host).setItems(actions, (d, choice) -> {
            if (choice == 0) copy(message.text());
            else {
                String saved = message.savedAt() > 0 ? "\n" + date(message.savedAt()) + " · " + time(message.savedAt()) : "";
                new AlertDialog.Builder(host).setTitle("Доставка сообщения")
                    .setMessage(message.delivery() + saved).setPositiveButton("Готово", null).show();
            }
        }).show();
    }

    private void copy(String text) {
        ClipData clip = ClipData.newPlainText("Сообщение Spora", text);
        PersistableBundle extras = new PersistableBundle();
        String sensitive = Build.VERSION.SDK_INT >= 33 ? ClipDescription.EXTRA_IS_SENSITIVE : "android.content.extra.IS_SENSITIVE";
        extras.putBoolean(sensitive, true);
        clip.getDescription().setExtras(extras);
        host.getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        if (Build.VERSION.SDK_INT < 33) Toast.makeText(host, "Текст скопирован", Toast.LENGTH_SHORT).show();
    }

    private CharSequence highlight(String text) {
        if (search == null) return text;
        Matcher all = search.matcher(text);
        SpannableString marked = new SpannableString(text);
        while (all.find()) marked.setSpan(new BackgroundColorSpan(0xffffdf7b), all.start(), all.end(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return marked;
    }

    private String time(long millis) { return timeFormat.format(new Date(millis)); }

    private String date(long millis) {
        LocalDate day = localDate(millis);
        LocalDate today = LocalDate.now();
        if (day.equals(today)) return "Сегодня";
        if (day.equals(today.minusDays(1))) return "Вчера";
        return dateFormat.format(new Date(millis));
    }

    private LocalDate localDate(long millis) {
        return Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()).toLocalDate();
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private LayoutParams touch() { return new LayoutParams(dp(48), dp(48)); }

    private LinearLayout bar() {
        LinearLayout bar = new LinearLayout(host);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(14), dp(5), dp(6), dp(5));
        bar.setMinimumHeight(dp(62));
        bar.setBackgroundColor(SURFACE);
        return bar;
    }

    private void divider() {
        View line = new View(host);
        line.setBackgroundColor(EDGE);
        addView(line, new LayoutParams(-1, dp(1)));
    }

    private TextView text(String value, int size, int color) {
        TextView label = new TextView(host);
        label.setText(value);
        label.setTextSize(size);
        label.setTextColor(color);
        return label;
    }

    private EditText field(String hint, boolean multiline) {
        EditText edit = new EditText(host);
        edit.setTextSize(16);
        edit.setTextColor(INK);
        edit.setHintTextColor(MUTED);
        edit.setHint(hint);
        edit.setSaveEnabled(false);
        edit.setSingleLine(!multiline);
        edit.setMaxLines(multiline ? 4 : 1);
        edit.setInputType(InputType.TYPE_CLASS_TEXT | (multiline
            ? InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES : 0));
        if (multiline) edit.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        edit.setPadding(dp(14), dp(11), dp(14), dp(11));
        edit.setBackground(shape(PAPER, 20, EDGE));
        return edit;
    }

    private void watch(EditText input, Runnable changed) {
        input.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { changed.run(); }
            @Override public void afterTextChanged(Editable s) {}
        });
    }

    private ImageButton icon(int resource, String description, int tint, OnClickListener listener) {
        ImageButton button = new ImageButton(host);
        button.setImageResource(resource);
        button.setImageTintList(ColorStateList.valueOf(tint));
        button.setPadding(dp(12), dp(12), dp(12), dp(12));
        button.setScaleType(android.widget.ImageView.ScaleType.FIT_CENTER);
        button.setBackground(ripple(null));
        button.setContentDescription(description);
        if (listener != null) button.setOnClickListener(listener);
        return button;
    }

    private RippleDrawable ripple(GradientDrawable fill) {
        return new RippleDrawable(ColorStateList.valueOf(0x26176853), fill, shape(Color.WHITE, 24, 0));
    }

    private GradientDrawable shape(int color, int radius, int stroke) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radius));
        if (stroke != 0) drawable.setStroke(dp(1), stroke);
        return drawable;
    }

    private record Message(String id, boolean outgoing, String text, long savedAt, String stage, int stored, int routes,
                           String sender, int processed, int recipients) {
        static Message parse(JSONObject row) throws JSONException {
            return new Message(row.getString("id"), row.getBoolean("outgoing"), row.getString("text"),
                row.optLong("saved_at_ms", 0), row.getString("stage"), row.optInt("stored"), row.optInt("routes"),
                row.optString("sender"), row.optInt("processed"), row.optInt("recipients"));
        }

        String delivery() {
            String state = switch (stage) {
                case "device_processed" -> "Собеседник подтвердил получение";
                case "relay_stored" -> "Сохранено на реле · " + stored + "/" + routes;
                case "queued" -> "В очереди на отправку";
                case "attention" -> "Доставка требует проверки";
                case "expired_unconfirmed" -> "Срок доставки истёк";
                default -> "Подтверждение отсутствует";
            };
            return recipients > 1 ? "Подтвердили устройства: " + processed + "/" + recipients + "\n" + state : state;
        }

        String mark() {
            return switch (stage) {
                case "device_processed" -> "✓✓";
                case "relay_stored" -> "✓";
                case "queued" -> "◷";
                default -> "!";
            };
        }
    }

    private final class ChatAdapter extends BaseAdapter {
        @Override public int getCount() { return messages.size(); }
        @Override public Message getItem(int position) { return messages.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override public View getView(int position, View convertView, ViewGroup parent) {
            MessageCell cell = convertView == null ? new MessageCell() : (MessageCell) convertView;
            Message message = getItem(position);
            Message preceding = position > 0 ? getItem(position - 1) : null;
            boolean newDay = message.savedAt() > 0 && (preceding == null || preceding.savedAt() <= 0
                || !localDate(message.savedAt()).equals(localDate(preceding.savedAt())));
            cell.bind(message, newDay, matchIndex >= 0 && matches.get(matchIndex) == position);
            return cell;
        }
    }

    private final class MessageCell extends LinearLayout {
        private final TextView day, author, body, meta;
        private final LinearLayout bubble;

        MessageCell() {
            super(host);
            setOrientation(VERTICAL);
            day = text("", 12, MUTED);
            day.setTypeface(MEDIUM);
            day.setPadding(dp(10), dp(4), dp(10), dp(4));
            day.setBackground(shape(EDGE, 14, 0));
            LayoutParams dateParams = new LayoutParams(-2, -2);
            dateParams.gravity = Gravity.CENTER_HORIZONTAL;
            dateParams.topMargin = dp(8);
            dateParams.bottomMargin = dp(7);
            addView(day, dateParams);
            bubble = new LinearLayout(host);
            bubble.setOrientation(VERTICAL);
            bubble.setPadding(dp(12), dp(7), dp(11), dp(5));
            author = text("", 13, TEAL);
            author.setTypeface(MEDIUM);
            bubble.addView(author);
            body = text("", 16, INK);
            body.setMaxWidth(Math.max(dp(120), Math.min(dp(480), getResources().getDisplayMetrics().widthPixels - dp(104))));
            bubble.addView(body, new LayoutParams(-2, -2));
            meta = text("", 11, MUTED);
            LayoutParams metaParams = new LayoutParams(-2, -2);
            metaParams.gravity = Gravity.END;
            metaParams.topMargin = dp(1);
            bubble.addView(meta, metaParams);
            addView(bubble);
        }

        void bind(Message message, boolean newDay, boolean selected) {
            day.setVisibility(newDay ? VISIBLE : GONE);
            if (newDay) day.setText(date(message.savedAt()));
            LayoutParams bubbleParams = new LayoutParams(-2, -2);
            bubbleParams.gravity = message.outgoing() ? Gravity.END : Gravity.START;
            bubbleParams.setMarginStart(message.outgoing() ? dp(34) : dp(2));
            bubbleParams.setMarginEnd(message.outgoing() ? dp(2) : dp(34));
            bubbleParams.topMargin = dp(3);
            bubbleParams.bottomMargin = dp(3);
            bubble.setLayoutParams(bubbleParams);
            bubble.setBackground(shape(selected ? FOCUS : message.outgoing() ? SENT : SURFACE, 17, message.outgoing() ? 0 : EDGE));
            author.setVisibility(!message.outgoing() && !participants.isEmpty() ? VISIBLE : GONE);
            if (author.getVisibility() == VISIBLE) author.setText(participants.getOrDefault(message.sender(), "Участник"));
            body.setText(highlight(message.text()));
            String clock = message.savedAt() > 0 ? time(message.savedAt()) : "";
            String suffix = message.outgoing() ? message.mark() : "";
            meta.setText(clock.isEmpty() || suffix.isEmpty() ? clock + suffix
                : host.getString(R.string.chat_time_and_status, clock, suffix));
            meta.setTextColor(message.outgoing() && !suffix.equals("!") ? TEAL : suffix.equals("!") ? WARN : MUTED);
            meta.setVisibility(clock.isEmpty() && suffix.isEmpty() ? GONE : VISIBLE);
            meta.setContentDescription(message.outgoing() ? (clock + " " + message.delivery()).trim() : clock);
        }
    }
}
