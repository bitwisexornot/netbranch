// JoinActivity.java|client/android/app-integration/v6/src/main/java/io/netbranch/mobile/JoinActivity.java|rev 6.1.0
package io.netbranch.mobile;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Displays the service-issued code and opens only the authenticated review URL. */
public final class JoinActivity extends Activity {
    private static final int VPN = 16;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private EditText origin;
    private TextView status;
    private Button review;
    private String requested;
    private JoinService.View shown;

    private final Runnable update = new Runnable() {
        @Override public void run() {
            JoinService.View view = JoinService.view;
            if (view != shown) {
                shown = view;
                boolean pending = "pending".equals(view.state);
                status.setText(pending ? "Match this code in your browser\n" + view.code : view.state);
                review.setVisibility(pending ? View.VISIBLE : View.GONE);
                if (!view.origin.isEmpty()) origin.setText(view.origin);
            }
            handler.postDelayed(this, 500);
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        page.setPadding(pad, pad * 2, pad, pad);
        TextView title = new TextView(this);
        title.setText("NetBranch Private");
        title.setTextSize(24);
        page.addView(title);
        origin = new EditText(this);
        origin.setHint("https://connect.example.org");
        origin.setSingleLine();
        origin.setSaveEnabled(false);
        origin.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        origin.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        page.addView(origin);
        button(page, "Connect", v -> {
            String value = origin.getText().toString().trim();
            // Do not copy arbitrary text, credentials or callback URLs into a
            // service Intent or saved state. The binding checks canonical DNS.
            if (value.length() > 261 || !value.matches("https://[a-z0-9.-]+\\.[a-z]{2,63}")) {
                origin.setError("Use an HTTPS origin such as https://connect.example.org");
                return;
            }
            start(value);
        });
        button(page, "Resume", v -> start(""));
        status = new TextView(this);
        status.setTextSize(18);
        status.setSaveEnabled(false);
        page.addView(status);
        review = button(page, "Review in browser", v -> {
            JoinService.View latest = JoinService.view;
            if (latest != shown || !"pending".equals(latest.state)) return;
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(latest.url))
                        .addCategory(Intent.CATEGORY_BROWSABLE));
            } catch (ActivityNotFoundException ignored) {
                status.setText("A browser is required for approval.");
            }
        });
        review.setVisibility(View.GONE);
        button(page, "Cancel or retire", v -> startForegroundService(
                new Intent(this, JoinService.class).setAction(JoinService.RETIRE)));
        if (state != null) {
            requested = state.getString("requested");
            if (requested != null) origin.setText(requested);
        }
        setContentView(page);
    }

    private Button button(LinearLayout page, String label, View.OnClickListener click) {
        Button button = new Button(this);
        button.setText(label);
        button.setFilterTouchesWhenObscured(true);
        button.setOnClickListener(click);
        page.addView(button);
        return button;
    }

    private void start(String value) {
        requested = value;
        Intent consent = VpnService.prepare(this);
        if (consent == null) connect();
        else startActivityForResult(consent, VPN);
    }

    private void connect() {
        if (requested != null && VpnService.prepare(this) == null) {
            startForegroundService(new Intent(this, JoinService.class).setAction(JoinService.START)
                    .putExtra("origin", requested));
        }
        requested = null;
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN && result == RESULT_OK) connect();
        else if (request == VPN) {
            requested = null;
            status.setText("VPN permission denied");
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putString("requested", requested);
    }

    @Override protected void onResume() {
        super.onResume();
        handler.post(update);
    }

    @Override protected void onPause() {
        handler.removeCallbacks(update);
        super.onPause();
    }
}
