// JoinService.java|client/android/app-integration/v6/src/main/java/io/netbranch/mobile/JoinService.java|rev 6.1.0
package io.netbranch.mobile;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.netbranch.gomobile.mobilejoin.Mobilejoin;
import io.netbranch.gomobile.mobilejoin.Platform;
import io.netbranch.gomobile.mobilejoin.Session;

/** Service and Activity run in one private process. No passwords or grant-bearing intents cross Binder. */
public final class JoinService extends VpnService implements Platform {
    static final String START = "io.netbranch.mobile.START";
    static final String RETIRE = "io.netbranch.mobile.RETIRE";
    private static final String CHANNEL = "netbranch-vpn";
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();

    static final class View {
        final String state, origin, url, code;

        View(String state, String origin, String url, String code) {
            this.state = state;
            this.origin = origin;
            this.url = url;
            this.code = code;
        }
    }

    static volatile View view = new View("idle", "", "", "");
    private Vault vault;
    private SharedPreferences flags;
    private volatile Session active;
    private volatile boolean retiring;

    @Override public void onCreate() {
        super.onCreate();
        vault = new Vault(getNoBackupFilesDir());
        flags = getSharedPreferences("netbranch-v6", MODE_PRIVATE);
        retiring = flags.getBoolean("retiring", false);
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, "NetBranch VPN", NotificationManager.IMPORTANCE_LOW));
    }

    private Notification notification() {
        PendingIntent activity = PendingIntent.getActivity(this, 0, new Intent(this, JoinActivity.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("NetBranch VPN")
                .setContentText("Open NetBranch to review connection status")
                .setContentIntent(activity).setOngoing(true).build();
    }

    @Override public synchronized int onStartCommand(Intent intent, int options, int id) {
        startForeground(6, notification());
        if (retiring || (intent != null && RETIRE.equals(intent.getAction()))) {
            withdraw();
            return START_NOT_STICKY;
        }
        if (active != null) return START_STICKY;
        if (!consent()) {
            view = new View("VPN permission required", "", "", "");
            stopSelf();
            return START_NOT_STICKY;
        }
        // The system's always-on start and process recreation may only resume.
        String origin = intent != null && START.equals(intent.getAction()) ? intent.getStringExtra("origin") : "";
        Session session = Mobilejoin.newSession(this);
        active = session;
        view = new View("connecting", "", "", "");
        WORKER.execute(() -> {
            String result = "disconnected";
            try {
                session.run(origin == null ? "" : origin);
            } catch (Exception ignored) {
                result = "Disconnected. Resume or retire this enrollment.";
            } finally {
                session.stop();
                finish(session, result);
            }
        });
        return START_STICKY;
    }

    private synchronized void finish(Session session, String result) {
        if (active != session) return;
        active = null;
        view = new View(result, "", "", "");
        stopSelf();
    }

    private synchronized void withdraw() {
        retiring = true;
        Session previous = active;
        active = null;
        if (previous != null) previous.stop();
        view = new View("withdrawing", "", "", "");
        if (!flags.edit().putBoolean("retiring", true).commit()) {
            view = new View("Storage unavailable. Retry retirement.", "", "", "");
            stopSelf();
            return;
        }
        Session session = Mobilejoin.newSession(this);
        active = session;
        WORKER.execute(() -> {
            String result = "Withdrawal pending. Retry retirement online.";
            try {
                session.retire();
                if (flags.edit().remove("retiring").commit()) {
                    retiring = false;
                    result = "retired";
                }
            } catch (Exception ignored) {
                // Keep withdrawal intent across restarts, even with no network.
            } finally {
                finish(session, result);
            }
        });
    }

    @Override public void onRevoke() {
        // Android may call onRevoke off the main thread. Never wait for a
        // remote answer before tearing down the interface.
        withdraw();
    }

    @Override public synchronized void onDestroy() {
        Session previous = active;
        active = null;
        if (previous != null) {
            previous.stop();
            view = new View("disconnected", "", "", "");
        }
        super.onDestroy();
    }

    @Override public boolean consent() {
        return !retiring && VpnService.prepare(this) == null;
    }

    @Override public boolean excludeSocket(long fd) {
        // Once consent was lost the VPN is gone. Only Logout can run then.
        return protect((int) fd) || (retiring && VpnService.prepare(this) != null);
    }

    @Override public byte[] load() throws Exception { return vault.load(); }
    @Override public void save(byte[] data) throws Exception { vault.save(data); }

    @Override public long openTunnel(String address, long mtu, String routes) throws Exception {
        if (!consent()) throw new IOException("VPN permission withdrawn");
        Builder builder = new Builder().setSession("NetBranch").setMtu((int) mtu).addAddress(address, 32);
        for (String route : routes.split(";")) {
            String[] prefix = route.split("/");
            builder.addRoute(prefix[0], Integer.parseInt(prefix[1]));
        }
        ParcelFileDescriptor descriptor = builder.establish();
        if (descriptor == null) throw new IOException("VPN permission withdrawn");
        try {
            if (!consent()) throw new IOException("VPN permission withdrawn");
            return descriptor.detachFd();
        } finally {
            descriptor.close();
        }
    }

    @Override public void notifyState(String status, String origin, String reviewURL, String displayCode) {
        if (!retiring && active != null) view = new View(status, origin, reviewURL, displayCode);
    }
}
