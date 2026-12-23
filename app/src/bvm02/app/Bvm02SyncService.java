package bvm02.app;

import android.app.Service;
import android.bluetooth.BluetoothAdapter;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.IBinder;
import android.os.SystemClock;
import android.util.Log;

import hmgapi.client.Ble;
import hmgapi.client.HmgApi;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Lightweight, zero-parked-drain background sync service for LNEX BVM02 on Gen5W.
 *
 * <p>Lifecycle &amp; coexistence guarantees:</p>
 * <ul>
 *   <li><b>100% dormant while parked / BT off:</b> never touches {@code @hmgapi-ble} unless
 *       Bluetooth is ON and the car is awake/driving ({@code hv.ready == 1}).</li>
 *   <li><b>Cold-boot AA/CarPlay protection:</b> defers all BLE activity until system uptime
 *       reaches {@code 45 s} and Bluetooth has been ON for {@code >= 3 s}.</li>
 *   <li><b>Foreground yield:</b> immediately yields the single-central BVM02 peripheral whenever
 *       {@link MainActivity} is open in the foreground.</li>
 *   <li><b>Short burst + clean disconnect:</b> connects via HMG-API's native {@link Ble}, locks
 *       {@code 0xFFF1} read-only, pulls missed 2-minute flash history ({@code Cmd 0x02} /
 *       {@code Cmd 0x30}) plus live {@code 0xFFF2} voltage &amp; temperature, updates
 *       {@link Bvm02HandoffStore}, and immediately disconnects so zero idle radio/CPU remains.</li>
 * </ul>
 */
public final class Bvm02SyncService extends Service {

    public static final String TAG = "BVM02Sync";
    public static final String ACTION_SYNC_NOW = "bvm02.app.ACTION_SYNC_NOW";
    public static final String ACTION_FOREGROUND_CHANGED = "bvm02.app.ACTION_FOREGROUND_CHANGED";

    public static final long COLD_BOOT_DEFER_MS = 45_000L;
    public static final long BT_ON_SETTLE_MS = 3_000L;
    public static final long MIN_SYNC_INTERVAL_MS = 15L * 60L * 1000L;
    public static final long IDLE_POLL_MS = 20_000L;
    private static final int MAX_PAGES_PER_BURST = Bvm02Protocol.MAX_HISTORY_HOURS_INCREMENTAL;
    private static final int MAX_DAYS_BACK = 7;
    private static final int MAX_CONSECUTIVE_EMPTY_V2_PAGES = 6;

    private static volatile boolean uiForeground = false;

    public static void setUiForeground(Context ctx, boolean fg) {
        uiForeground = fg;
        if (ctx != null) {
            try {
                Intent i = new Intent(ctx.getApplicationContext(), Bvm02SyncService.class);
                i.setAction(ACTION_FOREGROUND_CHANGED);
                ctx.getApplicationContext().startService(i);
            } catch (Throwable ignored) {}
        }
    }

    private final Object wakeLockObj = new Object();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile boolean manualSyncRequested = false;
    private volatile long btOnSinceElapsedMs = 0L;
    private volatile long lastCompletedSyncElapsedMs = 0L;
    private volatile long lastFailureBackoffUntilMs = 0L;
    private volatile int consecutiveFailures = 0;
    private volatile Ble activeBleSession = null;
    private boolean btReceiverRegistered = false;

    private final BroadcastReceiver btReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || !BluetoothAdapter.ACTION_STATE_CHANGED.equals(intent.getAction())) {
                return;
            }
            int st = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR);
            if (st == BluetoothAdapter.STATE_ON) {
                btOnSinceElapsedMs = SystemClock.elapsedRealtime();
                wakeWorker();
            } else {
                btOnSinceElapsedMs = 0L;
                abortActiveSyncQuietly();
            }
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        running.set(true);
        try {
            BluetoothAdapter ad = BluetoothAdapter.getDefaultAdapter();
            if (ad != null && ad.isEnabled()) {
                btOnSinceElapsedMs = SystemClock.elapsedRealtime();
            }
            registerReceiver(btReceiver, new IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED));
            btReceiverRegistered = true;
        } catch (Throwable ignored) {}
        startWorker();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String act = intent != null ? intent.getAction() : null;
        if (ACTION_SYNC_NOW.equals(act)) {
            manualSyncRequested = true;
            lastFailureBackoffUntilMs = 0L;
        } else if (ACTION_FOREGROUND_CHANGED.equals(act) && uiForeground) {
            abortActiveSyncQuietly();
        }
        wakeWorker();
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        running.set(false);
        abortActiveSyncQuietly();
        if (btReceiverRegistered) {
            try { unregisterReceiver(btReceiver); } catch (Throwable ignored) {}
            btReceiverRegistered = false;
        }
        wakeWorker();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void wakeWorker() {
        synchronized (wakeLockObj) {
            wakeLockObj.notifyAll();
        }
    }

    private void waitWorker(long ms) {
        if (ms <= 0L || !running.get()) return;
        synchronized (wakeLockObj) {
            try {
                wakeLockObj.wait(ms);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void abortActiveSyncQuietly() {
        Ble s = activeBleSession;
        if (s != null) {
            try { s.close(); } catch (Throwable ignored) {}
        }
    }

    private void startWorker() {
        Thread worker = new Thread("Bvm02SyncWorker") {
            @Override
            public void run() {
                Log.i(TAG, "[bvm02-gen5w] background sync service started (v" + Bvm02Protocol.APP_VERSION + ")");
                while (running.get()) {
                    try {
                        long nowEl = SystemClock.elapsedRealtime();
                        if (uiForeground) {
                            waitWorker(5_000L);
                            continue;
                        }
                        if (nowEl < COLD_BOOT_DEFER_MS) {
                            waitWorker(Math.min(5_000L, COLD_BOOT_DEFER_MS - nowEl + 250L));
                            continue;
                        }
                        SensorStore store = new SensorStore(Bvm02SyncService.this);
                        SensorConfig sensor = pickPrimaryConfiguredSensor(store);
                        if (sensor == null) {
                            manualSyncRequested = false;
                            waitWorker(30_000L);
                            continue;
                        }
                        BluetoothAdapter ad = BluetoothAdapter.getDefaultAdapter();
                        if (ad == null || !ad.isEnabled()) {
                            btOnSinceElapsedMs = 0L;
                            waitWorker(IDLE_POLL_MS);
                            continue;
                        }
                        if (btOnSinceElapsedMs == 0L) {
                            btOnSinceElapsedMs = nowEl;
                        }
                        if ((nowEl - btOnSinceElapsedMs) < BT_ON_SETTLE_MS) {
                            waitWorker(1_000L);
                            continue;
                        }
                        if (Boolean.FALSE.equals(Ble.ownerSwitchState())) {
                            waitWorker(60_000L);
                            continue;
                        }

                        boolean force = manualSyncRequested;
                        if (!force) {
                            if (!isVehicleDrivingReady()) {
                                // Strictly dormant while parked (zero parked battery drain)
                                waitWorker(IDLE_POLL_MS);
                                continue;
                            }
                            if (lastCompletedSyncElapsedMs > 0L
                                    && (nowEl - lastCompletedSyncElapsedMs) < MIN_SYNC_INTERVAL_MS) {
                                waitWorker(IDLE_POLL_MS);
                                continue;
                            }
                            if (nowEl < lastFailureBackoffUntilMs) {
                                waitWorker(Math.min(IDLE_POLL_MS, lastFailureBackoffUntilMs - nowEl));
                                continue;
                            }
                        }

                        manualSyncRequested = false;
                        boolean ok = runOneShotSync(sensor);
                        long doneEl = SystemClock.elapsedRealtime();
                        if (ok) {
                            lastCompletedSyncElapsedMs = doneEl;
                            consecutiveFailures = 0;
                            lastFailureBackoffUntilMs = 0L;
                        } else {
                            consecutiveFailures = Math.min(6, consecutiveFailures + 1);
                            long backoffMs = Math.min(10L * 60_000L, 30_000L * (1L << (consecutiveFailures - 1)));
                            lastFailureBackoffUntilMs = doneEl + backoffMs;
                        }
                        waitWorker(IDLE_POLL_MS);
                    } catch (Throwable t) {
                        Log.w(TAG, "[bvm02-gen5w] sync loop warning: " + t.getMessage());
                        waitWorker(IDLE_POLL_MS);
                    }
                }
            }
        };
        worker.setDaemon(true);
        worker.start();
    }

    private static SensorConfig pickPrimaryConfiguredSensor(SensorStore store) {
        SensorConfig active = store.getSlot(store.getActiveSlot());
        if (active != null && active.isConfigured()) return active;
        for (int i = 0; i < SensorStore.MAX_SLOTS; i++) {
            SensorConfig c = store.getSlot(i);
            if (c != null && c.isConfigured()) return c;
        }
        return null;
    }

    private static boolean isVehicleDrivingReady() {
        try {
            HmgApi api = HmgApi.connect().timeout(1500);
            if (!api.available()) return false;
            Map<String, String> vals = api.vehicle("hv.ready", "gear.park");
            if (vals == null) return false;
            String ready = vals.get("hv.ready");
            if ("1".equals(ready) || "true".equalsIgnoreCase(ready)) {
                return true;
            }
            if ("0".equals(ready) || "false".equalsIgnoreCase(ready)) {
                return false;
            }
            String park = vals.get("gear.park");
            return "0".equals(park) || "false".equalsIgnoreCase(park);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String fmtTs(long wallMs) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US);
        return sdf.format(new Date(wallMs));
    }

    /**
     * Executes a single bounded BLE sync burst against {@code sensor} and guarantees clean
     * disconnect + session teardown on exit.
     */
    private boolean runOneShotSync(final SensorConfig sensor) {
        if (uiForeground) return false;
        final String targetMac = sensor.mac.toUpperCase(Locale.US);
        final Bvm02HandoffStore handoff = new Bvm02HandoffStore();
        final Bvm02Protocol.FrameAssembler assembler = new Bvm02Protocol.FrameAssembler();
        final StringBuilder slog = new StringBuilder(2048);
        final AtomicInteger rawChunkLogCount = new AtomicInteger(0);
        final long startWallMs = System.currentTimeMillis();
        slog.append("=== BVM02Sync v").append(Bvm02Protocol.APP_VERSION)
                .append(" @ ").append(fmtTs(startWallMs))
                .append(" mac=").append(targetMac)
                .append(" name=").append(sensor.getDisplayName()).append(" ===\n");

        final CountDownLatch gattReadyLatch = new CountDownLatch(1);
        final CountDownLatch[] mtuLatch = new CountDownLatch[1];
        final int[] negotiatedMtu = new int[] { 23 };
        final CountDownLatch[] readLatch = new CountDownLatch[1];
        final byte[][] readResult = new byte[1][];
        final CountDownLatch[] notifyEnableLatch = new CountDownLatch[1];
        final CountDownLatch[] writeLatch = new CountDownLatch[1];
        final Object frameWaitLock = new Object();
        final List<Bvm02Protocol.DecodedFrame> rxFrames = new ArrayList<Bvm02Protocol.DecodedFrame>();
        final AtomicBoolean linkClosed = new AtomicBoolean(false);
        final boolean[] hasChars = new boolean[4]; // 0=fff1, 1=fff2, 2=fff3, 3=fff4
        final int[] fff3Props = new int[] { 0x08 };

        Ble ble = null;
        try {
            Log.i(TAG, "[bvm02-gen5w] starting drive sync for " + sensor.getDisplayName() + " (" + targetMac + ")");
            ble = Ble.connect(new Ble.SimpleListener() {
                @Override
                public void onCharacteristicDiscovered(String mac, String svcUuid, String charUuid,
                                                       int valueHandle, int props, int cccdHandle) {
                    if (mac == null || !mac.equalsIgnoreCase(targetMac) || charUuid == null) return;
                    String u = charUuid.toLowerCase(Locale.US);
                    synchronized (slog) {
                        slog.append(String.format(Locale.US,
                                "CHAR %s h=0x%04x props=0x%02x cccd=0x%04x\n",
                                u, valueHandle, props, cccdHandle));
                    }
                    if (u.contains("fff1")) hasChars[0] = true;
                    else if (u.contains("fff2")) hasChars[1] = true;
                    else if (u.contains("fff3")) {
                        hasChars[2] = true;
                        fff3Props[0] = props;
                    } else if (u.contains("fff4")) hasChars[3] = true;
                }

                @Override
                public void onGattReady(String mac, int mtu) {
                    if (mac != null && mac.equalsIgnoreCase(targetMac)) {
                        negotiatedMtu[0] = Math.max(23, mtu);
                        synchronized (slog) {
                            slog.append("GATT_READY mtu=").append(negotiatedMtu[0]).append('\n');
                        }
                        gattReadyLatch.countDown();
                    }
                }

                @Override
                public void onMtuChanged(String mac, int mtu) {
                    if (mac != null && mac.equalsIgnoreCase(targetMac)) {
                        negotiatedMtu[0] = Math.max(23, mtu);
                        synchronized (slog) {
                            slog.append("MTU_CHANGED mtu=").append(negotiatedMtu[0]).append('\n');
                        }
                        CountDownLatch l = mtuLatch[0];
                        if (l != null) l.countDown();
                    }
                }

                @Override
                public void onConnectionStateChanged(String mac, boolean connected, int handleOrReason) {
                    if (!connected && mac != null && mac.equalsIgnoreCase(targetMac)) {
                        synchronized (slog) {
                            slog.append(String.format(Locale.US, "DISCONNECTED reason=0x%02x\n", handleOrReason));
                        }
                        linkClosed.set(true);
                        gattReadyLatch.countDown();
                        CountDownLatch ml = mtuLatch[0];
                        if (ml != null) ml.countDown();
                        synchronized (frameWaitLock) { frameWaitLock.notifyAll(); }
                    }
                }

                @Override
                public void onCharacteristicRead(String mac, String charUuid, byte[] value) {
                    if (mac != null && mac.equalsIgnoreCase(targetMac)) {
                        readResult[0] = value;
                        CountDownLatch l = readLatch[0];
                        if (l != null) l.countDown();
                    }
                }

                @Override
                public void onNotifyStateChanged(String mac, String charUuid, boolean enabled) {
                    if (mac != null && mac.equalsIgnoreCase(targetMac)) {
                        synchronized (slog) {
                            slog.append("NOTIFY ").append(charUuid).append(" -> ").append(enabled).append('\n');
                        }
                        CountDownLatch l = notifyEnableLatch[0];
                        if (l != null) l.countDown();
                    }
                }

                @Override
                public void onCharacteristicWrite(String mac, String charUuid) {
                    if (mac != null && mac.equalsIgnoreCase(targetMac)) {
                        CountDownLatch l = writeLatch[0];
                        if (l != null) l.countDown();
                    }
                }

                @Override
                public void onCharacteristicChanged(String mac, String charUuid, byte[] value) {
                    if (mac == null || !mac.equalsIgnoreCase(targetMac)) return;
                    if (!Bvm02Protocol.UUID_CMD_NOTIFY.equals(BleClient.expandShortUuid(charUuid))) {
                        return;
                    }
                    int idx = rawChunkLogCount.incrementAndGet();
                    if (idx <= 16) {
                        String hex = Bvm02Protocol.bytesToHex(value);
                        if (hex.length() > 140) hex = hex.substring(0, 140) + "...";
                        synchronized (slog) {
                            slog.append("RX_RAW #").append(idx).append(" (")
                                    .append(value != null ? value.length : 0).append("B): ")
                                    .append(hex).append('\n');
                        }
                    }
                    List<Bvm02Protocol.DecodedFrame> decoded = assembler.feed(value);
                    if (!decoded.isEmpty()) {
                        for (int i = 0; i < decoded.size(); i++) {
                            Bvm02Protocol.DecodedFrame f = decoded.get(i);
                            if (idx <= 16) {
                                synchronized (slog) {
                                    slog.append(String.format(Locale.US,
                                            "RX_FRAME cmd=0x%02X len=%d crc=%s\n",
                                            f.cmd, f.payload.length, f.checksumValid));
                                }
                            }
                        }
                        synchronized (frameWaitLock) {
                            rxFrames.addAll(decoded);
                            frameWaitLock.notifyAll();
                        }
                    }
                }

                @Override
                public void onError(String mac, String error) {
                    Log.w(TAG, "[bvm02-gen5w] BLE sync error: " + error);
                    synchronized (slog) {
                        slog.append("BLE_ERR: ").append(error).append('\n');
                    }
                    CountDownLatch ml = mtuLatch[0];
                    if (ml != null) ml.countDown();
                    CountDownLatch rl = readLatch[0];
                    if (rl != null) rl.countDown();
                    CountDownLatch nl = notifyEnableLatch[0];
                    if (nl != null) nl.countDown();
                    CountDownLatch wl = writeLatch[0];
                    if (wl != null) wl.countDown();
                }

                @Override
                public void onSessionClosed(String reason) {
                    synchronized (slog) {
                        slog.append("SESSION_CLOSED: ").append(reason).append('\n');
                    }
                    linkClosed.set(true);
                    gattReadyLatch.countDown();
                    CountDownLatch ml = mtuLatch[0];
                    if (ml != null) ml.countDown();
                    synchronized (frameWaitLock) { frameWaitLock.notifyAll(); }
                }
            });
            activeBleSession = ble;

            if (!ble.connectDevice(targetMac, -1, "fff0")) {
                slog.append("CONNECT_DEVICE returned false\n");
                return false;
            }
            if (!gattReadyLatch.await(14, TimeUnit.SECONDS) || linkClosed.get() || uiForeground) {
                Log.i(TAG, "[bvm02-gen5w] sync aborted/timed out awaiting GATT ready");
                slog.append("ABORT awaiting GATT ready (linkClosed=").append(linkClosed.get())
                        .append(" uiFg=").append(uiForeground).append(")\n");
                return false;
            }
            if (!hasChars[1] && !hasChars[2]) {
                Log.w(TAG, "[bvm02-gen5w] peripheral missing BVM02 0xFFF0 characteristics");
                slog.append("MISSING 0xFFF2/0xFFF3 characteristics\n");
                return false;
            }

            // Lock 0xFFF1 strictly read-only
            ble.protectCharacteristic(targetMac, "fff1");

            // 1. Negotiate ATT MTU=200 (official vendor sequence: MTU exchange before 0xFFF4 notify)
            mtuLatch[0] = new CountDownLatch(1);
            if (ble.requestMtu(targetMac, Bvm02Protocol.BVM02_REQUESTED_MTU)) {
                mtuLatch[0].await(3, TimeUnit.SECONDS);
            }
            final boolean isMtu = (negotiatedMtu[0] > 23);
            final int maxChunk = Math.max(Bvm02Protocol.BLE_ATT_DEFAULT_PAYLOAD, negotiatedMtu[0] - 3);
            slog.append("MTU effective=").append(negotiatedMtu[0])
                    .append(" isMtu=").append(isMtu)
                    .append(" maxChunk=").append(maxChunk).append('\n');

            // 2. Enable 0xFFF4 notifications
            if (hasChars[3] && !linkClosed.get() && !uiForeground) {
                notifyEnableLatch[0] = new CountDownLatch(1);
                ble.enableNotifications(targetMac, "fff4");
                notifyEnableLatch[0].await(3, TimeUnit.SECONDS);
            }

            // 3. Read firmware version on 0xFFF1
            float fwVer = 0.0f;
            int hwVer = 0;
            if (hasChars[0] && !linkClosed.get() && !uiForeground) {
                byte[] vRaw = readSync(ble, targetMac, "fff1", readLatch, readResult);
                slog.append("READ fff1: ").append(Bvm02Protocol.bytesToHex(vRaw)).append('\n');
                Bvm02Protocol.VersionInfo vi = Bvm02Protocol.parseVersionInfo(vRaw);
                if (vi != null) {
                    fwVer = vi.firmwareVersion;
                    hwVer = vi.hardwareVersion;
                }
            }

            // 4. Read live voltage & temperature on 0xFFF2
            Bvm02Protocol.RealtimeReading live = null;
            if (hasChars[1] && !linkClosed.get() && !uiForeground) {
                byte[] liveRaw = readSync(ble, targetMac, "fff2", readLatch, readResult);
                slog.append("READ fff2: ").append(Bvm02Protocol.bytesToHex(liveRaw)).append('\n');
                live = Bvm02Protocol.parseRealtimeVoltage(liveRaw);
                if (live != null) {
                    slog.append(String.format(Locale.US,
                            "LIVE parsed: %.2fV hasTemp=%s tempC=%d hw24V=%s\n",
                            live.volts, live.hasTemp, live.tempCelsius, live.hardwareIs24V));
                }
            }
            boolean is24V = sensor.resolveIs24V(live != null && live.hardwareIs24V);
            boolean fff3WithRsp = (fff3Props[0] & 0x08) != 0 || (fff3Props[0] & 0x04) == 0;

            // 5. Sync clock (0x01: GMT when isMtu, local otherwise) + Verify PIN (0x36)
            long nowMs = System.currentTimeMillis();
            if (hasChars[2] && !linkClosed.get() && !uiForeground) {
                Bvm02Protocol.DecodedFrame ack1 = sendCommandAndWait(
                        ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                        Bvm02Protocol.buildSyncTimeCmd(nowMs, isMtu), Bvm02Protocol.CMD_SYNC_TIME, 1200L,
                        slog, "0x01_SyncTime(gmt=" + isMtu + ")");
                slog.append("CMD 0x01 result: ").append(ack1 != null ? ("ACK crc=" + ack1.checksumValid) : "TIMEOUT").append('\n');

                if (Bvm02Protocol.isValidPin(sensor.pin) && !linkClosed.get() && !uiForeground) {
                    Bvm02Protocol.DecodedFrame ackPin = sendCommandAndWait(
                            ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                            Bvm02Protocol.buildVerifyPasswordCmd(sensor.pin), Bvm02Protocol.CMD_VERIFY_PASSWORD, 1200L,
                            slog, "0x36_VerifyPIN");
                    slog.append("CMD 0x36 result: ").append(ackPin != null
                            ? ("ACK byte=" + (ackPin.payload.length > 0 ? (ackPin.payload[0] & 0xFF) : -1) + " crc=" + ackPin.checksumValid)
                            : "TIMEOUT").append('\n');
                }
            }

            // 6. Incremental flash history pull: Cmd 0x30 (1-min MTU layout) whenever isMtu || fwVer >= 2.0,
            //    with automatic fallback to legacy Cmd 0x02 if Cmd 0x30(0) does not respond.
            Bvm02HandoffStore.LatestSnapshot prevSnap = handoff.readLatest();
            long prevHistorySyncMs = prevSnap != null ? prevSnap.lastHistorySyncEpochMs : 0L;
            List<Bvm02Protocol.HistorySample> flashSamples = new ArrayList<Bvm02Protocol.HistorySample>();
            int pagesPulled = 0;
            if (hasChars[2] && hasChars[3] && !linkClosed.get() && !uiForeground) {
                boolean preferV2 = (isMtu || fwVer >= 2.0f);
                slog.append("HIST watermark last_history_sync_ms=").append(prevHistorySyncMs)
                        .append(" fw=").append(String.format(Locale.US, "%.2f", fwVer))
                        .append(" isMtu=").append(isMtu)
                        .append(" preferV2=").append(preferV2).append('\n');

                boolean v2Responded = false;
                if (preferV2) {
                    long prevGtm = -1L;
                    long prevPageStartMs = 0L;
                    int emptyRun = 0;
                    for (int idx = 0; idx < MAX_PAGES_PER_BURST && !linkClosed.get() && !uiForeground; idx++) {
                        Bvm02Protocol.DecodedFrame resp = sendCommandAndWait(
                                ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                                Bvm02Protocol.buildGetHistoryV2Cmd(idx),
                                Bvm02Protocol.CMD_GET_HISTORY_V2, 2400L, idx < 3 ? slog : null, "0x30_idx" + idx);
                        if (resp == null && idx > 0 && !linkClosed.get() && !uiForeground) {
                            // Retry once on transient BLE packet drop
                            resp = sendCommandAndWait(
                                    ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                                    Bvm02Protocol.buildGetHistoryV2Cmd(idx),
                                    Bvm02Protocol.CMD_GET_HISTORY_V2, 2400L, slog, "0x30_retry" + idx);
                        }
                        if (resp == null) {
                            slog.append("HIST_V2 timeout at idx=").append(idx).append('\n');
                            break;
                        }
                        v2Responded = true;
                        pagesPulled++;
                        Bvm02Protocol.HistoryPage page = Bvm02Protocol.parseHistoryV2Response(
                                resp, idx, nowMs, is24V, prevGtm, prevPageStartMs);
                        if (idx < 3) {
                            slog.append(String.format(Locale.US,
                                    "HIST_V2 idx=%d len=%d crc=%s gtm=0x%08X (%d -> %s) pts=%d end=%s\n",
                                    idx, resp.payload.length, resp.checksumValid,
                                    page.gtmHour & 0xFFFFFFFFL, page.gtmHour,
                                    Bvm02Protocol.formatUtcHour(page.pageStartEpochMs),
                                    page.samples.size(), page.endOfHistory));
                        }
                        flashSamples.addAll(page.samples);
                        if (page.gtmHour >= 0L && page.pageStartEpochMs > 0L) {
                            prevGtm = page.gtmHour;
                            prevPageStartMs = page.pageStartEpochMs;
                        }
                        if (page.samples.isEmpty()) {
                            if (idx > 0) emptyRun++;
                        } else {
                            emptyRun = 0;
                        }
                        boolean caughtUp = prevHistorySyncMs > 0L
                                && page.pageStartEpochMs > 0L
                                && (page.pageStartEpochMs + 3_600_000L) < prevHistorySyncMs;
                        if (page.endOfHistory || caughtUp) {
                            slog.append("HIST_V2 stop idx=").append(idx)
                                    .append(" gtm=0x").append(String.format(Locale.US, "%08X", page.gtmHour & 0xFFFFFFFFL))
                                    .append(" end=").append(page.endOfHistory)
                                    .append(" caughtUp=").append(caughtUp)
                                    .append(" emptyRun=").append(emptyRun).append('\n');
                            break;
                        }
                    }
                }

                // Fallback to legacy Cmd 0x02 if non-MTU FW < 2.0 or if Cmd 0x30(0) didn't respond
                if (!v2Responded && !linkClosed.get() && !uiForeground) {
                    TimeZone tz = TimeZone.getDefault();
                    Calendar nowCal = Calendar.getInstance(tz);
                    nowCal.setTimeInMillis(nowMs);
                    int curHour = nowCal.get(Calendar.HOUR_OF_DAY);

                    int activeHistoryMode = 0; // 1=0x02(3B), 2=0x02(2B)
                    Bvm02Protocol.DecodedFrame probe3 = sendCommandAndWait(
                            ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                            Bvm02Protocol.buildGetHistoryV1Cmd(0, curHour),
                            Bvm02Protocol.CMD_GET_HISTORY_V1, 2200L, slog, "0x02_3B_probe(0," + curHour + ")");
                    if (probe3 != null) {
                        activeHistoryMode = 1;
                        pagesPulled++;
                        Bvm02Protocol.HistoryPage p0 = Bvm02Protocol.parseHistoryV1Response(
                                probe3, 0, curHour, nowMs, tz, is24V);
                        slog.append("PROBE 0x02(3B) HIT: len=").append(probe3.payload.length)
                                .append(" samples=").append(p0.samples.size()).append('\n');
                        flashSamples.addAll(p0.samples);
                    } else if (!linkClosed.get() && !uiForeground) {
                        Bvm02Protocol.DecodedFrame probe2 = sendCommandAndWait(
                                ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                                Bvm02Protocol.buildGetHistoryV1Cmd2(0, curHour),
                                Bvm02Protocol.CMD_GET_HISTORY_V1, 2000L, slog, "0x02_2B_probe(0," + curHour + ")");
                        if (probe2 != null) {
                            activeHistoryMode = 2;
                            pagesPulled++;
                            Bvm02Protocol.HistoryPage p0 = Bvm02Protocol.parseHistoryV1Response(
                                    probe2, 0, curHour, nowMs, tz, is24V);
                            slog.append("PROBE 0x02(2B) HIT: len=").append(probe2.payload.length)
                                    .append(" samples=").append(p0.samples.size()).append('\n');
                            flashSamples.addAll(p0.samples);
                        }
                    }

                    if ((activeHistoryMode == 1 || activeHistoryMode == 2) && !linkClosed.get() && !uiForeground) {
                        List<Bvm02Protocol.HistoryV1Slot> plan = Bvm02Protocol.planHistoryV1Pages(
                                prevHistorySyncMs, nowMs, tz, MAX_PAGES_PER_BURST, MAX_DAYS_BACK);
                        slog.append("HIST v1 mode=").append(activeHistoryMode)
                                .append(" planned=").append(plan.size()).append('\n');
                        for (int i = 0; i < plan.size() && !linkClosed.get() && !uiForeground; i++) {
                            Bvm02Protocol.HistoryV1Slot slot = plan.get(i);
                            if (slot.daysAgo == 0 && slot.hour == curHour) continue;
                            byte[] cmd = (activeHistoryMode == 2)
                                    ? Bvm02Protocol.buildGetHistoryV1Cmd2(slot.daysAgo, slot.hour)
                                    : Bvm02Protocol.buildGetHistoryV1Cmd(slot.daysAgo, slot.hour);
                            Bvm02Protocol.DecodedFrame resp = sendCommandAndWait(
                                    ble, targetMac, fff3WithRsp, maxChunk, writeLatch, assembler, frameWaitLock, rxFrames,
                                    cmd, Bvm02Protocol.CMD_GET_HISTORY_V1, 2200L, null, null);
                            if (resp != null) {
                                pagesPulled++;
                                Bvm02Protocol.HistoryPage page = Bvm02Protocol.parseHistoryV1Response(
                                        resp, slot.daysAgo, slot.hour, nowMs, tz, is24V);
                                flashSamples.addAll(page.samples);
                            }
                        }
                    }
                }
            }

            boolean aborted = uiForeground || linkClosed.get();
            if (aborted) {
                slog.append("SYNC ABORTED (uiFg=").append(uiForeground)
                        .append(" linkClosed=").append(linkClosed.get())
                        .append(" flashPts=").append(flashSamples.size()).append(")\n");
                if (flashSamples.isEmpty()) {
                    return false;
                }
            }

            List<Bvm02Protocol.HistorySample> toMerge = new ArrayList<Bvm02Protocol.HistorySample>(flashSamples);
            if (!aborted && live != null) {
                int chgCv = is24V ? 2640 : 1320;
                toMerge.add(new Bvm02Protocol.HistorySample(
                        System.currentTimeMillis(),
                        live.centivolts,
                        live.centivolts >= chgCv,
                        live.hasTemp,
                        live.tempCelsius));
            }

            long maxFlashEpochMs = prevHistorySyncMs;
            if (!flashSamples.isEmpty()) {
                for (int i = 0; i < flashSamples.size(); i++) {
                    long t = flashSamples.get(i).epochMs;
                    if (t > maxFlashEpochMs) maxFlashEpochMs = t;
                }
            }

            Bvm02HandoffStore.MergeResult merged = handoff.mergeHistorySamples(toMerge);
            int cv = live != null ? live.centivolts : 0;
            int soc = cv > 0 ? Bvm02Protocol.computeStateOfChargePercent(cv, is24V) : 0;
            String st = cv > 0 ? Bvm02Protocol.classifyVoltageStatus(cv, is24V).label : "";
            long doneWallMs = System.currentTimeMillis();
            long earliestMs = merged.earliestEpochMs > 0L
                    ? merged.earliestEpochMs
                    : (prevSnap != null ? prevSnap.earliestHistoryEpochMs : 0L);
            long backfillAtMs = prevSnap != null ? prevSnap.backfillAtMs : 0L;
            if (merged.backfilledOlder) {
                backfillAtMs = doneWallMs;
            }
            handoff.writeLatest(new Bvm02HandoffStore.LatestSnapshot(
                    targetMac,
                    sensor.getDisplayName(),
                    fwVer,
                    hwVer,
                    cv,
                    soc,
                    st,
                    live != null && live.hasTemp,
                    live != null ? live.tempCelsius : 0,
                    is24V,
                    doneWallMs,
                    doneWallMs,
                    merged.newestEpochMs,
                    maxFlashEpochMs,
                    earliestMs,
                    backfillAtMs,
                    merged.totalCount,
                    merged.addedCount,
                    aborted ? "bg_drive_sync_partial" : "bg_drive_sync"
            ));
            String summaryLine = String.format(Locale.US,
                    "DONE %.2fV (temp=%s) mtu=%d pages=%d flashPts=%d +%d new (%d stored) oldest=%s elapsed=%dms",
                    cv / 100.0f,
                    (live != null && live.hasTemp) ? (live.tempCelsius + "C") : "N/A",
                    negotiatedMtu[0],
                    pagesPulled,
                    flashSamples.size(),
                    merged.addedCount,
                    merged.totalCount,
                    Bvm02Protocol.formatUtcHour(earliestMs),
                    doneWallMs - startWallMs);
            slog.append(summaryLine).append('\n');
            Log.i(TAG, "[bvm02-gen5w] sync OK: " + summaryLine);
            return !aborted && (live != null || merged.addedCount > 0);
        } catch (Throwable t) {
            Log.w(TAG, "[bvm02-gen5w] sync failed: " + t.getMessage());
            synchronized (slog) {
                slog.append("EXCEPTION: ").append(t.getClass().getSimpleName())
                        .append(": ").append(t.getMessage()).append('\n');
            }
            return false;
        } finally {
            activeBleSession = null;
            if (ble != null) {
                try { ble.disconnectDevice(targetMac); } catch (Throwable ignored) {}
                try { ble.close(); } catch (Throwable ignored) {}
            }
            synchronized (slog) {
                handoff.appendSyncLog(slog.toString());
            }
        }
    }

    private static Bvm02Protocol.DecodedFrame sendCommandAndWait(
            Ble ble,
            String mac,
            boolean withRsp,
            int maxChunk,
            CountDownLatch[] writeLatch,
            Bvm02Protocol.FrameAssembler assembler,
            Object frameWaitLock,
            List<Bvm02Protocol.DecodedFrame> rxFrames,
            byte[] frame,
            int expectedCmd,
            long timeoutMs,
            StringBuilder slog,
            String label) throws InterruptedException {
        assembler.reset();
        synchronized (frameWaitLock) {
            rxFrames.clear();
        }
        if (slog != null && label != null) {
            synchronized (slog) {
                slog.append("TX ").append(label).append(" (withRsp=").append(withRsp).append("): ")
                        .append(Bvm02Protocol.bytesToHex(frame)).append('\n');
            }
        }
        writeFrameSync(ble, mac, frame, withRsp, maxChunk, writeLatch);
        return waitForFrame(frameWaitLock, rxFrames, expectedCmd, timeoutMs);
    }

    private static byte[] readSync(Ble ble, String mac, String uuid4,
                                   CountDownLatch[] latchHolder, byte[][] resultHolder) throws InterruptedException {
        resultHolder[0] = null;
        latchHolder[0] = new CountDownLatch(1);
        if (!ble.readCharacteristic(mac, uuid4)) return null;
        latchHolder[0].await(3, TimeUnit.SECONDS);
        return resultHolder[0];
    }

    private static void writeFrameSync(Ble ble, String mac, byte[] frame, boolean withRsp, int maxChunk,
                                       CountDownLatch[] latchHolder) throws InterruptedException {
        List<byte[]> chunks = Bvm02Protocol.splitIntoBleChunks(frame, maxChunk);
        for (int i = 0; i < chunks.size(); i++) {
            latchHolder[0] = new CountDownLatch(1);
            ble.writeCharacteristic(mac, "fff3", chunks.get(i), withRsp);
            latchHolder[0].await(2500, TimeUnit.MILLISECONDS);
        }
    }

    private static Bvm02Protocol.DecodedFrame waitForFrame(
            Object lock, List<Bvm02Protocol.DecodedFrame> queue, int expectedCmd, long timeoutMs)
            throws InterruptedException {
        long deadline = SystemClock.elapsedRealtime() + timeoutMs;
        synchronized (lock) {
            while (true) {
                for (int i = 0; i < queue.size(); i++) {
                    Bvm02Protocol.DecodedFrame f = queue.get(i);
                    if (f.cmd == expectedCmd) {
                        queue.remove(i);
                        return f;
                    }
                }
                long rem = deadline - SystemClock.elapsedRealtime();
                if (rem <= 0L) return null;
                lock.wait(rem);
            }
        }
    }
}
