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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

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
    private static final int MAX_PAGES_PER_BURST = 48;
    private static final int MAX_DAYS_BACK = 7;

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

    /**
     * Executes a single bounded BLE sync burst against {@code sensor} and guarantees clean
     * disconnect + session teardown on exit.
     */
    private boolean runOneShotSync(final SensorConfig sensor) {
        if (uiForeground) return false;
        final String targetMac = sensor.mac.toUpperCase(Locale.US);
        final Bvm02HandoffStore handoff = new Bvm02HandoffStore();
        final Bvm02Protocol.FrameAssembler assembler = new Bvm02Protocol.FrameAssembler();

        final CountDownLatch gattReadyLatch = new CountDownLatch(1);
        final CountDownLatch[] readLatch = new CountDownLatch[1];
        final byte[][] readResult = new byte[1][];
        final CountDownLatch[] notifyEnableLatch = new CountDownLatch[1];
        final CountDownLatch[] writeLatch = new CountDownLatch[1];
        final Object frameWaitLock = new Object();
        final List<Bvm02Protocol.DecodedFrame> rxFrames = new ArrayList<Bvm02Protocol.DecodedFrame>();
        final AtomicBoolean linkClosed = new AtomicBoolean(false);
        final boolean[] hasChars = new boolean[4]; // 0=fff1, 1=fff2, 2=fff3, 3=fff4

        Ble ble = null;
        try {
            Log.i(TAG, "[bvm02-gen5w] starting drive sync for " + sensor.getDisplayName() + " (" + targetMac + ")");
            ble = Ble.connect(new Ble.SimpleListener() {
                @Override
                public void onCharacteristicDiscovered(String mac, String svcUuid, String charUuid,
                                                       int valueHandle, int props, int cccdHandle) {
                    if (mac == null || !mac.equalsIgnoreCase(targetMac) || charUuid == null) return;
                    String u = charUuid.toLowerCase(Locale.US);
                    if (u.contains("fff1")) hasChars[0] = true;
                    else if (u.contains("fff2")) hasChars[1] = true;
                    else if (u.contains("fff3")) hasChars[2] = true;
                    else if (u.contains("fff4")) hasChars[3] = true;
                }

                @Override
                public void onGattReady(String mac, int mtu) {
                    if (mac != null && mac.equalsIgnoreCase(targetMac)) {
                        gattReadyLatch.countDown();
                    }
                }

                @Override
                public void onConnectionStateChanged(String mac, boolean connected, int handleOrReason) {
                    if (!connected && mac != null && mac.equalsIgnoreCase(targetMac)) {
                        linkClosed.set(true);
                        gattReadyLatch.countDown();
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
                    List<Bvm02Protocol.DecodedFrame> decoded = assembler.feed(value);
                    if (!decoded.isEmpty()) {
                        synchronized (frameWaitLock) {
                            rxFrames.addAll(decoded);
                            frameWaitLock.notifyAll();
                        }
                    }
                }

                @Override
                public void onError(String mac, String error) {
                    Log.w(TAG, "[bvm02-gen5w] BLE sync error: " + error);
                    CountDownLatch rl = readLatch[0];
                    if (rl != null) rl.countDown();
                    CountDownLatch nl = notifyEnableLatch[0];
                    if (nl != null) nl.countDown();
                    CountDownLatch wl = writeLatch[0];
                    if (wl != null) wl.countDown();
                }

                @Override
                public void onSessionClosed(String reason) {
                    linkClosed.set(true);
                    gattReadyLatch.countDown();
                    synchronized (frameWaitLock) { frameWaitLock.notifyAll(); }
                }
            });
            activeBleSession = ble;

            if (!ble.connectDevice(targetMac, -1, "fff0")) {
                return false;
            }
            if (!gattReadyLatch.await(14, TimeUnit.SECONDS) || linkClosed.get() || uiForeground) {
                Log.i(TAG, "[bvm02-gen5w] sync aborted/timed out awaiting GATT ready");
                return false;
            }
            if (!hasChars[1] && !hasChars[2]) {
                Log.w(TAG, "[bvm02-gen5w] peripheral missing BVM02 0xFFF0 characteristics");
                return false;
            }

            // Lock 0xFFF1 strictly read-only
            ble.protectCharacteristic(targetMac, "fff1");

            // 1. Enable 0xFFF4 notifications
            if (hasChars[3]) {
                notifyEnableLatch[0] = new CountDownLatch(1);
                ble.enableNotifications(targetMac, "fff4");
                notifyEnableLatch[0].await(3, TimeUnit.SECONDS);
            }

            // 2. Read firmware version on 0xFFF1
            float fwVer = 0.0f;
            int hwVer = 0;
            if (hasChars[0]) {
                byte[] vRaw = readSync(ble, targetMac, "fff1", readLatch, readResult);
                Bvm02Protocol.VersionInfo vi = Bvm02Protocol.parseVersionInfo(vRaw);
                if (vi != null) {
                    fwVer = vi.firmwareVersion;
                    hwVer = vi.hardwareVersion;
                }
            }

            // 3. Read live voltage & temperature on 0xFFF2
            Bvm02Protocol.RealtimeReading live = null;
            if (hasChars[1]) {
                byte[] liveRaw = readSync(ble, targetMac, "fff2", readLatch, readResult);
                live = Bvm02Protocol.parseRealtimeVoltage(liveRaw);
            }
            boolean is24V = sensor.resolveIs24V(live != null && live.hardwareIs24V);

            // 4. Sync clock (0x01) + Verify PIN (0x36)
            long nowMs = System.currentTimeMillis();
            if (hasChars[2]) {
                writeFrameSync(ble, targetMac, Bvm02Protocol.buildSyncTimeCmd(nowMs, false), writeLatch);
                waitForFrame(frameWaitLock, rxFrames, Bvm02Protocol.CMD_SYNC_TIME, 1200L);
                if (Bvm02Protocol.isValidPin(sensor.pin)) {
                    writeFrameSync(ble, targetMac, Bvm02Protocol.buildVerifyPasswordCmd(sensor.pin), writeLatch);
                    waitForFrame(frameWaitLock, rxFrames, Bvm02Protocol.CMD_VERIFY_PASSWORD, 1200L);
                }
            }

            // 5. Incremental flash history pull (Cmd 0x02 for FW < 2.0, Cmd 0x30 for FW >= 2.0)
            List<Bvm02Protocol.HistorySample> fetched = new ArrayList<Bvm02Protocol.HistorySample>();
            if (hasChars[2] && hasChars[3] && !linkClosed.get() && !uiForeground) {
                long watermarkMs = handoff.getLastHistoryEpochMs();
                int rawLogged = 0;
                if (fwVer < 2.0f) {
                    List<Bvm02Protocol.HistoryV1Slot> plan = Bvm02Protocol.planHistoryV1Pages(
                            watermarkMs, nowMs, TimeZone.getDefault(), MAX_PAGES_PER_BURST, MAX_DAYS_BACK);
                    for (int i = 0; i < plan.size() && !linkClosed.get() && !uiForeground; i++) {
                        Bvm02Protocol.HistoryV1Slot slot = plan.get(i);
                        synchronized (frameWaitLock) { rxFrames.clear(); }
                        writeFrameSync(ble, targetMac,
                                Bvm02Protocol.buildGetHistoryV1Cmd(slot.daysAgo, slot.hour), writeLatch);
                        Bvm02Protocol.DecodedFrame resp = waitForFrame(
                                frameWaitLock, rxFrames, Bvm02Protocol.CMD_GET_HISTORY_V1, 2200L);
                        if (resp != null) {
                            if (rawLogged < 2) {
                                rawLogged++;
                                Log.i(TAG, String.format(Locale.US,
                                        "[bvm02-gen5w] hist v1 d=%d h=%d len=%d crc=%s raw=%s",
                                        slot.daysAgo, slot.hour, resp.payload.length, resp.checksumValid, resp.rawHex));
                            }
                            Bvm02Protocol.HistoryPage page = Bvm02Protocol.parseHistoryV1Response(
                                    resp, slot.daysAgo, slot.hour, nowMs, TimeZone.getDefault(), is24V);
                            fetched.addAll(page.samples);
                        }
                    }
                } else {
                    for (int idx = 0; idx < MAX_PAGES_PER_BURST && !linkClosed.get() && !uiForeground; idx++) {
                        synchronized (frameWaitLock) { rxFrames.clear(); }
                        writeFrameSync(ble, targetMac, Bvm02Protocol.buildGetHistoryV2Cmd(idx), writeLatch);
                        Bvm02Protocol.DecodedFrame resp = waitForFrame(
                                frameWaitLock, rxFrames, Bvm02Protocol.CMD_GET_HISTORY_V2, 2200L);
                        if (resp == null) break;
                        if (rawLogged < 2) {
                            rawLogged++;
                            Log.i(TAG, String.format(Locale.US,
                                    "[bvm02-gen5w] hist v2 idx=%d len=%d crc=%s raw=%s",
                                    idx, resp.payload.length, resp.checksumValid, resp.rawHex));
                        }
                        Bvm02Protocol.HistoryPage page = Bvm02Protocol.parseHistoryV2Response(resp, idx, nowMs, is24V);
                        fetched.addAll(page.samples);
                        if (page.endOfHistory) break;
                    }
                }
            }

            if (live != null) {
                int chgCv = is24V ? 2640 : 1320;
                fetched.add(new Bvm02Protocol.HistorySample(
                        System.currentTimeMillis(),
                        live.centivolts,
                        live.centivolts >= chgCv,
                        live.hasTemp,
                        live.tempCelsius));
            }

            Bvm02HandoffStore.MergeResult merged = handoff.mergeHistorySamples(fetched);
            int cv = live != null ? live.centivolts : 0;
            int soc = cv > 0 ? Bvm02Protocol.computeStateOfChargePercent(cv, is24V) : 0;
            String st = cv > 0 ? Bvm02Protocol.classifyVoltageStatus(cv, is24V).label : "";
            long doneWallMs = System.currentTimeMillis();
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
                    merged.totalCount,
                    merged.addedCount,
                    "bg_drive_sync"
            ));
            Log.i(TAG, String.format(Locale.US,
                    "[bvm02-gen5w] sync OK: %.2fV (temp=%s) +%d new pts (%d stored, FW v%.2f)",
                    cv / 100.0f,
                    (live != null && live.hasTemp) ? (live.tempCelsius + "C") : "N/A",
                    merged.addedCount,
                    merged.totalCount,
                    fwVer));
            return live != null || merged.addedCount > 0;
        } catch (Throwable t) {
            Log.w(TAG, "[bvm02-gen5w] sync failed: " + t.getMessage());
            return false;
        } finally {
            activeBleSession = null;
            if (ble != null) {
                try { ble.disconnectDevice(targetMac); } catch (Throwable ignored) {}
                try { ble.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static byte[] readSync(Ble ble, String mac, String uuid4,
                                   CountDownLatch[] latchHolder, byte[][] resultHolder) throws InterruptedException {
        resultHolder[0] = null;
        latchHolder[0] = new CountDownLatch(1);
        if (!ble.readCharacteristic(mac, uuid4)) return null;
        latchHolder[0].await(3, TimeUnit.SECONDS);
        return resultHolder[0];
    }

    private static void writeFrameSync(Ble ble, String mac, byte[] frame,
                                       CountDownLatch[] latchHolder) throws InterruptedException {
        List<byte[]> chunks = Bvm02Protocol.splitIntoBleChunks(frame, Bvm02Protocol.BLE_ATT_DEFAULT_PAYLOAD);
        for (int i = 0; i < chunks.size(); i++) {
            latchHolder[0] = new CountDownLatch(1);
            ble.writeCharacteristic(mac, "fff3", chunks.get(i), true);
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
