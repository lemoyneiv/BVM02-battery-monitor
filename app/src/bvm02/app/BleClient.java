package bvm02.app;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import hmgapi.client.Ble;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Gen5W Bluetooth LE Scanner &amp; Serialized GATT Client for LNEX BVM02 built directly on
 * HMG-API's native BLE Central ({@code @hmgapi-ble}, {@link Ble}, up to 4 concurrent links).
 *
 * <p>Key architectural safeguards:</p>
 * <ul>
 *   <li>Uses {@link Ble} ({@code "ble": {"central": true}}) so BVM02 coexists cleanly alongside
 *       {@code brake-indicator-gen5w} and other BLE mods with zero runtime hooks or JNI libraries.</li>
 *   <li>Immediately locks {@code 0xFFF1} read-only via {@link Ble#protectCharacteristic} upon GATT
 *       discovery to prevent accidental OTA bootloader writes.</li>
 *   <li>Filters inbound notifications strictly to {@code 0xFFF4}, silently ignoring FW v1.14's
 *       unsolicited 10 Hz {@code 0x180F} Battery Service notifications.</li>
 *   <li>Supports live {@code 0xFFF2} voltage/temperature polling AND incremental Phase 2 on-sensor
 *       flash history sync ({@code Cmd 0x02} for FW &lt; 2.0, {@code Cmd 0x30} for FW &gt;= 2.0)
 *       with shared handoff persistence via {@link Bvm02HandoffStore}.</li>
 * </ul>
 */
public final class BleClient {

    public static final long SCAN_DURATION_MS = 12000L;
    public static final long VOLTAGE_POLL_INTERVAL_MS = 1500L;
    private static final long GATT_OP_TIMEOUT_MS = 3500L;
    private static final long CONNECT_TIMEOUT_MS = 15000L;
    private static final long HISTORY_PAGE_TIMEOUT_MS = 2800L;
    private static final int MAX_HISTORY_PAGES_INCREMENTAL = Bvm02Protocol.MAX_HISTORY_HOURS_INCREMENTAL;
    private static final int MAX_HISTORY_PAGES_FULL = Bvm02Protocol.MAX_HISTORY_HOURS_FULL;
    private static final int MAX_HISTORY_DAYS_INCREMENTAL = 7;
    private static final int MAX_HISTORY_DAYS_FULL = 30;
    private static final int MAX_CONSECUTIVE_EMPTY_V2_PAGES = 6;

    public enum ConnState {
        DISCONNECTED,
        CONNECTING,
        DISCOVERING,
        HANDSHAKING,
        STREAMING
    }

    public static final class ScannedDevice {
        public final String mac;
        public final String name;
        public final int rssi;
        public final boolean bvm02Match;
        public final boolean hasServiceFff0;
        public final String advHexPreview;
        public final long lastSeenElapsedMs;
        public final int deviceType;
        public final boolean viaDiscoveryFallback;

        public ScannedDevice(String mac, String name, int rssi, boolean bvm02Match,
                             boolean hasServiceFff0, String advHexPreview, long lastSeenElapsedMs) {
            this(mac, name, rssi, bvm02Match, hasServiceFff0, advHexPreview,
                    lastSeenElapsedMs, BluetoothDevice.DEVICE_TYPE_LE, false);
        }

        public ScannedDevice(String mac, String name, int rssi, boolean bvm02Match,
                             boolean hasServiceFff0, String advHexPreview, long lastSeenElapsedMs,
                             int deviceType, boolean viaDiscoveryFallback) {
            this.mac = mac;
            this.name = name;
            this.rssi = rssi;
            this.bvm02Match = bvm02Match;
            this.hasServiceFff0 = hasServiceFff0;
            this.advHexPreview = advHexPreview;
            this.lastSeenElapsedMs = lastSeenElapsedMs;
            this.deviceType = deviceType;
            this.viaDiscoveryFallback = viaDiscoveryFallback;
        }
    }

    public static final class HistorySyncStatus {
        public final boolean inProgress;
        public final boolean fullMode;
        public final boolean cancelled;
        public final int pagesDone;
        public final int pagesTarget;
        public final int samplesFound;
        public final int addedSamples;
        public final int totalSamples;
        public final long oldestEpochMs;
        public final int negotiatedMtu;
        public final String protocolLabel;
        public final String summary;

        public HistorySyncStatus(
                boolean inProgress,
                boolean fullMode,
                boolean cancelled,
                int pagesDone,
                int pagesTarget,
                int samplesFound,
                int addedSamples,
                int totalSamples,
                long oldestEpochMs,
                int negotiatedMtu,
                String protocolLabel,
                String summary) {
            this.inProgress = inProgress;
            this.fullMode = fullMode;
            this.cancelled = cancelled;
            this.pagesDone = pagesDone;
            this.pagesTarget = pagesTarget;
            this.samplesFound = samplesFound;
            this.addedSamples = addedSamples;
            this.totalSamples = totalSamples;
            this.oldestEpochMs = oldestEpochMs;
            this.negotiatedMtu = negotiatedMtu;
            this.protocolLabel = protocolLabel != null ? protocolLabel : "";
            this.summary = summary != null ? summary : "";
        }
    }

    public interface Listener {
        void onScanStateChanged(boolean scanning, String summary);
        void onScanResultsUpdated(List<ScannedDevice> devices);
        void onConnectionStateChanged(ConnState state, SensorConfig sensor, String statusText);
        void onRealtimeVoltage(SensorConfig sensor, Bvm02Protocol.RealtimeReading reading,
                               boolean resolvedIs24V, int socPercent, Bvm02Protocol.HealthStatus health);
        void onSensorMetadataUpdated(SensorConfig sensor, float fwVersion, int hwVersion, String remoteName);
        void onPasswordResult(SensorConfig sensor, boolean accepted);
        void onHistorySyncProgress(SensorConfig sensor, HistorySyncStatus status);
    }

    private enum OpKind {
        REQUEST_MTU,
        ENABLE_NOTIFY,
        READ_CHAR,
        WRITE_CHAR,
        SYNC_TIME
    }

    private static final class GattOp {
        final OpKind kind;
        final UUID charUuid;
        final byte[] writePayload;
        final String label;

        GattOp(OpKind kind, UUID charUuid, byte[] writePayload, String label) {
            this.kind = kind;
            this.charUuid = charUuid;
            this.writePayload = writePayload;
            this.label = label;
        }
    }

    private final Context appContext;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Listener listener;
    private final Bvm02HandoffStore handoffStore;

    private BluetoothManager btManager;
    private BluetoothAdapter btAdapter;

    // HMG-API @hmgapi-ble session & scanner state (guarded on mainHandler)
    private volatile Ble bleSession = null;
    private boolean sessionOpening = false;
    private Runnable pendingSessionReadyAction = null;
    private boolean isScanning = false;
    private final Map<String, ScannedDevice> scannedMap = new LinkedHashMap<String, ScannedDevice>();
    private final Map<String, Integer> knownAddrTypes = new LinkedHashMap<String, Integer>();

    // Active GATT connection state (guarded on mainHandler)
    private final AtomicInteger connGeneration = new AtomicInteger(0);
    private ConnState connState = ConnState.DISCONNECTED;
    private SensorConfig activeSensor = null;
    private String activeMac = "";
    private boolean gattReady = false;
    private int negotiatedMtu = 23;
    private boolean isMtuMode = false;
    private String lastHandshakeNote = "";
    private final Map<UUID, Integer> discoveredCharProps = new LinkedHashMap<UUID, Integer>();
    private final Bvm02Protocol.FrameAssembler rxAssembler = new Bvm02Protocol.FrameAssembler();

    // Discovered metadata & counters
    private float activeFwVersion = 0.0f;
    private int activeHwVersion = 0;
    private String activeRemoteName = "";
    private boolean lastHardware24V = false;
    private Bvm02Protocol.RealtimeReading lastReading = null;
    private long lastHandoffWriteElapsedMs = 0L;
    private int rxReadCount = 0;
    private int rxNotifyCount = 0;
    private int txWriteCount = 0;
    private int gattErrorCount = 0;

    // Serialized GATT operation queue
    private final List<GattOp> opQueue = new ArrayList<GattOp>();
    private GattOp inflightOp = null;

    // Flash history download state (incremental 24/7 or full Sync All)
    private boolean historySyncInProgress = false;
    private boolean historyFullMode = false;
    private boolean historyUseV2 = false;
    private boolean historyTriedFallback = false;
    private int historyMaxPages = MAX_HISTORY_PAGES_INCREMENTAL;
    private int historyTargetPages = 0;
    private int historyPagesCompleted = 0;
    private int historyPageRetries = 0;
    private int historyConsecutiveEmpty = 0;
    private long historyWatermarkMs = 0L;
    private long historyPrevGtm = -1L;
    private long historyPrevPageStartMs = 0L;
    private long historyOldestEpochMs = 0L;
    private long historySyncStartWallMs = 0L;
    private StringBuilder uiSyncLog = null;
    private final List<Bvm02Protocol.HistoryV1Slot> pendingV1Slots = new ArrayList<Bvm02Protocol.HistoryV1Slot>();
    private Bvm02Protocol.HistoryV1Slot activeV1Slot = null;
    private int activeV2Index = 0;
    private int historyPagesRequested = 0;
    private int historyPagesLoggedRaw = 0;
    private final List<Bvm02Protocol.HistorySample> collectedHistory = new ArrayList<Bvm02Protocol.HistorySample>();
    private long historySyncNowMs = 0L;

    public BleClient(Context context, Listener listener) {
        this(context, listener, new Bvm02HandoffStore());
    }

    public BleClient(Context context, Listener listener, Bvm02HandoffStore handoffStore) {
        this.appContext = context.getApplicationContext();
        this.listener = listener;
        this.handoffStore = handoffStore != null ? handoffStore : new Bvm02HandoffStore();
        refreshAdapterReferences();
    }

    private void refreshAdapterReferences() {
        try {
            Object svc = appContext.getSystemService(Context.BLUETOOTH_SERVICE);
            if (svc instanceof BluetoothManager) {
                btManager = (BluetoothManager) svc;
                btAdapter = btManager.getAdapter();
            }
            if (btAdapter == null) {
                btAdapter = BluetoothAdapter.getDefaultAdapter();
            }
        } catch (Throwable t) {
            DiagLogger.log("BT_ERR", "Error obtaining BluetoothAdapter: " + t.getMessage());
        }
    }

    public boolean isAdapterAvailable() {
        refreshAdapterReferences();
        return btAdapter != null;
    }

    public boolean isAdapterEnabled() {
        refreshAdapterReferences();
        try {
            return btAdapter != null && btAdapter.isEnabled();
        } catch (Throwable t) {
            return false;
        }
    }

    public boolean requestEnableAdapter() {
        refreshAdapterReferences();
        if (btAdapter == null) return false;
        try {
            boolean ok = btAdapter.enable();
            DiagLogger.log("BT_ADAPTER", "Requested BluetoothAdapter.enable() -> " + ok);
            return ok;
        } catch (Throwable t) {
            DiagLogger.log("BT_ERR", "BluetoothAdapter.enable() failed: " + t.getMessage());
            return false;
        }
    }

    public ConnState getConnectionState() {
        return connState;
    }

    public SensorConfig getActiveSensor() {
        return activeSensor;
    }

    public boolean isScanning() {
        return isScanning;
    }

    public boolean isUsingDiscoveryFallback() {
        return false;
    }

    public boolean isHistorySyncInProgress() {
        return historySyncInProgress;
    }

    public boolean isFullHistorySyncActive() {
        return historySyncInProgress && historyFullMode;
    }

    public int getNegotiatedMtu() {
        return negotiatedMtu;
    }

    public boolean isMtuMode() {
        return isMtuMode;
    }

    public String buildHardwareSummary() {
        refreshAdapterReferences();
        StringBuilder sb = new StringBuilder(520);
        boolean hasFeatureXml = false;
        try {
            hasFeatureXml = appContext.getPackageManager()
                    .hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE);
        } catch (Throwable ignored) {}

        if (btAdapter == null) {
            sb.append("Adapter: NULL (Bluetooth hardware unavailable on this build)\n");
            sb.append("feature_bluetooth_le XML: ").append(hasFeatureXml);
            return sb.toString();
        }

        String name = "?";
        String addr = "?";
        int state = -1;
        int hfp = BluetoothProfile.STATE_DISCONNECTED;
        int a2dp = BluetoothProfile.STATE_DISCONNECTED;
        int bondedCount = 0;
        try {
            name = String.valueOf(btAdapter.getName());
            addr = String.valueOf(btAdapter.getAddress());
            state = btAdapter.getState();
            hfp = btAdapter.getProfileConnectionState(BluetoothProfile.HEADSET);
            a2dp = btAdapter.getProfileConnectionState(BluetoothProfile.A2DP);
            Set<BluetoothDevice> bonded = btAdapter.getBondedDevices();
            if (bonded != null) bondedCount = bonded.size();
        } catch (Throwable t) {
            sb.append("Adapter query warning: ").append(t.getMessage()).append('\n');
        }

        boolean sessionOpen = bleSession != null && bleSession.isOpen();
        Boolean ownerBle = Ble.ownerSwitchState();
        sb.append("Adapter: ").append(name).append(" [").append(addr).append("]  State=").append(adapterStateStr(state))
                .append("  BLE_XML=").append(hasFeatureXml).append('\n');
        sb.append("Classic BT Coexistence: HFP=").append(profileStateStr(hfp))
                .append("  A2DP=").append(profileStateStr(a2dp))
                .append("  Bonded=").append(bondedCount).append('\n');
        sb.append("BLE Transport: HMG-API Native @hmgapi-ble (")
                .append(sessionOpen ? "OPEN" : "STANDBY")
                .append(", owner_ble=").append(ownerBle != null ? ownerBle : "unknown")
                .append(", MTU=").append(negotiatedMtu).append(")\n");
        sb.append("GATT Session: ").append(connState.name())
                .append(activeSensor != null ? (" (" + activeSensor.mac + ")") : "")
                .append("  |  Reads=").append(rxReadCount)
                .append("  Notifies=").append(rxNotifyCount)
                .append("  Writes=").append(txWriteCount)
                .append("  Errs=").append(gattErrorCount);
        return sb.toString();
    }

    // ================= HMG-API @hmgapi-ble SESSION LIFECYCLE =================

    private void ensureBleSessionAndRun(final Runnable onReady) {
        if (bleSession != null && bleSession.isOpen()) {
            onReady.run();
            return;
        }
        pendingSessionReadyAction = onReady;
        if (sessionOpening) {
            return;
        }
        sessionOpening = true;

        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    final Ble[] holder = new Ble[1];
                    Ble opened = Ble.connect(new Ble.SimpleListener() {
                        @Override
                        public void onScanStateChanged(final boolean scanning) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    handleScanStateChanged(scanning);
                                }
                            });
                        }

                        @Override
                        public void onAdvertisement(final Ble.AdvRecord record) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    handleAdvertisement(record);
                                }
                            });
                        }

                        @Override
                        public void onConnectionStateChanged(final String mac, final boolean connected, final int handleOrReason) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    handleConnectionState(mac, connected, handleOrReason);
                                }
                            });
                        }

                        @Override
                        public void onMtuChanged(final String mac, final int mtu) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    handleMtuChanged(mac, mtu);
                                }
                            });
                        }

                        @Override
                        public void onCharacteristicDiscovered(final String mac, final String serviceUuid,
                                                               final String charUuid, final int valueHandle,
                                                               final int properties, final int cccdHandle) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    if (mac != null && mac.equalsIgnoreCase(activeMac)) {
                                        UUID u = expandShortUuid(charUuid);
                                        if (u != null) {
                                            discoveredCharProps.put(u, Integer.valueOf(properties));
                                        }
                                        DiagLogger.log("GATT_TABLE", "Discovered " + shortUuid(u)
                                                + " in svc=" + serviceUuid + " props=0x" + Integer.toHexString(properties));
                                    }
                                }
                            });
                        }

                        @Override
                        public void onGattReady(final String mac, final int mtu) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    handleGattReady(mac, mtu);
                                }
                            });
                        }

                        @Override
                        public void onCharacteristicRead(final String mac, final String charUuid, final byte[] value) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    if (activeSensor != null && mac != null && mac.equalsIgnoreCase(activeMac)) {
                                        UUID u = expandShortUuid(charUuid);
                                        rxReadCount++;
                                        if (u != null) {
                                            handleCharacteristicReadData(activeSensor, u, value != null ? value : new byte[0]);
                                        }
                                    }
                                    completeInflightOp();
                                }
                            });
                        }

                        @Override
                        public void onCharacteristicWrite(final String mac, final String charUuid) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    txWriteCount++;
                                    completeInflightOp();
                                }
                            });
                        }

                        @Override
                        public void onNotifyStateChanged(final String mac, final String charUuid, final boolean enabled) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    DiagLogger.log("GATT_OP", "Notify " + charUuid + " -> " + (enabled ? "ENABLED" : "DISABLED"));
                                    completeInflightOp();
                                }
                            });
                        }

                        @Override
                        public void onCharacteristicChanged(final String mac, final String charUuid, final byte[] value) {
                            // Strictly ignore FW v1.14's unsolicited 10 Hz 0x180F Battery Service notifications
                            final UUID u = expandShortUuid(charUuid);
                            if (!Bvm02Protocol.UUID_CMD_NOTIFY.equals(u)) {
                                return;
                            }
                            final byte[] copy = copyBytes(value);
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    if (activeSensor != null && mac != null && mac.equalsIgnoreCase(activeMac)) {
                                        rxNotifyCount++;
                                        handleCharacteristicNotification(activeSensor, u, copy);
                                    }
                                }
                            });
                        }

                        @Override
                        public void onError(final String mac, final String error) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    handleBleError(mac, error);
                                }
                            });
                        }

                        @Override
                        public void onSessionClosed(final String reason) {
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (bleSession != holder[0]) return;
                                    bleSession = null;
                                    sessionOpening = false;
                                    pendingSessionReadyAction = null;
                                    gattReady = false;
                                    discoveredCharProps.clear();
                                    cancelHistorySyncInternal("BLE session closed (" + reason + ")");
                                    DiagLogger.log("BT_BRIDGE", "@hmgapi-ble session closed: " + reason);
                                    if (isScanning) {
                                        isScanning = false;
                                        mainHandler.removeCallbacks(stopScanTimeoutRunnable);
                                        listener.onScanStateChanged(false, "@hmgapi-ble closed (" + reason + ")");
                                    }
                                    if (connState != ConnState.DISCONNECTED) {
                                        SensorConfig prev = activeSensor;
                                        closeGattInternal();
                                        updateConnState(ConnState.DISCONNECTED, prev, "BLE session closed (" + reason + ")");
                                    }
                                }
                            });
                        }
                    });
                    holder[0] = opened;
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            bleSession = opened;
                            sessionOpening = false;
                            DiagLogger.log("BT_BRIDGE", "Connected to HMG-API native @hmgapi-ble central");
                            Runnable r = pendingSessionReadyAction;
                            pendingSessionReadyAction = null;
                            if (r != null) {
                                r.run();
                            }
                        }
                    });
                } catch (final Throwable err) {
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            sessionOpening = false;
                            pendingSessionReadyAction = null;
                            String msg = err.getMessage() != null ? err.getMessage() : err.getClass().getSimpleName();
                            DiagLogger.log("BT_BRIDGE", "@hmgapi-ble connect failed: " + msg);
                            if (isScanning) {
                                isScanning = false;
                                mainHandler.removeCallbacks(stopScanTimeoutRunnable);
                                listener.onScanStateChanged(false, msg);
                            }
                            if (connState != ConnState.DISCONNECTED) {
                                SensorConfig prev = activeSensor;
                                closeGattInternal();
                                updateConnState(ConnState.DISCONNECTED, prev, msg);
                            }
                        }
                    });
                }
            }
        }, "Bvm02BleOpen");
        t.setDaemon(true);
        t.start();
    }

    // ================= BLE SCANNING =================

    private final Runnable stopScanTimeoutRunnable = new Runnable() {
        @Override
        public void run() {
            if (isScanning) {
                DiagLogger.log("BLE_SCAN", "@hmgapi-ble scan completed. Peripherals seen: " + scannedMap.size());
                stopScan();
            }
        }
    };

    public void startScan() {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                refreshAdapterReferences();
                if (btAdapter == null) {
                    listener.onScanStateChanged(false, "Bluetooth hardware adapter unavailable.");
                    return;
                }
                if (!isAdapterEnabled()) {
                    listener.onScanStateChanged(false, "Bluetooth is OFF — enable Bluetooth on head unit.");
                    return;
                }
                if (isScanning) {
                    stopScanInternal(false);
                }

                scannedMap.clear();
                listener.onScanResultsUpdated(Collections.<ScannedDevice>emptyList());
                isScanning = true;
                DiagLogger.log("BLE_SCAN", "Starting BLE active scan via HMG-API @hmgapi-ble (12s)...");
                listener.onScanStateChanged(true, "Connecting to HMG-API @hmgapi-ble scanner...");
                mainHandler.removeCallbacks(stopScanTimeoutRunnable);
                mainHandler.postDelayed(stopScanTimeoutRunnable, SCAN_DURATION_MS + 1500L);

                ensureBleSessionAndRun(new Runnable() {
                    @Override
                    public void run() {
                        if (!isScanning || bleSession == null || !bleSession.isOpen()) return;
                        bleSession.startScan();
                    }
                });
            }
        });
    }

    public void stopScan() {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                stopScanInternal(true);
            }
        });
    }

    private void stopScanInternal(boolean notifyUi) {
        mainHandler.removeCallbacks(stopScanTimeoutRunnable);
        boolean wasScanning = isScanning;
        isScanning = false;
        if (wasScanning) {
            pendingSessionReadyAction = null;
            if (bleSession != null && bleSession.isOpen()) {
                bleSession.stopScan();
                DiagLogger.log("BLE_SCAN", "Stopped @hmgapi-ble scan.");
            }
        }
        if (notifyUi || wasScanning) {
            int bvmCount = 0;
            for (ScannedDevice d : scannedMap.values()) {
                if (d.bvm02Match) bvmCount++;
            }
            listener.onScanStateChanged(false, "Scan finished: " + bvmCount + " BVM02 match(es), "
                    + scannedMap.size() + " BLE peripheral(s) seen.");
        }
    }

    private void handleScanStateChanged(boolean scanning) {
        if (scanning && isScanning) {
            DiagLogger.log("BLE_SCAN", "@hmgapi-ble LE active scan running (12s)...");
            listener.onScanStateChanged(true, "Scanning BLE peripherals via @hmgapi-ble (12s)...");
        }
    }

    private void handleAdvertisement(Ble.AdvRecord record) {
        if (!isScanning || record == null || record.mac == null) return;
        String upperMac = record.mac.trim().toUpperCase(Locale.US);
        knownAddrTypes.put(upperMac, Integer.valueOf(record.addrType));

        ScannedDevice prev = scannedMap.get(upperMac);
        byte[] rawAd = record.rawAd != null ? record.rawAd : new byte[0];
        String advName = record.localName;
        if (advName == null || advName.trim().isEmpty()) {
            advName = Bvm02Protocol.parseAdvertisedName(rawAd);
        }
        String resolvedName = (advName != null && !advName.trim().isEmpty())
                ? advName.trim()
                : (prev != null ? prev.name : "");
        boolean hasFff0 = record.hasServiceUuid("fff0")
                || Bvm02Protocol.hasAdvertisedServiceFff0(rawAd)
                || (prev != null && prev.hasServiceFff0);
        boolean isMatch = Bvm02Protocol.isLikelyBvm02Device(resolvedName, rawAd) || hasFff0;
        String hexPreview = buildAdvPreview(rawAd);
        if (hexPreview.isEmpty() && prev != null) {
            hexPreview = prev.advHexPreview;
        }

        boolean isNew = (prev == null);
        boolean nameNewlyResolved = (prev != null && prev.name.isEmpty() && !resolvedName.isEmpty());

        ScannedDevice entry = new ScannedDevice(
                upperMac,
                resolvedName,
                record.rssi,
                isMatch,
                hasFff0,
                hexPreview,
                SystemClock.elapsedRealtime(),
                BluetoothDevice.DEVICE_TYPE_LE,
                false
        );
        scannedMap.put(upperMac, entry);

        if (isNew || nameNewlyResolved) {
            DiagLogger.log("BLE_SCAN", (isNew ? "Discovered BLE peripheral: " : "Resolved SCAN_RSP name: ")
                    + "name='" + (resolvedName.isEmpty() ? "<unnamed>" : resolvedName)
                    + "' mac=" + upperMac
                    + " addrType=" + (record.addrType == 1 ? "RANDOM" : "PUBLIC")
                    + " rssi=" + record.rssi + "dBm"
                    + " bvm02Match=" + isMatch
                    + " fff0=" + hasFff0
                    + " adv=[" + hexPreview + "]");
        }
        listener.onScanResultsUpdated(getSortedScanResults());
    }

    public List<ScannedDevice> getSortedScanResults() {
        List<ScannedDevice> list = new ArrayList<ScannedDevice>(scannedMap.values());
        Collections.sort(list, new Comparator<ScannedDevice>() {
            @Override
            public int compare(ScannedDevice a, ScannedDevice b) {
                if (a.bvm02Match != b.bvm02Match) {
                    return a.bvm02Match ? -1 : 1;
                }
                return Integer.compare(b.rssi, a.rssi);
            }
        });
        return list;
    }

    // ================= GATT CONNECTION & HANDSHAKE =================

    public void connect(final SensorConfig sensor) {
        if (sensor == null || !sensor.isConfigured()) return;
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                connectInternal(sensor);
            }
        });
    }

    private void connectInternal(final SensorConfig sensor) {
        refreshAdapterReferences();
        if (btAdapter == null || !isAdapterEnabled()) {
            updateConnState(ConnState.DISCONNECTED, sensor, "Bluetooth is disabled");
            return;
        }

        stopScanInternal(true);
        closeGattInternal();

        activeSensor = sensor;
        activeMac = sensor.mac.toUpperCase(Locale.US);
        activeFwVersion = 0.0f;
        activeHwVersion = 0;
        activeRemoteName = sensor.advertisedName;
        negotiatedMtu = 23;
        isMtuMode = false;
        lastHandshakeNote = "";
        lastReading = null;
        rxAssembler.reset();

        final int gen = connGeneration.incrementAndGet();
        final Integer cachedAddrType = knownAddrTypes.get(activeMac);
        final int addrType = (cachedAddrType != null) ? cachedAddrType.intValue() : -1;

        DiagLogger.log("GATT", "Connecting via HMG-API @hmgapi-ble to "
                + activeMac + " [gen=" + gen + ", addrType=" + addrType + ", svc=fff0]");
        updateConnState(ConnState.CONNECTING, sensor, "Connecting to " + sensor.getDisplayName() + "...");

        ensureBleSessionAndRun(new Runnable() {
            @Override
            public void run() {
                if (connGeneration.get() != gen || bleSession == null || !bleSession.isOpen()) return;
                bleSession.connectDevice(activeMac, addrType, "fff0");
            }
        });

        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (connGeneration.get() == gen
                        && (connState == ConnState.CONNECTING || connState == ConnState.DISCOVERING)) {
                    gattErrorCount++;
                    DiagLogger.log("GATT_TIMEOUT", "@hmgapi-ble connection timed out for " + activeMac);
                    closeGattInternal();
                    updateConnState(ConnState.DISCONNECTED, sensor,
                            "Connection timed out — ensure sensor is in range & phone app is closed");
                }
            }
        }, CONNECT_TIMEOUT_MS);
    }

    private void handleConnectionState(String mac, boolean connected, int handleOrReason) {
        if (mac == null || !mac.equalsIgnoreCase(activeMac)) return;
        if (connected) {
            if (activeSensor != null && connState == ConnState.CONNECTING) {
                DiagLogger.log("GATT_STATE", "@hmgapi-ble connected mac=" + mac + " handle=0x"
                        + Integer.toHexString(handleOrReason));
                updateConnState(ConnState.DISCOVERING, activeSensor, "Connected — discovering 0xFFF0 GATT...");
            }
        } else {
            if (connState != ConnState.DISCONNECTED) {
                SensorConfig prev = activeSensor;
                DiagLogger.log("GATT_STATE", "@hmgapi-ble disconnected mac=" + mac
                        + " reason=0x" + Integer.toHexString(handleOrReason));
                if (handleOrReason != 0x16) {
                    gattErrorCount++;
                }
                if (historySyncInProgress && !collectedHistory.isEmpty()) {
                    finishHistorySyncInternal(true, "Link lost — saved partial history");
                }
                flushLatestToHandoff(prev, "live_disconnect");
                closeGattInternal();
                updateConnState(ConnState.DISCONNECTED, prev, "Disconnected");
            }
        }
    }

    private void handleMtuChanged(String mac, int mtu) {
        if (activeSensor != null && mac != null && mac.equalsIgnoreCase(activeMac)) {
            negotiatedMtu = Math.max(23, mtu);
            isMtuMode = (negotiatedMtu > 23);
            lastHandshakeNote = "mtu=" + negotiatedMtu + " isMtu=" + isMtuMode;
            DiagLogger.log("GATT_MTU", "@hmgapi-ble MTU negotiated: " + negotiatedMtu
                    + " (isMtu=" + isMtuMode + ")");
            listener.onSensorMetadataUpdated(activeSensor, activeFwVersion, activeHwVersion, activeRemoteName);
        }
        if (inflightOp != null && inflightOp.kind == OpKind.REQUEST_MTU) {
            completeInflightOp();
        }
    }

    private void handleGattReady(String mac, int mtu) {
        if (activeSensor == null || mac == null || !mac.equalsIgnoreCase(activeMac)) return;
        if (bleSession != null && bleSession.isOpen()) {
            // Defense-in-depth: block any writes to firmware OTA characteristic 0xFFF1
            bleSession.protectCharacteristic(activeMac, "fff1");
        }
        if (discoveredCharProps.isEmpty()
                || (!discoveredCharProps.containsKey(Bvm02Protocol.UUID_READ_VOLTAGE)
                && !discoveredCharProps.containsKey(Bvm02Protocol.UUID_CMD_WRITE))) {
            gattErrorCount++;
            DiagLogger.log("GATT_ERR", "Peripheral " + activeMac + " missing BVM02 service 0xFFF0");
            SensorConfig prev = activeSensor;
            closeGattInternal();
            updateConnState(ConnState.DISCONNECTED, prev, "Peripheral does not expose BVM02 service 0xFFF0");
            return;
        }

        gattReady = true;
        negotiatedMtu = Math.max(23, mtu);
        isMtuMode = (negotiatedMtu > 23);
        lastHandshakeNote = "initMtu=" + negotiatedMtu;
        DiagLogger.log("GATT_SVC", "@hmgapi-ble GATT ready on " + activeMac + " (mtu=" + negotiatedMtu
                + ", chars=" + discoveredCharProps.size() + ")");
        updateConnState(ConnState.HANDSHAKING, activeSensor, "Negotiating MTU & BVM02 channels...");
        enqueueInitialHandshakeOps(
                activeSensor,
                discoveredCharProps.containsKey(Bvm02Protocol.UUID_CMD_NOTIFY),
                discoveredCharProps.containsKey(Bvm02Protocol.UUID_VERSION_INFO),
                discoveredCharProps.containsKey(Bvm02Protocol.UUID_DEVICE_NAME),
                discoveredCharProps.containsKey(Bvm02Protocol.UUID_CMD_WRITE)
        );
    }

    private void handleBleError(String mac, String error) {
        gattErrorCount++;
        DiagLogger.log("GATT_ERR", "@hmgapi-ble ERR" + (mac != null ? (" @" + mac) : "") + ": " + error);
        if (isScanning && (mac == null || error.contains("SCAN"))) {
            isScanning = false;
            mainHandler.removeCallbacks(stopScanTimeoutRunnable);
            listener.onScanStateChanged(false, "BLE scan error: " + error);
            return;
        }
        if ((connState == ConnState.CONNECTING || connState == ConnState.DISCOVERING)
                && (mac == null || mac.equalsIgnoreCase(activeMac))) {
            SensorConfig prev = activeSensor;
            closeGattInternal();
            String msg = error != null && error.contains("TIMEOUT")
                    ? "Connection timed out — ensure sensor is in range & phone app is closed"
                    : ("BLE error: " + error);
            updateConnState(ConnState.DISCONNECTED, prev, msg);
            return;
        }
        if (inflightOp != null) {
            completeInflightOp();
        }
    }

    public void disconnect() {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                SensorConfig prev = activeSensor;
                DiagLogger.log("GATT", "Manual disconnect requested"
                        + (prev != null ? (" for " + prev.mac) : ""));
                if (historySyncInProgress && !collectedHistory.isEmpty()) {
                    finishHistorySyncInternal(true, "Disconnected — saved partial history");
                }
                flushLatestToHandoff(prev, "live_manual_disconnect");
                closeGattInternal();
                updateConnState(ConnState.DISCONNECTED, prev, "Disconnected");
            }
        });
    }

    public void shutdown() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            shutdownOnMain();
        } else {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    shutdownOnMain();
                }
            });
        }
    }

    private void shutdownOnMain() {
        stopScanInternal(false);
        if (historySyncInProgress && !collectedHistory.isEmpty()) {
            finishHistorySyncInternal(true, "Saved partial history before backgrounding");
        }
        flushLatestToHandoff(activeSensor, "live_shutdown");
        closeGattInternal();
        Ble s = bleSession;
        bleSession = null;
        sessionOpening = false;
        pendingSessionReadyAction = null;
        if (s != null) {
            s.close();
        }
    }

    private void closeGattInternal() {
        connGeneration.incrementAndGet();
        mainHandler.removeCallbacks(pollVoltageRunnable);
        mainHandler.removeCallbacks(opWatchdogRunnable);
        mainHandler.removeCallbacks(historyPageWatchdogRunnable);
        cancelHistorySyncInternal(null);
        opQueue.clear();
        inflightOp = null;
        rxAssembler.reset();

        boolean wasActive = gattReady || connState != ConnState.DISCONNECTED;
        String macToDrop = activeMac;
        gattReady = false;
        negotiatedMtu = 23;
        isMtuMode = false;
        discoveredCharProps.clear();

        if (wasActive && bleSession != null && bleSession.isOpen() && !macToDrop.isEmpty()) {
            bleSession.disconnectDevice(macToDrop);
            DiagLogger.log("GATT", "@hmgapi-ble disconnected " + macToDrop + " cleanly.");
        }
    }

    // ================= HANDSHAKE, LIVE POLLING & HISTORY SYNC =================

    private void enqueueInitialHandshakeOps(SensorConfig sensor,
                                            boolean hasNotifyFff4,
                                            boolean hasVersionFff1,
                                            boolean hasNameFff6,
                                            boolean hasWriteFff3) {
        // Match official vendor sequence: negotiate ATT MTU=200 BEFORE enabling 0xFFF4 notify & syncing clock.
        enqueueOp(new GattOp(OpKind.REQUEST_MTU, null, null,
                "Request MTU " + Bvm02Protocol.BVM02_REQUESTED_MTU));
        if (hasNotifyFff4) {
            enqueueOp(new GattOp(OpKind.ENABLE_NOTIFY, Bvm02Protocol.UUID_CMD_NOTIFY, null, "Enable 0xFFF4 Notify"));
        }
        if (hasVersionFff1) {
            enqueueOp(new GattOp(OpKind.READ_CHAR, Bvm02Protocol.UUID_VERSION_INFO, null, "Read 0xFFF1 Version"));
        }
        if (hasNameFff6) {
            enqueueOp(new GattOp(OpKind.READ_CHAR, Bvm02Protocol.UUID_DEVICE_NAME, null, "Read 0xFFF6 Name"));
        }
        if (hasWriteFff3) {
            // Built dynamically in pumpNextOp() after onMtuChanged sets isMtuMode (GMT when MTU > 23)
            enqueueOp(new GattOp(OpKind.SYNC_TIME, Bvm02Protocol.UUID_CMD_WRITE, null, "Cmd 0x01 SyncTime"));
            if (Bvm02Protocol.isValidPin(sensor.pin)) {
                enqueueCommandFrames(Bvm02Protocol.buildVerifyPasswordCmd(sensor.pin), "Cmd 0x36 VerifyPIN");
            }
        }

        enqueueVoltageRead();
        mainHandler.removeCallbacks(pollVoltageRunnable);
        mainHandler.postDelayed(pollVoltageRunnable, VOLTAGE_POLL_INTERVAL_MS);
    }

    public void sendSetPassword(final String newPin4) {
        if (!Bvm02Protocol.isValidPin(newPin4)) return;
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (!isGattTransportReady()) return;
                enqueueCommandFrames(Bvm02Protocol.buildSetPasswordCmd(newPin4), "Cmd 0x35 SetPIN");
            }
        });
    }

    /**
     * Triggers an incremental download (up to 7 days since last flash sync) of stored BVM02 voltage
     * history over the active GATT session and persists it to {@link Bvm02HandoffStore}.
     */
    public void requestHistorySync() {
        startHistorySyncRequest(false);
    }

    /**
     * Triggers a full flash-history download (ignoring incremental watermark, up to 30+ days until
     * sensor end-of-history sentinel) and marks backfill pending so Home Assistant drains all
     * historical samples.
     */
    public void requestFullHistorySync() {
        startHistorySyncRequest(true);
    }

    /**
     * Cancels an active manual history sync and persists any pages already downloaded so partial
     * progress is never lost.
     */
    public void cancelHistorySync() {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (!historySyncInProgress) return;
                DiagLogger.log("BVM02_HIST", "User cancelled history sync at page "
                        + historyPagesCompleted + " (" + collectedHistory.size() + " pts collected).");
                finishHistorySyncInternal(true, null);
            }
        });
    }

    private void startHistorySyncRequest(final boolean fullMode) {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (!isGattTransportReady() || activeSensor == null) {
                    listener.onHistorySyncProgress(activeSensor, new HistorySyncStatus(
                            false, fullMode, false, 0, 0, 0, 0, 0, 0L, negotiatedMtu, "",
                            "Connect to a BVM02 sensor first"));
                    return;
                }
                if (!discoveredCharProps.containsKey(Bvm02Protocol.UUID_CMD_WRITE)
                        || !discoveredCharProps.containsKey(Bvm02Protocol.UUID_CMD_NOTIFY)) {
                    listener.onHistorySyncProgress(activeSensor, new HistorySyncStatus(
                            false, fullMode, false, 0, 0, 0, 0, 0, 0L, negotiatedMtu, "",
                            "Sensor missing 0xFFF3/0xFFF4 command channel"));
                    return;
                }
                if (historySyncInProgress) {
                    return;
                }
                startHistorySyncInternal(fullMode);
            }
        });
    }

    private void startHistorySyncInternal(boolean fullMode) {
        historySyncInProgress = true;
        historyFullMode = fullMode;
        historyUseV2 = (isMtuMode || activeFwVersion >= 2.0f);
        historyTriedFallback = false;
        historySyncNowMs = System.currentTimeMillis();
        historySyncStartWallMs = historySyncNowMs;
        historyMaxPages = fullMode ? MAX_HISTORY_PAGES_FULL : MAX_HISTORY_PAGES_INCREMENTAL;
        historyPagesRequested = 0;
        historyPagesCompleted = 0;
        historyPageRetries = 0;
        historyConsecutiveEmpty = 0;
        historyPagesLoggedRaw = 0;
        historyPrevGtm = -1L;
        historyPrevPageStartMs = 0L;
        historyOldestEpochMs = 0L;
        collectedHistory.clear();
        pendingV1Slots.clear();
        activeV1Slot = null;
        activeV2Index = 0;
        historyWatermarkMs = fullMode ? 0L : handoffStore.getLastHistorySyncEpochMs();

        uiSyncLog = new StringBuilder(1024);
        uiSyncLog.append("=== UI_SYNC v").append(Bvm02Protocol.APP_VERSION)
                .append(" mode=").append(fullMode ? "SYNC_ALL" : "SYNC_24_7")
                .append(" mac=").append(activeMac)
                .append(" fw=").append(String.format(Locale.US, "%.2f", activeFwVersion))
                .append(" mtu=").append(negotiatedMtu)
                .append(" isMtu=").append(isMtuMode)
                .append(" cmd=").append(historyUseV2 ? "0x30" : "0x02")
                .append(" wm=").append(historyWatermarkMs)
                .append(" (").append(lastHandshakeNote).append(") ===\n");

        if (!historyUseV2) {
            planV1SlotsForCurrentMode();
            if (pendingV1Slots.isEmpty()) {
                finishHistorySyncInternal(false, "History already up to date");
                return;
            }
            historyTargetPages = pendingV1Slots.size();
            DiagLogger.log("BVM02_HIST", "Starting " + (fullMode ? "Sync All" : "Sync 24/7")
                    + " via Cmd 0x02 (MTU " + negotiatedMtu + "): " + historyTargetPages
                    + " hour page(s), wm=" + historyWatermarkMs);
        } else {
            if (fullMode) {
                historyTargetPages = Bvm02Protocol.MAX_HISTORY_HOURS_VENDOR_FULL;
            } else if (historyWatermarkMs > 0L && historySyncNowMs > historyWatermarkMs) {
                long hrs = ((historySyncNowMs - historyWatermarkMs) / 3_600_000L) + 2L;
                historyTargetPages = (int) Math.max(1L, Math.min(historyMaxPages, hrs));
            } else {
                historyTargetPages = historyMaxPages;
            }
            DiagLogger.log("BVM02_HIST", "Starting " + (fullMode ? "Sync All" : "Sync 24/7")
                    + " via Cmd 0x30 (MTU " + negotiatedMtu + ", FW v"
                    + String.format(Locale.US, "%.2f", activeFwVersion)
                    + ", target=" + historyTargetPages + "h, wm=" + historyWatermarkMs + ")");
        }
        emitActiveHistoryProgress("Starting " + (fullMode ? "Sync All" : "Sync 24/7") + "...");
        requestNextHistoryPage();
    }

    private void planV1SlotsForCurrentMode() {
        pendingV1Slots.clear();
        int maxDays = historyFullMode ? MAX_HISTORY_DAYS_FULL : MAX_HISTORY_DAYS_INCREMENTAL;
        int maxSlots = historyFullMode ? 744 : historyMaxPages;
        pendingV1Slots.addAll(Bvm02Protocol.planHistoryV1Pages(
                historyWatermarkMs, historySyncNowMs, TimeZone.getDefault(), maxSlots, maxDays));
    }

    private void emitActiveHistoryProgress(String overrideSummary) {
        String proto = historyUseV2 ? "0x30" : "0x02";
        String summary = overrideSummary != null
                ? overrideSummary
                : ((historyFullMode ? "Sync All" : "Sync 24/7")
                    + " (MTU " + negotiatedMtu + " · " + proto + "): "
                    + historyPagesCompleted + "/" + Math.max(1, historyTargetPages) + "h · "
                    + collectedHistory.size() + " pts");
        listener.onHistorySyncProgress(activeSensor, new HistorySyncStatus(
                true,
                historyFullMode,
                false,
                historyPagesCompleted,
                historyTargetPages,
                collectedHistory.size(),
                0,
                0,
                historyOldestEpochMs,
                negotiatedMtu,
                proto,
                summary));
    }

    private void requestNextHistoryPage() {
        if (!historySyncInProgress || !isGattTransportReady()) {
            return;
        }
        rxAssembler.reset();
        if (!historyUseV2) {
            if (pendingV1Slots.isEmpty() || historyPagesCompleted >= historyMaxPages) {
                finishHistorySyncInternal(false, null);
                return;
            }
            activeV1Slot = pendingV1Slots.remove(0);
            historyPagesRequested++;
            byte[] cmd = Bvm02Protocol.buildGetHistoryV1Cmd(activeV1Slot.daysAgo, activeV1Slot.hour);
            enqueueCommandFrames(cmd, "Cmd 0x02 Hist d=" + activeV1Slot.daysAgo + " h=" + activeV1Slot.hour);
        } else {
            if (activeV2Index >= historyMaxPages) {
                finishHistorySyncInternal(false, null);
                return;
            }
            if (historyFullMode && activeV2Index >= historyTargetPages) {
                historyTargetPages = Math.min(historyMaxPages, activeV2Index + 24);
            }
            historyPagesRequested++;
            byte[] cmd = Bvm02Protocol.buildGetHistoryV2Cmd(activeV2Index);
            enqueueCommandFrames(cmd, "Cmd 0x30 Hist idx=" + activeV2Index);
        }
        mainHandler.removeCallbacks(historyPageWatchdogRunnable);
        mainHandler.postDelayed(historyPageWatchdogRunnable, HISTORY_PAGE_TIMEOUT_MS);
    }

    private final Runnable historyPageWatchdogRunnable = new Runnable() {
        @Override
        public void run() {
            if (!historySyncInProgress) return;
            DiagLogger.log("BVM02_HIST", "Page timeout on " + (historyUseV2 ? ("0x30 idx=" + activeV2Index) : ("0x02 page#" + historyPagesRequested)));
            if (uiSyncLog != null) {
                uiSyncLog.append("TIMEOUT cmd=").append(historyUseV2 ? "0x30" : "0x02")
                        .append(" idx=").append(historyUseV2 ? activeV2Index : historyPagesRequested)
                        .append(" retries=").append(historyPageRetries).append('\n');
            }
            if (historyUseV2) {
                if (activeV2Index == 0 && !historyTriedFallback) {
                    // Auto-fallback to legacy Cmd 0x02 if Cmd 0x30(0) didn't answer
                    historyTriedFallback = true;
                    historyUseV2 = false;
                    historyPageRetries = 0;
                    planV1SlotsForCurrentMode();
                    historyTargetPages = pendingV1Slots.size();
                    DiagLogger.log("BVM02_HIST", "Cmd 0x30(0) timed out — falling back to Cmd 0x02 (" + historyTargetPages + "h)");
                    if (uiSyncLog != null) uiSyncLog.append("FALLBACK -> Cmd 0x02 slots=").append(historyTargetPages).append('\n');
                    if (pendingV1Slots.isEmpty()) {
                        finishHistorySyncInternal(false, "History already up to date");
                    } else {
                        emitActiveHistoryProgress("Switching to Cmd 0x02 fallback...");
                        requestNextHistoryPage();
                    }
                } else if (historyPageRetries < 1 && isGattTransportReady()) {
                    // Retry the current Cmd 0x30 index once on transient BLE packet drop
                    historyPageRetries++;
                    rxAssembler.reset();
                    byte[] cmd = Bvm02Protocol.buildGetHistoryV2Cmd(activeV2Index);
                    enqueueCommandFrames(cmd, "Cmd 0x30 Retry idx=" + activeV2Index);
                    mainHandler.removeCallbacks(historyPageWatchdogRunnable);
                    mainHandler.postDelayed(historyPageWatchdogRunnable, HISTORY_PAGE_TIMEOUT_MS);
                } else {
                    finishHistorySyncInternal(false, collectedHistory.isEmpty()
                            ? "History sync timed out (no response on 0x30)"
                            : null);
                }
            } else {
                if (historyPagesCompleted == 0 && historyPagesRequested == 1 && !historyTriedFallback) {
                    historyTriedFallback = true;
                    historyUseV2 = true;
                    activeV2Index = 0;
                    historyPageRetries = 0;
                    historyTargetPages = historyFullMode
                            ? Bvm02Protocol.MAX_HISTORY_HOURS_VENDOR_FULL
                            : historyMaxPages;
                    DiagLogger.log("BVM02_HIST", "Cmd 0x02(0) timed out — falling back to Cmd 0x30");
                    if (uiSyncLog != null) uiSyncLog.append("FALLBACK -> Cmd 0x30\n");
                    emitActiveHistoryProgress("Switching to Cmd 0x30 fallback...");
                    requestNextHistoryPage();
                } else {
                    historyPagesCompleted++;
                    emitActiveHistoryProgress(null);
                    requestNextHistoryPage();
                }
            }
        }
    };

    private void handleHistoryFrame(Bvm02Protocol.DecodedFrame f) {
        if (!historySyncInProgress) return;
        mainHandler.removeCallbacks(historyPageWatchdogRunnable);
        historyPageRetries = 0;

        boolean is24V = activeSensor != null && activeSensor.resolveIs24V(lastHardware24V);
        if (f.cmd == Bvm02Protocol.CMD_GET_HISTORY_V1 && !historyUseV2) {
            int reqD = activeV1Slot != null ? activeV1Slot.daysAgo : 0;
            int reqH = activeV1Slot != null ? activeV1Slot.hour : 0;
            Bvm02Protocol.HistoryPage page = Bvm02Protocol.parseHistoryV1Response(
                    f, reqD, reqH, historySyncNowMs, TimeZone.getDefault(), is24V);
            logHistoryPageIfNeeded(f, page, historyPagesCompleted);
            collectPageSamples(page);
            historyPagesCompleted++;
            emitActiveHistoryProgress(null);
            requestNextHistoryPage();
        } else if (f.cmd == Bvm02Protocol.CMD_GET_HISTORY_V2 && historyUseV2) {
            Bvm02Protocol.HistoryPage page = Bvm02Protocol.parseHistoryV2Response(
                    f, activeV2Index, historySyncNowMs, is24V, historyPrevGtm, historyPrevPageStartMs);
            boolean resumingAfterGap = (historyConsecutiveEmpty > 0 && !page.samples.isEmpty());
            logHistoryPageIfNeeded(f, page, activeV2Index, resumingAfterGap);
            collectPageSamples(page);

            if (page.gtmHour >= 0L && page.pageStartEpochMs > 0L) {
                historyPrevGtm = page.gtmHour;
                historyPrevPageStartMs = page.pageStartEpochMs;
            }
            boolean wasPageZero = (activeV2Index == 0);
            activeV2Index = page.nextRecordIndex;
            historyPagesCompleted++;
            if (historyPagesCompleted > historyTargetPages) {
                historyTargetPages = Math.min(historyMaxPages, historyPagesCompleted + 24);
            }

            if (page.samples.isEmpty()) {
                if (!wasPageZero) historyConsecutiveEmpty++;
            } else {
                historyConsecutiveEmpty = 0;
            }

            boolean caughtUpWatermark = !historyFullMode
                    && historyWatermarkMs > 0L
                    && page.pageStartEpochMs > 0L
                    && (page.pageStartEpochMs + 3_600_000L) < historyWatermarkMs;

            // Match official vendor BleDataSourceImpl2: NEVER abort on empty 80 00 gap pages
            // within the 720-hour (30-day) flash buffer (clock jumps / disconnects create empty hours).
            // Only apply empty-run cutoff beyond 720h when probing for extra capacity.
            boolean emptyBeyondVendorWindow = (activeV2Index >= Bvm02Protocol.MAX_HISTORY_HOURS_VENDOR_FULL)
                    && (historyConsecutiveEmpty >= MAX_CONSECUTIVE_EMPTY_V2_PAGES);

            emitActiveHistoryProgress(null);

            if (page.endOfHistory || caughtUpWatermark || emptyBeyondVendorWindow) {
                if (uiSyncLog != null) {
                    uiSyncLog.append("STOP_V2 idx=").append(activeV2Index)
                            .append(" gtm=0x").append(String.format(Locale.US, "%08X", page.gtmHour & 0xFFFFFFFFL))
                            .append(" end=").append(page.endOfHistory)
                            .append(" caughtUp=").append(caughtUpWatermark)
                            .append(" emptyRun=").append(historyConsecutiveEmpty).append('\n');
                }
                finishHistorySyncInternal(false, null);
            } else {
                requestNextHistoryPage();
            }
        }
    }

    private void logHistoryPageIfNeeded(Bvm02Protocol.DecodedFrame f, Bvm02Protocol.HistoryPage page, int idx) {
        logHistoryPageIfNeeded(f, page, idx, false);
    }

    private void logHistoryPageIfNeeded(Bvm02Protocol.DecodedFrame f, Bvm02Protocol.HistoryPage page,
                                        int idx, boolean resumingAfterGap) {
        if (historyPagesLoggedRaw >= 3 && !(resumingAfterGap && historyPagesLoggedRaw < 6)) return;
        historyPagesLoggedRaw++;
        String preview = f.rawHex.length() > 140 ? (f.rawHex.substring(0, 140) + "...") : f.rawHex;
        String line = String.format(Locale.US,
                "RX_PAGE #%d idx=%d cmd=0x%02X len=%d crc=%s gtm=0x%08X (%d -> %s) pts=%d end=%s raw=[%s]",
                historyPagesLoggedRaw, idx, f.cmd, f.payload.length, f.checksumValid,
                page.gtmHour & 0xFFFFFFFFL, page.gtmHour, Bvm02Protocol.formatUtcHour(page.pageStartEpochMs),
                page.samples.size(), page.endOfHistory, preview);
        DiagLogger.log("BVM02_HIST", line);
        if (uiSyncLog != null) {
            uiSyncLog.append(line).append('\n');
        }
    }

    private void collectPageSamples(Bvm02Protocol.HistoryPage page) {
        if (page == null || page.samples.isEmpty()) return;
        for (int i = 0; i < page.samples.size(); i++) {
            Bvm02Protocol.HistorySample s = page.samples.get(i);
            collectedHistory.add(s);
            if (historyOldestEpochMs == 0L || s.epochMs < historyOldestEpochMs) {
                historyOldestEpochMs = s.epochMs;
            }
        }
    }

    private void finishHistorySyncInternal(boolean cancelled, String customSummary) {
        mainHandler.removeCallbacks(historyPageWatchdogRunnable);
        boolean wasFull = historyFullMode;
        String proto = historyUseV2 ? "0x30" : "0x02";
        int donePages = historyPagesCompleted;
        int targetPages = Math.max(donePages, historyTargetPages);
        long oldestMs = historyOldestEpochMs;

        historySyncInProgress = false;
        historyFullMode = false;
        activeV1Slot = null;
        pendingV1Slots.clear();

        Bvm02HandoffStore.LatestSnapshot prevSnap = handoffStore.readLatest();
        long maxFlashMs = prevSnap != null ? prevSnap.lastHistorySyncEpochMs : 0L;
        int flashPts = collectedHistory.size();
        for (int i = 0; i < collectedHistory.size(); i++) {
            long t = collectedHistory.get(i).epochMs;
            if (t > maxFlashMs) maxFlashMs = t;
        }

        // Include the latest live reading (with temperature!) alongside historical points
        if (lastReading != null) {
            boolean is24V = activeSensor != null && activeSensor.resolveIs24V(lastHardware24V);
            int chgCv = is24V ? 2640 : 1320;
            collectedHistory.add(new Bvm02Protocol.HistorySample(
                    System.currentTimeMillis(),
                    lastReading.centivolts,
                    lastReading.centivolts >= chgCv,
                    lastReading.hasTemp,
                    lastReading.tempCelsius));
        }

        Bvm02HandoffStore.MergeResult merged = handoffStore.mergeHistorySamples(collectedHistory);
        collectedHistory.clear();

        long doneWallMs = System.currentTimeMillis();
        long earliestMs = merged.earliestEpochMs > 0L
                ? merged.earliestEpochMs
                : (prevSnap != null ? prevSnap.earliestHistoryEpochMs : 0L);
        long backfillAtMs = prevSnap != null ? prevSnap.backfillAtMs : 0L;
        if (merged.backfilledOlder || (wasFull && merged.totalCount > 0)) {
            backfillAtMs = doneWallMs;
        }

        String source = wasFull
                ? (cancelled ? "ui_sync_all_partial" : "ui_sync_all")
                : (cancelled ? "ui_sync_partial" : "ui_sync");
        writeHandoffLatest(activeSensor, merged.totalCount, merged.addedCount,
                merged.newestEpochMs, maxFlashMs, earliestMs, backfillAtMs, source);

        String modeName = wasFull ? "Sync All" : "Sync 24/7";
        String msg;
        if (customSummary != null) {
            msg = customSummary;
        } else if (cancelled) {
            msg = modeName + " stopped (" + donePages + "h): saved +" + merged.addedCount
                    + " new (" + merged.totalCount + " stored)";
        } else {
            msg = modeName + " done (" + donePages + "h · MTU " + negotiatedMtu + "): +"
                    + merged.addedCount + " new (" + merged.totalCount + " stored for HA)";
        }

        DiagLogger.log("BVM02_HIST", "History sync complete (flashPts=" + flashPts
                + ", elapsed=" + (doneWallMs - historySyncStartWallMs) + "ms): " + msg);
        if (uiSyncLog != null) {
            uiSyncLog.append("DONE cancelled=").append(cancelled)
                    .append(" pages=").append(donePages)
                    .append(" flashPts=").append(flashPts)
                    .append(" added=").append(merged.addedCount)
                    .append(" total=").append(merged.totalCount)
                    .append(" oldest=").append(Bvm02Protocol.formatUtcHour(earliestMs))
                    .append(" backfillAt=").append(backfillAtMs)
                    .append(" elapsed=").append(doneWallMs - historySyncStartWallMs).append("ms\n");
            handoffStore.appendSyncLog(uiSyncLog.toString());
            uiSyncLog = null;
        }

        listener.onHistorySyncProgress(activeSensor, new HistorySyncStatus(
                false,
                wasFull,
                cancelled,
                donePages,
                targetPages,
                flashPts,
                merged.addedCount,
                merged.totalCount,
                oldestMs > 0L ? oldestMs : earliestMs,
                negotiatedMtu,
                proto,
                msg));
    }

    private void cancelHistorySyncInternal(String reason) {
        mainHandler.removeCallbacks(historyPageWatchdogRunnable);
        boolean wasRunning = historySyncInProgress;
        boolean wasFull = historyFullMode;
        int donePages = historyPagesCompleted;
        int targetPages = historyTargetPages;
        String proto = historyUseV2 ? "0x30" : "0x02";
        historySyncInProgress = false;
        historyFullMode = false;
        activeV1Slot = null;
        pendingV1Slots.clear();
        collectedHistory.clear();
        uiSyncLog = null;
        if (wasRunning && reason != null) {
            listener.onHistorySyncProgress(activeSensor, new HistorySyncStatus(
                    false, wasFull, true, donePages, targetPages, 0, 0, 0, historyOldestEpochMs,
                    negotiatedMtu, proto, reason));
        }
    }

    private void enqueueCommandFrames(byte[] fullFrame, String label) {
        int maxChunk = Math.max(Bvm02Protocol.BLE_ATT_DEFAULT_PAYLOAD, negotiatedMtu - 3);
        List<byte[]> chunks = Bvm02Protocol.splitIntoBleChunks(fullFrame, maxChunk);
        for (int i = 0; i < chunks.size(); i++) {
            enqueueOp(new GattOp(OpKind.WRITE_CHAR, Bvm02Protocol.UUID_CMD_WRITE, chunks.get(i),
                    label + (chunks.size() > 1 ? (" [" + (i + 1) + "/" + chunks.size() + "]") : "")));
        }
    }

    private boolean isGattTransportReady() {
        return gattReady && bleSession != null && bleSession.isOpen() && !activeMac.isEmpty();
    }

    private void enqueueVoltageRead() {
        if (!isGattTransportReady()) return;
        if (!discoveredCharProps.containsKey(Bvm02Protocol.UUID_READ_VOLTAGE)) return;
        if (historySyncInProgress) return; // Pause 0xFFF2 polling briefly during history burst

        for (GattOp op : opQueue) {
            if (op.kind == OpKind.READ_CHAR && Bvm02Protocol.UUID_READ_VOLTAGE.equals(op.charUuid)) {
                return;
            }
        }
        enqueueOp(new GattOp(OpKind.READ_CHAR, Bvm02Protocol.UUID_READ_VOLTAGE, null, "Poll 0xFFF2 Voltage"));
    }

    private final Runnable pollVoltageRunnable = new Runnable() {
        @Override
        public void run() {
            if (!isGattTransportReady()) return;
            enqueueVoltageRead();
            mainHandler.postDelayed(this, VOLTAGE_POLL_INTERVAL_MS);
        }
    };

    // ================= SERIALIZED GATT QUEUE ENGINE =================

    private final Runnable opWatchdogRunnable = new Runnable() {
        @Override
        public void run() {
            if (inflightOp != null) {
                gattErrorCount++;
                DiagLogger.log("GATT_WATCHDOG", "Timed out waiting for GATT callback on: " + inflightOp.label);
                inflightOp = null;
                pumpNextOp();
            }
        }
    };

    private void enqueueOp(GattOp op) {
        opQueue.add(op);
        if (inflightOp == null) {
            pumpNextOp();
        }
    }

    private void completeInflightOp() {
        mainHandler.removeCallbacks(opWatchdogRunnable);
        inflightOp = null;
        pumpNextOp();
    }

    private void pumpNextOp() {
        if (inflightOp != null || opQueue.isEmpty()) return;
        if (!isGattTransportReady()) {
            opQueue.clear();
            return;
        }

        GattOp op = opQueue.remove(0);
        if (op.kind == OpKind.REQUEST_MTU) {
            inflightOp = op;
            DiagLogger.log("GATT_OP", op.label + " -> @hmgapi-ble REQUEST_MTU " + Bvm02Protocol.BVM02_REQUESTED_MTU);
            boolean sent = bleSession.requestMtu(activeMac, Bvm02Protocol.BVM02_REQUESTED_MTU);
            if (!sent) {
                gattErrorCount++;
                inflightOp = null;
                pumpNextOp();
                return;
            }
            mainHandler.removeCallbacks(opWatchdogRunnable);
            mainHandler.postDelayed(opWatchdogRunnable, GATT_OP_TIMEOUT_MS);
            return;
        }

        if (!discoveredCharProps.containsKey(op.charUuid)) {
            pumpNextOp();
            return;
        }
        // Extra safety check: never allow writes to 0xFFF1 (firmware OTA)
        if ((op.kind == OpKind.WRITE_CHAR || op.kind == OpKind.SYNC_TIME)
                && Bvm02Protocol.UUID_VERSION_INFO.equals(op.charUuid)) {
            DiagLogger.log("GATT_ERR", "Blocked write to read-only characteristic 0xFFF1");
            pumpNextOp();
            return;
        }

        inflightOp = op;
        String u4 = shortHexUuid(op.charUuid);
        boolean sent = false;
        if (op.kind == OpKind.ENABLE_NOTIFY) {
            DiagLogger.log("GATT_OP", op.label + " -> @hmgapi-ble ENABLE_NOTIFY " + u4);
            sent = bleSession.enableNotifications(activeMac, u4);
        } else if (op.kind == OpKind.READ_CHAR) {
            sent = bleSession.readCharacteristic(activeMac, u4);
        } else if (op.kind == OpKind.SYNC_TIME) {
            byte[] frame = Bvm02Protocol.buildSyncTimeCmd(System.currentTimeMillis(), isMtuMode);
            Integer propsObj = discoveredCharProps.get(op.charUuid);
            int props = propsObj != null ? propsObj.intValue() : 0x08;
            boolean withRsp = (props & 0x08) != 0 || (props & 0x04) == 0;
            DiagLogger.log("GATT_TX", op.label + " (gmt=" + isMtuMode + ", " + frame.length + "B): "
                    + Bvm02Protocol.bytesToHex(frame) + " -> @hmgapi-ble");
            sent = bleSession.writeCharacteristic(activeMac, u4, frame, withRsp);
        } else if (op.kind == OpKind.WRITE_CHAR) {
            Integer propsObj = discoveredCharProps.get(op.charUuid);
            int props = propsObj != null ? propsObj.intValue() : 0x08;
            boolean withRsp = (props & 0x08) != 0 || (props & 0x04) == 0;
            if (!historySyncInProgress || historyPagesRequested <= 3) {
                DiagLogger.log("GATT_TX", op.label + " (" + op.writePayload.length + "B): "
                        + Bvm02Protocol.bytesToHex(op.writePayload) + " -> @hmgapi-ble");
            }
            sent = bleSession.writeCharacteristic(activeMac, u4, op.writePayload, withRsp);
        }

        if (!sent) {
            gattErrorCount++;
            inflightOp = null;
            pumpNextOp();
            return;
        }
        mainHandler.removeCallbacks(opWatchdogRunnable);
        mainHandler.postDelayed(opWatchdogRunnable, GATT_OP_TIMEOUT_MS);
    }

    // ================= DATA DISPATCH =================

    private void handleCharacteristicReadData(SensorConfig sensor, UUID uuid, byte[] data) {
        if (Bvm02Protocol.UUID_READ_VOLTAGE.equals(uuid)) {
            Bvm02Protocol.RealtimeReading reading = Bvm02Protocol.parseRealtimeVoltage(data);
            if (reading == null) {
                DiagLogger.log("GATT_READ", "0xFFF2 returned malformed payload: " + Bvm02Protocol.bytesToHex(data));
                return;
            }
            lastReading = reading;
            lastHardware24V = reading.hardwareIs24V;
            if (connState != ConnState.STREAMING) {
                updateConnState(ConnState.STREAMING, sensor, "Live: " + sensor.getDisplayName());
            }
            if (rxReadCount <= 3 || (rxReadCount % 20 == 0)) {
                DiagLogger.log("BVM02_VOLT", "0xFFF2 [" + reading.rawHex + "] -> "
                        + Bvm02Protocol.formatVolts(reading.centivolts)
                        + (reading.hasTemp ? (" temp=" + reading.tempCelsius + "C") : "")
                        + " hw24V=" + reading.hardwareIs24V);
            }
            boolean is24V = sensor.resolveIs24V(reading.hardwareIs24V);
            int soc = Bvm02Protocol.computeStateOfChargePercent(reading.centivolts, is24V);
            Bvm02Protocol.HealthStatus health = Bvm02Protocol.classifyVoltageStatus(reading.centivolts, is24V);

            DiagLogger.recordTelemetrySample(
                    sensor.mac,
                    sensor.getDisplayName(),
                    reading.centivolts,
                    soc,
                    reading.tempCelsius,
                    reading.hasTemp,
                    is24V
            );
            long nowEl = SystemClock.elapsedRealtime();
            if (lastHandoffWriteElapsedMs == 0L || (nowEl - lastHandoffWriteElapsedMs) >= 60_000L) {
                lastHandoffWriteElapsedMs = nowEl;
                flushLatestToHandoff(sensor, "live_ui");
            }
            listener.onRealtimeVoltage(sensor, reading, is24V, soc, health);
        } else if (Bvm02Protocol.UUID_VERSION_INFO.equals(uuid)) {
            Bvm02Protocol.VersionInfo ver = Bvm02Protocol.parseVersionInfo(data);
            if (ver != null) {
                activeFwVersion = ver.firmwareVersion;
                activeHwVersion = ver.hardwareVersion;
                DiagLogger.log("BVM02_VER", "0xFFF1 [" + ver.rawHex + "] -> FW v"
                        + String.format(Locale.US, "%.2f", ver.firmwareVersion)
                        + ", HW rev " + ver.hardwareVersion);
                listener.onSensorMetadataUpdated(sensor, activeFwVersion, activeHwVersion, activeRemoteName);
            }
        } else if (Bvm02Protocol.UUID_DEVICE_NAME.equals(uuid)) {
            String remoteName = Bvm02Protocol.parseDeviceName(data);
            DiagLogger.log("BVM02_NAME", "0xFFF6 -> '" + remoteName + "'");
            if (!remoteName.isEmpty()) {
                activeRemoteName = remoteName;
                listener.onSensorMetadataUpdated(sensor, activeFwVersion, activeHwVersion, activeRemoteName);
            }
        }
    }

    private void handleCharacteristicNotification(SensorConfig sensor, UUID uuid, byte[] data) {
        if (!Bvm02Protocol.UUID_CMD_NOTIFY.equals(uuid)) return;
        if (!historySyncInProgress) {
            DiagLogger.log("GATT_NOTIFY", shortUuid(uuid) + " (" + data.length + "B): " + Bvm02Protocol.bytesToHex(data));
        }

        List<Bvm02Protocol.DecodedFrame> frames = rxAssembler.feed(data);
        for (Bvm02Protocol.DecodedFrame f : frames) {
            if (f.cmd == Bvm02Protocol.CMD_GET_HISTORY_V1 || f.cmd == Bvm02Protocol.CMD_GET_HISTORY_V2) {
                handleHistoryFrame(f);
                continue;
            }
            DiagLogger.log("BVM02_RX", String.format(Locale.US,
                    "Frame cmd=0x%02X payloadLen=%d crcOk=%s raw=[%s]",
                    f.cmd, f.payload.length, f.checksumValid, f.rawHex));
            if (f.cmd == Bvm02Protocol.CMD_SYNC_TIME) {
                lastHandshakeNote += " 0x01=ACK";
            } else if (f.cmd == Bvm02Protocol.CMD_VERIFY_PASSWORD && f.payload.length >= 1) {
                boolean accepted = (f.payload[0] == 1);
                lastHandshakeNote += accepted ? " 0x36=OK" : " 0x36=REJ";
                DiagLogger.log("BVM02_AUTH", "PIN verification result: " + (accepted ? "ACCEPTED" : "REJECTED"));
                listener.onPasswordResult(sensor, accepted);
            } else if (f.cmd == Bvm02Protocol.CMD_SET_PASSWORD && f.payload.length >= 1) {
                DiagLogger.log("BVM02_AUTH", "PIN update response byte=" + (f.payload[0] & 0xFF));
            } else if (f.cmd == Bvm02Protocol.CMD_ASYNC_EVENT && f.payload.length >= 1) {
                int ev = f.payload[0] & 0xFF;
                DiagLogger.log("BVM02_EVENT", "Async peripheral notification event=" + ev
                        + (ev == 1 ? " (new cranking event recorded)" : (ev == 2 ? " (new history ready)" : "")));
            }
        }
    }

    private void flushLatestToHandoff(SensorConfig sensor, String source) {
        if (sensor == null || lastReading == null) return;
        Bvm02HandoffStore.LatestSnapshot prev = handoffStore.readLatest();
        int total = prev != null ? prev.historySamplesTotal : 0;
        long lastHistMs = prev != null ? prev.lastHistoryEpochMs : 0L;
        long lastHistSyncMs = prev != null ? prev.lastHistorySyncEpochMs : 0L;
        long earliestMs = prev != null ? prev.earliestHistoryEpochMs : 0L;
        long backfillAtMs = prev != null ? prev.backfillAtMs : 0L;
        writeHandoffLatest(sensor, total, 0, lastHistMs, lastHistSyncMs, earliestMs, backfillAtMs, source);
    }

    private void writeHandoffLatest(SensorConfig sensor, int totalHist, int addedHist,
                                    long lastHistMs, long lastHistSyncMs,
                                    long earliestHistMs, long backfillAtMs, String source) {
        if (sensor == null) return;
        Bvm02Protocol.RealtimeReading r = lastReading;
        boolean is24V = sensor.resolveIs24V(r != null && r.hardwareIs24V);
        int cv = r != null ? r.centivolts : 0;
        int soc = cv > 0 ? Bvm02Protocol.computeStateOfChargePercent(cv, is24V) : 0;
        String status = cv > 0 ? Bvm02Protocol.classifyVoltageStatus(cv, is24V).label : "";
        long nowMs = System.currentTimeMillis();
        Bvm02HandoffStore.LatestSnapshot prev = handoffStore.readLatest();
        long syncedAt = addedHist > 0 ? nowMs : (prev != null ? prev.syncedAtMs : nowMs);
        handoffStore.writeLatest(new Bvm02HandoffStore.LatestSnapshot(
                sensor.mac,
                sensor.getDisplayName(),
                activeFwVersion,
                activeHwVersion,
                cv,
                soc,
                status,
                r != null && r.hasTemp,
                r != null ? r.tempCelsius : 0,
                is24V,
                nowMs,
                syncedAt,
                lastHistMs,
                lastHistSyncMs,
                earliestHistMs,
                backfillAtMs,
                totalHist,
                addedHist,
                source
        ));
    }

    private void updateConnState(ConnState st, SensorConfig sensor, String message) {
        this.connState = st;
        listener.onConnectionStateChanged(st, sensor, message);
    }

    // ================= FORMATTING & UUID HELPERS =================

    private static byte[] copyBytes(byte[] src) {
        if (src == null || src.length == 0) return new byte[0];
        byte[] out = new byte[src.length];
        System.arraycopy(src, 0, out, 0, src.length);
        return out;
    }

    private static String buildAdvPreview(byte[] rec) {
        if (rec == null || rec.length == 0) return "";
        int end = rec.length;
        while (end > 0 && rec[end - 1] == 0) {
            end--;
        }
        int cap = Math.min(end, 18);
        if (cap <= 0) return "";
        byte[] slice = new byte[cap];
        System.arraycopy(rec, 0, slice, 0, cap);
        return Bvm02Protocol.bytesToHex(slice) + (end > cap ? " ..." : "");
    }

    public static Map<UUID, Integer> parseGattReadySpecs(String specCsv) {
        Map<UUID, Integer> map = new LinkedHashMap<UUID, Integer>();
        if (specCsv == null || specCsv.isEmpty() || "none".equals(specCsv)) {
            return map;
        }
        String[] entries = specCsv.split(",");
        for (int i = 0; i < entries.length; i++) {
            String item = entries[i].trim();
            int colon = item.indexOf(':');
            if (colon <= 0) continue;
            UUID u = expandShortUuid(item.substring(0, colon));
            if (u == null) continue;
            int props = 0;
            try {
                props = Integer.parseInt(item.substring(colon + 1), 16);
            } catch (NumberFormatException ignored) {}
            map.put(u, Integer.valueOf(props));
        }
        return map;
    }

    public static UUID expandShortUuid(String raw) {
        if (raw == null) return null;
        String s = raw.trim().toLowerCase(Locale.US);
        if (s.startsWith("0x")) {
            s = s.substring(2);
        }
        try {
            if (s.length() == 4) {
                return UUID.fromString("0000" + s + "-0000-1000-8000-00805f9b34fb");
            }
            if (s.length() == 36) {
                return UUID.fromString(s);
            }
        } catch (IllegalArgumentException ignored) {}
        return null;
    }

    public static String shortHexUuid(UUID u) {
        if (u == null) return "0000";
        String s = u.toString().toLowerCase(Locale.US);
        if (s.startsWith("0000") && s.endsWith("-0000-1000-8000-00805f9b34fb") && s.length() == 36) {
            return s.substring(4, 8);
        }
        return s;
    }

    public static byte[] decodeHexOrEmpty(String token) {
        if (token == null) return new byte[0];
        String s = token.trim().replace(" ", "");
        if (s.isEmpty() || "-".equals(s) || (s.length() & 1) != 0) {
            return new byte[0];
        }
        int n = s.length() / 2;
        byte[] out = new byte[n];
        try {
            for (int i = 0; i < n; i++) {
                out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        } catch (NumberFormatException ignored) {
            return new byte[0];
        }
    }

    private static String shortUuid(UUID u) {
        if (u == null) return "null";
        String s = u.toString().toLowerCase(Locale.US);
        if (s.startsWith("0000") && s.endsWith("-0000-1000-8000-00805f9b34fb") && s.length() == 36) {
            return "0x" + s.substring(4, 8).toUpperCase(Locale.US);
        }
        return s;
    }

    private static String adapterStateStr(int s) {
        switch (s) {
            case BluetoothAdapter.STATE_OFF: return "OFF";
            case BluetoothAdapter.STATE_TURNING_ON: return "TURNING_ON";
            case BluetoothAdapter.STATE_ON: return "ON";
            case BluetoothAdapter.STATE_TURNING_OFF: return "TURNING_OFF";
            default: return "UNKNOWN(" + s + ")";
        }
    }

    private static String profileStateStr(int s) {
        switch (s) {
            case BluetoothProfile.STATE_DISCONNECTED: return "DISCONNECTED";
            case BluetoothProfile.STATE_CONNECTING: return "CONNECTING";
            case BluetoothProfile.STATE_CONNECTED: return "CONNECTED";
            case BluetoothProfile.STATE_DISCONNECTING: return "DISCONNECTING";
            default: return String.valueOf(s);
        }
    }

    public static String deviceTypeStr(int t) {
        switch (t) {
            case BluetoothDevice.DEVICE_TYPE_UNKNOWN: return "UNKNOWN(0)";
            case BluetoothDevice.DEVICE_TYPE_CLASSIC: return "CLASSIC(1)";
            case BluetoothDevice.DEVICE_TYPE_LE: return "LE(2)";
            case BluetoothDevice.DEVICE_TYPE_DUAL: return "DUAL(3)";
            default: return "TYPE_" + t;
        }
    }
}
