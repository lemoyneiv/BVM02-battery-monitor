package bvm02.app;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Bounded, low-write-wear shared telemetry handoff store for BVM02 24/7 voltage history.
 *
 * <p>Writes strictly on infrequent discrete events (once per completed drive-start history sync
 * or at most once per minute while the live UI is open), using atomic temp+rename for
 * {@code latest.json} and bounded deduplicated NDJSON for {@code history.ndjson} so companion
 * mods such as {@code hmgapi-homeassistant} can ingest 24/7 parked &amp; driving terminal voltage
 * without touching the BLE radio or causing eMMC flash churn.</p>
 */
public final class Bvm02HandoffStore {

    public static final String SCHEMA_VERSION = "bvm02-handoff-v1";
    public static final String DEFAULT_HANDOFF_DIR = "/data/data/bvm02.app/files/handoff";
    public static final int MAX_HISTORY_SAMPLES = 45_000; // 31+ days @ 1-minute resolution
    public static final int COMPACT_THRESHOLD = 48_000;
    public static final long MIN_VALID_EPOCH_MS = 1_577_836_800_000L; // 2020-01-01T00:00:00Z

    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final Object IO_LOCK = new Object();

    public static final int MAX_SYNC_LOG_BYTES = 24 * 1024;

    private final File handoffDir;
    private final File latestFile;
    private final File historyFile;
    private final File syncLogFile;

    public static final class LatestSnapshot {
        public final String mac;
        public final String name;
        public final float fwVersion;
        public final int hwVersion;
        public final int centivolts;
        public final int socPercent;
        public final String status;
        public final boolean hasTemp;
        public final int tempCelsius;
        public final boolean is24V;
        public final long readingAtMs;
        public final long syncedAtMs;
        public final long lastHistoryEpochMs;
        public final long lastHistorySyncEpochMs;
        public final long earliestHistoryEpochMs;
        public final long backfillAtMs;
        public final int historySamplesTotal;
        public final int lastSyncAdded;
        public final String source;

        public LatestSnapshot(
                String mac,
                String name,
                float fwVersion,
                int hwVersion,
                int centivolts,
                int socPercent,
                String status,
                boolean hasTemp,
                int tempCelsius,
                boolean is24V,
                long readingAtMs,
                long syncedAtMs,
                long lastHistoryEpochMs,
                int historySamplesTotal,
                int lastSyncAdded,
                String source) {
            this(mac, name, fwVersion, hwVersion, centivolts, socPercent, status,
                    hasTemp, tempCelsius, is24V, readingAtMs, syncedAtMs,
                    lastHistoryEpochMs, 0L, 0L, 0L, historySamplesTotal, lastSyncAdded, source);
        }

        public LatestSnapshot(
                String mac,
                String name,
                float fwVersion,
                int hwVersion,
                int centivolts,
                int socPercent,
                String status,
                boolean hasTemp,
                int tempCelsius,
                boolean is24V,
                long readingAtMs,
                long syncedAtMs,
                long lastHistoryEpochMs,
                long lastHistorySyncEpochMs,
                int historySamplesTotal,
                int lastSyncAdded,
                String source) {
            this(mac, name, fwVersion, hwVersion, centivolts, socPercent, status,
                    hasTemp, tempCelsius, is24V, readingAtMs, syncedAtMs,
                    lastHistoryEpochMs, lastHistorySyncEpochMs, 0L, 0L, historySamplesTotal, lastSyncAdded, source);
        }

        public LatestSnapshot(
                String mac,
                String name,
                float fwVersion,
                int hwVersion,
                int centivolts,
                int socPercent,
                String status,
                boolean hasTemp,
                int tempCelsius,
                boolean is24V,
                long readingAtMs,
                long syncedAtMs,
                long lastHistoryEpochMs,
                long lastHistorySyncEpochMs,
                long earliestHistoryEpochMs,
                long backfillAtMs,
                int historySamplesTotal,
                int lastSyncAdded,
                String source) {
            this.mac = mac != null ? mac : "";
            this.name = name != null ? name : "";
            this.fwVersion = fwVersion;
            this.hwVersion = hwVersion;
            this.centivolts = centivolts;
            this.socPercent = socPercent;
            this.status = status != null ? status : "";
            this.hasTemp = hasTemp;
            this.tempCelsius = tempCelsius;
            this.is24V = is24V;
            this.readingAtMs = readingAtMs;
            this.syncedAtMs = syncedAtMs;
            this.lastHistoryEpochMs = lastHistoryEpochMs;
            this.lastHistorySyncEpochMs = lastHistorySyncEpochMs;
            this.earliestHistoryEpochMs = earliestHistoryEpochMs;
            this.backfillAtMs = backfillAtMs;
            this.historySamplesTotal = historySamplesTotal;
            this.lastSyncAdded = lastSyncAdded;
            this.source = source != null ? source : "";
        }
    }

    public static final class MergeResult {
        public final int addedCount;
        public final int totalCount;
        public final long newestEpochMs;
        public final long earliestEpochMs;
        public final boolean backfilledOlder;

        public MergeResult(int addedCount, int totalCount, long newestEpochMs) {
            this(addedCount, totalCount, newestEpochMs, 0L, false);
        }

        public MergeResult(int addedCount, int totalCount, long newestEpochMs,
                           long earliestEpochMs, boolean backfilledOlder) {
            this.addedCount = addedCount;
            this.totalCount = totalCount;
            this.newestEpochMs = newestEpochMs;
            this.earliestEpochMs = earliestEpochMs;
            this.backfilledOlder = backfilledOlder;
        }
    }

    public Bvm02HandoffStore() {
        this(new File(DEFAULT_HANDOFF_DIR));
    }

    public Bvm02HandoffStore(File dir) {
        this.handoffDir = dir;
        this.latestFile = new File(dir, "latest.json");
        this.historyFile = new File(dir, "history.ndjson");
        this.syncLogFile = new File(dir, "sync.log");
    }

    public File getHandoffDir() {
        return handoffDir;
    }

    public File getLatestFile() {
        return latestFile;
    }

    public File getHistoryFile() {
        return historyFile;
    }

    public File getSyncLogFile() {
        return syncLogFile;
    }

    private void ensureDirWorldTraversable() {
        if (!handoffDir.exists()) {
            handoffDir.mkdirs();
        }
        try {
            File parent = handoffDir.getParentFile();
            if (parent != null) {
                parent.setExecutable(true, false);
            }
            handoffDir.setReadable(true, false);
            handoffDir.setExecutable(true, false);
        } catch (Throwable ignored) {}
    }

    public LatestSnapshot readLatest() {
        synchronized (IO_LOCK) {
            if (!latestFile.isFile()) return null;
            try {
                String raw = readUtf8Bounded(latestFile, 16 * 1024);
                if (raw.isEmpty()) return null;
                Map<String, String> m = parseFlatJson(raw);
                if (m.isEmpty()) return null;
                return new LatestSnapshot(
                        optString(m, "mac", ""),
                        optString(m, "name", ""),
                        (float) optDouble(m, "fw_version", 0.0),
                        optInt(m, "hw_version", 0),
                        optInt(m, "centivolts", 0),
                        optInt(m, "soc_pct", 0),
                        optString(m, "status", ""),
                        optBoolean(m, "has_temp", false),
                        optInt(m, "temp_c", 0),
                        optBoolean(m, "is_24v", false),
                        optLong(m, "reading_at_ms", 0L),
                        optLong(m, "synced_at_ms", 0L),
                        optLong(m, "last_history_epoch_ms", 0L),
                        optLong(m, "last_history_sync_ms", 0L),
                        optLong(m, "earliest_history_ms", 0L),
                        optLong(m, "backfill_at_ms", 0L),
                        optInt(m, "history_samples_total", 0),
                        optInt(m, "last_sync_added", 0),
                        optString(m, "source", "")
                );
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    public long getLastHistoryEpochMs() {
        LatestSnapshot snap = readLatest();
        return snap != null ? snap.lastHistoryEpochMs : 0L;
    }

    /**
     * Returns the watermark of the last completed flash-history sync ({@code Cmd 0x02}/{@code 0x30}),
     * strictly separate from live {@code 0xFFF2} reads so a live sample can never suppress
     * historical backfill.
     */
    public long getLastHistorySyncEpochMs() {
        LatestSnapshot snap = readLatest();
        return snap != null ? snap.lastHistorySyncEpochMs : 0L;
    }

    /**
     * Merges a batch of newly downloaded history samples into {@code history.ndjson}
     * (deduplicated by minute bucket, bounded to {@link #MAX_HISTORY_SAMPLES}) and returns
     * counts, newest/earliest timestamps, and whether historical samples older than prior data
     * were backfilled.
     */
    public MergeResult mergeHistorySamples(List<Bvm02Protocol.HistorySample> incoming) {
        synchronized (IO_LOCK) {
            if (incoming == null || incoming.isEmpty()) {
                LatestSnapshot snap = readLatest();
                int total = snap != null ? snap.historySamplesTotal : countExistingLines();
                long newest = snap != null ? snap.lastHistoryEpochMs : 0L;
                long earliest = snap != null ? snap.earliestHistoryEpochMs : 0L;
                return new MergeResult(0, total, newest, earliest, false);
            }
            ensureDirWorldTraversable();

            Map<Long, Bvm02Protocol.HistorySample> existing = readAllHistoryMap();
            int added = 0;
            long prevNewest = 0L;
            long prevEarliest = 0L;
            for (Bvm02Protocol.HistorySample s : existing.values()) {
                if (s.epochMs > prevNewest) prevNewest = s.epochMs;
                if (prevEarliest == 0L || s.epochMs < prevEarliest) prevEarliest = s.epochMs;
            }
            long newest = prevNewest;
            long earliest = prevEarliest;
            boolean backfilledOlder = false;

            List<Bvm02Protocol.HistorySample> toAppend = new ArrayList<Bvm02Protocol.HistorySample>();
            for (int i = 0; i < incoming.size(); i++) {
                Bvm02Protocol.HistorySample s = incoming.get(i);
                if (s == null || s.epochMs < MIN_VALID_EPOCH_MS) continue;
                if (s.centivolts < Bvm02Protocol.MIN_PLAUSIBLE_CENTIVOLTS
                        || s.centivolts > Bvm02Protocol.MAX_PLAUSIBLE_CENTIVOLTS) {
                    continue;
                }
                long minuteKey = s.epochMs / 60_000L;
                Bvm02Protocol.HistorySample prev = existing.get(Long.valueOf(minuteKey));
                if (prev == null) {
                    existing.put(Long.valueOf(minuteKey), s);
                    toAppend.add(s);
                    added++;
                    if (s.epochMs > newest) newest = s.epochMs;
                    if (earliest == 0L || s.epochMs < earliest) earliest = s.epochMs;
                    if (prevNewest > 0L && s.epochMs < prevNewest) {
                        backfilledOlder = true;
                    }
                } else if (!prev.hasTemp && s.hasTemp) {
                    existing.put(Long.valueOf(minuteKey), s);
                    toAppend.add(s);
                }
            }

            if (existing.size() > COMPACT_THRESHOLD) {
                earliest = writeCompactedHistory(existing);
            } else if (!toAppend.isEmpty()) {
                Collections.sort(toAppend, new Comparator<Bvm02Protocol.HistorySample>() {
                    @Override
                    public int compare(Bvm02Protocol.HistorySample a, Bvm02Protocol.HistorySample b) {
                        return (a.epochMs < b.epochMs) ? -1 : ((a.epochMs > b.epochMs) ? 1 : 0);
                    }
                });
                appendHistoryLines(toAppend);
            }

            int total = Math.min(existing.size(), MAX_HISTORY_SAMPLES);
            return new MergeResult(added, total, newest, earliest, backfilledOlder);
        }
    }

    /** Atomically writes {@code latest.json} with world-readable permissions for companion mods. */
    public boolean writeLatest(LatestSnapshot snap) {
        if (snap == null) return false;
        synchronized (IO_LOCK) {
            try {
                ensureDirWorldTraversable();
                StringBuilder sb = new StringBuilder(448);
                sb.append('{');
                appendJsonStr(sb, "schema", SCHEMA_VERSION, true);
                appendJsonStr(sb, "app_version", Bvm02Protocol.APP_VERSION, false);
                appendJsonStr(sb, "mac", snap.mac, false);
                appendJsonStr(sb, "name", snap.name, false);
                if (snap.fwVersion > 0.0f) {
                    appendJsonNum(sb, "fw_version", String.format(Locale.US, "%.2f", snap.fwVersion));
                }
                if (snap.hwVersion > 0) {
                    appendJsonNum(sb, "hw_version", Integer.toString(snap.hwVersion));
                }
                if (snap.centivolts > 0) {
                    appendJsonNum(sb, "centivolts", Integer.toString(snap.centivolts));
                    appendJsonNum(sb, "volts", String.format(Locale.US, "%.2f", snap.centivolts / 100.0));
                    appendJsonNum(sb, "soc_pct", Integer.toString(snap.socPercent));
                }
                if (!snap.status.isEmpty()) {
                    appendJsonStr(sb, "status", snap.status, false);
                }
                appendJsonNum(sb, "has_temp", snap.hasTemp ? "true" : "false");
                if (snap.hasTemp) {
                    appendJsonNum(sb, "temp_c", Integer.toString(snap.tempCelsius));
                }
                appendJsonNum(sb, "is_24v", snap.is24V ? "true" : "false");
                if (snap.readingAtMs > 0L) appendJsonNum(sb, "reading_at_ms", Long.toString(snap.readingAtMs));
                if (snap.syncedAtMs > 0L) appendJsonNum(sb, "synced_at_ms", Long.toString(snap.syncedAtMs));
                if (snap.lastHistoryEpochMs > 0L) {
                    appendJsonNum(sb, "last_history_epoch_ms", Long.toString(snap.lastHistoryEpochMs));
                }
                if (snap.lastHistorySyncEpochMs > 0L) {
                    appendJsonNum(sb, "last_history_sync_ms", Long.toString(snap.lastHistorySyncEpochMs));
                }
                if (snap.earliestHistoryEpochMs > 0L) {
                    appendJsonNum(sb, "earliest_history_ms", Long.toString(snap.earliestHistoryEpochMs));
                }
                if (snap.backfillAtMs > 0L) {
                    appendJsonNum(sb, "backfill_at_ms", Long.toString(snap.backfillAtMs));
                }
                appendJsonNum(sb, "history_samples_total", Integer.toString(snap.historySamplesTotal));
                appendJsonNum(sb, "last_sync_added", Integer.toString(snap.lastSyncAdded));
                appendJsonStr(sb, "source", snap.source, false);
                sb.append("}\n");

                writeAtomicUtf8(latestFile, sb.toString());
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    /**
     * Appends a completed sync burst's diagnostic summary (including raw {@code 0xFFF2}/{@code 0xFFF4}
     * hex frames) to {@code sync.log}, bounded to {@link #MAX_SYNC_LOG_BYTES} via atomic rewrite
     * so companion diagnostic bundlers can inspect BLE wire behavior with at most one write per sync.
     */
    public boolean appendSyncLog(String block) {
        if (block == null || block.isEmpty()) return false;
        synchronized (IO_LOCK) {
            try {
                ensureDirWorldTraversable();
                String prev = "";
                if (syncLogFile.isFile()) {
                    prev = readUtf8Bounded(syncLogFile, MAX_SYNC_LOG_BYTES * 2);
                }
                String combined = prev.isEmpty() ? block : (prev + "\n" + block);
                if (!combined.endsWith("\n")) {
                    combined = combined + "\n";
                }
                byte[] utf8 = combined.getBytes(UTF8);
                if (utf8.length > MAX_SYNC_LOG_BYTES) {
                    int cut = utf8.length - MAX_SYNC_LOG_BYTES;
                    while (cut < utf8.length && utf8[cut] != '\n') {
                        cut++;
                    }
                    if (cut < utf8.length) cut++;
                    combined = new String(utf8, cut, utf8.length - cut, UTF8);
                }
                writeAtomicUtf8(syncLogFile, combined);
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    public List<Bvm02Protocol.HistorySample> readHistoryAfter(long afterEpochMs, int maxCount) {
        synchronized (IO_LOCK) {
            Map<Long, Bvm02Protocol.HistorySample> map = readAllHistoryMap();
            List<Bvm02Protocol.HistorySample> list = new ArrayList<Bvm02Protocol.HistorySample>();
            for (Bvm02Protocol.HistorySample s : map.values()) {
                if (s.epochMs > afterEpochMs) {
                    list.add(s);
                }
            }
            Collections.sort(list, new Comparator<Bvm02Protocol.HistorySample>() {
                @Override
                public int compare(Bvm02Protocol.HistorySample a, Bvm02Protocol.HistorySample b) {
                    return (a.epochMs < b.epochMs) ? -1 : ((a.epochMs > b.epochMs) ? 1 : 0);
                }
            });
            if (maxCount > 0 && list.size() > maxCount) {
                return new ArrayList<Bvm02Protocol.HistorySample>(list.subList(0, maxCount));
            }
            return list;
        }
    }

    private int countExistingLines() {
        return readAllHistoryMap().size();
    }

    private Map<Long, Bvm02Protocol.HistorySample> readAllHistoryMap() {
        Map<Long, Bvm02Protocol.HistorySample> out = new LinkedHashMap<Long, Bvm02Protocol.HistorySample>();
        if (!historyFile.isFile()) return out;
        BufferedReader br = null;
        try {
            br = new BufferedReader(new InputStreamReader(new FileInputStream(historyFile), UTF8), 8192);
            String line;
            while ((line = br.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.charAt(0) != '{') continue;
                try {
                    Map<String, String> m = parseFlatJson(trimmed);
                    long t = optLong(m, "t", 0L);
                    int cv = optInt(m, "cv", 0);
                    if (cv <= 0 && m.containsKey("v")) {
                        cv = (int) Math.round(optDouble(m, "v", 0.0) * 100.0);
                    }
                    if (t < MIN_VALID_EPOCH_MS
                            || cv < Bvm02Protocol.MIN_PLAUSIBLE_CENTIVOLTS
                            || cv > Bvm02Protocol.MAX_PLAUSIBLE_CENTIVOLTS) {
                        continue;
                    }
                    boolean eng = optInt(m, "eng", 0) != 0 || optBoolean(m, "eng", false);
                    boolean hasTemp = m.containsKey("temp_c");
                    int tempC = hasTemp ? optInt(m, "temp_c", 0) : 0;
                    out.put(Long.valueOf(t / 60_000L),
                            new Bvm02Protocol.HistorySample(t, cv, eng, hasTemp, tempC));
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (IOException ignored) {}
            }
        }
        return out;
    }

    private void appendHistoryLines(List<Bvm02Protocol.HistorySample> rows) {
        StringBuilder sb = new StringBuilder(rows.size() * 64);
        for (int i = 0; i < rows.size(); i++) {
            sb.append(formatSampleLine(rows.get(i))).append('\n');
        }
        FileOutputStream fos = null;
        try {
            fos = new FileOutputStream(historyFile, true);
            fos.write(sb.toString().getBytes(UTF8));
            fos.flush();
            historyFile.setReadable(true, false);
        } catch (Throwable ignored) {
        } finally {
            if (fos != null) {
                try { fos.close(); } catch (IOException ignored) {}
            }
        }
    }

    private long writeCompactedHistory(Map<Long, Bvm02Protocol.HistorySample> all) {
        List<Bvm02Protocol.HistorySample> sorted = new ArrayList<Bvm02Protocol.HistorySample>(all.values());
        Collections.sort(sorted, new Comparator<Bvm02Protocol.HistorySample>() {
            @Override
            public int compare(Bvm02Protocol.HistorySample a, Bvm02Protocol.HistorySample b) {
                return (a.epochMs < b.epochMs) ? -1 : ((a.epochMs > b.epochMs) ? 1 : 0);
            }
        });
        if (sorted.size() > MAX_HISTORY_SAMPLES) {
            sorted = sorted.subList(sorted.size() - MAX_HISTORY_SAMPLES, sorted.size());
        }
        StringBuilder sb = new StringBuilder(sorted.size() * 64);
        for (int i = 0; i < sorted.size(); i++) {
            sb.append(formatSampleLine(sorted.get(i))).append('\n');
        }
        try {
            writeAtomicUtf8(historyFile, sb.toString());
        } catch (Throwable ignored) {}
        return sorted.isEmpty() ? 0L : sorted.get(0).epochMs;
    }

    static String formatSampleLine(Bvm02Protocol.HistorySample s) {
        StringBuilder sb = new StringBuilder(64);
        sb.append("{\"t\":").append(s.epochMs)
                .append(",\"cv\":").append(s.centivolts)
                .append(",\"v\":").append(String.format(Locale.US, "%.2f", s.centivolts / 100.0f));
        if (s.engineRunning) {
            sb.append(",\"eng\":1");
        }
        if (s.hasTemp) {
            sb.append(",\"temp_c\":").append(s.tempCelsius);
        }
        sb.append('}');
        return sb.toString();
    }

    private static void writeAtomicUtf8(File target, String content) throws IOException {
        File tmp = new File(target.getAbsolutePath() + ".tmp");
        FileOutputStream fos = new FileOutputStream(tmp);
        try {
            fos.write(content.getBytes(UTF8));
            fos.flush();
        } finally {
            fos.close();
        }
        tmp.setReadable(true, false);
        if (!tmp.renameTo(target)) {
            if (target.exists()) target.delete();
            if (!tmp.renameTo(target)) {
                tmp.delete();
                throw new IOException("Failed renaming " + tmp.getName() + " -> " + target.getName());
            }
        }
        target.setReadable(true, false);
    }

    private static String readUtf8Bounded(File f, int maxBytes) throws IOException {
        FileInputStream in = new FileInputStream(f);
        try {
            byte[] buf = new byte[maxBytes];
            int off = 0;
            int n;
            while (off < buf.length && (n = in.read(buf, off, buf.length - off)) > 0) {
                off += n;
            }
            return new String(buf, 0, off, UTF8);
        } finally {
            in.close();
        }
    }

    private static void appendJsonStr(StringBuilder sb, String key, String val, boolean first) {
        if (!first) sb.append(',');
        sb.append('"').append(key).append("\":\"");
        if (val != null) {
            for (int i = 0; i < val.length(); i++) {
                char c = val.charAt(i);
                if (c == '"' || c == '\\') {
                    sb.append('\\').append(c);
                } else if (c == '\n') {
                    sb.append("\\n");
                } else if (c == '\r') {
                    sb.append("\\r");
                } else if (c == '\t') {
                    sb.append("\\t");
                } else if (c >= 0x20) {
                    sb.append(c);
                }
            }
        }
        sb.append('"');
    }

    private static void appendJsonNum(StringBuilder sb, String key, String literal) {
        sb.append(",\"").append(key).append("\":").append(literal);
    }

    static Map<String, String> parseFlatJson(String json) {
        Map<String, String> map = new LinkedHashMap<String, String>();
        if (json == null) return map;
        int n = json.length();
        int i = 0;
        while (i < n && json.charAt(i) != '{') i++;
        if (i >= n) return map;
        i++; // skip '{'
        while (i < n) {
            while (i < n && isWs(json.charAt(i))) i++;
            if (i >= n || json.charAt(i) == '}') break;
            if (json.charAt(i) == ',') {
                i++;
                continue;
            }
            if (json.charAt(i) != '"') break;
            int[] nextIdx = new int[1];
            String key = readJsonString(json, i, nextIdx);
            if (key == null) break;
            i = nextIdx[0];
            while (i < n && isWs(json.charAt(i))) i++;
            if (i >= n || json.charAt(i) != ':') break;
            i++;
            while (i < n && isWs(json.charAt(i))) i++;
            if (i >= n) break;
            char vc = json.charAt(i);
            if (vc == '"') {
                String val = readJsonString(json, i, nextIdx);
                if (val == null) break;
                i = nextIdx[0];
                map.put(key, val);
            } else {
                int start = i;
                while (i < n) {
                    char ch = json.charAt(i);
                    if (ch == ',' || ch == '}' || isWs(ch)) break;
                    i++;
                }
                String tok = json.substring(start, i);
                if (!"null".equals(tok)) {
                    map.put(key, tok);
                }
            }
        }
        return map;
    }

    private static boolean isWs(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    private static String readJsonString(String s, int quoteIdx, int[] nextIdx) {
        int n = s.length();
        if (quoteIdx >= n || s.charAt(quoteIdx) != '"') return null;
        StringBuilder sb = new StringBuilder();
        int i = quoteIdx + 1;
        while (i < n) {
            char c = s.charAt(i++);
            if (c == '"') {
                nextIdx[0] = i;
                return sb.toString();
            }
            if (c == '\\' && i < n) {
                char esc = s.charAt(i++);
                if (esc == '"' || esc == '\\' || esc == '/') sb.append(esc);
                else if (esc == 'n') sb.append('\n');
                else if (esc == 'r') sb.append('\r');
                else if (esc == 't') sb.append('\t');
                else if (esc == 'u' && i + 4 <= n) {
                    try {
                        sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                    } catch (NumberFormatException ignored) {}
                } else {
                    sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    private static String optString(Map<String, String> m, String k, String def) {
        String v = m.get(k);
        return v != null ? v : def;
    }

    private static int optInt(Map<String, String> m, String k, int def) {
        String v = m.get(k);
        if (v == null || v.isEmpty()) return def;
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException ignored) {
            try {
                return (int) Math.round(Double.parseDouble(v));
            } catch (NumberFormatException ignored2) {
                return def;
            }
        }
    }

    private static long optLong(Map<String, String> m, String k, long def) {
        String v = m.get(k);
        if (v == null || v.isEmpty()) return def;
        try {
            return Long.parseLong(v);
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static double optDouble(Map<String, String> m, String k, double def) {
        String v = m.get(k);
        if (v == null || v.isEmpty()) return def;
        try {
            return Double.parseDouble(v);
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static boolean optBoolean(Map<String, String> m, String k, boolean def) {
        String v = m.get(k);
        if (v == null) return def;
        if ("true".equalsIgnoreCase(v) || "1".equals(v)) return true;
        if ("false".equalsIgnoreCase(v) || "0".equals(v)) return false;
        return def;
    }
}
