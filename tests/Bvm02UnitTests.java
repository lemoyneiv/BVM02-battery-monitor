import bvm02.app.BleClient;
import bvm02.app.BtStackProbe;
import bvm02.app.Bvm02HandoffStore;
import bvm02.app.Bvm02Protocol;
import bvm02.app.HmgapidClient;
import bvm02.app.ScreenshotHelper;
import bvm02.app.SensorConfig;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;

/**
 * Host JVM unit test suite for BVM02 protocol framing, BLE scanRecord parsing,
 * 20-byte ATT multi-chunk reassembly, 0x02/0x30 24/7 flash history parsing & planning,
 * bounded shared handoff store deduplication/compaction, 12V/24V SoC curves,
 * MAC validation, Telechips BGRA fix, ELF32 parsing, hmgapid log slicing,
 * and in-RAM DEX introspection.
 */
public final class Bvm02UnitTests {

    private static int passed = 0;

    private static void assertTrue(String name, boolean cond) {
        if (!cond) {
            throw new AssertionError("FAILED: " + name);
        }
        passed++;
    }

    private static void assertEquals(String name, int expected, int actual) {
        if (expected != actual) {
            throw new AssertionError("FAILED: " + name + " (expected=" + expected + ", actual=" + actual + ")");
        }
        passed++;
    }

    private static void assertEqualsLong(String name, long expected, long actual) {
        if (expected != actual) {
            throw new AssertionError("FAILED: " + name + " (expected=" + expected + ", actual=" + actual + ")");
        }
        passed++;
    }

    private static void assertEqualsStr(String name, String expected, String actual) {
        if ((expected == null && actual != null) || (expected != null && !expected.equals(actual))) {
            throw new AssertionError("FAILED: " + name + " (expected='" + expected + "', actual='" + actual + "')");
        }
        passed++;
    }

    public static void main(String[] args) throws Exception {
        testFrameCodecAndPinCommands();
        testMultiChunkFrameAssembler();
        testBleTxChunkSplitting();
        testRealtimeVoltageAndTempParser();
        testVersionAndNameParsers();
        testScanRecordParsingAndDeviceFilter();
        testPiecewiseSocAndHealthCurve();
        testSensorConfigValidation();
        testTelechipsBgraSwapDetector();
        testElf32SymbolParserAndMacRedaction();
        testHmgapidLogSlicing();
        testBleClientUuidHelpers();
        testHistoryV1AndV2Protocol();
        testBvm02HandoffStore();
        testInRamDexInventoryParser(args.length > 0 ? args[0] : "build/dex/classes.dex");

        System.out.println("  [OK] Bvm02UnitTests passed all " + passed + " assertions.");
    }

    private static void testFrameCodecAndPinCommands() {
        // Verify default PIN "0000" command 0x36 frame:
        // [0]=0x0F, [1]=7 (4+3), [2]=0x36, [3]=0x00, [4..7]=0,0,0,0, [8]=(1+0x36)=0x37, [9]=0xFF, [10]=0xFF
        byte[] verify0000 = Bvm02Protocol.buildVerifyPasswordCmd("0000");
        assertEquals("verify0000 len", 11, verify0000.length);
        assertEquals("verify0000 header", 0x0F, verify0000[0] & 0xFF);
        assertEquals("verify0000 lenByte", 7, verify0000[1] & 0xFF);
        assertEquals("verify0000 cmd", 0x36, verify0000[2] & 0xFF);
        assertEquals("verify0000 crc", 0x37, verify0000[8] & 0xFF);
        assertEquals("verify0000 tail1", 0xFF, verify0000[9] & 0xFF);
        assertEquals("verify0000 tail2", 0xFF, verify0000[10] & 0xFF);

        Bvm02Protocol.DecodedFrame dec = Bvm02Protocol.decodeCompleteFrame(verify0000);
        assertTrue("decoded non-null", dec != null);
        assertTrue("decoded crc valid", dec.checksumValid);
        assertEquals("decoded cmd", 0x36, dec.cmd);
        assertEquals("decoded payload len", 4, dec.payload.length);

        // Verify PIN "5829" command 0x35 frame
        byte[] set5829 = Bvm02Protocol.buildSetPasswordCmd("5829");
        Bvm02Protocol.DecodedFrame decSet = Bvm02Protocol.decodeCompleteFrame(set5829);
        assertTrue("set5829 crc valid", decSet != null && decSet.checksumValid);
        assertEquals("set5829 d0", 5, decSet.payload[0] & 0xFF);
        assertEquals("set5829 d1", 8, decSet.payload[1] & 0xFF);
        assertEquals("set5829 d2", 2, decSet.payload[2] & 0xFF);
        assertEquals("set5829 d3", 9, decSet.payload[3] & 0xFF);

        // Corrupt checksum byte and confirm checksumValid == false
        byte[] corrupted = set5829.clone();
        corrupted[corrupted.length - 3] ^= 0x01;
        Bvm02Protocol.DecodedFrame bad = Bvm02Protocol.decodeCompleteFrame(corrupted);
        assertTrue("corrupted crc detected", bad != null && !bad.checksumValid);

        // Sync time command (16 bytes total -> fits in single 20-byte ATT write)
        byte[] sync = Bvm02Protocol.buildSyncTimeCmd(1700000000000L, true);
        assertEquals("sync frame length", 16, sync.length);
        Bvm02Protocol.DecodedFrame syncDec = Bvm02Protocol.decodeCompleteFrame(sync);
        assertTrue("sync frame valid", syncDec != null && syncDec.checksumValid && syncDec.cmd == 0x01);

        // Real-hardware BVM02-BA71 (FW v1.14, HW rev 2) peripheral RX frames captured on Ioniq 5:
        // 1) Cmd 0x01 SyncTime ACK: 0F 04 01 01 00 02 FF FF
        Bvm02Protocol.DecodedFrame hwSyncAck = Bvm02Protocol.decodeCompleteFrame(
                new byte[]{0x0F, 0x04, 0x01, 0x01, 0x00, 0x02, (byte) 0xFF, (byte) 0xFF});
        assertTrue("FW v1.14 SyncTime ACK valid", hwSyncAck != null && hwSyncAck.checksumValid && hwSyncAck.cmd == 0x01);

        // 2) Cmd 0x36 VerifyPIN ACK (accepted): 0F 04 36 01 01 37 FF FF
        Bvm02Protocol.DecodedFrame hwPinAck = Bvm02Protocol.decodeCompleteFrame(
                new byte[]{0x0F, 0x04, 0x36, 0x01, 0x01, 0x37, (byte) 0xFF, (byte) 0xFF});
        assertTrue("FW v1.14 VerifyPIN ACK valid",
                hwPinAck != null && hwPinAck.checksumValid && hwPinAck.cmd == 0x36 && hwPinAck.payload[0] == 1);

        // 3) Cmd 0x20 Async event=2: 0F 06 20 01 02 00 00 24 FF FF
        Bvm02Protocol.DecodedFrame hwAsyncEv = Bvm02Protocol.decodeCompleteFrame(
                new byte[]{0x0F, 0x06, 0x20, 0x01, 0x02, 0x00, 0x00, 0x24, (byte) 0xFF, (byte) 0xFF});
        assertTrue("FW v1.14 Async event 0x20 valid",
                hwAsyncEv != null && hwAsyncEv.checksumValid && hwAsyncEv.cmd == 0x20 && hwAsyncEv.payload[0] == 2);

        // 4) Corrupted peripheral RX frames still fail checksumValid
        Bvm02Protocol.DecodedFrame hwPinBad = Bvm02Protocol.decodeCompleteFrame(
                new byte[]{0x0F, 0x04, 0x36, 0x01, 0x01, (byte) 0x99, (byte) 0xFF, (byte) 0xFF});
        assertTrue("Corrupted RX 0x36 ACK rejected", hwPinBad != null && !hwPinBad.checksumValid);

        Bvm02Protocol.DecodedFrame hwAsyncBad = Bvm02Protocol.decodeCompleteFrame(
                new byte[]{0x0F, 0x06, 0x20, 0x01, 0x02, 0x00, 0x00, (byte) 0x99, (byte) 0xFF, (byte) 0xFF});
        assertTrue("Corrupted RX 0x20 event rejected", hwAsyncBad != null && !hwAsyncBad.checksumValid);

        // PIN validation checks
        assertTrue("valid pin 0000", Bvm02Protocol.isValidPin("0000"));
        assertTrue("valid pin 9182", Bvm02Protocol.isValidPin("9182"));
        assertTrue("reject short pin", !Bvm02Protocol.isValidPin("123"));
        assertTrue("reject alpha pin", !Bvm02Protocol.isValidPin("12A4"));
    }

    private static void testMultiChunkFrameAssembler() {
        // Simulate a 67-byte cranking waveform response (60 bytes voltage + 7 bytes timestamp)
        // arriving across four 20-byte API 19 BLE notifications on 0xFFF4.
        byte[] bigPayload = new byte[67];
        for (int i = 0; i < bigPayload.length; i++) {
            bigPayload[i] = (byte) ((i * 7 + 3) & 0xFF);
        }
        byte[] fullFrame = Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_CRANKING, bigPayload);
        assertEquals("cranking total frame len", 74, fullFrame.length);

        List<byte[]> chunks = Bvm02Protocol.splitIntoBleChunks(fullFrame, 20);
        assertEquals("chunk count for 74B", 4, chunks.size());

        Bvm02Protocol.FrameAssembler assembler = new Bvm02Protocol.FrameAssembler();
        for (int i = 0; i < 3; i++) {
            List<Bvm02Protocol.DecodedFrame> partial = assembler.feed(chunks.get(i));
            assertEquals("no premature frame on chunk " + i, 0, partial.size());
        }
        List<Bvm02Protocol.DecodedFrame> done = assembler.feed(chunks.get(3));
        assertEquals("assembled 1 frame on final chunk", 1, done.size());
        Bvm02Protocol.DecodedFrame f = done.get(0);
        assertTrue("assembled crc ok", f.checksumValid);
        assertEquals("assembled cmd", Bvm02Protocol.CMD_GET_CRANKING, f.cmd);
        assertEquals("assembled payload len", 67, f.payload.length);
        assertEquals("assembled payload last byte", bigPayload[66] & 0xFF, f.payload[66] & 0xFF);

        // Also test leading noise byte before 0x0F + two back-to-back frames
        byte[] f1 = Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_ASYNC_EVENT, new byte[]{0x01});
        byte[] f2 = Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_VERIFY_PASSWORD, new byte[]{0x01});
        byte[] combined = new byte[1 + f1.length + f2.length];
        combined[0] = (byte) 0xAA; // noise byte
        System.arraycopy(f1, 0, combined, 1, f1.length);
        System.arraycopy(f2, 0, combined, 1 + f1.length, f2.length);
        List<Bvm02Protocol.DecodedFrame> twoFrames = assembler.feed(combined);
        assertEquals("decoded 2 back-to-back frames", 2, twoFrames.size());
        assertEquals("frame 1 cmd", 0x20, twoFrames.get(0).cmd);
        assertEquals("frame 2 cmd", 0x36, twoFrames.get(1).cmd);
    }

    private static void testBleTxChunkSplitting() {
        byte[] data45 = new byte[45];
        List<byte[]> parts = Bvm02Protocol.splitIntoBleChunks(data45, 20);
        assertEquals("45B -> 3 chunks", 3, parts.size());
        assertEquals("chunk0=20", 20, parts.get(0).length);
        assertEquals("chunk1=20", 20, parts.get(1).length);
        assertEquals("chunk2=5", 5, parts.get(2).length);
    }

    private static void testRealtimeVoltageAndTempParser() {
        // 12.64V (0x04F0 = 1264), +24C (0x18), 12V (0x00)
        Bvm02Protocol.RealtimeReading r1 = Bvm02Protocol.parseRealtimeVoltage(
                new byte[]{0x04, (byte) 0xF0, 0x18, 0x00});
        assertTrue("r1 non-null", r1 != null);
        assertEquals("r1 centivolts", 1264, r1.centivolts);
        assertTrue("r1 hasTemp", r1.hasTemp);
        assertEquals("r1 tempC", 24, r1.tempCelsius);
        assertTrue("r1 12V", !r1.hardwareIs24V);

        // Sub-zero winter temperature: 12.18V (0x04C2 = 1218), -15C (0xF1), 12V
        Bvm02Protocol.RealtimeReading rWinter = Bvm02Protocol.parseRealtimeVoltage(
                new byte[]{0x04, (byte) 0xC2, (byte) -15, 0x00});
        assertTrue("rWinter hasTemp", rWinter.hasTemp);
        assertEquals("rWinter -15C", -15, rWinter.tempCelsius);

        // No-temperature sentinel 0x80 + 24V flag 0x01 (25.40V = 2540 = 0x09EC)
        Bvm02Protocol.RealtimeReading r24 = Bvm02Protocol.parseRealtimeVoltage(
                new byte[]{0x09, (byte) 0xEC, (byte) 0x80, 0x01});
        assertEquals("r24 centivolts", 2540, r24.centivolts);
        assertTrue("r24 no temp on 0x80", !r24.hasTemp);
        assertTrue("r24 hardwareIs24V", r24.hardwareIs24V);

        // Reject 1-byte malformed payload
        assertTrue("reject 1-byte", Bvm02Protocol.parseRealtimeVoltage(new byte[]{0x04}) == null);
    }

    private static void testVersionAndNameParsers() {
        byte[] verRaw = new byte[14];
        verRaw[11] = 2; // major
        verRaw[12] = 5; // minor -> 2.05
        verRaw[13] = 3; // hw rev 3
        Bvm02Protocol.VersionInfo vi = Bvm02Protocol.parseVersionInfo(verRaw);
        assertTrue("version non-null", vi != null);
        assertEquals("fw * 100", 205, Math.round(vi.firmwareVersion * 100f));
        assertEquals("hw rev", 3, vi.hardwareVersion);

        byte[] nameBytes = new byte[]{'B', 'V', 'M', '0', '2', 0x00, (byte) 0xFF};
        assertEqualsStr("trimmed UTF-8 name", "BVM02", Bvm02Protocol.parseDeviceName(nameBytes));
    }

    private static void testScanRecordParsingAndDeviceFilter() {
        // Construct realistic 31-byte BLE scanRecord:
        // Flags (0x01): 02 01 06
        // Complete 16-bit Service UUIDs (0x03): 03 03 F0 FF (0xFFF0 little-endian)
        // Complete Local Name (0x09): 06 09 'B' 'V' 'M' '0' '2'
        byte[] bvmAdv = new byte[31];
        byte[] prefix = new byte[]{
            0x02, 0x01, 0x06,
            0x03, 0x03, (byte) 0xF0, (byte) 0xFF,
            0x06, 0x09, 'B', 'V', 'M', '0', '2'
        };
        System.arraycopy(prefix, 0, bvmAdv, 0, prefix.length);

        assertEqualsStr("parseAdvertisedName", "BVM02", Bvm02Protocol.parseAdvertisedName(bvmAdv));
        assertTrue("hasAdvertisedServiceFff0", Bvm02Protocol.hasAdvertisedServiceFff0(bvmAdv));
        assertTrue("isLikelyBvm02Device with null getName()", Bvm02Protocol.isLikelyBvm02Device(null, bvmAdv));

        // 128-bit UUID AD Type 0x07 containing 0000fff0-0000-1000-8000-00805f9b34fb (little-endian)
        byte[] uuid128Adv = new byte[]{
            0x11, 0x07,
            (byte) 0xFB, 0x34, (byte) 0x9B, 0x5F, (byte) 0x80, 0x00, 0x00, (byte) 0x80,
            0x00, 0x10, 0x00, 0x00, (byte) 0xF0, (byte) 0xFF, 0x00, 0x00
        };
        assertTrue("128-bit 0xFFF0 match", Bvm02Protocol.hasAdvertisedServiceFff0(uuid128Adv));

        // Known OEM alias names & Victron exclusion
        assertTrue("alias BL-6", Bvm02Protocol.isLikelyBvm02Device("BL-6", null));
        assertTrue("alias CarCell", Bvm02Protocol.isLikelyBvm02Device("CarCell-12V", null));
        assertTrue("alias BatMonitor", Bvm02Protocol.isLikelyBvm02Device("BatMonitor", null));
        assertTrue("exclude Victron SmartBatterySense", !Bvm02Protocol.isLikelyBvm02Device("SmartBatterySense-HQ", null));
        assertTrue("exclude random TPMS", !Bvm02Protocol.isLikelyBvm02Device("TPMS_104", new byte[]{0x02, 0x01, 0x06}));
    }

    private static void testPiecewiseSocAndHealthCurve() {
        // 12V exact breakpoints
        assertEquals("10.20V -> 0%", 0, Bvm02Protocol.computeStateOfChargePercent(1020, false));
        assertEquals("10.50V -> 0%", 0, Bvm02Protocol.computeStateOfChargePercent(1050, false));
        assertEquals("11.30V -> 10%", 10, Bvm02Protocol.computeStateOfChargePercent(1130, false));
        assertEquals("11.60V -> 20%", 20, Bvm02Protocol.computeStateOfChargePercent(1160, false));
        assertEquals("11.90V -> 40%", 40, Bvm02Protocol.computeStateOfChargePercent(1190, false));
        assertEquals("12.10V -> 50%", 50, Bvm02Protocol.computeStateOfChargePercent(1210, false));
        assertEquals("12.20V -> 60%", 60, Bvm02Protocol.computeStateOfChargePercent(1220, false));
        assertEquals("12.30V -> 70%", 70, Bvm02Protocol.computeStateOfChargePercent(1230, false));
        assertEquals("12.40V -> 80%", 80, Bvm02Protocol.computeStateOfChargePercent(1240, false));
        assertEquals("12.50V -> 90%", 90, Bvm02Protocol.computeStateOfChargePercent(1250, false));
        assertEquals("12.60V -> 95%", 95, Bvm02Protocol.computeStateOfChargePercent(1260, false));
        assertEquals("12.70V -> 100%", 100, Bvm02Protocol.computeStateOfChargePercent(1270, false));
        assertEquals("14.10V -> 100%", 100, Bvm02Protocol.computeStateOfChargePercent(1410, false));

        // 24V scaled breakpoints
        assertEquals("24V 21.00V -> 0%", 0, Bvm02Protocol.computeStateOfChargePercent(2100, true));
        assertEquals("24V 24.40V -> 60%", 60, Bvm02Protocol.computeStateOfChargePercent(2440, true));
        assertEquals("24V 25.40V -> 100%", 100, Bvm02Protocol.computeStateOfChargePercent(2540, true));

        // Health classifications
        assertTrue("12.60V HEALTHY", Bvm02Protocol.classifyVoltageStatus(1260, false) == Bvm02Protocol.HealthStatus.HEALTHY);
        assertTrue("14.20V CHARGING", Bvm02Protocol.classifyVoltageStatus(1420, false) == Bvm02Protocol.HealthStatus.CHARGING);
        assertTrue("15.60V OVER_VOLTAGE", Bvm02Protocol.classifyVoltageStatus(1560, false) == Bvm02Protocol.HealthStatus.OVER_VOLTAGE);
        assertTrue("12.00V MODERATE", Bvm02Protocol.classifyVoltageStatus(1200, false) == Bvm02Protocol.HealthStatus.MODERATE);
        assertTrue("11.50V LOW", Bvm02Protocol.classifyVoltageStatus(1150, false) == Bvm02Protocol.HealthStatus.LOW);
        assertTrue("10.80V CRITICAL", Bvm02Protocol.classifyVoltageStatus(1080, false) == Bvm02Protocol.HealthStatus.CRITICAL);
    }

    private static void testSensorConfigValidation() {
        assertTrue("valid upper MAC", SensorConfig.isValidMacAddress("A4:C1:38:09:1B:FF"));
        assertTrue("valid lower MAC", SensorConfig.isValidMacAddress("a4:c1:38:09:1b:ff"));
        assertTrue("reject dash MAC", !SensorConfig.isValidMacAddress("A4-C1-38-09-1B-FF"));
        assertTrue("reject short MAC", !SensorConfig.isValidMacAddress("A4:C1:38:09:1B"));
        assertTrue("reject non-hex MAC", !SensorConfig.isValidMacAddress("G4:C1:38:09:1B:FF"));

        SensorConfig autoCfg = new SensorConfig(0, "a4:c1:38:09:1b:ff", "Starter", "BVM02", "0000", SensorConfig.MODE_AUTO);
        assertEqualsStr("normalized MAC", "A4:C1:38:09:1B:FF", autoCfg.mac);
        assertTrue("auto resolves 12V", !autoCfg.resolveIs24V(false));
        assertTrue("auto resolves 24V", autoCfg.resolveIs24V(true));

        SensorConfig force24 = new SensorConfig(1, "A4:C1:38:09:1B:FF", "", "BVM02", "0000", SensorConfig.MODE_24V);
        assertTrue("force24 overrides 12V hw", force24.resolveIs24V(false));
        assertEqualsStr("fallback display name", "BVM02", force24.getDisplayName());
    }

    private static void testTelechipsBgraSwapDetector() {
        int w = 20, h = 10;
        int[] normalPixels = new int[w * h];
        for (int i = 0; i < normalPixels.length; i++) {
            normalPixels[i] = 0xFF0091FF; // Accent blue (R=0x00, G=0x91, B=0xFF)
        }
        assertTrue("normal blue does NOT trigger swap",
                !ScreenshotHelper.shouldSwapRedBlue(normalPixels, w, h, 0, 0, 10, 10));

        // Simulate Telechips BGRA raw screencap swap: R=0xFF, G=0x91, B=0x00 -> 0xFFFF9100
        int[] swappedPixels = new int[w * h];
        for (int i = 0; i < swappedPixels.length; i++) {
            swappedPixels[i] = 0xFFFF9100;
        }
        assertTrue("swapped orange DOES trigger swap",
                ScreenshotHelper.shouldSwapRedBlue(swappedPixels, w, h, 0, 0, 10, 10));

        ScreenshotHelper.swapRedBlueInPlace(swappedPixels);
        assertEquals("restored R/B channel pixel", 0xFF0091FF, swappedPixels[0]);
    }

    private static void testInRamDexInventoryParser(String dexPath) throws Exception {
        File dexFile = new File(dexPath);
        assertTrue("classes.dex exists for DEX parser test", dexFile.isFile());

        ByteArrayOutputStream bos = new ByteArrayOutputStream((int) dexFile.length());
        FileInputStream fis = new FileInputStream(dexFile);
        try {
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) >= 0) {
                bos.write(buf, 0, n);
            }
        } finally {
            fis.close();
        }
        byte[] dexBytes = bos.toByteArray();

        List<BtStackProbe.DexClassEntry> classes = BtStackProbe.extractDexInventory(dexBytes);
        assertTrue("extracted >= 8 app classes from classes.dex", classes.size() >= 8);

        BtStackProbe.DexClassEntry protoCls = null;
        BtStackProbe.DexClassEntry probeCls = null;
        BtStackProbe.DexClassEntry bleClientCls = null;
        for (int i = 0; i < classes.size(); i++) {
            BtStackProbe.DexClassEntry ce = classes.get(i);
            if ("bvm02.app.Bvm02Protocol".equals(ce.className)) protoCls = ce;
            if ("bvm02.app.BtStackProbe".equals(ce.className)) probeCls = ce;
            if ("bvm02.app.BleClient".equals(ce.className)) bleClientCls = ce;
            assertTrue("BroadcomGattEnabler absent from classes.dex",
                    !"bvm02.app.BroadcomGattEnabler".equals(ce.className));
        }
        assertTrue("found Bvm02Protocol in DEX inventory", protoCls != null);
        assertTrue("found BtStackProbe in DEX inventory", probeCls != null);
        assertTrue("found BleClient in DEX inventory", bleClientCls != null);
        assertTrue("BleClient instanceFields decoded", !bleClientCls.instanceFields.isEmpty());

        // Verify filtered DEX extraction (used on large system JARs/ODEXes like services.jar)
        List<BtStackProbe.DexClassEntry> filtered = BtStackProbe.extractDexInventory(
                dexBytes, new String[]{"btstackprobe"});
        assertTrue("filtered DEX inventory returns only BtStackProbe classes",
                !filtered.isEmpty() && filtered.size() < classes.size());

        boolean foundParseVolt = false;
        for (int i = 0; i < protoCls.declaredMethods.size(); i++) {
            String sig = protoCls.declaredMethods.get(i);
            if (sig.contains("parseRealtimeVoltage(byte[])")) {
                foundParseVolt = true;
                break;
            }
        }
        assertTrue("DEX parser decoded parseRealtimeVoltage(byte[]) signature", foundParseVolt);

        // Also test Dalvik DexOptHeader ("dey\n036\0") .odex unwrapping
        byte[] fakeOdex = new byte[40 + dexBytes.length + 16];
        fakeOdex[0] = 'd';
        fakeOdex[1] = 'e';
        fakeOdex[2] = 'y';
        fakeOdex[3] = '\n';
        fakeOdex[4] = '0';
        fakeOdex[5] = '3';
        fakeOdex[6] = '6';
        fakeOdex[7] = 0;
        ByteBuffer hdr = ByteBuffer.wrap(fakeOdex).order(ByteOrder.LITTLE_ENDIAN);
        hdr.putInt(8, 40);
        hdr.putInt(12, dexBytes.length);
        System.arraycopy(dexBytes, 0, fakeOdex, 40, dexBytes.length);

        List<BtStackProbe.DexClassEntry> odexClasses = BtStackProbe.extractDexInventory(fakeOdex);
        assertEquals("odex class count matches dex class count", classes.size(), odexClasses.size());

        // Verify Dalvik/ODEX code_item bytecode disassembler (extractDexMethodTraces)
        List<BtStackProbe.DexMethodTrace> traces = BtStackProbe.extractDexMethodTraces(
                fakeOdex,
                new String[]{"bvm02.app.btstackprobe", "bvm02.app.hmgapidclient"},
                new String[]{"checkibluetoothgattstatus", "runmanualserviceandreadlog"},
                null);
        assertTrue("extracted >= 2 targeted method bytecode traces from fakeOdex", traces.size() >= 2);
        boolean sawGetBluetoothGattLiteral = false;
        boolean sawPingLiteral = false;
        for (int i = 0; i < traces.size(); i++) {
            BtStackProbe.DexMethodTrace tr = traces.get(i);
            assertTrue("trace has positive insnsUnits", tr.insnsUnits > 0);
            assertTrue("trace decoded references", !tr.ops.isEmpty());
            for (int j = 0; j < tr.ops.size(); j++) {
                String op = tr.ops.get(j);
                if (op.contains("getBluetoothGatt")) sawGetBluetoothGattLiteral = true;
                if (op.contains("\"ping\"")) sawPingLiteral = true;
            }
        }
        assertTrue("bytecode disassembler decoded getBluetoothGatt string ref", sawGetBluetoothGattLiteral);
        assertTrue("bytecode disassembler decoded HmgapidClient \"ping\" string ref", sawPingLiteral);

        // Malformed / truncated buffers return empty list safely
        assertEquals("reject short buffer", 0, BtStackProbe.extractDexInventory(new byte[10]).size());
        assertEquals("reject short trace buffer", 0,
                BtStackProbe.extractDexMethodTraces(new byte[10], null, null, null).size());
    }

    private static void testElf32SymbolParserAndMacRedaction() {
        // 1. Verify MAC redaction for both colon-delimited and contiguous 12-hex btaddr properties
        assertEqualsStr("redact colon MAC",
                "Adapter [00:92:A5:**:**:**]",
                BtStackProbe.redactMacOctets("Adapter [00:92:A5:27:B2:F4]"));
        assertEqualsStr("redact ro.btaddr 12-hex",
                "[ro.btaddr]: [C8D9D2******]",
                BtStackProbe.redactMacOctets("[ro.btaddr]: [C8D9D2139CD7]"));
        assertEqualsStr("preserve non-addr build host",
                "[ro.build.host]: [cbcd-deploy-050709073412]",
                BtStackProbe.redactMacOctets("[ro.build.host]: [cbcd-deploy-050709073412]"));

        // 2. Synthesize a valid minimal 32-bit ARM (EM_ARM=40) little-endian ELF shared object
        //    including .shstrtab + .rodata + .dynstr + .dynamic + .dynsym
        byte[] dynstrBytes = (
                "\0"
                + "libc.so\0"                  // off 1
                + "libtcc_mbox.so\0"           // off 9
                + "tcc_bt_client_init\0"       // off 24
                + "tcc_bt_gatt_scan_start\0"   // off 43
                + "ioctl\0"                    // off 66
        ).getBytes(Charset.forName("UTF-8"));
        byte[] rodataBytes = (
                "/dev/tcc_bt_dev\0"
                + "Failed to get Bluetooth GATT Interface\0"
        ).getBytes(Charset.forName("UTF-8"));
        byte[] shstrBytes = (
                "\0.dynstr\0.dynamic\0.dynsym\0.rodata\0.shstrtab\0"
        ).getBytes(Charset.forName("UTF-8"));

        byte[] elf = new byte[768];
        ByteBuffer b = ByteBuffer.wrap(elf).order(ByteOrder.LITTLE_ENDIAN);
        elf[0] = 0x7F;
        elf[1] = 'E';
        elf[2] = 'L';
        elf[3] = 'F';
        elf[4] = 1; // ELFCLASS32
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        b.putShort(16, (short) 3);   // ET_DYN
        b.putShort(18, (short) 40);  // EM_ARM
        b.putInt(20, 1);             // e_version
        b.putInt(28, 704);           // e_phoff (1 PT_LOAD header x 32B = 32B at 704..736)
        b.putInt(32, 448);           // e_shoff
        b.putShort(40, (short) 52);  // e_ehsize
        b.putShort(42, (short) 32);  // e_phentsize
        b.putShort(44, (short) 1);   // e_phnum
        b.putShort(46, (short) 40);  // e_shentsize
        b.putShort(48, (short) 6);   // e_shnum
        b.putShort(50, (short) 5);   // e_shstrndx

        // Program header [0] PT_LOAD at 704: p_vaddr = 0x10000 -> p_offset = 0, p_filesz = 768
        b.putInt(704, 1);            // PT_LOAD
        b.putInt(708, 0);            // p_offset = 0
        b.putInt(712, 0x00010000);   // p_vaddr = 0x10000
        b.putInt(716, 0x00010000);   // p_paddr
        b.putInt(720, 768);          // p_filesz
        b.putInt(724, 768);          // p_memsz

        // Copy .dynstr at 64, .dynamic at 160, .dynsym at 192, .rodata at 272, .shstrtab at 368
        System.arraycopy(dynstrBytes, 0, elf, 64, dynstrBytes.length);
        System.arraycopy(rodataBytes, 0, elf, 272, rodataBytes.length);
        System.arraycopy(shstrBytes, 0, elf, 368, shstrBytes.length);
        // Write a known uint32 at file offset 352 (vaddr 0x10000 + 352 = 0x10160)
        b.putInt(352, 0x48574D54); // 'HWMT'

        // .dynamic at 160 (3 entries x 8B = 24B)
        b.putInt(160, 1); b.putInt(164, 1);  // DT_NEEDED -> "libc.so"
        b.putInt(168, 1); b.putInt(172, 9);  // DT_NEEDED -> "libtcc_mbox.so"
        b.putInt(176, 0); b.putInt(180, 0);  // DT_NULL

        // .dynsym at 192 (4 entries x 16B = 64B)
        b.putInt(208, 24);
        b.putInt(212, 0x00010111); // Thumb function bit set (vaddr 0x10110 | 1)
        b.putInt(216, 48);
        elf[220] = (byte) ((1 << 4) | 2);
        b.putShort(222, (short) 1);

        b.putInt(224, 43);
        b.putInt(228, 0x00010120); // ARM function (even vaddr)
        b.putInt(232, 64);
        elf[236] = (byte) ((1 << 4) | 2);
        b.putShort(238, (short) 1);

        b.putInt(240, 66);
        b.putInt(244, 0);
        b.putInt(248, 0);
        elf[252] = (byte) ((1 << 4) | 2);
        b.putShort(254, (short) 0);

        // Section headers at 448 (6 x 40B = 240B):
        // [1] .dynstr (name off 1)
        int sh1 = 448 + 40;
        b.putInt(sh1, 1);
        b.putInt(sh1 + 4, 3);
        b.putInt(sh1 + 16, 64);
        b.putInt(sh1 + 20, dynstrBytes.length);

        // [2] .dynamic (name off 9)
        int sh2 = 448 + 80;
        b.putInt(sh2, 9);
        b.putInt(sh2 + 4, 6);
        b.putInt(sh2 + 16, 160);
        b.putInt(sh2 + 20, 24);
        b.putInt(sh2 + 24, 1);
        b.putInt(sh2 + 36, 8);

        // [3] .dynsym (name off 18)
        int sh3 = 448 + 120;
        b.putInt(sh3, 18);
        b.putInt(sh3 + 4, 11);
        b.putInt(sh3 + 16, 192);
        b.putInt(sh3 + 20, 64);
        b.putInt(sh3 + 24, 1);
        b.putInt(sh3 + 36, 16);

        // [4] .rodata (name off 26): sh_type=1 (SHT_PROGBITS), sh_flags=2 (SHF_ALLOC)
        int sh4 = 448 + 160;
        b.putInt(sh4, 26);
        b.putInt(sh4 + 4, 1);
        b.putInt(sh4 + 8, 2);
        b.putInt(sh4 + 16, 272);
        b.putInt(sh4 + 20, rodataBytes.length);

        // [5] .shstrtab (name off 34): sh_type=3 (SHT_STRTAB)
        int sh5 = 448 + 200;
        b.putInt(sh5, 34);
        b.putInt(sh5 + 4, 3);
        b.putInt(sh5 + 16, 368);
        b.putInt(sh5 + 20, shstrBytes.length);

        BtStackProbe.Elf32Info info = BtStackProbe.extractElf32Info(elf);
        assertTrue("ELF32 info non-null", info != null);
        assertEquals("ELF32 machine EM_ARM=40", 40, info.machine);
        assertEquals("DT_NEEDED count", 2, info.neededLibs.size());
        assertEqualsStr("DT_NEEDED[0]", "libc.so", info.neededLibs.get(0));
        assertEqualsStr("DT_NEEDED[1]", "libtcc_mbox.so", info.neededLibs.get(1));

        List<String> exports = BtStackProbe.extractElf32DynamicSymbols(elf);
        assertEquals("exported symbol count", 2, exports.size());
        assertEqualsStr("export[0]", "tcc_bt_client_init", exports.get(0));
        assertEqualsStr("export[1]", "tcc_bt_gatt_scan_start", exports.get(1));

        BtStackProbe.ElfSym initSym = info.exportedSymMap.get("tcc_bt_client_init");
        assertTrue("exportedSymMap contains tcc_bt_client_init", initSym != null);
        assertTrue("tcc_bt_client_init is Thumb func", initSym.isThumbFunc());
        assertEquals("tcc_bt_client_init cleanVaddr", 0x00010110, (int) initSym.cleanVaddr());
        assertEquals("tcc_bt_client_init stSize", 48, (int) initSym.stSize);

        BtStackProbe.ElfSym scanSym = info.exportedSymMap.get("tcc_bt_gatt_scan_start");
        assertTrue("tcc_bt_gatt_scan_start is ARM func", scanSym != null && !scanSym.isThumbFunc());

        // PT_LOAD vaddr -> file offset resolution
        assertEquals("PT_LOAD count", 1, info.loadSegments.size());
        assertEquals("vaddrToFileOffset(0x10110) -> 272", 272, info.vaddrToFileOffset(0x00010110L, elf.length));
        assertEquals("unmapped vaddr -> -1", -1, info.vaddrToFileOffset(0x00900000L, elf.length));
        assertEqualsStr("readCStringAtVaddr(0x10110)", "/dev/tcc_bt_dev", info.readCStringAtVaddr(elf, 0x00010110L));
        assertEquals("readUint32AtVaddr(0x10160)", 0x48574D54, (int) info.readUint32AtVaddr(elf, 0x00010160L));

        assertEquals("imported symbol count", 1, info.importedSymbols.size());
        assertEqualsStr("import[0]", "ioctl", info.importedSymbols.get(0));

        assertEquals("rodata string count", 2, info.rodataStrings.size());
        assertEqualsStr("rodata[0]", "/dev/tcc_bt_dev", info.rodataStrings.get(0));
        assertEqualsStr("rodata[1]", "Failed to get Bluetooth GATT Interface", info.rodataStrings.get(1));

        // 3. Reject malformed / non-ELF32 buffers safely without throwing
        assertTrue("null ELF returns null", BtStackProbe.extractElf32Info(null) == null);
        assertTrue("short ELF returns null", BtStackProbe.extractElf32Info(new byte[16]) == null);
        byte[] elf64 = elf.clone();
        elf64[4] = 2; // ELFCLASS64
        assertTrue("ELF64 rejected cleanly", BtStackProbe.extractElf32Info(elf64) == null);
        assertEquals("short ELF dynamic symbols empty", 0, BtStackProbe.extractElf32DynamicSymbols(new byte[8]).size());
    }

    private static void testHmgapidLogSlicing() {
        String begin = "=== BEGIN BTPROBE ROOT READ-ONLY SNAPSHOT";
        String end = "=== END BTPROBE ROOT READ-ONLY SNAPSHOT ===";
        String twoRuns = begin + " (ts=1000) ===\nBT_PID: 1641\n" + end + "\n"
                + begin + " (ts=1005) ===\nBT_PID: 1641\nBTMAP: /system/lib/hw/bplus.default.so\n" + end + "\n";

        assertEquals("countOccurrences end markers", 2, HmgapidClient.countOccurrences(twoRuns, end));
        assertEquals("countOccurrences empty needle", 0, HmgapidClient.countOccurrences(twoRuns, ""));
        String latest = HmgapidClient.extractLatestRunSlice(twoRuns, begin);
        assertTrue("latest slice starts with ts=1005", latest.startsWith(begin + " (ts=1005)"));
        assertTrue("latest slice includes bplus.default.so", latest.contains("bplus.default.so"));
        assertTrue("latest slice omits ts=1000", !latest.contains("ts=1000"));
    }

    private static void testBleClientUuidHelpers() {
        Map<UUID, Integer> specs = BleClient.parseGattReadySpecs("fff1:02,fff2:02,fff3:0c,fff4:10,fff6:02");
        assertEquals("parsed 5 BVM02 char specs", 5, specs.size());
        assertEquals("fff3 props 0x0c", 0x0C, specs.get(Bvm02Protocol.UUID_CMD_WRITE).intValue());
        assertEqualsStr("shortHexUuid UUID_READ_VOLTAGE", "fff2",
                BleClient.shortHexUuid(Bvm02Protocol.UUID_READ_VOLTAGE));
    }

    private static void testHistoryV1AndV2Protocol() {
        TimeZone utc = TimeZone.getTimeZone("UTC");
        // Fixed "now": 2026-12-22T14:30:00Z
        long nowMs = 1797949800_000L;

        // 1. Cmd 0x02 TX builder
        byte[] reqV1 = Bvm02Protocol.buildGetHistoryV1Cmd(2, 13);
        Bvm02Protocol.DecodedFrame reqV1Dec = Bvm02Protocol.decodeCompleteFrame(reqV1);
        assertTrue("v1 request CRC ok", reqV1Dec != null && reqV1Dec.checksumValid);
        assertEquals("v1 request cmd", Bvm02Protocol.CMD_GET_HISTORY_V1, reqV1Dec.cmd);
        assertEquals("v1 request daysAgo", 2, reqV1Dec.payload[0] & 0xFF);
        assertEquals("v1 request hour", 13, reqV1Dec.payload[1] & 0xFF);

        // 2. Cmd 0x02 RX parser (30 x uint16 BE centivolts, with 0x8000 engine bit, 0x0000 & 0xFFFF blanks)
        byte[] v1Payload = new byte[62];
        v1Payload[0] = 1;  // yesterday
        v1Payload[1] = 10; // 10:00 UTC
        // slot 0: 12.64V (1264 = 0x04F0)
        v1Payload[2] = 0x04; v1Payload[3] = (byte) 0xF0;
        // slot 1: 14.42V + MSB engine bit (0x8000 | 1442 = 0x85A2)
        v1Payload[4] = (byte) 0x85; v1Payload[5] = (byte) 0xA2;
        // slot 2: 0x0000 (empty)
        v1Payload[6] = 0x00; v1Payload[7] = 0x00;
        // slot 3: 0xFFFF (unwritten flash)
        v1Payload[8] = (byte) 0xFF; v1Payload[9] = (byte) 0xFF;
        // slot 4: 12.28V (1228 = 0x04CC)
        v1Payload[10] = 0x04; v1Payload[11] = (byte) 0xCC;

        byte[] v1FrameBytes = Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_HISTORY_V1, v1Payload);
        Bvm02Protocol.DecodedFrame v1Frame = Bvm02Protocol.decodeCompleteFrame(v1FrameBytes);
        Bvm02Protocol.HistoryPage v1Page = Bvm02Protocol.parseHistoryV1Response(
                v1Frame, 1, 10, nowMs, utc, false);
        assertEquals("v1 parsed sample count", 3, v1Page.samples.size());
        assertEquals("v1 sample0 cv", 1264, v1Page.samples.get(0).centivolts);
        assertTrue("v1 sample0 parked", !v1Page.samples.get(0).engineRunning);
        assertEquals("v1 sample1 cv", 1442, v1Page.samples.get(1).centivolts);
        assertTrue("v1 sample1 engineRunning", v1Page.samples.get(1).engineRunning);
        assertEqualsLong("v1 sample1 +2m offset",
                v1Page.samples.get(0).epochMs + 120_000L, v1Page.samples.get(1).epochMs);
        assertEquals("v1 sample2 cv", 1228, v1Page.samples.get(2).centivolts);
        assertEqualsLong("v1 sample2 +8m offset",
                v1Page.samples.get(0).epochMs + 480_000L, v1Page.samples.get(2).epochMs);

        // 3. Cmd 0x02 compact 1-byte vendor ((b ^ 0x01) & 0xFF) * 9 fallback + future sample filter
        byte[] compactPayload = new byte[32];
        compactPayload[0] = 0;  // today
        compactPayload[1] = 14; // 14:00 UTC
        compactPayload[2 + 0] = (byte) (140 ^ 0x01);  // 14:00 -> 140 * 9 = 1260 cV (12.60V)
        compactPayload[2 + 10] = (byte) (160 ^ 0x01); // 14:20 -> 160 * 9 = 1440 cV (14.40V, charging)
        compactPayload[2 + 25] = (byte) (140 ^ 0x01); // 14:50 -> future (> 14:40), must be filtered out
        Bvm02Protocol.DecodedFrame compactFrame = Bvm02Protocol.decodeCompleteFrame(
                Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_HISTORY_V1, compactPayload));
        Bvm02Protocol.HistoryPage compactPage = Bvm02Protocol.parseHistoryV1Response(
                compactFrame, 0, 14, nowMs, utc, false);
        assertEquals("compact v1 valid count (future filtered)", 2, compactPage.samples.size());
        assertEquals("compact sample0 12.60V", 1260, compactPage.samples.get(0).centivolts);
        assertEquals("compact sample1 14.40V", 1440, compactPage.samples.get(1).centivolts);
        assertTrue("compact sample1 charging", compactPage.samples.get(1).engineRunning);

        // 4. Incremental v1 page planner
        long wmMs = nowMs - (3L * 3_600_000L);
        List<Bvm02Protocol.HistoryV1Slot> incSlots = Bvm02Protocol.planHistoryV1Pages(wmMs, nowMs, utc, 48, 7);
        assertTrue("incremental plan small & bounded", incSlots.size() >= 4 && incSlots.size() <= 6);
        assertTrue("incremental plan chronological",
                incSlots.get(0).hourStartEpochMs < incSlots.get(incSlots.size() - 1).hourStartEpochMs);
        assertEquals("incremental plan ends at current hour", 14, incSlots.get(incSlots.size() - 1).hour);
        assertEquals("incremental plan ends today", 0, incSlots.get(incSlots.size() - 1).daysAgo);

        List<Bvm02Protocol.HistoryV1Slot> capSlots = Bvm02Protocol.planHistoryV1Pages(0L, nowMs, utc, 48, 7);
        assertEquals("cold sync capped at 48 pages", 48, capSlots.size());
        assertEquals("capped sync ends at today hour 14", 14, capSlots.get(47).hour);

        // 5. Cmd 0x30 (MTU History v2) TX builder & 124-byte 60x1-min RX parser across all 4 gtm modes
        byte[] reqV2 = Bvm02Protocol.buildGetHistoryV2Cmd(0x0105);
        Bvm02Protocol.DecodedFrame reqV2Dec = Bvm02Protocol.decodeCompleteFrame(reqV2);
        assertTrue("v2 request CRC ok", reqV2Dec != null && reqV2Dec.checksumValid);
        assertEquals("v2 request idx hi", 0x01, reqV2Dec.payload[0] & 0xFF);
        assertEquals("v2 request idx lo", 0x05, reqV2Dec.payload[1] & 0xFF);

        // 5a. 124-byte vendor MTU frame with Unix epoch hours gtm + 60 x 1-minute samples + 0xFFFF blank slots
        long expectedHourMs = ((nowMs / 3_600_000L) - 1L) * 3_600_000L; // previous full UTC hour
        long unixHour = expectedHourMs / 3_600_000L;
        byte[] v2Mtu = new byte[124];
        v2Mtu[0] = (byte) ((unixHour >>> 24) & 0xFF);
        v2Mtu[1] = (byte) ((unixHour >>> 16) & 0xFF);
        v2Mtu[2] = (byte) ((unixHour >>> 8) & 0xFF);
        v2Mtu[3] = (byte) (unixHour & 0xFF);
        // minute 0: 12.40V (1240 = 0x04D8)
        v2Mtu[4] = 0x04; v2Mtu[5] = (byte) 0xD8;
        // minute 1: 14.35V + engine bit 15 (0x8000 | 1435 = 0x859B)
        v2Mtu[6] = (byte) 0x85; v2Mtu[7] = (byte) 0x9B;
        // minute 2: 0xFFFF (unwritten flash slot — must skip cleanly, NOT terminate!)
        v2Mtu[8] = (byte) 0xFF; v2Mtu[9] = (byte) 0xFF;
        // minute 59: 12.62V (1262 = 0x04EE)
        v2Mtu[4 + 59 * 2] = 0x04; v2Mtu[4 + 59 * 2 + 1] = (byte) 0xEE;

        Bvm02Protocol.DecodedFrame v2MtuFrame = Bvm02Protocol.decodeCompleteFrame(
                Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_HISTORY_V2, v2Mtu));
        Bvm02Protocol.HistoryPage v2MtuPage = Bvm02Protocol.parseHistoryV2Response(v2MtuFrame, 1, nowMs, false);
        assertEquals("v2 MTU 124B sample count (skipping 0xFFFF & 0x0000)", 3, v2MtuPage.samples.size());
        assertTrue("v2 MTU page with 0xFFFF slots is NOT endOfHistory", !v2MtuPage.endOfHistory);
        assertEquals("v2 nextRecordIndex", 2, v2MtuPage.nextRecordIndex);
        assertEqualsLong("v2 Unix-hour gtm resolved", expectedHourMs, v2MtuPage.pageStartEpochMs);
        assertEquals("v2 sample0 cv", 1240, v2MtuPage.samples.get(0).centivolts);
        assertEqualsLong("v2 sample1 +1m spacing", expectedHourMs + 60_000L, v2MtuPage.samples.get(1).epochMs);
        assertEquals("v2 sample1 cv", 1435, v2MtuPage.samples.get(1).centivolts);
        assertTrue("v2 sample1 engineRunning", v2MtuPage.samples.get(1).engineRunning);
        assertEqualsLong("v2 sample59 +59m spacing", expectedHourMs + 59L * 60_000L, v2MtuPage.samples.get(2).epochMs);
        assertEquals("v2 sample59 cv", 1262, v2MtuPage.samples.get(2).centivolts);

        // 5b. Disjoint gtm encodings: 2000-epoch hours, Unix seconds, and relative hour counter with gap
        long hoursSince2000 = (expectedHourMs - 946_684_800_000L) / 3_600_000L;
        assertEqualsLong("gtm 2000-epoch hours",
                expectedHourMs,
                Bvm02Protocol.resolveHistoryV2BaseMs(hoursSince2000, 1, nowMs, -1L, 0L));
        long baseSec = expectedHourMs / 1000L;
        assertEqualsLong("gtm Unix epoch seconds",
                expectedHourMs,
                Bvm02Protocol.resolveHistoryV2BaseMs(baseSec, 1, nowMs, -1L, 0L));
        long floorCurHour = (nowMs / 3_600_000L) * 3_600_000L;
        assertEqualsLong("gtm relative counter idx=0",
                floorCurHour,
                Bvm02Protocol.resolveHistoryV2BaseMs(120L, 0, nowMs, -1L, 0L));
        assertEqualsLong("gtm relative counter chained gap (-3h)",
                floorCurHour - 3L * 3_600_000L,
                Bvm02Protocol.resolveHistoryV2BaseMs(117L, 1, nowMs, 120L, floorCurHour));
        assertEqualsLong("gtm corrupt header rejected",
                -1L,
                Bvm02Protocol.resolveHistoryV2BaseMs(0x80000000L, 0, nowMs, -1L, 0L));

        // 5c. Empty current hour (all 0x0000) does NOT falsely set endOfHistory=true
        byte[] emptyCurHour = new byte[124];
        long curUnixHour = floorCurHour / 3_600_000L;
        emptyCurHour[0] = (byte) ((curUnixHour >>> 24) & 0xFF);
        emptyCurHour[1] = (byte) ((curUnixHour >>> 16) & 0xFF);
        emptyCurHour[2] = (byte) ((curUnixHour >>> 8) & 0xFF);
        emptyCurHour[3] = (byte) (curUnixHour & 0xFF);
        Bvm02Protocol.HistoryPage emptyPage = Bvm02Protocol.parseHistoryV2Response(
                Bvm02Protocol.decodeCompleteFrame(Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_HISTORY_V2, emptyCurHour)),
                0, nowMs, false);
        assertEquals("empty cur hour has 0 samples", 0, emptyPage.samples.size());
        assertTrue("empty cur hour is NOT endOfHistory", !emptyPage.endOfHistory);

        // 5d. Header 0xFFFFFFFF and 0xFFFFxxxx DO terminate history
        byte[] endAllFf = new byte[124];
        endAllFf[0] = (byte) 0xFF; endAllFf[1] = (byte) 0xFF; endAllFf[2] = (byte) 0xFF; endAllFf[3] = (byte) 0xFF;
        Bvm02Protocol.HistoryPage endPage = Bvm02Protocol.parseHistoryV2Response(
                Bvm02Protocol.decodeCompleteFrame(Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_HISTORY_V2, endAllFf)),
                10, nowMs, false);
        assertTrue("0xFFFFFFFF header sets endOfHistory=true", endPage.endOfHistory);

        // 6. 2-byte Cmd 0x02 variant, read-only Cmd 0x03 cranking builder, and 60-byte headerless v1 parser
        byte[] reqV1Short = Bvm02Protocol.buildGetHistoryV1Cmd2(0, 20);
        Bvm02Protocol.DecodedFrame reqV1ShortDec = Bvm02Protocol.decodeCompleteFrame(reqV1Short);
        assertTrue("v1 2-byte request CRC ok", reqV1ShortDec != null && reqV1ShortDec.checksumValid);
        assertEquals("v1 2-byte payload len", 2, reqV1ShortDec.payload.length);
        assertEquals("v1 2-byte hour", 20, reqV1ShortDec.payload[1] & 0xFF);

        byte[] reqCrank = Bvm02Protocol.buildGetCrankingCmd();
        Bvm02Protocol.DecodedFrame reqCrankDec = Bvm02Protocol.decodeCompleteFrame(reqCrank);
        assertTrue("cranking request CRC ok", reqCrankDec != null && reqCrankDec.checksumValid);
        assertEquals("cranking cmd", Bvm02Protocol.CMD_GET_CRANKING, reqCrankDec.cmd);

        byte[] headerless60 = new byte[60];
        headerless60[0] = 0x04; headerless60[1] = (byte) 0xE2; // 12.50V
        headerless60[2] = 0x05; headerless60[3] = (byte) 0xA0; // 14.40V
        Bvm02Protocol.DecodedFrame hlFrame = Bvm02Protocol.decodeCompleteFrame(
                Bvm02Protocol.buildFrame(Bvm02Protocol.CMD_GET_HISTORY_V1, headerless60));
        Bvm02Protocol.HistoryPage hlPage = Bvm02Protocol.parseHistoryV1Response(hlFrame, 1, 9, nowMs, utc, false);
        assertEquals("headerless 60B sample count", 2, hlPage.samples.size());
        assertEquals("headerless sample0 cv", 1250, hlPage.samples.get(0).centivolts);
        assertEquals("headerless sample1 cv", 1440, hlPage.samples.get(1).centivolts);
    }

    private static void testBvm02HandoffStore() throws Exception {
        File tmpDir = Files.createTempDirectory("bvm02-handoff-test").toFile();
        try {
            assertEquals("retention cap supports 31+ days @ 1-min", 45_000, Bvm02HandoffStore.MAX_HISTORY_SAMPLES);
            Bvm02HandoffStore store = new Bvm02HandoffStore(tmpDir);

            long baseMs = 1797940000_000L;
            Bvm02HandoffStore.LatestSnapshot snap = new Bvm02HandoffStore.LatestSnapshot(
                    "AA:BB:CC:DD:EE:FF", "BVM02-BA71", 1.14f, 2,
                    1268, 99, "HEALTHY", true, 19, false,
                    baseMs, baseMs + 5000L, baseMs, 0L, 3, 3, "bg-sync");
            assertTrue("writeLatest ok", store.writeLatest(snap));
            Bvm02HandoffStore.LatestSnapshot readBack = store.readLatest();
            assertTrue("readLatest non-null", readBack != null);
            assertEqualsStr("latest mac", "AA:BB:CC:DD:EE:FF", readBack.mac);
            assertEqualsStr("latest name", "BVM02-BA71", readBack.name);
            assertEquals("latest centivolts", 1268, readBack.centivolts);
            assertTrue("latest hasTemp", readBack.hasTemp);
            assertEquals("latest tempC", 19, readBack.tempCelsius);
            assertEquals("latest history total", 3, readBack.historySamplesTotal);
            assertEqualsLong("latest lastHistoryEpochMs", baseMs, store.getLastHistoryEpochMs());
            assertEqualsLong("live sample does not advance lastHistorySyncEpochMs", 0L, store.getLastHistorySyncEpochMs());

            Bvm02HandoffStore.LatestSnapshot syncedSnap = new Bvm02HandoffStore.LatestSnapshot(
                    "AA:BB:CC:DD:EE:FF", "BVM02-BA71", 1.14f, 2,
                    1268, 99, "HEALTHY", true, 19, false,
                    baseMs, baseMs + 5000L, baseMs + 120_000L, baseMs + 60_000L,
                    baseMs - 86_400_000L, baseMs + 7000L, 4, 1, "ui_sync_all");
            assertTrue("writeLatest synced ok", store.writeLatest(syncedSnap));
            Bvm02HandoffStore.LatestSnapshot syncedBack = store.readLatest();
            assertEqualsLong("lastHistorySyncEpochMs persisted separately",
                    baseMs + 60_000L, store.getLastHistorySyncEpochMs());
            assertEqualsLong("earliestHistoryEpochMs persisted", baseMs - 86_400_000L, syncedBack.earliestHistoryEpochMs);
            assertEqualsLong("backfillAtMs persisted", baseMs + 7000L, syncedBack.backfillAtMs);

            assertTrue("appendSyncLog ok", store.appendSyncLog("=== SYNC 1 ===\nREAD fff2: 05 0F 00 00"));
            assertTrue("appendSyncLog 2 ok", store.appendSyncLog("=== SYNC 2 ===\nRX_RAW #1: 0F 04 01 01 00 02 FF FF"));
            assertTrue("sync.log exists and readable", store.getSyncLogFile().isFile() && store.getSyncLogFile().length() > 20);

            List<Bvm02Protocol.HistorySample> batch1 = new ArrayList<Bvm02Protocol.HistorySample>();
            batch1.add(new Bvm02Protocol.HistorySample(baseMs, 1255, false));
            batch1.add(new Bvm02Protocol.HistorySample(baseMs + 120_000L, 1442, true));
            batch1.add(new Bvm02Protocol.HistorySample(1000L, 1250, false));
            batch1.add(new Bvm02Protocol.HistorySample(baseMs + 240_000L, 50, false));

            Bvm02HandoffStore.MergeResult r1 = store.mergeHistorySamples(batch1);
            assertEquals("batch1 added 2 valid samples", 2, r1.addedCount);
            assertEquals("batch1 total 2", 2, r1.totalCount);
            assertEqualsLong("batch1 newest", baseMs + 120_000L, r1.newestEpochMs);
            assertEqualsLong("batch1 earliest", baseMs, r1.earliestEpochMs);
            assertTrue("batch1 initial write not backfill", !r1.backfilledOlder);

            List<Bvm02Protocol.HistorySample> batch2 = new ArrayList<Bvm02Protocol.HistorySample>();
            batch2.add(new Bvm02Protocol.HistorySample(baseMs + 15_000L, 1255, false, true, 21));
            batch2.add(new Bvm02Protocol.HistorySample(baseMs + 240_000L, 1260, false, true, 22));
            Bvm02HandoffStore.MergeResult r2 = store.mergeHistorySamples(batch2);
            assertEquals("batch2 added only 1 new minute bucket", 1, r2.addedCount);
            assertEquals("batch2 total 3", 3, r2.totalCount);
            assertTrue("batch2 newer sample not backfill", !r2.backfilledOlder);

            // Now merge an older historical flash sample -> backfilledOlder MUST become true!
            List<Bvm02Protocol.HistorySample> backfillBatch = new ArrayList<Bvm02Protocol.HistorySample>();
            backfillBatch.add(new Bvm02Protocol.HistorySample(baseMs - 3_600_000L, 1248, false));
            Bvm02HandoffStore.MergeResult r3 = store.mergeHistorySamples(backfillBatch);
            assertEquals("backfill added 1 older sample", 1, r3.addedCount);
            assertEquals("backfill total 4", 4, r3.totalCount);
            assertEqualsLong("backfill updated earliest", baseMs - 3_600_000L, r3.earliestEpochMs);
            assertTrue("backfill flagged backfilledOlder=true", r3.backfilledOlder);

            List<Bvm02Protocol.HistorySample> all = store.readHistoryAfter(0L, 100);
            assertEquals("readHistoryAfter all count", 4, all.size());
            assertEquals("oldest backfilled sample sorted first", 1248, all.get(0).centivolts);
            assertTrue("sample1 temp enriched on disk", all.get(1).hasTemp && all.get(1).tempCelsius == 21);
            assertEquals("sample2 cv", 1442, all.get(2).centivolts);
            assertTrue("sample2 engineRunning", all.get(2).engineRunning);
            assertEquals("sample3 tempC", 22, all.get(3).tempCelsius);

            List<Bvm02Protocol.HistorySample> afterFirst = store.readHistoryAfter(baseMs + 30_000L, 1);
            assertEquals("readHistoryAfter limit=1", 1, afterFirst.size());
            assertEquals("afterFirst[0] is sample2", 1442, afterFirst.get(0).centivolts);
        } finally {
            File[] files = tmpDir.listFiles();
            if (files != null) {
                for (File f : files) f.delete();
            }
            tmpDir.delete();
        }
    }
}
