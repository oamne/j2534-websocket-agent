/**
 * J2534 PassThru WebSocket Agent — Native K-Line Driver (commands/kwp.c)
 *
 * Implements:
 *   1. ISO 14230-2 KWP2000 (10400 bps) on DLC Pin 7 (DICE/I-Bus/P-Bus/TiD) & Pin 8 (ABS/ESP/AHL/DAH/OIM)
 *      with FAST_INIT + `fast_or_direct` fallback (`81 <Tgt> F1 81 <CS>` / `80 <Tgt> F1 01 81 <CS>`),
 *      `manualPinSwitch` support (`0x04` on Pin 7), strict `P3_MIN = 55 ms` / `P4_MIN = 5 ms` enforcement,
 *      `START_OF_MESSAGE` (+400 ms) extension for 138-byte `$1A $80` / `$21 $01` frames, and `NRC 0x78` (+5000 ms).
 *   2. Saab/GM KW82 (8192 / 9600 bps auto-fallback, 5-baud init via `SBYTE_ARRAY`) on DLC Pin 8 (`0x64` AB7 SRS,
 *      `0x58`/`0x81`/`0x98`/`0xB0`/`0x1F`/`0x21`) and DLC Pin 7 (`0x2D` TCM, `0x91`, `0x45`), with initial chatter
 *      drain/capture, headerless `[LEN, CMD..., SUM16_HI, SUM16_LO]` (`SUM16_BE`) framing, strict read/clear whitelist
 *      (`10`, `11`, `12`, `B0`, `B1`, `B2` + `xx 00` legacy form), zero keepalive, and `02 B2 00 B4` x5 close.
 *   3. Saab ISAT-2 / KW9001 (`T5`, ISO 9141 4853 / 9600 / 10400 bps, Pin 7 & Pin 8: Trionic 5.5 `0x10`,
 *      ICE `0x40`, SRS MY94 `0x58`, TSAS `0xA0`) with `[0x70|(N-1), IA, 0xF1, ..., Sum8]` framing,
 *      RX `0x50 | 0xB0`, `41/42 -> C1/C2`, `3F EF/F0 -> 3F AF/B0`, strict read/clear whitelist
 *      (blocks `3F E1 70/71` Immo, `3F 30/31/2D/2E/34/71/F2..F4`), `3F E9 FF` + 500 ms quiet time on close.
 *   4. Bosch Motronic 2.10.x / GST OBDII (`ISO9141`, ISO 9141-2 10400 bps, 5-baud `0x13`/`0x33`, Pin 7,
 *      `P4_MIN = 32` = `16 ms`) with `68 6A F1 <Mode 01..04> <Sum8>` framing and `01 01` keepalive at 1000 ms.
 *   5. Bosch KW71 (`KW71`, 9600 bps `8N1`, Pin 7, `0x10`: Motronic 4.1 & 5.2 V6 OBDII) with byte-by-byte
 *      inverted echo `~B`, `P1_MAX = 1`, shared `s_kw71BlockCounter`, initial `0xF6` ASCII capture,
 *      multi-block `0xFC` DTC loop, `200 ms` ACK keepalive (`RT = 500 ms`), and strict read/clear whitelist.
 *   6. Passive off-bus VCI capability probe (`PROBE_VCI_CAPS`, incl. `skipSwCan` & `kline9600Pin7/Pin8`).
 */

#include "../common.h"

#define KWP_TESTER_ADDR           0xF1
#define KWP_P3_MIN_MS             55
#define KWP_KEEPALIVE_IDLE_MS     1800
#define T5_KEEPALIVE_IDLE_MS      1800
#define ISO9141_KEEPALIVE_IDLE_MS 1000
#define KW71_KEEPALIVE_IDLE_MS    200

enum {
    KLINE_MODE_KWP = 0,
    KLINE_MODE_KW82 = 1,
    KLINE_MODE_T5 = 2,
    KLINE_MODE_ISO9141 = 3,
    KLINE_MODE_KW71 = 4
};

static int s_kwpSessionOpen = 0;
static int s_activeKlineMode = KLINE_MODE_KWP;
static unsigned char s_activeKwpTarget = 0;
static int s_activeKwpPin = 7;
static int s_manualPinSwitch = 0;
static int s_driverHandlesChecksum = 0;
static unsigned char s_kw1 = 0xE9;
static unsigned char s_kw2 = 0x8F;
static DWORD s_lastKwpActivityTick = 0;
static DWORD s_t5Raw06ActiveUntilTick = 0;
static unsigned char s_kw71BlockCounter = 1;
static char s_kw71IdentHex[1024] = "";

static void kw71ResetRxBuffer(void);

void resetKwpSessionState(void) {
    s_kwpSessionOpen = 0;
    s_activeKlineMode = KLINE_MODE_KWP;
    s_activeKwpTarget = 0;
    s_activeKwpPin = 7;
    s_manualPinSwitch = 0;
    s_driverHandlesChecksum = 0;
    s_kw1 = 0xE9;
    s_kw2 = 0x8F;
    s_lastKwpActivityTick = 0;
    s_t5Raw06ActiveUntilTick = 0;
    kw71ResetRxBuffer();
    s_kw71BlockCounter = 1;
    s_kw71IdentHex[0] = '\0';
}

static int parseKlineMode(const char *modeStr, int fallbackMode) {
    if (!modeStr || modeStr[0] == '\0') return fallbackMode;
    if (_stricmp(modeStr, "KW82") == 0) return KLINE_MODE_KW82;
    if (_stricmp(modeStr, "T5") == 0 || _stricmp(modeStr, "SAAB_T5") == 0) return KLINE_MODE_T5;
    if (_stricmp(modeStr, "ISO9141") == 0) return KLINE_MODE_ISO9141;
    if (_stricmp(modeStr, "KW71") == 0) return KLINE_MODE_KW71;
    return KLINE_MODE_KWP;
}

static const char *klineModeName(int mode) {
    switch (mode) {
        case KLINE_MODE_KW82:    return "KW82";
        case KLINE_MODE_T5:      return "T5";
        case KLINE_MODE_ISO9141: return "ISO9141";
        case KLINE_MODE_KW71:    return "KW71";
        default:                 return "KWP";
    }
}

static unsigned long resolveDefaultT5Baud(unsigned char target) {
    if (target == 0xA0) return 4853UL;  // TSAS Cabriolet 900 NG ('BR' = 0x12F5)
    if (target == 0x40 || target == 0x58) return 9600UL; // ICE 0x40 / SRS MY94 0x58
    return 10400UL; // Trionic 5.5 (auto-fallback 10400 <-> 9600)
}

static unsigned char computeSum8(const unsigned char *buf, int len) {
    unsigned int sum = 0;
    for (int i = 0; i < len; i++) {
        sum += buf[i];
    }
    return (unsigned char)(sum & 0xFF);
}

static unsigned short computeSum16(const unsigned char *buf, int len) {
    unsigned int sum = 0;
    for (int i = 0; i < len; i++) {
        sum += buf[i];
    }
    return (unsigned short)(sum & 0xFFFF);
}

static void bytesToHexSpaced(const unsigned char *buf, int len, char *out, int outMax) {
    int pos = 0;
    out[0] = '\0';
    for (int i = 0; i < len; i++) {
        int needed = (i == 0) ? 3 : 4;
        if (pos + needed >= outMax) break;
        pos += snprintf(out + pos, outMax - pos, (i == 0) ? "%02X" : " %02X", buf[i]);
    }
}

static int jsonExtractString(const char *json, const char *key, char *out, int maxLen) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p = strchr(p + strlen(pat), ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return 0;
    p++;
    const char *end = strchr(p, '"');
    if (!end) return 0;
    int len = (int)(end - p);
    if (len >= maxLen) len = maxLen - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 1;
}

static int jsonExtractInt(const char *json, const char *key, int defaultVal) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return defaultVal;
    p = strchr(p + strlen(pat), ':');
    if (!p) return defaultVal;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '"') p++;
    if ((*p >= '0' && *p <= '9') || *p == '-') {
        return atoi(p);
    }
    return defaultVal;
}

static int jsonExtractBool(const char *json, const char *key, int defaultVal) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return defaultVal;
    p = strchr(p + strlen(pat), ':');
    if (!p) return defaultVal;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (strncmp(p, "true", 4) == 0 || *p == '1') return 1;
    if (strncmp(p, "false", 5) == 0 || *p == '0') return 0;
    return defaultVal;
}

static unsigned char jsonExtractTargetByte(const char *json, unsigned char defaultTarget) {
    char tmp[32] = "";
    if (jsonExtractString(json, "target", tmp, sizeof(tmp))) {
        const char *s = tmp;
        while (*s == ' ' || *s == '\t') s++;
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
        char *endPtr = NULL;
        unsigned long parsed = strtoul(s, &endPtr, 16);
        if (endPtr == s || parsed > 0xFFUL) {
            return 0x00;
        }
        return (unsigned char)(parsed & 0xFF);
    }
    int num = jsonExtractInt(json, "target", -99999);
    if (num == -99999) {
        return defaultTarget;
    }
    if (num >= 0 && num <= 255) {
        return (unsigned char)num;
    }
    return 0x00;
}

static long setSingleConfig(unsigned long chId, unsigned long param, unsigned long val) {
    if (!pPassThruIoctl || !chId) return -1;
    SCONFIG cfg;
    cfg.Parameter = param;
    cfg.Value = val;
    SCONFIG_LIST list;
    list.NumOfParams = 1;
    list.ConfigPtr = &cfg;
    return pPassThruIoctl(chId, SET_CONFIG, &list, NULL);
}

static int routeJ1962Pin8(unsigned long chId) {
    return (setSingleConfig(chId, J1962_PINS, 0x0800) == 0) ? 0 : -1;
}

static int isFlagRejectError(long st) {
    unsigned long u = (unsigned long)st;
    return (u == ERR_INVALID_FLAGS || u == ERR_NOT_SUPPORTED);
}

static int registerKlinePassAllFilter(unsigned long chId, unsigned long proto) {
    if (!pPassThruStartMsgFilter || !chId) return -1;
    if (pPassThruIoctl) {
        pPassThruIoctl(chId, CLEAR_MSG_FILTERS, NULL, NULL);
        pPassThruIoctl(chId, CLEAR_PERIODIC_MSGS, NULL, NULL);
    }
    PASSTHRU_MSG maskMsg;
    PASSTHRU_MSG patternMsg;
    memset(&maskMsg, 0, sizeof(maskMsg));
    memset(&patternMsg, 0, sizeof(patternMsg));
    maskMsg.ProtocolID = proto;
    maskMsg.DataSize = 1;
    maskMsg.Data[0] = 0x00;
    patternMsg.ProtocolID = proto;
    patternMsg.DataSize = 1;
    patternMsg.Data[0] = 0x00;

    unsigned long filterId = 0;
    long st = pPassThruStartMsgFilter(chId, PASS_FILTER, &maskMsg, &patternMsg, NULL, &filterId);
    return (st == 0) ? 0 : -((int)st);
}

static void enforceKwpP3Min(void) {
    if (s_lastKwpActivityTick == 0) return;
    DWORD now = GetTickCount();
    DWORD elapsed = now - s_lastKwpActivityTick;
    if (elapsed < KWP_P3_MIN_MS) {
        Sleep(KWP_P3_MIN_MS - elapsed);
    }
}

static int ensureVciOpen(SOCKET client_sock) {
    if (!isConnectedToVci) {
        int err = loadAndOpenVci();
        if (err != 0) {
            ws_log(client_sock, "error", "Failed to load J2534 VCI DLL: %d", err);
            return err;
        }
    }
    return 0;
}

/* Forward declarations for graceful close */
static int buildKwpTxFrame(
    unsigned char target,
    const unsigned char *payload,
    int payloadLen,
    int force4ByteHdr,
    PASSTHRU_MSG *txMsg
);
static int buildT5TxFrame(
    unsigned char target,
    const unsigned char *payload,
    int payloadLen,
    PASSTHRU_MSG *txMsg
);
static int kw71SendBlock(SOCKET client_sock, unsigned char cmd, const unsigned char *params, int paramLen, int timeoutMs);

static void sendSilentKwpStopFrame(unsigned char target) {
    if (!isConnectedToChannel || !channelId || !pPassThruWriteMsgs || s_activeKlineMode != KLINE_MODE_KWP || target == 0) {
        return;
    }
    enforceKwpP3Min();
    unsigned char stopSid = 0x82;
    PASSTHRU_MSG txStop;
    buildKwpTxFrame(target, &stopSid, 1, 0, &txStop);
    unsigned long wNum = 1;
    pPassThruWriteMsgs(channelId, &txStop, &wNum, 150);
    s_lastKwpActivityTick = GetTickCount();
    Sleep(60);
    drainRxQueue();
}

static void sendSilentKw82StopFrames(void) {
    if (!isConnectedToChannel || !channelId || !pPassThruWriteMsgs || s_activeKlineMode != KLINE_MODE_KW82) {
        return;
    }
    // GM KW82 session teardown (SRS AB7 / TCM MY98): `02 B2 00 B4` x5
    PASSTHRU_MSG endMsg;
    memset(&endMsg, 0, sizeof(endMsg));
    endMsg.ProtocolID = activeProtocol;
    endMsg.DataSize = 4;
    endMsg.Data[0] = 0x02;
    endMsg.Data[1] = 0xB2;
    endMsg.Data[2] = 0x00;
    endMsg.Data[3] = 0xB4;
    for (int i = 0; i < 5; i++) {
        unsigned long wNum = 1;
        pPassThruWriteMsgs(channelId, &endMsg, &wNum, 80);
        Sleep(25);
    }
    s_lastKwpActivityTick = GetTickCount();
    drainRxQueue();
}

void gracefulCloseKlineSession(void) {
    if (!isConnectedToChannel || !channelId || !s_kwpSessionOpen) {
        s_kwpSessionOpen = 0;
        return;
    }
    if (s_activeKlineMode == KLINE_MODE_KWP) {
        if (s_activeKwpTarget != 0) {
            sendSilentKwpStopFrame(s_activeKwpTarget);
        }
    } else if (s_activeKlineMode == KLINE_MODE_KW82) {
        sendSilentKw82StopFrames();
    } else if (s_activeKlineMode == KLINE_MODE_T5) {
        // T5 0x10 uses silent session close (no 3F E9 FF); ICE 0x40 / TSAS 0xA0 emit 3F E9 FF
        if (s_activeKwpTarget != 0 && s_activeKwpTarget != 0x10 && pPassThruWriteMsgs) {
            unsigned char stopT5[3] = { 0x3F, 0xE9, 0xFF };
            PASSTHRU_MSG txStop;
            buildT5TxFrame(s_activeKwpTarget, stopT5, 3, &txStop);
            unsigned long wNum = 1;
            pPassThruWriteMsgs(channelId, &txStop, &wNum, 150);
            Sleep(40);
        }
        drainRxQueue();
        Sleep(500);
    } else if (s_activeKlineMode == KLINE_MODE_KW71) {
        // Bosch KW71 : Stop Comm `[03 <BLK> 06 03]`
        kw71SendBlock(INVALID_SOCKET, 0x06, NULL, 0, 200);
        Sleep(30);
        drainRxQueue();
        kw71ResetRxBuffer();
        s_kw71BlockCounter = 1;
        s_kw71IdentHex[0] = '\0';
    } else if (s_activeKlineMode == KLINE_MODE_ISO9141) {
        drainRxQueue();
        Sleep(60);
    }
    s_kwpSessionOpen = 0;
}

static long connectWithReconnectRetry(
    unsigned long proto,
    unsigned long flags,
    unsigned long baud,
    unsigned long *outCh,
    SOCKET client_sock,
    int *reconnected
) {
    if (!isConnectedToVci || !deviceId || !pPassThruConnect) {
        return ERR_DEVICE_NOT_CONNECTED;
    }
    long st = pPassThruConnect(deviceId, proto, flags, baud, outCh);
    if (st != 0 && isHwDisconnectError(st) && reconnected && !(*reconnected)) {
        *reconnected = 1;
        int rc = reconnectDevice(client_sock);
        if (rc == 0) {
            st = pPassThruConnect(deviceId, proto, flags, baud, outCh);
        } else if (rc == -2) {
            *reconnected = 2; // Client ABORT consumed inside reconnectDevice
        }
    }
    return st;
}

static void closeActiveChannelCleanly(void) {
    stopPeriodicKeepalive();
    if (isConnectedToChannel && channelId && pPassThruIoctl) {
        pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
    }
    resetRawCanState();
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    lastKeepaliveSentTick = 0;
    keepaliveSuppressUntilTick = 0;
    currentFilterRspId = 0;
    resetKwpSessionState();
    if (isConnectedToChannel && channelId && pPassThruDisconnect) {
        pPassThruDisconnect(channelId);
    }
    isConnectedToChannel = 0;
    channelId = 0;
    periodicMsgId = 0;
    activeProtocol = 0;
    activeBaud = 0;
    keepaliveEnabled = 1;
}

/**
 * Opens and configures the J2534 K-Line channel for:
 *   - KWP2000 (10400 bps Pin 7/8),
 *   - Saab/GM KW82 (8192 / 9600 bps Pin 7/8),
 *   - Saab ISAT-2 / T5 (4853 / 9600 / 10400 bps Pin 7/8),
 *   - Bosch Motronic 2.10.x / GST (ISO9141 10400 bps Pin 7 P4=16ms),
 *   - Bosch KW71 (9600 bps Pin 7, P1_MAX=1).
 * Returns: 0 (existing channel reused), 1 (new channel opened), < 0 (error, -908 if Pin 8 mux unavailable).
 */
static int openKlineChannel(int wantMode, unsigned char ecuAddr, int pin, int manualPinSwitch, unsigned long requestedBaud, SOCKET client_sock) {
    int vciErr = ensureVciOpen(client_sock);
    if (vciErr != 0) return vciErr;

    unsigned long kwBaud = (requestedBaud == 9600UL || requestedBaud == 8192UL) ? requestedBaud : 8192UL;
    unsigned long t5Baud = (requestedBaud == 4853UL || requestedBaud == 9600UL || requestedBaud == 10400UL)
        ? requestedBaud
        : 10400UL;
    unsigned long desiredBaud = (wantMode == KLINE_MODE_KW82) ? kwBaud
                              : (wantMode == KLINE_MODE_T5) ? t5Baud
                              : (wantMode == KLINE_MODE_KW71) ? 9600UL
                              : 10400UL;
    int effectivePin = (pin == 8 && (wantMode == KLINE_MODE_KWP || wantMode == KLINE_MODE_KW82 || wantMode == KLINE_MODE_T5)) ? 8 : 7;

    if (isConnectedToChannel && channelId) {
        int isoTargetMatches = (wantMode != KLINE_MODE_ISO9141) || (s_activeKwpTarget == ecuAddr);
        int alreadyMatching =
            isKlineProtocol(activeProtocol) &&
            (s_activeKlineMode == wantMode) &&
            (s_activeKwpPin == effectivePin) &&
            (s_manualPinSwitch == (manualPinSwitch ? 1 : 0)) &&
            (activeBaud == desiredBaud) &&
            isoTargetMatches;
        if (alreadyMatching) {
            return 0;
        }
        // Clean protocol teardown ($82 / 02 B2 00 B4 / 3F E9 FF + 500 ms / KW71 06) + PassThruDisconnect before reopening
        gracefulCloseKlineSession();
        closeActiveChannelCleanly();
        Sleep(120);
    }

    unsigned long chosenProto = 0;
    unsigned long newCh = 0;
    int drvCs = 0;
    int reconnected = 0;
    long status = -1;
    unsigned long klineFlags = ISO9141_NO_CHECKSUM | ISO9141_K_LINE_ONLY; // 0x1200 — isolates Pin 15 L-Line (ABS 9000)

    if (wantMode == KLINE_MODE_KWP) {
        // ISO 14230-2 KWP2000 mode (10400 bps)
        if (effectivePin == 7 || manualPinSwitch) {
            chosenProto = ISO14230;
            status = connectWithReconnectRetry(ISO14230, klineFlags, 10400, &newCh, client_sock, &reconnected);
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO14230, ISO9141_NO_CHECKSUM, 10400, &newCh, client_sock, &reconnected);
            }
            if (status != 0 && isFlagRejectError(status)) {
                // Preserve Pin 15 L-Line isolation (ABS 9000) before falling back to flags = 0
                status = connectWithReconnectRetry(ISO14230, ISO9141_K_LINE_ONLY, 10400, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status != 0 && isFlagRejectError(status)) {
                // J2534-1 fallback if the DLL rejects ISO9141_NO_CHECKSUM and ISO9141_K_LINE_ONLY on ISO14230
                status = connectWithReconnectRetry(ISO14230, 0, 10400, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
        } else {
            // Automatic Pin 8 strictly via ISO14230_PS (0x8003) + J1962_PINS = 0x0800 (no non-_PS MDI 0x13 fallback)
            chosenProto = ISO14230_PS;
            status = connectWithReconnectRetry(ISO14230_PS, klineFlags, 10400, &newCh, client_sock, &reconnected);
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO14230_PS, ISO9141_NO_CHECKSUM, 10400, &newCh, client_sock, &reconnected);
            }
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO14230_PS, ISO9141_K_LINE_ONLY, 10400, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO14230_PS, 0, 10400, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status == 0) {
                if (routeJ1962Pin8(newCh) != 0) {
                    pPassThruDisconnect(newCh);
                    return -908; // VCI without Pin 8 multiplexer -> requires manualPinSwitch
                }
            } else if (isHwDisconnectError(status)) {
                return -((int)status);
            } else {
                return -908;
            }
        }

        if (status != 0) {
            return -((int)status);
        }

        channelId = newCh;
        isConnectedToChannel = 1;
        activeProtocol = chosenProto;
        activeBaud = 10400;
        currentFilterRspId = 0;
        s_activeKlineMode = KLINE_MODE_KWP;
        s_activeKwpPin = effectivePin;
        s_manualPinSwitch = manualPinSwitch ? 1 : 0;
        s_driverHandlesChecksum = drvCs;

        // ISO 14230-2 timing parameters (J2534-1 units: P1/P3/P4 in 0.5 ms steps; W/T in 1 ms steps)
        setSingleConfig(channelId, DATA_RATE, 10400);
        setSingleConfig(channelId, LOOPBACK, 0);
        setSingleConfig(channelId, P1_MAX, 40);   // 20 ms
        setSingleConfig(channelId, P3_MIN, 110);  // 55 ms (110 * 0.5 ms)
        setSingleConfig(channelId, P4_MIN, 10);   // 5 ms  (10 * 0.5 ms)
        setSingleConfig(channelId, TINIL, 25);    // 25 ms
        setSingleConfig(channelId, TWUP, 50);     // 50 ms
        setSingleConfig(channelId, W1, 300);
        setSingleConfig(channelId, W2, 20);
        setSingleConfig(channelId, W3, 20);
        setSingleConfig(channelId, W4, 50);

        registerKlinePassAllFilter(channelId, activeProtocol);
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
        return 1;
    }

    if (wantMode == KLINE_MODE_T5 || wantMode == KLINE_MODE_ISO9141) {
        // ISO 9141 mode: ISAT-2 / T5 (4853 / 9600 / 10400 bps Pin 7 or Pin 8) or Motronic 2.10 / GST (10400 bps Pin 7)
        unsigned long openBaud = (wantMode == KLINE_MODE_T5) ? t5Baud : 10400UL;

        if (wantMode == KLINE_MODE_T5 && effectivePin == 8 && !manualPinSwitch) {
            chosenProto = ISO9141_PS;
            status = connectWithReconnectRetry(ISO9141_PS, klineFlags, openBaud, &newCh, client_sock, &reconnected);
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO9141_PS, ISO9141_NO_CHECKSUM, openBaud, &newCh, client_sock, &reconnected);
            }
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO9141_PS, ISO9141_K_LINE_ONLY, openBaud, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status != 0 && isFlagRejectError(status)) {
                status = connectWithReconnectRetry(ISO9141_PS, 0, openBaud, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status == 0) {
                if (routeJ1962Pin8(newCh) != 0) {
                    pPassThruDisconnect(newCh);
                    return -908;
                }
            } else if (isHwDisconnectError(status)) {
                return -((int)status);
            } else {
                return -908;
            }
        } else {
            chosenProto = ISO9141;
            status = connectWithReconnectRetry(ISO9141, klineFlags, openBaud, &newCh, client_sock, &reconnected);
            if (status != 0 && isFlagRejectError(status)) {
                // Strict J2534-1 fallback if the DLL rejects ISO9141_K_LINE_ONLY (`0x1200 -> 0x0200`)
                status = connectWithReconnectRetry(ISO9141, ISO9141_NO_CHECKSUM, openBaud, &newCh, client_sock, &reconnected);
            }
            if (status != 0 && isFlagRejectError(status)) {
                // Preserve Pin 15 L-Line isolation (ABS 9000) if only checksum disable fails
                status = connectWithReconnectRetry(ISO9141, ISO9141_K_LINE_ONLY, openBaud, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status != 0 && isFlagRejectError(status)) {
                // Final fallback if the DLL enforces its own ISO 9141 checksum
                status = connectWithReconnectRetry(ISO9141, 0, openBaud, &newCh, client_sock, &reconnected);
                if (status == 0) drvCs = 1;
            }
            if (status != 0) {
                return -((int)status);
            }
        }

        channelId = newCh;
        isConnectedToChannel = 1;
        activeProtocol = chosenProto;
        activeBaud = openBaud;
        currentFilterRspId = 0;
        s_activeKlineMode = wantMode;
        s_activeKwpPin = effectivePin;
        s_manualPinSwitch = manualPinSwitch ? 1 : 0;
        s_driverHandlesChecksum = drvCs;

        setSingleConfig(channelId, DATA_RATE, openBaud);
        setSingleConfig(channelId, LOOPBACK, 0);
        setSingleConfig(channelId, PARITY, 0);
        setSingleConfig(channelId, P1_MAX, 40); // 20 ms
        setSingleConfig(channelId, P3_MIN, 110); // 55 ms
        setSingleConfig(channelId, P4_MIN, (wantMode == KLINE_MODE_ISO9141 && ecuAddr == 0x13) ? 32 : 10); // 16 ms M2.10 (0x13) vs 5 ms GST (0x33) & T5
        setSingleConfig(channelId, W1, 300);
        setSingleConfig(channelId, W2, 20);
        setSingleConfig(channelId, W3, 20);
        setSingleConfig(channelId, W4, 50);
        setSingleConfig(channelId, FIVE_BAUD_MOD, 0);

        registerKlinePassAllFilter(channelId, activeProtocol);
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
        return 1;
    }

    if (wantMode == KLINE_MODE_KW71) {
        // Bosch KW71 mode (9600 bps 8N1 Pin 7, byte-by-byte inverted echo `~B`, Motronic 4.1 & 5.2 V6 OBDII)
        chosenProto = ISO9141;
        status = connectWithReconnectRetry(ISO9141, klineFlags, 9600, &newCh, client_sock, &reconnected);
        if (status != 0 && isFlagRejectError(status)) {
            status = connectWithReconnectRetry(ISO9141, ISO9141_NO_CHECKSUM, 9600, &newCh, client_sock, &reconnected);
        }
        if (status != 0) {
            return -((int)status);
        }

        channelId = newCh;
        isConnectedToChannel = 1;
        activeProtocol = chosenProto;
        activeBaud = 9600;
        currentFilterRspId = 0;
        s_activeKlineMode = KLINE_MODE_KW71;
        s_activeKwpPin = 7;
        s_manualPinSwitch = manualPinSwitch ? 1 : 0;
        s_driverHandlesChecksum = 0;
        kw71ResetRxBuffer();
        s_kw71BlockCounter = 1;
        s_kw71IdentHex[0] = '\0';

        // P1_MAX = 1 (0.5 ms) required under Windows USB to deliver each byte within Bosch P4_max = 7 ms
        setSingleConfig(channelId, DATA_RATE, 9600);
        setSingleConfig(channelId, LOOPBACK, 0);
        setSingleConfig(channelId, PARITY, 0);
        setSingleConfig(channelId, P1_MAX, 1);
        if (setSingleConfig(channelId, P3_MIN, 0) != 0) {
            setSingleConfig(channelId, P3_MIN, 1); // SAE J2534-1 P3_MIN >= P1_MAX fallback (avoids 55 ms default)
        }
        setSingleConfig(channelId, P4_MIN, 0);
        setSingleConfig(channelId, W0, 500);
        setSingleConfig(channelId, W1, 500);
        setSingleConfig(channelId, W2, 500);
        setSingleConfig(channelId, W3, 500);
        setSingleConfig(channelId, W4, 500);
        setSingleConfig(channelId, FIVE_BAUD_MOD, 1);

        registerKlinePassAllFilter(channelId, activeProtocol);
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
        return 1;
    }

    // Saab/GM KW82 mode (8192 or 9600 bps raw without ISO header, 5-baud init Pin 7 / Pin 8)
    if (effectivePin == 8 && !manualPinSwitch) {
        chosenProto = ISO9141_PS;
        status = connectWithReconnectRetry(ISO9141_PS, klineFlags, kwBaud, &newCh, client_sock, &reconnected);
        if (status != 0 && isFlagRejectError(status)) {
            status = connectWithReconnectRetry(ISO9141_PS, ISO9141_NO_CHECKSUM, kwBaud, &newCh, client_sock, &reconnected);
        }
        if (status == 0) {
            if (routeJ1962Pin8(newCh) != 0) {
                pPassThruDisconnect(newCh);
                return -908;
            }
        } else if (isHwDisconnectError(status)) {
            return -((int)status);
        } else {
            return -908;
        }
    } else {
        chosenProto = ISO9141;
        status = connectWithReconnectRetry(ISO9141, klineFlags, kwBaud, &newCh, client_sock, &reconnected);
        if (status != 0 && isFlagRejectError(status)) {
            status = connectWithReconnectRetry(ISO9141, ISO9141_NO_CHECKSUM, kwBaud, &newCh, client_sock, &reconnected);
        }
    }

    if (status != 0) {
        return -((int)status);
    }

    channelId = newCh;
    isConnectedToChannel = 1;
    activeProtocol = chosenProto;
    activeBaud = kwBaud;
    currentFilterRspId = 0;
    s_activeKlineMode = KLINE_MODE_KW82;
    s_activeKwpPin = effectivePin;
    s_manualPinSwitch = manualPinSwitch ? 1 : 0;
    s_driverHandlesChecksum = 0;

    setSingleConfig(channelId, DATA_RATE, kwBaud);
    setSingleConfig(channelId, LOOPBACK, 0);
    setSingleConfig(channelId, PARITY, 0);        // 8N1 required (0x16 = PARITY = NO_PARITY)
    setSingleConfig(channelId, P1_MAX, 4);        // 2 ms (4 * 0.5 ms)
    if (setSingleConfig(channelId, P3_MIN, 0) != 0) {
        setSingleConfig(channelId, P3_MIN, 4);    // SAE J2534-1 P3_MIN >= P1_MAX fallback
    }
    setSingleConfig(channelId, P4_MIN, 0);
    setSingleConfig(channelId, W0, 500);
    setSingleConfig(channelId, W1, 500);
    setSingleConfig(channelId, W2, 500);
    setSingleConfig(channelId, W3, 500);
    setSingleConfig(channelId, W4, 500);
    setSingleConfig(channelId, FIVE_BAUD_MOD, 1); // 0x21 = FIVE_BAUD_MOD

    registerKlinePassAllFilter(channelId, activeProtocol);
    pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
    pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
    return 1;
}

/**
 * Builds a physical KWP2000 frame to `target` from `KWP_TESTER_ADDR (0xF1)`.
 * Uses `(0x80 | len)` for `1 <= len <= 63` unless `force4ByteHdr` is true or `(s_kw1 & 0x03) == 0x02`.
 */
static int buildKwpTxFrame(
    unsigned char target,
    const unsigned char *payload,
    int payloadLen,
    int force4ByteHdr,
    PASSTHRU_MSG *txMsg
) {
    memset(txMsg, 0, sizeof(*txMsg));
    txMsg->ProtocolID = activeProtocol;
    txMsg->TxFlags = 0;

    int use4Byte = force4ByteHdr || (payloadLen > 63) || ((s_kw1 & 0x03) == 0x02);
    int pos = 0;
    if (!use4Byte) {
        txMsg->Data[pos++] = (unsigned char)(0x80 | (payloadLen & 0x3F));
        txMsg->Data[pos++] = target;
        txMsg->Data[pos++] = KWP_TESTER_ADDR;
    } else {
        txMsg->Data[pos++] = 0x80;
        txMsg->Data[pos++] = target;
        txMsg->Data[pos++] = KWP_TESTER_ADDR;
        txMsg->Data[pos++] = (unsigned char)(payloadLen & 0xFF);
    }

    memcpy(&txMsg->Data[pos], payload, payloadLen);
    pos += payloadLen;

    if (!s_driverHandlesChecksum) {
        txMsg->Data[pos] = computeSum8(txMsg->Data, pos);
        pos++;
    }
    txMsg->DataSize = (unsigned long)pos;
    return pos;
}

/**
 * Builds a Saab Trionic 5.5 frame (`[0x70 | (payloadLen - 1), target, 0xF1, 3F ..., Sum8]`).
 * Example: `3F 20 00` (len=3) -> `72 10 F1 3F 20 00 D2`.
 */
static int buildT5TxFrame(
    unsigned char target,
    const unsigned char *payload,
    int payloadLen,
    PASSTHRU_MSG *txMsg
) {
    memset(txMsg, 0, sizeof(*txMsg));
    txMsg->ProtocolID = activeProtocol;
    txMsg->TxFlags = 0;

    int pos = 0;
    txMsg->Data[pos++] = (unsigned char)(0x70 | ((payloadLen - 1) & 0x0F));
    txMsg->Data[pos++] = target;
    txMsg->Data[pos++] = KWP_TESTER_ADDR;
    memcpy(&txMsg->Data[pos], payload, payloadLen);
    pos += payloadLen;

    if (!s_driverHandlesChecksum) {
        txMsg->Data[pos] = computeSum8(txMsg->Data, pos);
        pos++;
    }
    txMsg->DataSize = (unsigned long)pos;
    return pos;
}

/**
 * Builds an ISO 9141-2 SAE J1979 frame (`68 6A F1 <Payload> <Sum8>`) for Bosch Motronic 2.10.3.
 */
static int buildIso9141TxFrame(
    const unsigned char *payload,
    int payloadLen,
    PASSTHRU_MSG *txMsg
) {
    memset(txMsg, 0, sizeof(*txMsg));
    txMsg->ProtocolID = activeProtocol;
    txMsg->TxFlags = 0;

    int pos = 0;
    txMsg->Data[pos++] = 0x68;
    txMsg->Data[pos++] = 0x6A;
    txMsg->Data[pos++] = KWP_TESTER_ADDR;
    memcpy(&txMsg->Data[pos], payload, payloadLen);
    pos += payloadLen;

    if (!s_driverHandlesChecksum) {
        txMsg->Data[pos] = computeSum8(txMsg->Data, pos);
        pos++;
    }
    txMsg->DataSize = (unsigned long)pos;
    return pos;
}

/**
 * Parses an accumulated K-Line KWP2000 byte stream (`buf[0..bufLen-1]`).
 */
static int parseKwpStreamFrame(
    const unsigned char *buf,
    int bufLen,
    unsigned char expectedSrc,
    unsigned char *outPayload,
    int maxOut,
    unsigned char *outRaw,
    int *outRawLen,
    int *consumed
) {
    *consumed = 0;
    if (!buf || bufLen <= 0) return 0;

    unsigned char fmt = buf[0];
    if ((fmt & 0xC0) == 0x80 || (fmt & 0xC0) == 0xC0) {
        int hdrLen = ((fmt & 0x3F) == 0) ? 4 : 3;
        if (bufLen < hdrLen) {
            return 0; // Waiting for the rest of the header
        }
        int svcLen = ((fmt & 0x3F) == 0) ? (int)buf[3] : (int)(fmt & 0x3F);
        if (svcLen <= 0) {
            *consumed = 1;
            return -1;
        }
        int csLen = s_driverHandlesChecksum ? 0 : 1;
        int totalFrameLen = hdrLen + svcLen + csLen;
        if (bufLen < totalFrameLen) {
            return 0; // Fragmented frame: wait for remaining bytes + checksum
        }
        if (!s_driverHandlesChecksum) {
            unsigned char calcCs = computeSum8(buf, hdrLen + svcLen);
            unsigned char rxCs = buf[hdrLen + svcLen];
            if (calcCs != rxCs) {
                *consumed = 1;
                return -1;
            }
        }
        unsigned char tgt = buf[1];
        unsigned char src = buf[2];
        if (src == KWP_TESTER_ADDR) {
            // Tester hardware TX echo at buffer head: skip this frame cleanly without losing following bytes
            *consumed = totalFrameLen;
            return 0;
        }
        if ((tgt != KWP_TESTER_ADDR && tgt != 0x33) || (expectedSrc != 0 && src != expectedSrc)) {
            *consumed = totalFrameLen;
            return 0;
        }
        if (outRaw && outRawLen) {
            int cp = (totalFrameLen > 256) ? 256 : totalFrameLen;
            memcpy(outRaw, buf, cp);
            *outRawLen = cp;
        }
        int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
        memcpy(outPayload, &buf[hdrLen], copyLen);
        *consumed = totalFrameLen;
        return copyLen;
    }

    if ((fmt & 0xC0) == 0x00 && expectedSrc == 0 && !s_driverHandlesChecksum) {
        int hdrLen = ((fmt & 0x3F) == 0) ? 2 : 1;
        if (bufLen < hdrLen) return 0;
        int svcLen = ((fmt & 0x3F) == 0) ? (int)buf[1] : (int)(fmt & 0x3F);
        if (svcLen <= 0) {
            *consumed = 1;
            return -1;
        }
        int totalFrameLen = hdrLen + svcLen + 1;
        if (bufLen < totalFrameLen) return 0;
        if (computeSum8(buf, hdrLen + svcLen) != buf[hdrLen + svcLen]) {
            *consumed = 1;
            return -1;
        }
        if (outRaw && outRawLen) {
            int cp = (totalFrameLen > 256) ? 256 : totalFrameLen;
            memcpy(outRaw, buf, cp);
            *outRawLen = cp;
        }
        int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
        memcpy(outPayload, &buf[hdrLen], copyLen);
        *consumed = totalFrameLen;
        return copyLen;
    }

    if (s_driverHandlesChecksum) {
        if (outRaw && outRawLen) {
            int cp = (bufLen > 256) ? 256 : bufLen;
            memcpy(outRaw, buf, cp);
            *outRawLen = cp;
        }
        int copyLen = (bufLen > maxOut) ? maxOut : bufLen;
        memcpy(outPayload, buf, copyLen);
        *consumed = bufLen;
        return copyLen;
    }

    *consumed = 1;
    return -1;
}

/**
 * Parses a Trionic 5.5 byte stream (`[0x50 | (svcLen - 1), 0xF1, 0x10, 3F ..., Sum8]`)
 * while cleanly skipping any TX echo (`[0x70 | (svcLen - 1), 0x10, 0xF1, ...]`).
 */
static int parseT5StreamFrame(
    const unsigned char *buf,
    int bufLen,
    unsigned char expectedSrc,
    unsigned char *outPayload,
    int maxOut,
    unsigned char *outRaw,
    int *outRawLen,
    int *consumed
) {
    *consumed = 0;
    if (!buf || bufLen <= 0) return 0;

    unsigned char fmt = buf[0];
    int csLen = s_driverHandlesChecksum ? 0 : 1;

    // Tester TX echo `7x <target> F1 <svc...> <CS>`
    if ((fmt & 0xF0) == 0x70) {
        int svcLen = (int)(fmt & 0x0F) + 1;
        int totalLen = 3 + svcLen + csLen;
        if (bufLen >= 3 && buf[2] != KWP_TESTER_ADDR) {
            *consumed = 1;
            return -1;
        }
        if (bufLen < totalLen) return 0;
        if (buf[2] == KWP_TESTER_ADDR &&
            (s_driverHandlesChecksum || computeSum8(buf, 3 + svcLen) == buf[3 + svcLen])) {
            *consumed = totalLen;
            return 0;
        }
        *consumed = 1;
        return -1;
    }

    // ISAT-2 / Trionic 5 ECU response (`5x F1 <src>` or `Bx F1 <src>`)
    if ((fmt & 0xF0) == 0x50 || (fmt & 0xF0) == 0xB0) {
        int svcLen = (int)(fmt & 0x0F) + 1;
        int totalLen = 3 + svcLen + csLen;
        if (bufLen >= 2 && buf[1] != KWP_TESTER_ADDR) {
            *consumed = 1;
            return -1;
        }
        if (bufLen >= 3 && expectedSrc != 0 && buf[2] != expectedSrc) {
            *consumed = 1;
            return -1;
        }
        if (bufLen < totalLen) return 0;
        if (!s_driverHandlesChecksum) {
            unsigned char calcCs = computeSum8(buf, 3 + svcLen);
            if (calcCs != buf[3 + svcLen]) {
                *consumed = 1;
                return -1;
            }
        }
        if (buf[1] != KWP_TESTER_ADDR || (expectedSrc != 0 && buf[2] != expectedSrc)) {
            *consumed = totalLen;
            return 0;
        }
        if (outRaw && outRawLen) {
            int cp = (totalLen > 256) ? 256 : totalLen;
            memcpy(outRaw, buf, cp);
            *outRawLen = cp;
        }
        int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
        memcpy(outPayload, &buf[3], copyLen);
        *consumed = totalLen;
        return copyLen;
    }

    *consumed = 1;
    return -1;
}

static int extractKwpRxServicePayload(
    const PASSTHRU_MSG *rxMsg,
    unsigned char expectedSrc,
    unsigned char *outPayload,
    int maxOut,
    unsigned char *outRaw,
    int *outRawLen
) {
    if (!rxMsg || (rxMsg->RxStatus & TX_MSG_TYPE)) return 0;
    if ((rxMsg->RxStatus & START_OF_MESSAGE) && rxMsg->DataSize == 0) return 0;
    int n = (int)rxMsg->DataSize;
    if (n <= 0) return 0;

    int offset = 0;
    while (offset < n) {
        int consumed = 0;
        int svcLen = parseKwpStreamFrame(
            &rxMsg->Data[offset],
            n - offset,
            expectedSrc,
            outPayload,
            maxOut,
            outRaw,
            outRawLen,
            &consumed
        );
        if (svcLen > 0) {
            return svcLen;
        }
        if (consumed <= 0) {
            break;
        }
        offset += consumed;
    }
    return 0;
}

static int readKwpServiceResponse(
    SOCKET client_sock,
    unsigned char target,
    unsigned char reqSid,
    int timeoutMs,
    unsigned char *outPayload,
    int maxOut,
    unsigned char *outRaw,
    int *outRawLen
) {
    DWORD startTick = GetTickCount();
    DWORD totalStartTick = startTick;
    DWORD deadlineMs = (DWORD)((timeoutMs > 100) ? timeoutMs : 1000);
    int extendedForSom = 0;
    unsigned char rxAccum[600];
    int rxAccumLen = 0;
    unsigned char expectedPosSid = (unsigned char)((reqSid + 0x40) & 0xFF);

    while ((GetTickCount() - startTick) < deadlineMs) {
        if (client_sock != INVALID_SOCKET && checkWebSocketAbort(client_sock)) {
            return -2;
        }
        PASSTHRU_MSG rxMsg;
        memset(&rxMsg, 0, sizeof(rxMsg));
        unsigned long numMsgs = 1;
        long st = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 25);
        if (!isReadableRxStatus(st)) {
            closeActiveChannelCleanly();
            return -1;
        }
        if (numMsgs > 0) {
            if (rxMsg.RxStatus & (TX_MSG_TYPE | RX_BREAK | TX_INDICATION)) {
                continue;
            }
            if (rxMsg.RxStatus & START_OF_MESSAGE) {
                if (!extendedForSom) {
                    deadlineMs += 400; // Long 134-138 byte frames ($1A $80 / $21 $01 EDC16)
                    extendedForSom = 1;
                }
                if (rxMsg.DataSize == 0) {
                    continue;
                }
            }
            if (rxMsg.DataSize > 0) {
                int spaceLeft = (int)sizeof(rxAccum) - rxAccumLen;
                int toCopy = ((int)rxMsg.DataSize > spaceLeft) ? spaceLeft : (int)rxMsg.DataSize;
                if (toCopy > 0) {
                    memcpy(&rxAccum[rxAccumLen], rxMsg.Data, toCopy);
                    rxAccumLen += toCopy;
                }

                while (rxAccumLen > 0) {
                    int consumed = 0;
                    int svcLen = parseKwpStreamFrame(
                        rxAccum,
                        rxAccumLen,
                        target,
                        outPayload,
                        maxOut,
                        outRaw,
                        outRawLen,
                        &consumed
                    );
                    if (svcLen == 0 && consumed == 0) {
                        break; // Wait for the rest of the KWP frame
                    }
                    if (consumed > 0) {
                        if (consumed < rxAccumLen) {
                            memmove(rxAccum, &rxAccum[consumed], rxAccumLen - consumed);
                        }
                        rxAccumLen -= consumed;
                    }
                    if (svcLen > 0) {
                        s_lastKwpActivityTick = GetTickCount();
                        // ISO 14230-3 NRC 0x78 (requestCorrectlyReceived-ResponsePending) handling capped at 30 s cumulative
                        if (svcLen >= 3 && outPayload[0] == 0x7F && outPayload[1] == reqSid && outPayload[2] == 0x78) {
                            DWORD nowTick = GetTickCount();
                            DWORD totalElapsed = nowTick - totalStartTick;
                            if (totalElapsed >= 30000UL) {
                                return 0;
                            }
                            DWORD remaining = 30000UL - totalElapsed;
                            startTick = nowTick;
                            deadlineMs = (remaining < 5000UL) ? remaining : 5000UL;
                            continue;
                        }
                        int matchesReq =
                            (outPayload[0] == expectedPosSid) ||
                            (svcLen >= 3 && outPayload[0] == 0x7F && outPayload[1] == reqSid);
                        if (!matchesReq) {
                            continue;
                        }
                        return svcLen;
                    }
                }
            }
        }
    }
    return 0;
}

static int readT5ServiceResponse(
    SOCKET client_sock,
    unsigned char target,
    const unsigned char *reqPayload,
    int reqLen,
    int timeoutMs,
    unsigned char *outPayload,
    int maxOut,
    unsigned char *outRaw,
    int *outRawLen
) {
    DWORD startTick = GetTickCount();
    DWORD deadlineMs = (DWORD)((timeoutMs > 150) ? timeoutMs : 1200);
    int extendedForSom = 0;
    unsigned char rxAccum[256];
    int rxAccumLen = 0;

    int isSingleByteCmd = (reqLen == 1 && (reqPayload[0] == 0x41 || reqPayload[0] == 0x42));
    unsigned char expectedSingleRx = isSingleByteCmd ? (unsigned char)(reqPayload[0] + 0x80) : 0x00;
    unsigned char reqCmd = (reqLen >= 2) ? reqPayload[1] : 0x00;
    unsigned char expectedRxCmd = (reqCmd < 0x80)
        ? (unsigned char)(reqCmd | 0x80)
        : (unsigned char)((reqCmd - 0x40) & 0xFF);

    while ((GetTickCount() - startTick) < deadlineMs) {
        if (client_sock != INVALID_SOCKET && checkWebSocketAbort(client_sock)) {
            return -2;
        }
        PASSTHRU_MSG rxMsg;
        memset(&rxMsg, 0, sizeof(rxMsg));
        unsigned long numMsgs = 1;
        long st = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 25);
        if (!isReadableRxStatus(st)) {
            closeActiveChannelCleanly();
            return -1;
        }
        if (numMsgs > 0) {
            if (rxMsg.RxStatus & (TX_MSG_TYPE | RX_BREAK | TX_INDICATION)) continue;
            if ((rxMsg.RxStatus & START_OF_MESSAGE) && rxMsg.DataSize == 0) {
                if (!extendedForSom) {
                    deadlineMs += 200;
                    extendedForSom = 1;
                }
                continue;
            }
            if (rxMsg.DataSize > 0) {
                int spaceLeft = (int)sizeof(rxAccum) - rxAccumLen;
                int toCopy = ((int)rxMsg.DataSize > spaceLeft) ? spaceLeft : (int)rxMsg.DataSize;
                if (toCopy > 0) {
                    memcpy(&rxAccum[rxAccumLen], rxMsg.Data, toCopy);
                    rxAccumLen += toCopy;
                }
                while (rxAccumLen > 0) {
                    int consumed = 0;
                    int svcLen = parseT5StreamFrame(
                        rxAccum,
                        rxAccumLen,
                        target,
                        outPayload,
                        maxOut,
                        outRaw,
                        outRawLen,
                        &consumed
                    );
                    if (svcLen == 0 && consumed == 0) {
                        break;
                    }
                    if (consumed > 0) {
                        if (consumed < rxAccumLen) {
                            memmove(rxAccum, &rxAccum[consumed], rxAccumLen - consumed);
                        }
                        rxAccumLen -= consumed;
                    }
                    if (isSingleByteCmd) {
                        if (svcLen >= 1 &&
                            (outPayload[0] == expectedSingleRx ||
                             (svcLen >= 2 && outPayload[0] == 0x3F && outPayload[1] == 0x7F))) {
                            s_lastKwpActivityTick = GetTickCount();
                            return svcLen;
                        }
                    } else if (svcLen >= 2 && outPayload[0] == 0x3F) {
                        s_lastKwpActivityTick = GetTickCount();
                        if (outPayload[1] == 0x7F) {
                            return svcLen;
                        }
                        if (outPayload[1] == expectedRxCmd) {
                            // On `3F E0 <slot>`, verify the echoed slot to avoid colliding with keepalive `3F E0 00`
                            if (reqCmd == 0xE0 && reqLen >= 3 && (svcLen < 3 || outPayload[2] != reqPayload[2])) {
                                continue;
                            }
                            return svcLen;
                        }
                    }
                }
            }
        }
    }
    return 0;
}

/* ============================================================================
 * Bosch KW71 (9600 bps 8N1, byte-by-byte inverted echo `~B`, Pin 7 0x10)
 * ============================================================================ */
static unsigned char s_kw71RxBuf[64];
static int s_kw71RxHead = 0;
static int s_kw71RxTail = 0;

static void kw71ResetRxBuffer(void) {
    s_kw71RxHead = 0;
    s_kw71RxTail = 0;
}

static int kw71WriteByte(unsigned char b, int timeoutMs) {
    if (!isConnectedToChannel || !channelId || !pPassThruWriteMsgs) return -1;
    PASSTHRU_MSG tx;
    memset(&tx, 0, sizeof(tx));
    tx.ProtocolID = activeProtocol;
    tx.DataSize = 1;
    tx.Data[0] = b;
    unsigned long wNum = 1;
    long st = pPassThruWriteMsgs(channelId, &tx, &wNum, (unsigned long)((timeoutMs > 30) ? timeoutMs : 100));
    if (st != 0) {
        if (isHwDisconnectError(st)) {
            closeActiveChannelCleanly();
        }
        return -1;
    }
    return 0;
}

static int kw71ReadByte(SOCKET client_sock, unsigned char *outByte, int timeoutMs) {
    if (s_kw71RxHead < s_kw71RxTail) {
        *outByte = s_kw71RxBuf[s_kw71RxHead++];
        if (s_kw71RxHead >= s_kw71RxTail) {
            s_kw71RxHead = 0;
            s_kw71RxTail = 0;
        }
        return 0;
    }
    DWORD startTick = GetTickCount();
    DWORD deadline = (DWORD)((timeoutMs > 20) ? timeoutMs : 150);
    while ((GetTickCount() - startTick) < deadline) {
        if (client_sock != INVALID_SOCKET && checkWebSocketAbort(client_sock)) {
            return -2;
        }
        PASSTHRU_MSG rxMsg;
        memset(&rxMsg, 0, sizeof(rxMsg));
        unsigned long numMsgs = 1;
        long st = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 10);
        if (!isReadableRxStatus(st)) {
            closeActiveChannelCleanly();
            return -1;
        }
        if (numMsgs > 0) {
            if (rxMsg.RxStatus & (TX_MSG_TYPE | RX_BREAK | TX_INDICATION)) continue;
            if ((rxMsg.RxStatus & START_OF_MESSAGE) && rxMsg.DataSize == 0) continue;
            if (rxMsg.DataSize == 0) continue;
            *outByte = rxMsg.Data[0];
            for (unsigned long i = 1; i < rxMsg.DataSize && s_kw71RxTail < (int)sizeof(s_kw71RxBuf); i++) {
                s_kw71RxBuf[s_kw71RxTail++] = rxMsg.Data[i];
            }
            return 0;
        }
    }
    return -1;
}

static int kw71SendBlock(SOCKET client_sock, unsigned char cmd, const unsigned char *params, int paramLen, int timeoutMs) {
    if (paramLen < 0 || paramLen > 60) return -1;
    // Enforce P3_min >= 6 ms (5..10 ms) after ECU 0x03 so the 80C517 UART switches back to RX
    if (s_lastKwpActivityTick != 0) {
        DWORD elapsed = GetTickCount() - s_lastKwpActivityTick;
        if (elapsed < 6) {
            Sleep(6 - elapsed);
        }
    }
    unsigned char blk[68];
    int blockLen = 4 + paramLen;
    blk[0] = (unsigned char)(3 + paramLen);
    blk[1] = s_kw71BlockCounter;
    blk[2] = cmd;
    if (paramLen > 0 && params) {
        memcpy(&blk[3], params, paramLen);
    }
    blk[3 + paramLen] = 0x03;
    s_kw71BlockCounter = (unsigned char)(s_kw71BlockCounter + 1);

    for (int i = 0; i < blockLen; i++) {
        if (kw71WriteByte(blk[i], timeoutMs) != 0) {
            return -1;
        }
        if (i < blockLen - 1) {
            unsigned char expectedEcho = (unsigned char)(blk[i] ^ 0xFF);
            unsigned char rx = 0;
            DWORD echoStart = GetTickCount();
            int gotEcho = 0;
            while ((GetTickCount() - echoStart) < 250) {
                int rrc = kw71ReadByte(client_sock, &rx, 80);
                if (rrc == -2) return -2;
                if (rrc != 0) break;
                if (rx == expectedEcho) {
                    gotEcho = 1;
                    break;
                }
                // Ignore any unmasked K-Line hardware self-echo (B != B^0xFF guaranteed)
                if (rx == blk[i]) {
                    continue;
                }
                return -1;
            }
            if (!gotEcho) {
                return -1;
            }
        }
    }
    s_lastKwpActivityTick = GetTickCount();
    return 0;
}

static int kw71RecvBlock(SOCKET client_sock, unsigned char *outBlock, int maxOut, int timeoutMs) {
    unsigned char lenByte = 0;
    int r0 = kw71ReadByte(client_sock, &lenByte, timeoutMs);
    if (r0 != 0) {
        return r0;
    }
    if (lenByte < 3 || (int)lenByte + 1 > maxOut) {
        return -1;
    }
    outBlock[0] = lenByte;
    if (kw71WriteByte((unsigned char)(lenByte ^ 0xFF), 100) != 0) {
        return -1;
    }
    for (int i = 1; i <= (int)lenByte; i++) {
        unsigned char b = 0;
        int ri = kw71ReadByte(client_sock, &b, 250);
        if (ri != 0) {
            return ri;
        }
        outBlock[i] = b;
        if (i < (int)lenByte) {
            if (kw71WriteByte((unsigned char)(b ^ 0xFF), 100) != 0) {
                return -1;
            }
        } else if (b != 0x03) {
            return -1;
        }
    }
    s_kw71BlockCounter = (unsigned char)(outBlock[1] + 1);
    s_lastKwpActivityTick = GetTickCount();
    return (int)lenByte + 1;
}

static int kw71CollectIdentBlocks(SOCKET client_sock, char *outIdentHex, int identHexMax) {
    unsigned char identAccum[256];
    int identLen = 0;
    int blocksSeen = 0;
    for (int iter = 0; iter < 16; iter++) {
        if (client_sock != INVALID_SOCKET && checkWebSocketAbort(client_sock)) {
            return -2;
        }
        unsigned char rxBlk[128];
        int rxLen = kw71RecvBlock(client_sock, rxBlk, sizeof(rxBlk), (iter == 0) ? 900 : 500);
        if (rxLen == -2) {
            return -2;
        }
        if (rxLen < 4) {
            break;
        }
        blocksSeen++;
        unsigned char rxCmd = rxBlk[2];
        if (rxCmd == 0x09) {
            break; // End of ECU identification blocks
        }
        if (rxCmd == 0xF6 && rxLen > 4) {
            int dataLen = rxLen - 4; // excludes [LEN, BLK, 0xF6, ..., 0x03]
            if (identLen > 0 && identLen < (int)sizeof(identAccum)) {
                identAccum[identLen++] = 0x0A; // Line separator between 0xF6 ASCII blocks
            }
            int space = (int)sizeof(identAccum) - identLen;
            int cp = (dataLen > space) ? space : dataLen;
            if (cp > 0) {
                memcpy(&identAccum[identLen], &rxBlk[3], cp);
                identLen += cp;
            }
        }
        int sRc = kw71SendBlock(client_sock, 0x09, NULL, 0, 250);
        if (sRc == -2) return -2;
        if (sRc != 0) {
            break;
        }
    }
    if (identLen > 0 && outIdentHex && identHexMax > 0) {
        bytesToHexSpaced(identAccum, identLen, outIdentHex, identHexMax);
    }
    return blocksSeen;
}

static int readIso9141ServiceResponse(
    SOCKET client_sock,
    const unsigned char *txEcho,
    int txEchoLen,
    unsigned char reqMode,
    int timeoutMs,
    unsigned char *outPayload,
    int maxOut,
    unsigned char *outRaw,
    int maxRaw,
    int *outRawLen
) {
    DWORD startTick = GetTickCount();
    DWORD totalStartTick = startTick;
    DWORD deadlineMs = (DWORD)((timeoutMs > 150) ? timeoutMs : 1200);
    int extendedForSom = 0;
    unsigned char expectedPos = (unsigned char)((reqMode + 0x40) & 0xFF);
    int isMultiFrameMode03 = (reqMode == 0x03);
    int csLen = s_driverHandlesChecksum ? 0 : 1;

    unsigned char rxAccum[512];
    int rxAccumLen = 0;
    DWORD lastRxTick = 0;

    int mergedLen = 0;
    int rawTotalLen = 0;
    int frameCount = 0;
    DWORD lastFrameTick = 0;

    if (outRawLen) *outRawLen = 0;

    while ((GetTickCount() - startTick) < deadlineMs) {
        if (client_sock != INVALID_SOCKET && checkWebSocketAbort(client_sock)) {
            return -2;
        }
        if (isMultiFrameMode03 && mergedLen > 0 && lastFrameTick != 0 &&
            (GetTickCount() - lastFrameTick) >= 180UL) {
            return mergedLen;
        }

        PASSTHRU_MSG rxMsg;
        memset(&rxMsg, 0, sizeof(rxMsg));
        unsigned long numMsgs = 1;
        long st = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 25);
        if (!isReadableRxStatus(st)) {
            closeActiveChannelCleanly();
            return -1;
        }
        if (numMsgs > 0) {
            if (rxMsg.RxStatus & (TX_MSG_TYPE | RX_BREAK | TX_INDICATION)) continue;
            if ((rxMsg.RxStatus & START_OF_MESSAGE) && rxMsg.DataSize == 0) {
                if (!extendedForSom) {
                    deadlineMs += 200;
                    extendedForSom = 1;
                }
                continue;
            }
            if (rxMsg.DataSize > 0) {
                // Standard J2534 case: 1 PASSTHRU_MSG = 1 complete frame `48 6B <Src> <Svc...> [<CS>]`
                const unsigned char *d = rxMsg.Data;
                int n = (int)rxMsg.DataSize;
                if (txEcho && txEchoLen > 0 && n == txEchoLen && memcmp(d, txEcho, txEchoLen) == 0) {
                    continue; // Drop exact TX echo
                }
                if (n >= (4 + csLen) && d[0] == 0x48 && d[1] == 0x6B) {
                    int csOk = s_driverHandlesChecksum || (computeSum8(d, n - 1) == d[n - 1]);
                    if (csOk) {
                        int svcLen = n - 3 - csLen;
                        if (svcLen > 0 && (d[3] == expectedPos || (svcLen >= 3 && d[3] == 0x7F && d[4] == reqMode))) {
                            s_lastKwpActivityTick = GetTickCount();
                            if (svcLen >= 3 && d[3] == 0x7F && d[4] == reqMode && d[5] == 0x78) {
                                DWORD nowTick = GetTickCount();
                                DWORD totalElapsed = nowTick - totalStartTick;
                                if (totalElapsed >= 30000UL) {
                                    return mergedLen;
                                }
                                DWORD remaining = 30000UL - totalElapsed;
                                startTick = nowTick;
                                deadlineMs = (remaining < 5000UL) ? remaining : 5000UL;
                                continue;
                            }
                            if (!isMultiFrameMode03 || (svcLen >= 3 && d[3] == 0x7F)) {
                                if (isMultiFrameMode03 && mergedLen > 0) {
                                    return mergedLen;
                                }
                                if (outRaw && outRawLen && maxRaw > 0) {
                                    int cp = (n > maxRaw) ? maxRaw : n;
                                    memcpy(outRaw, d, cp);
                                    *outRawLen = cp;
                                }
                                int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
                                memcpy(outPayload, &d[3], copyLen);
                                return copyLen;
                            }

                            // Multi-frame Mode 03 (`48 6B <Src> 43 <6B DTCs> <CS>`):
                            // merge into one canonical buffer `[0x43, d1h, d1l, d2h, d2l, ...]`
                            if (outRaw && outRawLen && maxRaw > rawTotalLen) {
                                int cpRaw = (n > (maxRaw - rawTotalLen)) ? (maxRaw - rawTotalLen) : n;
                                memcpy(&outRaw[rawTotalLen], d, cpRaw);
                                rawTotalLen += cpRaw;
                                *outRawLen = rawTotalLen;
                            }
                            if (mergedLen == 0) {
                                int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
                                memcpy(outPayload, &d[3], copyLen);
                                mergedLen = copyLen;
                            } else if (svcLen > 1 && mergedLen < maxOut) {
                                int addLen = svcLen - 1;
                                if (addLen > (maxOut - mergedLen)) addLen = maxOut - mergedLen;
                                memcpy(&outPayload[mergedLen], &d[4], addLen);
                                mergedLen += addLen;
                            }
                            frameCount++;
                            lastFrameTick = s_lastKwpActivityTick;
                            // Stop immediately on `00 00` padding for physical target (not multi-ECU functional GST `0x33`) or when cap reached
                            if ((s_activeKwpTarget != 0x33 && svcLen >= 3 && ((svcLen - 1) % 2) == 0 &&
                                 d[3 + svcLen - 2] == 0x00 && d[3 + svcLen - 1] == 0x00) ||
                                frameCount >= 16 || mergedLen >= (maxOut - 6)) {
                                return mergedLen;
                            }
                            continue;
                        }
                    }
                }

                // Multi-chunk fragmented frame fallback
                int spaceLeft = (int)sizeof(rxAccum) - rxAccumLen;
                int toCopy = (n > spaceLeft) ? spaceLeft : n;
                if (toCopy > 0) {
                    memcpy(&rxAccum[rxAccumLen], d, toCopy);
                    rxAccumLen += toCopy;
                    lastRxTick = GetTickCount();
                }
                if (txEcho && txEchoLen > 0 && rxAccumLen >= txEchoLen && memcmp(rxAccum, txEcho, txEchoLen) == 0) {
                    int rem = rxAccumLen - txEchoLen;
                    if (rem > 0) memmove(rxAccum, &rxAccum[txEchoLen], rem);
                    rxAccumLen = rem;
                }
            }
        } else if (rxAccumLen >= (4 + csLen) && lastRxTick != 0 && (GetTickCount() - lastRxTick) >= 45) {
            // Burst ended by P1 silence (> 45 ms): extract all valid `48 6B` frames
            int off = 0;
            while (off <= rxAccumLen - (4 + csLen)) {
                if (rxAccum[off] != 0x48 || rxAccum[off + 1] != 0x6B) {
                    off++;
                    continue;
                }
                int remLen = rxAccumLen - off;
                int matchedLen = 0;
                if (isMultiFrameMode03) {
                    // Try nominal Mode 03 length first (`3 hdr + 7 svc + csLen`), then [4+csLen .. min(12, remLen)]
                    int stdLen = 10 + csLen;
                    if (remLen >= stdLen &&
                        (s_driverHandlesChecksum || computeSum8(&rxAccum[off], stdLen - 1) == rxAccum[off + stdLen - 1]) &&
                        rxAccum[off + 3] == expectedPos) {
                        matchedLen = stdLen;
                    } else {
                        int maxCand = (remLen < 12) ? remLen : 12;
                        for (int fLen = maxCand; fLen >= (4 + csLen); fLen--) {
                            int csOk = s_driverHandlesChecksum || (computeSum8(&rxAccum[off], fLen - 1) == rxAccum[off + fLen - 1]);
                            int sLen = fLen - 3 - csLen;
                            if (csOk && sLen > 0 &&
                                (rxAccum[off + 3] == expectedPos ||
                                 (sLen >= 3 && rxAccum[off + 3] == 0x7F && rxAccum[off + 4] == reqMode))) {
                                matchedLen = fLen;
                                break;
                            }
                        }
                    }
                } else {
                    int csOk = s_driverHandlesChecksum || (computeSum8(&rxAccum[off], remLen - 1) == rxAccum[off + remLen - 1]);
                    int sLen = remLen - 3 - csLen;
                    if (csOk && sLen > 0 &&
                        (rxAccum[off + 3] == expectedPos ||
                         (sLen >= 3 && rxAccum[off + 3] == 0x7F && rxAccum[off + 4] == reqMode))) {
                        matchedLen = remLen;
                    }
                }

                if (matchedLen <= 0) {
                    off++;
                    continue;
                }

                int svcLen = matchedLen - 3 - csLen;
                s_lastKwpActivityTick = GetTickCount();
                if (!isMultiFrameMode03 || (svcLen >= 3 && rxAccum[off + 3] == 0x7F)) {
                    if (isMultiFrameMode03 && mergedLen > 0) {
                        return mergedLen;
                    }
                    if (outRaw && outRawLen && maxRaw > 0) {
                        int cp = (matchedLen > maxRaw) ? maxRaw : matchedLen;
                        memcpy(outRaw, &rxAccum[off], cp);
                        *outRawLen = cp;
                    }
                    int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
                    memcpy(outPayload, &rxAccum[off + 3], copyLen);
                    return copyLen;
                }

                if (outRaw && outRawLen && maxRaw > rawTotalLen) {
                    int cpRaw = (matchedLen > (maxRaw - rawTotalLen)) ? (maxRaw - rawTotalLen) : matchedLen;
                    memcpy(&outRaw[rawTotalLen], &rxAccum[off], cpRaw);
                    rawTotalLen += cpRaw;
                    *outRawLen = rawTotalLen;
                }
                if (mergedLen == 0) {
                    int copyLen = (svcLen > maxOut) ? maxOut : svcLen;
                    memcpy(outPayload, &rxAccum[off + 3], copyLen);
                    mergedLen = copyLen;
                } else if (svcLen > 1 && mergedLen < maxOut) {
                    int addLen = svcLen - 1;
                    if (addLen > (maxOut - mergedLen)) addLen = maxOut - mergedLen;
                    memcpy(&outPayload[mergedLen], &rxAccum[off + 4], addLen);
                    mergedLen += addLen;
                }
                frameCount++;
                lastFrameTick = s_lastKwpActivityTick;
                off += matchedLen;
                if (frameCount >= 16 || mergedLen >= (maxOut - 6)) {
                    return mergedLen;
                }
            }
            rxAccumLen = 0;
            lastRxTick = 0;
        }
    }
    return mergedLen;
}

/**
 * Physical initialization sequence for KWP2000, GM KW82, Saab T5, or ISO 9141-2.
 */
static int performKlineInitSequence(
    int wantMode,
    unsigned char target,
    int pin,
    unsigned long requestedBaud,
    const char *initMode,
    int manualPinSwitch,
    char *outKwHex,
    int kwHexMax,
    char *outBannerHex,
    int bannerHexMax,
    char *outErrCode,
    char *outErrMsg,
    SOCKET client_sock
) {
    outKwHex[0] = '\0';
    outBannerHex[0] = '\0';

    unsigned char kwDefaultTarget = (target != 0) ? target : ((pin == 7) ? 0x2D : 0x64);
    unsigned long initialKwBaud = (requestedBaud == 8192UL || requestedBaud == 9600UL)
        ? requestedBaud
        : ((kwDefaultTarget == 0x64 || kwDefaultTarget == 0x2D) ? 8192UL : 9600UL);
    unsigned char t5DefaultTarget = (target != 0) ? target : 0x10;
    unsigned long initialT5Baud = (requestedBaud == 4853UL || requestedBaud == 9600UL || requestedBaud == 10400UL)
        ? requestedBaud
        : resolveDefaultT5Baud(t5DefaultTarget);
    unsigned long openReqBaud = (wantMode == KLINE_MODE_KW82) ? initialKwBaud
                              : (wantMode == KLINE_MODE_T5) ? initialT5Baud
                              : (wantMode == KLINE_MODE_KW71) ? 9600UL
                              : 10400UL;

    int chRes = openKlineChannel(wantMode, target, pin, manualPinSwitch, openReqBaud, client_sock);
    if (chRes == -908) {
        strcpy(outErrCode, (wantMode == KLINE_MODE_KW82) ? "KW82_PIN8_UNSUPPORTED" : "PIN8_MUX_UNSUPPORTED");
        strcpy(outErrMsg, "J2534 interface does not support automatic Pin 8 K-Line routing");
        return -1;
    }
    if (chRes < 0) {
        strcpy(outErrCode, "CHANNEL_OPEN_FAILED");
        snprintf(outErrMsg, 128, "Failed to open J2534 K-Line channel (code %d)", chRes);
        return -1;
    }

    // If the same channel was reused with an open session, close it cleanly before re-initializing
    if (chRes == 0 && s_kwpSessionOpen) {
        if (wantMode == KLINE_MODE_KWP) {
            if (s_activeKwpTarget != 0 && s_activeKwpTarget != target) {
                sendSilentKwpStopFrame(s_activeKwpTarget);
                s_kwpSessionOpen = 0;
            }
        } else {
            gracefulCloseKlineSession();
            if (wantMode == KLINE_MODE_KW82) {
                Sleep(60);
            }
        }
    }

    if (wantMode == KLINE_MODE_KWP) {
        s_kwpSessionOpen = 0;
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
        s_kw1 = 0xE9;
        s_kw2 = 0x8F;

        unsigned char startSid = 0x81;
        PASSTHRU_MSG txInit;
        PASSTHRU_MSG rxInit;
        memset(&rxInit, 0, sizeof(rxInit));
        buildKwpTxFrame(target, &startSid, 1, 0, &txInit);

        unsigned char svcPayload[64];
        unsigned char rawBuf[256];
        int rawLen = 0;
        int svcLen = 0;

        long fastSt = pPassThruIoctl(channelId, FAST_INIT, &txInit, &rxInit);
        s_lastKwpActivityTick = GetTickCount();
        if (fastSt != 0 && isHwDisconnectError(fastSt)) {
            closeActiveChannelCleanly();
            strcpy(outErrCode, "KWP_HW_DISCONNECTED");
            snprintf(outErrMsg, 128, "VCI hardware error during FAST_INIT (0x%08lX)", fastSt);
            return -1;
        }

        if (fastSt == 0 && rxInit.DataSize > 0) {
            svcLen = extractKwpRxServicePayload(&rxInit, target, svcPayload, sizeof(svcPayload), rawBuf, &rawLen);
        }
        if (svcLen <= 0 && fastSt == 0) {
            svcLen = readKwpServiceResponse(client_sock, target, 0x81, 350, svcPayload, sizeof(svcPayload), rawBuf, &rawLen);
            if (svcLen == -2) {
                strcpy(outErrCode, "KWP_ABORTED");
                strcpy(outErrMsg, "Operation aborted by client");
                return -1;
            }
            if (svcLen < 0) {
                strcpy(outErrCode, "KWP_HW_DISCONNECTED");
                snprintf(outErrMsg, 128, "VCI hardware disconnect during FAST_INIT response");
                return -1;
            }
        }

        // `fast_or_direct` fallback if the I/K-Line bus is already awake and rejects the TiniL/TWup pulse
        int allowDirect = (!initMode || strcmp(initMode, "fast") != 0);
        if ((svcLen <= 0 || svcPayload[0] != 0xC1) && allowDirect) {
            if (checkWebSocketAbort(client_sock)) {
                strcpy(outErrCode, "KWP_ABORTED");
                strcpy(outErrMsg, "Operation aborted by client");
                return -1;
            }
            Sleep(60);
            pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

            // Attempt 1: 3-byte header `81 <Tgt> F1 81 <CS>`
            PASSTHRU_MSG txDirect3;
            buildKwpTxFrame(target, &startSid, 1, 0, &txDirect3);
            unsigned long wNum = 1;
            long wSt = pPassThruWriteMsgs(channelId, &txDirect3, &wNum, 200);
            if (wSt == 0) {
                s_lastKwpActivityTick = GetTickCount();
                svcLen = readKwpServiceResponse(client_sock, target, 0x81, 350, svcPayload, sizeof(svcPayload), rawBuf, &rawLen);
                if (svcLen == -2) {
                    strcpy(outErrCode, "KWP_ABORTED");
                    strcpy(outErrMsg, "Operation aborted by client");
                    return -1;
                }
                if (svcLen < 0) {
                    strcpy(outErrCode, "KWP_HW_DISCONNECTED");
                    snprintf(outErrMsg, 128, "VCI hardware disconnect during direct KWP init (3B)");
                    return -1;
                }
            } else if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
                strcpy(outErrCode, "KWP_HW_DISCONNECTED");
                snprintf(outErrMsg, 128, "VCI hardware error during direct KWP init (3B, 0x%08lX)", wSt);
                return -1;
            }

            // Attempt 2: 4-byte header `80 <Tgt> F1 01 81 <CS>`
            if (svcLen <= 0 || svcPayload[0] != 0xC1) {
                enforceKwpP3Min();
                pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
                PASSTHRU_MSG txDirect4;
                buildKwpTxFrame(target, &startSid, 1, 1, &txDirect4);
                wNum = 1;
                long wSt4 = pPassThruWriteMsgs(channelId, &txDirect4, &wNum, 200);
                if (wSt4 == 0) {
                    s_lastKwpActivityTick = GetTickCount();
                    svcLen = readKwpServiceResponse(client_sock, target, 0x81, 350, svcPayload, sizeof(svcPayload), rawBuf, &rawLen);
                    if (svcLen == -2) {
                        strcpy(outErrCode, "KWP_ABORTED");
                        strcpy(outErrMsg, "Operation aborted by client");
                        return -1;
                    }
                    if (svcLen < 0) {
                        strcpy(outErrCode, "KWP_HW_DISCONNECTED");
                        snprintf(outErrMsg, 128, "VCI hardware disconnect during direct KWP init (4B)");
                        return -1;
                    }
                } else if (isHwDisconnectError(wSt4)) {
                    closeActiveChannelCleanly();
                    strcpy(outErrCode, "KWP_HW_DISCONNECTED");
                    snprintf(outErrMsg, 128, "VCI hardware error during direct KWP init (4B, 0x%08lX)", wSt4);
                    return -1;
                }
            }
        }

        if (svcLen >= 1 && svcPayload[0] == 0xC1) {
            if (svcLen >= 3) {
                s_kw1 = svcPayload[1];
                s_kw2 = svcPayload[2];
                snprintf(outKwHex, kwHexMax, "%02X %02X", s_kw1, s_kw2);
            }
            if (rawLen > 0) {
                bytesToHexSpaced(rawBuf, rawLen, outBannerHex, bannerHexMax);
            } else {
                bytesToHexSpaced(svcPayload, svcLen, outBannerHex, bannerHexMax);
            }
            s_kwpSessionOpen = 1;
            s_activeKlineMode = KLINE_MODE_KWP;
            s_activeKwpTarget = target;
            s_lastKwpActivityTick = GetTickCount();
            return 0;
        }

        strcpy(outErrCode, "KWP_NO_RESPONSE");
        snprintf(outErrMsg, 128, "No KWP2000 StartCommunication response from target 0x%02X (pin %d)", target, pin);
        return -1;
    }

    if (wantMode == KLINE_MODE_T5 || wantMode == KLINE_MODE_ISO9141) {
        // ISO 9141 5-baud initialization: ISAT-2/T5 (4853/9600/10400 bps Pin 7/8) or Motronic 2.10/GST (10400 bps Pin 7)
        s_kwpSessionOpen = 0;
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);

        unsigned char ecuAddr = (target != 0) ? target : ((wantMode == KLINE_MODE_T5) ? 0x10 : 0x13);
        unsigned char kwBytes[4] = {0, 0, 0, 0};
        SBYTE_ARRAY inArray;
        SBYTE_ARRAY outArray;
        inArray.NumOfBytes = 1;
        inArray.BytePtr = &ecuAddr;
        outArray.NumOfBytes = 2;
        outArray.BytePtr = kwBytes;

        long fbSt = pPassThruIoctl(channelId, FIVE_BAUD_INIT, &inArray, &outArray);
        if (fbSt != 0 && checkWebSocketAbort(client_sock)) {
            strcpy(outErrCode, (wantMode == KLINE_MODE_T5) ? "T5_ABORTED" : "ISO9141_ABORTED");
            strcpy(outErrMsg, "Operation aborted");
            return -2;
        }
        if (fbSt != 0 && !isHwDisconnectError(fbSt) && wantMode == KLINE_MODE_T5 && ecuAddr == 0x10 &&
            (activeBaud == 10400UL || activeBaud == 9600UL || openReqBaud == 10400UL || openReqBaud == 9600UL)) {
            // Trionic 5.5 auto-fallback: 10400 <-> 9600 bps (even when `requestedBaud` = 10400 or 9600)
            unsigned long curT5Baud = activeBaud ? activeBaud : openReqBaud;
            unsigned long fallbackT5Baud = (curT5Baud == 10400UL) ? 9600UL : 10400UL;
            closeActiveChannelCleanly();
            Sleep(60);
            if (openKlineChannel(wantMode, ecuAddr, pin, manualPinSwitch, fallbackT5Baud, client_sock) >= 0) {
                pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
                pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
                memset(kwBytes, 0, sizeof(kwBytes));
                inArray.NumOfBytes = 1;
                inArray.BytePtr = &ecuAddr;
                outArray.NumOfBytes = 2;
                outArray.BytePtr = kwBytes;
                fbSt = pPassThruIoctl(channelId, FIVE_BAUD_INIT, &inArray, &outArray);
            }
        }
        if (fbSt != 0) {
            if (isHwDisconnectError(fbSt)) {
                closeActiveChannelCleanly();
            }
            strcpy(outErrCode, (wantMode == KLINE_MODE_T5) ? "T5_INIT_FAILED" : "ISO9141_INIT_FAILED");
            snprintf(
                outErrMsg,
                128,
                "%s FIVE_BAUD_INIT (0x%02X @ %lu bps) failed: 0x%08lX",
                klineModeName(wantMode),
                ecuAddr,
                activeBaud ? activeBaud : openReqBaud,
                fbSt
            );
            return -1;
        }

        if (outArray.NumOfBytes >= 2) {
            snprintf(outKwHex, kwHexMax, "%02X %02X", kwBytes[0], kwBytes[1]);
        }

        // Strict RX buffer purge after FIVE_BAUD_INIT (residual 0x55/KW1/KW2/invAddr echoes depending on DLL)
        Sleep(30);
        drainRxQueue();
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

        s_kwpSessionOpen = 1;
        s_activeKlineMode = wantMode;
        s_activeKwpTarget = ecuAddr;
        s_lastKwpActivityTick = GetTickCount();
        return 0;
    }

    if (wantMode == KLINE_MODE_KW71) {
        // Bosch KW71 5-baud initialization (9600 bps Pin 7, 0x10) + immediate capture of 0xF6 ASCII blocks
        s_kwpSessionOpen = 0;
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
        kw71ResetRxBuffer();
        s_kw71BlockCounter = 1;
        s_kw71IdentHex[0] = '\0';

        unsigned char ecuAddr = (target != 0) ? target : 0x10;
        unsigned char kwBytes[4] = {0, 0, 0, 0};
        SBYTE_ARRAY inArray;
        SBYTE_ARRAY outArray;
        inArray.NumOfBytes = 1;
        inArray.BytePtr = &ecuAddr;
        outArray.NumOfBytes = 2;
        outArray.BytePtr = kwBytes;

        long fbSt = pPassThruIoctl(channelId, FIVE_BAUD_INIT, &inArray, &outArray);
        if (fbSt != 0) {
            if (isHwDisconnectError(fbSt)) {
                closeActiveChannelCleanly();
            }
            strcpy(outErrCode, "KW71_INIT_FAILED");
            snprintf(outErrMsg, 128, "KW71 FIVE_BAUD_INIT (0x%02X @ 9600 bps) failed: 0x%08lX", ecuAddr, fbSt);
            return -1;
        }

        if (outArray.NumOfBytes >= 2) {
            snprintf(outKwHex, kwHexMax, "%02X %02X", kwBytes[0], kwBytes[1]);
        }

        // Immediately capture ASCII 0xF6 identification blocks emitted after ~KW2 (ACKed with 0x09)
        int blocksSeen = kw71CollectIdentBlocks(client_sock, s_kw71IdentHex, sizeof(s_kw71IdentHex));
        if (blocksSeen == -2) {
            strcpy(outErrCode, "KW71_ABORTED");
            strcpy(outErrMsg, "Operation aborted by client");
            return -1;
        }
        if (blocksSeen <= 0) {
            strcpy(outErrCode, "KW71_NO_RESPONSE");
            snprintf(outErrMsg, 128, "KW71 ECU 0x%02X sent no identification blocks after 5-baud init", ecuAddr);
            return -1;
        }
        if (s_kw71IdentHex[0] != '\0') {
            strncpy(outBannerHex, s_kw71IdentHex, bannerHexMax - 1);
            outBannerHex[bannerHexMax - 1] = '\0';
        }

        s_kwpSessionOpen = 1;
        s_activeKlineMode = KLINE_MODE_KW71;
        s_activeKwpTarget = ecuAddr;
        s_lastKwpActivityTick = GetTickCount();
        return 0;
    }

    // Saab/GM KW82 5-baud initialization (8192 or 9600 bps with auto-fallback when `requestedBaud == 0`)
    s_kwpSessionOpen = 0;
    pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
    unsigned char ecuAddr = kwDefaultTarget;
    unsigned char kwBytes[4] = {0, 0, 0, 0};
    SBYTE_ARRAY inArray;
    SBYTE_ARRAY outArray;
    inArray.NumOfBytes = 1;
    inArray.BytePtr = &ecuAddr;
    outArray.NumOfBytes = 2;
    outArray.BytePtr = kwBytes;

    long fbSt = pPassThruIoctl(channelId, FIVE_BAUD_INIT, &inArray, &outArray);
    if (fbSt != 0 && checkWebSocketAbort(client_sock)) {
        strcpy(outErrCode, "KW82_ABORTED");
        strcpy(outErrMsg, "Operation aborted");
        return -2;
    }
    if (fbSt != 0 && !isHwDisconnectError(fbSt) && (requestedBaud == 0UL || ecuAddr == 0x2D)) {
        unsigned long curKwBaud = activeBaud ? activeBaud : initialKwBaud;
        unsigned long fallbackBaud = (curKwBaud == 8192UL) ? 9600UL : 8192UL;
        closeActiveChannelCleanly();
        Sleep(60);
        if (openKlineChannel(wantMode, ecuAddr, pin, manualPinSwitch, fallbackBaud, client_sock) >= 0) {
            pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
            memset(kwBytes, 0, sizeof(kwBytes));
            inArray.NumOfBytes = 1;
            inArray.BytePtr = &ecuAddr;
            outArray.NumOfBytes = 2;
            outArray.BytePtr = kwBytes;
            fbSt = pPassThruIoctl(channelId, FIVE_BAUD_INIT, &inArray, &outArray);
        }
    }
    if (fbSt != 0) {
        if (isHwDisconnectError(fbSt)) {
            closeActiveChannelCleanly();
        }
        strcpy(outErrCode, "KW82_INIT_FAILED");
        snprintf(outErrMsg, 128, "KW82 FIVE_BAUD_INIT (0x%02X @ %lu bps) failed: 0x%08lX", ecuAddr, activeBaud ? activeBaud : initialKwBaud, fbSt);
        return -1;
    }

    if (outArray.NumOfBytes >= 2) {
        snprintf(outKwHex, kwHexMax, "%02X %02X", kwBytes[0], kwBytes[1]);
    }

    // Mandatory read and drain of the spontaneous chatter/ID frame emitted after KW82 5-baud wakeup
    unsigned char chatterBuf[128];
    int chatterLen = 0;
    DWORD drainStart = GetTickCount();
    DWORD lastRx = drainStart;
    while ((GetTickCount() - drainStart) < 550) {
        if (checkWebSocketAbort(client_sock)) {
            strcpy(outErrCode, "KW82_ABORTED");
            strcpy(outErrMsg, "Operation aborted by client");
            return -1;
        }
        PASSTHRU_MSG rxMsg;
        memset(&rxMsg, 0, sizeof(rxMsg));
        unsigned long numMsgs = 1;
        long st = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 25);
        if (!isReadableRxStatus(st)) {
            closeActiveChannelCleanly();
            strcpy(outErrCode, "KW82_HW_DISCONNECTED");
            snprintf(outErrMsg, 128, "VCI hardware error during KW82 chatter drain (0x%08lX)", st);
            return -1;
        }
        if (numMsgs > 0) {
            if (rxMsg.RxStatus & (TX_MSG_TYPE | RX_BREAK | TX_INDICATION)) continue;
            if ((rxMsg.RxStatus & START_OF_MESSAGE) && rxMsg.DataSize == 0) continue;
            lastRx = GetTickCount();
            if (rxMsg.DataSize > 0 && chatterLen == 0) {
                int cp = ((int)rxMsg.DataSize > (int)sizeof(chatterBuf)) ? (int)sizeof(chatterBuf) : (int)rxMsg.DataSize;
                memcpy(chatterBuf, rxMsg.Data, cp);
                chatterLen = cp;
            }
        } else if (chatterLen > 0 && (GetTickCount() - lastRx) >= 60) {
            break;
        }
    }
    pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

    if (chatterLen > 0) {
        bytesToHexSpaced(chatterBuf, chatterLen, outBannerHex, bannerHexMax);
    }

    s_kwpSessionOpen = 1;
    s_activeKlineMode = KLINE_MODE_KW82;
    s_activeKwpTarget = ecuAddr;
    s_lastKwpActivityTick = GetTickCount();
    return 0;
}

static int overlapsVssRange(unsigned int addr, unsigned int span) {
    if (span == 0 || span > 0xFFFFU) return 1;
    unsigned int end = (addr + span - 1U) & 0xFFFFU;
    return (addr <= end) ? (addr <= 0x003BU && end >= 0x0036U) : (addr <= 0x003BU || end >= 0x0036U);
}

static int isAllowedKwpCommand(unsigned char target, const unsigned char *p, int len) {
    // Zero-Trust ISO 14230-3 whitelist: reads, session, clear DTC + allowed actuators/settings/routines.
    // Hard-blocked: `target == 0`, `$3D`, `$34`/`$35`/`$36`/`$37`,
    // `$10` outside ESP 9-5 SAS MY05-10 (`target == 0x28`: `10 83`), and `$11` outside ACC calibration (`target == 0x98`: `11 01 01 00`).
    if (target == 0 || !p || len < 1) return 0;
    unsigned char sid = p[0];
    switch (sid) {
        case 0x10: // StartDiagnosticSession — strictly restricted to ESP 9-5 SAS MY05-10 (`target == 0x28`: `10 83`)
            return (target == 0x28 && len == 2 && p[1] == 0x83);
        case 0x11: // ECUReset — strictly restricted to ACC 9600/9400 calibration (`target == 0x98`: `11 01 01 00`)
            return (target == 0x98 && len == 4 && p[1] == 0x01 && p[2] == 0x01 && p[3] == 0x00);
        case 0x14: // ClearDiagnosticInformation
            return (len == 1 || len == 3);
        case 0x81: // StartCommunication
        case 0x82: // StopCommunication
        case 0x3E: // TesterPresent
        case 0x1A: // ReadEcuIdentification
        case 0x21: // ReadDataByLocalIdentifier
        case 0x18: // ReadDiagnosticTroubleCodesByStatus
        case 0x2A: // ReadDataByCommonIdentifier
        case 0x13: // ReadDiagnosticTroubleCodes
        case 0x22: // ReadDataByIdentifier
            return (len <= 16);
        case 0x12: // ReadFreezeFrameData
            return (len >= 2 && len <= 4);
        case 0x23: // ReadMemoryByAddress (DICE/SID)
            return (len == 5);
        case 0x27: // SecurityAccess
            return (len >= 2 && len <= 8);
        case 0x30: // InputOutputControlByLocalIdentifier (up to 62 B on SID 0x65)
            return (len >= 2 && len <= 64);
        case 0x31: // StartRoutineByLocalIdentifier (16 B max, or 22 B `31 FB` ESP 9-5 SAS MY05-10 on `0x28`)
            return ((len >= 2 && len <= 16) || (target == 0x28 && len == 22 && p[1] == 0xFB));
        case 0x33: // RequestRoutineResultsByLocalIdentifier
            return (len >= 2 && len <= 4);
        case 0x3B: // WriteDataByLocalIdentifier (120 B max, or 153 B `3B 05` ESP 9-5 stub on `0x28`)
            return ((len >= 3 && len <= 120) || (target == 0x28 && len == 153 && p[1] == 0x05));
        default:
            return 0;
    }
}

static int isAllowedKw82Command(unsigned char target, const unsigned char *p, int len) {
    // Zero-Trust KW82 whitelist:
    // HARD BLOCK `target == 0` and Airbag SRS (`0x58` OTP 900/9000 AND `0x64` AB7 9-5/9-3 OG) for `0xBA`/`0xBC`.
    // HARD BLOCK ATA VSS EEPROM overlap (`0x45`, range `0x0036..0x003B`) on `0x21`/`0xBA`,
    // and restrict `0xBC` on `0x45` to the 3 validated constants (`BC 00/02 00/02 00 00`).
    if (target == 0 || !p || len < 1 || len > 120) return 0;
    switch (p[0]) {
        case 0x10: // Read Identification / Values (`02 10 00 12`)
        case 0x11: // Read DTCs / Values (`02 11 00 13`)
        case 0x12: // Read DTCs SRS 900/9000 (`02 12 00 14`)
        case 0xB0: // Read Extra Info SRS 900/9000 (`02 B0 00 B2`)
        case 0xB1: // Clear DTCs (`02 B1 00 B3`)
        case 0xB2: // End Session (`02 B2 00 B4`)
            return (len == 1) || (len == 2 && p[1] == 0x00);
        case 0x21: // Read Memory (EDU 3 / ACC 3 — blocks VSS overlap 0x0036..0x003B on ATA 0x45)
            if (len != 4) return 0;
            if (target == 0x45) {
                unsigned int addr = ((unsigned int)p[2] << 8) | (unsigned int)p[3];
                if (p[1] == 0 || overlapsVssRange(addr, (unsigned int)p[1])) return 0;
            }
            return 1;
        case 0xBB: // Actuators (`06 BB ...`)
            return (len >= 2 && len <= 16);
        case 0xBA: // Settings / Calibration / ABS 5.3 stub (`0x58`/`0x64` Airbag blocked)
            if (target == 0x58 || target == 0x64) return 0;
            if (target == 0x45) {
                if (len < 4) return 0;
                unsigned int addr = ((unsigned int)p[2] << 8) | (unsigned int)p[3];
                unsigned int dataLen = (unsigned int)(len - 4);
                unsigned int effLen = (dataLen > (unsigned int)p[1]) ? dataLen : (unsigned int)p[1];
                if (p[1] == 0 || overlapsVssRange(addr, effLen)) return 0;
            }
            return (len >= 2 && len <= 120);
        case 0xBC: // Non-Airbag calibration / reset only (`0x58` SRS OTP & `0x64` SRS AB7 permanently blocked)
            if (target == 0x58 || target == 0x64) return 0;
            if (target == 0x45) {
                // Only the 3 validated ATA commands: `BC 00 00 00 00`, `BC 02 00 00 00`, `BC 02 02 00 00`
                if (len != 5 || p[3] != 0x00 || p[4] != 0x00) return 0;
                if (p[1] == 0x00 && p[2] == 0x00) return 1;
                if (p[1] == 0x02 && (p[2] == 0x00 || p[2] == 0x02)) return 1;
                return 0;
            }
            return (len >= 2 && len <= 16);
        default:
            return 0;
    }
}

static int isAllowedT5Command(unsigned char target, const unsigned char *p, int len) {
    // Zero-Trust ISAT-2 / Trionic 5 / ICE / SRS 94 / TSAS whitelist:
    // strict 3F E1 whitelist (blocks `70/71` VSS/Immo & any unaudited sub-ID);
    // blocks `"SAST"`, `3F 71`, `3F 2E`, `3F 34`, `3F F2..F4` and `3F 31` on TSAS `0xA0`.
    if (target == 0 || !p || len < 1) return 0;
    if (len == 1) {
        return (p[0] == 0x41 || p[0] == 0x42 || (target == 0x10 && p[0] == 0x06));
    }
    if (len < 2 || len > 15 || p[0] != 0x3F) return 0;
    switch (p[1]) {
        case 0xEF: // Ident/Live ICE/TSAS (`3F EF`) or T5 (`3F EF <sub>`)
        case 0xF0: // Ident/Live ICE/TSAS (`3F F0`)
            return (len == 2 || len == 3);
        case 0xE0: // Read DTC count & slots (`3F E0 <00..05>`)
        case 0xEA: // Read Live Data A
        case 0xEB: // Read Live Data B
        case 0xEC: // Read Live Data C
        case 0xED: // Read Live Data D
        case 0xEE: // Read Live Data E / SRS 94 Info (`3F EE 01/02`)
            return (len == 3);
        case 0xE1: // Strict whitelist Ident/Live & DTC slot detail (`70/71` VSS/Immo strictly blocked)
            if (len == 3) {
                unsigned char sub = p[2];
                return ((sub >= 0x01 && sub <= 0x05) ||
                        sub == 0x10 || sub == 0x11 ||
                        sub == 0x20 || sub == 0x21 ||
                        (sub >= 0x40 && sub <= 0x45) ||
                        sub == 0x50 || sub == 0x51);
            }
            if (len == 4) {
                return (p[2] >= 0x01 && p[2] <= 0x05 && p[3] == 0x01);
            }
            return 0;
        case 0xE9: // Stop Comm (`3F E9 FF`)
            return (len == 3 && p[2] == 0xFF);
        case 0x20: // Clear DTCs (`3F 20 00`)
            return (len == 3 && p[2] == 0x00);
        case 0x30: // Actuators Trionic 5 (`3F 30 <id>`)
            return (target == 0x10 && len == 3);
        case 0x31: // Idle RPM Offset Trionic 5 (`3F 31 45 <00..0A>` only)
            return (target == 0x10 && len == 4 && p[2] == 0x45 && p[3] <= 0x0A);
        case 0x2D: // Non-secret actuators ICE (`0x40`) / TSAS (`0xA0`)
            return ((target == 0x40 && len == 3) ||
                    (target == 0xA0 && (len == 3 || len == 4 || len == 6)));
        default:
            return 0;
    }
}

static int isAllowedIso9141Command(unsigned char target, const unsigned char *p, int len) {
    // Strict SAE J1979 Modes 01..04 whitelist (Motronic 2.10 / GST OBDII)
    if (target == 0 || !p || len < 1 || len > 7) return 0;
    return (p[0] >= 0x01 && p[0] <= 0x04);
}

static int isAllowedKw71Command(unsigned char target, const unsigned char *p, int len) {
    // Zero-Trust Bosch KW71 whitelist (Motronic 4.1 & 5.2 V6 OBDII):
    // allows `0x04` (actuators) and strictly the 2 `M4.1` `0x02` constants (6 B) + 2 `M5.2` `0x3F` constants (5 B).
    // Any other `0x02` RAM write or `0x3F` adaptation remains strictly blocked.
    if (target == 0 || !p || len < 1 || len > 6) return 0;
    switch (p[0]) {
        case 0x00: // Read Identification
        case 0x05: // Clear DTCs
        case 0x06: // Stop Communication
        case 0x07: // Read DTCs (multi-block 0xFC)
        case 0x09: // ACK / Keepalive
            return (len == 1);
        case 0x08: // Read ADC channel (`08 <ch>`)
        case 0x04: // Actuator test (`04 <actId>`)
            return (len == 2);
        case 0x01: // Read RAM (`01 <len> <hi> <lo>`)
            return (len == 4 && p[1] >= 1 && p[1] <= 32);
        case 0x02: // Only the 2 M4.1 EVAP/SAI diagnostic constants (`02 53 01 02 FF 02|03`)
            return (len == 6 && p[1] == 0x53 && p[2] == 0x01 && p[3] == 0x02 && p[4] == 0xFF &&
                    (p[5] == 0x02 || p[5] == 0x03));
        case 0x3F: // Only the 2 M5.2 EVAP/SAI diagnostic constants (`3F 01 64 20 65` | `3F 02 64 20 64`)
            return (len == 5 &&
                    ((p[1] == 0x01 && p[2] == 0x64 && p[3] == 0x20 && p[4] == 0x65) ||
                     (p[1] == 0x02 && p[2] == 0x64 && p[3] == 0x20 && p[4] == 0x64)));
        default:
            return 0;
    }
}

void runKwpInit(SOCKET client_sock, const char *json) {
    char modeStr[16] = "KWP";
    char initMode[32] = "fast_or_direct";
    jsonExtractString(json, "mode", modeStr, sizeof(modeStr));
    jsonExtractString(json, "initMode", initMode, sizeof(initMode));

    int wantMode = parseKlineMode(modeStr, KLINE_MODE_KWP);
    unsigned char defaultTarget = (wantMode == KLINE_MODE_KW82) ? 0x64
                                : (wantMode == KLINE_MODE_T5 || wantMode == KLINE_MODE_KW71) ? 0x10
                                : (wantMode == KLINE_MODE_ISO9141) ? 0x13
                                : 0x41;
    unsigned char target = jsonExtractTargetByte(json, defaultTarget);
    if (target == 0x00) {
        ws_log(client_sock, "error", "Blocked K-Line init with invalid target 0x00");
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"INVALID_TARGET\",\"msg\":\"Target ECU address 0x00 is forbidden\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }
    int defaultPin = (wantMode == KLINE_MODE_KW82 && target == 0x64) ? 8
                   : (wantMode == KLINE_MODE_T5 && (target == 0x40 || target == 0x58 || target == 0xA0)) ? 8
                   : 7;
    int pin = jsonExtractInt(json, "pin", defaultPin);
    if (wantMode == KLINE_MODE_ISO9141 || wantMode == KLINE_MODE_KW71) {
        pin = 7;
    }
    int manualPinSwitch = jsonExtractBool(json, "manualPinSwitch", 0);
    int reqBaudInt = jsonExtractInt(json, "baud", 0);
    unsigned long requestedBaud = (reqBaudInt == 4853 || reqBaudInt == 8192 || reqBaudInt == 9600 || reqBaudInt == 10400)
        ? (unsigned long)reqBaudInt
        : 0UL;

    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    isExecutingQuery = 1;

    char kwHex[32] = "";
    char bannerHex[512] = "";
    char errCode[64] = "";
    char errMsg[160] = "";

    int rc = performKlineInitSequence(
        wantMode,
        target,
        pin,
        requestedBaud,
        initMode,
        manualPinSwitch,
        kwHex,
        sizeof(kwHex),
        bannerHex,
        sizeof(bannerHex),
        errCode,
        errMsg,
        client_sock
    );

    isExecutingQuery = 0;

    if (rc == 0) {
        char resp[1024];
        snprintf(
            resp,
            sizeof(resp),
            "{\"type\":\"KWP_INIT_OK\",\"status\":\"ok\",\"mode\":\"%s\",\"target\":\"%02X\",\"pin\":%d,\"kwHex\":\"%s\",\"bannerHex\":\"%s\"}",
            klineModeName(wantMode),
            target,
            pin,
            kwHex,
            bannerHex
        );
        ws_send_text(client_sock, resp);
    } else {
        ws_log(client_sock, "warning", "%s (%s)", errMsg, errCode);
        char errJson[320];
        snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"%s\",\"msg\":\"%s\"}", errCode, errMsg);
        ws_send_text(client_sock, errJson);
    }

    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}

void runKwpQuery(SOCKET client_sock, const char *json) {
    char modeStr[16] = "";
    char payloadHex[1024] = "";
    char initMode[32] = "fast_or_direct";
    jsonExtractString(json, "mode", modeStr, sizeof(modeStr));
    jsonExtractString(json, "payload", payloadHex, sizeof(payloadHex));
    jsonExtractString(json, "initMode", initMode, sizeof(initMode));

    int wantMode = parseKlineMode(modeStr, s_activeKlineMode);
    unsigned char defaultTarget = s_activeKwpTarget
        ? s_activeKwpTarget
        : ((wantMode == KLINE_MODE_KW82) ? 0x64
            : (wantMode == KLINE_MODE_T5 || wantMode == KLINE_MODE_KW71) ? 0x10
            : (wantMode == KLINE_MODE_ISO9141) ? 0x13
            : 0x41);
    unsigned char target = jsonExtractTargetByte(json, defaultTarget);
    int defaultPin = s_activeKwpPin
        ? s_activeKwpPin
        : ((wantMode == KLINE_MODE_KW82 && target == 0x64) ? 8
            : (wantMode == KLINE_MODE_T5 && (target == 0x40 || target == 0x58 || target == 0xA0)) ? 8
            : 7);
    int pin = jsonExtractInt(json, "pin", defaultPin);
    if (wantMode == KLINE_MODE_ISO9141 || wantMode == KLINE_MODE_KW71) {
        pin = 7;
    }
    int manualPinSwitch = jsonExtractBool(json, "manualPinSwitch", s_manualPinSwitch);
    int timeoutMs = jsonExtractInt(json, "timeoutMs", jsonExtractInt(json, "timeout", 1200));
    if (timeoutMs < 100) timeoutMs = 100;
    if (timeoutMs > 10000) timeoutMs = 10000;
    int reqBaudInt = jsonExtractInt(json, "baud", 0);
    unsigned long requestedBaud = (reqBaudInt == 4853 || reqBaudInt == 8192 || reqBaudInt == 9600 || reqBaudInt == 10400)
        ? (unsigned long)reqBaudInt
        : 0UL;

    unsigned char payload[256];
    int payloadLen = hex_to_bytes(payloadHex, payload, sizeof(payload));

    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    isExecutingQuery = 1;

    if (target == 0) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Blocked K-Line command with invalid target 0x00");
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"INVALID_TARGET\",\"msg\":\"Target ECU address 0x00 is forbidden\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (payloadLen <= 0) {
        isExecutingQuery = 0;
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"INVALID_PAYLOAD\",\"msg\":\"Empty K-Line payload\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    // Strict hardware Zero-Trust guards per protocol + target ECU address
    if (wantMode == KLINE_MODE_KWP && !isAllowedKwpCommand(target, payload, payloadLen)) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Blocked non-whitelisted KWP command 0x%02X (target=0x%02X, len=%d)", payload[0], target, payloadLen);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"FORBIDDEN_SID\",\"msg\":\"Command not in KWP2000 whitelist\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_KW82 && !isAllowedKw82Command(target, payload, payloadLen)) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Blocked forbidden KW82 command 0x%02X (target=0x%02X, len=%d)", payload[0], target, payloadLen);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"FORBIDDEN_KW82_CMD\",\"msg\":\"Command blocked by KW82 safety whitelist\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_T5 && !isAllowedT5Command(target, payload, payloadLen)) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Blocked forbidden Trionic 5 command 0x%02X 0x%02X (target=0x%02X)", payload[0], payloadLen > 1 ? payload[1] : 0, target);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"FORBIDDEN_T5_CMD\",\"msg\":\"Command blocked by ISAT-2/T5 safety whitelist\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_ISO9141 && !isAllowedIso9141Command(target, payload, payloadLen)) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Blocked forbidden ISO9141 mode 0x%02X", payload[0]);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"FORBIDDEN_ISO9141_CMD\",\"msg\":\"Only SAE J1979 Modes 01..04 are allowed\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_KW71 && !isAllowedKw71Command(target, payload, payloadLen)) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Blocked forbidden KW71 command 0x%02X (len=%d)", payload[0], payloadLen);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"FORBIDDEN_KW71_CMD\",\"msg\":\"Command blocked by Bosch KW71 safety whitelist\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    // Auto-init or switch (mode, target, pin, manualPinSwitch, baud) with clean prior teardown
    unsigned long desiredBaud = 10400UL;
    if (wantMode == KLINE_MODE_KW82) {
        if (s_kwpSessionOpen && s_activeKlineMode == KLINE_MODE_KW82 &&
            s_activeKwpTarget == target && s_activeKwpPin == pin &&
            (activeBaud == 8192UL || activeBaud == 9600UL) &&
            (requestedBaud == 0UL || target == 0x2D || requestedBaud == activeBaud)) {
            desiredBaud = activeBaud;
        } else if (requestedBaud == 8192UL || requestedBaud == 9600UL) {
            desiredBaud = requestedBaud;
        } else {
            desiredBaud = (target == 0x64 || target == 0x2D) ? 8192UL : 9600UL;
        }
    } else if (wantMode == KLINE_MODE_T5) {
        if (s_kwpSessionOpen && s_activeKlineMode == KLINE_MODE_T5 &&
            s_activeKwpTarget == target && s_activeKwpPin == pin &&
            (activeBaud == 4853UL || activeBaud == 9600UL || activeBaud == 10400UL) &&
            (requestedBaud == 0UL ||
             (target == 0x10 &&
              (requestedBaud == 9600UL || requestedBaud == 10400UL) &&
              (activeBaud == 9600UL || activeBaud == 10400UL)) ||
             requestedBaud == activeBaud)) {
            // Preserve activeBaud after 10400 <-> 9600 fallback without triggering an infinite re-init loop
            desiredBaud = activeBaud;
        } else if (requestedBaud == 4853UL || requestedBaud == 9600UL || requestedBaud == 10400UL) {
            desiredBaud = requestedBaud;
        } else {
            desiredBaud = resolveDefaultT5Baud(target);
        }
    } else if (wantMode == KLINE_MODE_KW71) {
        desiredBaud = 9600UL;
    }
    int needInit =
        !isConnectedToChannel ||
        !channelId ||
        !s_kwpSessionOpen ||
        (s_activeKlineMode != wantMode) ||
        (s_activeKwpPin != pin) ||
        (s_manualPinSwitch != (manualPinSwitch ? 1 : 0)) ||
        (activeBaud != desiredBaud) ||
        (s_activeKwpTarget != target);

    if (needInit) {
        char kwHex[32] = "";
        char bannerHex[512] = "";
        char errCode[64] = "";
        char errMsg[160] = "";
        int initRc = performKlineInitSequence(
            wantMode,
            target,
            pin,
            requestedBaud,
            initMode,
            manualPinSwitch,
            kwHex,
            sizeof(kwHex),
            bannerHex,
            sizeof(bannerHex),
            errCode,
            errMsg,
            client_sock
        );
        if (initRc != 0) {
            isExecutingQuery = 0;
            char errJson[320];
            snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"%s\",\"msg\":\"%s\"}", errCode, errMsg);
            ws_send_text(client_sock, errJson);
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }
    }

    if (wantMode == KLINE_MODE_KWP) {
        enforceKwpP3Min();
        drainRxQueue();
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

        PASSTHRU_MSG txMsg;
        buildKwpTxFrame(target, payload, payloadLen, 0, &txMsg);
        unsigned long kwpWriteMs = (unsigned long)timeoutMs;
        unsigned long minWriteMs = txMsg.DataSize * 8UL + 500UL;
        if (kwpWriteMs < minWriteMs) kwpWriteMs = minWriteMs;
        unsigned long wNum = 1;
        long wSt = pPassThruWriteMsgs(channelId, &txMsg, &wNum, kwpWriteMs);
        s_lastKwpActivityTick = GetTickCount();

        if (wSt != 0) {
            s_kwpSessionOpen = 0;
            if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
            }
            isExecutingQuery = 0;
            char errJson[256];
            snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"KWP_WRITE_FAILED\",\"msg\":\"PassThruWriteMsgs failed (0x%08lX)\"}", wSt);
            ws_send_text(client_sock, errJson);
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        unsigned char rxSvc[512];
        unsigned char rxRaw[512];
        int rxRawLen = 0;
        int rxSvcLen = readKwpServiceResponse(client_sock, target, payload[0], timeoutMs, rxSvc, sizeof(rxSvc), rxRaw, &rxRawLen);
        isExecutingQuery = 0;

        if (rxSvcLen > 0) {
            char dataHex[2048];
            char rawHex[2048];
            bytesToHexSpaced(rxSvc, rxSvcLen, dataHex, sizeof(dataHex));
            bytesToHexSpaced(rxRaw, rxRawLen, rawHex, sizeof(rawHex));

            char respJson[4608];
            snprintf(
                respJson,
                sizeof(respJson),
                "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"%s\",\"raw\":\"%s\"}",
                target,
                dataHex,
                rawHex
            );
            ws_send_text(client_sock, respJson);
        } else if (rxSvcLen == -2) {
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KWP_ABORTED\",\"msg\":\"Operation aborted\"}");
        } else {
            s_kwpSessionOpen = 0;
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KWP_TIMEOUT\",\"msg\":\"NO DATA\"}");
        }
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_T5) {
        // Raw 1-byte Trionic 5.5 keepalive (`0x06`, during activation window):
        // sent without `70 10 F1` header or `5x F1 10` RX wait, keeps `s_kwpSessionOpen = 1` and pauses `3F E0 00`.
        if (target == 0x10 && payloadLen == 1 && payload[0] == 0x06) {
            enforceKwpP3Min();
            PASSTHRU_MSG txRaw;
            memset(&txRaw, 0, sizeof(txRaw));
            txRaw.ProtocolID = activeProtocol;
            txRaw.TxFlags = 0;
            txRaw.DataSize = 1;
            txRaw.Data[0] = 0x06;
            unsigned long wNum = 1;
            long wSt = pPassThruWriteMsgs(channelId, &txRaw, &wNum, (unsigned long)timeoutMs);
            s_lastKwpActivityTick = GetTickCount();
            isExecutingQuery = 0;
            if (wSt != 0) {
                s_kwpSessionOpen = 0;
                s_t5Raw06ActiveUntilTick = 0;
                if (isHwDisconnectError(wSt)) {
                    closeActiveChannelCleanly();
                }
                char errJson[256];
                snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"T5_WRITE_FAILED\",\"msg\":\"T5 keepalive 0x06 write failed (0x%08lX)\"}", wSt);
                ws_send_text(client_sock, errJson);
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                return;
            }
            s_kwpSessionOpen = 1;
            s_t5Raw06ActiveUntilTick = s_lastKwpActivityTick + 12000UL;
            ws_send_text(client_sock, "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"10\",\"data\":\"06\",\"raw\":\"06\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        s_t5Raw06ActiveUntilTick = 0;
        enforceKwpP3Min();
        drainRxQueue();
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

        PASSTHRU_MSG txMsg;
        buildT5TxFrame(target, payload, payloadLen, &txMsg);
        unsigned long wNum = 1;
        long wSt = pPassThruWriteMsgs(channelId, &txMsg, &wNum, (unsigned long)timeoutMs);
        s_lastKwpActivityTick = GetTickCount();

        if (wSt != 0) {
            s_kwpSessionOpen = 0;
            if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
            }
            isExecutingQuery = 0;
            char errJson[256];
            snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"T5_WRITE_FAILED\",\"msg\":\"T5 PassThruWriteMsgs failed (0x%08lX)\"}", wSt);
            ws_send_text(client_sock, errJson);
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        unsigned char rxSvc[128];
        unsigned char rxRaw[256];
        int rxRawLen = 0;
        int rxSvcLen = readT5ServiceResponse(client_sock, target, payload, payloadLen, timeoutMs, rxSvc, sizeof(rxSvc), rxRaw, &rxRawLen);
        isExecutingQuery = 0;

        if (rxSvcLen > 0) {
            char dataHex[512];
            char rawHex[1024];
            bytesToHexSpaced(rxSvc, rxSvcLen, dataHex, sizeof(dataHex));
            bytesToHexSpaced(rxRaw, rxRawLen, rawHex, sizeof(rawHex));

            char respJson[2048];
            snprintf(
                respJson,
                sizeof(respJson),
                "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"%s\",\"raw\":\"%s\"}",
                target,
                dataHex,
                rawHex
            );
            ws_send_text(client_sock, respJson);
        } else if (rxSvcLen == -2) {
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"T5_ABORTED\",\"msg\":\"Operation aborted\"}");
        } else {
            s_kwpSessionOpen = 0;
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"T5_TIMEOUT\",\"msg\":\"NO DATA\"}");
        }
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_ISO9141) {
        enforceKwpP3Min();
        drainRxQueue();
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

        PASSTHRU_MSG txMsg;
        int txLen = buildIso9141TxFrame(payload, payloadLen, &txMsg);
        unsigned long wNum = 1;
        long wSt = pPassThruWriteMsgs(channelId, &txMsg, &wNum, (unsigned long)timeoutMs);
        s_lastKwpActivityTick = GetTickCount();

        if (wSt != 0) {
            s_kwpSessionOpen = 0;
            if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
            }
            isExecutingQuery = 0;
            char errJson[256];
            snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"ISO9141_WRITE_FAILED\",\"msg\":\"ISO9141 write failed (0x%08lX)\"}", wSt);
            ws_send_text(client_sock, errJson);
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        unsigned char rxSvc[256];
        unsigned char rxRaw[512];
        int rxRawLen = 0;
        int rxSvcLen = readIso9141ServiceResponse(
            client_sock, txMsg.Data, txLen, payload[0], timeoutMs,
            rxSvc, sizeof(rxSvc), rxRaw, sizeof(rxRaw), &rxRawLen
        );
        isExecutingQuery = 0;

        if (rxSvcLen > 0) {
            char dataHex[1024];
            char rawHex[2048];
            bytesToHexSpaced(rxSvc, rxSvcLen, dataHex, sizeof(dataHex));
            bytesToHexSpaced(rxRaw, rxRawLen, rawHex, sizeof(rawHex));

            char respJson[4096];
            snprintf(
                respJson,
                sizeof(respJson),
                "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"%s\",\"raw\":\"%s\"}",
                target,
                dataHex,
                rawHex
            );
            ws_send_text(client_sock, respJson);
        } else if (rxSvcLen == -2) {
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"ISO9141_ABORTED\",\"msg\":\"Operation aborted\"}");
        } else {
            s_kwpSessionOpen = 0;
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"ISO9141_TIMEOUT\",\"msg\":\"NO DATA\"}");
        }
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (wantMode == KLINE_MODE_KW71) {
        unsigned char cmd = payload[0];

        if (cmd == 0x00) {
            // Read Identification: return the 0xF6 ASCII buffer captured at init (or re-read if empty)
            int kw71Aborted = 0;
            if (s_kw71IdentHex[0] == '\0') {
                int sendRc = kw71SendBlock(client_sock, 0x00, NULL, 0, timeoutMs);
                if (sendRc == -2) {
                    kw71Aborted = 1;
                } else if (sendRc == 0) {
                    int colRc = kw71CollectIdentBlocks(client_sock, s_kw71IdentHex, sizeof(s_kw71IdentHex));
                    if (colRc == -2) {
                        kw71Aborted = 1;
                    }
                }
            }
            isExecutingQuery = 0;
            if (kw71Aborted) {
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW71_ABORTED\",\"msg\":\"Operation aborted\"}");
            } else if (s_kw71IdentHex[0] != '\0') {
                char respJson[2560];
                snprintf(
                    respJson,
                    sizeof(respJson),
                    "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"F6 %s\",\"raw\":\"%s\"}",
                    target,
                    s_kw71IdentHex,
                    s_kw71IdentHex
                );
                ws_send_text(client_sock, respJson);
            } else {
                s_kwpSessionOpen = 0;
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW71_NO_IDENT\",\"msg\":\"NO DATA\"}");
            }
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        if (cmd == 0x06) {
            // Stop Communication KW71
            kw71SendBlock(client_sock, 0x06, NULL, 0, 200);
            s_kwpSessionOpen = 0;
            kw71ResetRxBuffer();
            s_kw71BlockCounter = 1;
            isExecutingQuery = 0;
            char respJson[256];
            snprintf(respJson, sizeof(respJson), "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"06\",\"raw\":\"06\"}", target);
            ws_send_text(client_sock, respJson);
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        if (cmd == 0x07) {
            // Read DTCs KW71: multi-block `0xFC` loop ACKed with `[03 <BLK> 09 03]` until ACK `0x09`
            int kw71StartRc = kw71SendBlock(client_sock, 0x07, NULL, 0, timeoutMs);
            if (kw71StartRc != 0) {
                s_kwpSessionOpen = 0;
                isExecutingQuery = 0;
                ws_send_text(client_sock, (kw71StartRc == -2)
                    ? "{\"type\":\"ERROR\",\"code\":\"KW71_ABORTED\",\"msg\":\"Operation aborted\"}"
                    : "{\"type\":\"ERROR\",\"code\":\"KW71_WRITE_FAILED\",\"msg\":\"KW71 Read DTC write failed\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                return;
            }
            unsigned char dtcAccum[384];
            int dtcLen = 0;
            int gotEnd = 0;
            int kw71Aborted = 0;
            for (int iter = 0; iter < 32; iter++) {
                if (checkWebSocketAbort(client_sock)) {
                    kw71Aborted = 1;
                    break;
                }
                unsigned char rxBlk[128];
                int rxLen = kw71RecvBlock(client_sock, rxBlk, sizeof(rxBlk), timeoutMs);
                if (rxLen == -2) {
                    kw71Aborted = 1;
                    break;
                }
                if (rxLen < 4) {
                    break;
                }
                if (rxBlk[2] == 0x09) {
                    gotEnd = 1;
                    break;
                }
                if (rxBlk[2] == 0xFC && rxLen >= 9) {
                    int dataLen = rxLen - 4;
                    int space = (int)sizeof(dtcAccum) - dtcLen;
                    int cp = (dataLen > space) ? space : dataLen;
                    if (cp > 0) {
                        memcpy(&dtcAccum[dtcLen], &rxBlk[3], cp);
                        dtcLen += cp;
                    }
                }
                int ackRc = kw71SendBlock(client_sock, 0x09, NULL, 0, 250);
                if (ackRc == -2) {
                    kw71Aborted = 1;
                    break;
                }
                if (ackRc != 0) {
                    break;
                }
            }
            isExecutingQuery = 0;
            if (kw71Aborted) {
                s_kwpSessionOpen = 0;
                kw71ResetRxBuffer();
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW71_ABORTED\",\"msg\":\"Operation aborted\"}");
            } else if (!gotEnd) {
                s_kwpSessionOpen = 0;
                kw71ResetRxBuffer();
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW71_TIMEOUT\",\"msg\":\"NO DATA\"}");
            } else if (dtcLen > 0) {
                char dataHex[1400];
                bytesToHexSpaced(dtcAccum, dtcLen, dataHex, sizeof(dataHex));
                char respJson[3200];
                snprintf(
                    respJson,
                    sizeof(respJson),
                    "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"FC %s\",\"raw\":\"FC %s\"}",
                    target,
                    dataHex,
                    dataHex
                );
                ws_send_text(client_sock, respJson);
            } else {
                char respJson[256];
                snprintf(respJson, sizeof(respJson), "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"09\",\"raw\":\"09\"}", target);
                ws_send_text(client_sock, respJson);
            }
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        // Single-block commands (`0x01` Read RAM, `0x08` Read ADC, `0x05` Clear DTC, `0x09` ACK)
        int kw71SingleRc = kw71SendBlock(client_sock, cmd, (payloadLen > 1) ? &payload[1] : NULL, payloadLen - 1, timeoutMs);
        if (kw71SingleRc != 0) {
            s_kwpSessionOpen = 0;
            isExecutingQuery = 0;
            ws_send_text(client_sock, (kw71SingleRc == -2)
                ? "{\"type\":\"ERROR\",\"code\":\"KW71_ABORTED\",\"msg\":\"Operation aborted\"}"
                : "{\"type\":\"ERROR\",\"code\":\"KW71_WRITE_FAILED\",\"msg\":\"KW71 write failed\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }

        unsigned char rxBlk[128];
        int rxLen = kw71RecvBlock(client_sock, rxBlk, sizeof(rxBlk), timeoutMs);
        isExecutingQuery = 0;
        if (rxLen >= 4) {
            // `data` exposes `[CMD, payload...]` (rxBlk[2 .. rxLen-2]) and `raw` exposes the full block `[LEN, BLK, CMD, ..., 03]`
            char dataHex[512];
            char rawHex[512];
            bytesToHexSpaced(&rxBlk[2], rxLen - 3, dataHex, sizeof(dataHex));
            bytesToHexSpaced(rxBlk, rxLen, rawHex, sizeof(rawHex));
            char respJson[1400];
            snprintf(
                respJson,
                sizeof(respJson),
                "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"%s\",\"raw\":\"%s\"}",
                target,
                dataHex,
                rawHex
            );
            ws_send_text(client_sock, respJson);
        } else if (rxLen == -2) {
            s_kwpSessionOpen = 0;
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW71_ABORTED\",\"msg\":\"Operation aborted\"}");
        } else {
            s_kwpSessionOpen = 0;
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW71_TIMEOUT\",\"msg\":\"NO DATA\"}");
        }
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    // Saab/GM KW82 mode (`[LEN, CMD..., SUM16_HI, SUM16_LO]`, `total = LEN + 2`)
    drainRxQueue();
    pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

    int isShortKw82ReadCmd = (payload[0] == 0x10 || payload[0] == 0x11 || payload[0] == 0x12 ||
                              payload[0] == 0xB0 || payload[0] == 0xB1 || payload[0] == 0xB2);
    int cmdLen = (isShortKw82ReadCmd && payloadLen == 2 && payload[1] == 0x00) ? 1 : payloadLen;
    PASSTHRU_MSG kwTx;
    memset(&kwTx, 0, sizeof(kwTx));
    kwTx.ProtocolID = activeProtocol;
    kwTx.TxFlags = 0;
    kwTx.Data[0] = (unsigned char)(1 + cmdLen);
    memcpy(&kwTx.Data[1], payload, cmdLen);
    unsigned short txSum16 = computeSum16(kwTx.Data, 1 + cmdLen);
    kwTx.Data[1 + cmdLen] = (unsigned char)((txSum16 >> 8) & 0xFF);
    kwTx.Data[2 + cmdLen] = (unsigned char)(txSum16 & 0xFF);
    kwTx.DataSize = (unsigned long)(cmdLen + 3);

    unsigned long wNum = 1;
    long kwWriteSt = pPassThruWriteMsgs(channelId, &kwTx, &wNum, (unsigned long)timeoutMs);
    if (kwWriteSt != 0) {
        s_kwpSessionOpen = 0;
        if (isHwDisconnectError(kwWriteSt)) {
            closeActiveChannelCleanly();
        }
        isExecutingQuery = 0;
        char errJson[256];
        snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"code\":\"KW82_WRITE_FAILED\",\"msg\":\"KW82 write failed (0x%08lX)\"}", kwWriteSt);
        ws_send_text(client_sock, errJson);
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    unsigned char kwRxAccum[256];
    int kwRxLen = 0;
    DWORD kwStart = GetTickCount();
    DWORD kwDeadline = (DWORD)((timeoutMs > 200) ? timeoutMs : 1000);
    int extendedForSom = 0;
    int kw82Aborted = 0;

    while ((GetTickCount() - kwStart) < kwDeadline) {
        if (checkWebSocketAbort(client_sock)) {
            kw82Aborted = 1;
            break;
        }
        PASSTHRU_MSG rxMsg;
        memset(&rxMsg, 0, sizeof(rxMsg));
        unsigned long numMsgs = 1;
        long rSt = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 25);
        if (!isReadableRxStatus(rSt)) {
            closeActiveChannelCleanly();
            break;
        }
        if (numMsgs > 0) {
            if (rxMsg.RxStatus & (TX_MSG_TYPE | RX_BREAK | TX_INDICATION)) continue;
            if ((rxMsg.RxStatus & START_OF_MESSAGE) && rxMsg.DataSize == 0) {
                if (!extendedForSom) {
                    kwDeadline += 200;
                    extendedForSom = 1;
                }
                continue;
            }
            if (rxMsg.DataSize > 0) {
                int spaceLeft = (int)sizeof(kwRxAccum) - kwRxLen;
                int toCopy = ((int)rxMsg.DataSize > spaceLeft) ? spaceLeft : (int)rxMsg.DataSize;
                if (toCopy > 0) {
                    memcpy(&kwRxAccum[kwRxLen], rxMsg.Data, toCopy);
                    kwRxLen += toCopy;
                }
                // Strip stray bytes `< 2` BEFORE and AFTER TX echo removal (prevents a `0x00` from masking echo `02 10 00 12`)
                while (kwRxLen > 0 && kwRxAccum[0] < 2) {
                    if (kwRxLen > 1) {
                        memmove(kwRxAccum, &kwRxAccum[1], kwRxLen - 1);
                    }
                    kwRxLen--;
                }
                if (kwRxLen >= (int)kwTx.DataSize && memcmp(kwRxAccum, kwTx.Data, kwTx.DataSize) == 0) {
                    int rem = kwRxLen - (int)kwTx.DataSize;
                    if (rem > 0) {
                        memmove(kwRxAccum, &kwRxAccum[kwTx.DataSize], rem);
                    }
                    kwRxLen = rem;
                }
                while (kwRxLen > 0 && kwRxAccum[0] < 2) {
                    if (kwRxLen > 1) {
                        memmove(kwRxAccum, &kwRxAccum[1], kwRxLen - 1);
                    }
                    kwRxLen--;
                }
                // Complete frame once `kwRxLen >= kwRxAccum[0] + 2` (`LEN + SUM16_HI + SUM16_LO`)
                if (kwRxLen >= 4 && kwRxLen >= ((int)kwRxAccum[0] + 2)) {
                    break;
                }
            }
        }
    }

    isExecutingQuery = 0;
    s_lastKwpActivityTick = GetTickCount();

    if (kw82Aborted) {
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW82_ABORTED\",\"msg\":\"Operation aborted\"}");
    } else if (kwRxLen >= 4 && kwRxAccum[0] >= 2 && kwRxLen >= ((int)kwRxAccum[0] + 2)) {
        int frameTotal = (int)kwRxAccum[0] + 2;
        unsigned short expectedSum16 = computeSum16(kwRxAccum, frameTotal - 2);
        unsigned short gotSum16 = (unsigned short)(((unsigned short)kwRxAccum[frameTotal - 2] << 8) |
                                                   (unsigned short)kwRxAccum[frameTotal - 1]);
        if (expectedSum16 != gotSum16) {
            s_kwpSessionOpen = 0;
            ws_log(client_sock, "warning", "KW82 SUM16_BE mismatch (expected 0x%04X, got 0x%04X)", expectedSum16, gotSum16);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW82_CHECKSUM_ERR\",\"msg\":\"Invalid KW82 SUM16_BE checksum\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }
        char kwHexOut[1024];
        bytesToHexSpaced(kwRxAccum, frameTotal, kwHexOut, sizeof(kwHexOut));
        char respJson[2560];
        snprintf(
            respJson,
            sizeof(respJson),
            "{\"type\":\"KWP_RESULT\",\"status\":\"ok\",\"target\":\"%02X\",\"data\":\"%s\",\"raw\":\"%s\"}",
            target,
            kwHexOut,
            kwHexOut
        );
        ws_send_text(client_sock, respJson);
    } else {
        s_kwpSessionOpen = 0;
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"KW82_TIMEOUT\",\"msg\":\"NO DATA\"}");
    }

    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}

void sendKlineKeepalive(SOCKET client_sock) {
    (void)client_sock;
    // Decoupled from GMLAN `keepaliveEnabled` flag (never blocked by a passive 9440 -> Legacy switch)
    if (isExecutingQuery || !isConnectedToChannel || !channelId || !pPassThruWriteMsgs) {
        return;
    }
    if (!s_kwpSessionOpen || s_activeKwpTarget == 0) {
        return;
    }
    // Strict rule: NEVER send keepalive on GM KW82 (8192 bps)
    if (s_activeKlineMode == KLINE_MODE_KW82) {
        return;
    }

    DWORD now = GetTickCount();

    if (s_activeKlineMode == KLINE_MODE_KWP) {
        if (activeProtocol != ISO14230 && activeProtocol != ISO14230_PS) return;
        if ((now - s_lastKwpActivityTick) < KWP_KEEPALIVE_IDLE_MS) return;

        enforceKwpP3Min();
        unsigned char tpSid = 0x3E;
        PASSTHRU_MSG tpMsg;
        buildKwpTxFrame(s_activeKwpTarget, &tpSid, 1, 0, &tpMsg);
        unsigned long wNum = 1;
        long wSt = pPassThruWriteMsgs(channelId, &tpMsg, &wNum, 250);
        if (wSt == 0) {
            s_lastKwpActivityTick = GetTickCount();
            unsigned char dummySvc[32];
            if (readKwpServiceResponse(INVALID_SOCKET, s_activeKwpTarget, 0x3E, 400, dummySvc, sizeof(dummySvc), NULL, NULL) <= 0) {
                s_kwpSessionOpen = 0;
            }
        } else {
            s_kwpSessionOpen = 0;
            if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
            }
            s_lastKwpActivityTick = GetTickCount();
        }
        return;
    }

    if (s_activeKlineMode == KLINE_MODE_T5) {
        if (s_activeKwpTarget == 0x10 && s_t5Raw06ActiveUntilTick != 0 && (long)(s_t5Raw06ActiveUntilTick - now) > 0) {
            return; // Pause `3F E0 00` keepalive during raw actuator mode `0x06`
        }
        if ((now - s_lastKwpActivityTick) < T5_KEEPALIVE_IDLE_MS) return;

        enforceKwpP3Min();
        unsigned char t5Keep[3];
        int keepLen = 0;
        if (s_activeKwpTarget == 0x40 || s_activeKwpTarget == 0xA0) {
            // ICE (0x40) / TSAS (0xA0): short keepalive `70 <IA> F1 41 <CS>`
            t5Keep[0] = 0x41;
            keepLen = 1;
        } else {
            t5Keep[0] = 0x3F;
            t5Keep[1] = 0xE0;
            t5Keep[2] = 0x00;
            keepLen = 3;
        }
        PASSTHRU_MSG txKeep;
        buildT5TxFrame(s_activeKwpTarget, t5Keep, keepLen, &txKeep);
        unsigned long wNum = 1;
        long wSt = pPassThruWriteMsgs(channelId, &txKeep, &wNum, 250);
        if (wSt == 0) {
            s_lastKwpActivityTick = GetTickCount();
            unsigned char dummySvc[32];
            if (readT5ServiceResponse(INVALID_SOCKET, s_activeKwpTarget, t5Keep, keepLen, 400, dummySvc, sizeof(dummySvc), NULL, NULL) <= 0) {
                s_kwpSessionOpen = 0;
            }
        } else {
            s_kwpSessionOpen = 0;
            if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
            }
            s_lastKwpActivityTick = GetTickCount();
        }
        return;
    }

    if (s_activeKlineMode == KLINE_MODE_KW71) {
        // Bosch KW71 (Motronic 4.1 / 5.2): RT = 500 ms -> keepalive ACK `[03 <BLK> 09 03]` every 200 ms
        if ((now - s_lastKwpActivityTick) < KW71_KEEPALIVE_IDLE_MS) return;
        if (kw71SendBlock(INVALID_SOCKET, 0x09, NULL, 0, 180) == 0) {
            unsigned char dummyBlk[64];
            if (kw71RecvBlock(INVALID_SOCKET, dummyBlk, sizeof(dummyBlk), 220) < 4) {
                s_kwpSessionOpen = 0;
            }
        } else {
            s_kwpSessionOpen = 0;
        }
        s_lastKwpActivityTick = GetTickCount();
        return;
    }

    if (s_activeKlineMode == KLINE_MODE_ISO9141) {
        if ((now - s_lastKwpActivityTick) < ISO9141_KEEPALIVE_IDLE_MS) return;

        enforceKwpP3Min();
        unsigned char isoKeep[2] = { 0x01, (s_activeKwpTarget == 0x33) ? 0x00 : 0x01 };
        PASSTHRU_MSG txKeep;
        int txLen = buildIso9141TxFrame(isoKeep, 2, &txKeep);
        unsigned long wNum = 1;
        long wSt = pPassThruWriteMsgs(channelId, &txKeep, &wNum, 400);
        if (wSt == 0) {
            s_lastKwpActivityTick = GetTickCount();
            unsigned char dummySvc[32];
            if (readIso9141ServiceResponse(INVALID_SOCKET, txKeep.Data, txLen, 0x01, 550, dummySvc, sizeof(dummySvc), NULL, 0, NULL) <= 0) {
                s_kwpSessionOpen = 0;
            }
        } else {
            s_kwpSessionOpen = 0;
            if (isHwDisconnectError(wSt)) {
                closeActiveChannelCleanly();
            }
            s_lastKwpActivityTick = GetTickCount();
        }
    }
}

void runKwpStop(SOCKET client_sock, const char *json) {
    (void)json;
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");

    gracefulCloseKlineSession();
    // Cleanly disconnect the K-Line channel while keeping `deviceId` and the WebSocket active
    closeActiveChannelCleanly();

    ws_send_text(client_sock, "{\"type\":\"KWP_STOP_OK\",\"status\":\"ok\"}");
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}

static long probeConnectKline(
    unsigned long proto,
    unsigned long baud,
    int allowZeroFlagsFallback,
    unsigned long *outCh,
    SOCKET client_sock,
    int *reconnected
) {
    unsigned long klineFlags = ISO9141_NO_CHECKSUM | ISO9141_K_LINE_ONLY;
    long st = connectWithReconnectRetry(proto, klineFlags, baud, outCh, client_sock, reconnected);
    if (st != 0 && isFlagRejectError(st)) {
        st = connectWithReconnectRetry(proto, ISO9141_NO_CHECKSUM, baud, outCh, client_sock, reconnected);
    }
    if (st != 0 && allowZeroFlagsFallback && isFlagRejectError(st)) {
        st = connectWithReconnectRetry(proto, ISO9141_K_LINE_ONLY, baud, outCh, client_sock, reconnected);
    }
    if (st != 0 && allowZeroFlagsFallback && isFlagRejectError(st)) {
        st = connectWithReconnectRetry(proto, 0, baud, outCh, client_sock, reconnected);
    }
    return st;
}

void runProbeVciCaps(SOCKET client_sock, const char *json) {
    // Fail-closed by default: Pin 1 SW-CAN skipped unless explicit `"skipSwCan": false` (`9600`)
    int skipSwCan = json ? jsonExtractBool(json, "skipSwCan", 1) : 1;
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");

    int vciErr = ensureVciOpen(client_sock);
    if (vciErr != 0) {
        ws_send_text(client_sock, "{\"type\":\"VCI_CAPS_9600\",\"status\":\"error\",\"pin7\":false,\"pin8\":false,\"kw82Pin7\":false,\"kw82Pin8\":false,\"kline9600Pin7\":false,\"kline9600Pin8\":false,\"kline4853Pin8\":false,\"swCanPin1\":false}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (isConnectedToChannel && channelId) {
        gracefulCloseKlineSession();
        closeActiveChannelCleanly();
        Sleep(120);
    }

    int capPin7 = 0;
    int capPin8 = 0;
    int capKw82Pin7 = 0;
    int capKw82Pin8 = 0;
    int capKline9600Pin7 = 0;
    int capKline9600Pin8 = 0;
    int capKline4853Pin8 = 0;
    int capSwCanPin1 = 0;
    int aborted = 0;
    int reconnected = 0;
    unsigned long testCh = 0;

    // 1. Passive Pin 7 KWP2000 test (zero frames sent, 0x1200 isolates Pin 15 L-Line)
    if (!aborted && isConnectedToVci && probeConnectKline(ISO14230, 10400, 1, &testCh, client_sock, &reconnected) == 0) {
        capPin7 = 1;
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 2. Passive Pin 8 KWP2000 test (strictly ISO14230_PS + J1962_PINS = 0x0800)
    if (!aborted && isConnectedToVci && probeConnectKline(ISO14230_PS, 10400, 1, &testCh, client_sock, &reconnected) == 0) {
        if (routeJ1962Pin8(testCh) == 0) {
            capPin8 = 1;
        }
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 3a. Passive Pin 7 GM KW82 8192 bps test
    if (!aborted && isConnectedToVci && probeConnectKline(ISO9141, 8192, 0, &testCh, client_sock, &reconnected) == 0) {
        capKw82Pin7 = 1;
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 3b. Passive Pin 8 GM KW82 8192 bps test (strictly ISO9141_PS + J1962_PINS = 0x0800)
    if (!aborted && isConnectedToVci && probeConnectKline(ISO9141_PS, 8192, 0, &testCh, client_sock, &reconnected) == 0) {
        if (routeJ1962Pin8(testCh) == 0) {
            capKw82Pin8 = 1;
        }
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 3c. Passive Pin 7 ISO9141 9600 bps test (KW82 900/9000, KW71, T5 9600 bps)
    if (!aborted && isConnectedToVci && probeConnectKline(ISO9141, 9600, 0, &testCh, client_sock, &reconnected) == 0) {
        capKline9600Pin7 = 1;
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 3d. Passive Pin 8 ISO9141 9600 bps test (KW82/ISAT-2 900/9000 on Pin 8)
    if (!aborted && isConnectedToVci && probeConnectKline(ISO9141_PS, 9600, 0, &testCh, client_sock, &reconnected) == 0) {
        if (routeJ1962Pin8(testCh) == 0) {
            capKline9600Pin8 = 1;
        }
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 3e. Passive Pin 8 ISO9141 4853 bps test (TSAS 0xA0 900 NG)
    if (!aborted && isConnectedToVci && probeConnectKline(ISO9141_PS, 4853, 0, &testCh, client_sock, &reconnected) == 0) {
        if (routeJ1962Pin8(testCh) == 0) {
            capKline4853Pin8 = 1;
        }
        pPassThruDisconnect(testCh);
        testCh = 0;
        Sleep(50);
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    // 4. Passive Pin 1 SW-CAN 33.3 kbps test (BLOCKED when skipSwCan=true -> protects SI-BUS+ Pin 1 900 NG; no 0x8000 / 0x0001 fallback)
    if (!aborted && isConnectedToVci && !skipSwCan) {
        long swSt = connectWithReconnectRetry(SW_CAN_PS, 0, 33333, &testCh, client_sock, &reconnected);
        if (swSt == 0) {
            long pinSt = setSingleConfig(testCh, J1962_PINS, 0x0100);
            if (pinSt == 0 || (unsigned long)pinSt == ERR_NOT_SUPPORTED || (unsigned long)pinSt == ERR_INVALID_IOCTL_ID) {
                capSwCanPin1 = 1;
            }
            pPassThruDisconnect(testCh);
            testCh = 0;
            Sleep(50);
        }
    }
    if (reconnected == 2 || checkWebSocketAbort(client_sock)) aborted = 1;

    if (aborted) {
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"code\":\"PROBE_ABORTED\",\"msg\":\"VCI probe aborted\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (!isConnectedToVci) {
        ws_send_text(client_sock, "{\"type\":\"VCI_CAPS_9600\",\"status\":\"error\",\"pin7\":false,\"pin8\":false,\"kw82Pin7\":false,\"kw82Pin8\":false,\"kline9600Pin7\":false,\"kline9600Pin8\":false,\"kline4853Pin8\":false,\"swCanPin1\":false}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    char capsJson[480];
    snprintf(
        capsJson,
        sizeof(capsJson),
        "{\"type\":\"VCI_CAPS_9600\",\"status\":\"ok\",\"pin7\":%s,\"pin8\":%s,\"kw82Pin7\":%s,\"kw82Pin8\":%s,\"kline9600Pin7\":%s,\"kline9600Pin8\":%s,\"kline4853Pin8\":%s,\"swCanPin1\":%s}",
        capPin7 ? "true" : "false",
        capPin8 ? "true" : "false",
        capKw82Pin7 ? "true" : "false",
        capKw82Pin8 ? "true" : "false",
        capKline9600Pin7 ? "true" : "false",
        capKline9600Pin8 ? "true" : "false",
        capKline4853Pin8 ? "true" : "false",
        capSwCanPin1 ? "true" : "false"
    );
    ws_send_text(client_sock, capsJson);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}
