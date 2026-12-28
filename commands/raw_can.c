/**
 * J2534 PassThru WebSocket Agent (j2534-websocket-agent)
 * Bidirectional raw CAN streaming module for Tech2 WebAssembly emulator.
 *
 * Designed for Saabiste / Tech2 Wasm Virtual Lab.
 */

#include "../common.h"

int isStreamingRawCan = 0;
static unsigned long s_lastTxTimeMs = 0;
static unsigned long s_lastDiagTxMs = 0;
static unsigned long s_lastHsCanTxMs = 0;
static unsigned long s_lastSwCanTxMs = 0;

void resetRawCanState(void) {
    isStreamingRawCan = 0;
    s_lastTxTimeMs = 0;
    s_lastDiagTxMs = 0;
    s_lastHsCanTxMs = 0;
    s_lastSwCanTxMs = 0;
}

/**
 * Strict GMW3110 Saab 9-3 filter: allows only diagnostic identifiers
 * (USDT 0x640..0x65F / 0x7E8..0x7EF, UUDT 0x540..0x55F / 0x5E8..0x5EF, CIM bootloader 0x341)
 * and blocks ambient bus traffic (0x110..0x535, 0x621, 0x622, 0x627, 0x690, 0x700) at the source
 * to prevent UUDT collisions (PSG16 / CIM) and WebSocket / SJA1000 FIFO saturation.
 */
static int is_saab_diagnostic_rx_id(unsigned long rxId, int isExt) {
    if (isExt) return 1;
    if (rxId >= 0x640 && rxId <= 0x65F) return 1;
    if (rxId >= 0x540 && rxId <= 0x55F) return 1;
    if (rxId >= 0x7E8 && rxId <= 0x7EF) return 1;
    if (rxId >= 0x5E8 && rxId <= 0x5EF) return 1;
    if (rxId == 0x341) return 1;
    return 0;
}

static void installRawCanDiagFilters(void) {
    if (!isConnectedToChannel || !channelId || !pPassThruIoctl) {
        return;
    }
    pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
    unsigned long f1 = 0, f2 = 0, f3 = 0, f4 = 0, f5 = 0;
    registerPassFilter(activeProtocol, 0x000007E0, 0x00000640, &f1);
    registerPassFilter(activeProtocol, 0x000007E0, 0x00000540, &f2);
    registerPassFilter(activeProtocol, 0x000007F8, 0x000007E8, &f3);
    registerPassFilter(activeProtocol, 0x000007F8, 0x000005E8, &f4);
    registerPassFilter(activeProtocol, 0x000007FF, 0x00000341, &f5);
    currentFilterRspId = 0;
}

void runOpenChannel(SOCKET client_sock, const char *json) {
    if (!isStreamingRawCan) {
        s_lastTxTimeMs = 0;
        s_lastDiagTxMs = 0;
        s_lastHsCanTxMs = 0;
        s_lastSwCanTxMs = 0;
    } else if (isConnectedToChannel && channelId) {
        pollAndStreamRxFrames(client_sock);
    }
    char bus[32] = "";
    const char *p = strstr(json, "\"bus\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            p = strchr(p, '"');
            if (p) {
                p++;
                char *end = strchr(p, '"');
                if (end) {
                    int len = (int)(end - p);
                    if (len > 31) len = 31;
                    memcpy(bus, p, len);
                    bus[len] = '\0';
                }
            }
        }
    }

    if (strcmp(bus, "hs-can") != 0 && strcmp(bus, "ls-can") != 0) {
        ws_log(client_sock, "error", "Rejected OPEN_CHANNEL with invalid bus='%s'", bus);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Invalid or missing CAN bus\"}");
        return;
    }

    unsigned long protocol = (strcmp(bus, "ls-can") == 0) ? SW_CAN_PS : 5UL;
    unsigned long baudRate = (protocol == SW_CAN_PS) ? 33333UL : 500000UL;
    const char *canonicalBus = (protocol == SW_CAN_PS) ? "ls-can" : "hs-can";

    int wasAlreadyOpen = isConnectedToVci;
    int res = connectChannel(protocol, baudRate, client_sock);
    if (res < 0 && isHwDisconnectError(-res) && wasAlreadyOpen) {
        if (reconnectDevice(client_sock) == 0) {
            res = connectChannel(protocol, baudRate, client_sock);
        }
    }
    if (res < 0) {
        ws_log(client_sock, "error", "Failed to open raw CAN channel (%d)", res);
        char errJson[256];
        snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"msg\":\"Failed to open CAN channel (code %d)\"}", res);
        ws_send_text(client_sock, errJson);
        return;
    }

    // Clear any lingering periodic keepalive and install exact 5-range GMW3110 hardware filters
    stopPeriodicKeepalive();
    pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
    installRawCanDiagFilters();
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    lastKeepaliveSentTick = 0;
    keepaliveSuppressUntilTick = 0;
    isStreamingRawCan = 1;

    char resp[128];
    snprintf(resp, sizeof(resp), "{\"type\":\"CHANNEL_OPENED\",\"bus\":\"%s\",\"status\":\"ok\"}", canonicalBus);
    ws_send_text(client_sock, resp);
    ws_log(client_sock, "info", "Raw CAN streaming channel opened on %s (GMW3110 hardware filters active)", canonicalBus);
}

void runCloseRawChannel(SOCKET client_sock, const char *json) {
    (void)json;
    stopPeriodicKeepalive();
    resetRawCanState();
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    lastKeepaliveSentTick = 0;
    keepaliveSuppressUntilTick = 0;
    currentFilterRspId = 0;

    if (isConnectedToChannel && channelId) {
        if (isKlineProtocol(activeProtocol)) {
            gracefulCloseKlineSession();
            keepaliveEnabled = 1;
        }
        resetKwpSessionState();
        if (pPassThruIoctl) {
            pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
            pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
        }
        if (pPassThruDisconnect) {
            pPassThruDisconnect(channelId);
        }
        isConnectedToChannel = 0;
        channelId = 0;
        activeProtocol = 0;
        activeBaud = 0;
    }

    ws_send_text(client_sock, "{\"type\":\"RAW_CHANNEL_CLOSED\",\"status\":\"ok\"}");
    ws_log(client_sock, "info", "Raw CAN streaming channel closed");
}

void runSendFrame(SOCKET client_sock, const char *json) {
    if (!isStreamingRawCan) {
        return;
    }

    unsigned long canId = 0;
    int isExt = 0;
    char dataHex[256] = "";

    const char *p = strstr(json, "\"id\"");
    if (p) {
        p = strchr(p, ':');
        if (p) canId = strtoul(p + 1, NULL, 10);
    }
    p = strstr(json, "\"extended\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            while (*p == ' ' || *p == ':') p++;
            if (strncmp(p, "true", 4) == 0) isExt = 1;
        }
    }
    p = strstr(json, "\"data\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            p = strchr(p, '"');
            if (p) {
                p++;
                char *end = strchr(p, '"');
                if (end) {
                    int len = (int)(end - p);
                    if (len > 255) len = 255;
                    memcpy(dataHex, p, len);
                    dataHex[len] = '\0';
                }
            }
        }
    }

    unsigned char dataBytes[64];
    int dataLen = hex_to_bytes(dataHex, dataBytes, sizeof(dataBytes));
    if (dataLen > 8) dataLen = 8;

    char bus[32] = "";
    const char *pBus = strstr(json, "\"bus\"");
    if (pBus) {
        pBus = strchr(pBus, ':');
        if (pBus) {
            pBus = strchr(pBus, '"');
            if (pBus) {
                pBus++;
                char *end = strchr(pBus, '"');
                if (end) {
                    int len = (int)(end - pBus);
                    if (len > 31) len = 31;
                    memcpy(bus, pBus, len);
                    bus[len] = '\0';
                }
            }
        }
    }

    if (strcmp(bus, "hs-can") != 0 && strcmp(bus, "ls-can") != 0) {
        ws_log(client_sock, "error", "Rejected SEND_FRAME with invalid bus='%s'", bus);
        return;
    }

    unsigned long targetProtocol = (strcmp(bus, "ls-can") == 0) ? SW_CAN_PS : 5UL;
    unsigned long targetBaud = (targetProtocol == SW_CAN_PS) ? 33333UL : 500000UL;

    // Identify if outgoing frame is a keepalive (functional 0x101 FE 01 3E/28 or physical SF 01/02 3E)
    int isKeepaliveFrame = 0;
    if (canId == 0x101 && dataLen >= 3 && dataBytes[0] == (unsigned char)0xFE &&
        dataBytes[1] == 0x01 && (dataBytes[2] == 0x3E || dataBytes[2] == 0x28)) {
        isKeepaliveFrame = 1;
    } else if (dataLen >= 2 && (dataBytes[0] == 0x01 || dataBytes[0] == 0x02) && dataBytes[1] == 0x3E) {
        isKeepaliveFrame = 1;
    }

    if (!isKeepaliveFrame) {
        unsigned long nowMs = GetTickCount();
        s_lastDiagTxMs = nowMs;
    }

    int isSameTargetProto = (activeProtocol == targetProtocol) ||
                            (isSwCanProtocol(targetProtocol) && isSwCanProtocol(activeProtocol));

    if (!isSameTargetProto || !isConnectedToChannel || !channelId || !isStreamingRawCan) {
        // Atomic keepalive hop on dormant bus ONLY if dormant bus has been silent >= 1800ms
        // and active bus has been idle >= 130ms (no in-flight diagnostic request).
        if (isStreamingRawCan && isConnectedToChannel && channelId && isCanProtocol(activeProtocol) && isKeepaliveFrame && !isSameTargetProto) {
            unsigned long nowMs = GetTickCount();
            unsigned long lastDormantTx = (targetProtocol == 5) ? s_lastHsCanTxMs : s_lastSwCanTxMs;
            if (lastDormantTx == 0 || (nowMs - lastDormantTx) < 1800) {
                return;
            }
            if (s_lastDiagTxMs != 0 && (nowMs - s_lastDiagTxMs) < 130) {
                return;
            }

            unsigned long prevProtocol = activeProtocol;
            unsigned long prevBaud = activeBaud;
            pollAndStreamRxFrames(client_sock);

            if (connectChannel(targetProtocol, targetBaud, client_sock) >= 0) {
                installRawCanDiagFilters();

                PASSTHRU_MSG hopMsg;
                memset(&hopMsg, 0, sizeof(hopMsg));
                hopMsg.ProtocolID = activeProtocol;
                hopMsg.TxFlags = isExt ? CAN_29BIT_ID : 0;
                hopMsg.DataSize = 4 + dataLen;
                hopMsg.ExtraDataIndex = hopMsg.DataSize;
                hopMsg.Data[0] = (canId >> 24) & 0xFF;
                hopMsg.Data[1] = (canId >> 16) & 0xFF;
                hopMsg.Data[2] = (canId >> 8) & 0xFF;
                hopMsg.Data[3] = canId & 0xFF;
                memcpy(&hopMsg.Data[4], dataBytes, dataLen);

                unsigned long hopNum = 1;
                if (pPassThruWriteMsgs(channelId, &hopMsg, &hopNum, 250) == 0 && hopNum == 1) {
                    unsigned long hopNow = GetTickCount();
                    s_lastTxTimeMs = hopNow;
                    if (targetProtocol == 5) {
                        s_lastHsCanTxMs = hopNow;
                    } else {
                        s_lastSwCanTxMs = hopNow;
                    }
                } else {
                    clearTxBufferBestEffort();
                }

                Sleep(30);
                pollAndStreamRxFrames(client_sock);
                if (connectChannel(prevProtocol, prevBaud, client_sock) >= 0) {
                    installRawCanDiagFilters();
                    isStreamingRawCan = 1;
                }
            }
            return;
        }

        // Minimum Bus Dwell Time (Hangtime) before switching physical bus:
        // If the active bus recently transmitted a request, allow ECUs sufficient time (65ms)
        // to complete their response transmission before disconnecting.
        if (s_lastTxTimeMs != 0 && isConnectedToChannel) {
            unsigned long nowMs = GetTickCount();
            unsigned long elapsed = nowMs - s_lastTxTimeMs;
            if (elapsed < 65) {
                Sleep(65 - elapsed);
            }
        }

        // Drain pending RX frames from old channel before disconnect
        if (isConnectedToChannel && channelId) {
            pollAndStreamRxFrames(client_sock);
        }

        int wasAlreadyOpen = isConnectedToVci;
        int res = connectChannel(targetProtocol, targetBaud, client_sock);
        if (res < 0 && isHwDisconnectError(-res) && wasAlreadyOpen) {
            if (reconnectDevice(client_sock) == 0) {
                res = connectChannel(targetProtocol, targetBaud, client_sock);
            }
        }
        if (res >= 0) {
            installRawCanDiagFilters();
            isStreamingRawCan = 1;
        } else {
            resetRawCanState();
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to switch CAN bus\"}");
            return;
        }
    }

    PASSTHRU_MSG txMsg;
    memset(&txMsg, 0, sizeof(txMsg));
    txMsg.ProtocolID = activeProtocol;
    txMsg.TxFlags = isExt ? CAN_29BIT_ID : 0;
    
    // On wakeup frame 0x100 over Single-Wire CAN (LS-CAN), trigger the physical high-voltage pulse
    if (isSwCanProtocol(activeProtocol) && canId == 0x100) {
        txMsg.TxFlags |= SW_CAN_HV_TX;
    }

    txMsg.DataSize = 4 + dataLen;
    txMsg.ExtraDataIndex = txMsg.DataSize;
    txMsg.Data[0] = (canId >> 24) & 0xFF;
    txMsg.Data[1] = (canId >> 16) & 0xFF;
    txMsg.Data[2] = (canId >> 8) & 0xFF;
    txMsg.Data[3] = canId & 0xFF;
    memcpy(&txMsg.Data[4], dataBytes, dataLen);

    isPassiveChannelOnly = 0;
    unsigned long numMsgs = 1;
    unsigned long writeTimeout = 250;
    long status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeout);
    if (status != 0 || numMsgs != 1) {
        if (isHwDisconnectError(status)) {
            resetRawCanState();
            ws_log(client_sock, "error", "VCI hardware disconnect during Raw CAN TX: 0x%08lX (bus=%s ID=0x%lX)", status, bus, canId);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"VCI hardware disconnect during Raw CAN TX\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            return;
        }
        clearTxBufferBestEffort();
        ws_log(client_sock, "warning", "pPassThruWriteMsgs failed: 0x%08lX (bus=%s ID=0x%lX)", status, bus, canId);
    } else {
        unsigned long writeNow = GetTickCount();
        s_lastTxTimeMs = writeNow;
        if (activeProtocol == 5) {
            if (isKeepaliveFrame || s_lastHsCanTxMs == 0) {
                s_lastHsCanTxMs = writeNow;
            }
        } else {
            if (isKeepaliveFrame || s_lastSwCanTxMs == 0) {
                s_lastSwCanTxMs = writeNow;
            }
        }
    }
}

void pollAndStreamRxFrames(SOCKET client_sock) {
    if (!isStreamingRawCan || !isConnectedToChannel || !channelId || !pPassThruReadMsgs || !isCanProtocol(activeProtocol)) {
        return;
    }

    PASSTHRU_MSG rxMsg;
    memset(&rxMsg, 0, sizeof(rxMsg));
    isPassiveChannelOnly = 0;
    unsigned long numMsgs = 1;
    int count = 0;
    while (count < 32) {
        numMsgs = 1;
        long st = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 0);
        if (!isReadableRxStatus(st)) {
            resetRawCanState();
            ws_log(client_sock, "error", "VCI hardware read error during Raw CAN stream: 0x%08lX", st);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"VCI read error during Raw CAN stream\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            break;
        }
        if (numMsgs == 0) {
            break;
        }
        count++;
        if (rxMsg.DataSize >= 4 && !isNonDataRawRxStatus(rxMsg.RxStatus)) {
            unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                 ((unsigned long)rxMsg.Data[1] << 16) |
                                 ((unsigned long)rxMsg.Data[2] << 8) |
                                 (unsigned long)rxMsg.Data[3];
            int isExt = (rxMsg.RxStatus & CAN_29BIT_ID) ? 1 : 0;
            if (!is_saab_diagnostic_rx_id(rxId, isExt)) {
                numMsgs = 1;
                continue;
            }
            int payloadLen = (int)rxMsg.DataSize - 4;
            if (payloadLen > 8) payloadLen = 8;

            char hexStr[32] = "";
            for (int i = 0; i < payloadLen; i++) {
                sprintf(hexStr + (i * 2), "%02X", rxMsg.Data[4 + i]);
            }

            char json[256];
            snprintf(json, sizeof(json), "{\"type\":\"CAN_FRAME\",\"bus\":\"%s\",\"id\":%lu,\"extended\":%s,\"data\":\"%s\"}",
                    isSwCanProtocol(activeProtocol) ? "ls-can" : "hs-can",
                    rxId, isExt ? "true" : "false", hexStr);
            ws_send_text(client_sock, json);
        }
        numMsgs = 1;
    }
}
