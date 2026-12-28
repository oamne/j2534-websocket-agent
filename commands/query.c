/**
 * J2534 PassThru WebSocket Agent (j2534-websocket-agent)
 * Lightweight background bridge connecting Web applications to J2534 PassThru VCI drivers via WebSocket.
 *
 * Built with AI Pair-Programming (Antigravity / Google DeepMind AI).
 * Designed for the Saab community - saabiste.net
 *
 * Source: https://github.com/oamne/j2534-websocket-agent
 */

#include "../common.h"

void precise_delay(double ms) {
    if (ms <= 0.0) {
        return;
    }
    LARGE_INTEGER freq;
    LARGE_INTEGER start;
    LARGE_INTEGER current;
    
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) {
        Sleep((DWORD)ms);
        return;
    }
    
    QueryPerformanceCounter(&start);
    double target_ticks = (ms / 1000.0) * (double)freq.QuadPart;
    double sleep_margin_ticks = (2.0 / 1000.0) * (double)freq.QuadPart;
    
    for (;;) {
        QueryPerformanceCounter(&current);
        LONGLONG elapsed = current.QuadPart - start.QuadPart;
        if (elapsed < 0) elapsed = 0;
        double remaining = target_ticks - (double)elapsed;
        if (remaining <= 0.0) {
            break;
        }
        if (remaining > sleep_margin_ticks) {
            Sleep(1);
        } else {
            // Yield CPU to background threads (USB / J2534 drivers) to prevent starvation
            Sleep(0);
        }
    }
}


static double computeStMinDelayMs(int st_min, unsigned long protocol) {
    int isSw = isSwCanProtocol(protocol);
    if (st_min == 0x00 || st_min == 0x01) {
        return isSw ? 4.0 : 2.0; // HS-CAN >= 2ms floor protects HCS12 3-frame MSCAN12 FIFO (matches STN STCSTM 2)
    }
    if (st_min >= 0x02 && st_min <= 0x7F) {
        return (double)st_min;
    }
    if (st_min >= 0xF1 && st_min <= 0xF9) {
        return isSw ? 4.0 : 2.0;
    }
    return 127.0; // ISO 15765-2 §8.5.5.6 reserved STmin fallback
}

static void applyQueryFilters(unsigned long rspId, int isPassive, int isBroadcast) {
    unsigned long filterId1 = 0;
    unsigned long filterId2 = 0;
    int needPassAll = (isPassive && (isBroadcast || rspId == 0));

    if (needPassAll) {
        if (currentFilterRspId != HS_PASS_ALL_FILTER_TAG) {
            stopPeriodicKeepalive();
            pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
            pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
            periodicMsgId = 0;
            if (registerPassFilter(activeProtocol, 0x00000000, 0x00000000, &filterId1) == 0) {
                currentFilterRspId = HS_PASS_ALL_FILTER_TAG;
            }
        }
    } else if (!isBroadcast) {
        if (rspId != currentFilterRspId) {
            pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
            unsigned long altRspId = getPairedGmlanRspId(rspId);
            registerPassFilter(activeProtocol, 0x000007FF, rspId, &filterId1);
            if (altRspId != rspId) {
                registerPassFilter(activeProtocol, 0x000007FF, altRspId, &filterId2);
            }
            currentFilterRspId = rspId;
        }
    } else if (currentFilterRspId == 0) {
        pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
        if (registerPassFilter(activeProtocol, 0x00000700, 0x00000600, &filterId1) == 0) {
            if (activeProtocol == 5) {
                registerPassFilter(activeProtocol, 0x000007F8, 0x000007E8, &filterId2);
            }
            currentFilterRspId = 0x600;
        }
    }
}

typedef enum {
    FC_OK = 1,
    FC_NRC_IMMEDIATE = 2,
    FC_TIMEOUT = 0,
    FC_OVERFLOW = -1,
    FC_RX_ERROR = -2,
    FC_ABORTED = -3
} FcWaitResult;

static FcWaitResult waitForFlowControl(
    SOCKET client_sock,
    unsigned long rspId,
    unsigned char reqSid,
    int timeout_ms,
    int *outBs,
    int *outStMin,
    char *outNrcLine,
    size_t outNrcLineSize,
    long *outRxErr,
    int *outFsErr
) {
    DWORD nBsMs = (DWORD)timeout_ms;
    if (nBsMs < 100UL) nBsMs = 100UL;
    if (nBsMs > 37500UL) nBsMs = 37500UL;
    DWORD totalStart = GetTickCount();
    DWORD fcStart = totalStart;
    int waitCount = 0;
    int gotPending = 0;

    while ((GetTickCount() - fcStart) < nBsMs && (GetTickCount() - totalStart) < 60000UL) {
        if (checkWebSocketAbort(client_sock)) {
            return FC_ABORTED;
        }
        for (int burst = 0; burst < 16; burst++) {
            PASSTHRU_MSG rxMsg;
            memset(&rxMsg, 0, sizeof(rxMsg));
            unsigned long readNum = 1;
            long status = pPassThruReadMsgs(channelId, &rxMsg, &readNum, (burst == 0) ? 15 : 0);
            if (!isReadableRxStatus(status)) {
                if (outRxErr) *outRxErr = status;
                return FC_RX_ERROR;
            }
            if (readNum == 0) {
                break;
            }
            if (rxMsg.DataSize <= 4 || isNonDataRxStatus(rxMsg.RxStatus)) {
                continue;
            }
            unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                 ((unsigned long)rxMsg.Data[1] << 16) |
                                 ((unsigned long)rxMsg.Data[2] << 8)  |
                                 ((unsigned long)rxMsg.Data[3]);
            if (rxId != rspId) {
                continue;
            }
            int dlc = (int)(rxMsg.DataSize - 4);
            if (dlc > 120) dlc = 120;

            if (dlc >= 3 && (rxMsg.Data[4] & 0xF0) == 0x30) {
                int fs = rxMsg.Data[4] & 0x0F;
                if (fs == 0x00) {
                    *outBs = rxMsg.Data[5];
                    *outStMin = rxMsg.Data[6];
                    return FC_OK;
                } else if (fs == 0x01) {
                    waitCount++;
                    ws_log(client_sock, "info", "ECU Flow Control WAIT (count=%d)", waitCount);
                    if (waitCount > 10) {
                        if (outFsErr) *outFsErr = fs;
                        return FC_TIMEOUT;
                    }
                    fcStart = GetTickCount();
                    if (keepaliveEnabled && periodicMsgId == 0 && (fcStart - lastKeepaliveSentTick) >= 1800UL) {
                        sendFunctionalTesterPresent(client_sock, 0, 1);
                    }
                    continue;
                } else {
                    if (outFsErr) *outFsErr = fs;
                    return FC_OVERFLOW;
                }
            }

            if (dlc >= 4 && (rxMsg.Data[4] & 0xF0) == 0x00 &&
                rxMsg.Data[5] == 0x7F && rxMsg.Data[6] == reqSid) {
                if (rxMsg.Data[7] == 0x78) {
                    gotPending = 1;
                    fcStart = GetTickCount();
                    DWORD p2StarFc = (timeout_ms >= 10000) ? 37500UL : 7000UL;
                    if (nBsMs < p2StarFc) nBsMs = p2StarFc;
                    if (keepaliveEnabled && periodicMsgId == 0 && (fcStart - lastKeepaliveSentTick) >= 1800UL) {
                        sendFunctionalTesterPresent(client_sock, 0, 1);
                    }
                    continue;
                }
                if (outNrcLine && outNrcLineSize > 0) {
                    int off = snprintf(outNrcLine, outNrcLineSize, "%03lX", rxId);
                    for (int k = 0; k < dlc && off < (int)outNrcLineSize - 4; k++) {
                        off += snprintf(outNrcLine + off, outNrcLineSize - (size_t)off, " %02X", rxMsg.Data[4 + k]);
                    }
                }
                return FC_NRC_IMMEDIATE;
            }
        }
        if ((waitCount > 0 || gotPending) && keepaliveEnabled && periodicMsgId == 0) {
            DWORD now = GetTickCount();
            if (lastKeepaliveSentTick == 0 || (now - lastKeepaliveSentTick) >= 1800UL) {
                sendFunctionalTesterPresent(client_sock, 0, 1);
            }
        }
    }
    return FC_TIMEOUT;
}

void runQueryEcu(SOCKET client_sock, const char *json) {
    unsigned long reqId = 0;
    unsigned long rspId = 0;
    char bus[32] = "";
    char reqDataHex[12288] = "";
    int dataTooLong = 0;
    int timeout_ms = 1500;
    int hasExplicitTimeout = 0;
    int stMinOverrideMs = 0;
    int isBroadcast = 0;
    int wasAborted = 0;
    
    const char *p = strstr(json, "\"reqId\"");
    if (p) {
        p = strchr(p, ':');
        if (p) reqId = strtoul(p + 1, NULL, 10);
    }
    p = strstr(json, "\"rspId\"");
    if (p) {
        p = strchr(p, ':');
        if (p) rspId = strtoul(p + 1, NULL, 10);
    }
    p = strstr(json, "\"bus\"");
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
                    if (len >= (int)sizeof(reqDataHex)) {
                        dataTooLong = 1;
                    } else {
                        memcpy(reqDataHex, p, len);
                        reqDataHex[len] = '\0';
                    }
                }
            }
        }
    }
    p = strstr(json, "\"timeout\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            int parsedTimeout = atoi(p + 1);
            timeout_ms = parsedTimeout;
            if (parsedTimeout > 0) {
                hasExplicitTimeout = 1;
            }
        }
    }
    p = strstr(json, "\"stMinOverride\"");
    if (p) {
        p = strchr(p, ':');
        if (p) stMinOverrideMs = atoi(p + 1);
    }
    if (stMinOverrideMs < 0) stMinOverrideMs = 0;
    if (stMinOverrideMs > 127) stMinOverrideMs = 127;
    {
        const char *pBroadcast = strstr(json, "\"broadcast\"");
        if (pBroadcast) {
            pBroadcast = strchr(pBroadcast, ':');
            if (pBroadcast) {
                while (*pBroadcast == ' ' || *pBroadcast == ':') pBroadcast++;
                if (strncmp(pBroadcast, "true", 4) == 0) {
                    isBroadcast = 1;
                }
            }
        }
    }
    
    int isPassive = (!dataTooLong && strcmp(reqDataHex, "PASSIVE") == 0);
    if (isPassive) {
        if (timeout_ms < 10) timeout_ms = 10;
        if (timeout_ms > 60000) timeout_ms = 60000;
    } else {
        if (timeout_ms < 100) timeout_ms = 100;
        if (timeout_ms > 60000) timeout_ms = 60000;
    }
    unsigned char reqData[4097];
    int reqLen = (isPassive || dataTooLong) ? 0 : hex_to_bytes(reqDataHex, reqData, sizeof(reqData));
    if (!isPassive && (dataTooLong || reqLen <= 0 || reqLen > 4095)) {
        ws_log(client_sock, "error", "Invalid QUERY_ECU payload length (tooLong=%d, len=%d)", dataTooLong, reqLen);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Invalid ISO-TP payload length\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }
    int isUudtSingleReq = (!isPassive && reqLen >= 2 && reqData[0] == 0xAA && reqData[1] == 0x01);
    int isUudtAllowReq = (!isPassive && reqLen >= 2 &&
                          ((reqData[0] == 0xAA && reqData[1] >= 0x01 && reqData[1] <= 0x04) ||
                           (reqData[0] == 0xA9 && reqData[1] == 0x81)));
    int isFunctional = (!isPassive && reqId == 0x101 && reqLen > 0 &&
                        (reqData[0] == 0xFE || reqData[0] == 0xFD || reqData[0] == 0xFC));
    int isReturnToNormalReq = (isFunctional && reqLen >= 3 && reqData[1] == 0x01 && reqData[2] == 0x20);
    int isTesterPresentReq = (isFunctional && reqLen >= 3 && reqData[1] == 0x01 && reqData[2] == 0x3E);
    int isWakeUpLinksReq = (isFunctional && reqLen >= 4 &&
                            reqData[0] == 0xFD && reqData[1] == 0x02 &&
                            reqData[2] == 0x10 && reqData[3] == 0x04);
    int isTypeCFunctionalProbe = (isFunctional && rspId >= 0x300 && rspId <= 0x3FF &&
                                  ((reqLen >= 3 && reqData[0] == 0xFE && reqData[1] == 0x01 && reqData[2] == 0xA2) ||
                                   (reqLen >= 4 && reqData[0] == 0xFE && reqData[1] == 0x02 && reqData[2] == 0xA5 && reqData[3] == 0x01)));
    int isMultiFrameReq = (!isPassive && !isFunctional && reqLen > 7);
    if (isTypeCFunctionalProbe) {
        isBroadcast = 0;
        if (!hasExplicitTimeout) {
            timeout_ms = 350;
        }
    } else if (reqId == 0x101 || isFunctional) {
        isBroadcast = 1;
    }

    if (strcmp(bus, "hs-can") != 0 && strcmp(bus, "ls-can") != 0) {
        ws_log(client_sock, "error", "Rejected QUERY_ECU with invalid bus='%s'", bus);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Invalid or missing CAN bus\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    if (isStreamingRawCan) {
        resetRawCanState();
    }
    
    unsigned long protocol = (strcmp(bus, "ls-can") == 0) ? SW_CAN_PS : 5UL;
    unsigned long baudRateVal = (protocol == SW_CAN_PS) ? 33333UL : 500000UL;
    
    int wasAlreadyOpen = isConnectedToVci;
    int wasPassive = isPassiveChannelOnly;
    int res = connectChannel(protocol, baudRateVal, client_sock);
    // If VCI disconnect/sleep error on an already-open VCI, escalate to device reopen
    if (res < 0 && isHwDisconnectError(-res) && wasAlreadyOpen) {
        if (reconnectDevice(client_sock) == 0) {
            res = connectChannel(protocol, baudRateVal, client_sock);
            wasPassive = 0;
        }
    }
    if (res < 0) {
        ws_log(client_sock, "error", "Failed to connect to channel for QUERY_ECU: %d", res);
        char errJson[256];
        snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"msg\":\"Failed to connect to CAN channel (code %d)\"}", res);
        ws_send_text(client_sock, errJson);
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }
    if (isPassive) {
        if (res == 1) {
            isPassiveChannelOnly = 1;
        }
    } else {
        isPassiveChannelOnly = 0;
    }
    // SW-CAN: a prior PASSIVE pre-open (ensureLsCanPassiveOpen) explicitly opted out of
    // intrusive cold wakeup (HV + FD 02 10 04 + FE 02 10 02 + FE 01 28); only trigger cold
    // SW-CAN wakeup when this active query itself opened/switched the channel (res == 1).
    int needSwCanColdWakeup = (res == 1);
    int needHsCanColdWakeup = (res == 1 || (!isPassive && wasPassive));
    
    // Pause background keepalive during active queries to prevent VCI queue corruption (Disabled to keep Scanmatik awake)
    // stopPeriodicKeepalive();
    
    // LS-CAN wakeup logic:
    // - Passive mode: zero TX frame.
    // - Explicit wakeUpLinks (FD 02 10 04): HV 0x100 pulse (500ms) + FD 02 10 04 sent below (1500ms), zero hidden 10 02 / 28.
    // - Other functional frames on cold open (excluding FE 01 20 ReturnToNormalMode): HV + FD 02 10 04 only (zero hidden 10 02 / 28).
    // - Single-shot UUDT (AA 01, ex. cold ignitionCheck after closeSession): 13V High-Volt pulse ONLY (no 10 02 / 28).
    // - Standard diagnostic query on fresh SW-CAN open: full HV + 10 04 + 10 02 + 28 sequence.
    if (isWakeUpLinksReq && isSwCanProtocol(activeProtocol)) {
        ws_log(client_sock, "info", "LS-CAN wakeup (non-intrusive): High Volt pulse before FD 02 10 04...");
        PASSTHRU_MSG wakeMsg;
        memset(&wakeMsg, 0, sizeof(wakeMsg));
        wakeMsg.ProtocolID = activeProtocol;
        wakeMsg.TxFlags = SW_CAN_HV_TX;
        wakeMsg.DataSize = 4;
        wakeMsg.ExtraDataIndex = 4;
        wakeMsg.Data[0] = 0x00; wakeMsg.Data[1] = 0x00;
        wakeMsg.Data[2] = 0x01; wakeMsg.Data[3] = 0x00; // ID: 0x100
        unsigned long wNum = 1;
        long hvSt = pPassThruWriteMsgs(channelId, &wakeMsg, &wNum, 250);
        if (hvSt != 0 || wNum != 1) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "SW-CAN HV wakeup pulse failed (0x%08lX)", hvSt);
        }
        Sleep(500);
    } else if (isFunctional && !isWakeUpLinksReq && !isReturnToNormalReq && isSwCanProtocol(activeProtocol) && needSwCanColdWakeup) {
        ws_log(client_sock, "info", "LS-CAN functional wakeup: High Volt + wakeUpLinks (no 10 02 / 28)...");
        PASSTHRU_MSG wakeMsg;
        memset(&wakeMsg, 0, sizeof(wakeMsg));
        wakeMsg.ProtocolID = activeProtocol;
        wakeMsg.TxFlags = SW_CAN_HV_TX;
        wakeMsg.DataSize = 4;
        wakeMsg.ExtraDataIndex = 4;
        wakeMsg.Data[0] = 0x00; wakeMsg.Data[1] = 0x00;
        wakeMsg.Data[2] = 0x01; wakeMsg.Data[3] = 0x00; // ID: 0x100
        unsigned long wNum = 1;
        long hvSt = pPassThruWriteMsgs(channelId, &wakeMsg, &wNum, 250);
        if (hvSt != 0 || wNum != 1) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "SW-CAN HV wakeup pulse failed (0x%08lX)", hvSt);
        }
        Sleep(500);

        PASSTHRU_MSG linkMsg;
        memset(&linkMsg, 0, sizeof(linkMsg));
        linkMsg.ProtocolID = activeProtocol;
        linkMsg.TxFlags = 0;
        linkMsg.DataSize = 12;
        linkMsg.ExtraDataIndex = 12;
        linkMsg.Data[0] = 0x00; linkMsg.Data[1] = 0x00;
        linkMsg.Data[2] = 0x01; linkMsg.Data[3] = 0x01; // CAN ID: 0x101
        linkMsg.Data[4] = 0xFD;
        linkMsg.Data[5] = 0x02;
        linkMsg.Data[6] = 0x10;
        linkMsg.Data[7] = 0x04;
        wNum = 1;
        long linkSt = pPassThruWriteMsgs(channelId, &linkMsg, &wNum, 250);
        if (linkSt != 0 || wNum != 1) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "LS-CAN wakeUpLinks failed (0x%08lX) — skipping 1500ms settle", linkSt);
        } else {
            Sleep(1500);
        }
    } else if (!isPassive && !isUudtSingleReq && !isFunctional && isSwCanProtocol(activeProtocol) && needSwCanColdWakeup) {
        ws_log(client_sock, "info", "LS-CAN wakeup: High Volt + wakeUpLinks...");
        
        // 1. High Volt pulse on 0x100 (using standard 11-bit CAN ID, not 29-bit)
        PASSTHRU_MSG wakeMsg;
        memset(&wakeMsg, 0, sizeof(wakeMsg));
        wakeMsg.ProtocolID = activeProtocol;
        wakeMsg.TxFlags = SW_CAN_HV_TX; // standard 11-bit ID wakeup
        wakeMsg.DataSize = 4;
        wakeMsg.ExtraDataIndex = 4;
        wakeMsg.Data[0] = 0x00; wakeMsg.Data[1] = 0x00;
        wakeMsg.Data[2] = 0x01; wakeMsg.Data[3] = 0x00; // ID: 0x100
        unsigned long wNum = 1;
        long hvSt = pPassThruWriteMsgs(channelId, &wakeMsg, &wNum, 250);
        if (hvSt != 0 || wNum != 1) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "SW-CAN HV wakeup pulse failed (0x%08lX)", hvSt);
        }
        Sleep(500); // DPS: ~510ms between High Volt and wakeUpLinks
        
        // 2. wakeUpLinks (0x10 0x04) on functional ID 0x101, address FD (using standard 11-bit ID)
        PASSTHRU_MSG linkMsg;
        memset(&linkMsg, 0, sizeof(linkMsg));
        linkMsg.ProtocolID = activeProtocol;
        linkMsg.TxFlags = 0; // standard 11-bit ID
        linkMsg.DataSize = 12; // Pad to 8 data bytes
        linkMsg.ExtraDataIndex = 12;
        linkMsg.Data[0] = 0x00; linkMsg.Data[1] = 0x00;
        linkMsg.Data[2] = 0x01; linkMsg.Data[3] = 0x01; // CAN ID: 0x101
        linkMsg.Data[4] = 0xFD; // target: all LS subnets
        linkMsg.Data[5] = 0x02; // PCI: 2 bytes
        linkMsg.Data[6] = 0x10; // InitiateDiagnosticOperation
        linkMsg.Data[7] = 0x04; // wakeUpLinks
        wNum = 1;
        long linkSt = pPassThruWriteMsgs(channelId, &linkMsg, &wNum, 250);
        if (linkSt != 0 || wNum != 1) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "LS-CAN wakeUpLinks failed (0x%08lX) — skipping dead SW-CAN init sequence", linkSt);
        } else {
            Sleep(1500); // DPS: ~1.5s for modules to come out of sleep
            
            // Extended Diagnostic Session (10 02) functional broadcast on FE
            PASSTHRU_MSG sessMsg;
            memset(&sessMsg, 0, sizeof(sessMsg));
            sessMsg.ProtocolID = activeProtocol;
            sessMsg.TxFlags = 0; // standard 11-bit ID
            sessMsg.DataSize = 12; // Pad to 8 data bytes
            sessMsg.ExtraDataIndex = 12;
            sessMsg.Data[0] = 0x00; sessMsg.Data[1] = 0x00;
            sessMsg.Data[2] = 0x01; sessMsg.Data[3] = 0x01; // ID 0x101
            sessMsg.Data[4] = 0xFE; // FE target
            sessMsg.Data[5] = 0x02; // PCI: 2 bytes
            sessMsg.Data[6] = 0x10; // Initiate Diagnostic Operation
            sessMsg.Data[7] = 0x02; // extended diagnostic session
            wNum = 1;
            if (pPassThruWriteMsgs(channelId, &sessMsg, &wNum, 250) != 0 || wNum != 1) {
                clearTxBufferBestEffort();
            }
            Sleep(150);
            
            // Disable Normal Communication (28) functional broadcast on FE
            PASSTHRU_MSG silenceMsg;
            memset(&silenceMsg, 0, sizeof(silenceMsg));
            silenceMsg.ProtocolID = activeProtocol;
            silenceMsg.TxFlags = 0; // standard 11-bit ID
            silenceMsg.DataSize = 12; // Pad to 8 data bytes
            silenceMsg.ExtraDataIndex = 12;
            silenceMsg.Data[0] = 0x00; silenceMsg.Data[1] = 0x00;
            silenceMsg.Data[2] = 0x01; silenceMsg.Data[3] = 0x01; // ID 0x101
            silenceMsg.Data[4] = 0xFE; // FE target
            silenceMsg.Data[5] = 0x01; // PCI: 1 byte
            silenceMsg.Data[6] = 0x28; // Disable Normal Communication
            wNum = 1;
            if (pPassThruWriteMsgs(channelId, &silenceMsg, &wNum, 250) != 0 || wNum != 1) {
                clearTxBufferBestEffort();
            }
            Sleep(150);
        }
    } else if (!isPassive && isUudtSingleReq && isSwCanProtocol(activeProtocol) && needSwCanColdWakeup) {
        // Non-intrusive 13V High-Volt wakeup pulse only for cold-bus UUDT probe (matches WebSerial STCSWM 2 + 0x100)
        ws_log(client_sock, "info", "LS-CAN cold UUDT wakeup: High Volt pulse only (no 10 02 / 28)...");
        PASSTHRU_MSG wakeMsg;
        memset(&wakeMsg, 0, sizeof(wakeMsg));
        wakeMsg.ProtocolID = activeProtocol;
        wakeMsg.TxFlags = SW_CAN_HV_TX;
        wakeMsg.DataSize = 4;
        wakeMsg.ExtraDataIndex = 4;
        wakeMsg.Data[0] = 0x00; wakeMsg.Data[1] = 0x00;
        wakeMsg.Data[2] = 0x01; wakeMsg.Data[3] = 0x00; // ID: 0x100
        unsigned long wNum = 1;
        long hvSt = pPassThruWriteMsgs(channelId, &wakeMsg, &wNum, 250);
        if (hvSt != 0 || wNum != 1) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "SW-CAN HV wakeup pulse failed (0x%08lX)", hvSt);
        }
        Sleep(150);
    } else if (!isPassive && activeProtocol == 5 && needHsCanColdWakeup) {
        // HS-CAN: avoid back-to-back TesterPresent duplicate if startPeriodicKeepalive runs immediately below
        int willStartPeriodic = (!isBroadcast && !isUudtSingleReq && !isFunctional &&
                                 !isReturnToNormalReq && !isMultiFrameReq && keepaliveEnabled && !managedIsoTpKeepalive);
        if (!willStartPeriodic) {
            sendHsCanTesterPresent();
        }
    }
    
    long status = 0;
    int hadError = 0;
    int isFlashMultiFrame = (isMultiFrameReq && reqLen >= 1 && (reqData[0] == 0x34 || reqData[0] == 0x36));

    if (isReturnToNormalReq) {
        stopPeriodicKeepalive();
        managedIsoTpKeepalive = 0;
        keepaliveSuppressUntilTick = GetTickCount() + 3500UL;
    } else if (isFlashMultiFrame) {
        managedIsoTpKeepalive = 1;
        stopPeriodicKeepalive();
    } else if (isMultiFrameReq) {
        // Pause periodic keepalive strictly during non-Flash multi-frame TX without permanently locking managedIsoTpKeepalive
        stopPeriodicKeepalive();
    }
    
    applyQueryFilters(rspId, isPassive, isBroadcast);
    if (!isBroadcast && !isPassive && !isUudtSingleReq && !isFunctional && !isMultiFrameReq && periodicMsgId == 0) {
        startPeriodicKeepalive(client_sock);
        if (activeProtocol == 5 && needHsCanColdWakeup && periodicMsgId != 0) {
            Sleep(40);
        }
    }

    // In managed ISO-TP mode (multi-frame or post-multi-frame flash step), refresh TesterPresent cleanly BETWEEN blocks
    if ((isMultiFrameReq || (managedIsoTpKeepalive && !isPassive && !isBroadcast && !isUudtSingleReq && !isFunctional && !isReturnToNormalReq)) && keepaliveEnabled) {
        DWORD now = GetTickCount();
        int suppressed = (keepaliveSuppressUntilTick != 0 && (long)(keepaliveSuppressUntilTick - now) > 0);
        if (!suppressed && (lastKeepaliveSentTick == 0 || (now - lastKeepaliveSentTick) >= 2200UL)) {
            sendFunctionalTesterPresent(client_sock, 5, 1);
        }
    }
    
    if (pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL) != 0) {
        drainRxQueue();
    }
    
    unsigned long writeTimeoutMs = isMultiFrameReq
        ? 1000UL
        : (unsigned long)((timeout_ms < 500) ? timeout_ms : 500);
    isExecutingQuery = 1;
    if (isPassive) {
        // Passive listen only (e.g. 0x520 clock frame or non-intrusive channel check): no TX frame emitted
    } else if (reqLen <= 7 || isFunctional) {
        PASSTHRU_MSG txMsg;
        memset(&txMsg, 0, sizeof(txMsg));
        txMsg.ProtocolID = activeProtocol;
        txMsg.TxFlags = 0; 
        
        txMsg.Data[0] = (reqId >> 24) & 0xFF;
        txMsg.Data[1] = (reqId >> 16) & 0xFF;
        txMsg.Data[2] = (reqId >> 8) & 0xFF;
        txMsg.Data[3] = reqId & 0xFF;
        
        if (isFunctional) {
            int copyLen = (reqLen > 8) ? 8 : reqLen;
            txMsg.DataSize = 12; // GMLAN functional frames are 0x00-padded to 8 data bytes (DLC=8)
            txMsg.ExtraDataIndex = 12;
            memcpy(&txMsg.Data[4], reqData, copyLen);
        } else {
            txMsg.DataSize = 12; // Standard ISO-TP padded to 8 bytes (GMLAN physical requests require DLC=8)
            txMsg.ExtraDataIndex = 12;
            txMsg.Data[4] = (unsigned char)reqLen;
            for (int i = 0; i < reqLen; i++) {
                txMsg.Data[5 + i] = reqData[i];
            }
        }
        
        unsigned long numMsgs = 1;
        status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeoutMs);
        if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
        if ((unsigned long)status == ERR_BUFFER_FULL) {
            clearTxBufferBestEffort();
            Sleep(15);
            numMsgs = 1;
            status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeoutMs);
            if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
        }
        if ((unsigned long)status == ERR_TIMEOUT) {
            // ERR_TIMEOUT: flush wedged TX queue before optional retry or returning empty result
            clearTxBufferBestEffort();
            if (timeout_ms > 500) {
                numMsgs = 1;
                status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeoutMs);
                if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
                if (status != 0) {
                    clearTxBufferBestEffort();
                }
            }
            if ((unsigned long)status == ERR_TIMEOUT) {
                ws_log(client_sock, "info", "Single Frame write timeout (0x09), returning empty result (timeout=%d).", timeout_ms);
                ws_send_text(client_sock, "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[],\"txTimeout\":true}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                isExecutingQuery = 0;
                return;
            }
        }
        if (status != 0 && (unsigned long)status != ERR_TIMEOUT && (unsigned long)status != ERR_INVALID_MSG) {
            int savedManagedKa = managedIsoTpKeepalive;
            clearTxBufferBestEffort();
            ws_log(client_sock, "info", "Single Frame write failed (0x%08lX). Reconnecting channel and retrying...", status);
            stopPeriodicKeepalive();
            if (isConnectedToChannel && channelId) {
                pPassThruDisconnect(channelId);
            }
            isConnectedToChannel = 0;
            channelId = 0;
            currentFilterRspId = 0;
            if (isSwCanProtocol(protocol)) {
                Sleep(600);
            } else {
                Sleep(200);
            }
            int reconnect_res = connectChannel(protocol, baudRateVal, client_sock);
            // If channel does not recover, escalate to device reopen
            if (reconnect_res < 0 && isHwDisconnectError(-reconnect_res)) {
                if (reconnectDevice(client_sock) == 0) {
                    reconnect_res = connectChannel(protocol, baudRateVal, client_sock);
                }
            }
            if (reconnect_res >= 0) {
                managedIsoTpKeepalive = savedManagedKa;
                pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
                periodicMsgId = 0;
                applyQueryFilters(rspId, isPassive, isBroadcast);
                numMsgs = 1;
                status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeoutMs);
                if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
                if (status != 0) {
                    clearTxBufferBestEffort();
                }
                if (!isBroadcast && !isPassive && !isUudtSingleReq && !isFunctional && !managedIsoTpKeepalive) {
                    startPeriodicKeepalive(client_sock);
                }
            }
        }
        if (status != 0) {
            hadError = 1;
            clearTxBufferBestEffort();
            ws_log(client_sock, "error", "Failed to send Single Frame: 0x%08lX", status);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send CAN request\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        resetMainThreadKeepaliveFailures();
        if (isReturnToNormalReq) {
            keepaliveSuppressUntilTick = GetTickCount() + 3500UL;
        } else if (isTesterPresentReq) {
            keepaliveSuppressUntilTick = 0;
            lastKeepaliveSentTick = GetTickCount();
        }
        
        if (isBroadcast) {
            Sleep((isWakeUpLinksReq && isSwCanProtocol(activeProtocol)) ? 1500 : 50); // Wait for physical frame transmission / wakeUpLinks settle
            ws_send_text(client_sock, "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[]}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            isExecutingQuery = 0;
            return;
        }
    } else {
        DWORD txPhaseStart = GetTickCount();
        PASSTHRU_MSG txMsg;
        memset(&txMsg, 0, sizeof(txMsg));
        txMsg.ProtocolID = activeProtocol;
        txMsg.TxFlags = 0;
        txMsg.DataSize = 4 + 8;
        txMsg.ExtraDataIndex = 4 + 8;
        txMsg.Data[0] = (reqId >> 24) & 0xFF;
        txMsg.Data[1] = (reqId >> 16) & 0xFF;
        txMsg.Data[2] = (reqId >> 8) & 0xFF;
        txMsg.Data[3] = reqId & 0xFF;
        
        txMsg.Data[4] = 0x10 | ((reqLen >> 8) & 0x0F);
        txMsg.Data[5] = reqLen & 0xFF;
        memcpy(&txMsg.Data[6], reqData, 6);
        
        unsigned long numMsgs = 1;
        status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeoutMs);
        if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
        if ((unsigned long)status == ERR_BUFFER_FULL || (unsigned long)status == ERR_TIMEOUT) {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "FF write failed (0x%08lX), flushing TX buffer and retrying once...", status);
            Sleep(25);
            numMsgs = 1;
            status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, writeTimeoutMs);
            if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
        }
        if (status != 0) {
            hadError = 1;
            clearTxBufferBestEffort();
            DWORD txElapsed = GetTickCount() - txPhaseStart;
            ws_log(client_sock, "error", "Failed to send First Frame (status=0x%08lX, txMs=%lu)", status, txElapsed);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send First Frame\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        resetMainThreadKeepaliveFailures();
        
        int bs = 0;
        int st_min = 0;
        char nrcLine[512] = "";
        long fcRxErr = 0;
        int fcFsErr = 0;
        FcWaitResult fcRes = waitForFlowControl(
            client_sock, rspId, reqData[0], timeout_ms,
            &bs, &st_min, nrcLine, sizeof(nrcLine), &fcRxErr, &fcFsErr
        );
        if (fcRes == FC_NRC_IMMEDIATE) {
            char nrcJson[768];
            snprintf(nrcJson, sizeof(nrcJson), "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[\"%s\"]}", nrcLine);
            ws_send_text(client_sock, nrcJson);
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        } else if (fcRes != FC_OK) {
            hadError = 1;
            if (fcRes == FC_ABORTED) {
                wasAborted = 1;
                ws_log(client_sock, "info", "Query aborted while waiting for Flow Control");
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Operation aborted\"}");
            } else if (fcRes == FC_OVERFLOW) {
                ws_log(client_sock, "error", "ECU Flow Control abort/overflow (FS=0x%X)", fcFsErr);
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Flow Control overflow/abort from ECU\"}");
            } else if (fcRes == FC_RX_ERROR) {
                ws_log(client_sock, "error", "VCI read error waiting for Flow Control: 0x%08lX", fcRxErr);
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"VCI read error waiting for Flow Control\"}");
            } else {
                ws_log(client_sock, "error", "Timeout waiting for Flow Control frame");
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Timeout waiting for Flow Control\"}");
            }
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        
        double delay_ms = (stMinOverrideMs > 0)
            ? (double)stMinOverrideMs
            : computeStMinDelayMs(st_min, activeProtocol);
        if (isSwCanProtocol(activeProtocol) && delay_ms < 4.0) {
            delay_ms = 4.0;
        }

        LARGE_INTEGER qpcFreq;
        int hasQpc = (QueryPerformanceFrequency(&qpcFreq) && qpcFreq.QuadPart > 0);
        LARGE_INTEGER lastCfEnd;
        if (hasQpc) {
            QueryPerformanceCounter(&lastCfEnd);
        }
        
        int bytes_sent = 6;
        int sn = 1;
        int block_count = 0;
        while (bytes_sent < reqLen) {
            if (bs > 0 && block_count >= bs) {
                nrcLine[0] = '\0';
                fcRxErr = 0;
                fcFsErr = 0;
                fcRes = waitForFlowControl(
                    client_sock, rspId, reqData[0], timeout_ms,
                    &bs, &st_min, nrcLine, sizeof(nrcLine), &fcRxErr, &fcFsErr
                );
                if (fcRes == FC_NRC_IMMEDIATE) {
                    char nrcJson[768];
                    snprintf(nrcJson, sizeof(nrcJson), "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[\"%s\"]}", nrcLine);
                    ws_send_text(client_sock, nrcJson);
                    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                    goto cleanup;
                } else if (fcRes != FC_OK) {
                    hadError = 1;
                    if (fcRes == FC_ABORTED) {
                        wasAborted = 1;
                        ws_log(client_sock, "info", "Query aborted while waiting for intermediate Flow Control");
                        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Operation aborted\"}");
                    } else if (fcRes == FC_OVERFLOW) {
                        ws_log(client_sock, "error", "ECU intermediate Flow Control abort/overflow (FS=0x%X)", fcFsErr);
                        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Flow Control overflow/abort from ECU\"}");
                    } else if (fcRes == FC_RX_ERROR) {
                        ws_log(client_sock, "error", "VCI read error waiting for intermediate Flow Control: 0x%08lX", fcRxErr);
                        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"VCI read error waiting for Flow Control\"}");
                    } else {
                        ws_log(client_sock, "error", "Timeout waiting for intermediate Flow Control");
                        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Timeout waiting for Flow Control\"}");
                    }
                    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                    goto cleanup;
                }
                delay_ms = (stMinOverrideMs > 0)
                    ? (double)stMinOverrideMs
                    : computeStMinDelayMs(st_min, activeProtocol);
                if (isSwCanProtocol(activeProtocol) && delay_ms < 4.0) {
                    delay_ms = 4.0;
                }
                if (hasQpc) {
                    QueryPerformanceCounter(&lastCfEnd);
                }
                block_count = 0;
            }
            if ((sn & 0x07) == 0 && checkWebSocketAbort(client_sock)) {
                wasAborted = 1;
                ws_log(client_sock, "info", "Query aborted during Consecutive Frame burst");
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Operation aborted\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                goto cleanup;
            }
            if (isSwCanProtocol(activeProtocol) && keepaliveEnabled && periodicMsgId == 0) {
                DWORD nowKa = GetTickCount();
                if (lastKeepaliveSentTick == 0 || (nowKa - lastKeepaliveSentTick) >= 1800UL) {
                    sendFunctionalTesterPresent(client_sock, 0, 0);
                }
            }
            
            PASSTHRU_MSG cfMsg;
            memset(&cfMsg, 0, sizeof(cfMsg));
            cfMsg.ProtocolID = activeProtocol;
            cfMsg.TxFlags = 0;
            cfMsg.DataSize = 4 + 8;
            cfMsg.ExtraDataIndex = 4 + 8;
            cfMsg.Data[0] = (reqId >> 24) & 0xFF;
            cfMsg.Data[1] = (reqId >> 16) & 0xFF;
            cfMsg.Data[2] = (reqId >> 8) & 0xFF;
            cfMsg.Data[3] = reqId & 0xFF;
            cfMsg.Data[4] = 0x20 | (sn & 0x0F);
            
            int chunk_len = reqLen - bytes_sent;
            if (chunk_len > 7) chunk_len = 7;
            memcpy(&cfMsg.Data[5], &reqData[bytes_sent], chunk_len);
            for (int p = 5 + chunk_len; p < 12; p++) {
                cfMsg.Data[p] = 0x00;
            }
            
            if (hasQpc) {
                LARGE_INTEGER nowQpc;
                QueryPerformanceCounter(&nowQpc);
                LONGLONG elapsedTicks = nowQpc.QuadPart - lastCfEnd.QuadPart;
                if (elapsedTicks < 0) elapsedTicks = 0;
                double elapsedMs = ((double)elapsedTicks * 1000.0) / (double)qpcFreq.QuadPart;
                double remMs = delay_ms - elapsedMs;
                if (remMs > 0.0) {
                    precise_delay(remMs);
                }
            } else {
                precise_delay(delay_ms);
            }
            
            unsigned long writeNum = 1;
            status = pPassThruWriteMsgs(channelId, &cfMsg, &writeNum, writeTimeoutMs);
            if (status == 0 && writeNum != 1) status = ERR_TIMEOUT;
            for (int cfRetry = 0; cfRetry < 8 && (unsigned long)status == ERR_BUFFER_FULL; cfRetry++) {
                // Never call CLEAR_TX_BUFFER mid-burst (would drop queued CFs and corrupt ISO-TP sequence)
                ws_log(client_sock, "warning", "CF sn=%d write buffer full (0x11), backoff retry %d/8...", sn, cfRetry + 1);
                Sleep(20);
                writeNum = 1;
                status = pPassThruWriteMsgs(channelId, &cfMsg, &writeNum, writeTimeoutMs);
                if (status == 0 && writeNum != 1) status = ERR_TIMEOUT;
            }
            if (status != 0) {
                hadError = 1;
                clearTxBufferBestEffort();
                DWORD txElapsed = GetTickCount() - txPhaseStart;
                ws_log(client_sock, "error", "Failed to send Consecutive Frame (sn=%d, status=0x%08lX, txMs=%lu)", sn, status, txElapsed);
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send Consecutive Frame\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                goto cleanup;
            }
            if (hasQpc) {
                QueryPerformanceCounter(&lastCfEnd);
            }
            
            bytes_sent += chunk_len;
            sn++;
            block_count++;
        }
        {
            DWORD txTotalMs = GetTickCount() - txPhaseStart;
            if (txTotalMs > 1500UL) {
                ws_log(client_sock, "warning", "Slow ISO-TP TX phase (%lu ms for %d bytes, stMin=%d, override=%d)", txTotalMs, reqLen, st_min, stMinOverrideMs);
            }
        }
    }
    
    char respLines[128][384];
    int numRespLines = 0;
    
    DWORD rxTotalStart = GetTickCount();
    DWORD start_time = rxTotalStart;
    DWORD waitWindowMs = (DWORD)((timeout_ms > 0) ? timeout_ms : 1500);
    unsigned long targetUudtId = 0x500 + (rspId & 0xFF);
    unsigned long targetIsoTpId = ((rspId & 0xF00) == 0x500) ? getPairedGmlanRspId(rspId) : rspId;
    int expectedConsecutiveFrames = 0;
    int receivedConsecutiveFrames = 0;
    int expectedNextSn = 1;
    int nrc78Recorded = 0;
    int rxComplete = 0;
    int rxOverflowErr = 0;
    int rxSeqErr = 0;
    
    while (!rxComplete &&
           (GetTickCount() - start_time) < waitWindowMs &&
           (GetTickCount() - rxTotalStart) < 600000UL) {
        if (checkWebSocketAbort(client_sock)) {
            wasAborted = 1;
            ws_log(client_sock, "info", "Query aborted during RX wait");
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Operation aborted\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        for (int burst = 0; burst < 16 && !rxComplete; burst++) {
            PASSTHRU_MSG rxMsg;
            memset(&rxMsg, 0, sizeof(rxMsg));
            unsigned long numMsgs = 1;
            status = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, (burst == 0) ? 15 : 0);
            if (!isReadableRxStatus(status)) {
                hadError = 1;
                ws_log(client_sock, "error", "VCI read error during RX wait: 0x%08lX", status);
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"VCI read error during RX\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                goto cleanup;
            }
            if (numMsgs == 0) {
                break;
            }
            PASSTHRU_MSG *rxPtr = &rxMsg;
            if (rxPtr->DataSize <= 4 || isNonDataRxStatus(rxPtr->RxStatus)) {
                continue;
            }
            unsigned long rxId = ((unsigned long)rxPtr->Data[0] << 24) |
                                 ((unsigned long)rxPtr->Data[1] << 16) |
                                 ((unsigned long)rxPtr->Data[2] << 8)  |
                                 ((unsigned long)rxPtr->Data[3]);
            
            int acceptAnyPassive = (isPassive && (isBroadcast || rspId == 0));
            int matchId = acceptAnyPassive || (rxId == rspId) ||
                          (isUudtAllowReq && rxId == targetUudtId) ||
                          (isUudtAllowReq && rxId == targetIsoTpId);
            if (matchId) {
                int dlc = (rxPtr->DataSize > 4) ? (int)(rxPtr->DataSize - 4) : 0;
                if (dlc > 120) dlc = 120;
                
                // On single-shot UUDT request (AA 01 <dpid>, rspId=0x641 or 0x541), handle 7F AA 78 / hard NRC or positive EA response on targetIsoTpId
                if (isUudtSingleReq && rxId == targetIsoTpId) {
                    if (dlc >= 4 && (rxPtr->Data[4] & 0xF0) == 0x00 && rxPtr->Data[5] == 0x7F &&
                        (reqLen == 0 || rxPtr->Data[6] == reqData[0])) {
                        if (rxPtr->Data[7] == 0x78) {
                            start_time = GetTickCount();
                            if (waitWindowMs < 7000UL) waitWindowMs = 7000UL;
                            continue;
                        }
                        char nrcLine[512];
                        int nOff = snprintf(nrcLine, sizeof(nrcLine), "%03lX", rxId);
                        for (int k = 0; k < dlc && nOff < (int)sizeof(nrcLine) - 4; k++) {
                            nOff += snprintf(nrcLine + nOff, sizeof(nrcLine) - (size_t)nOff, " %02X", rxPtr->Data[4 + k]);
                        }
                        if (numRespLines < 128) {
                            snprintf(respLines[numRespLines++], sizeof(respLines[0]), "%s", nrcLine);
                        }
                        rxComplete = 1;
                        break;
                    }
                    if (rspId == targetIsoTpId && dlc >= 2 && (rxPtr->Data[4] & 0xF0) == 0x00 && rxPtr->Data[5] == 0xEA) {
                        char posLine[512];
                        int pOff = snprintf(posLine, sizeof(posLine), "%03lX", rxId);
                        for (int k = 0; k < dlc && pOff < (int)sizeof(posLine) - 4; k++) {
                            pOff += snprintf(posLine + pOff, sizeof(posLine) - (size_t)pOff, " %02X", rxPtr->Data[4 + k]);
                        }
                        if (numRespLines < 128) {
                            snprintf(respLines[numRespLines++], sizeof(respLines[0]), "%s", posLine);
                        }
                        rxComplete = 1;
                        break;
                    }
                    continue;
                }

                // Filter unsolicited CIM/ECU responses to functional TesterPresent (01 7E / 02 7E 00 / 7F 3E xx),
                // foreign-SID NRCs, invalid SF PCI lengths, and residual FC frames
                unsigned char expectedReqSid = (isFunctional && reqLen >= 3) ? reqData[2] : ((reqLen > 0) ? reqData[0] : 0);
                int isUudtFrame = (isUudtAllowReq && rxId == targetUudtId);
                if (!isPassive && !isUudtFrame && rxId == rspId) {
                    if (reqLen > 0 && expectedReqSid != 0x3E) {
                        if ((dlc >= 2 && rxPtr->Data[4] == 0x01 && rxPtr->Data[5] == 0x7E) ||
                            (dlc >= 3 && rxPtr->Data[4] == 0x02 && rxPtr->Data[5] == 0x7E && rxPtr->Data[6] == 0x00) ||
                            (dlc >= 4 && (rxPtr->Data[4] & 0xF0) == 0x00 && rxPtr->Data[5] == 0x7F && rxPtr->Data[6] == 0x3E)) {
                            continue;
                        }
                    }
                    if (reqLen > 0 && dlc >= 4 && (rxPtr->Data[4] & 0xF0) == 0x00 &&
                        rxPtr->Data[5] == 0x7F && rxPtr->Data[6] != expectedReqSid) {
                        continue;
                    }
                    if (dlc >= 1 && (rxPtr->Data[4] & 0xF0) == 0x00) {
                        int sfLen = rxPtr->Data[4] & 0x0F;
                        if (sfLen < 1 || sfLen > 7) {
                            continue;
                        }
                    }
                    if (dlc >= 1 && (rxPtr->Data[4] & 0xF0) == 0x30) {
                        continue;
                    }
                    if (expectedConsecutiveFrames == 0 && dlc >= 1 && (rxPtr->Data[4] & 0xF0) == 0x20) {
                        continue; // Ignore residual orphan Consecutive Frame outside active multi-frame RX
                    }
                    if (!isFunctional && dlc >= 2 && (rxPtr->Data[4] & 0xF0) == 0x10) {
                        int ffTotalLen = ((rxPtr->Data[4] & 0x0F) << 8) | rxPtr->Data[5];
                        if (ffTotalLen < 8) {
                            continue; // ISO 15765-2: invalid FF length < 8
                        }
                    }
                    if (expectedConsecutiveFrames > 0 && dlc >= 1 && (rxPtr->Data[4] & 0xF0) == 0x20) {
                        int gotSn = rxPtr->Data[4] & 0x0F;
                        if (gotSn != (expectedNextSn & 0x0F)) {
                            rxSeqErr = 1;
                            hadError = 1;
                            ws_log(client_sock, "error", "ISO-TP RX sequence error (expected SN=%X, got SN=%X)", expectedNextSn & 0x0F, gotSn);
                            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"ISO-TP RX sequence mismatch\"}");
                            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                            goto cleanup;
                        }
                    }
                    if (isTypeCFunctionalProbe) {
                        if (dlc < 2 || (rxPtr->Data[4] & 0xF0) != 0x00) {
                            continue;
                        }
                        unsigned char rspSid = rxPtr->Data[5];
                        if (rspSid != (unsigned char)(expectedReqSid + 0x40) && rspSid != 0x7F) {
                            continue;
                        }
                    }
                }

                int isNrc78 = (!isPassive && !isUudtSingleReq && rxId == rspId &&
                               dlc >= 4 && (rxPtr->Data[4] & 0xF0) == 0x00 &&
                               rxPtr->Data[5] == 0x7F && rxPtr->Data[6] == expectedReqSid && rxPtr->Data[7] == 0x78);
                if (isNrc78) {
                    start_time = GetTickCount(); // Reset wait timeout timer on NRC 78 (Response Pending)
                    DWORD p2StarMs = (expectedReqSid == 0x34 || expectedReqSid == 0x36 || timeout_ms >= 10000)
                        ? 37500UL
                        : 7000UL;
                    if (waitWindowMs < p2StarMs) waitWindowMs = p2StarMs;
                    if (nrc78Recorded) {
                        continue;
                    }
                    nrc78Recorded = 1;
                }
                
                char line[512];
                int lineOff = snprintf(line, sizeof(line), "%03lX", rxId);
                for (int k = 0; k < dlc && lineOff < (int)sizeof(line) - 4; k++) {
                    lineOff += snprintf(line + lineOff, sizeof(line) - (size_t)lineOff, " %02X", rxPtr->Data[4 + k]);
                }
                
                int dup = 0;
                if (rxId != rspId) {
                    for (int d = 0; d < numRespLines; d++) {
                        if (strcmp(respLines[d], line) == 0) {
                            dup = 1; break;
                        }
                    }
                }
                if (!dup) {
                    if (numRespLines >= 128) {
                        rxOverflowErr = 1;
                        hadError = 1;
                        ws_log(client_sock, "error", "ISO-TP RX response exceeded 128-frame buffer limit");
                        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"ISO-TP response exceeded buffer limit\"}");
                        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                        goto cleanup;
                    }
                    snprintf(respLines[numRespLines++], sizeof(respLines[0]), "%s", line);
                }

                if (isNrc78) {
                    continue;
                }
                
                if (isPassive) {
                    rxComplete = 1;
                    break;
                }

                // Single-shot UUDT frame `$AA 01 <DPID>` on `0x5xx`: return immediately without ISO-TP state machine
                if (isUudtSingleReq && rxId == targetUudtId && dlc >= 2 && (reqLen < 3 || rxPtr->Data[4] == reqData[2])) {
                    rxComplete = 1;
                    break;
                }

                // End-of-list sentinel `$A9 81` (`81 00 00 00`) on `targetUudtId`: keep in respLines then exit immediately
                if (!isUudtSingleReq && reqLen >= 2 && reqData[0] == 0xA9 && reqData[1] == 0x81 &&
                    rxId == targetUudtId && dlc >= 4 &&
                    rxPtr->Data[4] == 0x81 && rxPtr->Data[5] == 0x00 &&
                    rxPtr->Data[6] == 0x00 && rxPtr->Data[7] == 0x00) {
                    rxComplete = 1;
                    break;
                }
                
                if (!isUudtSingleReq && !isUudtFrame && expectedConsecutiveFrames == 0 && rxId == rspId && dlc >= 1 && (rxPtr->Data[4] & 0xF0) == 0x00) {
                    rxComplete = 1;
                    break;
                }
                
                if (!isFunctional && !isUudtFrame && rxId == rspId && dlc >= 2 && (rxPtr->Data[4] & 0xF0) == 0x10) {
                    int total_len = ((rxPtr->Data[4] & 0x0F) << 8) | rxPtr->Data[5];
                    int remaining_len = total_len - 6;
                    expectedConsecutiveFrames = (remaining_len + 6) / 7;
                    receivedConsecutiveFrames = 0;
                    expectedNextSn = 1;
                    start_time = GetTickCount();
                    
                    PASSTHRU_MSG fcMsg;
                    memset(&fcMsg, 0, sizeof(fcMsg));
                    fcMsg.ProtocolID = activeProtocol;
                    fcMsg.TxFlags = 0;
                    fcMsg.DataSize = 4 + 8;
                    fcMsg.ExtraDataIndex = 4 + 8;
                    unsigned long fcTxId = (reqId == 0x7DF && rxId >= 0x7E8 && rxId <= 0x7EF) ? (rxId - 8UL) : reqId;
                    fcMsg.Data[0] = (fcTxId >> 24) & 0xFF;
                    fcMsg.Data[1] = (fcTxId >> 16) & 0xFF;
                    fcMsg.Data[2] = (fcTxId >> 8) & 0xFF;
                    fcMsg.Data[3] = fcTxId & 0xFF;
                    fcMsg.Data[4] = 0x30;
                    fcMsg.Data[5] = 0x00;
                    fcMsg.Data[6] = 0x00;
                    
                    unsigned long writeNum = 1;
                    long fcTxStatus = pPassThruWriteMsgs(channelId, &fcMsg, &writeNum, 250);
                    if (fcTxStatus != 0 || writeNum != 1) {
                        hadError = 1;
                        clearTxBufferBestEffort();
                        ws_log(client_sock, "error", "Failed to send RX Flow Control (status=0x%08lX)", fcTxStatus);
                        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send RX Flow Control\"}");
                        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                        goto cleanup;
                    }
                }
                
                if (!isUudtFrame && rxId == rspId && expectedConsecutiveFrames > 0 && dlc >= 1 && (rxPtr->Data[4] & 0xF0) == 0x20) {
                    receivedConsecutiveFrames++;
                    expectedNextSn = (expectedNextSn + 1) & 0x0F;
                    start_time = GetTickCount();
                    if (receivedConsecutiveFrames >= expectedConsecutiveFrames) {
                        rxComplete = 1;
                        break;
                    }
                }
            }
        }
        if (!rxComplete && !isPassive && !isUudtSingleReq && !isFunctional && !isPassiveChannelOnly &&
            expectedConsecutiveFrames == 0 && periodicMsgId == 0 && keepaliveEnabled) {
            DWORD now = GetTickCount();
            int suppressed = (keepaliveSuppressUntilTick != 0 && (long)(keepaliveSuppressUntilTick - now) > 0);
            DWORD rxElapsed = now - rxTotalStart;
            DWORD elapsedSinceKa = (lastKeepaliveSentTick != 0) ? (now - lastKeepaliveSentTick) : rxElapsed;
            if (!suppressed && elapsedSinceKa >= 1800UL &&
                (rxElapsed >= 1800UL || (elapsedSinceKa >= 3600UL && rxElapsed >= 350UL))) {
                sendFunctionalTesterPresent(client_sock, 0, 1);
            }
        }
    }
    
    char responseJson[16384];
    int jsonOff = snprintf(responseJson, sizeof(responseJson), "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[");
    for (int i = 0; i < numRespLines && jsonOff < (int)sizeof(responseJson) - 8; i++) {
        int written = snprintf(
            responseJson + jsonOff,
            sizeof(responseJson) - (size_t)jsonOff,
            "%s\"%s\"",
            (i == 0) ? "" : ",",
            respLines[i]
        );
        if (written < 0 || jsonOff + written >= (int)sizeof(responseJson) - 4) break;
        jsonOff += written;
    }
    snprintf(responseJson + jsonOff, sizeof(responseJson) - (size_t)jsonOff, "]}");
    
    ws_send_text(client_sock, responseJson);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");

cleanup:
    isExecutingQuery = 0;
    if (wasAborted || hadError || rxOverflowErr || rxSeqErr) {
        managedIsoTpKeepalive = 0;
    } else if (isMultiFrameReq && !isFlashMultiFrame && !isReturnToNormalReq &&
               isConnectedToChannel && channelId && isCanProtocol(activeProtocol) &&
               !isPassive && !isBroadcast && keepaliveEnabled && !managedIsoTpKeepalive &&
               periodicMsgId == 0) {
        // Restore periodic TesterPresent after non-Flash multi-frame TX (e.g. $2C Live Data DPID setup)
        startPeriodicKeepalive(client_sock);
    }
    if (wasAborted) {
        clearTxBufferBestEffort();
    }
    if (wasAborted || hadError || rxOverflowErr || rxSeqErr) {
        if (isConnectedToChannel && channelId && pPassThruIoctl) {
            if (pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL) != 0) {
                drainRxQueue();
            }
        }
    }
    return;
}

void runCloseSession(SOCKET client_sock, const char *json) {
    char bus[32] = "";
    int isPassiveClose = 0;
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
    const char *pPassive = strstr(json, "\"passive\"");
    if (pPassive) {
        pPassive = strchr(pPassive, ':');
        if (pPassive) {
            while (*pPassive == ' ' || *pPassive == ':') pPassive++;
            if (strncmp(pPassive, "true", 4) == 0) {
                isPassiveClose = 1;
            }
        }
    }
    
    ws_log(client_sock, "info", "Closing GMLAN session (%s) for bus: %s", isPassiveClose ? "passive disconnect" : "ReturnToNormalMode", bus);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    
    cleanupPeriodicKeepalive();
    managedIsoTpKeepalive = 0;
    keepaliveSuppressUntilTick = 0;
    lastKeepaliveSentTick = 0;
    resetRawCanState();
    currentFilterRspId = 0;

    int sameProto = 1;
    if (bus[0] != '\0') {
        unsigned long targetProtocol = (strcmp(bus, "ls-can") == 0) ? 0x8008 : 5;
        sameProto = isConnectedToChannel &&
                    ((activeProtocol == targetProtocol) ||
                     (isSwCanProtocol(targetProtocol) && isSwCanProtocol(activeProtocol)));
    }

    if (!isPassiveClose && !isPassiveChannelOnly && isConnectedToChannel && channelId && pPassThruWriteMsgs && isCanProtocol(activeProtocol) && sameProto) {
        // Send ReturnToNormalMode (20) functional broadcast
        PASSTHRU_MSG normalMsg;
        memset(&normalMsg, 0, sizeof(normalMsg));
        normalMsg.ProtocolID = activeProtocol;
        normalMsg.TxFlags = 0;
        normalMsg.DataSize = 12; // Pad to 8 data bytes
        normalMsg.ExtraDataIndex = 12;
        normalMsg.Data[0] = 0x00; normalMsg.Data[1] = 0x00;
        // For both HS-CAN and LS-CAN, GMLAN uses functional broadcast ID 0x101
        normalMsg.Data[2] = 0x01; normalMsg.Data[3] = 0x01; // ID 0x101
        normalMsg.Data[4] = 0xFE; // Target FE (all subnets)
        normalMsg.Data[5] = 0x01; // PCI: 1 byte
        normalMsg.Data[6] = 0x20; // ReturnToNormalMode
        // Data[7..11] will be 0x00
        
        unsigned long writeNum = 1;
        long status = pPassThruWriteMsgs(channelId, &normalMsg, &writeNum, 250);
        if (status == 0 && writeNum == 1) {
            ws_log(client_sock, "info", "ReturnToNormalMode (20) functional broadcast sent.");
        } else {
            clearTxBufferBestEffort();
            ws_log(client_sock, "warning", "Failed to send ReturnToNormalMode (20): 0x%08lX", status);
        }
        Sleep(100);
    } else if (!isPassiveClose) {
        ws_log(client_sock, "info", "No active matching CAN session to close.");
    }
    
    if (isConnectedToChannel) {
        if (isKlineProtocol(activeProtocol)) {
            gracefulCloseKlineSession();
            keepaliveEnabled = 1;
        }
        if (pPassThruIoctl && channelId) {
            pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
        }
        resetKwpSessionState();
        resetRawCanState();
        isPassiveChannelOnly = 0;
        if (pPassThruDisconnect && channelId) {
            ws_log(client_sock, "info", "Disconnecting J2534 channel (keeping VCI device open)...");
            pPassThruDisconnect(channelId);
        }
        isConnectedToChannel = 0;
        channelId = 0;
        activeProtocol = 0;
        activeBaud = 0;
    } else {
        isPassiveChannelOnly = 0;
    }
    if (!isPassiveClose) {
        keepaliveEnabled = 1;
    }
    
    ws_send_text(client_sock, "{\"type\":\"CLOSE_SESSION_RESULT\",\"status\":\"ok\"}");
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}

