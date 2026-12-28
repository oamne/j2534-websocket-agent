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

void runReadDtc(SOCKET client_sock, const char *json) {
    if (isStreamingRawCan) {
        resetRawCanState();
    }
    unsigned long reqId = 0;
    unsigned long rspId = 0;
    char bus[32] = "";
    unsigned long baudRate = 0;
    int customMask = -1;
    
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
    p = strstr(json, "\"baudRate\"");
    if (p) {
        p = strchr(p, ':');
        if (p) baudRate = strtoul(p + 1, NULL, 10);
    }
    p = strstr(json, "\"mask\"");
    if (p) {
        p = strchr(p, ':');
        if (p) {
            p++;
            while (*p == ' ' || *p == '"') p++;
            char *endPtr = NULL;
            unsigned long parsedMask = strtoul(p, &endPtr, 0);
            if (endPtr != p && parsedMask <= 0xFFUL) {
                customMask = (int)parsedMask;
            }
        }
    }
    
    if (strcmp(bus, "hs-can") != 0 && strcmp(bus, "ls-can") != 0) {
        ws_log(client_sock, "error", "Rejected READ_DTC with invalid bus='%s'", bus);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Invalid or missing CAN bus\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }

    ws_log(client_sock, "info", "Reading DTCs: reqId=0x%lX, rspId=0x%lX, bus=%s, baud=%lu", reqId, rspId, bus, baudRate);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    
    unsigned long protocol = (strcmp(bus, "ls-can") == 0) ? SW_CAN_PS : 5UL;
    if (baudRate == 0) {
        baudRate = (protocol == SW_CAN_PS) ? 33333UL : 500000UL;
    }
    int wasAlreadyOpen = isConnectedToVci;
    int wasPassive = isPassiveChannelOnly;
    int res = connectChannel(protocol, baudRate, client_sock);
    // If VCI disconnect/sleep error on an already-open VCI, escalate to device reopen
    if (res < 0 && isHwDisconnectError(-res) && wasAlreadyOpen) {
        if (reconnectDevice(client_sock) == 0) {
            res = connectChannel(protocol, baudRate, client_sock);
            wasPassive = 0;
        }
    }
    if (res < 0) { // CORRECTED check from res != 0
        ws_log(client_sock, "error", "Failed to connect to channel for DTC: %d", res);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to connect to CAN channel\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    keepaliveSuppressUntilTick = 0;
    
    // Run wakeup and session initialization on fresh connection or transition out of passive listen
    if (res == 1 || wasPassive) {
        if (isSwCanProtocol(activeProtocol)) {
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
                ws_log(client_sock, "warning", "LS-CAN wakeUpLinks failed (0x%08lX) — skipping dead SW-CAN init", linkSt);
            } else {
                // Non-intrusive LS-CAN wakeup only (no FE 02 10 02 / FE 01 28 normal-comm silence on simple DTC read)
                Sleep(1500);
            }
        } else if (activeProtocol == 5) {
            sendHsCanTesterPresent();
        }
    }
    
    PASSTHRU_MSG txMsg;
    memset(&txMsg, 0, sizeof(txMsg));
    txMsg.ProtocolID = activeProtocol;
    txMsg.TxFlags = 0;
    txMsg.DataSize = 12;
    txMsg.ExtraDataIndex = 12;
    txMsg.Data[0] = (reqId >> 24) & 0xFF;
    txMsg.Data[1] = (reqId >> 16) & 0xFF;
    txMsg.Data[2] = (reqId >> 8) & 0xFF;
    txMsg.Data[3] = reqId & 0xFF;
    
    unsigned char mask = (customMask >= 0)
        ? (unsigned char)customMask
        : ((reqId == 0x7E0 || (reqId == 0x257 && activeProtocol == 5)) ? 0x12 : 0x10);
    txMsg.Data[4] = 0x03; // length 3
    txMsg.Data[5] = 0xA9; // Service
    txMsg.Data[6] = 0x81; // Sub-service
    txMsg.Data[7] = mask; // Mask
    txMsg.Data[8] = 0x00;
    txMsg.Data[9] = 0x00;
    txMsg.Data[10] = 0x00;
    txMsg.Data[11] = 0x00;
    
    if (rspId != currentFilterRspId) {
        stopPeriodicKeepalive();
        pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
        pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
        periodicMsgId = 0;
        unsigned long filterId1 = 0;
        unsigned long filterId2 = 0;
        unsigned long altId = getPairedGmlanRspId(rspId);
        registerPassFilter(activeProtocol, 0x000007FF, rspId, &filterId1);
        if (altId != rspId) {
            registerPassFilter(activeProtocol, 0x000007FF, altId, &filterId2);
        }
        currentFilterRspId = rspId;
    }
    if (periodicMsgId == 0) {
        startPeriodicKeepalive(client_sock);
    }

    if (pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL) != 0) {
        drainRxQueue();
    }
    
    isExecutingQuery = 1;
    unsigned long numMsgs = 1;
    long status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, 500);
    if (status == 0 && numMsgs != 1) status = ERR_TIMEOUT;
    if (status != 0) {
        clearTxBufferBestEffort();
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Failed to send DTC request: 0x%08lX", status);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send DTC request\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        goto cleanup;
    }
    
    char dtcLines[128][128];
    int numDtcLines = 0;
    
    DWORD total_start = GetTickCount();
    DWORD start_time = total_start;
    DWORD waitWindowMs = 1500UL;
    unsigned long targetUudtId = 0x500 + (rspId & 0xFF);
    unsigned long targetIsoTpId = ((rspId & 0xF00) == 0x500) ? getPairedGmlanRspId(rspId) : rspId;
    int rxDone = 0;
    
    while (!rxDone &&
           (GetTickCount() - start_time) < waitWindowMs &&
           (GetTickCount() - total_start) < 30000UL) {
        if (checkWebSocketAbort(client_sock)) {
            ws_log(client_sock, "info", "Scan aborted by user.");
            break;
        }
        
        for (int burst = 0; burst < 16 && !rxDone; burst++) {
            PASSTHRU_MSG rxBuf;
            memset(&rxBuf, 0, sizeof(rxBuf));
            numMsgs = 1;
            status = pPassThruReadMsgs(channelId, &rxBuf, &numMsgs, (burst == 0) ? 20 : 0);
            if (!isReadableRxStatus(status)) {
                isExecutingQuery = 0;
                ws_log(client_sock, "error", "VCI read error during READ_DTC: 0x%08lX", status);
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"VCI read error during DTC read\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                goto cleanup;
            }
            if (numMsgs == 0) {
                break;
            }
            PASSTHRU_MSG *rxMsg = &rxBuf;
            if (rxMsg->DataSize <= 4 || isNonDataRxStatus(rxMsg->RxStatus)) {
                continue;
            }
            unsigned long rxId = ((unsigned long)rxMsg->Data[0] << 24) |
                                 ((unsigned long)rxMsg->Data[1] << 16) |
                                 ((unsigned long)rxMsg->Data[2] << 8)  |
                                 ((unsigned long)rxMsg->Data[3]);
            
            if (rxId == rspId || rxId == targetUudtId || rxId == targetIsoTpId) {
                int dlc = (rxMsg->DataSize > 4) ? (rxMsg->DataSize - 4) : 0;
                if (dlc > 8) dlc = 8;
                
                // Handle NRC on ISO-TP response channel: 03 7F A9 xx
                if (rxId == targetIsoTpId && dlc >= 4 && (rxMsg->Data[4] & 0xF0) == 0x00 &&
                    rxMsg->Data[5] == 0x7F && rxMsg->Data[6] == 0xA9) {
                    if (rxMsg->Data[7] == 0x78) {
                        start_time = GetTickCount();
                        if (waitWindowMs < 7000UL) waitWindowMs = 7000UL;
                        continue;
                    }
                    // Hard negative response (e.g. 7F A9 22): record line and stop waiting early
                    char nrcLine[128];
                    int nOff = snprintf(nrcLine, sizeof(nrcLine), "%lX", rxId);
                    for (int k = 0; k < dlc && nOff < (int)sizeof(nrcLine) - 4; k++) {
                        nOff += snprintf(nrcLine + nOff, sizeof(nrcLine) - (size_t)nOff, " %02X", rxMsg->Data[4 + k]);
                    }
                    if (numDtcLines < 128) {
                        snprintf(dtcLines[numDtcLines++], sizeof(dtcLines[0]), "%s", nrcLine);
                    }
                    rxDone = 1;
                    break;
                }
                
                char line[128];
                int off = snprintf(line, sizeof(line), "%lX", rxId);
                for (int k = 0; k < dlc && off < (int)sizeof(line) - 4; k++) {
                    off += snprintf(line + off, sizeof(line) - (size_t)off, " %02X", rxMsg->Data[4 + k]);
                }
                
                int dup = 0;
                for (int d = 0; d < numDtcLines; d++) {
                    if (strcmp(dtcLines[d], line) == 0) {
                        dup = 1; break;
                    }
                }
                if (!dup && numDtcLines < 128) {
                    snprintf(dtcLines[numDtcLines++], sizeof(dtcLines[0]), "%s", line);
                }

                // End-of-list sentinel `81 00 00 00` on UUDT channel: preserve in dtcLines then exit immediately
                if (rxId == targetUudtId && dlc >= 4 &&
                    rxMsg->Data[4] == 0x81 && rxMsg->Data[5] == 0x00 &&
                    rxMsg->Data[6] == 0x00 && rxMsg->Data[7] == 0x00) {
                    rxDone = 1;
                    break;
                }
            }
        }
    }
    isExecutingQuery = 0;
    
    // No per-ECU FE 01 20 broadcast (10 02 / 28 are no longer emitted on DTC read; CLOSE_SESSION handles final teardown)
    char responseJson[16384];
    int jsonOff = snprintf(responseJson, sizeof(responseJson), "{\"type\":\"DTC_RESULT\",\"dtcs\":[");
    if (jsonOff < 0) jsonOff = 0;
    for (int i = 0; i < numDtcLines && jsonOff < (int)sizeof(responseJson) - 8; i++) {
        int written = snprintf(
            responseJson + jsonOff,
            sizeof(responseJson) - (size_t)jsonOff,
            "%s\"%s\"",
            (i == 0) ? "" : ",",
            dtcLines[i]
        );
        if (written < 0 || jsonOff + written >= (int)sizeof(responseJson) - 4) break;
        jsonOff += written;
    }
    snprintf(responseJson + jsonOff, sizeof(responseJson) - (size_t)jsonOff, "]}");
    
    ws_send_text(client_sock, responseJson);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");

cleanup:
    // Keep open to optimize subsequent DTC requests. Closing is handled via WebSocket close or CLOSE_SESSION.
    // disconnectCurrentVci();
    return;
}
