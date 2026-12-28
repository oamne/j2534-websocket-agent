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

EcuRequestItem hsEcuItems[32];
int numHsEcuItems = 0;
EcuRequestItem lsEcuItems[32];
int numLsEcuItems = 0;

void parseEcuList(const char *json, const char *key, EcuRequestItem *items, int *count) {
    *count = 0;
    const char *listStart = strstr(json, key);
    if (!listStart) return;
    const char *p = strchr(listStart, '[');
    if (!p) return;
    const char *listEnd = strchr(p, ']');
    if (!listEnd) return;
    p++;

    while (p < listEnd && *count < 32) {
        p = strstr(p, "reqId");
        if (!p || p >= listEnd) break;
        p = strchr(p, ':');
        if (!p || p >= listEnd) break;
        unsigned long reqId = strtoul(p + 1, NULL, 10);

        p = strstr(p, "rspId");
        if (!p || p >= listEnd) break;
        p = strchr(p, ':');
        if (!p || p >= listEnd) break;
        unsigned long rspId = strtoul(p + 1, NULL, 10);

        p = strstr(p, "address");
        if (!p || p >= listEnd) break;
        p = strchr(p, ':');
        if (!p || p >= listEnd) break;
        unsigned long address = strtoul(p + 1, NULL, 10);

        items[*count].reqId = reqId;
        items[*count].rspId = rspId;
        items[*count].address = address;
        (*count)++;

        // Advance past closing brace of current object
        p = strchr(p, '}');
        if (!p || p >= listEnd) break;
        p++;
    }
}

static int hasRspId(const unsigned long *list, int count, unsigned long rspId) {
    for (int i = 0; i < count; i++) {
        if (list[i] == rspId) return 1;
    }
    return 0;
}

static void emitEcuFound(SOCKET client_sock, const char *busName, unsigned long rxId, const unsigned char *payload, int dlc) {
    unsigned long reqId = 0;
    if (rxId >= 0x7E8 && rxId <= 0x7EF) {
        reqId = rxId - 8;
    } else if (rxId >= 0x600 && rxId <= 0x6FF) {
        reqId = rxId - 0x400;
    } else {
        reqId = rxId - 8;
    }

    char payloadHex[64] = "";
    int off = 0;
    for (int k = 0; k < dlc && off < (int)sizeof(payloadHex) - 3; k++) {
        off += snprintf(payloadHex + off, sizeof(payloadHex) - (size_t)off, "%02X", payload[k]);
    }

    char ecuFoundJson[512];
    snprintf(ecuFoundJson, sizeof(ecuFoundJson),
             "{\"type\":\"ECU_FOUND\",\"reqId\":%lu,\"rspId\":%lu,\"bus\":\"%s\",\"payload\":\"%s\"}",
             reqId, rxId, busName, payloadHex);
    ws_send_text(client_sock, ecuFoundJson);
}

static int probePhysicalPowertrainEcu(
    SOCKET client_sock,
    unsigned long reqId,
    unsigned long rspId,
    unsigned long *foundHsRspIds,
    int *numFoundHs,
    int *aborted
) {
    const unsigned char probes[3][3] = {
        { 0x02, 0x1A, 0x9A }, // Canonical READ_DID9A
        { 0x02, 0x1A, 0xB0 }, // GlobalTIS / SPS DID B0
        { 0x02, 0x27, 0x01 }  // Security Seed fallback (matches WebSerial unit scan)
    };

    for (int pIdx = 0; pIdx < 3 && !(*aborted); pIdx++) {
        pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

        PASSTHRU_MSG pTx;
        memset(&pTx, 0, sizeof(pTx));
        pTx.ProtocolID = 5;
        pTx.TxFlags = 0;
        pTx.DataSize = 12;
        pTx.ExtraDataIndex = 12;
        pTx.Data[0] = (reqId >> 24) & 0xFF;
        pTx.Data[1] = (reqId >> 16) & 0xFF;
        pTx.Data[2] = (reqId >> 8) & 0xFF;
        pTx.Data[3] = reqId & 0xFF;
        pTx.Data[4] = probes[pIdx][0];
        pTx.Data[5] = probes[pIdx][1];
        pTx.Data[6] = probes[pIdx][2];

        unsigned long writeNum = 1;
        long pSt = pPassThruWriteMsgs(channelId, &pTx, &writeNum, 250);
        if (pSt != 0 || writeNum != 1) {
            clearTxBufferBestEffort();
            continue;
        }

        DWORD pStart = GetTickCount();
        DWORD windowMs = 260;
        while (GetTickCount() - pStart < windowMs) {
            if (checkWebSocketAbort(client_sock)) {
                *aborted = 1;
                ws_log(client_sock, "info", "Scan aborted by user.");
                return 0;
            }
            for (int burst = 0; burst < 16; burst++) {
                PASSTHRU_MSG rxBuf;
                memset(&rxBuf, 0, sizeof(rxBuf));
                unsigned long numMsgs = 1;
                long status = pPassThruReadMsgs(channelId, &rxBuf, &numMsgs, (burst == 0) ? 15 : 0);
                if (!isReadableRxStatus(status) || numMsgs == 0) {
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
                if (rxId != rspId) {
                    continue;
                }
                int dlc = (int)(rxMsg->DataSize - 4);
                if (dlc > 8) dlc = 8;
                if (dlc >= 4 && rxMsg->Data[5] == 0x7F && rxMsg->Data[7] == 0x78) {
                    pStart = GetTickCount();
                    windowMs = 450;
                    continue;
                }
                int valid = 0;
                if (dlc >= 3 && rxMsg->Data[5] == 0x5A && (rxMsg->Data[6] == 0x9A || rxMsg->Data[6] == 0xB0)) {
                    valid = 1;
                } else if (dlc >= 3 && rxMsg->Data[5] == 0x67) {
                    valid = 1;
                } else if (dlc >= 3 && rxMsg->Data[5] == 0x7F && (rxMsg->Data[6] == 0x1A || rxMsg->Data[6] == 0x27)) {
                    valid = 1;
                }
                if (valid) {
                    if (*numFoundHs < 32) {
                        foundHsRspIds[(*numFoundHs)++] = rxId;
                    }
                    emitEcuFound(client_sock, "hs-can", rxId, &rxMsg->Data[4], dlc);
                    return 1;
                }
            }
        }
    }
    return 0;
}

void runScanAll(SOCKET client_sock, const char *json) {
    if (isStreamingRawCan) {
        resetRawCanState();
    }
    ws_log(client_sock, "info", "Starting GMLAN functional broadcast scan...");
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    isExecutingQuery = 1;
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    keepaliveSuppressUntilTick = 0;
    int aborted = 0;

    stopPeriodicKeepalive();
    parseEcuList(json, "\"hsEcus\"", hsEcuItems, &numHsEcuItems);
    parseEcuList(json, "\"lsEcus\"", lsEcuItems, &numLsEcuItems);
    
    // Phase 1: HS-CAN (fail-closed if caller passed 0 hsEcus)
    if (!aborted && numHsEcuItems > 0) {
        ws_log(client_sock, "info", "Connecting to HS-CAN (500k)...");
        int wasAlreadyOpen = isConnectedToVci;
        int res = connectChannel(5, 500000, client_sock); // 5 = CAN
        if (res < 0 && isHwDisconnectError(-res) && wasAlreadyOpen) {
            if (reconnectDevice(client_sock) == 0) {
                res = connectChannel(5, 500000, client_sock);
            }
        }
        if (res < 0) {
            ws_log(client_sock, "error", "Failed to connect to HS-CAN: %d", res);
        } else {
            stopPeriodicKeepalive();
            pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
            unsigned long filterId1 = 0;
            unsigned long filterId2 = 0;
            registerPassFilter(5, 0x000007E0, 0x00000640, &filterId1);
            registerPassFilter(5, 0x000007F8, 0x000007E8, &filterId2);
            currentFilterRspId = 0;

            ws_send_text(client_sock, "{\"type\":\"SCAN_PROGRESS\",\"index\":0,\"total\":100,\"msg\":\"Scanning HS-CAN subnets...\"}");

            // Aligned 1:1 with Tech2 / GM DPS: functional 3E wakeup + 40ms, then flush ambient RX before 1A B0
            sendHsCanTesterPresent();
            pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);

            PASSTHRU_MSG txMsg;
            memset(&txMsg, 0, sizeof(txMsg));
            txMsg.ProtocolID = 5;
            txMsg.TxFlags = 0;
            txMsg.DataSize = 12;
            txMsg.ExtraDataIndex = 12;
            txMsg.Data[0] = 0x00;
            txMsg.Data[1] = 0x00;
            txMsg.Data[2] = 0x01;
            txMsg.Data[3] = 0x01;
            txMsg.Data[4] = 0xFE;
            txMsg.Data[5] = 0x02;
            txMsg.Data[6] = 0x1A;
            txMsg.Data[7] = 0xB0;

            unsigned long writeNum = 1;
            if (pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 250) != 0 || writeNum != 1) {
                clearTxBufferBestEffort();
            }

            unsigned long foundHsRspIds[32];
            int numFoundHs = 0;
            
            DWORD start_time = GetTickCount();
            while (GetTickCount() - start_time < 700) {
                if (checkWebSocketAbort(client_sock)) {
                    aborted = 1;
                    ws_log(client_sock, "info", "Scan aborted by user.");
                    break;
                }
                
                for (int burst = 0; burst < 16; burst++) {
                    PASSTHRU_MSG rxBuf;
                    memset(&rxBuf, 0, sizeof(rxBuf));
                    unsigned long numMsgs = 1;
                    long status = pPassThruReadMsgs(channelId, &rxBuf, &numMsgs, (burst == 0) ? 15 : 0);
                    if (!isReadableRxStatus(status) || numMsgs == 0) {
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
                    if (!((rxId >= 0x640 && rxId <= 0x65F) || (rxId >= 0x7E8 && rxId <= 0x7EF))) {
                        continue;
                    }
                    
                    int dlc = (int)(rxMsg->DataSize - 4);
                    if (dlc > 8) dlc = 8;
                    if (dlc >= 3 && rxMsg->Data[5] == 0x5A && rxMsg->Data[6] == 0xB0) {
                        if (!hasRspId(foundHsRspIds, numFoundHs, rxId)) {
                            if (numFoundHs < 32) foundHsRspIds[numFoundHs++] = rxId;
                            emitEcuFound(client_sock, "hs-can", rxId, &rxMsg->Data[4], dlc);
                        }
                    }
                }
            }

            // Fallback probe (1A 9A functional + physical 0x7E0/0x7E1) if ECM 0x7E8 was missed on 1A B0
            if (!aborted && !hasRspId(foundHsRspIds, numFoundHs, 0x7E8)) {
                pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
                txMsg.Data[6] = 0x1A;
                txMsg.Data[7] = 0x9A;
                writeNum = 1;
                if (pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 250) != 0 || writeNum != 1) {
                    clearTxBufferBestEffort();
                }

                DWORD fb_start = GetTickCount();
                while (GetTickCount() - fb_start < 260) {
                    if (checkWebSocketAbort(client_sock)) {
                        aborted = 1;
                        ws_log(client_sock, "info", "Scan aborted by user.");
                        break;
                    }
                    for (int burst = 0; burst < 16; burst++) {
                        PASSTHRU_MSG rxBuf;
                        memset(&rxBuf, 0, sizeof(rxBuf));
                        unsigned long numMsgs = 1;
                        long status = pPassThruReadMsgs(channelId, &rxBuf, &numMsgs, (burst == 0) ? 15 : 0);
                        if (!isReadableRxStatus(status) || numMsgs == 0) {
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
                        if (!((rxId >= 0x640 && rxId <= 0x65F) || (rxId >= 0x7E8 && rxId <= 0x7EF))) {
                            continue;
                        }
                        int dlc = (int)(rxMsg->DataSize - 4);
                        if (dlc > 8) dlc = 8;
                        if (dlc >= 4 && rxMsg->Data[5] == 0x5A && rxMsg->Data[6] == 0x9A) {
                            if (!hasRspId(foundHsRspIds, numFoundHs, rxId)) {
                                if (numFoundHs < 32) foundHsRspIds[numFoundHs++] = rxId;
                                emitEcuFound(client_sock, "hs-can", rxId, &rxMsg->Data[4], dlc);
                            }
                        }
                    }
                }

                // Targeted physical probe for ECM (0x7E0/0x7E8)
                if (!aborted && !hasRspId(foundHsRspIds, numFoundHs, 0x7E8)) {
                    probePhysicalPowertrainEcu(client_sock, 0x7E0, 0x7E8, foundHsRspIds, &numFoundHs, &aborted);
                }
            }

            // Targeted physical probe for any requested 0x7E1..0x7E7 powertrain ECU (independent of ECM 0x7E8 presence)
            for (int h = 0; h < numHsEcuItems && !aborted; h++) {
                if (hsEcuItems[h].reqId >= 0x7E1 && hsEcuItems[h].reqId <= 0x7E7 &&
                    !hasRspId(foundHsRspIds, numFoundHs, hsEcuItems[h].rspId)) {
                    probePhysicalPowertrainEcu(
                        client_sock,
                        hsEcuItems[h].reqId,
                        hsEcuItems[h].rspId,
                        foundHsRspIds,
                        &numFoundHs,
                        &aborted
                    );
                }
            }
        }
    }
    
    // Phase 2: LS-CAN (fail-closed: skip if lsEcus is omitted or empty)
    int skipLsScan = (numLsEcuItems == 0);
    if (!aborted && !skipLsScan) {
        ws_log(client_sock, "info", "Connecting to LS-CAN (33.3k Pin 1)...");
        int wasAlreadyOpen = isConnectedToVci;
        int res = connectChannel(0x8008, 33333, client_sock); // 0x8008 = SW_CAN_PS
        if (res < 0 && isHwDisconnectError(-res) && wasAlreadyOpen) {
            if (reconnectDevice(client_sock) == 0) {
                res = connectChannel(0x8008, 33333, client_sock);
            }
        }
        if (res < 0) {
            ws_log(client_sock, "error", "Failed to connect to LS-CAN: %d", res);
        } else {
            pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
            unsigned long filterId1 = 0;
            unsigned long filterId2 = 0;
            registerPassFilter(activeProtocol, 0x00000700, 0x00000600, &filterId1);
            registerPassFilter(activeProtocol, 0x000007F8, 0x000007E8, &filterId2);
            currentFilterRspId = 0;

            ws_send_text(client_sock, "{\"type\":\"SCAN_PROGRESS\",\"index\":50,\"total\":100,\"msg\":\"Scanning LS-CAN subnets...\"}");
            
            // 1. High-Voltage Wakeup (High Volt wakeup pulse)
            // DPS log: High Volt sent, then 500ms wait before wakeUpLinks
            ws_log(client_sock, "info", "LS-CAN wakeup: High Volt + wakeUpLinks...");
            PASSTHRU_MSG wakeMsg;
            memset(&wakeMsg, 0, sizeof(wakeMsg));
            wakeMsg.ProtocolID = activeProtocol; // SW_CAN_PS (0x8008)
            wakeMsg.TxFlags = SW_CAN_HV_TX; // Trigger high-voltage pulse as standard 11-bit ID
            wakeMsg.DataSize = 4;
            wakeMsg.ExtraDataIndex = 4;
            wakeMsg.Data[0] = 0x00;
            wakeMsg.Data[1] = 0x00;
            wakeMsg.Data[2] = 0x01;
            wakeMsg.Data[3] = 0x00; // ID: 0x100
            
            unsigned long writeNum = 1;
            if (pPassThruWriteMsgs(channelId, &wakeMsg, &writeNum, 250) != 0 || writeNum != 1) {
                clearTxBufferBestEffort();
            }
            
            // DPS log shows ~510ms delay between High Volt pulse and wakeUpLinks
            Sleep(500);
            
            // 2. wakeUpLinks (02 10 04) — functional address FD
            // DPS: 00 00 01 01 FD 02 10 04
            PASSTHRU_MSG linkMsg;
            memset(&linkMsg, 0, sizeof(linkMsg));
            linkMsg.ProtocolID = activeProtocol;
            linkMsg.TxFlags = 0; // standard 11-bit ID
            linkMsg.DataSize = 12; // Pad to 8 data bytes
            linkMsg.ExtraDataIndex = 12;
            linkMsg.Data[0] = 0x00;
            linkMsg.Data[1] = 0x00;
            linkMsg.Data[2] = 0x01;
            linkMsg.Data[3] = 0x01; // CAN ID: 0x00000101 (GMLAN functional ID)
            linkMsg.Data[4] = 0xFD; // Target Address: FD
            linkMsg.Data[5] = 0x02; // PCI
            linkMsg.Data[6] = 0x10; // Initiate Diagnostic Operation
            linkMsg.Data[7] = 0x04; // wakeUpLinks
            
            writeNum = 1;
            long linkSt = pPassThruWriteMsgs(channelId, &linkMsg, &writeNum, 250);
            if (linkSt != 0 || writeNum == 0) {
                clearTxBufferBestEffort();
                ws_log(client_sock, "warning", "LS-CAN wakeUpLinks write failed (0x%08lX) — skipping dead SW-CAN bus scan", linkSt);
            } else {
            
            // DPS log shows ~1.5s delay between wakeUpLinks and Tester Present/scan
            // SW-CAN modules require this delay to transition out of sleep mode
            Sleep(1500);
            
            // 3. Tester Present functional broadcast
            // DPS: 00 00 01 01 FE 01 3E
            PASSTHRU_MSG txMsg;
            memset(&txMsg, 0, sizeof(txMsg));
            txMsg.ProtocolID = activeProtocol;
            txMsg.TxFlags = 0; // standard 11-bit CAN ID
            txMsg.DataSize = 12; // Pad to 8 data bytes
            txMsg.ExtraDataIndex = 12;
            txMsg.Data[0] = 0x00;
            txMsg.Data[1] = 0x00;
            txMsg.Data[2] = 0x01;
            txMsg.Data[3] = 0x01; // CAN ID: 0x00000101 (GMLAN functional ID)
            txMsg.Data[4] = 0xFE; // Target Address: FE
            txMsg.Data[5] = 0x01; // PCI: 1 byte
            txMsg.Data[6] = 0x3E; // Tester Present
            
            writeNum = 1;
            if (pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 250) != 0 || writeNum != 1) {
                clearTxBufferBestEffort();
            }
            
            Sleep(50);
            pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
            
            // 4. Read DID B0 functional broadcast
            // DPS: 00 00 01 01 FE 02 1A B0
            txMsg.DataSize = 12; // Pad to 8 data bytes
            txMsg.ExtraDataIndex = 12;
            txMsg.Data[4] = 0xFE; // Target Address: FE
            txMsg.Data[5] = 0x02; // PCI: 2 bytes
            txMsg.Data[6] = 0x1A; // Read DID
            txMsg.Data[7] = 0xB0; // DID B0
            txMsg.Data[8] = 0x00;
            txMsg.Data[9] = 0x00;
            txMsg.Data[10] = 0x00;
            txMsg.Data[11] = 0x00;
            
            writeNum = 1;
            if (pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 250) != 0 || writeNum != 1) {
                clearTxBufferBestEffort();
            }

            unsigned long foundLsRspIds[32];
            int numFoundLs = 0;
            
            // Listen for responses for 700ms
            DWORD start_time = GetTickCount();
            while (GetTickCount() - start_time < 700) {
                if (checkWebSocketAbort(client_sock)) {
                    aborted = 1;
                    ws_log(client_sock, "info", "Scan aborted by user.");
                    break;
                }
                
                for (int burst = 0; burst < 16; burst++) {
                    PASSTHRU_MSG rxBuf;
                    memset(&rxBuf, 0, sizeof(rxBuf));
                    unsigned long numMsgs = 1;
                    long status = pPassThruReadMsgs(channelId, &rxBuf, &numMsgs, (burst == 0) ? 15 : 0);
                    if (!isReadableRxStatus(status) || numMsgs == 0) {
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
                    int dlc = (int)(rxMsg->DataSize - 4);
                    if (dlc > 8) dlc = 8;
                    if (dlc >= 3 && rxMsg->Data[5] == 0x5A && rxMsg->Data[6] == 0xB0) {
                        if (!hasRspId(foundLsRspIds, numFoundLs, rxId)) {
                            if (numFoundLs < 32) foundLsRspIds[numFoundLs++] = rxId;
                            emitEcuFound(client_sock, "ls-can", rxId, &rxMsg->Data[4], dlc);
                        }
                    }
                }
            }
            
            if (!aborted) {
                // Start Extended Diagnostic Session (10 02) functional broadcast on FE
                PASSTHRU_MSG sessMsg;
                memset(&sessMsg, 0, sizeof(sessMsg));
                sessMsg.ProtocolID = activeProtocol;
                sessMsg.TxFlags = 0; // standard 11-bit ID
                sessMsg.DataSize = 12; // Pad to 8 data bytes
                sessMsg.ExtraDataIndex = 12;
                sessMsg.Data[0] = 0x00; sessMsg.Data[1] = 0x00;
                sessMsg.Data[2] = 0x01; sessMsg.Data[3] = 0x01; // ID 0x101
                sessMsg.Data[4] = 0xFE; // FE target (all subnets)
                sessMsg.Data[5] = 0x02; // PCI: 2 bytes
                sessMsg.Data[6] = 0x10; // Initiate Diagnostic Operation
                sessMsg.Data[7] = 0x02; // extended diagnostic session
                writeNum = 1;
                if (pPassThruWriteMsgs(channelId, &sessMsg, &writeNum, 250) != 0 || writeNum != 1) {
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
                writeNum = 1;
                if (pPassThruWriteMsgs(channelId, &silenceMsg, &writeNum, 250) != 0 || writeNum != 1) {
                    clearTxBufferBestEffort();
                }
            }
            }
        }
    }
    
    isExecutingQuery = 0;
    
    ws_send_text(client_sock, "{\"type\":\"SCAN_COMPLETE\"}");
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}
