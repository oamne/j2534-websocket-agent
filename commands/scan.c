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
    
    const char *p = listStart;
    while (*p && *p != ']' && *count < 32) {
        p = strstr(p, "reqId");
        if (!p) break;
        p = strchr(p, ':');
        if (!p) break;
        unsigned long reqId = strtoul(p + 1, NULL, 10);
        
        p = strstr(p, "rspId");
        if (!p) break;
        p = strchr(p, ':');
        if (!p) break;
        unsigned long rspId = strtoul(p + 1, NULL, 10);
        
        p = strstr(p, "address");
        if (!p) break;
        p = strchr(p, ':');
        if (!p) break;
        unsigned long address = strtoul(p + 1, NULL, 16);
        
        items[*count].reqId = reqId;
        items[*count].rspId = rspId;
        items[*count].address = address;
        (*count)++;
        
        // Find next object in array
        p = strchr(p, '}');
        if (!p) break;
    }
}

void runScanAll(SOCKET client_sock, const char *json) {
    ws_log(client_sock, "info", "Starting GMLAN functional broadcast scan...");
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    isExecutingQuery = 1;
    int aborted = 0;
    
    // Phase 1: HS-CAN
    if (!aborted) {
        ws_log(client_sock, "info", "Connecting to HS-CAN (500k)...");
        int res = connectChannel(5, 500000, client_sock); // 5 = CAN
        if (res < 0) {
            ws_log(client_sock, "error", "Failed to connect to HS-CAN: %d", res);
        } else {
            unsigned long filterId1 = 0;
            unsigned long filterId2 = 0;
            registerPassFilter(5, 0x00000700, 0x00000600, &filterId1);
            registerPassFilter(5, 0x000007F8, 0x000007E8, &filterId2);

            ws_send_text(client_sock, "{\"type\":\"SCAN_PROGRESS\",\"index\":0,\"total\":100,\"msg\":\"Scanning HS-CAN subnets...\"}");
            
            PASSTHRU_MSG txMsg;
            memset(&txMsg, 0, sizeof(txMsg));
            txMsg.ProtocolID = 5; // CAN
            txMsg.TxFlags = 0; // standard 11-bit CAN ID
            txMsg.DataSize = 4 + 8; // ID (4 bytes) + 8 data bytes
            txMsg.Data[0] = 0x00;
            txMsg.Data[1] = 0x00;
            txMsg.Data[2] = 0x01;
            txMsg.Data[3] = 0x01; // CAN ID: 0x00000101 (GMLAN functional ID)
            txMsg.Data[4] = 0xFE; // Target Address: FE (all subnets)
            txMsg.Data[5] = 0x01; // PCI: 1 byte
            txMsg.Data[6] = 0x3E; // Tester Present
            txMsg.Data[7] = 0x00;
            txMsg.Data[8] = 0x00;
            txMsg.Data[9] = 0x00;
            txMsg.Data[10] = 0x00;
            txMsg.Data[11] = 0x00;
            
            unsigned long writeNum = 1;
            pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 100);
            
            Sleep(50);
            
            txMsg.DataSize = 4 + 8; // ID (4 bytes) + 8 data bytes
            txMsg.Data[4] = 0xFE; // Target Address: FE (all subnets)
            txMsg.Data[5] = 0x02; // PCI: 2 bytes
            txMsg.Data[6] = 0x1A; // Read DID
            txMsg.Data[7] = 0xB0; // DID B0
            txMsg.Data[8] = 0x00;
            txMsg.Data[9] = 0x00;
            txMsg.Data[10] = 0x00;
            txMsg.Data[11] = 0x00;
            
            writeNum = 1;
            pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 100);
            
            // Listen for responses for 500ms
            DWORD start_time = GetTickCount();
            while (GetTickCount() - start_time < 500) {
                if (checkWebSocketAbort(client_sock)) {
                    aborted = 1;
                    ws_log(client_sock, "info", "Scan aborted by user.");
                    break;
                }
                
                PASSTHRU_MSG rxMsg;
                unsigned long numMsgs = 1;
                long status = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 20);
                if (status == 0 && numMsgs > 0) {
                    unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                         ((unsigned long)rxMsg.Data[1] << 16) |
                                         ((unsigned long)rxMsg.Data[2] << 8)  |
                                         ((unsigned long)rxMsg.Data[3]);
                    
                    int dlc = (rxMsg.DataSize > 4) ? (rxMsg.DataSize - 4) : 0;
                    if (dlc >= 3 && rxMsg.Data[5] == 0x5A && rxMsg.Data[6] == 0xB0) {
                        // Found positive response to 1A B0!
                        // Calculate standard GMLAN physical request ID from response ID
                        unsigned long reqId = 0;
                        if (rxId >= 0x7E8 && rxId <= 0x7EF) {
                            reqId = rxId - 8;
                        } else if (rxId >= 0x600 && rxId <= 0x6FF) {
                            reqId = rxId - 0x400;
                        } else {
                            reqId = rxId - 8;
                        }
                        
                        char payloadHex[64] = "";
                        for (int k = 0; k < dlc; k++) {
                            sprintf(payloadHex + strlen(payloadHex), "%02X", rxMsg.Data[4 + k]);
                        }
                        
                        char ecuFoundJson[512];
                        sprintf(ecuFoundJson, "{\"type\":\"ECU_FOUND\",\"reqId\":%lu,\"rspId\":%lu,\"bus\":\"hs-can\",\"payload\":\"%s\"}",
                                reqId, rxId, payloadHex);
                        ws_send_text(client_sock, ecuFoundJson);
                    }
                }
            }
        }
    }
    
    // Phase 2: LS-CAN
    if (!aborted) {
        ws_log(client_sock, "info", "Connecting to LS-CAN (33.3k Pin 1)...");
        int res = connectChannel(0x8008, 33333, client_sock); // 0x8008 = SW_CAN_PS
        if (res < 0) {
            ws_log(client_sock, "error", "Failed to connect to LS-CAN: %d", res);
        } else {
            unsigned long filterId1 = 0;
            unsigned long filterId2 = 0;
            registerPassFilter(0x8008, 0x00000700, 0x00000600, &filterId1);
            registerPassFilter(0x8008, 0x000007F8, 0x000007E8, &filterId2);

            ws_send_text(client_sock, "{\"type\":\"SCAN_PROGRESS\",\"index\":50,\"total\":100,\"msg\":\"Scanning LS-CAN subnets...\"}");
            
            // 1. High-Voltage Wakeup (High Volt wakeup pulse)
            // DPS log: High Volt sent, then 500ms wait before wakeUpLinks
            ws_log(client_sock, "info", "LS-CAN wakeup: High Volt + wakeUpLinks...");
            PASSTHRU_MSG wakeMsg;
            memset(&wakeMsg, 0, sizeof(wakeMsg));
            wakeMsg.ProtocolID = 0x8008; // SW_CAN_PS
            wakeMsg.TxFlags = SW_CAN_HV_TX; // Trigger high-voltage pulse as standard 11-bit ID
            wakeMsg.DataSize = 4;
            wakeMsg.Data[0] = 0x00;
            wakeMsg.Data[1] = 0x00;
            wakeMsg.Data[2] = 0x01;
            wakeMsg.Data[3] = 0x00; // ID: 0x100
            
            unsigned long writeNum = 1;
            pPassThruWriteMsgs(channelId, &wakeMsg, &writeNum, 100);
            
            // DPS log shows ~510ms delay between High Volt pulse and wakeUpLinks
            Sleep(500);
            
            // 2. wakeUpLinks (02 10 04) — functional address FD
            // DPS: 00 00 01 01 FD 02 10 04
            PASSTHRU_MSG linkMsg;
            memset(&linkMsg, 0, sizeof(linkMsg));
            linkMsg.ProtocolID = 0x8008; // SW_CAN_PS
            linkMsg.TxFlags = 0; // standard 11-bit ID
            linkMsg.DataSize = 12; // Pad to 8 data bytes
            linkMsg.Data[0] = 0x00;
            linkMsg.Data[1] = 0x00;
            linkMsg.Data[2] = 0x01;
            linkMsg.Data[3] = 0x01; // CAN ID: 0x00000101 (GMLAN functional ID)
            linkMsg.Data[4] = 0xFD; // Target Address: FD
            linkMsg.Data[5] = 0x02; // PCI
            linkMsg.Data[6] = 0x10; // Initiate Diagnostic Operation
            linkMsg.Data[7] = 0x04; // wakeUpLinks
            
            writeNum = 1;
            pPassThruWriteMsgs(channelId, &linkMsg, &writeNum, 100);
            
            // DPS log shows ~1.5s delay between wakeUpLinks and Tester Present/scan
            // SW-CAN modules require this delay to transition out of sleep mode
            Sleep(1500);
            
            // 3. Tester Present functional broadcast
            // DPS: 00 00 01 01 FE 01 3E
            PASSTHRU_MSG txMsg;
            memset(&txMsg, 0, sizeof(txMsg));
            txMsg.ProtocolID = 0x8008; // SW_CAN_PS
            txMsg.TxFlags = 0; // standard 11-bit CAN ID
            txMsg.DataSize = 12; // Pad to 8 data bytes
            txMsg.Data[0] = 0x00;
            txMsg.Data[1] = 0x00;
            txMsg.Data[2] = 0x01;
            txMsg.Data[3] = 0x01; // CAN ID: 0x00000101 (GMLAN functional ID)
            txMsg.Data[4] = 0xFE; // Target Address: FE
            txMsg.Data[5] = 0x01; // PCI: 1 byte
            txMsg.Data[6] = 0x3E; // Tester Present
            
            writeNum = 1;
            pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 100);
            
            Sleep(50);
            
            // 4. Read DID B0 functional broadcast
            // DPS: 00 00 01 01 FE 02 1A B0
            txMsg.DataSize = 12; // Pad to 8 data bytes
            txMsg.Data[4] = 0xFE; // Target Address: FE
            txMsg.Data[5] = 0x02; // PCI: 2 bytes
            txMsg.Data[6] = 0x1A; // Read DID
            txMsg.Data[7] = 0xB0; // DID B0
            txMsg.Data[8] = 0x00;
            txMsg.Data[9] = 0x00;
            txMsg.Data[10] = 0x00;
            txMsg.Data[11] = 0x00;
            
            writeNum = 1;
            pPassThruWriteMsgs(channelId, &txMsg, &writeNum, 100);
            
            // Listen for responses for 700ms
            DWORD start_time = GetTickCount();
            while (GetTickCount() - start_time < 700) {
                if (checkWebSocketAbort(client_sock)) {
                    aborted = 1;
                    ws_log(client_sock, "info", "Scan aborted by user.");
                    break;
                }
                
                PASSTHRU_MSG rxMsg;
                unsigned long numMsgs = 1;
                long status = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 20);
                if (status == 0 && numMsgs > 0) {
                    unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                         ((unsigned long)rxMsg.Data[1] << 16) |
                                         ((unsigned long)rxMsg.Data[2] << 8)  |
                                         ((unsigned long)rxMsg.Data[3]);
                    
                    int dlc = (rxMsg.DataSize > 4) ? (rxMsg.DataSize - 4) : 0;
                    
                    // Log raw received message to debug why other ECUs are not detected
                    char rawHex[128] = "";
                    for (int k = 0; k < dlc && k < 16; k++) {
                        sprintf(rawHex + strlen(rawHex), "%02X ", rxMsg.Data[4 + k]);
                    }
                    ws_log(client_sock, "info", "Raw RX ID: 0x%lX, Data: %s", rxId, rawHex);
                    
                    if (dlc >= 3 && rxMsg.Data[5] == 0x5A && rxMsg.Data[6] == 0xB0) {
                        // Found positive response to 1A B0!
                        unsigned long reqId = 0;
                        if (rxId >= 0x600 && rxId <= 0x6FF) {
                            reqId = rxId - 0x400; // 0x641 -> 0x241, 0x642 -> 0x242...
                        } else if (rxId >= 0x7E8 && rxId <= 0x7EF) {
                            reqId = rxId - 8;
                        } else {
                            reqId = rxId - 8;
                        }
                        
                        char payloadHex[64] = "";
                        for (int k = 0; k < dlc; k++) {
                            sprintf(payloadHex + strlen(payloadHex), "%02X", rxMsg.Data[4 + k]);
                        }
                        
                        char ecuFoundJson[512];
                        sprintf(ecuFoundJson, "{\"type\":\"ECU_FOUND\",\"reqId\":%lu,\"rspId\":%lu,\"bus\":\"ls-can\",\"payload\":\"%s\"}",
                                reqId, rxId, payloadHex);
                        ws_send_text(client_sock, ecuFoundJson);
                    }
                }
            }
            
            if (!aborted) {
                // Start Extended Diagnostic Session (10 02) functional broadcast on FE
                PASSTHRU_MSG sessMsg;
                memset(&sessMsg, 0, sizeof(sessMsg));
                sessMsg.ProtocolID = 0x8008;
                sessMsg.TxFlags = 0; // standard 11-bit ID
                sessMsg.DataSize = 12; // Pad to 8 data bytes
                sessMsg.Data[0] = 0x00; sessMsg.Data[1] = 0x00;
                sessMsg.Data[2] = 0x01; sessMsg.Data[3] = 0x01; // ID 0x101
                sessMsg.Data[4] = 0xFE; // FE target (all subnets)
                sessMsg.Data[5] = 0x02; // PCI: 2 bytes
                sessMsg.Data[6] = 0x10; // Initiate Diagnostic Operation
                sessMsg.Data[7] = 0x02; // extended diagnostic session
                writeNum = 1;
                pPassThruWriteMsgs(channelId, &sessMsg, &writeNum, 100);
                Sleep(150);
                
                // Disable Normal Communication (28) functional broadcast on FE
                PASSTHRU_MSG silenceMsg;
                memset(&silenceMsg, 0, sizeof(silenceMsg));
                silenceMsg.ProtocolID = 0x8008;
                silenceMsg.TxFlags = 0; // standard 11-bit ID
                silenceMsg.DataSize = 12; // Pad to 8 data bytes
                silenceMsg.Data[0] = 0x00; silenceMsg.Data[1] = 0x00;
                silenceMsg.Data[2] = 0x01; silenceMsg.Data[3] = 0x01; // ID 0x101
                silenceMsg.Data[4] = 0xFE; // FE target
                silenceMsg.Data[5] = 0x01; // PCI: 1 byte
                silenceMsg.Data[6] = 0x28; // Disable Normal Communication
                writeNum = 1;
                pPassThruWriteMsgs(channelId, &silenceMsg, &writeNum, 100);
            }
        }
    }
    
    // Keep J2534 session alive for subsequent DTC/DID requests. Closing is handled via WebSocket close or CLOSE_SESSION.
    /*
    // Send ReturnToNormalMode (20) functional broadcast on the active bus before disconnecting
    if (isConnectedToChannel && channelId && pPassThruWriteMsgs) {
        PASSTHRU_MSG normalMsg;
        memset(&normalMsg, 0, sizeof(normalMsg));
        normalMsg.ProtocolID = activeProtocol; // works for both CAN (5) and SW_CAN_PS (0x8008)
        normalMsg.TxFlags = 0;
        normalMsg.DataSize = 12;
        normalMsg.Data[0] = 0x00; normalMsg.Data[1] = 0x00;
        normalMsg.Data[2] = 0x01; normalMsg.Data[3] = 0x01; // ID 0x101
        normalMsg.Data[4] = 0xFE; // Target FE (all subnets)
        normalMsg.Data[5] = 0x01; // PCI: 1 byte
        normalMsg.Data[6] = 0x20; // ReturnToNormalMode
        
        unsigned long writeNum = 1;
        long status = pPassThruWriteMsgs(channelId, &normalMsg, &writeNum, 100);
        if (status == 0) {
            ws_log(client_sock, "info", "ReturnToNormalMode (20) functional broadcast sent.");
        } else {
            ws_log(client_sock, "warning", "Failed to send ReturnToNormalMode (20): 0x%08lX", status);
        }
        Sleep(100);
    }

    ws_log(client_sock, "info", "Closing J2534 device and unloading DLL...");
    disconnectCurrentVci();
    */
    isExecutingQuery = 0;
    
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}
