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
    unsigned long reqId = 0;
    unsigned long rspId = 0;
    char bus[32] = "";
    unsigned long baudRate = 0;
    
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
    
    ws_log(client_sock, "info", "Reading DTCs: reqId=0x%lX, rspId=0x%lX, bus=%s, baud=%lu", reqId, rspId, bus, baudRate);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    
    unsigned long protocol = 5; // CAN
    if (strcmp(bus, "ls-can") == 0) {
        protocol = 0x8008; // SW_CAN_PS
    }
    int res = connectChannel(protocol, baudRate, client_sock);
    // If ERR_DEVICE_NOT_CONNECTED (VCI sleep mode after ~30s), escalate to device reopen
    if (res == -8) {
        if (reconnectDevice(client_sock) == 0) {
            res = connectChannel(protocol, baudRate, client_sock);
        }
    }
    if (res < 0) { // CORRECTED check from res != 0
        ws_log(client_sock, "error", "Failed to connect to channel for DTC: %d", res);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to connect to CAN channel\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }
    
    // Run wakeup and session initialization to ensure target ECU is diagnostic-ready only on a new connection
    if (res == 1) {
        if (protocol == 0x8008) {
            ws_log(client_sock, "info", "LS-CAN wakeup: High Volt + wakeUpLinks...");
            
            // 1. High Volt pulse on 0x100 (using standard 11-bit CAN ID, not 29-bit)
            PASSTHRU_MSG wakeMsg;
            memset(&wakeMsg, 0, sizeof(wakeMsg));
            wakeMsg.ProtocolID = 0x8008;
            wakeMsg.TxFlags = SW_CAN_HV_TX; // standard 11-bit ID wakeup
            wakeMsg.DataSize = 4;
            wakeMsg.Data[0] = 0x00; wakeMsg.Data[1] = 0x00;
            wakeMsg.Data[2] = 0x01; wakeMsg.Data[3] = 0x00; // ID: 0x100
            unsigned long wNum = 1;
            pPassThruWriteMsgs(channelId, &wakeMsg, &wNum, 100);
            Sleep(500); // DPS: ~510ms between High Volt and wakeUpLinks
            
            // 2. wakeUpLinks (0x10 0x04) on functional ID 0x101, address FD (using standard 11-bit ID)
            PASSTHRU_MSG linkMsg;
            memset(&linkMsg, 0, sizeof(linkMsg));
            linkMsg.ProtocolID = 0x8008;
            linkMsg.TxFlags = 0; // standard 11-bit ID
            linkMsg.DataSize = 12; // Pad to 8 data bytes
            linkMsg.Data[0] = 0x00; linkMsg.Data[1] = 0x00;
            linkMsg.Data[2] = 0x01; linkMsg.Data[3] = 0x01; // CAN ID: 0x101
            linkMsg.Data[4] = 0xFD; // target: all LS subnets
            linkMsg.Data[5] = 0x02; // PCI: 2 bytes
            linkMsg.Data[6] = 0x10; // InitiateDiagnosticOperation
            linkMsg.Data[7] = 0x04; // wakeUpLinks
            wNum = 1;
            pPassThruWriteMsgs(channelId, &linkMsg, &wNum, 100);
            Sleep(1500); // DPS: ~1.5s for modules to come out of sleep
            
            // Extended Diagnostic Session (10 02) functional broadcast on FE
            PASSTHRU_MSG sessMsg;
            memset(&sessMsg, 0, sizeof(sessMsg));
            sessMsg.ProtocolID = 0x8008;
            sessMsg.TxFlags = 0; // standard 11-bit ID
            sessMsg.DataSize = 12; // Pad to 8 data bytes
            sessMsg.Data[0] = 0x00; sessMsg.Data[1] = 0x00;
            sessMsg.Data[2] = 0x01; sessMsg.Data[3] = 0x01; // ID 0x101
            sessMsg.Data[4] = 0xFE; // FE target
            sessMsg.Data[5] = 0x02; // PCI: 2 bytes
            sessMsg.Data[6] = 0x10; // Initiate Diagnostic Operation
            sessMsg.Data[7] = 0x02; // extended diagnostic session
            wNum = 1;
            pPassThruWriteMsgs(channelId, &sessMsg, &wNum, 100);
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
            wNum = 1;
            pPassThruWriteMsgs(channelId, &silenceMsg, &wNum, 100);
            Sleep(150);
        } else {
            // HS-CAN functional session init
            // Functional address for HS-CAN ISO 15765-4: 0x7DF
            ws_log(client_sock, "info", "HS-CAN initialization: functional diagnostic session (0x7DF)...");
            
            // 1. Extended Session (10 02) functional on 0x7DF (ISO 15765-4 functional broadcast)
            PASSTHRU_MSG sessMsg;
            memset(&sessMsg, 0, sizeof(sessMsg));
            sessMsg.ProtocolID = 5;
            sessMsg.TxFlags = 0; // standard 11-bit ID
            sessMsg.DataSize = 4 + 8; // ID (4) + 8 data bytes (padded to 8)
            sessMsg.Data[0] = 0x00; sessMsg.Data[1] = 0x00;
            sessMsg.Data[2] = 0x07; sessMsg.Data[3] = 0xDF; // ID 0x7DF (ISO 15765-4 functional)
            sessMsg.Data[4] = 0xFE; // target: all subnets (functional)
            sessMsg.Data[5] = 0x02; // PCI: 2 bytes
            sessMsg.Data[6] = 0x10; // Initiate Diagnostic Session
            sessMsg.Data[7] = 0x02; // Extended diagnostic session
            // Data[8]..Data[11] are 0x00 (padded)
            unsigned long wNum = 1;
            pPassThruWriteMsgs(channelId, &sessMsg, &wNum, 100);
            Sleep(150);
            
            // 2. Silence Radio (28) functional on 0x7DF
            PASSTHRU_MSG silenceMsg;
            memset(&silenceMsg, 0, sizeof(silenceMsg));
            silenceMsg.ProtocolID = 5;
            silenceMsg.TxFlags = 0; // standard 11-bit ID
            silenceMsg.DataSize = 4 + 8; // ID (4) + 8 data bytes (padded to 8)
            silenceMsg.Data[0] = 0x00; silenceMsg.Data[1] = 0x00;
            silenceMsg.Data[2] = 0x07; silenceMsg.Data[3] = 0xDF; // ID 0x7DF
            silenceMsg.Data[4] = 0xFE; // target: all subnets
            silenceMsg.Data[5] = 0x01; // PCI: 1 byte
            silenceMsg.Data[6] = 0x28; // Disable Normal Communication
            // Data[7]..Data[11] are 0x00 (padded)
            wNum = 1;
            pPassThruWriteMsgs(channelId, &silenceMsg, &wNum, 100);
            Sleep(150);
        }
    }
    
    PASSTHRU_MSG txMsg;
    memset(&txMsg, 0, sizeof(txMsg));
    txMsg.ProtocolID = activeProtocol;
    txMsg.TxFlags = 0;
    txMsg.DataSize = 4 + 8;
    txMsg.Data[0] = (reqId >> 24) & 0xFF;
    txMsg.Data[1] = (reqId >> 16) & 0xFF;
    txMsg.Data[2] = (reqId >> 8) & 0xFF;
    txMsg.Data[3] = reqId & 0xFF;
    
    unsigned char mask = (reqId == 0x7E0) ? 0x12 : 0x10;
    txMsg.Data[4] = 0x03; // length 3
    txMsg.Data[5] = 0xA9; // Service
    txMsg.Data[6] = 0x81; // Sub-service
    txMsg.Data[7] = mask; // Mask
    txMsg.Data[8] = 0x00;
    txMsg.Data[9] = 0x00;
    txMsg.Data[10] = 0x00;
    txMsg.Data[11] = 0x00;
    
    unsigned long filterId1 = 0;
    unsigned long filterId2 = 0;
    registerPassFilter(activeProtocol, 0x000007FF, rspId, &filterId1);
    registerPassFilter(activeProtocol, 0x000007FF, 0x500 + (rspId & 0xFF), &filterId2);
    startPeriodicKeepalive(client_sock);

    pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
    
    isExecutingQuery = 1;
    unsigned long numMsgs = 1;
    long status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, 500);
    if (status != 0) {
        isExecutingQuery = 0;
        ws_log(client_sock, "error", "Failed to send DTC request: 0x%08lX", status);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send DTC request\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        goto cleanup;
    }
    
    char dtcLines[64][128];
    int numDtcLines = 0;
    
    DWORD start_time = GetTickCount();
    unsigned long targetUudtId = 0x500 + (rspId & 0xFF);
    
    while (GetTickCount() - start_time < 1500) {
        if (checkWebSocketAbort(client_sock)) {
            ws_log(client_sock, "info", "Scan aborted by user.");
            break;
        }
        
        PASSTHRU_MSG rxMsg;
        numMsgs = 1;
        status = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 50);
        if (status == 0 && numMsgs > 0) {
            unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                 ((unsigned long)rxMsg.Data[1] << 16) |
                                 ((unsigned long)rxMsg.Data[2] << 8)  |
                                 ((unsigned long)rxMsg.Data[3]);
            
            if (rxId == rspId || rxId == targetUudtId) {
                int dlc = (rxMsg.DataSize > 4) ? (rxMsg.DataSize - 4) : 0;
                if (dlc > 8) dlc = 8;
                
                // Ignore NRC 78 (Response Pending): 7F xx 78
                // Format: PCI=03, SID=7F, ServiceId=A9, NRC=78
                if (dlc >= 4 && rxMsg.Data[5] == 0x7F && rxMsg.Data[7] == 0x78) {
                    start_time = GetTickCount(); // Reset wait timeout timer (DTC)
                    continue; // Response Pending — ECU is still processing, wait
                }
                
                char line[128];
                sprintf(line, "%lX", rxId);
                for (int k = 0; k < dlc; k++) {
                    sprintf(line + strlen(line), " %02X", rxMsg.Data[4 + k]);
                }
                
                int dup = 0;
                for (int d = 0; d < numDtcLines; d++) {
                    if (strcmp(dtcLines[d], line) == 0) {
                        dup = 1; break;
                    }
                }
                if (!dup && numDtcLines < 64) {
                    strcpy(dtcLines[numDtcLines++], line);
                }
            }
        }
    }
    isExecutingQuery = 0;
    
    
    // Send ReturnToNormalMode (20) functional broadcast before disconnecting
    if (isConnectedToChannel && channelId && pPassThruWriteMsgs) {
        PASSTHRU_MSG normalMsg;
        memset(&normalMsg, 0, sizeof(normalMsg));
        normalMsg.ProtocolID = activeProtocol;
        normalMsg.TxFlags = 0;
        normalMsg.DataSize = 12; // Pad to 8 data bytes
        normalMsg.Data[0] = 0x00; normalMsg.Data[1] = 0x00;
        if (activeProtocol == 0x8008) {
            normalMsg.Data[2] = 0x01; normalMsg.Data[3] = 0x01; // ID 0x101
        } else {
            normalMsg.Data[2] = 0x07; normalMsg.Data[3] = 0xDF; // ID 0x7DF
        }
        normalMsg.Data[4] = 0xFE; // Target FE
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
    
    char responseJson[8192] = "{\"type\":\"DTC_RESULT\",\"dtcs\":[";
    for (int i = 0; i < numDtcLines; i++) {
        sprintf(responseJson + strlen(responseJson), "\"%s\"%s", dtcLines[i], (i == numDtcLines - 1) ? "" : ",");
    }
    strcat(responseJson, "]}");
    
    ws_send_text(client_sock, responseJson);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");

cleanup:
    // Keep open to optimize subsequent DTC requests. Closing is handled via WebSocket close or CLOSE_SESSION.
    // disconnectCurrentVci();
    return;
}
