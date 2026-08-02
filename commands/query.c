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
    LARGE_INTEGER freq;
    LARGE_INTEGER start;
    LARGE_INTEGER current;
    
    if (!QueryPerformanceFrequency(&freq)) {
        Sleep((DWORD)ms);
        return;
    }
    
    QueryPerformanceCounter(&start);
    double target_ticks = (ms / 1000.0) * freq.QuadPart;
    
    do {
        if (ms >= 10.0) {
            Sleep(1);
        } else {
            // Yield CPU to background threads (USB / J2534 drivers) to prevent starvation
            Sleep(0);
        }
        QueryPerformanceCounter(&current);
    } while ((double)(current.QuadPart - start.QuadPart) < target_ticks);
}


void runQueryEcu(SOCKET client_sock, const char *json) {
    unsigned long reqId = 0;
    unsigned long rspId = 0;
    char bus[32] = "";
    char reqDataHex[8192] = "";
    int timeout_ms = 1500;
    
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
                    if (len > 8191) len = 8191;
                    memcpy(reqDataHex, p, len);
                    reqDataHex[len] = '\0';
                }
            }
        }
    }
    p = strstr(json, "\"timeout\"");
    if (p) {
        p = strchr(p, ':');
        if (p) timeout_ms = atoi(p + 1);
    }
    
    unsigned char reqData[4096];
    int reqLen = hex_to_bytes(reqDataHex, reqData, sizeof(reqData));
    
    unsigned long protocol = 5; // CAN
    unsigned long baudRateVal = 500000;
    if (strcmp(bus, "ls-can") == 0) {
        protocol = 0x8008; // SW_CAN_PS
        baudRateVal = 33333;
    }
    
    int res = connectChannel(protocol, baudRateVal, client_sock);
    // If ERR_DEVICE_NOT_CONNECTED (VCI sleep mode after ~30s), escalate to device reopen
    if (res == -8) {
        if (reconnectDevice(client_sock) == 0) {
            res = connectChannel(protocol, baudRateVal, client_sock);
        }
    }
    if (res < 0) {
        ws_log(client_sock, "error", "Failed to connect to channel for QUERY_ECU: %d", res);
        ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to connect to CAN channel\"}");
        ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
        return;
    }
    
    // Pause background keepalive during active queries to prevent VCI queue corruption (Disabled to keep Scanmatik awake)
    // stopPeriodicKeepalive();
    
    // LS-CAN wakeup logic
    if (protocol == 0x8008 && res == 1) {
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
    }
    
    // HS-CAN functional session init
    if (protocol == 5 && res == 1) {
        ws_log(client_sock, "info", "HS-CAN initialization: functional diagnostic session (0x101)...");
        
        // 1. Extended Session (10 02) functional on FE (using standard 11-bit ID)
        PASSTHRU_MSG sessMsg;
        memset(&sessMsg, 0, sizeof(sessMsg));
        sessMsg.ProtocolID = 5;
        sessMsg.TxFlags = 0; // standard 11-bit ID
        sessMsg.DataSize = 4 + 8; // ID (4) + 8 data bytes (padded to 8)
        sessMsg.Data[0] = 0x00; sessMsg.Data[1] = 0x00;
        sessMsg.Data[2] = 0x01; sessMsg.Data[3] = 0x01; // ID 0x101 (GMLAN functional)
        sessMsg.Data[4] = 0xFE; // target: all subnets
        sessMsg.Data[5] = 0x02; // PCI: 2 bytes
        sessMsg.Data[6] = 0x10; // Initiate Diagnostic Session
        sessMsg.Data[7] = 0x02; // Extended diagnostic session
        // Data[8]..Data[11] are 0x00 (padded)
        unsigned long wNum = 1;
        pPassThruWriteMsgs(channelId, &sessMsg, &wNum, 100);
        Sleep(150);
        
        // 2. Silence Radio (28) functional on FE (using standard 11-bit ID)
        PASSTHRU_MSG silenceMsg;
        memset(&silenceMsg, 0, sizeof(silenceMsg));
        silenceMsg.ProtocolID = 5;
        silenceMsg.TxFlags = 0; // standard 11-bit ID
        silenceMsg.DataSize = 4 + 8; // ID (4) + 8 data bytes (padded to 8)
        silenceMsg.Data[0] = 0x00; silenceMsg.Data[1] = 0x00;
        silenceMsg.Data[2] = 0x01; silenceMsg.Data[3] = 0x01; // ID 0x101
        silenceMsg.Data[4] = 0xFE; // target: all subnets
        silenceMsg.Data[5] = 0x01; // PCI: 1 byte
        silenceMsg.Data[6] = 0x28; // Disable Normal Communication
        // Data[7]..Data[11] are 0x00 (padded)
        wNum = 1;
        pPassThruWriteMsgs(channelId, &silenceMsg, &wNum, 100);
        Sleep(150);
    }
    
    long status = 0;
    unsigned long filterId1 = 0;
    unsigned long filterId2 = 0;
    
    int isBroadcast = 0;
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
    int isFunctional = (reqLen > 0 && reqData[0] == 0xFE);
    if (reqId == 0x101 || reqId == 0x7DF || isFunctional) {
        isBroadcast = 1;
    }
    
    if (!isBroadcast && rspId != currentFilterRspId) {
        pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
        periodicMsgId = 0; // CLEAR_MSG_FILTERS clears periodic messages in Scanmatik
        registerPassFilter(activeProtocol, 0x000007FF, rspId, &filterId1);
        registerPassFilter(activeProtocol, 0x000007FF, 0x500 + (rspId & 0xFF), &filterId2);
        currentFilterRspId = rspId;
        startPeriodicKeepalive(client_sock);
    }
    
    drainRxQueue();
    pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL);
    
    isExecutingQuery = 1;
    if (reqLen <= 7 || isFunctional) {
        PASSTHRU_MSG txMsg;
        memset(&txMsg, 0, sizeof(txMsg));
        txMsg.ProtocolID = activeProtocol;
        txMsg.TxFlags = 0; 
        
        txMsg.Data[0] = (reqId >> 24) & 0xFF;
        txMsg.Data[1] = (reqId >> 16) & 0xFF;
        txMsg.Data[2] = (reqId >> 8) & 0xFF;
        txMsg.Data[3] = reqId & 0xFF;
        
        if (isFunctional) {
            txMsg.DataSize = 4 + reqLen;
            memcpy(&txMsg.Data[4], reqData, reqLen);
        } else {
            txMsg.DataSize = 12; // Standard ISO-TP padded to 8 bytes (GMLAN physical requests require DLC=8)
            txMsg.Data[4] = (unsigned char)reqLen;
            for (int i = 0; i < reqLen; i++) {
                txMsg.Data[5 + i] = reqData[i];
            }
        }
        
        unsigned long numMsgs = 1;
        status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, timeout_ms);
        if (status != 0) {
            if ((unsigned long)status != 0x0A) {
                ws_log(client_sock, "info", "Single Frame write failed (0x%08lX). Reconnecting channel and retrying...", status);
                if (isConnectedToChannel && channelId) {
                    pPassThruDisconnect(channelId);
                }
                isConnectedToChannel = 0;
                channelId = 0;
                if (protocol == 0x8008) {
                    Sleep(600);
                } else {
                    Sleep(200);
                }
                int reconnect_res = connectChannel(protocol, baudRateVal, client_sock);
                // If channel does not recover, escalate to device reopen
                if (reconnect_res == -8) {
                    if (reconnectDevice(client_sock) == 0) {
                        reconnect_res = connectChannel(protocol, baudRateVal, client_sock);
                    }
                }
                if (reconnect_res >= 0) {
                    pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
                    periodicMsgId = 0;
                    if (!isBroadcast) {
                        registerPassFilter(activeProtocol, 0x000007FF, rspId, &filterId1);
                        registerPassFilter(activeProtocol, 0x000007FF, 0x500 + (rspId & 0xFF), &filterId2);
                    }
                    status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, timeout_ms);
                    if (!isBroadcast) {
                        startPeriodicKeepalive(client_sock);
                    }
                }
            }
        }
        if (status != 0) {
            ws_log(client_sock, "error", "Failed to send Single Frame: 0x%08lX", status);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send CAN request\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        
        if (isBroadcast) {
            Sleep(50); // Wait for physical frame transmission
            ws_send_text(client_sock, "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[]}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            isExecutingQuery = 0;
            return;
        }
    } else {
        PASSTHRU_MSG txMsg;
        memset(&txMsg, 0, sizeof(txMsg));
        txMsg.ProtocolID = activeProtocol;
        txMsg.TxFlags = 0;
        txMsg.DataSize = 4 + 8;
        txMsg.Data[0] = (reqId >> 24) & 0xFF;
        txMsg.Data[1] = (reqId >> 16) & 0xFF;
        txMsg.Data[2] = (reqId >> 8) & 0xFF;
        txMsg.Data[3] = reqId & 0xFF;
        
        txMsg.Data[4] = 0x10 | ((reqLen >> 8) & 0x0F);
        txMsg.Data[5] = reqLen & 0xFF;
        memcpy(&txMsg.Data[6], reqData, 6);
        
        unsigned long numMsgs = 1;
        status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, timeout_ms);
        if (status != 0) {
            ws_log(client_sock, "info", "First Frame write failed (0x%08lX). Reconnecting channel and retrying...", status);
            if (isConnectedToChannel && channelId) {
                pPassThruDisconnect(channelId);
            }
            isConnectedToChannel = 0;
            channelId = 0;
            if (protocol == 0x8008) {
                Sleep(600);
            } else {
                Sleep(200);
            }
            int reconnect_res = connectChannel(protocol, baudRateVal, client_sock);
            // If channel does not recover, escalate to device reopen
            if (reconnect_res == -8) {
                if (reconnectDevice(client_sock) == 0) {
                    reconnect_res = connectChannel(protocol, baudRateVal, client_sock);
                }
            }
            if (reconnect_res >= 0) {
                pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
                periodicMsgId = 0;
                registerPassFilter(activeProtocol, 0x000007FF, rspId, &filterId1);
                registerPassFilter(activeProtocol, 0x000007FF, 0x500 + (rspId & 0xFF), &filterId2);
                status = pPassThruWriteMsgs(channelId, &txMsg, &numMsgs, timeout_ms);
                startPeriodicKeepalive(client_sock);
            }
        }
        if (status != 0) {
            ws_log(client_sock, "error", "Failed to send First Frame: 0x%08lX", status);
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send First Frame\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        
        DWORD fc_start = GetTickCount();
        int got_fc = 0;
        int bs = 0;
        int st_min = 0;
        while (GetTickCount() - fc_start < (DWORD)timeout_ms) {
            PASSTHRU_MSG rxMsg;
            unsigned long readNum = 1;
            status = pPassThruReadMsgs(channelId, &rxMsg, &readNum, 20);
            if (status == 0 && readNum > 0) {
                unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                     ((unsigned long)rxMsg.Data[1] << 16) |
                                     ((unsigned long)rxMsg.Data[2] << 8)  |
                                     ((unsigned long)rxMsg.Data[3]);
                if (rxId == rspId) {
                    int dlc = (rxMsg.DataSize > 4) ? (rxMsg.DataSize - 4) : 0;
                    if (dlc >= 3 && (rxMsg.Data[4] & 0xF0) == 0x30) {
                        bs = rxMsg.Data[5];
                        st_min = rxMsg.Data[6];
                        got_fc = 1;
                        break;
                    }
                }
            }
        }
        
        if (!got_fc) {
            ws_log(client_sock, "error", "Timeout waiting for Flow Control frame");
            ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Timeout waiting for Flow Control\"}");
            ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
            goto cleanup;
        }
        
        double delay_ms = 4.0;
        if (st_min >= 0x01 && st_min <= 0x7F) {
            delay_ms = (double)st_min;
        } else if (st_min >= 0xF1 && st_min <= 0xF9) {
            delay_ms = (double)(st_min - 0xF0) / 10.0;
        } else if (st_min == 0x00) {
            delay_ms = 4.0;
        } else {
            delay_ms = 10.0;
        }
        if (delay_ms < 4.0) delay_ms = 4.0;
        
        int bytes_sent = 6;
        int sn = 1;
        int block_count = 0;
        while (bytes_sent < reqLen) {
            if (bs > 0 && block_count >= bs) {
                got_fc = 0;
                fc_start = GetTickCount();
                while (GetTickCount() - fc_start < (DWORD)timeout_ms) {
                    PASSTHRU_MSG rxMsg;
                    unsigned long readNum = 1;
                    status = pPassThruReadMsgs(channelId, &rxMsg, &readNum, 20);
                    if (status == 0 && readNum > 0) {
                        unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                             ((unsigned long)rxMsg.Data[1] << 16) |
                                             ((unsigned long)rxMsg.Data[2] << 8)  |
                                             ((unsigned long)rxMsg.Data[3]);
                        if (rxId == rspId) {
                            int dlc = (rxMsg.DataSize > 4) ? (rxMsg.DataSize - 4) : 0;
                            if (dlc >= 3 && (rxMsg.Data[4] & 0xF0) == 0x30) {
                                bs = rxMsg.Data[5];
                                st_min = rxMsg.Data[6];
                                if (st_min >= 0x01 && st_min <= 0x7F) {
                                    delay_ms = (double)st_min;
                                } else if (st_min >= 0xF1 && st_min <= 0xF9) {
                                    delay_ms = (double)(st_min - 0xF0) / 10.0;
                                } else if (st_min == 0x00) {
                                    delay_ms = 4.0;
                                } else {
                                    delay_ms = 10.0;
                                }
                                if (delay_ms < 4.0) delay_ms = 4.0;
                                got_fc = 1;
                                break;
                            }
                        }
                    }
                }
                if (!got_fc) {
                    ws_log(client_sock, "error", "Timeout waiting for intermediate Flow Control");
                    ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Timeout waiting for Flow Control\"}");
                    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                    goto cleanup;
                }
                block_count = 0;
            }
            
            PASSTHRU_MSG cfMsg;
            memset(&cfMsg, 0, sizeof(cfMsg));
            cfMsg.ProtocolID = activeProtocol;
            cfMsg.TxFlags = 0;
            cfMsg.DataSize = 4 + 8;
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
            
            precise_delay(delay_ms);
            
            unsigned long writeNum = 1;
            status = pPassThruWriteMsgs(channelId, &cfMsg, &writeNum, timeout_ms);
            if (status != 0) {
                ws_log(client_sock, "error", "Failed to send Consecutive Frame: 0x%08lX", status);
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"Failed to send Consecutive Frame\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                goto cleanup;
            }
            
            bytes_sent += chunk_len;
            sn++;
            block_count++;
        }
    }
    
    char respLines[64][128];
    int numRespLines = 0;
    
    DWORD start_time = GetTickCount();
    unsigned long targetUudtId = 0x500 + (rspId & 0xFF);
    int expectedConsecutiveFrames = 0;
    int receivedConsecutiveFrames = 0;
    unsigned long numMsgs = 1;
    
    while (GetTickCount() - start_time < timeout_ms) {
        PASSTHRU_MSG rxMsg;
        numMsgs = 1;
        status = pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 20);
        if (status == 0 && numMsgs > 0) {
            unsigned long rxId = ((unsigned long)rxMsg.Data[0] << 24) |
                                 ((unsigned long)rxMsg.Data[1] << 16) |
                                 ((unsigned long)rxMsg.Data[2] << 8)  |
                                 ((unsigned long)rxMsg.Data[3]);
            
            if (rxId == rspId || rxId == targetUudtId) {
                int dlc = (rxMsg.DataSize > 4) ? (int)(rxMsg.DataSize - 4) : 0;
                if (dlc > 120) dlc = 120;
                
                char line[512];
                sprintf(line, "%lX", rxId);
                for (int k = 0; k < dlc; k++) {
                    sprintf(line + strlen(line), " %02X", rxMsg.Data[4 + k]);
                }
                
                int dup = 0;
                for (int d = 0; d < numRespLines; d++) {
                    if (strcmp(respLines[d], line) == 0) {
                        dup = 1; break;
                    }
                }
                if (!dup && numRespLines < 64) {
                    strcpy(respLines[numRespLines++], line);
                }
                
                if (rxId == rspId && dlc >= 1 && (rxMsg.Data[4] & 0xF0) == 0x00) {
                    if (dlc >= 4 && rxMsg.Data[5] == 0x7F && rxMsg.Data[7] == 0x78) {
                        start_time = GetTickCount(); // Reset wait timeout timer on NRC 78 (Response Pending)
                    } else {
                        break;
                    }
                }
                
                if (dlc >= 2 && (rxMsg.Data[4] & 0xF0) == 0x10) {
                    int total_len = ((rxMsg.Data[4] & 0x0F) << 8) | rxMsg.Data[5];
                    int remaining_len = total_len - 6;
                    expectedConsecutiveFrames = (remaining_len + 6) / 7;
                    
                    PASSTHRU_MSG fcMsg;
                    fcMsg.ProtocolID = activeProtocol;
                    fcMsg.TxFlags = 0;
                    fcMsg.DataSize = 4 + 8;
                    fcMsg.Data[0] = (reqId >> 24) & 0xFF;
                    fcMsg.Data[1] = (reqId >> 16) & 0xFF;
                    fcMsg.Data[2] = (reqId >> 8) & 0xFF;
                    fcMsg.Data[3] = reqId & 0xFF;
                    fcMsg.Data[4] = 0x30;
                    fcMsg.Data[5] = 0x00;
                    fcMsg.Data[6] = 0x00;
                    fcMsg.Data[7] = 0x00;
                    fcMsg.Data[8] = 0x00;
                    fcMsg.Data[9] = 0x00;
                    fcMsg.Data[10] = 0x00;
                    fcMsg.Data[11] = 0x00;
                    
                    unsigned long writeNum = 1;
                    pPassThruWriteMsgs(channelId, &fcMsg, &writeNum, 100);
                }
                
                if (expectedConsecutiveFrames > 0 && dlc >= 1 && (rxMsg.Data[4] & 0xF0) == 0x20) {
                    receivedConsecutiveFrames++;
                    if (receivedConsecutiveFrames >= expectedConsecutiveFrames) {
                        break;
                    }
                }
            }
        }
    }
    
    char responseJson[16384];
    strcpy(responseJson, "{\"type\":\"QUERY_RESULT\",\"status\":\"ok\",\"lines\":[");
    for (int i = 0; i < numRespLines; i++) {
        sprintf(responseJson + strlen(responseJson), "\"%s\"%s", respLines[i], (i == numRespLines - 1) ? "" : ",");
    }
    strcat(responseJson, "]}");
    
    ws_send_text(client_sock, responseJson);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");

cleanup:
    isExecutingQuery = 0;
    drainRxQueue();
    // startPeriodicKeepalive(client_sock); // Resume background keepalive (Disabled to avoid constant stop/start storms)
    return;
}

void runCloseSession(SOCKET client_sock, const char *json) {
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
    
    ws_log(client_sock, "info", "Closing GMLAN session (ReturnToNormalMode) for bus: %s", bus);
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"BUSY\"}");
    
    if (isConnectedToChannel && channelId && pPassThruWriteMsgs) {
        // Send ReturnToNormalMode (20) functional broadcast
        PASSTHRU_MSG normalMsg;
        memset(&normalMsg, 0, sizeof(normalMsg));
        normalMsg.ProtocolID = activeProtocol;
        normalMsg.TxFlags = 0;
        normalMsg.DataSize = 12; // Pad to 8 data bytes
        normalMsg.Data[0] = 0x00; normalMsg.Data[1] = 0x00;
        // For both HS-CAN and LS-CAN, GMLAN uses functional broadcast ID 0x101
        normalMsg.Data[2] = 0x01; normalMsg.Data[3] = 0x01; // ID 0x101
        normalMsg.Data[4] = 0xFE; // Target FE (all subnets)
        normalMsg.Data[5] = 0x01; // PCI: 1 byte
        normalMsg.Data[6] = 0x20; // ReturnToNormalMode
        // Data[7..11] will be 0x00
        
        unsigned long writeNum = 1;
        long status = pPassThruWriteMsgs(channelId, &normalMsg, &writeNum, 100);
        if (status == 0) {
            ws_log(client_sock, "info", "ReturnToNormalMode (20) functional broadcast sent.");
        } else {
            ws_log(client_sock, "warning", "Failed to send ReturnToNormalMode (20): 0x%08lX", status);
        }
        Sleep(100);
    } else {
        ws_log(client_sock, "info", "No active channel to close.");
    }
    
    ws_log(client_sock, "info", "Closing J2534 device and unloading DLL...");
    disconnectCurrentVci();
    
    ws_send_text(client_sock, "{\"type\":\"CLOSE_SESSION_RESULT\",\"status\":\"ok\"}");
    ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
}

