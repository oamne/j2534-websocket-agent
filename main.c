/**
 * J2534 PassThru WebSocket Agent (j2534-websocket-agent)
 * Lightweight background bridge connecting Web applications to J2534 PassThru VCI drivers via WebSocket.
 *
 * Built with AI Pair-Programming (Antigravity / Google DeepMind AI).
 * Designed for the Saab community - saabiste.net
 *
 * Source: https://github.com/oamne/j2534-websocket-agent
 */

#include "common.h"

/**
 * Functional TesterPresent keepalive (ID 0x101, service 3E 00)
 *
 * DPS sends this frame every ~1-2s to maintain the Scanmatik transceiver active.
 * Without this, the Scanmatik firmware LS-CAN watchdog triggers after ~10-17s of inactivity,
 * forcing a physical USB disconnect/reconnect cycle.
 *
 * Frame: 00 00 01 01 FE 01 3E 00 00 00 00 00
 *   - CAN ID 0x0101 (GMLAN functional address)
 *   - Payload: FE (functional addr all subnets) 01 (PCI 1 byte) 3E (TesterPresent) + padding
 */

volatile LONG g_agentShuttingDown = 0;
static volatile LONG s_mainLoopExited = 0;
static volatile LONG s_inAccept = 0;
static volatile SOCKET s_listenSock = INVALID_SOCKET;

static BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT ||
        ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT) {
        if (InterlockedExchange(&g_agentShuttingDown, 1) == 0) {
            printf("\n[AGENT] Shutdown signal (%lu) received — stopping cleanly...\n", (unsigned long)ctrlType);
            // Wake main thread immediately only when blocked in accept() (zero race with select() or active J2534 DLL calls)
            if (InterlockedCompareExchange(&s_inAccept, 0, 0) != 0) {
                SOCKET ls = s_listenSock;
                if (ls != INVALID_SOCKET) {
                    s_listenSock = INVALID_SOCKET;
                    closesocket(ls);
                }
            }
        }
        // Wait up to 2.5s for main thread to run unloadAndCloseVci() safely without concurrent DLL calls / FreeLibrary race
        for (int i = 0; i < 100; i++) {
            if (InterlockedCompareExchange(&s_mainLoopExited, 0, 0) != 0) {
                return TRUE;
            }
            Sleep(25);
        }
    }
    return FALSE;
}

int main() {
    HANDLE hMutex = CreateMutexA(NULL, FALSE, "Local\\SaabisteJ2534Agent");
    if (!hMutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        printf("Another instance of Saabiste J2534 Agent is already running.\n");
        if (hMutex) {
            CloseHandle(hMutex);
        }
        return 1;
    }

    // Remove current working directory (e.g. Downloads\) from Win32 DLL search order (anti-DLL planting)
    SetDllDirectoryA("");
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);

    timeBeginPeriod(1);
    WSADATA wsaData;
    int res = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (res != 0) {
        printf("WSAStartup failed: %d\n", res);
        timeEndPeriod(1);
        CloseHandle(hMutex);
        return 1;
    }

    scanJ2534Registry();
    printf("J2534 WebSocket Agent started (" AGENT_VERSION "). Found %d J2534 VCIs.\n", numVciEntries);
    for (int i = 0; i < numVciEntries; i++) {
        printf("  [%d] %s -> %s\n", i, vciEntries[i].name, vciEntries[i].dllPath);
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        printf("Socket creation failed: %d\n", WSAGetLastError());
        WSACleanup();
        timeEndPeriod(1);
        CloseHandle(hMutex);
        return 1;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9005);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(listen_sock, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("Bind failed: %d\n", WSAGetLastError());
        closesocket(listen_sock);
        WSACleanup();
        timeEndPeriod(1);
        CloseHandle(hMutex);
        return 1;
    }

    if (listen(listen_sock, SOMAXCONN) == SOCKET_ERROR) {
        printf("Listen failed: %d\n", WSAGetLastError());
        closesocket(listen_sock);
        WSACleanup();
        timeEndPeriod(1);
        CloseHandle(hMutex);
        return 1;
    }

    printf("Listening on ws://127.0.0.1:9005 ...\n");
    s_listenSock = listen_sock;

    while (!g_agentShuttingDown) {
        InterlockedExchange(&s_inAccept, 1);
        SOCKET client_sock = accept(listen_sock, NULL, NULL);
        InterlockedExchange(&s_inAccept, 0);
        if (g_agentShuttingDown) {
            if (client_sock != INVALID_SOCKET) {
                closesocket(client_sock);
            }
            break;
        }
        if (client_sock == INVALID_SOCKET) {
            continue;
        }

        printf("Client connected. Performing handshake...\n");
        if (ws_handshake(client_sock) != 0) {
            printf("Handshake failed.\n");
            closesocket(client_sock);
            continue;
        }
        printf("WebSocket connection established.\n");

        char frame_buf[16384];
        DWORD lastKeepaliveTick = GetTickCount();
        DWORD lastActiveCmdTick = 0;

        while (!g_agentShuttingDown) {
            // select() with 10ms timeout for reactive Raw CAN streaming, periodic keepalives, and immediate 409 on 2nd tab
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(listen_sock, &read_fds);
            FD_SET(client_sock, &read_fds);
            struct timeval timeout;
            timeout.tv_sec = 0;
            timeout.tv_usec = 10000; // 10 ms for responsive CAN polling

            int sel = select(0, &read_fds, NULL, NULL, &timeout);

            if (sel == 0) {
                // Timeout: check and forward CAN frames received from the vehicle
                if (isStreamingRawCan) {
                    pollAndStreamRxFrames(client_sock);
                } else if (isKlineProtocol(activeProtocol)) {
                    sendKlineKeepalive(client_sock);
                } else {
                    DWORD now = GetTickCount();
                    if (managedIsoTpKeepalive) {
                        int activeBurst = (lastActiveCmdTick != 0 && (now - lastActiveCmdTick) < 8000UL);
                        if (!activeBurst && (now - lastKeepaliveTick) >= 4000UL) {
                            lastKeepaliveTick = now;
                            if (isConnectedToChannel && channelId && pPassThruIoctl) {
                                if (pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL) != 0) {
                                    drainRxQueue();
                                }
                            }
                            sendMainThreadKeepalive(client_sock);
                        } else if (isConnectedToChannel && channelId &&
                                   isCanProtocol(activeProtocol) && !isPassiveChannelOnly &&
                                   keepaliveEnabled && periodicMsgId == 0) {
                            int suppressed = (keepaliveSuppressUntilTick != 0 && (long)(keepaliveSuppressUntilTick - now) > 0);
                            if (!suppressed && (lastKeepaliveSentTick == 0 || (now - lastKeepaliveSentTick) >= 2200UL)) {
                                sendFunctionalTesterPresent(client_sock, 0, 1);
                            }
                        }
                    } else if (now - lastKeepaliveTick >= 1500UL) {
                        lastKeepaliveTick = now;
                        if (isConnectedToChannel && channelId && pPassThruIoctl) {
                            if (pPassThruIoctl(channelId, CLEAR_RX_BUFFER, NULL, NULL) != 0) {
                                drainRxQueue();
                            }
                        }
                        sendMainThreadKeepalive(client_sock);
                    }
                }
                continue;
            }

            if (sel == SOCKET_ERROR) {
                printf("select() error: %d\n", WSAGetLastError());
                break;
            }

            if (FD_ISSET(listen_sock, &read_fds)) {
                SOCKET extra_sock = accept(listen_sock, NULL, NULL);
                if (extra_sock != INVALID_SOCKET) {
                    u_long nonBlocking = 1;
                    ioctlsocket(extra_sock, FIONBIO, &nonBlocking);
                    char drainBuf[1024];
                    recv(extra_sock, drainBuf, sizeof(drainBuf), 0);
                    const char *conflictResp =
                        "HTTP/1.1 409 Conflict\r\n"
                        "Content-Length: 0\r\n"
                        "Connection: close\r\n\r\n";
                    send(extra_sock, conflictResp, (int)strlen(conflictResp), 0);
                    shutdown(extra_sock, SD_SEND);
                    closesocket(extra_sock);
                    printf("[WS] Rejected concurrent client with 409 Conflict.\n");
                }
            }

            if (!FD_ISSET(client_sock, &read_fds)) {
                continue;
            }

            // Data available → read WS frame normally
            int r = ws_recv_frame(client_sock, frame_buf, sizeof(frame_buf) - 1);
            if (r == -3) {
                ws_log(client_sock, "error", "Incoming WebSocket frame exceeded maximum buffer size (%u bytes)", (unsigned int)(sizeof(frame_buf) - 1));
                ws_send_text(client_sock, "{\"type\":\"ERROR\",\"msg\":\"WebSocket payload too large\"}");
                ws_send_text(client_sock, "{\"type\":\"STATE\",\"state\":\"IDLE\"}");
                continue;
            }
            if (r < 0) {
                printf("Client disconnected or error: %d\n", r);
                break;
            }
            if (r == 0) {
                continue;
            }

            if (strstr(frame_buf, "\"type\":\"PING\"") || strstr(frame_buf, "\"type\": \"PING\"")) {
                char pongJson[8192];
                int off = snprintf(pongJson, sizeof(pongJson), "{\"type\":\"PONG\",\"version\":\"" AGENT_VERSION "\",\"vcis\":[");
                if (off < 0) off = 0;
                for (int i = 0; i < numVciEntries && off < (int)sizeof(pongJson) - 8; i++) {
                    char escapedName[512];
                    char escapedPath[1024];
                    escape_json_string(vciEntries[i].name, escapedName, sizeof(escapedName));
                    escape_json_string(vciEntries[i].dllPath, escapedPath, sizeof(escapedPath));
                    int w = snprintf(
                        pongJson + off,
                        sizeof(pongJson) - (size_t)off,
                        "%s{\"name\":\"%s\",\"dllPath\":\"%s\"}",
                        (i == 0) ? "" : ",",
                        escapedName,
                        escapedPath
                    );
                    if (w < 0 || off + w >= (int)sizeof(pongJson) - 4) break;
                    off += w;
                }
                snprintf(pongJson + off, sizeof(pongJson) - (size_t)off, "]}");
                ws_send_text(client_sock, pongJson);
            }
            else if (strstr(frame_buf, "\"type\":\"SELECT_VCI\"") || strstr(frame_buf, "\"type\": \"SELECT_VCI\"")) {
                char dllPath[512] = "";
                const char *p = strstr(frame_buf, "\"dllPath\"");
                if (p) {
                    p = strchr(p, ':');
                    if (p) {
                        p++;
                        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
                        if (*p == '"') {
                            p++;
                            int outIdx = 0;
                            while (*p && *p != '"' && outIdx < (int)sizeof(dllPath) - 1) {
                                if (*p == '\\' && p[1] != '\0') {
                                    p++;
                                    dllPath[outIdx++] = *p++;
                                } else {
                                    dllPath[outIdx++] = *p++;
                                }
                            }
                            dllPath[outIdx] = '\0';
                        }
                    }
                }

                printf("Selecting VCI DLL: %s\n", dllPath);
                int err = connectToVci(dllPath);
                if (err == 0) {
                    ws_log(client_sock, "info", "VCI DLL path selected successfully");
                    ws_send_text(client_sock, "{\"type\":\"SELECT_VCI_OK\",\"status\":\"ok\"}");
                } else {
                    ws_log(client_sock, "error", "Failed to select VCI DLL (error code: %d)", err);
                    char errJson[256];
                    snprintf(errJson, sizeof(errJson), "{\"type\":\"ERROR\",\"msg\":\"Failed to select J2534 VCI (code %d)\"}", err);
                    ws_send_text(client_sock, errJson);
                }
            }
            else if (strstr(frame_buf, "\"type\":\"QUERY_ECU\"") || strstr(frame_buf, "\"type\": \"QUERY_ECU\"")) {
                runQueryEcu(client_sock, frame_buf);
                lastActiveCmdTick = GetTickCount();
                lastKeepaliveTick = lastActiveCmdTick;
            }
            else if (strstr(frame_buf, "\"type\":\"SCAN_ALL\"") || strstr(frame_buf, "\"type\": \"SCAN_ALL\"")) {
                runScanAll(client_sock, frame_buf);
                lastActiveCmdTick = GetTickCount();
                lastKeepaliveTick = lastActiveCmdTick;
            }
            else if (strstr(frame_buf, "\"type\":\"READ_DTC\"") || strstr(frame_buf, "\"type\": \"READ_DTC\"")) {
                runReadDtc(client_sock, frame_buf);
                lastActiveCmdTick = GetTickCount();
                lastKeepaliveTick = lastActiveCmdTick;
            }
            else if (strstr(frame_buf, "\"type\":\"CLOSE_SESSION\"") || strstr(frame_buf, "\"type\": \"CLOSE_SESSION\"")) {
                runCloseSession(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"SET_KEEPALIVE\"") || strstr(frame_buf, "\"type\": \"SET_KEEPALIVE\"")) {
                int enabled = 1;
                const char *pK = strstr(frame_buf, "\"enabled\"");
                if (pK) {
                    pK = strchr(pK, ':');
                    if (pK) {
                        while (*pK == ' ' || *pK == ':') pK++;
                        if (strncmp(pK, "false", 5) == 0) {
                            enabled = 0;
                        }
                    }
                }
                keepaliveEnabled = enabled;
                managedIsoTpKeepalive = 0;
                keepaliveSuppressUntilTick = 0;
                if (enabled) {
                    startPeriodicKeepalive(client_sock);
                    ws_log(client_sock, "info", "Periodic keepalive enabled");
                } else {
                    stopPeriodicKeepalive();
                    ws_log(client_sock, "info", "Periodic keepalive disabled");
                }
            }
            else if (strstr(frame_buf, "\"type\":\"OPEN_CHANNEL\"") || strstr(frame_buf, "\"type\": \"OPEN_CHANNEL\"")) {
                runOpenChannel(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"CLOSE_RAW_CHANNEL\"") || strstr(frame_buf, "\"type\": \"CLOSE_RAW_CHANNEL\"")) {
                runCloseRawChannel(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"SEND_FRAME\"") || strstr(frame_buf, "\"type\": \"SEND_FRAME\"")) {
                runSendFrame(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"KWP_INIT\"") || strstr(frame_buf, "\"type\": \"KWP_INIT\"")) {
                runKwpInit(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"KWP_QUERY\"") || strstr(frame_buf, "\"type\": \"KWP_QUERY\"")) {
                runKwpQuery(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"KWP_STOP\"") || strstr(frame_buf, "\"type\": \"KWP_STOP\"")) {
                runKwpStop(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"PROBE_VCI_CAPS\"") || strstr(frame_buf, "\"type\": \"PROBE_VCI_CAPS\"")) {
                runProbeVciCaps(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"READ_VBATT\"") || strstr(frame_buf, "\"type\": \"READ_VBATT\"")) {
                unsigned long mv = 0;
                long st = 0;
                char vbattJson[256];
                if (readVciBatteryMv(client_sock, &mv, &st) == 0) {
                    snprintf(
                        vbattJson,
                        sizeof(vbattJson),
                        "{\"type\":\"VBATT_RESULT\",\"status\":\"ok\",\"millivolts\":%lu,\"volts\":%lu.%03lu}",
                        mv,
                        mv / 1000UL,
                        mv % 1000UL
                    );
                } else {
                    const char *code = ((unsigned long)st == ERR_NOT_SUPPORTED || (unsigned long)st == ERR_INVALID_IOCTL_ID)
                        ? "VBATT_UNSUPPORTED"
                        : ((unsigned long)st == ERR_DEVICE_NOT_CONNECTED)
                            ? "VCI_NOT_CONNECTED"
                            : "VBATT_READ_FAILED";
                    snprintf(
                        vbattJson,
                        sizeof(vbattJson),
                        "{\"type\":\"VBATT_RESULT\",\"status\":\"error\",\"code\":\"%s\",\"statusCode\":\"0x%08lX\"}",
                        code,
                        (unsigned long)st
                    );
                }
                ws_send_text(client_sock, vbattJson);
            }
            else if (strstr(frame_buf, "\"type\":\"ABORT\"") || strstr(frame_buf, "\"type\": \"ABORT\"")) {
                managedIsoTpKeepalive = 0;
                if (isConnectedToChannel && channelId && isCanProtocol(activeProtocol) && !isStreamingRawCan) {
                    if (pPassThruIoctl) {
                        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
                    }
                    drainRxQueue();
                }
                ws_log(client_sock, "info", "Operation aborted");
            }

            if (isStreamingRawCan) {
                pollAndStreamRxFrames(client_sock);
            } else if (isKlineProtocol(activeProtocol)) {
                sendKlineKeepalive(client_sock);
            }
        }

        isStreamingRawCan = 0;
        keepaliveEnabled = 1;
        managedIsoTpKeepalive = 0;
        lastKeepaliveSentTick = 0;
        keepaliveSuppressUntilTick = 0;
        closesocket(client_sock);
        disconnectCurrentVci();
        printf("Client session closed. Cleaning up J2534 handles.\n");
    }

    unloadAndCloseVci();
    SOCKET ls = s_listenSock;
    s_listenSock = INVALID_SOCKET;
    if (ls != INVALID_SOCKET) {
        closesocket(ls);
    }
    WSACleanup();
    timeEndPeriod(1);
    CloseHandle(hMutex);
    InterlockedExchange(&s_mainLoopExited, 1);
    return 0;
}
