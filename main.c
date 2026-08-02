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

int main() {
    timeBeginPeriod(1);
    WSADATA wsaData;
    int res = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (res != 0) {
        printf("WSAStartup failed: %d\n", res);
        timeEndPeriod(1);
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
        return 1;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(9005);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(listen_sock, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("Bind failed: %d\n", WSAGetLastError());
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    if (listen(listen_sock, SOMAXCONN) == SOCKET_ERROR) {
        printf("Listen failed: %d\n", WSAGetLastError());
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    printf("Listening on ws://127.0.0.1:9005 ...\n");

    while (1) {
        SOCKET client_sock = accept(listen_sock, NULL, NULL);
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

        while (1) {
            // select() with 1s timeout to allow sending software TesterPresent keepalives
            // during periods of WS inactivity between macro diagnostic operations.
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(client_sock, &read_fds);
            struct timeval timeout;
            timeout.tv_sec = 1;
            timeout.tv_usec = 0;

            int sel = select(0, &read_fds, NULL, NULL, &timeout);

            if (sel == 0) {
                // Timeout: no WS message received
                drainRxQueue();
                sendMainThreadKeepalive(client_sock);
                continue;
            }

            if (sel == SOCKET_ERROR) {
                printf("select() error: %d\n", WSAGetLastError());
                break;
            }

            // Data available → read WS frame normally
            int r = ws_recv_frame(client_sock, frame_buf, sizeof(frame_buf) - 1);
            if (r <= 0) {
                printf("Client disconnected or error: %d\n", r);
                break;
            }

            if (strstr(frame_buf, "\"type\":\"PING\"") || strstr(frame_buf, "\"type\": \"PING\"")) {
                char pongJson[8192] = "{\"type\":\"PONG\",\"version\":\"" AGENT_VERSION "\",\"vcis\":[";
                for (int i = 0; i < numVciEntries; i++) {
                    char escapedPath[512];
                    escape_json_string(vciEntries[i].dllPath, escapedPath);
                    sprintf(pongJson + strlen(pongJson), "{\"name\":\"%s\",\"dllPath\":\"%s\"}%s",
                            vciEntries[i].name, escapedPath, (i == numVciEntries - 1) ? "" : ",");
                }
                strcat(pongJson, "]}");
                ws_send_text(client_sock, pongJson);
            }
            else if (strstr(frame_buf, "\"type\":\"SELECT_VCI\"") || strstr(frame_buf, "\"type\": \"SELECT_VCI\"")) {
                char dllPath[MAX_PATH] = "";
                const char *p = strstr(frame_buf, "\"dllPath\"");
                if (p) {
                    p = strchr(p, ':');
                    if (p) {
                        p = strchr(p, '"');
                        if (p) {
                            p++;
                            char *end = strchr(p, '"');
                            if (end) {
                                int len = (int)(end - p);
                                if (len > MAX_PATH - 1) len = MAX_PATH - 1;
                                int outIdx = 0;
                                for (int i = 0; i < len; i++) {
                                    if (p[i] == '\\' && i + 1 < len && p[i+1] == '\\') {
                                        dllPath[outIdx++] = '\\';
                                        i++;
                                    } else {
                                        dllPath[outIdx++] = p[i];
                                    }
                                }
                                dllPath[outIdx] = '\0';
                            }
                        }
                    }
                }

                printf("Selecting VCI DLL: %s\n", dllPath);
                int err = connectToVci(dllPath);
                if (err == 0) {
                    ws_log(client_sock, "info", "VCI DLL path selected successfully");
                } else {
                    ws_log(client_sock, "error", "Failed to select VCI DLL (error code: %d)", err);
                    char errJson[256];
                    sprintf(errJson, "{\"type\":\"ERROR\",\"msg\":\"Failed to select J2534 VCI (code %d)\"}", err);
                    ws_send_text(client_sock, errJson);
                }
            }
            else if (strstr(frame_buf, "\"type\":\"QUERY_ECU\"") || strstr(frame_buf, "\"type\": \"QUERY_ECU\"")) {
                runQueryEcu(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"SCAN_ALL\"") || strstr(frame_buf, "\"type\": \"SCAN_ALL\"")) {
                runScanAll(client_sock, frame_buf);
            }
            else if (strstr(frame_buf, "\"type\":\"READ_DTC\"") || strstr(frame_buf, "\"type\": \"READ_DTC\"")) {
                runReadDtc(client_sock, frame_buf);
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
                if (enabled) {
                    startPeriodicKeepalive(client_sock);
                    ws_log(client_sock, "info", "Periodic keepalive enabled");
                } else {
                    stopPeriodicKeepalive();
                    ws_log(client_sock, "info", "Periodic keepalive disabled");
                }
            }
            else if (strstr(frame_buf, "\"type\":\"ABORT\"") || strstr(frame_buf, "\"type\": \"ABORT\"")) {
                ws_log(client_sock, "info", "Operation aborted");
            }
        }

        closesocket(client_sock);
        disconnectCurrentVci();
        printf("Client session closed. Cleaning up J2534 handles.\n");
    }

    closesocket(listen_sock);
    WSACleanup();
    timeEndPeriod(1);
    return 0;
}
