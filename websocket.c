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

static int recv_exact(SOCKET s, void *buf, size_t len) {
    size_t received = 0;
    char *ptr = (char*)buf;
    while (received < len) {
        int r = recv(s, ptr + received, (int)(len - received), 0);
        if (r <= 0) return -1;
        received += (size_t)r;
    }
    return 0;
}

static int send_exact(SOCKET s, const void *buf, size_t len) {
    size_t sent = 0;
    const char *ptr = (const char*)buf;
    while (sent < len) {
        int r = send(s, ptr + sent, (int)(len - sent), 0);
        if (r <= 0) return -1;
        sent += (size_t)r;
    }
    return 0;
}

static int extract_http_header(const char *req, const char *header_name, char *out, size_t out_size) {
    if (!req || !header_name || !out || out_size == 0) return 0;
    out[0] = '\0';
    size_t name_len = strlen(header_name);
    const char *line = strstr(req, "\r\n");
    if (!line) return 0;
    line += 2;

    while (*line != '\0' && !(line[0] == '\r' && line[1] == '\n')) {
        const char *line_end = strstr(line, "\r\n");
        if (!line_end) line_end = line + strlen(line);
        size_t line_len = (size_t)(line_end - line);
        if (line_len > name_len && _strnicmp(line, header_name, name_len) == 0 && line[name_len] == ':') {
            const char *val = line + name_len + 1;
            while (val < line_end && (*val == ' ' || *val == '\t')) val++;
            const char *val_end = line_end;
            while (val_end > val && (val_end[-1] == ' ' || val_end[-1] == '\t' || val_end[-1] == '\r')) val_end--;
            size_t copy_len = (size_t)(val_end - val);
            if (copy_len >= out_size) copy_len = out_size - 1;
            memcpy(out, val, copy_len);
            out[copy_len] = '\0';
            return 1;
        }
        if (line_end[0] == '\r' && line_end[1] == '\n') {
            line = line_end + 2;
        } else {
            break;
        }
    }
    return 0;
}

static int is_valid_port_str(const char *s) {
    if (!s || s[0] == '\0') return 0;
    unsigned long port = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return 0;
        port = port * 10UL + (unsigned long)(*p - '0');
        if (port > 65535UL) return 0;
    }
    return (port >= 1UL && port <= 65535UL);
}

static int is_allowed_host(const char *host) {
    if (!host || host[0] == '\0') return 0;
    return (_stricmp(host, "127.0.0.1:9005") == 0 || _stricmp(host, "localhost:9005") == 0);
}

static int is_allowed_origin(const char *origin) {
    if (!origin || origin[0] == '\0') return 0;
    if (_stricmp(origin, "https://saabiste.net") == 0) return 1;
    if (_stricmp(origin, "https://www.saabiste.net") == 0) return 1;
    if (_stricmp(origin, "https://test.saabiste.net") == 0) return 1;
    if (_stricmp(origin, "http://localhost") == 0) return 1;
    if (_stricmp(origin, "http://127.0.0.1") == 0) return 1;
    if (_strnicmp(origin, "http://localhost:", 17) == 0 && is_valid_port_str(origin + 17)) return 1;
    if (_strnicmp(origin, "http://127.0.0.1:", 17) == 0 && is_valid_port_str(origin + 17)) return 1;
    return 0;
}

int ws_handshake(SOCKET s) {
    DWORD rcvTimeoutMs = 2000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&rcvTimeoutMs, sizeof(rcvTimeoutMs));

    char buf[4096];
    size_t total = 0;
    buf[0] = '\0';
    DWORD startTick = GetTickCount();
    int headersComplete = 0;

    while (total < sizeof(buf) - 1) {
        if ((GetTickCount() - startTick) > 2000UL) {
            break;
        }
        int r = recv(s, buf + total, (int)(sizeof(buf) - 1 - total), 0);
        if (r <= 0) {
            break;
        }
        total += (size_t)r;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL) {
            headersComplete = 1;
            break;
        }
    }

    if (!headersComplete) {
        return -1;
    }

    char host[128] = "";
    char origin[256] = "";
    char client_key[128] = "";
    int hasHost = extract_http_header(buf, "Host", host, sizeof(host));
    int hasOrigin = extract_http_header(buf, "Origin", origin, sizeof(origin));

    if (!hasHost || !is_allowed_host(host) || !hasOrigin || !is_allowed_origin(origin)) {
        const char *forbidden =
            "HTTP/1.1 403 Forbidden\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        send(s, forbidden, (int)strlen(forbidden), 0);
        printf("[WS] Rejected handshake (Host='%s', Origin='%s')\n", host, origin);
        return -1;
    }

    if (!extract_http_header(buf, "Sec-WebSocket-Key", client_key, sizeof(client_key)) || client_key[0] == '\0') {
        const char *badReq =
            "HTTP/1.1 400 Bad Request\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        send(s, badReq, (int)strlen(badReq), 0);
        return -1;
    }

    char accept_src[256];
    snprintf(accept_src, sizeof(accept_src), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", client_key);

    uint8_t sha1_digest[20];
    sha1((uint8_t*)accept_src, strlen(accept_src), sha1_digest);

    char accept_key[128];
    base64_encode(sha1_digest, 20, accept_key);

    char resp[512];
    snprintf(resp, sizeof(resp),
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\n",
            accept_key);

    if (send_exact(s, resp, strlen(resp)) != 0) {
        return -1;
    }

    DWORD zeroTimeoutMs = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&zeroTimeoutMs, sizeof(zeroTimeoutMs));
    return 0;
}

int ws_recv_frame(SOCKET s, char *buf, int max_len) {
    unsigned char header[2];
    if (recv_exact(s, header, 2) != 0) return -1;

    int opcode = header[0] & 0x0F;
    int has_mask = (header[1] >> 7) & 1;
    uint64_t payload_len = header[1] & 0x7F;

    if (payload_len == 126) {
        unsigned char len_bytes[2];
        if (recv_exact(s, len_bytes, 2) != 0) return -1;
        payload_len = ((uint64_t)len_bytes[0] << 8) | (uint64_t)len_bytes[1];
    } else if (payload_len == 127) {
        unsigned char len_bytes[8];
        if (recv_exact(s, len_bytes, 8) != 0) return -1;
        payload_len = 0;
        for (int i = 0; i < 8; i++) {
            payload_len = (payload_len << 8) | (uint64_t)len_bytes[i];
        }
    }

    unsigned char mask_key[4] = {0, 0, 0, 0};
    if (has_mask) {
        if (recv_exact(s, mask_key, 4) != 0) return -1;
    }

    if (opcode == 0x08) { // CLOSE
        return -2;
    }

    if (opcode == 0x09 || opcode == 0x0A) { // RFC 6455 PING / PONG control frames
        if (payload_len > 125) {
            return -1;
        }
        unsigned char ctrl[125];
        if (payload_len > 0) {
            if (recv_exact(s, ctrl, (size_t)payload_len) != 0) return -1;
            if (has_mask) {
                for (uint64_t i = 0; i < payload_len; i++) {
                    ctrl[i] ^= mask_key[i % 4];
                }
            }
        }
        if (opcode == 0x09) {
            unsigned char pong[2 + 125];
            pong[0] = 0x8A; // FIN=1, Opcode=0x0A (PONG), unmasked server->client
            pong[1] = (unsigned char)payload_len;
            if (payload_len > 0) {
                memcpy(&pong[2], ctrl, (size_t)payload_len);
            }
            if (send_exact(s, pong, (size_t)(2 + payload_len)) != 0) {
                return -1;
            }
        }
        if (buf && max_len > 0) buf[0] = '\0';
        return 0;
    }

    uint64_t wire_len = payload_len;
    uint64_t read_len = payload_len;
    int truncated = 0;
    if (max_len <= 0) return -1;
    if (read_len >= (uint64_t)max_len) {
        read_len = (uint64_t)(max_len - 1);
        truncated = 1;
    }

    if (read_len > 0) {
        if (recv_exact(s, buf, (size_t)read_len) != 0) return -1;
    }

    // Drain any excess bytes on the TCP socket to keep WebSocket framing aligned
    uint64_t remaining = wire_len - read_len;
    while (remaining > 0) {
        char discard[512];
        size_t chunk = (remaining > sizeof(discard)) ? sizeof(discard) : (size_t)remaining;
        if (recv_exact(s, discard, chunk) != 0) return -1;
        remaining -= (uint64_t)chunk;
    }

    if (truncated) {
        buf[0] = '\0';
        return -3;
    }

    buf[read_len] = '\0';

    if (has_mask) {
        for (uint64_t i = 0; i < read_len; i++) {
            buf[i] ^= mask_key[i % 4];
        }
    }

    return (int)read_len;
}

int ws_send_text(SOCKET s, const char *text) {
    int len = (int)strlen(text);
    char header[10];
    int header_len = 0;
    
    header[0] = 0x81; // FIN=1, Opcode=1 (text)
    if (len < 126) {
        header[1] = len;
        header_len = 2;
    } else if (len <= 65535) {
        header[1] = 126;
        header[2] = (len >> 8) & 0xFF;
        header[3] = len & 0xFF;
        header_len = 4;
    } else {
        header[1] = 127;
        header[2] = 0; header[3] = 0; header[4] = 0; header[5] = 0;
        header[6] = (len >> 24) & 0xFF;
        header[7] = (len >> 16) & 0xFF;
        header[8] = (len >> 8) & 0xFF;
        header[9] = len & 0xFF;
        header_len = 10;
    }
    
    if (send_exact(s, header, (size_t)header_len) != 0) return -1;
    if (len > 0 && send_exact(s, text, (size_t)len) != 0) return -1;
    return 0;
}

void ws_log(SOCKET client_sock, const char *status, const char *format, ...) {
    char msg[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(msg, sizeof(msg), format, args);
    msg[sizeof(msg) - 1] = '\0';
    va_end(args);
    
    char json[2200];
    char escaped_msg[2048];
    escape_json_string(msg, escaped_msg, sizeof(escaped_msg));
    snprintf(json, sizeof(json), "{\"type\":\"LOG\",\"status\":\"%s\",\"msg\":\"%s\"}", status, escaped_msg);
    ws_send_text(client_sock, json);
}

int checkWebSocketAbort(SOCKET client_sock) {
    if (g_agentShuttingDown) {
        return 1;
    }
    if (client_sock == INVALID_SOCKET) {
        return 0;
    }
    fd_set read_fds;
    FD_ZERO(&read_fds);
    FD_SET(client_sock, &read_fds);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    int sel = select(0, &read_fds, NULL, NULL, &tv);
    if (sel <= 0 || !FD_ISSET(client_sock, &read_fds)) {
        return 0;
    }

    unsigned char peek[256];
    int n = recv(client_sock, (char*)peek, sizeof(peek), MSG_PEEK);
    if (n == 0) {
        // TCP FIN: client disconnected — leave EOF intact for main loop
        return 1;
    }
    if (n < 0) {
        return (WSAGetLastError() == WSAEWOULDBLOCK) ? 0 : 1;
    }
    if (n < 2) {
        return 0;
    }

    int opcode = peek[0] & 0x0F;
    if (opcode == 0x08) {
        // WebSocket CLOSE frame — do not consume so main loop tears down cleanly
        return 1;
    }
    if (opcode != 0x01) {
        // Non-TEXT control/binary frame — leave untouched
        return 0;
    }

    int has_mask = (peek[1] >> 7) & 1;
    unsigned int payload_len = (unsigned int)(peek[1] & 0x7F);
    if (payload_len >= 126U) {
        // ABORT JSON is tiny (< 126 bytes); leave larger frames untouched
        return 0;
    }

    unsigned int header_len = 2U + (has_mask ? 4U : 0U);
    if ((unsigned int)n < header_len + payload_len) {
        return 0;
    }

    char decoded[128];
    unsigned int copy_len = (payload_len < (unsigned int)(sizeof(decoded) - 1))
        ? payload_len
        : (unsigned int)(sizeof(decoded) - 1);
    for (unsigned int i = 0; i < copy_len; i++) {
        unsigned char b = peek[header_len + i];
        if (has_mask) {
            b ^= peek[2U + (i % 4U)];
        }
        decoded[i] = (char)b;
    }
    decoded[copy_len] = '\0';

    if (strstr(decoded, "\"type\":\"ABORT\"") || strstr(decoded, "\"type\": \"ABORT\"")) {
        char discard[256];
        ws_recv_frame(client_sock, discard, sizeof(discard) - 1);
        return 1;
    }
    return 0;
}
