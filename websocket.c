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

int ws_handshake(SOCKET s) {
    char buf[4096];
    int len = recv(s, buf, sizeof(buf) - 1, 0);
    if (len <= 0) return -1;
    buf[len] = '\0';
    
    char *key_start = strstr(buf, "Sec-WebSocket-Key:");
    if (!key_start) return -1;
    key_start += 18;
    while (*key_start == ' ' || *key_start == '\t') key_start++;
    char *key_end = strchr(key_start, '\r');
    if (!key_end) key_end = strchr(key_start, '\n');
    if (!key_end) return -1;
    
    char client_key[128];
    int key_len = (int)(key_end - key_start);
    if (key_len >= sizeof(client_key)) key_len = sizeof(client_key) - 1;
    memcpy(client_key, key_start, key_len);
    client_key[key_len] = '\0';
    
    while (key_len > 0 && (client_key[key_len - 1] == ' ' || client_key[key_len - 1] == '\r')) {
        client_key[--key_len] = '\0';
    }
    
    char accept_src[256];
    sprintf(accept_src, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", client_key);
    
    uint8_t sha1_digest[20];
    sha1((uint8_t*)accept_src, strlen(accept_src), sha1_digest);
    
    char accept_key[128];
    base64_encode(sha1_digest, 20, accept_key);
    
    char resp[1024];
    sprintf(resp,
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\n",
            accept_key);
            
    send(s, resp, (int)strlen(resp), 0);
    return 0;
}

int ws_recv_frame(SOCKET s, char *buf, int max_len) {
    unsigned char header[2];
    int r = recv(s, (char*)header, 2, 0);
    if (r <= 0) return -1;
    
    int opcode = header[0] & 0x0F;
    int has_mask = (header[1] >> 7) & 1;
    uint64_t payload_len = header[1] & 0x7F;
    
    if (opcode == 8) { // CLOSE
        return -2;
    }
    
    if (payload_len == 126) {
        unsigned char len_bytes[2];
        r = recv(s, (char*)len_bytes, 2, 0);
        if (r <= 0) return -1;
        payload_len = (len_bytes[0] << 8) | len_bytes[1];
    } else if (payload_len == 127) {
        unsigned char len_bytes[8];
        r = recv(s, (char*)len_bytes, 8, 0);
        if (r <= 0) return -1;
        payload_len = 0;
        for (int i = 0; i < 8; i++) {
            payload_len = (payload_len << 8) | len_bytes[i];
        }
    }
    
    unsigned char mask_key[4] = {0};
    if (has_mask) {
        r = recv(s, (char*)mask_key, 4, 0);
        if (r <= 0) return -1;
    }
    
    if (payload_len >= (uint64_t)max_len) {
        payload_len = max_len - 1;
    }
    
    uint64_t total_read = 0;
    while (total_read < payload_len) {
        r = recv(s, buf + total_read, (int)(payload_len - total_read), 0);
        if (r <= 0) return -1;
        total_read += r;
    }
    
    buf[total_read] = '\0';
    
    if (has_mask) {
        for (uint64_t i = 0; i < total_read; i++) {
            buf[i] ^= mask_key[i % 4];
        }
    }
    
    return (int)total_read;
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
    
    int r = send(s, header, header_len, 0);
    if (r <= 0) return -1;
    r = send(s, text, len, 0);
    if (r <= 0) return -1;
    return 0;
}

void ws_log(SOCKET client_sock, const char *status, const char *format, ...) {
    char msg[1024];
    va_list args;
    va_start(args, format);
    vsprintf(msg, format, args);
    va_end(args);
    
    char json[2048];
    char escaped_msg[2048];
    escape_json_string(msg, escaped_msg);
    sprintf(json, "{\"type\":\"LOG\",\"status\":\"%s\",\"msg\":\"%s\"}", status, escaped_msg);
    ws_send_text(client_sock, json);
}

int checkWebSocketAbort(SOCKET client_sock) {
    u_long arg = 0;
    if (ioctlsocket(client_sock, FIONREAD, &arg) == 0 && arg > 0) {
        char buf[2048];
        int r = ws_recv_frame(client_sock, buf, sizeof(buf) - 1);
        if (r > 0) {
            if (strstr(buf, "\"type\":\"ABORT\"") || strstr(buf, "\"type\": \"ABORT\"")) {
                return 1;
            }
        }
    }
    return 0;
}
