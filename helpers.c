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

// SHA-1 transform function helper
#define SHA1_ROL(value, bits) (((value) << (bits)) | ((value) >> (32 - (bits))))

void sha1_transform(uint32_t state[5], const uint8_t buffer[64]) {
    uint32_t block[80];
    int i;
    for (i = 0; i < 16; i++) {
        block[i] = ((uint32_t)buffer[i * 4] << 24) |
                   ((uint32_t)buffer[i * 4 + 1] << 16) |
                   ((uint32_t)buffer[i * 4 + 2] << 8) |
                   (uint32_t)buffer[i * 4 + 3];
    }
    for (i = 16; i < 80; i++) {
        block[i] = SHA1_ROL(block[i-3] ^ block[i-8] ^ block[i-14] ^ block[i-16], 1);
    }
    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    for (i = 0; i < 20; i++) {
        uint32_t temp = SHA1_ROL(a, 5) + ((b & c) | (~b & d)) + e + block[i] + 0x5A827999;
        e = d; d = c; c = SHA1_ROL(b, 30); b = a; a = temp;
    }
    for (i = 20; i < 40; i++) {
        uint32_t temp = SHA1_ROL(a, 5) + (b ^ c ^ d) + e + block[i] + 0x6ED9EBA1;
        e = d; d = c; c = SHA1_ROL(b, 30); b = a; a = temp;
    }
    for (i = 40; i < 60; i++) {
        uint32_t temp = SHA1_ROL(a, 5) + ((b & c) | (b & d) | (c & d)) + e + block[i] + 0x8F1BBCDC;
        e = d; d = c; c = SHA1_ROL(b, 30); b = a; a = temp;
    }
    for (i = 60; i < 80; i++) {
        uint32_t temp = SHA1_ROL(a, 5) + (b ^ c ^ d) + e + block[i] + 0xCA62C1D6;
        e = d; d = c; c = SHA1_ROL(b, 30); b = a; a = temp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

void sha1(const uint8_t *data, size_t len, uint8_t digest[20]) {
    uint32_t state[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    uint8_t buffer[64];
    size_t i;
    uint64_t bit_len = len * 8;
    size_t rem = len % 64;
    size_t blocks = len / 64;
    for (i = 0; i < blocks; i++) {
        sha1_transform(state, data + i * 64);
    }
    memset(buffer, 0, 64);
    memcpy(buffer, data + blocks * 64, rem);
    buffer[rem] = 0x80;
    if (rem >= 56) {
        sha1_transform(state, buffer);
        memset(buffer, 0, 64);
    }
    for (i = 0; i < 8; i++) {
        buffer[56 + i] = (uint8_t)(bit_len >> (56 - i * 8));
    }
    sha1_transform(state, buffer);
    for (i = 0; i < 5; i++) {
        digest[i * 4] = (uint8_t)(state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)(state[i]);
    }
}

static const char b64chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void base64_encode(const uint8_t *in, size_t in_len, char *out) {
    size_t i, j;
    for (i = 0, j = 0; i < in_len;) {
        uint32_t octet_a = i < in_len ? in[i++] : 0;
        uint32_t octet_b = i < in_len ? in[i++] : 0;
        uint32_t octet_c = i < in_len ? in[i++] : 0;
        uint32_t triple = (octet_a << 16) + (octet_b << 8) + octet_c;
        out[j++] = b64chars[(triple >> 18) & 0x3F];
        out[j++] = b64chars[(triple >> 12) & 0x3F];
        out[j++] = b64chars[(triple >> 6) & 0x3F];
        out[j++] = b64chars[triple & 0x3F];
    }
    if (in_len % 3 == 1) {
        out[j - 2] = '=';
        out[j - 1] = '=';
    } else if (in_len % 3 == 2) {
        out[j - 1] = '=';
    }
    out[j] = '\0';
}

void escape_json_string(const char *in, char *out) {
    while (*in) {
        if (*in == '\\') {
            *out++ = '\\';
            *out++ = '\\';
        } else if (*in == '"') {
            *out++ = '\\';
            *out++ = '"';
        } else {
            *out++ = *in;
        }
        in++;
    }
    *out = '\0';
}

int hex_to_bytes(const char *hex, unsigned char *bytes, int max_len) {
    int len = 0;
    while (*hex && len < max_len) {
        if (*hex == ' ' || *hex == '\r' || *hex == '\n' || *hex == '\t') {
            hex++;
            continue;
        }
        if (!hex[1]) break; // odd number of characters
        char high = hex[0];
        char low = hex[1];
        int val = 0;
        if (high >= '0' && high <= '9') val += (high - '0') << 4;
        else if (high >= 'a' && high <= 'f') val += (high - 'a' + 10) << 4;
        else if (high >= 'A' && high <= 'F') val += (high - 'A' + 10) << 4;
        else { hex++; continue; } // invalid char
        
        if (low >= '0' && low <= '9') val += (low - '0');
        else if (low >= 'a' && low <= 'f') val += (low - 'a' + 10);
        else if (low >= 'A' && low <= 'F') val += (low - 'A' + 10);
        else { hex += 2; continue; } // invalid char
        
        bytes[len++] = (unsigned char)val;
        hex += 2;
    }
    return len;
}
