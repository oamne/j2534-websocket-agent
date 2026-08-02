/**
 * J2534 PassThru WebSocket Agent (j2534-websocket-agent)
 * Lightweight background bridge connecting Web applications to J2534 PassThru VCI drivers via WebSocket.
 *
 * Built with AI Pair-Programming (Antigravity / Google DeepMind AI).
 * Designed for the Saab community - saabiste.net
 *
 * Source: https://github.com/oamne/j2534-websocket-agent
 */

#ifndef COMMON_H
#define COMMON_H
#define AGENT_VERSION "0.002-antigravity"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>

// J2534 constants
#define PASS_FILTER             1
#define BLOCK_FILTER            2
#define FLOW_CONTROL_FILTER     3

#define CAN_29BIT_ID            0x00000100
#define CLEAR_TX_BUFFER         7
#define CLEAR_RX_BUFFER         8
#define CLEAR_MSG_FILTERS       9
#define ERR_BUFFER_EMPTY        0x10

#define SET_CONFIG              2
#define READ_VBATT              0x03
#define J1962_PINS              0x8001

#define SW_CAN_HV_TX            0x00000400

#pragma pack(push, 1)

typedef struct {
    unsigned long ProtocolID;      /* 4 bytes */
    unsigned long RxStatus;        /* 4 bytes */
    unsigned long TxFlags;         /* 4 bytes */
    unsigned long Timestamp;       /* 4 bytes */
    unsigned long DataSize;        /* 4 bytes */
    unsigned long ExtraDataIndex;  /* 4 bytes */
    unsigned char Data[4128];      /* 4128 bytes */
} PASSTHRU_MSG;

typedef struct {
    unsigned long Parameter;
    unsigned long Value;
} SCONFIG;

typedef struct {
    unsigned long NumOfParams;
    SCONFIG* ConfigPtr;
} SCONFIG_LIST;

#pragma pack(pop)

// J2534 Function pointer types
typedef long (WINAPI *PT_OPEN)(const void*, unsigned long*);
typedef long (WINAPI *PT_CLOSE)(unsigned long);
typedef long (WINAPI *PT_CONNECT)(unsigned long, unsigned long, unsigned long, unsigned long, unsigned long*);
typedef long (WINAPI *PT_DISCONNECT)(unsigned long);
typedef long (WINAPI *PT_READMSGS)(unsigned long, PASSTHRU_MSG*, unsigned long*, unsigned long);
typedef long (WINAPI *PT_WRITEMSGS)(unsigned long, PASSTHRU_MSG*, unsigned long*, unsigned long);
typedef long (WINAPI *PT_STARTMSGFILTER)(unsigned long, unsigned long, PASSTHRU_MSG*, PASSTHRU_MSG*, PASSTHRU_MSG*, unsigned long*);
typedef long (WINAPI *PT_IOCTL)(unsigned long, unsigned long, void*, void*);
typedef long (WINAPI *PT_STARTPERIODICMSG)(unsigned long, PASSTHRU_MSG*, unsigned long*, unsigned long);
typedef long (WINAPI *PT_STOPPERIODICMSG)(unsigned long, unsigned long);

// Registry J2534 entry
typedef struct {
    char name[128];
    char dllPath[MAX_PATH];
} VciRegistryEntry;

// ECU Request item for scans
typedef struct {
    unsigned long reqId;
    unsigned long rspId;
    unsigned long address;
} EcuRequestItem;

// Global variables declarations
extern VciRegistryEntry vciEntries[32];
extern int numVciEntries;

extern HMODULE hDll;
extern PT_OPEN pPassThruOpen;
extern PT_CLOSE pPassThruClose;
extern PT_CONNECT pPassThruConnect;
extern PT_DISCONNECT pPassThruDisconnect;
extern PT_READMSGS pPassThruReadMsgs;
extern PT_WRITEMSGS pPassThruWriteMsgs;
extern PT_STARTMSGFILTER pPassThruStartMsgFilter;
extern PT_IOCTL pPassThruIoctl;
extern PT_STARTPERIODICMSG pPassThruStartPeriodicMsg;
extern PT_STOPPERIODICMSG pPassThruStopPeriodicMsg;

extern unsigned long deviceId;
extern unsigned long channelId;
extern unsigned long periodicMsgId;
extern volatile int isExecutingQuery;
extern int isConnectedToVci;
extern int isConnectedToChannel;
extern unsigned long activeProtocol;
extern unsigned long activeBaud;
extern unsigned long currentFilterRspId;
extern char selectedDllPath[MAX_PATH];
extern int keepaliveEnabled;

extern EcuRequestItem hsEcuItems[32];
extern int numHsEcuItems;
extern EcuRequestItem lsEcuItems[32];
extern int numLsEcuItems;

// Helper functions (helpers.c)
void sha1(const uint8_t *data, size_t len, uint8_t digest[20]);
void base64_encode(const uint8_t *in, size_t in_len, char *out);
void escape_json_string(const char *in, char *out);
int hex_to_bytes(const char *hex, unsigned char *bytes, int max_len);

// WebSocket functions (websocket.c)
int ws_handshake(SOCKET s);
int ws_recv_frame(SOCKET s, char *buf, int max_len);
int ws_send_text(SOCKET s, const char *text);
void ws_log(SOCKET client_sock, const char *status, const char *format, ...);
int checkWebSocketAbort(SOCKET client_sock);

// VCI functions (vci.c)
void scanJ2534Registry();
void disconnectCurrentVci();
int loadAndOpenVci();
void unloadAndCloseVci();
int connectToVci(const char *dllPath);
int connectChannel(unsigned long protocol, unsigned long baudrate, SOCKET client_sock);
int reconnectDevice(SOCKET client_sock);
int registerPassFilter(unsigned long protocol, unsigned long mask, unsigned long pattern, unsigned long *filterId);
void drainRxQueue();
void startPeriodicKeepalive(SOCKET client_sock);
void stopPeriodicKeepalive();
void cleanupPeriodicKeepalive();
void sendMainThreadKeepalive(SOCKET client_sock);


// Command functions (commands.c)
void parseEcuList(const char *json, const char *key, EcuRequestItem *items, int *count);
void runScanAll(SOCKET client_sock, const char *json);
void runQueryEcu(SOCKET client_sock, const char *json);
void runReadDtc(SOCKET client_sock, const char *json);
void runCloseSession(SOCKET client_sock, const char *json);

#endif // COMMON_H
