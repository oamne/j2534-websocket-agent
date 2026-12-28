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
#define AGENT_VERSION "1.0.2"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <wchar.h>

#ifndef SO_EXCLUSIVEADDRUSE
#define SO_EXCLUSIVEADDRUSE ((int)(~SO_REUSEADDR))
#endif
#ifndef SD_SEND
#define SD_SEND 1
#endif

// J2534 Protocol IDs
#define ISO9141                 3
#define ISO14230                4
#define ISO9141_PS              0x8002
#define ISO14230_PS             0x8003
#define SW_CAN_PS               0x8008

// J2534 Filter & IOCTL constants
#define PASS_FILTER             1
#define BLOCK_FILTER            2
#define FLOW_CONTROL_FILTER     3
#define HS_PASS_ALL_FILTER_TAG  0xFFFFFFFFUL

#define TX_MSG_TYPE             0x00000001
#define START_OF_MESSAGE        0x00000002
#define RX_BREAK                0x00000004
#define TX_INDICATION           0x00000008
#define CAN_29BIT_ID            0x00000100
#define ISO9141_NO_CHECKSUM     0x00000200
#define SW_CAN_HV_TX            0x00000400
#define CAN_ID_BOTH             0x00000800
#define ISO9141_K_LINE_ONLY     0x00001000

#define SET_CONFIG              2
#define READ_VBATT              0x03
#define FIVE_BAUD_INIT          0x04
#define FAST_INIT               0x05
#define CLEAR_TX_BUFFER         7
#define CLEAR_RX_BUFFER         8
#define CLEAR_PERIODIC_MSGS     0x09
#define CLEAR_MSG_FILTERS       0x0A
#define KWP_CLEAR_MSG_FILTERS   0x0A

#define ERR_NOT_SUPPORTED       0x01
#define ERR_INVALID_CHANNEL_ID  0x02
#define ERR_INVALID_PROTOCOL_ID 0x03
#define ERR_INVALID_FLAGS       0x06
#define ERR_FAILED              0x07
#define ERR_DEVICE_NOT_CONNECTED 0x08
#define ERR_TIMEOUT             0x09
#define ERR_INVALID_MSG         0x0A
#define ERR_DEVICE_IN_USE       0x0E
#define ERR_INVALID_IOCTL_ID    0x0F
#define ERR_BUFFER_EMPTY        0x10
#define ERR_BUFFER_FULL         0x11
#define ERR_BUFFER_OVERFLOW     0x12
#define ERR_PIN_INVALID         0x13
#define ERR_INVALID_DEVICE_ID   0x1A
#define ERR_PIN_IN_USE          0x20UL

// J2534 SET_CONFIG Parameter IDs
#define DATA_RATE               0x01
#define LOOPBACK                0x03
#define P1_MAX                  0x07
#define P3_MIN                  0x0A
#define P4_MIN                  0x0C
#ifndef W1
#define W1                      0x0E
#endif
#ifndef W2
#define W2                      0x0F
#endif
#ifndef W3
#define W3                      0x10
#endif
#ifndef W4
#define W4                      0x11
#endif
#define TINIL                   0x14
#define TWUP                    0x15
#define PARITY                  0x16
#define BIT_SAMPLE_POINT        0x17
#define SYNC_JUMP_WIDTH         0x18
#ifndef W0
#define W0                      0x19
#endif
#define FIVE_BAUD_MOD           0x21
#define J1962_PINS              0x8001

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

typedef struct {
    unsigned long NumOfBytes;
    unsigned char *BytePtr;
} SBYTE_ARRAY;

#pragma pack(pop)

static inline int isSwCanProtocol(unsigned long p) {
    return (p == SW_CAN_PS || p == 0x8007);
}

static inline int isCanProtocol(unsigned long p) {
    return (p == 5 || p == 6 || isSwCanProtocol(p));
}

static inline int isKlineProtocol(unsigned long p) {
    return (p == ISO9141 || p == ISO14230 || p == ISO9141_PS || p == ISO14230_PS);
}

static inline int isReadableRxStatus(long status) {
    unsigned long st = (unsigned long)status;
    return (st == 0 || st == ERR_TIMEOUT || st == ERR_BUFFER_EMPTY || st == ERR_BUFFER_OVERFLOW);
}

static inline int isNonDataRxStatus(unsigned long rxStatus) {
    return (rxStatus & (TX_MSG_TYPE | START_OF_MESSAGE | RX_BREAK | TX_INDICATION | CAN_29BIT_ID)) != 0;
}

static inline int isNonDataRawRxStatus(unsigned long rxStatus) {
    return (rxStatus & (TX_MSG_TYPE | START_OF_MESSAGE | RX_BREAK | TX_INDICATION)) != 0;
}

static inline int isHwDisconnectError(long st) {
    unsigned long u = (unsigned long)st;
    return (u == ERR_FAILED || u == ERR_DEVICE_NOT_CONNECTED || u == ERR_DEVICE_IN_USE || u == ERR_INVALID_DEVICE_ID);
}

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
typedef long (WINAPI *PT_READVERSION)(unsigned long, char*, char*, char*);

// Registry J2534 entry
typedef struct {
    char name[256];
    char dllPath[512];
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
extern PT_READVERSION pPassThruReadVersion;

extern unsigned long deviceId;
extern unsigned long channelId;
extern unsigned long periodicMsgId;
extern volatile int isExecutingQuery;
extern volatile LONG g_agentShuttingDown;
extern int isConnectedToVci;
extern int isConnectedToChannel;
extern unsigned long activeProtocol;
extern unsigned long activeBaud;
extern unsigned long currentFilterRspId;
extern char selectedDllPath[512];
extern int keepaliveEnabled;
extern int isPassiveChannelOnly;
extern int managedIsoTpKeepalive;
extern DWORD lastKeepaliveSentTick;
extern DWORD keepaliveSuppressUntilTick;

extern EcuRequestItem hsEcuItems[32];
extern int numHsEcuItems;
extern EcuRequestItem lsEcuItems[32];
extern int numLsEcuItems;

// Helper functions (helpers.c)
void sha1(const uint8_t *data, size_t len, uint8_t digest[20]);
void base64_encode(const uint8_t *in, size_t in_len, char *out);
void escape_json_string(const char *in, char *out, size_t out_size);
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
void clearTxBufferBestEffort(void);
unsigned long getPairedGmlanRspId(unsigned long rspId);
void startPeriodicKeepalive(SOCKET client_sock);
void stopPeriodicKeepalive();
void cleanupPeriodicKeepalive();
void sendMainThreadKeepalive(SOCKET client_sock);
void resetMainThreadKeepaliveFailures(void);
void sendHsCanTesterPresent(void);
void sendFunctionalTesterPresent(SOCKET client_sock, int settleMs, int allowClearTx);
int readVciBatteryMv(SOCKET client_sock, unsigned long *outMv, long *outStatus);


// Command functions (commands.c)
void parseEcuList(const char *json, const char *key, EcuRequestItem *items, int *count);
void runScanAll(SOCKET client_sock, const char *json);
void runQueryEcu(SOCKET client_sock, const char *json);
void runReadDtc(SOCKET client_sock, const char *json);
void runCloseSession(SOCKET client_sock, const char *json);

// Raw CAN streaming (raw_can.c)
extern int isStreamingRawCan;
void resetRawCanState(void);
void runOpenChannel(SOCKET client_sock, const char *json);
void runCloseRawChannel(SOCKET client_sock, const char *json);
void runSendFrame(SOCKET client_sock, const char *json);
void pollAndStreamRxFrames(SOCKET client_sock);

// K-Line KWP2000, GM KW82 8192 bps, Saab T5 & ISO 9141-2 (commands/kwp.c)
void resetKwpSessionState(void);
void gracefulCloseKlineSession(void);
void runKwpInit(SOCKET client_sock, const char *json);
void runKwpQuery(SOCKET client_sock, const char *json);
void runKwpStop(SOCKET client_sock, const char *json);
void sendKlineKeepalive(SOCKET client_sock);
void runProbeVciCaps(SOCKET client_sock, const char *json);

#endif // COMMON_H
