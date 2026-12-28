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

// Define J2534 globals
VciRegistryEntry vciEntries[32];
int numVciEntries = 0;

HMODULE hDll = NULL;
PT_OPEN pPassThruOpen = NULL;
PT_CLOSE pPassThruClose = NULL;
PT_CONNECT pPassThruConnect = NULL;
PT_DISCONNECT pPassThruDisconnect = NULL;
PT_READMSGS pPassThruReadMsgs = NULL;
PT_WRITEMSGS pPassThruWriteMsgs = NULL;
PT_STARTMSGFILTER pPassThruStartMsgFilter = NULL;
PT_IOCTL pPassThruIoctl = NULL;
PT_STARTPERIODICMSG pPassThruStartPeriodicMsg = NULL;
PT_STOPPERIODICMSG pPassThruStopPeriodicMsg = NULL;
PT_READVERSION pPassThruReadVersion = NULL;

static int s_vbattUnsupportedLogged = 0;
static int s_vbattUseChannelFallback = 0;
static int s_consecutiveKeepaliveFailures = 0;

void resetMainThreadKeepaliveFailures(void) {
    s_consecutiveKeepaliveFailures = 0;
}

static void clearJ2534FunctionPointers(void) {
    pPassThruOpen = NULL;
    pPassThruClose = NULL;
    pPassThruConnect = NULL;
    pPassThruDisconnect = NULL;
    pPassThruReadMsgs = NULL;
    pPassThruWriteMsgs = NULL;
    pPassThruStartMsgFilter = NULL;
    pPassThruIoctl = NULL;
    pPassThruStartPeriodicMsg = NULL;
    pPassThruStopPeriodicMsg = NULL;
    pPassThruReadVersion = NULL;
}

void clearTxBufferBestEffort(void) {
    if (isConnectedToChannel && channelId && pPassThruIoctl) {
        pPassThruIoctl(channelId, CLEAR_TX_BUFFER, NULL, NULL);
    }
}

unsigned long getPairedGmlanRspId(unsigned long rspId) {
    if (rspId >= 0x600 && rspId <= 0x6FF) {
        return 0x500UL | (rspId & 0xFFUL);
    }
    if (rspId >= 0x5E8 && rspId <= 0x5EF) {
        return 0x7E8UL | (rspId & 0x07UL);
    }
    if (rspId >= 0x500 && rspId <= 0x5FF) {
        return 0x600UL | (rspId & 0xFFUL);
    }
    if (rspId >= 0x7E8 && rspId <= 0x7EF) {
        return 0x5E8UL | (rspId & 0x07UL);
    }
    return rspId;
}

unsigned long deviceId = 0;
unsigned long channelId = 0;
unsigned long periodicMsgId = 0;
volatile int isExecutingQuery = 0;
int isConnectedToVci = 0;
int isConnectedToChannel = 0;
unsigned long activeProtocol = 0;
unsigned long activeBaud = 0;
unsigned long currentFilterRspId = 0;
char selectedDllPath[512] = "";
static char selectedVciName[256] = "";
int keepaliveEnabled = 1;
int isPassiveChannelOnly = 0;
int managedIsoTpKeepalive = 0;
DWORD lastKeepaliveSentTick = 0;
DWORD keepaliveSuppressUntilTick = 0;

static void wideToUtf8(const wchar_t *wstr, char *out, int outSize) {
    if (!out || outSize <= 0) return;
    out[0] = '\0';
    if (!wstr || wstr[0] == L'\0') return;
    int n = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out, outSize, NULL, NULL);
    if (n <= 0) {
        out[0] = '\0';
    } else {
        out[outSize - 1] = '\0';
    }
}

static int utf8ToWide(const char *str, wchar_t *out, int outChars) {
    if (!out || outChars <= 0) return 0;
    out[0] = L'\0';
    if (!str || str[0] == '\0') return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, str, -1, out, outChars);
    if (n <= 0) {
        out[0] = L'\0';
        return 0;
    }
    out[outChars - 1] = L'\0';
    return n;
}

static int strContainsInsensitive(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) return 0;
    size_t nLen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        if (_strnicmp(p, needle, nLen) == 0) {
            return 1;
        }
    }
    return 0;
}

void scanJ2534Registry() {
    numVciEntries = 0;
    HKEY hKey;
    LONG res = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\PassThruSupport.04.04", 0, KEY_READ, &hKey);
    if (res != ERROR_SUCCESS) {
        res = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Wow6432Node\\PassThruSupport.04.04", 0, KEY_READ, &hKey);
    }
    if (res != ERROR_SUCCESS) {
        return;
    }

    wchar_t subKeyName[256];
    DWORD subKeyNameChars;
    DWORD index = 0;

    while (1) {
        subKeyNameChars = (DWORD)(sizeof(subKeyName) / sizeof(subKeyName[0]));
        res = RegEnumKeyExW(hKey, index, subKeyName, &subKeyNameChars, NULL, NULL, NULL, NULL);
        if (res != ERROR_SUCCESS) {
            break;
        }
        index++;

        HKEY hSubKey;
        if (RegOpenKeyExW(hKey, subKeyName, 0, KEY_READ, &hSubKey) == ERROR_SUCCESS) {
            wchar_t wName[256] = L"";
            wchar_t wDllPath[512] = L"";
            DWORD nameBytes = (DWORD)(sizeof(wName) - sizeof(wchar_t));
            DWORD dllBytes = (DWORD)(sizeof(wDllPath) - sizeof(wchar_t));
            DWORD nameType = 0;
            DWORD dllType = 0;

            if (RegQueryValueExW(hSubKey, L"Name", NULL, &nameType, (LPBYTE)wName, &nameBytes) == ERROR_SUCCESS &&
                RegQueryValueExW(hSubKey, L"FunctionLibrary", NULL, &dllType, (LPBYTE)wDllPath, &dllBytes) == ERROR_SUCCESS &&
                (nameType == REG_SZ || nameType == REG_EXPAND_SZ) &&
                (dllType == REG_SZ || dllType == REG_EXPAND_SZ)) {
                size_t nameLenChars = nameBytes / sizeof(wchar_t);
                size_t dllLenChars = dllBytes / sizeof(wchar_t);
                wName[(nameLenChars < 255) ? nameLenChars : 255] = L'\0';
                wDllPath[(dllLenChars < 511) ? dllLenChars : 511] = L'\0';

                wchar_t wResolvedDll[512] = L"";
                if (dllType == REG_EXPAND_SZ) {
                    DWORD expLen = ExpandEnvironmentStringsW(wDllPath, wResolvedDll, (DWORD)(sizeof(wResolvedDll) / sizeof(wResolvedDll[0])));
                    if (expLen == 0 || expLen >= (DWORD)(sizeof(wResolvedDll) / sizeof(wResolvedDll[0]))) {
                        wcsncpy(wResolvedDll, wDllPath, 511);
                        wResolvedDll[511] = L'\0';
                    }
                } else {
                    wcsncpy(wResolvedDll, wDllPath, 511);
                    wResolvedDll[511] = L'\0';
                }

                char utf8Name[256] = "";
                char utf8Dll[512] = "";
                wideToUtf8(wName, utf8Name, sizeof(utf8Name));
                wideToUtf8(wResolvedDll, utf8Dll, sizeof(utf8Dll));

                int isUnsafePath = (utf8Dll[0] == '\0') ||
                                   (utf8Dll[0] == '\\' && utf8Dll[1] == '\\') ||
                                   (utf8Dll[0] == '/' && utf8Dll[1] == '/') ||
                                   (strstr(utf8Dll, "..") != NULL);
                if (!isUnsafePath && numVciEntries < 32) {
                    snprintf(vciEntries[numVciEntries].name, sizeof(vciEntries[0].name), "%s", utf8Name);
                    snprintf(vciEntries[numVciEntries].dllPath, sizeof(vciEntries[0].dllPath), "%s", utf8Dll);
                    numVciEntries++;
                }
            }
            RegCloseKey(hSubKey);
        }
    }
    RegCloseKey(hKey);
}

void unloadAndCloseVci() {
    if (isConnectedToChannel && channelId && isKlineProtocol(activeProtocol)) {
        gracefulCloseKlineSession();
    }
    cleanupPeriodicKeepalive(); // Real PassThruStopPeriodicMsg before closing channel
    if (isConnectedToChannel && channelId && pPassThruIoctl) {
        pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
    }
    resetKwpSessionState();
    resetRawCanState();
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    lastKeepaliveSentTick = 0;
    keepaliveSuppressUntilTick = 0;
    currentFilterRspId = 0;
    activeProtocol = 0;
    activeBaud = 0;
    if (isConnectedToChannel) {
        if (pPassThruDisconnect && channelId) {
            printf("[J2534] PassThruDisconnect: closing channel ID %lu\n", channelId);
            pPassThruDisconnect(channelId);
        }
        isConnectedToChannel = 0;
        channelId = 0;
    }
    if (isConnectedToVci) {
        if (pPassThruIoctl && deviceId &&
            (strContainsInsensitive(selectedDllPath, "ETAR0432") ||
             strContainsInsensitive(selectedDllPath, "ETAS") ||
             strContainsInsensitive(selectedVciName, "ETAS") ||
             strContainsInsensitive(selectedVciName, "MDI"))) {
            // GM MDI / ETAS vendor teardown IOCTL
            pPassThruIoctl(deviceId, 0x00010001UL, NULL, NULL);
        }
        if (pPassThruClose && deviceId) {
            printf("[J2534] PassThruClose: closing device ID %lu\n", deviceId);
            pPassThruClose(deviceId);
        }
        isConnectedToVci = 0;
        deviceId = 0;
    }
    if (hDll) {
        Sleep(50);
        printf("[J2534] FreeLibrary: unloading DLL %s\n", selectedDllPath);
        FreeLibrary(hDll);
        hDll = NULL;
    }
    clearJ2534FunctionPointers();
    s_vbattUnsupportedLogged = 0;
    s_vbattUseChannelFallback = 0;
    s_consecutiveKeepaliveFailures = 0;
    keepaliveEnabled = 1;
}

void disconnectCurrentVci() {
    unloadAndCloseVci();
}

int loadAndOpenVci() {
    if (isConnectedToVci) {
        return 0; // Already open
    }
    
    if (selectedDllPath[0] == '\0') {
        printf("[J2534] Error: Load attempted but no VCI DLL selected.\n");
        return -99; // No VCI selected
    }
    
    if (hDll) {
        unloadAndCloseVci();
    }
    printf("[J2534] LoadLibrary: loading DLL %s\n", selectedDllPath);
    hDll = NULL;
    wchar_t wDllPath[512];
    if (utf8ToWide(selectedDllPath, wDllPath, (int)(sizeof(wDllPath) / sizeof(wDllPath[0]))) > 0) {
        if (wDllPath[0] != L'\0' && wDllPath[1] == L':' &&
            (wDllPath[2] == L'\\' || wDllPath[2] == L'/')) {
            for (int i = 0; wDllPath[i] != L'\0'; i++) {
                if (wDllPath[i] == L'/') {
                    wDllPath[i] = L'\\';
                }
            }
            hDll = LoadLibraryExW(wDllPath, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
        if (!hDll) {
            hDll = LoadLibraryW(wDllPath);
        }
    }
    if (!hDll) {
        printf("[J2534] LoadLibrary failed for %s.\n", selectedDllPath);
        return -1;
    }
    
    pPassThruOpen = (PT_OPEN)GetProcAddress(hDll, "PassThruOpen");
    pPassThruClose = (PT_CLOSE)GetProcAddress(hDll, "PassThruClose");
    pPassThruConnect = (PT_CONNECT)GetProcAddress(hDll, "PassThruConnect");
    pPassThruDisconnect = (PT_DISCONNECT)GetProcAddress(hDll, "PassThruDisconnect");
    pPassThruReadMsgs = (PT_READMSGS)GetProcAddress(hDll, "PassThruReadMsgs");
    pPassThruWriteMsgs = (PT_WRITEMSGS)GetProcAddress(hDll, "PassThruWriteMsgs");
    pPassThruStartMsgFilter = (PT_STARTMSGFILTER)GetProcAddress(hDll, "PassThruStartMsgFilter");
    pPassThruIoctl = (PT_IOCTL)GetProcAddress(hDll, "PassThruIoctl");
    pPassThruStartPeriodicMsg = (PT_STARTPERIODICMSG)GetProcAddress(hDll, "PassThruStartPeriodicMsg");
    pPassThruStopPeriodicMsg = (PT_STOPPERIODICMSG)GetProcAddress(hDll, "PassThruStopPeriodicMsg");
    pPassThruReadVersion = (PT_READVERSION)GetProcAddress(hDll, "PassThruReadVersion");
    
    if (!pPassThruOpen || !pPassThruClose || !pPassThruConnect || !pPassThruDisconnect ||
        !pPassThruReadMsgs || !pPassThruWriteMsgs || !pPassThruStartMsgFilter || !pPassThruIoctl ||
        !pPassThruStartPeriodicMsg || !pPassThruStopPeriodicMsg) {
        printf("[J2534] Error: Failed to resolve function pointers in DLL.\n");
        clearJ2534FunctionPointers();
        FreeLibrary(hDll);
        hDll = NULL;
        return -2;
    }
    
    printf("[J2534] PassThruOpen: opening device...\n");
    long status = pPassThruOpen(NULL, &deviceId);
    if (status != 0) {
        printf("[J2534] PassThruOpen failed (error: 0x%08lX)\n", status);
        deviceId = 0;
        clearJ2534FunctionPointers();
        FreeLibrary(hDll);
        hDll = NULL;
        return -((int)status);
    }
    
    printf("[J2534] PassThruOpen succeeded. Device ID: %lu\n", deviceId);
    isConnectedToVci = 1;
    s_vbattUnsupportedLogged = 0;
    s_vbattUseChannelFallback = 0;
    s_consecutiveKeepaliveFailures = 0;
    Sleep(100); // Wait 100ms for USB connection to settle
    if (pPassThruReadVersion && deviceId) {
        char fwVer[256] = {0};
        char dllVer[256] = {0};
        char apiVer[256] = {0};
        if (pPassThruReadVersion(deviceId, fwVer, dllVer, apiVer) == 0) {
            fwVer[255] = '\0';
            dllVer[255] = '\0';
            apiVer[255] = '\0';
            printf("[J2534] Version: FW='%s' | DLL='%s' | API='%s'\n", fwVer, dllVer, apiVer);
        }
    }
    return 0;
}

int connectToVci(const char *dllPath) {
    if (!dllPath || dllPath[0] == '\0') {
        printf("[J2534] Rejected empty VCI DLL path.\n");
        return -403;
    }
    if ((dllPath[0] == '\\' && dllPath[1] == '\\') ||
        (dllPath[0] == '/' && dllPath[1] == '/') ||
        strstr(dllPath, "..") != NULL) {
        printf("[J2534] Rejected unsafe VCI DLL path: %s\n", dllPath);
        return -403;
    }

    int matchIdx = -1;
    for (int i = 0; i < numVciEntries; i++) {
        if (_stricmp(vciEntries[i].dllPath, dllPath) == 0) {
            matchIdx = i;
            break;
        }
    }
    if (matchIdx < 0) {
        scanJ2534Registry();
        for (int i = 0; i < numVciEntries; i++) {
            if (_stricmp(vciEntries[i].dllPath, dllPath) == 0) {
                matchIdx = i;
                break;
            }
        }
    }
    if (matchIdx < 0) {
        printf("[J2534] Rejected unregistered VCI DLL path: %s\n", dllPath);
        return -403;
    }

    const char *canonicalPath = vciEntries[matchIdx].dllPath;
    if (isConnectedToVci || isConnectedToChannel || hDll) {
        printf("[J2534] SELECT_VCI reset: closing previous VCI handle before selecting %s...\n", canonicalPath);
        unloadAndCloseVci();
    }
    strncpy(selectedDllPath, canonicalPath, sizeof(selectedDllPath) - 1);
    selectedDllPath[sizeof(selectedDllPath) - 1] = '\0';
    strncpy(selectedVciName, vciEntries[matchIdx].name, sizeof(selectedVciName) - 1);
    selectedVciName[sizeof(selectedVciName) - 1] = '\0';
    
    printf("[J2534] VCI DLL selected: %s (will be loaded on task execution)\n", selectedDllPath);
    return 0;
}

int readVciBatteryMv(SOCKET client_sock, unsigned long *outMv, long *outStatus) {
    if (outMv) *outMv = 0;
    if (outStatus) *outStatus = ERR_FAILED;
    if (!isConnectedToVci) {
        if (selectedDllPath[0] == '\0') {
            if (outStatus) *outStatus = ERR_DEVICE_NOT_CONNECTED;
            return -1;
        }
        int err = loadAndOpenVci();
        if (err != 0) {
            if (outStatus) {
                long positiveErr = (err <= -3 && err >= -32) ? (long)(-err) : ERR_DEVICE_NOT_CONNECTED;
                *outStatus = positiveErr;
            }
            return -2;
        }
        ws_log(client_sock, "info", "VCI loaded and opened for READ_VBATT");
    }
    if (!pPassThruIoctl || !deviceId) {
        if (outStatus) *outStatus = ERR_INVALID_DEVICE_ID;
        return -3;
    }
    unsigned long voltage = 0;
    unsigned long vbattHandle = (s_vbattUseChannelFallback && isConnectedToChannel && channelId) ? channelId : deviceId;
    long ioctlStatus = pPassThruIoctl(vbattHandle, READ_VBATT, NULL, &voltage);
    if ((unsigned long)ioctlStatus == ERR_INVALID_CHANNEL_ID && vbattHandle == deviceId && isConnectedToChannel && channelId) {
        s_vbattUseChannelFallback = 1;
        ioctlStatus = pPassThruIoctl(channelId, READ_VBATT, NULL, &voltage);
    }
    if (outStatus) *outStatus = ioctlStatus;
    if (ioctlStatus == 0) {
        if (outMv) *outMv = voltage;
        return 0;
    }
    return -4;
}

void sendMainThreadKeepalive(SOCKET client_sock) {
    if (isConnectedToChannel && channelId) {
        if (!isCanProtocol(activeProtocol)) {
            return;
        }
        // 1. Query battery voltage (READ_VBATT IOCTL 0x03) using SAE J2534-1 DeviceID to reset hardware watchdog.
        if (pPassThruIoctl && isConnectedToVci && deviceId) {
            unsigned long voltage = 0;
            unsigned long vbattHandle = s_vbattUseChannelFallback ? channelId : deviceId;
            long ioctlStatus = pPassThruIoctl(vbattHandle, READ_VBATT, NULL, &voltage);
            if ((unsigned long)ioctlStatus == ERR_INVALID_CHANNEL_ID && !s_vbattUseChannelFallback && channelId) {
                s_vbattUseChannelFallback = 1;
                ioctlStatus = pPassThruIoctl(channelId, READ_VBATT, NULL, &voltage);
            }
            if (ioctlStatus == 0) {
                double v = voltage / 1000.0;
                printf("[J2534] VBATT: %.3f V (watchdog reset)\n", v);
                ws_log(client_sock, "info", "VBATT: %.3f V (watchdog reset)", v);
            } else {
                unsigned long uErr = (unsigned long)ioctlStatus;
                int isUnsupported = (uErr == ERR_NOT_SUPPORTED || uErr == ERR_INVALID_IOCTL_ID || uErr == ERR_INVALID_DEVICE_ID);
                if (!isUnsupported || !s_vbattUnsupportedLogged) {
                    if (isUnsupported) {
                        s_vbattUnsupportedLogged = 1;
                    }
                    printf("[J2534] READ_VBATT failed: 0x%08lX\n", ioctlStatus);
                    ws_log(client_sock, "warning", "READ_VBATT failed: 0x%08lX", ioctlStatus);
                }
            }
        }

        // If hardware periodic keepalive is active, keepalive disabled, channel opened strictly for passive listen,
        // or physical TX failed 3 times consecutively on this channel, do NOT emit manual CAN keepalive frames.
        if (periodicMsgId != 0 || !keepaliveEnabled || isPassiveChannelOnly || s_consecutiveKeepaliveFailures >= 3) {
            return;
        }
        DWORD now = GetTickCount();
        if (keepaliveSuppressUntilTick != 0) {
            if ((long)(keepaliveSuppressUntilTick - now) > 0) {
                return;
            }
            keepaliveSuppressUntilTick = 0;
        }
        if (lastKeepaliveSentTick != 0 && (now - lastKeepaliveSentTick) < 1500UL) {
            return;
        }

        // 2. Send GMLAN Tester Present functional keepalive message (canonical 0x00 padding)
        if (pPassThruWriteMsgs) {
            PASSTHRU_MSG keepMsg;
            memset(&keepMsg, 0, sizeof(keepMsg));
            keepMsg.ProtocolID = activeProtocol;
            keepMsg.TxFlags = 0;
            keepMsg.DataSize = 12;
            keepMsg.ExtraDataIndex = 12;
            keepMsg.Data[0] = 0x00;
            keepMsg.Data[1] = 0x00;
            keepMsg.Data[2] = 0x01;
            keepMsg.Data[3] = 0x01; // CAN ID: 0x101
            keepMsg.Data[4] = 0xFE;
            keepMsg.Data[5] = 0x01;
            keepMsg.Data[6] = 0x3E;
            
            unsigned long numMsgs = 1;
            long status = pPassThruWriteMsgs(channelId, &keepMsg, &numMsgs, 250);
            lastKeepaliveSentTick = GetTickCount();
            if (status == 0 && numMsgs == 1) {
                s_consecutiveKeepaliveFailures = 0;
                printf("[J2534] Main thread keepalive sent (ID=0x0101)\n");
                ws_log(client_sock, "info", "Main thread keepalive sent (ID=0x0101)");
            } else {
                clearTxBufferBestEffort();
                s_consecutiveKeepaliveFailures++;
                if (s_consecutiveKeepaliveFailures >= 3) {
                    printf("[J2534] Main thread keepalive send failed: 0x%08lX (pausing manual keepalive)\n", status);
                    ws_log(client_sock, "warning", "Main thread keepalive send failed: 0x%08lX (pausing manual keepalive)", status);
                } else {
                    printf("[J2534] Main thread keepalive send failed: 0x%08lX\n", status);
                    ws_log(client_sock, "warning", "Main thread keepalive send failed: 0x%08lX", status);
                }
            }
        }
    }
}

int connectChannel(unsigned long protocol, unsigned long baudrate, SOCKET client_sock) {
    if (!isConnectedToVci) {
        ws_log(client_sock, "info", "Loading VCI DLL and opening device...");
        int err = loadAndOpenVci();
        if (err != 0) {
            ws_log(client_sock, "error", "Failed to load VCI: %d", err);
            return err;
        }
        ws_log(client_sock, "info", "VCI loaded and opened successfully");
    }
    
    if (isConnectedToChannel) {
        int isSameProtocol = (activeProtocol == protocol) ||
                             (isSwCanProtocol(protocol) && isSwCanProtocol(activeProtocol));
        if (isSameProtocol && activeBaud == baudrate) {
            // Already connected to the requested channel protocol and baudrate.
            // Keep the channel open to preserve diagnostic session states (security access, PIN pairing states, etc.)
            return 0;
        } else {
            // Protocol/baud change — disconnect and give the transceiver time to settle.
            // When switching between CAN (HS) and SW_CAN_PS (LS), the Scanmatik hardware
            // needs longer than 200ms to fully release the physical bus line.
            int protocolChanging = !isSameProtocol;
            int wasKline = isKlineProtocol(activeProtocol);
            if (wasKline) {
                gracefulCloseKlineSession();
                keepaliveEnabled = 1;
            }
            stopPeriodicKeepalive();
            if (pPassThruIoctl && channelId) {
                pPassThruIoctl(channelId, CLEAR_PERIODIC_MSGS, NULL, NULL);
            }
            resetKwpSessionState();
            if (wasKline || !isStreamingRawCan) {
                resetRawCanState();
            }
            isPassiveChannelOnly = 0;
            managedIsoTpKeepalive = 0;
            lastKeepaliveSentTick = 0;
            keepaliveSuppressUntilTick = 0;
            pPassThruDisconnect(channelId);
            channelId = 0;
            periodicMsgId = 0;
            isConnectedToChannel = 0;
            if (protocolChanging) {
                // Hardware transceiver / relay settle delay (Scanmatik SM2/SM3 multiplexer relay: 120 ms safe margin)
                Sleep(120);
            } else {
                Sleep(20);
            }
        }
    }
    

    // HS-CAN (5) uses CAN_ID_BOTH (0x0800) + PASS_ALL (0,0)
    // so Scanmatik (smj2534.dll / sm3) enters GMLAN dual-ID timing mode and receives 0x7E8 reliably after SW_CAN_PS.
    unsigned long connectFlags = (protocol == 5) ? CAN_ID_BOTH : 0;
    int hsFallbackFlags0 = 0;
    resetMainThreadKeepaliveFailures();
    long status = pPassThruConnect(deviceId, protocol, connectFlags, baudrate, &channelId);
    if (status != 0) {
        // Fallback for third-party J2534 drivers rejecting CAN_ID_BOTH (ERR_NOT_SUPPORTED=0x01 / ERR_INVALID_FLAGS=0x06)
        if (protocol == 5 && ((unsigned long)status == ERR_NOT_SUPPORTED || (unsigned long)status == ERR_INVALID_FLAGS)) {
            connectFlags = 0;
            hsFallbackFlags0 = 1;
            status = pPassThruConnect(deviceId, 5, 0, baudrate, &channelId);
        }
        // If we get ERR_DEVICE_NOT_CONNECTED (0x08) the driver is still in a transient
        // state after a bus switch. Wait 500ms more and retry once before giving up.
        if ((unsigned long)status == ERR_DEVICE_NOT_CONNECTED) {
            Sleep(500);
            status = pPassThruConnect(deviceId, protocol, connectFlags, baudrate, &channelId);
        }
        if (status != 0) {
            resetRawCanState();
            activeProtocol = 0;
            activeBaud = 0;
            currentFilterRspId = 0;
            return -((int)status);
        }
    }
    
    isConnectedToChannel = 1;
    isPassiveChannelOnly = 0;
    managedIsoTpKeepalive = 0;
    lastKeepaliveSentTick = 0;
    keepaliveSuppressUntilTick = 0;
    activeProtocol = protocol;
    activeBaud = baudrate;
    currentFilterRspId = 0;
    
    // SW_CAN_PS (LS-CAN): map to physical Pin 1 via J1962_PINS = 0x0100 strictly (must precede any other SET_CONFIG)
    if (isSwCanProtocol(protocol)) {
        SCONFIG configItem;
        configItem.Parameter = J1962_PINS;
        configItem.Value = 0x0100; // Primary Pin 1 (Saab/GM SW-CAN), Secondary None
        
        SCONFIG_LIST configList;
        configList.NumOfParams = 1;
        configList.ConfigPtr = &configItem;
        
        status = pPassThruIoctl(channelId, SET_CONFIG, &configList, NULL);
        if (status != 0) {
            unsigned long uPinErr = (unsigned long)status;
            int pinUnsupported = (uPinErr == ERR_NOT_SUPPORTED || uPinErr == ERR_INVALID_IOCTL_ID);
            if (!pinUnsupported) {
                ws_log(client_sock, "error", "SET_CONFIG J1962_PINS Pin 1 (0x0100) rejected (0x%08lX) on protocol 0x%lX", status, protocol);
                pPassThruDisconnect(channelId);
                isConnectedToChannel = 0;
                channelId = 0;
                activeProtocol = 0;
                activeBaud = 0;
                currentFilterRspId = 0;
                resetRawCanState();
                return -((int)status);
            }
            // On 0x8008 with ERR_NOT_SUPPORTED / ERR_INVALID_IOCTL_ID (fixed Pin 1 hardware routing), log warning and continue
            ws_log(client_sock, "warning", "SET_CONFIG J1962_PINS unsupported (0x%08lX), using hardware default routing", status);
        }
        {
            SCONFIG lbCfg;
            lbCfg.Parameter = LOOPBACK;
            lbCfg.Value = 0;
            SCONFIG_LIST lbList;
            lbList.NumOfParams = 1;
            lbList.ConfigPtr = &lbCfg;
            pPassThruIoctl(channelId, SET_CONFIG, &lbList, NULL);
        }
        pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
    } else if (protocol == 5) {
        if (hsFallbackFlags0) {
            SCONFIG hsCfg[2];
            hsCfg[0].Parameter = BIT_SAMPLE_POINT;
            hsCfg[0].Value = 80;
            hsCfg[1].Parameter = SYNC_JUMP_WIDTH;
            hsCfg[1].Value = 15;
            SCONFIG_LIST hsCfgList;
            hsCfgList.NumOfParams = 2;
            hsCfgList.ConfigPtr = hsCfg;
            pPassThruIoctl(channelId, SET_CONFIG, &hsCfgList, NULL);
        }
        {
            SCONFIG lbCfg;
            lbCfg.Parameter = LOOPBACK;
            lbCfg.Value = 0;
            SCONFIG_LIST lbList;
            lbList.NumOfParams = 1;
            lbList.ConfigPtr = &lbCfg;
            pPassThruIoctl(channelId, SET_CONFIG, &lbList, NULL);
        }
        pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
    } else {
        pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
    }
    
    return 1; // new channel opened — caller must run wakeup if LS-CAN
}

void sendFunctionalTesterPresent(SOCKET client_sock, int settleMs, int allowClearTx) {
    if (!isConnectedToChannel || !channelId || !pPassThruWriteMsgs || !isCanProtocol(activeProtocol) || isPassiveChannelOnly) {
        return;
    }
    if (settleMs == 0 && s_consecutiveKeepaliveFailures >= 3) {
        return;
    }
    PASSTHRU_MSG tpMsg;
    memset(&tpMsg, 0, sizeof(tpMsg));
    tpMsg.ProtocolID = activeProtocol;
    tpMsg.TxFlags = 0;
    tpMsg.DataSize = 12;
    tpMsg.ExtraDataIndex = 12;
    tpMsg.Data[0] = 0x00;
    tpMsg.Data[1] = 0x00;
    tpMsg.Data[2] = 0x01;
    tpMsg.Data[3] = 0x01; // CAN ID: 0x101
    tpMsg.Data[4] = 0xFE; // Functional address (all subnets)
    tpMsg.Data[5] = 0x01; // PCI: 1 byte
    tpMsg.Data[6] = 0x3E; // TesterPresent
    unsigned long numMsgs = 1;
    long status = pPassThruWriteMsgs(channelId, &tpMsg, &numMsgs, 250);
    lastKeepaliveSentTick = GetTickCount();
    if (status == 0 && numMsgs == 1) {
        s_consecutiveKeepaliveFailures = 0;
    } else {
        if (allowClearTx) {
            clearTxBufferBestEffort();
        }
        s_consecutiveKeepaliveFailures++;
        if (client_sock != INVALID_SOCKET) {
            ws_log(client_sock, "warning", "Functional TesterPresent failed: 0x%08lX", status);
        }
    }
    if (settleMs > 0) {
        Sleep((DWORD)settleMs);
    }
}

void sendHsCanTesterPresent(void) {
    if (activeProtocol == 5) {
        sendFunctionalTesterPresent(INVALID_SOCKET, 40, 1);
    }
}

/**
 * reconnectDevice — Recovery helper for ERR_DEVICE_NOT_CONNECTED (0x08)
 *
 * Some VCI drivers (e.g. Scanmatik SM2) put the device into sleep mode after ~30s of inactivity.
 * In this state, PassThruConnect fails with 0x08 even though the DLL is loaded.
 * This function performs PassThruClose + PassThruOpen without unloading the DLL.
 *
 * Returns 0 on success, negative error code otherwise.
 * If -8 is returned, a physical USB replug is required.
 */
int reconnectDevice(SOCKET client_sock) {
    ws_log(client_sock, "info", "ERR_DEVICE_NOT_CONNECTED: attempting device reopen (PassThruClose + PassThruOpen)...");
    
    // Close channel if open
    if (isConnectedToChannel) {
        stopPeriodicKeepalive();
        resetKwpSessionState();
        resetRawCanState();
        isPassiveChannelOnly = 0;
        managedIsoTpKeepalive = 0;
        lastKeepaliveSentTick = 0;
        keepaliveSuppressUntilTick = 0;
        if (pPassThruDisconnect && channelId) {
            pPassThruDisconnect(channelId);
        }
        isConnectedToChannel = 0;
        channelId = 0;
        periodicMsgId = 0;
        currentFilterRspId = 0;
        activeProtocol = 0;
        activeBaud = 0;
    }
    
    // Close device (without unloading DLL)
    if (pPassThruClose && deviceId) {
        pPassThruClose(deviceId);
    }
    isConnectedToVci = 0;
    deviceId = 0;
    resetMainThreadKeepaliveFailures();
    
    if (!hDll || !pPassThruOpen) {
        ws_log(client_sock, "error", "Cannot reopen: VCI DLL not loaded or PassThruOpen is NULL.");
        return -1;
    }
    
    // Reopen device using the already loaded DLL.
    // USB/RNDIS re-enumeration after watchdog or car switch recovers in 2-8s (15 x 500ms).
    // Poll abort during sleep slices and tolerate GM MDI slow-open up to 3500ms.
    for (int attempt = 1; attempt <= 15; attempt++) {
        for (int s = 0; s < 5; s++) {
            if (client_sock != INVALID_SOCKET && checkWebSocketAbort(client_sock)) {
                ws_log(client_sock, "info", "Device reopen aborted by client.");
                return -2;
            }
            Sleep(100);
        }
        DWORD openStart = GetTickCount();
        long status = pPassThruOpen(NULL, &deviceId);
        DWORD openElapsed = GetTickCount() - openStart;
        if (status == 0) {
            isConnectedToVci = 1;
            s_vbattUnsupportedLogged = 0;
            s_vbattUseChannelFallback = 0;
            ws_log(client_sock, "info", "Device reopened successfully (attempt %d).", attempt);
            return 0;
        }
        deviceId = 0;
        if (!isHwDisconnectError(status)) {
            ws_log(client_sock, "error", "Device reopen unexpected error (0x%08lX). Aborting.", status);
            return -((int)status);
        }
        if (openElapsed >= 3500UL) {
            ws_log(client_sock, "warning", "Device reopen aborted after interactive cancel or long open timeout (%lu ms).", (unsigned long)openElapsed);
            return -8;
        }
    }
    
    ws_log(client_sock, "error", "Device reopen failed after 15 attempts. USB replug may be required.");
    return -8;
}

int registerPassFilter(unsigned long protocol, unsigned long mask, unsigned long pattern, unsigned long *filterId) {
    if (!isConnectedToChannel || !channelId || !pPassThruStartMsgFilter) {
        return -1;
    }
    
    PASSTHRU_MSG maskMsg;
    PASSTHRU_MSG patternMsg;
    
    memset(&maskMsg, 0, sizeof(maskMsg));
    maskMsg.ProtocolID = protocol;
    maskMsg.TxFlags = 0;
    maskMsg.DataSize = 4;
    maskMsg.ExtraDataIndex = 4;
    maskMsg.Data[0] = (mask >> 24) & 0xFF;
    maskMsg.Data[1] = (mask >> 16) & 0xFF;
    maskMsg.Data[2] = (mask >> 8) & 0xFF;
    maskMsg.Data[3] = mask & 0xFF;
    
    memset(&patternMsg, 0, sizeof(patternMsg));
    patternMsg.ProtocolID = protocol;
    patternMsg.TxFlags = 0;
    patternMsg.DataSize = 4;
    patternMsg.ExtraDataIndex = 4;
    patternMsg.Data[0] = (pattern >> 24) & 0xFF;
    patternMsg.Data[1] = (pattern >> 16) & 0xFF;
    patternMsg.Data[2] = (pattern >> 8) & 0xFF;
    patternMsg.Data[3] = pattern & 0xFF;
    
    long status = pPassThruStartMsgFilter(channelId, PASS_FILTER, &maskMsg, &patternMsg, NULL, filterId);
    if (status != 0) {
        return -((int)status);
    }
    return 0;
}

void drainRxQueue() {
    if (!isConnectedToChannel || !channelId || !pPassThruReadMsgs) {
        return;
    }
    PASSTHRU_MSG rxBatch[8];
    for (int loops = 0; loops < 64; loops++) {
        unsigned long numMsgs = 8;
        long status = pPassThruReadMsgs(channelId, rxBatch, &numMsgs, 0);
        if (!isReadableRxStatus(status) || numMsgs == 0) {
            break;
        }
    }
}

void startPeriodicKeepalive(SOCKET client_sock) {
    if (!keepaliveEnabled || isPassiveChannelOnly || managedIsoTpKeepalive) {
        return;
    }
    if (!isConnectedToChannel || !channelId || !pPassThruStartPeriodicMsg || !isCanProtocol(activeProtocol)) {
        return;
    }

    // Idempotent: keep the already-running periodic 0x101 FE 01 3E timer intact on the current
    // channel instead of tearing it down & restarting it (avoids 50ms stall + phase glitch on 3B 60/67).
    if (periodicMsgId != 0) {
        return;
    }

    PASSTHRU_MSG keepMsg;
    memset(&keepMsg, 0, sizeof(keepMsg));
    keepMsg.ProtocolID = activeProtocol;
    keepMsg.TxFlags = 0;
    keepMsg.DataSize = 12;
    keepMsg.ExtraDataIndex = 12;
    keepMsg.Data[0] = 0x00;
    keepMsg.Data[1] = 0x00;
    keepMsg.Data[2] = 0x01;
    keepMsg.Data[3] = 0x01; // CAN ID: 0x101
    keepMsg.Data[4] = 0xFE;
    keepMsg.Data[5] = 0x01;
    keepMsg.Data[6] = 0x3E;

    long status = pPassThruStartPeriodicMsg(channelId, &keepMsg, &periodicMsgId, 2000);
    if (status == 0) {
        resetMainThreadKeepaliveFailures();
        keepaliveSuppressUntilTick = 0;
        lastKeepaliveSentTick = GetTickCount();
        printf("[J2534] Hardware periodic keepalive started (ID=0x101, Period=2000ms, MsgID=%lu)\n", periodicMsgId);
        ws_log(client_sock, "info", "Hardware periodic keepalive started (ID=0x101, MsgID=%lu)", periodicMsgId);
    } else {
        printf("[J2534] Failed to start hardware periodic keepalive: 0x%08lX\n", status);
        ws_log(client_sock, "warning", "Failed to start hardware periodic keepalive: 0x%08lX", status);
        periodicMsgId = 0;
    }
}

void stopPeriodicKeepalive() {
    if (periodicMsgId != 0 && isConnectedToChannel && channelId && pPassThruStopPeriodicMsg) {
        long status = pPassThruStopPeriodicMsg(channelId, periodicMsgId);
        printf("[J2534] Hardware periodic keepalive stopped (MsgID=%lu, Status=0x%08lX)\n", periodicMsgId, status);
        periodicMsgId = 0;
    } else {
        periodicMsgId = 0;
    }
}

void cleanupPeriodicKeepalive() {
    stopPeriodicKeepalive();
}

