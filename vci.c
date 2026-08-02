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

unsigned long deviceId = 0;
unsigned long channelId = 0;
unsigned long periodicMsgId = 0;
volatile int isExecutingQuery = 0;
int isConnectedToVci = 0;
int isConnectedToChannel = 0;
unsigned long activeProtocol = 0;
unsigned long activeBaud = 0;
unsigned long currentFilterRspId = 0;
char selectedDllPath[MAX_PATH] = "";
int keepaliveEnabled = 1;

void scanJ2534Registry() {
    numVciEntries = 0;
    HKEY hKey;
    LONG res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\PassThruSupport.04.04", 0, KEY_READ, &hKey);
    if (res != ERROR_SUCCESS) {
        res = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Wow6432Node\\PassThruSupport.04.04", 0, KEY_READ, &hKey);
    }
    if (res != ERROR_SUCCESS) {
        return;
    }
    
    char subKeyName[256];
    DWORD subKeyNameSize;
    DWORD index = 0;
    
    while (1) {
        subKeyNameSize = sizeof(subKeyName);
        res = RegEnumKeyExA(hKey, index, subKeyName, &subKeyNameSize, NULL, NULL, NULL, NULL);
        if (res != ERROR_SUCCESS) {
            break;
        }
        index++;
        
        HKEY hSubKey;
        if (RegOpenKeyExA(hKey, subKeyName, 0, KEY_READ, &hSubKey) == ERROR_SUCCESS) {
            char name[128] = "";
            char dllPath[MAX_PATH] = "";
            DWORD nameSize = sizeof(name);
            DWORD dllPathSize = sizeof(dllPath);
            
            if (RegQueryValueExA(hSubKey, "Name", NULL, NULL, (LPBYTE)name, &nameSize) == ERROR_SUCCESS &&
                RegQueryValueExA(hSubKey, "FunctionLibrary", NULL, NULL, (LPBYTE)dllPath, &dllPathSize) == ERROR_SUCCESS) {
                
                if (numVciEntries < 32) {
                    snprintf(vciEntries[numVciEntries].name, sizeof(vciEntries[0].name), "%s", name);
                    snprintf(vciEntries[numVciEntries].dllPath, sizeof(vciEntries[0].dllPath), "%s", dllPath);
                    numVciEntries++;
                }
            }
            RegCloseKey(hSubKey);
        }
    }
    RegCloseKey(hKey);
}

void unloadAndCloseVci() {
    cleanupPeriodicKeepalive(); // Real PassThruStopPeriodicMsg before closing channel
    if (isConnectedToChannel) {
        if (pPassThruDisconnect && channelId) {
            printf("[J2534] PassThruDisconnect: closing channel ID %lu\n", channelId);
            pPassThruDisconnect(channelId);
        }
        isConnectedToChannel = 0;
        channelId = 0;
    }
    if (isConnectedToVci) {
        if (pPassThruClose && deviceId) {
            printf("[J2534] PassThruClose: closing device ID %lu\n", deviceId);
            pPassThruClose(deviceId);
        }
        isConnectedToVci = 0;
        deviceId = 0;
    }
    if (hDll) {
        printf("[J2534] FreeLibrary: unloading DLL %s\n", selectedDllPath);
        FreeLibrary(hDll);
        hDll = NULL;
    }
    pPassThruOpen = NULL;
    pPassThruClose = NULL;
    pPassThruConnect = NULL;
    pPassThruDisconnect = NULL;
    pPassThruReadMsgs = NULL;
    pPassThruWriteMsgs = NULL;
    pPassThruStartMsgFilter = NULL;
    pPassThruIoctl = NULL;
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
    
    printf("[J2534] LoadLibraryA: loading DLL %s\n", selectedDllPath);
    hDll = LoadLibraryA(selectedDllPath);
    if (!hDll) {
        printf("[J2534] LoadLibraryA failed for %s.\n", selectedDllPath);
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
    
    if (!pPassThruOpen || !pPassThruClose || !pPassThruConnect || !pPassThruDisconnect ||
        !pPassThruReadMsgs || !pPassThruWriteMsgs || !pPassThruStartMsgFilter || !pPassThruIoctl ||
        !pPassThruStartPeriodicMsg || !pPassThruStopPeriodicMsg) {
        printf("[J2534] Error: Failed to resolve function pointers in DLL.\n");
        FreeLibrary(hDll);
        hDll = NULL;
        return -2;
    }
    
    printf("[J2534] PassThruOpen: opening device...\n");
    long status = pPassThruOpen(NULL, &deviceId);
    if (status != 0) {
        printf("[J2534] PassThruOpen failed (error: 0x%08lX)\n", status);
        FreeLibrary(hDll);
        hDll = NULL;
        return -((int)status);
    }
    
    printf("[J2534] PassThruOpen succeeded. Device ID: %lu\n", deviceId);
    isConnectedToVci = 1;
    Sleep(100); // Wait 100ms for USB connection to settle
    return 0;
}

int connectToVci(const char *dllPath) {
    // Just save the DLL path without loading/opening it
    strncpy(selectedDllPath, dllPath, sizeof(selectedDllPath) - 1);
    selectedDllPath[sizeof(selectedDllPath) - 1] = '\0';
    
    printf("[J2534] VCI DLL selected: %s (will be loaded on task execution)\n", selectedDllPath);
    return 0;
}

void sendMainThreadKeepalive(SOCKET client_sock) {
    if (isConnectedToChannel && channelId) {
        // 1. Query battery voltage (READ_VBATT IOCTL 0x03) to reset the hardware watchdog.
        // This is safe to run even if a hardware periodic keepalive is active on the CAN bus,
        // because it is a local USB query to the VCI and does not put messages on the CAN bus.
        if (pPassThruIoctl) {
            unsigned long voltage = 0;
            long ioctlStatus = pPassThruIoctl(channelId, READ_VBATT, NULL, &voltage);
            if (ioctlStatus == 0) {
                double v = voltage / 1000.0;
                printf("[J2534] VBATT: %.3f V (watchdog reset)\n", v);
                ws_log(client_sock, "info", "VBATT: %.3f V (watchdog reset)", v);
            } else {
                printf("[J2534] READ_VBATT failed: 0x%08lX\n", ioctlStatus);
                ws_log(client_sock, "warning", "READ_VBATT failed: 0x%08lX", ioctlStatus);
            }
        }

        // If hardware periodic keepalive is active, do NOT send manual CAN keepalives
        // to avoid duplicate messages or collisions on the CAN bus.
        if (periodicMsgId != 0 || !keepaliveEnabled) {
            return;
        }

        // 2. Send GMLAN Tester Present functional keepalive message
        if (pPassThruWriteMsgs) {
            PASSTHRU_MSG keepMsg;
            memset(&keepMsg, 0, sizeof(keepMsg));
            keepMsg.ProtocolID = activeProtocol;
            keepMsg.TxFlags = 0;
            keepMsg.DataSize = 12;
            keepMsg.Data[0] = 0x00;
            keepMsg.Data[1] = 0x00;
            keepMsg.Data[2] = 0x01;
            keepMsg.Data[3] = 0x01; // CAN ID: 0x101
            keepMsg.Data[4] = 0xFE;
            keepMsg.Data[5] = 0x01;
            keepMsg.Data[6] = 0x3E;
            keepMsg.Data[7] = 0x55;
            keepMsg.Data[8] = 0x55;
            keepMsg.Data[9] = 0x55;
            keepMsg.Data[10] = 0x55;
            keepMsg.Data[11] = 0x55;
            
            unsigned long numMsgs = 1;
            long status = pPassThruWriteMsgs(channelId, &keepMsg, &numMsgs, 50);
            if (status == 0) {
                printf("[J2534] Main thread keepalive sent (ID=0x0101)\n");
                ws_log(client_sock, "info", "Main thread keepalive sent (ID=0x0101)");
            } else {
                printf("[J2534] Main thread keepalive send failed: 0x%08lX\n", status);
                ws_log(client_sock, "warning", "Main thread keepalive send failed: 0x%08lX", status);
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
        if (activeProtocol == protocol && activeBaud == baudrate) {
            // Already connected to the requested channel protocol and baudrate.
            // Keep the channel open to preserve diagnostic session states (security access, PIN pairing states, etc.)
            return 0;
        } else {
            // Protocol/baud change — disconnect and give the transceiver time to settle.
            // When switching between CAN (HS) and SW_CAN_PS (LS), the Scanmatik hardware
            // needs longer than 200ms to fully release the physical bus line.
            int protocolChanging = (activeProtocol != protocol);
            stopPeriodicKeepalive();
            pPassThruDisconnect(channelId);
            channelId = 0;
            periodicMsgId = 0;
            isConnectedToChannel = 0;
            if (protocolChanging) {
                // Cross-bus switch (HS <-> LS): give hardware 600ms to fully release the transceiver
                Sleep(600);
            } else {
                Sleep(200);
            }
        }
    }
    

    // First attempt to connect
    long status = pPassThruConnect(deviceId, protocol, 0, baudrate, &channelId);
    if (status != 0) {
        // If we get ERR_DEVICE_NOT_CONNECTED (0x08) the driver is still in a transient
        // state after a bus switch. Wait 500ms more and retry once before giving up.
        if ((unsigned long)status == 8) {
            Sleep(500);
            status = pPassThruConnect(deviceId, protocol, 0, baudrate, &channelId);
        }
        if (status != 0) {
            return -((int)status);
        }
    }
    
    isConnectedToChannel = 1;
    activeProtocol = protocol;
    activeBaud = baudrate;
    currentFilterRspId = 0;
    
    // SW_CAN_PS (LS-CAN): map to physical Pin 1 via J1962_PINS config
    if (protocol >= 0x8000) {
        SCONFIG configItem;
        configItem.Parameter = J1962_PINS;
        configItem.Value = 0x0100; // Primary Pin 1 (Saab/GM SW-CAN), Secondary None
        
        SCONFIG_LIST configList;
        configList.NumOfParams = 1;
        configList.ConfigPtr = &configItem;
        
        status = pPassThruIoctl(channelId, SET_CONFIG, &configList, NULL);
        if (status != 0) {
            // Some drivers (or byte orders) might expect 0x0001
            configItem.Value = 0x0001;
            status = pPassThruIoctl(channelId, SET_CONFIG, &configList, NULL);
            if (status != 0) {
                // If both fail, log a warning and continue (hardware default Pin 1 will be used)
                ws_log(client_sock, "warning", "SET_CONFIG J1962_PINS failed (0x%08lX), using hardware default routing", status);
            }
        }
    }
    
    pPassThruIoctl(channelId, CLEAR_MSG_FILTERS, NULL, NULL);
    
    return 1; // new channel opened — caller must run wakeup if LS-CAN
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
        if (pPassThruDisconnect && channelId) {
            pPassThruDisconnect(channelId);
        }
        isConnectedToChannel = 0;
        channelId = 0;
        periodicMsgId = 0;
    }
    
    // Close device (without unloading DLL)
    if (pPassThruClose && deviceId) {
        pPassThruClose(deviceId);
    }
    isConnectedToVci = 0;
    deviceId = 0;
    
    if (!pPassThruOpen) {
        ws_log(client_sock, "error", "Cannot reopen: PassThruOpen function pointer is NULL.");
        return -1;
    }
    
    // Reopen device using the already loaded DLL.
    // Scanmatik SM2 re-enumerates after watchdog timeout (typically 2-8s).
    // Loop up to 15 attempts x 500ms = max 7.5s total wait.
    for (int attempt = 1; attempt <= 15; attempt++) {
        Sleep(500);
        long status = pPassThruOpen(NULL, &deviceId);
        if (status == 0) {
            isConnectedToVci = 1;
            ws_log(client_sock, "info", "Device reopened successfully (attempt %d).", attempt);
            return 0;
        }
        // If still 0x08, device is not ready yet — retry
        if ((unsigned long)status != 0x08) {
            // Unexpected error code
            ws_log(client_sock, "error", "Device reopen unexpected error (0x%08lX). Aborting.", status);
            return -((int)status);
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
    maskMsg.Data[0] = (mask >> 24) & 0xFF;
    maskMsg.Data[1] = (mask >> 16) & 0xFF;
    maskMsg.Data[2] = (mask >> 8) & 0xFF;
    maskMsg.Data[3] = mask & 0xFF;
    
    memset(&patternMsg, 0, sizeof(patternMsg));
    patternMsg.ProtocolID = protocol;
    patternMsg.TxFlags = 0;
    patternMsg.DataSize = 4;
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
    PASSTHRU_MSG rxMsg;
    unsigned long numMsgs = 1;
    while (pPassThruReadMsgs(channelId, &rxMsg, &numMsgs, 0) == 0 && numMsgs > 0) {
        numMsgs = 1;
    }
}

void startPeriodicKeepalive(SOCKET client_sock) {
    if (!keepaliveEnabled) {
        return;
    }
    if (!isConnectedToChannel || !channelId || !pPassThruStartPeriodicMsg) {
        return;
    }
    
    // Stop existing keepalive if any to avoid duplication
    if (periodicMsgId != 0 && pPassThruStopPeriodicMsg) {
        pPassThruStopPeriodicMsg(channelId, periodicMsgId);
        periodicMsgId = 0;
    }

    PASSTHRU_MSG keepMsg;
    memset(&keepMsg, 0, sizeof(keepMsg));
    keepMsg.ProtocolID = activeProtocol;
    keepMsg.TxFlags = 0;
    keepMsg.DataSize = 12;
    keepMsg.Data[0] = 0x00;
    keepMsg.Data[1] = 0x00;
    keepMsg.Data[2] = 0x01;
    keepMsg.Data[3] = 0x01; // CAN ID: 0x101
    keepMsg.Data[4] = 0xFE;
    keepMsg.Data[5] = 0x01;
    keepMsg.Data[6] = 0x3E;
    keepMsg.Data[7] = 0x55;
    keepMsg.Data[8] = 0x55;
    keepMsg.Data[9] = 0x55;
    keepMsg.Data[10] = 0x55;
    keepMsg.Data[11] = 0x55;

    long status = pPassThruStartPeriodicMsg(channelId, &keepMsg, &periodicMsgId, 1600);
    if (status == 0) {
        printf("[J2534] Hardware periodic keepalive started (ID=0x101, Period=1600ms, MsgID=%lu)\n", periodicMsgId);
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

