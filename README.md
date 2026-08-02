# J2534 WebSocket Agent (`j2534-websocket-agent`)

A lightweight, zero-dependency C native background bridge connecting modern Web Applications to **SAE J2534 PassThru diagnostic interfaces** via WebSocket (RFC 6455).

Originally developed for the **[Saabiste](https://saabiste.net)** web diagnostic platform (providing browser-based SPS flashing, ECU pairing, DTC reading, and real-time live diagnostics for Saab 9-3 NG / 9440 vehicles), this agent acts as a generic, unopinionated communication bridge. It enables web applications running in any standard browser to interact directly with hardware PassThru interfaces (Scanmatik SM2, VXDiag, Chipsoft, Tactrix OpenPort, etc.) without requiring browser extensions.

---

## Why Open-Source & Self-Compiled?

Diagnostic software interfacing with vehicle CAN networks and hardware drivers requires execution permissions. Code-signing certificates for Windows executables are expensive. 

Rather than distributing pre-compiled unsigned binary executables that trigger antivirus warnings (SmartScreen / EDR alerts), this repository is published fully open-source. Users and developers can:
1. **Audit the Code**: Verify that the agent contains no telemetry, backdoors, or malicious logic.
2. **Build from Source**: Compile the binary locally using standard MinGW tools in a clean, reproducible manner.

---

## Technical Highlights

- **Pure C Implementation**: Written in C (C99) with zero external library dependencies. Built on native Windows APIs (`winsock2`, `windows.h`).
- **Embedded WebSocket Server (RFC 6455)**: Custom lightweight HTTP handshake, SHA-1 hashing, Base64 encoding, and masked frame decoding written from scratch.
- **Dynamic J2534 VCI Enumeration**: Scans the Windows Registry (`SOFTWARE\PassThruSupport.04.04` and `Wow6432Node`) on launch to discover all installed J2534 PassThru DLLs and exposes them to the browser client.
- **Protocol & Bus Support**:
  - **HS-CAN (High Speed CAN)**: Standard 11-bit / 29-bit CAN at 500 kbps (Protocol ID `0x05`).
  - **LS-CAN (Single-Wire CAN)**: Single Wire GM CAN at 33.3 kbps (Protocol ID `0x8008` `SW_CAN_PS`) with auto-routing to J1962 Pin 1.
- **Automated GMLAN & ISO-TP Mechanics**:
  - ISO-TP (ISO 15765-2) Single Frame, First Frame, Flow Control, and Consecutive Frame handling with microsecond-precise `STmin` delays via `QueryPerformanceCounter`.
  - LS-CAN high-voltage pulse wakeup & `wakeUpLinks` sequencing.
  - Automatic detection of functional broadcast frames (`0xFE` target address prefix).
- **Session Resilience & Recovery**:
  - State preservation: keeps active J2534 channels open across consecutive diagnostic queries to preserve unlocked ECU security access states.
  - Automatic recovery on driver sleep/timeout (`ERR_DEVICE_NOT_CONNECTED` `0x08` escalation via `PassThruClose` + retry `PassThruOpen` sequence).
  - Hardware (`PassThruStartPeriodicMsg`) and software main-thread keepalive handling, dynamically toggleable (`SET_KEEPALIVE`) to prevent bus collisions during active flash operations.

---

## Architecture Overview

```text
+-------------------------------------------------------+
|              Web Application (Browser)                |
|           (e.g., saabiste.net web client)             |
+-------------------------------------------------------+
                           |
                     WebSocket (ws://127.0.0.1:9005)
                           |
+-------------------------------------------------------+
|             j2534-websocket-agent.exe                 |
|  - RFC 6455 WS Server        - J2534 Registry Scanner |
|  - ISO-TP / GMLAN Engine      - Dynamic DLL Loader    |
+-------------------------------------------------------+
                           |
                 Windows API (LoadLibraryA)
                           |
+-------------------------------------------------------+
|         Vendor PassThru DLL (e.g. smj2534.dll)        |
+-------------------------------------------------------+
                           |
                      USB / Serial
                           |
+-------------------------------------------------------+
|        J2534 VCI Hardware (Scanmatik, VXDiag...)      |
+-------------------------------------------------------+
                           |
                        OBD-II
                           |
+-------------------------------------------------------+
|                   Vehicle CAN Bus                     |
+-------------------------------------------------------+
```

---

## Prerequisites & Building from Source

### Dependencies

- **Windows**: Windows 7 / 8 / 10 / 11 (32-bit or 64-bit).
- **MinGW-w64 Compiler**: 32-bit GCC target (`i686-w64-mingw32-gcc`) and resource compiler (`windres`).
- **ImageMagick** *(optional, only if modifying `logo.ico`)*.

---

### Building on Linux (Cross-Compilation — Recommended)

Install MinGW-w64 cross-compiler on Debian/Ubuntu:

```bash
sudo apt update
sudo apt install mingw-w64
```

Build the binary using the provided compilation script:

```bash
chmod +x build.sh
./build.sh
```

The script extracts `AGENT_VERSION` from `common.h`, substitutes binary version metadata into `agent.rc`, compiles the Windows resource object, and links all C files into `dist/agent_j2534_v<VERSION>.exe`.

---

### Building on Windows

Using MinGW / MSYS2 command prompt:

```cmd
mkdir dist
windres agent.rc -O coff -o agent.res
i686-w64-mingw32-gcc -o dist/agent_j2534_v0.002.exe main.c vci.c websocket.c helpers.c commands/dtc.c commands/scan.c commands/query.c agent.res -lws2_32 -lwinmm
```

---

## Usage

1. Launch `agent_j2534_v0.002.exe` (located in the `dist/` directory) on the Windows PC connected to the J2534 interface:
   ```cmd
   dist\agent_j2534_v0.002.exe
   ```
2. The agent starts an HTTP/WebSocket listener on `ws://127.0.0.1:9005`.
3. Open your web application. The client connects via WebSocket and can issue commands.

---

## WebSocket Protocol Specification

Communication uses JSON strings over WebSocket.

### 1. Client `PING` / Handshake
**Client Request:**
```json
{ "type": "PING" }
```
**Server Response (`PONG`):**
Returns agent version and the list of detected J2534 VCI DLLs installed on the system.
```json
{
  "type": "PONG",
  "version": "0.002",
  "vcis": [
    { "name": "Scanmatik - SM2", "dllPath": "C:\\Program Files (x86)\\Scanmatik\\smj2534.dll" },
    { "name": "VXDiag J2534", "dllPath": "C:\\Program Files (x86)\\VXDiag\\Passthru\\Apps\\passthru.dll" }
  ]
}
```

---

### 2. Select VCI Interface
**Client Request:**
```json
{
  "type": "SELECT_VCI",
  "dllPath": "C:\\Program Files (x86)\\Scanmatik\\smj2534.dll"
}
```

---

### 3. Query ECU (Send Diagnostic Payload)
**Client Request:**
```json
{
  "type": "QUERY_ECU",
  "reqId": 581,
  "rspId": 1605,
  "bus": "hs-can",
  "data": "1A90",
  "timeout": 1500,
  "broadcast": false
}
```
*Note: `reqId` and `rspId` are integer decimal representations of CAN IDs (e.g. `581` = `0x245`, `1605` = `0x645`). `bus` can be `"hs-can"` (500k) or `"ls-can"` (33.3k Pin 1).*

**Server Response (`QUERY_RESULT`):**
```json
{
  "type": "QUERY_RESULT",
  "status": "ok",
  "lines": [
    "645 04 5A 90 59 53 33 46"
  ]
}
```

---

### 4. Scan Network (`SCAN_ALL`)
Triggers an automated functional broadcast scan across HS-CAN and LS-CAN subnets.

**Client Request:**
```json
{ "type": "SCAN_ALL" }
```

**Server Responses (`ECU_FOUND` & `SCAN_PROGRESS`):**
```json
{ "type": "SCAN_PROGRESS", "index": 0, "total": 100, "msg": "Scanning HS-CAN subnets..." }
{ "type": "ECU_FOUND", "reqId": 581, "rspId": 1605, "bus": "hs-can", "payload": "045AB00308" }
```

---

### 5. Read Diagnostic Trouble Codes (`READ_DTC`)
**Client Request:**
```json
{
  "type": "READ_DTC",
  "reqId": 2016,
  "rspId": 2024,
  "bus": "hs-can",
  "baudRate": 500000
}
```

**Server Response (`DTC_RESULT`):**
```json
{
  "type": "DTC_RESULT",
  "dtcs": [
    "7E8 06 59 02 P0300 21"
  ]
}
```

---

### 6. Keepalive Control (`SET_KEEPALIVE`)
Enables or disables automatic GMLAN Tester Present keepalive frames.

**Client Request:**
```json
{ "type": "SET_KEEPALIVE", "enabled": false }
```

---

### 7. Close Session (`CLOSE_SESSION`)
Sends ReturnToNormalMode (`0x20`) functional broadcast, closes channel handles, and unloads VCI DLL.

**Client Request:**
```json
{ "type": "CLOSE_SESSION", "bus": "hs-can" }
```

---

## Directory Structure

```text
agent/
├── dist/              # Output directory for compiled binary targets
│   └── agent_j2534_v0.002.exe
├── agent.rc           # Windows version resource template & embedded application icon
├── build.sh           # Shell compilation script (MinGW32)
├── common.h            # Central definitions, structs, and function prototypes
├── helpers.c          # SHA-1, Base64, hex parsing, and JSON string escaping
├── main.c             # Winsock entry point & main WebSocket dispatch loop
├── vci.c              # Registry enumeration & J2534 PassThru API wrapper logic
├── websocket.c        # RFC 6455 WebSocket handshake, framing, and logging
├── commands/
│   ├── dtc.c          # GMLAN DTC reading implementation
│   ├── query.c        # ECU query execution & ISO-TP multi-frame handler
│   └── scan.c         # GMLAN functional broadcast scanning logic
└── logo.ico           # Multi-resolution application icon (16px to 256px)
```

---

## Credits & Pair-Programming

- Co-developed using AI Pair-Programming (**Antigravity / Google DeepMind AI**).
- Designed for the international Saab community — **[saabiste.net](https://saabiste.net)**.

---

## License

MIT License. Free for open-source use, integration into custom diagnostic suites, and community maintenance.
