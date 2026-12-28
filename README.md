# J2534 WebSocket Agent (`j2534-websocket-agent`)

A lightweight, zero-dependency C native background bridge connecting modern Web Applications to **SAE J2534 PassThru diagnostic interfaces** via WebSocket (RFC 6455).

Originally developed for the **[Saabiste](https://saabiste.net)** web diagnostic platform (providing browser-based SPS flashing, ECU pairing, DTC reading, and real-time live diagnostics across GMLAN and K-Line Saab platforms), this agent acts as a generic, unopinionated communication bridge. It enables web applications running in any standard browser to interact directly with hardware PassThru interfaces (Scanmatik SM2, VXDiag, Chipsoft, Tactrix OpenPort, GM MDI, etc.) without requiring browser extensions.

---

## Why Open-Source & Self-Compiled?

Diagnostic software interfacing with vehicle CAN networks and hardware drivers requires execution permissions. Code-signing certificates for Windows executables are expensive. 

Rather than distributing pre-compiled unsigned binary executables that trigger antivirus warnings (SmartScreen / EDR alerts), this repository is published fully open-source. Users and developers can:
1. **Audit the Code**: Verify that the agent contains no telemetry, backdoors, or malicious logic.
2. **Build from Source**: Compile the binary locally using standard MinGW tools in a clean, reproducible manner.

---

## Technical Highlights

- **Pure C Implementation**: Written in C (C99) with zero external library dependencies. Built on native Windows APIs (`winsock2`, `windows.h`, `mmsystem.h`).
- **Embedded WebSocket Server (RFC 6455) & Local Security Guards**:
  - Single-instance lock (`Local\SaabisteJ2534Agent` mutex), loopback-only binding (`127.0.0.1:9005`) with `SO_EXCLUSIVEADDRUSE`, and `SO_RCVTIMEO = 2000 ms` handshake timeout.
  - Strict `Host` (`127.0.0.1:9005` / `localhost:9005`) and `Origin` allowlist (`https://saabiste.net`, `https://www.saabiste.net`, `https://test.saabiste.net`, `http://localhost[:port]`, `http://127.0.0.1[:port]`, returning `403 Forbidden` otherwise), `400 Bad Request` when `Sec-WebSocket-Key` is missing, RFC 6455 `PING -> PONG` support, and non-blocking `HTTP/1.1 409 Conflict` rejection for concurrent browser tabs.
  - Bounded JSON string escaping, full-frame TCP `send_exact()` loop and explicit rejection (`-3`) of oversized incoming WebSocket frames, current-directory DLL planting mitigation (`SetDllDirectoryA("")` + `LoadLibraryExW(..., LOAD_WITH_ALTERED_SEARCH_PATH)` with `/` normalization and `LoadLibraryW` fallback), and strict registry DLL path allowlisting in `SELECT_VCI` (`REG_SZ`/`REG_EXPAND_SZ`, rejects empty paths, UNC `\\`/`//`, `..`, and any path not discovered under `PassThruSupport.04.04`).
- **Dynamic J2534 VCI Enumeration & SAE J2534-1/2 Compliance**: Scans `SOFTWARE\PassThruSupport.04.04` and `SOFTWARE\Wow6432Node\PassThruSupport.04.04` with zero hardcoded vendor/DLL names, clears all function pointers before/after `FreeLibrary` (safe recovery on unplugged VCI open failure), resolves optional `PassThruReadVersion` (256-byte NUL-terminated buffers), disables `LOOPBACK` (`0`) on CAN/SW-CAN channels, queries `READ_VBATT` on `deviceId` (with 1-shot `channelId` fallback on `0x02`, suspended during active multi-frame flash bursts), purges `CLEAR_TX_BUFFER` on every TX error (`0x09`/`0x11`), and filters non-data `RxStatus` flags (`TX_MSG_TYPE | START_OF_MESSAGE | RX_BREAK | TX_INDICATION`).
- **Protocol & Bus Support**:
  - **HS-CAN (High Speed CAN)**: 11-bit CAN at 500 kbps (`CAN` `0x05`, `CAN_ID_BOTH` with `0x01`/`0x06` fallback) using exact hardware 11-bit `PASS_FILTER`s (`0x7FF/rspId` + paired UUDT/USDT ID in `QUERY_ECU`/`READ_DTC`, `0x7E0/0x640` + `0x7F8/0x7E8` in `SCAN_ALL`, and 5 GMW3110 diagnostic ranges in `OPEN_CHANNEL`/`SEND_FRAME` raw streaming; wildcard `PASS_ALL` is strictly reserved for `PASSIVE` bus probing).
  - **LS-CAN (Single-Wire CAN)**: Single-Wire GM CAN at 33.3 kbps (`SW_CAN_PS` `0x8008`, strict Pin 1) with fail-closed J1962 Pin 1 routing (`0x0100`), `250 ms` HV wakeup (`SW_CAN_HV_TX` `0x400`), and fast `wakeUpLinks` short-circuit on empty `lsEcus` or dead Pin 1 transceiver (`SCAN_ALL`, `QUERY_ECU`, `READ_DTC`).
  - **Multi-Protocol K-Line (`commands/kwp.c`)**: Isolated Pin 7 & Pin 8 support (`ISO14230`/`ISO14230_PS` **KWP2000** `10 400` bps, **KW82** `8 192`/`9 600` bps with `SUM16_BE`, **SAAB_T5** `4 853`/`9 600`/`10 400` bps `W4=50 ms`, **ISO9141** `10 400` bps with `P4_MIN=32`, and **KW71** `9 600` bps byte-echo), strict command whitelists, `0x12`/`0x09`-resilient RX loops filtering `RX_BREAK`/`TX_INDICATION`, graceful K-Line session teardown, and passive `PROBE_VCI_CAPS` probing (`skipSwCan` + `J1962_PINS=0x0100` validation).
- **Automated GMLAN & ISO-TP Mechanics**:
  - ISO-TP (ISO 15765-2) Single Frame, First Frame, Flow Control (`0x30`/`0x31`/`0x32`), and Consecutive Frame handling with QPC-compensated `STmin` pacing (`>= 2.0 ms` HS-CAN floor protecting 3-frame HCS12 FIFOs, `>= 4.0 ms` SW-CAN, `127 ms` ISO reserved fallback, `stMinOverride` supported), strict RX sequence/length/overflow checks, and `CLEAR_RX_BUFFER`-first / batched `drainRxQueue()` flushing.
  - Non-intrusive LS-CAN wakeup & `PASSIVE` bus monitoring modes (`QUERY_ECU` `PASSIVE`, `PROBE_VCI_CAPS`).
  - Automatic detection of functional broadcast frames (`0xFE` target address prefix) and Type-C bootloader probing.
- **Session Resilience & Recovery**:
  - State preservation: keeps active J2534 channels open across consecutive diagnostic queries to preserve unlocked ECU security access states.
  - Vendor-agnostic recovery on driver sleep/timeout (`ERR_DEVICE_NOT_CONNECTED` `0x08` escalation via `PassThruClose` + retry `PassThruOpen` sequence, aborting immediately if `PassThruOpen` blocked `>= 3500 ms` on an interactive VCI selector cancel or hardware timeout).
  - Hardware (`PassThruStartPeriodicMsg`) and main-thread keepalive handling (`250 ms` timeout, auto-paused after 3 consecutive TX failures to prevent dead-bus spam), dynamically toggleable (`SET_KEEPALIVE`) and interruptible via `ABORT` (`checkWebSocketAbort` during long operations + TX/RX purge in main loop).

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
                 Windows API (LoadLibraryW)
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

The script extracts `AGENT_VERSION` from `common.h` (`1.0.2`), substitutes `__VERSION_TUPLE__` and `__VERSION_STR__` into a temporary copy of `agent.rc`, compiles the Windows resource object, and links all C files into `dist/agent_j2534_v1.0.2.exe` with `-O2 -s`.

---

### Building on Windows

Using MSYS2 / MinGW-w64 (note: replace `__VERSION_TUPLE__` / `__VERSION_STR__` in `agent.rc` first, or run `./build.sh` under MSYS2 bash):

```cmd
mkdir dist
i686-w64-mingw32-windres agent_compiled.rc -O coff -o agent.res
i686-w64-mingw32-gcc -O2 -s -o dist/agent_j2534_v1.0.2.exe main.c vci.c websocket.c helpers.c commands/dtc.c commands/scan.c commands/query.c commands/raw_can.c commands/kwp.c agent.res -lws2_32 -lwinmm
```

---

## Usage

1. Launch `agent_j2534_v1.0.2.exe` (located in the `dist/` directory) on the Windows PC connected to the J2534 interface:
   ```cmd
   dist\agent_j2534_v1.0.2.exe
   ```
2. The agent starts an HTTP/WebSocket listener on `ws://127.0.0.1:9005`.
3. Open your web application. The client connects via WebSocket and can issue commands.

---

## WebSocket Protocol Specification

Communication uses JSON strings over WebSocket (`16` client → agent commands, `19` server → client message types: `PONG`, `SELECT_VCI_OK`, `STATE`, `LOG`, `ERROR`, `QUERY_RESULT`, `SCAN_PROGRESS`, `ECU_FOUND`, `SCAN_COMPLETE`, `DTC_RESULT`, `CLOSE_SESSION_RESULT`, `CHANNEL_OPENED`, `RAW_CHANNEL_CLOSED`, `CAN_FRAME`, `KWP_INIT_OK`, `KWP_RESULT`, `KWP_STOP_OK`, `VCI_CAPS_9600`, `VBATT_RESULT`).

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
  "version": "1.0.2",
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
*Note: `reqId` and `rspId` are integer decimal representations of CAN IDs (e.g. `581` = `0x245`, `1605` = `0x645`). `bus` can be `"hs-can"` (500k) or `"ls-can"` (33.3k Pin 1). `data` may also be `"PASSIVE"` for passive channel open/listening, and `"stMinOverride"` (`0..127` ms) overrides ISO-TP consecutive-frame pacing.*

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
*Note: On Single Frame L2 CAN write timeout (`ERR_TIMEOUT` `0x09`, e.g. unpowered bus or missing physical Pin 1 transceiver), `QUERY_RESULT` returns `"lines": []` with optional `"txTimeout": true`.*

---

### 4. Scan Network (`SCAN_ALL`)
Triggers an automated functional broadcast scan across HS-CAN and LS-CAN subnets.

**Client Request:**
```json
{ "type": "SCAN_ALL" }
```

**Server Responses (`SCAN_PROGRESS`, `ECU_FOUND`, `SCAN_COMPLETE`):**
```json
{ "type": "SCAN_PROGRESS", "index": 0, "total": 100, "msg": "Scanning HS-CAN subnets..." }
{ "type": "ECU_FOUND", "reqId": 581, "rspId": 1605, "bus": "hs-can", "payload": "045AB00308" }
{ "type": "SCAN_COMPLETE" }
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
Sends ReturnToNormalMode (`0x20`) functional broadcast (skipped when `"passive": true` or on non-CAN/passive channels), disconnects the active J2534 channel handle, and responds with `CLOSE_SESSION_RESULT` + `STATE IDLE` while **keeping the VCI device open and DLL loaded** (the DLL is only unloaded on WebSocket disconnect or when switching VCI via `SELECT_VCI`).

**Client Request:**
```json
{ "type": "CLOSE_SESSION", "bus": "hs-can", "passive": false }
```

---

### 8. Raw CAN Streaming (`OPEN_CHANNEL`, `SEND_FRAME`, `CLOSE_RAW_CHANNEL`)
Opens a raw CAN channel (`"hs-can"` or `"ls-can"`) for bidirectional low-level frame streaming (e.g. emulator bridges). Server emits `CHANNEL_OPENED`, asynchronous `CAN_FRAME` packets, and `RAW_CHANNEL_CLOSED`.

---

### 9. Multi-Protocol K-Line (`KWP_INIT`, `KWP_QUERY`, `KWP_STOP`, `PROBE_VCI_CAPS`)
Isolated K-Line commands handled by `commands/kwp.c` supporting `KWP`, `KW82`, `T5` (`SAAB_T5`), `ISO9141`, and `KW71` across J1962 Pin 7 and Pin 8, plus passive capability probing (`PROBE_VCI_CAPS`, optional `"skipSwCan": true`). Server responds with `KWP_INIT_OK`, `KWP_RESULT`, `KWP_STOP_OK`, or `VCI_CAPS_9600`.

---

### 10. Read Battery Voltage (`READ_VBATT`)
Queries J2534 `READ_VBATT` IOCTL (`0x03`) on `deviceId` (with automatic `channelId` fallback) and replies with `{"type":"VBATT_RESULT","status":"ok","millivolts":12450,"volts":12.450}` (or `status: "error"`).

---

### 11. Abort Active Operation (`ABORT`)
Clears `managedIsoTpKeepalive`, flushes TX/RX buffers in the main loop, and interrupts long-running ISO-TP/scan/K-Line operations via `checkWebSocketAbort`.

---

## Directory Structure

```text
agent/
├── dist/              # Output directory for compiled binary targets
│   └── agent_j2534_v1.0.2.exe
├── .gitignore         # Excludes dist/, binaries, and intermediate build files
├── LICENSE            # MIT License
├── README.md          # Project overview, build guide, and WebSocket protocol spec
├── agent.rc           # Windows version resource template & embedded application icon
├── build.sh           # Shell compilation script (MinGW32)
├── common.h           # Central definitions, structs, and function prototypes
├── helpers.c          # SHA-1, Base64, hex parsing, and bounded JSON string escaping
├── main.c             # Winsock entry point, single-instance mutex & main WS dispatch loop
├── vci.c              # Registry enumeration, DLL allowlist & J2534 PassThru wrapper
├── websocket.c        # RFC 6455 WebSocket handshake, Host/Origin guards, framing & logging
├── commands/
│   ├── dtc.c          # GMLAN DTC reading implementation
│   ├── kwp.c          # Multi-protocol K-Line (KWP/KW82/T5/ISO9141/KW71) & PROBE_VCI_CAPS
│   ├── query.c        # ECU query execution, CLOSE_SESSION & ISO-TP multi-frame handler
│   ├── raw_can.c      # Raw bidirectional CAN streaming (OPEN_CHANNEL / SEND_FRAME)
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
