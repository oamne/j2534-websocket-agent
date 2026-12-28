#!/bin/bash
# ============================================================
# build.sh — Compilation script for agent_j2534.exe (MinGW 32-bit)
#
# Workflow :
#   1. Extract version string from common.h (AGENT_VERSION)
#   2. Derive MAJOR, MINOR, PATCH, 0 tuple for .rc version info
#   3. Inject version into agent.rc → agent_compiled.rc (tmp)
#   4. Compile agent_compiled.rc → agent.res via windres
#   5. Compile C sources + agent.res → dist/agent_j2534_vX.exe
#   6. Clean up temporary intermediate build files
# ============================================================

set -e

# ── 1. Extract version from common.h ─────────────────────────
# Expected format in common.h: #define AGENT_VERSION "1.x.y"
RAW_VERSION=$(grep '#define AGENT_VERSION' common.h | awk -F '"' '{print $2}')

if [ -z "$RAW_VERSION" ]; then
    echo "Error: AGENT_VERSION not found in common.h"
    exit 1
fi

# Clean "-antigravity" suffix for target binary filename
FILE_VERSION=$(echo "$RAW_VERSION" | sed 's/-antigravity//')

# ── 2. Derive MAJOR / MINOR / PATCH ──────────────────────────
# Supports "MAJOR.MINOR" and "MAJOR.MINOR.PATCH"
VER_MAJOR=$(echo "$FILE_VERSION" | cut -d. -f1 | sed 's/^0*//' )
VER_MINOR=$(echo "$FILE_VERSION" | cut -d. -f2 | sed 's/^0*//' )
VER_PATCH=$(echo "$FILE_VERSION" | cut -d. -f3 | sed 's/^0*//' )
VER_MAJOR=${VER_MAJOR:-0}
VER_MINOR=${VER_MINOR:-0}
VER_PATCH=${VER_PATCH:-0}

VERSION_TUPLE="${VER_MAJOR},${VER_MINOR},${VER_PATCH},0"
VERSION_STR="${VER_MAJOR}.${VER_MINOR}.${VER_PATCH}.0"

# Ensure output directory exists and clean old build artifacts
mkdir -p dist
rm -f dist/*.exe

echo "Source version  : $RAW_VERSION"
echo "Binary version  : $VERSION_STR  (RC tuple: $VERSION_TUPLE)"
echo "Target file     : dist/agent_j2534_v${FILE_VERSION}.exe"
echo ""

# ── 3. Inject version info into .rc template ─────────────────
# agent.rc contains placeholders __VERSION_TUPLE__ and __VERSION_STR__
# Generate temporary agent_compiled.rc file with resolved values.
sed \
    -e "s/__VERSION_TUPLE__/${VERSION_TUPLE}/g" \
    -e "s/__VERSION_STR__/${VERSION_STR}/g" \
    agent.rc > agent_compiled.rc

# ── 4. Compile agent_compiled.rc → agent.res (windres) ──────
echo "[1/2] Compiling Windows resources (windres)..."
i686-w64-mingw32-windres agent_compiled.rc -O coff -o agent.res
echo "      agent.res OK"
echo ""

# ── 5. Compile C sources + resources → EXE ───────────────────
echo "[2/2] Compiling C source files..."
i686-w64-mingw32-gcc \
    -O2 -s \
    -o dist/agent_j2534_v${FILE_VERSION}.exe \
    main.c vci.c websocket.c helpers.c \
    commands/dtc.c commands/scan.c commands/query.c commands/raw_can.c commands/kwp.c \
    agent.res \
    -lws2_32 -lwinmm

echo ""
echo "✓ Build successful: dist/agent_j2534_v${FILE_VERSION}.exe"

# If executing inside local Saabiste workspace, sync local native binary copy (never into public/)
if [ -f "../agent_j2534.exe" ]; then
    cp dist/agent_j2534_v${FILE_VERSION}.exe ../agent_j2534.exe
    echo "✓ App binary updated: ../agent_j2534.exe"
fi

# ── 6. Clean up intermediate files ────────────────────────────
rm -f agent.res agent_compiled.rc
echo "✓ Intermediate build files cleaned"
