#!/bin/bash
#  fscan-lite 

set -e

VERSION="${1:-dev}"
LITE_DIR="fscan-lite"
OUTPUT_DIR="dist-lite"

echo "==>  fscan-lite (: $VERSION)"

# 
rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"

#  lite 
cd "$LITE_DIR"

# 
SOURCES="src/main.c src/scanner.c src/platform.c"
INCLUDE="-Iinclude"
CFLAGS_BASE="-std=c89 -Wall -O2"

#  Linux 
echo "==>  Linux ..."

# Linux x64
echo "  - Linux x64"
mkdir -p bin
gcc $CFLAGS_BASE $INCLUDE -o bin/fscan-lite $SOURCES -lpthread
cp bin/fscan-lite "../$OUTPUT_DIR/fscan-lite_${VERSION}_linux_x64"
rm -rf bin

# Linux x32
echo "  - Linux x32"
mkdir -p bin
gcc $CFLAGS_BASE -m32 $INCLUDE -o bin/fscan-lite $SOURCES -lpthread 2>/dev/null || echo "    (:  32-bit )"
if [ -f bin/fscan-lite ]; then
    cp bin/fscan-lite "../$OUTPUT_DIR/fscan-lite_${VERSION}_linux_x32"
fi
rm -rf bin

#  Windows 
echo "==>  Windows ..."

# Windows x64
echo "  - Windows x64"
mkdir -p bin
x86_64-w64-mingw32-gcc $CFLAGS_BASE $INCLUDE -o bin/fscan-lite.exe $SOURCES -lws2_32 -static
if [ -f bin/fscan-lite.exe ]; then
    cp bin/fscan-lite.exe "../$OUTPUT_DIR/fscan-lite_${VERSION}_windows_x64.exe"
    echo "    ✓ "
else
    echo "    ✗ "
fi
rm -rf bin

# Windows x32
echo "  - Windows x32"
mkdir -p bin
i686-w64-mingw32-gcc $CFLAGS_BASE $INCLUDE -o bin/fscan-lite.exe $SOURCES -lws2_32 -static
if [ -f bin/fscan-lite.exe ]; then
    cp bin/fscan-lite.exe "../$OUTPUT_DIR/fscan-lite_${VERSION}_windows_x32.exe"
    echo "    ✓ "
else
    echo "    ✗ "
fi
rm -rf bin

cd ..

# 
echo ""
echo "==> "
echo ""
if [ -d "$OUTPUT_DIR" ]; then
    ls -lh "$OUTPUT_DIR" 2>/dev/null || echo "  ()"
    echo ""
    FILECOUNT=$(ls "$OUTPUT_DIR" 2>/dev/null | wc -l)
    echo ": $FILECOUNT "
fi
