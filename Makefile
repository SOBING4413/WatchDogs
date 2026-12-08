# WATCH DOGS build
#   Linux/macOS (cross):  sudo apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 make && make
#   Windows (MSYS2 MinGW64):  make CC=gcc WINDRES=windres      (or run build.bat)
ifeq ($(origin CC),default)
CC := x86_64-w64-mingw32-gcc
endif
WINDRES ?= x86_64-w64-mingw32-windres

CFLAGS  := -std=gnu11 -O2 -Wall -Wextra -Iinclude -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -DWINVER=0x0601
LDFLAGS := -municode -static -static-libgcc -s -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
LIBS    := -ladvapi32 -lshell32 -lpsapi -liphlpapi -lws2_32 -lm

SRC := $(wildcard src/*/*.c)
HDR := $(wildcard include/watchdogs/*.h)
OBJ := $(patsubst src/%.c,build/obj/%.o,$(SRC)) build/obj/resources.o

.PHONY: all dist clean
all: dist

dist: dist/watchdogs.exe
	@cp config/watchdogs.xml config/hashlist.txt resources/watchdogs-report.xsl dist/
	@cp README.md CHANGELOG.md dist/
	@echo "dist/ ready:" && ls dist

dist/watchdogs.exe: $(OBJ)
	@mkdir -p dist
	$(CC) $(OBJ) -o $@ $(LDFLAGS) $(LIBS)

build/obj/%.o: src/%.c $(HDR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

build/obj/resources.o: resources/watchdogs.rc resources/watchdogs.manifest
	@mkdir -p build/obj
	cd resources && $(WINDRES) -O coff watchdogs.rc ../build/obj/resources.o

clean:
	rm -rf build dist
