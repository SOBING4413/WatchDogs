# Cross-compile on Linux/macOS (mingw-w64) or build on Windows with MSYS2 MinGW64 (`make CC=gcc WINDRES=windres`)
ifeq ($(origin CC),default)
CC := x86_64-w64-mingw32-gcc
endif
WINDRES ?= x86_64-w64-mingw32-windres
CFLAGS  := -std=gnu11 -O2 -Wall -Wextra -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 -D_FORTIFY_SOURCE=0
LDFLAGS := -municode -static -static-libgcc -s -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va
LIBS    := -ladvapi32 -lshell32 -lm
SRC     := $(wildcard src/*.c)
OBJ     := $(SRC:.c=.o) res/watchdogs.res.o

all: watchdogs.exe

watchdogs.exe: $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS) $(LIBS)

src/%.o: src/%.c $(wildcard src/*.h)
	$(CC) $(CFLAGS) -c $< -o $@

res/watchdogs.res.o: res/watchdogs.rc res/watchdogs.manifest
	cd res && $(WINDRES) -O coff watchdogs.rc ../res/watchdogs.res.o

clean:
	rm -f src/*.o res/*.o watchdogs.exe
