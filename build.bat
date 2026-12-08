@echo off
rem Build on Windows with MSYS2 MinGW64 (https://www.msys2.org) - run from the "MSYS2 MinGW x64" shell PATH
rem   pacman -S --needed mingw-w64-x86_64-gcc make
setlocal
gcc --version >nul 2>&1 || (echo gcc not found. Install MSYS2 MinGW64 and add C:\msys64\mingw64\bin to PATH. & exit /b 1)
if not exist build mkdir build
windres -O coff res\watchdogs.rc build\watchdogs.res.o || exit /b 1
gcc -std=gnu11 -O2 -Wall -Wextra -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 src\*.c build\watchdogs.res.o -o watchdogs.exe ^
  -municode -static -static-libgcc -s -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va -ladvapi32 -lshell32 -lm || exit /b 1
echo Built watchdogs.exe
