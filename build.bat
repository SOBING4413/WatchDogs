@echo off
rem WATCH DOGS - Windows build (MSYS2 MinGW64: https://www.msys2.org)
rem   pacman -S --needed mingw-w64-x86_64-gcc make     then add C:\msys64\mingw64\bin to PATH
setlocal EnableDelayedExpansion
gcc --version >nul 2>&1 || (echo gcc not found. Install MSYS2 MinGW64 and add C:\msys64\mingw64\bin to PATH. & exit /b 1)
if not exist build\obj mkdir build\obj
if not exist dist mkdir dist
pushd resources
windres -O coff watchdogs.rc ..\build\obj\resources.o || (popd & exit /b 1)
popd
set SRCS=
for %%f in (src\core\*.c src\engine\*.c src\modules\*.c src\report\*.c src\cli\*.c) do set SRCS=!SRCS! %%f
gcc -std=gnu11 -O2 -Wall -Wextra -Iinclude -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 !SRCS! build\obj\resources.o -o dist\watchdogs.exe ^
  -municode -static -static-libgcc -s -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va ^
  -ladvapi32 -lshell32 -lpsapi -liphlpapi -lws2_32 -lm || exit /b 1
copy /y config\watchdogs.xml dist\ >nul
copy /y config\hashlist.txt dist\ >nul
copy /y resources\watchdogs-report.xsl dist\ >nul
echo Built dist\watchdogs.exe
