@echo off
setlocal

REM Build R530 System Intelligence for Windows 7 SP1 x86.
REM Requires MinGW-w64 i686 GCC/G++ and binutils in PATH.

where i686-w64-mingw32-g++ >nul 2>nul
if errorlevel 1 (
  echo ERROR: i686-w64-mingw32-g++ was not found in PATH.
  pause
  exit /b 1
)
where i686-w64-mingw32-windres >nul 2>nul
if errorlevel 1 (
  echo ERROR: i686-w64-mingw32-windres was not found in PATH.
  pause
  exit /b 1
)
where i686-w64-mingw32-objdump >nul 2>nul
if errorlevel 1 (
  echo ERROR: i686-w64-mingw32-objdump was not found in PATH.
  pause
  exit /b 1
)

if not exist build mkdir build

i686-w64-mingw32-windres app.rc -O coff -o build\app-res.o
if errorlevel 1 (
  echo RESOURCE COMPILATION FAILED.
  pause
  exit /b 1
)

i686-w64-mingw32-g++ -std=c++11 -O2 -Wall -Wextra -finput-charset=UTF-8 -municode -mwindows ^
  -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 -DPSAPI_VERSION=1 -DUNICODE -D_UNICODE ^
  -static -static-libgcc -static-libstdc++ ^
  src\main.cpp build\app-res.o -o build\R530-System-Intelligence-x86.exe ^
  -lcomctl32 -lpdh -lpsapi -lpowrprof -lshell32 -lole32 -loleaut32 -ladvapi32 -luser32 -lgdi32
if errorlevel 1 (
  echo BUILD FAILED. See compiler errors above.
  pause
  exit /b 1
)

i686-w64-mingw32-objdump -f build\R530-System-Intelligence-x86.exe > build\pe-info.txt
if errorlevel 1 (
  echo PE INSPECTION FAILED.
  pause
  exit /b 1
)
findstr /c:"architecture: i386" build\pe-info.txt >nul
if errorlevel 1 (
  echo ERROR: output is not an i386 executable.
  type build\pe-info.txt
  pause
  exit /b 1
)

echo.
echo BUILD SUCCESS: build\R530-System-Intelligence-x86.exe
echo Target: Windows 7 SP1 x86
echo PE architecture: i386
echo.
pause
endlocal
