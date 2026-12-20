@echo off
setlocal
cd /d "%~dp0"
where dotnet >nul 2>nul
if errorlevel 1 (
  echo .NET 10 SDK was not found.
  echo Install it from: https://dotnet.microsoft.com/download/dotnet/10.0
  pause
  exit /b 1
)

dotnet --list-sdks | findstr /b "10." >nul
if errorlevel 1 (
  echo .NET 10 SDK is required. Install it from: https://dotnet.microsoft.com/download/dotnet/10.0
  pause
  exit /b 1
)

if not exist "native\WinDivert.dll" (
  echo Missing native\WinDivert.dll
  echo Download the official WinDivert 2.2.2 package from https://reqrypt.org/windivert.html
  echo Copy the x64 WinDivert.dll and WinDivert64.sys files into the native folder.
  pause
  exit /b 1
)
if not exist "native\WinDivert64.sys" (
  echo Missing native\WinDivert64.sys
  echo Copy the x64 WinDivert driver from the official package into the native folder.
  pause
  exit /b 1
)

echo Publishing NetControl for Windows 11 x64...
dotnet publish NetControl.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o "publish"
if errorlevel 1 (
  echo.
  echo Build failed. Review the error messages above.
  pause
  exit /b 1
)

rem Ensure WinDivert native files are beside the single-file executable.
copy /Y "native\WinDivert.dll" "publish\WinDivert.dll" >nul
if errorlevel 1 exit /b 1
copy /Y "native\WinDivert64.sys" "publish\WinDivert64.sys" >nul
if errorlevel 1 exit /b 1

echo.
echo Build completed. Output: %CD%\publish\NetControl.exe
echo Keep WinDivert.dll and WinDivert64.sys beside NetControl.exe.
pause
