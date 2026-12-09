@echo off
rem HiPShell Windows 编译与打包: 生成 dist\HiPShell-Ver.x.y.z-windows-x64\hipshell.exe 及同名 zip.
rem 资源管理器双击运行结束会自动停屏; 在终端或 CI 中执行不会阻塞.
chcp 65001 >nul
setlocal

set "EXIT_CODE=0"
cd /d "%~dp0"
if errorlevel 1 (
    echo 切换项目目录失败.
    set "EXIT_CODE=1"
    goto :finish
)

if not exist "Cargo.toml" (
    echo 未找到 Cargo.toml, 请在项目根目录运行此脚本.
    set "EXIT_CODE=1"
    goto :finish
)

where cargo >nul 2>nul
if errorlevel 1 (
    echo 未找到 cargo, 请先安装 Rust: https://rustup.rs
    set "EXIT_CODE=1"
    goto :finish
)

cargo build --release --locked
if errorlevel 1 (
    echo 编译失败, 请查看上方错误信息.
    set "EXIT_CODE=1"
    goto :finish
)

rem 对外版本取 Cargo.toml [package] 完整版本号, 如 Ver.1.9.1.
set "VER="
for /f "usebackq delims=" %%v in (`powershell -NoProfile -Command "$inPkg=$false; foreach ($l in Get-Content Cargo.toml) { if ($l -match '^\[package\]') { $inPkg=$true; continue } if ($l -match '^\[') { $inPkg=$false } if ($inPkg -and $l -match '^version\s*=\s*\x22([^\x22]+)\x22') { $Matches[1]; break } }"`) do set "VER=%%v"
if "%VER%"=="" (
    echo 无法从 Cargo.toml 读取版本号.
    set "EXIT_CODE=1"
    goto :finish
)

set "NAME=HiPShell-Ver.%VER%-windows-x64"
if exist "dist\%NAME%" (
    rmdir /s /q "dist\%NAME%"
    if errorlevel 1 (
        echo 清理旧目录 dist\%NAME% 失败.
        set "EXIT_CODE=1"
        goto :finish
    )
)
if exist "dist\%NAME%.zip" (
    del /q "dist\%NAME%.zip"
    if errorlevel 1 (
        echo 删除旧压缩包 dist\%NAME%.zip 失败.
        set "EXIT_CODE=1"
        goto :finish
    )
)
mkdir "dist\%NAME%"
if errorlevel 1 (
    echo 创建目录 dist\%NAME% 失败.
    set "EXIT_CODE=1"
    goto :finish
)
copy /y "target\release\hipshell.exe" "dist\%NAME%\hipshell.exe" >nul
if errorlevel 1 (
    echo 复制 target\release\hipshell.exe 失败.
    set "EXIT_CODE=1"
    goto :finish
)
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; Compress-Archive -Path 'dist\%NAME%' -DestinationPath 'dist\%NAME%.zip' -Force"
if errorlevel 1 (
    echo 生成压缩包 dist\%NAME%.zip 失败.
    set "EXIT_CODE=1"
    goto :finish
)

echo.
echo 已生成 dist\%NAME%\hipshell.exe 与 dist\%NAME%.zip

:finish
if not defined CI if /i not "%~1"=="--no-pause" (
    powershell -NoProfile -Command "if (-not [Console]::IsInputRedirected -and $env:CMDCMDLINE -match '(?i)/c\s+\x22\x22.+\x22\s+\x22$') { exit 0 } else { exit 1 }" >nul 2>nul
    if not errorlevel 1 (
        echo.
        pause
    )
)
endlocal & exit /b %EXIT_CODE%
