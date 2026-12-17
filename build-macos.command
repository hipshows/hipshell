#!/bin/sh
# HiPShell macOS 编译与打包脚本 (Finder 中双击即可编译打包).
# 用法:
#   双击 build-macos.command 或执行 ./build-macos.command
#       编译并打包 dist/HiPShell-Ver.x.y.z-macos-<架构>.dmg
#   ./build-macos.command --target <triple>
#       指定 Rust 目标三元组打包 (如 aarch64-apple-darwin / x86_64-apple-darwin)
#   ./build-macos.command install [程序参数...]
#       开发调试: 编译后更新 /Applications/HiPShell.app 并启动 (需先关闭窗口)
# 数据固定在 ~/Library/Application Support/HiPShell, 与程序位置无关.
set -eu

if [ "$(uname -s)" != Darwin ]; then
    printf '%s\n' '这个入口用于 macOS.' >&2
    exit 1
fi

# Finder 双击 .command 时非交互 shell 可能未加载 ~/.zshrc, 补齐默认 Cargo 路径.
if [ -d "$HOME/.cargo/bin" ]; then
    case ":$PATH:" in
        *":$HOME/.cargo/bin:"*) ;;
        *) PATH="$HOME/.cargo/bin:$PATH"; export PATH ;;
    esac
fi

if ! command -v cargo >/dev/null 2>&1; then
    printf '%s\n' '未找到 cargo, 请先安装 Rust: https://rustup.rs' >&2
    exit 1
fi

task_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$task_dir"

task_mode=package
task_target=
if [ "${1:-}" = install ]; then
    task_mode=install
    shift
else
    while [ $# -gt 0 ]; do
        case "$1" in
            --target)
                if [ $# -lt 2 ] || [ -z "$2" ]; then
                    printf '%s\n' '缺少 --target 参数值.' >&2
                    exit 1
                fi
                task_target=$2
                shift 2
                ;;
            --target=*)
                task_target=${1#--target=}
                if [ -z "$task_target" ]; then
                    printf '%s\n' '缺少 --target 参数值.' >&2
                    exit 1
                fi
                shift
                ;;
            *)
                printf '%s\n' "未知参数: $1 (用法: ./build-macos.command [--target <triple>] | ./build-macos.command install)" >&2
                exit 1
                ;;
        esac
    done
fi

task_is_ci=0
if [ "${CI:-}" = true ] || [ "${CI:-}" = 1 ]; then
    task_is_ci=1
fi

# 与 packaging/macos/Info.plist 的 LSMinimumSystemVersion 对齐, 确保 C/汇编依赖与 Rust 目标版本一致.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"

if [ -n "$task_target" ]; then
    task_bin="target/$task_target/release/hipshell"
    case "$task_target" in
        aarch64-apple-darwin) task_arch=arm64 ;;
        x86_64-apple-darwin) task_arch=x86_64 ;;
        *) task_arch=${task_target%%-*} ;;
    esac
else
    task_bin="target/release/hipshell"
    task_arch=$(uname -m)
fi

build_release() {
    set -- build --release --locked
    if [ -n "$task_target" ]; then
        set -- "$@" --target "$task_target"
    fi
    if [ "$task_is_ci" -eq 1 ]; then
        if [ -n "${CARGO_BUILD_JOBS:-}" ]; then
            set -- "$@" --jobs "$CARGO_BUILD_JOBS"
        else
            set -- "$@" --jobs "$(sysctl -n hw.ncpu 2>/dev/null || printf 4)"
        fi
    elif [ -n "${CARGO_BUILD_JOBS:-}" ]; then
        set -- "$@" --jobs "$CARGO_BUILD_JOBS"
    fi
    cargo "$@"
}

# 组装应用包: 包内只有程序与图标, 运行数据不写入包内 (修改包内文件会破坏签名).
assemble_bundle() {
    task_bundle=$1
    mkdir -p "$task_bundle/Contents/MacOS" "$task_bundle/Contents/Resources/zh-Hans.lproj"
    cp packaging/macos/Info.plist "$task_bundle/Contents/Info.plist"
    cp assets/HiPShell.icns "$task_bundle/Contents/Resources/HiPShell.icns"
    # 原子替换可执行文件, 独立副本避免应用包签名改写 Cargo 产物.
    task_executable=$(mktemp "$task_bundle/Contents/MacOS/.hipshell.XXXXXX")
    trap 'rm -f "$task_executable"' 0
    cp -p "$task_bin" "$task_executable"
    mv -f "$task_executable" "$task_bundle/Contents/MacOS/hipshell"
    trap - 0
    # 清理旧版 (v1.9.1 及之前) 遗留的 hipssh 可执行文件, 避免残余 Mach-O 破坏严格签名校验.
    rm -f "$task_bundle/Contents/MacOS/hipssh"
    codesign --force --sign - --timestamp=none "$task_bundle"
    codesign --verify --strict "$task_bundle"
}

# 新版 macOS 的 Finder 对指向 /Applications 的符号链接只显示空白图标:
# 优先用无头安全的 Foundation/AppKit 创建替身并贴系统图标 (无需触发 Finder AppleScript 授权);
# 非 CI 环境失败时再尝试 Finder 替身, 仍失败则退回符号链接, 安装功能不受影响.
create_applications_link() {
    task_dest=$1
    if osascript -l JavaScript - "$task_dest" >/dev/null 2>&1 <<'EOF'
function run(argv) {
    ObjC.import('Foundation');
    ObjC.import('AppKit');
    var destPath = argv[0];
    var srcURL = $.NSURL.fileURLWithPath('/Applications');
    var destURL = $.NSURL.fileURLWithPath(destPath);
    // NSURLBookmarkCreationSuitableForBookmarkFile = 1 << 10 (1024).
    var data = srcURL.bookmarkDataWithOptionsIncludingResourceValuesForKeysRelativeToURLError(1024, $(), $(), $());
    if (!data || data.isNil()) {
        throw new Error('create bookmark failed');
    }
    var ok = $.NSURL.writeBookmarkDataToURLOptionsError(data, destURL, 0, $());
    if (!ok) {
        throw new Error('write alias failed');
    }
    var ws = $.NSWorkspace.sharedWorkspace;
    ws.setIconForFileOptions(ws.iconForFile('/Applications'), destPath, 0);
}
EOF
    then
        return 0
    fi
    if [ "$task_is_ci" -eq 0 ]; then
        if osascript -e "tell application \"Finder\" to make new alias file at (POSIX file \"/Volumes/$task_volume\" as alias) to (POSIX file \"/Applications\" as alias) with properties {name:\"应用程序\"}" >/dev/null 2>&1 \
            && osascript -l JavaScript -e "ObjC.import('AppKit'); const w = \$.NSWorkspace.sharedWorkspace; w.setIconForFileOptions(w.iconForFile('/Applications'), '$task_dest', 0)" >/dev/null 2>&1; then
            return 0
        fi
    fi
    printf '%s\n' '创建应用程序替身失败, 已退回符号链接 (不影响拖拽安装).' >&2
    rm -f "$task_dest"
    ln -s /Applications "$task_dest"
}

# CI 托管机上 Spotlight / diskarbitrationd 偶发占用导致 hdiutil 报 Resource busy, 做退避重试并保留错误输出.
retry_hdiutil() {
    task_subcmd=${1:-}
    task_max=5
    task_attempt=1
    while [ "$task_attempt" -le "$task_max" ]; do
        if hdiutil "$@"; then
            return 0
        else
            task_rc=$?
        fi
        if [ "$task_attempt" -eq "$task_max" ]; then
            printf '%s\n' "hdiutil $task_subcmd 连续 $task_max 次失败 (exit $task_rc)." >&2
            return "$task_rc"
        fi
        # 退避等待 3s/6s/9s/12s (共 30s), 给 macOS 托管机 Spotlight 与磁盘仲裁留出释放窗口.
        task_wait=$((task_attempt * 3))
        printf '%s\n' "hdiutil $task_subcmd 失败 (第 $task_attempt/$task_max 次, exit $task_rc), ${task_wait} 秒后重试..." >&2
        sync
        sleep "$task_wait"
        task_attempt=$((task_attempt + 1))
    done
}

# 卸载指定挂载点 (退避重试, 后期升级 -force 兜底), 确保不残留同名卷导致次包漂移到 "HiPShell 1".
detach_volume() {
    task_mp=$1
    task_attempt=1
    while [ -d "$task_mp" ] && [ "$task_attempt" -le 5 ]; do
        if [ "$task_attempt" -le 2 ]; then
            if hdiutil detach -quiet "$task_mp" >/dev/null 2>&1; then
                return 0
            fi
        else
            if hdiutil detach -quiet -force "$task_mp" >/dev/null 2>&1; then
                return 0
            fi
        fi
        sleep "$task_attempt"
        task_attempt=$((task_attempt + 1))
    done
    [ ! -d "$task_mp" ]
}

if [ "$task_mode" != install ]; then
    build_release
    # 对外版本取 Cargo.toml [package] 完整版本号, 如 Ver.1.9.1.
    task_version=$(tr -d '\r' < Cargo.toml | awk '
        /^\[package\]/ { in_pkg = 1; next }
        /^\[/ { in_pkg = 0 }
        in_pkg && /^version[[:space:]]*=[[:space:]]*"[^"]*"/ {
            sub(/^[^"]*"/, "")
            sub(/".*$/, "")
            print
            exit
        }
    ')
    if [ -z "$task_version" ]; then
        printf '%s\n' '无法从 Cargo.toml 读取版本号.' >&2
        exit 1
    fi
    task_name="HiPShell-Ver.$task_version-macos-$task_arch"
    task_stage="dist/$task_name"
    rm -rf "$task_stage" "dist/$task_name.dmg"
    mkdir -p "$task_stage"
    assemble_bundle "$task_stage/HiPShell.app"
    # 拖拽安装: 卷内放应用包和指向 /Applications 的"应用程序", 打开后把图标拖过去即可.
    mkdir "$task_stage/.background"
    cp packaging/macos/dmg-background.tiff "$task_stage/.background/background.tiff"
    # 卷根目录标记禁止 Spotlight 索引 (不写入 .app 内部以免破坏签名), 降低 CI 上挂载/卸载阶段 Resource busy 概率.
    : > "$task_stage/.metadata_never_index"
    # 先做可写镜像, 挂载后放入窗口布局 (背景、图标位置), 再压缩为只读 dmg.
    # 卷名固定为 HiPShell (不带版本): 布局里的背景图按卷名和路径引用, 换版本也能沿用同一份布局模板.
    task_volume="HiPShell"
    task_mount="/Volumes/$task_volume"
    task_rw="dist/$task_name-rw.dmg"
    task_layout=packaging/macos/dmg-layout.dsstore
    task_mounted=0
    cleanup_dmg() {
        if [ "$task_mounted" -eq 1 ] && [ -d "$task_mount" ]; then
            detach_volume "$task_mount" || true
        fi
        rm -rf "$task_stage" "$task_rw"
    }
    trap cleanup_dmg 0
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # 同名卷已挂载时会干扰 create 或导致 attach 漂移到 "HiPShell 1", 建镜像前先彻底卸载.
    if [ -d "$task_mount" ]; then
        if ! detach_volume "$task_mount"; then
            printf '%s\n' "无法卸载已有挂载卷: $task_mount" >&2
            exit 1
        fi
    fi
    sync
    # 不传 -quiet: 避免失败时吞掉 hdiutil 真实报错; 显式使用 HFS+ 避开 macOS 15 CI 上的 APFS 容器锁竞争.
    retry_hdiutil create -volname "$task_volume" -srcfolder "$task_stage" -fs HFS+ -ov -format UDRW "$task_rw"
    rm -rf "$task_stage"
    if [ -d "$task_mount" ]; then
        if ! detach_volume "$task_mount"; then
            printf '%s\n' "无法卸载已有挂载卷: $task_mount" >&2
            exit 1
        fi
    fi
    task_attach_out=$(retry_hdiutil attach -readwrite -noverify -noautoopen "$task_rw")
    task_actual_mount=$(printf '%s\n' "$task_attach_out" | awk -F '\t' '
        NF >= 3 {
            p = $3
            sub(/^[[:space:]]+/, "", p)
            sub(/[[:space:]]+$/, "", p)
            if (p != "") {
                print p
                exit
            }
        }
    ')
    if [ "$task_actual_mount" != "$task_mount" ] || [ ! -d "$task_mount" ]; then
        printf '%s\n' "DMG 挂载点异常: 期望 $task_mount, 实际 ${task_actual_mount:-<空>}" >&2
        if [ -n "$task_actual_mount" ] && [ -d "$task_actual_mount" ]; then
            detach_volume "$task_actual_mount" || true
        fi
        exit 1
    fi
    task_mounted=1
    create_applications_link "$task_mount/应用程序"
    if [ -f "$task_layout" ]; then
        # 已有布局模板: 直接放入, 不打开 Finder 窗口 (无头 CI 环境也稳定可用).
        cp "$task_layout" "$task_mount/.DS_Store"
    elif [ "$task_is_ci" -eq 1 ]; then
        printf '%s\n' '未找到 packaging/macos/dmg-layout.dsstore, CI 无头环境跳过 Finder 窗口布局设置.' >&2
    else
        # 首次打包 (或删除模板后): 由 Finder 打开窗口设置样式, 完成后保存为布局模板, 以后不再打开窗口.
        # 窗口内容区 660x400, 与背景图一致; 图标坐标为图标中心, 对齐背景上的箭头两端. 需允许终端控制 Finder.
        osascript <<EOF || printf '%s\n' '设置安装窗口样式失败 (可能未允许终端控制 Finder), 已生成无背景的 dmg.' >&2
tell application "Finder"
    tell disk "$task_volume"
        open
        set current view of container window to icon view
        set toolbar visible of container window to false
        set statusbar visible of container window to false
        set the bounds of container window to {200, 120, 860, 548}
        set z_options to the icon view options of container window
        set arrangement of z_options to not arranged
        set icon size of z_options to 112
        set text size of z_options to 13
        set background picture of z_options to file ".background:background.tiff"
        set position of item "HiPShell.app" of container window to {170, 200}
        set position of item "应用程序" of container window to {490, 200}
        update without registering applications
        close
        -- 窗口尺寸要关闭后重新打开再设置, 才会写入 .DS_Store.
        open
        delay 1
        set the bounds of container window to {200, 120, 860, 548}
        delay 2
        close
    end tell
end tell
EOF
        # 等 Finder 把视图设置写入 .DS_Store 再保存.
        sleep 2
        [ -f "$task_mount/.DS_Store" ] && cp "$task_mount/.DS_Store" "$task_layout"
    fi
    rm -rf "$task_mount/.fseventsd"
    sync
    if ! detach_volume "$task_mount"; then
        printf '%s\n' "卸载临时挂载卷失败: $task_mount" >&2
        exit 1
    fi
    task_mounted=0
    retry_hdiutil convert "$task_rw" -format UDZO -imagekey zlib-level=9 -ov -o "dist/$task_name.dmg"
    rm -f "$task_rw"
    trap - 0 INT TERM
    printf '%s\n' "已生成 dist/$task_name.dmg"
    exit 0
fi

# 检查已有应用包进程 (兼容旧版 hipssh 与新版 hipshell, 含 --serve 等带参实例; MCP 由主进程提供, 没有其他常驻进程).
gui_running() {
    pgrep -f '.*/HiPShell\.app/Contents/MacOS/(hipshell|hipssh)($| )' >/dev/null 2>&1
}
if gui_running; then
    printf '%s\n' '请先关闭 HiPShell 窗口, 再更新启动.' >&2
    exit 1
fi
build_release
if gui_running; then
    printf '%s\n' '构建期间 HiPShell 已启动, 请先关闭后再更新.' >&2
    exit 1
fi
assemble_bundle /Applications/HiPShell.app
# 已确认没有运行实例, 新建进程避免向刚退出的旧实例发送重开事件.
if [ $# -gt 0 ]; then
    open -n /Applications/HiPShell.app --args "$@"
else
    open -n /Applications/HiPShell.app
fi
