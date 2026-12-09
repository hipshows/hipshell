// Windows 桌面版按 GUI 程序构建, 启动时不再弹出黑色控制台窗口.
#![cfg_attr(all(windows, feature = "desktop"), windows_subsystem = "windows")]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use hipssh::{backend::Backend, config::ConfigStore};

fn main() {
    // 在启动任何工作线程前设置, 让菜单跟随界面主题, 避免原生菜单残留抢占文件框焦点.
    #[cfg(feature = "desktop")]
    unsafe {
        std::env::set_var("SLINT_NO_MUDA", "1");
    }
    if let Err(err) = run() {
        eprintln!("HiPShell: {err}");
        // 无命令行参数从桌面或 Finder 启动时没有终端可看, 界面模式的启动错误改用对话框提示;
        // 带 CLI 参数 (--serve/--import/--help/无效参数等) 一律走控制台输出, 不弹阻塞弹窗.
        #[cfg(feature = "desktop")]
        if cli_args().is_empty() {
            rfd::MessageDialog::new()
                .set_title("HiPShell")
                .set_description(format!("{err:#}"))
                .set_level(rfd::MessageLevel::Error)
                .show();
        }
        std::process::exit(1);
    }
}

// 收集用户命令行参数, 统一过滤 macOS LaunchServices 启动时附带的 -psn_* 进程序号参数.
fn cli_args() -> Vec<String> {
    filter_cli_args(std::env::args().skip(1))
}

fn filter_cli_args(c_args: impl IntoIterator<Item = String>) -> Vec<String> {
    c_args.into_iter().filter(|c| !c.starts_with("-psn_")).collect()
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Version,
    Help,
    Run {
        import_path: Option<PathBuf>,
        allow_mcp: bool,
        serve: bool,
    },
}

// 启动前集中解析并校验命令行参数, 避免非法参数或双实例启动提前改写磁盘配置.
fn parse_cli_args(c_args: &[String]) -> Result<CliAction> {
    if c_args.first().is_some_and(|c| c == "--version") {
        return Ok(CliAction::Version);
    }
    if c_args.first().is_some_and(|c| c == "--help") {
        return Ok(CliAction::Help);
    }
    let mut z_rest = c_args.to_vec();
    let z_import_path = if let Some(z_index) = z_rest.iter().position(|c| c == "--import") {
        let l_file = PathBuf::from(z_rest.get(z_index + 1).context("--import 缺少文件或目录")?);
        z_rest.drain(z_index..=z_index + 1);
        Some(l_file)
    } else {
        None
    };
    let z_allow_mcp = z_rest.iter().any(|c| c == "--allow-mcp");
    z_rest.retain(|c| c != "--allow-mcp");
    anyhow::ensure!(
        z_rest.is_empty() || z_rest == ["--serve"],
        "不支持的启动参数, 使用 --help 查看用法"
    );
    Ok(CliAction::Run {
        import_path: z_import_path,
        allow_mcp: z_allow_mcp,
        serve: z_rest == ["--serve"],
    })
}

fn run() -> Result<()> {
    let z_args = cli_args();
    attach_console(&z_args);
    let (z_import_path, z_allow_mcp, z_serve) = match parse_cli_args(&z_args)? {
        CliAction::Version => {
            println!("HiPShell {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        CliAction::Help => {
            println!(
                "HiPShell\n  hipshell [--import <文件或目录> [--allow-mcp]]\n  hipshell --serve    无界面运行, 只提供 MCP (HTTP 方式)"
            );
            return Ok(());
        }
        CliAction::Run { import_path, allow_mcp, serve } => (import_path, allow_mcp, serve),
    };
    // 唯一配置目录: macOS 在 Application Support, Windows 为程序旁的 config.
    let z_dir = ConfigStore::default_directory()?;
    // 先拿到单实例锁再加载配置与执行 --import, 避免并发改写被运行中实例覆盖.
    let _lock = lock_instance(&z_dir)?;
    let z_store = Arc::new(ConfigStore::load(z_dir.clone())?);
    if let Some(z_file) = z_import_path {
        let (z_connections, z_skipped) = z_store.import_finalshell(&z_file, None)?;
        for l_skip in &z_skipped {
            eprintln!("HiPShell: 跳过 {l_skip}");
        }
        if z_allow_mcp {
            // 授权必须来自用户启动参数, 导入文件自身不能为 LLM 授权.
            for mut l_conn in z_connections {
                l_conn.mcp_allowed = true;
                z_store.save(l_conn, None)?;
            }
        }
    }
    // 按 CPU 核数有界分配异步线程, 阻塞线程池上限 64 (按需创建、空闲自动回收), 避免高并发传输与本地/DNS 阻塞调用互相饥饿.
    let z_workers = std::thread::available_parallelism().map_or(4, |c| c.get().clamp(2, 4));
    let z_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(z_workers)
        .max_blocking_threads(64)
        .enable_all()
        .build()?;
    let z_backend = Backend::new(z_store);
    // AI 客户端按网址直连的 MCP 服务; 有界面时失败原因显示在设置页, 不影响其他功能.
    let z_mcp = z_runtime.block_on(z_backend.apply_mcp());
    if z_serve {
        // 无界面模式只为提供 MCP, 未能启动即失败退出.
        let z_url = z_mcp.map_err(anyhow::Error::msg)?;
        eprintln!("HiPShell 后台已启动, MCP 网址: {z_url}");
        z_runtime.block_on(wait_shutdown_signal())?;
        z_runtime.block_on(z_backend.stop_mcp());
        return Ok(());
    }
    #[cfg(feature = "desktop")]
    {
        let z_result = hipssh::ui::run(
            z_backend.clone(),
            z_runtime.handle().clone(),
        );
        // 退出时先中止 MCP 监听任务立即释放端口, 再限时收尾其余后台任务.
        z_runtime.block_on(z_backend.stop_mcp());
        // 窗口关闭即退出: 直接丢弃运行时会无限等待仍在执行的阻塞任务 (卡住的 DNS 解析、本地文件读写),
        // 进程留在后台; 最多等 1 秒, 余下的随进程结束.
        z_runtime.shutdown_timeout(Duration::from_secs(1));
        z_result
    }
    #[cfg(not(feature = "desktop"))]
    {
        let _ = z_backend;
        bail!("此构建不含界面, 请使用 --serve")
    }
}

// 单实例: 锁随进程释放, 防止同一配置目录运行两份会话管理器; 刚关闭的旧实例可能还在退出, 最多等 3 秒.
fn lock_instance(c_dir: &Path) -> Result<std::fs::File> {
    std::fs::create_dir_all(c_dir)?;
    let z_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(c_dir.join("backend.lock"))?;
    for _ in 0..30 {
        if z_lock.try_lock().is_ok() {
            return Ok(z_lock);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("HiPShell 已在运行, 请使用现有窗口")
}

// GUI 子系统没有控制台; 命令行用法挂到启动它的终端, 让输出可见.
#[cfg(all(windows, feature = "desktop"))]
fn attach_console(c_args: &[String]) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(c_process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    if !c_args.is_empty() {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(all(windows, feature = "desktop")))]
fn attach_console(_: &[String]) {}

// Windows --serve 模式下同时监听 Ctrl+C、Ctrl+Break、关闭控制台窗口与系统关机信号, 确保优雅停服释放端口.
#[cfg(windows)]
async fn wait_shutdown_signal() -> Result<()> {
    let mut z_ctrl_c = tokio::signal::windows::ctrl_c()?;
    let mut z_ctrl_break = tokio::signal::windows::ctrl_break()?;
    let mut z_ctrl_close = tokio::signal::windows::ctrl_close()?;
    let mut z_ctrl_shutdown = tokio::signal::windows::ctrl_shutdown()?;
    tokio::select! {
        _ = z_ctrl_c.recv() => {}
        _ = z_ctrl_break.recv() => {}
        _ = z_ctrl_close.recv() => {}
        _ = z_ctrl_shutdown.recv() => {}
    }
    Ok(())
}

// Unix --serve 模式下同时监听 SIGINT 与 SIGTERM, 确保 systemd/launchd/docker 停服时优雅释放端口与落盘.
#[cfg(unix)]
async fn wait_shutdown_signal() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut z_sigint = signal(SignalKind::interrupt())?;
    let mut z_sigterm = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = z_sigint.recv() => {}
        _ = z_sigterm.recv() => {}
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
async fn wait_shutdown_signal() -> Result<()> {
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CliAction, filter_cli_args, parse_cli_args};
    use std::path::PathBuf;

    #[test]
    fn filter_cli_args_strips_macos_psn() {
        let z_finder = filter_cli_args(["-psn_0_123456".to_owned()]);
        assert!(z_finder.is_empty());

        let z_mixed = filter_cli_args([
            "-psn_0_987654".to_owned(),
            "--serve".to_owned(),
            "--import".to_owned(),
            "demo.json".to_owned(),
        ]);
        assert_eq!(z_mixed, vec!["--serve", "--import", "demo.json"]);
    }

    #[test]
    fn parse_cli_args_validates_before_lock_or_import() {
        assert_eq!(parse_cli_args(&[]).unwrap(), CliAction::Run { import_path: None, allow_mcp: false, serve: false });
        assert_eq!(parse_cli_args(&["--version".into()]).unwrap(), CliAction::Version);
        assert_eq!(parse_cli_args(&["--help".into()]).unwrap(), CliAction::Help);
        assert_eq!(
            parse_cli_args(&["--import".into(), "demo.json".into(), "--allow-mcp".into(), "--serve".into()]).unwrap(),
            CliAction::Run { import_path: Some(PathBuf::from("demo.json")), allow_mcp: true, serve: true }
        );
        // 缺少导入路径或混入非法参数时必须直接拒绝, 不能进入落盘阶段.
        assert!(parse_cli_args(&["--import".into()]).is_err());
        assert!(parse_cli_args(&["--import".into(), "demo.json".into(), "--unknown".into()]).is_err());
    }
}
