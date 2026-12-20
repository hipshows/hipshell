use crate::{
    backend::{
        Backend, MonitorData, MonitorPhase, MonitorSnapshot, ProcessMetric, TerminalColor,
        TerminalRunData, TerminalView, UserStateSnapshot, local_file_name, local_name_key,
    },
    i18n::{self, is_en, localize_error as friendly_error, t},
    model::Actor,
};
use serde_json::{Value, json};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use unicode_width::UnicodeWidthChar;
use zeroize::Zeroize;

// 最近浏览过的目录 ((会话, 路径) → 文件行, 时间列标题), 只在界面线程使用. 进入目录时先显示缓存,
// 同时照常实时读取并替换; 读取完成前不允许文件操作, 覆盖、删除等仍以服务器实际状态为准.
// 目录树收起时保留子树, 再展开先显示, 后台刷新后按路径合并.
// 文件列表最多缓存 128 个目录; 目录树最多显示 2000 个节点, 收起的子树另存最多 4000 个, 1 分钟内再展开直接用, 不重新读取.
const FILE_CACHE_DIRS: usize = 128;
const FILE_CACHE_ROWS: usize = 100_000;
// 文件列表缓存按文字估算的字节上限 (含目录树隐藏子树另计).
const FILE_CACHE_BYTES: usize = 32 * 1024 * 1024;
const MAX_TREE_NODES: usize = 2000;
// 终端选中复制的上限.
const MAX_COPY_BYTES: usize = 1024 * 1024;
// 保存与恢复窗口大小的下限 (逻辑像素), 低于它视为异常 (最小化、错误关闭等).
const MIN_WINDOW_WIDTH: f32 = 800.0;
const MIN_WINDOW_HEIGHT: f32 = 540.0;
const TREE_CACHE_TTL: Duration = Duration::from_secs(60);
thread_local! {
    // ((会话, 路径), 文件行, 时间列标题, 估算字节数)
    static FILE_CACHE: RefCell<std::collections::VecDeque<((String, String), Vec<FileRow>, SharedString, usize)>> = RefCell::default();
    static TREE_CACHE: RefCell<HashMap<(String, String), (Vec<DirectoryRow>, Instant)>> = RefCell::default();
    // 目录树各节点子目录最后一次实时读取成功的时间; 收起时随子树保存, 不因收起续期.
    static TREE_LOADED: RefCell<HashMap<(String, String), Instant>> = RefCell::default();
    static TREE_REQUEST: Cell<u64> = const { Cell::new(0) };
    // 刚上传完成的 (会话, 路径): 列表刷新后选中并定位; 批量上传时后完成的覆盖先完成的.
    static FILE_FOCUS: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
    // 批量上传节流期间暂存的待补刷目录 ((会话, 路径); 路径为空表示整会话失效), 在在途列表回包或同目录上传结束后补刷.
    static PENDING_UPLOAD_REFRESH: RefCell<std::collections::HashSet<(String, String)>> = RefCell::default();
    static CONFLICT_ANSWER: RefCell<Option<tokio::sync::oneshot::Sender<i32>>> = const { RefCell::new(None) };
    // 设置 → 外观 "显示分组": 服务器名称前是否加 [分组], 标签、快速连接、状态栏、任务等处统一.
    static SHOW_GROUP: Cell<bool> = const { Cell::new(true) };
    // 已见过的传输任务 (新出现的用户任务自动打开传输面板) 与面板中已清除的任务.
    static TRANSFER_SEEN: RefCell<std::collections::HashSet<String>> = RefCell::default();
    static TRANSFER_CLEARED: RefCell<std::collections::HashSet<String>> = RefCell::default();
    // 上次格式化任务完成时间时的本地日期 (年, 月, 日); 跨午夜时触发重绘, 当天任务随之补上月日.
    static LAST_LOCAL_DAY: Cell<(i32, u32, u32)> = const { Cell::new((0, 0, 0)) };
    // 认证弹窗当前对应的后台请求标识, 提交回答时带回核对.
    static AUTH_REQUEST: RefCell<String> = RefCell::default();
    // 各会话当前所展示文件列表所属连接的代次: 对列表中的文件发起操作时带上, 后台据此拒绝已重连标签上的旧操作.
    static LISTED_LINK: RefCell<HashMap<String, u64>> = RefCell::default();
    // 记录用户在文件面板中主动切换过目录的会话: 重连自动刷新文件区时保留手动目录, 否则承接终端 OSC 7 上报的工作目录.
    static MANUAL_BROWSE: RefCell<std::collections::HashSet<String>> = RefCell::default();
    // 记录发生断连或重连、下次首次列目录时允许承接终端 OSC 7 工作目录的会话, 与普通文件操作刷新解耦.
    static SYNC_CWD_SESSIONS: RefCell<std::collections::HashSet<String>> = RefCell::default();
    // 当前已渲染终端帧对应的后端累计滚出行基址 (evicted + history_lines), 用于选区与历史滚动精确对齐.
    static RENDERED_HISTORY_BASE: Cell<Option<u64>> = const { Cell::new(None) };
    // 当前终端选区创建瞬间对应的选区行基准文字 (由 select_terminal_cells 返回);
    // 常规帧按需跳过 TerminalView.text 构造, 靠该基准与新帧选区文字比对, 避免首帧刷新误清选区.
    static SELECTION_SPANS_BASELINE: RefCell<Option<String>> = const { RefCell::new(None) };
    // 文件列表选区追踪器: 缓存 path -> 行索引与有序已选索引集合, 支持 O(1) 原地更新变更行.
    static FILE_SELECTION: RefCell<FileSelectionTracker> = RefCell::default();
    // 终态任务行缓存: 结合后端不可变 Arc<Value> 做 O(1) 指针命中复用, 避免 500ms 轮询重复格式化已完成任务.
    static TASK_CACHE: RefCell<TaskRowCache> = RefCell::default();
    // 监控侧栏渲染去重缓存: 相同 (会话, 监控版本, 展开态) 跳过整栏刷新; 仅基础指标更新时按 processes_rev 跳过 128 行进程排序与格式化.
    static MONITOR_RENDER_CACHE: RefCell<MonitorRenderCache> = RefCell::default();
}

#[derive(Default)]
struct MonitorRenderCache {
    session_id: String,
    session_link: u64,
    monitor_rev: u64,
    has_data: bool,
    expanded: bool,
    proc_key: Option<(String, u64, u64, bool, i32)>,
}

pub(crate) fn rendered_history_base() -> Option<u64> {
    RENDERED_HISTORY_BASE.get()
}

pub(crate) fn set_rendered_history_base(c_base: Option<u64>) {
    RENDERED_HISTORY_BASE.set(c_base);
}

pub(crate) fn clear_selection_baseline() {
    SELECTION_SPANS_BASELINE.set(None);
}

fn clear_terminal_selection_ui(c_ui: &AppWindow) {
    SELECTION_SPANS_BASELINE.set(None);
    c_ui.set_selection_spans(ModelRc::default());
    c_ui.set_selected_terminal_text(SharedString::default());
}

pub(crate) fn set_file_rows(c_ui: &AppWindow, c_rows: Vec<FileRow>) {
    // 选区索引延后至首次点击/全选/清除时懒同步, 避免浏览或切换大目录时预构建 HashMap.
    FILE_SELECTION.with_borrow_mut(FileSelectionTracker::reset);
    c_ui.set_files(ModelRc::new(VecModel::from(c_rows)));
}

pub(crate) fn restore_file_rows(c_ui: &AppWindow, c_model: ModelRc<FileRow>) {
    FILE_SELECTION.with_borrow_mut(FileSelectionTracker::reset);
    c_ui.set_files(c_model);
}

pub(crate) fn clear_file_rows(c_ui: &AppWindow) {
    FILE_SELECTION.with_borrow_mut(FileSelectionTracker::reset);
    c_ui.set_files(ModelRc::default());
}

// 关闭某会话上打开的文件弹窗 (改权限、改名、新建、删除、转到目录). 断线或换成新连接后关闭, 避免旧连接弹窗滞留或在新连接上误提交.
fn close_file_dialogs(c_ui: &AppWindow, c_session: &str) {
    let mut z_closed = false;
    if c_ui.get_permissions_session().as_str() == c_session && c_ui.get_permissions_editing() {
        c_ui.set_permissions_editing(false);
        z_closed = true;
    }
    if c_ui.get_rename_session().as_str() == c_session && c_ui.get_rename_editing() {
        c_ui.set_rename_editing(false);
        z_closed = true;
    }
    if c_ui.get_create_session().as_str() == c_session && c_ui.get_create_editing() {
        c_ui.set_create_editing(false);
        z_closed = true;
    }
    if c_ui.get_delete_session().as_str() == c_session && c_ui.get_delete_editing() {
        c_ui.set_delete_editing(false);
        z_closed = true;
    }
    if c_ui.get_active_session().as_str() == c_session {
        c_ui.set_goto_editing(false);
    }
    // 强行关闭正在提交中的文件弹窗时释放忙标志, 防止切到其他标签或重连后文件操作按钮永久锁死.
    if z_closed {
        c_ui.set_file_operation_busy(false);
    }
}
// 为针对文件列表的操作带上列表所属连接的代次 (见 LISTED_LINK); 只能在界面线程调用.
fn attach_listed_link(c_args: &mut Value) {
    if c_args.get("_link").is_none()
        && let Some(l_link) = LISTED_LINK.with_borrow(|c| c.get(string(c_args, "session_id")).copied())
    {
        c_args["_link"] = json!(l_link);
    }
}

pub(crate) fn invalidate_file_cache(c_ui: &AppWindow, c_session: &str) {
    FILE_CACHE.with_borrow_mut(|c| c.retain(|c| c.0.0 != c_session));
    TREE_CACHE.with_borrow_mut(|c| c.retain(|c, _| c.0 != c_session));
    if c_ui.get_active_session().as_str() == c_session {
        c_ui.set_file_request_generation(c_ui.get_file_request_generation().wrapping_add(1));
        c_ui.set_file_loading_path("".into());
        c_ui.set_tree_loading("".into());
        c_ui.set_remote_ready(false);
        c_ui.set_selected_remote("".into());
        c_ui.set_selected_files_count(0);
        c_ui.set_selected_file_paths("".into());
        TREE_REQUEST.with(|c| c.set(c.get().wrapping_add(1)));
    }
}

// 只让发生变化的目录失效 (上传、改名、删除等), 其他目录的缓存继续可用; 正在浏览该目录时重新读取.
// 其他标签的变化仍按整个会话失效, 切回时重新读取.
fn invalidate_dirs(c_ui: &AppWindow, c_session: &str, c_dirs: &[String]) {
    if c_ui.get_active_session().as_str() != c_session {
        c_ui.invoke_action("invalidate_files".into(), c_session.into());
        return;
    }
    // 收起的子树以祖先目录为键保存, 祖先的缓存中也含有变化的目录, 一并失效.
    let z_affects = |c_key: &str| c_dirs.iter().any(|c| c == c_key || c_key == "/" || c.starts_with(&format!("{}/", c_key.trim_end_matches('/'))));
    FILE_CACHE.with_borrow_mut(|c| c.retain(|c| c.0.0 != c_session || !c_dirs.contains(&c.0.1)));
    TREE_CACHE.with_borrow_mut(|c| c.retain(|c, _| c.0 != c_session || !z_affects(&c.1)));
    TREE_LOADED.with_borrow_mut(|c| c.retain(|c, _| c.0 != c_session || !c_dirs.contains(&c.1)));
    // 界面上已展开的变化目录 (包括正在浏览的) 收起并去掉旧子节点: 不依赖随后的列表读取成功, 用户切走或读取失败时,
    // 收起上级目录也不会把旧子树存回缓存. 正在浏览的目录在列表读取完成后会重新展开为最新内容.
    let mut z_nodes = c_ui.get_directory_tree().iter().collect::<Vec<_>>();
    let mut z_changed = false;
    for z_dir in c_dirs {
        z_changed |= collapse_tree_node(&mut z_nodes, z_dir);
    }
    if z_changed {
        c_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
    }
    // 废弃在途的旧读取: 变化前发出的列表、补全回包到达时不再写回旧内容, 随后重新读取.
    if c_dirs.iter().any(|c| c.as_str() == c_ui.get_browse_path().as_str()) {
        c_ui.set_file_request_generation(c_ui.get_file_request_generation().wrapping_add(1));
        c_ui.set_file_loading_path("".into());
        c_ui.set_remote_ready(false);
        c_ui.set_remote_listed_session("".into());
    }
    if c_dirs.iter().any(|c| c.as_str() == c_ui.get_tree_loading().as_str()) {
        c_ui.set_tree_loading("".into());
        TREE_REQUEST.with(|c| c.set(c.get().wrapping_add(1)));
    }
}

fn parent_dir(c_path: &str) -> String {
    if !c_path.starts_with('/') {
        return String::new();
    }
    match c_path.trim_end_matches('/').rsplit_once('/') {
        Some(("", _)) | None => "/".into(),
        Some((l_parent, _)) => l_parent.into(),
    }
}

fn cache_file_rows(c_ui: &AppWindow) {
    let z_key = (c_ui.get_active_session().to_string(), c_ui.get_browse_path().to_string());
    let z_rows = c_ui.get_files().iter().map(|c| FileRow { selected: false, ..c }).collect::<Vec<_>>();
    let z_label = c_ui.get_file_time_label();
    let z_bytes = z_rows
        .iter()
        .map(|c| 96 + c.path.len() + c.label.len() + c.name.len() + c.size_text.len() + c.kind_text.len() + c.modified_text.len() + c.permissions.len() + c.owner.len())
        .sum::<usize>();
    FILE_CACHE.with_borrow_mut(|c_cache| {
        c_cache.retain(|c| c.0 != z_key);
        c_cache.push_back((z_key, z_rows, z_label, z_bytes));
        // 目录数、总行数、估算字节数都有上限, 超出时先淘汰最久未看的目录.
        while c_cache.len() > FILE_CACHE_DIRS
            || (c_cache.len() > 1
                && (c_cache.iter().map(|c| c.1.len()).sum::<usize>() > FILE_CACHE_ROWS
                    || c_cache.iter().map(|c| c.3).sum::<usize>() > FILE_CACHE_BYTES))
        {
            c_cache.pop_front();
        }
    });
}

pub(crate) fn localize_file_time_label(c_label: &str) -> &'static str {
    match c_label {
        "修改时间 (UTC)" | "Modified (UTC)" => t("修改时间 (UTC)", "Modified (UTC)"),
        "修改时间 (服务器)" | "Modified (Server)" => t("修改时间 (服务器)", "Modified (Server)"),
        _ => t("修改时间", "Modified"),
    }
}

fn localize_file_kind(c_kind: &str) -> &'static str {
    match c_kind {
        "文件夹" | "Folder" => t("文件夹", "Folder"),
        "链接" | "Link" => t("链接", "Link"),
        _ => t("文件", "File"),
    }
}

pub(crate) fn localize_file_rows(c_rows: impl IntoIterator<Item = FileRow>) -> Vec<FileRow> {
    c_rows
        .into_iter()
        .map(|mut l_row| {
            let l_kind = localize_file_kind(l_row.kind_text.as_str());
            if l_row.kind_text.as_str() != l_kind {
                l_row.kind_text = l_kind.into();
                l_row.label = format!("{l_kind} {} {}", l_row.name, l_row.size_text).into();
            }
            l_row
        })
        .collect()
}

fn format_terminal_size(c_cols: i32, c_rows: i32) -> String {
    if is_en() {
        format!("{c_cols} × {c_rows}")
    } else {
        format!("{c_cols} 列 · {c_rows} 行")
    }
}

// MCP 自检代次: 切换语言或修改端口/开关时自增, 避免在途旧结果回写覆盖最新状态.
static MCP_CHECK_GEN: AtomicU64 = AtomicU64::new(0);

fn cached_file_rows(c_session: &str, c_path: &str) -> Option<(Vec<FileRow>, SharedString)> {
    FILE_CACHE.with_borrow(|c_cache| {
        c_cache
            .iter()
            .find(|c| c.0.0 == c_session && c.0.1 == c_path)
            .map(|c| (localize_file_rows(c.1.iter().cloned()), localize_file_time_label(c.2.as_str()).into()))
    })
}

include!(concat!(env!("OUT_DIR"), "/app_ui.rs"));

// 视图只处理展示和用户输入, 会话、凭据、传输及权限全部由后台管理.
pub fn run(
    c_backend: Arc<Backend>,
    c_runtime: tokio::runtime::Handle,
) -> anyhow::Result<()> {
    let z_settings = c_backend.settings_raw();
    // 建窗与首份状态快照并发执行, 避免首屏等待 250ms 定时器才出现连接与标签.
    let (z_init_tx, mut z_init_rx) = tokio::sync::oneshot::channel();
    {
        let l_backend = c_backend.clone();
        c_runtime.spawn_blocking(move || {
            let _ = z_init_tx.send(l_backend.state_snapshot());
        });
    }
    let z_ui = AppWindow::new()?;
    // 对外显示完整版本号, 如 Ver.1.9.1; 版本号只在 Cargo.toml 维护.
    z_ui.set_app_version(concat!("Ver.", env!("CARGO_PKG_VERSION")).into());
    let z_lang = i18n::from_code(&z_settings.language);
    i18n::set(z_lang);
    z_ui.set_language_index(z_lang as i32);
    let z_dark = z_settings.dark_theme;
    z_ui.set_theme_index(if z_dark { 0 } else { 1 });
    // 窗口已就绪时立即同步系统标题栏外观 (首次建窗后 native_drop::install 还会补调一次).
    crate::native_drop::apply_window_theme(z_ui.window(), !z_dark);
    z_ui.set_is_macos(cfg!(target_os = "macos"));
    restore_layout(&z_ui, &z_settings.layout);
    // 桌面界面启动即开启监控 (无论侧栏是否展开, 保证折叠态竖条实时更新且切标签瞬间可见连续网络曲线;
    // 所有已连接带终端的标签均在后台保活轻量采集, 仅前台标签定期采进程, 窗口最小化时全员暂停并保留快照).
    {
        let _l_guard = c_runtime.enter();
        c_backend.set_monitor_enabled(true);
    }
    // 恢复默认布局 (面板已在界面复位): 取消最大化, 窗口回到默认大小并在当前显示器居中, 保存的布局清为默认.
    let (z_backend, z_runtime, z_weak) = (c_backend.clone(), c_runtime.clone(), z_ui.as_weak());
    z_ui.on_reset_window(move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let z_window = z_ui.window();
        z_window.set_maximized(false);
        z_window.set_size(slint::LogicalSize::new(1240.0, 830.0));
        use slint::winit_030::WinitWindowAccessor;
        z_window.with_winit_window(|c_window| {
            let Some(l_monitor) = c_window.current_monitor() else { return; };
            let (l_origin, l_screen, l_scale) = (l_monitor.position(), l_monitor.size(), c_window.scale_factor());
            let l_x = l_origin.x + (l_screen.width as i32 - (1240.0 * l_scale) as i32).max(0) / 2;
            let l_y = l_origin.y + (l_screen.height as i32 - (830.0 * l_scale) as i32).max(0) / 2;
            c_window.set_outer_position(slint::winit_030::winit::dpi::PhysicalPosition::new(l_x, l_y));
        });
        // 分组展开状态不属于窗口布局, 恢复默认时保留.
        let z_default = json!({"width":0,"height":0,"maximized":false,"monitor_expanded":false,"monitor_width":260,"bottom_collapsed":true,"bottom_height":232,"bottom_page":0,"expanded_groups":current_expanded_groups(&z_ui)});
        match z_runtime.block_on(z_backend.call("set_layout", json!({"layout": z_default}), Actor::User)) {
            Ok(_) => notify(&z_ui, NOTE_OK, t("已恢复默认布局", "Layout reset to defaults")),
            Err(err) => notify(
                &z_ui,
                NOTE_ERROR,
                if is_en() { format!("Failed to save layout: {err:#}") } else { format!("保存布局失败: {err:#}") },
            ),
        }
    });
    // 关闭窗口先确认, 确认后保存窗口位置大小与面板布局 (下次启动恢复) 再退出.
    // macOS ⌘Q 同样通过 CloseRequested 走此确认流程; 若经系统直接结束事件循环, 退出后仍兜底补存布局.
    let z_layout_saved = Arc::new(AtomicBool::new(false));
    let (z_exit_runtime, z_exit_backend) = (c_runtime.clone(), c_backend.clone());
    let (z_backend, z_runtime, z_weak, z_saved_flag) = (c_backend.clone(), c_runtime.clone(), z_ui.as_weak(), z_layout_saved.clone());
    z_ui.window().on_close_requested(move || {
        static QUIT_DIALOG_OPEN: AtomicBool = AtomicBool::new(false);
        // 确认框已打开或排队中时再点关闭不重复弹出.
        if let Some(l_guard) = AtomicFlagGuard::try_acquire(&QUIT_DIALOG_OPEN) {
            let (l_backend, l_runtime, l_weak, l_saved) = (z_backend.clone(), z_runtime.clone(), z_weak.clone(), z_saved_flag.clone());
            z_runtime.spawn(async move {
                let l_ok = confirm_dialog(
                    &l_weak,
                    t("退出 HiPShell", "Quit HiPShell"),
                    t(
                        "确定退出 HiPShell? 所有连接会断开, 正在进行的传输和命令会中止.",
                        "Quit HiPShell? All sessions will disconnect and active transfers or commands will stop.",
                    ),
                    rfd::MessageLevel::Info,
                    t("退出", "Quit"),
                )
                .await;
                drop(l_guard);
                if l_ok {
                    let _ = l_weak.upgrade_in_event_loop(move |c_ui| {
                        save_layout(&c_ui, &l_runtime, &l_backend);
                        l_saved.store(true, Ordering::Release);
                        let _ = slint::quit_event_loop();
                    });
                }
            });
        }
        slint::CloseRequestResponse::KeepWindowShown
    });
    apply_mcp_settings(
        &z_ui,
        z_settings.mcp_enabled,
        u64::from(z_settings.mcp_port),
        &c_runtime.block_on(c_backend.mcp_status()),
    );
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    let z_weak = z_ui.as_weak();
    // 应用开关与端口: 后台立即启停或换端口, 结果回到设置页显示.
    z_ui.on_mcp_apply(move |c_enabled, c_port| {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let Some(z_port) = u16::try_from(c_port).ok().filter(|c| *c >= 1024) else {
            notify(&z_ui, NOTE_ERROR, t("端口需在 1024-65535 之间", "Port must be between 1024 and 65535"));
            return;
        };
        let (z_backend, z_weak) = (z_backend.clone(), z_weak.clone());
        z_runtime.spawn(async move {
            let z_result = z_backend.set_mcp(c_enabled, z_port).await;
            let _ = z_weak.upgrade_in_event_loop(move |c_ui| {
                let z_status = match z_result {
                    Ok(l_status) => l_status,
                    Err(err) => {
                        notify(&c_ui, NOTE_ERROR, friendly_error(&format!("{err:#}")));
                        return;
                    }
                };
                apply_mcp_settings(&c_ui, c_enabled, u64::from(z_port), &z_status);
                match &z_status {
                    Ok(_) => notify(&c_ui, NOTE_OK, t("MCP 服务已启动", "MCP server started")),
                    Err(_) if !c_enabled => notify(&c_ui, NOTE_OK, t("MCP 服务已关闭", "MCP server stopped")),
                    Err(err) => notify(&c_ui, NOTE_ERROR, friendly_error(err)),
                }
            });
        });
    });
    // MCP 自检: 在后台向本机端口握手, 结果回到设置页.
    let z_runtime = c_runtime.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_mcp_self_check(move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let Ok(z_port) = u16::try_from(z_ui.get_mcp_port()) else { return; };
        let z_gen = MCP_CHECK_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        z_ui.set_mcp_checking(true);
        let z_weak = z_weak.clone();
        z_runtime.spawn(async move {
            let (z_level, z_title, z_detail) = crate::mcp::self_check(z_port).await;
            let _ = z_weak.upgrade_in_event_loop(move |c_ui| {
                if MCP_CHECK_GEN.load(Ordering::Acquire) != z_gen {
                    return;
                }
                c_ui.set_mcp_checking(false);
                c_ui.set_mcp_check_level(z_level);
                c_ui.set_mcp_check_detail(z_detail.into());
                c_ui.set_mcp_check_title(z_title.into());
            });
        });
    });
    let z_font = if z_settings.terminal_font.is_empty() {
        if cfg!(target_os = "macos") { "Menlo" } else { "Consolas" }
    } else {
        z_settings.terminal_font.as_str()
    };
    let z_font_dir = crate::fonts::directory(c_backend.data_dir());
    // 启动仅按需注册当前选用的非系统字体, 全量等宽字体枚举与字体目录扫描延后至首次打开设置页.
    crate::fonts::register_startup_font(&z_font_dir, z_font);
    z_ui.set_terminal_font(z_font.into());
    z_ui.set_term_font_size(f64::from(z_settings.terminal_font_size).clamp(9.0, 28.0) as f32);
    let z_fonts_loaded = Rc::new(Cell::new(false));
    let z_weak = z_ui.as_weak();
    let z_prepare_dir = z_font_dir.clone();
    z_ui.on_prepare_fonts(move || {
        if z_fonts_loaded.replace(true) {
            return;
        }
        if let Some(l_ui) = z_weak.upgrade() {
            crate::fonts::register_downloaded(&z_prepare_dir);
            apply_fonts(&l_ui);
        }
    });
    // 状态栏按关键字区分错误提示, 错误保留更久并标红.
    let z_weak = z_ui.as_weak();
    z_ui.on_font_index(move |c_name| {
        z_weak.upgrade().and_then(|c| c.get_font_candidates().iter().position(|l| l == c_name)).map_or(-1, |c| c as i32)
    });
    let z_weak = z_ui.as_weak();
    z_ui.on_font_download(move |c_name| {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        set_font_state(&z_ui, &c_name, 1);
        let z_weak = z_weak.clone();
        let z_dir = z_font_dir.clone();
        // 下载与解压是阻塞的外部命令, 放在独立线程, 完成后回到界面线程注册并选中.
        std::thread::spawn(move || {
            let z_result = crate::fonts::download(&c_name, &z_dir);
            let _ = z_weak.upgrade_in_event_loop(move |c_ui| match z_result {
                Ok(l_files) => {
                    crate::fonts::register_files(&l_files);
                    apply_fonts(&c_ui);
                    // 已选用但此前未安装的字体: 先清空再设回, 让终端按新注册的字体重新测量格子.
                    if c_ui.get_terminal_font() == c_name {
                        c_ui.set_terminal_font("".into());
                        c_ui.set_terminal_font(c_name.clone());
                    }
                    c_ui.set_font_draft_index(c_ui.invoke_font_index(c_name.clone()));
                    c_ui.set_font_draft(c_name.clone());
                    notify(
                        &c_ui,
                        NOTE_OK,
                        if is_en() {
                            format!("{c_name} downloaded; click Apply to use")
                        } else {
                            format!("{c_name} 已下载, 点击应用即可使用")
                        },
                    );
                }
                Err(err) => {
                    set_font_state(&c_ui, &c_name, 0);
                    let l_err = friendly_error(&format!("{err:#}"));
                    notify(
                        &c_ui,
                        NOTE_ERROR,
                        if is_en() {
                            format!("Failed to download {c_name}: {l_err}")
                        } else {
                            format!("{c_name} 下载失败: {l_err}")
                        },
                    );
                }
            });
        });
    });
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_terminal_font_changed(move |c_family, c_size| {
        dispatch(&z_runtime, &z_backend, z_weak.clone(), "set_terminal_font", json!({"family":c_family.as_str(),"size":c_size}));
    });
    z_ui.set_tab_show_group(z_settings.tab_show_group);
    // 已保存的目录可能被移除, 保留设置并在下载时创建.
    let z_download_dir = (!z_settings.download_dir.is_empty() && std::path::Path::new(&z_settings.download_dir).is_absolute())
        .then(|| z_settings.download_dir.clone());
    z_ui.set_download_dir(z_download_dir.unwrap_or_else(desktop_dir).into());
    SHOW_GROUP.set(z_ui.get_tab_show_group());
    // 连接管理列宽: 配置中个数不对时用默认; 拖动松开后整组保存.
    let z_columns: [i32; 5] = if z_settings.connection_columns.len() == 5 {
        [
            z_settings.connection_columns[0] as i32,
            z_settings.connection_columns[1] as i32,
            z_settings.connection_columns[2] as i32,
            z_settings.connection_columns[3] as i32,
            z_settings.connection_columns[4] as i32,
        ]
    } else {
        crate::config::CONNECTION_COLUMNS.map(|c| c as i32)
    };
    z_ui.set_conn_col_host(z_columns[0]);
    z_ui.set_conn_col_port(z_columns[1]);
    z_ui.set_conn_col_user(z_columns[2]);
    z_ui.set_conn_col_auth(z_columns[3]);
    z_ui.set_conn_col_proxy(z_columns[4]);
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_conn_columns_changed(move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let z_columns = [z_ui.get_conn_col_host(), z_ui.get_conn_col_port(), z_ui.get_conn_col_user(), z_ui.get_conn_col_auth(), z_ui.get_conn_col_proxy()];
        dispatch(&z_runtime, &z_backend, z_weak.clone(), "set_connection_columns", json!({"columns":z_columns}));
    });
    z_ui.set_terminal_history_limit(z_settings.terminal_scrollback as i32);
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_terminal_history_changed(move |c_lines| {
        dispatch(&z_runtime, &z_backend, z_weak.clone(), "set_terminal_scrollback", json!({"lines":c_lines}));
    });
    let z_concurrency = z_settings.transfer_concurrency.clamp(1, crate::config::MAX_TRANSFER_CONCURRENCY);
    let z_batch = z_settings.transfer_batch.clamp(1, crate::config::MAX_TRANSFER_BATCH);
    z_ui.set_transfer_concurrency(z_concurrency as i32);
    z_ui.set_transfer_batch_limit(z_batch as i32);
    let (z_limits_tx, mut z_limits_rx) = tokio::sync::watch::channel((z_concurrency, z_batch));
    let z_weak = z_ui.as_weak();
    z_ui.on_transfer_limits_changed(move || {
        let Some(l_ui) = z_weak.upgrade() else { return; };
        let l_concurrency = (l_ui.get_transfer_concurrency().max(1) as u32).clamp(1, crate::config::MAX_TRANSFER_CONCURRENCY);
        let l_batch = (l_ui.get_transfer_batch_limit().max(1) as u32).clamp(1, crate::config::MAX_TRANSFER_BATCH);
        let _ = z_limits_tx.send((l_concurrency, l_batch));
    });
    let z_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    // 合并快速点击或键盘输入后再顺序落盘并调整并发槽位, 避免频繁写配置文件.
    c_runtime.spawn(async move {
        while z_limits_rx.changed().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let (l_concurrency, l_batch) = *z_limits_rx.borrow_and_update();
            if let Err(err) = z_backend
                .call("set_transfer_limits", json!({"concurrency":l_concurrency,"batch":l_batch}), Actor::User)
                .await
            {
                let l_err = friendly_error(&format!("{err}"));
                let l_message = if is_en() {
                    format!("Failed to save transfer settings: {l_err}")
                } else {
                    format!("传输设置保存失败: {l_err}")
                };
                let _ = z_weak.upgrade_in_event_loop(move |c_ui| notify(&c_ui, NOTE_ERROR, l_message));
            }
        }
    });
    let z_state: Arc<Mutex<Option<UserStateSnapshot>>> = Arc::new(Mutex::new(None));
    // 已渲染的终端画面: (会话, 序号, 滚动偏移).
    let z_sequence = Arc::new(Mutex::new((String::new(), u64::MAX, -1)));
    // 空闲早退上次已确认的终端元数据快照: (会话, 连接代次, 元数据序号, 目标行, 目标列).
    let z_last_seen: Arc<Mutex<Option<TerminalLastSeen>>> = Arc::new(Mutex::new(None));
    let z_view_generation = Arc::new(AtomicU64::new(0));
    let z_views = Rc::new(RefCell::new(crate::view_state::SessionViews::default()));
    let z_weak = z_ui.as_weak();
    z_ui.on_conflict_decided(move |c_choice| {
        if let Some(z_ui) = z_weak.upgrade() {
            z_ui.set_conflict_open(false);
            CONFLICT_ANSWER.with_borrow_mut(|c| {
                if let Some(l_answer) = c.take() { let _ = l_answer.send(c_choice); }
            });
            z_ui.invoke_restore_terminal_view();
        }
    });
    let (z_theme_tx, mut z_theme_rx) = tokio::sync::watch::channel(z_dark);
    let z_theme_weak = z_ui.as_weak();
    let z_theme_sequence = z_sequence.clone();
    let z_theme_last_seen = z_last_seen.clone();
    z_ui.on_theme_changed(move |c_index| {
        let z_light = c_index == 1;
        let _ = z_theme_tx.send(!z_light);
        if let Some(z_ui) = z_theme_weak.upgrade() {
            // 同步系统原生标题栏与边框外观, 并使当前终端视口缓存失效以立即重绘新主题 ANSI 16 色.
            crate::native_drop::apply_window_theme(z_ui.window(), z_light);
            z_theme_sequence.lock().unwrap().0.clear();
            *z_theme_last_seen.lock().unwrap() = None;
            z_ui.invoke_terminal_refresh();
        }
    });
    let z_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    // 只保留最新主题选择并顺序保存, 避免快速切换时写入顺序颠倒或阻塞界面.
    c_runtime.spawn(async move {
        while z_theme_rx.changed().await.is_ok() {
            let z_dark = *z_theme_rx.borrow_and_update();
            if let Err(err) = z_backend
                .call("set_theme", json!({"dark_theme":z_dark}), Actor::User)
                .await
            {
                let z_err = friendly_error(&format!("{err}"));
                let z_message = if is_en() {
                    format!("Failed to save theme: {z_err}")
                } else {
                    format!("主题保存失败: {z_err}")
                };
                let _ = z_weak.upgrade_in_event_loop(move |c_ui| notify(&c_ui, NOTE_ERROR, z_message));
            }
        }
    });
    let z_nic_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_network_interface_changed(move || {
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        let z_name = if z_ui.get_network_interface_index() > 0 {
            z_ui.get_network_interfaces()
                .row_data(z_ui.get_network_interface_index() as usize)
                .unwrap_or_default()
        } else {
            SharedString::default()
        };
        z_ui.set_network_interface_name(z_name);
        let z_active = z_ui.get_active_session();
        let z_snap = z_nic_backend.monitor_snapshot(z_active.as_str());
        if z_ui.get_monitor_expanded() {
            apply_monitor_history(&z_ui, z_snap.data.as_deref());
        }
    });
    let z_sort_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_process_sort_changed(move || {
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        let z_active = z_ui.get_active_session();
        let z_snap = z_sort_backend.monitor_snapshot(z_active.as_str());
        if z_ui.get_monitor_expanded() {
            apply_monitor_processes(&z_ui, z_snap.data.as_deref());
            let z_proc_key = (
                z_active.to_string(),
                z_snap.link,
                z_snap.data.as_ref().map_or(0, |c| c.processes_rev),
                z_snap.data.is_some(),
                z_ui.get_process_sort(),
            );
            MONITOR_RENDER_CACHE.with_borrow_mut(|c| c.proc_key = Some(z_proc_key));
        }
    });
    // 侧栏收起时后台监控照常运行以驱动折叠栏 MiniBar, 仅跳过曲线/进程/MCP 详情渲染; 展开瞬间从强类型缓存立即补刷.
    let z_snapshot = z_state.clone();
    let z_toggle_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    z_ui.on_monitor_toggled(move |c_expanded| {
        if !c_expanded {
            return;
        }
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        if let Ok(l_state) = z_snapshot.lock()
            && let Some(l_snap) = l_state.as_ref()
        {
            apply_mcp_status(&z_ui, &l_snap.mcp_status);
        }
        let z_active = z_ui.get_active_session();
        let z_mon = z_toggle_backend.monitor_snapshot(z_active.as_str());
        apply_monitor_view(&z_ui, z_active.as_str(), &z_mon, true);
    });
    let z_answers = Arc::new(Mutex::new(Vec::<String>::new()));
    // 语言切换: 立即更新全局语言并按缓存状态重建文案, 再顺序落盘.
    let (z_lang_tx, mut z_lang_rx) = tokio::sync::watch::channel(z_lang);
    let z_weak = z_ui.as_weak();
    let z_lang_state = z_state.clone();
    let z_lang_answers = z_answers.clone();
    let z_lang_backend = c_backend.clone();
    z_ui.on_language_changed(move |c_index| {
        let z_next = if c_index == 1 { i18n::Lang::En } else { i18n::Lang::Zh };
        i18n::set(z_next);
        if let Some(z_ui) = z_weak.upgrade() {
            let l_state = z_lang_state.lock().unwrap_or_else(PoisonError::into_inner).clone();
            refresh_language_ui(&z_ui, l_state.as_ref(), &z_lang_answers, &z_lang_backend);
        }
        let _ = z_lang_tx.send(z_next);
    });
    let z_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    c_runtime.spawn(async move {
        while z_lang_rx.changed().await.is_ok() {
            let l_next = *z_lang_rx.borrow_and_update();
            if let Err(err) = z_backend
                .call("set_language", json!({"language": i18n::code(l_next)}), Actor::User)
                .await
            {
                let l_err = friendly_error(&format!("{err}"));
                let l_message = if is_en() {
                    format!("Failed to save language: {l_err}")
                } else {
                    format!("语言保存失败: {l_err}")
                };
                let _ = z_weak.upgrade_in_event_loop(move |c_ui| notify(&c_ui, NOTE_ERROR, l_message));
            }
        }
    });
    // 显示分组: 立即按上次状态重建各处服务器名称 (状态没变化时轮询不会重新应用), 再保存设置.
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    let z_weak = z_ui.as_weak();
    let z_last_state = z_state.clone();
    let z_group_answers = z_answers.clone();
    z_ui.on_tab_show_group_changed(move |c_show| {
        SHOW_GROUP.set(c_show);
        if let Some(z_ui) = z_weak.upgrade() {
            let l_state = z_last_state.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(l_snap) = l_state.as_ref() {
                apply_state_snapshot(&z_ui, l_snap, None, &z_group_answers, Some(&z_backend), false);
            }
        }
        dispatch(&z_runtime, &z_backend, z_weak.clone(), "set_tab_show_group", json!({"show":c_show}));
    });
    let z_weak = z_ui.as_weak();
    z_ui.on_file_selection(move |c_file, c_toggle, c_range, c_context| {
        if let Some(z_ui) = z_weak.upgrade() {
            select_remote_files(&z_ui, c_file.path.as_str(), c_toggle, c_range, c_context);
        }
    });
    let z_weak = z_ui.as_weak();
    z_ui.on_file_command(move |c_action, c_file| {
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        if !z_ui.get_remote_ready() || z_ui.get_selected_files_count() != 1 {
            return;
        }
        z_ui.set_file_operation_error("".into());
        if c_action == "permissions" {
            let z_mode = c_file.mode as u32;
            let (z_owner, z_group) = c_file.owner.as_str().split_once('/').unwrap_or(("—", "—"));
            z_ui.set_permissions_owner(z_owner.into());
            z_ui.set_permissions_group(z_group.into());
            z_ui.set_owner_read(z_mode & 0o400 != 0);
            z_ui.set_owner_write(z_mode & 0o200 != 0);
            z_ui.set_owner_execute(z_mode & 0o100 != 0);
            z_ui.set_group_read(z_mode & 0o040 != 0);
            z_ui.set_group_write(z_mode & 0o020 != 0);
            z_ui.set_group_execute(z_mode & 0o010 != 0);
            z_ui.set_other_read(z_mode & 0o004 != 0);
            z_ui.set_other_write(z_mode & 0o002 != 0);
            z_ui.set_other_execute(z_mode & 0o001 != 0);
            z_ui.set_permissions_path(c_file.path);
            z_ui.set_permissions_session(z_ui.get_active_session());
            z_ui.set_permissions_editing(true);
        } else if c_action == "rename" {
            z_ui.set_rename_path(c_file.path);
            z_ui.set_rename_name(c_file.name);
            z_ui.set_rename_session(z_ui.get_active_session());
            z_ui.set_rename_editing(true);
        }
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    z_ui.on_terminal_selection(move |c_row, c_col, c_end_row, c_end_col, c_word| {
        if let Some(z_ui) = z_weak.upgrade() {
            select_terminal_text(&z_ui, &z_backend, c_row, c_col, c_end_row, c_end_col, c_word);
        }
    });
    z_ui.on_accepts_files(|c_data| c_data.has_file_paths());
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    z_ui.on_drop_files(move |c_data| {
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        if !z_ui.get_remote_ready() || z_ui.get_modal_open() {
            return;
        }
        // 拖放落在传输浮层外的文件区时自动收起浮层 (落点已在 native-drop-target 排除浮层区域).
        if z_ui.get_transfers_open() {
            z_ui.set_transfers_open(false);
        }
        let Ok(z_paths) = c_data.file_paths() else {
            notify(&z_ui, NOTE_ERROR, t("无法读取拖拽文件路径", "Unable to read dropped file paths"));
            return;
        };
        let z_limit = z_ui.get_transfer_batch_limit().max(1) as usize;
        let z_paths = z_paths
            .take(z_limit + 1)
            .map(std::path::Path::to_path_buf)
            .collect::<Vec<_>>();
        let z_session = z_ui.get_active_session().to_string();
        let z_link = LISTED_LINK.with_borrow(|c| c.get(&z_session).copied());
        upload_paths(
            &z_runtime,
            &z_backend,
            z_weak.clone(),
            z_session,
            z_link,
            z_ui.get_browse_path().to_string(),
            z_paths,
            z_limit,
        );
    });
    let (z_input_tx, mut z_input_rx) = tokio::sync::mpsc::channel::<(String, TerminalInputMsg, (u64, u64))>(256);
    // 各标签的输入代次: 重连、断开、开关终端时加一. 输入在界面线程入队时就记下代次, 与代次变更先后一致;
    // 之前排队未发出的输入 (如大段粘贴的剩余部分) 随之作废, 不会进入同一标签 ID 下的新终端.
    let z_input_epochs: InputEpochs = Arc::new(Mutex::new(HashMap::new()));
    let z_input: InputQueue = (z_input_tx, z_input_epochs.clone());
    let z_backend = c_backend.clone();
    let z_weak = z_ui.as_weak();
    let z_epochs = z_input_epochs.clone();
    // 输入先进总队列, 再按标签分发到各自的发送任务: 同一标签保持顺序并合并连续键入,
    // 某个标签发送受阻 (大量粘贴或服务器卡住) 时不影响其他标签. Close 消息表示标签已关闭, 结束其发送任务.
    c_runtime.spawn(async move {
        let mut z_workers: HashMap<String, tokio::sync::mpsc::Sender<(TerminalInputMsg, (u64, u64))>> = HashMap::new();
        while let Some((z_session, z_msg, z_epoch)) = z_input_rx.recv().await {
            z_workers.retain(|_, c| !c.is_closed());
            if matches!(z_msg, TerminalInputMsg::Close) {
                z_workers.remove(&z_session);
                continue;
            }
            if matches!(&z_msg, TerminalInputMsg::Text(l_s) if l_s.is_empty())
                || matches!(&z_msg, TerminalInputMsg::RawBytes(l_b) if l_b.is_empty())
            {
                continue;
            }
            let z_worker = z_workers.entry(z_session.clone()).or_insert_with(|| {
                let (l_tx, l_rx) = tokio::sync::mpsc::channel::<(TerminalInputMsg, (u64, u64))>(256);
                tokio::spawn(terminal_input_worker(z_backend.clone(), z_weak.clone(), z_session.clone(), z_epochs.clone(), l_rx));
                l_tx
            });
            if z_worker.try_send((z_msg, z_epoch)).is_err() {
                show_notice(z_weak.clone(), NOTE_WARN, input_queue_full_notice().into());
            }
        }
    });
    let z_weak = z_ui.as_weak();
    let z_tx = z_input.clone();
    let z_runtime = c_runtime.clone();
    let z_paste_state = z_state.clone();
    z_ui.on_terminal_input(move |c_data, c_pasted| {
        if let Some(z_ui) = z_weak.upgrade() {
            // 粘贴的换行统一为回车: Windows 剪贴板为 \r\n, 原样发送会让每行多执行一次空回车.
            let z_text = if c_pasted { c_data.replace("\r\n", "\r").replace('\n', "\r") } else { c_data.to_string() };
            // 多行粘贴先确认 (全屏程序如 vim 除外): 误粘贴的大段内容在 Shell 里可能逐行执行.
            let z_lines = z_text.trim_end_matches('\r').matches('\r').count() + 1;
            let z_confirm = c_pasted && z_lines > 1 && !z_ui.get_alternate_screen();
            // 发送时按当时的粘贴模式编码 (确认弹窗期间远端可能切换模式).
            let z_encode = move |c_ui: &AppWindow, c_text: String| if c_ui.get_bracketed_paste() && c_pasted {
                // 迭代剥离嵌套的结束标记 (如 \x1b[\x1b[201~201~), 防止粘贴文本提前结束粘贴模式后被当作按键执行.
                format!("\u{1b}[200~{}\u{1b}[201~", strip_bracketed_paste_end(&c_text))
            } else {
                c_text
            };
            let z_session = z_ui.get_active_session().to_string();
            if !z_confirm {
                enqueue_or_warn(&z_ui, &z_tx, z_session, TerminalInputMsg::Text(z_encode(&z_ui, z_text)), 0);
                return;
            }
            static PASTE_DIALOG_OPEN: AtomicBool = AtomicBool::new(false);
            let Some(z_paste_guard) = AtomicFlagGuard::try_acquire(&PASTE_DIALOG_OPEN) else {
                return;
            };
            // 弹窗期间标签可能已重连、终端重开 (界面或 MCP 发起) 或切到别的标签: 记下会话代次、终端代次与输入代次,
            // 确认时不一致就不发送; 终端代次再随输入交给后台核对, 覆盖界面状态尚未刷新的间隙.
            let z_link = |c_state: &Mutex<Option<UserStateSnapshot>>, c_id: &str| {
                c_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .and_then(|c| {
                        json_array(&c.sessions)
                            .iter()
                            .find(|l| string(l, "session_id") == c_id)
                            .map(|l| (number(l, "link"), l.get("terminal").and_then(Value::as_u64).unwrap_or(0)))
                    })
                    .unwrap_or_default()
            };
            let z_mark = (z_link(&z_paste_state, &z_session), z_tx.1.lock().unwrap().get(&z_session).copied().unwrap_or(0));
            let (z_tx, z_weak, z_paste_state) = (z_tx.clone(), z_weak.clone(), z_paste_state.clone());
            z_runtime.spawn(async move {
                let l_desc = if is_en() {
                    format!("Paste {z_lines} lines into the terminal? Commands may run line by line.")
                } else {
                    format!("要粘贴的内容有 {z_lines} 行, 在 Shell 中可能逐行执行. 确定粘贴到终端?")
                };
                let l_confirmed = confirm_dialog(
                    &z_weak,
                    t("粘贴多行内容", "Paste Multiple Lines"),
                    l_desc,
                    rfd::MessageLevel::Warning,
                    t("粘贴", "Paste"),
                )
                .await;
                drop(z_paste_guard);
                if l_confirmed {
                    let _ = z_weak.upgrade_in_event_loop(move |c_ui| {
                        let l_mark = (z_link(&z_paste_state, &z_session), z_tx.1.lock().unwrap().get(&z_session).copied().unwrap_or(0));
                        if c_ui.get_active_session().as_str() != z_session || l_mark != z_mark {
                            notify(&c_ui, NOTE_WARN, t("终端已切换或重新连接, 粘贴已取消", "Terminal changed or reconnected; paste cancelled"));
                            return;
                        }
                        enqueue_or_warn(&c_ui, &z_tx, z_session, TerminalInputMsg::Text(z_encode(&c_ui, z_text)), z_mark.0.1);
                    });
                }
            });
        }
    });
    let z_weak = z_ui.as_weak();
    let z_tx = z_input.clone();
    z_ui.on_terminal_wheel(move |c_lines, c_row, c_col, c_modifiers| {
        let Some(z_ui) = z_weak.upgrade() else { return false; };
        let z_msg = terminal_wheel_payload(c_lines, c_row, c_col, c_modifiers, z_ui.get_mouse_mode(), z_ui.get_application_cursor());
        enqueue_or_warn(&z_ui, &z_tx, z_ui.get_active_session().to_string(), z_msg, 0);
        true
    });
    let z_weak = z_ui.as_weak();
    let z_tx = z_input.clone();
    z_ui.on_terminal_pointer(move |c_code, c_row, c_col, c_release| {
        let Some(z_ui) = z_weak.upgrade() else { return false; };
        let z_mode = z_ui.get_mouse_mode();
        if z_mode == 0 {
            return false;
        }
        let z_msg = terminal_mouse_payload(c_code, c_row, c_col, c_release, z_mode);
        enqueue_input_msg(&z_tx, z_ui.get_active_session().to_string(), z_msg, 0)
    });
    let z_weak = z_ui.as_weak();
    let z_tx = z_input.clone();
    z_ui.on_terminal_key(move |c_text, c_control, c_alt, c_shift, c_meta| {
        let Some(z_ui) = z_weak.upgrade() else {
            return 0;
        };
        match resolve_terminal_key_action(
            &c_text,
            c_control,
            c_alt,
            c_shift,
            c_meta,
            z_ui.get_application_cursor(),
            z_ui.get_modified_keys(),
            cfg!(target_os = "macos"),
        ) {
            TerminalKeyAction::Pass => 0,
            TerminalKeyAction::Swallow => 2,
            TerminalKeyAction::Send(z_data) => {
                enqueue_or_warn(&z_ui, &z_tx, z_ui.get_active_session().to_string(), TerminalInputMsg::Text(z_data), 0);
                1
            }
        }
    });
    let z_weak = z_ui.as_weak();
    let z_snapshot = z_state.clone();
    let (z_backend, z_runtime) = (c_backend.clone(), c_runtime.clone());
    z_ui.on_edit_connection(move |c_id| {
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        let z_state = z_snapshot.lock().unwrap_or_else(PoisonError::into_inner);
        let z_connection = z_state
            .as_ref()
            .and_then(|c| {
                json_array(&c.connections)
                    .iter()
                    .find(|c_item| string(c_item, "id") == c_id.as_str())
                    .cloned()
            })
            .unwrap_or(json!({}));
        z_ui.set_edit_id(c_id.clone());
        z_ui.set_edit_name(string(&z_connection, "name").into());
        z_ui.set_edit_host(string(&z_connection, "host").into());
        z_ui.set_edit_port(
            z_connection
                .get("port")
                .and_then(Value::as_u64)
                .unwrap_or(22)
                .to_string()
                .into(),
        );
        z_ui.set_edit_user(
            z_connection
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("root")
                .into(),
        );
        let z_group: SharedString = if c_id.is_empty() {
            z_ui.get_selected_connection_group()
        } else if string(&z_connection, "group").is_empty() {
            "默认".into()
        } else {
            string(&z_connection, "group").into()
        };
        z_ui.set_edit_group_index(z_ui.get_connection_groups().iter().position(|c| c == z_group).unwrap_or(0) as i32);
        z_ui.set_edit_group(z_group);
        z_ui.set_edit_auth(match string(&z_connection, "auth") {
            "private_key" => 1,
            "keyboard_interactive" => 2,
            _ => 0,
        });
        z_ui.set_edit_key_path(string(&z_connection, "private_key_path").into());
        z_ui.set_edit_mcp(boolean(&z_connection, "mcp_allowed"));
        z_ui.set_edit_proxy_id(string(&z_connection, "proxy_id").into());
        refresh_edit_proxy_choices(&z_ui);
        let z_admin = match string(&z_connection, "admin_password") { "login" => 1, "custom" => 2, _ => 0 };
        z_ui.set_edit_admin(z_admin);
        z_ui.set_edit_admin_saved(z_admin == 2);
        // 已有连接回填保存的密码, 密码框可用眼睛按钮查看; 只读本机连接文件, 很快, 直接同步取.
        let z_secrets = if c_id.is_empty() {
            Value::Null
        } else {
            z_runtime.block_on(z_backend.call("connection_secrets", json!({"id":c_id.as_str()}), Actor::User)).unwrap_or_default()
        };
        z_ui.set_edit_password(string(&z_secrets, "password").into());
        z_ui.set_edit_admin_password(string(&z_secrets, "admin_password").into());
        z_ui.set_editing(true);
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    z_ui.on_save_connection(move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let Ok(z_port) = z_ui.get_edit_port().parse::<u16>() else { z_ui.set_form_error(t("请输入有效端口 (1-65535)", "Enter a valid port (1-65535)").into()); return; };
        let z_id = if z_ui.get_edit_id().is_empty() { uuid::Uuid::new_v4().to_string() } else { z_ui.get_edit_id().to_string() };
        let mut z_args = json!({"connection":{"id":z_id,"name":if z_ui.get_edit_name().trim().is_empty() { z_ui.get_edit_host().to_string() } else { z_ui.get_edit_name().to_string() },"host":z_ui.get_edit_host().to_string(),"port":z_port,"username":z_ui.get_edit_user().to_string(),"group":z_ui.get_edit_group().to_string(),"auth":match z_ui.get_edit_auth(){1=>"private_key",2=>"keyboard_interactive",_=>"password"},"private_key_path":if z_ui.get_edit_key_path().is_empty(){None}else{Some(z_ui.get_edit_key_path().to_string())},"mcp_allowed":z_ui.get_edit_mcp(),"proxy_id":Some(z_ui.get_edit_proxy_id().to_string()).filter(|c| !c.is_empty()),"admin_password":match z_ui.get_edit_admin(){1=>"login",2=>"custom",_=>"none"}}});
        if !z_ui.get_edit_password().is_empty() { z_args["password"] = Value::String(z_ui.get_edit_password().to_string()); }
        if z_ui.get_edit_admin() == 2 && !z_ui.get_edit_admin_password().is_empty() { z_args["admin_password"] = Value::String(z_ui.get_edit_admin_password().to_string()); }
        // 保存成功或取消关闭弹窗时再清密码框, 避免校验失败留框后用户修正字段再次保存时静默丢失已填密码.
        dispatch(&z_runtime, &z_backend, z_weak.clone(), "save_connection", z_args);
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    z_ui.on_save_proxy(move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let Ok(z_port) = z_ui.get_proxy_edit_port().trim().parse::<u16>() else { z_ui.set_proxy_form_error(t("请输入有效端口 (1-65535)", "Enter a valid port (1-65535)").into()); return; };
        let mut z_args = json!({"proxy":{"id":z_ui.get_proxy_edit_id().to_string(),"name":z_ui.get_proxy_edit_name().to_string(),"kind":if z_ui.get_proxy_edit_kind() == 1 { "http" } else { "socks5" },"host":z_ui.get_proxy_edit_host().to_string(),"port":z_port,"username":z_ui.get_proxy_edit_user().trim().to_string()}});
        // 密码留空保持原值; 去掉用户名时一并清除密码.
        if !z_ui.get_proxy_edit_password().is_empty() {
            z_args["password"] = Value::String(z_ui.get_proxy_edit_password().to_string());
        } else if z_ui.get_proxy_edit_user().trim().is_empty() {
            z_args["password"] = Value::String(String::new());
        }
        // 保存成功或取消关闭弹窗时再清密码框, 避免校验失败留框时密码被提前清空.
        dispatch(&z_runtime, &z_backend, z_weak.clone(), "save_proxy", z_args);
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    z_ui.on_list_drop(move |c_list, c_from, c_to| {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let z_request = match c_list.as_str() {
            "conn" => connection_drop(&z_ui, c_from as usize, c_to as usize),
            "cmdgroup" => {
                let mut l_groups = z_ui.get_command_groups().iter().map(|c| c.to_string()).collect::<Vec<_>>();
                move_item(&mut l_groups, c_from as usize, c_to as usize).then(|| ("reorder_commands", json!({"groups":l_groups})))
            }
            "cmd" => {
                // 只在当前分组内拖动: 把源命令放到目标位置的命令之前 (或分组最后一条之后), 其余分组顺序不变.
                let l_visible = z_ui.get_visible_commands().iter().map(|c| c.id.to_string()).collect::<Vec<_>>();
                let mut l_all = z_ui.get_quick_commands().iter().map(|c| c.id.to_string()).collect::<Vec<_>>();
                let (l_from, l_to) = (c_from as usize, c_to as usize);
                (l_from < l_visible.len() && l_to <= l_visible.len() && l_to != l_from && l_to != l_from + 1).then(|| {
                    l_all.retain(|c| *c != l_visible[l_from]);
                    let l_at = match l_visible.get(l_to) {
                        Some(l_next) => l_all.iter().position(|c| c == l_next).unwrap_or(l_all.len()),
                        None => l_all.iter().position(|c| *c == l_visible[l_visible.len() - 1]).map_or(l_all.len(), |c| c + 1),
                    };
                    l_all.insert(l_at, l_visible[l_from].clone());
                    ("reorder_commands", json!({"order":l_all}))
                })
            }
            "tab" => {
                // 先在界面上移动标签, 再通知后台按 before (新位置后一个标签) 调整顺序.
                let mut l_rows = z_ui.get_sessions().iter().collect::<Vec<_>>();
                let l_id = l_rows.get(c_from as usize).map(|c| c.id.clone()).unwrap_or_default();
                move_item(&mut l_rows, c_from as usize, c_to as usize).then(|| {
                    let l_at = l_rows.iter().position(|c| c.id == l_id).unwrap_or(0);
                    let l_before = l_rows.get(l_at + 1).map(|c| c.id.to_string()).unwrap_or_default();
                    z_ui.set_sessions(update_rows(z_ui.get_sessions(), l_rows));
                    ("move_tab", json!({"session_id":l_id.as_str(),"before":l_before}))
                })
            }
            _ => None,
        };
        if let Some((z_method, z_args)) = z_request {
            dispatch(&z_runtime, &z_backend, z_weak.clone(), z_method, z_args);
        }
    });
    let z_weak = z_ui.as_weak();
    let z_snapshot = z_state.clone();
    z_ui.on_edit_command(move |c_id| {
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        let z_state = z_snapshot.lock().unwrap_or_else(PoisonError::into_inner);
        let z_command = z_state.as_ref().and_then(|c| {
            json_array(&c.quick_commands)
                .iter()
                .find(|l| string(l, "id") == c_id.as_str())
        });
        z_ui.set_saved_command_id(c_id);
        z_ui.set_saved_command_name(z_command.map(|c| string(c, "name")).unwrap_or("").into());
        let z_group = z_command
            .map(|c| SharedString::from(string(c, "group")))
            .unwrap_or_else(|| z_ui.get_selected_command_group());
        let z_index = z_ui.get_command_groups().iter().position(|c| c == z_group).unwrap_or(0);
        z_ui.set_saved_command_group_index(z_index as i32);
        z_ui.set_saved_command_text(z_command.map(|c| string(c, "command")).unwrap_or("").into());
        z_ui.set_command_editing(true);
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    z_ui.on_save_command(move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let z_group = z_ui.get_command_groups().row_data(z_ui.get_saved_command_group_index().max(0) as usize).unwrap_or_else(|| "默认".into());
        let z_args = json!({"command":{"id":z_ui.get_saved_command_id().to_string(),"name":z_ui.get_saved_command_name().to_string(),"group":z_group.to_string(),"command":z_ui.get_saved_command_text().to_string()}});
        dispatch(&z_runtime,&z_backend,z_weak.clone(),"save_saved_command",z_args);
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    let z_auth_answers = z_answers.clone();
    let z_action_tx = z_input.clone();
    let z_view_sequence = z_sequence.clone();
    let z_view_last_seen = z_last_seen.clone();
    let z_view_snapshot = z_state.clone();
    let z_activation_generation = z_view_generation.clone();
    z_ui.on_action(move |c_method,c_arg| {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        // 返回上级目录与手动转到目录就地改写为读取目录: 在本回调里再次 invoke_action 会被 Slint 忽略 (回调执行期间处理函数被暂时取出).
        let (c_method, c_arg) = if c_method == "remote_parent" {
            let l_path = z_ui.get_browse_path();
            let l_parent = l_path.trim_end_matches('/').rsplit_once('/').map(|(p, _)| if p.is_empty() { "/" } else { p }).unwrap_or("/");
            (SharedString::from("list_files"), SharedString::from(l_parent))
        } else if c_method == "goto_files" {
            let l_trimmed = c_arg.trim();
            if l_trimmed.is_empty() {
                return;
            }
            (SharedString::from("list_files"), SharedString::from(l_trimmed))
        } else {
            (c_method, c_arg)
        };
        let z_session = z_ui.get_active_session().to_string();
        let z_arg = c_arg.to_string();
        // 换连接或终端前作废该标签尚未发出的输入; 关闭标签时结束其发送任务.
        if matches!(c_method.as_str(), "connect_tab" | "reconnect" | "connect_tab_files" | "open_terminal" | "close_terminal" | "disconnect_keep" | "disconnect") {
            *z_action_tx.1.lock().unwrap().entry(z_arg.clone()).or_default() += 1;
            if c_method == "disconnect" {
                enqueue_input_msg(&z_action_tx, z_arg.clone(), TerminalInputMsg::Close, 0);
            }
        }
        if c_method == "show_session" {
            if z_views.borrow_mut().activate(&z_ui, &z_arg) {
                TREE_CACHE.with_borrow_mut(|c| c.retain(|c, _| c.0 == z_arg));
                z_activation_generation.fetch_add(1, Ordering::Relaxed);
                z_ui.set_view_generation(z_ui.get_view_generation().wrapping_add(1));
                z_ui.invoke_restore_terminal_view();
                // 缓存只用于立即显示, 切回后必须重新取一页; 仍保留滚动偏移, 不把历史浏览推到底部.
                *z_view_sequence.lock().unwrap() = (String::new(), u64::MAX, -1);
                *z_view_last_seen.lock().unwrap() = None;
                // 从最近状态快照与后端强类型监控实时快照立即回填连接 ID、断开原因与完整监控曲线 (try_lock 避开 apply_state 重入死锁);
                // 后台保活标签切入瞬间零等待直接展示历史曲线与资源用量, 新建标签则立即同步初始状态并清空上一标签残留.
                let l_mon = z_backend.monitor_snapshot(&z_arg);
                if let Ok(l_state) = z_view_snapshot.try_lock()
                    && let Some(l_snap) = l_state.as_ref()
                {
                    let l_sessions = json_array(&l_snap.sessions);
                    if l_sessions.iter().any(|c| string(c, "session_id") == z_arg) {
                        apply_active_session(
                            &z_ui,
                            l_sessions,
                            json_array(&l_snap.connections),
                            &z_arg,
                            Some(&l_mon),
                            true,
                        );
                    } else {
                        apply_monitor_view(&z_ui, &z_arg, &l_mon, true);
                    }
                } else {
                    apply_monitor_view(&z_ui, &z_arg, &l_mon, true);
                }
                z_ui.invoke_terminal_refresh();
            }
            return;
        }
        if c_method == "retain_views" { z_views.borrow_mut().retain(&z_ui); return; }
        if c_method == "edit_tab_connection" {
            // 先取出连接 ID 并核对对应配置是否仍存在, 已删除配置时不再打开空白编辑框.
            let (l_id, l_exists) = z_view_snapshot
                .lock()
                .ok()
                .and_then(|c| {
                    let l_snap = c.as_ref()?;
                    let l_cid = json_array(&l_snap.sessions)
                        .iter()
                        .find(|l| string(l, "session_id") == z_arg)
                        .map(|l| string(l, "connection_id").to_owned())
                        .filter(|l| !l.is_empty());
                    let l_has = l_cid.as_deref().is_some_and(|l_id| {
                        json_array(&l_snap.connections).iter().any(|l_conn| string(l_conn, "id") == l_id)
                    });
                    Some((l_cid, l_has))
                })
                .unwrap_or((None, false));
            match (l_id, l_exists) {
                (Some(l_id), true) => z_ui.invoke_edit_connection(l_id.into()),
                (Some(_), false) => notify(
                    &z_ui,
                    NOTE_WARN,
                    t(
                        "该连接配置已删除, 当前标签可继续使用",
                        "Host configuration was deleted; this tab remains usable",
                    ),
                ),
                (None, _) => notify(&z_ui, NOTE_WARN, t("该标签没有对应的连接配置", "This tab has no saved host configuration")),
            }
            return;
        }
        if c_method == "tree_collapse_all" {
            // 全部收起时先作废在途目录树展开请求, 并撤回尚未刷新完成的过期缓存预览子树, 防止迟到回包撑开或污染缓存.
            let mut z_nodes = z_ui.get_directory_tree().iter().collect::<Vec<_>>();
            let z_loading = z_ui.get_tree_loading();
            if !z_loading.is_empty() {
                z_ui.set_tree_loading("".into());
                TREE_REQUEST.with(|c| c.set(c.get().wrapping_add(1)));
                collapse_tree_node(&mut z_nodes, z_loading.as_str());
            }
            // 与单个目录收起一样保留子树, 再展开根目录时直接恢复.
            if let Some(l_root) = z_nodes.first().filter(|_| z_nodes.len() > 1) {
                let l_key = (z_session.clone(), l_root.path.to_string());
                let l_subtree = z_nodes[1..].to_vec();
                let l_loaded = TREE_LOADED.with_borrow(|c| c.get(&l_key).copied()).unwrap_or_else(tree_expired);
                TREE_CACHE.with_borrow_mut(|c| { c.insert(l_key, (l_subtree, l_loaded)); });
            }
            let z_root = z_nodes.into_iter().next().map(|c| DirectoryRow { expanded: false, ..c });
            z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_root.into_iter().collect::<Vec<_>>())));
            z_ui.set_tree_scroll_y(0.0);
            return;
        }
        if c_method == "invalidate_files" || c_method == "discard_files" {
            // 会话已换成新连接: 针对旧列表打开的文件弹窗一并关闭, 不能在新连接上确认;
            // 同标签重连归零滚动偏移并清帧序号, 保留既有终端内容与历史并由新帧平滑衔接分隔线.
            if c_method == "discard_files" {
                close_file_dialogs(&z_ui, &z_arg);
                SYNC_CWD_SESSIONS.with_borrow_mut(|c| { c.insert(z_arg.clone()); });
                if z_arg == z_session {
                    *z_view_sequence.lock().unwrap() = (String::new(), u64::MAX, -1);
                    *z_view_last_seen.lock().unwrap() = None;
                    z_ui.set_terminal_scroll_offset(0);
                }
            }
            z_views.borrow_mut().invalidate_files(&z_ui, &z_arg, c_method == "discard_files");
            return;
        }
        if c_method == "select_command_group" {
            z_ui.set_selected_command_group(z_arg.into());
            z_ui.set_saved_command_id("".into());
            z_ui.set_command_text("".into());
            apply_visible_commands(&z_ui);
            return;
        }
        if c_method == "edit_command_group" || c_method == "edit_connection_group" {
            // 命令分组与连接分组共用同一个名称对话框, 由 group-target 决定保存到哪里.
            z_ui.set_group_target(if c_method == "edit_command_group" { "command" } else { "connection" }.into());
            z_ui.set_group_old_name(z_arg.clone().into());
            z_ui.set_group_name(z_arg.into());
            z_ui.set_group_editing(true);
            return;
        }
        if c_method == "toggle_connection_group" {
            let mut z_groups = z_ui.get_expanded_connection_groups().iter().collect::<Vec<_>>();
            if let Some(i) = z_groups.iter().position(|c| c.as_str() == z_arg) {
                z_groups.remove(i);
            } else {
                z_groups.push(z_arg.into());
            }
            z_ui.set_expanded_connection_groups(ModelRc::new(VecModel::from(z_groups)));
            apply_connection_tree(&z_ui);
            // 立即保存: macOS 用 ⌘Q 等方式退出时可能来不及走关闭时的布局保存.
            dispatch(&z_runtime, &z_backend, z_weak.clone(), "set_expanded_groups", json!({"groups":current_expanded_groups(&z_ui)}));
            return;
        }
        // 传输面板: 在系统文件管理器中显示本机文件或打开下载目录; 清除已结束的传输只在界面隐藏, 底部任务页仍保留.
        match c_method.as_str() {
            "reveal_local" => { reveal_local(&z_ui, &z_arg, true); return; }
            "open_download_dir" => { reveal_local(&z_ui, &z_arg, false); return; }
            "clear_transfers" => {
                TRANSFER_CLEARED.with_borrow_mut(|c| c.extend(z_ui.get_transfers().iter().filter(|l| l.state != 0).map(|l| l.id.to_string())));
                z_ui.set_transfers(update_rows(z_ui.get_transfers(), z_ui.get_transfers().iter().filter(|c| c.state == 0).collect()));
                z_ui.set_transfer_failed(false);
                return;
            }
            _ => {}
        }
        if matches!(c_method.as_str(), "terminal_enter" | "terminal_clear" | "terminal_interrupt") {
            let z_data = match c_method.as_str() { "terminal_clear" => "\u{c}", "terminal_interrupt" => "\u{3}", _ => "\r" };
            enqueue_or_warn(&z_ui, &z_action_tx, z_session, TerminalInputMsg::Text(z_data.into()), 0);
            return;
        }
        if matches!(c_method.as_str(), "set_permissions" | "rename_file" | "delete_files" | "delete_files_fast" | "create_directory" | "create_file") {
            if z_ui.get_file_operation_busy() { return; }
            z_ui.set_file_operation_error("".into());
            z_ui.set_file_operation_busy(true);
        }
        let (z_method,z_args) = match c_method.as_str() {
            "connect" | "connect_files" => {
                let mut l_args = json!({"connection_id":z_arg,"rows":z_ui.get_terminal_rows(),"cols":z_ui.get_terminal_cols(),"files_only":c_method == "connect_files"});
                if z_ui.get_active_session_empty() && !z_session.is_empty() { l_args["tab_id"] = json!(z_session); }
                ("connect",l_args)
            }
            "new_tab" => ("new_tab", json!({})),
            "clear_recent_connections" => ("clear_recent_connections", json!({})),
            "remove_recent_connection" => ("clear_recent_connections", json!({"connection_id":z_arg})),
            "connect_tab" | "reconnect" | "connect_tab_files" => {
                if z_arg == z_session {
                    *z_view_sequence.lock().unwrap() = (String::new(), u64::MAX, -1);
                    *z_view_last_seen.lock().unwrap() = None;
                    z_ui.set_terminal_scroll_offset(0);
                }
                ("reconnect", json!({"session_id":z_arg,"only_disconnected":c_method != "reconnect","files_only":c_method == "connect_tab_files","rows":z_ui.get_terminal_rows(),"cols":z_ui.get_terminal_cols()}))
            }
            "open_terminal" => ("open_terminal", json!({"session_id":z_arg,"rows":z_ui.get_terminal_rows(),"cols":z_ui.get_terminal_cols()})),
            "close_terminal" => ("close_terminal", json!({"session_id":z_arg})),
            "input_admin_password" => ("input_admin_password", json!({"session_id":&z_session})),
            "disconnect_keep" => ("disconnect", json!({"session_id":z_arg,"keep_tab":true})),
            "remove_connection" | "delete_connection_group" | "delete_proxy" | "delete_saved_command" | "delete_command_group" => {
                open_delete_confirm(&z_ui, c_method.as_str(), &z_arg);
                return;
            }
            "confirm_delete_execute" => {
                if !z_ui.get_confirm_delete_open() || z_ui.get_confirm_delete_busy() {
                    return;
                }
                let l_action = z_ui.get_confirm_delete_action().to_string();
                let l_target = z_ui.get_confirm_delete_target().to_string();
                let (l_method, l_args) = match l_action.as_str() {
                    "remove_connection" => ("remove_connection", json!({"connection_id": l_target})),
                    "delete_connection_group" => ("delete_connection_group", json!({"name": l_target})),
                    "delete_proxy" => ("delete_proxy", json!({"proxy_id": l_target})),
                    "delete_saved_command" => ("delete_saved_command", json!({"command_id": l_target, "session_id": &z_session})),
                    "delete_command_group" => ("delete_command_group", json!({"name": l_target})),
                    _ => return,
                };
                z_ui.set_confirm_delete_busy(true);
                z_ui.set_confirm_delete_error("".into());
                (l_method, l_args)
            }
            "focus_session" => ("focus_session",json!({"session_id":z_arg})),
            "disconnect" => ("disconnect",json!({"session_id":z_arg})),
            // 带上界面展示的指纹和提示, 后台核对后才采用, 弹窗期间连接已更换时不会误用到新连接.
            "trust_once" | "trust_permanent" | "trust_reject" => ("trust_host",json!({"session_id":z_arg,"fingerprint":z_ui.get_trust_fingerprint().as_str(),"decision":match c_method.as_str(){"trust_once"=>"once","trust_permanent"=>"permanent",_=>"reject"}})),
            "answer_auth" => {
                let l_answers = std::mem::take(&mut *z_auth_answers.lock().unwrap());
                let l_request = AUTH_REQUEST.with_borrow_mut(std::mem::take);
                z_ui.set_auth_session("".into());
                z_ui.set_prompts(ModelRc::default());
                z_ui.set_auth_generation(z_ui.get_auth_generation()+1);
                ("answer_auth",json!({"session_id":z_arg,"answers":l_answers,"auth_id":l_request}))
            }
            "run_command" => {
                if z_arg.trim().is_empty() { return; }
                ("run_command",json!({"session_id":z_session,"command":z_arg,"timeout_seconds":30,"max_output_bytes":1048576}))
            }
            "get_task" | "cancel_task" => {
                if c_method == "get_task" {
                    z_ui.set_selected_task(z_arg.clone().into());
                } else {
                    // 取消请求发出瞬间即禁用该行取消按钮并显示"正在取消", 消除 500ms 轮询间隔内的重复点击与卡顿感.
                    let l_status: SharedString = status_label("cancelling").into();
                    let l_mark = |c_model: ModelRc<TaskRow>| {
                        for i in 0..c_model.row_count() {
                            if let Some(mut l_row) = c_model.row_data(i)
                                && l_row.id.as_str() == z_arg
                            {
                                l_row.cancellable = false;
                                l_row.running_plain = false;
                                l_row.status = l_status.clone();
                                c_model.set_row_data(i, l_row);
                                break;
                            }
                        }
                    };
                    l_mark(z_ui.get_transfers());
                    l_mark(z_ui.get_tasks());
                }
                (c_method.as_str(),json!({"task_id":z_arg}))
            }
            "list_files" => {
                // 同一目录仍在读取时忽略重复点击, 网络慢时不会排起一串相同请求.
                if z_ui.get_file_loading_path().as_str() == z_arg { return; }
                if !z_session.is_empty() && z_arg != z_ui.get_browse_path().as_str() {
                    MANUAL_BROWSE.with_borrow_mut(|c| { c.insert(z_session.clone()); });
                }
                ("list_files",json!({"session_id":z_session,"path":z_arg}))
            }
            "file_details" => ("file_details",json!({"session_id":z_session,"token":z_arg.parse::<u64>().unwrap_or_default()})),
            "select_all_files" => {
                let l_model = z_ui.get_files();
                if let Some(l_rows) = l_model.as_any().downcast_ref::<VecModel<FileRow>>() {
                    FILE_SELECTION.with_borrow_mut(|c| {
                        c.select_all(l_rows);
                        apply_file_selection_summary(&z_ui, &c.selected_paths());
                    });
                }
                return;
            }
            "clear_file_selection" => {
                let l_model = z_ui.get_files();
                if let Some(l_rows) = l_model.as_any().downcast_ref::<VecModel<FileRow>>() {
                    FILE_SELECTION.with_borrow_mut(|c| {
                        c.clear_all(l_rows);
                        apply_file_selection_summary(&z_ui, &c.selected_paths());
                    });
                } else {
                    apply_file_selection_summary(&z_ui, &[]);
                }
                return;
            }
            // 目录树右键删除文件夹: 与文件列表共用确认框, 固定为快速删除 (rm -rf).
            "prepare_delete_dir" => {
                if !z_ui.get_remote_ready() || z_arg.is_empty() || z_arg == "/" { return; }
                z_ui.set_delete_paths(ModelRc::new(VecModel::from(vec![SharedString::from(z_arg)])));
                z_ui.set_delete_session(z_ui.get_active_session());
                z_ui.set_delete_fast(true);
                z_ui.set_file_operation_error("".into());
                z_ui.set_delete_editing(true);
                return;
            }
            "prepare_delete" => {
                if !z_ui.get_remote_ready() { return; }
                let l_selected = z_ui.get_files().iter().filter(|c| c.selected).collect::<Vec<_>>();
                if l_selected.is_empty() { notify(&z_ui, NOTE_WARN, t("请选择要删除的文件", "Select files to delete")); return; }
                // 按键删除 (key): 单个文件走普通删除; 多选或含目录走快速删除, 非空目录也能删.
                let l_fast = z_arg == "fast" || (z_arg == "key" && (l_selected.len() > 1 || l_selected.iter().any(|c| c.directory)));
                let l_paths = l_selected.into_iter().map(|c| c.path).collect::<Vec<_>>();
                z_ui.set_delete_paths(ModelRc::new(VecModel::from(l_paths)));
                z_ui.set_delete_session(z_ui.get_active_session());
                z_ui.set_delete_fast(l_fast);
                z_ui.set_file_operation_error("".into());
                z_ui.set_delete_editing(true);
                return;
            }
            "delete_files" => (if z_ui.get_delete_fast() { "delete_files_fast" } else { "delete_files" },json!({"session_id":z_ui.get_delete_session().to_string(),"paths":z_ui.get_delete_paths().iter().map(|c|c.to_string()).collect::<Vec<_>>()})),
            "rename_file" => ("rename_file",json!({"session_id":z_ui.get_rename_session().to_string(),"path":z_arg,"new_name":z_ui.get_rename_name().to_string()})),
            "prepare_create_directory" | "prepare_create_file" => {
                if !z_ui.get_remote_ready() { return; }
                z_ui.set_create_directory(c_method == "prepare_create_directory");
                z_ui.set_create_session(z_ui.get_active_session());
                z_ui.set_create_parent(z_ui.get_browse_path());
                z_ui.set_create_name("".into());
                z_ui.set_file_operation_error("".into());
                z_ui.set_create_editing(true);
                return;
            }
            "create_directory" | "create_file" => (c_method.as_str(),json!({"session_id":z_ui.get_create_session().to_string(),"path":z_ui.get_create_parent().to_string(),"name":z_ui.get_create_name().to_string()})),
            "save_command_group" => ("save_command_group",json!({"old_name":z_ui.get_group_old_name().to_string(),"name":z_ui.get_group_name().to_string()})),
            "duplicate_file" => {
                // 副本名: 名称-副本N.扩展名, 取当前目录中第一个未被占用的序号.
                let l_names = z_ui.get_files().iter().map(|c| c.name.to_string()).collect::<std::collections::HashSet<_>>();
                let Some(l_file) = z_ui.get_files().iter().find(|c| c.path.as_str() == z_arg) else { return; };
                let (l_stem, l_ext) = match l_file.name.rsplit_once('.') {
                    Some((l_stem, l_ext)) if !l_file.directory && !l_stem.is_empty() => (l_stem.to_owned(), format!(".{l_ext}")),
                    _ => (l_file.name.to_string(), String::new()),
                };
                let l_suffix = t("-副本", "-copy");
                let Some(l_name) = (1..1000).map(|i| format!("{l_stem}{l_suffix}{i}{l_ext}")).find(|c| !l_names.contains(c)) else { return; };
                let l_parent = z_arg.rsplit_once('/').map(|c| c.0).unwrap_or("");
                ("copy_file",json!({"session_id":z_session,"path":z_arg,"new_path":format!("{l_parent}/{l_name}")}))
            }
            "save_connection_group" => ("save_connection_group",json!({"old_name":z_ui.get_group_old_name().to_string(),"name":z_ui.get_group_name().to_string()})),
            // 参数为 "连接 ID\n代理 ID" 或 "分组名\n代理 ID", 代理 ID 为空表示直连.
            "proxy_connection" | "proxy_group" => {
                let (l_target, l_proxy) = z_arg.split_once('\n').unwrap_or((z_arg.as_str(), ""));
                ("set_connection_proxy", if c_method == "proxy_group" {
                    json!({"group":l_target,"proxy_id":l_proxy})
                } else {
                    json!({"connection_ids":[l_target],"proxy_id":l_proxy})
                })
            }
            "tree_toggle" => {
                toggle_directory_tree(&z_runtime, &z_backend, z_weak.clone(), z_arg);
                return;
            }
            "set_permissions" => {
                let l_mode = (u32::from(z_ui.get_owner_read()) << 8)
                    | (u32::from(z_ui.get_owner_write()) << 7) | (u32::from(z_ui.get_owner_execute()) << 6)
                    | (u32::from(z_ui.get_group_read()) << 5) | (u32::from(z_ui.get_group_write()) << 4) | (u32::from(z_ui.get_group_execute()) << 3)
                    | (u32::from(z_ui.get_other_read()) << 2) | (u32::from(z_ui.get_other_write()) << 1) | u32::from(z_ui.get_other_execute());
                ("set_permissions",json!({"session_id":z_ui.get_permissions_session().to_string(),"path":z_arg,"permissions":l_mode}))
            }
            "send_saved_command" => ("send_saved_command",json!({"command_id":z_arg,"session_id":z_session})),
            "send_command" => ("send_command",json!({"session_id":z_session,"command":z_arg})),
            _ => return,
        };
        dispatch(&z_runtime,&z_backend,z_weak.clone(),z_method,z_args);
    });
    let z_auth_answers = z_answers.clone();
    z_ui.on_auth_edit(move |c_index, c_text| {
        if let Some(z_answer) = z_auth_answers.lock().unwrap().get_mut(c_index as usize) {
            z_answer.zeroize();
            *z_answer = c_text.to_string();
        }
    });
    let z_weak = z_ui.as_weak();
    let z_backend = c_backend.clone();
    let z_runtime = c_runtime.clone();
    z_ui.on_choose_path(move |c_kind| {
        static FILE_DIALOG_OPEN: AtomicBool = AtomicBool::new(false);
        static DEFAULT_DOWNLOAD_OPEN: AtomicBool = AtomicBool::new(false);
        let Some(z_ui) = z_weak.upgrade() else { return; };
        let z_kind = c_kind.to_string();
        if matches!(z_kind.as_str(), "upload" | "upload_folder" | "download" | "download_to") && !z_ui.get_remote_ready() { return; }
        let z_download_dir = z_ui.get_download_dir().to_string();
        // 系统文件框与默认目录直下分别防重: 防止双击重复排队系统对话框, 也防止双击默认目录下载在入队前并发撞车.
        let z_needs_os_dialog = !(z_kind == "download" && !z_download_dir.is_empty());
        let Some(z_guard) = AtomicFlagGuard::try_acquire(if z_needs_os_dialog { &FILE_DIALOG_OPEN } else { &DEFAULT_DOWNLOAD_OPEN }) else {
            return;
        };
        let z_dialog_guard = Some(z_guard);
        let z_connection = z_ui.get_selected_connection().to_string();
        let z_group = z_ui.get_selected_connection_group().to_string();
        let z_session = z_ui.get_active_session().to_string();
        // 下载针对列表中选中的文件: 带上列表所属连接的代次, 期间标签已重连时后台拒绝.
        let z_listed_link = LISTED_LINK.with_borrow(|c| c.get(&z_session).copied());
        let z_selected_files = z_ui.get_files().iter().filter(|c| c.selected).collect::<Vec<_>>();
        let z_upload_target = z_ui.get_upload_target().to_string();
        let z_batch_limit = z_ui.get_transfer_batch_limit().max(1) as usize;
        let z_weak = z_weak.clone();
        let z_backend = z_backend.clone();
        z_runtime.spawn(async move {
            let mut z_dialog_guard = z_dialog_guard;
            // 用户选文件时后台提前建立传输连接, 选完即可开始.
            if matches!(z_kind.as_str(), "upload" | "upload_folder" | "download" | "download_to") {
                let _ = z_backend.call("warm_transfer", json!({"session_id":z_session}), Actor::User).await;
            }
            let z_title = match z_kind.as_str() {
                "upload" => t("选择要上传的文件", "Select Files to Upload"),
                "upload_folder" => t("选择要上传的文件夹", "Select Folders to Upload"),
                "download" | "download_to" => t("选择下载保存位置", "Select Download Location"),
                "download_dir" => t("选择默认下载目录", "Select Default Download Folder"),
                "key" => t("选择私钥文件", "Select Private Key"),
                "export" => t("导出所选连接", "Export Selected Host"),
                "export_all" => t("选择全部连接的导出目录", "Select Export Folder for All Hosts"),
                "export_group" => t("选择分组的导出目录", "Select Export Folder for Group"),
                "import_folder" | "import_folder_all" => t("选择连接配置目录", "Select Host Config Folder"),
                "import_commands" => t("选择要导入的命令文件", "Select Commands File to Import"),
                "export_commands" => t("导出全部命令", "Export All Commands"),
                _ => t("选择连接配置文件", "Select Host Config File"),
            };
            if matches!(z_kind.as_str(), "upload" | "upload_folder") {
                // 系统对话框不能同时选文件和文件夹 (Windows), 分成两个入口.
                let z_paths = if z_kind == "upload" {
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).pick_files()).await
                } else {
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).pick_folders()).await
                };
                drop(z_dialog_guard.take());
                if let Some(z_paths) = z_paths {
                    upload_paths(&tokio::runtime::Handle::current(), &z_backend, z_weak, z_session, z_listed_link, z_upload_target, z_paths.into_iter().take(z_batch_limit + 1).map(|c| c.path().to_path_buf()).collect(), z_batch_limit);
                }
                return;
            }
            if matches!(z_kind.as_str(), "download" | "download_to") {
                if z_selected_files.is_empty() || z_selected_files.len() > z_batch_limit {
                    show_notice(
                        z_weak,
                        NOTE_WARN,
                        if is_en() {
                            format!("Select 1 to {z_batch_limit} items to download")
                        } else {
                            format!("一次请选择 1～{z_batch_limit} 项下载")
                        },
                    );
                    return;
                }
                if z_selected_files.iter().any(|c| c.name.is_empty() || c.name == "." || c.name == ".." || c.name.contains('/') || c.name.chars().any(char::is_control)) {
                    show_notice(z_weak, NOTE_WARN, t("下载项的名称不能包含路径或控制字符", "Item name cannot contain path separators or control characters").into());
                    return;
                }
                // "下载" 使用默认目录, "下载到…" 由系统对话框选择位置.
                let z_default = (z_kind == "download" && !z_download_dir.is_empty())
                    .then(|| std::path::PathBuf::from(&z_download_dir));
                // 直接存入下载目录且达到 3 项时先确认目录 (绑定本次快照路径, 避免弹窗期间修改默认目录造成错位).
                if z_default.is_some() && z_selected_files.len() >= 3 && !confirm_download(z_weak.clone(), z_selected_files.len(), z_download_dir.clone()).await { return; }
                // 文件夹、多选和默认目录都存到目录下, 只有单个文件用另存为.
                let z_multiple = z_default.is_some() || z_selected_files.len() > 1 || z_selected_files[0].directory;
                let z_destination = match z_default {
                    Some(l_dir) => {
                        if let Err(err) = tokio::fs::create_dir_all(&l_dir).await {
                            show_notice(
                                z_weak,
                                NOTE_ERROR,
                                if is_en() {
                                    format!("Failed to create download folder: {} ({err})", l_dir.display())
                                } else {
                                    format!("创建下载目录失败: {} ({err})", l_dir.display())
                                },
                            );
                            return;
                        }
                        l_dir
                    }
                    None => {
                        let l_picked = if z_multiple {
                            let l_title = t("选择下载保存目录", "Select Download Folder");
                            run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(l_title).pick_folder()).await
                        } else {
                            let l_name = local_file_name(&z_selected_files[0].name);
                            run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).set_file_name(l_name).save_file()).await
                        };
                        drop(z_dialog_guard.take());
                        let Some(l_picked) = l_picked else { return; };
                        l_picked.path().to_path_buf()
                    }
                };
                // 单个文件的保存对话框已由系统确认本地覆盖, 但仍需检测与同目录在途下载目标的冲突;
                // 存到目录时统一检测磁盘已存在项与在途下载目标, 文件夹覆盖即合并到已有文件夹.
                let mut z_overwrite = vec![!z_multiple; z_selected_files.len()];
                let mut z_skip = vec![false; z_selected_files.len()];
                let z_dirs = z_selected_files.iter().map(|c| c.directory).collect::<Vec<_>>();
                let mut z_targets = z_selected_files
                    .iter()
                    .map(|c| if z_multiple { z_destination.as_path().join(local_file_name(&c.name)) } else { z_destination.as_path().to_path_buf() })
                    .collect::<Vec<_>>();
                let z_dest_dir = if z_multiple {
                    z_destination.clone()
                } else {
                    z_destination.parent().unwrap_or_else(|| std::path::Path::new("")).to_path_buf()
                };
                // 串行化"查询在途下载 -> 冲突检查 -> 登记后台任务", 避免不同入口同时规划出相同目标名在 100% 提交时撞车.
                let _z_plan_guard = DOWNLOAD_PLAN_LOCK.lock().await;
                let z_inflight_paths = active_download_paths(&z_backend).await;
                let l_dest = z_dest_dir.clone();
                let l_dirs = z_dirs.clone();
                let l_prep = tokio::task::spawn_blocking(move || {
                    inspect_local_download_conflicts(z_targets, &l_dirs, &l_dest, z_multiple, &z_inflight_paths)
                })
                .await;
                let z_plan = match l_prep {
                    Ok(Ok(l_plan)) => l_plan,
                    Ok(Err(l_name)) => {
                        show_notice(z_weak, NOTE_ERROR, unique_name_error(&l_name, false));
                        return;
                    }
                    Err(_) => {
                        show_notice(z_weak, NOTE_ERROR, t("检查本地下载目录异常", "Failed to inspect local download folder").into());
                        return;
                    }
                };
                z_targets = z_plan.targets;
                if !z_plan.conflict_labels.is_empty() {
                    let l_ctx = if is_en() {
                        z_dest_dir.display().to_string()
                    } else {
                        format!("下载到 {}", z_dest_dir.display())
                    };
                    let Some(l_choice) = ask_conflict(z_weak.clone(), l_ctx, &z_plan.conflict_labels).await else { return; };
                    match l_choice {
                        ConflictChoice::Overwrite => {
                            if z_multiple {
                                z_overwrite = z_plan.conflict_flags;
                            }
                        }
                        ConflictChoice::Skip => z_skip = z_plan.conflict_flags,
                        ConflictChoice::KeepBoth => {
                            let l_latest_inflight = active_download_paths(&z_backend).await;
                            let l_dest = z_dest_dir.clone();
                            let l_dirs = z_dirs.clone();
                            let l_flags = z_plan.conflict_flags;
                            let l_seen = z_plan.seen;
                            let l_inflight = z_plan.inflight;
                            let l_resolved = tokio::task::spawn_blocking(move || {
                                resolve_local_keep_both(z_targets, &l_dirs, &l_flags, &l_dest, z_multiple, l_seen, l_inflight, &l_latest_inflight)
                            })
                            .await;
                            match l_resolved {
                                Ok(Ok((l_targets, l_renamed))) => {
                                    z_targets = l_targets;
                                    for (l_ow, l_did_rename) in z_overwrite.iter_mut().zip(l_renamed) {
                                        if l_did_rename {
                                            *l_ow = false;
                                        }
                                    }
                                }
                                Ok(Err(l_name)) => {
                                    show_notice(z_weak, NOTE_ERROR, unique_name_error(&l_name, false));
                                    return;
                                }
                                Err(_) => {
                                    show_notice(z_weak, NOTE_ERROR, t("计算下载文件名异常", "Failed to compute download filename").into());
                                    return;
                                }
                            }
                        }
                    }
                }
                let mut z_count = 0;
                let mut z_failed = 0;
                let mut z_first_err: Option<anyhow::Error> = None;
                let z_skipped = z_skip.iter().filter(|c| **c).count();
                for (i, (z_file, z_local)) in z_selected_files.iter().zip(z_targets).enumerate() {
                    if z_skip[i] { continue; }
                    let z_result = z_backend.call(if z_file.directory { "download_directory" } else { "download_file" },json!({"session_id":z_session,"_link":z_listed_link,"local_path":z_local,"remote_path":z_file.path.to_string(),"overwrite":z_overwrite[i],"size_hint":z_file.size_bytes.parse::<u64>().ok()}),Actor::User).await;
                    if let Err(err) = z_result {
                        if is_fatal_batch_error(&err) {
                            show_notice(z_weak, NOTE_ERROR, batch_error(false, z_count, &err));
                            return;
                        }
                        z_failed += 1;
                        z_first_err.get_or_insert(err);
                        continue;
                    }
                    z_count += 1;
                }
                finish_transfer_batch(z_weak, false, z_count, z_failed, z_skipped, z_first_err);
                return;
            }
            let z_path = match z_kind.as_str() {
                "export" => {
                    let l_name = format!("{z_connection}_connect_config.json");
                    let l_filter = t("连接配置", "Host Config");
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).set_file_name(l_name).add_filter(l_filter, &["json"]).save_file()).await
                }
                "export_commands" => {
                    let l_filter = t("命令文件", "Commands");
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).set_file_name("hipshell_commands.json").add_filter(l_filter, &["json"]).save_file()).await
                }
                "import_commands" => {
                    let l_filter = t("命令文件", "Commands");
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).add_filter(l_filter, &["json"]).pick_file()).await
                }
                "export_all" | "export_group" | "import_folder" | "import_folder_all" | "download_dir" => {
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).pick_folder()).await
                }
                _ => {
                    run_file_dialog(&z_weak, move |c_dialog| c_dialog.set_title(z_title).pick_file()).await
                }
            };
            drop(z_dialog_guard.take());
            let Some(z_path) = z_path else { return; };
            let z_path = z_path.path().to_string_lossy().into_owned();
            let z_call = match z_kind.as_str() {
                "import" | "import_folder" => Some(("import_finalshell",json!({"path":z_path,"group":z_group}))),
                // 顶部菜单导入: 保留文件中原有的分组.
                "import_all" | "import_folder_all" => Some(("import_finalshell",json!({"path":z_path}))),
                "export" => Some(("export_finalshell",json!({"connection_id":z_connection,"path":z_path,"include_password":true}))),
                "export_all" => Some(("export_finalshell",json!({"all":true,"path":z_path,"include_password":true}))),
                "export_group" => Some(("export_finalshell",json!({"all":true,"group":z_group,"path":z_path,"include_password":true}))),
                "import_commands" | "export_commands" => Some((z_kind.as_str(),json!({"path":z_path}))),
                "download_dir" => Some(("set_download_dir",json!({"path":z_path}))),
                _ => None,
            };
            if let Some((z_method,mut z_args)) = z_call {
                let z_result = z_backend.call(z_method,z_args.clone(),Actor::User).await;
                clear_secrets(&mut z_args);
                complete(z_weak,z_method.to_string(),z_result,None,None);
            } else {
                let _ = slint::invoke_from_event_loop(move || if let Some(z_ui) = z_weak.upgrade() {
                    if z_kind == "key" { z_ui.set_edit_key_path(z_path.into()); }
                });
            }
        });
    });
    let z_busy = Arc::new(AtomicBool::new(false));
    let z_ui_active = Arc::new(AtomicBool::new(true));
    let z_poll_clock = Rc::new(Cell::new(Instant::now() - Duration::from_secs(1)));
    let z_last_state_rev = Arc::new(AtomicU64::new(u64::MAX));
    let z_last_monitor_rev = Arc::new(AtomicU64::new(u64::MAX));
    let z_last_task_rev: Arc<Mutex<Option<(String, u64)>>> = Arc::new(Mutex::new(None));
    let z_last_mcp_refresh_ms = Arc::new(AtomicU64::new(0));
    let z_resize_timer = Rc::new(slint::Timer::default());
    let z_dimensions = Rc::new(RefCell::new((String::new(), 0, 0)));
    // 拖拽窗口/侧栏/底栏时对终端行列变化做 70ms 尾沿防抖, 避免弱网/代理下连续狂发 SIGWINCH.
    let z_pending_resize = Rc::new(RefCell::new(None::<((String, i32, i32), Instant)>));
    // 尺寸同步失败 (如重连期间会话短暂不存在) 时置位, 下次刷新清掉已记录的尺寸重新同步, 避免界面与终端尺寸长期不一致.
    let z_resize_failed = Arc::new(AtomicBool::new(false));
    // 输出唤醒遇到进行中的刷新时记下, 完成后立即补一次, 不退回定时器周期.
    let z_rerun = Arc::new(AtomicBool::new(false));
    let z_wake_backend = c_backend.clone();
    let z_wake_runtime = c_runtime.clone();
    let z_wake_ui_active = z_ui_active.clone();
    let z_active_flag = z_ui_active.clone();
    let z_active_poll_clock = z_poll_clock.clone();
    let z_active_state_rev = z_last_state_rev.clone();
    let z_active_monitor_rev = z_last_monitor_rev.clone();
    let z_active_last_seen = z_last_seen.clone();
    let z_active_resize_timer = z_resize_timer.clone();
    let z_active_backend = c_backend.clone();
    let z_active_runtime = c_runtime.clone();
    let z_init_backend = c_backend.clone();
    let z_init_runtime = c_runtime.clone();
    let z_init_state = z_state.clone();
    let z_init_answers = z_answers.clone();
    let z_init_input = z_input.clone();
    let z_init_poll_clock = z_poll_clock.clone();
    let z_init_state_rev = z_last_state_rev.clone();
    let z_init_mcp_refresh = z_last_mcp_refresh_ms.clone();
    let z_tick_input = z_input.clone();
    let z_weak = z_ui.as_weak();
    // 定时器负责状态轮询、尺寸和滚动同步 (活跃时 250ms, 最小化暂停); 终端新输出与尺寸防抖另由即时通知/单次定时器唤醒.
    // 状态轮询 (会话、任务、监控) 每 500 毫秒检查后端轻量版本号, 未变更时零 spawn 零加锁.
    let z_state_busy = Arc::new(AtomicBool::new(false));
    let z_tick = Rc::new(move |c_wake: bool| {
        if !z_ui_active.load(Ordering::Acquire) {
            return;
        }
        let Some(z_ui) = z_weak.upgrade() else {
            return;
        };
        // 无锁单原子检查活跃标签监控修订号: 仅当前前台标签有新采样或阶段切换时微秒级强类型直刷侧栏; 后台标签采样零触发、零快照重建.
        let z_mon_global_rev = c_backend.active_monitor_revision();
        if z_last_monitor_rev.swap(z_mon_global_rev, Ordering::AcqRel) != z_mon_global_rev {
            let l_active = z_ui.get_active_session();
            let l_mon = c_backend.monitor_snapshot(l_active.as_str());
            apply_monitor_view(&z_ui, l_active.as_str(), &l_mon, false);
        }
        if z_poll_clock.get().elapsed() >= Duration::from_millis(500) && !z_state_busy.swap(true, Ordering::AcqRel) {
            z_poll_clock.set(Instant::now());
            let l_state_rev = c_backend.state_revision();
            let l_state_rev_changed = z_last_state_rev.load(Ordering::Acquire) != l_state_rev;
            let z_selected_task = z_ui.get_selected_task().to_string();
            let l_task_visible = !z_selected_task.is_empty()
                && z_ui.get_bottom_page() == 2
                && !z_ui.get_bottom_collapsed();
            let l_task_meta = l_task_visible
                .then(|| c_backend.task_output_revision(&z_selected_task))
                .flatten();
            let l_need_task = match l_task_meta {
                Some((l_rev, _)) => z_last_task_rev
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .is_none_or(|(l_id, l_prev)| l_id != &z_selected_task || *l_prev != l_rev),
                None => false,
            };
            let (l_needs_files, l_day_changed, l_has_pending_refresh) = {
                let l_cached = z_state.lock().unwrap_or_else(PoisonError::into_inner);
                let l_active = z_ui.get_active_session();
                let l_active_connected = l_cached.as_ref().is_some_and(|c| {
                    json_array(&c.sessions).iter().any(|l| {
                        string(l, "session_id") == l_active.as_str() && string(l, "status") == "connected"
                    })
                });
                let l_needs_files = if l_active_connected {
                    z_ui.get_remote_listed_session() != l_active
                } else {
                    z_ui.get_remote_ready()
                        || z_ui.get_files().row_count() > 0
                        || z_ui.get_directory_tree().row_count() > 0
                        || !z_ui.get_file_loading_path().is_empty()
                        || !z_ui.get_tree_loading().is_empty()
                        || !z_ui.get_remote_listed_session().is_empty()
                };
                let l_day_changed = l_cached.as_ref().is_some_and(|c| !c.tasks.is_empty())
                    && LAST_LOCAL_DAY.get() != local_today();
                let l_pending = PENDING_UPLOAD_REFRESH.with_borrow(|c| !c.is_empty());
                (l_needs_files, l_day_changed, l_pending)
            };
            let l_need_state = l_state_rev_changed || l_needs_files || l_day_changed || l_has_pending_refresh;
            if !l_need_state && !l_need_task {
                if let Ok(l_cached) = z_state.try_lock()
                    && let Some(l_snap) = l_cached.as_ref()
                {
                    refresh_idle_timers(
                        &z_ui,
                        json_array(&l_snap.sessions),
                        &l_snap.mcp_status,
                        &z_last_mcp_refresh_ms,
                    );
                }
                z_state_busy.store(false, Ordering::Release);
            } else {
                let z_generation = z_view_generation.load(Ordering::Relaxed);
                let l_task_target_rev = l_task_meta.map(|(l_rev, _)| l_rev);
                let (
                    z_backend,
                    z_weak,
                    z_state_guard,
                    z_state,
                    z_answers,
                    z_refresh_runtime,
                    z_view_generation,
                    z_poll_input,
                    z_state_rev_slot,
                    z_task_rev_slot,
                    z_mcp_refresh_slot,
                ) = (
                    c_backend.clone(),
                    z_weak.clone(),
                    AtomicReleaseGuard(z_state_busy.clone()),
                    z_state.clone(),
                    z_answers.clone(),
                    c_runtime.clone(),
                    z_view_generation.clone(),
                    z_tick_input.clone(),
                    z_last_state_rev.clone(),
                    z_last_task_rev.clone(),
                    z_last_mcp_refresh_ms.clone(),
                );
                c_runtime.spawn(async move {
                    // RAII 守卫横跨异步与事件循环回投, 消除嵌套 tokio::spawn 并防 panic 泄漏.
                    let z_state_guard = z_state_guard;
                    let z_new_state = l_need_state.then(|| z_backend.state_snapshot());
                    let z_task = if l_need_task {
                        Some(z_backend.call("get_task", json!({"task_id":z_selected_task}), Actor::User).await)
                    } else {
                        None
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        let _l_guard = z_state_guard;
                        // A→B→A 时会话ID仍相同, 也不能应用切换前取到的旧状态; 无论是否应用都要释放忙标志.
                        if let Some(z_ui) = z_weak.upgrade().filter(|_| z_view_generation.load(Ordering::Relaxed) == z_generation) {
                            if let Some(l_res) = z_new_state {
                                if let Ok(l_snap) = &l_res {
                                    z_state_rev_slot.store(l_snap.rev, Ordering::Release);
                                }
                                apply_polled_state(
                                    &z_ui,
                                    l_res,
                                    &z_state,
                                    &z_answers,
                                    &z_refresh_runtime,
                                    &z_backend,
                                    &z_poll_input,
                                    &z_mcp_refresh_slot,
                                );
                            }
                            if let Some(Ok(z_value)) = z_task.filter(|_| z_ui.get_selected_task().as_str() == z_selected_task) {
                                if let Some(l_rev) = l_task_target_rev {
                                    *z_task_rev_slot.lock().unwrap_or_else(PoisonError::into_inner) =
                                        Some((z_selected_task.clone(), l_rev));
                                }
                                let z_output = task_output(&z_ui, &z_value);
                                if z_ui.get_task_output().as_str() != z_output {
                                    z_ui.set_task_output(z_output.into());
                                }
                            }
                        }
                    });
                });
            }
        }
        if z_busy.swap(true, Ordering::AcqRel) {
            if c_wake {
                z_rerun.store(true, Ordering::Release);
            }
            return;
        }
        let z_session = z_ui.get_active_session().to_string();
        let z_generation = z_view_generation.load(Ordering::Relaxed);
        let z_empty = z_ui.get_active_session_empty();
        let z_state_code = z_ui.get_active_state();
        // 未连接/连接中/失败标签停掉终端轮询与尺寸同步; 仅文件 (state=3) 仅在后台唤醒或切标签时读一次 (承接"终端打开失败"提示).
        let z_no_terminal = matches!(z_state_code, 0 | 1 | 4);
        if z_session.is_empty() || z_empty || z_no_terminal || (z_state_code == 3 && !c_wake) {
            if z_no_terminal {
                z_dimensions.borrow_mut().0.clear();
                *z_pending_resize.borrow_mut() = None;
                *z_last_seen.lock().unwrap() = None;
            }
            z_busy.store(false, Ordering::Release);
            return;
        }
        let z_scroll = z_ui.get_terminal_scroll_offset();
        // 只在拖选过程中暂停读取画面; 已有选区时照常刷新, 由 apply_polled_terminal 决定是否保留选区.
        let z_selection = z_ui.get_selection_dragging();
        let z_size = (
            z_session.clone(),
            z_ui.get_terminal_rows(),
            z_ui.get_terminal_cols(),
        );
        if z_resize_failed.swap(false, Ordering::AcqRel) {
            z_dimensions.borrow_mut().0.clear();
            *z_pending_resize.borrow_mut() = None;
        }
        let z_resize = if z_state_code != 2 {
            false
        } else if *z_dimensions.borrow() != z_size {
            // 状态栏尺寸文字即时跟随拖拽更新; 首次同步/切换标签立即同步, 同标签持续拖拽做 70ms 尾沿防抖.
            z_ui.set_terminal_size_text(format_terminal_size(z_size.2, z_size.1).into());
            let l_immediate = z_dimensions.borrow().0 != z_session;
            if l_immediate {
                *z_pending_resize.borrow_mut() = None;
                true
            } else {
                let mut l_pending = z_pending_resize.borrow_mut();
                match l_pending.as_mut() {
                    Some((l_last, l_at)) if *l_last == z_size => {
                        if l_at.elapsed() >= Duration::from_millis(70) {
                            *l_pending = None;
                            true
                        } else {
                            false
                        }
                    }
                    _ => {
                        *l_pending = Some((z_size.clone(), Instant::now()));
                        let l_weak = z_weak.clone();
                        z_resize_timer.start(slint::TimerMode::SingleShot, Duration::from_millis(75), move || {
                            if let Some(l_ui) = l_weak.upgrade() {
                                l_ui.invoke_terminal_refresh();
                            }
                        });
                        false
                    }
                }
            }
        } else {
            // 防抖窗口内拖回原尺寸时同步还原状态栏显示的终端行列数.
            if z_pending_resize.borrow_mut().take().is_some() {
                z_ui.set_terminal_size_text(format_terminal_size(z_size.2, z_size.1).into());
            }
            false
        };
        if z_resize {
            *z_dimensions.borrow_mut() = z_size.clone();
            // 无论是否在翻看历史, 尺寸变化后都需要刷新一次视图与展示尺寸.
            z_sequence.lock().unwrap().0.clear();
            *z_last_seen.lock().unwrap() = None;
        }
        let z_resize_debouncing = z_pending_resize.borrow().is_some();
        let z_target_rows = z_size.1.clamp(1, 200) as u16;
        let z_target_cols = z_size.2.clamp(1, 400) as u16;
        // 无漏刷空闲早退 (覆盖实底与历史浏览): 在 read_terminal_view 前非阻塞读取后端轻量原子元数据, 吻合时零 spawn 直接返回.
        let z_poll_meta = (z_state_code == 2)
            .then(|| c_backend.terminal_poll_meta(&z_session))
            .flatten();
        let z_seen_key = z_poll_meta.and_then(|l_meta| {
            (!l_meta.sync_active && !l_meta.clipboard_pending).then(|| {
                (z_session.clone(), l_meta.link, l_meta.meta_seq, z_target_rows, z_target_cols, z_scroll)
            })
        });
        if can_skip_idle_terminal_poll(
            z_state_code,
            z_resize,
            z_resize_debouncing,
            z_selection,
            z_seen_key.as_ref(),
            z_last_seen.lock().unwrap().as_ref(),
        ) {
            z_busy.store(false, Ordering::Release);
            return;
        }
        if z_resize || z_state_code != 2 {
            *z_last_seen.lock().unwrap() = None;
        }
        let (z_after_seq, z_read_view) = {
            let z_rendered = z_sequence.lock().unwrap();
            let z_following = z_scroll == 0;
            let z_read_view = z_following || z_rendered.0 != z_session || z_rendered.2 != z_scroll;
            let z_after_seq = if z_following
                && z_rendered.0 == z_session
                && z_rendered.2 == 0
                && z_rendered.1 != u64::MAX
            {
                Some(z_rendered.1)
            } else {
                None
            };
            (z_after_seq, z_read_view)
        };
        let z_scroll_usize = z_scroll.max(0) as usize;
        let z_events_only = z_selection || !z_read_view;
        let z_include_text = z_state_code == 3 || z_ui.get_selection_spans().row_count() > 0;
        if z_state_code == 2
            && let Some(l_terminal) = c_backend.try_resize_and_read_terminal_view(
                &z_session,
                z_resize.then_some((z_target_rows, z_target_cols)),
                z_scroll_usize,
                z_after_seq,
                z_events_only,
                z_include_text,
            )
        {
            if let Ok(l_view) = &l_terminal
                && let Some(l_text) = l_view.clipboard.as_deref()
            {
                z_ui.invoke_copy_text(l_text.into());
            }
            apply_terminal_poll_result(
                &z_ui,
                l_terminal,
                &z_session,
                z_state_code,
                z_scroll,
                z_selection,
                z_resize,
                z_resize_debouncing,
                z_target_rows,
                z_target_cols,
                z_seen_key,
                &z_sequence,
                &z_last_seen,
                &z_rerun,
                &z_resize_failed,
            );
            z_busy.store(false, Ordering::Release);
            if z_rerun.swap(false, Ordering::AcqRel) {
                let l_weak = z_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(l_ui) = l_weak.upgrade() { l_ui.invoke_terminal_refresh(); }
                });
            }
            return;
        }
        let z_backend = c_backend.clone();
        let z_weak = z_weak.clone();
        let z_busy_guard = AtomicReleaseGuard(z_busy.clone());
        let z_sequence = z_sequence.clone();
        let z_last_seen = z_last_seen.clone();
        let z_view_generation = z_view_generation.clone();
        let z_rerun = z_rerun.clone();
        let z_resize_failed = z_resize_failed.clone();
        let z_session_bg = z_session.clone();
        c_runtime.spawn(async move {
            // RAII 守卫横跨异步与事件循环回投, 任一阶段 panic 或丢弃都会释放忙标志.
            let z_busy_guard = z_busy_guard;
            if z_resize
                && z_backend
                    .call("resize_terminal", json!({"session_id":z_size.0,"rows":z_size.1,"cols":z_size.2}), Actor::User)
                    .await
                    .is_err()
            {
                z_resize_failed.store(true, Ordering::Release);
            }
            let z_terminal = z_backend.read_terminal_view(&z_session_bg, z_scroll_usize, z_after_seq, z_events_only, z_include_text);
            let _ = slint::invoke_from_event_loop(move || {
                let l_guard = z_busy_guard;
                // 远端程序 (vim、tmux) 的复制请求已从后台取走, 同一标签内画面因代次变化被丢弃时也要写入剪贴板, 否则就此丢失;
                // 已切到别的标签时不写入, 免得后台标签迟到的复制覆盖用户刚复制的内容.
                if let (Some(z_ui), Ok(z_view)) = (z_weak.upgrade(), &z_terminal)
                    && z_ui.get_active_session().as_str() == z_session
                    && let Some(z_text) = z_view.clipboard.as_deref()
                {
                    z_ui.invoke_copy_text(z_text.into());
                }
                // A→B→A 时会话ID仍相同, 也不能应用切换前取到的旧画面; 无论是否应用都要释放忙标志.
                if let Some(z_ui) = z_weak.upgrade().filter(|_| z_view_generation.load(Ordering::Relaxed) == z_generation) {
                    apply_terminal_poll_result(
                        &z_ui,
                        z_terminal,
                        &z_session,
                        z_state_code,
                        z_scroll,
                        z_selection,
                        z_resize,
                        z_resize_debouncing,
                        z_target_rows,
                        z_target_cols,
                        z_seen_key,
                        &z_sequence,
                        &z_last_seen,
                        &z_rerun,
                        &z_resize_failed,
                    );
                }
                drop(l_guard);
                if z_rerun.swap(false, Ordering::AcqRel)
                    && let Some(l_ui) = z_weak.upgrade()
                {
                    l_ui.invoke_terminal_refresh();
                }
            });
        });
    });
    let z_timer = Rc::new(slint::Timer::default());
    let z_timer_tick = z_tick.clone();
    z_timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || z_timer_tick(false));
    let z_active_timer = z_timer.clone();
    let z_active_tick = z_tick.clone();
    crate::native_drop::install(&z_ui, move |c_active| {
        z_active_flag.store(c_active, Ordering::Release);
        {
            let _l_guard = z_active_runtime.enter();
            z_active_backend.set_ui_active(c_active);
        }
        if c_active {
            let l_tick = z_active_tick.clone();
            z_active_timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || l_tick(false));
            z_active_poll_clock.set(Instant::now() - Duration::from_secs(1));
            z_active_state_rev.store(u64::MAX, Ordering::Release);
            z_active_monitor_rev.store(u64::MAX, Ordering::Release);
            *z_active_last_seen.lock().unwrap() = None;
            z_active_tick(true);
        } else {
            z_active_timer.stop();
            z_active_resize_timer.stop();
        }
    });
    z_ui.on_terminal_refresh(move || z_tick(true));
    let z_weak = z_ui.as_weak();
    // 交互首包 0ms 即时唤醒; 持续刷屏合并为 16ms (~60 Hz) 上限, 最小化时跳过界面唤醒, 慢机器由忙标志自动降频.
    z_wake_runtime.spawn(async move {
        loop {
            z_wake_backend.terminal_changed.notified().await;
            if !z_wake_ui_active.load(Ordering::Acquire) {
                continue;
            }
            if z_weak.upgrade_in_event_loop(|c_ui| c_ui.invoke_terminal_refresh()).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
    });
    // 首份状态快照若在建窗期间已就绪, 在首帧渲染前同步应用; 否则到达瞬间直接推送事件循环, 不等 250ms 定时器.
    match z_init_rx.try_recv() {
        Ok(l_res) => {
            z_init_poll_clock.set(Instant::now());
            if let Ok(l_snap) = &l_res {
                z_init_state_rev.store(l_snap.rev, Ordering::Release);
            }
            apply_polled_state(
                &z_ui,
                l_res,
                &z_init_state,
                &z_init_answers,
                &z_init_runtime,
                &z_init_backend,
                &z_init_input,
                &z_init_mcp_refresh,
            );
        }
        Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
            let l_weak = z_ui.as_weak();
            let l_spawn_runtime = z_init_runtime.clone();
            l_spawn_runtime.spawn(async move {
                if let Ok(l_res) = z_init_rx.await {
                    let _ = slint::invoke_from_event_loop(move || {
                        if z_init_state_rev.load(Ordering::Acquire) != u64::MAX {
                            return;
                        }
                        if let Some(l_ui) = l_weak.upgrade() {
                            if let Ok(l_snap) = &l_res {
                                z_init_state_rev.store(l_snap.rev, Ordering::Release);
                            }
                            apply_polled_state(
                                &l_ui,
                                l_res,
                                &z_init_state,
                                &z_init_answers,
                                &z_init_runtime,
                                &z_init_backend,
                                &z_init_input,
                                &z_init_mcp_refresh,
                            );
                        }
                    });
                }
            });
        }
        Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {}
    }
    z_ui.run()?;
    if !z_layout_saved.load(Ordering::Acquire) {
        save_layout(&z_ui, &z_exit_runtime, &z_exit_backend);
    }
    Ok(())
}

fn save_layout(c_ui: &AppWindow, c_runtime: &tokio::runtime::Handle, c_backend: &Arc<Backend>) {
    // 最大化时沿用上次保存的普通窗口位置大小, 取消最大化后回到原来的大小.
    let z_saved = c_backend.settings_raw().layout;
    if let Err(err) = c_runtime.block_on(c_backend.call("set_layout", json!({"layout": current_layout(c_ui, &z_saved)}), Actor::User)) {
        eprintln!("保存窗口布局失败: {err:#}");
    }
}

// 启动时恢复上次的窗口与面板布局. 窗口在显示前设置, 位置落在已拔掉的显示器上时由 native_drop 移回屏幕内.
fn restore_layout(c_ui: &AppWindow, c_layout: &crate::config::WindowLayout) {
    // 尺寸低于下限 (旧版本在最小化时保存等) 时整组忽略, 用默认窗口; 位置为最小化坐标时交给系统摆放.
    if c_layout.width as f32 >= MIN_WINDOW_WIDTH && c_layout.height as f32 >= MIN_WINDOW_HEIGHT {
        c_ui.window().set_size(slint::LogicalSize::new(c_layout.width as f32, c_layout.height as f32));
        if c_layout.x > -30000 && c_layout.y > -30000 {
            c_ui.window().set_position(slint::PhysicalPosition::new(c_layout.x, c_layout.y));
        }
    }
    if c_layout.maximized {
        c_ui.window().set_maximized(true);
    }
    c_ui.set_monitor_expanded(c_layout.monitor_expanded);
    c_ui.set_bottom_collapsed(c_layout.bottom_collapsed);
    c_ui.set_bottom_page(c_layout.bottom_page);
    c_ui.set_monitor_width(c_layout.monitor_width as f32);
    let z_groups = c_layout.expanded_groups.iter().map(|c| SharedString::from(c.as_str())).collect::<Vec<_>>();
    c_ui.set_expanded_connection_groups(ModelRc::new(VecModel::from(z_groups)));
    c_ui.set_bottom_height(c_layout.bottom_height as f32);
}

// 关闭时的布局; 最大化时窗口位置大小沿用 c_saved (上次保存的普通窗口), 取消最大化后仍是原来的大小.
fn current_layout(c_ui: &AppWindow, c_saved: &crate::config::WindowLayout) -> Value {
    let z_window = c_ui.window();
    let z_position = z_window.position();
    let z_size = z_window.size().to_logical(z_window.scale_factor());
    // 最小化时 (Windows 上位置为 -32000, 尺寸可能为 0) 或尺寸异常时不记录当前窗口, 沿用上次保存的位置大小与最大化状态.
    let z_abnormal = z_window.is_minimized() || z_position.x <= -30000 || z_position.y <= -30000
        || z_size.width < MIN_WINDOW_WIDTH || z_size.height < MIN_WINDOW_HEIGHT;
    let z_maximized = if z_abnormal && !z_window.is_maximized() { c_saved.maximized } else { z_window.is_maximized() };
    let (z_x, z_y, z_width, z_height) = if z_maximized || z_abnormal {
        (c_saved.x, c_saved.y, c_saved.width, c_saved.height)
    } else {
        (z_position.x, z_position.y, z_size.width.round() as u32, z_size.height.round() as u32)
    };
    json!({
        "x": z_x, "y": z_y, "width": z_width, "height": z_height, "maximized": z_maximized,
        "monitor_expanded": c_ui.get_monitor_expanded(), "monitor_width": c_ui.get_monitor_width().round() as u32,
        "bottom_collapsed": c_ui.get_bottom_collapsed(), "bottom_height": c_ui.get_bottom_height().round() as u32,
        "bottom_page": c_ui.get_bottom_page(), "expanded_groups": current_expanded_groups(c_ui),
    })
}

// 已删除或改名的分组不再记录; 分组列表尚未加载 (启动后立即退出) 时原样保留.
fn current_expanded_groups(c_ui: &AppWindow) -> Vec<String> {
    let z_groups = c_ui.get_connection_groups();
    c_ui.get_expanded_connection_groups()
        .iter()
        .filter(|c| z_groups.row_count() == 0 || z_groups.iter().any(|c_name| c_name == *c))
        .map(|c| c.to_string())
        .collect()
}

// 定时状态结果: 上传完成后让对应会话的文件列表失效; 新连接成功时读取一次目录.
#[allow(clippy::too_many_arguments)]
fn apply_polled_state(
    c_ui: &AppWindow,
    c_result: anyhow::Result<UserStateSnapshot>,
    c_state: &Mutex<Option<UserStateSnapshot>>,
    c_answers: &Arc<Mutex<Vec<String>>>,
    c_runtime: &tokio::runtime::Handle,
    c_backend: &Arc<Backend>,
    c_input: &InputQueue,
    c_mcp_refresh_ms: &AtomicU64,
) {
    let z_snap = match c_result {
        Ok(l_snap) => l_snap,
        Err(err) => {
            // 状态每 500ms 轮询一次, 同一错误不重复刷新, 让消息能按时淡出.
            let l_text = if is_en() {
                format!("Failed to read state: {err}")
            } else {
                format!("状态读取失败: {err}")
            };
            if c_ui.get_status().as_str() != l_text {
                notify(c_ui, NOTE_ERROR, l_text);
            }
            return;
        }
    };
    let z_sessions = json_array(&z_snap.sessions);
    let z_prev = {
        let mut l_old = c_state.lock().unwrap_or_else(PoisonError::into_inner);
        let l_active_connected = z_sessions.iter().any(|c| string(c, "session_id") == c_ui.get_active_session().as_str() && string(c, "status") == "connected");
        let l_needs_files = if l_active_connected {
            c_ui.get_remote_listed_session() != c_ui.get_active_session()
        } else {
            c_ui.get_remote_ready() || c_ui.get_files().row_count() > 0 || c_ui.get_directory_tree().row_count() > 0
                || !c_ui.get_file_loading_path().is_empty() || !c_ui.get_tree_loading().is_empty()
                || !c_ui.get_remote_listed_session().is_empty()
        };
        let l_day_changed = !z_snap.tasks.is_empty() && LAST_LOCAL_DAY.get() != local_today();
        let l_same_snapshot = l_old.as_ref().is_some_and(|c| {
            c.connections_rev == z_snap.connections_rev
                && c.proxies_rev == z_snap.proxies_rev
                && c.settings_rev == z_snap.settings_rev
                && c.commands_rev == z_snap.commands_rev
                && c.sessions_rev == z_snap.sessions_rev
                && c.tasks_rev == z_snap.tasks_rev
                && c.mcp_status_rev == z_snap.mcp_status_rev
                && c.active_session_id == z_snap.active_session_id
        });
        if l_same_snapshot && !l_needs_files && !l_day_changed && PENDING_UPLOAD_REFRESH.with_borrow(|c| c.is_empty()) {
            drop(l_old);
            refresh_idle_timers(c_ui, z_sessions, &z_snap.mcp_status, c_mcp_refresh_ms);
            return;
        }
        // 在调用任何界面回调前更新快照并释放锁 (O(1) Arc 共享), 避免同步重入 (如 show_session) 时锁冲突.
        std::mem::replace(&mut *l_old, Some(z_snap.clone()))
    };
    let z_mcp_changed = z_prev.as_ref().is_none_or(|c| c.mcp_status_rev != z_snap.mcp_status_rev);
    let z_now_ms = unix_now_ms();
    if c_ui.get_monitor_expanded() {
        if z_mcp_changed
            || mcp_relative_time_due(&z_snap.mcp_status, c_mcp_refresh_ms.load(Ordering::Acquire), z_now_ms)
        {
            c_mcp_refresh_ms.store(z_now_ms, Ordering::Release);
            apply_mcp_status(c_ui, &z_snap.mcp_status);
        }
    } else if z_mcp_changed {
        c_ui.set_mcp_running(boolean(&z_snap.mcp_status, "running"));
    }
    let z_sessions_changed = z_prev.as_ref().is_none_or(|c| c.sessions_rev != z_snap.sessions_rev);
    let z_tasks_changed = z_prev.as_ref().is_none_or(|c| c.tasks_rev != z_snap.tasks_rev);
    let z_prev_sessions: HashMap<&str, &Value> = if z_sessions_changed {
        z_prev
            .as_ref()
            .map(|c| {
                json_array(&c.sessions)
                    .iter()
                    .map(|l| (string(l, "session_id"), l))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        HashMap::new()
    };
    if z_sessions_changed {
        let z_session_ids = z_sessions
            .iter()
            .map(|c| string(c, "session_id"))
            .collect::<Vec<_>>();
        let z_prev_ids = z_prev_sessions.keys().copied().collect::<Vec<_>>();
        prune_closed_sessions(&z_prev_ids, &z_session_ids, c_input);
        MANUAL_BROWSE.with_borrow_mut(|c| c.retain(|l| z_session_ids.contains(&l.as_str())));
        SYNC_CWD_SESSIONS.with_borrow_mut(|c| c.retain(|l| z_session_ids.contains(&l.as_str())));
        let z_connected_ids = z_sessions
            .iter()
            .filter(|c| string(c, "status") == "connected")
            .map(|c| string(c, "session_id"))
            .collect::<Vec<_>>();
        FILE_CACHE.with_borrow_mut(|c| c.retain(|c| z_connected_ids.contains(&c.0.0.as_str())));
        TREE_CACHE.with_borrow_mut(|c| c.retain(|c, _| z_connected_ids.contains(&c.0.as_str()) && c.0 == c_ui.get_active_session().as_str()));
        // 同一标签重连沿用会话 ID, 两次轮询之间完成的重连看不到断开; 会话代次变了就作废旧列表, 下面按原目录重新读取.
        for l_session in z_sessions {
            let l_id = string(l_session, "session_id");
            if let Some(l_terminal) = l_session.get("terminal").and_then(Value::as_u64) {
                TERMINAL_GEN.lock().unwrap_or_else(PoisonError::into_inner).insert(l_id.to_owned(), l_terminal);
            }
            // 新连接的列表已先到达时已在那里作废并重建 (见 list_files 回包), 不再重复清空.
            if z_prev_sessions.get(l_id).is_some_and(|c| number(c, "link") != number(l_session, "link"))
                && LISTED_LINK.with_borrow(|c| c.get(l_id).copied()) != l_session.get("link").and_then(Value::as_u64)
            {
                // 后台标签保存的视图快照 (列表、已加载标记、选择) 一并作废, 切回时重新读取.
                c_ui.invoke_action("discard_files".into(), l_id.into());
            }
        }
    }
    let mut z_failed = Vec::new();
    let z_has_pending_refresh = PENDING_UPLOAD_REFRESH.with_borrow(|c| !c.is_empty());
    if z_tasks_changed || z_has_pending_refresh {
        let z_active_now = c_ui.get_active_session().to_string();
        let z_browse_now = c_ui.get_browse_path().to_string();
        let z_upload_running = |c_status: &str| matches!(c_status, "queued" | "preparing" | "running" | "retrying");
        // 仅统计当前目录的同目录在途上传 (不含 cancelling 和无关 MCP 相对路径任务); 节流时登记待补刷标记, 避免后续失败/取消导致漏刷.
        let z_more_uploads_here = z_snap.tasks.iter().any(|c_task| {
            string(c_task, "kind") == "upload"
                && z_upload_running(string(c_task, "status"))
                && string(c_task, "session_id") == z_active_now
                && parent_dir(string(c_task, "label")) == z_browse_now
        });
        let z_more_rel_uploads = z_snap.tasks.iter().any(|c_task| {
            string(c_task, "kind") == "upload"
                && z_upload_running(string(c_task, "status"))
                && string(c_task, "session_id") == z_active_now
                && parent_dir(string(c_task, "label")).is_empty()
        });
        if z_tasks_changed {
            // 单次 O(T) 建立 task_id -> prev_status 索引, 根除 2500 任务场景下嵌套遍历的 O(T^2) 主线程卡顿.
            let z_prev_task_statuses: HashMap<&str, &str> = z_prev
                .as_ref()
                .map(|c| {
                    c.tasks
                        .iter()
                        .map(|l| (string(l, "task_id"), string(l, "status")))
                        .collect()
                })
                .unwrap_or_default();
            for l_task in z_snap.tasks.iter() {
                let l_kind = string(l_task, "kind");
                let l_status = string(l_task, "status");
                let l_prev_status = z_prev_task_statuses.get(string(l_task, "task_id")).copied();
                let l_was = |c_status: &str| l_prev_status == Some(c_status);
                if l_kind == "upload" && l_status == "completed" && !l_was("completed") {
                    let l_sid = string(l_task, "session_id");
                    let l_parent = parent_dir(string(l_task, "label"));
                    if l_parent.is_empty() {
                        // MCP 相对路径上传 (如 "a.txt") 落在远端主目录, 按会话失效缓存以触发刷新.
                        if l_sid == z_active_now && z_more_rel_uploads && !c_ui.get_file_loading_path().is_empty() {
                            PENDING_UPLOAD_REFRESH.with_borrow_mut(|c| { c.insert((l_sid.to_owned(), String::new())); });
                        } else {
                            c_ui.invoke_action("invalidate_files".into(), l_sid.into());
                        }
                    } else if l_sid == z_active_now && l_parent == z_browse_now && z_more_uploads_here && !c_ui.get_file_loading_path().is_empty() {
                        FILE_CACHE.with_borrow_mut(|c| c.retain(|c| c.0.0 != l_sid || c.0.1 != l_parent));
                        PENDING_UPLOAD_REFRESH.with_borrow_mut(|c| { c.insert((l_sid.to_owned(), l_parent.clone())); });
                    } else {
                        invalidate_dirs(c_ui, l_sid, &[l_parent.clone()]);
                    }
                    // AI 的上传不抢用户的选择; 必须同时核对会话与目录, 防止后台标签覆盖当前标签待定位文件.
                    if string(l_task, "source") != "mcp" && l_sid == z_active_now && l_parent == z_browse_now {
                        FILE_FOCUS.set(Some((l_sid.to_owned(), string(l_task, "label").to_owned())));
                    }
                }
                // 文件夹上传涉及的子目录很多, 失败或取消时也可能已写入部分文件, 结束后让整个会话的目录缓存失效.
                if l_kind == "upload" && boolean(l_task, "directory") && matches!(l_status, "completed" | "failed" | "cancelled") && !l_was(l_status) {
                    c_ui.invoke_action("invalidate_files".into(), string(l_task, "session_id").into());
                }
                // 传输失败后进度直接从状态栏消失, 不提示容易被当成已完成 (以为下载好了而删掉服务器上的文件), 必须弹窗告知.
                if matches!(l_kind, "upload" | "download") && l_status == "failed" && !l_was("failed") {
                    let l_ai = if string(l_task, "source") == "mcp" { "[AI] " } else { "" };
                    let (l_from, l_to) = if l_kind == "download" { ("label", "local") } else { ("local", "label") };
                    let l_err = friendly_error(string(l_task, "error"));
                    z_failed.push(if is_en() {
                        format!(
                            "{l_ai}{} failed: {}\nDestination: {}\nReason: {l_err}",
                            if l_kind == "download" { "Download" } else { "Upload" },
                            string(l_task, l_from),
                            string(l_task, l_to),
                        )
                    } else {
                        format!(
                            "{l_ai}{}失败: {}\n目标位置: {}\n原因: {l_err}",
                            if l_kind == "download" { "下载" } else { "上传" },
                            string(l_task, l_from),
                            string(l_task, l_to),
                        )
                    });
                }
            }
        }
        // 冲刷被节流的待补刷目录: 在途列表已返回、或该目录已无在途上传、或已切走标签时立即补刷, 防止漏刷.
        let z_loading_now = !c_ui.get_file_loading_path().is_empty();
        let mut z_flush_refresh = Vec::new();
        PENDING_UPLOAD_REFRESH.with_borrow_mut(|c_pending| {
            c_pending.retain(|(l_sid, l_dir)| {
                let l_still_busy = l_sid == &z_active_now
                    && z_loading_now
                    && if l_dir.is_empty() { z_more_rel_uploads } else { l_dir == &z_browse_now && z_more_uploads_here };
                if l_still_busy {
                    true
                } else {
                    z_flush_refresh.push((l_sid.clone(), l_dir.clone()));
                    false
                }
            });
        });
        for (l_sid, l_dir) in z_flush_refresh {
            if l_dir.is_empty() {
                c_ui.invoke_action("invalidate_files".into(), l_sid.into());
            } else {
                invalidate_dirs(c_ui, &l_sid, &[l_dir]);
            }
        }
    }
    if !z_failed.is_empty() {
        notify(
            c_ui,
            NOTE_ERROR,
            if is_en() {
                format!("{} transfer(s) failed; see Tasks", z_failed.len())
            } else {
                format!("{} 个传输任务失败, 详见任务列表", z_failed.len())
            },
        );
        alert_transfer_failures(c_runtime, c_ui.as_weak(), z_failed);
    }
    // 状态栏分工: 左侧为事件消息 (含连接失败原因与重试), 中间只显示当前会话的简短状态, 右侧为传输.
    // 会话刚变为失败时在左侧提示一次.
    if z_sessions_changed {
        for l_session in z_sessions {
            let l_status = string(l_session, "status");
            let l_reason = session_error(l_status);
            let l_id = string(l_session, "session_id");
            let l_was = z_prev_sessions.get(l_id).map(|c| string(c, "status"));
            if l_status == "connected"
                && c_ui.get_status_retry().as_str() == "reconnect"
                && c_ui.get_status_retry_arg().as_str() == l_id
            {
                c_ui.invoke_dismiss_retry("reconnect".into());
            }
            if !l_reason.is_empty() && l_was != Some(l_status) {
                let l_label = if l_status.starts_with("error: 连接已断开:") {
                    t("连接已断开", "Disconnected")
                } else {
                    t("连接失败", "Connection failed")
                };
                notify_retry(c_ui, format!("{} {l_label}: {l_reason}", server_label(l_session)), "reconnect", l_id.into());
            }
        }
    }
    apply_state_snapshot(c_ui, &z_snap, z_prev.as_ref(), c_answers, Some(c_backend), false);
    let z_active = c_ui.get_active_session().to_string();
    let z_active_session = z_sessions
        .iter()
        .find(|c| string(c, "session_id") == z_active);
    let z_connected = z_active_session.is_some_and(|c| string(c, "status") == "connected");
    if z_connected && c_ui.get_remote_listed_session().as_str() != z_active {
        c_ui.set_remote_listed_session(z_active.clone().into());
        let z_sync_cwd = SYNC_CWD_SESSIONS.with_borrow_mut(|c| c.remove(&z_active));
        let mut z_path = c_ui.get_browse_path().to_string();
        // 仅在初始未列出或真正重连后, 且用户未在文件面板主动切过目录时承接终端 OSC 7 上报的工作目录;
        // 普通文件操作 (上传/新建/改名/删除等) 触发的列表刷新保留当前 browse_path, 不被 OSC 7 覆盖.
        let z_allow_osc7 = z_path.is_empty()
            || z_path == "."
            || (z_sync_cwd && !MANUAL_BROWSE.with_borrow(|c| c.contains(&z_active)));
        if z_allow_osc7
            && let Some(l_cwd) = z_active_session
                .and_then(|c| c.get("cwd"))
                .and_then(Value::as_str)
                .filter(|c| c.starts_with('/'))
        {
            z_path = l_cwd.to_owned();
        }
        dispatch(c_runtime, c_backend, c_ui.as_weak(), "list_files", json!({"session_id":z_active,"path":z_path}));
    } else if !z_connected {
        // 断开后关闭打开中的文件操作/转到目录弹窗并清空文件列表与目录树, 重新连接时按规则重新读取.
        if !z_active.is_empty() {
            SYNC_CWD_SESSIONS.with_borrow_mut(|c| { c.insert(z_active.clone()); });
        }
        close_file_dialogs(c_ui, &z_active);
        invalidate_file_cache(c_ui, &z_active);
        c_ui.set_remote_ready(false);
        c_ui.set_remote_listed_session(SharedString::default());
        clear_file_rows(c_ui);
        c_ui.set_directory_tree(ModelRc::default());
        c_ui.set_selected_remote(SharedString::default());
        c_ui.set_selected_files_count(0);
        c_ui.set_selected_file_paths(SharedString::default());
    }
}

// 定时终端结果: 用户切换标签、滚动或正在选择时丢弃迟到画面; 序号未变不重复应用.
// 返回 true 表示前端已调整偏移或清空缓存, 需要立即补读一帧完整画面.
fn apply_polled_terminal(
    c_ui: &AppWindow,
    c_view: &TerminalView,
    c_session: &str,
    c_scroll: i32,
    c_sequence: &Mutex<(String, u64, i32)>,
) -> bool {
    if c_ui.get_active_session().as_str() != c_session {
        return false;
    }
    // 不刷新画面时 (翻看历史、拖选) 输入模式与备用屏状态仍随远端更新, 按键和粘贴按最新模式编码.
    if c_view.unchanged {
        c_ui.set_bracketed_paste(c_view.bracketed_paste);
        c_ui.set_application_cursor(c_view.application_cursor);
        c_ui.set_modified_keys(i32::from(c_view.modified_keys));
        c_ui.set_mouse_mode(i32::from(c_view.mouse));
        c_ui.set_mouse_tracking(i32::from(c_view.mouse_tracking));
        c_ui.set_alternate_screen(c_view.alternate_screen);
        // 翻看历史期间若远端切入全屏程序 (vim/htop 等), 立即退出历史冻结并刷新进入实时备用屏.
        if c_view.alternate_screen && c_ui.get_terminal_scroll_offset() > 0 {
            c_sequence.lock().unwrap().0.clear();
            c_ui.set_terminal_scroll_offset(0);
            return true;
        }
        // 翻看历史期间 (非拖选) 按单调累计滚出行基址 history_base 精确对齐阅读行:
        // 1) 历史被清空 (CSI 3 J) 或解析器重建: 钳位偏移并立刻重绘;
        // 2) 缓冲未满 (history_lines 增量等于 history_base 增量): 零重绘推进偏移与基址;
        // 3) 缓冲满淘汰顶行 (delta > hist_grow): 缓冲区行号整体左移, 推进 scroll_offset 并立刻重绘新帧.
        if c_scroll > 0
            && c_ui.get_terminal_scroll_offset() == c_scroll
            && !c_ui.get_selection_dragging()
        {
            let l_new_hist = c_view.history_lines.min(i32::MAX as usize) as i32;
            let l_old_hist = c_ui.get_terminal_history_lines();
            let l_new_base = c_view.history_base;
            let l_old_base = RENDERED_HISTORY_BASE.get().unwrap_or(l_new_base);
            if l_new_hist < l_old_hist || l_new_base < l_old_base {
                c_sequence.lock().unwrap().0.clear();
                let l_clamped = c_scroll.min(l_new_hist.max(0));
                c_ui.set_terminal_view_offset(l_clamped);
                c_ui.set_terminal_scroll_offset(l_clamped);
                c_ui.set_terminal_history_lines(l_new_hist.max(0));
                return true;
            }
            let l_delta = l_new_base.saturating_sub(l_old_base);
            if l_delta > 0 {
                let l_hist_grow = (l_new_hist - l_old_hist) as u64;
                let l_next_scroll = (c_scroll as u64).saturating_add(l_delta).min(l_new_hist as u64) as i32;
                if l_hist_grow == l_delta {
                    {
                        let mut l_old = c_sequence.lock().unwrap();
                        if l_old.0 == c_session {
                            l_old.2 = l_next_scroll;
                        }
                    }
                    RENDERED_HISTORY_BASE.set(Some(l_new_base));
                    // 必须先更新 view_offset/scroll_offset 再更新 history_lines: history_lines 变化会无条件调用 sync-terminal-scroll,
                    // 使新增仅 1 行时也能把视口像素位置与 terminal-view-first-row 精确锚定在同一行.
                    c_ui.set_terminal_view_offset(l_next_scroll);
                    c_ui.set_terminal_scroll_offset(l_next_scroll);
                    c_ui.set_terminal_history_lines(l_new_hist);
                } else {
                    // 缓冲满淘汰导致旧 runs 行号左移: 暂保留旧 view_offset 与 RENDERED_HISTORY_BASE 直到新帧落盘, 防止间隙选区错位.
                    c_sequence.lock().unwrap().0.clear();
                    c_ui.set_terminal_scroll_offset(l_next_scroll);
                    if l_new_hist != l_old_hist {
                        c_ui.set_terminal_history_lines(l_new_hist);
                    }
                    return true;
                }
            }
        }
        return false;
    }
    if c_ui.get_terminal_scroll_offset() != c_scroll || c_ui.get_selection_dragging() {
        return false;
    }
    let z_seq = c_view.seq;
    let z_actual_scroll = c_view.scroll_offset.min(i32::MAX as usize) as i32;
    let mut z_old = c_sequence.lock().unwrap();
    if z_old.0 != c_session || z_old.2 != c_scroll || z_old.1 != z_seq {
        // 残留选区 (点击时轻微移动也会选中) 不能让画面停止刷新: 选区处文字未变 (如 tmux 状态栏走时或满缓冲平滑推进) 时保留, 变了就取消.
        let z_spans = c_ui.get_selection_spans().iter().collect::<Vec<_>>();
        let z_before = if z_spans.is_empty() {
            SELECTION_SPANS_BASELINE.set(None);
            None
        } else {
            // 优先使用 select_terminal_cells 返回的选中瞬间基准; 兜底使用已渲染 terminal_text.
            SELECTION_SPANS_BASELINE
                .with_borrow(|c| c.clone())
                .or_else(|| {
                    let l_text = c_ui.get_terminal_text();
                    (!l_text.is_empty()).then(|| spans_text(l_text.as_str(), &z_spans))
                })
        };
        apply_terminal(c_ui, c_view);
        if !z_spans.is_empty() {
            if c_view.text_included {
                let l_after = spans_text(c_view.text.as_str(), &z_spans);
                if z_before.as_ref().is_some_and(|c| *c != l_after) {
                    clear_terminal_selection_ui(c_ui);
                } else {
                    SELECTION_SPANS_BASELINE.set(Some(l_after));
                }
            } else {
                // 在途旧请求按需跳过了 text 构造: 保留选区与基准, 触发一次带 text 的补读核验.
                z_old.0.clear();
                drop(z_old);
                if z_actual_scroll != c_scroll {
                    c_ui.set_terminal_scroll_offset(z_actual_scroll);
                }
                return true;
            }
        }
        *z_old = (c_session.to_owned(), z_seq, z_actual_scroll);
    }
    drop(z_old);
    // 后台进入全屏程序或清空历史时, 旧偏移可能已经不存在; 按实际位置恢复, 避免继续误判为历史冻结.
    if z_actual_scroll != c_scroll {
        c_ui.set_terminal_scroll_offset(z_actual_scroll);
    }
    false
}

// 选区各片段覆盖的文字, 只用于比较刷新前后选区处是否变化.
fn spans_text(c_text: &str, c_spans: &[SelectionSpan]) -> String {
    let z_lines = c_text.split('\n').collect::<Vec<_>>();
    c_spans
        .iter()
        .map(|c_span| {
            let (l_left, l_right) = (c_span.col.max(0) as usize, (c_span.col + c_span.cells).max(0) as usize);
            let mut l_col = 0;
            z_lines.get(c_span.row.max(0) as usize).map_or(String::new(), |c_line| {
                c_line.chars().filter(|c_char| {
                    let l_inside = (l_left..l_right).contains(&l_col);
                    l_col += c_char.width().unwrap_or(0);
                    l_inside
                }).collect()
            })
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn dispatch(
    c_runtime: &tokio::runtime::Handle,
    c_backend: &Arc<Backend>,
    c_weak: slint::Weak<AppWindow>,
    c_method: &str,
    mut c_args: Value,
) {
    let z_backend = c_backend.clone();
    let z_method = c_method.to_string();
    // 目录请求与其属性补全都记下所属列表的代数, 回包时已有更新的列表 (刷新、换目录、切换视图) 则丢弃.
    // 补全在列表回包处理中立即发出, 沿用该列表的代数.
    let z_list_context = if matches!(c_method, "list_files" | "file_details") {
        let Some(z_ui) = c_weak.upgrade() else { return; };
        let mut z_request = z_ui.get_file_request_generation();
        if c_method == "list_files" {
            // 自动刷新和点击目录共用入口, 都不能在旧列表上继续执行文件操作.
            let z_path = string(&c_args, "path");
            let z_changed = z_ui.get_browse_path().as_str() != z_path;
            let z_cached = z_changed.then(|| cached_file_rows(string(&c_args, "session_id"), z_path)).flatten();
            if z_changed { z_ui.set_file_scroll_y(0.0); }
            // 换目录且无缓存时清空旧目录的行; 同一目录刷新保留当前行, 避免闪空和滚动位置丢失.
            if let Some((l_rows, l_label)) = z_cached {
                set_file_rows(&z_ui, l_rows);
                z_ui.set_file_time_label(l_label);
            } else if z_changed {
                clear_file_rows(&z_ui);
            }
            z_ui.set_browse_path(z_path.into());
            z_ui.set_file_loading_path(z_path.into());
            // 先定位再读取, 点击后目录树立即响应, 不等慢网络回包.
            scroll_tree_to(&z_ui, z_path);
            z_ui.set_remote_listed_session(string(&c_args, "session_id").into());
            z_ui.set_remote_ready(false);
            z_ui.set_selected_remote("".into());
            z_ui.set_selected_files_count(0);
            z_ui.set_selected_file_paths("".into());
            z_request = z_request.wrapping_add(1);
            z_ui.set_file_request_generation(z_request);
            // 后台据此把未展开的上级目录与列表一起读回, 目录树不用逐级等待.
            c_args["tree_expanded"] = z_ui.get_directory_tree().iter().filter(|c| c.expanded).map(|c| c.path.to_string()).collect::<Vec<_>>().into();
        }
        Some((z_ui.get_view_generation(), z_request))
    } else { None };
    if matches!(c_method, "set_permissions" | "rename_file" | "delete_files" | "delete_files_fast" | "create_directory" | "create_file" | "copy_file" | "check_remote_names" | "file_details") {
        attach_listed_link(&mut c_args);
    }
    c_runtime.spawn(async move {
        let mut z_result = z_backend.call(&z_method, c_args.clone(), Actor::User).await;
        if z_method == "list_files" {
            if let Ok(z_value) = &mut z_result {
                z_value["requested_path"] = c_args["path"].clone();
            }
        }
        // 修改可能部分成功后报错, 成败都使所在目录的旧缓存失效; 包括操作期间用户已切到别的标签.
        if matches!(z_method.as_str(), "set_permissions" | "copy_file" | "rename_file" | "delete_files" | "delete_files_fast" | "create_directory" | "create_file") {
            let z_session = string(&c_args, "session_id").to_owned();
            let mut z_dirs = if z_method.starts_with("create_") {
                vec![string(&c_args, "path").to_owned()]
            } else if z_method.starts_with("delete_") {
                array(&c_args, "paths").iter().filter_map(Value::as_str).map(parent_dir).collect()
            } else {
                vec![parent_dir(string(&c_args, "path"))]
            };
            z_dirs.sort();
            z_dirs.dedup();
            let _ = c_weak.upgrade_in_event_loop(move |c_ui| invalidate_dirs(&c_ui, &z_session, &z_dirs));
        }
        let z_op_session = Some(string(&c_args, "session_id"))
            .filter(|c| !c.is_empty())
            .map(str::to_owned);
        clear_secrets(&mut c_args);
        complete(c_weak, z_method, z_result, z_list_context, z_op_session);
    });
}

// 基于后端 vt100::Screen 真实单元格计算选区与复制文字, 根治宽字符、Emoji、自动折行与行尾空白错位.
fn select_terminal_text(
    c_ui: &AppWindow,
    c_backend: &Backend,
    c_row: i32,
    c_col: i32,
    c_end_row: i32,
    c_end_col: i32,
    c_word: bool,
) {
    let z_session = c_ui.get_active_session();
    if z_session.is_empty() {
        clear_terminal_selection_ui(c_ui);
        return;
    }
    let z_offset = c_ui.get_terminal_view_offset().max(0) as usize;
    let z_try_lock = c_ui.get_selection_dragging() && !c_word;
    let z_selection = match c_backend.select_terminal_cells(
        z_session.as_str(),
        z_offset,
        RENDERED_HISTORY_BASE.get(),
        (c_row, c_col),
        (c_end_row, c_end_col),
        c_word,
        MAX_COPY_BYTES,
        z_try_lock,
    ) {
        Ok(Some(l_selection)) => l_selection,
        // 拖选遇锁竞争时保留当前选区不清空, 避免刷屏期间拖选闪烁丢失.
        Ok(None) => return,
        Err(_) => {
            clear_terminal_selection_ui(c_ui);
            return;
        }
    };
    let z_spans = z_selection
        .spans
        .into_iter()
        .map(|c| SelectionSpan {
            row: c.row,
            col: c.col,
            cells: c.cells,
        })
        .collect::<Vec<_>>();
    if z_spans.is_empty() {
        SELECTION_SPANS_BASELINE.set(None);
    } else {
        SELECTION_SPANS_BASELINE.set(Some(z_selection.spans_text));
    }
    c_ui.set_selection_spans(ModelRc::new(VecModel::from(z_spans)));
    c_ui.set_selected_terminal_text(z_selection.text.into());
    if z_selection.truncated {
        notify(c_ui, NOTE_WARN, t("所选文本最多复制 1 MB, 请分段复制", "Selection copy limit is 1 MB; copy in smaller chunks"));
    }
}

// 文件列表选区追踪器: 绑定当前 VecModel<FileRow>, 缓存 path -> 行索引与有序已选索引集合,
// 使 2 万行大目录单击/切换/清除选行仅原地更新变更行, 复杂度降至 O(1).
#[derive(Default)]
struct FileSelectionTracker {
    model_ptr: usize,
    row_count: usize,
    first_path: SharedString,
    last_path: SharedString,
    path_to_idx: HashMap<SharedString, usize>,
    paths: Vec<SharedString>,
    selected: BTreeSet<usize>,
}

impl FileSelectionTracker {
    fn reset(&mut self) {
        self.model_ptr = 0;
        self.row_count = 0;
        self.first_path = SharedString::default();
        self.last_path = SharedString::default();
        self.path_to_idx.clear();
        self.paths.clear();
        self.selected.clear();
    }

    fn sync(&mut self, c_model: &VecModel<FileRow>) {
        let z_ptr = c_model as *const VecModel<FileRow> as usize;
        let z_len = c_model.row_count();
        let z_first = if z_len > 0 { c_model.row_data(0).map(|c| c.path).unwrap_or_default() } else { SharedString::default() };
        let z_last = if z_len > 0 { c_model.row_data(z_len - 1).map(|c| c.path).unwrap_or_default() } else { SharedString::default() };
        if self.model_ptr == z_ptr
            && self.row_count == z_len
            && self.first_path == z_first
            && self.last_path == z_last
        {
            return;
        }
        self.model_ptr = z_ptr;
        self.row_count = z_len;
        self.first_path = z_first;
        self.last_path = z_last;
        self.path_to_idx.clear();
        self.path_to_idx.reserve(z_len);
        self.paths.clear();
        self.paths.reserve(z_len);
        self.selected.clear();
        for i in 0..z_len {
            if let Some(l_row) = c_model.row_data(i) {
                if l_row.selected {
                    self.selected.insert(i);
                }
                self.path_to_idx.insert(l_row.path.clone(), i);
                self.paths.push(l_row.path);
            }
        }
    }

    fn set_row_selected(c_model: &VecModel<FileRow>, c_index: usize, c_selected: bool) -> bool {
        if let Some(mut l_row) = c_model.row_data(c_index)
            && l_row.selected != c_selected
        {
            l_row.selected = c_selected;
            c_model.set_row_data(c_index, l_row);
            return true;
        }
        false
    }

    // 按单击/切换/区间/右键语义原地更新 VecModel<FileRow>, 返回实际写入模型的变更行数;
    // 右键命中已选行时保持原多选状态返回 None.
    fn select(
        &mut self,
        c_model: &VecModel<FileRow>,
        c_path: &str,
        c_anchor_path: &str,
        c_toggle: bool,
        c_range: bool,
        c_context: bool,
    ) -> Option<usize> {
        self.sync(c_model);
        let z_target = *self.path_to_idx.get(c_path)?;
        if c_context && self.selected.contains(&z_target) {
            return None;
        }
        let mut z_updates = 0usize;
        if c_range {
            let z_anchor = self.path_to_idx.get(c_anchor_path).copied().unwrap_or(z_target);
            let (z_lo, z_hi) = (z_anchor.min(z_target), z_anchor.max(z_target));
            let z_old = std::mem::take(&mut self.selected);
            for l_idx in &z_old {
                if (*l_idx < z_lo || *l_idx > z_hi) && Self::set_row_selected(c_model, *l_idx, false) {
                    z_updates += 1;
                }
            }
            for l_idx in z_lo..=z_hi {
                if !z_old.contains(&l_idx) && Self::set_row_selected(c_model, l_idx, true) {
                    z_updates += 1;
                }
                self.selected.insert(l_idx);
            }
        } else if c_toggle {
            if self.selected.remove(&z_target) {
                if Self::set_row_selected(c_model, z_target, false) {
                    z_updates += 1;
                }
            } else {
                self.selected.insert(z_target);
                if Self::set_row_selected(c_model, z_target, true) {
                    z_updates += 1;
                }
            }
        } else {
            let z_old = std::mem::take(&mut self.selected);
            for l_idx in &z_old {
                if *l_idx != z_target && Self::set_row_selected(c_model, *l_idx, false) {
                    z_updates += 1;
                }
            }
            if !z_old.contains(&z_target) && Self::set_row_selected(c_model, z_target, true) {
                z_updates += 1;
            }
            self.selected.insert(z_target);
        }
        Some(z_updates)
    }

    fn select_all(&mut self, c_model: &VecModel<FileRow>) -> usize {
        self.sync(c_model);
        let mut z_updates = 0usize;
        for i in 0..self.row_count {
            if self.selected.insert(i) && Self::set_row_selected(c_model, i, true) {
                z_updates += 1;
            }
        }
        z_updates
    }

    fn clear_all(&mut self, c_model: &VecModel<FileRow>) -> usize {
        self.sync(c_model);
        let mut z_updates = 0usize;
        for l_idx in std::mem::take(&mut self.selected) {
            if Self::set_row_selected(c_model, l_idx, false) {
                z_updates += 1;
            }
        }
        z_updates
    }

    fn selected_paths(&self) -> Vec<&str> {
        self.selected
            .iter()
            .filter_map(|&i| self.paths.get(i).map(SharedString::as_str))
            .collect()
    }
}

fn select_remote_files(
    c_ui: &AppWindow,
    c_path: &str,
    c_toggle: bool,
    c_range: bool,
    c_context: bool,
) {
    if !c_ui.get_remote_ready() {
        return;
    }
    let z_model = c_ui.get_files();
    let Some(z_rows) = z_model.as_any().downcast_ref::<VecModel<FileRow>>() else {
        return;
    };
    let z_anchor = c_ui.get_selected_remote();
    let z_handled = FILE_SELECTION.with_borrow_mut(|c| {
        c.select(z_rows, c_path, z_anchor.as_str(), c_toggle, c_range, c_context).is_some()
    });
    if !z_handled {
        return;
    }
    if !c_range {
        c_ui.set_selected_remote(c_path.into());
    }
    FILE_SELECTION.with_borrow(|c| apply_file_selection_summary(c_ui, &c.selected_paths()));
}

fn apply_file_selection_summary(c_ui: &AppWindow, c_paths: &[&str]) {
    c_ui.set_selected_files_count(c_paths.len() as i32);
    c_ui.set_selected_file_paths(c_paths.join("\n").into());
    if c_paths.is_empty() {
        c_ui.set_selected_remote("".into());
    } else if c_ui.get_selected_remote().is_empty() {
        c_ui.set_selected_remote(c_paths[0].into());
    }
    if c_paths.len() > 1 {
        notify(
            c_ui,
            NOTE_INFO,
            if is_en() {
                format!("{} items selected", c_paths.len())
            } else {
                format!("已选择 {} 项", c_paths.len())
            },
        );
    }
}

// c_link: 发起上传 (打开选择框或拖入) 时所展示列表的连接代次; 重名检查、覆盖确认后的提交都带上它,
// 期间标签已重连时后台拒绝, 覆盖许可不会用到新连接上.
fn upload_paths(
    c_runtime: &tokio::runtime::Handle,
    c_backend: &Arc<Backend>,
    c_weak: slint::Weak<AppWindow>,
    c_session: String,
    c_link: Option<u64>,
    c_directory: String,
    c_paths: Vec<std::path::PathBuf>,
    c_limit: usize,
) {
    if c_paths.is_empty() || c_paths.len() > c_limit {
        show_notice(
            c_weak,
            NOTE_WARN,
            if is_en() {
                format!("Select or drop 1 to {c_limit} items")
            } else {
                format!("一次请选择或拖入 1～{c_limit} 项")
            },
        );
        return;
    }
    let z_backend = c_backend.clone();
    c_runtime.spawn(async move {
        // 拖入上传不经过选择框, 在这里提前建立传输连接; 已建好时立即返回.
        let _ = z_backend.call("warm_transfer", json!({"session_id":c_session,"_link":c_link}), Actor::User).await;
        // 校验本地文件名与类型放到阻塞线程并缓存 is_dir, 避免慢速磁盘阻塞 Tokio 工作线程及重复 stat.
        let z_checked = tokio::task::spawn_blocking(move || -> std::result::Result<Vec<(std::path::PathBuf, String, bool)>, &'static str> {
            let mut l_items = Vec::with_capacity(c_paths.len());
            for l_path in c_paths {
                let Some(l_name) = l_path
                    .file_name()
                    .and_then(|c| c.to_str())
                    .filter(|c| !c.is_empty() && !c.chars().any(char::is_control))
                    .map(str::to_owned)
                else {
                    return Err(t("文件名无效", "Invalid filename"));
                };
                let Ok(l_meta) = std::fs::metadata(&l_path) else {
                    return Err(t("只能上传普通文件或文件夹", "Only regular files and folders can be uploaded"));
                };
                if !l_meta.is_file() && !l_meta.is_dir() {
                    return Err(t("只能上传普通文件或文件夹", "Only regular files and folders can be uploaded"));
                }
                l_items.push((l_path, l_name, l_meta.is_dir()));
            }
            Ok(l_items)
        })
        .await;
        let z_items = match z_checked {
            Ok(Ok(l_items)) => l_items,
            Ok(Err(l_msg)) => { show_notice(c_weak, NOTE_WARN, l_msg.into()); return; }
            Err(_) => { show_notice(c_weak, NOTE_ERROR, t("检查上传源文件异常", "Failed to inspect source files").into()); return; }
        };
        let z_paths = z_items.iter().map(|c| c.0.clone()).collect::<Vec<_>>();
        let z_is_dirs = z_items.iter().map(|c| c.2).collect::<Vec<_>>();
        let mut z_names = z_items.into_iter().map(|c| c.1).collect::<Vec<_>>();
        // 串行化"查询同远端目录在途上传 -> 远端重名检查 -> 登记后台任务", 避免连续拖入/批量上传在提交时撞车.
        let _z_plan_guard = UPLOAD_PLAN_LOCK.lock().await;
        let mut z_inflight = active_upload_names(&z_backend, &c_session, &c_directory).await;
        // 来自不同目录的同名文件在批次内也会互相冲突, 后者先改名 (同时避开在途上传目标); 之后对最终名称统一检查.
        let mut z_seen = std::collections::HashSet::new();
        for (z_name, &z_is_dir) in z_names.iter_mut().zip(&z_is_dirs) {
            if !z_seen.insert(z_name.clone()) {
                let Some(l_unique) = try_unique_name(z_name, z_is_dir, |c| z_seen.contains(c) || z_inflight.contains(c)) else {
                    show_notice(c_weak, NOTE_ERROR, unique_name_error(z_name, true));
                    return;
                };
                *z_name = l_unique;
                z_seen.insert(z_name.clone());
            }
        }
        // 只查最终名称是否已存在 (并发查询, 最多等待 10 秒以兼容高延迟代理), 不读整个目录;
        // 超时或失败直接提示并中止, 不静默回退可能过期/截断的本地目录缓存以免传完 100% 才报错.
        show_notice(c_weak.clone(), NOTE_INFO, t("正在检查目标目录中的同名文件...", "Checking existing files...").into());
        let mut z_taken = match check_remote_names_batch(&z_backend, &c_session, c_link, &c_directory, &z_names).await {
            Ok(l_existing) => l_existing,
            Err(RemoteNameCheckError::Failed(err)) => {
                let l_err = friendly_error(&format!("{err:#}"));
                show_notice(
                    c_weak,
                    NOTE_ERROR,
                    if is_en() {
                        format!("Failed to check remote folder: {l_err}")
                    } else {
                        format!("检查远端目录失败: {l_err}")
                    },
                );
                return;
            }
            Err(RemoteNameCheckError::Timeout) => {
                show_notice(
                    c_weak,
                    NOTE_ERROR,
                    t("检查远端同名文件超时, 已取消上传, 请稍后重试", "Timed out checking remote files; upload cancelled, please retry").into(),
                );
                return;
            }
        };
        let z_conflict_flags = z_names
            .iter()
            .map(|c| z_taken.contains(c) || z_inflight.contains(c))
            .collect::<Vec<_>>();
        let z_conflicts = z_names
            .iter()
            .zip(&z_conflict_flags)
            .filter(|(_, l_hit)| **l_hit)
            .map(|(l_name, _)| {
                if z_inflight.contains(l_name) {
                    format!("{l_name} ({})", t("正在上传", "uploading"))
                } else {
                    l_name.clone()
                }
            })
            .collect::<Vec<_>>();
        // 覆盖许可按文件记录: 只有确认框里列出的目标可以覆盖.
        let mut z_overwrite = vec![false; z_names.len()];
        let mut z_skip = vec![false; z_names.len()];
        if !z_conflicts.is_empty() {
            let l_ctx = if is_en() { c_directory.clone() } else { format!("上传到 {c_directory}") };
            let Some(l_choice) = ask_conflict(c_weak.clone(), l_ctx, &z_conflicts).await else { return; };
            match l_choice {
                ConflictChoice::Overwrite => z_overwrite = z_conflict_flags,
                ConflictChoice::Skip => z_skip = z_conflict_flags,
                ConflictChoice::KeepBoth => {
                    z_inflight = active_upload_names(&z_backend, &c_session, &c_directory).await;
                    z_taken.extend(z_inflight.iter().cloned());
                    // 保留两者优先尝试 names_only 全量列出目录; 若超时、失败或命中 2 万条截断上限,
                    // 改用 check_remote_names 增量探测确认目标在远端确实不存在, 避免传完 100% 才报错.
                    let z_list_res = tokio::time::timeout(
                        Duration::from_secs(10),
                        z_backend.call("list_files", json!({"session_id":c_session,"_link":c_link,"path":c_directory,"names_only":true}), Actor::User),
                    )
                    .await;
                    let z_listing_complete = match z_list_res {
                        Ok(Ok(l_list)) => {
                            z_taken.extend(array(&l_list, "entries").iter().map(|l| string(l, "name").to_owned()));
                            !boolean(&l_list, "truncated")
                        }
                        _ => false,
                    };
                    let z_need_rename = z_names
                        .iter()
                        .zip(&z_conflict_flags)
                        .map(|(l_name, &l_flag)| l_flag || z_taken.contains(l_name))
                        .collect::<Vec<_>>();
                    if z_listing_complete {
                        for ((z_name, &z_is_dir), &z_rename) in z_names.iter_mut().zip(&z_is_dirs).zip(&z_need_rename) {
                            if z_rename {
                                let Some(l_unique) = try_unique_name(z_name, z_is_dir, |c| z_taken.contains(c) || z_seen.contains(c)) else {
                                    show_notice(c_weak, NOTE_ERROR, unique_name_error(z_name, true));
                                    return;
                                };
                                *z_name = l_unique;
                                z_taken.insert(z_name.clone());
                                z_seen.insert(z_name.clone());
                            }
                        }
                    } else {
                        show_notice(
                            c_weak.clone(),
                            NOTE_INFO,
                            t("远端目录较大或列表超时, 正在增量探测可用文件名...", "Remote folder large or listing timed out; probing available filenames...").into(),
                        );
                        let z_probe_backend = z_backend.clone();
                        let z_probe_session = c_session.clone();
                        let z_probe_dir = c_directory.clone();
                        let z_probed = resolve_remote_unique_names(
                            &mut z_names,
                            &z_is_dirs,
                            &z_need_rename,
                            &mut z_taken,
                            &mut z_seen,
                            move |c_batch| {
                                let l_backend = z_probe_backend.clone();
                                let l_session = z_probe_session.clone();
                                let l_dir = z_probe_dir.clone();
                                async move { check_remote_names_batch(&l_backend, &l_session, c_link, &l_dir, &c_batch).await }
                            },
                        )
                        .await;
                        if let Err(err) = z_probed {
                            let l_msg = match err {
                                RemoteUniqueError::Timeout => t(
                                    "探测远端可用文件名超时, 已取消上传, 请稍后重试",
                                    "Timed out probing available remote filenames; upload cancelled, please retry",
                                ).into(),
                                RemoteUniqueError::Failed(l_err) => {
                                    let l_text = friendly_error(&format!("{l_err:#}"));
                                    if is_en() {
                                        format!("Failed to probe available remote filenames: {l_text}")
                                    } else {
                                        format!("探测远端可用文件名失败: {l_text}")
                                    }
                                }
                                RemoteUniqueError::Exhausted(l_name) => unique_name_error(&l_name, true),
                            };
                            show_notice(c_weak, NOTE_ERROR, l_msg);
                            return;
                        }
                    }
                }
            }
        }
        let mut z_count = 0;
        let mut z_failed = 0;
        let mut z_first_err: Option<anyhow::Error> = None;
        let z_skipped = z_skip.iter().filter(|c| **c).count();
        for (i, (((z_path, z_name), z_overwrite), z_is_dir)) in z_paths.into_iter().zip(z_names).zip(z_overwrite).zip(z_is_dirs).enumerate() {
            if z_skip[i] { continue; }
            let z_remote = format!("{}/{}", c_directory.trim_end_matches('/'), z_name);
            let z_result = z_backend
                .call(
                    if z_is_dir { "upload_directory" } else { "upload_file" },
                    json!({"session_id":c_session,"_link":c_link,"local_path":z_path,"remote_path":z_remote,"overwrite":z_overwrite}),
                    Actor::User,
                )
                .await;
            if let Err(err) = z_result {
                if is_fatal_batch_error(&err) {
                    show_notice(c_weak, NOTE_ERROR, batch_error(true, z_count, &err));
                    return;
                }
                z_failed += 1;
                z_first_err.get_or_insert(err);
                continue;
            }
            z_count += 1;
        }
        finish_transfer_batch(c_weak, true, z_count, z_failed, z_skipped, z_first_err);
    });
}

fn toggle_directory_tree(
    c_runtime: &tokio::runtime::Handle,
    c_backend: &Arc<Backend>,
    c_weak: slint::Weak<AppWindow>,
    c_path: String,
) {
    let Some(z_ui) = c_weak.upgrade() else {
        return;
    };
    let mut z_nodes = z_ui.get_directory_tree().iter().collect::<Vec<_>>();
    let Some(z_initial_index) = z_nodes.iter().position(|c| c.path.as_str() == c_path) else {
        return;
    };
    let z_prev_loading = z_ui.get_tree_loading();
    // 未展开且正在加载的同一节点重复点击忽略; 已预展开 (过期缓存刷新中) 时允许直接收起.
    if !z_nodes[z_initial_index].expanded && z_prev_loading.as_str() == c_path {
        return;
    }
    // 无论接下来收起还是展开节点, 先作废旧的在途加载请求, 避免代理慢目录卡住整棵目录树或迟到回包误撑开;
    // 若旧加载节点不是当前目标且来自过期缓存预展开, 同步撤回其未刷新完成的旧子树, 避免残留或污染父目录缓存.
    let mut z_withdrawn = false;
    if !z_prev_loading.is_empty() {
        z_ui.set_tree_loading("".into());
        TREE_REQUEST.with(|c| c.set(c.get().wrapping_add(1)));
        if z_prev_loading.as_str() != c_path {
            z_withdrawn = collapse_tree_node(&mut z_nodes, z_prev_loading.as_str());
        }
    }
    let Some(z_index) = z_nodes.iter().position(|c| c.path.as_str() == c_path) else {
        if z_withdrawn {
            z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
        }
        return;
    };
    let z_depth = z_nodes[z_index].depth;
    if z_nodes[z_index].expanded {
        z_nodes[z_index].expanded = false;
        let z_end = z_nodes
            .iter()
            .enumerate()
            .skip(z_index + 1)
            .find(|(_, c)| c.depth <= z_depth)
            .map(|(i, _)| i)
            .unwrap_or(z_nodes.len());
        let z_subtree = z_nodes.drain(z_index + 1..z_end).collect::<Vec<_>>();
        TREE_CACHE.with_borrow_mut(|c_cache| {
            // 只保留当前会话的子树, 内存随会话切换释放.
            let z_session = z_ui.get_active_session().to_string();
            c_cache.retain(|c, _| c.0 == z_session);
            // 隐藏子树和可见节点一样受限, 浏览很多目录时不会无限积累.
            if c_cache.values().map(|c| c.0.len()).sum::<usize>() + z_subtree.len() > 2 * MAX_TREE_NODES || c_cache.len() >= FILE_CACHE_DIRS {
                c_cache.clear();
            }
            let l_loaded = TREE_LOADED.with_borrow(|c| c.get(&(z_session.clone(), c_path.clone())).copied()).unwrap_or_else(tree_expired);
            c_cache.insert((z_session, c_path.clone()), (z_subtree, l_loaded));
        });
        z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
        return;
    }
    if z_nodes.len() >= MAX_TREE_NODES || z_depth >= 32 {
        if z_withdrawn {
            z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
        }
        notify(&z_ui, NOTE_WARN, t("目录树已达显示上限, 可直接输入目录路径", "Directory tree limit reached; enter a path directly"));
        return;
    }
    let z_session = z_ui.get_active_session().to_string();
    // 收起前保留的子树先放回, 展开立即可见; 1 分钟内收起的直接使用, 更早的再在后台读取并按路径合并更新.
    if let Some((mut l_subtree, l_saved)) = TREE_CACHE.with_borrow_mut(|c| c.remove(&(z_session.clone(), c_path.clone()))) {
        l_subtree.truncate(MAX_TREE_NODES.saturating_sub(z_nodes.len()));
        z_nodes[z_index].expanded = true;
        z_nodes.splice(z_index + 1..z_index + 1, l_subtree);
        z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
        if l_saved.elapsed() < TREE_CACHE_TTL {
            return;
        }
    } else if z_withdrawn {
        z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
    }
    let z_generation = z_ui.get_view_generation();
    let z_request = TREE_REQUEST.with(|c| { let z_next = c.get().wrapping_add(1); c.set(z_next); z_next });
    z_ui.set_tree_loading(c_path.clone().into());
    let z_backend = c_backend.clone();
    c_runtime.spawn(async move {
        let z_result = z_backend
            .call(
                "list_files",
                json!({"session_id":z_session,"path":c_path,"dirs_only":true}),
                Actor::User,
            )
            .await;
        let _ = c_weak.upgrade_in_event_loop(move |c_ui| {
            if c_ui.get_active_session().as_str() != z_session
                || c_ui.get_view_generation() != z_generation
                || c_ui.get_tree_loading().as_str() != c_path
                || TREE_REQUEST.with(Cell::get) != z_request
            {
                return;
            }
            c_ui.set_tree_loading("".into());
            match z_result {
                Ok(z_value) => {
                    // 与文件列表回包共用合并逻辑: 按路径替换该目录的子节点, 两个入口的回包先后到达也不会重复插入.
                    refresh_directory_children(&c_ui, &c_path, array(&z_value, "entries"));
                    if c_ui.get_status_retry_arg().as_str() == c_path { c_ui.invoke_dismiss_retry("tree_toggle".into()); }
                    if c_ui.get_directory_tree().row_count() >= MAX_TREE_NODES || boolean(&z_value, "truncated") {
                        notify(&c_ui, NOTE_WARN, t("目录树列表已截断, 可直接输入目录路径", "Directory tree truncated; enter a path directly"));
                    }
                }
                Err(err) => {
                    // 缓存只是预览, 刷新失败后撤回, 重试按钮应重新读取而非收起旧子树.
                    let mut z_nodes = c_ui.get_directory_tree().iter().collect::<Vec<_>>();
                    if collapse_tree_node(&mut z_nodes, &c_path) {
                        c_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
                    }
                    // 会话已断开时由连接状态负责提示, 不额外在状态栏误闪目录加载红字.
                    if !c_ui.get_active_connected() {
                        return;
                    }
                    let l_err = friendly_error(&format!("{err:#}"));
                    notify_retry(
                        &c_ui,
                        if is_en() {
                            format!("Failed to load folder (retried): {l_err}")
                        } else {
                            format!("目录加载失败 (已自动重试): {l_err}")
                        },
                        "tree_toggle",
                        c_path.into(),
                    );
                }
            }
        });
    });
}

// 收起指定目录节点并移除其当前显示的子树; 返回是否发生变更.
fn collapse_tree_node(c_nodes: &mut Vec<DirectoryRow>, c_path: &str) -> bool {
    let Some(z_index) = c_nodes.iter().position(|c| c.path.as_str() == c_path && c.expanded) else {
        return false;
    };
    let z_depth = c_nodes[z_index].depth;
    let z_end = c_nodes
        .iter()
        .enumerate()
        .skip(z_index + 1)
        .find(|(_, c)| c.depth <= z_depth)
        .map(|(i, _)| i)
        .unwrap_or(c_nodes.len());
    c_nodes.drain(z_index + 1..z_end);
    c_nodes[z_index].expanded = false;
    true
}

// 没有读取记录的子树视为已过期, 再展开时后台重新读取.
fn tree_expired() -> Instant {
    Instant::now().checked_sub(TREE_CACHE_TTL).unwrap_or_else(Instant::now)
}

fn refresh_directory_children_in_vec(
    c_session: &str,
    c_nodes: &mut Vec<DirectoryRow>,
    c_path: &str,
    c_entries: &[Value],
) -> bool {
    TREE_LOADED.with_borrow_mut(|c| {
        // 只保留当前会话的记录, 数量随目录树节点上限.
        c.retain(|c, _| c.0 == c_session);
        if c.len() >= MAX_TREE_NODES { c.clear(); }
        c.insert((c_session.to_owned(), c_path.to_owned()), Instant::now());
    });
    let Some(z_index) = c_nodes.iter().position(|c| c.path.as_str() == c_path) else { return false; };
    let z_depth = c_nodes[z_index].depth + 1;
    let z_end = c_nodes.iter().enumerate().skip(z_index + 1)
        .find(|(_, c)| c.depth < z_depth).map(|(i, _)| i).unwrap_or(c_nodes.len());
    let z_previous = c_nodes.drain(z_index + 1..z_end).collect::<Vec<_>>();
    let mut z_previous_by_path = HashMap::new();
    for l_subtree in z_previous.chunk_by(|_, c| c.depth > z_depth) {
        z_previous_by_path.entry(l_subtree[0].path.as_str()).or_insert(l_subtree);
    }
    let z_available = MAX_TREE_NODES.saturating_sub(c_nodes.len());
    let mut z_children = Vec::new();
    for z_entry in c_entries.iter().filter(|c| boolean(c, "is_dir")) {
        if z_children.len() >= z_available { break; }
        let z_path = format!("{}/{}", c_path.trim_end_matches('/'), string(z_entry, "name"));
        if let Some(l_subtree) = z_previous_by_path.get(z_path.as_str()) {
            z_children.extend(l_subtree.iter().take(z_available - z_children.len()).cloned());
        } else {
            z_children.push(DirectoryRow { path: z_path.into(), name: string(z_entry, "name").into(), depth: z_depth, expanded: false });
        }
    }
    c_nodes[z_index].expanded = true;
    c_nodes.splice(z_index + 1..z_index + 1, z_children);
    true
}

fn refresh_directory_children(c_ui: &AppWindow, c_path: &str, c_entries: &[Value]) {
    let z_session = c_ui.get_active_session().to_string();
    let mut z_nodes = c_ui.get_directory_tree().iter().collect::<Vec<_>>();
    if refresh_directory_children_in_vec(&z_session, &mut z_nodes, c_path, c_entries) {
        c_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
    }
}

// 目录的行中心放到约 2/5 高度处, 上方留出父目录; 靠近两端时停在列表边界, 不露空白. 行高 25.
// ListView 新建行时会把偏移吸附到行边界, 任意偏移会被挪动, 所以按整行计算.
fn scroll_tree_to(c_ui: &AppWindow, c_path: &str) {
    let z_tree = c_ui.get_directory_tree();
    let Some(z_index) = z_tree.iter().position(|c| c.path == c_path) else { return; };
    c_ui.set_tree_scroll_y(row_scroll_offset(z_index, z_tree.row_count(), 25.0, c_ui.get_tree_view_height()));
}

// 选中刚上传完成的文件并定位; 只改选中和滚动, 不抢键盘焦点, 用户可能正在终端输入.
fn focus_uploaded_file(c_ui: &AppWindow, c_session: &str, c_path: &str) {
    if c_session != c_ui.get_active_session().as_str() { return; }
    let z_files = c_ui.get_files();
    let Some(z_index) = z_files.iter().position(|c| c.path == c_path) else { return; };
    select_remote_files(c_ui, c_path, false, false, false);
    c_ui.set_file_scroll_y(row_scroll_offset(z_index, z_files.row_count(), 26.0, c_ui.get_file_view_height()));
}

// 替换文件列表模型前后把滚动偏移收回到新行数对应的有效范围, 避免批量删除后 ListView 残留旧负偏移把首行裁切一半.
fn clamp_file_scroll(c_ui: &AppWindow, c_rows: usize) {
    let z_min = (c_ui.get_file_view_height() - c_rows as f32 * 26.0).min(0.0);
    let z_cur = c_ui.get_file_scroll_y();
    let z_clamped = z_cur.clamp(z_min, 0.0);
    if (z_clamped - z_cur).abs() > 0.01 {
        c_ui.set_file_scroll_y(z_clamped);
    }
}

fn row_scroll_offset(c_index: usize, c_rows: usize, c_row_height: f32, c_view_height: f32) -> f32 {
    let z_above = ((c_view_height * 0.4 - c_row_height / 2.0) / c_row_height).round().max(0.0);
    let z_max = (c_rows as f32 * c_row_height - c_view_height).max(0.0);
    -((c_index as f32 - z_above) * c_row_height).clamp(0.0, z_max)
}

fn complete(
    c_weak: slint::Weak<AppWindow>,
    c_method: String,
    c_result: anyhow::Result<Value>,
    c_list_context: Option<(i32, i32)>,
    c_op_session: Option<String>,
) {
    let _ = slint::invoke_from_event_loop(move || {
        let Some(z_ui) = c_weak.upgrade() else {
            return;
        };
        if c_list_context.is_some_and(|c| c != (z_ui.get_view_generation(), z_ui.get_file_request_generation())) { return; }
        // 走到这里的是最新一次目录请求, 成败都结束加载提示.
        if c_method == "list_files" {
            z_ui.set_file_loading_path("".into());
        }
        match c_result {
            Ok(z_value) => {
                if matches!(
                    c_method.as_str(),
                    "set_permissions" | "rename_file" | "delete_files" | "delete_files_fast" | "create_directory" | "create_file"
                ) {
                    z_ui.set_file_operation_busy(false);
                }
                // 浏览、连接、轮询等由界面本身体现结果, 不再逐条提示“完成”.
                if !matches!(
                    c_method.as_str(),
                    "list_files" | "file_details" | "get_task" | "cancel_task" | "connect" | "reconnect" | "new_tab" | "focus_session" | "disconnect"
                        | "open_terminal" | "close_terminal" | "trust_host" | "answer_auth" | "run_command"
                        | "upload_file" | "download_file" | "upload_directory" | "download_directory" | "send_command" | "send_saved_command" | "export_finalshell" | "copy_file"
                        | "import_finalshell" | "set_terminal_scrollback" | "import_commands" | "export_commands" | "move_tab" | "set_expanded_groups" | "set_tab_show_group" | "set_connection_columns"
                ) {
                    notify(
                        &z_ui,
                        NOTE_OK,
                        if is_en() {
                            format!("{} done", method_label(&c_method))
                        } else {
                            format!("{}完成", method_label(&c_method))
                        },
                    );
                }
                if matches!(
                    c_method.as_str(),
                    "remove_connection" | "delete_connection_group" | "delete_proxy" | "delete_saved_command" | "delete_command_group"
                ) {
                    z_ui.set_confirm_delete_busy(false);
                    z_ui.set_confirm_delete_open(false);
                    z_ui.set_confirm_delete_error("".into());
                    z_ui.set_form_error("".into());
                }
                if matches!(
                    c_method.as_str(),
                    "remove_connection"
                        | "delete_connection_group"
                        | "save_connection"
                        | "save_connection_group"
                        | "export_finalshell"
                        | "import_finalshell"
                        | "set_connection_proxy"
                        | "move_connection"
                        | "reorder_connection_groups"
                ) {
                    z_ui.set_manage_error("".into());
                }
                if matches!(c_method.as_str(), "delete_proxy" | "save_proxy") {
                    z_ui.set_proxy_manage_error("".into());
                }
                match c_method.as_str() {
                    "save_connection" => {
                        z_ui.set_edit_password("".into());
                        z_ui.set_edit_admin_password("".into());
                        z_ui.set_editing(false);
                    }
                    "clear_recent_connections" => {
                        // 带 connection_id 时只移除快速连接中的一条, 其余保持原顺序.
                        let l_rows = match z_value.get("connection_id").and_then(Value::as_str) {
                            Some(l_id) => z_ui.get_recent_connections().iter().filter(|c| c.id.as_str() != l_id).collect(),
                            None => Vec::new(),
                        };
                        z_ui.set_recent_connections(update_rows(z_ui.get_recent_connections(), l_rows));
                    }
                    "save_saved_command" => {
                        z_ui.set_command_editing(false);
                        z_ui.set_saved_command_id(string(&z_value["command"], "id").into());
                    }
                    "delete_saved_command" => {
                        let l_deleted = z_ui.get_confirm_delete_target();
                        if z_ui.get_saved_command_id() == l_deleted || z_ui.get_saved_command_id().is_empty() {
                            z_ui.set_saved_command_id("".into());
                            z_ui.set_command_text("".into());
                        }
                    }
                    "save_command_group" => {
                        z_ui.set_group_editing(false);
                        z_ui.set_selected_command_group(z_ui.get_group_name());
                    }
                    "delete_command_group" => {
                        z_ui.set_group_editing(false);
                        z_ui.set_saved_command_id("".into());
                        z_ui.set_command_text("".into());
                    }
                    "save_proxy" => {
                        z_ui.set_proxy_edit_password("".into());
                        z_ui.set_proxy_editing(false);
                    }
                    "delete_proxy" if number(&z_value, "direct") > 0.0 => {
                        let l_n = number(&z_value, "direct") as usize;
                        notify(
                            &z_ui,
                            NOTE_OK,
                            if is_en() {
                                format!("Proxy deleted; {l_n} host(s) switched to Direct")
                            } else {
                                format!("代理已删除, {l_n} 台服务器改为直连")
                            },
                        );
                    }
                    "set_connection_proxy" => {
                        let l_n = number(&z_value, "count") as usize;
                        notify(
                            &z_ui,
                            NOTE_OK,
                            if is_en() {
                                format!("Proxy updated for {l_n} host(s); takes effect next connect")
                            } else {
                                format!("已为 {l_n} 台服务器设置代理, 下次连接生效")
                            },
                        );
                    }
                    "save_connection_group" | "delete_connection_group" => {
                        z_ui.set_group_editing(false);
                        z_ui.set_selected_connection_group(if c_method == "save_connection_group" { z_ui.get_group_name() } else { "默认".into() });
                    }
                    "remove_connection" => z_ui.set_selected_connection("".into()),
                    "connect" | "reconnect" | "new_tab" | "focus_session" => {
                        if boolean(&z_value, "skipped") {
                            return;
                        }
                        // 重连回包较晚, 期间用户可能已切到别的标签: 不再切回, 以免后续输入落到别的服务器.
                        if c_method == "reconnect" && z_value.get("session_id").and_then(Value::as_str) != Some(z_ui.get_active_session().as_str()) {
                            return;
                        }
                        if let Some(z_id) = z_value.get("session_id").and_then(Value::as_str) {
                            let z_empty = boolean(&z_value, "empty");
                            if c_method != "focus_session" {
                                let mut z_sessions = z_ui.get_sessions().iter().collect::<Vec<_>>();
                                if let Some(l_row) = z_sessions.iter_mut().find(|c| c.id.as_str() == z_id) {
                                    l_row.empty = z_empty;
                                    if !z_empty {
                                        l_row.state = 1;
                                    }
                                    z_ui.set_sessions(update_rows(z_ui.get_sessions(), z_sessions));
                                } else {
                                    z_sessions.push(SessionRow {
                                        id: z_id.into(),
                                        label: if z_empty {
                                            t("快速连接", "Quick Connect").into()
                                        } else {
                                            t("连接中", "Connecting").into()
                                        },
                                        empty: z_empty,
                                        state: if z_empty { 0 } else { 1 },
                                        ..Default::default()
                                    });
                                    z_ui.set_sessions(update_rows(z_ui.get_sessions(), z_sessions));
                                }
                            }
                            z_ui.invoke_action("show_session".into(), z_id.into());
                            if c_method != "focus_session" {
                                z_ui.set_active_session_empty(z_empty);
                                if !z_empty {
                                    z_ui.set_active_connected(false);
                                    z_ui.set_active_latency_ms(-1);
                                    z_ui.set_active_state(1);
                                    z_ui.set_active_error(SharedString::default());
                                    z_ui.set_active_error_detail(SharedString::default());
                                    z_ui.set_active_dropped(false);
                                    z_ui.set_active_reconnecting(false);
                                    z_ui.set_active_reconnect_text(SharedString::default());
                                    z_ui.set_peer_status(SharedString::default());
                                    // 同标签重连复位到实时底部视图 (不清空已有历史画面, 由新帧承接保留历史与分隔线).
                                    z_ui.set_terminal_scroll_offset(0);
                                    // 发起重连瞬间立即禁用旧文件区交互与拖放, 不等下次 500ms 轮询.
                                    z_ui.set_remote_ready(false);
                                    z_ui.set_remote_listed_session(SharedString::default());
                                    SYNC_CWD_SESSIONS.with_borrow_mut(|c| { c.insert(z_id.to_owned()); });
                                    let l_connecting = MonitorSnapshot {
                                        link: 0,
                                        rev: 0,
                                        phase: MonitorPhase::Connecting,
                                        data: None,
                                    };
                                    apply_monitor_view(&z_ui, z_id, &l_connecting, false);
                                }
                                z_ui.set_managing(false);
                                // 复用空白标签时 show_session 不会重新激活, 且激活时仍按空标签禁用输入; 状态更新后再交还焦点.
                                z_ui.invoke_restore_terminal_view();
                            }
                        }
                    }
                    "import_finalshell" => {
                        // 跳过的记录给出数量和第一条原因, 其余连接照常导入.
                        let l_count = array(&z_value, "connections").len();
                        let l_skipped = array(&z_value, "skipped");
                        match l_skipped.first().and_then(Value::as_str) {
                            Some(l_first) => {
                                let l_first = friendly_error(l_first);
                                notify(
                                    &z_ui,
                                    NOTE_WARN,
                                    if is_en() {
                                        format!("Imported {l_count} host(s), skipped {} ({l_first})", l_skipped.len())
                                    } else {
                                        format!("已导入 {l_count} 条连接, 跳过 {} 条 ({l_first})", l_skipped.len())
                                    },
                                );
                            }
                            None => notify(
                                &z_ui,
                                NOTE_OK,
                                if is_en() {
                                    format!("Imported {l_count} host(s)")
                                } else {
                                    format!("已导入 {l_count} 条连接")
                                },
                            ),
                        }
                    }
                    "import_commands" => {
                        let l_added = number(&z_value, "added") as usize;
                        let l_skipped = number(&z_value, "skipped") as usize;
                        let l_msg = if is_en() {
                            format!(
                                "Imported {l_added} command(s){}",
                                if l_skipped > 0 { format!(", skipped {l_skipped} (duplicate or invalid)") } else { String::new() }
                            )
                        } else {
                            format!(
                                "已导入 {l_added} 条命令{}",
                                if l_skipped > 0 { format!(", 跳过 {l_skipped} 条 (已存在或无效)") } else { String::new() }
                            )
                        };
                        notify(&z_ui, if l_skipped > 0 { NOTE_WARN } else { NOTE_OK }, l_msg);
                    }
                    "export_commands" => {
                        let l_n = number(&z_value, "count") as usize;
                        notify(&z_ui, NOTE_OK, if is_en() { format!("Exported {l_n} command(s)") } else { format!("已导出 {l_n} 条命令") });
                    }
                    "set_terminal_scrollback" => {
                        let l_lines = number(&z_value, "lines") as u64;
                        notify(
                            &z_ui,
                            NOTE_OK,
                            if is_en() {
                                format!("Scrollback set to {l_lines} lines (new sessions)")
                            } else {
                                format!("终端历史已设为 {l_lines} 行, 新连接生效")
                            },
                        );
                    }
                    "set_download_dir" => z_ui.set_download_dir(string(&z_value, "path").into()),
                    "export_finalshell" => {
                        let l_n = number(&z_value, "count") as usize;
                        notify(&z_ui, NOTE_OK, if is_en() { format!("Exported {l_n} host(s)") } else { format!("已导出 {l_n} 条连接") });
                    }
                    "file_details" => {
                        if string(&z_value, "session_id") != z_ui.get_active_session().as_str()
                            || string(&z_value, "path") != z_ui.get_browse_path().as_str()
                        {
                            return;
                        }
                        let z_details = array(&z_value, "entries")
                            .iter()
                            .map(|c| (string(c, "name"), c))
                            .collect::<HashMap<_, _>>();
                        let z_files = z_ui.get_files();
                        let _ = apply_file_details_rows(&z_files, &z_details);
                        if !string(&z_value, "server_timezone").is_empty() {
                            z_ui.set_file_time_label(t("修改时间 (服务器)", "Modified (Server)").into());
                        }
                        cache_file_rows(&z_ui);
                        if !string(&z_value, "time_hint").is_empty() {
                            notify(&z_ui, NOTE_WARN, friendly_error(string(&z_value, "time_hint")));
                        }
                    }
                    "list_files" => {
                        if string(&z_value, "session_id") != z_ui.get_active_session().as_str() {
                            return;
                        }
                        if string(&z_value, "requested_path") != z_ui.get_browse_path().as_str() {
                            return;
                        }
                        let z_path = string(&z_value, "path");
                        if let Some(l_link) = z_value.get("link").and_then(Value::as_u64) {
                            let l_session = string(&z_value, "session_id");
                            // 新连接的列表到达 (可能早于状态轮询发现重连): 先作废旧连接的文件列表、目录树、缓存和弹窗, 再按新列表重建.
                            // 旧树节点不会留到新代次下, 从它们发起的操作也就带不上新代次.
                            if LISTED_LINK.with_borrow_mut(|c| c.insert(l_session.to_owned(), l_link)).is_some_and(|c| c != l_link) {
                                z_ui.invoke_action("discard_files".into(), l_session.into());
                            }
                        }
                        z_ui.set_browse_path(z_path.into());
                        z_ui.set_remote_listed_session(string(&z_value, "session_id").into());
                        SYNC_CWD_SESSIONS.with_borrow_mut(|c| { c.remove(string(&z_value, "session_id")); });
                        z_ui.set_remote_ready(true);
                        // 已能正常浏览: 之前读取目录失败留在状态栏的错误不再有意义, 直接收起.
                        z_ui.invoke_dismiss_retry("list_files".into());
                        if z_ui.get_status_retry_arg().as_str() == z_path { z_ui.invoke_dismiss_retry("tree_toggle".into()); }
                        let z_timezone = string(&z_value, "server_timezone");
                        z_ui.set_file_time_label(if z_timezone.is_empty() {
                            t("修改时间 (UTC)", "Modified (UTC)").into()
                        } else {
                            t("修改时间 (服务器)", "Modified (Server)").into()
                        });
                        z_ui.set_selected_remote("".into());
                        z_ui.set_selected_files_count(0);
                        z_ui.set_selected_file_paths("".into());
                        // 先在单个 Vec 内一次性合并根节点、全部祖先与目标目录, 最终仅提交一次 directory_tree 模型.
                        let mut z_nodes = z_ui.get_directory_tree().iter().collect::<Vec<_>>();
                        if z_nodes.is_empty() {
                            z_nodes.push(DirectoryRow {
                                path: "/".into(),
                                name: "/".into(),
                                depth: 0,
                                expanded: false,
                            });
                        }
                        // 文件列表已经提供该目录的最新子目录, 不再接受较早发出的树回包.
                        if z_ui.get_tree_loading().as_str() == z_path {
                            z_ui.set_tree_loading("".into());
                            TREE_REQUEST.with(|c| c.set(c.get().wrapping_add(1)));
                        }
                        let z_session_id = z_ui.get_active_session().to_string();
                        let z_ancestors = array(&z_value, "tree_ancestors");
                        for l_ancestor in z_ancestors {
                            refresh_directory_children_in_vec(&z_session_id, &mut z_nodes, string(l_ancestor, "path"), array(l_ancestor, "entries"));
                        }
                        refresh_directory_children_in_vec(&z_session_id, &mut z_nodes, z_path, array(&z_value, "entries"));
                        let z_tree_len = z_nodes.len();
                        z_ui.set_directory_tree(ModelRc::new(VecModel::from(z_nodes)));
                        scroll_tree_to(&z_ui, z_path);
                        if z_tree_len >= MAX_TREE_NODES || z_ancestors.iter().any(|c| boolean(c, "truncated")) {
                            notify(&z_ui, NOTE_WARN, t("目录树列表已截断, 可直接输入目录路径", "Directory tree truncated; enter a path directly"));
                        }
                        let z_rows = array(&z_value, "entries")
                            .iter()
                            .map(|c_item| {
                                file_row(
                                    c_item,
                                    format!(
                                        "{}/{}",
                                        z_path.trim_end_matches('/'),
                                        string(c_item, "name")
                                    ),
                                )
                            })
                            .collect::<Vec<_>>();
                        let z_row_count = z_rows.len();
                        clamp_file_scroll(&z_ui, z_row_count);
                        set_file_rows(&z_ui, z_rows);
                        clamp_file_scroll(&z_ui, z_row_count);
                        cache_file_rows(&z_ui);
                        let z_has_pending = PENDING_UPLOAD_REFRESH.with_borrow(|c| {
                            let l_sid = z_ui.get_active_session().to_string();
                            c.contains(&(l_sid.clone(), z_path.to_owned())) || c.contains(&(l_sid, String::new()))
                        });
                        if !z_has_pending && let Some((l_session, l_path)) = FILE_FOCUS.take() {
                            focus_uploaded_file(&z_ui, &l_session, &l_path);
                        }
                        // 属主与时间仍在后台查询: 取到后就地更新这两列, 不重读目录.
                        if let Some(l_token) = z_value.get("details_token").and_then(Value::as_u64) {
                            z_ui.invoke_action("file_details".into(), l_token.to_string().into());
                        }
                        if !string(&z_value, "time_hint").is_empty() {
                            notify(&z_ui, NOTE_WARN, friendly_error(string(&z_value, "time_hint")));
                        }
                        if boolean(&z_value, "truncated") {
                            notify(&z_ui, NOTE_WARN, t("远端列表已达显示上限, 请进入更具体的目录", "Remote listing truncated; open a subfolder"));
                        }
                    }
                    "get_task" => {
                        if string(&z_value, "task_id") == z_ui.get_selected_task().as_str() {
                            z_ui.set_task_output(task_output(&z_ui, &z_value).into());
                        }
                    }
                    "set_permissions" => {
                        let l_sid = string(&z_value, "session_id");
                        if z_ui.get_permissions_session().as_str() == l_sid {
                            z_ui.set_permissions_editing(false);
                        }
                        if l_sid == z_ui.get_active_session().as_str() && z_ui.get_active_connected() {
                            z_ui.invoke_action("list_files".into(), z_ui.get_browse_path());
                        }
                    }
                    "copy_file" => {
                        let l_path = string(&z_value, "path");
                        notify(&z_ui, NOTE_OK, if is_en() { format!("Duplicated as {l_path}") } else { format!("已创建副本 {l_path}") });
                        if string(&z_value, "session_id") == z_ui.get_active_session().as_str() && z_ui.get_active_connected() {
                            z_ui.invoke_action("list_files".into(), z_ui.get_browse_path());
                        }
                    }
                    "rename_file" => {
                        let l_sid = string(&z_value, "session_id");
                        if z_ui.get_rename_session().as_str() == l_sid {
                            z_ui.set_rename_editing(false);
                        }
                        if l_sid == z_ui.get_active_session().as_str() && z_ui.get_active_connected() {
                            z_ui.invoke_action("list_files".into(), z_ui.get_browse_path());
                        }
                    }
                    "create_directory" | "create_file" => {
                        let l_sid = string(&z_value, "session_id");
                        if z_ui.get_create_session().as_str() == l_sid {
                            z_ui.set_create_editing(false);
                        }
                        if l_sid == z_ui.get_active_session().as_str()
                            && z_ui.get_active_connected()
                            && string(&z_value, "directory") == z_ui.get_browse_path().as_str()
                        {
                            z_ui.invoke_action("list_files".into(), z_ui.get_browse_path());
                        }
                    }
                    "delete_files" | "delete_files_fast" => {
                        let l_sid = string(&z_value, "session_id");
                        let z_results = array(&z_value, "results");
                        let z_failed = z_results
                            .iter()
                            .filter(|c| !boolean(c, "success"))
                            .collect::<Vec<_>>();
                        if z_ui.get_delete_session().as_str() == l_sid {
                            if z_failed.is_empty() {
                                z_ui.set_delete_editing(false);
                            } else {
                                z_ui.set_delete_paths(ModelRc::new(VecModel::from(
                                    z_failed
                                        .iter()
                                        .map(|c| SharedString::from(string(c, "path")))
                                        .collect::<Vec<_>>(),
                                )));
                                let z_error = friendly_error(string(z_failed[0], "error"))
                                    .chars()
                                    .take(200)
                                    .collect::<String>();
                                // 全部失败时不写"0 项已删除"; 失败项仍留在对话框列表中.
                                let z_done = z_results.len() - z_failed.len();
                                z_ui.set_file_operation_error(
                                    if is_en() {
                                        if z_done == 0 {
                                            format!("Delete failed: {z_error}")
                                        } else {
                                            format!("{z_done} deleted, {} failed: {z_error}", z_failed.len())
                                        }
                                    } else if z_done == 0 {
                                        format!("删除失败: {z_error}")
                                    } else {
                                        format!("{z_done} 项已删除, {} 项失败: {z_error}", z_failed.len())
                                    }
                                    .into(),
                                );
                            }
                        }
                        if l_sid == z_ui.get_active_session().as_str() && z_ui.get_active_connected() {
                            // 正在浏览的目录 (或其上级) 已被删除时退回到被删目录的上级, 不再读取已不存在的路径.
                            let z_browse = z_ui.get_browse_path().to_string();
                            let z_target = z_results
                                .iter()
                                .filter(|c| boolean(c, "success"))
                                .map(|c| string(c, "path").trim_end_matches('/'))
                                .find(|c| !c.is_empty() && (z_browse == *c || z_browse.starts_with(&format!("{c}/"))))
                                .map(parent_dir)
                                .unwrap_or(z_browse);
                            z_ui.invoke_action("list_files".into(), z_target.into());
                        }
                    }
                    "run_command" => {
                        if let Some(z_id) = z_value.get("task_id").and_then(Value::as_str) {
                            z_ui.set_selected_task(z_id.into());
                            z_ui.set_task_output(t("命令已进入队列, 等待输出...", "Command queued, waiting for output...").into());
                            z_ui.set_bottom_page(2);
                        }
                    }
                    _ => {}
                }
            }
            Err(err) => {
                // 补全失败不影响已显示的列表, 属主与时间保持数字 ID 与 UTC; 切走/已关闭标签的焦点同步失败无需在状态栏误报红字.
                if matches!(c_method.as_str(), "file_details" | "focus_session") { return; }
                // 带上完整原因链 (如"打开 SFTP 通道失败: 等待服务器响应超时"), 只显示最外层说明看不出真正原因.
                let z_err = friendly_error(&format!("{err:#}"));
                // 取消传输时若任务在点击瞬间已自行完成/结束, 不必在状态栏闪出红色报错.
                if c_method == "cancel_task" && (z_err.contains("已结束") || z_err.contains("不存在") || z_err.contains("not found")) {
                    return;
                }
                let z_message = if is_en() {
                    format!("{} failed: {z_err}", method_label(&c_method))
                } else {
                    format!("{}失败: {z_err}", method_label(&c_method))
                };
                // 错误显示在仍打开的对话框里时不再发到状态栏, 免得对话框关闭后状态栏还留着同一条错误.
                let mut z_in_dialog = false;
                if matches!(
                    c_method.as_str(),
                    "remove_connection" | "delete_connection_group" | "delete_proxy" | "delete_saved_command" | "delete_command_group"
                ) {
                    z_ui.set_confirm_delete_busy(false);
                    if z_ui.get_confirm_delete_open() {
                        z_ui.set_confirm_delete_error(z_message.chars().take(200).collect::<String>().into());
                        z_in_dialog = true;
                    }
                }
                if !z_in_dialog && c_method == "save_proxy" {
                    z_ui.set_proxy_form_error(z_message.chars().take(200).collect::<String>().into());
                    z_in_dialog = z_ui.get_proxy_editing();
                } else if !z_in_dialog
                    && matches!(
                        c_method.as_str(),
                        "save_connection"
                            | "save_saved_command"
                            | "save_command_group"
                            | "save_connection_group"
                            | "delete_command_group"
                            | "delete_connection_group"
                    )
                {
                    z_ui.set_form_error(z_message.chars().take(200).collect::<String>().into());
                    z_in_dialog = z_ui.get_editing() || z_ui.get_command_editing() || z_ui.get_group_editing();
                }
                if !z_in_dialog
                    && z_ui.get_managing()
                    && matches!(
                        c_method.as_str(),
                        "remove_connection"
                            | "delete_connection_group"
                            | "export_finalshell"
                            | "import_finalshell"
                            | "set_connection_proxy"
                            | "move_connection"
                            | "reorder_connection_groups"
                    )
                {
                    z_ui.set_manage_error(z_message.chars().take(200).collect::<String>().into());
                    z_in_dialog = true;
                }
                if !z_in_dialog && z_ui.get_proxy_managing() && c_method == "delete_proxy" {
                    z_ui.set_proxy_manage_error(z_message.chars().take(200).collect::<String>().into());
                    z_in_dialog = true;
                }
                if matches!(
                    c_method.as_str(),
                    "set_permissions" | "rename_file" | "delete_files" | "delete_files_fast" | "create_directory" | "create_file"
                ) {
                    z_ui.set_file_operation_busy(false);
                    z_ui.set_file_operation_error(
                        z_message.chars().take(240).collect::<String>().into(),
                    );
                    z_in_dialog = z_ui.get_permissions_editing() || z_ui.get_rename_editing() || z_ui.get_delete_editing() || z_ui.get_create_editing();
                    // 失败也可能部分生效, 发出时已使所在目录失效 (列表变为未就绪); 仅当仍停留在原已连接会话时重读,
                    // 避免断线或切到其他/空标签后向离线标签误发 list_files.
                    let l_same_session = c_op_session
                        .as_deref()
                        .is_some_and(|c| !c.is_empty() && c == z_ui.get_active_session().as_str());
                    if l_same_session
                        && z_ui.get_active_connected()
                        && !z_ui.get_remote_ready()
                        && z_ui.get_file_loading_path().is_empty()
                    {
                        z_ui.invoke_action("list_files".into(), z_ui.get_browse_path());
                    }
                }
                if c_method == "list_files" {
                    let z_session = z_ui.get_active_session().to_string();
                    let z_same_session = c_op_session.as_deref().is_none_or(|c| c.is_empty() || c == z_session);
                    if !z_same_session || !z_ui.get_active_connected() {
                        return;
                    }
                    let z_path = z_ui.get_browse_path().to_string();
                    z_ui.set_file_error(z_err.into());
                    z_ui.set_file_error_key(format!("{z_session}\n{z_path}").into());
                    FILE_CACHE.with_borrow_mut(|c| c.retain(|c| c.0 != (z_session.clone(), z_path.clone())));
                    z_ui.set_file_scroll_y(0.0);
                    clear_file_rows(&z_ui);
                    z_ui.set_remote_ready(false);
                    notify_retry(&z_ui, z_message, "list_files", z_ui.get_browse_path());
                } else if !z_in_dialog {
                    notify(&z_ui, NOTE_ERROR, z_message);
                }
            }
        }
    });
}

// 统一打开配置类删除确认框 (连接、连接分组、代理、常用命令、命令分组).
fn open_delete_confirm(c_ui: &AppWindow, c_action: &str, c_target: &str) {
    if c_target.is_empty() || c_ui.get_confirm_delete_busy() {
        return;
    }
    let (z_title, z_item, z_detail): (&str, String, String) = match c_action {
        "remove_connection" => {
            let l_item = c_ui
                .get_connections()
                .iter()
                .find(|c| c.id.as_str() == c_target)
                .map(|c| {
                    if c.host.is_empty() {
                        c.name.to_string()
                    } else {
                        format!("{} · {}", c.name, c.host)
                    }
                })
                .unwrap_or_default();
            (
                t("删除连接", "Delete Host"),
                l_item,
                t(
                    "删除后仅移除保存的配置, 已打开的会话标签可继续使用, 断开或关闭后不再加载.",
                    "Removes this host from your saved list. Open tabs keep working until closed or disconnected.",
                )
                .to_owned(),
            )
        }
        "delete_connection_group" => {
            let l_count = c_ui
                .get_connections()
                .iter()
                .filter(|c| c.group.as_str() == c_target)
                .count();
            let l_detail = if l_count > 0 {
                if is_en() {
                    format!("{l_count} host(s) in this group will move to Default. Host configs will not be deleted.")
                } else {
                    format!("该分组内有 {l_count} 台服务器, 删除后它们将移至默认分组, 不会删除服务器配置.")
                }
            } else {
                t("确定删除这个空连接分组?", "Delete this empty host group?").to_owned()
            };
            (t("删除连接分组", "Delete Host Group"), c_target.to_owned(), l_detail)
        }
        "delete_proxy" => {
            let l_item = c_ui
                .get_proxies()
                .iter()
                .find(|c| c.id.as_str() == c_target)
                .map(|c| format!("{} · {}:{}", c.name, c.host, c.port))
                .unwrap_or_default();
            let l_users = c_ui
                .get_connections()
                .iter()
                .filter(|c| c.proxy_id.as_str() == c_target)
                .count();
            let l_detail = if l_users > 0 {
                if is_en() {
                    format!("{l_users} host(s) use this proxy and will switch to Direct.")
                } else {
                    format!("有 {l_users} 台服务器在使用这个代理, 删除后它们改为直连.")
                }
            } else {
                t("确定删除这个代理?", "Delete this proxy?").to_owned()
            };
            (t("删除代理", "Delete Proxy"), l_item, l_detail)
        }
        "delete_saved_command" => {
            let l_item = c_ui
                .get_quick_commands()
                .iter()
                .find(|c| c.id.as_str() == c_target)
                .map(|c| c.label.to_string())
                .unwrap_or_default();
            (
                t("删除常用命令", "Delete Command"),
                l_item,
                t("删除后无法恢复.", "This cannot be undone.").to_owned(),
            )
        }
        "delete_command_group" => {
            let l_count = c_ui
                .get_quick_commands()
                .iter()
                .filter(|c| c.group.as_str() == c_target)
                .count();
            let l_detail = if l_count > 0 {
                if is_en() {
                    format!("{l_count} command(s) in this group will move to another group. Commands will not be deleted.")
                } else {
                    format!("该分组内有 {l_count} 条命令, 删除后它们将移至其他分组, 不会删除命令内容.")
                }
            } else {
                t("确定删除这个空命令分组?", "Delete this empty command group?").to_owned()
            };
            (t("删除命令分组", "Delete Command Group"), c_target.to_owned(), l_detail)
        }
        _ => return,
    };
    c_ui.set_manage_error("".into());
    c_ui.set_proxy_manage_error("".into());
    c_ui.set_confirm_delete_error("".into());
    c_ui.set_confirm_delete_busy(false);
    c_ui.set_confirm_delete_action(c_action.into());
    c_ui.set_confirm_delete_target(c_target.into());
    c_ui.set_confirm_delete_title(z_title.into());
    c_ui.set_confirm_delete_item(z_item.into());
    c_ui.set_confirm_delete_detail(z_detail.into());
    c_ui.set_confirm_delete_open(true);
}

// 切换语言后立即重建 Rust 侧已写入界面的状态文本与列表数据.
fn refresh_language_ui(
    c_ui: &AppWindow,
    c_state: Option<&UserStateSnapshot>,
    c_answers: &Arc<Mutex<Vec<String>>>,
    c_backend: &Backend,
) {
    if let Some(l_snap) = c_state {
        apply_state_snapshot(c_ui, l_snap, None, c_answers, Some(c_backend), true);
        apply_mcp_status(c_ui, &l_snap.mcp_status);
    } else {
        let l_active = c_ui.get_active_session();
        let l_mon = c_backend.monitor_snapshot(l_active.as_str());
        apply_monitor_view(c_ui, l_active.as_str(), &l_mon, true);
        if c_ui.get_editing() {
            refresh_edit_proxy_choices(c_ui);
        }
    }
    let z_status = c_ui.get_status();
    if matches!(z_status.as_str(), "就绪" | "Ready") {
        c_ui.set_status(t("就绪", "Ready").into());
    } else if matches!(z_status.as_str(), "正在加载连接..." | "Loading hosts...") {
        c_ui.set_status(t("正在加载连接...", "Loading hosts...").into());
    } else if !z_status.is_empty() {
        c_ui.set_status(friendly_error(z_status.as_str()).into());
    }
    let z_relocalize = |c_text: SharedString| {
        if c_text.is_empty() {
            c_text
        } else {
            friendly_error(c_text.as_str()).into()
        }
    };
    c_ui.set_file_error(z_relocalize(c_ui.get_file_error()));
    c_ui.set_file_operation_error(z_relocalize(c_ui.get_file_operation_error()));
    c_ui.set_form_error(z_relocalize(c_ui.get_form_error()));
    c_ui.set_proxy_form_error(z_relocalize(c_ui.get_proxy_form_error()));
    c_ui.set_confirm_delete_error(z_relocalize(c_ui.get_confirm_delete_error()));
    c_ui.set_manage_error(z_relocalize(c_ui.get_manage_error()));
    c_ui.set_proxy_manage_error(z_relocalize(c_ui.get_proxy_manage_error()));
    c_ui.set_mcp_error(z_relocalize(c_ui.get_mcp_error()));
    c_ui.set_file_time_label(localize_file_time_label(c_ui.get_file_time_label().as_str()).into());
    let z_files = c_ui.get_files();
    if z_files.row_count() > 0 {
        let l_rows = localize_file_rows(z_files.iter());
        c_ui.set_files(update_rows(z_files, l_rows));
    }
    if !c_ui.get_terminal_size_text().is_empty() {
        c_ui.set_terminal_size_text(
            format_terminal_size(c_ui.get_terminal_cols(), c_ui.get_terminal_rows()).into(),
        );
    }
    if !c_ui.get_mcp_url().is_empty() {
        c_ui.set_mcp_prompt(
            build_mcp_prompt(c_ui.get_mcp_url().as_str(), c_ui.get_mcp_config().as_str()).into(),
        );
    }
    MCP_CHECK_GEN.fetch_add(1, Ordering::AcqRel);
    c_ui.set_mcp_checking(false);
    c_ui.set_mcp_check_title(SharedString::default());
    c_ui.set_mcp_check_detail(SharedString::default());
    let z_selected_task = c_ui.get_selected_task();
    if !z_selected_task.is_empty() {
        c_ui.invoke_action("get_task".into(), z_selected_task);
    }
}

// 空闲早退上次已确认的终端元数据快照: (会话, 连接代次, 元数据序号, 目标行, 目标列, 滚动偏移).
type TerminalLastSeen = (String, u64, u64, u16, u16, i32);

fn can_skip_idle_terminal_poll(
    c_state_code: i32,
    c_resize: bool,
    c_resize_debouncing: bool,
    c_selection_dragging: bool,
    c_seen_key: Option<&TerminalLastSeen>,
    c_last_seen: Option<&TerminalLastSeen>,
) -> bool {
    c_state_code == 2
        && !c_resize
        && !c_resize_debouncing
        && !c_selection_dragging
        && c_seen_key.is_some()
        && c_seen_key == c_last_seen
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |c| c.as_millis() as u64)
}

// MCP 活动相对时间刷新节流: 存在 60 秒内新记录时按 1s 刷新, 全为较早记录时按 30s 刷新, 空列表不刷.
fn mcp_relative_time_due(c_mcp: &Value, c_last_ms: u64, c_now_ms: u64) -> bool {
    let z_activity = array(c_mcp, "activity");
    if z_activity.is_empty() {
        return false;
    }
    let z_has_recent = z_activity.iter().any(|c| {
        let l_at = c.get("at_ms").and_then(Value::as_u64).unwrap_or(0);
        c_now_ms.saturating_sub(l_at) < 60_000
    });
    let z_interval = if z_has_recent { 1_000 } else { 30_000 };
    c_now_ms.saturating_sub(c_last_ms) >= z_interval
}

// 清理已关闭会话 (含 MCP 侧 disconnect) 残留的输入发送任务与静态映射表, 防止长时运行泄漏任务与内存.
fn prune_closed_sessions(c_prev_ids: &[&str], c_active_ids: &[&str], c_input: &InputQueue) {
    LISTED_LINK.with_borrow_mut(|c| c.retain(|l_id, _| c_active_ids.contains(&l_id.as_str())));
    TERMINAL_GEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|l_id, _| c_active_ids.contains(&l_id.as_str()));
    let mut z_closed = HashSet::<String>::new();
    for l_id in c_prev_ids {
        if !c_active_ids.contains(l_id) {
            z_closed.insert((*l_id).to_owned());
        }
    }
    {
        let mut l_epochs = c_input.1.lock().unwrap_or_else(PoisonError::into_inner);
        let l_stale = l_epochs
            .keys()
            .filter(|c_id| !c_active_ids.contains(&c_id.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        for l_id in l_stale {
            l_epochs.remove(&l_id);
            z_closed.insert(l_id);
        }
    }
    for l_id in z_closed {
        let _ = c_input.0.try_send((l_id, TerminalInputMsg::Close, (0, 0)));
    }
}

// 统一刷新未变更状态下的重连退避倒计时与 MCP 活动相对时间.
fn refresh_reconnect_countdown(c_ui: &AppWindow, c_sessions: &[Value]) {
    let l_active = c_ui.get_active_session();
    if let Some(l_session) = c_sessions
        .iter()
        .find(|c| string(c, "session_id") == l_active.as_str())
        && (boolean(l_session, "reconnecting") || string(l_session, "status") == "reconnecting")
    {
        let (l_text, l_waiting) = format_reconnect_status(l_session);
        c_ui.set_active_reconnect_waiting(l_waiting);
        c_ui.set_active_reconnect_text(l_text.into());
    }
}

fn refresh_idle_timers(
    c_ui: &AppWindow,
    c_sessions: &[Value],
    c_mcp_status: &Value,
    c_mcp_refresh_ms: &AtomicU64,
) {
    refresh_reconnect_countdown(c_ui, c_sessions);
    let l_now_ms = unix_now_ms();
    if c_ui.get_monitor_expanded()
        && mcp_relative_time_due(c_mcp_status, c_mcp_refresh_ms.load(Ordering::Acquire), l_now_ms)
    {
        c_mcp_refresh_ms.store(l_now_ms, Ordering::Release);
        apply_mcp_status(c_ui, c_mcp_status);
    }
}

fn json_array(c_value: &Value) -> &[Value] {
    c_value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

#[derive(Clone, Copy)]
enum TaskListSlice<'a> {
    #[cfg_attr(not(test), allow(dead_code))]
    Values(&'a [Value]),
    Arcs(&'a [Arc<Value>]),
}

impl<'a> TaskListSlice<'a> {
    fn len(self) -> usize {
        match self {
            Self::Values(c) => c.len(),
            Self::Arcs(c) => c.len(),
        }
    }

    fn get(self, c_idx: usize) -> Option<&'a Value> {
        match self {
            Self::Values(c) => c.get(c_idx),
            Self::Arcs(c) => c.get(c_idx).map(Arc::as_ref),
        }
    }
}

struct CachedTaskRow {
    // 持有 Arc<Value> 防止原对象释放后的地址复用 (ABA), 以 Arc::ptr_eq 做 O(1) 命中判定.
    source: Arc<Value>,
    row: TaskRow,
}

#[derive(Default)]
struct TaskRowCache {
    lang: Option<i18n::Lang>,
    show_group: bool,
    today: (i32, u32, u32),
    connections_rev: u64,
    entries: HashMap<String, CachedTaskRow>,
}

struct StateSlice<'a> {
    connections: &'a [Value],
    proxies: &'a [Value],
    settings: &'a Value,
    quick_commands: &'a [Value],
    command_groups: &'a [Value],
    quick_commands_error: &'a str,
    sessions: &'a [Value],
    active_session_id: &'a str,
    tasks: TaskListSlice<'a>,
}

impl<'a> StateSlice<'a> {
    fn from_snapshot(c_snap: &'a UserStateSnapshot) -> Self {
        Self {
            connections: json_array(&c_snap.connections),
            proxies: json_array(&c_snap.proxies),
            settings: &c_snap.settings,
            quick_commands: json_array(&c_snap.quick_commands),
            command_groups: json_array(&c_snap.command_groups),
            quick_commands_error: &c_snap.quick_commands_error,
            sessions: json_array(&c_snap.sessions),
            active_session_id: c_snap.active_session_id.as_deref().unwrap_or(""),
            tasks: TaskListSlice::Arcs(&c_snap.tasks),
        }
    }

    #[cfg(test)]
    fn from_value(c_state: &'a Value) -> Self {
        Self {
            connections: array(c_state, "connections"),
            proxies: array(c_state, "proxies"),
            settings: &c_state["settings"],
            quick_commands: array(c_state, "quick_commands"),
            command_groups: array(c_state, "command_groups"),
            quick_commands_error: string(c_state, "quick_commands_error"),
            sessions: array(c_state, "sessions"),
            active_session_id: c_state.get("active_session_id").and_then(Value::as_str).unwrap_or(""),
            tasks: TaskListSlice::Values(array(c_state, "tasks")),
        }
    }
}

// 单次 O(T) 提取上轮快照中各 task_id 的状态, 供状态轮询 O(1) 判定任务完成/失败迁移.
#[cfg(test)]
fn build_prev_task_statuses(c_prev: &Value) -> HashMap<&str, &str> {
    array(c_prev, "tasks")
        .iter()
        .map(|c| (string(c, "task_id"), string(c, "status")))
        .collect()
}

// 仅在属主或修改时间实际变化时调用 set_row_data, 避免大目录补全回包触发无意义整表刷新.
fn apply_file_details_rows(c_files: &ModelRc<FileRow>, c_details: &HashMap<&str, &Value>) -> usize {
    let mut z_updated = 0usize;
    for i in 0..c_files.row_count() {
        let Some(mut l_row) = c_files.row_data(i) else { continue; };
        let Some(l_item) = c_details.get(l_row.name.as_str()) else { continue; };
        let mut l_changed = false;
        if let Some(l_owner) = l_item.get("owner").and_then(Value::as_str)
            && l_row.owner.as_str() != l_owner
        {
            l_row.owner = l_owner.into();
            l_changed = true;
        }
        if let Some(l_text) = l_item.get("modified_text").and_then(Value::as_str).and_then(|c| c.get(..16))
            && l_row.modified_text.as_str() != l_text
        {
            l_row.modified_text = l_text.into();
            l_changed = true;
        }
        if l_changed {
            c_files.set_row_data(i, l_row);
            z_updated += 1;
        }
    }
    z_updated
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StateSections {
    connections: bool,
    commands: bool,
    sessions: bool,
    tasks: bool,
}

// 基于后端 7 分区原子修订号做 O(1) 增量分段判定, 消除全量 JSON 深比较.
fn diff_snapshot_sections(
    c_prev: Option<&UserStateSnapshot>,
    c_next: &UserStateSnapshot,
    c_day_changed: bool,
) -> StateSections {
    let Some(z_prev) = c_prev else {
        return StateSections {
            connections: true,
            commands: true,
            sessions: true,
            tasks: true,
        };
    };
    let z_conns_changed = z_prev.connections_rev != c_next.connections_rev;
    let z_proxies_changed = z_prev.proxies_rev != c_next.proxies_rev;
    let z_settings_changed = z_prev.settings_rev != c_next.settings_rev;
    let z_commands_changed = z_prev.commands_rev != c_next.commands_rev;
    let z_sessions_changed = z_prev.sessions_rev != c_next.sessions_rev
        || z_prev.active_session_id != c_next.active_session_id
        || z_conns_changed;
    let z_tasks_changed = z_prev.tasks_rev != c_next.tasks_rev
        || z_conns_changed
        || c_day_changed;
    StateSections {
        connections: z_conns_changed || z_proxies_changed || z_settings_changed,
        commands: z_commands_changed,
        sessions: z_sessions_changed,
        tasks: z_tasks_changed,
    }
}

// 区分静态段 (connections/proxies/settings, quick_commands) 与动态段 (sessions, tasks), 仅重建实际变更的分段.
#[cfg(test)]
fn diff_state_sections(c_prev: Option<&Value>, c_next: &Value, c_day_changed: bool) -> StateSections {
    let Some(z_prev) = c_prev.filter(|c| !c.is_null()) else {
        return StateSections {
            connections: true,
            commands: true,
            sessions: true,
            tasks: true,
        };
    };
    let z_conns_changed = z_prev.get("connections") != c_next.get("connections");
    let z_proxies_changed = z_prev.get("proxies") != c_next.get("proxies");
    let z_settings_changed = z_prev.get("settings") != c_next.get("settings");
    let z_commands_changed = z_prev.get("quick_commands") != c_next.get("quick_commands")
        || z_prev.get("command_groups") != c_next.get("command_groups")
        || z_prev.get("quick_commands_error") != c_next.get("quick_commands_error");
    let z_sessions_changed = z_prev.get("sessions") != c_next.get("sessions")
        || z_prev.get("active_session_id") != c_next.get("active_session_id")
        || z_conns_changed;
    let z_tasks_changed = z_prev.get("tasks") != c_next.get("tasks")
        || z_conns_changed
        || c_day_changed;
    StateSections {
        connections: z_conns_changed || z_proxies_changed || z_settings_changed,
        commands: z_commands_changed,
        sessions: z_sessions_changed,
        tasks: z_tasks_changed,
    }
}

fn apply_state_snapshot(
    c_ui: &AppWindow,
    c_state: &UserStateSnapshot,
    c_prev: Option<&UserStateSnapshot>,
    c_answers: &Arc<Mutex<Vec<String>>>,
    c_backend: Option<&Backend>,
    c_force_monitor: bool,
) {
    let z_today = local_today();
    let z_day_changed = !c_state.tasks.is_empty() && LAST_LOCAL_DAY.get() != z_today;
    let z_sections = diff_snapshot_sections(c_prev, c_state, z_day_changed);
    apply_state_slice(
        c_ui,
        StateSlice::from_snapshot(c_state),
        z_sections,
        z_today,
        c_state.connections_rev,
        c_answers,
        c_backend,
        c_force_monitor,
    );
}

#[cfg(test)]
fn apply_state(
    c_ui: &AppWindow,
    c_state: &Value,
    c_prev: Option<&Value>,
    c_answers: &Arc<Mutex<Vec<String>>>,
) {
    let z_today = local_today();
    let z_tasks = array(c_state, "tasks");
    let z_day_changed = !z_tasks.is_empty() && LAST_LOCAL_DAY.get() != z_today;
    let z_sections = diff_state_sections(c_prev, c_state, z_day_changed);
    apply_state_slice(
        c_ui,
        StateSlice::from_value(c_state),
        z_sections,
        z_today,
        0,
        c_answers,
        None,
        false,
    );
}

fn build_task_row(
    c_item: &Value,
    c_connections: &HashMap<&str, &Value>,
    c_today: (i32, u32, u32),
) -> TaskRow {
    let l_id = string(c_item, "task_id");
    let l_total = number(c_item, "total");
    let l_bytes = number(c_item, "bytes");
    let l_status = string(c_item, "status");
    let l_connection = c_connections.get(string(c_item, "connection_id")).copied();
    let l_machine = l_connection.map(server_label).unwrap_or_else(|| t("连接已删除", "Deleted host").into());
    let l_command = string(c_item, "kind") == "command";
    let l_exit = c_item.get("exit_code").and_then(Value::as_i64);
    let l_directory = boolean(c_item, "directory");
    let l_files = number(c_item, "files_total");
    let l_files_done = number(c_item, "files_done") + number(c_item, "files_failed");
    let l_file_bytes = number(c_item, "file_bytes");
    let l_file_total = number(c_item, "file_total");
    let l_ratio = if l_total > 0.0 {
        (l_bytes / l_total).clamp(0.0, 1.0)
    } else if l_directory && l_files > 0.0 {
        // 全 0 字节文件夹按文件数回退进度, 避免一直停在 0% 且无进度条.
        (l_files_done / l_files).clamp(0.0, 1.0)
    } else {
        -1.0
    };
    // 传输进行中/重试中在最终提交完成前上限显示 99%, 配合后端提交前 < total 钳位, 避免 flush/close/rename 期间提前显 100% 假卡死.
    let l_pct = transfer_display_percent(l_status, l_ratio);
    let l_speed = if !l_command && l_status == "running" {
        sanitize_transfer_speed(number(c_item, "speed_bytes_per_sec"))
    } else {
        0.0
    };
    let l_time: SharedString = if task_active(l_status) {
        SharedString::default()
    } else {
        c_item
            .get("finished_at_ms")
            .and_then(Value::as_u64)
            .or_else(|| c_item.get("created_at_ms").and_then(Value::as_u64))
            .map(|c| format_task_time(c, c_today))
            .unwrap_or_default()
            .into()
    };
    TaskRow {
        id: l_id.into(),
        // 传输只显示文件名 (方向由图标表示), 完整路径在右侧详情中; 去掉目录末尾斜杠避免空标题.
        title: if l_command {
            string(c_item, "label").lines().next().unwrap_or_default().into()
        } else {
            let l_label = string(c_item, "label");
            let l_trimmed = l_label.trim_end_matches('/');
            if l_trimmed.is_empty() { l_label } else { l_trimmed.rsplit('/').next().unwrap_or(l_trimmed) }.into()
        },
        server: l_machine.into(),
        ai: string(c_item, "source") == "mcp",
        // AI 任务显示发起的客户端名称, 多个 AI 同时工作时可区分.
        source: match (string(c_item, "source"), string(c_item, "client")) {
            ("mcp", "") => "LLM".into(),
            ("mcp", l_client) => i18n::display_client(l_client).chars().take(16).collect::<String>().into(),
            _ => t("用户", "User").into(),
        },
        kind: match string(c_item, "kind") { "upload" => 1, "download" => 2, _ => 0 },
        // 0 进行中/排队, 1 成功, 2 失败 (含非零退出码), 3 已取消.
        state: match l_status {
            "completed" if l_exit.is_some_and(|c| c != 0) => 2,
            "completed" => 1,
            "failed" => 2,
            "cancelled" => 3,
            _ => 0,
        },
        status: match l_exit {
            Some(l_code) if l_command => format!("{} · {} {l_code}", status_label(l_status), t("退出码", "Exit")),
            _ if !l_command && l_status == "running" && boolean(c_item, "main_link") => {
                format!("{} · {}", status_label(l_status), t("主连接", "Main Link"))
            }
            _ => status_label(l_status).to_string(),
        }
        .into(),
        detail: match l_status {
            _ if l_command => SharedString::default(),
            "failed" => {
                let l_err = friendly_error(string(c_item, "error"));
                l_err.lines().next().unwrap_or_default().chars().take(120).collect::<String>().into()
            }
            "completed" => format!(
                "{}{}{}",
                if l_directory {
                    if is_en() { format!("{l_files:.0} files · ") } else { format!("{l_files:.0} 个文件 · ") }
                } else {
                    String::new()
                },
                format_bytes(l_bytes),
                completed_transfer_note(l_directory, number(c_item, "stderr_bytes") > 0.0),
            ).into(),
            "queued" | "preparing" if l_directory && l_files == 0.0 => SharedString::default(),
            "queued" | "preparing" if l_directory => format!(
                "{}{}",
                if is_en() { format!("{l_files:.0} files") } else { format!("{l_files:.0} 个文件") },
                if l_total > 0.0 { format!(" · {}", format_bytes(l_total)) } else { String::new() }
            ).into(),
            "queued" | "preparing" if l_total > 0.0 => format_bytes(l_total).into(),
            "running" if l_directory && l_files == 0.0 => {
                if l_speed > 0.0 { format!("{}/s", format_bytes(l_speed)).into() } else { SharedString::default() }
            }
            "running" if l_directory => {
                let l_eta = if l_speed > 0.0 && l_total > l_bytes {
                    let l_t = format_eta((l_total - l_bytes) / l_speed);
                    if is_en() { format!(" · {l_t} left") } else { format!(" · 剩 {l_t}") }
                } else {
                    String::new()
                };
                format!(
                    "{:.0}/{l_files:.0} · {}{l_pct:.0}%{l_eta}",
                    (l_files_done + 1.0).min(l_files),
                    if l_speed > 0.0 { format!("{}/s · ", format_bytes(l_speed)) } else { String::new() },
                ).into()
            }
            "retrying" if l_total > 0.0 => format!("{l_pct:.0}%").into(),
            "retrying" if l_bytes > 0.0 => format_bytes(l_bytes).into(),
            "running" if l_speed > 0.0 && l_total > l_bytes => {
                let l_eta = format_eta((l_total - l_bytes) / l_speed);
                if is_en() {
                    format!("{l_pct:.0}% · {}/s · {l_eta} left", format_bytes(l_speed))
                } else {
                    format!("{l_pct:.0}% · {}/s · 剩 {l_eta}", format_bytes(l_speed))
                }
                .into()
            }
            "running" if l_total > 0.0 => format!("{l_pct:.0}% · {}", format_bytes(l_total)).into(),
            "running" if l_speed > 0.0 => format!("{} · {}/s", format_bytes(l_bytes), format_bytes(l_speed)).into(),
            "running" => format_bytes(l_bytes).into(),
            _ => SharedString::default(),
        },
        time: l_time,
        ratio: if l_directory {
            // 文件夹进度条与百分比统一按整体字节计算 (全 0 字节时回退文件数或单文件进度), 避免遇 0 字节文件抖动或卡 0%.
            if l_status == "running" {
                if l_ratio >= 0.0 { l_ratio as f32 } else if l_file_total > 0.0 { (l_file_bytes / l_file_total).clamp(0.0, 1.0) as f32 } else { -1.0 }
            } else {
                -1.0
            }
        } else if l_command {
            -1.0
        } else {
            l_ratio as f32
        },
        running_plain: l_status == "running" && !boolean(c_item, "main_link"),
        cancellable: task_active(l_status) && l_status != "cancelling",
        local: string(c_item, "local").into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_state_slice(
    c_ui: &AppWindow,
    c_state: StateSlice<'_>,
    c_sections: StateSections,
    c_today: (i32, u32, u32),
    c_connections_rev: u64,
    c_answers: &Arc<Mutex<Vec<String>>>,
    c_backend: Option<&Backend>,
    c_force_monitor: bool,
) {
    if matches!(c_ui.get_status().as_str(), "正在加载连接..." | "Loading hosts...") {
        notify(c_ui, NOTE_INFO, t("就绪", "Ready"));
    }
    if c_sections.connections {
        let z_proxies = c_state.proxies;
        let z_conns = c_state.connections;
        let mut z_proxy_users: HashMap<&str, i32> = HashMap::new();
        for l_conn in z_conns {
            let l_pid = string(l_conn, "proxy_id");
            if !l_pid.is_empty() {
                *z_proxy_users.entry(l_pid).or_default() += 1;
            }
        }
        let z_proxy_names: HashMap<&str, &str> = z_proxies
            .iter()
            .map(|c| (string(c, "id"), string(c, "name")))
            .collect();
        c_ui.set_proxies(update_rows(
            c_ui.get_proxies(),
            z_proxies
                .iter()
                .map(|c| ProxyRow {
                    id: string(c, "id").into(),
                    name: string(c, "name").into(),
                    kind: string(c, "kind").into(),
                    host: string(c, "host").into(),
                    port: number(c, "port").to_string().into(),
                    username: string(c, "username").into(),
                    has_password: boolean(c, "has_password"),
                    users: z_proxy_users.get(string(c, "id")).copied().unwrap_or(0),
                })
                .collect::<Vec<_>>(),
        ));
        if c_ui.get_editing() {
            refresh_edit_proxy_choices(c_ui);
        }
        let z_conn_rows = z_conns
            .iter()
            .map(|c_item| ConnectionRow {
                id: string(c_item, "id").into(),
                name: string(c_item, "name").into(),
                // 所选代理不存在 (如从别的电脑导入) 时明确标出, 连接时也会提示重新选择.
                proxy_id: string(c_item, "proxy_id").into(),
                // 名称只用于显示, 是否直连、当前选中哪个代理一律按 proxy_id 判断.
                proxy: match string(c_item, "proxy_id") {
                    "" => t("直连", "Direct"),
                    l_id => z_proxy_names.get(l_id).copied().unwrap_or(t("代理已删除", "Deleted proxy")),
                }
                .into(),
                auth: match string(c_item, "auth") {
                    "private_key" => t("私钥", "Key"),
                    "keyboard_interactive" => t("交互", "Interactive"),
                    _ => t("密码", "Password"),
                }
                .into(),
                host: string(c_item, "host").into(),
                port: number(c_item, "port").to_string().into(),
                username: string(c_item, "username").into(),
                group: if string(c_item, "group").is_empty() {
                    "默认"
                } else {
                    string(c_item, "group")
                }
                .into(),
                label: server_label(c_item).into(),
            })
            .collect::<Vec<_>>();
        let z_conn_by_id: HashMap<&str, &ConnectionRow> = z_conn_rows
            .iter()
            .map(|c| (c.id.as_str(), c))
            .collect();
        let z_recent_rows = array(c_state.settings, "recent_connections")
            .iter()
            .filter_map(|c| c.as_str().and_then(|c_id| z_conn_by_id.get(c_id).copied().cloned()))
            .take(20)
            .collect::<Vec<_>>();
        c_ui.set_connections(update_rows(c_ui.get_connections(), z_conn_rows));
        // 分组按保存的顺序排列 (可拖动调整); 未记录的分组按名称排在后面, 默认分组未记录时置顶.
        let z_saved = array(c_state.settings, "connection_groups").iter().filter_map(Value::as_str).filter(|c| !c.is_empty()).collect::<Vec<_>>();
        let z_extra = z_conns
            .iter()
            .map(|c| string(c, "group"))
            .filter(|c| !c.is_empty() && *c != "默认" && !z_saved.contains(c))
            .collect::<std::collections::BTreeSet<_>>();
        let mut z_groups = Vec::<SharedString>::new();
        if !z_saved.contains(&"默认") {
            z_groups.push("默认".into());
        }
        for z_name in z_saved.into_iter().chain(z_extra) {
            if !z_groups.iter().any(|c| c.as_str() == z_name) {
                z_groups.push(z_name.into());
            }
        }
        c_ui.set_connection_groups(update_rows(c_ui.get_connection_groups(), z_groups));
        c_ui.set_mcp_servers(update_rows(
            c_ui.get_mcp_servers(),
            z_conns
                .iter()
                .filter(|c| boolean(c, "mcp_allowed"))
                .map(|c| format!("{} · {}@{}", server_label(c), string(c, "username"), string(c, "host")).into())
                .collect(),
        ));
        apply_connection_tree(c_ui);
        c_ui.set_recent_connections(update_rows(c_ui.get_recent_connections(), z_recent_rows));
    }
    let z_id = c_state.active_session_id;
    let z_active_changed = c_ui.get_active_session().as_str() != z_id;
    let z_apply_sessions = c_sections.sessions || z_active_changed;
    if z_apply_sessions {
        c_ui.set_sessions(update_rows(
            c_ui.get_sessions(),
            c_state
                .sessions
                .iter()
                .map(|c_item| {
                    let l_status = string(c_item, "status");
                    let l_state = session_state(c_item);
                    SessionRow {
                        id: string(c_item, "session_id").into(),
                        name: string(c_item, "name").into(),
                        host: string(c_item, "host").into(),
                        // 标签名不含分组, 界面按设置在前面加 [分组].
                        label: match l_state {
                            _ if boolean(c_item, "empty") => t("快速连接", "Quick Connect").into(),
                            2 => string(c_item, "name").into(),
                            3 => format!("{} · {}", string(c_item, "name"), t("仅文件", "Files Only")).into(),
                            _ => format!("{} · {}", string(c_item, "name"), status_label(l_status)).into(),
                        },
                        group: match string(c_item, "group") {
                            _ if boolean(c_item, "empty") => "",
                            "" => "默认",
                            l_group => l_group,
                        }
                        .into(),
                        empty: boolean(c_item, "empty"),
                        connected: l_status == "connected",
                        state: l_state,
                    }
                })
                .collect::<Vec<_>>(),
        ));
        c_ui.invoke_action("retain_views".into(), "".into());
        if z_active_changed {
            c_ui.invoke_action("show_session".into(), z_id.into());
        }
        let z_active = c_ui.get_active_session();
        let z_mon_snap = c_backend.map(|c| c.monitor_snapshot(z_active.as_str()));
        // 若 z_active_changed 已在上方同步触发 show_session, MONITOR_RENDER_CACHE 自动命中跳过同帧重复绘制.
        apply_active_session(
            c_ui,
            c_state.sessions,
            c_state.connections,
            z_active.as_str(),
            z_mon_snap.as_ref(),
            c_force_monitor,
        );
    } else {
        refresh_reconnect_countdown(c_ui, c_state.sessions);
    }
    if c_sections.commands {
        c_ui.set_quick_commands(update_rows(
            c_ui.get_quick_commands(),
            c_state
                .quick_commands
                .iter()
                .map(|c_item| QuickCommandRow {
                    id: string(c_item, "id").into(),
                    label: string(c_item, "name").into(),
                    group: string(c_item, "group").into(),
                    command: string(c_item, "command").into(),
                })
                .collect::<Vec<_>>(),
        ));
        c_ui.set_command_groups(update_rows(
            c_ui.get_command_groups(),
            c_state.command_groups.iter().filter_map(Value::as_str).map(SharedString::from).collect(),
        ));
        if !c_ui.get_command_groups().iter().any(|c| c == c_ui.get_selected_command_group()) {
            c_ui.set_selected_command_group(c_ui.get_command_groups().row_data(0).unwrap_or_default());
        }
        apply_visible_commands(c_ui);
        if !c_state.quick_commands_error.is_empty() {
            let l_err = c_state.quick_commands_error;
            let l_text = if is_en() {
                format!("Failed to load commands: {l_err}")
            } else {
                format!("读取常用命令失败: {l_err}")
            };
            if c_ui.get_status().as_str() != l_text {
                notify(c_ui, NOTE_ERROR, l_text);
            }
        }
    }
    if c_sections.tasks {
        LAST_LOCAL_DAY.set(c_today);
        let z_task_connections = c_state
            .connections
            .iter()
            .map(|c| (string(c, "id"), c))
            .collect::<HashMap<_, _>>();
        let z_task_rows = match c_state.tasks {
            TaskListSlice::Arcs(l_arcs) => TASK_CACHE.with_borrow_mut(|c_cache| {
                let l_lang = Some(i18n::current());
                let l_show_group = SHOW_GROUP.get();
                if c_cache.lang != l_lang
                    || c_cache.show_group != l_show_group
                    || c_cache.today != c_today
                    || c_cache.connections_rev != c_connections_rev
                {
                    c_cache.lang = l_lang;
                    c_cache.show_group = l_show_group;
                    c_cache.today = c_today;
                    c_cache.connections_rev = c_connections_rev;
                    c_cache.entries.clear();
                }
                let mut l_rows = Vec::with_capacity(l_arcs.len());
                for l_arc in l_arcs {
                    let l_id = string(l_arc, "task_id");
                    let l_status = string(l_arc, "status");
                    if !task_active(l_status) {
                        if let Some(l_hit) = c_cache.entries.get(l_id)
                            && Arc::ptr_eq(&l_hit.source, l_arc)
                        {
                            l_rows.push(l_hit.row.clone());
                            continue;
                        }
                        let l_row = build_task_row(l_arc, &z_task_connections, c_today);
                        c_cache.entries.insert(
                            l_id.to_owned(),
                            CachedTaskRow {
                                source: l_arc.clone(),
                                row: l_row.clone(),
                            },
                        );
                        l_rows.push(l_row);
                    } else {
                        c_cache.entries.remove(l_id);
                        l_rows.push(build_task_row(l_arc, &z_task_connections, c_today));
                    }
                }
                if c_cache.entries.len() > l_arcs.len() + 64 {
                    let l_live: HashSet<&str> = l_arcs.iter().map(|c| string(c, "task_id")).collect();
                    c_cache.entries.retain(|k, _| l_live.contains(k.as_str()));
                }
                l_rows
            }),
            TaskListSlice::Values(l_vals) => l_vals
                .iter()
                .map(|c| build_task_row(c, &z_task_connections, c_today))
                .collect(),
        };
        apply_transfer_summary(c_ui, c_state.tasks, &z_task_rows, &z_task_connections);
        c_ui.set_tasks(update_rows(c_ui.get_tasks(), z_task_rows));
    }
    if z_apply_sessions {
        let z_trust = c_state
            .sessions
            .iter()
            .find(|c_item| c_item.get("trust").is_some_and(Value::is_object));
        c_ui.set_trust_session(
            z_trust
                .map(|c_item| string(c_item, "session_id"))
                .unwrap_or("")
                .into(),
        );
        if let Some(z_session) = z_trust {
            c_ui.set_trust_fingerprint(string(&z_session["trust"], "fingerprint").into());
            c_ui.set_trust_changed(boolean(&z_session["trust"], "changed"));
        }
        let z_auth = c_state
            .sessions
            .iter()
            .find(|c_item| !array(c_item, "auth_prompts").is_empty());
        let z_auth_id = z_auth
            .map(|c_item| string(c_item, "session_id"))
            .unwrap_or("");
        let z_prompts = z_auth
            .map(|c_item| array(c_item, "auth_prompts"))
            .unwrap_or(&[]);
        // 认证弹窗只在提示变化时重建, 避免刷新清空正在输入的密码. 请求标识随回答带回, 换了一轮请求 (文字相同也算) 就重建.
        let z_request = z_auth.map(|c_item| string(c_item, "auth_id")).unwrap_or("");
        let z_old_prompts = c_ui.get_prompts();
        let z_changed = c_ui.get_auth_session().as_str() != z_auth_id
            || AUTH_REQUEST.with_borrow(|c| c != z_request)
            || z_old_prompts.row_count() != z_prompts.len()
            || z_prompts.iter().enumerate().any(|(i, c_item)| {
                z_old_prompts.row_data(i).is_none_or(|l_old| {
                    l_old.prompt.as_str() != i18n::localize_auth_prompt(string(c_item, "prompt"))
                        || l_old.echo != boolean(c_item, "echo")
                })
            });
        if z_changed {
            let mut z_answers = c_answers.lock().unwrap();
            for z_answer in z_answers.iter_mut() {
                z_answer.zeroize();
            }
            *z_answers = vec![String::new(); z_prompts.len()];
            c_ui.set_auth_generation(c_ui.get_auth_generation() + 1);
            c_ui.set_prompts(ModelRc::new(VecModel::from(
                z_prompts
                    .iter()
                    .map(|c_item| PromptRow {
                        prompt: i18n::localize_auth_prompt(string(c_item, "prompt")).into(),
                        echo: boolean(c_item, "echo"),
                    })
                    .collect::<Vec<_>>(),
            )));
            c_ui.set_auth_session(z_auth_id.into());
            AUTH_REQUEST.with_borrow_mut(|c| *c = z_request.to_owned());
        }
    }
}

fn apply_active_session(
    c_ui: &AppWindow,
    c_sessions: &[Value],
    c_connections: &[Value],
    c_active: &str,
    c_monitor: Option<&MonitorSnapshot>,
    c_force_monitor: bool,
) {
    let z_session = c_sessions
        .iter()
        .find(|c_item| string(c_item, "session_id") == c_active);
    let z_raw_status = z_session.map(|c| string(c, "status")).unwrap_or_default();
    let z_state_code = z_session.map(session_state).unwrap_or(0);
    let z_err = session_error(z_raw_status);
    c_ui.set_active_session_empty(z_session.is_none_or(|c| boolean(c, "empty")));
    c_ui.set_active_connected(z_raw_status == "connected");
    c_ui.set_active_state(z_state_code);
    c_ui.set_active_dropped(z_raw_status.starts_with("error: 连接已断开:"));
    let z_reconnecting = z_session.is_some_and(|c| boolean(c, "reconnecting") || string(c, "status") == "reconnecting");
    let (z_reconnect_text, z_reconnect_waiting) = z_session
        .filter(|_| z_reconnecting)
        .map(format_reconnect_status)
        .unwrap_or_default();
    c_ui.set_active_reconnecting(z_reconnecting);
    c_ui.set_active_reconnect_waiting(z_reconnect_waiting);
    c_ui.set_active_reconnect_text(z_reconnect_text.into());
    c_ui.set_active_connection_id(z_session.map(|c| string(c, "connection_id")).unwrap_or_default().into());
    c_ui.set_active_latency_ms(
        z_session
            .filter(|c| string(c, "status") == "connected")
            .and_then(|c| c.get("latency_ms"))
            .and_then(Value::as_i64)
            .map(|c| c.clamp(0, i32::MAX as i64) as i32)
            .unwrap_or(-1),
    );
    if z_state_code == 3 && z_err.is_empty() && c_ui.get_terminal_text().starts_with("终端打开失败:") {
        c_ui.set_active_error(friendly_error(c_ui.get_terminal_text().trim()).into());
        c_ui.set_active_error_detail(SharedString::default());
    } else {
        c_ui.set_active_error(z_err.into());
        c_ui.set_active_error_detail(
            z_session
                .map(|c| i18n::localize_disconnect_detail(string(c, "disconnect_detail")))
                .unwrap_or_default()
                .into(),
        );
    }
    c_ui.set_peer_status(
        z_session
            .map(|c| {
                if boolean(c, "empty") {
                    t("快速连接", "Quick Connect").into()
                } else {
                    format!("{} · {}", server_label(c), status_label(string(c, "status")))
                }
            })
            .unwrap_or_else(|| t("未连接", "Not connected").into())
            .into(),
    );
    // 侧栏标题: 当前标签的服务器名称与地址.
    let z_host = z_session
        .and_then(|c| c_connections.iter().find(|l| string(l, "id") == string(c, "connection_id")))
        .map(|c| format!("{}@{}:{}", string(c, "username"), string(c, "host"), number(c, "port")))
        .unwrap_or_default();
    c_ui.set_monitor_server_name(z_session.filter(|c| !boolean(c, "empty")).map(server_label).unwrap_or_default().into());
    c_ui.set_monitor_server_host(z_host.into());
    if let Some(l_mon) = c_monitor {
        apply_monitor_view(c_ui, c_active, l_mon, c_force_monitor);
    } else {
        let l_fallback = MonitorSnapshot {
            link: z_session.map(|c| number(c, "link") as u64).unwrap_or(0),
            rev: 0,
            phase: monitor_phase_from_json(z_session),
            data: None,
        };
        apply_monitor_view(c_ui, c_active, &l_fallback, c_force_monitor);
    }
}

// 刷新字体候选 (仅已安装) 与可下载字体的状态.
fn apply_fonts(c_ui: &AppWindow) {
    let z_installed = crate::fonts::installed();
    c_ui.set_font_downloads(ModelRc::new(VecModel::from(
        crate::fonts::DOWNLOADS
            .iter()
            .map(|c| FontDownloadRow { name: c.0.into(), state: if z_installed.iter().any(|l| l == c.0) { 2 } else { 0 } })
            .collect::<Vec<_>>(),
    )));
    c_ui.set_font_candidates(ModelRc::new(VecModel::from(z_installed.into_iter().map(SharedString::from).collect::<Vec<_>>())));
}

fn set_font_state(c_ui: &AppWindow, c_name: &str, c_state: i32) {
    let z_model = c_ui.get_font_downloads();
    if let Some(z_index) = z_model.iter().position(|c| c.name == c_name) {
        z_model.set_row_data(z_index, FontDownloadRow { name: c_name.into(), state: c_state });
    }
}

fn apply_mcp_status(c_ui: &AppWindow, c_mcp: &Value) {
    c_ui.set_mcp_running(boolean(c_mcp, "running"));
    let z_now = unix_now_ms();
    let z_rows = array(c_mcp, "activity")
        .iter()
        .map(|c| {
            let l_at_ms = c.get("at_ms").and_then(Value::as_u64).unwrap_or(0);
            let l_method = string(c, "method");
            let l_client = string(c, "client");
            let l_detail = string(c, "detail");
            let l_seconds = z_now.saturating_sub(l_at_ms) / 1000;
            McpActivityRow {
                id: format!("{l_at_ms}:{l_method}:{l_client}:{l_detail}").into(),
                time: match l_seconds {
                    0..5 => t("刚刚", "just now").into(),
                    5..60 => if is_en() { format!("{l_seconds}s ago") } else { format!("{l_seconds} 秒前") }.into(),
                    60..3600 => if is_en() { format!("{}m ago", l_seconds / 60) } else { format!("{} 分钟前", l_seconds / 60) }.into(),
                    _ => if is_en() { format!("{}h ago", l_seconds / 3600) } else { format!("{} 小时前", l_seconds / 3600) }.into(),
                },
                // 第一行 "动作 · 客户端", 第二行对象; 动作名带出在主终端还是独立执行.
                label: format!(
                    "{} · {}",
                    mcp_action(l_method).0,
                    match l_client { "" => "AI", l_name => i18n::display_client(client_name(l_name)) }
                )
                .into(),
                detail: i18n::localize_mcp_detail(l_detail).into(),
                info: i18n::localize_mcp_info(l_method, string(c, "info")).into(),
                error: friendly_error(string(c, "error")).into(),
                risk: mcp_action(l_method).1,
                ok: boolean(c, "ok"),
            }
        })
        .collect::<Vec<_>>();
    c_ui.set_mcp_activity(update_rows(c_ui.get_mcp_activity(), z_rows));
}

// 客户端自报的名称常带 "-mcp-client" 等后缀 (如 codex-mcp-client), 侧栏只显示前面的简称.
fn client_name(c_name: &str) -> &str {
    let z_name = c_name.trim();
    ["-mcp-client", "_mcp_client", " mcp client", "-mcp", "-client"]
        .iter()
        .find_map(|c| z_name.len().checked_sub(c.len()).filter(|i| *i > 0 && z_name.is_char_boundary(*i) && z_name[*i..].eq_ignore_ascii_case(c)).map(|i| &z_name[..i]))
        .unwrap_or(z_name)
}

fn update_rows<T: Clone + PartialEq + 'static>(c_model: ModelRc<T>, c_rows: Vec<T>) -> ModelRc<T> {
    if let Some(z_model) = c_model.as_any().downcast_ref::<VecModel<T>>() {
        let z_len = c_rows.len();
        for (i, z_row) in c_rows.into_iter().enumerate() {
            if i >= z_model.row_count() {
                z_model.push(z_row);
            } else if z_model.row_data(i).as_ref() != Some(&z_row) {
                z_model.set_row_data(i, z_row);
            }
        }
        while z_model.row_count() > z_len {
            z_model.remove(z_model.row_count() - 1);
        }
        c_model
    } else {
        ModelRc::new(VecModel::from(c_rows))
    }
}

fn apply_connection_tree(c_ui: &AppWindow) {
    let z_expanded_groups = c_ui
        .get_expanded_connection_groups()
        .iter()
        .collect::<std::collections::HashSet<_>>();
    // 分组按 connection_groups 的顺序, 组内连接沿用后台给出的顺序.
    let z_connections = c_ui.get_connections().iter().collect::<Vec<_>>();
    let mut z_rows = Vec::new();
    for z_name in c_ui.get_connection_groups().iter() {
        let z_members = z_connections.iter().filter(|c| c.group == z_name).collect::<Vec<_>>();
        let z_expanded = z_expanded_groups.contains(&z_name);
        z_rows.push(ConnectionTreeRow {
            name: z_name.clone(),
            group: z_name.clone(),
            folder: true,
            count: z_members.len() as i32,
            expanded: z_expanded,
            ..Default::default()
        });
        if z_expanded {
            z_rows.extend(z_members.into_iter().map(|c| ConnectionTreeRow {
                id: c.id.clone(),
                name: c.name.clone(),
                auth: c.auth.clone(),
                proxy: c.proxy.clone(),
                proxy_id: c.proxy_id.clone(),
                host: c.host.clone(),
                port: c.port.clone(),
                username: c.username.clone(),
                group: z_name.clone(),
                ..Default::default()
            }));
        }
    }
    c_ui.set_connection_tree(update_rows(c_ui.get_connection_tree(), z_rows));
}

fn apply_terminal(c_ui: &AppWindow, c_view: &TerminalView) {
    c_ui.set_bracketed_paste(c_view.bracketed_paste);
    c_ui.set_application_cursor(c_view.application_cursor);
    c_ui.set_modified_keys(i32::from(c_view.modified_keys));
    c_ui.set_hide_cursor(c_view.hide_cursor);
    c_ui.set_cursor_shape(i32::from(c_view.cursor_shape));
    c_ui.set_mouse_mode(i32::from(c_view.mouse));
    c_ui.set_mouse_tracking(i32::from(c_view.mouse_tracking));
    c_ui.set_has_terminal_content(c_view.has_content);
    if c_view.text_included {
        let z_text = c_view.text.as_str();
        c_ui.set_terminal_text(z_text.into());
        if c_ui.get_active_state() == 3 {
            c_ui.set_active_error_detail(SharedString::default());
            if z_text.starts_with("终端打开失败:") {
                c_ui.set_active_error(friendly_error(z_text.trim()).into());
            } else {
                c_ui.set_active_error(SharedString::default());
            }
        }
    } else if !c_ui.get_terminal_text().is_empty() {
        c_ui.set_terminal_text(SharedString::default());
    }
    c_ui.set_terminal_view_offset(c_view.scroll_offset.min(i32::MAX as usize) as i32);
    c_ui.set_terminal_history_lines(c_view.history_lines.min(i32::MAX as usize) as i32);
    c_ui.set_terminal_evicted_rows(c_view.evicted_rows);
    RENDERED_HISTORY_BASE.set(Some(c_view.history_base));
    c_ui.set_cursor_row(i32::from(c_view.cursor_row));
    c_ui.set_cursor_col(i32::from(c_view.cursor_col));
    c_ui.set_terminal_display_cols(i32::from(c_view.cols));
    c_ui.set_terminal_display_rows(i32::from(c_view.rows));
    c_ui.set_alternate_screen(c_view.alternate_screen);
    // 默认前背景与 ANSI 16 色随主题映射到 Flexoki Light/Dark, 256 色立方体与 24-bit 真彩原样保留.
    let z_light = c_ui.get_theme_index() == 1;
    let z_model = c_ui.get_terminal_runs();
    if let Some(z_existing) = z_model.as_any().downcast_ref::<TerminalRunsModel>() {
        z_existing.update_from_view(&c_view.runs, z_light);
    } else {
        let z_runs = c_view
            .runs
            .iter()
            .map(|c_item| terminal_run_from_data(c_item, z_light))
            .collect::<Vec<_>>();
        c_ui.set_terminal_runs(ModelRc::new(TerminalRunsModel::new(z_runs)));
    }
}

fn terminal_run_from_data(c_item: &TerminalRunData, c_light: bool) -> TerminalRun {
    TerminalRun {
        row: c_item.row,
        col: i32::from(c_item.col),
        cells: i32::from(c_item.cells).max(1),
        text: c_item.text.as_str().into(),
        block: terminal_block(c_item.text.as_str()),
        fg: terminal_color_to_slint(c_item.fg, c_light, !c_item.inverse),
        bg: terminal_color_to_slint(c_item.bg, c_light, c_item.inverse),
        fg_default: c_item.fg_default,
        bg_default: c_item.bg_default,
        inverse: c_item.inverse,
        bold: c_item.bold,
        underline: c_item.underline,
        dim: c_item.dim,
        italic: c_item.italic,
    }
}

fn terminal_run_matches(c_row: &TerminalRun, c_item: &TerminalRunData, c_light: bool) -> bool {
    c_row.row == c_item.row
        && c_row.col == i32::from(c_item.col)
        && c_row.cells == i32::from(c_item.cells).max(1)
        && c_row.fg_default == c_item.fg_default
        && c_row.bg_default == c_item.bg_default
        && c_row.inverse == c_item.inverse
        && c_row.bold == c_item.bold
        && c_row.underline == c_item.underline
        && c_row.dim == c_item.dim
        && c_row.italic == c_item.italic
        && c_row.text.as_str() == c_item.text.as_str()
        && c_row.fg == terminal_color_to_slint(c_item.fg, c_light, !c_item.inverse)
        && c_row.bg == terminal_color_to_slint(c_item.bg, c_light, c_item.inverse)
}

#[cfg(test)]
#[derive(Debug, Default, PartialEq, Eq)]
struct RunsUpdateStats {
    changed: Vec<usize>,
    added: Option<(usize, usize)>,
    removed: Option<(usize, usize)>,
    reset: bool,
}

#[derive(Default)]
struct TerminalRunsScratch {
    kept: Vec<bool>,
    changed: Vec<usize>,
    to_place: Vec<usize>,
}

// 终端画面片段模型: 按 (row, col) 唯一键做 O(N) 槽位原地复用, 严禁头部删除导致 Slint Repeater 全员标脏.
// 同键相等留原槽 0 通知, 同键变更发 row_changed(slot), 消失旧槽进空闲位供新 Run 原地覆写, 仅总数增减在尾部增删.
struct TerminalRunsModel {
    rows: RefCell<Vec<TerminalRun>>,
    slots: RefCell<HashMap<(i32, i32), usize>>,
    scratch: RefCell<TerminalRunsScratch>,
    notify: slint::ModelNotify,
}

impl TerminalRunsModel {
    fn new(c_rows: Vec<TerminalRun>) -> Self {
        let mut z_slots = HashMap::with_capacity(c_rows.len());
        for (i, l_run) in c_rows.iter().enumerate() {
            z_slots.insert((l_run.row, l_run.col), i);
        }
        Self {
            rows: RefCell::new(c_rows),
            slots: RefCell::new(z_slots),
            scratch: RefCell::new(TerminalRunsScratch::default()),
            notify: slint::ModelNotify::default(),
        }
    }

    // 直接消费后端 TerminalRunData 切片并复用临时缓冲: 未变更槽位原地比对, 零 SharedString 与中间 Vec 分配.
    fn update_from_view(&self, c_next: &[TerminalRunData], c_light: bool) {
        let mut z_rows = self.rows.borrow_mut();
        let mut z_slots = self.slots.borrow_mut();
        let z_old_len = z_rows.len();
        let z_new_len = c_next.len();
        if z_new_len == 0 {
            if z_old_len > 0 {
                z_rows.clear();
                z_slots.clear();
                drop(z_slots);
                drop(z_rows);
                self.notify.reset();
            }
            return;
        }
        if z_old_len == 0 {
            z_slots.clear();
            z_slots.reserve(z_new_len);
            z_rows.reserve(z_new_len);
            for (i, l_item) in c_next.iter().enumerate() {
                let l_run = terminal_run_from_data(l_item, c_light);
                z_slots.insert((l_run.row, l_run.col), i);
                z_rows.push(l_run);
            }
            drop(z_slots);
            drop(z_rows);
            self.notify.row_added(0, z_new_len);
            return;
        }
        let mut z_scratch = self.scratch.borrow_mut();
        z_scratch.kept.clear();
        z_scratch.kept.resize(z_old_len, false);
        z_scratch.changed.clear();
        z_scratch.to_place.clear();
        for (l_idx, l_item) in c_next.iter().enumerate() {
            let l_key = (l_item.row, i32::from(l_item.col));
            if let Some(&l_slot) = z_slots.get(&l_key)
                && l_slot < z_new_len
                && !z_scratch.kept[l_slot]
            {
                z_scratch.kept[l_slot] = true;
                if !terminal_run_matches(&z_rows[l_slot], l_item, c_light) {
                    z_rows[l_slot] = terminal_run_from_data(l_item, c_light);
                    z_scratch.changed.push(l_slot);
                }
            } else {
                z_scratch.to_place.push(l_idx);
            }
        }
        for i in 0..z_old_len {
            if !z_scratch.kept[i] {
                let l_old_key = (z_rows[i].row, z_rows[i].col);
                if z_slots.get(&l_old_key) == Some(&i) {
                    z_slots.remove(&l_old_key);
                }
            }
        }
        let z_limit = z_old_len.min(z_new_len);
        let mut z_place_pos = 0usize;
        for i in 0..z_limit {
            if !z_scratch.kept[i] && z_place_pos < z_scratch.to_place.len() {
                let l_run = terminal_run_from_data(&c_next[z_scratch.to_place[z_place_pos]], c_light);
                z_place_pos += 1;
                z_slots.insert((l_run.row, l_run.col), i);
                z_rows[i] = l_run;
                z_scratch.changed.push(i);
            }
        }
        let mut z_added = None;
        let mut z_removed = None;
        if z_new_len > z_old_len {
            for &l_idx in &z_scratch.to_place[z_place_pos..] {
                let l_run = terminal_run_from_data(&c_next[l_idx], c_light);
                let l_slot = z_rows.len();
                z_slots.insert((l_run.row, l_run.col), l_slot);
                z_rows.push(l_run);
            }
            z_added = Some((z_old_len, z_new_len - z_old_len));
        } else if z_new_len < z_old_len {
            z_rows.truncate(z_new_len);
            z_removed = Some((z_new_len, z_old_len - z_new_len));
        }
        drop(z_slots);
        drop(z_rows);
        let mut z_changed = std::mem::take(&mut z_scratch.changed);
        drop(z_scratch);
        for &i in &z_changed {
            self.notify.row_changed(i);
        }
        if let Some((l_at, l_count)) = z_added {
            self.notify.row_added(l_at, l_count);
        }
        if let Some((l_at, l_count)) = z_removed {
            self.notify.row_removed(l_at, l_count);
        }
        z_changed.clear();
        if let Ok(mut l_scratch) = self.scratch.try_borrow_mut()
            && l_scratch.changed.capacity() < z_changed.capacity()
        {
            l_scratch.changed = z_changed;
        }
    }

    #[cfg(test)]
    fn update_with_stats(&self, c_next: Vec<TerminalRun>) -> RunsUpdateStats {
        let mut z_rows = self.rows.borrow_mut();
        let mut z_slots = self.slots.borrow_mut();
        let z_old_len = z_rows.len();
        let z_new_len = c_next.len();
        if z_new_len == 0 {
            if z_old_len > 0 {
                z_rows.clear();
                z_slots.clear();
                drop(z_slots);
                drop(z_rows);
                self.notify.reset();
                return RunsUpdateStats { reset: true, ..Default::default() };
            }
            return RunsUpdateStats::default();
        }
        if z_old_len == 0 {
            z_slots.clear();
            z_slots.reserve(z_new_len);
            for (i, l_run) in c_next.iter().enumerate() {
                z_slots.insert((l_run.row, l_run.col), i);
            }
            *z_rows = c_next;
            drop(z_slots);
            drop(z_rows);
            self.notify.row_added(0, z_new_len);
            return RunsUpdateStats { added: Some((0, z_new_len)), ..Default::default() };
        }
        // 第一阶段: 识别可留在原槽位 (< z_new_len) 的存活 Run; 同键相等 0 通知, 变更原地覆写记入 changed.
        let mut z_kept = vec![false; z_old_len];
        let mut z_changed = Vec::new();
        let mut z_to_place = Vec::new();
        for l_run in c_next {
            let l_key = (l_run.row, l_run.col);
            if let Some(&l_slot) = z_slots.get(&l_key)
                && l_slot < z_new_len
                && !z_kept[l_slot]
            {
                z_kept[l_slot] = true;
                if z_rows[l_slot] != l_run {
                    z_rows[l_slot] = l_run;
                    z_changed.push(l_slot);
                }
            } else {
                z_to_place.push(l_run);
            }
        }
        // 清理所有未保留旧槽 (含消失槽与缩容时位于尾部需搬迁的保留槽) 的旧键映射.
        for i in 0..z_old_len {
            if !z_kept[i] {
                let l_old_key = (z_rows[i].row, z_rows[i].col);
                if z_slots.get(&l_old_key) == Some(&i) {
                    z_slots.remove(&l_old_key);
                }
            }
        }
        // 第二阶段: 将待放置 Run (新增 Run 与缩容时原在 >= z_new_len 的保留 Run) 原地覆写进前部空闲槽.
        let z_limit = z_old_len.min(z_new_len);
        let mut z_place_iter = z_to_place.into_iter();
        for i in 0..z_limit {
            if !z_kept[i]
                && let Some(l_run) = z_place_iter.next()
            {
                let l_key = (l_run.row, l_run.col);
                z_rows[i] = l_run;
                z_slots.insert(l_key, i);
                z_changed.push(i);
            }
        }
        // 第三阶段: 仅在尾部追加或尾部移除, 避免触发 Repeater 头部删除全员标脏.
        let mut z_added = None;
        let mut z_removed = None;
        if z_new_len > z_old_len {
            for l_run in z_place_iter {
                let l_slot = z_rows.len();
                z_slots.insert((l_run.row, l_run.col), l_slot);
                z_rows.push(l_run);
            }
            z_added = Some((z_old_len, z_new_len - z_old_len));
        } else if z_new_len < z_old_len {
            z_rows.truncate(z_new_len);
            z_removed = Some((z_new_len, z_old_len - z_new_len));
        }
        drop(z_slots);
        drop(z_rows);
        for &i in &z_changed {
            self.notify.row_changed(i);
        }
        if let Some((l_at, l_count)) = z_added {
            self.notify.row_added(l_at, l_count);
        }
        if let Some((l_at, l_count)) = z_removed {
            self.notify.row_removed(l_at, l_count);
        }
        RunsUpdateStats {
            changed: z_changed,
            added: z_added,
            removed: z_removed,
            reset: false,
        }
    }
}

impl slint::Model for TerminalRunsModel {
    type Data = TerminalRun;

    fn row_count(&self) -> usize {
        self.rows.borrow().len()
    }

    fn row_data(&self, c_row: usize) -> Option<Self::Data> {
        self.rows.borrow().get(c_row).cloned()
    }

    fn set_row_data(&self, c_row: usize, c_data: Self::Data) {
        let mut z_rows = self.rows.borrow_mut();
        if c_row < z_rows.len() {
            let mut z_slots = self.slots.borrow_mut();
            let l_old_key = (z_rows[c_row].row, z_rows[c_row].col);
            if z_slots.get(&l_old_key) == Some(&c_row) {
                z_slots.remove(&l_old_key);
            }
            z_slots.insert((c_data.row, c_data.col), c_row);
            z_rows[c_row] = c_data;
            drop(z_slots);
            drop(z_rows);
            self.notify.row_changed(c_row);
        }
    }

    fn model_tracker(&self) -> &dyn slint::ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn terminal_block(c_text: &str) -> i32 {
    // 15 个方块象限字符均为 U+2580..U+259F (UTF-8 固定 3 字节), 其余文本 O(1) 早退.
    if c_text.len() != 3 {
        return 0;
    }
    match c_text {
        "▀" => 3, "▄" => 12, "█" => 15, "▌" => 5, "▐" => 10,
        "▖" => 4, "▗" => 8, "▘" => 1, "▙" => 13, "▚" => 9,
        "▛" => 7, "▜" => 11, "▝" => 2, "▞" => 6, "▟" => 14,
        _ => 0,
    }
}

// 列表拖动: 把 c_from 项移到行间位置 c_to (0..=len); 位置不变时返回 false.
fn move_item<T>(c_items: &mut Vec<T>, c_from: usize, c_to: usize) -> bool {
    if c_from >= c_items.len() || c_to > c_items.len() || c_to == c_from || c_to == c_from + 1 {
        return false;
    }
    let z_item = c_items.remove(c_from);
    c_items.insert(if c_to > c_from { c_to - 1 } else { c_to }, z_item);
    true
}

// 连接管理拖动: 分组行只在分组之间排序; 连接行放到插入位置上方那一行所在的分组 (上方是分组行则放在该组最前).
fn connection_drop(c_ui: &AppWindow, c_from: usize, c_to: usize) -> Option<(&'static str, Value)> {
    let z_rows = c_ui.get_connection_tree().iter().collect::<Vec<_>>();
    let z_source = z_rows.get(c_from)?;
    if z_source.folder {
        let mut l_groups = z_rows.iter().filter(|c| c.folder).map(|c| c.group.to_string()).collect::<Vec<_>>();
        let l_from = z_rows[..c_from].iter().filter(|c| c.folder).count();
        let l_to = z_rows[..c_to.min(z_rows.len())].iter().filter(|c| c.folder).count();
        return move_item(&mut l_groups, l_from, l_to).then(|| ("reorder_connection_groups", json!({"groups":l_groups})));
    }
    if c_to == 0 || c_to == c_from || c_to == c_from + 1 || c_to > z_rows.len() {
        return None;
    }
    let z_above = &z_rows[c_to - 1];
    let z_connections = c_ui.get_connections().iter().collect::<Vec<_>>();
    let mut z_order = z_connections.iter().map(|c| c.id.to_string()).filter(|c| *c != z_source.id.as_str()).collect::<Vec<_>>();
    let z_at = if z_above.folder {
        z_connections.iter().filter(|c| c.id != z_source.id).position(|c| c.group == z_above.group).unwrap_or(z_order.len())
    } else {
        z_order.iter().position(|c| *c == z_above.id.as_str()).map_or(z_order.len(), |c| c + 1)
    };
    z_order.insert(z_at, z_source.id.to_string());
    Some(("move_connection", json!({"connection_id":z_source.id.as_str(),"group":z_above.group.as_str(),"order":z_order})))
}

fn apply_visible_commands(c_ui: &AppWindow) {
    let z_group = c_ui.get_selected_command_group();
    c_ui.set_visible_commands(update_rows(c_ui.get_visible_commands(),
        c_ui.get_quick_commands().iter().filter(|c| c.group == z_group).collect(),
    ));
}

fn file_row(c_item: &Value, c_path: String) -> FileRow {
    let z_dir = boolean(c_item, "is_dir");
    let z_name = string(c_item, "name");
    let z_raw_kind = string(c_item, "kind");
    let z_kind = match z_raw_kind {
        "directory" => t("文件夹", "Folder"),
        "symlink" => t("链接", "Link"),
        _ => t("文件", "File"),
    };
    let z_size = if z_dir {
        "—".into()
    } else {
        format_bytes(number(c_item, "size"))
    };
    FileRow {
        path: c_path.into(),
        label: format!("{z_kind} {z_name} {z_size}").into(),
        directory: z_dir,
        selected: false,
        name: z_name.into(),
        icon: if z_dir { 0 } else if z_raw_kind == "symlink" { 8 } else {
            match z_name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
                "txt" | "md" | "log" | "csv" | "rst" => 3,
                "rs" | "py" | "js" | "ts" | "html" | "css" | "c" | "cpp" | "go" | "java" | "sh" | "bash" | "zsh" => 4,
                "json" | "toml" | "yaml" | "yml" | "ini" | "conf" | "config" | "xml" | "env" => 5,
                "zip" | "gz" | "xz" | "bz2" | "tar" | "tgz" | "7z" | "rar" | "zst" => 6,
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "bmp" => 7,
                _ => 2,
            }
        },
        size_text: z_size.into(),
        // Slint 的 int 只有32位, 原始长度用十进制文本传递, 大于2GB的文件也不截断.
        size_bytes: c_item.get("size").and_then(Value::as_u64).map(|c| c.to_string()).unwrap_or_default().into(),
        kind_text: z_kind.into(),
        modified_text: c_item.get("modified_text").and_then(Value::as_str)
            .and_then(|c| c.get(..16)).map(str::to_owned)
            .unwrap_or_else(|| format_file_time(c_item.get("modified_time").and_then(Value::as_u64))).into(),
        permissions: c_item
            .get("permissions")
            .and_then(Value::as_str)
            .unwrap_or("—")
            .into(),
        mode: c_item
            .get("mode")
            .and_then(Value::as_u64)
            .map(|c| (c & 0o777) as i32)
            .unwrap_or_default(),
        owner: c_item
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or("—")
            .into(),
    }
}

fn utc_datetime(c_seconds: u64) -> (i32, u32, u32, u32, u32, u32) {
    // UTC公历换算, 不引入日期库; 纪元平移到3月, 使闰日落在每年的末尾.
    let z_seconds = c_seconds.min(253_402_300_799);
    let z_days = (z_seconds / 86_400) as i64 + 719_468;
    let z_era = z_days.div_euclid(146_097);
    let z_day_of_era = z_days.rem_euclid(146_097);
    let z_year_of_era = (z_day_of_era - z_day_of_era / 1_460 + z_day_of_era / 36_524
        - z_day_of_era / 146_096)
        / 365;
    let mut z_year = z_year_of_era + z_era * 400;
    let z_day_of_year =
        z_day_of_era - (365 * z_year_of_era + z_year_of_era / 4 - z_year_of_era / 100);
    let z_month_index = (5 * z_day_of_year + 2) / 153;
    let z_day = z_day_of_year - (153 * z_month_index + 2) / 5 + 1;
    let z_month = z_month_index + if z_month_index < 10 { 3 } else { -9 };
    z_year += i64::from(z_month <= 2);
    (
        z_year as i32,
        z_month as u32,
        z_day as u32,
        (z_seconds % 86_400 / 3_600) as u32,
        (z_seconds % 3_600 / 60) as u32,
        (z_seconds % 60) as u32,
    )
}

fn format_file_time(c_seconds: Option<u64>) -> String {
    let Some(z_seconds) = c_seconds.filter(|c| *c <= 253_402_300_799) else {
        return "—".into();
    };
    let (z_year, z_month, z_day, z_hour, z_minute, _) = utc_datetime(z_seconds);
    format!("{z_year:04}-{z_month:02}-{z_day:02} {z_hour:02}:{z_minute:02}")
}

// 将 Unix 秒换算为本机本地时间 (年, 月, 日, 时, 分, 秒); 系统调用失败或超界时回退 UTC.
fn local_datetime(c_seconds: u64) -> (i32, u32, u32, u32, u32, u32) {
    let z_seconds = c_seconds.min(253_402_300_799);
    #[cfg(all(unix, target_pointer_width = "64"))]
    {
        use std::ffi::{c_char, c_int, c_long};
        #[repr(C)]
        struct Tm {
            tm_sec: c_int,
            tm_min: c_int,
            tm_hour: c_int,
            tm_mday: c_int,
            tm_mon: c_int,
            tm_year: c_int,
            tm_wday: c_int,
            tm_yday: c_int,
            tm_isdst: c_int,
            tm_gmtoff: c_long,
            tm_zone: *const c_char,
        }
        unsafe extern "C" {
            fn localtime_r(c_time: *const c_long, c_out: *mut Tm) -> *mut Tm;
        }
        if let Ok(l_time) = c_long::try_from(z_seconds) {
            let mut l_tm = Tm {
                tm_sec: 0, tm_min: 0, tm_hour: 0, tm_mday: 0, tm_mon: 0, tm_year: 0,
                tm_wday: 0, tm_yday: 0, tm_isdst: 0, tm_gmtoff: 0, tm_zone: std::ptr::null(),
            };
            if !unsafe { localtime_r(&raw const l_time, &raw mut l_tm) }.is_null() {
                return (
                    l_tm.tm_year + 1900,
                    (l_tm.tm_mon + 1) as u32,
                    l_tm.tm_mday as u32,
                    l_tm.tm_hour as u32,
                    l_tm.tm_min as u32,
                    l_tm.tm_sec.clamp(0, 59) as u32,
                );
            }
        }
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct SystemTime {
            year: u16,
            month: u16,
            day_of_week: u16,
            day: u16,
            hour: u16,
            minute: u16,
            second: u16,
            milliseconds: u16,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn SystemTimeToTzSpecificLocalTime(
                c_tz: *const std::ffi::c_void,
                c_utc: *const SystemTime,
                c_local: *mut SystemTime,
            ) -> i32;
        }
        let (l_year, l_month, l_day, l_hour, l_minute, l_second) = utc_datetime(z_seconds);
        if let Ok(l_year) = u16::try_from(l_year) {
            let l_utc = SystemTime {
                year: l_year, month: l_month as u16, day_of_week: 0, day: l_day as u16,
                hour: l_hour as u16, minute: l_minute as u16, second: l_second as u16, milliseconds: 0,
            };
            let mut l_local = SystemTime {
                year: 0, month: 0, day_of_week: 0, day: 0, hour: 0, minute: 0, second: 0, milliseconds: 0,
            };
            if unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &raw const l_utc, &raw mut l_local) } != 0 {
                return (
                    i32::from(l_local.year),
                    u32::from(l_local.month),
                    u32::from(l_local.day),
                    u32::from(l_local.hour),
                    u32::from(l_local.minute),
                    u32::from(l_local.second),
                );
            }
        }
    }
    utc_datetime(z_seconds)
}

fn local_today() -> (i32, u32, u32) {
    let z_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |c| c.as_secs());
    let (z_year, z_month, z_day, _, _, _) = local_datetime(z_seconds);
    (z_year, z_month, z_day)
}

// 已结束任务列表时间: 当天显示 HH:MM, 跨日显示 MM-DD HH:MM.
fn format_task_time(c_ms: u64, c_today: (i32, u32, u32)) -> String {
    if c_ms == 0 {
        return String::new();
    }
    let (z_year, z_month, z_day, z_hour, z_minute, _) = local_datetime(c_ms / 1000);
    if (z_year, z_month, z_day) == c_today {
        format!("{z_hour:02}:{z_minute:02}")
    } else {
        format!("{z_month:02}-{z_day:02} {z_hour:02}:{z_minute:02}")
    }
}

// 任务详情中的完整本地时间 (精确到秒).
fn format_local_timestamp(c_ms: u64) -> String {
    let (z_year, z_month, z_day, z_hour, z_minute, z_second) = local_datetime(c_ms / 1000);
    format!("{z_year:04}-{z_month:02}-{z_day:02} {z_hour:02}:{z_minute:02}:{z_second:02}")
}

// 标签状态: 0 未连接, 1 连接中, 2 已连接, 3 仅文件 (终端未打开), 4 失败; 状态点与各处提示共用.
fn session_state(c_session: &Value) -> i32 {
    let z_status = string(c_session, "status");
    match z_status {
        "connected" if boolean(c_session, "shell") => 2,
        "connected" => 3,
        "empty" | "disconnected" => 0,
        "authentication_failed" => 4,
        _ if z_status.starts_with("error") => 4,
        _ => 1,
    }
}

// 编辑连接的代理下拉: 直连 + 当前代理列表, 位置与 ID 一一对应. 代理列表在编辑期间变化时按 ID 重新定位;
// 所选代理已不存在 (如从别的电脑导入) 时保留一项提示, 不默认改成直连.
fn refresh_edit_proxy_choices(c_ui: &AppWindow) {
    let z_selected = c_ui.get_edit_proxy_id();
    let mut z_ids = vec![SharedString::default()];
    let mut z_names = vec![SharedString::from(t("直连", "Direct"))];
    for l_proxy in c_ui.get_proxies().iter() {
        z_ids.push(l_proxy.id);
        z_names.push(l_proxy.name);
    }
    if !z_selected.is_empty() && !z_ids.contains(&z_selected) {
        z_ids.push(z_selected.clone());
        z_names.push(t("原代理已不存在, 请重新选择", "Proxy deleted; select another").into());
    }
    let z_index = z_ids.iter().position(|c| *c == z_selected).unwrap_or(0) as i32;
    c_ui.set_edit_proxy_ids(update_rows(c_ui.get_edit_proxy_ids(), z_ids));
    c_ui.set_edit_proxy_choices(update_rows(c_ui.get_edit_proxy_choices(), z_names));
    c_ui.set_edit_proxy_index(z_index);
}

// 服务器显示名: 按设置决定是否在名称前加 [分组].
fn server_label(c_item: &Value) -> String {
    if !SHOW_GROUP.get() {
        return string(c_item, "name").to_owned();
    }
    let z_group = string(c_item, "group");
    format!("[{}] {}", i18n::display_group(z_group), string(c_item, "name"))
}

// 返回重连提示文字与是否处于退避等待期 (等待期间界面改用静态圆点, 避免软件渲染 60 FPS 空转).
fn format_reconnect_status(c_session: &Value) -> (String, bool) {
    let z_attempt = c_session
        .get("reconnect_attempt")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1);
    let z_max = c_session
        .get("reconnect_max")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .max(z_attempt);
    let z_wait_secs = c_session
        .get("reconnect_next_ms")
        .and_then(Value::as_u64)
        .and_then(|c_next| {
            let l_now = unix_now_ms();
            c_next.checked_sub(l_now).filter(|c| *c > 0).map(|c| c.div_ceil(1000))
        });
    if let Some(l_secs) = z_wait_secs {
        let l_text = if is_en() {
            format!("Connection lost; auto-reconnecting ({z_attempt}/{z_max}) in {l_secs}s…")
        } else {
            format!("连接已断开, {l_secs} 秒后自动重连 ({z_attempt}/{z_max})…")
        };
        (l_text, true)
    } else if is_en() {
        (format!("Connection lost; auto-reconnecting ({z_attempt}/{z_max})…"), false)
    } else {
        (format!("连接已断开, 正在自动重连 ({z_attempt}/{z_max})…"), false)
    }
}

fn status_label(c_status: &str) -> &str {
    match c_status {
        "connected" => t("已连接", "Connected"),
        "empty" => t("快速连接", "Quick Connect"),
        "connecting" => t("连接中", "Connecting"),
        "reconnecting" => t("重连中", "Reconnecting"),
        "host_key_confirmation" => t("确认指纹", "Verify Key"),
        "auth_required" => t("等待认证", "Auth Required"),
        "authenticating" => t("认证中", "Authenticating"),
        "authentication_failed" => t("认证失败", "Auth Failed"),
        "disconnected" => t("已断开", "Disconnected"),
        "queued" => t("排队中", "Queued"),
        "preparing" => t("准备中", "Preparing"),
        "running" => t("进行中", "Running"),
        "retrying" => t("等待恢复", "Retrying"),
        "cancelling" => t("正在取消", "Cancelling"),
        "completed" => t("已完成", "Completed"),
        "cancelled" => t("已取消", "Cancelled"),
        "failed" => t("失败", "Failed"),
        // 具体原因由状态栏左侧消息和终端区提示显示, 标签与会话状态只给简短状态.
        _ if c_status.starts_with("error: 连接已断开:") => t("已断开", "Disconnected"),
        _ if c_status.starts_with("error") => t("连接失败", "Failed"),
        _ => c_status,
    }
}

// 会话失败原因: error: 前缀为具体错误, authentication_failed 为服务器拒绝了凭据; 其他状态为空.
fn session_error(c_status: &str) -> String {
    match c_status {
        "authentication_failed" => t("服务器拒绝了密码或私钥, 请检查凭据", "Server rejected password or key; check credentials").into(),
        _ => {
            let l_msg = c_status.strip_prefix("error: ").unwrap_or_default();
            let l_raw = l_msg.strip_prefix("连接已断开: ").unwrap_or(l_msg);
            if l_raw.is_empty() { String::new() } else { friendly_error(l_raw) }
        }
    }
}

// 统一刷新侧栏监控视图: 始终按实时 MonitorPhase 同步固定标题行状态文本, 并按 (会话, 连接代次, 监控版本, 展开态) 与 processes_rev 跳过无变化重算.
fn apply_monitor_view(
    c_ui: &AppWindow,
    c_session_id: &str,
    c_snap: &MonitorSnapshot,
    c_force: bool,
) {
    let z_monitor = c_snap.data.as_deref();
    let (z_text, z_is_error, z_tooltip) = monitor_status(c_snap.phase, z_monitor);
    if c_ui.get_monitor_text().as_str() != z_text {
        c_ui.set_monitor_text(z_text.into());
    }
    if c_ui.get_monitor_error() != z_is_error {
        c_ui.set_monitor_error(z_is_error);
    }
    if c_ui.get_monitor_tooltip().as_str() != z_tooltip {
        c_ui.set_monitor_tooltip(z_tooltip.into());
    }
    let z_expanded = c_ui.get_monitor_expanded();
    let z_has_data = z_monitor.is_some();
    let z_skip_all = !c_force
        && MONITOR_RENDER_CACHE.with_borrow(|c| {
            c.session_id == c_session_id
                && c.session_link == c_snap.link
                && c.monitor_rev == c_snap.rev
                && c.has_data == z_has_data
                && c.expanded == z_expanded
        });
    if z_skip_all {
        return;
    }
    apply_monitor_usage(c_ui, z_monitor);
    let mut z_next_proc_key = None;
    if z_expanded {
        apply_monitor_history(c_ui, z_monitor);
        let z_proc_key = (
            c_session_id.to_owned(),
            c_snap.link,
            z_monitor.map_or(0, |c| c.processes_rev),
            z_has_data,
            c_ui.get_process_sort(),
        );
        let z_need_procs = c_force
            || MONITOR_RENDER_CACHE.with_borrow(|c| c.proc_key.as_ref() != Some(&z_proc_key));
        if z_need_procs {
            apply_monitor_processes(c_ui, z_monitor);
        }
        z_next_proc_key = Some(z_proc_key);
    }
    MONITOR_RENDER_CACHE.with_borrow_mut(|c| {
        c.session_id.clear();
        c.session_id.push_str(c_session_id);
        c.session_link = c_snap.link;
        c.monitor_rev = c_snap.rev;
        c.has_data = z_has_data;
        c.expanded = z_expanded;
        if let Some(l_key) = z_next_proc_key {
            c.proc_key = Some(l_key);
        } else if c_force {
            c.proc_key = None;
        }
    });
}

fn apply_monitor_usage(c_ui: &AppWindow, c_monitor: Option<&MonitorData>) {
    let z_total = c_monitor.map_or(0.0, |c| c.memory_total_bytes as f64);
    let z_used = c_monitor.map_or(0.0, |c| c.memory_used_bytes as f64);
    let z_swap_total = c_monitor.map_or(0.0, |c| c.swap_total_bytes as f64);
    let z_swap_used = c_monitor.map_or(0.0, |c| c.swap_used_bytes as f64);
    let z_cache = c_monitor.map_or(0.0, |c| c.memory_cache_bytes as f64);
    let z_cpu = c_monitor.map_or(0.0, |c| c.cpu_percent).clamp(0.0, 100.0);
    c_ui.set_cpu_ratio((z_cpu / 100.0) as f32);
    c_ui.set_memory_ratio((z_used / z_total.max(1.0)).clamp(0.0, 1.0) as f32);
    c_ui.set_swap_ratio((z_swap_used / z_swap_total.max(1.0)).clamp(0.0, 1.0) as f32);
    c_ui.set_cache_ratio((z_cache / z_total.max(1.0)).clamp(0.0, 1.0) as f32);
    // 侧栏收起时折叠条仅展示 4 个 ratio, 跳过文本格式化与属性写入; 展开瞬间由 on_monitor_toggled 补刷.
    if !c_ui.get_monitor_expanded() {
        return;
    }
    c_ui.set_cpu_usage(
        if z_total > 0.0 {
            format!("{z_cpu:.1}%")
        } else {
            "—".into()
        }
        .into(),
    );
    c_ui.set_memory_usage(
        if z_total > 0.0 {
            format!(
                "{:.0}% · {} / {}",
                z_used / z_total * 100.0,
                format_bytes(z_used),
                format_bytes(z_total)
            )
        } else {
            "—".into()
        }
        .into(),
    );
    c_ui.set_swap_usage(
        if z_total == 0.0 {
            "—".into()
        } else if z_swap_total == 0.0 {
            t("未启用", "Disabled").into()
        } else {
            format!(
                "{:.0}% · {} / {}",
                z_swap_used / z_swap_total * 100.0,
                format_bytes(z_swap_used),
                format_bytes(z_swap_total)
            )
        }
        .into(),
    );
    c_ui.set_cache_usage(
        if z_total > 0.0 {
            format!(
                "{:.0}% · {} / {}",
                z_cache / z_total * 100.0,
                format_bytes(z_cache),
                format_bytes(z_total)
            )
        } else {
            "—".into()
        }
        .into(),
    );
}

// 由后端单层滑窗与停滞衰减主导速率展示, 界面仅过滤非法/非正值, 避免二次 EMA 叠加 5-7 秒滞后与停滞拖尾.
fn sanitize_transfer_speed(c_raw: f64) -> f64 {
    if c_raw.is_finite() && c_raw > 0.0 { c_raw } else { 0.0 }
}

// 传输进行中/重试中在最终提交完成前上限显示 99%, 避免末块 flush/close/rename 或 99.6% 四舍五入提前显 100% 假卡死.
fn transfer_display_percent(c_status: &str, c_ratio: f64) -> f64 {
    if c_ratio < 0.0 {
        0.0
    } else if matches!(c_status, "running" | "retrying") {
        (c_ratio * 100.0).floor().min(99.0)
    } else {
        (c_ratio * 100.0).round().min(100.0)
    }
}

// 已完成传输的附加提示: 目录任务的 stderr 为跳过/部分失败说明, 单文件任务为临时文件清理失败等警告, 避免单文件误显"有跳过项".
fn completed_transfer_note(c_directory: bool, c_has_stderr: bool) -> &'static str {
    if !c_has_stderr {
        ""
    } else if c_directory {
        t(" · 有跳过项", " · skipped")
    } else {
        t(" · 存在警告", " · warning")
    }
}

// 顶栏传输按钮与传输面板: 按钮显示进行中的上传/下载数、合计进度和失败标记; 面板列出未清除的传输任务.
// 用户新发起的传输自动打开面板, AI (MCP) 发起的只在列表和按钮上显示, 不打断用户.
fn apply_transfer_summary(
    c_ui: &AppWindow,
    c_tasks: TaskListSlice<'_>,
    c_task_rows: &[TaskRow],
    c_connections: &HashMap<&str, &Value>,
) {
    // 每个方向依次累计任务数、已传字节、已知总量和正在传输的速度.
    let mut z_totals = [(0, 0.0, 0.0, None); 2];
    let mut z_rows = Vec::new();
    let z_new_user = TRANSFER_SEEN.with_borrow_mut(|c_seen| {
        TRANSFER_CLEARED.with_borrow_mut(|c_cleared| {
            let mut l_new = false;
            let mut l_transfer_count = 0usize;
            for (l_idx, l_row) in c_task_rows.iter().enumerate() {
                if l_row.kind == 0 {
                    continue;
                }
                let Some(l_task) = c_tasks.get(l_idx) else { continue; };
                let i = usize::from(l_row.kind == 2);
                l_transfer_count += 1;
                let l_id = string(l_task, "task_id");
                let l_was_seen = c_seen.contains(l_id);
                if !l_was_seen {
                    c_seen.insert(l_id.to_owned());
                }
                let l_status = string(l_task, "status");
                if task_active(l_status) {
                    l_new |= string(l_task, "source") != "mcp" && !l_was_seen;
                    let (l_count, l_bytes, l_total, l_speed) = &mut z_totals[i];
                    *l_count += 1;
                    let l_size = number(l_task, "total");
                    if l_size > 0.0 {
                        // 单任务字节数不超过其声明总大小, 避免目标文件增长时把并行的其余任务总进度提前拉满.
                        *l_bytes += number(l_task, "bytes").min(l_size);
                        *l_total += l_size;
                    }
                    if l_status == "running" {
                        *l_speed.get_or_insert(0.0) += sanitize_transfer_speed(number(l_task, "speed_bytes_per_sec"));
                    }
                }
                if !c_cleared.contains(l_id) {
                    let mut l_copy = l_row.clone();
                    // 传输面板只显示纯连接名称, 避免分组前缀挤掉主机名.
                    if let Some(l_connection) = c_connections.get(string(l_task, "connection_id")) {
                        let l_name = string(l_connection, "name");
                        if l_copy.server.as_str() != l_name {
                            l_copy.server = l_name.into();
                        }
                    }
                    z_rows.push(l_copy);
                }
            }
            if c_seen.len() > l_transfer_count + 64 || c_cleared.len() > l_transfer_count + 64 {
                let mut l_live = HashSet::with_capacity(l_transfer_count);
                for l_idx in 0..c_tasks.len() {
                    if let Some(l_task) = c_tasks.get(l_idx)
                        && matches!(string(l_task, "kind"), "upload" | "download")
                    {
                        l_live.insert(string(l_task, "task_id"));
                    }
                }
                c_seen.retain(|l| l_live.contains(l.as_str()));
                c_cleared.retain(|l| l_live.contains(l.as_str()));
            }
            l_new
        })
    });
    c_ui.set_transfer_failed(z_rows.iter().any(|c| c.state == 2));
    c_ui.set_transfers(update_rows(c_ui.get_transfers(), z_rows));
    let [(z_up_count, z_up_bytes, z_up_total, z_up_speed), (z_down_count, z_down_bytes, z_down_total, z_down_speed)] = z_totals;
    let z_progress = |c_bytes: f64, c_total: f64| {
        if c_total > 0.0 { (c_bytes / c_total).clamp(0.0, 1.0) as f32 } else { -1.0 }
    };
    let z_speed = |c_speed: Option<f64>| c_speed.map(|c| format!("{}/s", format_bytes(c)).into()).unwrap_or_default();
    c_ui.set_transfer_uploads(z_up_count);
    c_ui.set_transfer_downloads(z_down_count);
    c_ui.set_transfer_up_progress(z_progress(z_up_bytes, z_up_total));
    c_ui.set_transfer_down_progress(z_progress(z_down_bytes, z_down_total));
    c_ui.set_transfer_up_speed(z_speed(z_up_speed));
    c_ui.set_transfer_down_speed(z_speed(z_down_speed));
    if z_new_user && !c_ui.get_modal_open() {
        c_ui.set_transfers_open(true);
    }
}

fn task_active(c_status: &str) -> bool {
    matches!(c_status, "queued" | "preparing" | "running" | "retrying" | "cancelling")
}

// Windows 优先通过 Known Folder API 查询真实桌面路径 (兼容重定向到 D:\Desktop 或企业版 OneDrive); 失败时回退环境变量探测.
#[cfg(windows)]
fn windows_desktop_dir() -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    // FOLDERID_Desktop: {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}.
    const FOLDERID_DESKTOP: Guid = Guid {
        data1: 0xB4BF_CC3A,
        data2: 0xDB2C,
        data3: 0x424C,
        data4: [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41],
    };
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(
            c_rfid: *const Guid,
            c_flags: u32,
            c_token: *mut std::ffi::c_void,
            c_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(c_pv: *mut std::ffi::c_void);
    }
    let mut z_ptr: *mut u16 = std::ptr::null_mut();
    let z_hr = unsafe { SHGetKnownFolderPath(&FOLDERID_DESKTOP, 0, std::ptr::null_mut(), &mut z_ptr) };
    if z_ptr.is_null() {
        return None;
    }
    let z_result = if z_hr >= 0 {
        let mut z_len = 0usize;
        unsafe {
            while *z_ptr.add(z_len) != 0 {
                z_len += 1;
            }
            let l_path = std::path::PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(z_ptr, z_len)));
            l_path.is_dir().then_some(l_path)
        }
    } else {
        None
    };
    unsafe { CoTaskMemFree(z_ptr.cast()) };
    z_result
}

// 默认下载目录: 用户目录下的桌面, 没有桌面时用用户目录. Windows 优先调用 Known Folder API, 失败后按 OneDrive/用户目录回退;
// 中文系统的"桌面"只是显示名, 磁盘上的文件夹仍叫 Desktop.
fn desktop_dir() -> String {
    #[cfg(windows)]
    if let Some(l_dir) = windows_desktop_dir() {
        return l_dir.to_string_lossy().into_owned();
    }
    let z_env = |c_key: &str| std::env::var_os(c_key).filter(|c| !c.is_empty()).map(std::path::PathBuf::from);
    let z_home = z_env(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
    let z_candidates = if cfg!(windows) { [z_env("OneDrive").map(|c| c.join("Desktop")), Some(z_home.join("Desktop"))] } else { [Some(z_home.join("Desktop")), None] };
    z_candidates.into_iter().flatten().find(|c| c.is_dir()).unwrap_or(z_home).to_string_lossy().into_owned()
}

// 剩余时间: 1 分钟内按秒, 1 小时内按分秒, 更长按时分.
fn format_eta(c_seconds: f64) -> String {
    let z_seconds = c_seconds.ceil().min(359_999.0) as u64;
    if is_en() {
        match z_seconds {
            0..60 => format!("{z_seconds}s"),
            60..3600 => format!("{}m {}s", z_seconds / 60, z_seconds % 60),
            _ => format!("{}h {}m", z_seconds / 3600, z_seconds % 3600 / 60),
        }
    } else {
        match z_seconds {
            0..60 => format!("{z_seconds}秒"),
            60..3600 => format!("{}分{}秒", z_seconds / 60, z_seconds % 60),
            _ => format!("{}小时{}分", z_seconds / 3600, z_seconds % 3600 / 60),
        }
    }
}

// 在系统文件管理器中显示本机路径: c_select 为 true 时选中该文件 (已不存在则打开所在目录), 否则打开该目录.
fn reveal_local(c_ui: &AppWindow, c_path: &str, c_select: bool) {
    let z_path = std::path::Path::new(c_path);
    if c_path.is_empty() || !z_path.is_absolute() {
        return notify(c_ui, NOTE_WARN, t("没有可打开的本机路径", "No local path available"));
    }
    let z_select = c_select && z_path.exists();
    let z_target = if c_select && !z_select { z_path.parent().unwrap_or(z_path) } else { z_path };
    if !z_target.exists() {
        return notify(
            c_ui,
            NOTE_WARN,
            if is_en() {
                format!("Local path not found: {}", z_target.display())
            } else {
                format!("本机路径已不存在: {}", z_target.display())
            },
        );
    }
    #[cfg(target_os = "macos")]
    let z_result = {
        let mut l_command = std::process::Command::new("open");
        if z_select { l_command.arg("-R"); }
        l_command.arg(z_target).spawn()
    };
    #[cfg(windows)]
    let z_result = {
        // explorer 无法直接处理 \\?\ 前缀与正斜杠, 先剥离 verbatim 前缀并规范为反斜杠;
        // 盘符根目录 (如 C:\) 不能使用 /select,"C:\" (末尾反斜杠会转义闭合引号且盘符无法在上级目录选中), 直接打开该目录.
        use std::os::windows::process::CommandExt;
        let l_norm = normalize_windows_explorer_path(z_target);
        let mut l_command = std::process::Command::new("explorer");
        if z_select && !l_norm.ends_with('\\') && !l_norm.contains('"') {
            l_command.raw_arg(format!("/select,\"{l_norm}\""));
        } else {
            l_command.arg(&l_norm);
        }
        l_command.spawn()
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let z_result = std::process::Command::new("xdg-open").arg(if z_select { z_target.parent().unwrap_or(z_target) } else { z_target }).spawn();
    match z_result {
        #[cfg(unix)]
        Ok(mut l_child) => {
            // Unix 丢弃 Child 不会自动 waitpid, 在短命后台线程回收退出状态, 避免长时运行累积僵尸进程.
            let _ = std::thread::Builder::new()
                .name("hipshell-reap".into())
                .spawn(move || {
                    let _ = l_child.wait();
                });
        }
        #[cfg(not(unix))]
        Ok(_) => {}
        Err(err) => {
            notify(
                c_ui,
                NOTE_ERROR,
                if is_en() {
                    format!("Failed to open file manager: {err}")
                } else {
                    format!("打开文件管理器失败: {err}")
                },
            );
        }
    }
}

fn strip_bracketed_paste_end(c_text: &str) -> String {
    let mut z_clean = c_text.to_owned();
    while z_clean.contains("\u{1b}[201~") {
        z_clean = z_clean.replace("\u{1b}[201~", "");
    }
    z_clean
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TerminalKeyAction {
    Pass,
    Send(String),
    Swallow,
}

fn legacy_ctrl_byte(c_char: char) -> Option<u8> {
    let l_ascii = c_char.to_ascii_uppercase() as u32;
    if (64..=95).contains(&l_ascii) {
        Some((l_ascii & 31) as u8)
    } else {
        match c_char {
            ' ' | '2' => Some(0x00),
            '3' => Some(0x1b),
            '4' => Some(0x1c),
            '5' => Some(0x1d),
            '6' => Some(0x1e),
            '7' | '/' => Some(0x1f),
            '8' => Some(0x7f),
            _ => None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_terminal_key_action(
    c_text: &SharedString,
    c_control: bool,
    c_alt: bool,
    c_shift: bool,
    c_meta: bool,
    c_application_cursor: bool,
    c_modified_keys: i32,
    c_is_macos: bool,
) -> TerminalKeyAction {
    // Slint 在 macOS 中把 Command 映射为 control, 真正的 Control 映射为 meta.
    let z_control = if c_is_macos { c_meta } else { c_control };
    let z_command = if c_is_macos { c_control } else { c_meta };
    if z_command {
        use slint::platform::Key;
        let z_key = |c_key: Key| *c_text == SharedString::from(c_key);
        if c_is_macos {
            // macOS 终端习惯: ⌘←/→ 行首行尾, ⌘⌫ 删除到行首, ⌘K 清屏; 其余 Command 组合留给系统/界面快捷键.
            if c_alt || z_control {
                return TerminalKeyAction::Pass;
            }
            if z_key(Key::LeftArrow) {
                return TerminalKeyAction::Send("\u{1}".to_owned());
            }
            if z_key(Key::RightArrow) {
                return TerminalKeyAction::Send("\u{5}".to_owned());
            }
            if z_key(Key::Backspace) {
                return TerminalKeyAction::Send("\u{15}".to_owned());
            }
            if c_text.eq_ignore_ascii_case("k") {
                return TerminalKeyAction::Send("\u{c}".to_owned());
            }
            return TerminalKeyAction::Pass;
        }
        // Windows / Linux 下 Win+<字符> 透传给 TextInput 会直接落字, 必须吞掉且不回底.
        return TerminalKeyAction::Swallow;
    }
    if let Some(l_data) = terminal_key_for_platform(
        c_text,
        z_control,
        c_alt,
        c_shift,
        c_application_cursor,
        c_modified_keys,
        c_is_macos,
    ) {
        return TerminalKeyAction::Send(l_data);
    }
    // 拦截未映射的 Ctrl 组合 (如 macOS ⌃- / ⌃= / ⌃0..9 / ⌃; / ⌃⇧V 或 Windows 未映射 Ctrl+符号), 避免透传给 TextInput 漏发明文;
    // Windows / Linux AltGr (Ctrl+Alt+非字母数字且非空格) 例外放行以支持欧洲键盘输入 @ { € 等符号, Ctrl+Alt+Space 仍按快捷键编码.
    if z_control {
        let mut z_chars = c_text.chars();
        let z_altgr_char = !c_is_macos
            && c_alt
            && z_chars
                .next()
                .filter(|_| z_chars.next().is_none())
                .is_some_and(|c| {
                    !c.is_control()
                        && !('\u{e000}'..='\u{f8ff}').contains(&c)
                        && !c.is_ascii_alphanumeric()
                        && c != ' '
                });
        if !z_altgr_char {
            return TerminalKeyAction::Swallow;
        }
    }
    TerminalKeyAction::Pass
}

fn terminal_key_for_platform(
    c_text: &SharedString,
    c_control: bool,
    c_alt: bool,
    c_shift: bool,
    c_application_cursor: bool,
    c_modified_keys: i32,
    c_is_macos: bool,
) -> Option<String> {
    use slint::platform::Key;
    let mut z_chars = c_text.chars();
    let z_char = z_chars.next().filter(|_| z_chars.next().is_none())?;
    let z_key = |c_key: Key| z_char == char::from(c_key);
    let z_modifier = 1 + i32::from(c_shift) + i32::from(c_alt) * 2 + i32::from(c_control) * 4;
    // 第 3 位为 Kitty 键盘协议 (Pi、Codex 等开启), 带修饰的按键统一编码为 CSI 码 u, 可区分 Shift+Enter 等组合.
    let z_kitty = c_modified_keys & 4 != 0;
    let z_kitty_code = |c_code: u32| Some(if z_modifier == 1 { format!("\u{1b}[{c_code}u") } else { format!("\u{1b}[{c_code};{z_modifier}u") });
    // xterm modifyOtherKeys (模式 1/2): 纯 Shift 可打印字符绝不发 CSI 27;2;...~, 由输入框发送真实大写/标点.
    let z_mok = if z_kitty { 0 } else { c_modified_keys & 3 };
    // macOS 习惯 Option+←/→ 按单词移动, 发送 readline 通用的 ESC b / ESC f.
    if c_is_macos && c_alt && !c_control && !c_shift && c_modified_keys == 0 {
        if z_key(Key::LeftArrow) {
            return Some("\u{1b}b".into());
        }
        if z_key(Key::RightArrow) {
            return Some("\u{1b}f".into());
        }
    }
    // Windows / Linux AltGr (Ctrl+Alt+非字母数字且非空格) 在传统、Kitty 与 modifyOtherKeys 下均按文字放行, 保障欧洲键盘输入 @ { € 等符号;
    // macOS Option 仅在传统模式下放行特殊字符, 开启 Kitty 或 modifyOtherKeys 后进入协议编码分支以支持 Option+<char> 快捷键.
    let z_printable = !z_char.is_control() && !('\u{e000}'..='\u{f8ff}').contains(&z_char);
    if z_printable && c_alt {
        if !c_is_macos && c_control && !z_char.is_ascii_alphanumeric() && z_char != ' ' {
            return None;
        }
        if c_is_macos && !c_control && !z_kitty && z_mok == 0 {
            return None;
        }
    }
    for (z_arrow, z_code) in [
        (Key::UpArrow, "A"),
        (Key::DownArrow, "B"),
        (Key::RightArrow, "C"),
        (Key::LeftArrow, "D"),
        (Key::Home, "H"),
        (Key::End, "F"),
    ] {
        if z_key(z_arrow) {
            if z_modifier == 1 && c_application_cursor {
                return Some(format!("\u{1b}O{z_code}"));
            }
            return Some(if z_modifier == 1 {
                format!("\u{1b}[{z_code}")
            } else {
                format!("\u{1b}[1;{z_modifier}{z_code}")
            });
        }
    }
    for (z_key_value, z_code) in [
        (Key::Insert, 2),
        (Key::Delete, 3),
        (Key::PageUp, 5),
        (Key::PageDown, 6),
    ] {
        if z_key(z_key_value) {
            return Some(if z_modifier == 1 {
                format!("\u{1b}[{z_code}~")
            } else {
                format!("\u{1b}[{z_code};{z_modifier}~")
            });
        }
    }
    for (z_key_value, z_code) in [
        (Key::F1, 11),
        (Key::F2, 12),
        (Key::F3, 13),
        (Key::F4, 14),
        (Key::F5, 15),
        (Key::F6, 17),
        (Key::F7, 18),
        (Key::F8, 19),
        (Key::F9, 20),
        (Key::F10, 21),
        (Key::F11, 23),
        (Key::F12, 24),
    ] {
        if z_key(z_key_value) {
            // F1-F4 为 SS3 P-S, 带修饰时按 xterm 写作 CSI 1;修饰 P-S.
            let z_letter = char::from(b'P' + (z_code - 11) as u8);
            return Some(if z_code <= 14 && z_modifier == 1 {
                format!("\u{1b}O{z_letter}")
            } else if z_code <= 14 {
                format!("\u{1b}[1;{z_modifier}{z_letter}")
            } else if z_modifier == 1 {
                format!("\u{1b}[{z_code}~")
            } else {
                format!("\u{1b}[{z_code};{z_modifier}~")
            });
        }
    }
    if z_key(Key::Backspace) {
        if z_kitty && z_modifier > 1 {
            return z_kitty_code(127);
        }
        return Some(if z_mok > 0 && z_modifier > 1 {
            format!("\u{1b}[27;{z_modifier};127~")
        } else if c_alt && c_control {
            "\u{1b}\u{8}".into()
        } else if c_alt {
            "\u{1b}\u{7f}".into()
        } else if c_control {
            "\u{8}".into()
        } else { "\u{7f}".into() });
    }
    if z_key(Key::Escape) {
        return if z_kitty {
            z_kitty_code(27)
        } else if z_mok == 2 && z_modifier > 1 {
            Some(format!("\u{1b}[27;{z_modifier};27~"))
        } else {
            Some("\u{1b}".into())
        };
    }
    if z_key(Key::Tab) {
        if z_kitty && z_modifier > 1 {
            return z_kitty_code(9);
        }
        return Some(if z_mok > 0 && (c_control || c_alt) {
            format!("\u{1b}[27;{z_modifier};9~")
        } else if c_shift {
            "\u{1b}[Z".into()
        } else {
            "\t".into()
        });
    }
    if z_key(Key::Return) || matches!(z_char, '\r' | '\n') {
        if z_kitty && z_modifier > 1 {
            return z_kitty_code(13);
        }
        // modifyOtherKeys 1/2 下修饰回车统一发 CSI 27;mod;13~ (含 Shift+Enter / Ctrl+Enter);
        // 传统模式 Ctrl+Enter 发换行符 (同 Ctrl+J), 叠加 Alt 保留 ESC 前缀.
        return Some(if z_mok > 0 && z_modifier > 1 {
            format!("\u{1b}[27;{z_modifier};13~")
        } else if c_alt && c_control {
            "\u{1b}\n".into()
        } else if c_alt { "\u{1b}\r".into() } else if c_control { "\n".into() } else { "\r".into() });
    }
    if z_kitty && (c_control || c_alt) {
        // Kitty 协议用未按 Shift 的键值, Shift 已在修饰位中; 符号按美式键位还原 (如 Ctrl+Shift+/ 的 ? 还原为 /).
        let l_base = if c_shift {
            "~!@#$%^&*()_+{}|:\"<>?".find(z_char).map(|i| "`1234567890-=[]\\;',./".as_bytes()[i] as char).unwrap_or(z_char)
        } else { z_char };
        return z_kitty_code(l_base.to_ascii_lowercase() as u32);
    }
    if z_mok > 0 {
        if !c_control && !c_alt {
            // 纯 Shift 仅在模式 2 编码 Shift+Space, 其余字母与标点留给 TextInput 直接输出真实字符.
            if z_mok == 2 && c_shift && z_char == ' ' {
                return Some(format!("\u{1b}[27;{z_modifier};32~"));
            }
            return None;
        }
        if z_mok == 2 || c_alt {
            return Some(format!("\u{1b}[27;{z_modifier};{}~", z_char as u32));
        }
        // 模式 1 下普通 Ctrl+字母/传统控制符保留 C0 以兼容 tmux 与编辑器; 无 C0 映射的 Ctrl+符号/数字及 Ctrl+Shift+字母走 CSI 27.
        let l_legacy = legacy_ctrl_byte(z_char).is_some() && !(c_shift && z_char.is_ascii_alphabetic());
        if !l_legacy {
            return Some(format!("\u{1b}[27;{z_modifier};{}~", z_char as u32));
        }
    }
    if c_control {
        if c_shift && c_text.eq_ignore_ascii_case("v") {
            return None;
        }
        // xterm 对控制字符与数字、/ 的传统映射: 叠加 Alt 时补 ESC 前缀, 避免 Ctrl+Alt+字母 丢失 Alt.
        if let Some(l_code) = legacy_ctrl_byte(z_char) {
            let l_ch = char::from(l_code);
            return Some(if c_alt { format!("\u{1b}{l_ch}") } else { l_ch.to_string() });
        }
    }
    c_alt.then(|| format!("\u{1b}{z_char}"))
}

// 滚轮: 远端开启鼠标上报时发送滚轮事件 (tmux、vim mouse=a 等), 否则在全屏程序中按方向键滚动 (less、man 等).
fn terminal_wheel_payload(
    c_lines: i32,
    c_row: i32,
    c_col: i32,
    c_modifiers: i32,
    c_mouse_mode: i32,
    c_application_cursor: bool,
) -> TerminalInputMsg {
    let z_up = c_lines > 0;
    let z_count = c_lines.unsigned_abs().min(10) as usize;
    if c_mouse_mode != 0 {
        match terminal_mouse_payload(if z_up { 64 } else { 65 } | c_modifiers, c_row, c_col, false, c_mouse_mode) {
            TerminalInputMsg::Text(l_text) => TerminalInputMsg::Text(l_text.repeat(z_count)),
            TerminalInputMsg::RawBytes(l_bytes) => {
                let mut z_out = Vec::with_capacity(l_bytes.len() * z_count);
                for _ in 0..z_count {
                    z_out.extend_from_slice(&l_bytes);
                }
                TerminalInputMsg::RawBytes(z_out)
            }
            TerminalInputMsg::Close => TerminalInputMsg::Close,
        }
    } else {
        let z_event = format!("\u{1b}{}{}", if c_application_cursor { 'O' } else { '[' }, if z_up { 'A' } else { 'B' });
        TerminalInputMsg::Text(z_event.repeat(z_count))
    }
}

fn terminal_mouse_payload(c_code: i32, c_row: i32, c_col: i32, c_release: bool, c_mode: i32) -> TerminalInputMsg {
    if c_mode == 2 {
        return TerminalInputMsg::Text(format!(
            "\u{1b}[<{c_code};{};{}{}",
            c_col + 1,
            c_row + 1,
            if c_release { 'm' } else { 'M' }
        ));
    }
    // 传统格式用按钮 3 表示释放; X10/X11 模式按单字节坐标 (33..=255, 覆盖 1..=223 列/行) 直发 raw_bytes, 避免 UTF-8 编码截断 95 列.
    let z_code = if c_release { c_code | 3 } else { c_code };
    if c_mode == 3 {
        let z_coord = |c_value: i32| char::from_u32(33 + c_value.clamp(0, 2014) as u32).unwrap();
        return TerminalInputMsg::Text(format!(
            "\u{1b}[M{}{}{}",
            char::from(32 + z_code as u8),
            z_coord(c_col),
            z_coord(c_row)
        ));
    }
    TerminalInputMsg::RawBytes(vec![
        0x1b,
        b'[',
        b'M',
        32u8.saturating_add(z_code.clamp(0, 223) as u8),
        (33 + c_col.clamp(0, 222)) as u8,
        (33 + c_row.clamp(0, 222)) as u8,
    ])
}

fn apply_monitor_history(c_ui: &AppWindow, c_monitor: Option<&MonitorData>) {
    let z_interfaces = c_monitor.map_or(&[][..], |c| c.interfaces.as_slice());
    let z_selected = c_ui.get_network_interface_name();
    let z_index = z_interfaces
        .iter()
        .position(|c| c.name == z_selected.as_str());
    let mut z_names = Vec::with_capacity(z_interfaces.len() + 1);
    z_names.push(SharedString::from(t("全部网卡", "All Interfaces")));
    z_names.extend(z_interfaces.iter().map(|c| SharedString::from(c.name.as_str())));
    // 复用原模型逐行比较, 数据未变时不标脏, 避免软件渲染整窗重画.
    c_ui.set_network_interfaces(update_rows(c_ui.get_network_interfaces(), z_names));
    c_ui.set_network_interface_index(z_index.map(|c| c as i32 + 1).unwrap_or(0));
    // 仅当远端已返回非空网卡列表且原选网卡确不存在时才清空, 避免重连或首帧空列表抹掉用户记忆网卡.
    if !z_interfaces.is_empty() && z_index.is_none() && !z_selected.is_empty() {
        c_ui.set_network_interface_name("".into());
    }
    let z_sampled = c_monitor.is_some_and(|c| c.memory_total_bytes > 0);
    let (z_rx_rate, z_tx_rate, z_history) = match (c_monitor, z_index) {
        (Some(_), Some(i)) => {
            let l_iface = &z_interfaces[i];
            (l_iface.rx_bytes_per_sec, l_iface.tx_bytes_per_sec, Some(&l_iface.history))
        }
        (Some(l_mon), None) => (l_mon.rx_bytes_per_sec, l_mon.tx_bytes_per_sec, Some(&l_mon.history)),
        (None, _) => (0, 0, None),
    };
    c_ui.set_network_download_rate(
        if z_sampled {
            format!("{}/s", format_bytes(z_rx_rate as f64))
        } else {
            "—".into()
        }
        .into(),
    );
    c_ui.set_network_upload_rate(
        if z_sampled {
            format!("{}/s", format_bytes(z_tx_rate as f64))
        } else {
            "—".into()
        }
        .into(),
    );
    let (z_rx_line, z_rx_area, z_tx_line, z_tx_area) = if let Some(l_hist) = z_history
        && !l_hist.rx_bytes_per_sec.is_empty()
        && !l_hist.tx_bytes_per_sec.is_empty()
    {
        let l_len = l_hist.rx_bytes_per_sec.len().min(l_hist.tx_bytes_per_sec.len()).min(120);
        let l_rx_start = l_hist.rx_bytes_per_sec.len() - l_len;
        let l_tx_start = l_hist.tx_bytes_per_sec.len() - l_len;
        // 上下行共用同一峰值缩放, 两条曲线可直接比较高低; 直接遍历队列, 零中间 Vec 分配.
        let mut l_peak = 1024.0f64;
        for l_i in 0..l_len {
            l_peak = l_peak
                .max(l_hist.rx_bytes_per_sec[l_rx_start + l_i] as f64)
                .max(l_hist.tx_bytes_per_sec[l_tx_start + l_i] as f64);
        }
        let (l_rxl, l_rxa) = network_paths(&l_hist.rx_bytes_per_sec, l_len, l_peak);
        let (l_txl, l_txa) = network_paths(&l_hist.tx_bytes_per_sec, l_len, l_peak);
        (l_rxl, l_rxa, l_txl, l_txa)
    } else {
        let l_base = String::from(NETWORK_EMPTY_LINE);
        (l_base.clone(), String::new(), l_base, String::new())
    };
    c_ui.set_network_rx_line(z_rx_line.into());
    c_ui.set_network_rx_area(z_rx_area.into());
    c_ui.set_network_tx_line(z_tx_line.into());
    c_ui.set_network_tx_area(z_tx_area.into());
}

const NETWORK_EMPTY_LINE: &str = "M 0 100.00 L 59 100.00";

// 采样两两合并为 60 个点 (栈数组零堆分配, 预留 768 B 避免 60 段写入中途扩容); 时间轴固定占满图框, 新采样从右侧进入.
fn network_paths(c_values: &std::collections::VecDeque<u64>, c_len: usize, c_peak: f64) -> (String, String) {
    let z_len = c_len.min(c_values.len()).min(120);
    if z_len == 0 {
        return (NETWORK_EMPTY_LINE.into(), String::new());
    }
    let z_start = c_values.len() - z_len;
    let mut z_normalized = [0.0f64; 60];
    let mut z_count = 0usize;
    let mut z_i = 0usize;
    while z_i < z_len {
        let l_v0 = c_values[z_start + z_i] as f64;
        let l_v = if z_i + 1 < z_len {
            l_v0.max(c_values[z_start + z_i + 1] as f64)
        } else {
            l_v0
        };
        z_normalized[z_count] = (l_v / c_peak).clamp(0.0, 1.0);
        z_count += 1;
        z_i += 2;
    }
    let mut z_line = String::with_capacity(768);
    let z_pad = 60 - z_count;
    for z_x in 0usize..60 {
        let z_value = if z_x >= z_pad { z_normalized[z_x - z_pad] } else { 0.0 };
        let _ = write!(z_line, "{} {z_x} {:.2} ", if z_x == 0 { 'M' } else { 'L' }, 100.0 - z_value * 96.0);
    }
    let z_area = format!("{z_line}L 59 100 L 0 100 Z");
    (z_line, z_area)
}

fn apply_monitor_processes(c_ui: &AppWindow, c_monitor: Option<&MonitorData>) {
    let z_procs: &[ProcessMetric] = c_monitor.map_or(&[][..], |c| c.processes.as_slice());
    if z_procs.is_empty() {
        c_ui.set_processes(update_rows(c_ui.get_processes(), Vec::new()));
        return;
    }
    let z_by_mem = c_ui.get_process_sort() == 1;
    let mut z_order: Vec<usize> = (0..z_procs.len()).collect();
    if z_by_mem {
        z_order.sort_by(|&a, &b| {
            let (l_a, l_b) = (&z_procs[a], &z_procs[b]);
            l_b.memory_bytes
                .cmp(&l_a.memory_bytes)
                .then_with(|| l_b.cpu_percent.total_cmp(&l_a.cpu_percent))
                .then_with(|| l_a.pid.cmp(&l_b.pid))
        });
    } else {
        z_order.sort_by(|&a, &b| {
            let (l_a, l_b) = (&z_procs[a], &z_procs[b]);
            l_b.cpu_percent
                .total_cmp(&l_a.cpu_percent)
                .then_with(|| l_b.memory_bytes.cmp(&l_a.memory_bytes))
                .then_with(|| l_a.pid.cmp(&l_b.pid))
        });
    }
    c_ui.set_processes(update_rows(
        c_ui.get_processes(),
        z_order
            .into_iter()
            .take(128)
            .map(|i| {
                let c = &z_procs[i];
                ProcessRow {
                    pid: c.pid.min(i32::MAX as u32) as i32,
                    name: c.name.as_str().into(),
                    // 按整机占比后, 多核机器上普通进程的数值很小, 10% 以下多保留一位小数.
                    cpu_text: {
                        if c.cpu_percent < 10.0 {
                            format!("{:.2}%", c.cpu_percent)
                        } else {
                            format!("{:.1}%", c.cpu_percent)
                        }
                    }
                    .into(),
                    memory_text: format_bytes(c.memory_bytes as f64).into(),
                }
            })
            .collect::<Vec<_>>(),
    ));
}

fn monitor_phase_from_json(c_session: Option<&Value>) -> MonitorPhase {
    let Some(z_session) = c_session else {
        return MonitorPhase::Empty;
    };
    if boolean(z_session, "empty") {
        return MonitorPhase::Empty;
    }
    let z_status = string(z_session, "status");
    if z_status == "connected" {
        if boolean(z_session, "shell") {
            MonitorPhase::ConnectedShell
        } else {
            MonitorPhase::ConnectedFilesOnly
        }
    } else if matches!(
        z_status,
        "connecting" | "reconnecting" | "host_key_confirmation" | "auth_required" | "authenticating"
    ) {
        MonitorPhase::Connecting
    } else {
        MonitorPhase::Disconnected
    }
}

// 返回 (固定标题行单行状态, 是否错误高亮, 悬停完整详情): 单行不换行避免撑高侧栏, 较长或报错文案供悬停气泡完整查看.
fn monitor_status(c_phase: MonitorPhase, c_monitor: Option<&MonitorData>) -> (String, bool, String) {
    match c_phase {
        MonitorPhase::Empty => (t("尚未连接", "Not connected").into(), false, String::new()),
        MonitorPhase::Connecting => (t("正在连接…", "Connecting…").into(), false, String::new()),
        MonitorPhase::Disconnected => (t("连接已断开", "Disconnected").into(), false, String::new()),
        MonitorPhase::ConnectedFilesOnly => {
            let l_text = t("仅文件模式, 未开启监控", "Files-only mode; monitor inactive");
            (l_text.into(), false, l_text.into())
        }
        MonitorPhase::ConnectedShell => {
            let Some(z_monitor) = c_monitor else {
                return (t("等待监控数据", "Waiting for monitor data").into(), false, String::new());
            };
            if let Some(l_err) = z_monitor.error.as_deref().filter(|c| !c.is_empty()) {
                let l_title = t("监控暂不可用", "Monitor unavailable");
                let l_reason = friendly_error(l_err);
                return (
                    format!("{l_title} · {l_reason}"),
                    true,
                    format!("{l_title}\n{l_reason}"),
                );
            }
            (String::new(), false, String::new())
        }
    }
}
// 任务详情: 先说明执行了什么 (命令或传输路径、服务器、来源、状态与用时), 再给出结果输出.
fn task_output(c_ui: &AppWindow, c_task: &Value) -> String {
    use std::fmt::Write as _;
    let z_id = string(c_task, "task_id");
    let z_row = c_ui.get_tasks().iter().find(|c| c.id.as_str() == z_id);
    let z_kind = string(c_task, "kind");
    let z_code = c_task.get("exit_code").and_then(Value::as_i64);
    let z_status = match string(c_task, "status") {
        "completed" if z_code.is_some_and(|c| c != 0) => t("执行失败", "Failed"),
        "completed" if z_kind == "command" => t("执行成功", "Succeeded"),
        l_status => status_label(l_status),
    };
    let mut z_output = String::new();
    match z_kind {
        "upload" => {
            let _ = writeln!(z_output, "{}  {}", t("上传", "Upload"), string(c_task, "local"));
            let _ = writeln!(z_output, "{}  {}", t("到  ", "To    "), string(c_task, "label"));
        }
        "download" => {
            let _ = writeln!(z_output, "{}  {}", t("下载", "Download"), string(c_task, "label"));
            let _ = writeln!(z_output, "{}  {}", t("到  ", "To      "), string(c_task, "local"));
        }
        _ => {
            let _ = writeln!(z_output, "{}  {}", t("命令", "Command"), string(c_task, "label").replace('\n', "\n         "));
        }
    }
    if let Some(z_row) = &z_row {
        let _ = writeln!(
            z_output,
            "{}  {}  ·  {} {}",
            t("服务器", "Host"),
            z_row.server,
            t("来源", "Source"),
            z_row.source
        );
    }
    let _ = write!(z_output, "{}  {z_status}", t("状态", "Status"));
    if z_kind != "command" && boolean(c_task, "main_link") {
        let _ = write!(z_output, "  ·  {}", t("经主连接传输", "Via main link"));
    }
    if let Some(z_code) = z_code {
        let _ = write!(z_output, "  ·  {} {z_code}", t("退出码", "Exit"));
    }
    if let Some(z_timing) = task_timing(c_task) {
        let _ = write!(z_output, "  ·  {z_timing}");
    }
    z_output.push('\n');
    if let Some(z_at) = ["finished_at_ms", "started_at_ms", "created_at_ms"]
        .into_iter()
        .find_map(|c_key| c_task.get(c_key).and_then(Value::as_u64).filter(|c| *c > 0))
    {
        let _ = writeln!(z_output, "{}  {}", t("时间", "Time"), format_local_timestamp(z_at));
    }
    if z_kind != "command" {
        let l_total = number(c_task, "total");
        let _ = writeln!(
            z_output,
            "{}  {}{}",
            t("大小", "Size"),
            format_bytes(number(c_task, "bytes")),
            if l_total > 0.0 { format!(" / {}", format_bytes(l_total)) } else { String::new() }
        );
        if boolean(c_task, "directory") {
            let l_failed = number(c_task, "files_failed");
            let _ = writeln!(
                z_output,
                "{}  {:.0} / {:.0}{}",
                t("文件", "Files"),
                number(c_task, "files_done"),
                number(c_task, "files_total"),
                if l_failed > 0.0 {
                    if is_en() { format!("  ({l_failed:.0} failed)") } else { format!("  (失败 {l_failed:.0})") }
                } else {
                    String::new()
                },
            );
            if string(c_task, "status") == "running" {
                let _ = writeln!(z_output, "{}  {}", t("当前", "Current"), string(c_task, "current"));
            }
        }
        let l_retries = number(c_task, "transfer_retries");
        if l_retries > 0.0 {
            if is_en() {
                let _ = writeln!(z_output, "Retries  {l_retries:.0}");
            } else {
                let _ = writeln!(z_output, "自动重试  {l_retries:.0} 次");
            }
        }
        if string(c_task, "status") == "retrying" {
            z_output.push_str(t(
                "正在自动重连, 恢复后从已保留进度继续; 可取消任务.\n",
                "Reconnecting automatically; will resume from saved progress. You may cancel.\n",
            ));
        }
    }
    let mut z_section = |c_title: &str, c_text: &str| {
        if !c_text.is_empty() {
            let _ = write!(z_output, "\n[{c_title}]\n{}", c_text.trim_end_matches('\n'));
            z_output.push('\n');
        }
    };
    let z_stdout = if z_kind == "command" {
        i18n::localize_command_output(string(c_task, "stdout")).to_owned()
    } else {
        i18n::localize_transfer_output(string(c_task, "stdout"))
    };
    z_section(t("输出", "Output"), &z_stdout);
    let z_stderr = if z_kind == "command" {
        string(c_task, "stderr").to_owned()
    } else {
        i18n::localize_transfer_output(string(c_task, "stderr"))
    };
    z_section(
        if z_code == Some(0) || (z_kind != "command" && string(c_task, "status") == "completed") {
            if z_kind != "command" && !boolean(c_task, "directory") {
                t("警告", "Warning")
            } else {
                t("提示输出", "Notice")
            }
        } else {
            t("错误输出", "Stderr")
        },
        &z_stderr,
    );
    if string(c_task, "last_transfer_error") != string(c_task, "error") {
        let l_retry_err = friendly_error(string(c_task, "last_transfer_error"));
        z_section(t("最近一次重试原因", "Last Retry Error"), &l_retry_err);
    }
    let z_err = friendly_error(string(c_task, "error"));
    z_section(
        if string(c_task, "status") == "retrying" { t("恢复原因", "Recovery Reason") } else { t("错误", "Error") },
        &z_err,
    );
    if z_kind == "command" && matches!(string(c_task, "status"), "completed") && string(c_task, "stdout").is_empty() && string(c_task, "stderr").is_empty() {
        z_output.push_str(t("\n(无输出)\n", "\n(no output)\n"));
    }
    if boolean(c_task, "truncated") {
        z_output.push_str(t("\n输出已达显示上限.\n", "\nOutput truncated.\n"));
    }
    z_output
}
// 已开始的任务给出用时; 传输完成后附平均速度.
fn task_timing(c_task: &Value) -> Option<String> {
    let z_start = c_task.get("started_at_ms").and_then(Value::as_u64)?;
    let z_end = c_task.get("finished_at_ms").and_then(Value::as_u64)?;
    let z_ms = z_end.saturating_sub(z_start);
    let z_seconds = z_ms / 1000;
    let mut z_text = if is_en() {
        if z_seconds >= 60 {
            format!("{}m {}s", z_seconds / 60, z_seconds % 60)
        } else {
            format!("{:.1}s", z_ms as f64 / 1000.0)
        }
    } else if z_seconds >= 60 {
        format!("用时 {}分{}秒", z_seconds / 60, z_seconds % 60)
    } else {
        format!("用时 {:.1} 秒", z_ms as f64 / 1000.0)
    };
    if string(c_task, "kind") != "command" && string(c_task, "status") == "completed" && z_ms > 0 {
        let l_avg = format_bytes(number(c_task, "bytes") * 1000.0 / z_ms as f64);
        let _ = std::fmt::Write::write_fmt(&mut z_text, format_args!(" · {} {l_avg}/s", t("平均", "avg")));
    }
    Some(z_text)
}
fn array<'a>(c_value: &'a Value, c_key: &str) -> &'a [Value] {
    c_value
        .get(c_key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}
fn string<'a>(c_value: &'a Value, c_key: &str) -> &'a str {
    c_value.get(c_key).and_then(Value::as_str).unwrap_or("")
}
fn number(c_value: &Value, c_key: &str) -> f64 {
    c_value.get(c_key).and_then(Value::as_f64).unwrap_or(0.0)
}
fn boolean(c_value: &Value, c_key: &str) -> bool {
    c_value.get(c_key).and_then(Value::as_bool).unwrap_or(false)
}
fn format_bytes(c_bytes: f64) -> String {
    // 沿用1024进位的数值, 界面统一使用常见文件单位, 不让用户手动换算.
    if c_bytes >= 1099511627776.0 {
        format!("{:.1} TB", c_bytes / 1099511627776.0)
    } else if c_bytes >= 1073741824.0 {
        format!("{:.1} GB", c_bytes / 1073741824.0)
    } else if c_bytes >= 1048576.0 {
        format!("{:.1} MB", c_bytes / 1048576.0)
    } else if c_bytes >= 1024.0 {
        format!("{:.1} KB", c_bytes / 1024.0)
    } else {
        format!("{:.0} B", c_bytes)
    }
}
// 将后端强类型终端色彩映射为当前主题对应的 Slint 颜色:
// 默认前背景按 Flexoki Paper/Black 映射; ANSI 0..16 分别采用官方 Flexoki Light / Dark 16 色, 16..255 复用标准色表.
fn terminal_color_to_slint(c_color: TerminalColor, c_light: bool, c_is_fg: bool) -> slint::Color {
    const FLEXOKI_LIGHT_ANSI: [(u8, u8, u8); 16] = [
        (0x10, 0x0F, 0x0F), // 0  Black
        (0xAF, 0x30, 0x29), // 1  Red
        (0x66, 0x80, 0x0B), // 2  Green
        (0xAD, 0x83, 0x01), // 3  Yellow
        (0x20, 0x5E, 0xA6), // 4  Blue
        (0xA0, 0x2F, 0x6F), // 5  Magenta
        (0x24, 0x83, 0x7B), // 6  Cyan
        (0x6F, 0x6E, 0x69), // 7  White
        (0x87, 0x85, 0x80), // 8  Bright Black
        (0xC0, 0x3E, 0x35), // 9  Bright Red
        (0x76, 0x8D, 0x21), // 10 Bright Green
        (0xBE, 0x92, 0x07), // 11 Bright Yellow
        (0x31, 0x71, 0xB2), // 12 Bright Blue
        (0xB7, 0x45, 0x83), // 13 Bright Magenta
        (0x2F, 0x96, 0x8D), // 14 Bright Cyan
        (0xFF, 0xFC, 0xF0), // 15 Bright White
    ];
    let (z_r, z_g, z_b) = match c_color {
        TerminalColor::Default => match (c_light, c_is_fg) {
            (true, true) => (0x10, 0x0F, 0x0F),   // 浅色默认前景: Flexoki Black
            (true, false) => (0xFF, 0xFC, 0xF0),  // 浅色默认背景: Flexoki Paper
            (false, true) => (0xCE, 0xCD, 0xC3),  // 深色默认前景: Flexoki 200
            (false, false) => (0x10, 0x0F, 0x0F), // 深色默认背景: Flexoki Black
        },
        TerminalColor::Ansi(l_idx) => {
            if c_light && l_idx < 16 {
                FLEXOKI_LIGHT_ANSI[l_idx as usize]
            } else {
                crate::backend::ansi_rgb(l_idx)
            }
        }
        TerminalColor::Rgb(l_r, l_g, l_b) => (l_r, l_g, l_b),
    };
    slint::Color::from_rgb_u8(z_r, z_g, z_b)
}
// MCP 侧栏的动作名与风险等级 (0 只读, 1 连接, 2 文件传输, 3 执行命令); 动作名说明在哪执行, 不展开具体命令.
fn mcp_action(c_method: &str) -> (&str, i32) {
    match c_method {
        "state" => (t("查看状态", "Read State"), 0),
        "read_terminal" => (t("读取主终端", "Read Terminal"), 0),
        "list_files" => (t("浏览远端目录", "List Remote"), 0),
        "list_local_files" => (t("浏览本机目录", "List Local"), 0),
        "get_task" => (t("查询任务", "Check Task"), 0),
        "cancel_task" => (t("取消任务", "Cancel Task"), 0),
        "connect" => (t("连接", "Connect"), 1),
        "disconnect" => (t("断开", "Disconnect"), 1),
        "reconnect" => (t("重新连接", "Reconnect"), 1),
        "open_terminal" => (t("打开终端", "Open Terminal"), 1),
        "upload_file" => (t("上传文件", "Upload File"), 2),
        "download_file" => (t("下载文件", "Download File"), 2),
        "upload_directory" => (t("上传文件夹", "Upload Folder"), 2),
        "download_directory" => (t("下载文件夹", "Download Folder"), 2),
        "write_terminal" => (t("输入主终端", "Write Terminal"), 3),
        "input_admin_password" => (t("输入管理员密码", "Send sudo Password"), 3),
        "run_command" => (t("独立执行命令", "Run Detached"), 3),
        c_other => (method_label(c_other), 0),
    }
}
fn method_label(c_method: &str) -> &str {
    match c_method {
        "state" => t("读取状态", "Read state"),
        "read_terminal" => t("读取终端", "Read terminal"),
        "write_terminal" => t("输入终端", "Terminal input"),
        "input_admin_password" => t("输入管理员密码", "Send sudo password"),
        "get_task" => t("查询任务", "Check task"),
        "connect" => t("连接", "Connect"),
        "open_terminal" => t("重新连接终端", "Open terminal"),
        "close_terminal" => t("关闭终端", "Close terminal"),
        "save_connection" => t("保存连接", "Save host"),
        "save_saved_command" => t("保存常用命令", "Save command"),
        "delete_saved_command" => t("删除常用命令", "Delete command"),
        "save_command_group" => t("保存命令分组", "Save command group"),
        "delete_command_group" => t("删除命令分组", "Delete command group"),
        "save_connection_group" => t("保存连接分组", "Save host group"),
        "delete_connection_group" => t("删除连接分组", "Delete host group"),
        "save_proxy" => t("保存代理", "Save proxy"),
        "delete_proxy" => t("删除代理", "Delete proxy"),
        "set_connection_proxy" => t("设置代理", "Set proxy"),
        "send_saved_command" => t("发送常用命令", "Send command"),
        "send_command" => t("发送命令", "Send command"),
        "list_local_files" => t("浏览本地目录", "List local"),
        "remove_connection" => t("删除连接", "Delete host"),
        "import_finalshell" => t("导入", "Import"),
        "export_finalshell" => t("导出", "Export"),
        "import_commands" => t("导入命令", "Import commands"),
        "export_commands" => t("导出命令", "Export commands"),
        "list_files" => t("目录浏览", "List files"),
        "set_permissions" => t("修改权限", "Set permissions"),
        "rename_file" => t("重命名", "Rename"),
        "create_directory" => t("新建文件夹", "New folder"),
        "create_file" => t("新建文件", "New file"),
        "focus_session" => t("切换标签", "Switch tab"),
        "set_terminal_font" => t("保存终端字体", "Save terminal font"),
        "set_terminal_scrollback" => t("保存历史行数", "Save scrollback"),
        "set_tab_show_group" => t("保存标签分组显示", "Save group display"),
        "set_download_dir" => t("设置下载目录", "Set download folder"),
        "set_connection_columns" => t("保存列宽", "Save column widths"),
        "delete_files" => t("删除", "Delete"),
        "delete_files_fast" => t("快速删除", "Force delete"),
        "copy_file" => t("创建副本", "Duplicate"),
        "upload_file" => t("上传任务创建", "Queue upload"),
        "download_file" => t("下载任务创建", "Queue download"),
        "upload_directory" | "download_directory" => t("文件夹传输任务创建", "Queue folder transfer"),
        "run_command" => t("命令任务创建", "Queue command"),
        "trust_host" => t("主机信任处理", "Trust host"),
        "answer_auth" => t("认证回答提交", "Submit auth"),
        "cancel_task" => t("任务取消", "Cancel task"),
        "disconnect" => t("断开", "Disconnect"),
        "new_tab" => t("新建标签", "New tab"),
        "clear_recent_connections" => t("删除快速连接记录", "Clear recent hosts"),
        "move_tab" => t("移动标签", "Move tab"),
        "set_expanded_groups" => t("保存分组展开状态", "Save expanded groups"),
        "reconnect" => t("重新连接", "Reconnect"),
        _ => t("操作", "Action"),
    }
}
// 状态栏消息类别, 与界面 status-kind 一致.
const NOTE_INFO: i32 = 0;
const NOTE_OK: i32 = 1;
const NOTE_WARN: i32 = 2;
const NOTE_ERROR: i32 = 3;
fn notify(c_ui: &AppWindow, c_kind: i32, c_text: impl Into<SharedString>) {
    c_ui.invoke_notify(c_kind, c_text.into());
}
// 失败可直接重做时附带操作, 状态栏显示“重试”.
fn notify_retry(c_ui: &AppWindow, c_text: String, c_action: &str, c_arg: SharedString) {
    notify(c_ui, NOTE_ERROR, c_text);
    c_ui.set_status_retry(c_action.into());
    c_ui.set_status_retry_arg(c_arg);
}
enum ConflictChoice { Overwrite, KeepBoth, Skip }

// 原生确认框最多三个按钮, 使用现有界面对话框同时保留四种选择; 多个批次的询问依次显示.
async fn ask_conflict(c_weak: slint::Weak<AppWindow>, c_target: String, c_names: &[String]) -> Option<ConflictChoice> {
    let z_count = c_names.len().min(i32::MAX as usize) as i32;
    let z_names = c_names.join("\n");
    match ask_in_ui(c_weak, move |c_ui| {
        c_ui.set_conflict_kind(0);
        c_ui.set_conflict_count(z_count);
        c_ui.set_conflict_target(c_target.into());
        c_ui.set_conflict_names(z_names.into());
    }).await? {
        1 => Some(ConflictChoice::Overwrite),
        2 => Some(ConflictChoice::KeepBoth),
        3 => Some(ConflictChoice::Skip),
        _ => None,
    }
}
// 下载多项到默认目录前确认目录 (界面内对话框, 与同名询问同一风格), 确认返回 true.
async fn confirm_download(c_weak: slint::Weak<AppWindow>, c_count: usize, c_dir: String) -> bool {
    ask_in_ui(c_weak, move |c_ui| {
        c_ui.set_conflict_kind(1);
        c_ui.set_conflict_count(c_count as i32);
        c_ui.set_conflict_target(c_dir.into());
    }).await == Some(1)
}
// 界面内询问框共用一个应答通道: 全局串行, 多个批次的询问依次显示, 不会互相覆盖应答.
async fn ask_in_ui(c_weak: slint::Weak<AppWindow>, c_setup: impl FnOnce(&AppWindow) + Send + 'static) -> Option<i32> {
    static PROMPT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _z_prompt = PROMPT.lock().await;
    let (z_tx, z_rx) = tokio::sync::oneshot::channel();
    c_weak.upgrade_in_event_loop(move |c_ui| {
        CONFLICT_ANSWER.with_borrow_mut(|c| *c = Some(z_tx));
        c_setup(&c_ui);
        c_ui.set_conflict_open(true);
    }).ok()?;
    z_rx.await.ok()
}
// 规范 Windows 路径供 explorer.exe 使用: 统一斜杠, 剥离 \\?\UNC\ 与 \\?\, 保留盘符根目录 X:\ 并去掉非根目录末尾反斜杠.
#[cfg(windows)]
fn normalize_windows_explorer_path(c_path: &std::path::Path) -> String {
    let mut z_path = c_path.to_string_lossy().replace('/', "\\");
    if z_path.len() >= 8 && z_path[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
        z_path = format!(r"\\{}", &z_path[8..]);
    } else if let Some(l_rest) = z_path.strip_prefix(r"\\?\") {
        z_path = l_rest.to_owned();
    }
    let z_bytes = z_path.as_bytes();
    if z_bytes.len() >= 2 && z_bytes[0].is_ascii_alphabetic() && z_bytes[1] == b':' && z_path[2..].bytes().all(|c| c == b'\\') {
        return format!("{}\\", &z_path[..2]);
    }
    z_path.trim_end_matches('\\').to_owned()
}

// 传输失败弹窗: 对话框打开期间新的失败先排队, 关闭后合并到下一个对话框, 批量失败不会叠出多个窗口.
fn alert_transfer_failures(c_runtime: &tokio::runtime::Handle, c_weak: slint::Weak<AppWindow>, c_items: Vec<String>) {
    static PENDING: Mutex<(bool, Vec<String>)> = Mutex::new((false, Vec::new()));
    {
        let mut l_pending = PENDING.lock().unwrap();
        l_pending.1.extend(c_items);
        if std::mem::replace(&mut l_pending.0, true) {
            return;
        }
    }
    c_runtime.spawn(async move {
        loop {
            let l_items = {
                let mut l_pending = PENDING.lock().unwrap();
                if l_pending.1.is_empty() {
                    l_pending.0 = false;
                    break;
                }
                std::mem::take(&mut l_pending.1)
            };
            let l_more = if l_items.len() > 5 {
                if is_en() {
                    format!("\n\n… and {} more; see Tasks", l_items.len() - 5)
                } else {
                    format!("\n\n… 另有 {} 个失败, 详见任务列表", l_items.len() - 5)
                }
            } else {
                String::new()
            };
            let l_footer = t(
                "目标文件保持原样, 未完成的临时文件已清理 (网络中断的任务已先自动重连续传). 请查看原因后重新传输.",
                "Destination files were left intact and temporary files were cleaned up (interrupted transfers were retried automatically). Check the reason and retry.",
            );
            let l_title = t("传输失败", "Transfer Failed");
            let l_desc = format!("{}{l_more}\n\n{l_footer}", l_items[..l_items.len().min(5)].join("\n\n"));
            show_message_dialog(&c_weak, move || {
                rfd::AsyncMessageDialog::new()
                    .set_title(l_title)
                    .set_level(rfd::MessageLevel::Error)
                    .set_description(l_desc)
                    .set_buttons(rfd::MessageButtons::Ok)
            })
            .await;
        }
    });
}
// 串行化同方向的传输冲突检查与任务入队, 防止连续触发在后台尚未登记任务前算出相同目标名.
static DOWNLOAD_PLAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static UPLOAD_PLAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn normalize_remote_dir(c_dir: &str) -> String {
    let z_trimmed = c_dir.trim_end_matches('/');
    if z_trimmed.is_empty() && c_dir.starts_with('/') {
        "/".into()
    } else {
        z_trimmed.to_owned()
    }
}

fn extract_active_download_paths(c_state: &Value) -> Vec<std::path::PathBuf> {
    array(c_state, "tasks")
        .iter()
        .filter(|c| string(c, "kind") == "download" && task_active(string(c, "status")))
        .map(|c| string(c, "local"))
        .filter(|c| !c.is_empty())
        .map(std::path::PathBuf::from)
        .collect()
}

async fn active_download_paths(c_backend: &Arc<Backend>) -> Vec<std::path::PathBuf> {
    let Ok(z_state) = c_backend.call("state", json!({}), Actor::User).await else {
        return Vec::new();
    };
    extract_active_download_paths(&z_state)
}

fn extract_active_upload_names(c_state: &Value, c_session: &str, c_directory: &str) -> std::collections::HashSet<String> {
    let z_dir = normalize_remote_dir(c_directory);
    if z_dir.is_empty() {
        return std::collections::HashSet::new();
    }
    // 同一服务器的多标签 (connection_id 相同) 共享远端目录, 一并纳入在途避让.
    let z_conn_id = array(c_state, "sessions")
        .iter()
        .find(|c| string(c, "session_id") == c_session)
        .map(|c| string(c, "connection_id"))
        .unwrap_or("");
    array(c_state, "tasks")
        .iter()
        .filter(|c| {
            string(c, "kind") == "upload"
                && task_active(string(c, "status"))
                && (string(c, "session_id") == c_session
                    || (!z_conn_id.is_empty() && string(c, "connection_id") == z_conn_id))
        })
        .filter_map(|c| {
            let l_label = string(c, "label").trim_end_matches('/');
            if parent_dir(l_label) == z_dir {
                l_label.rsplit('/').next().filter(|n| !n.is_empty()).map(str::to_owned)
            } else {
                None
            }
        })
        .collect()
}

async fn active_upload_names(c_backend: &Arc<Backend>, c_session: &str, c_directory: &str) -> std::collections::HashSet<String> {
    let Ok(z_state) = c_backend.call("state", json!({}), Actor::User).await else {
        return std::collections::HashSet::new();
    };
    extract_active_upload_names(&z_state, c_session, c_directory)
}

fn normalize_local_dir_path(c_dir: &std::path::Path) -> std::path::PathBuf {
    std::fs::canonicalize(c_dir).unwrap_or_else(|_| c_dir.to_path_buf())
}

fn normalize_local_path_text(c_path: &std::path::Path) -> String {
    #[cfg(windows)]
    {
        normalize_windows_explorer_path(c_path)
    }
    #[cfg(not(windows))]
    {
        let z_raw = c_path.to_string_lossy();
        let z_trimmed = z_raw.trim_end_matches('/');
        if z_trimmed.is_empty() && z_raw.starts_with('/') { "/".to_owned() } else { z_trimmed.to_owned() }
    }
}

fn local_path_key_with_dir(c_norm_parent: &std::path::Path, c_name: &std::ffi::OsStr) -> String {
    local_name_key(&normalize_local_path_text(&c_norm_parent.join(c_name)))
}

// 规范本机路径用于同目录冲突与在途下载比对: 仅解析已有父目录符号链接 (不穿透目标自身符号链接),
// 统一平台分隔符与大小写/NFD 规则.
fn local_path_key(c_path: &std::path::Path) -> String {
    match (c_path.parent(), c_path.file_name()) {
        (Some(l_parent), Some(l_name)) if !l_parent.as_os_str().is_empty() => {
            local_path_key_with_dir(&normalize_local_dir_path(l_parent), l_name)
        }
        _ => local_name_key(&normalize_local_path_text(c_path)),
    }
}

struct LocalDownloadPlan {
    targets: Vec<std::path::PathBuf>,
    seen: std::collections::HashSet<String>,
    inflight: std::collections::HashSet<String>,
    conflict_flags: Vec<bool>,
    conflict_labels: Vec<String>,
}

// 检查本机下载目标: 先对同批次映射后重名的项自动编号 (避开本地已有与在途下载),
// 再收集与本地已存在文件 (含悬空符号链接) 或同目录在途下载目标冲突的项; 单文件另存为已由系统框确认本地覆盖, 仅检查在途下载冲突.
fn inspect_local_download_conflicts(
    mut c_targets: Vec<std::path::PathBuf>,
    c_dirs: &[bool],
    c_dest_dir: &std::path::Path,
    c_check_disk: bool,
    c_inflight_paths: &[std::path::PathBuf],
) -> std::result::Result<LocalDownloadPlan, String> {
    let z_exists = |c: &std::path::Path| std::fs::symlink_metadata(c).is_ok();
    let z_canon_dir = normalize_local_dir_path(c_dest_dir);
    let z_key_in_dir = |c_name: &str| local_path_key_with_dir(&z_canon_dir, std::ffi::OsStr::new(c_name));
    let z_inflight = c_inflight_paths
        .iter()
        .map(|c| local_path_key(c))
        .collect::<std::collections::HashSet<_>>();
    let mut z_seen = std::collections::HashSet::new();
    for (l_target, &l_is_dir) in c_targets.iter_mut().zip(c_dirs) {
        let l_name = l_target.file_name().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
        let l_key = z_key_in_dir(&l_name);
        if !z_seen.insert(l_key) {
            let Some(l_unique) = try_unique_name(&l_name, l_is_dir, |c| {
                let l_ck = z_key_in_dir(c);
                z_seen.contains(&l_ck) || z_inflight.contains(&l_ck) || z_exists(&c_dest_dir.join(c))
            }) else {
                return Err(l_name);
            };
            *l_target = c_dest_dir.join(&l_unique);
            z_seen.insert(z_key_in_dir(&l_unique));
        }
    }
    let mut z_conflict_flags = Vec::with_capacity(c_targets.len());
    let mut z_conflict_labels = Vec::new();
    for l_target in &c_targets {
        let l_name = l_target.file_name().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
        let l_in_flight = z_inflight.contains(&z_key_in_dir(&l_name));
        let l_on_disk = c_check_disk && z_exists(l_target);
        let l_conflict = l_on_disk || l_in_flight;
        z_conflict_flags.push(l_conflict);
        if l_conflict {
            z_conflict_labels.push(if l_in_flight {
                format!("{l_name} ({})", t("正在下载", "downloading"))
            } else {
                l_name
            });
        }
    }
    Ok(LocalDownloadPlan {
        targets: c_targets,
        seen: z_seen,
        inflight: z_inflight,
        conflict_flags: z_conflict_flags,
        conflict_labels: z_conflict_labels,
    })
}

// 本机"保留两者"重命名: 同时避开磁盘已存在项 (含悬空符号链接)、同目录在途下载目标与同批次其他目标.
fn resolve_local_keep_both(
    mut c_targets: Vec<std::path::PathBuf>,
    c_dirs: &[bool],
    c_conflict_flags: &[bool],
    c_dest_dir: &std::path::Path,
    c_check_disk: bool,
    mut c_seen: std::collections::HashSet<String>,
    mut c_inflight: std::collections::HashSet<String>,
    c_latest_inflight: &[std::path::PathBuf],
) -> std::result::Result<(Vec<std::path::PathBuf>, Vec<bool>), String> {
    let z_exists = |c: &std::path::Path| std::fs::symlink_metadata(c).is_ok();
    let z_canon_dir = normalize_local_dir_path(c_dest_dir);
    let z_key_in_dir = |c_name: &str| local_path_key_with_dir(&z_canon_dir, std::ffi::OsStr::new(c_name));
    c_inflight.extend(c_latest_inflight.iter().map(|c| local_path_key(c)));
    let mut z_renamed = vec![false; c_targets.len()];
    for (((l_target, &l_is_dir), &l_flagged), l_did_rename) in c_targets
        .iter_mut()
        .zip(c_dirs)
        .zip(c_conflict_flags)
        .zip(z_renamed.iter_mut())
    {
        let l_name = l_target.file_name().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
        let l_need = l_flagged || (c_check_disk && z_exists(l_target)) || c_inflight.contains(&z_key_in_dir(&l_name));
        if l_need {
            let Some(l_unique) = try_unique_name(&l_name, l_is_dir, |c| {
                let l_ck = z_key_in_dir(c);
                z_exists(&c_dest_dir.join(c)) || c_inflight.contains(&l_ck) || c_seen.contains(&l_ck)
            }) else {
                return Err(l_name);
            };
            *l_target = c_dest_dir.join(&l_unique);
            c_seen.insert(z_key_in_dir(&l_unique));
            *l_did_rename = true;
        }
    }
    Ok((c_targets, z_renamed))
}

#[derive(Debug)]
enum RemoteNameCheckError {
    Timeout,
    Failed(anyhow::Error),
}

#[derive(Debug)]
enum RemoteUniqueError {
    Timeout,
    Failed(anyhow::Error),
    Exhausted(String),
}

// 按后端单次 2000 项上限分块调用 check_remote_names, 超时与失败均显式返回而不静默回退过期缓存.
async fn check_remote_names_batch(
    c_backend: &Arc<Backend>,
    c_session: &str,
    c_link: Option<u64>,
    c_directory: &str,
    c_names: &[String],
) -> std::result::Result<std::collections::HashSet<String>, RemoteNameCheckError> {
    let mut z_existing = std::collections::HashSet::new();
    for l_chunk in c_names.chunks(2000) {
        let l_res = tokio::time::timeout(
            Duration::from_secs(10),
            c_backend.call(
                "check_remote_names",
                json!({"session_id":c_session,"_link":c_link,"directory":c_directory,"names":l_chunk}),
                Actor::User,
            ),
        )
        .await;
        match l_res {
            Ok(Ok(l_val)) => {
                z_existing.extend(array(&l_val, "existing").iter().filter_map(Value::as_str).map(str::to_owned));
            }
            Ok(Err(err)) => return Err(RemoteNameCheckError::Failed(err)),
            Err(_) => return Err(RemoteNameCheckError::Timeout),
        }
    }
    Ok(z_existing)
}

// 当 list_files 超时、失败或命中 2 万条截断上限时, 基于 check_remote_names 增量批量探测可用的 "(1)/(2)..." 目标名.
async fn resolve_remote_unique_names<F, Fut>(
    c_names: &mut [String],
    c_is_dirs: &[bool],
    c_need_rename: &[bool],
    c_taken: &mut std::collections::HashSet<String>,
    c_reserved: &mut std::collections::HashSet<String>,
    mut c_probe: F,
) -> std::result::Result<(), RemoteUniqueError>
where
    F: FnMut(Vec<String>) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<std::collections::HashSet<String>, RemoteNameCheckError>>,
{
    let mut z_pending = c_names
        .iter()
        .enumerate()
        .filter(|(i, _)| c_need_rename.get(*i).copied().unwrap_or(false))
        .map(|(i, l_name)| (i, l_name.clone(), 1usize))
        .collect::<Vec<_>>();
    let mut z_round = 0usize;
    while !z_pending.is_empty() {
        let l_target_width = match z_round {
            0 => 8,
            1 => 16,
            _ => 32,
        };
        let l_budget = if z_round == 0 { 64 } else { 256 };
        let l_width = (l_budget / z_pending.len()).clamp(1, l_target_width);
        let mut l_round_reserved = std::collections::HashSet::new();
        let mut l_probe_names = Vec::new();
        let mut l_round_cands = Vec::with_capacity(z_pending.len());
        for (l_idx, l_orig, l_next_k) in &mut z_pending {
            let mut l_cands = Vec::with_capacity(l_width);
            while l_cands.len() < l_width && *l_next_k < 1000 {
                let l_cand = numbered_name(l_orig, c_is_dirs[*l_idx], *l_next_k);
                *l_next_k += 1;
                if !c_taken.contains(&l_cand) && !c_reserved.contains(&l_cand) && !l_round_reserved.contains(&l_cand) {
                    l_round_reserved.insert(l_cand.clone());
                    l_probe_names.push(l_cand.clone());
                    l_cands.push(l_cand);
                }
            }
            if l_cands.is_empty() {
                return Err(RemoteUniqueError::Exhausted(l_orig.clone()));
            }
            l_round_cands.push(l_cands);
        }
        let l_existing = c_probe(l_probe_names).await.map_err(|err| match err {
            RemoteNameCheckError::Timeout => RemoteUniqueError::Timeout,
            RemoteNameCheckError::Failed(l_err) => RemoteUniqueError::Failed(l_err),
        })?;
        c_taken.extend(l_existing.iter().cloned());
        let mut l_still_pending = Vec::new();
        for ((l_idx, l_orig, l_next_k), l_cands) in z_pending.into_iter().zip(l_round_cands) {
            if let Some(l_free) = l_cands.into_iter().find(|c| !l_existing.contains(c)) {
                c_names[l_idx] = l_free.clone();
                c_taken.insert(l_free.clone());
                c_reserved.insert(l_free);
            } else if l_next_k >= 1000 {
                return Err(RemoteUniqueError::Exhausted(l_orig));
            } else {
                l_still_pending.push((l_idx, l_orig, l_next_k));
            }
        }
        z_pending = l_still_pending;
        z_round += 1;
    }
    Ok(())
}

// 构造第 c_index 个自动编号候选名: "名称 (1).扩展名" 或文件夹 "名称 (1)".
fn numbered_name(c_name: &str, c_directory: bool, c_index: usize) -> String {
    let (z_stem, z_ext) = match c_name.rfind('.') {
        Some(i) if !c_directory && i > 0 => (&c_name[..i], &c_name[i..]),
        _ => (c_name, ""),
    };
    format!("{z_stem} ({c_index}){z_ext}")
}

// 返回 1..1000 内首个未占用的自动编号名; 全部被占用时返回 None.
fn try_unique_name(c_name: &str, c_directory: bool, c_taken: impl Fn(&str) -> bool) -> Option<String> {
    (1..1000).map(|i| numbered_name(c_name, c_directory, i)).find(|c| !c_taken(c))
}
// 异步原生对话框入口防重守卫: 离开作用域自动复位, 即使任务提前返回或 panic 也不会锁死入口.
struct AtomicFlagGuard(&'static AtomicBool);

impl AtomicFlagGuard {
    fn try_acquire(c_flag: &'static AtomicBool) -> Option<Self> {
        (!c_flag.swap(true, Ordering::AcqRel)).then_some(Self(c_flag))
    }
}

impl Drop for AtomicFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// 所有绑定主窗口父句柄的原生系统对话框 (消息框与文件框) 共用一把异步互斥锁串行展示:
// Windows 下并发弹窗先关闭时会触发 EnableWindow(hwnd, TRUE) 提前解锁主窗破坏模态,
// macOS 下串行排队确保 Sheet 顺序附着主窗口不互相重叠.
static NATIVE_DIALOG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// 在界面线程 (macOS 亦为主线程) 绑定主窗口父句柄并启动系统消息框, 再回到异步任务等待结果:
// Windows 避免对话框沉到主窗口后造成防重标志锁死, macOS 满足 AppKit 主线程约束并以 Sheet 附着主窗口.
async fn show_message_dialog(
    c_weak: &slint::Weak<AppWindow>,
    c_build: impl FnOnce() -> rfd::AsyncMessageDialog + Send + 'static,
) -> rfd::MessageDialogResult {
    let _z_lock = NATIVE_DIALOG_LOCK.lock().await;
    let (z_tx, z_rx) = tokio::sync::oneshot::channel();
    if c_weak
        .upgrade_in_event_loop(move |c_ui| {
            use slint::winit_030::WinitWindowAccessor;
            let mut l_dialog = Some(c_build());
            c_ui.window().with_winit_window(|c_win| {
                if let Some(l_inner) = l_dialog.take() {
                    l_dialog = Some(l_inner.set_parent(c_win));
                }
            });
            let _ = z_tx.send(l_dialog.unwrap().show());
        })
        .is_err()
    {
        return rfd::MessageDialogResult::Cancel;
    }
    match z_rx.await {
        Ok(l_future) => l_future.await,
        Err(_) => rfd::MessageDialogResult::Cancel,
    }
}
// 在界面线程 (macOS 亦为主线程) 绑定主窗口父句柄并启动系统文件框, 再回到异步任务等待结果.
async fn run_file_dialog<T, F>(
    c_weak: &slint::Weak<AppWindow>,
    c_start: impl FnOnce(rfd::AsyncFileDialog) -> F + Send + 'static,
) -> Option<T>
where
    F: std::future::Future<Output = Option<T>> + Send + 'static,
{
    let _z_lock = NATIVE_DIALOG_LOCK.lock().await;
    let (z_tx, z_rx) = tokio::sync::oneshot::channel();
    if c_weak
        .upgrade_in_event_loop(move |c_ui| {
            use slint::winit_030::WinitWindowAccessor;
            let mut l_dialog = Some(rfd::AsyncFileDialog::new());
            c_ui.window().with_winit_window(|c_win| {
                if let Some(l_inner) = l_dialog.take() {
                    l_dialog = Some(l_inner.set_parent(c_win));
                }
            });
            let _ = z_tx.send(c_start(l_dialog.unwrap()));
        })
        .is_err()
    {
        return None;
    }
    z_rx.await.ok()?.await
}
// 原生确认对话框: 统一处理自定义主按钮与系统 Ok/Yes 回传.
async fn confirm_dialog(
    c_weak: &slint::Weak<AppWindow>,
    c_title: &'static str,
    c_description: impl Into<String>,
    c_level: rfd::MessageLevel,
    c_ok: &'static str,
) -> bool {
    let z_description = c_description.into();
    let z_cancel = t("取消", "Cancel");
    let z_answer = show_message_dialog(c_weak, move || {
        rfd::AsyncMessageDialog::new()
            .set_title(c_title)
            .set_level(c_level)
            .set_description(z_description)
            .set_buttons(rfd::MessageButtons::OkCancelCustom(c_ok.into(), z_cancel.into()))
    })
    .await;
    matches!(z_answer, rfd::MessageDialogResult::Ok | rfd::MessageDialogResult::Yes)
        || matches!(&z_answer, rfd::MessageDialogResult::Custom(c) if c == c_ok)
}

fn is_fatal_batch_error(c_err: &anyhow::Error) -> bool {
    let z_text = format!("{c_err:#}");
    z_text.contains("会话已断开")
        || z_text.contains("会话不存在")
        || z_text.contains("标签已重新连接")
        || z_text.contains("任务队列已满")
}
// 批量创建传输任务中途失败: 一个都没创建时不再显示"已加入 0 个".
fn batch_error(c_upload: bool, c_count: usize, c_err: &anyhow::Error) -> String {
    let z_err = friendly_error(&format!("{c_err}"));
    if is_en() {
        let l_kind = if c_upload { "upload" } else { "download" };
        if c_count == 0 {
            format!("Failed to queue {l_kind}: {z_err}")
        } else {
            format!("Queued {c_count} {l_kind}(s), remaining failed: {z_err}")
        }
    } else {
        let l_kind = if c_upload { "上传" } else { "下载" };
        if c_count == 0 {
            format!("{l_kind}任务创建失败: {z_err}")
        } else {
            format!("已加入 {c_count} 个{l_kind}任务, 后续任务创建失败: {z_err}")
        }
    }
}
// 上传与下载共用批量排队汇总提示, 统一经过 friendly_error 处理错误文案.
fn finish_transfer_batch(
    c_weak: slint::Weak<AppWindow>,
    c_upload: bool,
    c_count: usize,
    c_failed: usize,
    c_skipped: usize,
    c_first_err: Option<anyhow::Error>,
) {
    if let Some(err) = c_first_err {
        let l_err = friendly_error(&format!("{err:#}"));
        let l_msg = if is_en() {
            let l_kind = if c_upload { "upload" } else { "download" };
            let l_cap = if c_upload { "Upload" } else { "Download" };
            let l_skip = if c_skipped > 0 { format!(", {c_skipped} skipped") } else { String::new() };
            if c_count == 0 {
                format!("{l_cap} failed to queue ({c_failed}{l_skip}): {l_err}")
            } else {
                format!("Queued {c_count} {l_kind}(s){l_skip}, {c_failed} failed: {l_err}")
            }
        } else {
            let l_kind = if c_upload { "上传" } else { "下载" };
            let l_skip = if c_skipped > 0 { format!(", 已跳过 {c_skipped} 项") } else { String::new() };
            if c_count == 0 {
                format!("{l_kind}任务创建失败 ({c_failed} 项{l_skip}): {l_err}")
            } else {
                format!("已加入 {c_count} 个{l_kind}任务{l_skip}, {c_failed} 项创建失败: {l_err}")
            }
        };
        show_notice(c_weak, NOTE_ERROR, l_msg);
        return;
    }
    if c_count == 0 && c_skipped > 0 {
        let z_msg = if is_en() {
            format!("Skipped {c_skipped} existing item(s); no new transfers queued")
        } else {
            format!("已跳过 {c_skipped} 个同名项, 未创建新任务")
        };
        show_notice(c_weak, NOTE_INFO, z_msg);
        return;
    }
    let z_msg = if is_en() {
        let l_kind = if c_upload { "upload" } else { "download" };
        format!(
            "Queued {c_count} {l_kind}(s){}",
            if c_skipped > 0 { format!(", {c_skipped} skipped") } else { String::new() }
        )
    } else {
        let l_kind = if c_upload { "上传" } else { "下载" };
        format!(
            "已加入 {c_count} 个{l_kind}任务{}",
            if c_skipped > 0 { format!(", 已跳过 {c_skipped} 个同名文件") } else { String::new() }
        )
    };
    show_notice(c_weak, NOTE_OK, z_msg);
}
// 单个标签的输入发送任务: 连续文本或原始字节合并为不超过 16 KiB 的块按序发送; 标签关闭后发送失败即结束.
async fn terminal_input_worker(
    c_backend: Arc<Backend>,
    c_weak: slint::Weak<AppWindow>,
    c_session: String,
    c_epochs: InputEpochs,
    mut c_rx: tokio::sync::mpsc::Receiver<(TerminalInputMsg, (u64, u64))>,
) {
    enum MergedInput {
        Text(String),
        RawBytes(Vec<u8>),
    }
    impl MergedInput {
        fn len(&self) -> usize {
            match self {
                Self::Text(c) => c.len(),
                Self::RawBytes(c) => c.len(),
            }
        }
        fn zeroize_buf(&mut self) {
            match self {
                Self::Text(c) => c.zeroize(),
                Self::RawBytes(c) => c.zeroize(),
            }
        }
    }
    let mut z_next = None;
    loop {
        let (z_msg, z_epoch) = match z_next.take() {
            Some(l_item) => l_item,
            None => match c_rx.recv().await {
                Some(l_item) => l_item,
                None => break,
            },
        };
        let mut z_buf = match z_msg {
            TerminalInputMsg::Close => break,
            TerminalInputMsg::Text(l_data) => MergedInput::Text(l_data),
            TerminalInputMsg::RawBytes(l_bytes) => MergedInput::RawBytes(l_bytes),
        };
        // 只合并同一代次、同一类型的连续输入; 新代次或异类消息留到下一轮.
        while z_buf.len() < 16384 {
            match (&mut z_buf, c_rx.try_recv()) {
                (MergedInput::Text(l_dst), Ok((TerminalInputMsg::Text(mut l_src), l_epoch))) if l_epoch == z_epoch => {
                    l_dst.push_str(&l_src);
                    l_src.zeroize();
                }
                (MergedInput::RawBytes(l_dst), Ok((TerminalInputMsg::RawBytes(mut l_src), l_epoch))) if l_epoch == z_epoch => {
                    l_dst.extend_from_slice(&l_src);
                    l_src.zeroize();
                }
                (_, Ok(l_item)) => {
                    z_next = Some(l_item);
                    break;
                }
                (_, Err(_)) => break,
            }
        }
        let mut z_offset = 0;
        while z_offset < z_buf.len() {
            if c_epochs.lock().unwrap().get(&c_session).copied().unwrap_or(0) != z_epoch.0 {
                break;
            }
            let (z_end, mut l_args) = match &z_buf {
                MergedInput::Text(l_data) => {
                    let mut l_end = (z_offset + 16384).min(l_data.len());
                    while !l_data.is_char_boundary(l_end) {
                        l_end -= 1;
                    }
                    (l_end, json!({"session_id": c_session, "data": &l_data[z_offset..l_end]}))
                }
                MergedInput::RawBytes(l_bytes) => {
                    let l_end = (z_offset + 16384).min(l_bytes.len());
                    (l_end, json!({"session_id": c_session, "raw_bytes": &l_bytes[z_offset..l_end]}))
                }
            };
            // 带终端代次的输入 (确认后的粘贴) 由后台核对, 终端期间重开过就拒绝.
            if z_epoch.1 != 0 {
                l_args["terminal"] = json!(z_epoch.1);
            }
            if let Err(err) = c_backend.call("write_terminal", l_args, Actor::User).await {
                let l_err = friendly_error(&format!("{err}"));
                show_notice(
                    c_weak.clone(),
                    NOTE_ERROR,
                    if is_en() { format!("Terminal input failed: {l_err}") } else { format!("终端输入失败: {l_err}") },
                );
                // 带终端代次的输入 (确认后的粘贴) 被拒多因终端已重开: 只丢弃这一段, 继续发送之后排队的按键;
                // 若实为标签已关闭, 下一条输入同样失败后再结束.
                if z_epoch.1 != 0 {
                    break;
                }
                // 其他错误 (如标签已关闭) 即结束本任务, 分发处随后清理; 再有输入时重新创建.
                z_buf.zeroize_buf();
                return;
            }
            z_offset = z_end;
            tokio::task::yield_now().await;
        }
        z_buf.zeroize_buf();
    }
}
fn build_mcp_prompt(c_url: &str, c_config: &str) -> String {
    let z_pretty = serde_json::from_str::<Value>(c_config)
        .ok()
        .and_then(|c| serde_json::to_string_pretty(&c).ok())
        .unwrap_or_else(|| c_config.to_owned());
    if is_en() {
        format!(
            "Please register my local HiPShell as an MCP server (Streamable HTTP). One-time setup.\n\n\
             - Name: hipshell\n- URL: {c_url}\n- No token, custom headers, or startup command required.\n\n\
             Configure for your client:\n\
             - Claude Code (including Claude Desktop Code): run `claude mcp add --transport http --scope user hipshell {c_url}` for all projects, \
             or write the JSON below into `.mcp.json` in the project root.\n\
             - Codex: add two lines to `~/.codex/config.toml`: `[mcp_servers.hipshell]` and `url = \"{c_url}\"`.\n\
             - Other clients (Cursor, etc.): add this JSON (`mcpServers` format) to your MCP config:\n{z_pretty}\n\n\
             Reload MCP and call `state` on `hipshell` to verify you can see the session list.\n\n\
             Notes: Keep HiPShell running while in use; no host IP, username, or password is needed; \
             only hosts with \"Allow AI (MCP) access to this host\" enabled in HiPShell can be accessed. Full usage is in the server instructions."
        )
    } else {
        format!(
            "请把本机的 HiPShell 注册为你的 MCP 服务器 (HTTP 方式, 即 Streamable HTTP). 只需配置一次.\n\n\
             - 名称: hipshell\n- 网址: {c_url}\n- 不需要令牌、请求头或启动命令.\n\n\
             按你所在的客户端登记:\n\
             - Claude Code (含 Claude Desktop 的 Code): 所有项目可用请运行 claude mcp add --transport http --scope user hipshell {c_url}; \
             只给当前项目用则在项目根目录的 .mcp.json 写入下面的 JSON.\n\
             - Codex: 在 ~/.codex/config.toml 加入两行: [mcp_servers.hipshell] 与 url = \"{c_url}\".\n\
             - 其他客户端 (Cursor 等): 写入其 MCP 配置文件, 通用 JSON (mcpServers 格式):\n{z_pretty}\n\n\
             登记后重新加载 MCP, 并调用 hipshell 的 state 工具确认能看到会话列表.\n\n\
             说明: 使用时 HiPShell 需要保持运行; 不需要服务器地址、账号或密码; \
             只有在 HiPShell 中勾选“允许 AI 操作此服务器”的服务器可以被操作. 具体用法在连接后的 instructions 中."
        )
    }
}
// MCP 设置页: 开关、端口草稿与运行状态; 运行中时生成网址、JSON 配置和交给 AI 的安装说明.
fn apply_mcp_settings(c_ui: &AppWindow, c_enabled: bool, c_port: u64, c_status: &std::result::Result<String, String>) {
    c_ui.set_mcp_enabled(c_enabled);
    c_ui.set_mcp_port(c_port as i32);
    c_ui.set_mcp_port_draft(c_port as i32);
    // 开关或端口变了, 作废在途自检并清空旧结论.
    MCP_CHECK_GEN.fetch_add(1, Ordering::AcqRel);
    c_ui.set_mcp_checking(false);
    c_ui.set_mcp_check_title("".into());
    c_ui.set_mcp_check_detail("".into());
    let Ok(z_url) = c_status else {
        c_ui.set_mcp_url("".into());
        c_ui.set_mcp_config("".into());
        c_ui.set_mcp_prompt("".into());
        c_ui.set_mcp_error(if c_enabled {
            c_status.as_ref().err().map(|c| friendly_error(c)).unwrap_or_default()
        } else {
            String::new()
        }.into());
        return;
    };
    let z_config = json!({"mcpServers":{"hipshell":{"type":"http","url":z_url}}}).to_string();
    let z_prompt = build_mcp_prompt(z_url, &z_config);
    c_ui.set_mcp_error("".into());
    c_ui.set_mcp_url(z_url.as_str().into());
    c_ui.set_mcp_config(z_config.into());
    c_ui.set_mcp_prompt(z_prompt.into());
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TerminalInputMsg {
    Text(String),
    RawBytes(Vec<u8>),
    Close,
}

// 标签 ID → 输入代次, 见终端输入分发处.
type InputEpochs = Arc<Mutex<HashMap<String, u64>>>;
// 终端输入总队列 (标签, 消息, (入队时的输入代次, 要求的终端代次)) 与代次表.
type InputQueue = (tokio::sync::mpsc::Sender<(String, TerminalInputMsg, (u64, u64))>, InputEpochs);

// 入队时记下该标签当前的输入代次; Close 表示标签已关闭. 队列满时返回 false.
// c_terminal: 非 0 时只写入该代次的终端 (后台核对), 0 为不限.
// 不限代次的输入 (普通按键、粘贴、常用命令) 按最近一次状态轮询看到的后台终端代次绑定: MCP 或后台重开终端时,
// 界面自己的输入代次不会变化, 靠它让按旧终端编码、排队中的输入不进入新终端.
static TERMINAL_GEN: std::sync::LazyLock<Mutex<HashMap<String, u64>>> = std::sync::LazyLock::new(Default::default);
fn enqueue_input_msg(c_queue: &InputQueue, c_session: String, c_msg: TerminalInputMsg, c_terminal: u64) -> bool {
    let z_epoch = c_queue.1.lock().unwrap().get(&c_session).copied().unwrap_or(0);
    let c_terminal = if c_terminal == 0 { TERMINAL_GEN.lock().unwrap().get(&c_session).copied().unwrap_or(0) } else { c_terminal };
    c_queue.0.try_send((c_session, c_msg, (z_epoch, c_terminal))).is_ok()
}

fn input_queue_full_notice() -> &'static str {
    t("终端输入队列已满, 请稍后重试", "Terminal input queue full; try again")
}

fn enqueue_or_warn(c_ui: &AppWindow, c_queue: &InputQueue, c_session: String, c_msg: TerminalInputMsg, c_terminal: u64) {
    if !enqueue_input_msg(c_queue, c_session, c_msg, c_terminal) {
        notify(c_ui, NOTE_WARN, input_queue_full_notice());
    }
}

fn unique_name_error(c_name: &str, c_upload: bool) -> String {
    if is_en() {
        format!(
            "Unable to generate a unique filename for {c_name}; {} cancelled",
            if c_upload { "upload" } else { "download" }
        )
    } else {
        format!(
            "无法为 {c_name} 生成可用的不重名目标, 已取消{}",
            if c_upload { "上传" } else { "下载" }
        )
    }
}

// 跨异步与事件循环释放原子忙标志的 RAII 守卫, 替代嵌套 tokio::spawn 防 panic 泄漏.
struct AtomicReleaseGuard(Arc<AtomicBool>);

impl Drop for AtomicReleaseGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_terminal_poll_result(
    c_ui: &AppWindow,
    c_terminal: anyhow::Result<TerminalView>,
    c_session: &str,
    c_state_code: i32,
    c_scroll: i32,
    c_selection: bool,
    c_resize: bool,
    c_resize_debouncing: bool,
    c_target_rows: u16,
    c_target_cols: u16,
    c_seen_key: Option<TerminalLastSeen>,
    c_sequence: &Mutex<(String, u64, i32)>,
    c_last_seen: &Mutex<Option<TerminalLastSeen>>,
    c_rerun: &AtomicBool,
    c_resize_failed: &AtomicBool,
) {
    match c_terminal {
        Ok(l_view) => {
            // 后台终端尺寸与界面不符 (同标签重连后新会话沿用了旧尺寸、调整落到了旧会话等) 时重新同步; 拖拽防抖中暂不触发.
            if c_state_code == 2
                && !c_resize_debouncing
                && (l_view.rows, l_view.cols) != (c_target_rows, c_target_cols)
            {
                c_resize_failed.store(true, Ordering::Release);
            }
            if apply_polled_terminal(c_ui, &l_view, c_session, c_scroll, c_sequence) {
                *c_last_seen.lock().unwrap() = None;
                c_rerun.store(true, Ordering::Release);
            } else if c_state_code == 2
                && !c_selection
                && !c_resize
                && !c_resize_debouncing
                && c_ui.get_active_session().as_str() == c_session
                && c_ui.get_terminal_scroll_offset() == c_scroll
                && !c_ui.get_selection_dragging()
                && (l_view.unchanged
                    || (l_view.scroll_offset as i32 == c_scroll
                        && (l_view.rows, l_view.cols) == (c_target_rows, c_target_cols)))
                && let Some(l_key) = c_seen_key
            {
                *c_last_seen.lock().unwrap() = Some(l_key);
            }
        }
        Err(_) => {
            if c_resize {
                c_resize_failed.store(true, Ordering::Release);
            }
            *c_last_seen.lock().unwrap() = None;
        }
    }
}

fn show_notice(c_weak: slint::Weak<AppWindow>, c_kind: i32, c_message: String) {
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(z_ui) = c_weak.upgrade() {
            notify(&z_ui, c_kind, c_message);
        }
    });
}
fn clear_secrets(c_args: &mut Value) {
    if let Some(Value::String(z_secret)) = c_args.get_mut("password") {
        z_secret.zeroize();
    }
    if let Some(Value::Array(z_answers)) = c_args.get_mut("answers") {
        for z_answer in z_answers {
            if let Value::String(z_secret) = z_answer {
                z_secret.zeroize();
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::backend::{TerminalRunData, TerminalView};
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Platform, PlatformError, WindowAdapter};
    use std::rc::Rc;

    thread_local! {
        static TEST_SOFTWARE_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
        static TEST_CLIPBOARD: RefCell<String> = const { RefCell::new(String::new()) };
    }

    struct TestPlatform;

    impl Platform for TestPlatform {
        fn create_window_adapter(&self) -> std::result::Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(TEST_SOFTWARE_WINDOW.with_borrow(|c| {
                c.clone().unwrap_or_else(|| MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer))
            }))
        }

        fn set_clipboard_text(&self, c_text: &str, _c_clipboard: slint::platform::Clipboard) {
            TEST_CLIPBOARD.with_borrow_mut(|c| {
                c.clear();
                c.push_str(c_text);
            });
        }

        fn clipboard_text(&self, _c_clipboard: slint::platform::Clipboard) -> Option<String> {
            Some(TEST_CLIPBOARD.with_borrow(Clone::clone))
        }
    }

    pub(crate) fn init_test_window(c_width: u32, c_height: u32) -> (AppWindow, Rc<MinimalSoftwareWindow>) {
        let z_window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        z_window.set_size(slint::PhysicalSize::new(c_width, c_height));
        TEST_SOFTWARE_WINDOW.set(Some(z_window.clone()));
        let _ = slint::platform::set_platform(Box::new(TestPlatform));
        let z_ui = AppWindow::new().expect("创建测试窗口失败");
        (z_ui, z_window)
    }

    #[test]
    fn file_panel_keeps_height_during_loading_and_error() {
        let (z_ui, z_window) = init_test_window(1200, 760);
        z_ui.set_active_session("s1".into());
        z_ui.set_active_session_empty(false);
        z_ui.set_active_state(2);
        z_ui.set_active_connected(true);
        z_ui.set_remote_ready(true);
        z_ui.set_browse_path("/root/soft/mev/debuglog".into());
        z_ui.set_bottom_page(0);
        z_ui.set_bottom_collapsed(false);
        z_ui.set_bottom_height(240.0);

        let mut z_buf = vec![slint::platform::software_renderer::Rgb565Pixel(0); 1200 * 760];
        let mut z_render = || {
            for _ in 0..3 {
                slint::platform::update_timers_and_animations();
                z_window.draw_if_needed(|renderer| {
                    renderer.render(&mut z_buf, 1200);
                });
            }
        };

        z_render();
        let z_idle_tree = z_ui.get_tree_view_height();
        let z_idle_file = z_ui.get_file_view_height();
        assert!(z_idle_tree > 150.0, "idle tree height unexpected: {z_idle_tree}");
        assert!(z_idle_file > 120.0, "idle file height unexpected: {z_idle_file}");

        // 模拟目录树非空时进入子目录 (截图场景: 右侧文件区显示 LoadingMask).
        let z_tree = ModelRc::new(VecModel::from(vec![
            DirectoryRow { name: ".ssh".into(), path: "/root/.ssh".into(), depth: 0, expanded: false },
            DirectoryRow { name: "soft".into(), path: "/root/soft".into(), depth: 0, expanded: true },
        ]));
        z_ui.set_directory_tree(z_tree);
        z_ui.set_file_loading_path("/root/soft/mev/debuglog".into());
        z_render();
        let z_loading_tree = z_ui.get_tree_view_height();
        let z_loading_file = z_ui.get_file_view_height();
        assert!(
            (z_loading_tree - z_idle_tree).abs() < 2.0,
            "加载中(非空目录树)目录树高度塌陷: idle={z_idle_tree}, loading={z_loading_tree}"
        );
        assert!(
            (z_loading_file - z_idle_file).abs() < 2.0,
            "加载中(非空目录树)文件列表高度塌陷: idle={z_idle_file}, loading={z_loading_file}"
        );

        // 模拟首次加载 (左右两侧同时显示 LoadingMask).
        z_ui.set_directory_tree(ModelRc::default());
        z_render();
        let z_first_tree = z_ui.get_tree_view_height();
        let z_first_file = z_ui.get_file_view_height();
        assert!(
            (z_first_tree - z_idle_tree).abs() < 2.0,
            "首次加载目录树高度塌陷: idle={z_idle_tree}, loading={z_first_tree}"
        );
        assert!(
            (z_first_file - z_idle_file).abs() < 2.0,
            "首次加载文件列表高度塌陷: idle={z_idle_file}, loading={z_first_file}"
        );

        // 模拟目录读取失败显示 show-file-error.
        z_ui.set_file_loading_path("".into());
        z_ui.set_remote_ready(false);
        z_ui.set_file_error("permission denied".into());
        z_ui.set_file_error_key("s1\n/root/soft/mev/debuglog".into());
        z_render();
        let z_error_tree = z_ui.get_tree_view_height();
        let z_error_file = z_ui.get_file_view_height();
        assert!(
            (z_error_tree - z_idle_tree).abs() < 2.0,
            "错误态目录树高度异常: idle={z_idle_tree}, error={z_error_tree}"
        );
        assert!(
            (z_error_file - z_idle_file).abs() < 2.0,
            "错误态文件列表高度异常: idle={z_idle_file}, error={z_error_file}"
        );

        // 模拟断开连接显示 file-hint (树与列表同时显示居中提示).
        z_ui.set_file_error("".into());
        z_ui.set_active_state(0);
        z_render();
        let z_offline_tree = z_ui.get_tree_view_height();
        let z_offline_file = z_ui.get_file_view_height();
        assert!(
            (z_offline_tree - z_idle_tree).abs() < 2.0,
            "断开态目录树高度异常: idle={z_idle_tree}, offline={z_offline_tree}"
        );
        assert!(
            (z_offline_file - z_idle_file).abs() < 2.0,
            "断开态文件列表高度异常: idle={z_idle_file}, offline={z_offline_file}"
        );
    }

    #[test]
    fn transfer_speed_and_percent_clamp_contract() {
        assert_eq!(sanitize_transfer_speed(1_500_000.0), 1_500_000.0);
        assert_eq!(sanitize_transfer_speed(0.0), 0.0);
        assert_eq!(sanitize_transfer_speed(-10.0), 0.0);
        assert_eq!(sanitize_transfer_speed(f64::NAN), 0.0);
        assert_eq!(sanitize_transfer_speed(f64::INFINITY), 0.0);

        assert_eq!(transfer_display_percent("running", -1.0), 0.0);
        assert_eq!(transfer_display_percent("running", 0.509), 50.0);
        assert_eq!(transfer_display_percent("running", 0.996), 99.0);
        assert_eq!(transfer_display_percent("running", 1.0), 99.0);
        assert_eq!(transfer_display_percent("retrying", 1.0), 99.0);
        assert_eq!(transfer_display_percent("completed", 1.0), 100.0);
    }

    #[test]
    fn completed_transfer_note_distinguishes_file_and_directory() {
        assert_eq!(completed_transfer_note(false, false), "");
        assert_eq!(completed_transfer_note(true, false), "");
        let z_dir_note = completed_transfer_note(true, true);
        let z_file_note = completed_transfer_note(false, true);
        assert_ne!(z_dir_note, z_file_note);
        if is_en() {
            assert_eq!(z_dir_note, " · skipped");
            assert_eq!(z_file_note, " · warning");
        } else {
            assert_eq!(z_dir_note, " · 有跳过项");
            assert_eq!(z_file_note, " · 存在警告");
        }
    }

    #[test]
    fn extract_active_upload_and_download_targets_filters_states_and_dirs() {
        let z_state = json!({
            "sessions": [
                {"session_id": "s1", "connection_id": "c1"},
                {"session_id": "s2", "connection_id": "c1"},
                {"session_id": "s3", "connection_id": "c2"}
            ],
            "tasks": [
                {"kind": "download", "status": "queued", "local": "/tmp/a.bin"},
                {"kind": "download", "status": "preparing", "local": "/tmp/b.bin"},
                {"kind": "download", "status": "running", "local": "/tmp/c.bin"},
                {"kind": "download", "status": "retrying", "local": "/tmp/d.bin"},
                {"kind": "download", "status": "cancelling", "local": "/tmp/e.bin"},
                {"kind": "download", "status": "completed", "local": "/tmp/done.bin"},
                {"kind": "download", "status": "failed", "local": "/tmp/fail.bin"},
                {"kind": "download", "status": "cancelled", "local": "/tmp/cancel.bin"},
                {"kind": "upload", "status": "running", "session_id": "s1", "connection_id": "c1", "label": "/data/u1.bin"},
                {"kind": "upload", "status": "queued", "session_id": "s2", "connection_id": "c1", "label": "/data/u2.bin"},
                {"kind": "upload", "status": "cancelling", "session_id": "s1", "connection_id": "c1", "label": "/data/u3.bin"},
                {"kind": "upload", "status": "running", "session_id": "s1", "connection_id": "c1", "label": "/data/sub/nested.bin"},
                {"kind": "upload", "status": "running", "session_id": "s3", "connection_id": "c2", "label": "/data/other_host.bin"},
                {"kind": "upload", "status": "completed", "session_id": "s1", "connection_id": "c1", "label": "/data/done.bin"}
            ]
        });
        let z_downs = extract_active_download_paths(&z_state);
        assert_eq!(z_downs.len(), 5);
        let z_ups = extract_active_upload_names(&z_state, "s1", "/data/");
        assert!(z_ups.contains("u1.bin"));
        assert!(z_ups.contains("u2.bin"));
        assert!(z_ups.contains("u3.bin"));
        assert!(!z_ups.contains("nested.bin"));
        assert!(!z_ups.contains("other_host.bin"));
        assert!(!z_ups.contains("done.bin"));
    }

    #[test]
    fn local_download_conflict_and_keep_both_avoids_inflight_and_disk() {
        let z_dir = std::env::temp_dir().join(format!("hipshell_ui_conflict_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&z_dir);
        std::fs::create_dir_all(&z_dir).expect("创建临时测试目录失败");
        std::fs::write(z_dir.join("disk.txt"), b"x").expect("写入测试文件失败");

        let z_inflight = vec![
            z_dir.join("live.txt"),
            z_dir.join("live (1).txt"),
            z_dir.join("disk (1).txt"),
        ];
        // 多选/默认目录模式: 同时识别磁盘已存在文件与在途下载目标.
        let z_plan = inspect_local_download_conflicts(
            vec![z_dir.join("disk.txt"), z_dir.join("live.txt"), z_dir.join("fresh.txt")],
            &[false, false, false],
            &z_dir,
            true,
            &z_inflight,
        )
        .expect("规划冲突失败");
        assert_eq!(z_plan.conflict_flags, vec![true, true, false]);
        assert_eq!(z_plan.conflict_labels.len(), 2);
        assert!(z_plan.conflict_labels[1].contains("live.txt"));

        // KeepBoth 同时避开磁盘文件与在途目标 (包括新建的 live (2).txt 并发在途).
        let z_latest_inflight = vec![z_dir.join("live (2).txt")];
        let (z_resolved, z_renamed) = resolve_local_keep_both(
            z_plan.targets,
            &[false, false, false],
            &z_plan.conflict_flags,
            &z_dir,
            true,
            z_plan.seen,
            z_plan.inflight,
            &z_latest_inflight,
        )
        .expect("生成保留两者名称失败");
        assert_eq!(z_renamed, vec![true, true, false]);
        assert_eq!(z_resolved[0].file_name().and_then(|c| c.to_str()), Some("disk (2).txt"));
        assert_eq!(z_resolved[1].file_name().and_then(|c| c.to_str()), Some("live (3).txt"));
        assert_eq!(z_resolved[2].file_name().and_then(|c| c.to_str()), Some("fresh.txt"));

        // 单文件另存为模式 (c_check_disk = false): 磁盘文件不重复询问, 在途下载目标必须拦截.
        let z_single_disk = inspect_local_download_conflicts(
            vec![z_dir.join("disk.txt")],
            &[false],
            &z_dir,
            false,
            &z_inflight,
        )
        .expect("规划单文件磁盘覆盖失败");
        assert_eq!(z_single_disk.conflict_flags, vec![false]);

        let z_single_live = inspect_local_download_conflicts(
            vec![z_dir.join("live.txt")],
            &[false],
            &z_dir,
            false,
            &z_inflight,
        )
        .expect("规划单文件在途冲突失败");
        assert_eq!(z_single_live.conflict_flags, vec![true]);

        let _ = std::fs::remove_dir_all(&z_dir);
    }

    #[test]
    fn remote_keep_both_incremental_probe_skips_taken_and_handles_errors() {
        let z_rt = tokio::runtime::Builder::new_current_thread().build().expect("创建测试运行时失败");
        z_rt.block_on(async {
            // 远端已有 a (1).txt..a (10).txt (需两轮探测), b (1).txt 已在 taken (如在途上传或截断列表), c.txt 无冲突.
            let z_remote = (1..=10)
                .map(|i| format!("a ({i}).txt"))
                .collect::<std::collections::HashSet<_>>();
            let mut z_names = vec!["a.txt".to_owned(), "b.txt".to_owned(), "c.txt".to_owned()];
            let z_is_dirs = vec![false, false, false];
            let z_need_rename = vec![true, true, false];
            let mut z_taken = std::collections::HashSet::from([
                "a.txt".to_owned(),
                "b.txt".to_owned(),
                "b (1).txt".to_owned(),
            ]);
            let mut z_reserved = z_names.iter().cloned().collect::<std::collections::HashSet<_>>();
            let mut z_rounds = 0usize;
            resolve_remote_unique_names(
                &mut z_names,
                &z_is_dirs,
                &z_need_rename,
                &mut z_taken,
                &mut z_reserved,
                |c_batch| {
                    z_rounds += 1;
                    let l_hits = c_batch
                        .into_iter()
                        .filter(|c| z_remote.contains(c))
                        .collect::<std::collections::HashSet<_>>();
                    async move { Ok(l_hits) }
                },
            )
            .await
            .expect("增量探测失败");
            assert_eq!(z_names, vec!["a (11).txt", "b (2).txt", "c.txt"]);
            assert_eq!(z_rounds, 2);

            // 探测超时必须显式报错, 不静默退化.
            let mut z_timeout_names = vec!["x.txt".to_owned()];
            let mut z_timeout_taken = std::collections::HashSet::from(["x.txt".to_owned()]);
            let mut z_timeout_reserved = std::collections::HashSet::from(["x.txt".to_owned()]);
            let z_err = resolve_remote_unique_names(
                &mut z_timeout_names,
                &[false],
                &[true],
                &mut z_timeout_taken,
                &mut z_timeout_reserved,
                |_| async { Err(RemoteNameCheckError::Timeout) },
            )
            .await;
            assert!(matches!(z_err, Err(RemoteUniqueError::Timeout)));
        });
    }

    fn test_run(c_row: i32, c_col: i32, c_text: &str) -> TerminalRun {
        TerminalRun {
            row: c_row,
            col: c_col,
            cells: c_text.len().max(1) as i32,
            text: c_text.into(),
            block: 0,
            fg: slint::Color::from_rgb_u8(206, 205, 195),
            bg: slint::Color::from_rgb_u8(16, 15, 15),
            fg_default: true,
            bg_default: true,
            inverse: false,
            bold: false,
            underline: false,
            dim: false,
            italic: false,
        }
    }

    fn assert_runs_model_invariant(c_model: &TerminalRunsModel, c_expected: &[(i32, i32, &str)]) {
        let z_rows = c_model.rows.borrow();
        let z_slots = c_model.slots.borrow();
        assert_eq!(z_rows.len(), c_expected.len());
        assert_eq!(z_slots.len(), z_rows.len());
        for (i, l_run) in z_rows.iter().enumerate() {
            assert_eq!(z_slots.get(&(l_run.row, l_run.col)), Some(&i));
        }
        let mut z_actual = z_rows
            .iter()
            .map(|c| (c.row, c.col, c.text.to_string()))
            .collect::<Vec<_>>();
        z_actual.sort();
        let mut z_want = c_expected
            .iter()
            .map(|(r, c, t)| (*r, *c, (*t).to_owned()))
            .collect::<Vec<_>>();
        z_want.sort();
        assert_eq!(z_actual, z_want);
    }

    #[test]
    fn terminal_runs_model_slot_reuse_and_tail_only_notifications() {
        let z_model = TerminalRunsModel::new(vec![
            test_run(10, 0, "line10"),
            test_run(11, 0, "line11"),
            test_run(12, 0, "line12"),
            test_run(13, 0, "line13"),
            test_run(14, 0, "line14"),
        ]);
        assert_runs_model_invariant(
            &z_model,
            &[(10, 0, "line10"), (11, 0, "line11"), (12, 0, "line12"), (13, 0, "line13"), (14, 0, "line14")],
        );

        // 滚屏 2 行 (10, 11 消失; 12, 13, 14 存活; 15, 16 新增): 存活槽 2/3/4 零通知, 仅原地复用槽 0/1, 绝无头部删除.
        let z_s1 = z_model.update_with_stats(vec![
            test_run(12, 0, "line12"),
            test_run(13, 0, "line13"),
            test_run(14, 0, "line14"),
            test_run(15, 0, "line15"),
            test_run(16, 0, "line16"),
        ]);
        assert!(!z_s1.reset);
        assert_eq!(z_s1.added, None);
        assert_eq!(z_s1.removed, None);
        assert_eq!(z_s1.changed, vec![0, 1]);
        assert_eq!(z_model.slots.borrow().get(&(12, 0)), Some(&2));
        assert_eq!(z_model.slots.borrow().get(&(13, 0)), Some(&3));
        assert_eq!(z_model.slots.borrow().get(&(14, 0)), Some(&4));
        assert_runs_model_invariant(
            &z_model,
            &[(12, 0, "line12"), (13, 0, "line13"), (14, 0, "line14"), (15, 0, "line15"), (16, 0, "line16")],
        );

        // 同键局部内容变更: 仅槽 3 发出 row_changed(3), 其余槽位零变更.
        let z_s2 = z_model.update_with_stats(vec![
            test_run(12, 0, "line12"),
            test_run(13, 0, "edited"),
            test_run(14, 0, "line14"),
            test_run(15, 0, "line15"),
            test_run(16, 0, "line16"),
        ]);
        assert_eq!(z_s2.changed, vec![3]);
        assert_eq!(z_s2.added, None);
        assert_eq!(z_s2.removed, None);

        // 扩容 5 -> 7: 存活 5 槽零变更, 仅尾部 row_added(5, 2).
        let z_s3 = z_model.update_with_stats(vec![
            test_run(12, 0, "line12"),
            test_run(13, 0, "edited"),
            test_run(14, 0, "line14"),
            test_run(15, 0, "line15"),
            test_run(16, 0, "line16"),
            test_run(17, 0, "line17"),
            test_run(18, 0, "line18"),
        ]);
        assert!(z_s3.changed.is_empty());
        assert_eq!(z_s3.added, Some((5, 2)));
        assert_eq!(z_s3.removed, None);

        // 缩容 7 -> 4: 保留槽 2 (row 12) 与槽 3 (row 13) 不动, 尾部槽 5/6 (row 17/18) 搬入空槽 0/1, 仅尾部 row_removed(4, 3).
        let z_s4 = z_model.update_with_stats(vec![
            test_run(12, 0, "line12"),
            test_run(13, 0, "edited"),
            test_run(17, 0, "line17"),
            test_run(18, 0, "line18"),
        ]);
        assert!(!z_s4.reset);
        assert_eq!(z_s4.added, None);
        assert_eq!(z_s4.removed, Some((4, 3)));
        assert_eq!(z_s4.changed, vec![0, 1]);
        assert_eq!(z_model.slots.borrow().get(&(12, 0)), Some(&2));
        assert_eq!(z_model.slots.borrow().get(&(13, 0)), Some(&3));
        assert_runs_model_invariant(
            &z_model,
            &[(12, 0, "line12"), (13, 0, "edited"), (17, 0, "line17"), (18, 0, "line18")],
        );

        // 清空走 reset, 空模型再填入走 row_added(0, len).
        let z_s5 = z_model.update_with_stats(Vec::new());
        assert!(z_s5.reset);
        assert_eq!(z_model.row_count(), 0);
        assert!(z_model.slots.borrow().is_empty());

        let z_s6 = z_model.update_with_stats(vec![test_run(0, 0, "fresh")]);
        assert_eq!(z_s6.added, Some((0, 1)));
        assert_runs_model_invariant(&z_model, &[(0, 0, "fresh")]);
    }

    #[test]
    fn prev_task_status_map_and_state_section_diff_contract() {
        // 构造 2500 条任务验证 O(T) 状态索引提取准确性.
        let z_prev_tasks = (0..2500)
            .map(|i| json!({"task_id": format!("t{i}"), "status": if i == 100 || i == 2499 { "running" } else { "completed" }}))
            .collect::<Vec<_>>();
        let z_prev = json!({
            "connections": [{"id": "c1", "name": "srv"}],
            "proxies": [],
            "settings": {"connection_groups": ["默认"], "recent_connections": []},
            "quick_commands": [{"id": "q1", "name": "ls", "group": "默认", "command": "ls"}],
            "command_groups": ["默认"],
            "quick_commands_error": "",
            "sessions": [{"session_id": "s1", "status": "connected", "latency_ms": 12}],
            "active_session_id": "s1",
            "tasks": z_prev_tasks,
            "mcp_status": {"running": true, "activity": []}
        });
        let z_map = build_prev_task_statuses(&z_prev);
        assert_eq!(z_map.len(), 2500);
        assert_eq!(z_map.get("t100"), Some(&"running"));
        assert_eq!(z_map.get("t2499"), Some(&"running"));
        assert_eq!(z_map.get("t0"), Some(&"completed"));
        assert_eq!(z_map.get("missing"), None);

        // 首次应用 (None 或 Null) 全分段重建.
        assert_eq!(
            diff_state_sections(None, &z_prev, false),
            StateSections { connections: true, commands: true, sessions: true, tasks: true }
        );
        assert_eq!(
            diff_state_sections(Some(&Value::Null), &z_prev, false),
            StateSections { connections: true, commands: true, sessions: true, tasks: true }
        );

        // 仅 mcp_status 变化: 4 个业务分段全部跳过.
        let mut z_mcp_only = z_prev.clone();
        z_mcp_only["mcp_status"]["running"] = json!(false);
        assert_eq!(
            diff_state_sections(Some(&z_prev), &z_mcp_only, false),
            StateSections { connections: false, commands: false, sessions: false, tasks: false }
        );

        // 仅会话动态变化 (延迟/监控采样): 静态连接/命令与 2500 条任务分段全部跳过.
        let mut z_session_only = z_prev.clone();
        z_session_only["sessions"][0]["latency_ms"] = json!(18);
        assert_eq!(
            diff_state_sections(Some(&z_prev), &z_session_only, false),
            StateSections { connections: false, commands: false, sessions: true, tasks: false }
        );

        // 仅任务进度变化或跨午夜: 静态连接/命令与会话分段全部跳过.
        let mut z_task_only = z_prev.clone();
        z_task_only["tasks"][100]["status"] = json!("completed");
        assert_eq!(
            diff_state_sections(Some(&z_prev), &z_task_only, false),
            StateSections { connections: false, commands: false, sessions: false, tasks: true }
        );
        assert_eq!(
            diff_state_sections(Some(&z_prev), &z_prev, true),
            StateSections { connections: false, commands: false, sessions: false, tasks: true }
        );

        // 仅常用命令变化: 只重建 commands 分段.
        let mut z_cmd_only = z_prev.clone();
        z_cmd_only["quick_commands"][0]["name"] = json!("ll");
        assert_eq!(
            diff_state_sections(Some(&z_prev), &z_cmd_only, false),
            StateSections { connections: false, commands: true, sessions: false, tasks: false }
        );

        // 仅代理变化: 只重建 connections 分段.
        let mut z_proxy_only = z_prev.clone();
        z_proxy_only["proxies"] = json!([{"id": "p1", "name": "p"}]);
        assert_eq!(
            diff_state_sections(Some(&z_prev), &z_proxy_only, false),
            StateSections { connections: true, commands: false, sessions: false, tasks: false }
        );
    }

    fn test_file_row(c_idx: usize) -> FileRow {
        FileRow {
            path: format!("/data/f{c_idx}").into(),
            label: format!("文件 f{c_idx} 1 B").into(),
            directory: false,
            selected: false,
            name: format!("f{c_idx}").into(),
            icon: 2,
            size_text: "1 B".into(),
            size_bytes: "1".into(),
            kind_text: "文件".into(),
            modified_text: "2026-01-01 00:00".into(),
            permissions: "-rw-r--r--".into(),
            mode: 0o644,
            owner: "0/0".into(),
        }
    }

    #[test]
    fn file_selection_tracker_o1_in_place_and_details_diff() {
        let z_rows = (0..500).map(test_file_row).collect::<Vec<_>>();
        let z_vec = Rc::new(VecModel::from(z_rows));
        let mut z_tracker = FileSelectionTracker::default();

        // 单击仅更新 1 行; 换选另一行仅更新 2 行 (旧取消 + 新选中).
        assert_eq!(z_tracker.select(&z_vec, "/data/f10", "", false, false, false), Some(1));
        assert_eq!(z_tracker.selected_paths(), vec!["/data/f10"]);
        assert!(z_vec.row_data(10).unwrap().selected);

        assert_eq!(z_tracker.select(&z_vec, "/data/f250", "/data/f10", false, false, false), Some(2));
        assert_eq!(z_tracker.selected_paths(), vec!["/data/f250"]);
        assert!(!z_vec.row_data(10).unwrap().selected);
        assert!(z_vec.row_data(250).unwrap().selected);

        // 右键命中已选行保持现状 (None, 0 更新); Ctrl 切换新增 1 行仅更新 1 行.
        assert_eq!(z_tracker.select(&z_vec, "/data/f250", "/data/f250", false, false, true), None);
        assert_eq!(z_tracker.select(&z_vec, "/data/f300", "/data/f250", true, false, false), Some(1));
        assert_eq!(z_tracker.selected_paths(), vec!["/data/f250", "/data/f300"]);

        // Shift 区间选 250..=253: 仅取消 300 (1) + 选中 251..=253 (3) = 4 行更新.
        assert_eq!(z_tracker.select(&z_vec, "/data/f253", "/data/f250", false, true, false), Some(4));
        assert_eq!(
            z_tracker.selected_paths(),
            vec!["/data/f250", "/data/f251", "/data/f252", "/data/f253"]
        );
        assert!(!z_vec.row_data(300).unwrap().selected);

        // 清除选区仅更新当前已选的 4 行; 全选后再次全选为 0 更新.
        assert_eq!(z_tracker.clear_all(&z_vec), 4);
        assert!(z_tracker.selected_paths().is_empty());
        assert_eq!(z_tracker.select_all(&z_vec), 500);
        assert_eq!(z_tracker.select_all(&z_vec), 0);

        // file_details 仅对 owner 或 modified_text 实际变化的 2 行调用 set_row_data.
        let z_model = ModelRc::from(z_vec.clone());
        let z_v0 = json!({"name": "f0", "owner": "0/0", "modified_text": "2026-01-01 00:00:00"});
        let z_v1 = json!({"name": "f1", "owner": "root/root", "modified_text": "2026-01-01 00:00:00"});
        let z_v2 = json!({"name": "f2", "owner": "0/0", "modified_text": "2026-06-01 12:34:56"});
        let mut z_details = HashMap::new();
        z_details.insert("f0", &z_v0);
        z_details.insert("f1", &z_v1);
        z_details.insert("f2", &z_v2);
        assert_eq!(apply_file_details_rows(&z_model, &z_details), 2);
        assert_eq!(z_vec.row_data(1).unwrap().owner.as_str(), "root/root");
        assert_eq!(z_vec.row_data(2).unwrap().modified_text.as_str(), "2026-06-01 12:34");
        assert_eq!(apply_file_details_rows(&z_model, &z_details), 0);
    }

    #[test]
    fn idle_poll_early_return_and_selection_baseline_contract() {
        let z_key = ("s1".to_owned(), 1u64, 42u64, 24u16, 80u16, 0i32);
        let z_scrolled = ("s1".to_owned(), 1u64, 42u64, 24u16, 80u16, 25i32);
        let z_scrolled_other = ("s1".to_owned(), 1u64, 42u64, 24u16, 80u16, 26i32);
        assert!(can_skip_idle_terminal_poll(2, false, false, false, Some(&z_key), Some(&z_key)));
        assert!(can_skip_idle_terminal_poll(2, false, false, false, Some(&z_scrolled), Some(&z_scrolled)));
        assert!(!can_skip_idle_terminal_poll(2, false, false, false, Some(&z_scrolled_other), Some(&z_scrolled)));
        assert!(!can_skip_idle_terminal_poll(2, false, false, false, Some(&z_scrolled), Some(&z_key)));
        assert!(!can_skip_idle_terminal_poll(3, false, false, false, Some(&z_key), Some(&z_key)));
        assert!(!can_skip_idle_terminal_poll(2, true, false, false, Some(&z_key), Some(&z_key)));
        assert!(!can_skip_idle_terminal_poll(2, false, true, false, Some(&z_key), Some(&z_key)));
        assert!(!can_skip_idle_terminal_poll(2, false, false, true, Some(&z_key), Some(&z_key)));
        assert!(!can_skip_idle_terminal_poll(2, false, false, false, None, Some(&z_key)));
        let z_reconnected = ("s1".to_owned(), 2u64, 42u64, 24u16, 80u16, 0i32);
        assert!(!can_skip_idle_terminal_poll(2, false, false, false, Some(&z_reconnected), Some(&z_key)));

        let (z_ui, _z_win) = init_test_window(1200, 760);
        z_ui.set_active_session("s1".into());
        z_ui.set_active_state(2);
        let z_seq = Mutex::new((String::new(), u64::MAX, -1));
        let z_make_view = |c_seq: u64, c_text_included: bool, c_text: &str| TerminalView {
            unchanged: false,
            seq: c_seq,
            rows: 24,
            cols: 80,
            cursor_row: 0,
            cursor_col: 0,
            alternate_screen: false,
            bracketed_paste: false,
            application_cursor: false,
            hide_cursor: false,
            modified_keys: 0,
            cursor_shape: 0,
            mouse: 0,
            mouse_tracking: 0,
            history_lines: 10,
            history_base: 52,
            evicted_rows: 42,
            scroll_offset: 0,
            has_content: true,
            text_included: c_text_included,
            text: c_text.to_owned(),
            runs: vec![TerminalRunData {
                row: 52,
                col: 0,
                cells: 5,
                text: "hello".into(),
                fg: TerminalColor::Default,
                bg: TerminalColor::Default,
                fg_default: true,
                bg_default: true,
                inverse: false,
                bold: false,
                underline: false,
                dim: false,
                italic: false,
            }],
            clipboard: None,
            cwd: None,
        };

        // 常规帧按需跳过 text: 仍正确更新 evicted_rows 与 has_terminal_content.
        assert!(!apply_polled_terminal(&z_ui, &z_make_view(1, false, ""), "s1", 0, &z_seq));
        assert_eq!(z_ui.get_terminal_evicted_rows(), 42);
        assert!(z_ui.get_has_terminal_content());
        assert!(z_ui.get_terminal_text().is_empty());

        // 模拟 select_terminal_cells 建立选区并写入 SELECTION_SPANS_BASELINE.
        z_ui.set_selection_spans(ModelRc::new(VecModel::from(vec![SelectionSpan { row: 0, col: 0, cells: 5 }])));
        z_ui.set_selected_terminal_text("hello".into());
        SELECTION_SPANS_BASELINE.set(Some("hello".into()));

        // 在途旧请求未携带 text: 不得误清新建选区, 且返回 true 触发一次带 text 补读.
        assert!(apply_polled_terminal(&z_ui, &z_make_view(2, false, ""), "s1", 0, &z_seq));
        assert_eq!(z_ui.get_selection_spans().row_count(), 1);
        assert_eq!(z_ui.get_selected_terminal_text().as_str(), "hello");

        // 带 text 帧到达且选区处文字未变: 保留选区.
        assert!(!apply_polled_terminal(&z_ui, &z_make_view(3, true, "hello world\nline2"), "s1", 0, &z_seq));
        assert_eq!(z_ui.get_selection_spans().row_count(), 1);
        assert_eq!(z_ui.get_selected_terminal_text().as_str(), "hello");

        // 选区处文字改变: 自动清除选区与基准.
        assert!(!apply_polled_terminal(&z_ui, &z_make_view(4, true, "other world\nline2"), "s1", 0, &z_seq));
        assert_eq!(z_ui.get_selection_spans().row_count(), 0);
        assert!(z_ui.get_selected_terminal_text().is_empty());
        assert!(SELECTION_SPANS_BASELINE.with_borrow(Option::is_none));
    }

    #[test]
    fn terminal_wheel_steps_per_mode_and_resets_on_reverse() {
        let (z_ui, z_window) = init_test_window(1200, 760);
        z_ui.set_is_macos(false);
        z_ui.set_active_session("s1".into());
        z_ui.set_active_session_empty(false);
        z_ui.set_active_state(2);
        z_ui.set_active_connected(true);
        z_ui.set_terminal_display_rows(40);
        z_ui.set_terminal_display_cols(120);
        z_ui.set_wheel_notch(96.0);

        let z_recorded = Rc::new(RefCell::new(Vec::<i32>::new()));
        let z_sink = z_recorded.clone();
        z_ui.on_terminal_wheel(move |c_lines, _, _, _| {
            z_sink.borrow_mut().push(c_lines);
            true
        });

        let mut z_buf = vec![slint::platform::software_renderer::Rgb565Pixel(0); 1200 * 760];
        let mut z_render = || {
            slint::platform::update_timers_and_animations();
            z_window.draw_if_needed(|renderer| {
                renderer.render(&mut z_buf, 1200);
            });
        };
        z_render();

        let z_pos = slint::LogicalPosition::new(300.0, 200.0);
        let z_scroll = |c_dy: f32| {
            z_window.dispatch_event(slint::platform::WindowEvent::PointerScrolled {
                position: z_pos,
                delta_x: 0.0,
                delta_y: c_dy,
            });
        };

        // 1) 远端鼠标上报模式 (tmux): 单格 96px 精确发 1 次事件, 触控板细小增量累计满 1 格再发, 反向时立即清零残留.
        z_ui.set_mouse_mode(2);
        z_ui.set_mouse_tracking(3);
        z_ui.set_alternate_screen(true);
        z_scroll(96.0);
        z_scroll(-96.0);
        z_scroll(40.0);
        z_scroll(40.0);
        z_scroll(40.0); // 累计 120 -> 发 +1, 留 +24
        z_scroll(-96.0); // 反向清零 +24, 立即发 -1
        assert_eq!(*z_recorded.borrow(), vec![1, -1, 1, -1]);

        // 2) 备用屏无鼠标上报 (less/man): Windows 按每系统行 32px 发送 3 行方向键.
        z_recorded.borrow_mut().clear();
        z_ui.set_mouse_mode(0);
        z_ui.set_mouse_tracking(0);
        z_scroll(96.0);
        z_scroll(-96.0);
        assert_eq!(*z_recorded.borrow(), vec![3, -3]);

        // 3) macOS 鼠标上报模式按默认 60px/格发 1 次事件.
        z_recorded.borrow_mut().clear();
        z_ui.set_is_macos(true);
        z_ui.set_wheel_notch(60.0);
        z_ui.set_mouse_mode(2);
        z_ui.set_mouse_tracking(3);
        z_scroll(60.0);
        assert_eq!(*z_recorded.borrow(), vec![1]);

        // 4) 本地列表收到 PointerScrolled (Windows 接管路径) 立即单帧滚动到位, 不依赖 180ms 动画推进.
        z_ui.set_is_macos(false);
        z_ui.set_remote_ready(true);
        z_ui.set_bottom_page(0);
        z_ui.set_bottom_collapsed(false);
        z_ui.set_bottom_height(240.0);
        let z_files = (0..40)
            .map(|i| FileRow {
                name: format!("file_{i:02}.log").into(),
                path: format!("/tmp/file_{i:02}.log").into(),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        z_ui.set_files(ModelRc::new(VecModel::from(z_files)));
        z_ui.set_file_scroll_y(0.0);
        z_render();
        z_window.dispatch_event(slint::platform::WindowEvent::PointerScrolled {
            position: slint::LogicalPosition::new(600.0, 650.0),
            delta_x: 0.0,
            delta_y: -96.0,
        });
        assert!(
            (z_ui.get_file_scroll_y() + 96.0).abs() < 1.0,
            "文件列表未即时滚动到位: {}",
            z_ui.get_file_scroll_y()
        );
    }

    #[test]
    fn modify_other_keys_mode1_and_mode2_rules() {
        use slint::platform::Key;
        let z_ret = SharedString::from(Key::Return);
        let z_tab = SharedString::from(Key::Tab);
        let z_bs = SharedString::from(Key::Backspace);

        // 纯 Shift 可打印字符 (大写、英文/中文标点) 在模式 1 与模式 2 均交回 TextInput 正常输入, 不得发 CSI 27;2;...~.
        for l_mok in [1, 2] {
            for l_ch in ["A", "Z", ":", "?", "|", "(", "（"] {
                assert_eq!(
                    terminal_key_for_platform(&l_ch.into(), false, false, true, false, l_mok, false),
                    None,
                    "mode {l_mok} 不应拦截纯 Shift 字符 {l_ch}"
                );
            }
            // Shift+Enter / Ctrl+Enter / Ctrl+Shift+Enter 在模式 1 与模式 2 均发 CSI 27.
            assert_eq!(
                terminal_key_for_platform(&z_ret, false, false, true, false, l_mok, false).as_deref(),
                Some("\u{1b}[27;2;13~")
            );
            assert_eq!(
                terminal_key_for_platform(&z_ret, true, false, false, false, l_mok, false).as_deref(),
                Some("\u{1b}[27;5;13~")
            );
            assert_eq!(
                terminal_key_for_platform(&z_ret, true, false, true, false, l_mok, false).as_deref(),
                Some("\u{1b}[27;6;13~")
            );
            // Ctrl+Tab 发 CSI 27; 纯 Shift+Tab 保持标准 BackTab.
            assert_eq!(
                terminal_key_for_platform(&z_tab, true, false, false, false, l_mok, false).as_deref(),
                Some("\u{1b}[27;5;9~")
            );
            assert_eq!(
                terminal_key_for_platform(&z_tab, false, false, true, false, l_mok, false).as_deref(),
                Some("\u{1b}[Z")
            );
            assert_eq!(
                terminal_key_for_platform(&z_bs, true, false, false, false, l_mok, false).as_deref(),
                Some("\u{1b}[27;5;127~")
            );
            assert_eq!(
                terminal_key_for_platform(&"x".into(), false, true, false, false, l_mok, false).as_deref(),
                Some("\u{1b}[27;3;120~")
            );
        }

        // Shift+Space: 模式 1 不编码, 模式 2 编码为 CSI 27;2;32~.
        assert_eq!(terminal_key_for_platform(&" ".into(), false, false, true, false, 1, false), None);
        assert_eq!(
            terminal_key_for_platform(&" ".into(), false, false, true, false, 2, false).as_deref(),
            Some("\u{1b}[27;2;32~")
        );

        // 模式 1 保留传统 Ctrl+b (tmux 前缀) 为 C0, 无 C0 映射的 Ctrl+; / Ctrl+1 / Ctrl+Shift+A 走 CSI 27;
        // 模式 2 将 Ctrl+b 编码为 CSI 27;5;98~.
        assert_eq!(
            terminal_key_for_platform(&"b".into(), true, false, false, false, 1, false).as_deref(),
            Some("\u{2}")
        );
        assert_eq!(
            terminal_key_for_platform(&";".into(), true, false, false, false, 1, false).as_deref(),
            Some("\u{1b}[27;5;59~")
        );
        assert_eq!(
            terminal_key_for_platform(&"1".into(), true, false, false, false, 1, false).as_deref(),
            Some("\u{1b}[27;5;49~")
        );
        assert_eq!(
            terminal_key_for_platform(&"A".into(), true, false, true, false, 1, false).as_deref(),
            Some("\u{1b}[27;6;65~")
        );
        assert_eq!(
            terminal_key_for_platform(&"b".into(), true, false, false, false, 2, false).as_deref(),
            Some("\u{1b}[27;5;98~")
        );
    }

    #[test]
    fn shortcut_swallow_and_macos_option_under_kitty() {
        // macOS 未映射 Control 组合 (Slint 中 meta=true) 须吞掉, 防止向 TextInput 漏发明文.
        for l_ch in ["-", "=", "0", "9", ";"] {
            assert_eq!(
                resolve_terminal_key_action(&l_ch.into(), false, false, false, true, false, 0, true),
                TerminalKeyAction::Swallow,
                "macOS ⌃{l_ch} 应被吞掉"
            );
        }
        assert_eq!(
            resolve_terminal_key_action(&"V".into(), false, false, true, true, false, 0, true),
            TerminalKeyAction::Swallow
        );
        // Windows Win+<字符> (meta=true) 须吞掉; 未映射 Ctrl+; 须吞掉; AltGr (Ctrl+Alt+@) 保持放行.
        assert_eq!(
            resolve_terminal_key_action(&"r".into(), false, false, false, true, false, 0, false),
            TerminalKeyAction::Swallow
        );
        assert_eq!(
            resolve_terminal_key_action(&";".into(), true, false, false, false, false, 0, false),
            TerminalKeyAction::Swallow
        );
        assert_eq!(
            resolve_terminal_key_action(&"@".into(), true, true, false, false, false, 0, false),
            TerminalKeyAction::Pass
        );
        // macOS Option+b: 传统模式放行输入特殊字符, 开启 Kitty 协议 (bit 2 = 4) 后发 CSI 98;3u.
        assert_eq!(
            resolve_terminal_key_action(&"b".into(), false, true, false, false, false, 0, true),
            TerminalKeyAction::Pass
        );
        assert_eq!(
            resolve_terminal_key_action(&"b".into(), false, true, false, false, false, 4, true),
            TerminalKeyAction::Send("\u{1b}[98;3u".into())
        );
        // macOS ⌘K 发清屏, 其余未映射 ⌘ 组合交回系统/界面.
        assert_eq!(
            resolve_terminal_key_action(&"k".into(), true, false, false, false, false, 0, true),
            TerminalKeyAction::Send("\u{c}".into())
        );
        assert_eq!(
            resolve_terminal_key_action(&"t".into(), true, false, false, false, false, 0, true),
            TerminalKeyAction::Pass
        );
    }

    #[test]
    fn altgr_passes_through_under_kitty_and_mok_while_ctrl_alt_space_encodes() {
        // Windows / Linux AltGr (Ctrl+Alt+@ / { / €) 在传统、MOK 1/2 与 Kitty 下均须放行给输入框.
        for l_mode in [0, 1, 2, 4] {
            for l_ch in ["@", "{", "€"] {
                assert_eq!(
                    resolve_terminal_key_action(&l_ch.into(), true, true, false, false, false, l_mode, false),
                    TerminalKeyAction::Pass,
                    "mode {l_mode} 不应拦截 AltGr 字符 {l_ch}"
                );
            }
        }
        // Ctrl+Alt+Space 不属于 AltGr, 传统/MOK/Kitty 均继续按快捷键编码.
        assert_eq!(
            resolve_terminal_key_action(&" ".into(), true, true, false, false, false, 0, false),
            TerminalKeyAction::Send("\u{1b}\u{0}".into())
        );
        assert_eq!(
            resolve_terminal_key_action(&" ".into(), true, true, false, false, false, 1, false),
            TerminalKeyAction::Send("\u{1b}[27;7;32~".into())
        );
        assert_eq!(
            resolve_terminal_key_action(&" ".into(), true, true, false, false, false, 2, false),
            TerminalKeyAction::Send("\u{1b}[27;7;32~".into())
        );
        assert_eq!(
            resolve_terminal_key_action(&" ".into(), true, true, false, false, false, 4, false),
            TerminalKeyAction::Send("\u{1b}[32;7u".into())
        );
        // macOS Option+b 在 MOK 1/2 与 Kitty 下仍正常协议编码, 不受 AltGr 规则影响.
        assert_eq!(
            resolve_terminal_key_action(&"b".into(), false, true, false, false, false, 1, true),
            TerminalKeyAction::Send("\u{1b}[27;3;98~".into())
        );
        assert_eq!(
            resolve_terminal_key_action(&"b".into(), false, true, false, false, false, 2, true),
            TerminalKeyAction::Send("\u{1b}[27;3;98~".into())
        );
        assert_eq!(
            resolve_terminal_key_action(&"b".into(), false, true, false, false, false, 4, true),
            TerminalKeyAction::Send("\u{1b}[98;3u".into())
        );
    }

    #[test]
    fn legacy_x10_mouse_encoding_supports_cols_up_to_223_via_raw_bytes() {
        // 第 96 列 (0-based = 95) -> 坐标字节 33 + 95 = 128 (0x80), 必须为单字节 RawBytes 而非 UTF-8 双字节.
        assert_eq!(
            terminal_mouse_payload(0, 10, 95, false, 1),
            TerminalInputMsg::RawBytes(vec![0x1b, b'[', b'M', 32, 128, 43])
        );
        // 第 223 列/行 (0-based = 222) 释放 -> 坐标字节 255 (0xFF), 按钮字节 35 (32 + 3).
        assert_eq!(
            terminal_mouse_payload(0, 222, 222, true, 1),
            TerminalInputMsg::RawBytes(vec![0x1b, b'[', b'M', 35, 255, 255])
        );
        // 超出 223 列安全钳位至 255.
        assert_eq!(
            terminal_mouse_payload(0, 300, 300, false, 1),
            TerminalInputMsg::RawBytes(vec![0x1b, b'[', b'M', 32, 255, 255])
        );
        // SGR 模式继续走文本编码.
        assert_eq!(
            terminal_mouse_payload(0, 10, 95, false, 2),
            TerminalInputMsg::Text("\u{1b}[<0;96;11M".into())
        );
        // 滚轮在 X10 模式下按原始字节重复打包.
        assert_eq!(
            terminal_wheel_payload(2, 5, 120, 0, 1, false),
            TerminalInputMsg::RawBytes(vec![
                0x1b, b'[', b'M', 96, 153, 38,
                0x1b, b'[', b'M', 96, 153, 38,
            ])
        );
    }

    #[test]
    fn monitor_history_preserves_selected_nic_on_empty_snapshot() {
        use crate::backend::{InterfaceMetric, RateHistory};
        let (z_ui, _z_win) = init_test_window(1200, 760);
        z_ui.set_network_interface_name("eth0".into());
        // 断连或首帧空白快照不得抹掉已选网卡名.
        apply_monitor_history(&z_ui, None);
        assert_eq!(z_ui.get_network_interface_name().as_str(), "eth0");
        assert_eq!(z_ui.get_network_interface_index(), 0);

        // 重连恢复后返回包含 eth0 的列表, 自动恢复选中下标.
        let z_with_eth0 = MonitorData {
            cpu_percent: 12.0,
            memory_used_bytes: 512,
            memory_total_bytes: 1024,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            memory_cache_bytes: 128,
            rx_bytes_per_sec: 100,
            tx_bytes_per_sec: 50,
            processes: Arc::new(Vec::new()),
            processes_rev: 1,
            processes_truncated: true,
            interfaces: vec![InterfaceMetric {
                name: "eth0".into(),
                rx_bytes: 100,
                tx_bytes: 50,
                rx_bytes_per_sec: 100,
                tx_bytes_per_sec: 50,
                history: RateHistory::default(),
            }],
            interfaces_truncated: false,
            error: None,
            history: RateHistory::default(),
        };
        apply_monitor_history(&z_ui, Some(&z_with_eth0));
        assert_eq!(z_ui.get_network_interface_name().as_str(), "eth0");
        assert_eq!(z_ui.get_network_interface_index(), 1);

        // 远端返回非空网卡列表但 eth0 已移除时, 回退至全部网卡并清空名称.
        let z_without_eth0 = MonitorData {
            interfaces: vec![InterfaceMetric {
                name: "ens3".into(),
                rx_bytes: 10,
                tx_bytes: 10,
                rx_bytes_per_sec: 10,
                tx_bytes_per_sec: 10,
                history: RateHistory::default(),
            }],
            processes_truncated: false,
            ..z_with_eth0
        };
        apply_monitor_history(&z_ui, Some(&z_without_eth0));
        assert_eq!(z_ui.get_network_interface_name().as_str(), "");
        assert_eq!(z_ui.get_network_interface_index(), 0);
    }

    #[test]
    fn monitor_text_distinguishes_session_states() {
        use crate::backend::RateHistory;
        assert_eq!(monitor_status(monitor_phase_from_json(Some(&json!({"empty": true, "status": "empty"}))), None).0, t("尚未连接", "Not connected"));
        assert_eq!(monitor_status(monitor_phase_from_json(Some(&json!({"empty": false, "status": "connecting", "shell": true}))), None).0, t("正在连接…", "Connecting…"));
        assert_eq!(monitor_status(monitor_phase_from_json(Some(&json!({"empty": false, "status": "reconnecting", "shell": true}))), None).0, t("正在连接…", "Connecting…"));
        assert_eq!(monitor_status(monitor_phase_from_json(Some(&json!({"empty": false, "status": "disconnected", "shell": true}))), None).0, t("连接已断开", "Disconnected"));
        assert_eq!(monitor_status(monitor_phase_from_json(Some(&json!({"empty": false, "status": "error: timeout", "shell": true}))), None).0, t("连接已断开", "Disconnected"));
        assert_eq!(
            monitor_status(monitor_phase_from_json(Some(&json!({"empty": false, "status": "connected", "shell": false}))), None).0,
            t("仅文件模式, 未开启监控", "Files-only mode; monitor inactive")
        );
        assert_eq!(
            monitor_status(MonitorPhase::ConnectedShell, None).0,
            t("等待监控数据", "Waiting for monitor data")
        );
        let z_ok = MonitorData {
            cpu_percent: 5.0,
            memory_used_bytes: 100,
            memory_total_bytes: 1000,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            memory_cache_bytes: 50,
            rx_bytes_per_sec: 10,
            tx_bytes_per_sec: 20,
            processes: Arc::new(Vec::new()),
            processes_rev: 0,
            processes_truncated: false,
            interfaces: Vec::new(),
            interfaces_truncated: false,
            error: None,
            history: RateHistory::default(),
        };
        let (z_ok_text, z_ok_err, _) = monitor_status(MonitorPhase::ConnectedShell, Some(&z_ok));
        assert_eq!(z_ok_text, "");
        assert!(!z_ok_err);
        let z_failed = MonitorData {
            error: Some("远端 /proc/stat 不可用".into()),
            ..z_ok
        };
        let (z_err_text, z_is_err, z_err_tip) = monitor_status(MonitorPhase::ConnectedShell, Some(&z_failed));
        assert!(z_is_err);
        assert!(z_err_text.contains(t("监控暂不可用", "Monitor unavailable")));
        assert!(!z_err_text.contains('\n'), "标题行单行状态不得包含换行符, 避免撑高卡片");
        assert!(z_err_tip.contains('\n'), "悬停气泡应保留完整两行错误说明");
    }

    #[test]
    fn prune_closed_sessions_cleans_maps_and_notifies_workers() {
        let (z_tx, mut z_rx) = tokio::sync::mpsc::channel::<(String, TerminalInputMsg, (u64, u64))>(16);
        let z_epochs: InputEpochs = Arc::new(Mutex::new(HashMap::new()));
        {
            let mut l_ep = z_epochs.lock().unwrap();
            l_ep.insert("__test_prune_s1".into(), 1);
            l_ep.insert("__test_prune_s2".into(), 2);
        }
        LISTED_LINK.with_borrow_mut(|c| {
            c.insert("__test_prune_s1".into(), 10);
            c.insert("__test_prune_s2".into(), 20);
        });
        {
            let mut l_gen = TERMINAL_GEN.lock().unwrap();
            l_gen.insert("__test_prune_s1".into(), 100);
            l_gen.insert("__test_prune_s2".into(), 200);
        }
        let z_queue: InputQueue = (z_tx, z_epochs.clone());
        prune_closed_sessions(
            &["__test_prune_s1", "__test_prune_s2", "__test_prune_s3"],
            &["__test_prune_s1"],
            &z_queue,
        );
        // 清理测试残留键.
        let z_ep_has_s1 = z_epochs.lock().unwrap().contains_key("__test_prune_s1");
        let z_ep_has_s2 = z_epochs.lock().unwrap().contains_key("__test_prune_s2");
        assert!(z_ep_has_s1 && !z_ep_has_s2);
        LISTED_LINK.with_borrow_mut(|c| {
            assert!(c.contains_key("__test_prune_s1"));
            assert!(!c.contains_key("__test_prune_s2"));
            c.remove("__test_prune_s1");
        });
        {
            let mut l_gen = TERMINAL_GEN.lock().unwrap();
            assert!(l_gen.contains_key("__test_prune_s1"));
            assert!(!l_gen.contains_key("__test_prune_s2"));
            l_gen.remove("__test_prune_s1");
        }
        let mut z_closed = HashSet::new();
        while let Ok((l_id, l_msg, _)) = z_rx.try_recv() {
            assert_eq!(l_msg, TerminalInputMsg::Close);
            z_closed.insert(l_id);
        }
        assert!(z_closed.contains("__test_prune_s2"));
        assert!(z_closed.contains("__test_prune_s3"));
        assert!(!z_closed.contains("__test_prune_s1"));
    }

    #[test]
    fn mcp_relative_time_throttling_and_reconnect_waiting_state() {
        let z_empty = json!({"running": true, "activity": []});
        assert!(!mcp_relative_time_due(&z_empty, 0, 100_000));

        let z_recent = json!({"running": true, "activity": [{"at_ms": 95_000}]});
        assert!(!mcp_relative_time_due(&z_recent, 99_500, 100_000));
        assert!(mcp_relative_time_due(&z_recent, 99_000, 100_000));

        let z_old = json!({"running": true, "activity": [{"at_ms": 10_000}]});
        assert!(!mcp_relative_time_due(&z_old, 85_000, 100_000));
        assert!(mcp_relative_time_due(&z_old, 70_000, 100_000));

        let z_future = unix_now_ms() + 10_000;
        let (z_wait_text, z_waiting) = format_reconnect_status(&json!({
            "reconnect_attempt": 2,
            "reconnect_max": 5,
            "reconnect_next_ms": z_future
        }));
        assert!(z_waiting);
        assert!(z_wait_text.contains("2/5"));

        let (_z_dial_text, z_dial_waiting) = format_reconnect_status(&json!({
            "reconnect_attempt": 2,
            "reconnect_max": 5
        }));
        assert!(!z_dial_waiting);
    }

    #[test]
    fn strip_bracketed_paste_end_removes_nested_markers() {
        assert_eq!(strip_bracketed_paste_end("hello"), "hello");
        assert_eq!(strip_bracketed_paste_end("a\u{1b}[201~b"), "ab");
        assert_eq!(strip_bracketed_paste_end("a\u{1b}[\u{1b}[201~201~b"), "ab");
        assert_eq!(strip_bracketed_paste_end("a\u{1b}[\u{1b}[\u{1b}[201~201~201~b"), "ab");
    }

    #[test]
    fn session_tab_context_menu_copies_host_and_state_exposes_host() {
        // 1) 验证后端 state 快照在活动会话、断开保留标签和空标签下正确输出 host 字段.
        let z_rt = tokio::runtime::Runtime::new().unwrap();
        let z_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let z_dir = std::env::temp_dir().join(format!("hipshell-test-tab-host-{}-{z_nanos}", std::process::id()));
        let z_store = Arc::new(crate::config::ConfigStore::load(z_dir.clone()).unwrap());
        let z_backend = Backend::new(z_store.clone());
        let z_saved = z_store
            .save(
                crate::model::Connection {
                    id: String::new(),
                    name: "prod-api".into(),
                    host: "192.168.10.25".into(),
                    port: 22,
                    username: "root".into(),
                    group: "默认".into(),
                    auth: crate::model::AuthMethod::Password,
                    private_key_path: None,
                    mcp_allowed: false,
                    proxy_id: None,
                    admin_password: crate::model::AdminPassword::None,
                },
                Some("pass"),
            )
            .unwrap();
        let z_state_val = z_rt.block_on(async {
            let l_empty = z_backend.call("new_tab", json!({}), Actor::User).await.unwrap();
            let l_empty_id = l_empty["session_id"].as_str().unwrap().to_owned();
            let l_conn = z_backend
                .call("connect", json!({"connection_id": z_saved.id}), Actor::User)
                .await
                .unwrap();
            let l_sid = l_conn["session_id"].as_str().unwrap().to_owned();
            let l_live_state = z_backend.call("state", json!({}), Actor::User).await.unwrap();
            let l_live = array(&l_live_state, "sessions")
                .iter()
                .find(|c| string(c, "session_id") == l_sid)
                .unwrap();
            assert_eq!(string(l_live, "host"), "192.168.10.25");
            let l_empty_row = array(&l_live_state, "sessions")
                .iter()
                .find(|c| string(c, "session_id") == l_empty_id)
                .unwrap();
            assert_eq!(string(l_empty_row, "host"), "");

            let _ = z_backend
                .call("disconnect", json!({"session_id": l_sid, "keep_tab": true}), Actor::User)
                .await
                .unwrap();
            let l_disc_state = z_backend.call("state", json!({}), Actor::User).await.unwrap();
            let l_disc = array(&l_disc_state, "sessions")
                .iter()
                .find(|c| string(c, "session_id") == l_sid)
                .unwrap();
            assert_eq!(string(l_disc, "host"), "192.168.10.25");
            l_disc_state
        });
        let _ = std::fs::remove_dir_all(&z_dir);

        // 2) 验证 apply_state 回填 SessionRow.host, 且右键点击标签的"复制服务器名称"和"复制主机地址"均写入剪贴板.
        let (z_ui, z_window) = init_test_window(1200, 760);
        let z_answers = Arc::new(Mutex::new(Vec::<String>::new()));
        apply_state(&z_ui, &z_state_val, None, &z_answers);
        let z_found_row = z_ui
            .get_sessions()
            .iter()
            .find(|c| c.name.as_str() == "prod-api")
            .expect("应包含已映射的会话标签");
        assert_eq!(z_found_row.host.as_str(), "192.168.10.25");

        z_ui.set_sessions(ModelRc::new(VecModel::from(vec![SessionRow {
            id: "s1".into(),
            name: "prod-api".into(),
            host: "192.168.10.25".into(),
            label: "prod-api".into(),
            group: "默认".into(),
            empty: false,
            connected: true,
            state: 2,
        }])));
        z_ui.set_active_session("s1".into());
        let mut z_buf = vec![slint::platform::software_renderer::Rgb565Pixel(0); 1200 * 760];
        let mut z_render = || {
            for _ in 0..3 {
                slint::platform::update_timers_and_animations();
                z_window.draw_if_needed(|renderer| {
                    renderer.render(&mut z_buf, 1200);
                });
            }
        };
        z_render();

        let z_tab_pos = slint::LogicalPosition::new(80.0, 28.0);
        let mut z_click_menu = |c_dy: f32| -> String {
            TEST_CLIPBOARD.with_borrow_mut(String::clear);
            z_window.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: z_tab_pos });
            z_window.dispatch_event(slint::platform::WindowEvent::PointerPressed {
                position: z_tab_pos,
                button: slint::platform::PointerEventButton::Right,
            });
            z_window.dispatch_event(slint::platform::WindowEvent::PointerReleased {
                position: z_tab_pos,
                button: slint::platform::PointerEventButton::Right,
            });
            z_render();
            let l_item = slint::LogicalPosition::new(z_tab_pos.x + 40.0, z_tab_pos.y + c_dy);
            z_window.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: l_item });
            z_render();
            z_window.dispatch_event(slint::platform::WindowEvent::PointerPressed {
                position: l_item,
                button: slint::platform::PointerEventButton::Left,
            });
            z_window.dispatch_event(slint::platform::WindowEvent::PointerReleased {
                position: l_item,
                button: slint::platform::PointerEventButton::Left,
            });
            z_render();
            TEST_CLIPBOARD.with_borrow(Clone::clone)
        };

        assert_eq!(z_click_menu(126.0), "prod-api");
        assert_eq!(z_click_menu(158.0), "192.168.10.25");
    }

    #[test]
    fn delete_confirm_dialog_and_right_click_selection_work() {
        let (z_ui, z_window) = init_test_window(1200, 760);
        let mut z_buf = vec![slint::platform::software_renderer::Rgb565Pixel(0); 1200 * 760];
        let mut z_render = || {
            for _ in 0..3 {
                slint::platform::update_timers_and_animations();
                z_window.draw_if_needed(|renderer| {
                    renderer.render(&mut z_buf, 1200);
                });
            }
        };

        // 1) 连接管理未先左键点选直接右键服务器行, 应先选中该行再弹菜单.
        z_ui.set_connections(ModelRc::new(VecModel::from(vec![
            ConnectionRow {
                id: "c1".into(),
                label: "[默认] srv1".into(),
                name: "srv1".into(),
                auth: "密码".into(),
                proxy: "代理A".into(),
                proxy_id: "p1".into(),
                host: "10.0.0.1".into(),
                port: "22".into(),
                username: "root".into(),
                group: "默认".into(),
            },
            ConnectionRow {
                id: "c2".into(),
                label: "[工作] srv2".into(),
                name: "srv2".into(),
                auth: "密码".into(),
                proxy: "直连".into(),
                proxy_id: "".into(),
                host: "10.0.0.2".into(),
                port: "22".into(),
                username: "root".into(),
                group: "工作".into(),
            },
        ])));
        z_ui.set_proxies(ModelRc::new(VecModel::from(vec![ProxyRow {
            id: "p1".into(),
            name: "代理A".into(),
            kind: "socks5".into(),
            host: "127.0.0.1".into(),
            port: "1080".into(),
            username: "".into(),
            has_password: false,
            users: 1,
        }])));
        z_ui.set_connection_groups(ModelRc::new(VecModel::from(vec![
            SharedString::from("默认"),
            SharedString::from("工作"),
        ])));
        z_ui.set_expanded_connection_groups(ModelRc::new(VecModel::from(vec![SharedString::from("默认")])));
        apply_connection_tree(&z_ui);
        z_ui.set_selected_connection("".into());
        z_ui.set_selected_connection_group("工作".into());
        z_ui.set_managing(true);
        z_render();

        // 连接管理面板 740x520 居中 (x=230, y=120), 列表第 0 行为"默认"分组, 第 1 行为 srv1 (y 约 250..286).
        let z_srv1_pos = slint::LogicalPosition::new(360.0, 268.0);
        z_window.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: z_srv1_pos });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: z_srv1_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: z_srv1_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_render();
        assert_eq!(z_ui.get_selected_connection().as_str(), "c1");
        assert_eq!(z_ui.get_selected_connection_group().as_str(), "默认");
        // 关闭上一步右键弹出的上下文菜单, 避免残留浮层截走后续事件.
        let z_esc: SharedString = slint::platform::Key::Escape.into();
        z_window.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: z_esc.clone() });
        z_window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: z_esc.clone() });
        z_render();

        // 2) 验证 5 类配置删除均通过统一界面内确认框展示准确对象与说明, Esc 可取消.
        z_ui.set_quick_commands(ModelRc::new(VecModel::from(vec![QuickCommandRow {
            id: "cmd1".into(),
            label: "查看磁盘".into(),
            group: "运维".into(),
            command: "df -h".into(),
        }])));
        open_delete_confirm(&z_ui, "remove_connection", "");
        assert!(!z_ui.get_confirm_delete_open());

        open_delete_confirm(&z_ui, "remove_connection", "c1");
        assert!(z_ui.get_confirm_delete_open());
        assert!(z_ui.get_modal_open());
        assert_eq!(z_ui.get_confirm_delete_action().as_str(), "remove_connection");
        assert_eq!(z_ui.get_confirm_delete_target().as_str(), "c1");
        assert!(z_ui.get_confirm_delete_item().contains("10.0.0.1"));

        open_delete_confirm(&z_ui, "delete_connection_group", "工作");
        assert_eq!(z_ui.get_confirm_delete_item().as_str(), "工作");
        assert!(z_ui.get_confirm_delete_detail().contains('1'));

        open_delete_confirm(&z_ui, "delete_proxy", "p1");
        assert!(z_ui.get_confirm_delete_item().contains("127.0.0.1:1080"));
        assert!(z_ui.get_confirm_delete_detail().contains('1'));

        open_delete_confirm(&z_ui, "delete_saved_command", "cmd1");
        assert_eq!(z_ui.get_confirm_delete_item().as_str(), "查看磁盘");

        open_delete_confirm(&z_ui, "delete_command_group", "运维");
        assert_eq!(z_ui.get_confirm_delete_item().as_str(), "运维");
        assert!(z_ui.get_confirm_delete_detail().contains('1'));

        z_render();
        z_window.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: z_esc.clone() });
        z_window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: z_esc.clone() });
        z_render();
        assert!(!z_ui.get_confirm_delete_open());

        // 3) 验证远端文件列表直接右键文件行先更新选区 (避免重命名/权限置灰).
        z_ui.set_managing(false);
        z_ui.set_active_session("s1".into());
        z_ui.set_active_session_empty(false);
        z_ui.set_active_state(2);
        z_ui.set_active_connected(true);
        z_ui.set_remote_ready(true);
        z_ui.set_browse_path("/data".into());
        z_ui.set_bottom_collapsed(false);
        z_ui.set_bottom_height(240.0);
        z_ui.set_bottom_page(0);
        z_ui.set_selected_files_count(0);
        z_ui.set_files(ModelRc::new(VecModel::from(vec![FileRow {
            path: "/data/a.txt".into(),
            label: "a.txt".into(),
            directory: false,
            selected: false,
            name: "a.txt".into(),
            icon: 3,
            size_text: "10 B".into(),
            size_bytes: "10".into(),
            kind_text: "文本".into(),
            modified_text: "12:00".into(),
            permissions: "644".into(),
            mode: 0o644,
            owner: "root/root".into(),
        }])));
        let z_selected_hits: Rc<RefCell<Vec<(String, bool)>>> = Rc::new(RefCell::new(Vec::new()));
        let z_hits_cb = z_selected_hits.clone();
        let z_ui_weak = z_ui.as_weak();
        z_ui.on_file_selection(move |c_file, _c_toggle, _c_range, c_context| {
            z_hits_cb.borrow_mut().push((c_file.path.to_string(), c_context));
            if let Some(l_ui) = z_ui_weak.upgrade() {
                l_ui.set_selected_files_count(1);
            }
        });
        z_render();
        // 底部面板高度 240px (y=468..708), 标题 40px + 内边距 10px + 表头 28px 后第 0 行位于 y=546..572.
        let z_file_pos = slint::LogicalPosition::new(420.0, 559.0);
        z_window.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: z_file_pos });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: z_file_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: z_file_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_render();
        assert_eq!(z_ui.get_selected_files_count(), 1);
        assert!(z_selected_hits.borrow().iter().any(|(p, ctx)| p == "/data/a.txt" && *ctx));

        // 关掉文件右键菜单后, 验证常用命令分组与命令列表直接右键均能先切换选中项.
        z_window.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: z_esc.clone() });
        z_window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: z_esc.clone() });
        z_render();
        z_ui.set_bottom_page(1);
        z_ui.set_command_groups(ModelRc::new(VecModel::from(vec![
            SharedString::from("默认"),
            SharedString::from("运维"),
        ])));
        z_ui.set_selected_command_group("默认".into());
        z_ui.set_visible_commands(ModelRc::new(VecModel::from(vec![QuickCommandRow {
            id: "cmd1".into(),
            label: "查看磁盘".into(),
            group: "运维".into(),
            command: "df -h".into(),
        }])));
        z_ui.set_saved_command_id("".into());
        z_ui.set_command_text("".into());
        let z_actions: Rc<RefCell<Vec<(String, String)>>> = Rc::new(RefCell::new(Vec::new()));
        let z_actions_cb = z_actions.clone();
        z_ui.on_action(move |c_method, c_arg| {
            z_actions_cb.borrow_mut().push((c_method.to_string(), c_arg.to_string()));
        });
        z_render();
        // 分组第 1 行 ("运维") 位于 x=22..202, y 约 568..598.
        let z_folder_pos = slint::LogicalPosition::new(100.0, 583.0);
        z_window.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: z_folder_pos });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: z_folder_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: z_folder_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_render();
        assert!(z_actions.borrow().iter().any(|(m, a)| m == "select_command_group" && a == "运维"));
        z_window.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: z_esc.clone() });
        z_window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: z_esc });
        z_render();

        // 命令列表第 0 行位于 x=212..472, y 约 538..568.
        let z_cmd_pos = slint::LogicalPosition::new(260.0, 553.0);
        z_window.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: z_cmd_pos });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerPressed {
            position: z_cmd_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_window.dispatch_event(slint::platform::WindowEvent::PointerReleased {
            position: z_cmd_pos,
            button: slint::platform::PointerEventButton::Right,
        });
        z_render();
        assert_eq!(z_ui.get_saved_command_id().as_str(), "cmd1");
        assert_eq!(z_ui.get_command_text().as_str(), "df -h");
    }

    #[test]
    fn terminal_runs_update_from_view_and_block_fast_path() {
        assert_eq!(terminal_block("abc"), 0);
        assert_eq!(terminal_block(""), 0);
        assert_eq!(terminal_block("中"), 0);
        assert_eq!(terminal_block("▀"), 3);
        assert_eq!(terminal_block("█"), 15);
        assert_eq!(terminal_block("▟"), 14);

        let z_make = |c_row: i32, c_col: u16, c_text: &str, c_fg: TerminalColor| TerminalRunData {
            row: c_row,
            col: c_col,
            cells: c_text.len() as u16,
            text: c_text.to_owned(),
            fg: c_fg,
            bg: TerminalColor::Default,
            fg_default: matches!(c_fg, TerminalColor::Default),
            bg_default: true,
            inverse: false,
            bold: false,
            underline: false,
            dim: false,
            italic: false,
        };
        let z_model = TerminalRunsModel::new(Vec::new());
        z_model.update_from_view(
            &[
                z_make(10, 0, "a", TerminalColor::Ansi(1)),
                z_make(11, 0, "b", TerminalColor::Default),
                z_make(12, 0, "c", TerminalColor::Default),
            ],
            false,
        );
        assert_runs_model_invariant(&z_model, &[(10, 0, "a"), (11, 0, "b"), (12, 0, "c")]);
        let z_dark_fg = z_model.row_data(0).unwrap().fg;

        // 滚屏并原地复用空槽 0, 保留槽 1/2 不动.
        z_model.update_from_view(
            &[
                z_make(11, 0, "b", TerminalColor::Default),
                z_make(12, 0, "c", TerminalColor::Default),
                z_make(13, 0, "d", TerminalColor::Ansi(1)),
            ],
            false,
        );
        assert_eq!(z_model.slots.borrow().get(&(11, 0)), Some(&1));
        assert_eq!(z_model.slots.borrow().get(&(12, 0)), Some(&2));
        assert_eq!(z_model.slots.borrow().get(&(13, 0)), Some(&0));
        assert_runs_model_invariant(&z_model, &[(11, 0, "b"), (12, 0, "c"), (13, 0, "d")]);

        // 切换浅色主题时 ANSI 16 色原地更新.
        z_model.update_from_view(
            &[
                z_make(11, 0, "b", TerminalColor::Default),
                z_make(12, 0, "c", TerminalColor::Default),
                z_make(13, 0, "d", TerminalColor::Ansi(1)),
            ],
            true,
        );
        assert_ne!(z_model.row_data(0).unwrap().fg, z_dark_fg);

        // 缩容与清空后重新填充.
        z_model.update_from_view(&[z_make(13, 0, "d", TerminalColor::Ansi(1))], true);
        assert_eq!(z_model.row_count(), 1);
        z_model.update_from_view(&[], true);
        assert_eq!(z_model.row_count(), 0);
        z_model.update_from_view(&[z_make(0, 0, "ok", TerminalColor::Default)], false);
        assert_runs_model_invariant(&z_model, &[(0, 0, "ok")]);
    }

    #[test]
    fn snapshot_section_diff_and_task_cache_contract() {
        let z_base_task = Arc::new(json!({
            "task_id": "t-done",
            "kind": "upload",
            "status": "completed",
            "connection_id": "c1",
            "label": "/tmp/a.bin",
            "local": "/local/a.bin",
            "source": "user",
            "bytes": 1024,
            "total": 1024,
            "finished_at_ms": 1_700_000_000_000u64,
        }));
        let z_make_snap = |c_conn_rev: u64, c_tasks_rev: u64, c_conn_name: &str, c_tasks: Vec<Arc<Value>>| UserStateSnapshot {
            rev: c_conn_rev + c_tasks_rev,
            connections_rev: c_conn_rev,
            proxies_rev: 1,
            settings_rev: 1,
            commands_rev: 1,
            sessions_rev: 1,
            tasks_rev: c_tasks_rev,
            mcp_status_rev: 1,
            connections: Arc::new(json!([{
                "id": "c1",
                "name": c_conn_name,
                "host": "10.0.0.1",
                "port": 22,
                "username": "root",
                "group": "默认",
                "auth": "password",
                "proxy_id": "",
                "mcp_allowed": false
            }])),
            proxies: Arc::new(json!([])),
            settings: Arc::new(json!({"recent_connections": [], "connection_groups": ["默认"]})),
            quick_commands: Arc::new(json!([])),
            command_groups: Arc::new(json!(["默认"])),
            quick_commands_error: Arc::<str>::from(""),
            sessions: Arc::new(json!([])),
            active_session_id: None,
            tasks: Arc::new(c_tasks),
            mcp_status: Arc::new(json!({"running": false, "clients": [], "activity": []})),
        };
        let z_s1 = z_make_snap(1, 1, "srv-a", vec![z_base_task.clone()]);
        assert_eq!(
            diff_snapshot_sections(None, &z_s1, false),
            StateSections { connections: true, commands: true, sessions: true, tasks: true }
        );
        assert_eq!(
            diff_snapshot_sections(Some(&z_s1), &z_s1, false),
            StateSections { connections: false, commands: false, sessions: false, tasks: false }
        );
        let z_s2 = z_make_snap(1, 2, "srv-a", vec![z_base_task.clone()]);
        assert_eq!(
            diff_snapshot_sections(Some(&z_s1), &z_s2, false),
            StateSections { connections: false, commands: false, sessions: false, tasks: true }
        );
        let z_s3 = z_make_snap(2, 2, "srv-b", vec![z_base_task.clone()]);
        assert_eq!(
            diff_snapshot_sections(Some(&z_s2), &z_s3, false),
            StateSections { connections: true, commands: false, sessions: true, tasks: true }
        );

        let (z_ui, _z_win) = init_test_window(1000, 700);
        let z_answers = Arc::new(Mutex::new(Vec::<String>::new()));
        apply_state_snapshot(&z_ui, &z_s1, None, &z_answers, None, false);
        assert_eq!(z_ui.get_tasks().row_count(), 1);
        assert!(z_ui.get_tasks().row_data(0).unwrap().server.contains("srv-a"));
        assert!(TASK_CACHE.with_borrow(|c| c.entries.contains_key("t-done")));

        // 仅 tasks_rev 变化且终态 Arc 指针不变时直接命中缓存.
        apply_state_snapshot(&z_ui, &z_s2, Some(&z_s1), &z_answers, None, false);
        assert!(z_ui.get_tasks().row_data(0).unwrap().server.contains("srv-a"));

        // connections_rev 变化时缓存失效, 立即刷新新主机名称.
        apply_state_snapshot(&z_ui, &z_s3, Some(&z_s2), &z_answers, None, false);
        assert!(z_ui.get_tasks().row_data(0).unwrap().server.contains("srv-b"));
    }

    #[test]
    fn monitor_view_switches_tabs_instantly_and_skips_redundant_process_sort() {
        use crate::backend::{InterfaceMetric, RateHistory};
        let (z_ui, _z_win) = init_test_window(1200, 760);
        z_ui.set_monitor_expanded(true);
        let mut z_hist_1 = RateHistory::default();
        z_hist_1.rx_bytes_per_sec.extend([1000, 2000, 3000]);
        z_hist_1.tx_bytes_per_sec.extend([500, 1500, 2500]);
        let z_mon_1 = MonitorData {
            cpu_percent: 25.0,
            memory_used_bytes: 512 * 1024 * 1024,
            memory_total_bytes: 1024 * 1024 * 1024,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            memory_cache_bytes: 128 * 1024 * 1024,
            rx_bytes_per_sec: 3000,
            tx_bytes_per_sec: 2500,
            processes: Arc::new(vec![
                ProcessMetric { pid: 10, name: "alpha".into(), cpu_percent: 1.0, memory_bytes: 5000 },
                ProcessMetric { pid: 20, name: "beta".into(), cpu_percent: 8.0, memory_bytes: 1000 },
            ]),
            processes_rev: 1,
            processes_truncated: false,
            interfaces: vec![InterfaceMetric {
                name: "eth0".into(),
                rx_bytes: 3000,
                tx_bytes: 2500,
                rx_bytes_per_sec: 3000,
                tx_bytes_per_sec: 2500,
                history: z_hist_1.clone(),
            }],
            interfaces_truncated: false,
            error: None,
            history: z_hist_1,
        };
        let mut z_hist_2 = RateHistory::default();
        z_hist_2.rx_bytes_per_sec.extend([9000, 8000]);
        z_hist_2.tx_bytes_per_sec.extend([4000, 4000]);
        let z_mon_2 = MonitorData {
            cpu_percent: 75.0,
            rx_bytes_per_sec: 8000,
            tx_bytes_per_sec: 4000,
            processes: Arc::new(vec![
                ProcessMetric { pid: 99, name: "solana".into(), cpu_percent: 42.0, memory_bytes: 99999 },
            ]),
            processes_rev: 3,
            history: z_hist_2,
            ..z_mon_1.clone()
        };

        // 展示 s1: 立刻呈现 CPU、网络曲线与按 CPU 排序的进程.
        let z_snap_1 = MonitorSnapshot {
            link: 101,
            rev: 1,
            phase: MonitorPhase::ConnectedShell,
            data: Some(Arc::new(z_mon_1.clone())),
        };
        apply_monitor_view(&z_ui, "s1", &z_snap_1, true);
        assert_eq!(z_ui.get_monitor_text().as_str(), "");
        assert_eq!(z_ui.get_cpu_usage().as_str(), "25.0%");
        assert!(!z_ui.get_network_rx_area().is_empty());
        assert_eq!(z_ui.get_processes().row_data(0).unwrap().name.as_str(), "beta");

        // 同标签重连 (link 变更但 rev 同样为 1): 缓存按 link 区分绝不误跳过刷新.
        let z_snap_1_reconnected = MonitorSnapshot {
            link: 102,
            rev: 1,
            phase: MonitorPhase::ConnectedShell,
            data: Some(Arc::new(MonitorData { cpu_percent: 66.0, ..z_mon_1.clone() })),
        };
        apply_monitor_view(&z_ui, "s1", &z_snap_1_reconnected, false);
        assert_eq!(z_ui.get_cpu_usage().as_str(), "66.0%");

        // 切至后台保活的 s2: 0 等待直接切换为 s2 数据与曲线.
        let z_snap_2 = MonitorSnapshot {
            link: 201,
            rev: 5,
            phase: MonitorPhase::ConnectedShell,
            data: Some(Arc::new(z_mon_2)),
        };
        apply_monitor_view(&z_ui, "s2", &z_snap_2, true);
        assert_eq!(z_ui.get_monitor_text().as_str(), "");
        assert_eq!(z_ui.get_cpu_usage().as_str(), "75.0%");
        assert_eq!(z_ui.get_processes().row_data(0).unwrap().name.as_str(), "solana");

        // 切回 s1 且切换按内存排序: 立即按内存将 alpha 排首位.
        z_ui.set_process_sort(1);
        let z_snap_1_v2 = MonitorSnapshot {
            link: 101,
            rev: 2,
            phase: MonitorPhase::ConnectedShell,
            data: Some(Arc::new(z_mon_1)),
        };
        apply_monitor_view(&z_ui, "s1", &z_snap_1_v2, false);
        assert_eq!(z_ui.get_cpu_usage().as_str(), "25.0%");
        assert_eq!(z_ui.get_processes().row_data(0).unwrap().name.as_str(), "alpha");

        // network_paths 边界验证: 空队列直接返回静态基线且面积为空, 奇数点正常输出 60 格路径.
        let z_empty = std::collections::VecDeque::new();
        let (z_el, z_ea) = network_paths(&z_empty, 0, 1024.0);
        assert_eq!(z_el, NETWORK_EMPTY_LINE);
        assert!(z_ea.is_empty());
        let z_odd: std::collections::VecDeque<u64> = [100, 500, 1024].into_iter().collect();
        let (z_ol, z_oa) = network_paths(&z_odd, 3, 1024.0);
        assert!(z_ol.contains("L 59 4.00 "));
        assert!(z_oa.ends_with("L 59 100 L 0 100 Z"));
    }
}
