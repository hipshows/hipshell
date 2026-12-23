use crate::{
    config::{AppSettings, ConfigStore, lock_unpoison},
    model::{Actor, AdminPassword, AuthMethod, Connection},
    transfer::{
        self, CancellationToken, ChannelLease, DirectoryProgressSnapshot,
        DirectoryTransferOptions, DownloadRequest, LinkRole, LinkTrafficObserver,
        PartOwnerRegistry, PoolConfig, ProgressSink, ProgressUpdate, ProxyRoute, RemoteBannerCell,
        ResumeSessionIdentity, RusshDialConfig, RusshLinkDialer, RusshPoolLinkHandle,
        SessionTransferHub, SftpAttrs, SftpClient, SftpDirEntry, SftpError, SftpHandle,
        SftpOpenFlags, TransferAuth, TransferLane, TransferLinkDisconnect, TransferPool,
        TransferResume, TransferWriteStats, UploadRequest, authenticate_key,
        authenticate_password, is_pool_retired, is_pool_stopped, is_sftp_subsystem_unavailable,
        is_transfer_cancelled, is_transfer_commit_uncertain, is_transfer_retryable,
        local_part_path, next_pool_link_id, open_sftp_channel_v3_arc, part_meta_path, part_tag,
        remote_part_path, retry_local_file_change,
    },
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use russh::{
    ChannelMsg, Disconnect, client,
    keys::{self, HashAlg, PublicKeyOrCertificate},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    // 锁中毒只在持锁线程 panic 后出现, 数据仍可用, 统一直接取回而不逐处转换为错误.
    sync::{Arc, Mutex, Weak, atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering}},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Notify, Semaphore, mpsc, oneshot},
};
use zeroize::Zeroizing;

const MAX_SESSIONS: usize = 8;
const MAX_TASKS: usize = 2500;
const MAX_TABS: usize = 32;
const MAX_INPUT: usize = 16 * 1024;
// 独立命令输出的默认保留量 (MCP 默认按此返回, 避免一次塞满上下文); 界面可要求更多, 上限 MAX_COMMAND_OUTPUT.
const MAX_OUTPUT: usize = 65_536;
const MAX_COMMAND_OUTPUT: usize = 1024 * 1024;
// 传输遇到网络错误时连续自动重连续传的次数上限 (有新进度即重新计数).
const TRANSFER_RETRIES: u32 = 10;
// 已结束任务保留的输出合计上限; 超出后从最早的任务开始释放输出, 任务记录保留.
const TASK_OUTPUT_BUDGET: usize = 32 * 1024 * 1024;
// 所有终端历史合计的内存预算 (每个字符格约 32 字节); 新终端的历史行数在设置值和剩余预算间取小, 至少 1000 行.
const TERMINAL_HISTORY_BUDGET: usize = 96 * 1024 * 1024;
// 单个目录最多列出的条目数, 日志等大目录也能完整显示; 删除上限与之一致.
const MAX_LIST_ENTRIES: usize = 20_000;
const MAX_TERMINAL_LINES: u16 = 200;
const MAX_TERMINAL_COLS: u16 = 400;
// 历史行数上限 (设置可选 1000-10000), 实际行数按创建终端时的设置.
const MAX_SCROLLBACK: usize = 10_000;
const MAX_TERMINAL_DECODED_CHUNK: usize = 32 * 1024;
const MAX_LIST_NAME_BYTES: usize = 2 * 1024 * 1024;
// 一次删除的项数上限, 与单个目录列出的条目上限一致.
const MAX_DELETE_ITEMS: usize = MAX_LIST_ENTRIES;
const MAX_MONITOR_HISTORY: usize = 120;
// 意外断线后的有限自动重连次数与基础退避序列 (毫秒): 1.5s -> 3s -> 6s -> 12s -> 24s, 叠加 ±25% 随机抖动.
const AUTO_RECONNECT_MAX_ATTEMPTS: u32 = 5;
const AUTO_RECONNECT_BASE_DELAYS_MS: [u64; 5] = [1_500, 3_000, 6_000, 12_000, 24_000];
// 自动重连产生的新会话稳定在线满 30 秒后, 连续短命自动重连计数清零.
const AUTO_RECONNECT_STABLE_SECS: u64 = 30;

// 终端单元格原始色彩: 保留默认色、ANSI 256 索引色与 24 位真彩色语义, 供桌面界面按深浅主题实时映射.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalColor {
    Default,
    Ansi(u8),
    Rgb(u8, u8, u8),
}

impl From<vt100::Color> for TerminalColor {
    fn from(c_color: vt100::Color) -> Self {
        match c_color {
            vt100::Color::Default => Self::Default,
            vt100::Color::Idx(i) => Self::Ansi(i),
            vt100::Color::Rgb(r, g, b) => Self::Rgb(r, g, b),
        }
    }
}

// 强类型终端文本片段: 供同进程桌面界面直接读取渲染, 避免每帧 JSON 序列化与颜色字符串解析开销.
// inverse 为 true 时 fg/bg 已完成前背景交换; fg_default/bg_default 同步标明交换后是否跟随主题默认色.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalRunData {
    pub row: i32,
    pub col: u16,
    pub cells: u16,
    pub text: String,
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub fg_default: bool,
    pub bg_default: bool,
    pub bold: bool,
    pub underline: bool,
    pub inverse: bool,
    pub dim: bool,
    pub italic: bool,
}

// 强类型终端帧快照: unchanged 为 true 时仍携带当前最新尺寸、历史行数、备用屏状态、输入模式、剪贴板与 OSC 7 目录.
#[derive(Clone, Debug)]
pub struct TerminalView {
    pub unchanged: bool,
    pub seq: u64,
    pub rows: u16,
    pub cols: u16,
    pub cursor_row: u16,
    pub cursor_col: u16,
    pub alternate_screen: bool,
    pub bracketed_paste: bool,
    pub application_cursor: bool,
    pub hide_cursor: bool,
    pub modified_keys: u8,
    pub cursor_shape: u8,
    pub mouse: u8,
    pub mouse_tracking: u8,
    pub history_lines: usize,
    // 累计已滚入历史的总行数 (当前历史行数 + 缓冲满后顶部淘汰行数), 用于前后端精确对齐冻结画面与选区行差.
    pub history_base: u64,
    // 普通屏已淘汰行相对当前纪元的单调增量 (用于行号锚定与槽位复用), 备用屏恒为 0.
    pub evicted_rows: i32,
    pub scroll_offset: usize,
    // 本帧视口是否包含可见内容 (用于常规帧跳过 text 拼接时驱动右键「复制当前屏幕」启用状态).
    pub has_content: bool,
    // 标记本帧 text 是否按需构造; false 时 text 为空串, 前端不应据此清空已有选区.
    pub text_included: bool,
    pub text: String,
    pub runs: Vec<TerminalRunData>,
    pub clipboard: Option<String>,
    pub cwd: Option<String>,
}

// 终端轮询空闲早退用的轻量原子元数据快照 (无需抢占 terminal 锁).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalPollMeta {
    pub link: u64,
    pub meta_seq: u64,
    pub sync_active: bool,
    pub clipboard_pending: bool,
}

// 终端网格选区单行高亮范围 (视口 0-based 行列坐标).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalSelectionSpan {
    pub row: i32,
    pub col: i32,
    pub cells: i32,
}

// 基于 vt100::Screen 真实单元格计算的精确选区结果.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalSelection {
    pub spans: Vec<TerminalSelectionSpan>,
    pub text: String,
    // 选区覆盖行的基准文本 (与界面 spans_text 算法一致), 供前端在常规帧跳过 text 时比对刷新前后选区文字是否变化.
    pub spans_text: String,
    pub truncated: bool,
}

// 桌面界面专用的分区状态快照: 未变分区直接复用 Arc 缓存, 消除 500ms/1s 轮询重复序列化与深比较.
#[derive(Clone, Debug)]
pub struct UserStateSnapshot {
    pub rev: u64,
    pub connections_rev: u64,
    pub proxies_rev: u64,
    pub settings_rev: u64,
    pub commands_rev: u64,
    pub sessions_rev: u64,
    pub tasks_rev: u64,
    pub mcp_status_rev: u64,
    pub connections: Arc<Value>,
    pub proxies: Arc<Value>,
    pub settings: Arc<Value>,
    pub quick_commands: Arc<Value>,
    pub command_groups: Arc<Value>,
    pub quick_commands_error: Arc<str>,
    pub sessions: Arc<Value>,
    pub active_session_id: Option<String>,
    pub tasks: Arc<Vec<Arc<Value>>>,
    pub mcp_status: Arc<Value>,
}

struct UserStateCache {
    connections_rev: u64,
    connections_list: Arc<Vec<Connection>>,
    connections_json: Arc<Value>,
    proxies_rev: u64,
    proxies_json: Arc<Value>,
    settings_key: (u64, u64),
    settings_out_rev: u64,
    settings_json: Arc<Value>,
    commands_rev: u64,
    commands_loaded: bool,
    commands_out_rev: u64,
    quick_commands_json: Arc<Value>,
    command_groups_json: Arc<Value>,
    quick_commands_error: Arc<str>,
    sessions_key: (u64, u64),
    sessions_out_rev: u64,
    sessions_json: Arc<Value>,
    active_session_id: Option<String>,
    tasks_rev: u64,
    tasks_json: Arc<Vec<Arc<Value>>>,
    mcp_status_rev: u64,
    mcp_status_json: Arc<Value>,
}

impl Default for UserStateCache {
    fn default() -> Self {
        let z_empty_arr = Arc::new(Value::Array(Vec::new()));
        Self {
            connections_rev: 0,
            connections_list: Arc::new(Vec::new()),
            connections_json: z_empty_arr.clone(),
            proxies_rev: 0,
            proxies_json: z_empty_arr.clone(),
            settings_key: (0, 0),
            settings_out_rev: 0,
            settings_json: Arc::new(Value::Null),
            commands_rev: 0,
            commands_loaded: false,
            commands_out_rev: 0,
            quick_commands_json: z_empty_arr.clone(),
            command_groups_json: z_empty_arr.clone(),
            quick_commands_error: Arc::from(""),
            sessions_key: (0, 0),
            sessions_out_rev: 0,
            sessions_json: z_empty_arr,
            active_session_id: None,
            tasks_rev: 0,
            tasks_json: Arc::new(Vec::new()),
            mcp_status_rev: 0,
            mcp_status_json: Arc::new(Value::Null),
        }
    }
}

pub struct Backend {
    store: Arc<ConfigStore>,
    commands: crate::commands::CommandStore,
    state: Mutex<State>,
    // 目录请求和补全标识共用全局序号, 标签重连后旧标识也不会重复.
    list_seq: AtomicU64,
    // 全局单调递增会话代次, 即使同毫秒重连也能严格区分新旧会话.
    session_link_seq: AtomicU64,
    // 传输与独立命令分开限流, 两个大文件传输不会挡住命令执行.
    transfer_slots: TransferSlots,
    // 进程级临时文件独占注册表, 防止多标签同时写同一本机或远端 .hipssh-part.
    part_registry: PartOwnerRegistry,
    command_slots: Arc<Semaphore>,
    // 终端有新输出时唤醒界面刷新; 只保留一个许可, 连续输出自然合并.
    pub(crate) terminal_changed: tokio::sync::Notify,
    // 全局可见状态修订号: 会话、任务、监控、配置或 MCP 活动变化时单调递增, 供界面 500ms 轮询无锁跳过无效 state 序列化.
    state_rev: Arc<AtomicU64>,
    // 细粒度分区修订号: 驱动 state_snapshot() 仅重建发生变化的分区.
    sessions_rev: Arc<AtomicU64>,
    // 活跃标签监控独立修订号: 仅当前前台标签监控采样/报错/清空或切换活跃标签时递增, 后台标签采样不唤醒界面状态重建.
    active_monitor_rev: Arc<AtomicU64>,
    tasks_rev: Arc<AtomicU64>,
    mcp_status_rev: AtomicU64,
    // 已记录任务的 stdout/stderr/transfer_diagnostics 近似总字节数, 低于预算时零锁跳过 trim_task_outputs.
    task_output_bytes: Arc<AtomicUsize>,
    // 桌面端状态快照分区缓存.
    state_cache: Mutex<UserStateCache>,
    // 异步侧串行化 operations.jsonl 落盘, 限制并发写入最多占用 1 个 blocking 线程.
    op_log_lock: tokio::sync::Mutex<()>,
    // 当前处于 running 的传输任务数与 500ms 衰减桶: 仅传输进行中按 500ms 推进修订号以刷新停滞速度衰减, 空闲期零递增.
    running_transfers: Arc<AtomicUsize>,
    decay_bucket: AtomicU64,
    // MCP 在线客户端 (15s) 与终端租约 (20s) 的下一次到期单调毫秒, 到期瞬间自动推进一次 state_rev.
    mcp_client_expire_mono: AtomicU64,
    lease_expire_mono: AtomicU64,
    // MCP 服务的监听任务与状态 (网址, 或未运行的原因); 异步锁让启动、换端口、关闭依次进行.
    mcp_http: tokio::sync::Mutex<(Option<tokio::task::JoinHandle<()>>, std::result::Result<String, String>)>,
}

struct TransferSlots {
    // 只有队首任务等空位, 后面的任务按 Tokio 锁的顺序排队, 取消时自动让出队首.
    head: tokio::sync::Mutex<()>,
    counts: Mutex<(usize, usize)>, // (并发上限, 已占用)
    changed: Notify,
}

struct TransferSlot<'a>(&'a TransferSlots);

impl TransferSlots {
    fn new(c_limit: usize) -> Self {
        Self { head: tokio::sync::Mutex::new(()), counts: Mutex::new((c_limit, 0)), changed: Notify::new() }
    }

    async fn acquire(&self) -> TransferSlot<'_> {
        let _z_head = self.head.lock().await;
        loop {
            {
                let mut l_counts = lock_unpoison(&self.counts);
                if l_counts.1 < l_counts.0 {
                    l_counts.1 += 1;
                    return TransferSlot(self);
                }
            }
            self.changed.notified().await;
        }
    }

    fn resize(&self, c_limit: usize) {
        lock_unpoison(&self.counts).0 = c_limit;
        self.changed.notify_one();
    }
}

impl Drop for TransferSlot<'_> {
    fn drop(&mut self) {
        lock_unpoison(&self.0.counts).1 -= 1;
        self.0.changed.notify_one();
    }
}

struct TaskHandle {
    task: Arc<Mutex<Task>>,
    created_at: Instant,
    rev: Arc<AtomicU64>,
    running_transfer: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
    // 终态/非运行中传输任务的摘要 JSON 缓存: 未变更时免锁 Mutex<Task> 且零重序列化.
    summary_cache: Mutex<Option<(u64, Arc<Value>)>>,
}

impl TaskHandle {
    fn summary_arc(&self) -> Option<Arc<Value>> {
        if !self.running_transfer.load(Ordering::Acquire) {
            let l_rev = self.rev.load(Ordering::Acquire);
            if let Some((l_cached_rev, l_val)) = lock_unpoison(&self.summary_cache).as_ref()
                && *l_cached_rev == l_rev
            {
                return Some(l_val.clone());
            }
        }
        let z_task = self.task.lock().ok()?;
        let z_summary = Arc::new(task_summary(&z_task));
        if !z_task.counted_running {
            *lock_unpoison(&self.summary_cache) = Some((z_task.revision, z_summary.clone()));
        }
        Some(z_summary)
    }
}

#[derive(Default)]
struct State {
    sessions: HashMap<String, Arc<LiveSession>>,
    tabs: Vec<ConnectionTab>,
    // 正在执行手动重连的标签集合: 在全局状态锁内占坑, 防止双击或用户与 MCP 并发重入重连.
    reconnecting_tabs: HashSet<String>,
    tasks: HashMap<String, Arc<TaskHandle>>,
    active_session_id: Option<String>,
    // 桌面界面是否启用监控采集 (无界面 CLI/MCP 服务默认关闭): 与 active_session_id/sessions 共用同一把 state 锁, 避免启停竞态泄漏后台监控任务.
    monitor_enabled: bool,
    // 主窗口是否处于最小化/暂停态: 为 true 时暂停远端监控采集但保留当前会话已有监控快照, 恢复后无缝续采.
    ui_paused: bool,
    mcp_running: bool,
    // MCP 会话标识 -> (客户端名称, 最近请求时间); 超时未请求即视为离线.
    mcp_clients: HashMap<String, (String, Instant)>,
    // 最近的 MCP 操作: (方法, 客户端, 摘要, 是否成功, 时间), 新的在前.
    // MCP 最近操作: (方法, 客户端, 对象, 成功, 时间, 执行内容, 失败原因); 内容与原因各限 500 字.
    mcp_activity: VecDeque<(String, String, String, bool, u64, String, String)>,
}

#[derive(Clone, Default)]
struct AutoReconnectState {
    active: bool,
    attempt: u32,
    max_attempts: u32,
    next_retry_at_ms: Option<u64>,
    last_error: Option<String>,
}

#[derive(Clone)]
struct ConnectionTab {
    id: String,
    connection_id: Option<String>,
}

#[derive(Default)]
struct MonitorControl {
    generation: u64,
    // 停止信号与前后台模式通道同生共灭, 统一在 monitor_ctrl 锁内更新, 杜绝并发 sync_monitors 导致的模式倒置.
    running: Option<(oneshot::Sender<()>, tokio::sync::watch::Sender<bool>)>,
    // 当前会话是否为前台活跃标签: 控制采样更新时是否推进全局 active_monitor_rev.
    active: bool,
}

struct LiveSession {
    id: String,
    // 会话代次 (建立时的毫秒时间戳): 同一标签重连沿用 ID, 界面据此识别旧文件列表需要作废.
    link: u64,
    // 目录读取和修改按连接串行, 一台慢服务器不影响其他连接.
    file_slot: Arc<tokio::sync::Mutex<()>>,
    // 主连接目录浏览与文件操作复用的 SFTP v3 客户端 (受 file_slot 串行保护); 失效时自动重建或临时借用专连池租约.
    browse_sftp: Mutex<Option<Arc<dyn SftpClient>>>,
    // 远端已确认未启用或未安装 SFTP 服务时的原因缓存: 停止重复补拨独立连接、重试与后台预热.
    sftp_unavailable: Mutex<Option<String>>,
    file_details: Mutex<Option<FileDetailsTask>>,
    // 本终端历史按预算分配的字节数 (行数 x 列数 x 每格约 32 字节), 各终端合计用于新终端的额度计算.
    history_bytes: std::sync::atomic::AtomicUsize,
    // 会话级文件传输引擎门面: 统一收拢连接池、硬泳道调度、优雅退役、强制关闭与上传在途并发限流.
    transfer_hub: Arc<SessionTransferHub>,
    // 主连接认证成功后可重用的凭据, 只驻留内存 (供管理员密码代填、自动重连与专连拨号使用).
    transfer_auth: Mutex<Option<TransferAuth>>,
    // 建立主连接时所用代理配置的快照 (含解密后的密码); 传输连接沿用, 代理修改或删除在新会话生效.
    proxy: Mutex<Option<Arc<ProxyRoute>>>,
    // 主连接已确认的主机指纹, 传输连接必须一致, 不再重复询问.
    host_fingerprint: Mutex<Option<String>>,
    main_link: Arc<SshLinkState>,
    // 主连接出站无锁写统计 (回退主连接传输时供遥测报告读取).
    main_write_stats: Arc<TransferWriteStats>,
    connection: Connection,
    actor: Actor,
    status: Mutex<String>,
    handle: Mutex<Option<Arc<client::Handle<SshHandler>>>>,
    // 主连接套接字的副本, 断开时用于强制终止 (见 ssh_connect).
    socket: Mutex<Option<std::net::TcpStream>>,
    // 主连接最近一次 SSH 探活往返延迟 (毫秒), -1 表示尚未测量或已失效.
    latency_ms: AtomicI64,
    terminal_tx: Mutex<Option<mpsc::Sender<TerminalInput>>>,
    // 终端通道代次: 每次打开终端换新值 (在 terminal_tx 锁内更新), 界面带上它写入, 旧终端的待发输入不会进入新终端.
    terminal_gen: AtomicU64,
    // 只保留最新尺寸: 发送端忙于大段输入时连续调整窗口, 中间尺寸可以丢弃, 最后一次不能丢.
    resize_tx: Mutex<Option<tokio::sync::watch::Sender<(u16, u16)>>>,
    terminal: Mutex<Terminal>,
    // 终端元数据轻量原子快照 (批解析/resize/reset/reconnect/recover 及同步输出/剪贴板变化时更新): 供 UI 无锁空闲早退与输入无锁读取模式.
    terminal_meta_seq: AtomicU64,
    terminal_sync_active: AtomicBool,
    terminal_clipboard_pending: AtomicBool,
    terminal_alternate_screen: AtomicBool,
    terminal_application_cursor: AtomicBool,
    // 终端通道已打开或正在打开; 终端退出后 SSH 连接保留, 文件传输和独立命令照常使用.
    shell: AtomicBool,
    // 终端 PTY 与 Shell 已由服务端确认就绪: 仅在确认后才允许启动监控脚本, 避免登录握手或仅 SFTP 账号抢开监控通道.
    shell_ready: AtomicBool,
    shell_stop: Mutex<Option<oneshot::Sender<()>>>,
    // 监控任务控制: 代次、停止信号、前后台模式通知与活跃标记统一受单锁保护, 防止启停和切标签竞态.
    monitor_ctrl: Mutex<MonitorControl>,
    // 远端已明确不支持监控 (无 /proc、拒绝 exec 或非 POSIX/Windows 宿主), 避免重复拉起脚本.
    monitor_unsupported: AtomicBool,
    // 窗口最小化暂停监控时保留已有快照与网卡历史, 恢复后无缝续采.
    monitor_preserve: AtomicBool,
    // 本会话监控快照单调修订号 (与 monitor 锁内同步递增), 供桌面端 O(1) 判定监控数据是否变化.
    monitor_rev: AtomicU64,
    active_monitor_rev: Arc<AtomicU64>,
    // 共享全局与会话分区修订号, 会话字段更新时无锁推进.
    state_rev: Arc<AtomicU64>,
    sessions_rev: Arc<AtomicU64>,
    trust: Mutex<Option<TrustPrompt>>,
    // 正在等待用户确认主机指纹弹窗: 握手网络超时计时在此期间暂停, 不因人工思考触发误超时.
    trust_waiting: AtomicBool,
    // 待回答的认证请求: (随机请求标识, 提示, 回答通道). 三者放在一起: 状态快照拿到的提示与标识一定属于同一轮,
    // 界面带回标识在同一把锁内核对并取走, 迟到或重复的回答不会交给下一轮.
    auth_answers: Mutex<Option<(String, Vec<AuthPrompt>, oneshot::Sender<Vec<String>>)>>,
    connect_cancel: Mutex<Option<oneshot::Sender<()>>>,
    // 断线收尾只执行一次: run_shell 与 watch_connection 竞态发现断连时避免重复收尾或拉起两个自动重连任务.
    drop_handled: AtomicBool,
    // 本会话是否请求过交互终端 (非仅文件模式): 自动重连成功后据此决定是否自动恢复终端.
    had_shell: AtomicBool,
    // 断线自动重连的进度状态与取消信号.
    reconnect_state: Mutex<AutoReconnectState>,
    reconnect_cancel: Mutex<Option<oneshot::Sender<()>>>,
    // 本会话已累计经历的连续短命自动重连次数 (手动新建/重连为 0, 稳定在线满 30 秒后在下一次断线时清零).
    auto_reconnect_streak: u32,
    // OSC 7 上报的远端当前工作目录镜像: state_json 无须争抢 terminal 锁即可读取.
    cwd: Mutex<Option<String>>,
    lease: Mutex<Option<Lease>>,
    last_user_input: Mutex<Option<Instant>>,
    // 终端输入行状态: (用户输入未回车的字符数, 正处于括号粘贴中, 上一块末尾未完的控制序列).
    // 大段粘贴按块写入, 状态要跨块延续; 重新打开终端时清空. 字符数大于 0 时提示 MCP 不要直接接着输入 (按键推测, 仅供参考).
    input_line: Mutex<(usize, bool, String)>,
    // MCP 上次代填管理员密码的时间, 用于拒绝短时间内重复代填.
    admin_input: Mutex<Option<Instant>>,
    // 桌面端强类型监控快照 (写时复制 Arc, 零 JSON 序列化直读).
    monitor: Mutex<Option<Arc<MonitorData>>>,
    identity_cache: Mutex<HashMap<(char, u32), (Option<String>, Instant)>>,
    file_time_cache: tokio::sync::Mutex<Option<ServerFileTimes>>,
}

struct LiveSessionInit {
    id: String,
    link: u64,
    history_bytes: usize,
    part_registry: PartOwnerRegistry,
    transfer_auth: Option<TransferAuth>,
    proxy: Option<Arc<ProxyRoute>>,
    host_fingerprint: Option<String>,
    main_link: Arc<SshLinkState>,
    main_write_stats: Arc<TransferWriteStats>,
    connection: Connection,
    actor: Actor,
    handle: Option<Arc<client::Handle<SshHandler>>>,
    socket: Option<std::net::TcpStream>,
    terminal_tx: mpsc::Sender<TerminalInput>,
    terminal_gen: u64,
    resize_tx: tokio::sync::watch::Sender<(u16, u16)>,
    terminal: Terminal,
    state_rev: Arc<AtomicU64>,
    sessions_rev: Arc<AtomicU64>,
    active_monitor_rev: Arc<AtomicU64>,
    connect_cancel: Option<oneshot::Sender<()>>,
    had_shell: bool,
    auto_reconnect_streak: u32,
}

impl LiveSession {
    fn new(c_init: LiveSessionInit) -> Arc<Self> {
        let z_cwd = c_init.terminal.cwd.clone();
        let z_sync_active = c_init.terminal.sync_since.is_some();
        let z_clip_pending = c_init.terminal.clipboard.is_some();
        let z_alt_screen = c_init.terminal.parser.screen().alternate_screen();
        let z_app_cursor = c_init.terminal.parser.screen().application_cursor();
        Arc::new(Self {
            id: c_init.id,
            link: c_init.link,
            file_slot: Arc::new(tokio::sync::Mutex::new(())),
            browse_sftp: Mutex::new(None),
            sftp_unavailable: Mutex::new(None),
            file_details: Mutex::new(None),
            history_bytes: std::sync::atomic::AtomicUsize::new(c_init.history_bytes),
            transfer_hub: Arc::new(SessionTransferHub::with_part_registry(c_init.part_registry)),
            transfer_auth: Mutex::new(c_init.transfer_auth),
            proxy: Mutex::new(c_init.proxy),
            host_fingerprint: Mutex::new(c_init.host_fingerprint),
            main_link: c_init.main_link,
            main_write_stats: c_init.main_write_stats,
            connection: c_init.connection,
            actor: c_init.actor,
            status: Mutex::new("connecting".into()),
            handle: Mutex::new(c_init.handle),
            socket: Mutex::new(c_init.socket),
            latency_ms: AtomicI64::new(-1),
            terminal_tx: Mutex::new(Some(c_init.terminal_tx)),
            terminal_gen: AtomicU64::new(c_init.terminal_gen),
            resize_tx: Mutex::new(Some(c_init.resize_tx)),
            terminal_meta_seq: AtomicU64::new(1),
            terminal_sync_active: AtomicBool::new(z_sync_active),
            terminal_clipboard_pending: AtomicBool::new(z_clip_pending),
            terminal_alternate_screen: AtomicBool::new(z_alt_screen),
            terminal_application_cursor: AtomicBool::new(z_app_cursor),
            terminal: Mutex::new(c_init.terminal),
            trust: Mutex::new(None),
            trust_waiting: AtomicBool::new(false),
            auth_answers: Mutex::new(None),
            shell: AtomicBool::new(false),
            shell_ready: AtomicBool::new(false),
            shell_stop: Mutex::new(None),
            monitor_ctrl: Mutex::new(MonitorControl::default()),
            monitor_unsupported: AtomicBool::new(false),
            monitor_preserve: AtomicBool::new(false),
            monitor_rev: AtomicU64::new(0),
            active_monitor_rev: c_init.active_monitor_rev,
            state_rev: c_init.state_rev,
            sessions_rev: c_init.sessions_rev,
            connect_cancel: Mutex::new(c_init.connect_cancel),
            drop_handled: AtomicBool::new(false),
            had_shell: AtomicBool::new(c_init.had_shell),
            reconnect_state: Mutex::new(AutoReconnectState::default()),
            reconnect_cancel: Mutex::new(None),
            auto_reconnect_streak: c_init.auto_reconnect_streak,
            cwd: Mutex::new(z_cwd),
            lease: Mutex::new(None),
            last_user_input: Mutex::new(None),
            input_line: Mutex::new((0, false, String::new())),
            admin_input: Mutex::new(None),
            monitor: Mutex::new(None),
            identity_cache: Mutex::new(HashMap::new()),
            file_time_cache: tokio::sync::Mutex::new(None),
        })
    }

    // 同步终端元数据原子量 (调用方持有 terminal 锁), 供桌面 25ms 轮询无锁早退且不漏刷 DEC 2026、OSC 52、备用屏与应用光标模式.
    fn sync_terminal_meta(&self, c_term: &Terminal, c_bump: bool) {
        let z_screen = c_term.parser.screen();
        self.terminal_sync_active.store(c_term.sync_since.is_some(), Ordering::Release);
        self.terminal_clipboard_pending.store(c_term.clipboard.is_some(), Ordering::Release);
        self.terminal_alternate_screen.store(z_screen.alternate_screen(), Ordering::Release);
        self.terminal_application_cursor.store(z_screen.application_cursor(), Ordering::Release);
        if c_bump {
            self.terminal_meta_seq.fetch_add(1, Ordering::Release);
        }
    }

    fn bump_state(&self) {
        self.sessions_rev.fetch_add(1, Ordering::Release);
        self.state_rev.fetch_add(1, Ordering::Release);
    }

    fn ssh_handle(&self) -> Result<Arc<client::Handle<SshHandler>>> {
        lock_unpoison(&self.handle).clone().context("SSH 尚未连接")
    }
}

// 每条 SSH 连接的运行期统计与断连诊断状态. 旧传输连接退役后可能仍在收包或回调断开.
#[derive(Default)]
struct SshLinkState {
    // 读写热路径计数器: 全无锁更新, 供断连诊断、忙链豁免和传输空闲判定使用.
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    last_tcp_rx_mono: AtomicU64,
    last_tcp_tx_mono: AtomicU64,
    // 当前正在阻塞写入 TCP 套接字的开始单调毫秒 (0 表示无阻塞写), 用于识别出站假死与忙链豁免.
    tx_pending_since_mono: AtomicU64,
    last_data_mono: AtomicU64,
    last_pong_mono: AtomicU64,
    // 休眠时钟采样的 1 秒无锁节流门控, 避免高频收包重复加锁.
    rx_clock_gate_mono: AtomicU64,
    kex_count: AtomicU64,
    // 本端主动断开、取消或退役时标记, 避免把正常关闭记入断连诊断与日志.
    user_closed: AtomicBool,
    // 远端 SSH Identification Banner 无锁槽位 (在 kex_done 采集, 供主连兜底遥测使用).
    remote_banner: RemoteBannerCell,
    diag: Mutex<LinkDiag>,
}

#[derive(Default, Clone)]
struct LinkDiag {
    // 认证通过后的上线时刻: 0 表示尚未完成认证, 握手/认证期断连不计入已建连断连日志.
    connected_mono: u64,
    connected_awake: u64,
    connected_wall: u64,
    // 最近一次收包/探活时刻的 (休眠停表毫秒, 墙钟毫秒), 成对更新避免数据撕裂.
    rx_clock_awake: u64,
    rx_clock_wall: u64,
    // watch_connection 观测到的系统休眠跨度 (与 awake/wall 差值互为兜底).
    sleep_secs: u64,
    sleep_at_mono: u64,
    via_proxy: bool,
    local_addr: Option<std::net::SocketAddr>,
    peer_addr: Option<std::net::SocketAddr>,
    remote_sshid: String,
    cipher: String,
    kex: String,
    strict_kex: bool,
    error: Option<String>,
    detail: Option<String>,
}

impl SshLinkState {
    fn mark_route(
        &self,
        c_via_proxy: bool,
        c_local: Option<std::net::SocketAddr>,
        c_peer: Option<std::net::SocketAddr>,
    ) {
        let mut z_diag = lock_unpoison(&self.diag);
        z_diag.via_proxy = c_via_proxy;
        z_diag.local_addr = c_local;
        z_diag.peer_addr = c_peer;
    }

    fn mark_authenticated(&self) {
        let mut z_diag = lock_unpoison(&self.diag);
        z_diag.connected_mono = mono_ms();
        z_diag.connected_awake = awake_ms();
        z_diag.connected_wall = epoch_ms();
    }

    fn touch_rx_clock(&self, c_mono: u64) {
        let z_prev = self.rx_clock_gate_mono.load(Ordering::Relaxed);
        if z_prev != 0 && c_mono.saturating_sub(z_prev) < 1000 {
            return;
        }
        self.rx_clock_gate_mono.store(c_mono, Ordering::Relaxed);
        let mut z_diag = lock_unpoison(&self.diag);
        z_diag.rx_clock_awake = awake_ms();
        z_diag.rx_clock_wall = epoch_ms();
    }

    fn mark_data(&self) {
        let z_mono = mono_ms();
        self.last_data_mono.store(z_mono, Ordering::Relaxed);
        self.touch_rx_clock(z_mono);
    }

    fn mark_pong(&self) {
        let z_mono = mono_ms();
        self.last_pong_mono.store(z_mono, Ordering::Relaxed);
        self.touch_rx_clock(z_mono);
    }

    fn mark_kex(&self, c_names: &russh::Names, c_sshid: &[u8]) {
        let z_mono = mono_ms();
        self.kex_count.fetch_add(1, Ordering::Relaxed);
        self.rx_clock_gate_mono.store(z_mono, Ordering::Relaxed);
        self.remote_banner.record_raw(c_sshid);
        let mut z_diag = lock_unpoison(&self.diag);
        z_diag.rx_clock_awake = awake_ms();
        z_diag.rx_clock_wall = epoch_ms();
        if z_diag.remote_sshid.is_empty() && !c_sshid.is_empty() {
            z_diag.remote_sshid = safe_error(&String::from_utf8_lossy(c_sshid));
        }
        z_diag.cipher = c_names.cipher.as_ref().to_owned();
        z_diag.kex = c_names.kex.as_ref().to_owned();
        z_diag.strict_kex = c_names.strict_kex();
    }

    fn mark_tcp_rx(&self, c_bytes: usize, c_refresh_clock: bool) {
        self.rx_bytes.fetch_add(c_bytes as u64, Ordering::Relaxed);
        if c_refresh_clock {
            self.last_tcp_rx_mono.store(mono_ms(), Ordering::Relaxed);
        }
    }

    fn mark_tcp_tx(&self, c_bytes: usize) {
        self.tx_bytes.fetch_add(c_bytes as u64, Ordering::Relaxed);
        self.last_tcp_tx_mono.store(mono_ms(), Ordering::Relaxed);
    }

    fn mark_tx_pending(&self, c_pending: bool) {
        self.tx_pending_since_mono.store(if c_pending { mono_ms() } else { 0 }, Ordering::Relaxed);
    }

    fn tcp_write_stalled_ms(&self) -> u64 {
        let z_since = self.tx_pending_since_mono.load(Ordering::Relaxed);
        if z_since == 0 {
            0
        } else {
            mono_ms().saturating_sub(z_since)
        }
    }

    fn mark_user_closed(&self) {
        self.user_closed.store(true, Ordering::Release);
    }

    fn record_sleep(&self, c_secs: u64) {
        let mut z_diag = lock_unpoison(&self.diag);
        z_diag.sleep_secs = c_secs;
        z_diag.sleep_at_mono = mono_ms();
    }

    fn last_rx_mono(&self) -> u64 {
        self.last_tcp_rx_mono
            .load(Ordering::Relaxed)
            .max(self.last_data_mono.load(Ordering::Relaxed))
            .max(self.last_pong_mono.load(Ordering::Relaxed))
    }

    fn has_error(&self) -> bool {
        lock_unpoison(&self.diag).error.is_some()
    }

    // 统一识别显式代理与系统级 TUN/Fake-IP (198.18.0.0/15) 透明代理, 供空闲探活、建连策略与主连保活共用.
    fn via_proxy(&self) -> bool {
        lock_unpoison(&self.diag).via_proxy
    }

    fn via_proxy_or_tun(&self) -> bool {
        let z_diag = lock_unpoison(&self.diag);
        z_diag.via_proxy
            || transfer::transport::is_fake_ip(z_diag.peer_addr)
            || transfer::transport::is_fake_ip(z_diag.local_addr)
    }

    // 返回连接路由标签, 供传输诊断输出使用.
    fn route_label(&self) -> &'static str {
        let z_diag = lock_unpoison(&self.diag);
        transfer::transport::route_label(z_diag.via_proxy, z_diag.local_addr, z_diag.peer_addr)
    }

    fn has_authenticated(&self) -> bool {
        lock_unpoison(&self.diag).connected_mono != 0
    }

    // 返回自本次认证上线以来已存活的毫秒数; 尚未认证返回 0.
    fn uptime_ms(&self) -> u64 {
        let z_connected = lock_unpoison(&self.diag).connected_mono;
        if z_connected == 0 {
            0
        } else {
            mono_ms().saturating_sub(z_connected)
        }
    }

    fn error(&self) -> Option<String> {
        lock_unpoison(&self.diag).error.clone()
    }

    fn detail(&self) -> Option<String> {
        lock_unpoison(&self.diag).detail.clone()
    }

    fn set_error_once(&self, c_error: String, c_detail: Option<String>) -> bool {
        let mut z_diag = lock_unpoison(&self.diag);
        if z_diag.error.is_some() {
            return false;
        }
        z_diag.error = Some(c_error);
        z_diag.detail = c_detail;
        true
    }
}

impl LinkTrafficObserver for SshLinkState {
    fn on_tcp_rx(&self, bytes: usize, refresh_clock: bool) {
        self.mark_tcp_rx(bytes, refresh_clock);
    }

    fn on_tcp_tx(&self, bytes: usize) {
        self.mark_tcp_tx(bytes);
    }

    fn on_tx_pending(&self, pending: bool) {
        self.mark_tx_pending(pending);
    }
}

// 补全后的目录条目, 以及服务器时区与时间提示.
type FileDetails = (Vec<Value>, (Option<String>, Option<String>));

// 目录浏览通道载体: 优先复用主连接常驻 SFTP v3 客户端, 主连受限时临时借用连接池租约并在操作完成后自动 0-RTT 归还.
enum BrowseClient {
    CachedPrimary(Arc<dyn SftpClient>),
    PoolLease(ChannelLease),
}

impl BrowseClient {
    fn sftp(&self) -> &Arc<dyn SftpClient> {
        match self {
            Self::CachedPrimary(c) => c,
            Self::PoolLease(lease) => &lease.sftp,
        }
    }

    fn invalidate(&self, c_session: &LiveSession) {
        match self {
            Self::CachedPrimary(c) => drop_browse_sftp(c_session, c),
            Self::PoolLease(lease) => lease.mark_link_suspect(),
        }
    }

    fn check<T>(&self, c_session: &LiveSession, c_result: Result<T>) -> Result<T> {
        if let Err(ref err) = c_result
            && is_browse_retryable(err)
        {
            self.invalidate(c_session);
        }
        c_result
    }

    async fn run_timed<T, E, F>(
        &self,
        c_session: &LiveSession,
        c_timeout: Duration,
        c_timeout_msg: &'static str,
        c_fut: F,
    ) -> Result<T>
    where
        E: Into<anyhow::Error>,
        F: std::future::Future<Output = std::result::Result<T, E>>,
    {
        let z_res = tokio::time::timeout(c_timeout, c_fut)
            .await
            .context(c_timeout_msg)
            .and_then(|c| c.map_err(Into::into));
        self.check(c_session, z_res)
    }
}

#[derive(Default)]
struct BrowseOperation {
    primary_channel: Option<Weak<dyn SftpClient>>,
    write_started: bool,
}

struct FileDetailsTask {
    seq: u64,
    // 结果已被界面取走等待时, 新请求仍可取消旧任务.
    abort: tokio::task::AbortHandle,
    pending: Option<(String, tokio::task::JoinHandle<FileDetails>)>,
}

struct ServerFileTimes {
    timezone: Option<String>,
    formatted: HashMap<u64, String>,
    hint: Option<String>,
    expires_at: Instant,
}

struct SshHandler {
    session: Weak<LiveSession>,
    store: Arc<ConfigStore>,
    link: Arc<SshLinkState>,
    // 建连时固化的目标名称快照: 即使自动重连后旧会话 Weak 失效, 断连日志仍保留真实目标名.
    target: String,
    // 自动重连等无需弹窗场景直接携带已确认指纹, 避免旧会话释放后重协商找不到指纹.
    confirmed_fingerprint: Option<String>,
    // 自动重连期间检测到主机指纹不一致时置位, 立即永久停止自动重连.
    host_key_mismatch: Option<Arc<AtomicBool>>,
}

// 统一格式化断连日志与探活使用的连接目标名称.
fn connection_target(c_conn: &Connection) -> String {
    format!("{} ({}:{})", c_conn.name, c_conn.host, c_conn.port)
}

// 断开会话的返回结果: 区分“仅限离线时因在线跳过”与“实际摘除的当前会话 (用于同标签重连平滑移交终端)”.
enum DisconnectOutcome {
    Skipped,
    Disconnected(Option<Arc<LiveSession>>),
}

struct TerminalInput {
    // 统一由 Zeroizing<Vec<u8>> 托管字节缓冲: 密码路径全链路零裸拷贝, 发送完成或中途丢弃均自动清零.
    data: Zeroizing<Vec<u8>>,
    actor: Actor,
    lease_id: Option<String>,
    // 代填的密码: 写入任务发送前再确认光标行仍是密码提示.
    password: bool,
}
struct TrustPrompt {
    fingerprint: String,
    changed: bool,
    answer: oneshot::Sender<bool>,
}
#[derive(Clone, Serialize)]
struct AuthPrompt {
    prompt: String,
    echo: bool,
}
struct Lease {
    id: String,
    until: Instant,
}
// 会话监控实时阶段: 与强类型监控快照同步直读, 避免界面 250ms 刷新混用滞后 500ms 的旧会话状态 JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorPhase {
    Empty,
    Connecting,
    ConnectedFilesOnly,
    ConnectedShell,
    Disconnected,
}

#[derive(Clone)]
pub struct MonitorSnapshot {
    pub link: u64,
    pub rev: u64,
    pub phase: MonitorPhase,
    pub data: Option<Arc<MonitorData>>,
}

// 强类型监控快照: 供同进程桌面界面零 JSON 直读, MCP 则提取轻量标量摘要.
#[derive(Clone)]
pub struct MonitorData {
    pub cpu_percent: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub memory_cache_bytes: u64,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub processes: Arc<Vec<ProcessMetric>>,
    pub processes_rev: u64,
    pub processes_truncated: bool,
    pub interfaces: Vec<InterfaceMetric>,
    pub interfaces_truncated: bool,
    pub error: Option<String>,
    pub history: RateHistory,
}
#[derive(Clone)]
struct ProcSample {
    cpu_total: u64,
    cpu_idle: u64,
    memory_total: u64,
    memory_used: u64,
    swap_total: u64,
    swap_used: u64,
    memory_cache: u64,
    interfaces: Vec<InterfaceSample>,
    interfaces_truncated: bool,
    processes: Vec<RawProcess>,
    processes_truncated: bool,
    clock_ticks: u64,
    cpu_count: u32,
    // 本次是否含进程列表 (每 3 次采样一次) 与服务器运行秒数.
    has_processes: bool,
    uptime: Option<f64>,
    sampled_at: Instant,
}
#[derive(Clone)]
struct RawProcess {
    pid: u32,
    name: String,
    ticks: u64,
    start_time: u64,
    rss_bytes: u64,
}
#[derive(Clone)]
struct InterfaceSample {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
    // 依据内核 /sys/class/net/<iface>/lower_* 判定该接口是否依附于同机另一张可见网卡 (如 DSA lan4->eth0、网桥、VLAN、Bond).
    layered: bool,
}
#[derive(Clone)]
pub struct ProcessMetric {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f64,
    pub memory_bytes: u64,
}

struct ProcProcessSample {
    processes: Vec<RawProcess>,
    uptime: Option<f64>,
    sampled_at: Instant,
}

#[derive(Clone)]
pub struct InterfaceMetric {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub history: RateHistory,
}
#[derive(Clone, Default)]
pub struct RateHistory {
    pub rx_bytes_per_sec: VecDeque<u64>,
    pub tx_bytes_per_sec: VecDeque<u64>,
}
type MonitorHistory = RateHistory;

impl RateHistory {
    fn push(&mut self, c_rx: u64, c_tx: u64) {
        if self.rx_bytes_per_sec.len() >= MAX_MONITOR_HISTORY {
            self.rx_bytes_per_sec.pop_front();
            self.tx_bytes_per_sec.pop_front();
        }
        self.rx_bytes_per_sec.push_back(c_rx);
        self.tx_bytes_per_sec.push_back(c_tx);
    }
}
// 追踪普通屏历史缓冲区顶部累计被淘汰 (含 CSI 3 J 清空) 的行数, 与 scrollback_len 组成单调累计滚出行基址.
#[derive(Default)]
struct ScrollTracker {
    evicted: u64,
}

impl vt100::Callbacks for ScrollTracker {
    fn on_scroll(&mut self, _: vt100::capture::RowContents<'_>, c_alternate_screen: bool) {
        if !c_alternate_screen {
            self.evicted = self.evicted.saturating_add(1);
        }
    }
}

struct Terminal {
    parser: vt100::Parser<ScrollTracker>,
    // 本终端保留的历史行数, 重新打开终端时沿用.
    scrollback: usize,
    seq: u64,
    // 普通屏已淘汰行的纪元基准: 当 evicted - evicted_epoch 超过 10 亿时安全重置, 防止长期输出溢出 i32.
    evicted_epoch: u64,
    filter: TerminalFilter,
    decoded: Vec<u8>,
    csi: Vec<u8>,
    modified_keys: u8,
    // Kitty 普通屏和备用屏各有自己的模式栈, 只支持第 1 位 (消除歧义).
    kitty_keys: [Vec<u8>; 2],
    // 0 方块, 1 下划线, 2 竖线; 来自 DECSCUSR.
    cursor_shape: u8,
    // 同步输出 (DEC 2026) 开始时间: 期间不推进 seq, 界面只显示完整的一帧.
    sync_since: Option<Instant>,
    osc: Vec<u8>,
    clipboard: Option<String>,
    // 远端 Shell 通过 OSC 7 上报的当前工作目录 (已做百分号解码与安全校验).
    cwd: Option<String>,
    // 仅在 OSC 7 改变工作目录时置位, 消除 run_shell 热路径每包克隆 cwd.
    cwd_dirty: bool,
    // 解析器出错后已重建 (见 recover), 读取循环据此请求远端重绘一次.
    recovered: bool,
}
#[derive(Clone, Copy, Default)]
enum TerminalFilter {
    #[default]
    Ground,
    Escape,
    Csi,
    Osc,
    OscEscape,
}
impl Terminal {
    fn new(c_rows: u16, c_cols: u16, c_scrollback: usize) -> Self {
        Self {
            parser: vt100::Parser::new_with_callbacks(
                non_zero(c_rows),
                non_zero(c_cols),
                c_scrollback,
                ScrollTracker::default(),
            ),
            scrollback: c_scrollback,
            // 同一标签重连会沿用会话 ID, 序号从时间戳开始, 界面不会把新终端误判为未变化.
            seq: epoch_ms(),
            evicted_epoch: 0,
            filter: TerminalFilter::default(),
            decoded: Vec::with_capacity(MAX_TERMINAL_DECODED_CHUNK),
            csi: Vec::with_capacity(64),
            modified_keys: 0,
            kitty_keys: Default::default(),
            cursor_shape: 0,
            sync_since: None,
            osc: Vec::new(),
            clipboard: None,
            cwd: None,
            cwd_dirty: false,
            recovered: false,
        }
    }

    // 同标签重连移交原终端历史时用来占位的最小空壳, 不占内存预算.
    fn empty() -> Self {
        Self::new(1, 1, 0)
    }

    // vt100 0.16 在宽字符 (如中文) 贴近行尾、尺寸变化与插删、滚动区域等序列组合时会数组越界 panic (0.18 已修复).
    // panic 若发生在读取循环持画面锁期间: 读取任务随之结束、画面锁中毒, 终端从此不再更新, 输入通道也关闭.
    // 因此解析和改尺寸仍隔离 panic 作为防御, 出错时按当前画面重建解析器 (见 recover), 终端继续工作.
    fn process(&mut self, c_data: &[u8]) -> Vec<u8> {
        let (z_rows, z_cols) = screen_size(self.parser.screen());
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.process_raw(c_data))).unwrap_or_else(|_| {
            self.recover(z_rows, z_cols);
            Vec::new()
        })
    }

    fn resize(&mut self, c_rows: u16, c_cols: u16) {
        // 使用 parser.set_size 确保缩高导致历史顶行淘汰时同样触发 on_scroll 计数.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.parser.set_size(non_zero(c_rows), non_zero(c_cols))
        }))
        .is_err()
        {
            self.recover(c_rows, c_cols);
        }
        self.seq = self.seq.wrapping_add(1);
    }

    // 解析器内部状态已不可信: 按可见画面 (含备用屏、光标位置) 和输入模式重建同尺寸的新解析器, 这一块剩余数据丢弃.
    // 重建带不过去的有: 普通屏的历史行、处于备用屏时底下的普通屏画面、滚动区域与原点模式; 读取旧画面本身也可能出错, 此时换成空白终端.
    // 因此标记 recovered, 由读取循环请求远端整屏重绘 (见 run_shell), tmux、vim 等全屏程序会按新状态重画, 不在错位的画面上继续增量刷新.
    fn recover(&mut self, c_rows: u16, c_cols: u16) {
        let z_saved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let l_screen = self.parser.screen();
            (l_screen.alternate_screen(), l_screen.contents_formatted(), l_screen.input_mode_formatted())
        }));
        self.parser = vt100::Parser::new_with_callbacks(
            non_zero(c_rows),
            non_zero(c_cols),
            self.scrollback,
            ScrollTracker::default(),
        );
        if let Ok((l_alternate, l_contents, l_modes)) = z_saved {
            let l_restored = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if l_alternate {
                    self.parser.process(b"\x1b[?1049h");
                }
                self.parser.process(l_contents.as_bytes());
                self.parser.process(l_modes.as_bytes());
            }));
            if l_restored.is_err() {
                self.parser = vt100::Parser::new_with_callbacks(
                    non_zero(c_rows),
                    non_zero(c_cols),
                    self.scrollback,
                    ScrollTracker::default(),
                );
            }
        }
        self.filter = TerminalFilter::default();
        self.evicted_epoch = 0;
        self.decoded.clear();
        self.csi.clear();
        self.osc.clear();
        self.sync_since = None;
        self.recovered = true;
        self.seq = self.seq.wrapping_add(1);
    }

    // OSC 52 只允许远端写入本机剪贴板 (vim、tmux 的复制), 不会把本机剪贴板内容返回给远端.
    fn process_raw(&mut self, c_data: &[u8]) -> Vec<u8> {
        // 普通文本直接交给解析器, 不经过转义序列缓冲.
        if matches!(self.filter, TerminalFilter::Ground) && !c_data.contains(&0x1b) {
            for l_chunk in c_data.chunks(MAX_TERMINAL_DECODED_CHUNK) {
                self.parser.process(l_chunk);
                self.bump();
            }
            return Vec::new();
        }
        let mut z_decoded = std::mem::take(&mut self.decoded);
        let mut z_replies = Vec::new();
        let mut i = 0usize;
        while i < c_data.len() {
            if matches!(self.filter, TerminalFilter::Ground) {
                let l_rest = &c_data[i..];
                if let Some(l_esc) = l_rest.iter().position(|&b| b == 0x1b) {
                    if l_esc > 0 {
                        self.emit_slice(&mut z_decoded, &l_rest[..l_esc]);
                    }
                    self.filter = TerminalFilter::Escape;
                    i += l_esc + 1;
                } else {
                    self.emit_slice(&mut z_decoded, l_rest);
                    break;
                }
                continue;
            }
            let byte = c_data[i];
            i += 1;
            match self.filter {
                TerminalFilter::Ground => unreachable!(),
                TerminalFilter::Escape if byte == b']' => {
                    self.osc.clear();
                    self.filter = TerminalFilter::Osc;
                }
                TerminalFilter::Escape if byte == b'[' => {
                    self.emit(&mut z_decoded, 0x1b);
                    self.emit(&mut z_decoded, byte);
                    self.csi.clear();
                    self.filter = TerminalFilter::Csi;
                }
                TerminalFilter::Escape => {
                    self.emit(&mut z_decoded, 0x1b);
                    if byte == 0x1b {
                        self.filter = TerminalFilter::Escape;
                    } else {
                        self.emit(&mut z_decoded, byte);
                        if byte == b'c' { self.reset_modes(); }
                        self.filter = TerminalFilter::Ground;
                    }
                }
                TerminalFilter::Csi if byte == 0x1b => {
                    self.csi.clear();
                    self.filter = TerminalFilter::Escape;
                }
                TerminalFilter::Csi => {
                    self.emit(&mut z_decoded, byte);
                    if self.csi.len() < 64 { self.csi.push(byte); }
                    if (0x40..=0x7e).contains(&byte) {
                        // 仅实现可兑现的 xterm 扩展键、Kitty 键盘协议第 1 位与查询回复.
                        let z_reply = match self.csi.as_slice() {
                            b">4;1m" => { self.modified_keys = 1; None }
                            b">4;2m" => { self.modified_keys = 2; None }
                            // Vim退出使用空参数, 与显式0一样复位扩展键.
                            b">4;0m" | b">4;m" | b">4m" | b">4n" => { self.modified_keys = 0; None }
                            b"?4m" => Some(format!("\u{1b}[>4;{}m", self.modified_keys)),
                            b"?2026h" => { self.sync_since.get_or_insert_with(Instant::now); None }
                            b"?2026l" => { self.sync_since = None; None }
                            b"?2026$p" => Some(format!("\u{1b}[?2026;{}$y", if self.sync_since.is_some() { 1 } else { 2 })),
                            b"?u" | [b'>' | b'<' | b'=', .., b'u'] => {
                                // 同一包里可能先切换备用屏再设置键盘模式, 先把切屏交给解析器.
                                self.parser.process(&z_decoded);
                                z_decoded.clear();
                                self.bump();
                                self.kitty_key_control()
                            }
                            [z_shape @ .., b' ', b'q'] => {
                                self.cursor_shape = match csi_number(z_shape, 0) { 3 | 4 => 1, 5 | 6 => 2, _ => 0 };
                                None
                            }
                            b"c" | b"0c" => Some("\u{1b}[?1;2c".to_owned()),
                            b"5n" => Some("\u{1b}[0n".to_owned()),
                            b"6n" => {
                                self.parser.process(&z_decoded);
                                z_decoded.clear();
                                // 同步输出期间不提前发布半帧.
                                self.bump();
                                let (z_row, z_col) = self.parser.screen().cursor_position();
                                Some(format!("\u{1b}[{};{}R", z_row + 1, z_col + 1))
                            }
                            _ => None,
                        };
                        if let Some(z_reply) = z_reply {
                            if z_replies.len() + z_reply.len() <= 256 { z_replies.extend_from_slice(z_reply.as_bytes()); }
                        }
                        self.csi.clear();
                        self.filter = TerminalFilter::Ground;
                    } else if matches!(byte, 0x18 | 0x1a) {
                        self.csi.clear();
                        self.filter = TerminalFilter::Ground;
                    }
                }
                TerminalFilter::Osc if byte == 0x07 => {
                    self.finish_osc();
                    self.filter = TerminalFilter::Ground;
                }
                TerminalFilter::Osc if matches!(byte, 0x18 | 0x1a) => {
                    self.osc.clear();
                    self.filter = TerminalFilter::Ground;
                }
                TerminalFilter::Osc if byte == 0x1b => {
                    self.filter = TerminalFilter::OscEscape;
                }
                TerminalFilter::Osc => {
                    // 仅保留 OSC 52 (写剪贴板) 与 OSC 7 (当前工作目录), 其他 OSC 不累积内容.
                    if self.osc.len() < 3
                        || (self.osc.starts_with(b"52;") && self.osc.len() <= MAX_OUTPUT.div_ceil(3) * 4 + 32)
                        || (self.osc.starts_with(b"7;") && self.osc.len() <= 4096 + 128)
                    {
                        self.osc.push(byte);
                    }
                }
                TerminalFilter::OscEscape if byte == b'\\' => {
                    self.finish_osc();
                    self.filter = TerminalFilter::Ground;
                }
                TerminalFilter::OscEscape if byte == 0x07 => {
                    self.finish_osc();
                    self.filter = TerminalFilter::Ground;
                }
                TerminalFilter::OscEscape if matches!(byte, 0x18 | 0x1a) => {
                    self.osc.clear();
                    self.filter = TerminalFilter::Ground;
                }
                TerminalFilter::OscEscape if byte == b']' => {
                    self.osc.clear();
                    self.filter = TerminalFilter::Osc;
                }
                TerminalFilter::OscEscape => {
                    // 新的 ESC 控制序列也会结束异常的 OSC, 保持终端可恢复.
                    self.emit(&mut z_decoded, 0x1b);
                    if byte == 0x1b {
                        self.filter = TerminalFilter::Escape;
                    } else {
                        self.emit(&mut z_decoded, byte);
                        self.filter = TerminalFilter::Ground;
                    }
                }
            }
        }
        if !z_decoded.is_empty() {
            self.parser.process(&z_decoded);
            self.bump();
        }
        z_decoded.clear();
        self.decoded = z_decoded;
        z_replies
    }

    fn kitty_key_control(&mut self) -> Option<String> {
        let z_screen = usize::from(self.parser.screen().alternate_screen());
        let z_keys = &mut self.kitty_keys[z_screen];
        match self.csi.as_slice() {
            b"?u" => return Some(format!("\u{1b}[?{}u", z_keys.last().copied().unwrap_or(0))),
            [b'>', z_flags @ .., b'u'] => {
                if z_keys.len() >= 16 { z_keys.remove(0); }
                z_keys.push(csi_number(z_flags, 0) as u8 & 1);
            }
            [b'<', z_count @ .., b'u'] => {
                let l_count = csi_number(z_count, 1).max(1) as usize;
                z_keys.truncate(z_keys.len().saturating_sub(l_count));
            }
            [b'=', z_params @ .., b'u'] => {
                let mut l_params = z_params.split(|c| *c == b';');
                let l_flags = csi_number(l_params.next().unwrap_or_default(), 0) as u8 & 1;
                let l_current = z_keys.last().copied().unwrap_or(0);
                let l_next = match csi_number(l_params.next().unwrap_or_default(), 1) {
                    2 => l_current | l_flags,
                    3 => l_current & !l_flags,
                    _ => l_flags,
                };
                match z_keys.last_mut() { Some(c) => *c = l_next, None => z_keys.push(l_next) }
            }
            _ => {}
        }
        None
    }

    fn finish_osc(&mut self) {
        if self.osc.len() <= MAX_OUTPUT.div_ceil(3) * 4 + 32 {
            if let Some(z_payload) = self.osc.strip_prefix(b"52;") {
                if let Some(z_split) = z_payload.iter().position(|c| *c == b';') {
                    let (z_selection, z_data) = z_payload.split_at(z_split);
                    // '?' 查询不返回任何内容, 远端始终不能读取本机剪贴板.
                    if z_selection.is_empty() || z_selection == b"c" {
                        if let Ok(z_data) = STANDARD.decode(&z_data[1..]) {
                            if z_data.len() <= MAX_OUTPUT {
                                if let Ok(z_text) = String::from_utf8(z_data) { self.clipboard = Some(z_text); }
                            }
                        }
                    }
                }
            } else if let Some(z_payload) = self.osc.strip_prefix(b"7;") {
                if let Some(z_cwd) = parse_osc7_cwd(z_payload)
                    && self.cwd.as_deref() != Some(z_cwd.as_str())
                {
                    self.cwd = Some(z_cwd);
                    self.cwd_dirty = true;
                }
            }
        }
        self.osc.clear();
    }

    fn emit(&mut self, c_decoded: &mut Vec<u8>, c_byte: u8) {
        c_decoded.push(c_byte);
        if c_decoded.len() == MAX_TERMINAL_DECODED_CHUNK {
            self.parser.process(c_decoded);
            self.bump();
            c_decoded.clear();
        }
    }

    // Ground 态连续普通字节整段切片拷贝, 消除逐字节状态机分派与边界判断.
    fn emit_slice(&mut self, c_decoded: &mut Vec<u8>, mut c_slice: &[u8]) {
        while !c_slice.is_empty() {
            let l_room = MAX_TERMINAL_DECODED_CHUNK - c_decoded.len();
            let l_take = c_slice.len().min(l_room);
            c_decoded.extend_from_slice(&c_slice[..l_take]);
            c_slice = &c_slice[l_take..];
            if c_decoded.len() == MAX_TERMINAL_DECODED_CHUNK {
                self.parser.process(c_decoded);
                self.bump();
                c_decoded.clear();
            }
        }
    }

    // 同步输出期间画面只到一半, 暂不通知界面; 程序异常未结束同步时 150ms 后照常刷新.
    fn bump(&mut self) {
        if self.sync_since.is_none_or(|c| c.elapsed() >= Duration::from_millis(150)) {
            self.seq = self.seq.wrapping_add(1);
        }
    }

    // 低 2 位为 xterm modifyOtherKeys 模式, 第 3 位表示 Kitty 键盘协议已开启.
    fn key_mode(&self) -> u8 {
        let z_screen = usize::from(self.parser.screen().alternate_screen());
        self.modified_keys | if self.kitty_keys[z_screen].last().is_some_and(|c| *c & 1 != 0) { 4 } else { 0 }
    }

    fn history_lines(&self) -> usize {
        self.parser.screen().scrollback_len().min(MAX_SCROLLBACK)
    }

    // 累计已滚入历史的总行数 (顶部已淘汰行数 + 当前保留的历史行数).
    // 缓冲未满时随 history_lines 增长, 缓冲满淘汰旧行时随 evicted 增长, 始终精确反映滚出行数变化.
    fn history_base(&self) -> u64 {
        self.parser
            .callbacks()
            .evicted
            .saturating_add(self.history_lines() as u64)
    }

    // 按前端冻结帧对应的 history_base 补偿后台新增输出造成的滚动行差, 计算当前应读取的真实 scrollback 偏移.
    fn effective_scroll_offset(&self, c_scroll_offset: usize, c_frame_history_base: Option<u64>) -> usize {
        let z_history_lines = self.history_lines();
        if self.parser.screen().alternate_screen() {
            return 0;
        }
        let z_delta = c_frame_history_base
            .map(|l_base| self.history_base().saturating_sub(l_base).min(usize::MAX as u64) as usize)
            .unwrap_or(0);
        c_scroll_offset.saturating_add(z_delta).min(z_history_lines)
    }

    // 画面未变或只取事件 (翻看历史、拖选) 时的 JSON 结果 (MCP / 旧调用路径兼容).
    fn unchanged(&self, c_clipboard: Option<String>) -> Value {
        let z_history_lines = self.history_lines();
        let z_history_base = self.history_base();
        let z_screen = self.parser.screen();
        let (z_rows, z_cols) = screen_size(z_screen);
        json!({"unchanged":true,"seq":self.seq,"rows":z_rows,"cols":z_cols,"alternate_screen":z_screen.alternate_screen(),"scrollback_lines":z_history_lines,"history_base":z_history_base,"clipboard":c_clipboard,"cwd":self.cwd,"bracketed_paste":z_screen.bracketed_paste(),"application_cursor":z_screen.application_cursor(),"modified_keys":self.key_mode(),"mouse":mouse_mode(z_screen),"mouse_tracking":mouse_tracking(z_screen)})
    }

    // 普通屏已淘汰行相对当前纪元的单调增量 (差值超 10 亿时安全重置纪元), 备用屏恒返回 0.
    fn evicted_rows(&mut self) -> i32 {
        if self.parser.screen().alternate_screen() {
            return 0;
        }
        let z_evicted = self.parser.callbacks().evicted;
        let z_diff = z_evicted.saturating_sub(self.evicted_epoch);
        if z_diff > 1_000_000_000 {
            self.evicted_epoch = z_evicted;
            0
        } else {
            z_diff as i32
        }
    }

    fn evicted_rows_ro(&self) -> i32 {
        if self.parser.screen().alternate_screen() {
            return 0;
        }
        let z_diff = self.parser.callbacks().evicted.saturating_sub(self.evicted_epoch);
        if z_diff > 1_000_000_000 { 0 } else { z_diff as i32 }
    }

    // 画面未变或只取事件时的强类型结果: 携带最新历史行数、累计滚出行基址、备用屏状态、尺寸、输入模式、剪贴板与目录, 供桌面端稳定锚定阅读行号.
    fn unchanged_view(&self, c_scroll_offset: usize, c_clipboard: Option<String>) -> TerminalView {
        let z_history_lines = self.history_lines();
        let z_history_base = self.history_base();
        let z_evicted_rows = self.evicted_rows_ro();
        let z_screen = self.parser.screen();
        let (z_rows, z_cols) = screen_size(z_screen);
        let (z_cursor_row, z_cursor_col) = z_screen.cursor_position();
        TerminalView {
            unchanged: true,
            seq: self.seq,
            rows: z_rows,
            cols: z_cols,
            cursor_row: z_cursor_row,
            cursor_col: z_cursor_col,
            alternate_screen: z_screen.alternate_screen(),
            bracketed_paste: z_screen.bracketed_paste(),
            application_cursor: z_screen.application_cursor(),
            hide_cursor: z_screen.hide_cursor(),
            modified_keys: self.key_mode(),
            cursor_shape: self.cursor_shape,
            mouse: mouse_mode(z_screen),
            mouse_tracking: mouse_tracking(z_screen),
            history_lines: z_history_lines,
            history_base: z_history_base,
            evicted_rows: z_evicted_rows,
            scroll_offset: c_scroll_offset.min(z_history_lines),
            has_content: false,
            text_included: false,
            text: String::new(),
            runs: Vec::new(),
            clipboard: c_clipboard,
            cwd: self.cwd.clone(),
        }
    }

    // 统一处理同步输出 (DEC 2026) 150ms 超时与 OSC 52 剪贴板取出, 同步刷新原子元数据.
    fn sync_timeout_and_clipboard(&mut self, c_session: &LiveSession, c_take_clipboard: bool) -> Option<String> {
        let z_sync_expired = self.sync_since.is_some_and(|c| c.elapsed() >= Duration::from_millis(150));
        if z_sync_expired {
            self.sync_since = None;
            self.seq = self.seq.wrapping_add(1);
        }
        let z_clipboard = if c_take_clipboard { self.clipboard.take() } else { None };
        if z_sync_expired || z_clipboard.is_some() {
            c_session.sync_terminal_meta(self, z_sync_expired);
        }
        z_clipboard
    }

    // 同标签重连保留完整历史: 退出备用屏、复位全部鼠标/粘贴/光标/滚动区/原点与自动换行模式, 写入灰字分隔线并保留 scrollback 与 cwd.
    fn prepare_for_reconnect(&mut self, c_notice: &str) {
        let (z_rows, z_cols) = screen_size(self.parser.screen());
        let z_ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if self.parser.screen().alternate_screen() {
                self.parser.process(b"\x1b[?1049l");
            }
            // DECSTBM (CSI r) 与 DECOM (?6l) 会把光标移回 (0,0), 先保存退出备用屏后的光标位置再复位, 避免分隔线覆写顶部内容.
            let (l_saved_row, l_saved_col) = self.parser.screen().cursor_position();
            // 关闭 X10/VT200/UTF-8/SGR/URXVT 鼠标上报、括号粘贴、应用光标与原点模式, 复位滚动区、开启自动换行、显示光标并清零属性.
            self.parser.process(b"\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?2004l\x1b[?1l\x1b[?25h\x1b[?6l\x1b[r\x1b[?7h\x1b[0m");
            let l_restore = format!("\x1b[{};{}H", usize::from(l_saved_row) + 1, usize::from(l_saved_col) + 1);
            self.parser.process(l_restore.as_bytes());
            if !c_notice.is_empty() {
                let l_screen = self.parser.screen();
                let (l_cur_row, l_cur_col) = l_screen.cursor_position();
                let l_has_content = l_cur_row > 0
                    || l_cur_col > 0
                    || !l_screen.contents().trim().is_empty();
                let l_prefix = if l_has_content { "\r\n" } else { "" };
                let l_line = format!("{l_prefix}\x1b[0;90m--- {c_notice} ---\x1b[0m\r\n");
                self.parser.process(l_line.as_bytes());
            }
        }));
        if z_ok.is_err() {
            self.recover(z_rows, z_cols);
        }
        self.filter = TerminalFilter::default();
        self.decoded.clear();
        self.csi.clear();
        self.osc.clear();
        self.clipboard = None;
        self.reset_modes();
        self.seq = self.seq.max(epoch_ms()).wrapping_add(1);
    }

    // 换成同尺寸的空白终端 (清空历史与模式), 用于终端关闭和重新打开.
    fn reset_screen(&mut self) {
        let (z_rows, z_cols) = self.parser.screen().size();
        self.parser = vt100::Parser::new_with_callbacks(
            z_rows,
            z_cols,
            self.scrollback,
            ScrollTracker::default(),
        );
        self.filter = TerminalFilter::default();
        self.evicted_epoch = 0;
        // 旧终端尚未取走的复制请求一并作废, 不覆盖用户之后的剪贴板.
        self.clipboard = None;
        if self.cwd.take().is_some() {
            self.cwd_dirty = true;
        }
        self.reset_modes();
        self.seq = self.seq.wrapping_add(1);
    }

    // RIS (ESC c) 复位终端时一并复位本层记录的键盘、光标和同步状态.
    fn reset_modes(&mut self) {
        self.modified_keys = 0;
        self.kitty_keys.iter_mut().for_each(Vec::clear);
        self.cursor_shape = 0;
        self.sync_since = None;
    }
}
struct Task {
    task_id: String,
    session_id: String,
    // 建立任务时会话的连接快照, 授权检查同时核对登录身份.
    connection: Connection,
    created_at_ms: u64,
    source: String,
    // MCP 任务的发起客户端名称, 用户任务为空.
    client: String,
    kind: String,
    label: String,
    // 传输任务的本机路径, 命令为空.
    local: String,
    started_at_ms: Option<u64>,
    finished_at_ms: Option<u64>,
    status: String,
    bytes: u64,
    total: Option<u64>,
    speed_bytes_per_sec: u64,
    last_progress_at: Instant,
    // 文件夹任务: bytes 与 total 为整个文件夹, 下面几项为文件计数和当前文件.
    directory: bool,
    files_done: u64,
    files_failed: u64,
    files_total: u64,
    current: String,
    file_bytes: u64,
    file_total: u64,
    // 文件夹只保留数据传输耗时最长的一份诊断. 重试原因保留到任务结束.
    transfer_diagnostics: Option<(Duration, String)>,
    transfer_retries: u32,
    last_transfer_error: Option<String>,
    // 传输任务当前是否回退经主连接传输 (界面据此提示).
    via_main_link: bool,
    stdout: String,
    stderr: String,
    truncated: bool,
    exit_code: Option<i32>,
    error: Option<String>,
    cancel: Option<oneshot::Sender<()>>,
    // 任务输出与状态单调修订号, 供界面按需刷新 get_task 而非每 500ms 重复拉取最多 1 MiB 文本.
    revision: u64,
    rev_atomic: Arc<AtomicU64>,
    state_rev: Arc<AtomicU64>,
    tasks_rev: Arc<AtomicU64>,
    running_transfers: Arc<AtomicUsize>,
    running_transfer: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
    task_output_bytes: Arc<AtomicUsize>,
    tracked_output_bytes: usize,
    counted_running: bool,
}

impl Task {
    fn sync_running_count(&mut self) {
        let z_want = self.kind != "command" && task_status(self) == "running";
        if z_want && !self.counted_running {
            self.running_transfers.fetch_add(1, Ordering::Relaxed);
            self.running_transfer.store(true, Ordering::Release);
            self.counted_running = true;
        } else if !z_want && self.counted_running {
            self.running_transfers.fetch_sub(1, Ordering::Relaxed);
            self.running_transfer.store(false, Ordering::Release);
            self.counted_running = false;
        }
    }

    fn sync_output_bytes(&mut self) {
        let z_now = self.stdout.len()
            + self.stderr.len()
            + self.transfer_diagnostics.as_ref().map_or(0, |(_, c)| c.len());
        if z_now > self.tracked_output_bytes {
            self.task_output_bytes
                .fetch_add(z_now - self.tracked_output_bytes, Ordering::Relaxed);
        } else if z_now < self.tracked_output_bytes {
            self.task_output_bytes
                .fetch_sub(self.tracked_output_bytes - z_now, Ordering::Relaxed);
        }
        self.tracked_output_bytes = z_now;
    }

    fn bump(&mut self) {
        self.sync_running_count();
        self.sync_output_bytes();
        self.revision = self.revision.wrapping_add(1);
        self.rev_atomic.store(self.revision, Ordering::Release);
        self.tasks_rev.fetch_add(1, Ordering::Release);
        self.state_rev.fetch_add(1, Ordering::Release);
        if matches!(self.status.as_str(), "completed" | "failed" | "cancelled") {
            self.done_notify.notify_waiters();
        }
    }

    fn is_active(&self) -> bool {
        matches!(
            task_status(self),
            "queued" | "preparing" | "running" | "retrying" | "cancelling"
        )
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if self.counted_running {
            self.running_transfers.fetch_sub(1, Ordering::Relaxed);
            self.running_transfer.store(false, Ordering::Release);
            self.counted_running = false;
        }
        if self.tracked_output_bytes > 0 {
            self.task_output_bytes
                .fetch_sub(self.tracked_output_bytes, Ordering::Relaxed);
            self.tracked_output_bytes = 0;
        }
    }
}

impl Backend {
    pub fn new(c_store: Arc<ConfigStore>) -> Arc<Self> {
        let z_transfers = c_store.settings_raw().transfer_concurrency as usize;
        Arc::new(Self {
            commands: crate::commands::CommandStore::new(c_store.directory().join("commands.json")),
            store: c_store,
            state: Mutex::new(State::default()),
            list_seq: AtomicU64::new(0),
            session_link_seq: AtomicU64::new(0),
            transfer_slots: TransferSlots::new(z_transfers),
            part_registry: PartOwnerRegistry::new(),
            command_slots: Arc::new(Semaphore::new(4)),
            terminal_changed: tokio::sync::Notify::new(),
            state_rev: Arc::new(AtomicU64::new(1)),
            sessions_rev: Arc::new(AtomicU64::new(1)),
            active_monitor_rev: Arc::new(AtomicU64::new(1)),
            tasks_rev: Arc::new(AtomicU64::new(1)),
            mcp_status_rev: AtomicU64::new(1),
            running_transfers: Arc::new(AtomicUsize::new(0)),
            task_output_bytes: Arc::new(AtomicUsize::new(0)),
            decay_bucket: AtomicU64::new(0),
            mcp_client_expire_mono: AtomicU64::new(0),
            lease_expire_mono: AtomicU64::new(0),
            state_cache: Mutex::new(UserStateCache::default()),
            op_log_lock: tokio::sync::Mutex::new(()),
            mcp_http: tokio::sync::Mutex::new((None, Err("MCP 服务未启动".into()))),
        })
    }

    // 纯内存读取当前配置快照, 不触发磁盘校验与目录扫描, 供启动初始化与界面快速读配置使用.
    pub fn settings_raw(&self) -> AppSettings {
        self.store.settings_raw()
    }

    fn bump_state(&self) {
        self.state_rev.fetch_add(1, Ordering::Release);
    }

    fn bump_sessions(&self) {
        self.sessions_rev.fetch_add(1, Ordering::Release);
        self.state_rev.fetch_add(1, Ordering::Release);
    }

    fn bump_tasks(&self) {
        self.tasks_rev.fetch_add(1, Ordering::Release);
        self.state_rev.fetch_add(1, Ordering::Release);
    }

    fn bump_mcp_status(&self) {
        self.mcp_status_rev.fetch_add(1, Ordering::Release);
        self.state_rev.fetch_add(1, Ordering::Release);
    }

    // 统一推进时间驱动的分段修订号: MCP 客户端超时、租约到期与运行中传输的 500ms 速度衰减桶.
    fn refresh_time_revisions(&self) {
        let z_now = mono_ms();
        let z_mcp_due = self.mcp_client_expire_mono.load(Ordering::Acquire);
        if z_mcp_due != 0
            && z_now >= z_mcp_due
            && self
                .mcp_client_expire_mono
                .compare_exchange(z_mcp_due, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.bump_mcp_status();
        }
        let z_lease_due = self.lease_expire_mono.load(Ordering::Acquire);
        if z_lease_due != 0
            && z_now >= z_lease_due
            && self
                .lease_expire_mono
                .compare_exchange(z_lease_due, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.bump_sessions();
        }
        if self.running_transfers.load(Ordering::Relaxed) > 0 {
            let l_bucket = z_now / 500;
            if self.decay_bucket.swap(l_bucket, Ordering::AcqRel) != l_bucket {
                self.bump_tasks();
            }
        }
    }

    // 返回全局状态单调修订号: 空闲期纯原子读零分配; 传输进行中按 500ms 桶推进以覆盖速度停滞衰减, MCP/租约到期自动触发一次刷新.
    pub fn state_revision(&self) -> u64 {
        self.refresh_time_revisions();
        self.state_rev.load(Ordering::Acquire)
    }

    // 当前活跃标签监控独立修订号: 供桌面端 250ms 轮询无锁判断是否需刷右侧监控, 后台标签采样不触发递增.
    pub fn active_monitor_revision(&self) -> u64 {
        self.active_monitor_rev.load(Ordering::Acquire)
    }

    // O(1) 强类型直读指定会话实时阶段与监控快照 (零 JSON 序列化、无嵌套锁), 供桌面端切标签或 250ms 轮询瞬间回填.
    pub fn monitor_snapshot(&self, c_session_id: &str) -> MonitorSnapshot {
        let (z_session, z_has_tab_conn) = {
            let l_state = lock_unpoison(&self.state);
            let l_session = l_state.sessions.get(c_session_id).cloned();
            let l_has_conn = l_session.is_none()
                && l_state
                    .tabs
                    .iter()
                    .find(|c| c.id == c_session_id)
                    .and_then(|c| c.connection_id.as_ref())
                    .is_some();
            (l_session, l_has_conn)
        };
        let Some(z_session) = z_session else {
            return MonitorSnapshot {
                link: 0,
                rev: 0,
                phase: if z_has_tab_conn {
                    MonitorPhase::Disconnected
                } else {
                    MonitorPhase::Empty
                },
                data: None,
            };
        };
        let z_status = lock_unpoison(&z_session.status).clone();
        let z_shell = z_session.shell.load(Ordering::Acquire);
        let z_phase = if z_status == "connected" {
            if z_shell {
                MonitorPhase::ConnectedShell
            } else {
                MonitorPhase::ConnectedFilesOnly
            }
        } else if matches!(
            z_status.as_str(),
            "connecting" | "reconnecting" | "host_key_confirmation" | "auth_required" | "authenticating"
        ) {
            MonitorPhase::Connecting
        } else {
            MonitorPhase::Disconnected
        };
        let (z_rev, z_data) = {
            let l_mon = lock_unpoison(&z_session.monitor);
            (z_session.monitor_rev.load(Ordering::Acquire), l_mon.clone())
        };
        MonitorSnapshot {
            link: z_session.link,
            rev: z_rev,
            phase: z_phase,
            data: z_data,
        }
    }

    // 界面最小化/恢复通知: 最小化时暂停远端 1s 监控流并保留已有监控快照与网卡历史, 恢复后无缝续采.
    pub fn set_ui_active(&self, c_active: bool) {
        let z_changed = {
            let mut l_state = lock_unpoison(&self.state);
            let l_paused = !c_active;
            if l_state.ui_paused == l_paused {
                false
            } else {
                l_state.ui_paused = l_paused;
                true
            }
        };
        if z_changed {
            self.sync_monitors();
            if c_active {
                self.bump_state();
            }
        }
    }

    // 返回任务详情修订号与活跃标记 (true 表示仍在进行中), 供界面在未变化时跳过每 500ms 的 get_task 克隆与文本拼接.
    pub fn task_output_revision(&self, c_task_id: &str) -> Option<(u64, bool)> {
        let z_handle = {
            let l_state = lock_unpoison(&self.state);
            l_state.tasks.get(c_task_id).cloned()?
        };
        let l_task = lock_unpoison(&z_handle.task);
        Some((l_task.revision, l_task.is_active()))
    }

    // 生成全局单调递增的会话代次 (毫秒时间戳下界), 即使同毫秒重连也能严格区分新旧会话.
    fn next_session_link(&self) -> u64 {
        let z_now = epoch_ms();
        let mut z_cur = self.session_link_seq.load(Ordering::Relaxed);
        loop {
            let l_next = z_now.max(z_cur.saturating_add(1));
            match self
                .session_link_seq
                .compare_exchange_weak(z_cur, l_next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return l_next,
                Err(l_actual) => z_cur = l_actual,
            }
        }
    }

    // 桌面界面启用/关闭监控采集: 启用且窗口活跃时对所有已连接且终端就绪的会话保活监控, 按是否活跃动态分级 (前台采进程, 后台仅基础与网络).
    pub fn set_monitor_enabled(&self, c_enabled: bool) {
        {
            let mut l_state = lock_unpoison(&self.state);
            l_state.monitor_enabled = c_enabled;
        }
        self.sync_monitors();
    }

    // 按监控开关、窗口活跃态与当前活跃标签统一调度各会话远端监控通道:
    // 在持 state -> monitor_ctrl 锁序内原子同步 active 与前后台模式通知 (避免并发切换导致模式倒置), 锁外发送停止信号和派生任务.
    fn sync_monitors(&self) {
        let mut z_to_start: Vec<(Arc<LiveSession>, u64, oneshot::Receiver<()>, tokio::sync::watch::Receiver<bool>)> = Vec::new();
        let mut z_to_stop: Vec<(Arc<LiveSession>, Option<oneshot::Sender<()>>, bool)> = Vec::new();
        let mut z_active_changed = false;
        {
            let l_state = lock_unpoison(&self.state);
            let l_enabled = l_state.monitor_enabled;
            let l_paused = l_state.ui_paused;
            let l_active = l_state.active_session_id.as_deref();
            for l_session in l_state.sessions.values() {
                let l_eligible = l_enabled
                    && l_session.shell_ready.load(Ordering::Acquire)
                    && l_session.status.lock().is_ok_and(|c| c.as_str() == "connected");
                let l_is_active = l_active == Some(l_session.id.as_str());
                let l_want = l_eligible && !l_paused;
                if l_want {
                    l_session.monitor_preserve.store(false, Ordering::Release);
                    match ensure_monitor(l_session, l_is_active) {
                        MonitorSyncAction::Start { generation, stop_rx, fg_rx } => {
                            if l_is_active {
                                z_active_changed = true;
                            }
                            z_to_start.push((l_session.clone(), generation, stop_rx, fg_rx));
                        }
                        MonitorSyncAction::Running { active_changed } => {
                            z_active_changed |= active_changed;
                        }
                    }
                } else {
                    // 仅因窗口最小化暂停时保留全部在线会话的已有监控快照与历史曲线; 断连/关终端/停用监控则清空.
                    let l_preserve = l_paused && l_eligible;
                    l_session.monitor_preserve.store(l_preserve, Ordering::Release);
                    let (l_tx, l_act_changed) = disarm_monitor(l_session, Some(l_is_active));
                    z_active_changed |= l_act_changed;
                    if l_tx.is_some() || (!l_preserve && !l_session.monitor_unsupported.load(Ordering::Acquire)) {
                        z_to_stop.push((l_session.clone(), l_tx, l_preserve));
                    }
                }
            }
        }
        for (l_session, l_tx, l_preserve) in z_to_stop {
            if let Some(l_tx) = l_tx {
                let _ = l_tx.send(());
            }
            if !l_preserve {
                clear_monitor_if_idle(&l_session);
            }
        }
        for (l_session, l_gen, l_rx, l_fg_rx) in z_to_start {
            spawn_monitor(l_session, l_gen, l_rx, l_fg_rx);
        }
        if z_active_changed {
            self.active_monitor_rev.fetch_add(1, Ordering::Release);
        }
    }

    pub async fn call(
        self: &Arc<Self>,
        c_method: &str,
        c_args: Value,
        c_actor: Actor,
    ) -> Result<Value> {
        if c_method == "mcp_heartbeat" {
            // 心跳只刷新客户端在线状态, 不计入操作记录.
            return self.mcp_heartbeat(&c_args, c_actor);
        }
        if c_method == "warm_transfer" {
            // 只是提前建连接, 不计入操作记录.
            return self.warm_transfer(&c_args, c_actor);
        }
        // _client 由 MCP 服务按会话注入, 用于区分同时在线的多个 AI 客户端.
        let z_activity = (c_actor == Actor::Mcp).then(|| {
            (string_arg(&c_args, "_client"), self.mcp_activity_detail(c_method, &c_args))
        });
        let z_result = match c_method {
            "state" => self.state_json(c_actor),
            "get_settings" => {
                require_user(c_actor)?;
                Ok(serde_json::to_value(self.store.settings()?)?)
            }
            "set_layout" => {
                require_user(c_actor)?;
                self.store.set_layout(serde_json::from_value(c_args.get("layout").cloned().context("缺少 layout")?)?)?;
                Ok(json!({"saved":true}))
            }
            "set_expanded_groups" => {
                require_user(c_actor)?;
                self.store.set_expanded_groups(serde_json::from_value(c_args.get("groups").cloned().unwrap_or_default()).context("groups 必须是字符串数组")?)?;
                Ok(json!({"saved":true}))
            }
            "clear_recent_connections" => {
                require_user(c_actor)?;
                let z_id = c_args.get("connection_id").and_then(Value::as_str);
                self.store.clear_recent(z_id)?;
                Ok(json!({"cleared":true,"connection_id":z_id}))
            }
            // 拖动标签排序: 把标签移到 before 标签之前, before 为空或已关闭则放到最后.
            "move_tab" => {
                require_user(c_actor)?;
                let z_id = required_string(&c_args, "session_id")?;
                let z_before = c_args.get("before").and_then(Value::as_str).unwrap_or("");
                let mut z_state = lock_unpoison(&self.state);
                let z_from = z_state.tabs.iter().position(|c| c.id == z_id).context("标签已关闭")?;
                let z_tab = z_state.tabs.remove(z_from);
                let z_at = z_state.tabs.iter().position(|c| c.id == z_before).unwrap_or(z_state.tabs.len());
                z_state.tabs.insert(z_at, z_tab);
                drop(z_state);
                self.bump_sessions();
                Ok(json!({"moved":true}))
            }
            "set_theme" => {
                require_user(c_actor)?;
                let z_dark = c_args
                    .get("dark_theme")
                    .and_then(Value::as_bool)
                    .context("主题设置需要布尔值")?;
                self.store.set_dark_theme(z_dark)?;
                Ok(json!({"dark_theme":z_dark}))
            }
            "set_language" => {
                require_user(c_actor)?;
                let z_lang = required_string(&c_args, "language")?;
                self.store.set_language(z_lang)?;
                Ok(json!({"language":z_lang}))
            }
            "set_tab_show_group" => {
                require_user(c_actor)?;
                let z_show = c_args.get("show").and_then(Value::as_bool).context("标签分组设置需要布尔值")?;
                self.store.set_tab_show_group(z_show)?;
                Ok(json!({"show":z_show}))
            }
            "set_connection_columns" => {
                require_user(c_actor)?;
                self.store.set_connection_columns(serde_json::from_value(c_args.get("columns").cloned().unwrap_or_default()).context("columns 必须是整数数组")?)?;
                Ok(json!({"saved":true}))
            }
            "set_download_dir" => {
                require_user(c_actor)?;
                let z_path = c_args.get("path").and_then(Value::as_str).context("缺少 path")?;
                self.store.set_download_dir(z_path)?;
                Ok(json!({"path":z_path}))
            }
            // 拖动排序: 连接分组、连接 (可跨分组)、命令分组与命令.
            "reorder_connection_groups" => {
                require_user(c_actor)?;
                self.store.reorder_connection_groups(serde_json::from_value(c_args.get("groups").cloned().unwrap_or_default()).context("groups 必须是字符串数组")?)?;
                Ok(json!({"saved":true}))
            }
            "move_connection" => {
                require_user(c_actor)?;
                let z_order = serde_json::from_value(c_args.get("order").cloned().unwrap_or_default()).context("order 必须是字符串数组")?;
                self.store.move_connection(required_string(&c_args, "connection_id")?, required_string(&c_args, "group")?, z_order)?;
                Ok(json!({"saved":true}))
            }
            "reorder_commands" => {
                require_user(c_actor)?;
                let z_list = |c_key: &str| c_args.get(c_key).map(|c| serde_json::from_value::<Vec<String>>(c.clone())).transpose();
                self.commands.reorder(z_list("groups").context("groups 必须是字符串数组")?, z_list("order").context("order 必须是字符串数组")?)?;
                Ok(json!({"saved":true}))
            }
            "save_connection_group" | "delete_connection_group" => {
                require_user(c_actor)?;
                let z_name = required_string(&c_args, "name")?;
                if c_method == "delete_connection_group" {
                    self.store.delete_connection_group(z_name)?;
                } else {
                    self.store.save_connection_group(c_args.get("old_name").and_then(Value::as_str).unwrap_or(""), z_name)?;
                }
                Ok(json!({"name":z_name}))
            }
            "set_terminal_scrollback" => {
                require_user(c_actor)?;
                let z_lines = c_args.get("lines").and_then(Value::as_u64).context("历史行数需要整数")?;
                self.store.set_terminal_scrollback(u32::try_from(z_lines).context("历史行数无效")?)?;
                Ok(json!({"lines":z_lines}))
            }
            "set_transfer_limits" => {
                require_user(c_actor)?;
                let z_value = |c_key: &str| c_args.get(c_key).and_then(Value::as_u64).and_then(|c| u32::try_from(c).ok()).context("传输设置需要整数");
                let (z_concurrency, z_batch) = (z_value("concurrency")?, z_value("batch")?);
                self.store.set_transfer_limits(z_concurrency, z_batch)?;
                self.transfer_slots.resize(z_concurrency as usize);
                Ok(json!({"concurrency":z_concurrency,"batch":z_batch}))
            }
            "set_terminal_font" => {
                require_user(c_actor)?;
                let z_family = c_args.get("family").and_then(Value::as_str).unwrap_or("").trim();
                ensure!(
                    z_family.chars().count() <= 64 && !z_family.chars().any(char::is_control),
                    "字体名称无效"
                );
                let z_size = c_args.get("size").and_then(Value::as_u64).context("字号需要整数")?;
                ensure!((9..=28).contains(&z_size), "字号范围为 9-28");
                self.store.set_terminal_font(z_family, z_size as u32)?;
                Ok(json!({"family":z_family,"size":z_size}))
            }
            "save_connection" => self.save_connection(c_args, c_actor),
            // 编辑连接时回填已保存的登录密码与单独的 sudo 密码, 供界面按需明文查看; 仅限用户界面, MCP 不可调用.
            "connection_secrets" => {
                require_user(c_actor)?;
                let z_id = string_arg(&c_args, "id");
                let z_password = self.store.secret(&z_id)?;
                let z_admin = self.store.admin_secret(&z_id)?;
                Ok(json!({"password":z_password.as_deref().map_or("", |c| c.as_str()),"admin_password":z_admin.as_deref().map_or("", |c| c.as_str())}))
            }
            "save_proxy" => {
                require_user(c_actor)?;
                let z_proxy = serde_json::from_value(c_args.get("proxy").cloned().context("缺少 proxy")?)?;
                let z_proxy = self.store.save_proxy(z_proxy, c_args.get("password").and_then(Value::as_str))?;
                Ok(json!({"proxy_id":z_proxy.id,"name":z_proxy.name}))
            }
            "delete_proxy" => {
                require_user(c_actor)?;
                let z_direct = self.store.delete_proxy(required_string(&c_args, "proxy_id")?);
                self.cancel_revoked_mcp_tasks();
                Ok(json!({"direct":z_direct?}))
            }
            // 为一台或一组服务器选择代理, proxy_id 为空表示直连.
            "set_connection_proxy" => {
                require_user(c_actor)?;
                let z_ids: Vec<String> = match c_args.get("group").and_then(Value::as_str) {
                    Some(l_group) => self.store.list().into_iter().filter(|c| c.group == l_group).map(|c| c.id).collect(),
                    None => serde_json::from_value(c_args.get("connection_ids").cloned().context("缺少 connection_ids")?)?,
                };
                let z_proxy = c_args.get("proxy_id").and_then(Value::as_str).filter(|c| !c.is_empty());
                // 逐条保存可能部分成功后报错: 无论结果都按实际配置复核撤权.
                let z_changed = self.store.set_connection_proxy(&z_ids, z_proxy);
                self.cancel_revoked_mcp_tasks();
                Ok(json!({"changed":z_changed?,"count":z_ids.len()}))
            }
            "save_saved_command" => self.save_saved_command(c_args, c_actor),
            "delete_saved_command" => self.delete_saved_command(c_args, c_actor),
            "save_command_group" => self.save_command_group(c_args, c_actor),
            "delete_command_group" => self.delete_command_group(c_args, c_actor),
            "send_saved_command" => self.send_saved_command(c_args, c_actor).await,
            "import_commands" => {
                require_user(c_actor)?;
                let (z_added, z_skipped) = self.commands.import(Path::new(required_string(&c_args, "path")?))?;
                Ok(json!({"added":z_added,"skipped":z_skipped}))
            }
            "export_commands" => {
                require_user(c_actor)?;
                Ok(json!({"count":self.commands.export(Path::new(required_string(&c_args, "path")?))?}))
            }
            "send_command" => self.send_command(c_args, c_actor).await,
            "list_local_files" => self.list_local_files(c_args, c_actor).await,
            "import_finalshell" => self.import_finalshell(c_args, c_actor),
            "export_finalshell" => self.export_finalshell(c_args, c_actor),
            "remove_connection" => self.remove_connection(c_args, c_actor),
            "new_tab" => self.new_tab(c_actor),
            "connect" => self.connect(c_args, c_actor),
            "reconnect" => self.reconnect(c_args, c_actor).await,
            "open_terminal" => self.open_terminal(c_args, c_actor),
            "close_terminal" => {
                let z_session = self.session_args(&c_args, c_actor)?;
                // 持输入通道锁完成检查与摘除, 与 open_terminal 的发布互斥, 不会漏掉刚打开终端的关闭信号.
                let mut z_tx = lock_unpoison(&z_session.terminal_tx);
                ensure!(z_session.shell.load(Ordering::Acquire), "终端未打开");
                // 释放输入通道后写入任务关闭终端通道; 读取立即结束, 按"连接仍在"处理.
                z_tx.take();
                lock_unpoison(&z_session.resize_tx).take();
                if let Some(z_stop) = lock_unpoison(&z_session.shell_stop).take() {
                    let _ = z_stop.send(());
                }
                z_session.shell_ready.store(false, Ordering::Release);
                stop_monitor(&z_session);
                z_session.bump_state();
                Ok(json!({"closed": true}))
            }
            "focus_session" => self.focus_session(c_args, c_actor),
            "trust_host" => self.trust_host(c_args, c_actor),
            "answer_auth" => self.answer_auth(c_args, c_actor),
            "read_terminal" => self.read_terminal(c_args, c_actor),
            "resize_terminal" => self.resize_terminal(c_args, c_actor),
            "write_terminal" => self.write_terminal(c_args, c_actor).await,
            "input_admin_password" => self.input_admin_password(c_args, c_actor).await,
            "disconnect" => self.disconnect(c_args, c_actor).await,
            "run_command" => self.run_command(c_args, c_actor).await,
            "get_task" => self.get_task(c_args, c_actor),
            "list_files" | "check_remote_names" | "create_directory" | "create_file" | "set_permissions" | "rename_file" | "delete_files" =>
                self.file_call(c_method, &c_args, c_actor).await,
            "file_details" => self.file_details(c_args, c_actor).await,
            "delete_files_fast" => self.delete_files_fast(c_args, c_actor).await,
            "copy_file" => self.copy_file(c_args, c_actor).await,
            "upload_file" | "download_file" | "upload_directory" | "download_directory" => self.transfer(c_method, c_args, c_actor).await,
            "cancel_task" => self.cancel_task(c_args, c_actor),
            _ => bail!("未知操作: {c_method}"),
        };
        if matches!(
            c_method,
            "save_connection"
                | "import_finalshell"
                | "save_saved_command"
                | "import_commands"
                | "save_proxy"
                | "delete_proxy"
                | "set_connection_proxy"
                | "delete_saved_command"
                | "save_command_group"
                | "delete_command_group"
                | "save_connection_group"
                | "delete_connection_group"
                | "send_saved_command"
                | "send_command"
                | "export_finalshell"
                | "remove_connection"
                | "connect"
                | "reconnect"
                | "disconnect"
                | "trust_host"
                | "answer_auth"
                | "run_command"
                | "create_directory"
                | "create_file"
                | "set_permissions"
                | "rename_file"
                | "delete_files"
                | "delete_files_fast"
                | "copy_file"
                | "upload_file"
                | "download_file"
                | "upload_directory"
                | "download_directory"
                | "cancel_task"
        ) {
            // 同步格式化后通过异步互斥锁串行移交阻塞线程追加 operations.jsonl: 既不阻塞 Tokio 工作线程, 也不会在 500-2000 批量传输并发时耗尽 64 阻塞线程池.
            let z_line = match &z_result {
                Ok(l_value) => ConfigStore::format_operation_record(c_actor, c_method, l_value),
                Err(_) => ConfigStore::format_operation_record(c_actor, c_method, &json!({"success":false})),
            };
            match z_line {
                Ok(z_line) => {
                    let _z_op_log = self.op_log_lock.lock().await;
                    let z_store = self.store.clone();
                    match tokio::task::spawn_blocking(move || z_store.append_operation_bytes(&z_line)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => eprintln!("操作记录保存失败: {err}"),
                        Err(err) => eprintln!("操作记录保存失败: {err}"),
                    }
                }
                Err(err) => eprintln!("操作记录保存失败: {err}"),
            }
        }
        if let Some((z_client, (z_detail, z_info))) = z_activity {
            let z_error = z_result.as_ref().err().map(|err| safe_error(&err.to_string()).chars().take(500).collect()).unwrap_or_default();
            if let Ok(mut z_state) = self.state.lock() {
                z_state.mcp_activity.push_front((c_method.to_owned(), z_client, z_detail, z_result.is_ok(), epoch_ms(), z_info, z_error));
                z_state.mcp_activity.truncate(200);
            }
            self.bump_mcp_status();
        }
        if z_result.is_ok()
            && !matches!(
                c_method,
                "state"
                    | "get_settings"
                    | "get_task"
                    | "read_terminal"
                    | "resize_terminal"
                    | "list_local_files"
                    | "connection_secrets"
                    | "export_commands"
                    | "export_finalshell"
                    | "list_files"
                    | "check_remote_names"
                    | "file_details"
                    | "create_directory"
                    | "create_file"
                    | "set_permissions"
                    | "rename_file"
                    | "delete_files"
                    | "delete_files_fast"
                    | "copy_file"
                    | "send_command"
                    | "send_saved_command"
                    | "write_terminal"
                    | "input_admin_password"
            )
        {
            self.bump_state();
        }
        z_result
    }

    fn save_connection(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_connection: Connection = serde_json::from_value(
            c_args
                .get("connection")
                .cloned()
                .context("缺少 connection")?,
        )?;
        let z_password = c_args.get("password").and_then(Value::as_str);
        let z_connection = self.store.save_edited(z_connection, z_password, c_args.get("admin_password").and_then(Value::as_str))?;
        self.cancel_revoked_mcp_tasks();
        Ok(json!({"connection":z_connection}))
    }

    // 撤销授权或改了登录身份 (含代理) 后, 取消不再被允许的 MCP 任务. 编辑连接、删除代理、批量设置代理都会改变身份.
    // 先在 state 锁内筛出仍在运行的 MCP 任务, 锁外读取磁盘配置核对权限, 避免持全局锁扫描全部历史任务.
    fn cancel_revoked_mcp_tasks(&self) {
        let z_active: Vec<(Arc<Mutex<Task>>, Connection)> = {
            let l_state = lock_unpoison(&self.state);
            l_state.tasks.values().filter_map(|c_task| {
                let l_task = c_task.task.lock().ok()?;
                (l_task.source == "mcp" && l_task.cancel.is_some()).then(|| (c_task.task.clone(), l_task.connection.clone()))
            }).collect()
        };
        for (l_task, l_connection) in z_active {
            if !self.store.get(&l_connection.id).is_ok_and(|c| mcp_permits(&c, &l_connection))
                && let Ok(mut l_task) = l_task.lock()
                && let Some(l_cancel) = l_task.cancel.take()
            {
                let _ = l_cancel.send(());
                l_task.bump();
            }
        }
    }

    // 关闭全局 MCP 服务时同步取消仍在排队或运行的 MCP 后台任务.
    fn cancel_all_mcp_tasks(&self) {
        let z_state = lock_unpoison(&self.state);
        for l_task in z_state.tasks.values() {
            if let Ok(mut l_task) = l_task.task.lock()
                && l_task.source == "mcp"
                && let Some(l_cancel) = l_task.cancel.take()
            {
                let _ = l_cancel.send(());
                l_task.bump();
            }
        }
    }

    fn import_finalshell(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_path = PathBuf::from(required_string(&c_args, "path")?);
        let z_group = c_args.get("group").and_then(Value::as_str);
        let (z_connections, z_skipped) = self.store.import_finalshell(&z_path, z_group)?;
        Ok(json!({"connections": z_connections, "skipped": z_skipped}))
    }

    fn save_saved_command(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_command =
            serde_json::from_value(c_args.get("command").cloned().context("缺少 command")?)?;
        Ok(json!({"command": self.commands.save(z_command)?}))
    }

    fn delete_saved_command(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        self.commands
            .remove(required_string(&c_args, "command_id")?)?;
        Ok(json!({"removed":true}))
    }

    fn save_command_group(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_old_name = match c_args.get("old_name") {
            Some(l_value) => l_value.as_str().context("old_name必须是字符串")?,
            None => "",
        };
        let z_name = required_string(&c_args, "name")?;
        self.commands.save_group(z_old_name, z_name)?;
        Ok(json!({"saved":true,"name":z_name}))
    }

    fn delete_command_group(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_name = required_string(&c_args, "name")?;
        self.commands.remove_group(z_name)?;
        Ok(json!({"removed":true,"name":z_name}))
    }

    async fn send_saved_command(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_id = required_string(&c_args, "command_id")?;
        let z_command = self
            .commands
            .list()?
            .into_iter()
            .find(|c| c.id == z_id)
            .context("常用命令不存在")?;
        self.send_command(
            json!({"session_id":required_string(&c_args,"session_id")?,"command":z_command.command}),
            c_actor,
        ).await
    }

    async fn send_command(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session_id = required_string(&c_args, "session_id")?;
        // 统一规范 Windows \r\n 为终端回车 \r, 避免多行命令发往 PTY 时每行多执行空回车.
        let z_command = normalize_terminal_command(required_string(&c_args, "command")?);
        ensure!(!z_command.trim().is_empty() && z_command.len() <= 8192 && !z_command.contains('\0'), "命令为空、含 NUL 或超过 8 KiB");
        let z_session = self.session_args(&c_args, c_actor)?;
        // 读取粘贴模式时记下终端代次随输入核对: 按这个终端的模式编码的内容, 不写入期间重开的新终端.
        let z_terminal = z_session.terminal_gen.load(Ordering::Acquire);
        let z_bracketed = lock_unpoison(&z_session.terminal)
            .parser.screen().bracketed_paste();
        // 多行内容作为一次粘贴交给远端 Shell, 最后再按回车; 迭代剥离嵌套的 ESC[201~ 防止逃逸粘贴保护.
        let z_data = if z_bracketed {
            let l_safe = strip_bracketed_paste_end(&z_command);
            format!("\u{1b}[200~{l_safe}\u{1b}[201~\r")
        } else {
            format!("{z_command}\r")
        };
        self.write_terminal(
            json!({"session_id":z_session_id,"_link":z_session.link,"data":z_data,"terminal":z_terminal}),
            c_actor,
        ).await
    }

    async fn list_local_files(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_raw = required_string(&c_args, "path")?;
        ensure!(!z_raw.contains('\0'), "本地路径无效");
        let z_path = PathBuf::from(z_raw);
        ensure!(z_path.is_absolute(), "本机路径必须是绝对路径");
        if c_actor == Actor::Mcp {
            ensure!(!z_path.components().any(|c| matches!(c, std::path::Component::ParentDir)), "本机路径不能包含上级目录跳转 (..)");
        }
        let z_config_dir = self.store.directory().to_path_buf();
        // 本机目录不占用远端文件操作名额.
        tokio::task::spawn_blocking(move || -> Result<Value> {
            let z_path = z_path.canonicalize().context("本地目录不存在")?;
            ensure!(z_path.is_dir(), "请选择本地目录");
            if c_actor == Actor::Mcp {
                ensure!(!path_in_dir(&z_path, &z_config_dir), "禁止 MCP 访问 HiPShell 配置目录");
            }
            let mut z_entries = Vec::new();
            let mut z_name_bytes = 0usize;
            let mut z_truncated = false;
            for z_entry in std::fs::read_dir(&z_path)? {
                let Ok(z_entry) = z_entry else { continue };
                let z_file_path = z_entry.path();
                let z_name = z_entry.file_name().to_string_lossy().into_owned();
                let z_path_text = display_local_path(&z_file_path);
                z_name_bytes = z_name_bytes.saturating_add(z_name.len() + z_path_text.len());
                if z_entries.len() >= MAX_LIST_ENTRIES || z_name_bytes > MAX_LIST_NAME_BYTES { z_truncated = true; break; }
                let Ok(z_metadata) = std::fs::symlink_metadata(&z_file_path) else { continue };
                let z_file_type = z_metadata.file_type();
                let z_kind = if z_file_type.is_symlink() {
                    "symlink"
                } else if z_file_type.is_dir() {
                    "directory"
                } else {
                    "file"
                };
                #[cfg(unix)]
                let z_permissions = {
                    use std::os::unix::fs::PermissionsExt;
                    Some(format_unix_permissions(z_metadata.permissions().mode()))
                };
                #[cfg(not(unix))]
                let z_permissions: Option<String> = None;
                #[cfg(unix)]
                let z_owner = {
                    use std::os::unix::fs::MetadataExt;
                    Some(format!("{}/{}", z_metadata.uid(), z_metadata.gid()))
                };
                #[cfg(not(unix))]
                let z_owner: Option<String> = None;
                let z_modified_time = z_metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|duration| duration.as_secs());
                z_entries.push(json!({"name":z_name,"path":z_path_text,"is_dir":z_kind == "directory","kind":z_kind,"size":z_metadata.len(),"modified_time":z_modified_time,"permissions":z_permissions,"owner":z_owner}));
            }
            z_entries.sort_by(|a,b| b["is_dir"].as_bool().cmp(&a["is_dir"].as_bool()).then(a["name"].as_str().cmp(&b["name"].as_str())));
            // 分页同远端目录: MCP 结果有大小上限, 默认每次 500 条, 用 offset 继续读取.
            let z_total = z_entries.len();
            let z_offset = c_args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let z_limit = c_args.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize;
            let z_entries = z_entries.into_iter().skip(z_offset).take(z_limit).collect::<Vec<_>>();
            Ok(json!({"path":display_local_path(&z_path),"entries":z_entries,"total":z_total,"offset":z_offset,"truncated":z_truncated}))
        }).await.context("读取本地目录失败")?
    }

    fn export_finalshell(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_path = PathBuf::from(required_string(&c_args, "path")?);
        let z_password = c_args
            .get("include_password")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if c_args.get("all").and_then(Value::as_bool) == Some(true) {
            let z_count = self.store.export_all_finalshell(&z_path, z_password, c_args.get("group").and_then(Value::as_str))?;
            Ok(json!({"exported": true, "count":z_count}))
        } else {
            let z_id = required_string(&c_args, "connection_id")?;
            self.store.export_finalshell(z_id, &z_path, z_password)?;
            Ok(json!({"exported": true, "count":1}))
        }
    }

    fn remove_connection(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_id = required_string(&c_args, "connection_id")?;
        // 删除仅移除本地保存的连接配置, 与已打开的活动会话解耦; 正在使用的标签继续运行直到断开或关闭.
        self.store.remove(z_id)?;
        // 撤销该连接上正在运行的 MCP 任务, 不影响用户的活动会话.
        self.cancel_revoked_mcp_tasks();
        // 已断开只剩空壳的离线标签清掉已删连接引用, 回到快速连接空标签.
        let mut z_state = lock_unpoison(&self.state);
        let State { tabs, sessions, .. } = &mut *z_state;
        for l_tab in tabs {
            if l_tab.connection_id.as_deref() == Some(z_id) && !sessions.contains_key(&l_tab.id) {
                l_tab.connection_id = None;
            }
        }
        drop(z_state);
        self.bump_sessions();
        Ok(json!({"removed": true}))
    }

    fn new_tab(&self, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let mut z_state = lock_unpoison(&self.state);
        ensure!(z_state.tabs.len() < MAX_TABS, "最多打开 32 个标签");
        let z_id = uuid::Uuid::new_v4().to_string();
        z_state.tabs.push(ConnectionTab {
            id: z_id.clone(),
            connection_id: None,
        });
        z_state.active_session_id = Some(z_id.clone());
        drop(z_state);
        self.bump_sessions();
        self.sync_monitors();
        Ok(json!({"session_id":z_id,"empty":true}))
    }

    fn connect(self: &Arc<Self>, c_args: Value, c_actor: Actor) -> Result<Value> {
        self.connect_with_terminal(c_args, c_actor, None)
    }

    fn connect_with_terminal(
        self: &Arc<Self>,
        c_args: Value,
        c_actor: Actor,
        c_preserved: Option<(Terminal, usize)>,
    ) -> Result<Value> {
        let z_conn = self.store.get(required_string(&c_args, "connection_id")?)?;
        authorize(&z_conn, c_actor)?;
        let z_cfg_scrollback = (self.store.settings_raw().terminal_scrollback as usize).clamp(1000, MAX_SCROLLBACK);
        let mut z_state = lock_unpoison(&self.state);
        ensure!(
            z_state.sessions.len() < MAX_SESSIONS,
            "最多同时连接 8 个会话"
        );
        let z_id = if let Some(z_id) = c_args.get("tab_id").and_then(Value::as_str) {
            ensure!(z_state.tabs.iter().any(|c| c.id == z_id), "标签已关闭");
            ensure!(
                !z_state.sessions.contains_key(z_id),
                "标签已连接, 请使用重新连接"
            );
            z_id.to_owned()
        } else {
            ensure!(z_state.tabs.len() < MAX_TABS, "最多打开 32 个标签");
            let z_id = uuid::Uuid::new_v4().to_string();
            z_state.tabs.push(ConnectionTab {
                id: z_id.clone(),
                connection_id: None,
            });
            z_id
        };
        if let Some(z_tab) = z_state.tabs.iter_mut().find(|c| c.id == z_id) {
            z_tab.connection_id = Some(z_conn.id.clone());
        }
        let z_rows = bounded_u16(&c_args, "rows", 30, 1, MAX_TERMINAL_LINES);
        let z_cols = bounded_u16(&c_args, "cols", 100, 1, MAX_TERMINAL_COLS);
        let (z_terminal, z_history_bytes) = if let Some((mut l_term, l_bytes)) = c_preserved {
            let (l_cur_rows, l_cur_cols) = screen_size(l_term.parser.screen());
            if c_args.get("rows").is_some() || c_args.get("cols").is_some() {
                if l_cur_rows != z_rows || l_cur_cols != z_cols {
                    l_term.resize(z_rows, z_cols);
                }
            }
            let l_width = usize::from(screen_size(l_term.parser.screen()).1).max(200);
            let l_final_bytes = l_bytes.max(l_term.scrollback * l_width * 32);
            (l_term, l_final_bytes)
        } else {
            // 按各终端已记录的分配额统计, 不需要锁住终端, 不会漏算. 宽度至少按 200 列估算, 窗口后来变宽也大多在额度内;
            // 超过时调整尺寸处会把实际占用记回. 最低 1000 行优先于总预算, 保证每个标签都有可用的历史.
            let z_used = z_state.sessions.values().map(|c| c.history_bytes.load(Ordering::Relaxed)).sum::<usize>();
            let z_width = usize::from(z_cols).max(200);
            let z_scrollback = z_cfg_scrollback.min((TERMINAL_HISTORY_BUDGET.saturating_sub(z_used) / (z_width * 32)).max(1000));
            (Terminal::new(z_rows, z_cols, z_scrollback), z_scrollback * z_width * 32)
        };
        let z_files_only = c_args.get("files_only").and_then(Value::as_bool) == Some(true);
        let (z_tx, z_rx) = mpsc::channel::<TerminalInput>(32);
        let (z_resize_tx, z_resize_rx) = tokio::sync::watch::channel((0u16, 0u16));
        let (z_cancel_tx, z_cancel_rx) = oneshot::channel();
        // 取消句柄在会话公开前装好: 刚登记就被断开时也能停下连接任务.
        let z_session = LiveSession::new(LiveSessionInit {
            id: z_id.clone(),
            link: self.next_session_link(),
            history_bytes: z_history_bytes,
            part_registry: self.part_registry.clone(),
            transfer_auth: None,
            proxy: None,
            host_fingerprint: None,
            main_link: Arc::new(SshLinkState::default()),
            main_write_stats: Arc::new(TransferWriteStats::new()),
            connection: z_conn,
            actor: c_actor,
            handle: None,
            socket: None,
            terminal_tx: z_tx,
            terminal_gen: epoch_ms(),
            resize_tx: z_resize_tx,
            terminal: z_terminal,
            state_rev: self.state_rev.clone(),
            sessions_rev: self.sessions_rev.clone(),
            active_monitor_rev: self.active_monitor_rev.clone(),
            connect_cancel: Some(z_cancel_tx),
            had_shell: !z_files_only,
            auto_reconnect_streak: 0,
        });
        z_state.sessions.insert(z_id.clone(), z_session.clone());
        if c_args.get("focus").and_then(Value::as_bool) != Some(false) {
            z_state.active_session_id = Some(z_id.clone());
        }
        drop(z_state);
        self.bump_sessions();
        self.sync_monitors();
        let z_password = c_args
            .get("password")
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_owned()));
        let z_backend = self.clone();
        tokio::spawn(async move {
            let z_cancel_session = z_session.clone();
            let z_connect_session = z_session.clone();
            tokio::select! {
                _ = z_cancel_rx => {
                    set_status(&z_cancel_session, "disconnected".into());
                    z_cancel_session.main_link.mark_user_closed();
                    // 连接任务此时已被丢弃: 它可能在断开摘走套接字之后才存入副本并启动握手, 由这里收尾关闭.
                    kill_socket(&z_cancel_session);
                }
                _ = z_backend.connect_task(z_connect_session, z_rx, z_resize_rx, z_password, z_files_only) => {},
            }
        });
        Ok(json!({"session_id": z_id,"empty":false}))
    }

    async fn reconnect(self: &Arc<Self>, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_id = required_string(&c_args, "session_id")?.to_owned();
        let z_connection_id = {
            let mut z_state = lock_unpoison(&self.state);
            let z_tab = z_state.tabs.iter().find(|c| c.id == z_id).context("标签已关闭")?;
            let z_conn_id = z_tab.connection_id.clone().context("请先选择服务器")?;
            // 同一标签串行化重连: 防止双击重连或用户与 MCP 并发重入造成会话竞态.
            if !z_state.reconnecting_tabs.insert(z_id.clone()) {
                return Ok(json!({"session_id":z_id,"skipped":true}));
            }
            z_conn_id
        };
        struct ReconnectGuard<'a>(&'a Mutex<State>, String);
        impl Drop for ReconnectGuard<'_> {
            fn drop(&mut self) {
                lock_unpoison(self.0).reconnecting_tabs.remove(&self.1);
            }
        }
        let _z_guard = ReconnectGuard(&self.state, z_id.clone());

        let z_connection = self.store.get(&z_connection_id)?;
        authorize(&z_connection, c_actor)?;
        // 在原标签内重连: 先断开旧会话但保留标签, 再用同一标签 ID 建立新会话.
        // 新会话在认证完成前拒绝终端输入, 旧会话残留的排队输入不会进入新连接.
        // 进行中的传输不取消: 旧连接关闭后转入自动重连, 在新会话上从断点继续.
        // MCP 只能重连已断开、失败或自动重连中的标签, 不能借重连打断用户在线的终端; 是否离线在断开时对同一会话对象判断.
        let z_only_offline = c_actor == Actor::Mcp || c_args.get("only_disconnected").and_then(Value::as_bool) == Some(true);
        let z_removed = match self.disconnect_session(&z_id, c_actor, false, true, z_only_offline).await? {
            DisconnectOutcome::Skipped => return Ok(json!({"session_id":z_id,"skipped":true})),
            DisconnectOutcome::Disconnected(l_session) => l_session,
        };
        // 同标签、同连接重连时从本次实际摘除的会话平滑移交终端及历史 (不读取放锁前的旧引用, 避免与自动重连交错拿到空壳).
        let z_files_only = c_args.get("files_only").and_then(Value::as_bool) == Some(true);
        let z_preserved = if !z_files_only
            && let Some(l_old) = z_removed
            && l_old.connection.id == z_connection.id
        {
            let mut l_term = {
                let mut l_slot = lock_unpoison(&l_old.terminal);
                let l_prev = std::mem::replace(&mut *l_slot, Terminal::empty());
                l_old.sync_terminal_meta(&l_slot, true);
                l_prev
            };
            l_term.prepare_for_reconnect("已重新连接");
            let l_bytes = l_old.history_bytes.load(Ordering::Relaxed);
            Some((l_term, l_bytes))
        } else {
            None
        };
        // 断开期间用户可能已切到别的标签: 未指定时按此刻的当前标签判断是否聚焦 (之后 connect 同步完成, 不再有等待),
        // 避免抢回焦点让输入落到别的服务器.
        let z_active = lock_unpoison(&self.state).active_session_id.as_deref() == Some(z_id.as_str());
        let mut z_args = json!({"connection_id":z_connection.id,"tab_id":z_id,"focus":z_active});
        for z_key in ["rows", "cols", "password", "focus", "files_only"] {
            if let Some(z_value) = c_args.get(z_key) {
                z_args[z_key] = z_value.clone();
            }
        }
        self.connect_with_terminal(z_args, c_actor, z_preserved)
    }

    async fn connect_task(
        self: Arc<Self>,
        c_session: Arc<LiveSession>,
        c_input: mpsc::Receiver<TerminalInput>,
        c_resize: tokio::sync::watch::Receiver<(u16, u16)>,
        c_password: Option<Zeroizing<String>>,
        c_files_only: bool,
    ) {
        // 发起连接即记入最近连接 (快速连接置顶), 不论之后是否成功.
        if let Err(err) = self.store.record_recent(&c_session.connection.id) {
            eprintln!("最近连接保存失败: {err}");
        }
        let z_handler = SshHandler {
            session: Arc::downgrade(&c_session),
            store: self.store.clone(),
            link: c_session.main_link.clone(),
            target: connection_target(&c_session.connection),
            confirmed_fingerprint: None,
            host_key_mismatch: None,
        };
        // 代理在会话开始时取一次, 主连接与之后的传输连接用同一份配置.
        let z_proxy = match c_session.connection.proxy_id.as_deref() {
            None => None,
            Some(l_id) => match self.store.proxy_with_secret(l_id) {
                Ok(l_route) => Some(Arc::new(l_route)),
                Err(err) => {
                    set_status(&c_session, format!("error: {}", safe_error(&format!("{err:#}"))));
                    return;
                }
            },
        };
        *lock_unpoison(&c_session.proxy) = z_proxy.clone();
        // TCP/代理建连与纯 SSH 握手各自独立限时 (30 秒), 仅在弹出指纹确认时暂停网络计时并保留 120 秒人工确认窗口.
        let z_connected = ssh_connect(
            &c_session.connection,
            z_proxy.as_deref(),
            z_handler,
            &c_session.socket,
            c_session.main_write_stats.clone(),
            Some(&c_session.trust_waiting),
        )
        .await;
        // 握手由 russh 在后台任务里进行, 放弃等待后它可能仍在等指纹确认或卡在密钥交换: 撤下弹窗并关闭套接字, 让握手随之结束.
        if z_connected.is_err() {
            lock_unpoison(&c_session.trust).take();
            c_session.trust_waiting.store(false, Ordering::Release);
            c_session.main_link.mark_user_closed();
            kill_socket(&c_session);
        }
        let mut z_handle = match z_connected {
            Ok(handle) => handle,
            Err(err) => {
                set_status(
                    &c_session,
                    format!("error: {}", safe_error(&format!("{err:#}"))),
                );
                return;
            }
        };
        // 认证不设总期限: 每轮输入弹窗各自限时 120 秒, 多轮提示不互相挤占; 网络卡住由连接的无活动超时结束, 认证调用随之报错.
        let z_user = &c_session.connection.username;
        let z_saved_secret = || match c_password {
            Some(l_secret) => Ok(Some(l_secret)),
            None => self.store.secret(&c_session.connection.id),
        };
        let z_auth: Result<bool> = async {
            match &c_session.connection.auth {
                AuthMethod::Password => {
                    if let Some(l_secret) = z_saved_secret()?
                        && authenticate_password(&mut z_handle, z_user, l_secret.as_str(), 60).await?
                    {
                        *lock_unpoison(&c_session.transfer_auth) = Some(TransferAuth::Password(l_secret));
                        return Ok(true);
                    }
                    // 与 OpenSSH 一致, 输错可重试, 共 3 次.
                    for i in 0..3 {
                        let l_prompt = format!(
                            "{}{}@{} 的 SSH 密码",
                            if i > 0 { "密码错误, 请重新输入 " } else { "" },
                            z_user,
                            c_session.connection.host
                        );
                        let l_secret = self.ask_secret(&c_session, l_prompt).await?;
                        if authenticate_password(&mut z_handle, z_user, l_secret.as_str(), 60).await? {
                            self.remember_secret(&c_session, l_secret.as_str());
                            *lock_unpoison(&c_session.transfer_auth) = Some(TransferAuth::Password(l_secret));
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                AuthMethod::PrivateKey => {
                    // 未选私钥 (如从 FinalShell 导入的私钥连接) 或文件已移走时给出明确提示, 界面提供"编辑连接".
                    let z_key_file = self.store.private_key_file(&c_session.connection)?;
                    let path = z_key_file.to_str().context("私钥路径包含无效字符")?;
                    let z_display = display_local_path(&z_key_file);
                    let z_metadata = std::fs::metadata(path).with_context(|| format!("私钥文件不存在或无法读取, 请编辑连接重新选择私钥: {z_display}"))?;
                    ensure!(
                        z_metadata.is_file() && z_metadata.len() <= 1024 * 1024,
                        "私钥必须是 1 MiB 以内的普通文件"
                    );
                    let z_saved = z_saved_secret()?;
                    let key = match keys::load_secret_key(path, z_saved.as_deref().map(String::as_str)) {
                        Ok(l_key) => l_key,
                        // 私钥加密且没有可用口令时弹窗询问, 成功后按"记住密码"设置保存.
                        Err(_) => {
                            let mut l_key = None;
                            for i in 0..3 {
                                let l_prompt = format!("{}私钥 {z_display} 的口令", if i > 0 { "口令错误, 请重新输入 " } else { "" });
                                let l_passphrase = self.ask_secret(&c_session, l_prompt).await?;
                                if let Ok(l_loaded) = keys::load_secret_key(path, Some(l_passphrase.as_str())) {
                                    self.remember_secret(&c_session, l_passphrase.as_str());
                                    l_key = Some(l_loaded);
                                    break;
                                }
                            }
                            l_key.context("私钥口令不正确或不是受支持的私钥格式")?
                        }
                    };
                    let key = Arc::new(key);
                    let z_success = authenticate_key(&mut z_handle, z_user, key.clone(), 15, 60).await?;
                    if z_success {
                        *lock_unpoison(&c_session.transfer_auth) = Some(TransferAuth::Key(key));
                    }
                    Ok(z_success)
                }
                AuthMethod::KeyboardInteractive => {
                    self.keyboard_auth(&c_session, &mut z_handle).await
                }
            }
        }
        .await;
        // 认证出错时可能还有等待中的输入弹窗, 一并撤下.
        if let Ok(mut z_answers) = c_session.auth_answers.lock() { z_answers.take(); }
        match z_auth {
            Ok(true) => {}
            Ok(false) => {
                set_status(&c_session, "authentication_failed".into());
                c_session.main_link.mark_user_closed();
                kill_socket(&c_session);
                return;
            }
            Err(err) => {
                set_status(
                    &c_session,
                    format!("error: {}", safe_error(&err.to_string())),
                );
                c_session.main_link.mark_user_closed();
                kill_socket(&c_session);
                return;
            }
        }
        if c_session.actor == Actor::Mcp
            && !self.mcp_permitted(&c_session.connection)
        {
            set_status(&c_session, "error: 此连接已撤销 MCP 授权".into());
            c_session.main_link.mark_user_closed();
            kill_socket(&c_session);
            return;
        }
        c_session.main_link.mark_authenticated();
        let z_handle = Arc::new(z_handle);
        *lock_unpoison(&c_session.handle) = Some(z_handle.clone());
        self.activate_transfer_pool(&c_session, &z_handle);
        watch_connection(&self, &c_session, &z_handle);
        // 仅文件传输: 不开终端和监控, 节省远端进程与带宽. 先清理再标记已连接: 标记后界面即可打开终端, 不能再被这里的清理摘掉.
        if c_files_only {
            shell_closed(&c_session, "");
            set_status(&c_session, "connected".into());
            return;
        }
        let z_stop = {
            let _l_tx = lock_unpoison(&c_session.terminal_tx);
            c_session.shell.store(true, Ordering::Release);
            install_shell_stop(&c_session)
        };
        self.run_shell(&c_session, &z_handle, c_input, c_resize, z_stop).await;
    }

    // 短暂轮询等待底层 SSH Handle 闭合或断连错误落地 (最多 150ms), 避免通道先收 EOF 时误判连接存活.
    async fn wait_link_close_briefly(
        c_handle: &client::Handle<SshHandler>,
        c_session: &LiveSession,
    ) {
        if !c_handle.is_closed() && !c_session.main_link.has_error() {
            for _ in 0..10 {
                if c_handle.is_closed() || c_session.main_link.has_error() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
    }

    // 在已认证的连接上打开终端通道并转发输入输出, 结束时只在 SSH 连接也断开时关闭会话.
    // c_stop: 关闭信号, 由调用方在标记终端已打开的同时装好, 启动确认期间用户关闭终端也能立即结束.
    async fn run_shell(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_handle: &Arc<client::Handle<SshHandler>>,
        mut c_input: mpsc::Receiver<TerminalInput>,
        mut c_resize: tokio::sync::watch::Receiver<(u16, u16)>,
        mut z_stop_rx: oneshot::Receiver<()>,
    ) {
        let (rows, cols) = terminal_size(c_session);
        // 启动请求在确认前到达的输出先暂存 (最多 1 MiB, 超出丢弃), 确认后再交给终端.
        let mut z_early: Vec<Vec<u8>> = Vec::new();
        let mut z_early_bytes = 0usize;
        let z_opened = async {
            // 请求失败或超时时由守卫关闭通道, 服务器保持通道也不会占住会话名额.
            let mut z_channel = ClosingChannel(Some(open_channel(c_handle, 20).await.context("打开终端通道超时")?));
            // PTY 与 Shell 请求都要求答复并逐个确认: 只确认 Shell 时, 服务器拒绝分配 PTY 也会显示终端已就绪, 之后调整尺寸无效.
            // 发出请求只代表已入队; 服务器拒绝 (如只允许 SFTP 的账号) 会回 Failure 但可能保持通道.
            tokio::time::timeout(Duration::from_secs(20), async {
                z_channel.request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[]).await?;
                ensure!(channel_reply(&mut z_channel, &mut z_early, &mut z_early_bytes).await?, "服务器拒绝分配终端 (PTY)");
                z_channel.request_shell(true).await?;
                ensure!(channel_reply(&mut z_channel, &mut z_early, &mut z_early_bytes).await?, "服务器拒绝启动终端");
                anyhow::Ok(())
            })
            .await
            .context("等待终端启动确认超时")??;
            anyhow::Ok(z_channel.0.take().context("终端通道已释放")?)
        };
        let z_opened = tokio::select! {
            l_opened = z_opened => Some(l_opened),
            _ = &mut z_stop_rx => None,
        };
        let z_channel = match z_opened {
            Some(Ok(z_channel)) => z_channel,
            // 启动期间用户关闭了终端; 未完成的通道由守卫关闭, SSH 连接保留.
            None => {
                set_status(c_session, "connected".into());
                shell_closed(c_session, "");
                self.terminal_changed.notify_one();
                return;
            }
            // 部分账号只允许 SFTP, 终端打不开时保留连接供文件传输使用; 若底层 SSH 已断, 走断线收尾而非覆写为已连接.
            Some(Err(err)) => {
                lock_unpoison(&c_session.shell_stop).take();
                Self::wait_link_close_briefly(c_handle, c_session).await;
                if c_handle.is_closed() || c_session.main_link.has_error() {
                    self.handle_session_dropped(c_session, c_handle).await;
                } else {
                    set_status(c_session, "connected".into());
                    shell_closed(c_session, &format!("终端打开失败: {}. 文件传输仍可使用.", safe_error(&format!("{err:#}"))));
                    self.terminal_changed.notify_one();
                }
                return;
            }
        };
        // 终端就绪后才标记已连接, 界面随后才打开 SFTP 读目录, 与登录过程错开.
        set_status(c_session, "connected".into());
        c_session.shell_ready.store(true, Ordering::Release);
        // 监控的采样命令在终端启动后且侧栏展开、为当前标签时才启动: 既避开登录欢迎信息 (Ubuntu pam_motd), 又避免后台挂机持续拉流.
        self.sync_monitors();
        let (mut z_reader, z_writer) = z_channel.split();
        // 终端协议回复 (光标位置、设备属性等) 走单独的有界队列: 不与用户输入争用, 输入队列满时远端等待的回复也能发出.
        // 读取循环只能 try_send, 不能等待, 否则会卡住整条连接的收包; 回复队列满时才丢弃.
        let (z_reply_tx, mut z_reply_rx) = mpsc::channel::<Vec<u8>>(64);
        let z_session_for_write = c_session.clone();
        let z_store_for_write = self.store.clone();
        tokio::spawn(async move {
            // 是否仍允许写入: 用户输入只要求已连接; MCP 输入还要求授权未撤销、租约未被人工输入收回.
            let z_allowed = |c_actor: Actor, c_lease: Option<&str>| {
                z_session_for_write.status.lock().is_ok_and(|c| c.as_str() == "connected")
                    && (c_actor == Actor::User
                        || z_store_for_write.get(&z_session_for_write.connection.id).is_ok_and(|c| mcp_permits(&c, &z_session_for_write.connection))
                            && z_session_for_write.lease.lock().ok().and_then(|l| l.as_ref().map(|l| l.id == c_lease.unwrap_or("") && l.until > Instant::now())).unwrap_or(false))
            };
            // 代填密码在真正发送前再确认光标行仍是密码提示: 排队期间提示消失 (已输入、超时) 时不把密码送进命令行.
            let z_at_prompt = || {
                let l_term = lock_unpoison(&z_session_for_write.terminal);
                let l_screen = l_term.parser.screen();
                let l_row = usize::from(l_screen.cursor_position().0);
                password_prompt(&l_screen.rows(0, screen_size(l_screen).1).nth(l_row).unwrap_or_default())
            };
            // 输入经独立写端发送, 当前一块在等待对端窗口时 resize、回复与关闭仍能处理; 下一块要等当前一块写完, 保持顺序.
            // 人工输入和协议回复由 russh 在对端窗口更新时唤醒. 需复核的输入每块不超过 1 KiB 和当前窗口, 在写端之外确认窗口后再交出:
            // 只有本任务写这个通道, 确认后窗口不会被别人用掉, 交出的块只需等出站队列名额.
            // MCP 输入核对授权与租约 (人工接管或撤权后放弃剩余部分), 代填密码核对光标行仍是密码提示: 每次轮询写端之前复核,
            // 扣窗口与拿到出站队列名额后入队都在紧随其后的同一次轮询里同步完成, 复核与提交之间没有等待点, 队列腾出名额时也先复核再入队.
            // 等名额期间复核失败就丢弃写端, 数据不会再发出; russh 已为这块扣了窗口, 本地少算不超过 1 KiB (对端按自己的消耗补发窗口,
            // 窗口上限远大于此, 不会因此停住). 写端每块新建, 丢弃的块不会被下一次写入带出去.
            let z_start = |mut c_bytes: Zeroizing<Vec<u8>>, c_actor: Actor, c_lease: Option<String>, c_password: bool| {
                let (z_allowed, z_at_prompt, z_writer) = (&z_allowed, &z_at_prompt, &z_writer);
                Box::pin(async move {
                    if c_actor == Actor::User && !c_password {
                        if z_allowed(c_actor, None) {
                            z_writer.data_bytes(std::mem::take(&mut *c_bytes)).await.map_err(std::io::Error::other)?;
                        }
                        return Ok(());
                    }
                    let z_valid = || z_allowed(c_actor, c_lease.as_deref()) && (!c_password || z_at_prompt());
                    let mut l_start = 0;
                    while l_start < c_bytes.len() {
                        if !z_valid() {
                            return Ok(());
                        }
                        let l_window = z_writer.writable_packet_size().await.min(1024);
                        if l_window == 0 {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                        // 分块边界避开 UTF-8 多字节字符的中间 (后续字节为 10xxxxxx): 中途放弃时不留下半个字符.
                        let mut l_end = (l_start + l_window).min(c_bytes.len());
                        while l_end < c_bytes.len() && l_end > l_start + 1 && c_bytes[l_end] & 0xC0 == 0x80 {
                            l_end -= 1;
                        }
                        let mut l_tx = z_writer.make_writer();
                        let mut l_write = std::pin::pin!(l_tx.write_all(&c_bytes[l_start..l_end]));
                        let l_done = std::future::poll_fn(|c_cx| {
                            if !z_valid() {
                                return std::task::Poll::Ready(None);
                            }
                            l_write.as_mut().poll(c_cx).map(Some)
                        })
                        .await;
                        match l_done {
                            Some(l_done) => l_done?,
                            None => return Ok(()),
                        }
                        l_start = l_end;
                    }
                    std::io::Result::Ok(())
                })
            };
            let mut z_sending = None;
            // 尺寸调整也不在分支内等待: 出站队列满时仍能响应关闭; 新尺寸到来时丢弃尚未发出的旧尺寸, 只发最新的.
            let mut z_resizing = None;
            loop {
                tokio::select! {
                    l_done = async { z_sending.as_mut().unwrap().await }, if z_sending.is_some() => {
                        let l_done: std::io::Result<()> = l_done;
                        z_sending = None;
                        if l_done.is_err() { break; }
                    }
                    l_reply = z_reply_rx.recv(), if z_sending.is_none() => match l_reply {
                        Some(l_reply) => z_sending = Some(z_start(Zeroizing::new(l_reply), Actor::User, None, false)),
                        // 发送端随读取循环结束而释放: 终端已在收尾, 不再空转.
                        None => break,
                    },
                    input = c_input.recv(), if z_sending.is_none() => match input {
                        Some(input) => z_sending = Some(z_start(input.data, input.actor, input.lease_id, input.password)),
                        None => break,
                    },
                    l_done = async { z_resizing.as_mut().unwrap().await }, if z_resizing.is_some() => {
                        let l_done: Result<(), russh::Error> = l_done;
                        z_resizing = None;
                        if l_done.is_err() { break; }
                    }
                    resize = c_resize.changed() => {
                        // 发送端在终端结束或关闭时释放, 已关闭的通道会立即返回, 借此结束写入任务 (包括正在等待窗口的输入).
                        if resize.is_err() { break; }
                        let (rows, cols) = *c_resize.borrow_and_update();
                        z_resizing = Some(Box::pin(z_writer.window_change(cols as u32, rows as u32, 0, 0)));
                    }
                }
            }
            // 输入通道被释放 (关闭终端) 时主动关闭通道, SSH 连接保留.
            // 关闭终端时远端 Shell 可能仍在运行, 服务器要等它退出才回应关闭; 先发挂断信号让它尽快结束.
            drop(z_sending);
            drop(z_resizing);
            let _ = tokio::time::timeout(Duration::from_secs(15), async {
                let _ = z_writer.signal(russh::Sig::HUP).await;
                let _ = z_writer.eof().await;
                let _ = z_writer.close().await;
            })
            .await;
        });
        // 先处理完本批画面 (释放画面锁) 再投递回复与通知界面, 刷屏时单次最多排空 64 KiB 减少锁竞争.
        const TERMINAL_BATCH_MAX_BYTES: usize = 64 * 1024;
        let z_feed_batch = |c_chunks: &[&[u8]]| {
            // 锁中毒也照常写入: 原先在中毒时丢弃数据, 画面会从此停住.
            let (l_replies, l_recovered, l_cwd) = {
                let mut l_term = lock_unpoison(&c_session.terminal);
                let mut l_replies = Vec::new();
                for l_chunk in c_chunks {
                    let l_part = l_term.process(l_chunk);
                    if !l_part.is_empty() && l_replies.len() < 256 {
                        let l_room = 256 - l_replies.len();
                        l_replies.extend_from_slice(&l_part[..l_part.len().min(l_room)]);
                    }
                }
                let l_new_cwd = std::mem::take(&mut l_term.cwd_dirty).then(|| l_term.cwd.clone());
                let l_recovered = std::mem::take(&mut l_term.recovered).then(|| screen_size(l_term.parser.screen()));
                c_session.sync_terminal_meta(&l_term, true);
                (l_replies, l_recovered, l_new_cwd)
            };
            if let Some(l_cwd) = l_cwd {
                *lock_unpoison(&c_session.cwd) = l_cwd;
                c_session.bump_state();
            }
            if !l_replies.is_empty() {
                let _ = z_reply_tx.try_send(l_replies);
            }
            if let Some(l_size) = l_recovered {
                request_redraw(c_session, l_size);
            }
        };
        if !z_early.is_empty() {
            let l_slices: Vec<&[u8]> = z_early.iter().map(|c| c.as_slice()).collect();
            z_feed_batch(&l_slices);
            self.terminal_changed.notify_one();
        }
        let mut z_stopped = false;
        let mut z_batch = Vec::new();
        loop {
            let z_message = tokio::select! {
                l_message = z_reader.wait() => l_message,
                _ = &mut z_stop_rx => { z_stopped = true; break; }
            };
            match z_message {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    let mut l_bytes = data.len();
                    z_batch.clear();
                    z_batch.push(data);
                    let mut l_eof = false;
                    while l_bytes < TERMINAL_BATCH_MAX_BYTES {
                        if !matches!(z_stop_rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
                            z_stopped = true;
                            break;
                        }
                        match z_reader.wait().now_or_never() {
                            Some(Some(ChannelMsg::Data { data: l_more }))
                            | Some(Some(ChannelMsg::ExtendedData { data: l_more, .. })) => {
                                l_bytes += l_more.len();
                                z_batch.push(l_more);
                            }
                            Some(Some(ChannelMsg::Eof | ChannelMsg::Close)) | Some(None) => {
                                l_eof = true;
                                break;
                            }
                            Some(Some(_)) => {}
                            None => break,
                        }
                    }
                    let l_burst = z_batch.len() > 1 || l_bytes >= 8 * 1024;
                    let l_slices: Vec<&[u8]> = z_batch.iter().map(|c| c.as_ref()).collect();
                    z_feed_batch(&l_slices);
                    z_batch.clear();
                    self.terminal_changed.notify_one();
                    if z_stopped || l_eof {
                        break;
                    }
                    // 持续刷屏批解析后主动让出一次调度权, 避免非公平 Mutex<Terminal> 长期饿死按键、缩放与界面读帧任务.
                    if l_burst {
                        tokio::task::yield_now().await;
                    }
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        drop(z_reader);
        lock_unpoison(&c_session.shell_stop).take();
        // 服务端在断连瞬间可能先发 ChannelMsg::Eof/Close 再断开底层 TCP, russh 也会晚几毫秒才把 Handle 标记为已关闭;
        // 只要不是本端主动关终端, 均短等确认底层连接是否已断, 避免误调 shell_closed 清空终端现场.
        if !z_stopped {
            Self::wait_link_close_briefly(c_handle, c_session).await;
        }
        if !z_stopped && (c_handle.is_closed() || c_session.main_link.has_error()) {
            self.handle_session_dropped(c_session, c_handle).await;
        } else {
            shell_closed(c_session, "");
            self.terminal_changed.notify_one();
        }
    }

    // 在保持连接的会话上重新打开终端 (仅文件传输连接或终端退出后).
    fn open_terminal(self: &Arc<Self>, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        ensure!(lock_unpoison(&z_session.status).as_str() == "connected", "SSH会话尚未连接");
        let z_handle = z_session.ssh_handle()?;
        let z_req_size = (c_args.get("rows").is_some() || c_args.get("cols").is_some()).then(|| {
            (
                bounded_u16(&c_args, "rows", 30, 1, MAX_TERMINAL_LINES),
                bounded_u16(&c_args, "cols", 100, 1, MAX_TERMINAL_COLS),
            )
        });
        let (z_tx, z_rx) = mpsc::channel::<TerminalInput>(32);
        let (z_resize_tx, z_resize_rx) = tokio::sync::watch::channel((0u16, 0u16));
        // 持输入通道锁一次装好终端状态、代次、输入与尺寸通道和关闭信号, 与 close_terminal 互斥.
        // 锁内不取终端画面锁: 读取循环持画面锁时会取输入通道锁发送协议回复, 反向加锁会死锁.
        let z_stop = {
            let mut l_tx = lock_unpoison(&z_session.terminal_tx);
            ensure!(!z_session.shell.swap(true, Ordering::AcqRel), "终端已打开");
            z_session.had_shell.store(true, Ordering::Release);
            // 同一毫秒内重开也要换代次.
            z_session.terminal_gen.fetch_max(epoch_ms().max(z_session.terminal_gen.load(Ordering::Acquire) + 1), Ordering::AcqRel);
            *l_tx = Some(z_tx);
            *lock_unpoison(&z_session.resize_tx) = Some(z_resize_tx);
            install_shell_stop(&z_session)
        };
        // 终端未打开前没有读取循环写画面, 清屏与尺寸同步放在锁外.
        {
            let mut l_term = lock_unpoison(&z_session.terminal);
            l_term.reset_screen();
            l_term.cwd_dirty = false;
            if let Some((l_rows, l_cols)) = z_req_size {
                l_term.resize(l_rows, l_cols);
                z_session.history_bytes.fetch_max(l_term.scrollback * usize::from(l_cols) * 32, Ordering::Relaxed);
            }
            z_session.sync_terminal_meta(&l_term, true);
        }
        *lock_unpoison(&z_session.cwd) = None;
        *lock_unpoison(&z_session.input_line) = (0, false, String::new());
        z_session.bump_state();
        let z_backend = self.clone();
        tokio::spawn(async move { z_backend.run_shell(&z_session, &z_handle, z_rx, z_resize_rx, z_stop).await });
        Ok(json!({"opened": true}))
    }

    // 统一处理已认证主连接意外断开: 收尾旧连接, 满足安全守卫时在后台按有限退避自动重连并保留终端历史.
    async fn handle_session_dropped(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_handle: &Arc<client::Handle<SshHandler>>,
    ) {
        if c_session.drop_handled.swap(true, Ordering::AcqRel) {
            return;
        }
        let z_drop_status = dropped_status(c_session).await;
        if c_session.main_link.user_closed.load(Ordering::Acquire) {
            return;
        }
        // 在写入对外状态前先判定是否立即进入自动重连, 避免状态轮询在断线与启动重连之间采到瞬态 "error:" 导致状态栏误闪红字.
        let z_auth = lock_unpoison(&c_session.transfer_auth).clone();
        let z_fp = lock_unpoison(&c_session.host_fingerprint).clone();
        let z_proxy = lock_unpoison(&c_session.proxy).clone();
        let z_check = AutoReconnectCheck {
            authenticated: c_session.main_link.has_authenticated(),
            user_closed: c_session.main_link.user_closed.load(Ordering::Acquire),
            auth_failed: z_drop_status == "authentication_failed",
            host_key_changed: false,
            has_reusable_auth: z_auth.is_some(),
            has_confirmed_fingerprint: z_fp.is_some(),
        };
        let z_eligible = should_auto_reconnect(z_check)
            && (c_session.actor != Actor::Mcp || self.mcp_permitted(&c_session.connection))
            && {
                let l_state = lock_unpoison(&self.state);
                l_state.tabs.iter().any(|c| c.id == c_session.id)
                    && l_state.sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, c_session))
            };
        let z_reconnect_plan = if z_eligible && let (Some(l_auth), Some(l_fp)) = (z_auth, z_fp) {
            match next_auto_reconnect_streak(c_session.auto_reconnect_streak, c_session.main_link.uptime_ms()) {
                Some(l_streak) => Ok(Some((l_auth, l_fp, l_streak))),
                None => Err(format!(
                    "error: 连接已断开: 连续自动重连 {} 次后很快断开, 已停止自动重连",
                    AUTO_RECONNECT_MAX_ATTEMPTS
                )),
            }
        } else {
            Ok(None)
        };
        let z_cancel_rx = if let Ok(Some((_, _, l_streak))) = &z_reconnect_plan {
            let (l_cancel_tx, l_cancel_rx) = oneshot::channel();
            let mut l_cancel = lock_unpoison(&c_session.reconnect_cancel);
            if c_session.main_link.user_closed.load(Ordering::Acquire) {
                return;
            }
            *l_cancel = Some(l_cancel_tx);
            drop(l_cancel);
            let mut l_rs = lock_unpoison(&c_session.reconnect_state);
            l_rs.active = true;
            l_rs.attempt = l_streak + 1;
            l_rs.max_attempts = AUTO_RECONNECT_MAX_ATTEMPTS;
            l_rs.last_error = Some(
                z_drop_status
                    .strip_prefix("error: 连接已断开: ")
                    .or_else(|| z_drop_status.strip_prefix("error: "))
                    .unwrap_or("网络中断")
                    .to_owned(),
            );
            Some(l_cancel_rx)
        } else {
            None
        };
        let z_security_stop = z_drop_status == "authentication_failed"
            || (c_session.actor == Actor::Mcp && !self.mcp_permitted(&c_session.connection));
        let z_final_status = match &z_reconnect_plan {
            Ok(Some(_)) => "reconnecting",
            Ok(None) => z_drop_status.as_str(),
            Err(l_breaker) => l_breaker.as_str(),
        };
        if z_security_stop {
            // 认证失败或 MCP 撤权属于安全终止: 立即强制关闭旧专连并清除内存凭据与代理配置.
            close_session(c_session, z_final_status, false, false);
        } else {
            close_session(c_session, z_final_status, true, true);
        }
        {
            let mut l_slot = lock_unpoison(&c_session.handle);
            if l_slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, c_handle)) {
                l_slot.take();
            }
        }
        self.terminal_changed.notify_one();

        let (Ok(Some((z_auth, z_fp, z_streak))), Some(z_cancel_rx)) = (z_reconnect_plan, z_cancel_rx) else {
            // 熔断或不可自动重连退出 (非安全终止): 清空凭据/代理并将旧专连移交礼貌退役, 不误杀健康在途大文件.
            if !z_security_stop {
                retire_session_transfers(c_session);
            }
            return;
        };
        let z_want_shell = c_session.had_shell.load(Ordering::Acquire);
        let z_backend = self.clone();
        let z_session = c_session.clone();
        tokio::spawn(async move {
            z_backend
                .auto_reconnect_loop(z_session, z_auth, z_fp, z_proxy, z_want_shell, z_drop_status, z_streak, z_cancel_rx)
                .await;
        });
    }

    fn auto_reconnect_loop(
        self: Arc<Self>,
        c_session: Arc<LiveSession>,
        c_auth: TransferAuth,
        c_fingerprint: String,
        c_proxy: Option<Arc<ProxyRoute>>,
        c_want_shell: bool,
        c_initial_status: String,
        c_streak: u32,
        mut c_cancel_rx: oneshot::Receiver<()>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
        let mut z_last_err = c_initial_status
            .strip_prefix("error: 连接已断开: ")
            .or_else(|| c_initial_status.strip_prefix("error: "))
            .unwrap_or("网络中断")
            .to_owned();
        let z_clear_state = |c_sess: &LiveSession| {
            let mut l_rs = lock_unpoison(&c_sess.reconnect_state);
            l_rs.active = false;
            l_rs.next_retry_at_ms = None;
            c_sess.bump_state();
        };

        for l_attempt in (c_streak + 1)..=AUTO_RECONNECT_MAX_ATTEMPTS {
            let l_jitter = getrandom::u32().map(|v| f64::from(v) / f64::from(u32::MAX)).unwrap_or(0.5);
            let l_delay_ms = auto_reconnect_delay_ms(l_attempt, l_jitter);
            {
                let mut l_rs = lock_unpoison(&c_session.reconnect_state);
                l_rs.active = true;
                l_rs.attempt = l_attempt;
                l_rs.max_attempts = AUTO_RECONNECT_MAX_ATTEMPTS;
                l_rs.next_retry_at_ms = Some(epoch_ms().saturating_add(l_delay_ms));
                l_rs.last_error = Some(z_last_err.clone());
            }
            set_status(&c_session, "reconnecting".into());

            let l_cancelled = tokio::select! {
                biased;
                _ = &mut c_cancel_rx => true,
                _ = tokio::time::sleep(Duration::from_millis(l_delay_ms)) => false,
            };
            if l_cancelled || c_session.main_link.user_closed.load(Ordering::Acquire) {
                z_clear_state(&c_session);
                return;
            }
            let l_still_current = {
                let l_state = lock_unpoison(&self.state);
                l_state.tabs.iter().any(|c| c.id == c_session.id)
                    && l_state.sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, &c_session))
            };
            if !l_still_current {
                z_clear_state(&c_session);
                retire_session_transfers(&c_session);
                return;
            }
            if c_session.actor == Actor::Mcp && !self.mcp_permitted(&c_session.connection) {
                // MCP 撤权安全终止: 立即强关旧专连并清除明文凭据与代理配置.
                close_session(&c_session, "error: 此连接已撤销 MCP 授权", false, false);
                self.terminal_changed.notify_one();
                return;
            }
            lock_unpoison(&c_session.reconnect_state).next_retry_at_ms = None;
            c_session.bump_state();

            let l_link = Arc::new(SshLinkState::default());
            let l_write_stats = Arc::new(TransferWriteStats::new());
            let l_socket = SocketGuard::new(l_link.clone());
            let l_mismatch = Arc::new(AtomicBool::new(false));
            let l_handler = SshHandler {
                session: Arc::downgrade(&c_session),
                store: self.store.clone(),
                link: l_link.clone(),
                target: connection_target(&c_session.connection),
                confirmed_fingerprint: Some(c_fingerprint.clone()),
                host_key_mismatch: Some(l_mismatch.clone()),
            };
            let l_connected = tokio::select! {
                biased;
                _ = &mut c_cancel_rx => {
                    z_clear_state(&c_session);
                    return;
                }
                l_res = ssh_connect(&c_session.connection, c_proxy.as_deref(), l_handler, &l_socket.socket, l_write_stats.clone(), None) => l_res,
            };
            if l_mismatch.load(Ordering::Acquire) {
                // 主机指纹变更安全终止: 立即强关旧专连并清除凭据与代理, 禁止继续在旧专连上传输.
                close_session(&c_session, "error: 主机指纹已变化, 已停止自动重连, 请手动核对后重连", false, false);
                self.terminal_changed.notify_one();
                return;
            }
            let mut l_handle = match l_connected {
                Ok(l_h) => l_h,
                Err(err) => {
                    z_last_err = safe_error(&format!("{err:#}"));
                    continue;
                }
            };

            let l_auth_fut = async {
                match &c_auth {
                    TransferAuth::Password(l_pw) => {
                        authenticate_password(&mut l_handle, &c_session.connection.username, l_pw.as_str(), 30).await
                    }
                    TransferAuth::Key(l_key) => {
                        authenticate_key(&mut l_handle, &c_session.connection.username, l_key.clone(), 10, 30).await
                    }
                }
            };
            let l_authed = tokio::select! {
                biased;
                _ = &mut c_cancel_rx => {
                    z_clear_state(&c_session);
                    return;
                }
                l_res = l_auth_fut => l_res,
            };
            match l_authed {
                Ok(true) => {}
                Ok(false) => {
                    // 认证失败安全终止: 立即强关旧专连并清除失效凭据与代理配置.
                    close_session(&c_session, "authentication_failed", false, false);
                    self.terminal_changed.notify_one();
                    return;
                }
                Err(err) => {
                    z_last_err = safe_error(&format!("{err:#}"));
                    continue;
                }
            }

            // 认证成功: 在状态锁内验证标签与旧会话归属后, 将旧终端历史平滑移交给新会话并原子切换.
            let (z_tx, z_rx) = mpsc::channel::<TerminalInput>(32);
            let (z_resize_tx, z_resize_rx) = tokio::sync::watch::channel((0u16, 0u16));
            let z_new_handle = Arc::new(l_handle);
            let mut z_mcp_revoked = false;
            let z_installed = {
                let mut l_state = lock_unpoison(&self.state);
                let l_mcp_ok = c_session.actor != Actor::Mcp || self.mcp_permitted(&c_session.connection);
                if !l_mcp_ok {
                    z_mcp_revoked = true;
                }
                let l_valid = l_state.tabs.iter().any(|c| c.id == c_session.id)
                    && l_state.sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, &c_session))
                    && !l_state.reconnecting_tabs.contains(&c_session.id)
                    && !c_session.main_link.user_closed.load(Ordering::Acquire)
                    && l_mcp_ok;
                if !l_valid {
                    l_link.mark_user_closed();
                    None
                } else {
                    let mut l_term = {
                        let mut l_slot = lock_unpoison(&c_session.terminal);
                        let l_prev = std::mem::replace(&mut *l_slot, Terminal::empty());
                        c_session.sync_terminal_meta(&l_slot, true);
                        l_prev
                    };
                    if c_want_shell {
                        l_term.prepare_for_reconnect("已自动重连");
                    }
                    let l_bytes = c_session.history_bytes.load(Ordering::Relaxed);
                    l_link.mark_authenticated();
                    let l_new_session = LiveSession::new(LiveSessionInit {
                        id: c_session.id.clone(),
                        link: self.next_session_link(),
                        history_bytes: l_bytes,
                        part_registry: self.part_registry.clone(),
                        transfer_auth: Some(c_auth.clone()),
                        proxy: c_proxy.clone(),
                        host_fingerprint: Some(c_fingerprint.clone()),
                        main_link: l_link,
                        main_write_stats: l_write_stats,
                        connection: c_session.connection.clone(),
                        actor: c_session.actor,
                        handle: Some(z_new_handle.clone()),
                        socket: l_socket.take(),
                        terminal_tx: z_tx,
                        terminal_gen: epoch_ms().max(c_session.terminal_gen.load(Ordering::Acquire) + 1),
                        resize_tx: z_resize_tx,
                        terminal: l_term,
                        state_rev: self.state_rev.clone(),
                        sessions_rev: self.sessions_rev.clone(),
                        active_monitor_rev: self.active_monitor_rev.clone(),
                        connect_cancel: None,
                        had_shell: c_want_shell,
                        auto_reconnect_streak: l_attempt,
                    });
                    l_state.sessions.insert(c_session.id.clone(), l_new_session.clone());
                    Some(l_new_session)
                }
            };
            z_clear_state(&c_session);
            let Some(z_new_session) = z_installed else {
                if z_mcp_revoked {
                    close_session(&c_session, "error: 此连接已撤销 MCP 授权", false, false);
                    self.terminal_changed.notify_one();
                } else {
                    retire_session_transfers(&c_session);
                }
                return;
            };
            self.bump_sessions();
            // 先为新会话激活新连接池, 再礼貌退役旧会话专连池, 让健康在途大文件传完后再优雅断开.
            self.activate_transfer_pool(&z_new_session, &z_new_handle);
            retire_session_transfers(&c_session);
            watch_connection(&self, &z_new_session, &z_new_handle);
            if c_want_shell {
                let z_stop = {
                    let _l_tx = lock_unpoison(&z_new_session.terminal_tx);
                    z_new_session.shell.store(true, Ordering::Release);
                    install_shell_stop(&z_new_session)
                };
                let z_backend = self.clone();
                tokio::spawn(async move {
                    z_backend.run_shell(&z_new_session, &z_new_handle, z_rx, z_resize_rx, z_stop).await;
                });
            } else {
                shell_closed(&z_new_session, "");
                set_status(&z_new_session, "connected".into());
            }
            self.sync_monitors();
            self.terminal_changed.notify_one();
            return;
        }

        // 所有自动重连尝试耗尽: 退出重连态并清空旧会话凭据/代理, 旧专连走礼貌退役不误杀健康在途大文件.
        z_clear_state(&c_session);
        retire_session_transfers(&c_session);
        if !c_session.main_link.user_closed.load(Ordering::Acquire) {
            set_status(
                &c_session,
                format!(
                    "error: 连接已断开: 自动重连 {} 次失败 ({})",
                    AUTO_RECONNECT_MAX_ATTEMPTS,
                    safe_error(&z_last_err)
                ),
            );
            self.terminal_changed.notify_one();
        }
        })
    }

    async fn ask_secret(&self, c_session: &LiveSession, c_prompt: String) -> Result<Zeroizing<String>> {
        let mut z_answers = self.request_auth_answers(c_session, vec![AuthPrompt { prompt: c_prompt, echo: false }]).await?;
        ensure!(z_answers.len() == 1, "登录认证已取消");
        Ok(Zeroizing::new(z_answers.remove(0)))
    }

    // 认证成功后的密码或口令写入连接文件, 下次连接不再询问. 保存失败不影响本次已成功的登录, 只记录日志.
    fn remember_secret(&self, c_session: &LiveSession, c_secret: &str) {
        if let Err(err) = self.store.get(&c_session.connection.id).and_then(|c| self.store.save(c, Some(c_secret))) {
            eprintln!("保存连接密码失败: {err:#}");
        }
    }

    async fn keyboard_auth(
        &self,
        c_session: &Arc<LiveSession>,
        c_handle: &mut client::Handle<SshHandler>,
    ) -> Result<bool> {
        use client::KeyboardInteractiveAuthResponse as Kbd;
        let mut z_result = tokio::time::timeout(
            Duration::from_secs(30),
            c_handle.authenticate_keyboard_interactive_start(
                c_session.connection.username.clone(),
                None::<String>,
            ),
        )
        .await
        .context("keyboard-interactive认证启动超时")??;
        for _ in 0..8 {
            match z_result {
                Kbd::Success => return Ok(true),
                Kbd::Failure { .. } => return Ok(false),
                Kbd::InfoRequest { prompts, .. } => {
                    if prompts.len() > 32 {
                        return Ok(false);
                    }
                    let z_prompts: Vec<AuthPrompt> = prompts
                        .iter()
                        .map(|p| AuthPrompt {
                            prompt: p.prompt.clone(),
                            echo: p.echo,
                        })
                        .collect();
                    let z_answers = self.request_auth_answers(c_session, z_prompts).await?;
                    z_result = tokio::time::timeout(
                        Duration::from_secs(60),
                        c_handle.authenticate_keyboard_interactive_respond(z_answers),
                    )
                    .await
                    .context("SSH 交互认证响应超时")??;
                }
            }
        }
        Ok(false)
    }

    async fn request_auth_answers(&self, c_session: &LiveSession, c_prompts: Vec<AuthPrompt>) -> Result<Vec<String>> {
        if c_prompts.is_empty() { return Ok(Vec::new()); }
        let (tx, rx) = oneshot::channel();
        *lock_unpoison(&c_session.auth_answers) = Some((uuid::Uuid::new_v4().to_string(), c_prompts, tx));
        set_status(c_session, "auth_required".into());
        let z_result = tokio::time::timeout(Duration::from_secs(120), rx).await;
        if let Ok(mut z_answers) = c_session.auth_answers.lock() { z_answers.take(); }
        let z_answers = z_result.context("等待认证输入超时")?.context("登录认证已取消")?;
        if c_session.actor == Actor::Mcp && !self.mcp_permitted(&c_session.connection) {
            bail!("此连接已撤销 MCP 授权");
        }
        set_status(c_session, "authenticating".into());
        Ok(z_answers)
    }

    fn focus_session(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_id = required_string(&c_args, "session_id")?.to_owned();
        let mut z_state = lock_unpoison(&self.state);
        ensure!(z_state.tabs.iter().any(|c| c.id == z_id), "标签已关闭");
        z_state.active_session_id = Some(z_id.clone());
        drop(z_state);
        self.bump_sessions();
        self.sync_monitors();
        Ok(json!({"focused": true,"session_id":z_id}))
    }

    fn trust_host(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_decision = required_string(&c_args, "decision")?;
        let mut z_trust = lock_unpoison(&z_session.trust);
        let Some(prompt) = z_trust.take() else {
            bail!("当前没有待确认的主机指纹");
        };
        // 核对界面展示的指纹: 弹窗期间同一标签已重连时, 旧弹窗的确认不能用于新连接, 更不能永久信任未经核对的指纹.
        if string_arg(&c_args, "fingerprint") != prompt.fingerprint {
            *z_trust = Some(prompt);
            bail!("主机指纹已变化, 请重新核对");
        }
        let z_accept = match z_decision {
            "once" => true,
            "permanent" => {
                self.store.trust_host(
                    &z_session.connection.host,
                    z_session.connection.port,
                    &prompt.fingerprint,
                )?;
                true
            }
            "reject" => false,
            _ => {
                *z_trust = Some(prompt);
                bail!("decision 只支持 once/permanent/reject");
            }
        };
        drop(z_trust);
        z_session.bump_state();
        let _ = prompt.answer.send(z_accept);
        Ok(json!({"accepted": z_accept}))
    }

    fn answer_auth(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_answers: Vec<String> =
            serde_json::from_value(c_args.get("answers").cloned().context("缺少 answers")?)?;
        ensure!(
            z_answers.len() <= 32 && z_answers.iter().all(|s| s.len() <= 4096),
            "认证答案超出限制"
        );
        // 按请求标识核对并取走回答通道 (同一把锁内完成): 弹窗期间提示已换成下一轮或别的连接时, 迟到的回答不会交给新的提示.
        let z_tx = {
            let mut l_slot = lock_unpoison(&z_session.auth_answers);
            let l_id = c_args.get("auth_id").and_then(Value::as_str);
            l_slot.take_if(|c| Some(c.0.as_str()) == l_id).context("认证提示已失效, 请重新输入")?.2
        };
        z_session.bump_state();
        let _ = z_tx.send(z_answers);
        Ok(json!({"submitted": true}))
    }

    fn read_terminal(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        if c_args.get("events_only").and_then(Value::as_bool) == Some(true) {
            require_user(c_actor)?;
        }
        let mut z_term = lock_unpoison(&z_session.terminal);
        Ok(Self::read_terminal_locked(&z_session, &mut z_term, &c_args, c_actor))
    }

    // 非阻塞读取指定会话的终端元数据原子快照 (仅 state.try_lock(), 不抢 terminal 锁);
    // 锁竞争或会话不存在返回 None, 由前端走常规轮询路径.
    pub fn terminal_poll_meta(&self, c_session_id: &str) -> Option<TerminalPollMeta> {
        let z_state = self.state.try_lock().ok()?;
        let z_session = z_state.sessions.get(c_session_id)?;
        Some(TerminalPollMeta {
            link: z_session.link,
            meta_seq: z_session.terminal_meta_seq.load(Ordering::Acquire),
            sync_active: z_session.terminal_sync_active.load(Ordering::Acquire),
            clipboard_pending: z_session.terminal_clipboard_pending.load(Ordering::Acquire),
        })
    }

    // 强类型终端帧快照读取: 供同进程桌面界面直接调用, 跳过 JSON 序列化与反序列化开销.
    pub fn read_terminal_view(
        &self,
        c_session_id: &str,
        c_scroll_offset: usize,
        c_after_seq: Option<u64>,
        c_events_only: bool,
        c_include_text: bool,
    ) -> Result<TerminalView> {
        let z_session = self.session(c_session_id, Actor::User)?;
        let mut z_term = lock_unpoison(&z_session.terminal);
        Ok(Self::read_terminal_view_locked(
            &z_session,
            &mut z_term,
            c_scroll_offset,
            c_after_seq,
            c_events_only,
            c_include_text,
        ))
    }

    // 面板缩放等场景下的强类型非阻塞快路径: 无锁竞争时同步完成 resize + read.
    pub fn try_resize_and_read_terminal_view(
        &self,
        c_session_id: &str,
        c_resize: Option<(u16, u16)>,
        c_scroll_offset: usize,
        c_after_seq: Option<u64>,
        c_events_only: bool,
        c_include_text: bool,
    ) -> Option<Result<TerminalView>> {
        let z_session = {
            let l_state = self.state.try_lock().ok()?;
            l_state.sessions.get(c_session_id).cloned()
        };
        let Some(z_session) = z_session else {
            return Some(Err(anyhow::anyhow!("会话不存在")));
        };
        let mut z_term = z_session.terminal.try_lock().ok()?;
        if let Some((l_rows, l_cols)) = c_resize {
            let l_resize_tx = z_session.resize_tx.try_lock().ok()?;
            let l_rows = l_rows.clamp(1, MAX_TERMINAL_LINES);
            let l_cols = l_cols.clamp(1, MAX_TERMINAL_COLS);
            z_term.resize(l_rows, l_cols);
            z_session.history_bytes.fetch_max(z_term.scrollback * usize::from(l_cols) * 32, Ordering::Relaxed);
            z_session.sync_terminal_meta(&z_term, true);
            if let Some(l_tx) = l_resize_tx.as_ref() {
                l_tx.send_replace((l_rows, l_cols));
            }
        }
        Some(Ok(Self::read_terminal_view_locked(
            &z_session,
            &mut z_term,
            c_scroll_offset,
            c_after_seq,
            c_events_only,
            c_include_text,
        )))
    }

    // 直接读取 vt100::Screen 真实单元格计算拖选或双击选词结果, 根治宽字符、Emoji、折行与行尾空白错位.
    // c_frame_history_base: 前端当前冻结画面对应的 TerminalView.history_base;
    // 传入 Some 时按实时 history_base 差值自动补偿后台新输出引起的滚动偏移, 解决拖选或翻看历史期间的“选 A 复制 B”.
    // c_try_lock: 拖选过程传 true, 遇锁竞争立即返回 Ok(None) 由前端保留旧选区不闪烁清空; 双击/全选/复制整屏传 false.
    pub fn select_terminal_cells(
        &self,
        c_session_id: &str,
        c_scroll_offset: usize,
        c_frame_history_base: Option<u64>,
        c_start: (i32, i32),
        c_end: (i32, i32),
        c_word: bool,
        c_max_bytes: usize,
        c_try_lock: bool,
    ) -> Result<Option<TerminalSelection>> {
        let z_session = if c_try_lock {
            let Ok(l_state) = self.state.try_lock() else {
                return Ok(None);
            };
            l_state.sessions.get(c_session_id).cloned().context("会话不存在")?
        } else {
            self.session(c_session_id, Actor::User)?
        };
        let mut z_term = if c_try_lock {
            let Ok(l_term) = z_session.terminal.try_lock() else {
                return Ok(None);
            };
            l_term
        } else {
            lock_unpoison(&z_session.terminal)
        };
        let z_effective_offset = z_term.effective_scroll_offset(c_scroll_offset, c_frame_history_base);
        let z_screen = z_term.parser.screen_mut();
        let z_previous = z_screen.scrollback();
        z_screen.set_scrollback(z_effective_offset);
        let z_selection = select_screen_cells(z_screen, c_start, c_end, c_word, c_max_bytes);
        z_screen.set_scrollback(z_previous);
        Ok(Some(z_selection))
    }

    fn read_terminal_view_locked(
        c_session: &LiveSession,
        c_term: &mut Terminal,
        c_scroll_offset: usize,
        c_after_seq: Option<u64>,
        c_events_only: bool,
        c_include_text: bool,
    ) -> TerminalView {
        let z_offset = c_scroll_offset.min(MAX_SCROLLBACK);
        let z_clipboard = c_term.sync_timeout_and_clipboard(c_session, true);
        if c_events_only || (z_offset == 0 && c_after_seq == Some(c_term.seq)) {
            return c_term.unchanged_view(z_offset, z_clipboard);
        }
        let z_seq = c_term.seq;
        let z_cwd = c_term.cwd.clone();
        let z_modified_keys = c_term.key_mode();
        let z_cursor_shape = c_term.cursor_shape;
        let z_history_lines = c_term.history_lines();
        let z_history_base = c_term.history_base();
        let z_evicted_rows = c_term.evicted_rows();
        let z_screen = c_term.parser.screen_mut();
        let z_previous_offset = z_screen.scrollback();
        z_screen.set_scrollback(z_offset.min(z_history_lines));
        let z_actual_offset = z_screen.scrollback();
        let (z_rows, z_cols) = screen_size(z_screen);
        let z_rows_clamped = z_rows.min(MAX_TERMINAL_LINES);
        let (z_cursor_row, z_cursor_col) = z_screen.cursor_position();
        let z_alternate = z_screen.alternate_screen();
        let z_bracketed_paste = z_screen.bracketed_paste();
        let z_application_cursor = z_screen.application_cursor();
        let z_hide_cursor = z_screen.hide_cursor();
        let z_mouse = mouse_mode(z_screen);
        let z_mouse_tracking = mouse_tracking(z_screen);
        let z_text = if c_include_text {
            z_screen.rows(0, z_cols).take(usize::from(z_rows_clamped)).collect::<Vec<_>>().join("\n")
        } else {
            String::new()
        };
        let z_runs = collect_viewport_runs(z_screen, z_rows_clamped, z_history_lines, z_actual_offset, z_alternate, z_evicted_rows);
        let z_has_content = !z_runs.is_empty();
        z_screen.set_scrollback(z_previous_offset);
        TerminalView {
            unchanged: false,
            seq: z_seq,
            rows: z_rows,
            cols: z_cols,
            cursor_row: z_cursor_row,
            cursor_col: z_cursor_col,
            alternate_screen: z_alternate,
            bracketed_paste: z_bracketed_paste,
            application_cursor: z_application_cursor,
            hide_cursor: z_hide_cursor,
            modified_keys: z_modified_keys,
            cursor_shape: z_cursor_shape,
            mouse: z_mouse,
            mouse_tracking: z_mouse_tracking,
            history_lines: z_history_lines,
            history_base: z_history_base,
            evicted_rows: if z_alternate { 0 } else { z_evicted_rows },
            scroll_offset: z_actual_offset,
            has_content: z_has_content,
            text_included: c_include_text,
            text: z_text,
            runs: z_runs,
            clipboard: z_clipboard,
            cwd: z_cwd,
        }
    }

    fn read_terminal_locked(c_session: &LiveSession, c_term: &mut Terminal, c_args: &Value, c_actor: Actor) -> Value {
        let z_max = bounded_u16(c_args, "max_lines", 200, 1, MAX_SCROLLBACK as u16) as usize;
        let z_offset = c_args
            .get("scroll_offset")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(MAX_SCROLLBACK as u64) as usize;
        let z_after_seq = c_args.get("after_seq").and_then(Value::as_u64);
        // 程序开启同步输出后漏发结束标记且不再输出时, 不会再有 bump 触发刷新; 超过 150ms 视为同步结束, 照常显示.
        let z_clipboard = c_term.sync_timeout_and_clipboard(c_session, c_actor == Actor::User);
        if c_args.get("events_only").and_then(Value::as_bool) == Some(true) {
            return c_term.unchanged(z_clipboard);
        }
        if z_offset == 0 && z_after_seq == Some(c_term.seq) {
            return c_term.unchanged(z_clipboard);
        }
        let z_seq = c_term.seq;
        let z_history_lines = c_term.history_lines();
        let z_history_base = c_term.history_base();
        // 只读取当前一页, 避免每次按键回显都复制整份历史缓存.
        let z_screen = c_term.parser.screen_mut();
        let z_previous_offset = z_screen.scrollback();
        z_screen.set_scrollback(z_offset.min(z_history_lines));
        let z_actual_offset = z_screen.scrollback();
        let (row, col) = z_screen.cursor_position();
        let z_alternate = z_screen.alternate_screen();
        let mut z_result = json!({"seq":z_seq,"cols":z_screen.size().1,"rows":z_screen.size().0,"cursor_row":row,"cursor_col":col,"alternate_screen":z_alternate,"bracketed_paste":z_screen.bracketed_paste(),"application_cursor":z_screen.application_cursor(),"hide_cursor":z_screen.hide_cursor(),"scrollback_lines":z_history_lines,"history_base":z_history_base,"scroll_offset":z_actual_offset});
        if c_actor != Actor::User {
            z_result["text"] = json!(tail_lines(&z_screen.contents(), z_max));
        }
        if c_actor == Actor::Mcp && z_actual_offset == 0 {
            // 光标所在行与用户未提交输入的标记: MCP 据此判断提示符后是否有用户输入了一半的命令 (翻看历史时不给).
            z_result["cursor_line"] = json!(z_screen.rows(0, screen_size(z_screen).1).nth(usize::from(row)).unwrap_or_default().trim_end());
            z_result["user_input_pending"] = json!(lock_unpoison(&c_session.input_line).0 > 0);
        }
        if c_actor == Actor::User {
            z_result["mouse"] = json!(mouse_mode(z_screen));
            z_result["mouse_tracking"] = json!(mouse_tracking(z_screen));
            // 界面按 VT 网格逐行显示 (长行在终端宽度处折行, 与普通终端一致);
            // 文字按行给出供选择复制, 折行处记入 wrapped, 复制时不插入换行.
            let (z_rows, z_cols) = screen_size(z_screen);
            let z_rows = z_rows.min(MAX_TERMINAL_LINES);
            z_result["text"] = json!(z_screen.rows(0, z_cols).take(usize::from(z_rows)).collect::<Vec<_>>().join("\n"));
            z_result["wrapped"] = json!((0..z_rows).filter(|r| !z_alternate && z_screen.row_wrapped(*r)).collect::<Vec<_>>());
            // 片段行号从历史顶端算起: 滚动或新输出时同一行编号不变, 翻看历史时上下预加载页按全局行号去重.
            let z_typed = collect_viewport_runs(z_screen, z_rows, z_history_lines, z_actual_offset, z_alternate, 0);
            z_result["runs"] = json!(runs_to_json(z_typed));
        }
        z_screen.set_scrollback(z_previous_offset);
        z_result["modified_keys"] = json!(c_term.key_mode());
        z_result["cursor_shape"] = json!(c_term.cursor_shape);
        if let Some(z_text) = z_clipboard { z_result["clipboard"] = json!(z_text); }
        if let Some(z_cwd) = &c_term.cwd { z_result["cwd"] = json!(z_cwd); }
        z_result
    }

    fn resize_terminal(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let rows = bounded_u16(&c_args, "rows", 30, 1, MAX_TERMINAL_LINES);
        let cols = bounded_u16(&c_args, "cols", 100, 1, MAX_TERMINAL_COLS);
        {
            let mut t = lock_unpoison(&z_session.terminal);
            t.resize(rows, cols);
            // 比分配时更宽: 历史行数无法在不丢内容的情况下缩减, 把实际占用记回, 之后新开的终端相应少分.
            z_session.history_bytes.fetch_max(t.scrollback * usize::from(cols) * 32, Ordering::Relaxed);
            z_session.sync_terminal_meta(&t, true);
        }
        if let Some(tx) = lock_unpoison(&z_session.resize_tx)
            .as_ref()
        {
            tx.send_replace((rows, cols));
        }
        Ok(json!({"rows":rows,"cols":cols}))
    }

    async fn write_terminal(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_terminal = c_args.get("terminal").and_then(Value::as_u64);
        let z_password = c_args.get("_password").and_then(Value::as_bool) == Some(true);
        // 桌面界面发送传统 X10/X11 鼠标坐标 (第 96-223 列含 0x80..=0xFF 原始字节) 时走 raw_bytes, 绕过 UTF-8 编码并跳过 line_pending.
        if c_actor == Actor::User
            && let Some(l_raw_val) = c_args.get("raw_bytes")
        {
            let l_arr = l_raw_val.as_array().context("raw_bytes 必须是数组")?;
            ensure!(!l_arr.is_empty() && l_arr.len() <= MAX_INPUT, "终端输入单次不能超过 16 KiB");
            let mut l_bytes = Vec::with_capacity(l_arr.len());
            for l_item in l_arr {
                let l_b = l_item
                    .as_u64()
                    .and_then(|c| u8::try_from(c).ok())
                    .context("raw_bytes 元素必须为 0-255")?;
                l_bytes.push(l_b);
            }
            return self
                .write_terminal_bytes(&z_session, z_terminal, Zeroizing::new(l_bytes), false, None, c_actor)
                .await;
        }
        let z_raw_data = c_args
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let z_cursor_prefix = if c_actor == Actor::Mcp {
            c_args
                .get("_cursor_key")
                .and_then(Value::as_str)
                .map(|c| {
                    let l_app = z_session.terminal_application_cursor.load(Ordering::Acquire);
                    mcp_cursor_sequence(c, l_app)
                })
                .transpose()?
        } else {
            None
        };
        let z_owned: String;
        let z_text: &str = match z_cursor_prefix {
            Some(l_prefix) => {
                z_owned = format!("{l_prefix}{z_raw_data}");
                &z_owned
            }
            None => required_string(&c_args, "data")?,
        };
        ensure!(z_text.len() <= MAX_INPUT, "终端输入单次不能超过 16 KiB");
        self.write_terminal_bytes(
            &z_session,
            z_terminal,
            Zeroizing::new(z_text.as_bytes().to_vec()),
            z_password,
            Some(z_text),
            c_actor,
        )
        .await
    }

    async fn write_terminal_bytes(
        &self,
        c_session: &LiveSession,
        c_terminal: Option<u64>,
        c_bytes: Zeroizing<Vec<u8>>,
        c_password: bool,
        c_line_text: Option<&str>,
        c_actor: Actor,
    ) -> Result<Value> {
        ensure!(
            lock_unpoison(&c_session.status).as_str() == "connected",
            "SSH会话尚未连接"
        );
        let z_len = c_bytes.len();
        ensure!(z_len <= MAX_INPUT, "终端输入单次不能超过 16 KiB");
        let z_lease_id = {
            let mut z_user_input = lock_unpoison(&c_session.last_user_input);
            let mut z_lease_id = None;
            if c_actor == Actor::Mcp {
                ensure!(
                    z_user_input.is_none_or(|c_time| c_time.elapsed() >= Duration::from_millis(800)),
                    "用户正在输入, 请稍后再操作此终端"
                );
                let mut z_lease = lock_unpoison(&c_session.lease);
                let z_had_valid = z_lease.as_ref().is_some_and(|l| l.until > Instant::now());
                // 授权检查在 session() 完成. 连续 AI 输入复用内部标识, 人工输入撤销排队数据.
                if !z_had_valid {
                    *z_lease = Some(Lease {
                        id: uuid::Uuid::new_v4().to_string(),
                        until: Instant::now(),
                    });
                }
                if let Some(z_current) = z_lease.as_mut() {
                    z_current.until = Instant::now() + Duration::from_secs(20);
                }
                self.lease_expire_mono
                    .store(mono_ms().saturating_add(20_500), Ordering::Release);
                if !z_had_valid {
                    c_session.bump_state();
                }
                z_lease_id = z_lease.as_ref().map(|l| l.id.clone());
            } else {
                *z_user_input = Some(Instant::now());
                let z_cleared = lock_unpoison(&c_session.lease).take().is_some();
                if z_cleared {
                    c_session.bump_state();
                }
            }
            z_lease_id
        };
        let z_tx = {
            let l_tx = lock_unpoison(&c_session.terminal_tx);
            // 界面带上发起输入时的终端代次; 期间终端已重开 (含 MCP 重开) 就不写入新终端.
            if let Some(l_gen) = c_terminal {
                ensure!(
                    l_gen == c_session.terminal_gen.load(Ordering::Acquire),
                    "终端已重新打开, 之前的输入已取消"
                );
            }
            l_tx.clone().context(if c_actor == Actor::Mcp {
                "该会话为仅文件连接, 终端未打开; 可用 run_command 执行命令"
            } else {
                "终端未打开, 可右键标签选择“重新连接终端”"
            })?
        };
        let z_input = TerminalInput {
            data: c_bytes,
            actor: c_actor,
            lease_id: z_lease_id,
            password: c_password,
        };
        if c_actor == Actor::User {
            // 保留有界队列, 等待容量而不丢弃粘贴尾部或结束标记.
            z_tx.send(z_input)
                .await
                .map_err(|_| anyhow::anyhow!("终端输入通道已关闭"))?;
        } else {
            z_tx.try_send(z_input)
                .map_err(|_| anyhow::anyhow!("终端输入队列已满"))?;
        }
        // 输入已进入队列才更新, 被拒绝的请求不改变标记. 备用屏状态改由原子镜像无锁读取, 避免大刷屏下每次按键争抢 Mutex<Terminal>.
        if let Some(l_text) = c_line_text {
            let z_alternate = c_session.terminal_alternate_screen.load(Ordering::Acquire);
            let mut z_line = lock_unpoison(&c_session.input_line);
            if z_alternate {
                *z_line = (0, false, String::new());
            } else {
                line_pending(&mut z_line, l_text, c_actor == Actor::User);
            }
        }
        // 输入已进入该终端的发送队列 (按顺序发出); 发送前授权被撤销或终端关闭时剩余部分不再发送, 结果以 read_terminal 为准.
        Ok(json!({"queued": z_len}))
    }

    // 向终端输入连接设置的管理员密码并回车. 密码只在本程序内取出写入终端, 不出现在 MCP 参数、返回值和操作记录中.
    async fn input_admin_password(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let _z_session_id = required_string(&c_args, "session_id")?;
        let z_session = self.session_args(&c_args, c_actor)?;
        // 若连接配置已删除但当前会话仍在线, 回退使用会话内快照以继续支持沿用内存登录密码.
        let z_conn = self
            .store
            .get(&z_session.connection.id)
            .unwrap_or_else(|_| z_session.connection.clone());
        let mut z_data = match z_conn.admin_password {
            AdminPassword::None => bail!("此连接未设置管理员密码, 可在编辑连接中设置"),
            // 优先用本次登录实际使用的密码 (含连接时临时输入的), 其次是连接中保存的密码.
            AdminPassword::Login => {
                ensure!(z_conn.auth == AuthMethod::Password, "此连接不是密码登录, 管理员密码需单独设置");
                let l_login = match lock_unpoison(&z_session.transfer_auth).as_ref() {
                    Some(TransferAuth::Password(c)) => Some(c.clone()),
                    _ => None,
                };
                match l_login {
                    Some(l_password) => l_password,
                    None => self.store.secret(&z_conn.id)?.context("此连接没有保存登录密码")?,
                }
            }
            AdminPassword::Custom => self.store.admin_secret(&z_conn.id)?.context("管理员密码未保存, 请重新设置")?,
        };
        // 记下检查时的终端代次随输入核对: 期间终端重开或标签重连时不把密码交给新的 Shell.
        let z_terminal = z_session.terminal_gen.load(Ordering::Acquire);
        // 界面与 MCP 都只在密码提示处输入: 回显已关闭, 密码不会显示或进入 Shell 历史; 误按快捷键时不把密码送进命令行.
        let z_line = {
            let l_term = lock_unpoison(&z_session.terminal);
            let l_screen = l_term.parser.screen();
            let l_row = usize::from(l_screen.cursor_position().0);
            l_screen.rows(0, screen_size(l_screen).1).nth(l_row).unwrap_or_default()
        };
        ensure!(password_prompt(&z_line), "终端当前不是密码提示, 未输入");
        if c_actor == Actor::Mcp {
            // 短时间内再次需要输入多半是密码错误, 交还用户处理, 避免触发锁定.
            let z_last = *lock_unpoison(&z_session.admin_input);
            ensure!(z_last.is_none_or(|c| c.elapsed() >= Duration::from_secs(15)), "距上次代填不足 15 秒, 可能密码错误, 请用户自行输入");
        }
        z_data.push('\r');
        // 原地转入 Zeroizing<Vec<u8>> 并贯通至发送 future (无 serde_json::Value 或裸 Vec 中间明文副本), 发送完或中途取消均自动清零.
        let z_bytes = Zeroizing::new(std::mem::take(&mut *z_data).into_bytes());
        self.write_terminal_bytes(&z_session, Some(z_terminal), z_bytes, true, Some("\r"), c_actor)
            .await?;
        if c_actor == Actor::Mcp {
            *lock_unpoison(&z_session.admin_input) = Some(Instant::now());
        }
        // 只代表已排队: 真正发送前密码提示若已消失则不发送, 是否生效以 read_terminal 为准.
        Ok(json!({"queued":true}))
    }

    async fn disconnect(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_id = required_string(&c_args, "session_id")?.to_owned();
        // keep_tab: 只断开连接, 标签保留以便稍后重连.
        let z_close_tab = c_args.get("keep_tab").and_then(Value::as_bool) != Some(true);
        self.disconnect_session(&z_id, c_actor, z_close_tab, false, false).await?;
        Ok(json!({"disconnected":true}))
    }

    async fn disconnect_session(
        &self,
        c_id: &str,
        c_actor: Actor,
        c_close_tab: bool,
        c_keep_transfers: bool,
        c_only_offline: bool,
    ) -> Result<DisconnectOutcome> {
        let (z_session, z_connection_id) = {
            let z_state = lock_unpoison(&self.state);
            let z_tab = z_state.tabs.iter().find(|c| c.id == c_id).context("标签已关闭")?;
            (z_state.sessions.get(c_id).cloned(), z_tab.connection_id.clone())
        };
        // c_only_offline: 只处理已断开、失败或自动重连中的会话, 在线时不动它并返回 Skipped. 检查、授权和之后的摘除都针对取到的同一个对象.
        if c_only_offline && z_session.as_ref().is_some_and(|c| {
            let l_status = lock_unpoison(&c.status);
            !matches!(l_status.as_str(), "disconnected" | "authentication_failed" | "reconnecting") && !l_status.starts_with("error:")
        }) {
            return Ok(DisconnectOutcome::Skipped);
        }
        if let Some(z_session) = &z_session {
            if c_actor == Actor::Mcp {
                ensure!(self.mcp_permitted(&z_session.connection), "此连接未授权 MCP");
            }
            close_session(z_session, "disconnected", false, c_keep_transfers);
        } else {
            // 已断开只剩标签: MCP 只能处理已授权连接的标签 (重连或关闭).
            if c_actor == Actor::Mcp {
                ensure!(z_connection_id.as_deref().and_then(|c| self.store.get(c).ok()).is_some_and(|c| c.mcp_allowed), "此连接未授权 MCP");
            }
        }
        // 若连接配置已删除且此次保留标签, 断开后清掉该标签的旧连接引用, 回到干净的快速连接空标签.
        let z_config_exists = !c_close_tab
            && z_connection_id
                .as_deref()
                .is_some_and(|c| self.store.get(c).is_ok());
        // 并发重连可能已在同一标签装入新会话: 只断开时不动它和它的任务; 关闭标签时连同新会话一并关闭.
        let (z_newer, z_removed) = {
            let mut z_state = lock_unpoison(&self.state);
            let z_newer = z_state.sessions.get(c_id).filter(|c| !z_session.as_ref().is_some_and(|l| Arc::ptr_eq(l, c))).cloned();
            // MCP 关闭标签时新会话的授权也要核对, 未授权就整体放弃, 不关闭用户的新连接.
            ensure!(
                !(c_close_tab && c_actor == Actor::Mcp && z_newer.as_ref().is_some_and(|c| !self.mcp_permitted(&c.connection))),
                "标签已重新连接, 请重试"
            );
            let z_removed = if z_newer.is_none() || c_close_tab {
                for z_task in z_state.tasks.values() {
                    if let Ok(mut z_task) = z_task.task.lock() {
                        if z_task.session_id == c_id && !(c_keep_transfers && matches!(z_task.kind.as_str(), "upload" | "download")) {
                            if let Some(z_cancel) = z_task.cancel.take() {
                                let _ = z_cancel.send(());
                                z_task.bump();
                            }
                        }
                    }
                }
                z_state.sessions.remove(c_id)
            } else {
                None
            };
            if c_close_tab {
                z_state.tabs.retain(|c| c.id != c_id);
                if z_state.active_session_id.as_deref() == Some(c_id) {
                    z_state.active_session_id = z_state.tabs.last().map(|c| c.id.clone());
                }
            } else if z_newer.is_none() && !z_config_exists
                && let Some(l_tab) = z_state.tabs.iter_mut().find(|c| c.id == c_id)
            {
                l_tab.connection_id = None;
            }
            (z_newer.filter(|_| c_close_tab), z_removed)
        };
        if let Some(z_newer) = &z_newer {
            close_session(z_newer, "disconnected", false, c_keep_transfers);
        }
        self.bump_sessions();
        self.sync_monitors();
        for z_closed in z_session.iter().chain(z_newer.iter()) {
            let z_handle = lock_unpoison(&z_closed.handle).take();
            let z_socket = lock_unpoison(&z_closed.socket).take();
            // disconnect 只代表消息已入队: 通道积压时 russh 暂停出站队列, 消息可能一直发不出去. 留时间正常告别, 之后直接关闭套接字,
            // 旧连接和挂在上面的后台任务都随之结束. 放进独立任务: 调用方被取消 (如 MCP 调用超时) 时强关也照样执行.
            tokio::spawn(async move {
                if let Some(l_handle) = &z_handle {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        l_handle.disconnect(Disconnect::ByApplication, "关闭连接", "zh-CN"),
                    )
                    .await;
                    let _ = tokio::time::timeout(Duration::from_secs(3), async {
                        while !l_handle.is_closed() { tokio::time::sleep(Duration::from_millis(100)).await; }
                    })
                    .await;
                }
                if let Some(l_socket) = z_socket {
                    let _ = l_socket.shutdown(std::net::Shutdown::Both);
                }
            });
        }
        Ok(DisconnectOutcome::Disconnected(z_removed))
    }

    async fn run_command(self: &Arc<Self>, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        // 统一规范 Windows \r\n 为 LF, 避免远端 Linux /bin/sh 执行多行脚本报 $'\r' 错误.
        let z_command = crate::commands::normalize_command_newlines(required_string(&c_args, "command")?);
        ensure!(
            !z_command.trim().is_empty() && z_command.len() <= MAX_INPUT,
            "命令为空或超过 16 KiB"
        );
        let timeout = c_args
            .get("timeout_seconds")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 120);
        let max_output = c_args
            .get("max_output_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(MAX_OUTPUT as u64)
            .min(MAX_COMMAND_OUTPUT as u64) as usize;
        let z_created = self.new_task(
            z_session,
            c_actor,
            "command",
            z_command.clone(),
            TaskSpec::Command {
                command: z_command,
                timeout,
                max_output,
            },
            string_arg(&c_args, "_client"),
        )?;
        // wait_seconds 内完成则直接返回输出, 省去再调 get_task; MCP 工具超时 40 秒, 等待上限 15 秒.
        let z_wait = c_args.get("wait_seconds").and_then(Value::as_u64).unwrap_or(if c_actor == Actor::Mcp { 10 } else { 0 }).min(15);
        let Some(z_task_id) = z_created.get("task_id").and_then(Value::as_str).filter(|_| z_wait > 0) else {
            return Ok(z_created);
        };
        let z_handle = self.task_handle(z_task_id, c_actor)?;
        let z_deadline = tokio::time::Instant::now() + Duration::from_secs(z_wait);
        loop {
            // 先注册并启用 Notify 等待者再加锁核对状态, 杜绝终态通知丢失且消除 100ms 轮询延迟.
            let l_notified = z_handle.done_notify.notified();
            tokio::pin!(l_notified);
            l_notified.as_mut().enable();
            {
                let l_task = lock_unpoison(&z_handle.task);
                if matches!(l_task.status.as_str(), "completed" | "failed" | "cancelled")
                    || tokio::time::Instant::now() >= z_deadline
                {
                    return Ok(serde_json::to_value(TaskView::from(&*l_task))?);
                }
            }
            if tokio::time::timeout_at(z_deadline, l_notified).await.is_err() {
                let l_task = lock_unpoison(&z_handle.task);
                return Ok(serde_json::to_value(TaskView::from(&*l_task))?);
            }
        }
    }

    async fn file_call(self: &Arc<Self>, c_method: &str, c_args: &Value, c_actor: Actor) -> Result<Value> {
        if !matches!(c_method, "list_files" | "check_remote_names") {
            require_user(c_actor)?;
        }
        let z_session = self.session_args(c_args, c_actor)?;
        // 重试属于原请求, 不能取代后来发起的目录补全.
        let z_seq = self.list_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let mut z_retried = false;
        loop {
            let mut l_operation = BrowseOperation::default();
            let l_result = match c_method {
                "list_files" => self.list_files(&z_session, c_args, c_actor, z_seq, &mut l_operation).await,
                "check_remote_names" => self.check_remote_names(&z_session, c_args, &mut l_operation).await,
                "set_permissions" => self.set_permissions(&z_session, c_args, &mut l_operation).await,
                "rename_file" => self.rename_file(&z_session, c_args, &mut l_operation).await,
                "delete_files" => self.delete_files(&z_session, c_args, &mut l_operation).await,
                _ => self.create_remote_entry(&z_session, c_method, c_args, &mut l_operation).await,
            };
            match l_result {
                Err(err) if is_browse_retryable(&err) => {
                    if let Some(l_raw) = l_operation.primary_channel.and_then(|c| c.upgrade()) {
                        drop_browse_sftp(&z_session, &l_raw);
                    }
                    // 读取和写入前的准备可以重试一次. 已开始修改时, 服务器可能已经执行.
                    if z_retried || l_operation.write_started {
                        return Err(err);
                    }
                    ensure!(Arc::ptr_eq(&self.session_args(c_args, c_actor)?, &z_session), "标签已重新连接, 请刷新");
                    z_retried = true;
                }
                l_result => return l_result,
            }
        }
    }

    async fn list_files(self: &Arc<Self>, c_session: &Arc<LiveSession>, c_args: &Value, c_actor: Actor, c_seq: u64, c_operation: &mut BrowseOperation) -> Result<Value> {
        let z_dirs_only = c_args.get("dirs_only").and_then(Value::as_bool) == Some(true);
        let z_names_only = c_args.get("names_only").and_then(Value::as_bool) == Some(true);
        let z_request = c_args
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_owned();
        // 界面带上目录树已展开的节点时, 同时读取路径上尚未展开的上级目录.
        let z_expanded = c_args.get("tree_expanded").and_then(Value::as_array).filter(|_| c_actor == Actor::User)
            .map(|c| c.iter().filter_map(Value::as_str).map(str::to_owned).collect::<std::collections::HashSet<_>>());
        // 同一连接的文件操作排队执行; 前面的操作卡住时不无限等待, 报错后刷新即可重试.
        let z_permit = tokio::time::timeout(Duration::from_secs(30), c_session.file_slot.clone().lock_owned())
            .await
            .map_err(|_| anyhow::anyhow!("等待其他文件操作完成超时"))?;
        let z_handle = c_session.ssh_handle()?;
        let z_browse = self.browse_sftp(c_session, &z_handle).await?;
        if let BrowseClient::CachedPrimary(l_primary) = &z_browse {
            c_operation.primary_channel = Some(Arc::downgrade(l_primary));
        }
        // 请求尽量同时发出: 走代理时耗时取决于串行往返次数, 解析路径与打开目录并行, 各级上级目录也并行, 不随路径深度增加.
        // 放进独立任务: 外层被取消 (如 MCP 调用整体超时) 时仍会读完并关闭句柄, 复用的 SFTP 会话不会积累未关闭的目录句柄.
        // 读完先返回结果, 再关闭句柄; z_browse 保持存活至全部句柄关闭后才释放 (若借用连接池租约则 0-RTT 自动归还).
        let z_task_session = c_session.clone();
        let (z_result_tx, z_result_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _z_permit = z_permit;
            let z_browse = Arc::new(z_browse);
            let raw = z_browse.sftp().clone();
            let (z_resolved, z_opened) = tokio::join!(
                resolve_remote_path(raw.as_ref(), &z_request),
                open_remote_directory(&z_browse, &z_task_session, &z_request),
            );
            let z_resolved = z_browse.check(&z_task_session, z_resolved);
            let z_opened = match z_opened {
                Ok(l_handle) => l_handle,
                Err(err) => {
                    let _ = z_result_tx.send(Err(err));
                    return;
                }
            };
            let mut z_handles = vec![z_opened.clone()];
            let z_result = async {
                let l_path = z_resolved?;
                let l_tasks = missing_tree_ancestors(&l_path, z_expanded.as_ref())
                    .into_iter()
                    .map(|c| tokio::spawn(read_tree_directory(z_browse.clone(), z_task_session.clone(), c)))
                    .collect::<Vec<_>>();
                let l_listed = z_browse.check(&z_task_session, read_remote_entries(raw.as_ref(), &z_opened, z_dirs_only).await);
                // 目标目录读取失败也要等上级任务结束, 它们的句柄同样在这里关闭. 读不了的上级跳过, 不影响文件列表.
                let mut l_ancestors = Vec::new();
                for l_task in l_tasks {
                    let Ok((l_ancestor, l_handle)) = l_task.await else { continue; };
                    l_ancestors.extend(l_ancestor);
                    z_handles.extend(l_handle);
                }
                Ok::<_, anyhow::Error>((l_path, l_listed?, l_ancestors))
            }
            .await;
            let _ = z_result_tx.send(z_result);
            let z_closing = z_handles.into_iter()
                .map(|c| tokio::spawn(close_remote_directory(z_browse.clone(), z_task_session.clone(), c)))
                .collect::<Vec<_>>();
            for l_task in z_closing {
                let _ = l_task.await;
            }
        });
        let (z_path, (mut entries, truncated, owner_ids), z_ancestors) = z_result_rx.await.context("读取目录任务异常")??;
        // 目录树只需子目录名, 上传"保留两者"只需已有文件名: 均不查属主和时间, 也不顶掉当前目录的补全槽位.
        // 读取期间标签已重连 (同一会话 ID 换了新连接): 旧连接的列表不再返回, 免得界面察觉重连前把它当新连接的列表启用文件操作.
        let z_current = || lock_unpoison(&self.state).sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, c_session));
        if z_dirs_only || z_names_only {
            ensure!(z_current(), "标签已重新连接, 请刷新目录");
            sort_remote_entries(&mut entries);
            return Ok(json!({"session_id":c_session.id,"path":z_path,"entries":entries,"truncated":truncated}));
        }
        // 用户名与时间换算各自开通道, 此时已不占名额, 慢时不挡住同一连接的其他目录操作.
        // 缓存命中时立即完成; 需要远端查询则先返回基础列表 (属主显示数字 ID, 时间按 UTC), 查询在后台继续,
        // 界面凭 details_token 取结果后就地更新这两列.
        // 补全任务只带名称、时间、属主三项, 不复制整份列表; 同一会话只保留界面最新目录的补全, 旧的直接取消, 释放内存和通道.
        // MCP 取不了后续补全结果, 在调用内等待并且不占用界面的补全槽位, 不会顶掉界面正在等的补全.
        let z_detail_session = c_session.clone();
        let mut z_detailed = entries
            .iter()
            .map(|c| json!({"name":c["name"],"modified_time":c["modified_time"],"owner":c["owner"]}))
            .collect::<Vec<_>>();
        let mut z_details = tokio::spawn(async move {
            let mut z_timestamps = z_detailed
                .iter()
                .filter_map(|c| c.get("modified_time").and_then(Value::as_u64))
                .collect::<Vec<_>>();
            z_timestamps.sort_unstable();
            z_timestamps.dedup();
            // OPT8: 属主与文件时间远端查询并发执行, 合并 2 次串行 exec 往返为 1 次;
            // 若低 MaxSessions 导致并发抢槽遇 ChannelOpenFailure, 待另一方通道释放后单次串行补查.
            let (l_owner_refused, l_time_refused) = tokio::join!(
                fetch_file_owners(&z_detail_session, &z_handle, &owner_ids, true),
                fetch_file_times(&z_detail_session, &z_handle, &z_timestamps, true),
            );
            if l_owner_refused {
                let _ = fetch_file_owners(&z_detail_session, &z_handle, &owner_ids, false).await;
            }
            if l_time_refused {
                let _ = fetch_file_times(&z_detail_session, &z_handle, &z_timestamps, false).await;
            }
            apply_file_owners(&z_detail_session, &owner_ids, &mut z_detailed);
            let l_times = apply_and_trim_file_times(&z_detail_session, &z_timestamps, &mut z_detailed).await;
            (z_detailed, l_times)
        });
        // 以发起顺序取代旧补全, 先发起但后返回的列表不能取消新目录的补全.
        if c_actor == Actor::User {
            let mut l_slot = lock_unpoison(&c_session.file_details);
            if l_slot.as_ref().is_none_or(|c| c.seq < c_seq) {
                if let Some(l_old) = l_slot.replace(FileDetailsTask { seq: c_seq, abort: z_details.abort_handle(), pending: None }) {
                    l_old.abort.abort();
                }
            }
        }
        let z_ready = if c_actor == Actor::User {
            (&mut z_details).now_or_never()
        } else {
            tokio::time::timeout(Duration::from_secs(5), &mut z_details).await.ok()
        };
        let ((z_server_timezone, z_time_hint), z_details_token) =
            match z_ready {
                Some(Ok((l_detailed, l_times))) => {
                    for (l_entry, l_detail) in entries.iter_mut().zip(l_detailed) {
                        l_entry["owner"] = l_detail["owner"].clone();
                        l_entry["modified_text"] = l_detail.get("modified_text").cloned().unwrap_or(Value::Null);
                    }
                    (l_times, None)
                }
                Some(Err(_)) => ((None, None), None),
                None => {
                    // 只在补全仍是本会话最新的一个时登记 (同时有多个目录请求时, 后发起的已取代并取消了它).
                    let mut l_slot = lock_unpoison(&c_session.file_details);
                    if let Some(l_latest) = l_slot.as_mut().filter(|c| c.seq == c_seq) {
                        l_latest.pending = Some((z_path.clone(), z_details));
                        ((None, None), Some(c_seq))
                    } else {
                        z_details.abort();
                        ((None, None), None)
                    }
                }
            };
        sort_remote_entries(&mut entries);
        // 分页: MCP 结果有大小上限, 默认每次 500 条, 用 offset 继续读取; 界面一次取完整列表.
        let z_total = entries.len();
        let z_offset = c_args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let z_limit = c_args.get("limit").and_then(Value::as_u64).map(|c| c as usize)
            .or((c_actor == Actor::Mcp).then_some(500))
            .unwrap_or(z_total);
        if z_offset > 0 || z_limit < z_total {
            entries = entries.into_iter().skip(z_offset).take(z_limit).collect();
        }
        ensure!(z_current(), "标签已重新连接, 请刷新目录");
        // 浏览目录时后台静默预热独立传输连接, 下载起步即可直接走高速通道 (warm_one 内部天然单飞幂等).
        // Dropbear (多为局域网软路由/低配嵌入式设备) 建连延迟极低且资源受限, 跳过目录预热改为传输时按需建连.
        if c_actor == Actor::User
            && c_session.transfer_hub.can_dial_dedicated()
            && !c_session.main_link.remote_banner.is_dropbear()
            && lock_unpoison(&c_session.sftp_unavailable).is_none()
        {
            let l_hub = c_session.transfer_hub.clone();
            tokio::spawn(async move {
                let _ = l_hub.warm_one().await;
            });
        }
        Ok(json!({"session_id":c_session.id,"link":c_session.link,"path":z_path,"entries":entries,"total":z_total,"offset":z_offset,"truncated":truncated,"server_timezone":z_server_timezone,"time_hint":z_time_hint,"details_token":z_details_token,"tree_ancestors":z_ancestors}))
    }

    // 上传前的重名检查: 只查要上传的几个名字是否已存在, 不读整个目录, 也不查属主和时间.
    async fn check_remote_names(&self, c_session: &Arc<LiveSession>, c_args: &Value, c_operation: &mut BrowseOperation) -> Result<Value> {
        let z_directory = required_string(c_args, "directory")?.trim_end_matches('/');
        let z_names: Vec<String> = serde_json::from_value(c_args.get("names").cloned().context("缺少 names")?)?;
        ensure!(z_names.len() <= 2000, "一次最多检查 2000 个名称");
        ensure!(z_names.iter().all(|c| !c.is_empty() && !c.contains('/')), "文件名无效");
        // lstat 不打开句柄, 直接在主连接已有的 SFTP 通道上并发查询, 不必等目录遍历完成.
        let z_cached = lock_unpoison(&c_session.browse_sftp)
            .as_ref()
            .filter(|c| !c.is_closed())
            .cloned();
        let _z_permit;
        let z_client = match z_cached {
            Some(l_cached) => BrowseClient::CachedPrimary(l_cached),
            None => {
                _z_permit = tokio::time::timeout(Duration::from_secs(15), c_session.file_slot.lock())
                    .await
                    .map_err(|_| anyhow::anyhow!("等待目录浏览通道超时"))?;
                self.browse_sftp(c_session, &c_session.ssh_handle()?).await?
            }
        };
        if let BrowseClient::CachedPrimary(l_primary) = &z_client {
            c_operation.primary_channel = Some(Arc::downgrade(l_primary));
        }
        let z_sftp = z_client.sftp();
        let mut z_existing = Vec::new();
        for l_chunk in z_names.chunks(64) {
            let mut l_checks = l_chunk.iter().map(|l_name| {
                let l_sftp = z_sftp.as_ref();
                async move { remote_entry_exists(l_sftp, &format!("{z_directory}/{l_name}")).await.map(|c| c.then_some(l_name)) }
            }).collect::<FuturesUnordered<_>>();
            // 先等本组全部查询结束再判断结果, 中途出错也不会留下仍在使用通道的查询.
            let mut l_error = None;
            while let Some(l_done) = l_checks.next().await {
                match l_done {
                    Ok(Some(l_name)) => z_existing.push(l_name),
                    Ok(None) => {}
                    Err(err) => { l_error.get_or_insert(err); }
                }
            }
            if let Some(err) = l_error {
                return z_client.check(c_session, Err(err));
            }
        }
        Ok(json!({"existing":z_existing}))
    }

    // 取目录读取的属主、时间补全结果, 只返回这两项, 界面就地更新, 不重读目录也不清空选择.
    async fn file_details(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_token = c_args.get("token").and_then(Value::as_u64).context("缺少 token")?;
        let (z_path, mut z_task) = lock_unpoison(&z_session.file_details)
            .as_mut().filter(|c| c.seq == z_token).and_then(|c| c.pending.take()).context("目录已刷新")?;
        let (z_entries, (z_timezone, z_hint)) = match tokio::time::timeout(Duration::from_secs(30), &mut z_task).await {
            Ok(l_result) => l_result.context("查询属主与时间异常")?,
            Err(_) => {
                z_task.abort();
                bail!("查询属主与时间超时");
            }
        };
        let z_entries = z_entries
            .iter()
            .map(|c| json!({"name":c["name"],"owner":c["owner"],"modified_text":c.get("modified_text")}))
            .collect::<Vec<_>>();
        Ok(json!({"session_id":z_session.id,"path":z_path,"entries":z_entries,"server_timezone":z_timezone,"time_hint":z_hint}))
    }

    async fn create_remote_entry(
        &self,
        c_session: &Arc<LiveSession>,
        c_method: &str,
        c_args: &Value,
        c_operation: &mut BrowseOperation,
    ) -> Result<Value> {
        let z_parent = required_string(c_args, "path")?;
        let z_name = required_string(c_args, "name")?;
        ensure!(z_parent.len() <= 4096, "远端父目录路径过长");
        ensure!(
            !z_parent.chars().any(|c| c.is_control()),
            "远端父目录路径包含控制字符"
        );
        validate_new_remote_name(z_name)?;
        let (_z_permit, z_client) = self.lock_browse(c_session, c_operation).await?;
        let z_sftp = z_client.sftp().as_ref();
        let z_directory = z_client.check(c_session, resolve_remote_path(z_sftp, z_parent).await)?;
        ensure!(!z_directory.chars().any(char::is_control), "远端父目录返回的实际路径无效");
        let z_path = format!("{}/{z_name}", z_directory.trim_end_matches('/'));
        ensure!(z_path.len() <= 4096, "新路径过长");
        let z_exists = z_client.check(c_session, remote_entry_exists(z_sftp, &z_path).await)?;
        ensure!(!z_exists, "目标名称已存在");
        c_operation.write_started = true;
        if c_method == "create_directory" {
            z_client
                .run_timed(
                    c_session,
                    Duration::from_secs(10),
                    "新建远端目录超时, 请刷新目录确认结果",
                    z_sftp.mkdir(&z_path, SftpAttrs::default()),
                )
                .await?;
        } else {
            // 独占创建由服务器检查, 即使预检查后出现同名项也不覆盖.
            let z_flags = SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::EXCL;
            let z_handle = z_client
                .run_timed(
                    c_session,
                    Duration::from_secs(10),
                    "新建远端文件超时, 请刷新目录确认结果",
                    z_sftp.open(&z_path, z_flags, SftpAttrs::default()),
                )
                .await?;
            if let Err(err) = tokio::time::timeout(Duration::from_secs(3), z_sftp.close_handle(&z_handle))
                .await
                .context("空文件已创建, 关闭文件超时")
                .and_then(|c| c.context("空文件已创建, 关闭文件失败"))
            {
                z_client.invalidate(c_session);
                return Err(err);
            }
        }
        Ok(json!({"session_id":c_session.id,"path":z_path,"directory":z_directory}))
    }

    async fn set_permissions(&self, c_session: &Arc<LiveSession>, c_args: &Value, c_operation: &mut BrowseOperation) -> Result<Value> {
        let z_path = required_string(c_args, "path")?;
        ensure!(z_path.len() <= 4096, "远端路径长度无效");
        ensure!(
            !z_path.chars().any(|c| c.is_control()),
            "远端路径包含控制字符"
        );
        let z_permissions = c_args
            .get("permissions")
            .and_then(Value::as_u64)
            .context("权限值需要0到0777的整数")?;
        ensure!(z_permissions <= 0o777, "权限值超出0777");
        let (_z_permit, z_client) = self.lock_browse(c_session, c_operation).await?;
        let z_sftp = z_client.sftp().as_ref();
        let z_attrs = z_client
            .run_timed(c_session, Duration::from_secs(10), "检查远端文件超时", z_sftp.lstat(z_path))
            .await?;
        ensure!(!z_attrs.is_symlink(), "拒绝修改符号链接权限");
        let z_file_mode = z_attrs
            .permissions
            .context("远端文件未提供类型权限信息")?;
        // 界面只编辑普通读写执行位, 保留未展示的文件类型及特殊权限位.
        let z_set_attrs = SftpAttrs::with_permissions((z_file_mode & 0o177000) | z_permissions as u32);
        c_operation.write_started = true;
        z_client
            .run_timed(
                c_session,
                Duration::from_secs(10),
                "修改远端权限超时",
                z_sftp.setstat(z_path, z_set_attrs),
            )
            .await?;
        Ok(json!({"session_id":c_session.id,"path":z_path,"permissions":z_permissions}))
    }

    async fn rename_file(&self, c_session: &Arc<LiveSession>, c_args: &Value, c_operation: &mut BrowseOperation) -> Result<Value> {
        let z_path = required_string(c_args, "path")?;
        let z_new_name = required_string(c_args, "new_name")?;
        validate_remote_file_path(z_path)?;
        validate_new_remote_name(z_new_name)?;
        let z_new_path = match z_path.rsplit_once('/') {
            Some(("/", _)) => format!("/{z_new_name}"),
            Some((l_parent, _)) => format!("{l_parent}/{z_new_name}"),
            None => z_new_name.to_owned(),
        };
        ensure!(z_new_path.len() <= 4096, "新路径过长");
        let (_z_permit, z_client) = self.lock_browse(c_session, c_operation).await?;
        let z_sftp = z_client.sftp().as_ref();
        let z_exists = z_client.check(c_session, remote_entry_exists(z_sftp, &z_new_path).await)?;
        ensure!(!z_exists, "目标名称已存在");
        c_operation.write_started = true;
        z_client
            .run_timed(
                c_session,
                Duration::from_secs(10),
                "重命名远端文件超时",
                z_sftp.rename(z_path, &z_new_path),
            )
            .await?;
        Ok(json!({"session_id":c_session.id,"path":z_path,"new_path":z_new_path}))
    }

    async fn delete_files(&self, c_session: &Arc<LiveSession>, c_args: &Value, c_operation: &mut BrowseOperation) -> Result<Value> {
        // 同时在途的删除请求数: 逐项删除每项要两次往返, 并发后大批量删除不必逐个等待.
        const DELETE_CONCURRENCY: usize = 16;
        let z_paths = c_args
            .get("paths")
            .and_then(Value::as_array)
            .context("paths需要数组")?;
        ensure!(
            !z_paths.is_empty() && z_paths.len() <= MAX_DELETE_ITEMS,
            "一次最多删除 {MAX_DELETE_ITEMS} 项"
        );
        let (_z_permit, z_client) = self.lock_browse(c_session, c_operation).await?;
        let z_sftp = z_client.sftp().clone();
        c_operation.write_started = true;
        // 整体期限随项数增加; 到期后未开始的项标记为未处理.
        let z_deadline = tokio::time::Instant::now() + Duration::from_secs(30) + Duration::from_millis(100) * z_paths.len() as u32;
        let mut z_results = vec![Value::Null; z_paths.len()];
        let mut z_running = tokio::task::JoinSet::new();
        let mut z_next = 0;
        let mut z_transport_failed = false;
        while z_next < z_paths.len() || !z_running.is_empty() {
            while z_next < z_paths.len() && z_running.len() < DELETE_CONCURRENCY {
                let i = z_next;
                z_next += 1;
                let Some(l_path) = z_paths[i].as_str() else {
                    z_results[i] = json!({"path":null,"success":false,"error":"路径必须是字符串"});
                    continue;
                };
                if let Err(err) = validate_remote_file_path(l_path) {
                    z_results[i] = json!({"path":l_path,"success":false,"error":safe_error(&err.to_string())});
                    continue;
                }
                let l_remaining = z_deadline.saturating_duration_since(tokio::time::Instant::now());
                if l_remaining.is_zero() {
                    z_results[i] = json!({"path":l_path,"success":false,"error":"整体操作超时，未处理"});
                    continue;
                }
                let (l_sftp, l_path) = (z_sftp.clone(), l_path.to_owned());
                z_running.spawn(async move {
                    let l_operation = async {
                        let l_attrs = l_sftp.lstat(&l_path).await?;
                        if l_attrs.is_dir() {
                            l_sftp.rmdir(&l_path).await?;
                        } else if l_attrs.is_symlink() || l_attrs.is_regular_or_unknown() {
                            l_sftp.remove(&l_path).await?;
                        } else {
                            bail!("仅支持普通文件、符号链接或空目录")
                        }
                        Ok::<(), anyhow::Error>(())
                    };
                    let (l_result, l_bad_link) = match tokio::time::timeout(l_remaining.min(Duration::from_secs(10)), l_operation).await {
                        Ok(Ok(())) => (json!({"path":l_path,"success":true}), false),
                        Ok(Err(err)) => {
                            let l_bad = is_browse_retryable(&err);
                            (json!({"path":l_path,"success":false,"error":safe_error(&err.to_string())}), l_bad)
                        }
                        Err(_) => (json!({"path":l_path,"success":false,"error":"删除超时"}), true),
                    };
                    (i, l_result, l_bad_link)
                });
            }
            if let Some(l_done) = z_running.join_next().await {
                let (i, l_result, l_bad_link) = l_done.context("删除任务异常")?;
                z_transport_failed |= l_bad_link;
                z_results[i] = l_result;
            }
        }
        if z_transport_failed {
            z_client.invalidate(c_session);
        }
        Ok(json!({"session_id":c_session.id,"results":z_results}))
    }

    async fn lock_browse<'a>(&self, c_session: &'a Arc<LiveSession>, c_operation: &mut BrowseOperation) -> Result<(tokio::sync::MutexGuard<'a, ()>, BrowseClient)> {
        // 与 list_files 一致增加 30 秒超时, 避免前序操作卡死导致新建/改名/删改永久挂起.
        let z_guard = tokio::time::timeout(Duration::from_secs(30), c_session.file_slot.lock())
            .await
            .map_err(|_| anyhow::anyhow!("等待其他文件操作完成超时"))?;
        let z_client = self.browse_sftp(c_session, &c_session.ssh_handle()?).await?;
        if let BrowseClient::CachedPrimary(l_primary) = &z_client {
            c_operation.primary_channel = Some(Arc::downgrade(l_primary));
        }
        Ok((z_guard, z_client))
    }

    // 快速删除: 经 sh -s 执行分批 POSIX rm -rf (兼容 fish/csh/BusyBox 且免 xargs -0), 服务端拒绝 exec 或无 sh 时自动回退 SFTP 递归删除.
    async fn delete_files_fast(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_paths = c_args
            .get("paths")
            .and_then(Value::as_array)
            .context("paths需要数组")?
            .iter()
            .map(|c| c.as_str().context("路径必须是字符串"))
            .collect::<Result<Vec<_>>>()?;
        ensure!(!z_paths.is_empty() && z_paths.len() <= MAX_DELETE_ITEMS, "一次最多删除 {MAX_DELETE_ITEMS} 项");
        for z_path in &z_paths {
            validate_remote_file_path(z_path)?;
            ensure!(z_path.starts_with('/'), "快速删除仅接受绝对路径");
        }
        let z_script = build_posix_rm_script(&z_paths);
        let z_handle = z_session.ssh_handle()?;
        let z_exec_res = tokio::time::timeout(Duration::from_secs(300), async {
            let mut l_channel = ClosingChannel(Some(
                open_channel(&z_handle, 300).await.context("打开命令通道失败")?,
            ));
            exec_collect(&mut l_channel, "sh -s", z_script.as_bytes(), 64 * 1024).await
        })
        .await;
        match z_exec_res {
            Err(_) => bail!("快速删除未完成, 服务器可能仍在删除, 请稍后刷新"),
            Ok(Ok((l_stdout, l_stderr, l_code)))
                if l_stdout
                    .windows(b"HIPSSH_RM_READY".len())
                    .any(|c| c == b"HIPSSH_RM_READY") =>
            {
                let z_error = (l_code != Some(0)).then(|| {
                    String::from_utf8_lossy(&l_stderr)
                        .lines()
                        .next()
                        .unwrap_or("命令执行失败")
                        .chars()
                        .take(200)
                        .collect::<String>()
                });
                let z_results = z_paths
                    .iter()
                    .map(|c| match &z_error {
                        None => json!({"path":c,"success":true}),
                        Some(l_error) => json!({"path":c,"success":false,"error":l_error}),
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"session_id":z_session.id,"results":z_results}))
            }
            Ok(Ok(_)) => {
                // sh 未成功启动 (如 Windows OpenSSH 或缺少 POSIX sh): 安全回退 SFTP 递归删除.
                self.delete_files_sftp_recursive(&z_session, &z_paths).await
            }
            Ok(Err(err)) => {
                if !z_handle.is_closed() && is_exec_unavailable_error(&err) {
                    return self.delete_files_sftp_recursive(&z_session, &z_paths).await;
                }
                Err(err).context("快速删除未完成, 服务器可能仍在删除, 请稍后刷新")
            }
        }
    }

    // SFTP 递归删除回退路径 (供仅 SFTP 账号、Windows OpenSSH 或不支持 exec 的服务器使用): 严格使用 lstat, 不跟随目录符号链接.
    async fn delete_files_sftp_recursive(
        &self,
        c_session: &Arc<LiveSession>,
        c_paths: &[&str],
    ) -> Result<Value> {
        let mut z_operation = BrowseOperation::default();
        let (_z_permit, z_client) = self.lock_browse(c_session, &mut z_operation).await?;
        z_operation.write_started = true;
        let z_sftp = z_client.sftp().as_ref();
        let z_deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        let mut z_results = Vec::with_capacity(c_paths.len());
        let mut z_transport_failed = false;
        let mut z_visited = 0usize;
        const MAX_RECURSIVE_NODES: usize = MAX_LIST_ENTRIES * 2;
        for &l_root in c_paths {
            let l_res: Result<()> = async {
                let l_remaining = z_deadline.saturating_duration_since(tokio::time::Instant::now());
                ensure!(!l_remaining.is_zero(), "整体操作超时，未处理");
                let l_attrs = tokio::time::timeout(l_remaining.min(Duration::from_secs(15)), z_sftp.lstat(l_root))
                    .await
                    .context("删除超时")??;
                if !l_attrs.is_dir() {
                    if l_attrs.is_symlink() || l_attrs.is_regular_or_unknown() {
                        tokio::time::timeout(l_remaining.min(Duration::from_secs(15)), z_sftp.remove(l_root))
                            .await
                            .context("删除超时")??;
                        return Ok(());
                    }
                    bail!("仅支持普通文件、符号链接或空目录");
                }
                let mut l_stack: Vec<(String, bool)> = vec![(l_root.to_owned(), false)];
                while let Some((l_dir, l_expanded)) = l_stack.pop() {
                    let l_rem = z_deadline.saturating_duration_since(tokio::time::Instant::now());
                    ensure!(!l_rem.is_zero(), "整体操作超时，未处理");
                    if l_expanded {
                        tokio::time::timeout(l_rem.min(Duration::from_secs(15)), z_sftp.rmdir(&l_dir))
                            .await
                            .context("删除超时")??;
                        continue;
                    }
                    l_stack.push((l_dir.clone(), true));
                    let l_handle = tokio::time::timeout(l_rem.min(Duration::from_secs(15)), z_sftp.opendir(&l_dir))
                        .await
                        .context("删除超时")??;
                    let mut l_subdirs = Vec::new();
                    let mut l_files = Vec::new();
                    let l_scan = read_directory_pages(
                        z_sftp,
                        &l_handle,
                        l_rem.min(Duration::from_secs(20)),
                        |c_entries| {
                            for l_entry in c_entries {
                                if l_entry.filename == "." || l_entry.filename == ".." {
                                    continue;
                                }
                                z_visited += 1;
                                ensure!(z_visited <= MAX_RECURSIVE_NODES, "文件夹超过 {MAX_RECURSIVE_NODES} 项, 请分批传输");
                                let l_child = format!("{}/{}", l_dir.trim_end_matches('/'), l_entry.filename);
                                if l_entry.attrs.is_dir() && !l_entry.attrs.is_symlink() {
                                    l_subdirs.push(l_child);
                                } else {
                                    l_files.push(l_child);
                                }
                            }
                            Ok(false)
                        },
                    )
                    .await;
                    if !matches!(
                        tokio::time::timeout(Duration::from_secs(8), z_sftp.close_handle(&l_handle)).await,
                        Ok(Ok(()))
                    ) {
                        z_transport_failed = true;
                    }
                    l_scan?;
                    for l_file in l_files {
                        let l_frem = z_deadline.saturating_duration_since(tokio::time::Instant::now());
                        ensure!(!l_frem.is_zero(), "整体操作超时，未处理");
                        tokio::time::timeout(l_frem.min(Duration::from_secs(15)), z_sftp.remove(&l_file))
                            .await
                            .context("删除超时")??;
                    }
                    for l_sub in l_subdirs {
                        l_stack.push((l_sub, false));
                    }
                }
                Ok(())
            }
            .await;
            match l_res {
                Ok(()) => z_results.push(json!({"path":l_root,"success":true})),
                Err(err) => {
                    z_transport_failed |= is_browse_retryable(&err);
                    z_results.push(json!({"path":l_root,"success":false,"error":safe_error(&err.to_string())}));
                }
            }
        }
        if z_transport_failed {
            z_client.invalidate(c_session);
        }
        Ok(json!({"session_id":c_session.id,"results":z_results}))
    }

    // 在同一目录创建副本: 先 SFTP 预检目标不存在, 再经 sh -s 执行兼容 BusyBox/GNU/BSD 的 cp -a (避免 cp -n 静默跳过或拷入同名目录).
    async fn copy_file(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_source = required_string(&c_args, "path")?;
        let z_target = required_string(&c_args, "new_path")?;
        for z_path in [z_source, z_target] {
            validate_remote_file_path(z_path)?;
            ensure!(z_path.starts_with('/'), "仅接受绝对路径");
        }
        {
            let mut l_op = BrowseOperation::default();
            let (_l_permit, l_client) = self.lock_browse(&z_session, &mut l_op).await?;
            let l_exists = l_client.check(&z_session, remote_entry_exists(l_client.sftp().as_ref(), z_target).await)?;
            ensure!(!l_exists, "目标名称已存在");
        }
        let z_script = build_posix_cp_script(z_source, z_target);
        let z_handle = z_session.ssh_handle()?;
        let (_, z_stderr, z_code) = tokio::time::timeout(Duration::from_secs(300), async {
            let mut l_channel = ClosingChannel(Some(
                open_channel(&z_handle, 300).await.context("打开命令通道失败")?,
            ));
            exec_collect(&mut l_channel, "sh -s", z_script.as_bytes(), 64 * 1024).await
        })
        .await
        .context("命令超过 300 秒未完成")??;
        if z_code == Some(17) {
            bail!("目标名称已存在");
        }
        if z_code != Some(0) {
            let l_err: String = String::from_utf8_lossy(&z_stderr)
                .lines()
                .next()
                .unwrap_or("命令执行失败")
                .chars()
                .take(200)
                .collect();
            bail!("创建副本失败: {l_err}");
        }
        Ok(json!({"session_id":z_session.id,"path":z_target}))
    }

    async fn transfer(self: &Arc<Self>, c_method: &str, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_upload = c_method.starts_with("upload");
        let z_directory = c_method.ends_with("_directory");
        // 文件夹传输只开放给界面, MCP 工具范围不变.
        if z_directory {
            require_user(c_actor)?;
        }
        let z_session = self.session_args(&c_args, c_actor)?;
        ensure!(
            lock_unpoison(&z_session.status).as_str() == "connected",
            "SSH 会话尚未连接"
        );
        let z_local_raw = required_string(&c_args, "local_path")?;
        ensure!(!z_local_raw.contains('\0'), "本机路径无效");
        let local = PathBuf::from(z_local_raw);
        // 相对路径会按程序工作目录解析, 文件落到用户想不到的位置; Windows 上还要求带盘符.
        ensure!(local.is_absolute() && local.file_name().is_some(), "本机路径必须是有效绝对路径");
        if !z_upload && cfg!(windows) {
            validate_windows_local_path(&local)?;
        }
        if c_actor == Actor::Mcp {
            ensure!(!local.components().any(|c| matches!(c, std::path::Component::ParentDir)), "本机路径不能包含上级目录跳转 (..)");
        }
        let remote = required_string(&c_args, "remote_path")?.to_owned();
        validate_remote_file_path(&remote)?;
        let overwrite = c_args.get("overwrite")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let z_size_hint = (c_actor == Actor::User && !z_upload && !z_directory)
            .then(|| c_args.get("size_hint").and_then(Value::as_u64))
            .flatten();
        let z_config_dir = self.store.directory().to_path_buf();
        let z_local_check = local.clone();
        // 本地元数据、悬空符号链接与 MCP 配置目录隔离放到阻塞线程核对, 避免慢速挂载盘卡住 Tokio 工作线程.
        let z_total = tokio::task::spawn_blocking(move || -> Result<Option<u64>> {
            if c_actor == Actor::Mcp {
                ensure!(!path_in_dir(&z_local_check, &z_config_dir), "禁止 MCP 访问 HiPShell 配置目录");
            }
            if z_upload {
                let l_metadata = z_local_check.metadata().context("读取上传源文件信息失败")?;
                ensure!(if z_directory { l_metadata.is_dir() } else { l_metadata.is_file() }, "上传源不存在");
                Ok((!z_directory).then_some(l_metadata.len()))
            } else {
                // 使用 symlink_metadata 识别悬空符号链接、Windows 只读文件与目录符号链接, 避免传完 100% 提交时才报错.
                if let Ok(l_metadata) = std::fs::symlink_metadata(&z_local_check) {
                    if z_directory {
                        ensure!(overwrite, "下载目标已存在");
                    } else {
                        check_local_download_metadata(&l_metadata, overwrite)?;
                    }
                }
                Ok(z_size_hint)
            }
        })
        .await
        .context("检查本地路径异常")??;
        ensure!(
            lock_unpoison(&z_session.status).as_str() == "connected",
            "SSH 会话尚未连接"
        );
        self.new_task(
            z_session,
            c_actor,
            if z_upload {
                "upload"
            } else {
                "download"
            },
            remote.clone(),
            TaskSpec::Transfer {
                upload: z_upload,
                local,
                remote,
                overwrite,
                total: z_total,
                directory: z_directory,
            },
            string_arg(&c_args, "_client"),
        )
    }

    fn cancel_task(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_task = self.task(required_string(&c_args, "task_id")?, c_actor)?;
        let mut z_task = lock_unpoison(&z_task);
        let z_requested = z_task.finished_at_ms.is_none() && z_task.cancel.take().is_some_and(|c| c.send(()).is_ok());
        if z_requested {
            z_task.bump();
        }
        Ok(json!({"cancel_requested":z_requested}))
    }

    fn get_task(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_task = self.task(required_string(&c_args, "task_id")?, c_actor)?;
        let mut z_view = TaskView::from(&*lock_unpoison(&z_task));
        // 界面任务输出最多 1 MiB, 转义后会超过 MCP 结果上限而无法查询; MCP 每路只取前 64 KiB, 与 run_command 默认一致.
        if c_actor == Actor::Mcp {
            for l_text in [&mut z_view.stdout, &mut z_view.stderr] {
                if l_text.len() > MAX_OUTPUT {
                    l_text.truncate(l_text.floor_char_boundary(MAX_OUTPUT));
                    z_view.truncated = true;
                }
            }
        }
        Ok(serde_json::to_value(z_view)?)
    }

    fn new_task(
        self: &Arc<Self>,
        c_session: Arc<LiveSession>,
        c_actor: Actor,
        c_kind: &str,
        c_label: String,
        c_spec: TaskSpec,
        c_client: String,
    ) -> Result<Value> {
        let mut z_state = lock_unpoison(&self.state);
        if z_state.tasks.len() == MAX_TASKS {
            let z_finished = z_state
                .tasks
                .iter()
                .filter_map(|(id, handle)| {
                    handle.task.lock().ok().and_then(|task| {
                        if matches!(task.status.as_str(), "completed" | "failed" | "cancelled") {
                            Some((handle.created_at, id.clone()))
                        } else {
                            None
                        }
                    })
                })
                .min_by_key(|(created_at, _)| *created_at)
                .map(|(_, id)| id)
                .context("任务队列已满")?;
            z_state.tasks.remove(&z_finished);
        }
        // 与断开在同一把锁内核对: 会话已被移除或换成新连接时不再登记, 否则会绕过断开时的任务取消.
        ensure!(
            z_state.sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, &c_session)),
            "会话已断开或已重新连接, 请重试"
        );
        let z_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        let z_created_at = Instant::now();
        let z_rev_atomic = Arc::new(AtomicU64::new(1));
        let z_running_transfer = Arc::new(AtomicBool::new(false));
        let z_done_notify = Arc::new(Notify::new());
        let z_task = Arc::new(Mutex::new(Task {
            task_id: z_id.clone(),
            session_id: c_session.id.clone(),
            connection: c_session.connection.clone(),
            created_at_ms: epoch_ms(),
            source: actor_name(c_actor).into(),
            client: c_client,
            kind: c_kind.into(),
            label: c_label,
            local: match &c_spec {
                TaskSpec::Transfer { local, .. } => local.display().to_string(),
                _ => String::new(),
            },
            started_at_ms: None,
            finished_at_ms: None,
            status: "queued".into(),
            bytes: 0,
            total: match &c_spec {
                TaskSpec::Transfer { total, .. } => *total,
                _ => None,
            },
            speed_bytes_per_sec: 0,
            last_progress_at: z_created_at,
            directory: matches!(c_spec, TaskSpec::Transfer { directory: true, .. }),
            files_done: 0,
            files_failed: 0,
            files_total: 0,
            current: String::new(),
            file_bytes: 0,
            file_total: 0,
            transfer_diagnostics: None,
            transfer_retries: 0,
            last_transfer_error: None,
            via_main_link: false,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            exit_code: None,
            error: None,
            cancel: Some(tx),
            revision: 1,
            rev_atomic: z_rev_atomic.clone(),
            state_rev: self.state_rev.clone(),
            tasks_rev: self.tasks_rev.clone(),
            running_transfers: self.running_transfers.clone(),
            running_transfer: z_running_transfer.clone(),
            done_notify: z_done_notify.clone(),
            task_output_bytes: self.task_output_bytes.clone(),
            tracked_output_bytes: 0,
            counted_running: false,
        }));
        let z_handle = Arc::new(TaskHandle {
            task: z_task.clone(),
            created_at: z_created_at,
            rev: z_rev_atomic,
            running_transfer: z_running_transfer,
            done_notify: z_done_notify,
            summary_cache: Mutex::new(None),
        });
        z_state.tasks.insert(z_id.clone(), z_handle);
        drop(z_state);
        self.bump_tasks();
        let z_self = self.clone();
        tokio::spawn(async move {
            let mut z_cancel_rx = rx;
            let z_transfer = matches!(c_spec, TaskSpec::Transfer { .. });
            let z_slot = tokio::select! {
                biased;
                _ = &mut z_cancel_rx => { mark_task(&z_task, "cancelled", None); return; },
                l_slot = async {
                    if z_transfer {
                        Ok((Some(z_self.transfer_slots.acquire().await), None))
                    } else {
                        z_self.command_slots.acquire().await.map(|c| (None, Some(c)))
                    }
                } => match l_slot { Ok(l_slot) => l_slot, Err(_) => return },
            };
            if c_actor == Actor::Mcp
                && !z_self.mcp_permitted(&c_session.connection)
            {
                mark_task(&z_task, "failed", Some("MCP 授权已撤销".into()));
                return;
            }
            // 传输先进入准备阶段 (建立连接、初始化 SFTP、检查和打开文件), 开始收发数据时才转为进行中并开始测速.
            mark_task(&z_task, if z_transfer { "preparing" } else { "running" }, None);
            let z_run = z_self
                .run_task(&c_session, &z_task, c_spec, z_cancel_rx)
                .await;
            match z_run {
                Ok(()) => mark_task(&z_task, "completed", None),
                // 统一按结构化取消判定 (覆盖队列取消、连接池 PoolError::Cancelled 与流水线 TransferFailure::Cancelled).
                Err(err) => mark_task(
                    &z_task,
                    if is_transfer_cancelled(&err) {
                        "cancelled"
                    } else {
                        "failed"
                    },
                    Some(safe_error(&format!("{err:#}"))),
                ),
            }
            drop(z_slot);
            z_self.trim_task_outputs();
        });
        Ok(json!({"task_id":z_id}))
    }

    // 已结束任务的输出合计不超过预算: 总量低于预算时零锁早退; 超出时在 state 锁外逐个裁剪, 避免长时间持有全局锁.
    fn trim_task_outputs(&self) {
        if self.task_output_bytes.load(Ordering::Relaxed) <= TASK_OUTPUT_BUDGET {
            return;
        }
        let mut z_handles: Vec<Arc<TaskHandle>> = {
            let l_state = lock_unpoison(&self.state);
            l_state.tasks.values().cloned().collect()
        };
        z_handles.sort_by_key(|c| std::cmp::Reverse(c.created_at));
        let mut z_kept = 0usize;
        for l_handle in z_handles {
            let Ok(mut l_task) = l_handle.task.lock() else { continue };
            if !matches!(l_task.status.as_str(), "completed" | "failed" | "cancelled") {
                continue;
            }
            z_kept += l_task.stdout.len() + l_task.stderr.len() + l_task.transfer_diagnostics.as_ref().map_or(0, |(_, c)| c.len());
            if z_kept > TASK_OUTPUT_BUDGET && !(l_task.stdout.is_empty() && l_task.stderr.is_empty() && l_task.transfer_diagnostics.is_none()) {
                l_task.stdout = "(输出已释放: 只保留最近任务的输出)".into();
                l_task.stderr = String::new();
                l_task.transfer_diagnostics = None;
                l_task.bump();
            }
        }
    }

    async fn run_task(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_spec: TaskSpec,
        mut c_cancel: oneshot::Receiver<()>,
    ) -> Result<()> {
        match c_spec {
            TaskSpec::Command {
                command,
                timeout,
                max_output,
            } => {
                let z_handle = c_session.ssh_handle()?;
                let mut channel = tokio::select! {
                    biased;
                    _ = &mut c_cancel => bail!("任务已取消"),
                    z_result = open_channel(&z_handle, 15) => ClosingChannel(Some(z_result.context("打开命令通道超时")?)),
                };
                let z_started = tokio::select! {
                    biased;
                    _ = &mut c_cancel => false,
                    z_result = tokio::time::timeout(Duration::from_secs(10), channel.exec(true, command)) => { z_result.context("执行命令请求超时")??; true },
                };
                if !z_started {
                    channel.shutdown().await;
                    bail!("任务已取消");
                }
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                let mut code = None;
                let mut z_signal = None;
                let mut kept = 0usize;
                let mut truncated = false;
                let mut published = Instant::now();
                // 没有后续输入接口, 立即结束标准输入 (同 ssh -n), 读取 stdin 的命令 (wc -c 等) 不会一直等到超时.
                // EOF 与读取同时进行: 网络堵塞时 EOF 可能排队等待, 期间不读取输出会塞满通道队列, 卡住整条连接.
                let mut z_stdin = channel.make_writer();
                let mut z_eof_sent = false;
                // 结果: Ok(true) 正常结束, Ok(false) 取消; 服务器拒绝执行或结束输入失败时报错, 不等到超时.
                let result = tokio::time::timeout(Duration::from_secs(timeout), async {
                    loop {
                        tokio::select! {
                            _ = &mut c_cancel => break Ok(false),
                            l_sent = z_stdin.shutdown(), if !z_eof_sent => {
                                z_eof_sent = true;
                                l_sent.context("结束命令输入失败")?;
                            }
                            msg = channel.wait() => match msg {
                                Some(ChannelMsg::Data { data }) => {
                                    let (n, cut) = append_limited(&mut stdout, &data, max_output.saturating_sub(kept)); kept += n; truncated |= cut;
                                }
                                Some(ChannelMsg::ExtendedData { data, .. }) => {
                                    let (n, cut) = append_limited(&mut stderr, &data, max_output.saturating_sub(kept)); kept += n; truncated |= cut;
                                }
                                Some(ChannelMsg::ExitStatus { exit_status }) => code = Some(exit_status as i32),
                                Some(ChannelMsg::ExitSignal { signal_name, error_message, .. }) => z_signal = Some(format!("{signal_name:?}: {error_message}")),
                                // EOF 只代表没有更多输出, 退出码仍可能在随后到达.
                                Some(ChannelMsg::Eof) => {},
                                Some(ChannelMsg::Failure) => bail!("服务器拒绝执行命令"),
                                Some(ChannelMsg::Close) | None => break Ok(true),
                                Some(_) => {}
                            }
                        }
                        if published.elapsed() >= Duration::from_millis(100) {
                            publish_command_output(c_task, &stdout, &stderr, truncated);
                            published = Instant::now();
                        }
                    }
                }).await;
                match result {
                    Err(_) => {
                        channel.shutdown().await;
                        publish_command_output(c_task, &stdout, &stderr, truncated);
                        bail!("远程命令超时");
                    }
                    Ok(Err(err)) => {
                        channel.shutdown().await;
                        publish_command_output(c_task, &stdout, &stderr, truncated);
                        return Err(err);
                    }
                    Ok(Ok(false)) => {
                        channel.shutdown().await;
                        publish_command_output(c_task, &stdout, &stderr, truncated);
                        bail!("任务已取消");
                    }
                    Ok(Ok(true)) => {}
                }
                publish_command_output(c_task, &stdout, &stderr, truncated);
                if let Ok(mut task) = c_task.lock() {
                    task.exit_code = code;
                    task.bump();
                }
                if let Some(z_signal) = z_signal { bail!("远程命令被信号终止: {}", safe_error(&z_signal)); }
                ensure!(code.is_some(), "命令通道已关闭, 未收到退出码");
                Ok(())
            }
            TaskSpec::Transfer {
                upload,
                local,
                remote,
                overwrite,
                directory,
                ..
            } => {
                let z_cancel_token = CancellationToken::new();
                let z_bridge_token = z_cancel_token.clone();
                let z_bridge = tokio::spawn(async move {
                    if c_cancel.await.is_ok() {
                        z_bridge_token.cancel();
                    }
                });
                let mut z_session = c_session.clone();
                let z_res = if directory {
                    self.run_directory_transfer(&mut z_session, c_task, upload, local, remote, overwrite, &z_cancel_token).await
                } else {
                    self.transfer_file(&mut z_session, c_task, upload, local, remote, overwrite, &z_cancel_token).await
                };
                z_bridge.abort();
                z_res
            }
        }
    }

    // 构造用于跨重连/切代理续传身份校验的会话快照.
    fn session_resume_identity(c_session: &LiveSession, c_task: &Arc<Mutex<Task>>) -> ResumeSessionIdentity {
        let z_is_mcp = lock_unpoison(c_task).source == "mcp";
        let z_fp = lock_unpoison(&c_session.host_fingerprint)
            .clone()
            .unwrap_or_default();
        ResumeSessionIdentity {
            connection_id: c_session.connection.id.clone(),
            host: c_session.connection.host.clone(),
            port: c_session.connection.port,
            username: c_session.connection.username.clone(),
            host_fingerprint: z_fp,
            proxy_id: c_session.connection.proxy_id.clone(),
            is_mcp: z_is_mcp,
        }
    }

    // 尝试将传输任务切换到同标签重连后的新会话 (要求新会话已完成握手确认指纹且传输池已就绪).
    // 返回 Ok(true) 表示已切换至新会话; Ok(false) 表示尚未有可用的更新会话; Err 表示换机/换账号/MCP 撤权禁止续传.
    fn try_switch_reconnected_session(
        &self,
        c_session: &mut Arc<LiveSession>,
        c_origin: &ResumeSessionIdentity,
        c_task: &Arc<Mutex<Task>>,
    ) -> Result<bool> {
        let z_current = lock_unpoison(&self.state)
            .sessions
            .get(&c_session.id)
            .cloned();
        let Some(z_next) = z_current else {
            return Ok(false);
        };
        if z_next.link <= c_session.link {
            return Ok(false);
        }
        let z_next_fp = lock_unpoison(&z_next.host_fingerprint).clone();
        if z_next_fp.is_none() || z_next.transfer_hub.pool().is_none() {
            return Ok(false);
        }
        let z_next_identity = Self::session_resume_identity(&z_next, c_task);
        c_origin.can_resume_across_reconnect(&z_next_identity)?;
        if c_origin.is_mcp && !self.mcp_permitted(&z_next.connection) {
            bail!("MCP 授权已撤销");
        }
        *c_session = z_next;
        Ok(true)
    }

    // 统一处理单文件与目录传输的可重试错误、旧池优雅退役零等待切换及退避重试计数.
    #[allow(clippy::too_many_arguments)]
    async fn handle_transfer_retry(
        &self,
        c_session: &mut Arc<LiveSession>,
        c_origin: &ResumeSessionIdentity,
        c_task: &Arc<Mutex<Task>>,
        c_err: anyhow::Error,
        c_made_progress: bool,
        c_check_channel_limit: bool,
        c_failures: &mut u32,
        c_cancel: &CancellationToken,
    ) -> Result<()> {
        if is_transfer_cancelled(&c_err) {
            return Err(c_err);
        }
        let z_pool_retired = is_pool_retired(&c_err);
        if !z_pool_retired && !is_transfer_retryable(&c_err) {
            return Err(c_err);
        }
        if c_made_progress {
            *c_failures = 0;
        }
        // 旧池优雅退役 (切代理/重连): 若同标签新会话已就绪则零等待切换续传, 不消耗重试额度.
        if z_pool_retired {
            match self.try_switch_reconnected_session(c_session, c_origin, c_task) {
                Ok(true) => {
                    mark_task(c_task, "preparing", None);
                    return Ok(());
                }
                Ok(false) => {}
                Err(switch_err) => return Err(c_err.context(format!("{switch_err:#}"))),
            }
        }
        *c_failures += 1;
        if c_check_channel_limit && transfer::pipeline::is_channel_limit_error(&c_err) && *c_failures >= 2 {
            return Err(c_err);
        }
        if *c_failures > TRANSFER_RETRIES {
            return Err(c_err.context(format!("自动重连 {TRANSFER_RETRIES} 次仍失败")));
        }
        self.retry_wait(c_session, c_origin, c_task, c_err, *c_failures, c_cancel)
            .await
    }

    // 清理单个未提交的 .hipssh-part (下载时同步清理 .meta); 清理失败时返回遗留路径文本.
    async fn cleanup_part_target(
        &self,
        c_session: &Arc<LiveSession>,
        c_upload: bool,
        c_task_id: &str,
        c_remote: &str,
        c_local: &Path,
        c_has_progress: bool,
    ) -> Option<String> {
        let z_tag = part_tag(c_task_id, c_remote, 0);
        if c_upload {
            if !c_has_progress {
                return None;
            }
            let z_part = remote_part_path(c_remote, &z_tag);
            (!self.cleanup_remote_part_best_effort(c_session, &z_part).await).then_some(z_part)
        } else {
            let z_part = local_part_path(c_local, &z_tag);
            let z_meta = part_meta_path(&z_part);
            let _ = retry_local_file_change(|| tokio::fs::remove_file(&z_meta)).await;
            let z_removed = match retry_local_file_change(|| tokio::fs::remove_file(&z_part)).await {
                Ok(()) => true,
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            };
            (!z_removed).then(|| z_part.display().to_string())
        }
    }

    // 传输单个文件: 接入 SessionTransferHub + 统一流水线 + 断点续传 + 断线重连/切代理无缝续传闭环.
    #[allow(clippy::too_many_arguments)]
    async fn transfer_file(
        self: &Arc<Self>,
        c_session: &mut Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        upload: bool,
        local: PathBuf,
        remote: String,
        overwrite: bool,
        c_cancel: &CancellationToken,
    ) -> Result<()> {
        let (z_task_id, z_initial_total) = {
            let l_task = lock_unpoison(c_task);
            (l_task.task_id.clone(), l_task.total.unwrap_or(0))
        };
        let z_origin = Self::session_resume_identity(c_session, c_task);
        let mut z_resume = TransferResume::default();
        let mut z_failures = 0u32;

        let z_report_task = c_task.clone();
        let z_on_report: transfer::ReportPublishCallback =
            Arc::new(move |l_elapsed: Duration, l_summary: String| {
                if let Ok(mut t) = z_report_task.lock() {
                    t.via_main_link = l_summary.contains("主连 (");
                    t.transfer_diagnostics = Some((l_elapsed, l_summary));
                    t.bump();
                }
            });

        // 进入文件传输执行即锚定首次开始时刻, 避免首块确认前耗时从 UI 总用时中丢失.
        if let Ok(mut t) = c_task.lock() {
            t.started_at_ms.get_or_insert_with(epoch_ms);
            t.bump();
        }

        let z_result = loop {
            if c_cancel.is_cancelled() {
                break Err(transfer::pipeline::TransferFailure::cancelled().into());
            }
            let l_before = z_resume.completed_bytes();
            let l_progress = make_progress_sink(
                z_initial_total,
                c_task.clone(),
                c_session.transfer_hub.clone(),
                false,
                None,
            );
            let l_res = if upload {
                let l_req = UploadRequest::new(
                    local.clone(),
                    remote.clone(),
                    z_task_id.clone(),
                    c_session.id.clone(),
                    overwrite,
                );
                c_session
                    .transfer_hub
                    .upload_file(
                        &l_req,
                        &mut z_resume,
                        c_cancel.clone(),
                        l_progress,
                        Some(z_on_report.clone()),
                    )
                    .await
                    .map(|l_out| {
                        if let Ok(mut t) = c_task.lock() {
                            t.via_main_link = !l_out.report.dedicated_link;
                        }
                    })
            } else {
                let l_req = DownloadRequest::new(
                    local.clone(),
                    remote.clone(),
                    z_task_id.clone(),
                    overwrite,
                );
                c_session
                    .transfer_hub
                    .download_file(
                        &l_req,
                        &mut z_resume,
                        c_cancel.clone(),
                        l_progress,
                        Some(z_on_report.clone()),
                    )
                    .await
                    .map(|l_out| {
                        if let Ok(mut t) = c_task.lock() {
                            t.via_main_link = !l_out.report.dedicated_link;
                        }
                    })
            };

            let Err(err) = l_res else {
                break Ok(());
            };
            if let Err(stop_err) = self
                .handle_transfer_retry(
                    c_session,
                    &z_origin,
                    c_task,
                    err,
                    z_resume.completed_bytes() > l_before,
                    true,
                    &mut z_failures,
                    c_cancel,
                )
                .await
            {
                break Err(stop_err);
            }
        };

        // 同步会话级 SFTP 不可用状态 (供后台预热抑制), 不拦截后续用户主动重试.
        sync_sftp_unavailable_result(c_session, &z_result);

        // 终态失败或取消时兜底清理上一轮为续传刻意保留的 .hipssh-part 与 .meta (提交结果未知时保留现场供核对).
        if z_result
            .as_ref()
            .is_err_and(|err| !is_transfer_commit_uncertain(err))
            && let Some(z_leftover) = self
                .cleanup_part_target(
                    c_session,
                    upload,
                    &z_task_id,
                    &remote,
                    &local,
                    z_resume.has_progress(),
                )
                .await
        {
            let z_note = format!("临时文件创建结果未知或清理失败, 可能遗留: {z_leftover}");
            return z_result.map_err(|err| err.context(z_note));
        }
        z_result
    }

    // 终态取消/失败后尽力在 10 秒内通过当前存活连接池删除遗留的远端 .hipssh-part.
    async fn cleanup_remote_part_best_effort(&self, c_session: &Arc<LiveSession>, c_part_path: &str) -> bool {
        let Some(z_pool) = c_session.transfer_hub.pool() else {
            return false;
        };
        let (_tx, z_no_cancel) = tokio::sync::watch::channel(false);
        tokio::time::timeout(Duration::from_secs(10), async {
            let Ok(l_lease) = z_pool.acquire_channel(TransferLane::Upload, &z_no_cancel).await else {
                return false;
            };
            match l_lease.sftp.remove(c_part_path).await {
                Ok(()) => true,
                Err(err) if err.is_not_found() => true,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    matches!(
                        l_lease.sftp.remove(c_part_path).await,
                        Ok(()) | Err(SftpError::Status { code: transfer::SftpStatusCode::NoSuchFile, .. })
                    )
                }
            }
        })
        .await
        .unwrap_or(false)
    }

    // 网络错误后按次数退避等待, 再按需改用重连后的新会话; 返回错误表示不再重试 (取消、换机/换账号或 MCP 撤权).
    async fn retry_wait(
        &self,
        c_session: &mut Arc<LiveSession>,
        c_origin: &ResumeSessionIdentity,
        c_task: &Arc<Mutex<Task>>,
        c_err: anyhow::Error,
        c_failures: u32,
        c_cancel: &CancellationToken,
    ) -> Result<()> {
        let z_err_text = safe_error(&format!("{c_err:#}"));
        mark_task(c_task, "retrying", Some(z_err_text));
        // 等待逐次加长 (2、4、8、16 秒, 之后每 30 秒), 合计约 4 分钟; 等待期间可瞬时取消.
        let z_wait = Duration::from_secs((1u64 << c_failures.min(5)).min(30));
        tokio::select! {
            biased;
            _ = c_cancel.cancelled() => return Err(transfer::pipeline::TransferFailure::cancelled().into()),
            _ = tokio::time::sleep(z_wait) => {}
        }
        if let Err(switch_err) = self.try_switch_reconnected_session(c_session, c_origin, c_task) {
            return Err(c_err.context(format!("{switch_err:#}")));
        }
        // 会话已被主动强制关闭且未出现同标签新会话时不再空等重试.
        if c_session.transfer_hub.is_force_closed() {
            return Err(c_err);
        }
        mark_task(c_task, "preparing", None);
        Ok(())
    }

    // 目录传输: 接入 SessionTransferHub + directory 引擎 (分层并发 mkdir + 有界并发 readdir + 多连接小文件并发快路径 + 大文件全能力流水线 + 单文件故障隔离).
    #[allow(clippy::too_many_arguments)]
    async fn run_directory_transfer(
        self: &Arc<Self>,
        c_session: &mut Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_upload: bool,
        c_local: PathBuf,
        c_remote: String,
        c_overwrite: bool,
        c_cancel: &CancellationToken,
    ) -> Result<()> {
        let z_task_id = lock_unpoison(c_task).task_id.clone();
        let z_origin = Self::session_resume_identity(c_session, c_task);
        // 跨重连/切代理外层重试共享同一个根目录创建标记与目录续传状态:
        // - overwrite=false 时首次若目标已存在仍严格拒绝; 一旦由本任务建好根目录, 后续重试允许复用并续传子文件;
        // - resume_state 留存已完成文件、大文件断点与待清理临时文件, 避免重连后重传或遗留孤儿 .hipssh-part/.meta.
        let z_root_created = Arc::new(AtomicBool::new(false));
        let z_resume_state = Arc::new(Mutex::new(
            transfer::directory::DirectoryTransferState::default(),
        ));

        // 进入目录传输执行即锚定首次开始时刻, 与单文件传输保持一致.
        if let Ok(mut t) = c_task.lock() {
            t.started_at_ms.get_or_insert_with(epoch_ms);
        }

        let mut z_failures = 0u32;
        let z_dir_result: Result<transfer::DirectoryTransferOutcome> = loop {
            if c_cancel.is_cancelled() {
                break Err(transfer::pipeline::TransferFailure::cancelled().into());
            }
            let l_before = lock_unpoison(&z_resume_state).progress_watermark();
            let l_has_data_progress = Arc::new(AtomicBool::new(false));
            let l_progress = make_progress_sink(
                0,
                c_task.clone(),
                c_session.transfer_hub.clone(),
                true,
                Some(l_has_data_progress.clone()),
            );
            let l_dir_task = c_task.clone();
            let l_dir_hub = c_session.transfer_hub.clone();
            let l_on_progress: transfer::DirectoryProgressCallback =
                Arc::new(move |snap: DirectoryProgressSnapshot| {
                    let l_via_main = l_dir_hub.is_using_main_link();
                    if let Ok(mut t) = l_dir_task.lock() {
                        apply_directory_progress_snapshot(
                            &mut t,
                            snap,
                            l_via_main,
                            l_has_data_progress.load(Ordering::Acquire),
                        );
                    }
                });
            let mut l_opts = DirectoryTransferOptions::new(
                z_task_id.clone(),
                c_session.id.clone(),
                c_overwrite,
            );
            l_opts.root_created = z_root_created.clone();
            l_opts.resume_state = z_resume_state.clone();
            let l_res = if c_upload {
                c_session
                    .transfer_hub
                    .upload_directory(
                        &c_local,
                        &c_remote,
                        &l_opts,
                        c_cancel.clone(),
                        Some(l_progress),
                        Some(l_on_progress),
                    )
                    .await
            } else {
                c_session
                    .transfer_hub
                    .download_directory(
                        &c_remote,
                        &c_local,
                        &l_opts,
                        c_cancel.clone(),
                        Some(l_progress),
                        Some(l_on_progress),
                    )
                    .await
            };

            match l_res {
                Ok(l_out) => break Ok(l_out),
                Err(err) => {
                    let l_after = lock_unpoison(&z_resume_state).progress_watermark();
                    if let Err(stop_err) = self
                        .handle_transfer_retry(
                            c_session,
                            &z_origin,
                            c_task,
                            err,
                            l_after > l_before,
                            false,
                            &mut z_failures,
                            c_cancel,
                        )
                        .await
                    {
                        break Err(stop_err);
                    }
                }
            }
        };

        sync_sftp_unavailable_result(c_session, &z_dir_result);

        // 终态取消、强制关闭或重试耗尽时兜底清理上一轮为续传刻意保留的大文件 .hipssh-part 与 .meta (提交结果未知时保留现场).
        let z_outcome = match z_dir_result {
            Ok(l_out) => l_out,
            Err(err) => {
                if is_transfer_commit_uncertain(&err) {
                    return Err(err);
                }
                let z_pending_parts: Vec<(String, PathBuf, bool)> = {
                    let mut l_state = lock_unpoison(&z_resume_state);
                    l_state
                        .take_pending_part_files()
                        .into_iter()
                        .map(|(l_remote, l_local)| {
                            let l_has_progress = l_state
                                .large_resumes
                                .get(&l_remote)
                                .is_some_and(TransferResume::has_progress);
                            (l_remote, l_local, l_has_progress)
                        })
                        .collect()
                };
                let mut z_leftovers = Vec::new();
                for (l_remote, l_local, l_has_progress) in z_pending_parts {
                    if let Some(l_leftover) = self
                        .cleanup_part_target(
                            c_session,
                            c_upload,
                            &z_task_id,
                            &l_remote,
                            &l_local,
                            l_has_progress,
                        )
                        .await
                    {
                        z_leftovers.push(l_leftover);
                    }
                }
                if let Some(l_first) = z_leftovers.first() {
                    let z_note = if z_leftovers.len() == 1 {
                        format!("临时文件创建结果未知或清理失败, 可能遗留: {l_first}")
                    } else {
                        format!(
                            "临时文件创建结果未知或清理失败, 可能遗留 {} 项 (如 {l_first})",
                            z_leftovers.len()
                        )
                    };
                    return Err(err.context(z_note));
                }
                return Err(err);
            }
        };

        let z_notes = z_outcome.format_notes();
        {
            let mut l_task = lock_unpoison(c_task);
            l_task.files_total = z_outcome.files_total as u64;
            l_task.files_done = z_outcome.files_completed as u64;
            l_task.files_failed = z_outcome.files_failed as u64;
            l_task.total = Some(z_outcome.total_bytes.max(z_outcome.transferred_bytes));
            l_task.bytes = z_outcome.transferred_bytes;
            l_task.stderr = z_notes;
            if let Some((l_elapsed, l_report)) = &z_outcome.slowest_report {
                l_task.via_main_link = !l_report.dedicated_link;
                l_task.transfer_diagnostics = Some((*l_elapsed, l_report.format_summary()));
            }
            l_task.bump();
        }

        if z_outcome.dirs_failed != 0 {
            bail!(
                "{} 个目录创建失败, {} 个文件传输失败, 详见错误输出",
                z_outcome.dirs_failed,
                z_outcome.files_failed
            );
        }
        if z_outcome.files_failed != 0 {
            let z_first = z_outcome
                .failed_items
                .iter()
                .find_map(|c| c.error.as_deref())
                .unwrap_or("传输失败");
            bail!(
                "{} 个文件传输失败, 其余文件已完成, 详见错误输出. 首个错误: {}",
                z_outcome.files_failed,
                safe_error(z_first)
            );
        }
        Ok(())
    }

    // 打开文件选择框时提前建好独立连接: 用户选文件的这段时间连接已就绪, 建不起来也已在等待之外得出结果.
    // Dropbear 局域网低配设备或已确认缺少 SFTP 的会话跳过预热, 改为实际传输时按需建连.
    fn warm_transfer(self: &Arc<Self>, c_args: &Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(c_args, c_actor)?;
        if lock_unpoison(&z_session.status).as_str() != "connected"
            || z_session.main_link.remote_banner.is_dropbear()
            || lock_unpoison(&z_session.sftp_unavailable).is_some()
        {
            return Ok(json!({}));
        }
        let z_hub = z_session.transfer_hub.clone();
        tokio::spawn(async move {
            let _ = z_hub.warm_one().await;
        });
        Ok(json!({}))
    }

    // 在主连接认证完成后激活本会话的独立传输连接池 (附带主连接兜底与专连断连日志钩子).
    fn activate_transfer_pool(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_handle: &Arc<client::Handle<SshHandler>>,
    ) {
        let z_auth = lock_unpoison(&c_session.transfer_auth).clone();
        let z_proxy = lock_unpoison(&c_session.proxy).clone().map(|p| (*p).clone());
        let z_fp = lock_unpoison(&c_session.host_fingerprint)
            .clone()
            .unwrap_or_default();

        let z_fallback: Arc<dyn transfer::PoolLinkHandle> = Arc::new(
            RusshPoolLinkHandle::fallback_primary(
                c_handle.clone(),
                next_pool_link_id(),
                c_session.main_link.via_proxy(),
                c_session.main_link.route_label(),
                c_session.main_link.remote_banner.as_str().to_owned(),
                c_session.main_link.remote_banner.supports_parallel_upload(),
                c_session.main_write_stats.clone(),
            ),
        );

        let z_mcp_check: Option<transfer::McpPermitCheck> = (c_session.actor == Actor::Mcp).then(|| {
            let l_store = self.store.clone();
            let l_opened = c_session.connection.clone();
            Arc::new(move || l_store.get(&l_opened.id).is_ok_and(|c| mcp_permits(&c, &l_opened)))
                as transfer::McpPermitCheck
        });

        let z_log_dir = self.store.directory().to_path_buf();
        let z_target = connection_target(&c_session.connection);
        let z_disconnect_hook: transfer::TransferDisconnectHook =
            Arc::new(move |info: &TransferLinkDisconnect| {
                let l_line = format_transfer_disconnect_log(&z_target, info);
                append_disconnect_log(z_log_dir.clone(), l_line);
            });

        let z_dialer = Arc::new(RusshLinkDialer::new(RusshDialConfig {
            host: c_session.connection.host.clone(),
            port: c_session.connection.port,
            username: c_session.connection.username.clone(),
            proxy: z_proxy,
            auth: z_auth,
            confirmed_fingerprint: z_fp,
            mcp_permit_check: z_mcp_check,
            disconnect_hook: Some(z_disconnect_hook),
            fallback_primary: Some(z_fallback),
            max_channels_per_link: transfer::LINK_DEFAULT_MAX_CHANNELS,
        }));
        let z_can_dial = transfer::LinkDialer::can_dial_dedicated(z_dialer.as_ref());
        // 仅当远端 SSH 标识明确为 Dropbear 时温和收敛专连池至 2 条 (支持 1 上 1 下隔离或至多 2 路单向并发, 减轻低配路由压力);
        // 常规 OpenSSH 及其他服务端保持默认满血并发配置不变.
        let z_pool = if c_session.main_link.remote_banner.is_dropbear() {
            TransferPool::with_config(
                z_dialer,
                PoolConfig {
                    max_conns: 2,
                    single_dir_max_conns: 2,
                    ..PoolConfig::default()
                },
            )
        } else {
            TransferPool::new(z_dialer)
        };
        c_session
            .transfer_hub
            .retire_and_replace_pool(Some(z_pool), z_can_dial);
    }

    // 获取目录浏览 SFTP v3 客户端: 优先复用主连接常驻会话; 主连接开通道受限时临时借用连接池租约 (用完 0-RTT 自动归还, 与连接池零锁耦合).
    async fn browse_sftp(
        &self,
        c_session: &Arc<LiveSession>,
        c_handle: &Arc<client::Handle<SshHandler>>,
    ) -> Result<BrowseClient> {
        {
            let mut l_slot = lock_unpoison(&c_session.browse_sftp);
            if let Some(l_sftp) = l_slot.as_ref() {
                if !l_sftp.is_closed() && !c_handle.is_closed() {
                    return Ok(BrowseClient::CachedPrimary(l_sftp.clone()));
                }
                if let Some(l_old) = l_slot.take() {
                    l_old.abort();
                }
            }
        }
        match open_sftp_channel_v3_arc(c_handle.clone(), Duration::from_secs(20)).await {
            Ok(l_sftp) => {
                // 若用户在终端补装 openssh-sftp-server 后手动刷新成功, 立即清除会话级不可用标记.
                *lock_unpoison(&c_session.sftp_unavailable) = None;
                *lock_unpoison(&c_session.browse_sftp) = Some(l_sftp.clone());
                Ok(BrowseClient::CachedPrimary(l_sftp))
            }
            Err(primary_err) => {
                // 服务端明确拒绝或未安装 SFTP 子系统且底层连接仍存活: 标记不可用 (抑制后台预热) 并直接返回,
                // 不再补拨独立连接或触发外层重试; 后续用户主动刷新仍允许单次重测以便终端补装后即刻恢复.
                if !c_handle.is_closed()
                    && let Some(l_reason) = record_sftp_unavailable(c_session, &primary_err)
                {
                    return Err(anyhow::Error::new(SftpError::SubsystemUnavailable(l_reason)));
                }
                if c_session.transfer_hub.can_dial_dedicated()
                    && let Some(l_pool) = c_session.transfer_hub.pool()
                {
                    let (_tx, l_no_cancel) = tokio::sync::watch::channel(false);
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        l_pool.acquire_channel(TransferLane::Download, &l_no_cancel),
                    )
                    .await
                    {
                        Ok(Ok(l_lease)) if !l_lease.is_fallback_primary() => {
                            *lock_unpoison(&c_session.sftp_unavailable) = None;
                            return Ok(BrowseClient::PoolLease(l_lease));
                        }
                        Ok(Ok(l_lease)) => {
                            drop(l_lease);
                        }
                        Ok(Err(pool_err)) => {
                            if let Some(l_reason) = record_sftp_unavailable(c_session, &pool_err) {
                                return Err(anyhow::Error::new(SftpError::SubsystemUnavailable(l_reason)));
                            }
                            return Err(pool_err)
                                .with_context(|| format!("主连接{primary_err:#}, 改用独立连接也失败"));
                        }
                        Err(_) => {
                            return Err(transfer::pipeline::TransferFailure::retryable(format!(
                                "主连接{primary_err:#}, 等待独立连接超时"
                            ))
                            .into());
                        }
                    }
                }
                Err(primary_err)
            }
        }
    }


    fn mcp_heartbeat(&self, c_args: &Value, c_actor: Actor) -> Result<Value> {
        ensure!(c_actor == Actor::Mcp, "仅 MCP 服务使用心跳");
        let z_id = required_string(c_args, "client_id")?;
        let z_name = c_args.get("name").and_then(Value::as_str).unwrap_or("AI 客户端");
        ensure!(z_id.len() <= 64, "客户端标识过长");
        let z_changed = {
            let mut z_state = lock_unpoison(&self.state);
            let l_before = z_state.mcp_clients.len();
            // 不再请求的客户端顺带清理, 防止异常客户端堆积.
            z_state.mcp_clients.retain(|_, c| c.1.elapsed() < Duration::from_secs(60));
            let l_prev = z_state.mcp_clients.get(z_id).map(|c| (c.0.clone(), c.1.elapsed() >= Duration::from_secs(15)));
            let mut l_mutated = z_state.mcp_clients.len() != l_before;
            if z_state.mcp_clients.len() < 16 || z_state.mcp_clients.contains_key(z_id) {
                let l_name: String = z_name.chars().filter(|c| !c.is_control()).take(48).collect();
                if l_prev.as_ref().is_none_or(|(p, expired)| *p != l_name || *expired) {
                    l_mutated = true;
                }
                z_state.mcp_clients.insert(z_id.to_owned(), (l_name, Instant::now()));
            }
            l_mutated
        };
        self.mcp_client_expire_mono
            .store(mono_ms().saturating_add(15_500), Ordering::Release);
        if z_changed {
            self.bump_mcp_status();
        }
        Ok(json!({"ok":true}))
    }

    // 侧栏记录: 对象 ("[分组] 服务器", 没有服务器时给简短说明) 与点击后浮层显示的执行内容 (输入、命令、路径或任务).
    fn mcp_activity_detail(&self, c_method: &str, c_args: &Value) -> (String, String) {
        let z_task = c_args.get("task_id").and_then(Value::as_str).and_then(|c| {
            let l_handle = self.state.lock().ok()?.tasks.get(c).cloned()?;
            let l_task = l_handle.task.lock().ok()?;
            Some((l_task.connection.id.clone(), l_task.label.clone()))
        });
        let z_connection = c_args
            .get("session_id")
            .and_then(Value::as_str)
            .and_then(|c| Some(self.state.lock().ok()?.sessions.get(c)?.connection.id.clone()))
            .or_else(|| c_args.get("connection_id").and_then(Value::as_str).map(str::to_owned))
            .or_else(|| z_task.as_ref().map(|c| c.0.clone()));
        let z_target = match (c_method, z_connection.and_then(|c| self.store.get(&c).ok())) {
            (_, Some(l_connection)) => format!("[{}] {}", if l_connection.group.is_empty() { "默认" } else { &l_connection.group }, l_connection.name),
            ("state", None) => "全部会话".into(),
            ("list_local_files", None) => "本机".into(),
            _ => String::new(),
        };
        let z_arg = |c_key: &str| c_args.get(c_key).and_then(Value::as_str).unwrap_or_default();
        let z_info = match c_method {
            // MCP 已把 key、enter 换算进 data, 方向键经 _cursor_key 透传, 控制键显示为符号.
            "write_terminal" => {
                let l_prefix = match z_arg("_cursor_key") {
                    "up" => "\u{1b}[A",
                    "down" => "\u{1b}[B",
                    "right" => "\u{1b}[C",
                    "left" => "\u{1b}[D",
                    _ => "",
                };
                if l_prefix.is_empty() {
                    visible_keys(z_arg("data"))
                } else {
                    visible_keys(&format!("{l_prefix}{}", z_arg("data")))
                }
            }
            "input_admin_password" => "[管理员密码]".into(),
            "run_command" => z_arg("command").to_owned(),
            "upload_file" => format!("{}\n到 {}", z_arg("local_path"), z_arg("remote_path")),
            "download_file" => format!("{}\n到 {}", z_arg("remote_path"), z_arg("local_path")),
            "list_files" | "list_local_files" => z_arg("path").to_owned(),
            "get_task" | "cancel_task" => z_task.map(|c| c.1).unwrap_or_default(),
            "connect" | "reconnect" if c_args.get("files_only").and_then(Value::as_bool) == Some(true) => "仅文件".into(),
            _ => String::new(),
        };
        (z_target, z_info.chars().take(500).collect())
    }

    pub fn data_dir(&self) -> &Path {
        self.store.directory()
    }

    async fn stop_mcp_locked(
        &self,
        c_http: &mut (
            Option<tokio::task::JoinHandle<()>>,
            std::result::Result<String, String>,
        ),
        c_mark_stopped: bool,
    ) {
        if let Some(l_task) = c_http.0.take() {
            l_task.abort();
            let _ = l_task.await;
        }
        crate::mcp::reset_diagnostics();
        if let Ok(mut l_state) = self.state.lock() {
            if c_mark_stopped {
                l_state.mcp_running = false;
            }
            l_state.mcp_clients.clear();
        }
    }

    // 按设置启动、换端口或关闭 MCP 服务, 返回网址或未运行的原因. 先等旧监听任务结束 (端口释放) 再绑定新端口.
    pub async fn apply_mcp(self: &Arc<Self>) -> std::result::Result<String, String> {
        let mut z_http = self.mcp_http.lock().await;
        self.stop_mcp_locked(&mut z_http, false).await;
        let z_settings = self.store.settings_raw();
        let z_result = if !z_settings.mcp_enabled {
            self.cancel_all_mcp_tasks();
            crate::mcp::clear_persisted_sessions(self.data_dir());
            Err("MCP 服务已关闭".into())
        } else {
            match crate::mcp::start_http(self.clone(), z_settings.mcp_port).await {
                Ok((l_url, l_task)) => {
                    z_http.0 = Some(l_task);
                    Ok(l_url)
                }
                Err(err) => Err(format!("{err:#}")),
            }
        };
        self.set_mcp_running(z_result.is_ok());
        z_http.1 = z_result.clone();
        z_result
    }

    // 进程退出前立即停止 MCP 监听并释放端口, 保留持久化会话供下次启动无缝续接.
    pub async fn stop_mcp(&self) {
        let mut z_http = self.mcp_http.lock().await;
        self.stop_mcp_locked(&mut z_http, true).await;
        self.bump_mcp_status();
        z_http.1 = Err("MCP 服务已关闭".into());
    }

    // 设置页修改开关与端口: 只由界面直接调用, 不经 call 分派, MCP 客户端无法改动自己的服务.
    pub async fn set_mcp(self: &Arc<Self>, c_enabled: bool, c_port: u16) -> Result<std::result::Result<String, String>> {
        self.store.set_mcp(c_enabled, c_port)?;
        self.bump_state();
        Ok(self.apply_mcp().await)
    }

    pub async fn mcp_status(&self) -> std::result::Result<String, String> {
        self.mcp_http.lock().await.1.clone()
    }

    fn set_mcp_running(&self, c_running: bool) {
        if let Ok(mut z_state) = self.state.lock() {
            z_state.mcp_running = c_running;
        }
        self.bump_mcp_status();
    }

    // 按分区修订号增量构建桌面界面状态快照: 仅重建变化的分区, 未变分区直接共享 Arc 缓存, 消除 500ms/1s 轮询冗余序列化.
    pub fn state_snapshot(&self) -> Result<UserStateSnapshot> {
        self.refresh_time_revisions();
        let z_rev = self.state_rev.load(Ordering::Acquire);
        let z_conn_rev = self.store.connections_revision();
        let z_proxy_rev = self.store.proxies_revision();
        let z_set_rev = self.store.settings_revision();
        let z_cmd_rev = self.commands.revision();
        let z_sess_rev = self.sessions_rev.load(Ordering::Acquire);
        let z_tasks_rev = self.tasks_rev.load(Ordering::Acquire);
        let z_mcp_rev = self.mcp_status_rev.load(Ordering::Acquire);

        let (
            z_need_conn,
            z_need_proxy,
            z_need_set,
            z_need_cmd,
            z_need_sess,
            z_need_tasks,
            z_need_mcp,
            mut z_conn_list,
        ) = {
            let l_cache = lock_unpoison(&self.state_cache);
            let l_conn = z_conn_rev > l_cache.connections_rev;
            let l_proxy = z_proxy_rev > l_cache.proxies_rev;
            let l_set = z_set_rev > l_cache.settings_key.0 || z_conn_rev > l_cache.settings_key.1;
            let l_cmd = !l_cache.commands_loaded || z_cmd_rev > l_cache.commands_rev;
            let l_sess = z_sess_rev > l_cache.sessions_key.0 || z_conn_rev > l_cache.sessions_key.1;
            let l_tasks = z_tasks_rev > l_cache.tasks_rev;
            let l_mcp = z_mcp_rev > l_cache.mcp_status_rev;
            if !(l_conn || l_proxy || l_set || l_cmd || l_sess || l_tasks || l_mcp) {
                return Ok(UserStateSnapshot {
                    rev: z_rev,
                    connections_rev: l_cache.connections_rev,
                    proxies_rev: l_cache.proxies_rev,
                    settings_rev: l_cache.settings_out_rev,
                    commands_rev: l_cache.commands_out_rev,
                    sessions_rev: l_cache.sessions_out_rev,
                    tasks_rev: l_cache.tasks_rev,
                    mcp_status_rev: l_cache.mcp_status_rev,
                    connections: l_cache.connections_json.clone(),
                    proxies: l_cache.proxies_json.clone(),
                    settings: l_cache.settings_json.clone(),
                    quick_commands: l_cache.quick_commands_json.clone(),
                    command_groups: l_cache.command_groups_json.clone(),
                    quick_commands_error: l_cache.quick_commands_error.clone(),
                    sessions: l_cache.sessions_json.clone(),
                    active_session_id: l_cache.active_session_id.clone(),
                    tasks: l_cache.tasks_json.clone(),
                    mcp_status: l_cache.mcp_status_json.clone(),
                });
            }
            (
                l_conn,
                l_proxy,
                l_set,
                l_cmd,
                l_sess,
                l_tasks,
                l_mcp,
                l_cache.connections_list.clone(),
            )
        };

        let z_new_conn = if z_need_conn {
            let l_list = Arc::new(self.store.list());
            let l_json = Arc::new(serde_json::to_value(&*l_list)?);
            z_conn_list = l_list.clone();
            Some((l_list, l_json))
        } else {
            None
        };

        let z_new_proxy = if z_need_proxy {
            let l_proxies = self
                .store
                .proxies()
                .unwrap_or_default()
                .iter()
                .map(|c| {
                    json!({
                        "id":c.id,"name":c.name,"kind":c.kind,"host":c.host,"port":c.port,"username":c.username,
                        "has_password":crate::config::ConfigStore::proxy_has_password(c)
                    })
                })
                .collect::<Vec<_>>();
            Some(Arc::new(Value::Array(l_proxies)))
        } else {
            None
        };

        let z_new_set = if z_need_set {
            Some(Arc::new(serde_json::to_value(self.store.settings()?)?))
        } else {
            None
        };

        let z_new_cmd: Option<(bool, Arc<Value>, Arc<Value>, Arc<str>)> = if z_need_cmd {
            Some(match self.commands.snapshot() {
                Ok((l_commands, l_groups)) => (
                    true,
                    Arc::new(serde_json::to_value(l_commands)?),
                    Arc::new(serde_json::to_value(l_groups)?),
                    Arc::<str>::from(""),
                ),
                Err(err) => (
                    false,
                    Arc::new(Value::Array(Vec::new())),
                    Arc::new(Value::Array(Vec::new())),
                    Arc::<str>::from(err.to_string()),
                ),
            })
        } else {
            None
        };

        let (z_sess_state, z_task_handles, z_mcp_snapshot) = if z_need_sess || z_need_tasks || z_need_mcp {
            let l_state = lock_unpoison(&self.state);
            let l_sess = z_need_sess.then(|| {
                (
                    l_state.tabs.clone(),
                    l_state.sessions.clone(),
                    l_state.active_session_id.clone(),
                )
            });
            let l_tasks = z_need_tasks.then(|| {
                l_state
                    .tasks
                    .values()
                    .cloned()
                    .collect::<Vec<Arc<TaskHandle>>>()
            });
            let l_mcp = z_need_mcp.then(|| {
                (
                    l_state.mcp_running,
                    l_state
                        .mcp_clients
                        .values()
                        .filter(|c| c.1.elapsed() < Duration::from_secs(15))
                        .map(|c| c.0.clone())
                        .collect::<Vec<_>>(),
                    l_state.mcp_activity.iter().cloned().collect::<Vec<_>>(),
                )
            });
            (l_sess, l_tasks, l_mcp)
        } else {
            (None, None, None)
        };

        let z_new_sess = z_sess_state.map(|(l_tabs, l_sessions, l_active)| {
            let l_conn_map: HashMap<&str, &Connection> =
                z_conn_list.iter().map(|c| (c.id.as_str(), c)).collect();
            let l_json = Arc::new(build_sessions_json(&l_tabs, &l_sessions, &l_conn_map, Actor::User));
            (l_json, l_active)
        });

        let z_new_tasks = z_task_handles.map(|mut l_handles| {
            l_handles.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            let l_vals: Vec<Arc<Value>> = l_handles
                .iter()
                .filter_map(|h| h.summary_arc())
                .collect();
            Arc::new(l_vals)
        });

        let z_new_mcp = z_mcp_snapshot.map(|(l_running, l_clients, l_activity)| {
            Arc::new(json!({
                "running": l_running,
                "clients": l_clients,
                "activity": l_activity.iter().map(|(c_method,c_client,c_detail,c_ok,c_at,c_info,c_error)| json!({"method":c_method,"client":c_client,"detail":c_detail,"ok":c_ok,"at_ms":c_at,"info":c_info,"error":c_error})).collect::<Vec<_>>()
            }))
        });

        let mut z_cache = lock_unpoison(&self.state_cache);
        if let Some((l_list, l_json)) = z_new_conn
            && z_conn_rev > z_cache.connections_rev
        {
            z_cache.connections_rev = z_conn_rev;
            z_cache.connections_list = l_list;
            z_cache.connections_json = l_json;
        }
        if let Some(l_json) = z_new_proxy
            && z_proxy_rev > z_cache.proxies_rev
        {
            z_cache.proxies_rev = z_proxy_rev;
            z_cache.proxies_json = l_json;
        }
        if let Some(l_json) = z_new_set
            && z_set_rev >= z_cache.settings_key.0
            && z_conn_rev >= z_cache.settings_key.1
            && (z_set_rev > z_cache.settings_key.0 || z_conn_rev > z_cache.settings_key.1)
        {
            z_cache.settings_key = (z_set_rev, z_conn_rev);
            z_cache.settings_out_rev = z_cache.settings_out_rev.wrapping_add(1);
            z_cache.settings_json = l_json;
        }
        if let Some((l_loaded, l_cmds, l_groups, l_err)) = z_new_cmd
            && (!z_cache.commands_loaded || z_cmd_rev > z_cache.commands_rev)
        {
            let l_changed = z_cache.commands_out_rev == 0
                || l_loaded != z_cache.commands_loaded
                || z_cmd_rev > z_cache.commands_rev
                || &*z_cache.quick_commands_error != &*l_err;
            z_cache.commands_rev = z_cmd_rev;
            z_cache.commands_loaded = l_loaded;
            z_cache.quick_commands_json = l_cmds;
            z_cache.command_groups_json = l_groups;
            z_cache.quick_commands_error = l_err;
            if l_changed {
                z_cache.commands_out_rev = z_cache.commands_out_rev.wrapping_add(1);
            }
        }
        if let Some((l_json, l_active)) = z_new_sess
            && z_sess_rev >= z_cache.sessions_key.0
            && z_conn_rev >= z_cache.sessions_key.1
            && (z_sess_rev > z_cache.sessions_key.0 || z_conn_rev > z_cache.sessions_key.1)
        {
            z_cache.sessions_key = (z_sess_rev, z_conn_rev);
            z_cache.sessions_out_rev = z_cache.sessions_out_rev.wrapping_add(1);
            z_cache.sessions_json = l_json;
            z_cache.active_session_id = l_active;
        }
        if let Some(l_tasks) = z_new_tasks
            && z_tasks_rev > z_cache.tasks_rev
        {
            z_cache.tasks_rev = z_tasks_rev;
            z_cache.tasks_json = l_tasks;
        }
        if let Some(l_mcp) = z_new_mcp
            && z_mcp_rev > z_cache.mcp_status_rev
        {
            z_cache.mcp_status_rev = z_mcp_rev;
            z_cache.mcp_status_json = l_mcp;
        }

        Ok(UserStateSnapshot {
            rev: z_rev,
            connections_rev: z_cache.connections_rev,
            proxies_rev: z_cache.proxies_rev,
            settings_rev: z_cache.settings_out_rev,
            commands_rev: z_cache.commands_out_rev,
            sessions_rev: z_cache.sessions_out_rev,
            tasks_rev: z_cache.tasks_rev,
            mcp_status_rev: z_cache.mcp_status_rev,
            connections: z_cache.connections_json.clone(),
            proxies: z_cache.proxies_json.clone(),
            settings: z_cache.settings_json.clone(),
            quick_commands: z_cache.quick_commands_json.clone(),
            command_groups: z_cache.command_groups_json.clone(),
            quick_commands_error: z_cache.quick_commands_error.clone(),
            sessions: z_cache.sessions_json.clone(),
            active_session_id: z_cache.active_session_id.clone(),
            tasks: z_cache.tasks_json.clone(),
            mcp_status: z_cache.mcp_status_json.clone(),
        })
    }

    fn state_json(&self, c_actor: Actor) -> Result<Value> {
        if c_actor == Actor::User {
            let z_snap = self.state_snapshot()?;
            let z_tasks: Vec<Value> = z_snap.tasks.iter().map(|c| (**c).clone()).collect();
            return Ok(json!({
                "connections": (*z_snap.connections).clone(),
                "sessions": (*z_snap.sessions).clone(),
                "tasks": z_tasks,
                "active_session_id": z_snap.active_session_id,
                "quick_commands": (*z_snap.quick_commands).clone(),
                "quick_commands_error": &*z_snap.quick_commands_error,
                "settings": (*z_snap.settings).clone(),
                "proxies": (*z_snap.proxies).clone(),
                "command_groups": (*z_snap.command_groups).clone(),
                "mcp_status": (*z_snap.mcp_status).clone(),
            }));
        }
        let z_connections = self.store.list();
        // 仅在全局状态锁内克隆轻量索引与 Arc 句柄, 将全部 JSON 序列化、监控快照与任务排序移出锁外.
        let (z_tabs, z_session_map, mut z_task_handles, z_active_raw) = {
            let z_state = lock_unpoison(&self.state);
            (
                z_state.tabs.clone(),
                z_state.sessions.clone(),
                z_state.tasks.values().cloned().collect::<Vec<Arc<TaskHandle>>>(),
                z_state.active_session_id.clone(),
            )
        };
        let z_conn_map: HashMap<&str, &Connection> = z_connections.iter().map(|c| (c.id.as_str(), c)).collect();
        let sessions = build_sessions_json(&z_tabs, &z_session_map, &z_conn_map, Actor::Mcp);
        // 先按无锁时间戳倒序排序并筛选前 200 条再序列化, 2500 条历史任务时跳过多达 2300 次无效 JSON 构造.
        z_task_handles.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        const MCP_MAX_STATE_TASKS: usize = 200;
        let mut z_tasks_total = 0usize;
        let mut z_active_tasks: Vec<(usize, Value)> = Vec::new();
        let mut z_done_tasks: Vec<(usize, Value)> = Vec::new();
        for (l_idx, l_handle) in z_task_handles.iter().enumerate() {
            let Ok(l_task) = l_handle.task.lock() else { continue };
            if !z_conn_map
                .get(l_task.connection.id.as_str())
                .is_some_and(|c| mcp_permits(c, &l_task.connection))
            {
                continue;
            }
            z_tasks_total += 1;
            let l_is_active = l_task.is_active();
            let l_need_serialize = if l_is_active {
                z_active_tasks.len() < MCP_MAX_STATE_TASKS
            } else {
                z_active_tasks.len() + z_done_tasks.len() < MCP_MAX_STATE_TASKS
            };
            if !l_need_serialize {
                continue;
            }
            let mut l_summary = task_summary(&l_task);
            // 命令最长 16 KiB, 200 条历史会超过 MCP 结果上限而让 state 整体失败; MCP 只给摘要, 完整内容用 get_task.
            if l_task.label.len() > 256 {
                l_summary["label"] = json!(format!("{}…", &l_task.label[..l_task.label.floor_char_boundary(256)]));
            }
            if l_is_active {
                z_active_tasks.push((l_idx, l_summary));
            } else {
                z_done_tasks.push((l_idx, l_summary));
            }
        }
        let z_tasks_truncated = z_tasks_total > MCP_MAX_STATE_TASKS;
        let tasks: Vec<Value> = if z_tasks_truncated {
            let l_rest = MCP_MAX_STATE_TASKS.saturating_sub(z_active_tasks.len());
            z_active_tasks
                .into_iter()
                .chain(z_done_tasks.into_iter().take(l_rest))
                .map(|(_, v)| v)
                .collect()
        } else {
            z_active_tasks.extend(z_done_tasks);
            z_active_tasks.sort_by_key(|(idx, _)| *idx);
            z_active_tasks.into_iter().map(|(_, v)| v).collect()
        };
        // 当前标签已断开 (只剩标签) 时按标签记录的连接判断授权, 与上面 sessions 列出的离线标签一致.
        let active = z_active_raw.filter(|id| {
            match z_session_map.get(id.as_str()) {
                Some(l_session) => z_conn_map
                    .get(l_session.connection.id.as_str())
                    .is_some_and(|c| mcp_permits(c, &l_session.connection)),
                None => z_tabs
                    .iter()
                    .find(|c| c.id == *id)
                    .and_then(|c| c.connection_id.as_deref())
                    .and_then(|l_id| z_conn_map.get(l_id).copied())
                    .is_some_and(|c| c.mcp_allowed),
            }
        });
        let z_connections: Vec<_> = z_connections
            .into_iter()
            .filter(|c| c.mcp_allowed)
            .collect();
        // MCP 只需连接、会话和任务; 设置与常用命令属于界面数据.
        let mut z_result = json!({"connections":z_connections,"sessions":sessions,"tasks":tasks,"active_session_id":active});
        if z_tasks_truncated {
            z_result["tasks_truncated"] = json!(true);
            z_result["tasks_total"] = json!(z_tasks_total);
        }
        // 未授权的连接对 AI 完全不可见, 列表为空时说明原因, 避免 AI 误判为通信或同步故障.
        if z_connections.is_empty() {
            z_result["hint"] = json!("用户尚未授权任何连接给 MCP. 请用户在 HiPShell 连接编辑中勾选“允许 MCP 使用此连接”后再调用 state.");
        }
        Ok(z_result)
    }

    // 按参数取会话. 界面对列表中的文件发起操作时带上 _link (所展示列表所属连接的代次): 标签已重连就拒绝,
    // 每次查找都核对, 旧列表上的操作和重试都不会落到新连接上. 没带时 (MCP、终端操作) 不核对.
    fn session_args(&self, c_args: &Value, c_actor: Actor) -> Result<Arc<LiveSession>> {
        let z_session = self.session(required_string(c_args, "session_id")?, c_actor)?;
        if let Some(l_link) = c_args.get("_link").and_then(Value::as_u64) {
            ensure!(z_session.link == l_link, "标签已重新连接, 请刷新");
        }
        Ok(z_session)
    }
    fn session(&self, c_id: &str, c_actor: Actor) -> Result<Arc<LiveSession>> {
        let z_session = lock_unpoison(&self.state)
            .sessions
            .get(c_id)
            .cloned()
            .context("会话不存在")?;
        if c_actor == Actor::Mcp {
            ensure!(self.mcp_permitted(&z_session.connection), "此连接未授权 MCP");
        }
        Ok(z_session)
    }
    fn mcp_permitted(&self, c_opened: &Connection) -> bool {
        self.store.get(&c_opened.id).is_ok_and(|c| mcp_permits(&c, c_opened))
    }
    fn task_handle(&self, c_id: &str, c_actor: Actor) -> Result<Arc<TaskHandle>> {
        let z_handle = {
            let l_state = lock_unpoison(&self.state);
            l_state.tasks.get(c_id).cloned().context("任务不存在")?
        };
        if c_actor == Actor::Mcp {
            let l_conn = lock_unpoison(&z_handle.task).connection.clone();
            ensure!(self.mcp_permitted(&l_conn), "此连接未授权 MCP");
        }
        Ok(z_handle)
    }
    fn task(&self, c_id: &str, c_actor: Actor) -> Result<Arc<Mutex<Task>>> {
        Ok(self.task_handle(c_id, c_actor)?.task.clone())
    }
}

fn build_sessions_json(
    c_tabs: &[ConnectionTab],
    c_session_map: &HashMap<String, Arc<LiveSession>>,
    c_conn_map: &HashMap<&str, &Connection>,
    c_actor: Actor,
) -> Value {
    let mut z_sessions = Vec::with_capacity(c_tabs.len());
    for z_tab in c_tabs {
        let Some(session) = c_session_map.get(&z_tab.id) else {
            let z_conn = z_tab
                .connection_id
                .as_deref()
                .and_then(|c| c_conn_map.get(c).copied());
            let z_empty = z_conn.is_none();
            // 已断开只剩标签的会话: MCP 也能看到已授权连接的标签, 才能用 reconnect 在原标签重连.
            if c_actor == Actor::User || z_conn.is_some_and(|c| c.mcp_allowed) {
                z_sessions.push(json!({"session_id":z_tab.id,"connection_id":z_conn.map(|c|c.id.as_str()),"name":z_conn.map(|c|c.name.as_str()).unwrap_or("快速连接"),"host":z_conn.map(|c|c.host.as_str()).unwrap_or(""),"group":z_conn.map(|c|c.group.as_str()).unwrap_or(""),"status":if z_empty{"empty"}else{"disconnected"},"empty":z_empty}));
            }
            continue;
        };
        let z_allowed = c_conn_map
            .get(session.connection.id.as_str())
            .is_some_and(|c| mcp_permits(c, &session.connection));
        if c_actor == Actor::Mcp && !z_allowed {
            continue;
        }
        let trust = session.trust.lock().ok().and_then(|p| {
            p.as_ref()
                .map(|t| json!({"fingerprint":t.fingerprint,"changed":t.changed}))
        });
        // 提示与请求标识在同一把锁内一起取, 保证属于同一轮.
        let (auth_id, prompts) = session
            .auth_answers
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|c| (Some(c.0.clone()), c.1.clone())))
            .unwrap_or_default();
        // MCP 返回轻量标量监控摘要; 桌面端改由 Backend::monitor_snapshot 强类型零 JSON 直读, 避免多标签并发采样反复拷贝监控大对象.
        let monitor = (c_actor == Actor::Mcp).then(|| {
            session
                .monitor
                .lock()
                .ok()
                .and_then(|m| m.as_ref().map(|l_data| mcp_monitor_summary(l_data)))
        }).flatten();
        let z_owner = session
            .lease
            .lock()
            .ok()
            .and_then(|l| l.as_ref().map(|l| l.until > Instant::now()))
            .unwrap_or(false)
            && z_allowed;
        let z_latency = session.latency_ms.load(Ordering::Relaxed);
        let z_group = c_conn_map
            .get(session.connection.id.as_str())
            .map(|c| c.group.as_str())
            .unwrap_or(session.connection.group.as_str());
        let z_disconnect_detail = (c_actor == Actor::User)
            .then(|| session.main_link.detail())
            .flatten();
        let z_reconnect = lock_unpoison(&session.reconnect_state).clone();
        let z_cwd = lock_unpoison(&session.cwd).clone();
        z_sessions.push(json!({"session_id":session.id,"link":session.link,"terminal":session.terminal_gen.load(Ordering::Acquire),"connection_id":session.connection.id,"name":session.connection.name,"host":session.connection.host,"group":z_group,"status":session.status.lock().map(|s|s.clone()).unwrap_or_default(),"shell":session.shell.load(Ordering::Acquire),"empty":false,"owner":if z_owner{"mcp"}else{"user"},"trust":trust,"auth_prompts":prompts,"auth_id":auth_id,"monitor":monitor,"latency_ms":(z_latency >= 0).then_some(z_latency),"disconnect_detail":z_disconnect_detail,"reconnecting":z_reconnect.active,"reconnect_attempt":z_reconnect.attempt,"reconnect_max":z_reconnect.max_attempts,"reconnect_next_ms":z_reconnect.next_retry_at_ms,"cwd":z_cwd}));
    }
    Value::Array(z_sessions)
}

fn apply_progress_update(
    c_task: &mut Task,
    c_update: ProgressUpdate,
    c_via_main: bool,
    c_directory: bool,
    c_has_data_progress: Option<&AtomicBool>,
) {
    c_task.bytes = c_update.reported_bytes;
    if c_directory {
        if c_update.total_bytes > 0 {
            c_task.total = Some(c_update.total_bytes.max(c_update.reported_bytes));
        }
    } else {
        c_task.total = Some(c_update.total_bytes);
    }
    c_task.via_main_link = c_via_main;
    c_task.last_progress_at = Instant::now();
    if c_update.is_data {
        if let Some(l_flag) = c_has_data_progress {
            l_flag.store(true, Ordering::Release);
        }
        ensure_task_running_locked(c_task);
        c_task.speed_bytes_per_sec = c_update.speed_bytes_per_sec;
    } else {
        c_task.speed_bytes_per_sec = 0;
    }
    c_task.bump();
}

// 目录级快照仅同步文件计数、当前文件、总字节与运行态, 不覆写已由数据回调维护的瞬时速率与 last_progress_at,
// 避免与 ProgressSink 速率和 task_summary 衰减叠加造成双衰减; 仅在可见字段变化时 bump.
fn apply_directory_progress_snapshot(
    c_task: &mut Task,
    c_snap: DirectoryProgressSnapshot,
    c_via_main: bool,
    c_has_data_progress: bool,
) -> bool {
    let mut z_changed = false;
    let z_was_running = c_task.status == "running";
    ensure_task_running_locked(c_task);
    if !z_was_running && c_task.status == "running" {
        z_changed = true;
    }
    let z_files_total = c_snap.files_total as u64;
    let z_files_done = c_snap.files_done as u64;
    let z_files_failed = c_snap.files_failed as u64;
    if c_task.files_total != z_files_total {
        c_task.files_total = z_files_total;
        z_changed = true;
    }
    if c_task.files_done != z_files_done {
        c_task.files_done = z_files_done;
        z_changed = true;
    }
    if c_task.files_failed != z_files_failed {
        c_task.files_failed = z_files_failed;
        z_changed = true;
    }
    if !c_snap.current_file.is_empty() && c_task.current != c_snap.current_file {
        c_task.current = c_snap.current_file;
        z_changed = true;
    }
    let z_bytes = if c_has_data_progress {
        c_task.bytes.max(c_snap.bytes_done)
    } else {
        c_snap.bytes_done
    };
    if c_task.bytes != z_bytes {
        c_task.bytes = z_bytes;
        z_changed = true;
    }
    let z_total = Some(c_snap.bytes_total.max(z_bytes));
    if c_task.total != z_total {
        c_task.total = z_total;
        z_changed = true;
    }
    if c_task.via_main_link != c_via_main {
        c_task.via_main_link = c_via_main;
        z_changed = true;
    }
    if !c_has_data_progress && c_task.speed_bytes_per_sec == 0 && c_snap.speed_bytes_per_sec > 0 {
        c_task.speed_bytes_per_sec = c_snap.speed_bytes_per_sec;
        c_task.last_progress_at = Instant::now();
        z_changed = true;
    }
    if z_changed {
        c_task.bump();
    }
    z_changed
}

fn make_progress_sink(
    c_initial_total: u64,
    c_task: Arc<Mutex<Task>>,
    c_hub: Arc<SessionTransferHub>,
    c_directory: bool,
    c_has_data_progress: Option<Arc<AtomicBool>>,
) -> Arc<ProgressSink> {
    Arc::new(ProgressSink::new(
        c_initial_total,
        Arc::new(move |update: ProgressUpdate| {
            let l_via_main = c_hub.is_using_main_link();
            if let Ok(mut t) = c_task.lock() {
                apply_progress_update(
                    &mut t,
                    update,
                    l_via_main,
                    c_directory,
                    c_has_data_progress.as_deref(),
                );
            }
        }),
    ))
}

enum TaskSpec {
    Command {
        command: String,
        timeout: u64,
        max_output: usize,
    },
    Transfer {
        upload: bool,
        local: PathBuf,
        remote: String,
        overwrite: bool,
        total: Option<u64>,
        directory: bool,
    },
}
#[derive(Serialize)]
struct TaskView {
    task_id: String,
    session_id: String,
    connection_id: String,
    created_at_ms: u64,
    source: String,
    client: String,
    kind: String,
    label: String,
    local: String,
    started_at_ms: Option<u64>,
    finished_at_ms: Option<u64>,
    status: String,
    bytes: u64,
    total: Option<u64>,
    speed_bytes_per_sec: u64,
    directory: bool,
    files_done: u64,
    files_failed: u64,
    files_total: u64,
    current: String,
    file_bytes: u64,
    file_total: u64,
    main_link: bool,
    stdout: String,
    stderr: String,
    truncated: bool,
    exit_code: Option<i32>,
    error: Option<String>,
    transfer_retries: u32,
    last_transfer_error: Option<String>,
}
impl From<&Task> for TaskView {
    fn from(t: &Task) -> Self {
        let mut z_stdout = t.stdout.clone();
        let z_diagnostics = t.transfer_diagnostics.as_ref().map_or("", |(_, c)| c.as_str());
        if !z_diagnostics.is_empty() {
            if !z_stdout.is_empty() {
                z_stdout.push('\n');
            }
            z_stdout.push_str(z_diagnostics);
        }
        Self {
            task_id: t.task_id.clone(),
            session_id: t.session_id.clone(),
            connection_id: t.connection.id.clone(),
            created_at_ms: t.created_at_ms,
            source: t.source.clone(),
            client: t.client.clone(),
            kind: t.kind.clone(),
            label: t.label.clone(),
            local: t.local.clone(),
            started_at_ms: t.started_at_ms,
            finished_at_ms: t.finished_at_ms,
            status: task_status(t).into(),
            bytes: t.bytes,
            total: t.total,
            speed_bytes_per_sec: current_speed(t),
            directory: t.directory,
            files_done: t.files_done,
            files_failed: t.files_failed,
            files_total: t.files_total,
            current: t.current.clone(),
            file_bytes: t.file_bytes,
            file_total: t.file_total,
            main_link: t.via_main_link,
            stdout: z_stdout,
            stderr: t.stderr.clone(),
            truncated: t.truncated,
            exit_code: t.exit_code,
            error: t.error.clone(),
            transfer_retries: t.transfer_retries,
            last_transfer_error: t.last_transfer_error.clone(),
        }
    }
}

impl client::Handler for SshHandler {
    type Error = russh::Error;
    // 主连接和传输连接各自记下收到业务数据、密钥交换与断开信息.
    async fn data(&mut self, _c_channel: russh::ChannelId, _c_data: &[u8], _c_session: &mut client::Session) -> std::result::Result<(), Self::Error> {
        self.link.mark_data();
        Ok(())
    }
    async fn extended_data(&mut self, _c_channel: russh::ChannelId, _c_ext: u32, _c_data: &[u8], _c_session: &mut client::Session) -> std::result::Result<(), Self::Error> {
        self.link.mark_data();
        Ok(())
    }
    async fn kex_done(&mut self, _c_shared_secret: Option<&[u8]>, c_names: &russh::Names, c_session: &mut client::Session) -> std::result::Result<(), Self::Error> {
        self.link.mark_kex(c_names, c_session.remote_sshid());
        Ok(())
    }
    // 记录断开原因与诊断快照; 返回值与库默认实现一致. 本端主动关闭也会走到这里, 但 user_closed 已置位, 不写入断连日志.
    async fn disconnected(&mut self, c_reason: client::DisconnectReason<Self::Error>) -> std::result::Result<(), Self::Error> {
        let (z_summary, z_raw, z_result) = match c_reason {
            client::DisconnectReason::ReceivedDisconnect(l_info) => {
                let l_msg = safe_error(&l_info.message);
                (
                    format!("服务器断开 ({:?}) {l_msg}", l_info.reason_code),
                    format!("ReceivedDisconnect({:?}: {l_msg})", l_info.reason_code),
                    Ok(()),
                )
            }
            client::DisconnectReason::Error(err) => {
                let (l_summary, l_raw) = describe_ssh_error(&err);
                (l_summary, l_raw, Err(err))
            }
        };
        record_link_disconnect(
            &self.link,
            self.store.directory(),
            &self.target,
            false,
            &z_summary,
            &z_raw,
        );
        z_result
    }
    async fn check_server_key(
        &mut self,
        c_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let z_fingerprint = match c_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                keys::PublicKey::from(cert.public_key().clone())
                    .fingerprint(HashAlg::Sha256)
                    .to_string()
            }
        };
        // 自动重连与独立传输连接直接核对已确认指纹, 无需依赖旧会话存活或弹窗.
        if let Some(l_confirmed) = self.confirmed_fingerprint.as_deref() {
            let l_match = l_confirmed == z_fingerprint.as_str();
            if !l_match && let Some(l_flag) = &self.host_key_mismatch {
                l_flag.store(true, Ordering::Release);
            }
            return Ok(l_match);
        }
        let Some(session) = self.session.upgrade() else {
            return Ok(false);
        };
        if session.actor == Actor::Mcp
            && !self.store.get(&session.connection.id).is_ok_and(|c| mcp_permits(&c, &session.connection))
        {
            return Ok(false);
        }
        // 本会话已确认过主机指纹 (主连接密钥重协商): 直接在内存核对,
        // 避免"本次信任"在重协商时改写在线状态并弹窗卡死, 重协商期间指纹变化则立即拒绝.
        if let Some(l_confirmed) = lock_unpoison(&session.host_fingerprint).as_deref() {
            let l_match = l_confirmed == z_fingerprint.as_str();
            if !l_match && let Some(l_flag) = &self.host_key_mismatch {
                l_flag.store(true, Ordering::Release);
            }
            return Ok(l_match);
        }
        let z_known = self
            .store
            .known_host(&session.connection.host, session.connection.port)
            .ok()
            .flatten();
        if z_known.as_deref() == Some(z_fingerprint.as_str()) {
            *lock_unpoison(&session.host_fingerprint) = Some(z_fingerprint);
            return Ok(true);
        }
        let (tx, rx) = oneshot::channel();
        let changed = z_known.is_some();
        if let Ok(mut trust) = session.trust.lock() {
            *trust = Some(TrustPrompt {
                fingerprint: z_fingerprint.clone(),
                changed,
                answer: tx,
            });
        }
        struct TrustWaitGuard<'a>(&'a AtomicBool);
        impl Drop for TrustWaitGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        session.trust_waiting.store(true, Ordering::Release);
        let _z_wait_guard = TrustWaitGuard(&session.trust_waiting);
        set_status(&session, "host_key_confirmation".into());
        match tokio::time::timeout(Duration::from_secs(120), rx).await {
            Ok(Ok(accepted)) => {
                let z_accepted = accepted
                    && (session.actor != Actor::Mcp
                        || self.store.get(&session.connection.id).is_ok_and(|c| mcp_permits(&c, &session.connection)));
                if z_accepted {
                    *lock_unpoison(&session.host_fingerprint) = Some(z_fingerprint);
                }
                Ok(z_accepted)
            }
            _ => {
                if let Ok(mut trust) = session.trust.lock() {
                    trust.take();
                }
                session.bump_state();
                Ok(false)
            }
        }
    }
}

fn require_user(c_actor: Actor) -> Result<()> {
    ensure!(c_actor == Actor::User, "此操作仅限用户");
    Ok(())
}
// MCP 授权同时核对会话实际登录的身份: 连接改了主机、端口、用户或代理后重新授权, 不连带授权仍在线的旧身份会话和任务.
fn mcp_permits(c_current: &Connection, c_opened: &Connection) -> bool {
    c_current.mcp_allowed
        && c_current.id == c_opened.id
        && c_current.host == c_opened.host
        && c_current.port == c_opened.port
        && c_current.username == c_opened.username
        && c_current.proxy_id == c_opened.proxy_id
}
fn authorize(c_connection: &Connection, c_actor: Actor) -> Result<()> {
    if c_actor == Actor::Mcp {
        ensure!(c_connection.mcp_allowed, "此连接未授权 MCP");
    }
    Ok(())
}
// MCP state 仅返回轻量标量监控摘要, 不携带大体积网卡历史数组与进程列表.
fn mcp_monitor_summary(c_monitor: &MonitorData) -> Value {
    json!({
        "cpu_percent": c_monitor.cpu_percent,
        "memory_used_bytes": c_monitor.memory_used_bytes,
        "memory_total_bytes": c_monitor.memory_total_bytes,
        "swap_used_bytes": c_monitor.swap_used_bytes,
        "swap_total_bytes": c_monitor.swap_total_bytes,
        "memory_cache_bytes": c_monitor.memory_cache_bytes,
        "rx_bytes_per_sec": c_monitor.rx_bytes_per_sec,
        "tx_bytes_per_sec": c_monitor.tx_bytes_per_sec,
        "error": c_monitor.error,
    })
}

// POSIX 单引号安全转义: 单引号内所有元字符均按字面解释, 仅把单引号替换为 '\''.
fn posix_single_quote(c_text: &str) -> String {
    let mut z_out = String::with_capacity(c_text.len() + 2);
    z_out.push('\'');
    for l_ch in c_text.chars() {
        if l_ch == '\'' {
            z_out.push_str("'\\''");
        } else {
            z_out.push(l_ch);
        }
    }
    z_out.push('\'');
    z_out
}

// 构造经 sh -s 执行的分批 rm -rf 脚本: 输出就绪标记以便区分 sh 启动失败 (回退 SFTP) 与真实 rm 报错, 分批规避 BSD/macOS ARG_MAX.
fn build_posix_rm_script(c_paths: &[&str]) -> String {
    let mut z_script = String::from("LC_ALL=C; export LC_ALL\nprintf 'HIPSSH_RM_READY\\n'\n");
    let mut z_line = String::from("rm -rf --");
    let mut z_count = 0usize;
    for &l_path in c_paths {
        let l_quoted = posix_single_quote(l_path);
        if z_count > 0 && (z_count >= 64 || z_line.len() + l_quoted.len() + 1 > 32 * 1024) {
            z_line.push_str(" || exit $?\n");
            z_script.push_str(&z_line);
            z_line.clear();
            z_line.push_str("rm -rf --");
            z_count = 0;
        }
        z_line.push(' ');
        z_line.push_str(&l_quoted);
        z_count += 1;
    }
    if z_count > 0 {
        z_line.push_str(" || exit $?\n");
        z_script.push_str(&z_line);
    }
    z_script
}

// 构造经 sh -s 执行的副本脚本: 复制前复核目标路径 (含悬空符号链接) 不存在, 避免 cp 拷入同名目录或依赖 GNU 专属 -n.
fn build_posix_cp_script(c_source: &str, c_target: &str) -> String {
    format!(
        "LC_ALL=C; export LC_ALL\nsrc={}\ndst={}\nif [ -e \"$dst\" ] || [ -L \"$dst\" ]; then exit 17; fi\nexec cp -a -- \"$src\" \"$dst\"\n",
        posix_single_quote(c_source),
        posix_single_quote(c_target),
    )
}

fn is_exec_unavailable_error(c_err: &anyhow::Error) -> bool {
    let z_msg = format!("{c_err:#}");
    z_msg.contains("服务器拒绝执行命令")
        || z_msg.contains("服务器未允许执行命令")
        || z_msg.contains("发送命令输入失败")
}

// 按会话当前 DECCKM (application_cursor) 模式将 MCP 方向键转换为标准转义序列.
fn mcp_cursor_sequence(c_dir: &str, c_application_cursor: bool) -> Result<&'static str> {
    match (c_dir, c_application_cursor) {
        ("up", false) => Ok("\u{1b}[A"),
        ("down", false) => Ok("\u{1b}[B"),
        ("right", false) => Ok("\u{1b}[C"),
        ("left", false) => Ok("\u{1b}[D"),
        ("up", true) => Ok("\u{1b}OA"),
        ("down", true) => Ok("\u{1b}OB"),
        ("right", true) => Ok("\u{1b}OC"),
        ("left", true) => Ok("\u{1b}OD"),
        _ => bail!("不支持的按键"),
    }
}

// 迭代剥离括号粘贴结束标记, 防止嵌套串 (\x1b[\x1b[201~201~) 经单趟替换重新拼出结束标记.
fn strip_bracketed_paste_end(c_text: &str) -> String {
    let mut z_clean = c_text.to_owned();
    while z_clean.contains("\u{1b}[201~") {
        z_clean = z_clean.replace("\u{1b}[201~", "");
    }
    z_clean
}
// 等待通道请求 (PTY、Shell) 的答复, 期间到达的输出暂存 (合计最多 1 MiB, 超出丢弃). 返回服务器是否同意.
async fn channel_reply(c_channel: &mut russh::Channel<client::Msg>, c_early: &mut Vec<Vec<u8>>, c_early_bytes: &mut usize) -> Result<bool> {
    loop {
        match c_channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(true),
            Some(ChannelMsg::Failure) => return Ok(false),
            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                *c_early_bytes += data.len();
                if *c_early_bytes <= 1024 * 1024 { c_early.push(data.to_vec()); }
            }
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => bail!("终端通道已被服务器关闭"),
            Some(_) => {}
        }
    }
}
// 执行命令并收集输出, 返回 (标准输出, 标准错误前 4KiB, 退出码); 标准输出超过 c_limit 时报错.
// 输入与读取同时进行: 先写完再读时, 远端边读边输出会塞满通道队列, russh 主循环随之停止收包, 整条连接卡住.
async fn exec_collect(c_channel: &mut ClosingChannel, c_command: &str, c_input: &[u8], c_limit: usize) -> Result<(Vec<u8>, Vec<u8>, Option<u32>)> {
    c_channel.exec(true, c_command).await.context("服务器未允许执行命令")?;
    let mut z_writer = c_channel.make_writer();
    // 写完输入后关闭写端 (发送 EOF), 读取 stdin 的命令才会结束.
    let z_send = async move {
        z_writer.write_all(c_input).await?;
        z_writer.shutdown().await
    };
    tokio::pin!(z_send);
    let mut z_sent = false;
    let (mut z_stdout, mut z_stderr, mut z_code) = (Vec::new(), Vec::new(), None);
    loop {
        tokio::select! {
            l_result = &mut z_send, if !z_sent => {
                z_sent = true;
                l_result.context("发送命令输入失败")?;
            }
            l_message = c_channel.wait() => match l_message {
                Some(ChannelMsg::Data { data }) => {
                    ensure!(z_stdout.len() + data.len() <= c_limit, "命令输出超过 {} KiB 上限", c_limit / 1024);
                    z_stdout.extend_from_slice(&data);
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    let l_room = 4096usize.saturating_sub(z_stderr.len());
                    z_stderr.extend_from_slice(&data[..data.len().min(l_room)]);
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => z_code = Some(exit_status),
                // exec 请求要求答复: 服务器拒绝但保留通道时立即报错, 不等到外层超时.
                Some(ChannelMsg::Failure) => bail!("服务器拒绝执行命令"),
                Some(_) => {}
                None => break,
            }
        }
    }
    Ok((z_stdout, z_stderr, z_code))
}

fn string_arg(c_args: &Value, c_key: &str) -> String {
    c_args.get(c_key).and_then(Value::as_str).unwrap_or("").to_owned()
}
fn required_string<'a>(c_args: &'a Value, c_key: &str) -> Result<&'a str> {
    c_args
        .get(c_key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("缺少参数 {c_key}"))
}

fn validate_remote_file_path(c_path: &str) -> Result<()> {
    transfer::directory::validate_remote_file_path(c_path)
}

fn validate_new_remote_name(c_name: &str) -> Result<()> {
    ensure!(
        c_name.len() <= 255
            && !c_name.trim().is_empty()
            && !matches!(c_name, "." | "..")
            && !c_name.contains('/')
            && !c_name.chars().any(char::is_control),
        "新名称不能为空、为.或..、含路径分隔符或控制字符, 且最多255字节"
    );
    Ok(())
}

fn bounded_u16(c_args: &Value, c_key: &str, c_default: u16, c_min: u16, c_max: u16) -> u16 {
    c_args
        .get(c_key)
        .and_then(Value::as_u64)
        .map(|n| n.clamp(c_min as u64, c_max as u64) as u16)
        .unwrap_or(c_default)
}
fn set_status(c_session: &LiveSession, c_status: String) {
    if let Ok(mut s) = c_session.status.lock() {
        *s = c_status;
    }
    c_session.bump_state();
}
// 终端结束但连接保留: 释放输入通道 (写入任务随之退出), 清空画面; 界面居中显示提示, 这里只写入失败原因.
// 装好终端的关闭信号. 调用方持 terminal_tx 锁并同时标记终端已打开, 与 close_terminal 互斥.
fn install_shell_stop(c_session: &LiveSession) -> oneshot::Receiver<()> {
    let (z_tx, z_rx) = oneshot::channel();
    *lock_unpoison(&c_session.shell_stop) = Some(z_tx);
    z_rx
}
// 清理完成后才标记终端已关闭: 先标记时并发的 open_terminal 会装好新终端的输入与尺寸通道, 随后又被这里取走.
// 请求远端整屏重绘: 先通知远端尺寸少一列, 300 毫秒后恢复为本地当前尺寸. 两次尺寸确实变化才会触发 SIGWINCH,
// 间隔让写入任务把两次分别发出 (尺寸通道只保留最新值). 期间用户调整尺寸时以用户的为准.
fn request_redraw(c_session: &Arc<LiveSession>, c_size: (u16, u16)) {
    let (z_rows, z_cols) = c_size;
    let z_nudge = if z_cols > 1 { z_cols - 1 } else { z_cols + 1 };
    let z_sent = lock_unpoison(&c_session.resize_tx).as_ref().map(|c| c.send_replace((z_rows, z_nudge)));
    if z_sent.is_none() {
        return;
    }
    let z_session = c_session.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let l_size = screen_size(lock_unpoison(&z_session.terminal).parser.screen());
        if let Some(l_tx) = lock_unpoison(&z_session.resize_tx).as_ref() {
            l_tx.send_replace(l_size);
        }
    });
}

fn shell_closed(c_session: &LiveSession, c_notice: &str) {
    lock_unpoison(&c_session.terminal_tx).take();
    lock_unpoison(&c_session.resize_tx).take();
    c_session.shell_ready.store(false, Ordering::Release);
    stop_monitor(c_session);
    // 常规 Shell 退出或断连前短暂 EOF 不再抹空屏幕与历史, 保留现场报错与自动重连移交历史; 仅带失败提示 (如终端打开失败) 时覆写提示画面.
    {
        let mut z_term = lock_unpoison(&c_session.terminal);
        if c_notice.is_empty() {
            z_term.parser.process(b"\x1b[?25l");
            z_term.seq = z_term.seq.wrapping_add(1);
        } else {
            z_term.reset_screen();
            z_term.cwd_dirty = false;
            z_term.parser.process(format!("\x1b[?25l\x1b[2m{c_notice}\x1b[0m").as_bytes());
        }
        c_session.sync_terminal_meta(&z_term, true);
    }
    c_session.shell.store(false, Ordering::Release);
    c_session.bump_state();
}

enum MonitorSyncAction {
    Start {
        generation: u64,
        stop_rx: oneshot::Receiver<()>,
        fg_rx: tokio::sync::watch::Receiver<bool>,
    },
    Running {
        active_changed: bool,
    },
}

fn ensure_monitor(c_session: &LiveSession, c_active: bool) -> MonitorSyncAction {
    let mut l_ctrl = lock_unpoison(&c_session.monitor_ctrl);
    let l_active_changed = l_ctrl.active != c_active;
    l_ctrl.active = c_active;
    if c_session.monitor_unsupported.load(Ordering::Acquire) {
        return MonitorSyncAction::Running {
            active_changed: l_active_changed,
        };
    }
    if let Some((_, l_fg_tx)) = &l_ctrl.running {
        // 持 monitor_ctrl 锁内直接写入非阻塞 watch 通道, 保证 active 与远端采集模式严格原子一致.
        let _ = l_fg_tx.send_if_modified(|c| {
            if *c == c_active {
                false
            } else {
                *c = c_active;
                true
            }
        });
        return MonitorSyncAction::Running {
            active_changed: l_active_changed,
        };
    }
    l_ctrl.generation = l_ctrl.generation.wrapping_add(1);
    let (l_stop_tx, l_stop_rx) = oneshot::channel();
    let (l_fg_tx, l_fg_rx) = tokio::sync::watch::channel(c_active);
    l_ctrl.running = Some((l_stop_tx, l_fg_tx));
    MonitorSyncAction::Start {
        generation: l_ctrl.generation,
        stop_rx: l_stop_rx,
        fg_rx: l_fg_rx,
    }
}

fn spawn_monitor(
    c_session: Arc<LiveSession>,
    c_gen: u64,
    c_stop_rx: oneshot::Receiver<()>,
    c_fg_rx: tokio::sync::watch::Receiver<bool>,
) {
    let z_session = Arc::downgrade(&c_session);
    tokio::spawn(async move {
        monitor_loop(z_session.clone(), c_gen, c_stop_rx, c_fg_rx).await;
        if let Some(l_session) = z_session.upgrade() {
            let mut l_ctrl = lock_unpoison(&l_session.monitor_ctrl);
            if l_ctrl.generation == c_gen {
                l_ctrl.running = None;
            }
            // 停流收尾时若已无新监控接替、非最小化保鲜且非不支持状态, 清空旧采样, 防止在途包残留过期数据.
            if l_ctrl.running.is_none()
                && !l_session.monitor_preserve.load(Ordering::Acquire)
                && !l_session.monitor_unsupported.load(Ordering::Acquire)
            {
                let l_had = {
                    let mut l_mon = lock_unpoison(&l_session.monitor);
                    let l_had = l_mon.take().is_some();
                    if l_had {
                        l_session.monitor_rev.fetch_add(1, Ordering::Release);
                    }
                    l_had
                };
                if l_had && l_ctrl.active {
                    l_session.active_monitor_rev.fetch_add(1, Ordering::Release);
                }
            }
        }
    });
}

fn disarm_monitor(c_session: &LiveSession, c_active: Option<bool>) -> (Option<oneshot::Sender<()>>, bool) {
    let mut l_ctrl = lock_unpoison(&c_session.monitor_ctrl);
    let l_active_changed = match c_active {
        Some(l_next) => {
            let l_changed = l_ctrl.active != l_next;
            l_ctrl.active = l_next;
            l_changed
        }
        None => false,
    };
    l_ctrl.generation = l_ctrl.generation.wrapping_add(1);
    let l_stop_tx = l_ctrl.running.take().map(|(l_tx, _)| l_tx);
    (l_stop_tx, l_active_changed)
}

fn clear_monitor_if_idle(c_session: &LiveSession) {
    if c_session.monitor_unsupported.load(Ordering::Acquire)
        || c_session.monitor_preserve.load(Ordering::Acquire)
    {
        return;
    }
    let l_ctrl = lock_unpoison(&c_session.monitor_ctrl);
    if l_ctrl.running.is_none() {
        let l_had = {
            let mut l_mon = lock_unpoison(&c_session.monitor);
            let l_had = l_mon.take().is_some();
            if l_had {
                c_session.monitor_rev.fetch_add(1, Ordering::Release);
            }
            l_had
        };
        if l_had && l_ctrl.active {
            c_session.active_monitor_rev.fetch_add(1, Ordering::Release);
        }
    }
}

fn stop_monitor(c_session: &LiveSession) {
    c_session.monitor_preserve.store(false, Ordering::Release);
    if let (Some(l_tx), _) = disarm_monitor(c_session, None) {
        let _ = l_tx.send(());
    }
    clear_monitor_if_idle(c_session);
}

struct PendingPing {
    fut: std::pin::Pin<Box<dyn std::future::Future<Output = std::result::Result<(), russh::Error>> + Send>>,
    sent_at: Instant,
    sent_mono: u64,
    sent_kex: u64,
    sent_tx_bytes: u64,
    quick_wake: bool,
    last_eval_at: Instant,
}

// 计算保活循环本轮等待时长:
// 首次探活 1s; 无在途 ping 的唤醒宽限期精准睡到探活点; 在途 quick_wake ping 精准睡到 5 秒快判截止点; 其余常规场景固定 3s 节拍.
fn watch_sleep_duration(
    c_first: bool,
    c_wake_probe_at: Option<Instant>,
    c_quick_wake_deadline: Option<Instant>,
    c_now: Instant,
    c_tick: Duration,
) -> Duration {
    if c_first {
        return Duration::from_secs(1);
    }
    if let Some(l_target) = c_wake_probe_at.or(c_quick_wake_deadline) {
        return l_target
            .saturating_duration_since(c_now)
            .min(c_tick)
            .max(Duration::from_millis(200));
    }
    c_tick
}

// 仅文件连接或终端已关闭时没有读取循环发现断线, 定时检查 SSH 连接, 断开后更新状态并触发有限自动重连.
// 全程保持至多 1 个在途 send_ping, 防止丢弃未完成的 ping 并重复堆发导致 russh open_global_requests FIFO 错位;
// 结合 awake_ms() 精准识别 macOS/Windows 休眠并在唤醒 2 秒后快速 5 秒探活; 走代理连接在后台自动保持 15 秒探活间隔.
fn watch_connection(c_backend: &Arc<Backend>, c_session: &Arc<LiveSession>, c_handle: &Arc<client::Handle<SshHandler>>) {
    let z_backend = Arc::downgrade(c_backend);
    let z_session = Arc::downgrade(c_session);
    let z_handle = c_handle.clone();
    let z_log_dir = c_backend.store.directory().to_path_buf();
    let z_target = connection_target(&c_session.connection);
    tokio::spawn(async move {
        let z_active_interval = Duration::from_secs(15);
        let z_idle_interval = Duration::from_secs(20);
        let z_tick = Duration::from_secs(3);
        let mut z_probed = Instant::now();
        let mut z_checked_opens = z_probed;
        let mut z_first = true;
        let mut z_last_mono = mono_ms();
        let mut z_last_awake = awake_ms();
        let mut z_last_wall = epoch_ms();
        let mut z_missed = 0u32;
        let mut z_stale_hits = 0u32;
        let mut z_pending: Option<PendingPing> = None;
        let mut z_wake_probe_at: Option<Instant> = None;
        loop {
            let l_quick_deadline = z_pending
                .as_ref()
                .filter(|c| c.quick_wake)
                .map(|c| c.sent_at + Duration::from_secs(5));
            let l_sleep_for = watch_sleep_duration(z_first, z_wake_probe_at, l_quick_deadline, Instant::now(), z_tick);
            let l_ping_done: Option<std::result::Result<(), russh::Error>> = tokio::select! {
                _ = tokio::time::sleep(l_sleep_for) => None,
                l_res = async { z_pending.as_mut().unwrap().fut.as_mut().await }, if z_pending.is_some() => Some(l_res),
            };
            let l_now_mono = mono_ms();
            let l_now_awake = awake_ms();
            let l_now_wall = epoch_ms();
            let l_tick_sleep = sleep_gap_secs(
                l_now_mono.saturating_sub(z_last_mono),
                l_now_awake.saturating_sub(z_last_awake),
                l_now_wall.saturating_sub(z_last_wall),
                l_sleep_for.as_millis() as u64,
            );
            z_last_mono = l_now_mono;
            z_last_awake = l_now_awake;
            z_last_wall = l_now_wall;

            let Some(l_session) = z_session.upgrade() else { break; };
            if !lock_unpoison(&l_session.handle).as_ref().is_some_and(|c| Arc::ptr_eq(c, &z_handle)) {
                break;
            }
            if let Some(l_secs) = l_tick_sleep {
                // 检测到休眠或长时间挂起: 记录休眠跨度、清零计数, 留出 2 秒网卡/代理恢复宽限后发起 5 秒短超时探活.
                l_session.main_link.record_sleep(l_secs);
                z_missed = 0;
                z_stale_hits = 0;
                let l_wake_at = Instant::now() + Duration::from_secs(2);
                if let Some(l_p) = z_pending.as_mut() {
                    // 已有在途 ping 时直接复用为唤醒快速探活, 不悬挂 z_wake_probe_at 避免退化为 200ms 忙等.
                    z_wake_probe_at = None;
                    l_p.quick_wake = true;
                    l_p.sent_at = l_wake_at;
                    l_p.sent_mono = l_now_mono;
                    l_p.last_eval_at = l_wake_at;
                } else {
                    z_wake_probe_at = Some(l_wake_at);
                }
            }
            let _ = l_session.transfer_hub.retire_idle_aux();

            // 1) 处理刚完成的在途探活.
            if let Some(l_res) = l_ping_done {
                let l_sent = z_pending.take().map(|c| c.sent_at).unwrap_or_else(Instant::now);
                z_probed = Instant::now();
                z_wake_probe_at = None;
                if l_res.is_ok() && !z_handle.is_closed() {
                    z_missed = 0;
                    l_session.main_link.mark_pong();
                    let l_rtt = z_probed.saturating_duration_since(l_sent).as_millis().min(i64::MAX as u128) as i64;
                    if l_session.latency_ms.swap(l_rtt, Ordering::Relaxed) != l_rtt {
                        l_session.bump_state();
                    }
                    check_stale_opens(&l_session, &z_handle, &z_log_dir, &z_target, &mut z_checked_opens, &mut z_stale_hits);
                }
            }

            // 2) 评估仍在途的唯一 ping: 区分客户端侧重协商/活跃写压与真实死链, 既不堆积 ping 也不误杀活连接.
            if z_handle.is_closed() {
                z_pending = None;
            }
            if let Some(l_pending) = z_pending.as_mut() {
                let l_now = Instant::now();
                if l_now > l_pending.sent_at {
                    let l_elapsed = l_now.duration_since(l_pending.sent_at);
                    let l_threshold = if l_pending.quick_wake { Duration::from_secs(5) } else { Duration::from_secs(15) };
                    if l_elapsed >= l_threshold {
                        let l_last_rx = l_session.main_link.last_rx_mono();
                        let l_recent_rx = l_last_rx > 0 && l_now_mono.saturating_sub(l_last_rx) < 15_000;
                        let l_kex_moved = l_session.main_link.kex_count.load(Ordering::Relaxed) != l_pending.sent_kex;
                        let l_tx_moved = l_session.main_link.tx_bytes.load(Ordering::Relaxed) > l_pending.sent_tx_bytes;
                        let l_write_stalled = l_session.main_link.tcp_write_stalled_ms();
                        if l_pending.quick_wake {
                            let l_rx_after_wake = l_last_rx > l_pending.sent_mono;
                            if l_rx_after_wake && l_write_stalled < 15_000 {
                                // 唤醒后有真实收包说明链路已通, 转回常规探活等待.
                                l_pending.quick_wake = false;
                                l_pending.last_eval_at = l_now;
                            } else {
                                // 唤醒 2 秒宽限 + 5 秒短探活无回应且无新收包: 快速判死进入自动重连, 消除 15-20 秒假在线.
                                record_link_disconnect(
                                    &l_session.main_link,
                                    &z_log_dir,
                                    &z_target,
                                    false,
                                    "系统唤醒后探活无回应 (网络或代理链路已断开)",
                                    "Watchdog(wake_probe_timeout)",
                                );
                                kill_socket(&l_session);
                                z_pending = None;
                            }
                        } else if l_now.duration_since(l_pending.last_eval_at) >= Duration::from_secs(15) {
                            l_pending.last_eval_at = l_now;
                            // 客户端侧重协商或正常收发流动且 TCP 未卡死时豁免一次误判 (总上限 180 秒兜底防死锁).
                            let l_client_busy = (l_kex_moved || (l_recent_rx && l_tx_moved))
                                && l_write_stalled < 30_000
                                && l_elapsed < Duration::from_secs(180);
                            if !l_client_busy {
                                z_stale_hits = 0;
                                handle_watch_miss(&l_session, &z_log_dir, &z_target, &mut z_missed);
                                if z_handle.is_closed() || l_session.main_link.has_error() {
                                    z_pending = None;
                                }
                            } else {
                                l_pending.sent_kex = l_session.main_link.kex_count.load(Ordering::Relaxed);
                                l_pending.sent_tx_bytes = l_session.main_link.tx_bytes.load(Ordering::Relaxed);
                            }
                        }
                    }
                }
            }

            // 3) 尚无在途 ping 时按自适应间隔发起下一次探活 (活跃标签与代理/TUN 连接自动保持 15 秒, 直连非活跃 20 秒).
            let l_connected = lock_unpoison(&l_session.status).as_str() == "connected";
            let l_via_proxy = l_session.main_link.via_proxy_or_tun();
            let l_active = z_missed == 0 && z_backend.upgrade().is_some_and(|c| {
                c.state.try_lock().is_ok_and(|l| l.active_session_id.as_deref() == Some(l_session.id.as_str()))
            });
            let l_interval = if l_active || l_via_proxy { z_active_interval } else { z_idle_interval };
            let l_wake_due = z_wake_probe_at.is_some_and(|c| Instant::now() >= c);
            if l_wake_due {
                // 唤醒宽限点到期即清空, 避免非 connected 态或已有在途 ping 时残留过期时间戳触发 200ms 忙等.
                z_wake_probe_at = None;
            }
            if z_pending.is_none()
                && l_connected
                && !z_handle.is_closed()
                && (z_first || l_wake_due || z_probed.elapsed() >= l_interval)
            {
                z_first = false;
                let l_quick = l_wake_due;
                let l_now = Instant::now();
                let l_h = z_handle.clone();
                z_pending = Some(PendingPing {
                    fut: Box::pin(async move { l_h.send_ping().await }),
                    sent_at: l_now,
                    sent_mono: l_now_mono,
                    sent_kex: l_session.main_link.kex_count.load(Ordering::Relaxed),
                    sent_tx_bytes: l_session.main_link.tx_bytes.load(Ordering::Relaxed),
                    quick_wake: l_quick,
                    last_eval_at: l_now,
                });
            }

            // 终端仍开着时优先由终端读取循环收尾; 若无终端或终端已退, 由这里统一走断线收尾与自动重连.
            if z_handle.is_closed() && !l_session.shell.load(Ordering::Acquire) {
                if let Some(l_backend) = z_backend.upgrade() {
                    l_backend.handle_session_dropped(&l_session, &z_handle).await;
                } else {
                    close_session(&l_session, &dropped_status(&l_session).await, true, true);
                    lock_unpoison(&l_session.handle).take();
                }
                break;
            }
        }
    });
}

// 已打开的终端可继续使用; 只有无终端连接连续两次发现大量卡死通道请求时才回收.
fn check_stale_opens(
    c_session: &LiveSession,
    c_handle: &Arc<client::Handle<SshHandler>>,
    c_log_dir: &Path,
    c_target: &str,
    c_checked_opens: &mut Instant,
    c_stale_hits: &mut u32,
) {
    if c_session.shell.load(Ordering::Acquire) {
        *c_stale_hits = 0;
        return;
    }
    if c_checked_opens.elapsed() < Duration::from_secs(15) {
        return;
    }
    *c_checked_opens = Instant::now();
    *c_stale_hits = if stale_opens(Arc::as_ptr(c_handle) as usize, Duration::from_secs(45)) >= 4 {
        *c_stale_hits + 1
    } else {
        0
    };
    if *c_stale_hits < 2 {
        return;
    }
    let _z_tx = lock_unpoison(&c_session.terminal_tx);
    if !c_session.shell.load(Ordering::Acquire) {
        record_link_disconnect(
            &c_session.main_link,
            c_log_dir,
            c_target,
            false,
            "服务器长时间未答复通道打开请求, 无法再打开终端或执行命令",
            "Watchdog(stale_channel_opens)",
        );
        kill_socket(c_session);
    }
}

fn handle_watch_miss(
    c_session: &LiveSession,
    c_log_dir: &Path,
    c_target: &str,
    c_missed: &mut u32,
) {
    *c_missed += 1;
    if *c_missed >= 2 && c_session.latency_ms.swap(-1, Ordering::Relaxed) != -1 {
        c_session.bump_state();
    }
    let z_last = c_session.main_link.last_rx_mono();
    let z_receiving = z_last > 0 && mono_ms().saturating_sub(z_last) < 60_000;
    // 无收包连续 4 次评估 (~60-75 秒) 判定死链, 仍有收包但持续无 pong 连续 6 次 (~90-105 秒) 判定发送受阻.
    if *c_missed < if z_receiving { 6 } else { 4 } {
        return;
    }
    let z_summary = if z_receiving {
        "探活超时, 持续发出的数据没有得到服务器回应 (连接发送受阻)"
    } else {
        "探活超时, 长时间没有收到服务器回应 (网络或代理链路中断)"
    };
    record_link_disconnect(
        &c_session.main_link,
        c_log_dir,
        c_target,
        false,
        z_summary,
        &format!("Watchdog(ping_missed={}, receiving={z_receiving})", *c_missed),
    );
    kill_socket(c_session);
}

// 精准检测系统休眠或进程长时间挂起:
// 1) Windows 上 Instant (QPC) 不断表而 awake_ms (QueryUnbiasedInterruptTime) 停表: 两者差超 5 秒即确认休眠 (消除 15-39 秒短休眠漏判);
// 2) macOS/Linux 上 awake_ms 与 Instant 同步停表: 墙钟多跨 15 秒即确认休眠;
// 3) 进程冻结兜底: 单调耗时超出预期 25 秒判定挂起.
fn sleep_gap_secs(c_mono_ms: u64, c_awake_ms: u64, c_wall_ms: u64, c_expected_ms: u64) -> Option<u64> {
    let z_unbiased_gap = c_mono_ms.saturating_sub(c_awake_ms);
    if z_unbiased_gap > 5_000 {
        return Some(z_unbiased_gap / 1000);
    }
    let z_wall_drift = c_wall_ms.saturating_sub(c_awake_ms);
    if z_wall_drift > 15_000 {
        return Some(z_wall_drift / 1000);
    }
    let z_over = c_mono_ms.saturating_sub(c_expected_ms);
    (z_over > 25_000).then_some(z_over / 1000)
}

#[derive(Clone, Copy, Debug)]
struct AutoReconnectCheck {
    authenticated: bool,
    user_closed: bool,
    auth_failed: bool,
    host_key_changed: bool,
    has_reusable_auth: bool,
    has_confirmed_fingerprint: bool,
}

fn should_auto_reconnect(c_check: AutoReconnectCheck) -> bool {
    c_check.authenticated
        && !c_check.user_closed
        && !c_check.auth_failed
        && !c_check.host_key_changed
        && c_check.has_reusable_auth
        && c_check.has_confirmed_fingerprint
}

// 计算下一次自动重连前的已累计短命重连次数; 若本次会话稳定在线满 30 秒则清零,
// 累计达到上限则返回 None 熔断停止自动重连.
fn next_auto_reconnect_streak(c_prev_streak: u32, c_uptime_ms: u64) -> Option<u32> {
    let z_effective = if c_uptime_ms >= AUTO_RECONNECT_STABLE_SECS * 1000 {
        0
    } else {
        c_prev_streak
    };
    (z_effective < AUTO_RECONNECT_MAX_ATTEMPTS).then_some(z_effective)
}

// 有限自动重连退避计算: c_attempt 为 1..=5, c_jitter_unit 为 [0.0, 1.0] 映射到 ±25% 随机抖动.
fn auto_reconnect_delay_ms(c_attempt: u32, c_jitter_unit: f64) -> u64 {
    let z_idx = (c_attempt.saturating_sub(1) as usize).min(AUTO_RECONNECT_BASE_DELAYS_MS.len() - 1);
    let z_base = AUTO_RECONNECT_BASE_DELAYS_MS[z_idx] as f64;
    let z_unit = c_jitter_unit.clamp(0.0, 1.0);
    let z_factor = 0.75 + 0.5 * z_unit;
    (z_base * z_factor).round() as u64
}

fn describe_ssh_error(c_err: &russh::Error) -> (String, String) {
    match c_err {
        russh::Error::KeepaliveTimeout => (
            "保活超时, 长时间未收到服务器任何数据 (网络或代理链路中断)".into(),
            "KeepaliveTimeout".into(),
        ),
        russh::Error::InactivityTimeout => (
            "无活动超时, 长时间数据未能发出或未收到数据 (网络或代理链路堵塞)".into(),
            "InactivityTimeout".into(),
        ),
        russh::Error::Disconnect => (
            "连接被关闭, 未收到断开说明 (服务器、代理或网络中断)".into(),
            "Disconnect".into(),
        ),
        russh::Error::IO(l_io) => {
            let l_detail = safe_error(&l_io.to_string());
            let l_summary = match l_io.kind() {
                std::io::ErrorKind::UnexpectedEof => {
                    if l_detail.is_empty() || l_detail == "early eof" {
                        "SSH 数据流提前结束, 未收到服务器断开通知".into()
                    } else {
                        format!("SSH 数据流提前结束, 未收到服务器断开通知 ({l_detail})")
                    }
                }
                std::io::ErrorKind::ConnectionReset => "连接被对端或代理重置 (Connection reset)".into(),
                std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::BrokenPipe => "本地网络或代理链路已中断".into(),
                std::io::ErrorKind::TimedOut => "网络读写超时, 连接已中断".into(),
                _ => format!("网络错误: {l_detail}"),
            };
            (l_summary, format!("IO({:?}: {l_detail})", l_io.kind()))
        }
        l_err => {
            let l_text = safe_error(&l_err.to_string());
            (format!("网络错误: {l_text}"), l_text)
        }
    }
}

fn format_route_and_addrs(
    c_via_proxy: bool,
    c_local: Option<std::net::SocketAddr>,
    c_peer: Option<std::net::SocketAddr>,
) -> (&'static str, String) {
    let z_fake_ip = !c_via_proxy
        && (transfer::transport::is_fake_ip(c_peer)
            || transfer::transport::is_fake_ip(c_local));
    let z_route = if c_via_proxy {
        "经代理"
    } else if z_fake_ip {
        "直连 (命中 Fake-IP/TUN)"
    } else {
        "直连"
    };
    let z_addrs = match (c_local, c_peer) {
        (Some(l_local), Some(l_peer)) => format!("{l_local} -> {l_peer}"),
        (_, Some(l_peer)) => format!("-> {l_peer}"),
        _ => "-".into(),
    };
    (z_route, z_addrs)
}

// 汇总断连诊断: 写入首次原因供界面展示与复制, 已认证会话的意外断连同时追加无凭据日志到 disconnect.log.
fn record_link_disconnect(
    c_link: &SshLinkState,
    c_log_dir: &Path,
    c_target: &str,
    c_transfer: bool,
    c_summary: &str,
    c_raw: &str,
) {
    use std::fmt::Write as _;

    // 本端主动断开/取消/认证失败关套接字或已记录过首次原因时直接跳过, 避免污染诊断与重复计算.
    if c_link.user_closed.load(Ordering::Acquire) || c_link.has_error() {
        return;
    }
    let z_now_mono = mono_ms();
    let z_now_awake = awake_ms();
    let z_now_wall = epoch_ms();
    let z_diag = lock_unpoison(&c_link.diag).clone();
    let z_rx_bytes = c_link.rx_bytes.load(Ordering::Relaxed);
    let z_tx_bytes = c_link.tx_bytes.load(Ordering::Relaxed);
    let z_data_mono = c_link.last_data_mono.load(Ordering::Relaxed);
    let z_pong_mono = c_link.last_pong_mono.load(Ordering::Relaxed);
    let z_tcp_rx_mono = c_link.last_tcp_rx_mono.load(Ordering::Relaxed);
    let z_tcp_tx_mono = c_link.last_tcp_tx_mono.load(Ordering::Relaxed);
    let z_rekeys = c_link.kex_count.load(Ordering::Relaxed).saturating_sub(1);

    let (z_route, z_addrs) = format_route_and_addrs(z_diag.via_proxy, z_diag.local_addr, z_diag.peer_addr);

    let z_authenticated = z_diag.connected_mono != 0;
    let z_uptime_secs = z_authenticated.then(|| {
        let l_mono = z_now_mono.saturating_sub(z_diag.connected_mono) / 1000;
        let l_wall = (z_diag.connected_wall != 0).then(|| z_now_wall.saturating_sub(z_diag.connected_wall) / 1000).unwrap_or(0);
        l_mono.max(l_wall)
    });

    // 合并休眠停表时钟 (macOS Instant / Windows QueryUnbiasedInterruptTime) 与 watch_connection 观测到的休眠跨度.
    let (z_ref_awake, z_ref_wall) = if z_diag.rx_clock_awake != 0 && z_diag.rx_clock_wall != 0 {
        (z_diag.rx_clock_awake, z_diag.rx_clock_wall)
    } else {
        (z_diag.connected_awake, z_diag.connected_wall)
    };
    let z_wall_sleep = (z_ref_awake != 0 && z_ref_wall != 0).then(|| {
        let l_awake_gap = z_now_awake.saturating_sub(z_ref_awake) / 1000;
        let l_wall_gap = z_now_wall.saturating_sub(z_ref_wall) / 1000;
        (l_wall_gap > l_awake_gap.saturating_add(15)).then_some(l_wall_gap - l_awake_gap)
    }).flatten();
    let z_watch_sleep = (z_diag.sleep_secs > 0 && z_now_mono.saturating_sub(z_diag.sleep_at_mono) <= 300_000)
        .then_some(z_diag.sleep_secs);
    let z_sleep_secs = z_wall_sleep.into_iter().chain(z_watch_sleep).max();

    let z_ago = |c_mono: u64| -> Option<u64> {
        (c_mono != 0).then(|| z_now_mono.saturating_sub(c_mono) / 1000)
    };

    // 界面展示的精简摘要: 保留核心原因、路径、时长、休眠、收包/探活间隔与重协商次数.
    let mut z_ui = c_summary.to_owned();
    let _ = write!(z_ui, " · {z_route}");
    if let Some(l_secs) = z_uptime_secs {
        let _ = write!(z_ui, " · 已连接 {}", format_diag_duration(l_secs));
    }
    if let Some(l_sleep) = z_sleep_secs {
        let _ = write!(z_ui, " · 期间疑似系统休眠约 {l_sleep} 秒");
    }
    let z_data_ago = z_ago(z_data_mono);
    let z_pong_ago = z_ago(z_pong_mono);
    if let Some(l_data) = z_data_ago {
        let _ = write!(z_ui, " · 业务收包 {l_data} 秒前");
    }
    if let Some(l_pong) = z_pong_ago {
        let _ = write!(z_ui, " · 探活 {l_pong} 秒前");
    }
    if z_data_ago.is_none() && z_pong_ago.is_none() && let Some(l_tcp) = z_ago(z_tcp_rx_mono) {
        let _ = write!(z_ui, " · TCP 收包 {l_tcp} 秒前");
    }
    if z_rekeys > 0 {
        let _ = write!(z_ui, " · 已重协商 {z_rekeys} 次");
    }

    if !z_authenticated {
        c_link.set_error_once(z_ui, None);
        return;
    }

    // 完整诊断行 (不含密码、密钥、用户名和终端内容), 仅已认证会话用于一键复制与 disconnect.log 落盘.
    let z_fmt_ago = |c_mono: u64| z_ago(c_mono).map_or_else(|| "-".into(), |c| format!("{c}s"));
    let z_detail = format!(
        "[{}] {} {} | 原因: {} | 原始错误: {} | 路径: {} ({}) | 服务端: {} | 算法: cipher={} kex={} strict_kex={} rekeys={} | 已连接: {} | 流量: rx={} tx={} | 间隔: 业务={} 探活={} tcp收={} tcp发={} | 休眠: {}",
        format_utc_timestamp(z_now_wall),
        if c_transfer { "transfer" } else { "main" },
        safe_error(c_target),
        c_summary,
        safe_error(c_raw),
        z_route,
        z_addrs,
        if z_diag.remote_sshid.is_empty() { "-" } else { z_diag.remote_sshid.as_str() },
        if z_diag.cipher.is_empty() { "-" } else { z_diag.cipher.as_str() },
        if z_diag.kex.is_empty() { "-" } else { z_diag.kex.as_str() },
        z_diag.strict_kex,
        z_rekeys,
        z_uptime_secs.map_or_else(|| "-".into(), format_diag_duration),
        format_diag_bytes(z_rx_bytes),
        format_diag_bytes(z_tx_bytes),
        z_fmt_ago(z_data_mono),
        z_fmt_ago(z_pong_mono),
        z_fmt_ago(z_tcp_rx_mono),
        z_fmt_ago(z_tcp_tx_mono),
        z_sleep_secs.map_or_else(|| "无".into(), |c| format!("{c}s")),
    );

    if c_link.set_error_once(z_ui, Some(z_detail.clone()))
        && !c_link.user_closed.load(Ordering::Acquire)
    {
        append_disconnect_log(c_log_dir.to_path_buf(), z_detail);
    }
}

fn append_disconnect_log(c_dir: PathBuf, c_line: String) {
    static Z_LOG_LOCK: Mutex<()> = Mutex::new(());
    const MAX_LOG_BYTES: u64 = 256 * 1024;
    tokio::task::spawn_blocking(move || {
        let _l_guard = lock_unpoison(&Z_LOG_LOCK);
        let _ = std::fs::create_dir_all(&c_dir);
        let z_path = c_dir.join("disconnect.log");
        if std::fs::metadata(&z_path).is_ok_and(|c| c.len() >= MAX_LOG_BYTES) {
            let l_old = c_dir.join("disconnect.log.old");
            // 先直接替换 (Windows 下 Rust std 已带 MOVEFILE_REPLACE_EXISTING), 仅失败时再删旧备份重试, 避免源文件被占用时白白丢失 .old.
            if std::fs::rename(&z_path, &l_old).is_err() {
                let _ = std::fs::remove_file(&l_old);
                let _ = std::fs::rename(&z_path, &l_old);
            }
        }
        let mut z_opts = std::fs::OpenOptions::new();
        z_opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            z_opts.mode(0o600);
        }
        if let Ok(mut l_file) = z_opts.open(&z_path) {
            use std::io::Write as _;
            let _ = writeln!(l_file, "{c_line}");
        }
    });
}

fn format_transfer_disconnect_log(c_target: &str, c_info: &TransferLinkDisconnect) -> String {
    let (z_route, z_addrs) = format_route_and_addrs(c_info.via_proxy, c_info.local_addr, c_info.peer_addr);
    let z_rekeys = c_info.kex_count.saturating_sub(1);
    format!(
        "[{}] transfer#{} {} | 原因: {} | 原始错误: {} | 路径: {} ({}) | 服务端: {} | 算法: cipher={} kex={} strict_kex={} rekeys={} | 已连接: {} | 流量: rx={} tx={}",
        format_utc_timestamp(epoch_ms()),
        c_info.link_id,
        safe_error(c_target),
        safe_error(&c_info.summary),
        safe_error(&c_info.raw_reason),
        z_route,
        z_addrs,
        if c_info.remote_banner.is_empty() { "-" } else { c_info.remote_banner.as_str() },
        if c_info.cipher.is_empty() { "-" } else { c_info.cipher.as_str() },
        if c_info.kex.is_empty() { "-" } else { c_info.kex.as_str() },
        c_info.strict_kex,
        z_rekeys,
        format_diag_duration(c_info.uptime_ms / 1000),
        format_diag_bytes(c_info.rx_bytes),
        format_diag_bytes(c_info.tx_bytes),
    )
}

fn format_diag_duration(c_secs: u64) -> String {
    if c_secs >= 60 {
        format!("{} 分 {} 秒", c_secs / 60, c_secs % 60)
    } else {
        format!("{c_secs} 秒")
    }
}

fn format_diag_bytes(c_bytes: u64) -> String {
    if c_bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", c_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if c_bytes >= 1024 * 1024 {
        format!("{:.2} MiB", c_bytes as f64 / (1024.0 * 1024.0))
    } else if c_bytes >= 1024 {
        format!("{:.1} KiB", c_bytes as f64 / 1024.0)
    } else {
        format!("{c_bytes} B")
    }
}

fn format_utc_timestamp(c_epoch_ms: u64) -> String {
    let z_secs = c_epoch_ms / 1000;
    let z_days = (z_secs / 86_400) as i64 + 719_468;
    let z_era = z_days.div_euclid(146_097);
    let z_doe = z_days.rem_euclid(146_097) as u64;
    let z_yoe = (z_doe - z_doe / 1460 + z_doe / 36_524 - z_doe / 146_096) / 365;
    let z_y = z_yoe as i64 + z_era * 400;
    let z_doy = z_doe - (365 * z_yoe + z_yoe / 4 - z_yoe / 100);
    let z_mp = (5 * z_doy + 2) / 153;
    let z_d = z_doy - (153 * z_mp + 2) / 5 + 1;
    let z_m = if z_mp < 10 { z_mp + 3 } else { z_mp - 9 };
    let z_year = z_y + i64::from(z_m <= 2);
    let z_tod = z_secs % 86_400;
    format!("{z_year:04}-{z_m:02}-{z_d:02}T{:02}:{:02}:{:02}Z", z_tod / 3600, (z_tod % 3600) / 60, z_tod % 60)
}

// 意外断线的状态: 有断开原因时按错误显示 (状态栏左侧提示并可重试), 否则为已断开.
// russh 先关闭连接句柄再回调记录原因, 稍等片刻 (最多 1 秒) 以免显示成没有原因的"已断开".
async fn dropped_status(c_session: &LiveSession) -> String {
    for _ in 0..10 {
        if c_session.main_link.has_error() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    match c_session.main_link.error() {
        Some(l_reason) => format!("error: 连接已断开: {l_reason}"),
        None => "disconnected".into(),
    }
}

// 按输入顺序判断提示符处的状态: 回车、换行、Ctrl+C、清行 (Ctrl+U) 结束当前行, 之后的文字 (含方向键调出历史)
// 又成为未提交的输入. 括号粘贴 (ESC[200~ … ESC[201~) 内的换行只插入编辑区, 不算提交.
// c_line 为终端的输入行状态: 是否在括号粘贴中跨块延续; 块末尾半截的起止标记留到下一块拼上再判断.
// 返回 (是否结束过一行, 结束时是否有未提交输入; None 表示没有可判断的内容).
// 按发出的按键推测命令行上未提交的字符数: 文字加 1, 退格减 1, 回车/Ctrl+C/Ctrl+U 清零; 方向键等控制序列与 Alt 组合键跳过.
// MCP 自己输入的文字不计入, 只有它提交或清空这一行时清零. 历史命令 (↑)、Tab 补全无法得知, 不改变计数.
fn line_pending(c_line: &mut (usize, bool, String), c_data: &str, c_user: bool) {
    let z_text = std::mem::take(&mut c_line.2) + c_data;
    let z_bytes = z_text.as_bytes();
    let mut i = 0;
    while i < z_bytes.len() {
        if z_bytes[i] == 0x1b {
            // 控制序列: ESC [ 参数 结尾字节, ESC O 字符, 或 ESC 字符 (Alt 组合); 不完整时留到下一块.
            let l_end = match z_bytes.get(i + 1) {
                None => None,
                Some(b'[') => z_bytes[i + 2..].iter().position(|c| (0x40..=0x7e).contains(c)).map(|c| i + 2 + c + 1),
                Some(b'O') => (i + 2 < z_bytes.len()).then_some(i + 3),
                // 单按 Esc 紧跟回车/Ctrl+C/Ctrl+U 不吞掉后续行提交控制符, 防止启发式输入标记误滞留.
                Some(b'\r' | b'\n' | 0x03 | 0x15) => Some(i + 1),
                Some(_) => Some(i + 2),
            };
            let Some(l_end) = l_end else {
                c_line.2 = z_text[i..].to_owned();
                break;
            };
            // ESC 后跟多字节字符时 l_end 落在字符中间, 用 get 避免按字节切片 panic.
            match z_text.get(i..l_end) {
                Some("\u{1b}[200~") => c_line.1 = true,
                Some("\u{1b}[201~") => c_line.1 = false,
                _ => {}
            }
            // Alt 组合可能跟着多字节字符, 跳到字符边界.
            i = (l_end..=z_bytes.len()).find(|c| z_text.is_char_boundary(*c)).unwrap_or(z_bytes.len());
            continue;
        }
        let l_char = z_text[i..].chars().next().unwrap_or_default();
        i += l_char.len_utf8();
        if !c_line.1 && matches!(l_char, '\r' | '\n' | '\u{3}' | '\u{15}') {
            c_line.0 = 0;
        } else if !c_user {
        } else if matches!(l_char, '\u{7f}' | '\u{8}') {
            c_line.0 = c_line.0.saturating_sub(1);
        } else if c_line.1 || !l_char.is_control() {
            c_line.0 += 1;
        }
    }
}

// c_dropped: 连接意外断开 (非用户断开), 保留传输凭据、代理和独立传输连接供在途传输自行续传;
// c_keep_transfers: 用户点击重连/立即重试时为 true, 仍立刻关闭旧主连与停止自动重连, 但专连池走礼貌退役不强杀健康在途大文件 (R9);
// 主动断开、关标签、认证失败、指纹变更或 MCP 撤权时均为 false, 立即置 transfer_force_closed = true 强杀旧专连.
fn close_session(c_session: &Arc<LiveSession>, c_status: &str, c_dropped: bool, c_keep_transfers: bool) {
    set_status(c_session, c_status.into());
    c_session.latency_ms.store(-1, Ordering::Relaxed);
    if let Ok(mut cancel) = c_session.connect_cancel.lock() {
        if let Some(tx) = cancel.take() {
            let _ = tx.send(());
        }
    }
    if let Ok(mut trust) = c_session.trust.lock() {
        trust.take();
    }
    c_session.trust_waiting.store(false, Ordering::Release);
    if let Ok(mut answers) = c_session.auth_answers.lock() {
        answers.take();
    }
    if let Ok(mut tx) = c_session.terminal_tx.lock() {
        tx.take();
    }
    if let Ok(mut tx) = c_session.resize_tx.lock() {
        tx.take();
    }
    c_session.shell_ready.store(false, Ordering::Release);
    stop_monitor(c_session);
    if let Some(l_browse) = lock_unpoison(&c_session.browse_sftp).take() {
        l_browse.abort();
    }
    if let Some(l_task) = lock_unpoison(&c_session.file_details).take() {
        l_task.abort.abort();
    }
    if c_dropped {
        // 连接已判定失联: 关闭主连接套接字, 保留 transfer_hub 供在途传输继续完成或断连续传.
        c_session.shell.store(false, Ordering::Release);
        c_session.bump_state();
        kill_socket(c_session);
        return;
    }
    // 用户主动断开、重连或关闭标签: 立即中止任何进行中的自动重连并标记为主动关闭, 避免写入意外断连日志.
    if let Ok(mut cancel) = c_session.reconnect_cancel.lock() {
        if let Some(tx) = cancel.take() {
            let _ = tx.send(());
        }
    }
    {
        let mut l_rs = lock_unpoison(&c_session.reconnect_state);
        l_rs.active = false;
        l_rs.next_retry_at_ms = None;
    }
    c_session.bump_state();
    c_session.main_link.mark_user_closed();
    if c_keep_transfers {
        // 保留在途传输 (重连/立即重试): 礼貌退役专连池不强杀健康在途大文件.
        retire_session_transfers(c_session);
        return;
    }
    // 强制关闭会话: 清空内存凭据与代理并强制关闭整个传输池.
    lock_unpoison(&c_session.transfer_auth).take();
    lock_unpoison(&c_session.proxy).take();
    c_session.transfer_hub.force_close();
}

// 礼貌退役旧会话的全部专连并清空内存凭据与代理配置 (用于重连成功替换会话、自动重连耗尽或熔断):
// 不强杀健康在途大文件, 所有租约释放后由连接池自动礼貌断开.
fn retire_session_transfers(c_session: &Arc<LiveSession>) {
    lock_unpoison(&c_session.transfer_auth).take();
    lock_unpoison(&c_session.proxy).take();
    if let Some(l_browse) = lock_unpoison(&c_session.browse_sftp).take() {
        l_browse.abort();
    }
    c_session.transfer_hub.retire_graceful();
}

// 待发布的套接字副本: 被丢弃 (调用方取消、建立失败、未能发布) 时标记主动关闭并终止套接字;
// 发布成功时用 take 转移所有权.
struct SocketGuard {
    socket: Mutex<Option<std::net::TcpStream>>,
    link: Arc<SshLinkState>,
}
impl SocketGuard {
    fn new(c_link: Arc<SshLinkState>) -> Self {
        Self {
            socket: Mutex::new(None),
            link: c_link,
        }
    }

    fn take(&self) -> Option<std::net::TcpStream> {
        lock_unpoison(&self.socket).take()
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Some(l_stream) = self.take() {
            self.link.mark_user_closed();
            let _ = l_stream.shutdown(std::net::Shutdown::Both);
        }
    }
}
// 直接关闭主连接的套接字 (见 ssh_connect), russh 的读写随即出错, 会话任务结束.
fn kill_socket(c_session: &LiveSession) {
    if let Some(l_stream) = lock_unpoison(&c_session.socket).take() {
        let _ = l_stream.shutdown(std::net::Shutdown::Both);
    }
}
fn safe_error(c_error: &str) -> String {
    c_error
        .chars()
        .filter(|c| !c.is_control())
        .take(512)
        .collect()
}
fn terminal_size(c_session: &LiveSession) -> (u16, u16) {
    screen_size(lock_unpoison(&c_session.terminal).parser.screen())
}
// 解析控制序列中的十进制参数, 空参数或非法内容取默认值.
fn csi_number(c_param: &[u8], c_default: u32) -> u32 {
    std::str::from_utf8(c_param).ok().and_then(|c| c.parse().ok()).unwrap_or(c_default)
}

fn tail_lines(c_text: &str, c_max: usize) -> String {
    let mut lines: VecDeque<&str> = c_text.lines().collect();
    while lines.len() > c_max {
        lines.pop_front();
    }
    lines.into_iter().collect::<Vec<_>>().join("\n")
}
fn append_limited(c_buf: &mut Vec<u8>, c_data: &[u8], c_remaining: usize) -> (usize, bool) {
    let n = c_data.len().min(c_remaining);
    c_buf.extend_from_slice(&c_data[..n]);
    (n, n < c_data.len())
}
fn publish_command_output(
    c_task: &Arc<Mutex<Task>>,
    c_stdout: &[u8],
    c_stderr: &[u8],
    c_truncated: bool,
) {
    if let Ok(mut task) = c_task.lock() {
        let z_out = output_text(c_stdout);
        let z_err = output_text(c_stderr);
        if task.stdout != z_out || task.stderr != z_err || task.truncated != c_truncated {
            task.stdout = z_out;
            task.stderr = z_err;
            task.truncated = c_truncated;
            task.bump();
        }
    }
}
fn task_summary(c_task: &Task) -> Value {
    let z_stdout_bytes = c_task.stdout.len() + c_task.transfer_diagnostics.as_ref().map_or(0, |(_, l_report)| l_report.len() + usize::from(!c_task.stdout.is_empty()));
    json!({"task_id":c_task.task_id,"session_id":c_task.session_id,"connection_id":c_task.connection.id,"created_at_ms":c_task.created_at_ms,"source":c_task.source,"client":c_task.client,"kind":c_task.kind,"label":c_task.label,"local":c_task.local,"started_at_ms":c_task.started_at_ms,"finished_at_ms":c_task.finished_at_ms,"status":task_status(c_task),"bytes":c_task.bytes,"total":c_task.total,"speed_bytes_per_sec":current_speed(c_task),"directory":c_task.directory,"files_done":c_task.files_done,"files_failed":c_task.files_failed,"files_total":c_task.files_total,"file_bytes":c_task.file_bytes,"file_total":c_task.file_total,"main_link":c_task.via_main_link,"stdout_bytes":z_stdout_bytes,"stderr_bytes":c_task.stderr.len(),"truncated":c_task.truncated,"exit_code":c_task.exit_code,"error":c_task.error})
}

fn task_status(c_task: &Task) -> &str {
    if c_task.cancel.is_none() && c_task.finished_at_ms.is_none() {
        "cancelling"
    } else {
        &c_task.status
    }
}

// 终端输入中的控制键换成文字标记: [回车]、[Tab]、[Esc]、[退格]、[Ctrl+C] 等; 不用 ⏎ ⌃ 等符号, Windows 字体可能显示为方块.
// 光标行是否为密码提示, 如 "[sudo] password for user:"、"Password:"、"密码：".
fn password_prompt(c_line: &str) -> bool {
    let z_line = c_line.trim_end().to_lowercase();
    (z_line.ends_with(':') || z_line.ends_with('：')) && ["password", "passphrase", "密码", "口令"].iter().any(|c| z_line.contains(c))
}

fn visible_keys(c_data: &str) -> String {
    c_data
        .chars()
        .map(|l| match l {
            '\r' | '\n' => " [回车]".to_owned(),
            '\t' => "[Tab]".to_owned(),
            '\u{1b}' => "[Esc]".to_owned(),
            '\u{7f}' => "[退格]".to_owned(),
            l if (1..=26).contains(&(l as u32)) => format!("[Ctrl+{}]", char::from(b'A' + l as u8 - 1)),
            l if l.is_control() => String::new(),
            l => l.to_string(),
        })
        .collect()
}

// vt100 0.18 的终端尺寸为 NonZeroU16 (行, 列): 读取时换成 u16, 构造与改尺寸时把 0 按 1 处理.
fn screen_size(c_screen: &vt100::Screen) -> (u16, u16) {
    let (z_rows, z_cols) = c_screen.size();
    (z_rows.get(), z_cols.get())
}
fn non_zero(c_value: u16) -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(c_value).unwrap_or(std::num::NonZeroU16::MIN)
}

// 0 未开启鼠标上报, 1 传统编码, 2 SGR 编码, 3 UTF-8 编码.
fn mouse_mode(c_screen: &vt100::Screen) -> u8 {
    match (c_screen.mouse_protocol_mode(), c_screen.mouse_protocol_encoding()) {
        (vt100::MouseProtocolMode::None, _) => 0,
        (_, vt100::MouseProtocolEncoding::Sgr) => 2,
        (_, vt100::MouseProtocolEncoding::Utf8) => 3,
        _ => 1,
    }
}

fn mouse_tracking(c_screen: &vt100::Screen) -> u8 {
    use vt100::MouseProtocolMode;
    match c_screen.mouse_protocol_mode() {
        MouseProtocolMode::None => 0,
        MouseProtocolMode::Press => 1,
        MouseProtocolMode::PressRelease => 2,
        MouseProtocolMode::ButtonMotion => 3,
        MouseProtocolMode::AnyMotion => 4,
    }
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}
// 单调时钟毫秒 (自进程内首次调用起): 用于时长判断, 不受系统时间调整影响. 从 1 起计, 0 表示从未记录.
fn mono_ms() -> u64 {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    START.elapsed().as_millis() as u64 + 1
}

// 休眠停表时钟毫秒: macOS 上 Instant 休眠停表; Windows 上 Instant (QPC) 不断表, 改用 QueryUnbiasedInterruptTime.
#[cfg(windows)]
fn awake_ms() -> u64 {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryUnbiasedInterruptTime(c_time: *mut u64) -> i32;
    }
    let mut z_ticks = 0u64;
    if unsafe { QueryUnbiasedInterruptTime(&raw mut z_ticks) } != 0 {
        z_ticks / 10_000 + 1
    } else {
        mono_ms()
    }
}

#[cfg(not(windows))]
fn awake_ms() -> u64 {
    mono_ms()
}

fn actor_name(c_actor: Actor) -> &'static str {
    match c_actor {
        Actor::User => "user",
        Actor::Mcp => "mcp",
    }
}
fn output_text(c_bytes: &[u8]) -> String {
    let mut z_bytes = &c_bytes[..c_bytes.len().min(MAX_COMMAND_OUTPUT)];
    if let Err(err) = std::str::from_utf8(z_bytes) {
        if err.error_len().is_none() {
            z_bytes = &z_bytes[..err.valid_up_to()];
        }
    }
    String::from_utf8_lossy(z_bytes).into_owned()
}
fn color_hex(c_color: TerminalColor, c_default: &str) -> String {
    match c_color {
        TerminalColor::Default => c_default.to_owned(),
        TerminalColor::Ansi(i) => {
            let (r, g, b) = ansi_rgb(i);
            format!("#{r:02x}{g:02x}{b:02x}")
        }
        TerminalColor::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
    }
}
// 将 ANSI 256 索引映射为 RGB: 0..16 使用 Flexoki Dark 官方 16 色, 16..255 保持标准 6x6x6 立方体与 24 级灰度.
pub fn ansi_rgb(c_index: u8) -> (u8, u8, u8) {
    const FLEXOKI_DARK_ANSI: [(u8, u8, u8); 16] = [
        (0x10, 0x0F, 0x0F), // 0  Black
        (0xD1, 0x4D, 0x41), // 1  Red
        (0x87, 0x9A, 0x39), // 2  Green
        (0xD0, 0xA2, 0x15), // 3  Yellow
        (0x43, 0x85, 0xBE), // 4  Blue
        (0xCE, 0x5D, 0x97), // 5  Magenta
        (0x3A, 0xA9, 0x9F), // 6  Cyan
        (0x87, 0x85, 0x80), // 7  White
        (0x57, 0x56, 0x53), // 8  Bright Black
        (0xE8, 0x70, 0x5F), // 9  Bright Red
        (0xA0, 0xAF, 0x54), // 10 Bright Green
        (0xDF, 0xB4, 0x31), // 11 Bright Yellow
        (0x66, 0xA0, 0xC8), // 12 Bright Blue
        (0xE4, 0x7D, 0xA8), // 13 Bright Magenta
        (0x5A, 0xBD, 0xAC), // 14 Bright Cyan
        (0xFF, 0xFC, 0xF0), // 15 Bright White
    ];
    if c_index < 16 {
        FLEXOKI_DARK_ANSI[c_index as usize]
    } else if c_index < 232 {
        let n = c_index - 16;
        let f = |x: u8| if x == 0 { 0 } else { 55 + 40 * x };
        (f(n / 36), f((n / 6) % 6), f(n % 6))
    } else {
        let v = 8 + (c_index - 232) * 10;
        (v, v, v)
    }
}
// 终端发送的命令统一规范 Windows \r\n 与 \n 为回车 \r, 去掉末尾多余回车.
fn normalize_terminal_command(c_command: &str) -> String {
    c_command
        .replace("\r\n", "\r")
        .replace('\n', "\r")
        .trim_end_matches('\r')
        .to_owned()
}
// Windows 设备保留名 (CON、NUL、COM1 等, 带扩展名、点前尾随空格或上标 ¹²³ 也算).
fn is_windows_reserved_name(c_name: &str) -> bool {
    let z_stem = c_name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(z_stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            z_stem.strip_prefix("COM").or_else(|| z_stem.strip_prefix("LPT")),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
}
// 校验 Windows 路径中的单个普通分量 (不检查盘符前缀): 拒绝非法字符/ADS 冒号、控制字符、尾随点空格及保留设备名.
fn validate_windows_path_segment(c_segment: &str) -> Result<()> {
    ensure!(
        !c_segment.is_empty()
            && !c_segment.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/')),
        "本机路径无效: 包含 Windows 非法字符或备用数据流"
    );
    ensure!(
        !c_segment.ends_with(['.', ' ']),
        "本机路径无效: Windows 文件名不能以点或空格结尾"
    );
    ensure!(
        !is_windows_reserved_name(c_segment),
        "本机路径无效: 包含 Windows 保留设备名"
    );
    Ok(())
}
fn validate_windows_local_path(c_path: &Path) -> Result<()> {
    for l_comp in c_path.components() {
        if let std::path::Component::Normal(l_seg) = l_comp {
            let l_text = l_seg.to_str().context("本机路径包含无效编码")?;
            validate_windows_path_segment(l_text)?;
        }
    }
    Ok(())
}
fn strip_verbatim_str(c_text: &str) -> String {
    if let Some(l_unc) = c_text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{l_unc}")
    } else if let Some(l_rest) = c_text.strip_prefix(r"\\?\") {
        l_rest.to_owned()
    } else {
        c_text.to_owned()
    }
}
// 展示给用户或 MCP 客户端的本机路径: Windows 下剥离 canonicalize() 产生的 \\?\ / \\?\UNC\ 前缀.
fn display_local_path(c_path: &Path) -> String {
    let z_text = c_path.to_string_lossy();
    if cfg!(windows) {
        strip_verbatim_str(&z_text)
    } else {
        z_text.into_owned()
    }
}
// 远端文件名在 Windows 上可能含非法字符 (Linux 允许 : ? * 等), 下载时替换为下划线.
#[cfg(feature = "desktop")]
pub(crate) fn local_file_name(c_name: &str) -> String {
    transfer::directory::sanitize_local_file_name(c_name)
}
// 判断本机路径是否位于 c_dir 之内 (用于隔离 MCP 访问 HiPShell 配置目录).
// 先尝试整路径 canonicalize; 若目标尚未创建则逐分量推进, 已存在前缀先 canonicalize 再处理后续 .. (避免先词法折叠绕过符号链接),
// 并兼容 Windows \\?\UNC\ 与 \\?\ 前缀以及 macOS/Windows 大小写不敏感比较.
fn path_in_dir(c_path: &Path, c_dir: &Path) -> bool {
    let z_strip_verbatim = |c_p: PathBuf| -> PathBuf {
        if cfg!(windows)
            && let Some(l_s) = c_p.to_str()
        {
            return PathBuf::from(strip_verbatim_str(l_s));
        }
        c_p
    };
    let z_normalize = |c_input: &Path| -> PathBuf {
        if let Ok(l_canon) = c_input.canonicalize() {
            return z_strip_verbatim(l_canon);
        }
        let mut l_out = PathBuf::new();
        for l_comp in c_input.components() {
            match l_comp {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    if let Ok(l_canon) = l_out.canonicalize() {
                        l_out = z_strip_verbatim(l_canon);
                    }
                    l_out.pop();
                }
                l_other => {
                    l_out.push(l_other.as_os_str());
                    if let Ok(l_canon) = l_out.canonicalize() {
                        l_out = z_strip_verbatim(l_canon);
                    }
                }
            }
        }
        z_strip_verbatim(l_out)
    };
    let z_target = z_normalize(c_path);
    let z_root = z_normalize(c_dir);
    let mut z_t_iter = z_target.components();
    for l_r in z_root.components() {
        let Some(l_t) = z_t_iter.next() else {
            return false;
        };
        if local_name_key(&l_r.as_os_str().to_string_lossy()) != local_name_key(&l_t.as_os_str().to_string_lossy()) {
            return false;
        }
    }
    true
}
// 本机同名比较键: Windows 与 macOS 默认文件系统不区分大小写, Readme 与 README 指向同一文件, 按小写比较;
// macOS 还把 é 的组合与分解两种编码视为同名, 先统一为分解形式.
pub(crate) fn local_name_key(c_name: &str) -> String {
    transfer::directory::local_collision_key(c_name)
}
// 下载本地目标预检: 委托 transfer::resume::check_local_download_target.
fn check_local_download_metadata(c_metadata: &std::fs::Metadata, c_overwrite: bool) -> Result<()> {
    transfer::resume::check_local_download_target(c_metadata, c_overwrite)
}

// 通道守卫: 正常结束、出错或超时被丢弃时都向服务器发送关闭, 不长期占用会话名额.
// 服务器要等远端命令退出才释放会话, 常驻命令 (如监控循环) 不会因通道关闭自行结束, 先发挂断信号.
// russh 对已关闭的通道不会重复发送, 提前显式关闭也安全.
struct ClosingChannel(Option<russh::Channel<client::Msg>>);
impl std::ops::Deref for ClosingChannel {
    type Target = russh::Channel<client::Msg>;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("通道已释放")
    }
}
impl std::ops::DerefMut for ClosingChannel {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("通道已释放")
    }
}
impl ClosingChannel {
    // 取消或超时时先发挂断信号再关闭, 有界等待: russh 关闭后即移除通道, 之后的信号不会再发出, 远端命令会继续运行.
    // 网络堵塞超过 3 秒时不再等待, 后台任务继续发送挂断与关闭, 网络恢复后仍会终止远端命令.
    async fn shutdown(&mut self) {
        if let Some(l_task) = self.0.take().map(close_channel) {
            let _ = tokio::time::timeout(Duration::from_secs(3), l_task).await;
        }
    }
}
impl Drop for ClosingChannel {
    fn drop(&mut self) {
        if let Some(l_channel) = self.0.take() {
            close_channel(l_channel);
        }
    }
}
// 先丢弃读取端再发关闭: russh 主循环把收到的数据逐条 await 送入通道的有界队列, 关闭期间远端仍在输出 (如监控脚本每秒一次)
// 而读取端无人读取时, 队列满后整条 SSH 连接 (终端、SFTP、保活) 都会卡住; 而关闭消息又要主循环处理才能发出, 形成死锁.
// 读取端释放后 russh 投递失败直接丢弃数据, 主循环不受影响.
fn close_channel(c_channel: russh::Channel<client::Msg>) -> tokio::task::JoinHandle<()> {
    let (_, z_writer) = c_channel.split();
    // 出站被卡住时消息一直入不了队: 最多等 30 秒就放弃, 不让后台任务长期滞留 (连接本身由探活或断开流程回收).
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            let _ = z_writer.signal(russh::Sig::HUP).await;
            let _ = z_writer.eof().await;
            let _ = z_writer.close().await;
        })
        .await;
    })
}

// 打开会话通道. 超时放弃后服务器仍可能随后打开该通道, 若无人关闭会一直占用服务器的会话名额
// (OpenSSH MaxSessions 默认 10), 积满后新通道全部失败; 因此超时后由后台任务等待并关闭迟到的通道.
async fn open_channel(c_handle: &Arc<client::Handle<SshHandler>>, c_seconds: u64) -> Result<russh::Channel<client::Msg>> {
    // 通道在任务内即由守卫持有: 超时或外层被取消而放弃等待时, 任务结果随之丢弃, 迟到的通道自动关闭.
    // 后台不设上限: 请求可能已发出, 中途放弃等待后服务器的确认再到达时 russh 会确认通道但无处投递, 应用拿不到它去关闭,
    // 服务器的会话名额会一直被占用. 因此一直等到确认 (由守卫关闭) 或连接结束; 卡住的连接由探活和退役流程关闭套接字, 任务随之结束.
    // 服务器回应保活却长期不答复通道请求时: 未答复请求较多就不再发出新请求, 等待任务不会无限累积; 独立连接的探活也据此判定失败.
    let z_key = Arc::as_ptr(c_handle) as usize;
    if stale_opens(z_key, Duration::from_secs(30)) >= 4 {
        // 按连接层错误返回, 传输据此重试并对这条连接探活.
        return Err(anyhow::Error::new(russh::Error::SendError).context("服务器长时间未答复通道打开请求"));
    }
    let z_started = Instant::now();
    lock_unpoison(&PENDING_OPENS).entry(z_key).or_default().push(z_started);
    let z_handle = c_handle.clone();
    let z_open = tokio::spawn(async move {
        let l_result = z_handle.channel_open_session().await.map(|c| ClosingChannel(Some(c)));
        let mut l_pending = lock_unpoison(&PENDING_OPENS);
        if let Some(l_list) = l_pending.get_mut(&z_key) {
            if let Some(i) = l_list.iter().position(|c| *c == z_started) {
                l_list.swap_remove(i);
            }
            if l_list.is_empty() {
                l_pending.remove(&z_key);
            }
        }
        l_result
    });
    let mut z_guard = tokio::time::timeout(Duration::from_secs(c_seconds), z_open)
        .await
        // 保留超时错误本身, 传输据此判断可以重试.
        .map_err(|err| anyhow::Error::new(err).context(format!("等待服务器响应超时 ({c_seconds} 秒)")))?
        .context("打开通道任务异常")??;
    z_guard.0.take().context("通道已释放")
}
// 各连接 (按对象地址) 尚未得到服务器答复的通道打开请求的发出时间. 等待任务持有连接引用, 记录存在期间地址不会被复用.
static PENDING_OPENS: std::sync::LazyLock<Mutex<HashMap<usize, Vec<Instant>>>> = std::sync::LazyLock::new(Mutex::default);
// 连接上发出已超过 c_age 仍未答复的通道打开请求数.
fn stale_opens(c_key: usize, c_age: Duration) -> usize {
    lock_unpoison(&PENDING_OPENS).get(&c_key).map_or(0, |c| c.iter().filter(|l| l.elapsed() >= c_age).count())
}
fn channel_open_refused(c_err: &anyhow::Error) -> bool {
    transfer::pipeline::is_channel_limit_error(c_err)
}

fn is_browse_retryable(c_err: &anyhow::Error) -> bool {
    is_transfer_retryable(c_err) || is_pool_stopped(c_err)
}

fn record_sftp_unavailable(c_session: &LiveSession, c_err: &anyhow::Error) -> Option<String> {
    if !is_sftp_subsystem_unavailable(c_err) {
        return None;
    }
    let z_reason = c_err
        .chain()
        .find_map(|c| match c.downcast_ref::<SftpError>() {
            Some(SftpError::SubsystemUnavailable(l_msg)) => Some(l_msg.clone()),
            _ => None,
        })
        .unwrap_or_else(|| c_err.to_string());
    *lock_unpoison(&c_session.sftp_unavailable) = Some(z_reason.clone());
    Some(z_reason)
}

fn sync_sftp_unavailable_result<T>(c_session: &LiveSession, c_result: &Result<T>) {
    match c_result {
        Ok(_) => *lock_unpoison(&c_session.sftp_unavailable) = None,
        Err(err) => {
            let _ = record_sftp_unavailable(c_session, err);
        }
    }
}

async fn resolve_remote_path(c_raw: &dyn SftpClient, c_path: &str) -> Result<String> {
    let z_path = tokio::time::timeout(Duration::from_secs(20), c_raw.realpath(c_path))
        .await
        .context("解析远端目录超时")??;
    ensure!(!z_path.is_empty() && z_path.len() <= 4096, "远端目录路径无效");
    Ok(z_path)
}

async fn remote_entry_exists(c_raw: &dyn SftpClient, c_path: &str) -> Result<bool> {
    match tokio::time::timeout(Duration::from_secs(15), c_raw.lstat(c_path))
        .await
        .context("检查远端名称超时")?
    {
        Ok(_) => Ok(true),
        Err(err) if err.is_not_found() => Ok(false),
        Err(err) => Err(err.into()),
    }
}

async fn open_remote_directory(c_browse: &BrowseClient, c_session: &LiveSession, c_path: &str) -> Result<SftpHandle> {
    // 外层计时或 SFTP 传输超时: 迟到的句柄无从关闭, 立即作废复用会话或标可疑.
    c_browse
        .run_timed(c_session, Duration::from_secs(20), "打开远端目录超时", c_browse.sftp().opendir(c_path))
        .await
}

// 只丢弃出错的那个主连接复用会话: 期间其他请求已重建的新会话不受影响.
fn drop_browse_sftp(c_session: &LiveSession, c_raw: &Arc<dyn SftpClient>) {
    let z_removed = {
        let mut l_slot = lock_unpoison(&c_session.browse_sftp);
        if l_slot
            .as_ref()
            .is_some_and(|c| std::ptr::addr_eq(Arc::as_ptr(c), Arc::as_ptr(c_raw)))
        {
            l_slot.take()
        } else {
            None
        }
    };
    if let Some(l_old) = z_removed {
        l_old.abort();
    }
}

// 慢启动 (1 -> 2 -> 4) 流水线读取远端目录页, 遇到 EOF 后排空全部在途请求, 防止并发 worker 服务端 (如 Go pkg/sftp) 乱序丢页.
async fn read_directory_pages(
    c_raw: &dyn SftpClient,
    c_handle: &SftpHandle,
    c_timeout: Duration,
    mut c_page: impl FnMut(Vec<SftpDirEntry>) -> Result<bool>,
) -> Result<bool> {
    let mut z_inflight = FuturesUnordered::new();
    let mut z_depth = 1usize;
    let mut z_eof = false;
    z_inflight.push(tokio::time::timeout(c_timeout, c_raw.readdir(c_handle)));
    while let Some(l_page) = z_inflight.next().await {
        match l_page.context("读取远端目录超时")? {
            Ok(l_files) if l_files.is_empty() => {
                z_eof = true;
            }
            Ok(l_files) => {
                if c_page(l_files)? {
                    return Ok(true);
                }
                if !z_eof {
                    z_depth = (z_depth * 2).min(4);
                    while z_inflight.len() < z_depth {
                        z_inflight.push(tokio::time::timeout(c_timeout, c_raw.readdir(c_handle)));
                    }
                }
            }
            Err(err) if err.is_eof() => {
                z_eof = true;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

async fn read_remote_entries(c_raw: &dyn SftpClient, c_handle: &SftpHandle, c_dirs_only: bool) -> Result<(Vec<Value>, bool, Vec<(Option<u32>, Option<u32>)>)> {
    let mut entries = Vec::with_capacity(128);
    let mut name_bytes = 0usize;
    let mut owner_ids = if c_dirs_only { Vec::new() } else { Vec::with_capacity(128) };
    let z_truncated = read_directory_pages(c_raw, c_handle, Duration::from_secs(20), |c_files| {
        for file in c_files {
            if file.filename == "." || file.filename == ".." {
                continue;
            }
            // 目录树的上限只统计目录, 不能让前面的普通文件挤掉后面的子目录.
            let l_is_dir = file.attrs.is_dir();
            if c_dirs_only && !l_is_dir {
                continue;
            }
            if entries.len() >= MAX_LIST_ENTRIES
                || name_bytes.saturating_add(file.filename.len()) > MAX_LIST_NAME_BYTES
            {
                return Ok(true);
            }
            name_bytes += file.filename.len();
            if c_dirs_only {
                entries.push(json!({"name":file.filename,"is_dir":true}));
                continue;
            }
            let z_kind = if l_is_dir {
                "directory"
            } else if file.attrs.is_symlink() {
                "symlink"
            } else {
                "file"
            };
            let z_permissions = file.attrs.permissions.map(format_unix_permissions);
            let z_owner = match (file.attrs.uid, file.attrs.gid) {
                (Some(uid), Some(gid)) => Some(format!("{uid}/{gid}")),
                _ => None,
            };
            owner_ids.push((file.attrs.uid, file.attrs.gid));
            let z_modified_time = file.attrs.mtime.map(u64::from);
            let z_mode = file.attrs.mode_bits();
            entries.push(json!({"name":file.filename,"is_dir":l_is_dir,"kind":z_kind,"size":file.attrs.size.unwrap_or(0),"modified_time":z_modified_time,"permissions":z_permissions,"mode":z_mode,"owner":z_owner}));
        }
        Ok(false)
    }).await?;
    Ok((entries, z_truncated, owner_ids))
}

// 无论读取成功、出错还是超时都关闭目录句柄; 关闭失败时作废复用会话, 不留下未关闭的句柄.
async fn close_remote_directory(c_browse: Arc<BrowseClient>, c_session: Arc<LiveSession>, c_handle: SftpHandle) {
    let z_closed = tokio::time::timeout(Duration::from_secs(8), c_browse.sftp().close_handle(&c_handle)).await;
    if !matches!(z_closed, Ok(Ok(()))) {
        c_browse.invalidate(&c_session);
    }
}

fn sort_remote_entries(c_entries: &mut [Value]) {
    c_entries.sort_by(|a, b| {
        b["is_dir"]
            .as_bool()
            .cmp(&a["is_dir"].as_bool())
            .then(a["name"].as_str().cmp(&b["name"].as_str()))
    })
}

// 路径上目录树尚未展开的上级目录, 由根向下; 深度与目录树上限一致.
fn missing_tree_ancestors(c_path: &str, c_expanded: Option<&std::collections::HashSet<String>>) -> Vec<String> {
    let Some(z_expanded) = c_expanded else { return Vec::new(); };
    let mut z_ancestors = Vec::new();
    let mut z_path = c_path;
    while let Some((l_parent, _)) = z_path.trim_end_matches('/').rsplit_once('/') {
        z_path = if l_parent.is_empty() { "/" } else { l_parent };
        z_ancestors.push(z_path.to_owned());
    }
    z_ancestors.reverse();
    z_ancestors.truncate(32);
    z_ancestors.retain(|c| !z_expanded.contains(c));
    z_ancestors
}

// 读取目录树节点的子目录; 句柄交给调用方在返回结果后统一关闭.
async fn read_tree_directory(c_browse: Arc<BrowseClient>, c_session: Arc<LiveSession>, c_path: String) -> (Option<Value>, Option<SftpHandle>) {
    let Ok(z_handle) = open_remote_directory(&c_browse, &c_session, &c_path).await else { return (None, None); };
    let z_listed = c_browse
        .check(&c_session, read_remote_entries(c_browse.sftp().as_ref(), &z_handle, true).await)
        .ok()
        .map(|(mut l_dirs, l_truncated, _)| {
            sort_remote_entries(&mut l_dirs);
            json!({"path":c_path,"entries":l_dirs,"truncated":l_truncated})
        });
    (z_listed, Some(z_handle))
}

// 主交互连接建连入口: 统一复用 transfer::transport 的 Happy Eyeballs/代理握手/轻量缓冲/SSH 握手超时分离原语.
async fn ssh_connect(
    c_conn: &Connection,
    c_proxy: Option<&ProxyRoute>,
    c_handler: SshHandler,
    c_socket: &Mutex<Option<std::net::TcpStream>>,
    c_write_stats: Arc<TransferWriteStats>,
    c_trust_waiting: Option<&AtomicBool>,
) -> Result<client::Handle<SshHandler>> {
    let z_prepared =
        transfer::transport::open_ssh_tcp_stream(&c_conn.host, c_conn.port, c_proxy, LinkRole::Primary)
            .await?;
    *lock_unpoison(c_socket) = Some(z_prepared.shutdown_handle);
    let z_link = c_handler.link.clone();
    z_link.mark_route(z_prepared.via_proxy, z_prepared.local_addr, z_prepared.peer_addr);
    let z_stream = transfer::transport::wrap_buffered_ssh_stream(
        z_prepared.stream,
        LinkRole::Primary,
        c_write_stats,
        z_link,
    );
    let z_config = transfer::transport::build_ssh_config(LinkRole::Primary);
    transfer::transport::wait_ssh_handshake(
        client::connect_stream(z_config, z_stream, c_handler),
        c_trust_waiting,
        transfer::transport::SSH_HANDSHAKE_NETWORK_TIMEOUT,
        transfer::transport::SSH_HANDSHAKE_TOTAL_CAP,
    )
    .await
}

// 超过 1.5 秒未收到新进度时按已过时间平滑衰减, 超过 6 秒视为停滞再归 0, 避免代理抖动下速度闪烁归 0.
fn current_speed(c_task: &Task) -> u64 {
    match task_status(c_task) {
        "running" => {}
        "cancelling" => return 0,
        _ => return c_task.speed_bytes_per_sec,
    }
    let z_elapsed = c_task.last_progress_at.elapsed().as_secs_f64();
    if z_elapsed > 6.0 {
        0
    } else if z_elapsed > 1.5 {
        ((c_task.speed_bytes_per_sec as f64) * 1.5 / z_elapsed) as u64
    } else {
        c_task.speed_bytes_per_sec
    }
}

// 任务进入数据传输阶段时将 preparing/retrying 切为 running 并记录首次开始时刻.
fn ensure_task_running_locked(c_task: &mut Task) {
    if matches!(c_task.status.as_str(), "preparing" | "retrying") {
        c_task.status = "running".into();
        c_task.error = None;
        c_task.started_at_ms.get_or_insert_with(epoch_ms);
        c_task.speed_bytes_per_sec = 0;
        c_task.last_progress_at = Instant::now();
        c_task.bump();
    }
}

fn mark_task(c_task: &Arc<Mutex<Task>>, c_status: &str, c_error: Option<String>) {
    if let Ok(mut t) = c_task.lock() {
        let z_was_running = t.status == "running";
        t.status = c_status.into();
        t.error = c_error;
        // 开始与结束时间用于详情中的用时和平均速度.
        if c_status == "running" {
            // 自动重连后再次进入进行中时保留首次开始时间, 用时和平均速度按整个任务计算.
            t.started_at_ms.get_or_insert_with(epoch_ms);
            if !z_was_running {
                t.last_progress_at = Instant::now();
            }
        } else if matches!(c_status, "preparing" | "retrying") {
            t.speed_bytes_per_sec = 0;
            if c_status == "retrying" {
                t.transfer_retries += 1;
                t.last_transfer_error = t.error.clone();
            }
        } else if matches!(c_status, "completed" | "failed" | "cancelled") {
            t.speed_bytes_per_sec = 0;
            t.finished_at_ms = Some(epoch_ms());
        }
        t.bump();
    }
}
fn cell_text(c_cell: &vt100::Cell) -> &str {
    if c_cell.has_contents() {
        c_cell.contents()
    } else {
        " "
    }
}
// 生成当前视口 (及翻看历史时的上下各一页) 的非重叠强类型文字片段;
// 按全局行号区间裁剪上下缓冲页, 避免翻看历史距顶/距底不足一页时同一行重复生成双份 Run.
fn collect_viewport_runs(
    c_screen: &mut vt100::Screen,
    c_rows: u16,
    c_history_lines: usize,
    c_actual_offset: usize,
    c_alternate: bool,
    c_evicted_rows: i32,
) -> Vec<TerminalRunData> {
    let z_evicted = if c_alternate { 0 } else { c_evicted_rows };
    let z_base = z_evicted + (c_history_lines - c_actual_offset) as i32;
    let z_rows_i32 = i32::from(c_rows);
    let z_covered_start = z_base;
    let z_covered_end = z_base + z_rows_i32;
    let z_cap = usize::from(c_rows).saturating_mul(if c_actual_offset > 0 && !c_alternate { 6 } else { 2 });
    let mut z_runs = Vec::with_capacity(z_cap);
    page_runs_typed(c_screen, 0..c_rows, z_base, &mut z_runs);
    if c_actual_offset > 0 && !c_alternate {
        // 向上预加载一页: 仅生成全局行号严格小于 z_covered_start 的行.
        c_screen.set_scrollback(c_actual_offset + usize::from(c_rows));
        let z_up_page = c_screen.scrollback();
        if z_up_page > c_actual_offset {
            let l_shift = z_evicted + (c_history_lines - z_up_page) as i32;
            let l_end = (z_covered_start - l_shift).clamp(0, z_rows_i32) as u16;
            if l_end > 0 {
                page_runs_typed(c_screen, 0..l_end, l_shift, &mut z_runs);
            }
        }
        // 向下预加载一页: 仅生成全局行号大于等于 z_covered_end 的行.
        c_screen.set_scrollback(c_actual_offset.saturating_sub(usize::from(c_rows)));
        let z_down_page = c_screen.scrollback();
        if z_down_page < c_actual_offset {
            let l_shift = z_evicted + (c_history_lines - z_down_page) as i32;
            let l_start = (z_covered_end - l_shift).clamp(0, z_rows_i32) as u16;
            if l_start < c_rows {
                page_runs_typed(c_screen, l_start..c_rows, l_shift, &mut z_runs);
            }
        }
    }
    z_runs
}

// 生成一页内指定行区间的强类型文字片段; c_shift 为该页第 0 行从历史顶端算起的全局行号.
// 宽字符与非 ASCII 字符保持逐格拆 Run: Slint 以等宽 cell_width 按列定位, CJK 回退字形宽度往往不精确等于 2 * cell_width,
// 合并多个宽字符会导致累积列偏移, 引发光标、反显选区与表格竖线错位.
fn page_runs_typed(
    c_screen: &vt100::Screen,
    c_row_range: std::ops::Range<u16>,
    c_shift: i32,
    c_runs: &mut Vec<TerminalRunData>,
) {
    let z_cols = screen_size(c_screen).1.min(MAX_TERMINAL_COLS);
    for r in c_row_range {
        let mut c = 0;
        let mut run: Option<(u16, String, CellStyle, u16, bool)> = None;
        while c < z_cols {
            let Some(cell) = c_screen.cell(r, c) else {
                c += 1;
                continue;
            };
            if cell.is_wide_continuation() {
                c += 1;
                continue;
            }
            let text = cell_text(cell);
            let width = if cell.is_wide() { 2 } else { 1 };
            let style = (
                cell.fgcolor(),
                cell.bgcolor(),
                cell.bold(),
                cell.underline(),
                cell.inverse(),
                cell.dim(),
                cell.italic(),
            );
            let visible = cell.has_contents()
                || style.0 != vt100::Color::Default
                || style.1 != vt100::Color::Default
                || style.3
                || style.4;
            if !visible {
                if let Some((start, run_text, run_style, run_width, _)) = run.take() {
                    c_runs.push(run_data(i32::from(r) + c_shift, (start, run_text, run_style, run_width)));
                }
                c += width;
                continue;
            }
            let text_ascii = text.is_ascii();
            let can_extend = run.as_ref().is_some_and(
                |(start, _, run_style, run_width, run_ascii)| {
                    *run_style == style
                        && *start + *run_width == c
                        && width == 1
                        && *run_ascii
                        && text_ascii
                },
            );
            if can_extend {
                if let Some((_, run_text, _, run_width, _)) = run.as_mut() {
                    run_text.push_str(text);
                    *run_width += width;
                }
            } else {
                if let Some((start, run_text, run_style, run_width, _)) = run.take() {
                    c_runs.push(run_data(i32::from(r) + c_shift, (start, run_text, run_style, run_width)));
                }
                let l_buf = if text_ascii && width == 1 {
                    let mut s = String::with_capacity(16);
                    s.push_str(text);
                    s
                } else {
                    text.to_owned()
                };
                run = Some((c, l_buf, style, width, text_ascii));
            }
            c += width;
        }
        if let Some((start, run_text, run_style, run_width, _)) = run {
            c_runs.push(run_data(i32::from(r) + c_shift, (start, run_text, run_style, run_width)));
        }
    }
}

// JSON 兼容转换: 供 Backend::call("read_terminal") 使用.
fn runs_to_json(c_runs: Vec<TerminalRunData>) -> Vec<Value> {
    c_runs
        .into_iter()
        .map(|c| {
            // 默认前背景按 Flexoki Dark 输出; 反显时 fg/bg 已交换, 默认回退色也同步对调.
            let (z_fg_fallback, z_bg_fallback) = if c.inverse {
                ("#100f0f", "#cecdc3")
            } else {
                ("#cecdc3", "#100f0f")
            };
            json!({
                "row": c.row,
                "col": c.col,
                "text": c.text,
                "fg": color_hex(c.fg, z_fg_fallback),
                "bg": color_hex(c.bg, z_bg_fallback),
                "fg_default": c.fg_default,
                "bg_default": c.bg_default,
                "bold": c.bold,
                "underline": c.underline,
                "inverse": c.inverse,
                "dim": c.dim,
                "italic": c.italic,
                "width": c.cells,
            })
        })
        .collect()
}

// 前景, 背景, 粗体, 下划线, 反显, 暗淡, 斜体.
type CellStyle = (vt100::Color, vt100::Color, bool, bool, bool, bool, bool);

fn run_data(c_row: i32, c_run: (u16, String, CellStyle, u16)) -> TerminalRunData {
    let (col, text, (fg, bg, bold, underline, inverse, dim, italic), cells) = c_run;
    let z_fg = TerminalColor::from(fg);
    let z_bg = TerminalColor::from(bg);
    let (z_out_fg, z_out_bg) = if inverse { (z_bg, z_fg) } else { (z_fg, z_bg) };
    TerminalRunData {
        row: c_row,
        col,
        cells,
        text,
        fg: z_out_fg,
        bg: z_out_bg,
        fg_default: z_out_fg == TerminalColor::Default,
        bg_default: z_out_bg == TerminalColor::Default,
        bold,
        underline,
        inverse,
        dim,
        italic,
    }
}

// 解析 OSC 7 负载 (file://host/path): 执行 UTF-8 百分号解码并校验路径合法性, 不允许控制字符或相对跳转分量.
fn parse_osc7_cwd(c_payload: &[u8]) -> Option<String> {
    let z_raw = std::str::from_utf8(c_payload).ok()?.trim();
    if z_raw.len() < 7 || !z_raw[..7].eq_ignore_ascii_case("file://") {
        return None;
    }
    let z_after_scheme = &z_raw[7..];
    let z_slash = z_after_scheme.find('/')?;
    let z_encoded = &z_after_scheme[z_slash..];
    let z_bytes = z_encoded.as_bytes();
    let mut z_decoded = Vec::with_capacity(z_bytes.len());
    let mut i = 0;
    while i < z_bytes.len() {
        if z_bytes[i] == b'%' {
            if i + 2 >= z_bytes.len() {
                return None;
            }
            let l_hi = hex_nibble(z_bytes[i + 1])?;
            let l_lo = hex_nibble(z_bytes[i + 2])?;
            z_decoded.push((l_hi << 4) | l_lo);
            i += 3;
        } else {
            z_decoded.push(z_bytes[i]);
            i += 1;
        }
    }
    let mut z_path = String::from_utf8(z_decoded).ok()?;
    while z_path.len() > 1 && z_path.ends_with('/') {
        z_path.pop();
    }
    if z_path.is_empty()
        || z_path.len() > 4096
        || !z_path.starts_with('/')
        || z_path.chars().any(char::is_control)
        || z_path.split('/').any(|c| matches!(c, "." | ".."))
    {
        return None;
    }
    Some(z_path)
}

fn hex_nibble(c_byte: u8) -> Option<u8> {
    match c_byte {
        b'0'..=b'9' => Some(c_byte - b'0'),
        b'a'..=b'f' => Some(c_byte - b'a' + 10),
        b'A'..=b'F' => Some(c_byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CellWordKind {
    Space,
    Ident,
    Cjk,
    Punct,
}

fn cell_word_kind(c_cell: &vt100::Cell) -> CellWordKind {
    if !c_cell.has_contents() {
        return CellWordKind::Space;
    }
    let z_text = c_cell.contents();
    let Some(z_first) = z_text.chars().next() else {
        return CellWordKind::Space;
    };
    if z_text.chars().all(char::is_whitespace) {
        return CellWordKind::Space;
    }
    if z_first.is_ascii_alphanumeric()
        || matches!(z_first, '_' | '-' | '.' | '/' | '~' | ':' | '@' | '+' | '%')
    {
        return CellWordKind::Ident;
    }
    if is_cjk_char(z_first) {
        return CellWordKind::Cjk;
    }
    if z_first.is_alphanumeric() {
        return CellWordKind::Ident;
    }
    CellWordKind::Punct
}

fn is_cjk_char(c_ch: char) -> bool {
    matches!(
        c_ch as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B73F
            | 0x2B740..=0x2B81F
            | 0x2B820..=0x2CEAF
            | 0x3040..=0x30FF
            | 0xAC00..=0xD7AF
    )
}

fn align_cell_start(c_screen: &vt100::Screen, c_row: u16, c_col: u16) -> u16 {
    if c_col > 0 && c_screen.cell(c_row, c_col).is_some_and(vt100::Cell::is_wide_continuation) {
        c_col - 1
    } else {
        c_col
    }
}

fn cell_span_end(c_screen: &vt100::Screen, c_row: u16, c_col: u16, c_cols: u16) -> u16 {
    if c_screen.cell(c_row, c_col).is_some_and(vt100::Cell::is_wide) && c_col + 1 < c_cols {
        c_col + 1
    } else {
        c_col
    }
}

fn push_limited_str(c_out: &mut String, c_part: &str, c_max_bytes: usize, c_truncated: &mut bool) {
    if *c_truncated || c_part.is_empty() {
        return;
    }
    let z_room = c_max_bytes.saturating_sub(c_out.len());
    if z_room == 0 {
        *c_truncated = true;
        return;
    }
    if c_part.len() <= z_room {
        c_out.push_str(c_part);
    } else {
        let l_cut = c_part.floor_char_boundary(z_room);
        c_out.push_str(&c_part[..l_cut]);
        *c_truncated = true;
    }
}

// 直接读取 vt100::Screen 单元格构造选区与高亮范围:
// - 宽字符/Emoji 按真实主格与续格边界对齐, 不切半个字符;
// - 双击行尾空白区不反向吞词, 返回空选区;
// - 自动折行 (row_wrapped) 跨行复制时不插入换行符, 非折行自动裁剪行尾未写入的空单元格.
fn select_screen_cells(
    c_screen: &vt100::Screen,
    c_start: (i32, i32),
    c_end: (i32, i32),
    c_word: bool,
    c_max_bytes: usize,
) -> TerminalSelection {
    let (z_rows, z_cols) = screen_size(c_screen);
    let z_rows = z_rows.min(MAX_TERMINAL_LINES);
    let z_cols = z_cols.min(MAX_TERMINAL_COLS);
    if z_rows == 0 || z_cols == 0 {
        return TerminalSelection { spans: Vec::new(), text: String::new(), spans_text: String::new(), truncated: false };
    }
    let z_clamp = |(c_r, c_c): (i32, i32)| -> (u16, u16) {
        (
            c_r.clamp(0, i32::from(z_rows - 1)) as u16,
            c_c.clamp(0, i32::from(z_cols - 1)) as u16,
        )
    };
    let (mut z_r0, mut z_c0) = z_clamp(c_start);
    let (mut z_r1, mut z_c1) = z_clamp(c_end);

    if c_word {
        let z_row = z_r0;
        let z_col = align_cell_start(c_screen, z_row, z_c0);
        let Some(z_anchor) = c_screen.cell(z_row, z_col) else {
            return TerminalSelection { spans: Vec::new(), text: String::new(), spans_text: String::new(), truncated: false };
        };
        let z_kind = cell_word_kind(z_anchor);
        if z_kind == CellWordKind::Space {
            // 双击行尾空白区域 (从当前列到行尾全为空白) 不反向选词, 直接返回空选区.
            let l_trailing = (z_col..z_cols).all(|l_c| {
                c_screen.cell(z_row, l_c).is_none_or(|c| {
                    !c.is_wide_continuation() && cell_word_kind(c) == CellWordKind::Space
                })
            });
            if l_trailing {
                return TerminalSelection { spans: Vec::new(), text: String::new(), spans_text: String::new(), truncated: false };
            }
        }
        let mut z_left = z_col;
        while z_left > 0 {
            let l_prev = align_cell_start(c_screen, z_row, z_left - 1);
            if c_screen.cell(z_row, l_prev).is_some_and(|c| cell_word_kind(c) == z_kind) {
                z_left = l_prev;
            } else {
                break;
            }
        }
        let mut z_right = cell_span_end(c_screen, z_row, z_col, z_cols);
        while z_right + 1 < z_cols {
            let l_next = z_right + 1;
            if c_screen.cell(z_row, l_next).is_some_and(|c| cell_word_kind(c) == z_kind) {
                z_right = cell_span_end(c_screen, z_row, l_next, z_cols);
            } else {
                break;
            }
        }
        z_r0 = z_row;
        z_r1 = z_row;
        z_c0 = z_left;
        z_c1 = z_right;
    } else if (z_r0, z_c0) > (z_r1, z_c1) {
        std::mem::swap(&mut z_r0, &mut z_r1);
        std::mem::swap(&mut z_c0, &mut z_c1);
    }

    let z_alternate = c_screen.alternate_screen();
    let mut z_spans = Vec::with_capacity(usize::from(z_r1 - z_r0 + 1));
    let mut z_text = String::new();
    let mut z_truncated = false;

    for l_row in z_r0..=z_r1 {
        let l_raw_start = if l_row == z_r0 { z_c0 } else { 0 };
        let l_raw_end = if l_row == z_r1 { z_c1 } else { z_cols - 1 };
        let l_start = align_cell_start(c_screen, l_row, l_raw_start);
        let l_end = cell_span_end(c_screen, l_row, align_cell_start(c_screen, l_row, l_raw_end), z_cols);
        z_spans.push(TerminalSelectionSpan {
            row: i32::from(l_row),
            col: i32::from(l_start),
            cells: i32::from(l_end - l_start + 1),
        });

        let l_wrapped = !z_alternate && c_screen.row_wrapped(l_row);
        // 统一截断到该行最后一个已写入内容的列: 显式空格 has_contents() 为 true 会保留,
        // 宽字符贴边自动折行留在行尾的未写入空单元格 has_contents() 为 false 会被裁剪, 不吐出多余空格.
        let mut l_last_content: Option<u16> = None;
        for l_c in (0..z_cols).rev() {
            if let Some(l_cell) = c_screen.cell(l_row, l_c)
                && !l_cell.is_wide_continuation()
                && l_cell.has_contents()
            {
                l_last_content = Some(cell_span_end(c_screen, l_row, l_c, z_cols));
                break;
            }
        }
        let l_copy_end = l_last_content.map(|c| l_end.min(c)).filter(|&c| c >= l_start);
        if let Some(l_limit) = l_copy_end {
            let mut l_c = l_start;
            while l_c <= l_limit {
                if let Some(l_cell) = c_screen.cell(l_row, l_c) {
                    if !l_cell.is_wide_continuation() {
                        push_limited_str(&mut z_text, cell_text(l_cell), c_max_bytes, &mut z_truncated);
                        l_c += if l_cell.is_wide() { 2 } else { 1 };
                        continue;
                    }
                }
                l_c += 1;
            }
        }
        if l_row < z_r1 && !l_wrapped {
            push_limited_str(&mut z_text, "\n", c_max_bytes, &mut z_truncated);
        }
    }

    let z_spans_text = {
        use unicode_width::UnicodeWidthChar;
        let l_count = usize::from(z_r1 - z_r0 + 1);
        c_screen
            .rows(0, z_cols)
            .skip(usize::from(z_r0))
            .take(l_count)
            .zip(z_spans.iter())
            .map(|(l_line, l_span)| {
                let l_left = l_span.col.max(0) as usize;
                let l_right = (l_span.col + l_span.cells).max(0) as usize;
                let mut l_col = 0usize;
                l_line
                    .chars()
                    .filter(|c_char| {
                        let l_inside = (l_left..l_right).contains(&l_col);
                        l_col += c_char.width().unwrap_or(0);
                        l_inside
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    TerminalSelection {
        spans: z_spans,
        text: z_text,
        spans_text: z_spans_text,
        truncated: z_truncated,
    }
}

const MAX_FILE_TIME_CACHE: usize = 8192;

// R5: 仅在完成当次目录 apply_file_times 后按上限裁剪缓存, 优先保留当次目录时间戳, 避免同目录混显服务器时间与 UTC.
fn trim_file_time_cache(
    c_cache: &mut HashMap<u64, String>,
    c_keep_timestamps: &[u64],
    c_limit: usize,
) {
    if c_cache.len() <= c_limit {
        return;
    }
    let mut z_next = HashMap::with_capacity(c_limit);
    for &l_ts in c_keep_timestamps {
        if z_next.len() >= c_limit {
            break;
        }
        if let Some(l_val) = c_cache.remove(&l_ts) {
            z_next.insert(l_ts, l_val);
        }
    }
    let z_extra = c_limit.saturating_sub(z_next.len());
    for (l_ts, l_val) in c_cache.drain().take(z_extra) {
        z_next.insert(l_ts, l_val);
    }
    *c_cache = z_next;
}

// OPT8: 仅执行远端文件时间查询并增量合并入缓存 (不提前淘汰旧条目);
// 返回 true 表示并发抢槽遇 ChannelOpenFailure 且允许调用方待另一通道释放后单次串行补查.
async fn fetch_file_times(
    c_session: &Arc<LiveSession>,
    c_handle: &Arc<client::Handle<SshHandler>>,
    c_timestamps: &[u64],
    c_defer_refused: bool,
) -> bool {
    // 同一会话的查询串行, 不为同时刷新的目录重复启动转换进程.
    let mut z_cache = c_session.file_time_cache.lock().await;
    let z_now = Instant::now();
    let z_query_ts: Vec<u64> = if let Some(z_times) = z_cache.as_ref().filter(|c| c.expires_at > z_now) {
        if z_times.timezone.is_none() {
            return false;
        }
        let l_missing: Vec<u64> = c_timestamps
            .iter()
            .copied()
            .filter(|c| !z_times.formatted.contains_key(c))
            .collect();
        if l_missing.is_empty() {
            return false;
        }
        l_missing
    } else {
        c_timestamps.to_vec()
    };
    match query_file_times(c_handle, &z_query_ts).await {
        Ok(l_new) => {
            // R5: 先完整 extend 合并入未过期缓存, 留待 apply_and_trim_file_times 填表后再裁剪上限.
            if let Some(l_existing) = z_cache.as_mut().filter(|c| c.expires_at > z_now && c.timezone.is_some()) {
                l_existing.formatted.extend(l_new.formatted);
                l_existing.timezone = l_new.timezone;
                l_existing.hint = l_new.hint;
                l_existing.expires_at = l_new.expires_at;
            } else {
                *z_cache = Some(l_new);
            }
            false
        }
        Err(err) => {
            if c_defer_refused && channel_open_refused(&err) {
                return true;
            }
            // 仅缺失部分时间戳且已有有效缓存时保留已命中的缓存时间, 不因偶发抖动清掉整个会话的时区缓存.
            if z_cache.as_ref().is_some_and(|c| c.expires_at > z_now && c.timezone.is_some()) {
                return false;
            }
            *z_cache = Some(ServerFileTimes {
                timezone: None,
                formatted: HashMap::new(),
                hint: Some(format!(
                    "服务器时区查询失败, 修改时间按 UTC 显示: {}",
                    safe_error(&err.to_string())
                )),
                expires_at: Instant::now() + Duration::from_secs(60),
            });
            false
        }
    }
}

async fn apply_and_trim_file_times(
    c_session: &Arc<LiveSession>,
    c_timestamps: &[u64],
    c_entries: &mut [Value],
) -> (Option<String>, Option<String>) {
    let mut z_cache = c_session.file_time_cache.lock().await;
    let Some(z_times) = z_cache.as_mut() else {
        return (None, None);
    };
    let z_result = apply_file_times(z_times, c_entries);
    trim_file_time_cache(&mut z_times.formatted, c_timestamps, MAX_FILE_TIME_CACHE);
    z_result
}

async fn query_file_times(
    c_handle: &Arc<client::Handle<SshHandler>>,
    c_timestamps: &[u64],
) -> Result<ServerFileTimes> {
    ensure!(c_timestamps.len() <= MAX_LIST_ENTRIES, "远端文件时间超过 {MAX_LIST_ENTRIES} 项上限");
    let mut z_input = String::from("now\n");
    for z_timestamp in c_timestamps {
        z_input.push_str(&format!("@{z_timestamp}\n"));
    }
    ensure!(z_input.len() <= 512 * 1024, "远端文件时间输入超过512KiB上限");
    // 时间戳仅走标准输入, 文件名和路径不会拼入远端命令.
    // 主路径保持 GNU date -> Python 3 原样不变; 仅在两者均不可用时 (如 OpenWrt/ImmortalWrt/BusyBox/精简 NAS)
    // 输出 POSIX 时区规则与单次基础 date, 由本机确定性换算, 并排空 stdin 避免大目录写端提前遇关闭.
    let z_command = r#"LC_ALL=C; export LC_ALL
z_timezone=${TZ-}
if [ -z "$z_timezone" ]; then
    z_timezone=$(readlink /etc/localtime 2>/dev/null)
    case "$z_timezone" in */zoneinfo/*) z_timezone=${z_timezone#*/zoneinfo/};; *) z_timezone=;; esac
fi
if [ -z "$z_timezone" ] && [ -r /etc/timezone ]; then
    IFS= read -r z_timezone < /etc/timezone
fi
if [ -z "$z_timezone" ] && [ -r /etc/config/system ]; then
    while read -r z_k z_f z_v; do
        if [ "$z_k" = option ] && [ "$z_f" = zonename ] && [ -n "$z_v" ]; then
            z_v=${z_v#\'}; z_v=${z_v%\'}; z_v=${z_v#\"}; z_v=${z_v%\"}
            z_timezone=$z_v
            break
        fi
    done < /etc/config/system
fi
printf 'HIPSSH_ZONE %s\n' "$z_timezone"
if date --version >/dev/null 2>&1; then
    exec date --file=- '+HIPSSH_TIME %s %Y-%m-%d %H:%M %Z %z'
elif command -v python3 >/dev/null 2>&1; then
    exec python3 -c 'import sys,time
if hasattr(time,"tzset"): time.tzset()
for z_line in sys.stdin:
    z_line=z_line.strip()
    z_epoch=int(time.time()) if z_line=="now" else int(z_line[1:])
    print("HIPSSH_TIME",z_epoch,time.strftime("%Y-%m-%d %H:%M %Z %z",time.localtime(z_epoch)))'
else
    z_ptz=${TZ-}
    if [ -z "$z_ptz" ] && [ -r /etc/TZ ]; then
        IFS= read -r z_ptz < /etc/TZ
    fi
    printf 'HIPSSH_POSIX_TZ %s\n' "$z_ptz"
    z_now=$(date '+%s %Y-%m-%d %H:%M:%S %Z %z' 2>/dev/null) || exit 127
    printf 'HIPSSH_NOW_LOCAL %s\n' "$z_now"
    cat >/dev/null 2>&1 || true
fi"#;
    // 守卫负责关闭: 超时或切换目录中止查询时也会关闭通道, 不留下等待输入的远端进程.
    let mut z_channel = None;
    let z_result = tokio::time::timeout(Duration::from_secs(12), async {
        z_channel = Some(ClosingChannel(Some(
            open_channel(c_handle, 12).await.context("打开服务器时间通道失败")?,
        )));
        let (z_output, _, z_exit_status) =
            exec_collect(z_channel.as_mut().unwrap(), z_command, z_input.as_bytes(), 2 * 1024 * 1024).await?;
        ensure!(
            z_exit_status == Some(0),
            "服务器没有可用的时间查询命令或命令执行失败"
        );
        Ok::<_, anyhow::Error>(z_output)
    })
    .await;
    drop(z_channel);
    let z_output = z_result.context("读取服务器文件时间超时")??;
    parse_file_times(&z_output, c_timestamps)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PosixTz {
    std_abbr: String,
    // local - utc 秒数 (与 POSIX TZ 字符串符号相反, 如 CST-8 -> +28800).
    std_utc_offset: i64,
    dst: Option<PosixDstRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PosixDstRule {
    abbr: String,
    utc_offset: i64,
    start: PosixTransition,
    end: PosixTransition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PosixTransition {
    date: PosixTransitionDate,
    time_secs: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PosixTransitionDate {
    // M<month>.<week>.<weekday> (month: 1..=12, week: 1..=5, weekday: 0=Sun..=6=Sat).
    MonthWeekDay { month: u32, week: u32, weekday: u32 },
    // J<day> (1..=365, 不计闰日 2 月 29 日).
    JulianNoLeap(u32),
    // <day> (0..=365, 计闰日 2 月 29 日).
    ZeroBasedDay(u32),
}

fn civil_from_days(c_days: i64) -> (i64, u32, u32) {
    let z = c_days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (y + i64::from(m <= 2), m, d)
}

fn days_from_civil(c_year: i64, c_month: u32, c_day: u32) -> i64 {
    let y = c_year - i64::from(c_month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(c_month);
    let d = u64::from(c_day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn is_leap_year(c_year: i64) -> bool {
    (c_year % 4 == 0 && c_year % 100 != 0) || c_year % 400 == 0
}

fn days_in_month(c_year: i64, c_month: u32) -> u32 {
    match c_month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(c_year) { 29 } else { 28 },
        _ => 0,
    }
}

fn weekday_from_days(c_days: i64) -> u32 {
    // 1970-01-01 为星期四 (4), 0=周日..=6=周六.
    (c_days + 4).rem_euclid(7) as u32
}

fn parse_posix_tz_abbr<'a>(c_input: &'a str) -> Option<(&'a str, &'a str)> {
    if let Some(l_rest) = c_input.strip_prefix('<') {
        let (l_abbr, l_after) = l_rest.split_once('>')?;
        if l_abbr.len() < 3
            || l_abbr.len() > 16
            || !l_abbr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
        {
            return None;
        }
        return Some((l_abbr, l_after));
    }
    let z_len = c_input
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if !(3..=16).contains(&z_len) {
        return None;
    }
    Some((&c_input[..z_len], &c_input[z_len..]))
}

// 解析 POSIX 时区偏移或切换时刻 [+-]hh[:mm[:ss]], 返回带符号秒数.
fn parse_posix_hms<'a>(c_input: &'a str, c_max_hours: i64) -> Option<(i64, &'a str)> {
    let (z_sign, mut z_rest) = if let Some(l_r) = c_input.strip_prefix('+') {
        (1i64, l_r)
    } else if let Some(l_r) = c_input.strip_prefix('-') {
        (-1i64, l_r)
    } else {
        (1i64, c_input)
    };
    let z_h_len = z_rest.bytes().take_while(u8::is_ascii_digit).count();
    if z_h_len == 0 || z_h_len > 3 {
        return None;
    }
    let z_hours: i64 = z_rest[..z_h_len].parse().ok()?;
    if z_hours > c_max_hours {
        return None;
    }
    z_rest = &z_rest[z_h_len..];
    let mut z_mins = 0i64;
    let mut z_secs = 0i64;
    if let Some(l_after) = z_rest.strip_prefix(':') {
        let l_m_len = l_after.bytes().take_while(u8::is_ascii_digit).count();
        if l_m_len == 0 || l_m_len > 2 {
            return None;
        }
        z_mins = l_after[..l_m_len].parse().ok()?;
        if z_mins >= 60 {
            return None;
        }
        z_rest = &l_after[l_m_len..];
        if let Some(l_after_s) = z_rest.strip_prefix(':') {
            let l_s_len = l_after_s.bytes().take_while(u8::is_ascii_digit).count();
            if l_s_len == 0 || l_s_len > 2 {
                return None;
            }
            z_secs = l_after_s[..l_s_len].parse().ok()?;
            if z_secs >= 60 {
                return None;
            }
            z_rest = &l_after_s[l_s_len..];
        }
    }
    Some((z_sign * (z_hours * 3600 + z_mins * 60 + z_secs), z_rest))
}

fn parse_posix_transition(c_rule: &str) -> Option<PosixTransition> {
    let (z_date_str, z_time_secs) = match c_rule.split_once('/') {
        Some((l_d, l_t)) => {
            let (l_secs, l_rem) = parse_posix_hms(l_t, 167)?;
            if !l_rem.is_empty() {
                return None;
            }
            (l_d, l_secs)
        }
        None => (c_rule, 2 * 3600),
    };
    let z_date = if let Some(l_m) = z_date_str.strip_prefix('M') {
        let mut l_parts = l_m.split('.');
        let l_month: u32 = l_parts.next()?.parse().ok()?;
        let l_week: u32 = l_parts.next()?.parse().ok()?;
        let l_weekday: u32 = l_parts.next()?.parse().ok()?;
        if l_parts.next().is_some()
            || !(1..=12).contains(&l_month)
            || !(1..=5).contains(&l_week)
            || l_weekday > 6
        {
            return None;
        }
        PosixTransitionDate::MonthWeekDay {
            month: l_month,
            week: l_week,
            weekday: l_weekday,
        }
    } else if let Some(l_j) = z_date_str.strip_prefix('J') {
        let l_day: u32 = l_j.parse().ok()?;
        if !(1..=365).contains(&l_day) {
            return None;
        }
        PosixTransitionDate::JulianNoLeap(l_day)
    } else {
        let l_day: u32 = z_date_str.parse().ok()?;
        if l_day > 365 {
            return None;
        }
        PosixTransitionDate::ZeroBasedDay(l_day)
    };
    Some(PosixTransition {
        date: z_date,
        time_secs: z_time_secs,
    })
}

// 解析标准 POSIX TZ 规则 (如 OpenWrt /etc/TZ 里的 CST-8、EST5EDT,M3.2.0,M11.1.0、AEST-10AEDT,M10.1.0,M4.1.0/3).
// 拒绝 IANA 名称、冒号前缀及缺少明确切换规则的夏令时缩写, 交由单次 date 偏移兜底避免猜测规则.
fn parse_posix_tz(c_raw: &str) -> Option<PosixTz> {
    let z_trimmed = c_raw.trim();
    if z_trimmed.is_empty()
        || z_trimmed.len() > 128
        || z_trimmed.starts_with(':')
        || z_trimmed.contains(char::is_whitespace)
    {
        return None;
    }
    let (z_std_abbr, z_rest) = parse_posix_tz_abbr(z_trimmed)?;
    let (z_std_posix_offset, z_rest) = parse_posix_hms(z_rest, 14)?;
    // POSIX TZ 偏移符号为 UTC - local, 取反得到标准 UTC 偏移 (local - UTC), 限制在有效 ±14 小时范围.
    let z_std_utc_offset = -z_std_posix_offset;
    if z_std_utc_offset.abs() > 14 * 3600 {
        return None;
    }
    if z_rest.is_empty() {
        return Some(PosixTz {
            std_abbr: z_std_abbr.to_owned(),
            std_utc_offset: z_std_utc_offset,
            dst: None,
        });
    }
    let (z_dst_abbr, z_rest) = parse_posix_tz_abbr(z_rest)?;
    let (z_dst_utc_offset, z_rest) = if z_rest.starts_with(',') {
        (z_std_utc_offset + 3600, z_rest)
    } else {
        let (l_dst_posix, l_after) = parse_posix_hms(z_rest, 14)?;
        (-l_dst_posix, l_after)
    };
    if z_dst_utc_offset.abs() > 14 * 3600 {
        return None;
    }
    // 仅有夏令时缩写而无 ,start,end 切换规则时语义依平台而异, 不猜测规则.
    let z_rules = z_rest.strip_prefix(',')?;
    let (z_start_str, z_end_str) = z_rules.split_once(',')?;
    if z_end_str.contains(',') {
        return None;
    }
    let z_start = parse_posix_transition(z_start_str)?;
    let z_end = parse_posix_transition(z_end_str)?;
    Some(PosixTz {
        std_abbr: z_std_abbr.to_owned(),
        std_utc_offset: z_std_utc_offset,
        dst: Some(PosixDstRule {
            abbr: z_dst_abbr.to_owned(),
            utc_offset: z_dst_utc_offset,
            start: z_start,
            end: z_end,
        }),
    })
}

impl PosixTransition {
    fn local_secs_in_year(self, c_year: i64) -> i64 {
        let z_days = match self.date {
            PosixTransitionDate::MonthWeekDay {
                month,
                week,
                weekday,
            } => {
                let l_first = days_from_civil(c_year, month, 1);
                let l_delta = (weekday + 7 - weekday_from_days(l_first)) % 7;
                let mut l_dom = 1 + l_delta + (week - 1) * 7;
                let l_dim = days_in_month(c_year, month);
                if week == 5 && l_dom > l_dim {
                    l_dom -= 7;
                }
                days_from_civil(c_year, month, l_dom)
            }
            PosixTransitionDate::JulianNoLeap(l_day) => {
                let l_extra = i64::from(is_leap_year(c_year) && l_day >= 60);
                days_from_civil(c_year, 1, 1) + i64::from(l_day - 1) + l_extra
            }
            PosixTransitionDate::ZeroBasedDay(l_day) => {
                days_from_civil(c_year, 1, 1) + i64::from(l_day)
            }
        };
        z_days * 86_400 + self.time_secs
    }
}

const MIN_FILE_EPOCH_SECS: i64 = -86_400;
const MAX_FILE_EPOCH_SECS: i64 = 253_402_300_799;

impl PosixTz {
    fn resolve(&self, c_epoch: i64) -> (i64, &str) {
        let Some(z_dst) = &self.dst else {
            return (self.std_utc_offset, self.std_abbr.as_str());
        };
        // 钳位输入时间戳至有效公历范围, 杜绝极端或畸形远端时间戳触发 i64 加法/乘法溢出.
        let z_epoch = c_epoch.clamp(MIN_FILE_EPOCH_SECS, MAX_FILE_EPOCH_SECS);
        let z_std_days = (z_epoch + self.std_utc_offset).div_euclid(86_400);
        let (z_year, _, _) = civil_from_days(z_std_days);
        let z_start_utc = z_dst.start.local_secs_in_year(z_year) - self.std_utc_offset;
        let z_end_utc = z_dst.end.local_secs_in_year(z_year) - z_dst.utc_offset;
        let z_in_dst = if z_start_utc <= z_end_utc {
            z_epoch >= z_start_utc && z_epoch < z_end_utc
        } else {
            // 南半球夏令时跨年 (start 在下半年, end 在上半年).
            z_epoch >= z_start_utc || z_epoch < z_end_utc
        };
        if z_in_dst {
            (z_dst.utc_offset, z_dst.abbr.as_str())
        } else {
            (self.std_utc_offset, self.std_abbr.as_str())
        }
    }
}

fn parse_utc_offset_hhmm(c_token: &str) -> Option<i64> {
    let z_bytes = c_token.as_bytes();
    if z_bytes.len() != 5
        || !matches!(z_bytes[0], b'+' | b'-')
        || !z_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let z_hours: i64 = c_token[1..3].parse().ok()?;
    let z_mins: i64 = c_token[3..5].parse().ok()?;
    if z_hours > 14 || z_mins >= 60 || (z_hours == 14 && z_mins > 0) {
        return None;
    }
    let z_sign = if z_bytes[0] == b'-' { -1 } else { 1 };
    Some(z_sign * (z_hours * 3600 + z_mins * 60))
}

fn format_utc_offset_hhmm(c_offset_secs: i64) -> String {
    let z_sign = if c_offset_secs < 0 { '-' } else { '+' };
    let z_abs_mins = c_offset_secs.abs() / 60;
    format!("{z_sign}{:02}{:02}", z_abs_mins / 60, z_abs_mins % 60)
}

fn format_zone_display(c_abbr: &str, c_offset_secs: i64) -> String {
    let z_offset_text = format_utc_offset_hhmm(c_offset_secs);
    if c_abbr.is_empty() || c_abbr == z_offset_text {
        z_offset_text
    } else {
        format!("{c_abbr} {z_offset_text}")
    }
}

fn format_epoch_with_offset(c_epoch: u64, c_offset_secs: i64, c_abbr: &str) -> String {
    // 钳位至 [1969-12-31, 9999-12-31] 保证 YYYY-MM-DD HH:MM 恒为 16 字节且负偏移不丢失 1970 纪元前边界.
    let z_clamped = c_epoch.min(MAX_FILE_EPOCH_SECS as u64) as i64;
    let z_local = (z_clamped + c_offset_secs).clamp(MIN_FILE_EPOCH_SECS, MAX_FILE_EPOCH_SECS);
    let z_days = z_local.div_euclid(86_400);
    let z_tod = z_local.rem_euclid(86_400);
    let (z_year, z_month, z_day) = civil_from_days(z_days);
    let z_zone = format_zone_display(c_abbr, c_offset_secs);
    format!(
        "{z_year:04}-{z_month:02}-{z_day:02} {:02}:{:02} {z_zone}",
        z_tod / 3600,
        (z_tod % 3600) / 60
    )
}

// 解析兜底输出 `HIPSSH_NOW_LOCAL <epoch> <YYYY-MM-DD> <HH:MM:SS> [abbr] [±HHMM]`:
// 优先使用 date 给出的有效 %z 偏移; 极精简 BusyBox 缺 %z 时用同一次 date 的本地墙钟与 %s 之差精确求偏移.
fn parse_now_local_fallback(c_line: &str) -> Result<(i64, i64, String)> {
    let mut z_parts = c_line.split_whitespace();
    let z_epoch: i64 = z_parts
        .next()
        .context("服务器时间行无效")?
        .parse()
        .context("服务器时间戳无效")?;
    ensure!(
        (MIN_FILE_EPOCH_SECS..=MAX_FILE_EPOCH_SECS).contains(&z_epoch),
        "服务器时间戳无效"
    );
    let z_date = z_parts.next().context("服务器时间格式无效")?;
    let z_clock = z_parts.next().context("服务器时间格式无效")?;
    ensure!(
        z_date.len() == 10
            && z_date.bytes().enumerate().all(|(i, b)| match i {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            })
            && z_clock.len() == 8
            && z_clock.bytes().enumerate().all(|(i, b)| match i {
                2 | 5 => b == b':',
                _ => b.is_ascii_digit(),
            }),
        "服务器时间格式无效"
    );
    let z_year: i64 = z_date[0..4].parse().context("服务器时间格式无效")?;
    let z_month: u32 = z_date[5..7].parse().context("服务器时间格式无效")?;
    let z_day: u32 = z_date[8..10].parse().context("服务器时间格式无效")?;
    let z_hour: i64 = z_clock[0..2].parse().context("服务器时间格式无效")?;
    let z_min: i64 = z_clock[3..5].parse().context("服务器时间格式无效")?;
    let z_sec: i64 = z_clock[6..8].parse().context("服务器时间格式无效")?;
    ensure!(
        (1970..=9999).contains(&z_year)
            && (1..=12).contains(&z_month)
            && (1..=days_in_month(z_year, z_month)).contains(&z_day)
            && (0..24).contains(&z_hour)
            && (0..60).contains(&z_min)
            && (0..=60).contains(&z_sec),
        "服务器时间格式无效"
    );

    let z_tail: Vec<&str> = z_parts.collect();
    let (z_parsed_offset, z_abbr_tokens) = match z_tail.last().and_then(|c| parse_utc_offset_hhmm(c)) {
        Some(l_off) => (Some(l_off), &z_tail[..z_tail.len() - 1]),
        None => {
            // 若旧 BusyBox 把不支持的 %z 原样输出为 "%z", 剔除尾部占位符后再提取时区缩写.
            let l_end = if z_tail.last().is_some_and(|c| *c == "%z") {
                z_tail.len() - 1
            } else {
                z_tail.len()
            };
            (None, &z_tail[..l_end])
        }
    };
    let z_offset_secs = match z_parsed_offset {
        Some(l_off) => l_off,
        None => {
            let l_local_secs =
                days_from_civil(z_year, z_month, z_day) * 86_400 + z_hour * 3600 + z_min * 60 + z_sec;
            let l_diff = l_local_secs
                .checked_sub(z_epoch)
                .context("服务器时间缺少有效UTC偏移")?;
            ensure!(
                l_diff.abs() <= 14 * 3600 && l_diff % 60 == 0,
                "服务器时间缺少有效UTC偏移"
            );
            l_diff
        }
    };
    let z_abbr: String = z_abbr_tokens
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(24)
        .collect::<String>()
        .trim()
        .to_owned();
    let z_abbr = if z_abbr == "%Z" { String::new() } else { z_abbr };
    Ok((z_epoch, z_offset_secs, z_abbr))
}

fn parse_file_times(c_output: &[u8], c_timestamps: &[u64]) -> Result<ServerFileTimes> {
    let z_text = std::str::from_utf8(c_output).context("服务器时间输出不是UTF-8")?;
    let mut z_zone = None;
    let mut z_current_zone = None;
    let mut z_posix_tz_raw = None;
    let mut z_now_local_raw = None;
    let mut z_has_batch_time = false;
    let mut z_formatted = HashMap::with_capacity(c_timestamps.len());
    for z_line in z_text.lines() {
        if let Some(z_name) = z_line.strip_prefix("HIPSSH_ZONE ") {
            ensure!(
                z_zone.is_none()
                    && z_name.len() <= 128
                    && !z_name.chars().any(char::is_control),
                "服务器时区名称无效"
            );
            z_zone = Some(z_name);
            continue;
        }
        if let Some(z_ptz) = z_line.strip_prefix("HIPSSH_POSIX_TZ ") {
            ensure!(
                z_posix_tz_raw.is_none()
                    && z_ptz.len() <= 128
                    && !z_ptz.chars().any(char::is_control),
                "服务器时区名称无效"
            );
            z_posix_tz_raw = Some(z_ptz);
            continue;
        }
        if let Some(z_now) = z_line.strip_prefix("HIPSSH_NOW_LOCAL ") {
            ensure!(
                z_now_local_raw.is_none()
                    && z_now.len() <= 128
                    && !z_now.chars().any(char::is_control),
                "服务器时间格式无效"
            );
            z_now_local_raw = Some(z_now);
            continue;
        }
        let Some(z_time) = z_line.strip_prefix("HIPSSH_TIME ") else {
            continue;
        };
        z_has_batch_time = true;
        let (z_timestamp, z_display) = z_time.split_once(' ').context("服务器时间行无效")?;
        let z_calendar = z_display.get(..16).context("服务器时间格式无效")?;
        ensure!(
            z_display.len() <= 64
                && !z_display.chars().any(char::is_control)
                && z_calendar.bytes().enumerate().all(|(i, c)| match i {
                    4 | 7 => c == b'-',
                    10 => c == b' ',
                    13 => c == b':',
                    _ => c.is_ascii_digit(),
                }),
            "服务器时间格式无效"
        );
        let z_offset = z_display.rsplit_once(' ').context("服务器时间缺少时区")?.1;
        ensure!(
            z_offset.len() == 5
                && matches!(z_offset.as_bytes()[0], b'+' | b'-')
                && z_offset.as_bytes()[1..].iter().all(u8::is_ascii_digit),
            "服务器时间缺少有效UTC偏移"
        );
        if z_current_zone.is_none() {
            z_current_zone = Some(
                z_display
                    .get(17..)
                    .context("服务器时间缺少时区名称")?
                    .trim()
                    .to_owned(),
            );
            continue;
        }
        let z_timestamp: u64 = z_timestamp.parse().context("服务器时间戳无效")?;
        ensure!(
            c_timestamps.binary_search(&z_timestamp).is_ok()
                && !z_formatted.contains_key(&z_timestamp),
            "服务器时间戳重复或超出请求范围"
        );
        z_formatted.insert(z_timestamp, z_display.to_owned());
    }

    // 兜底路径: 远端缺少 GNU date/Python 3, 仅输出单次 date 与可选 POSIX TZ, 由本机确定性换算.
    if !z_has_batch_time
        && let Some(l_now_line) = z_now_local_raw
    {
        let (l_now_epoch, l_now_offset, l_now_abbr) = parse_now_local_fallback(l_now_line)?;
        // 交叉校验: 仅当 POSIX TZ 在当前时刻算出的偏移与远端真实 date 偏移完全一致时才采用, 防止陈旧 /etc/TZ 误导.
        let l_posix = z_posix_tz_raw
            .and_then(parse_posix_tz)
            .filter(|c| c.resolve(l_now_epoch).0 == l_now_offset);
        for &l_ts in c_timestamps {
            let (l_off, l_abbr) = match &l_posix {
                Some(l_tz) => l_tz.resolve(l_ts.min(MAX_FILE_EPOCH_SECS as u64) as i64),
                None => (l_now_offset, l_now_abbr.as_str()),
            };
            z_formatted.insert(l_ts, format_epoch_with_offset(l_ts, l_off, l_abbr));
        }
        let l_now_display = match &l_posix {
            Some(l_tz) => {
                let (l_off, l_abbr) = l_tz.resolve(l_now_epoch);
                format_zone_display(l_abbr, l_off)
            }
            None => format_zone_display(&l_now_abbr, l_now_offset),
        };
        z_current_zone = Some(l_now_display);
    }

    ensure!(
        z_formatted.len() == c_timestamps.len(),
        "服务器没有返回全部文件时间"
    );
    let z_current_zone = z_current_zone.context("服务器没有返回当前时区")?;
    let z_timezone = match z_zone.filter(|c| !c.is_empty()) {
        Some(z_name) => format!("{z_name} ({z_current_zone})"),
        None => z_current_zone,
    };
    Ok(ServerFileTimes {
        timezone: Some(z_timezone),
        formatted: z_formatted,
        hint: None,
        expires_at: Instant::now() + Duration::from_secs(300),
    })
}

fn apply_file_times(
    c_times: &ServerFileTimes,
    c_entries: &mut [Value],
) -> (Option<String>, Option<String>) {
    for z_entry in c_entries {
        z_entry["modified_text"] = z_entry
            .get("modified_time")
            .and_then(Value::as_u64)
            .and_then(|c| c_times.formatted.get(&c))
            .map(|c| Value::String(c.clone()))
            .unwrap_or(Value::Null);
    }
    (c_times.timezone.clone(), c_times.hint.clone())
}

// 构造经 sh -s 执行的远端属主名称解析脚本:
// 正常 Linux 优先走 getent (兼容 LDAP/SSSD/AD 域账号); 缺 getent 或未命中时单次扫描 /etc/passwd 与 /etc/group,
// 仍未命中的 UID 再回退 id -un (兼容 macOS OpenDirectory).
fn build_file_owners_script(c_missing: &[(char, u32)]) -> String {
    let mut z_specs = String::new();
    for (kind, id) in c_missing {
        z_specs.push_str(&format!(" {kind}:{id}"));
    }
    format!(
        "LC_ALL=C; export LC_ALL\n\
has_getent=0; command -v getent >/dev/null 2>&1 && has_getent=1\n\
miss_u=' '; miss_g=' '\n\
for spec in{z_specs}; do\n\
  kind=${{spec%%:*}}; id=${{spec#*:}}; name=\n\
  if [ \"$has_getent\" -eq 1 ]; then\n\
    if [ \"$kind\" = U ]; then name=$(getent passwd \"$id\" 2>/dev/null | cut -d: -f1)\n\
    else name=$(getent group \"$id\" 2>/dev/null | cut -d: -f1); fi\n\
  fi\n\
  if [ -n \"$name\" ]; then\n\
    case \"$name\" in *[!A-Za-z0-9_.@+-]*) name=;; esac\n\
    printf 'HIPSSH_ID\\t%s\\t%s\\t%s\\n' \"$kind\" \"$id\" \"$name\"\n\
  elif [ \"$kind\" = U ]; then\n\
    miss_u=\"${{miss_u}}${{id}} \"\n\
  else\n\
    miss_g=\"${{miss_g}}${{id}} \"\n\
  fi\n\
done\n\
if [ \"$miss_u\" != ' ' ] && [ -r /etc/passwd ]; then\n\
  while IFS=: read -r n _ i _ || [ -n \"$i\" ]; do\n\
    case \"$i\" in ''|*[!0-9]*) continue;; esac\n\
    pat=\" $i \"\n\
    case \"$miss_u\" in *\"$pat\"*)\n\
      case \"$n\" in *[!A-Za-z0-9_.@+-]*) n=;; esac\n\
      printf 'HIPSSH_ID\\tU\\t%s\\t%s\\n' \"$i\" \"$n\"\n\
      miss_u=\"${{miss_u%%$pat*}} ${{miss_u#*$pat}}\"\n\
      [ \"$miss_u\" = ' ' ] && break\n\
    ;; esac\n\
  done < /etc/passwd\n\
fi\n\
if [ \"$miss_g\" != ' ' ] && [ -r /etc/group ]; then\n\
  while IFS=: read -r n _ i _ || [ -n \"$i\" ]; do\n\
    case \"$i\" in ''|*[!0-9]*) continue;; esac\n\
    pat=\" $i \"\n\
    case \"$miss_g\" in *\"$pat\"*)\n\
      case \"$n\" in *[!A-Za-z0-9_.@+-]*) n=;; esac\n\
      printf 'HIPSSH_ID\\tG\\t%s\\t%s\\n' \"$i\" \"$n\"\n\
      miss_g=\"${{miss_g%%$pat*}} ${{miss_g#*$pat}}\"\n\
      [ \"$miss_g\" = ' ' ] && break\n\
    ;; esac\n\
  done < /etc/group\n\
fi\n\
if [ \"$has_getent\" -eq 0 ] && [ \"$miss_u\" != ' ' ]; then\n\
  for id in $miss_u; do\n\
    name=$(id -un \"$id\" 2>/dev/null)\n\
    case \"$name\" in *[!A-Za-z0-9_.@+-]*) name=;; esac\n\
    printf 'HIPSSH_ID\\tU\\t%s\\t%s\\n' \"$id\" \"$name\"\n\
  done\n\
fi\n"
    )
}

// OPT8: 仅执行远端属主名称查询并写入会话缓存; 返回 true 表示并发抢槽遇 ChannelOpenFailure 需单次串行补查.
async fn fetch_file_owners(
    c_session: &Arc<LiveSession>,
    c_handle: &Arc<client::Handle<SshHandler>>,
    c_owner_ids: &[(Option<u32>, Option<u32>)],
    c_defer_refused: bool,
) -> bool {
    const IDENTITY_CACHE_TTL: Duration = Duration::from_secs(600);
    const MAX_IDENTITY_LOOKUPS: usize = 256;
    const MAX_IDENTITY_CACHE: usize = 1024;
    let z_now = Instant::now();
    let mut z_missing = Vec::new();
    if let Ok(mut z_cache) = c_session.identity_cache.lock() {
        z_cache.retain(|_, (_, expiry)| *expiry > z_now);
        for (uid, gid) in c_owner_ids {
            for (kind, id) in [('U', *uid), ('G', *gid)] {
                if let Some(id) = id {
                    let z_key = (kind, id);
                    if !z_cache.contains_key(&z_key)
                        && !z_missing.contains(&z_key)
                        && z_missing.len() < MAX_IDENTITY_LOOKUPS
                    {
                        z_missing.push(z_key);
                    }
                }
            }
        }
    }
    if z_missing.is_empty() {
        return false;
    }
    let z_script = build_file_owners_script(&z_missing);
    // 只有正常退出 (退出码 0) 才算查询成功: 执行被拒绝或中途断开时输出不完整, 不能把漏掉的 ID 长期缓存为"没有名字".
    let z_channel_res = tokio::time::timeout(Duration::from_secs(12), open_channel(c_handle, 12)).await;
    let z_resolved = match z_channel_res {
        Ok(Ok(l_channel)) => {
            let mut l_guard = ClosingChannel(Some(l_channel));
            tokio::time::timeout(
                Duration::from_secs(12),
                exec_collect(&mut l_guard, "sh -s", z_script.as_bytes(), 16 * 1024),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|(l_out, _, l_code)| (l_code == Some(0)).then_some(l_out))
        }
        Ok(Err(err)) if c_defer_refused && channel_open_refused(&err) => return true,
        Ok(Err(_)) | Err(_) => None,
    };
    // 查询成功但没有名字的 ID 长期缓存; 查询失败 (超时、通道打不开) 只短暂缓存,
    // 避免网络恢复后仍长时间显示数字, 也不会每次刷新都重复等待.
    let z_expiry = z_now + if z_resolved.is_some() { IDENTITY_CACHE_TTL } else { Duration::from_secs(30) };
    if let Ok(mut z_cache) = c_session.identity_cache.lock() {
        for z_key in &z_missing {
            cache_file_identity(&mut z_cache, *z_key, None, z_expiry, MAX_IDENTITY_CACHE);
        }
    }
    if let Some(z_output) = z_resolved {
        if let Ok(mut z_cache) = c_session.identity_cache.lock() {
            for z_line in String::from_utf8_lossy(&z_output).lines() {
                let mut z_parts = z_line.splitn(4, '\t');
                if z_parts.next() != Some("HIPSSH_ID") {
                    continue;
                }
                let (Some(z_kind), Some(z_id), Some(z_name)) =
                    (z_parts.next(), z_parts.next(), z_parts.next())
                else {
                    continue;
                };
                let (Some(z_kind), Ok(z_id)) = (z_kind.chars().next(), z_id.parse::<u32>())
                else {
                    continue;
                };
                if z_missing.contains(&(z_kind, z_id))
                    && z_name.len() <= 256
                    && !z_name.is_empty()
                    && !z_name.chars().any(|c| c.is_control() || c == '/')
                {
                    cache_file_identity(
                        &mut z_cache,
                        (z_kind, z_id),
                        Some(z_name.to_owned()),
                        z_now + IDENTITY_CACHE_TTL,
                        MAX_IDENTITY_CACHE,
                    );
                }
            }
        }
    }
    false
}

// OPT8: 属主填表内缓存 (uid, gid) -> "user/group", 避免 2 万行大目录重复 format! 分配.
fn apply_file_owners(
    c_session: &LiveSession,
    c_owner_ids: &[(Option<u32>, Option<u32>)],
    c_entries: &mut [Value],
) {
    let Ok(z_cache) = c_session.identity_cache.lock() else {
        return;
    };
    let mut z_pairs: HashMap<(u32, u32), String> = HashMap::new();
    for (i, (uid, gid)) in c_owner_ids.iter().enumerate() {
        if let (Some(uid), Some(gid)) = (uid, gid) {
            let l_owner = z_pairs.entry((*uid, *gid)).or_insert_with(|| {
                let l_uid = z_cache
                    .get(&('U', *uid))
                    .and_then(|(name, _)| name.as_deref())
                    .unwrap_or("");
                let l_gid = z_cache
                    .get(&('G', *gid))
                    .and_then(|(name, _)| name.as_deref())
                    .unwrap_or("");
                match (l_uid.is_empty(), l_gid.is_empty()) {
                    (false, false) => format!("{l_uid}/{l_gid}"),
                    (false, true) => format!("{l_uid}/{gid}"),
                    (true, false) => format!("{uid}/{l_gid}"),
                    (true, true) => format!("{uid}/{gid}"),
                }
            });
            c_entries[i]["owner"] = Value::String(l_owner.clone());
        }
    }
}

fn cache_file_identity(
    c_cache: &mut HashMap<(char, u32), (Option<String>, Instant)>,
    c_key: (char, u32),
    c_name: Option<String>,
    c_expiry: Instant,
    c_limit: usize,
) {
    if !c_cache.contains_key(&c_key) && c_cache.len() >= c_limit {
        if let Some(z_oldest) = c_cache
            .iter()
            .min_by_key(|(_, (_, expiry))| *expiry)
            .map(|(key, _)| *key)
        {
            c_cache.remove(&z_oldest);
        }
    }
    c_cache.insert(c_key, (c_name, c_expiry));
}

fn format_unix_permissions(c_mode: u32) -> String {
    let mut z_chars = ['-'; 10];
    z_chars[0] = match c_mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o010000 => 'p',
        0o020000 => 'c',
        0o060000 => 'b',
        0o140000 => 's',
        _ => '-',
    };
    for (i, bit) in [
        0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
    ]
    .into_iter()
    .enumerate()
    {
        if c_mode & bit != 0 {
            z_chars[i + 1] = ['r', 'w', 'x'][i % 3];
        }
    }
    if c_mode & 0o4000 != 0 {
        z_chars[3] = if c_mode & 0o100 != 0 { 's' } else { 'S' };
    }
    if c_mode & 0o2000 != 0 {
        z_chars[6] = if c_mode & 0o010 != 0 { 's' } else { 'S' };
    }
    if c_mode & 0o1000 != 0 {
        z_chars[9] = if c_mode & 0o001 != 0 { 't' } else { 'T' };
    }
    z_chars.iter().collect()
}

// 监控流单轮运行结果: 区分主动停止、永久不支持/拒绝 (立即停试) 与瞬态故障 (退避重连).
enum MonitorStreamOutcome {
    Stopped,
    Unsupported(String),
    Transient { err: anyhow::Error, exit_code: Option<u32> },
}

// 判断远端关闭监控通道是否属于永久不支持 (无 /proc、无 sh、Windows OpenSSH cmd 退出码 9009).
fn is_permanent_monitor_exit(c_sampled: bool, c_exit_code: Option<u32>) -> bool {
    c_exit_code == Some(42) || (!c_sampled && matches!(c_exit_code, Some(126 | 127 | 9009)))
}

// 监控使用一条常驻通道: 通过零反斜杠/零换行的 POSIX 启动命令读入脚本文本 (兼容 bash/dash/ash/zsh/fish/csh/tcsh),
// 由本机按前后台动态下发指令: 前台每秒采样且每 3 秒附带进程列表 ("F"), 后台每秒仅采基础与网络 ("L", 跳过进程遍历).
// 速率按服务器 /proc/uptime 计算, 不受网络延迟抖动影响. 通道中断后 3 秒重连, 连续失败时逐次放慢; 明确不支持或拒绝 exec 时立即停试.
async fn monitor_loop(
    c_session: Weak<LiveSession>,
    c_gen: u64,
    mut c_stop: oneshot::Receiver<()>,
    mut c_foreground: tokio::sync::watch::Receiver<bool>,
) {
    let mut z_failed_since: Option<Instant> = None;
    // 连续快速结束的次数 (运行超过 15 秒才结束的不算).
    let mut z_streak = 0u32;
    // 从未产出样本且 3 秒内带非零退出码速退的连续次数 (如 Windows PowerShell 不支持 sh 返回退出码 1).
    let mut z_fast_unsampled_exits = 0u32;
    let z_online = |c: &LiveSession| {
        c.status.lock().is_ok_and(|s| s.as_str() == "connected")
            && c.shell_ready.load(Ordering::Acquire)
            && lock_unpoison(&c.handle).as_ref().is_some_and(|l| !l.is_closed())
    };
    loop {
        if !matches!(c_stop.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return;
        }
        let Some(l_session) = c_session.upgrade() else { return; };
        if !z_online(&l_session) {
            return;
        }
        let z_started = Instant::now();
        let mut z_sampled = false;
        let z_result = monitor_stream(&l_session, c_gen, &mut z_sampled, &mut c_stop, &mut c_foreground).await;
        if !z_online(&l_session) {
            return;
        }
        match z_result {
            Ok(MonitorStreamOutcome::Stopped) => return,
            Ok(MonitorStreamOutcome::Unsupported(l_reason)) => {
                l_session.monitor_unsupported.store(true, Ordering::Release);
                apply_monitor_error(&l_session, c_gen, &anyhow::anyhow!(l_reason));
                return;
            }
            Ok(MonitorStreamOutcome::Transient { err, exit_code }) => {
                if z_sampled {
                    z_fast_unsampled_exits = 0;
                } else if exit_code.is_some_and(|c| c != 0) && z_started.elapsed() < Duration::from_secs(3) {
                    z_fast_unsampled_exits += 1;
                    if z_fast_unsampled_exits >= 2 {
                        l_session.monitor_unsupported.store(true, Ordering::Release);
                        apply_monitor_error(&l_session, c_gen, &anyhow::anyhow!("服务器不支持 /proc 系统监控"));
                        return;
                    }
                }
                let l_now = Instant::now();
                if z_sampled && z_started.elapsed() > Duration::from_secs(15) {
                    z_failed_since = None;
                    z_streak = 0;
                }
                let l_since = *z_failed_since.get_or_insert(if z_sampled { l_now } else { z_started });
                if l_since.elapsed() >= Duration::from_secs(15) {
                    apply_monitor_error(&l_session, c_gen, &err);
                }
            }
            Err(err) => {
                let l_now = Instant::now();
                // 确实收到过采样且稳定运行超过 15 秒后才中断的, 以当前时刻作为新一轮失败起点.
                if z_sampled && z_started.elapsed() > Duration::from_secs(15) {
                    z_failed_since = None;
                    z_streak = 0;
                }
                let l_since = *z_failed_since.get_or_insert(if z_sampled { l_now } else { z_started });
                if l_since.elapsed() >= Duration::from_secs(15) {
                    apply_monitor_error(&l_session, c_gen, &err);
                }
            }
        }
        drop(l_session);
        // 连续很快失败时逐次加长间隔到 60 秒, 不每 3 秒新开一次命令; 收到停止信号时立即退出.
        z_streak = z_streak.saturating_add(1);
        tokio::select! {
            biased;
            _ = &mut c_stop => return,
            _ = tokio::time::sleep(Duration::from_secs((3u64 << z_streak.saturating_sub(1).min(5)).min(60))) => {}
        }
    }
}

// 远端进程原始行采集上限: 有 awk 时按 rss>0 用户进程优先输出最多 2048 项 (约 78 KiB), 无 awk 时退回纯 shell 512 项.
const MAX_RAW_PROCESSES: usize = 2048;

// 监控启动命令: 不含反斜杠、换行、感叹号与嵌套单引号, 经任意登录 shell (含 fish/csh/tcsh) 均原样送入 sh -c.
// 脚本源从 -c 参数执行而非 stdin, 因此后续 stdin 全由 read -r 按行独占消费, 绝不与 shell 词法缓冲冲突.
const MONITOR_BOOTSTRAP_CMD: &str = "sh -c 's=;ok=0;while IFS= read -r l;do [ \"$l\" = HIPSSH_SCRIPT_END ]&&{ ok=1;break;};s=\"$s $l\";done;[ \"$ok\" -eq 1 ]&&eval \"$s\"'";

// 经 MONITOR_BOOTSTRAP_CMD 拼接执行的 POSIX 监控脚本 (每行末尾均含显式分号或块关键字, 不使用 # 注释):
// 1. 启动先检查 /proc 可读性 (不支持返回 42), 外提 getconf PAGESIZE/CLK_TCK 与 awk 探测至循环前仅执行一次 (R4).
//    仅当 getconf 缺失或返回空 (如 OpenWrt/ImmortalWrt/Alpine/BusyBox) 时, 优先读取内核 ELF 辅助向量 /proc/self/auxv
//    与 /proc/self/exe 前 6 字节头, 由客户端按真实字宽与字节序解码 AT_PAGESZ / AT_CLKTCK (兼容无 smaps 的精简内核及 64K 页/大小端架构);
//    若连 hexdump/od 均缺失, 再回退 /proc/self/smaps + uname -m; 仍拿不到则保持安全跳过进程列表, 严禁硬编码 4096.
// 2. 输出启动参数与 HIPSSH_READY 后进入内建 read 阻塞等待 (零远端 sleep fork 开销): 收到 F 采全量含进程, 收到 L 仅采基础与网络, 收到 Q/EOF 立即退出.
// 3. 网络段同步枚举 /sys/class/net/*/lower_* 内核依附关系 (纯 shell 内建零 fork), 供客户端按真实层级去重而不堆砌网卡名称黑名单.
const MONITOR_SCRIPT: &str = concat!(
    "exec 2>/dev/null;\n",
    "[ -r /proc/stat ] && [ -r /proc/meminfo ] || exit 42;\n",
    "PS=$(getconf PAGESIZE 2>/dev/null);\n",
    "case \"$PS\" in ''|*[!0-9]*) PS=;; esac;\n",
    "CT=$(getconf CLK_TCK 2>/dev/null);\n",
    "case \"$CT\" in ''|*[!0-9]*) CT=;; esac;\n",
    "HAS_AUXV=0;\n",
    "if [ -z \"$PS\" ] || [ -z \"$CT\" ]; then\n",
    "  if [ -r /proc/self/auxv ] && [ -r /proc/self/exe ]; then\n",
    "    if command -v hexdump >/dev/null 2>&1; then\n",
    "      ELF_H=$(dd if=/proc/self/exe bs=6 count=1 2>/dev/null | hexdump -ve '1/1 \"%02x\"');\n",
    "      AUXV_H=$(hexdump -ve '1/1 \"%02x\"' /proc/self/auxv);\n",
    "    elif command -v od >/dev/null 2>&1; then\n",
    "      ELF_H=$(dd if=/proc/self/exe bs=6 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\t\\r\\n');\n",
    "      AUXV_H=$(od -An -tx1 /proc/self/auxv | tr -d ' \\t\\r\\n');\n",
    "    fi;\n",
    "    if [ -n \"$ELF_H\" ] && [ -n \"$AUXV_H\" ]; then\n",
    "      printf 'HIPSSH_ELF\\t%s\\nHIPSSH_AUXV\\t%s\\n' \"$ELF_H\" \"$AUXV_H\";\n",
    "      HAS_AUXV=1;\n",
    "    fi;\n",
    "  fi;\n",
    "  if [ -z \"$PS\" ] && [ \"$HAS_AUXV\" -eq 0 ] && [ -r /proc/self/smaps ]; then\n",
    "    while IFS=' ' read -r k v u; do\n",
    "      case \"$k:$u\" in KernelPageSize::kB) case \"$v\" in ''|*[!0-9]*) ;; *) [ \"$v\" -gt 0 ] && { PS=$((v*1024)); break; };; esac;; esac;\n",
    "    done < /proc/self/smaps;\n",
    "  fi;\n",
    "  if [ -z \"$CT\" ] && [ \"$HAS_AUXV\" -eq 0 ]; then\n",
    "    case \"$(uname -m 2>/dev/null)\" in ''|alpha*|ia64*) ;; *) CT=100;; esac;\n",
    "  fi;\n",
    "fi;\n",
    "HAS_AWK=0; command -v awk >/dev/null 2>&1 && HAS_AWK=1;\n",
    "printf 'HIPSSH_PAGE_SIZE\\t%s\\nHIPSSH_CLK_TCK\\t%s\\n' \"$PS\" \"$CT\";\n",
    "printf 'HIPSSH_READY\\n' || exit 0;\n",
    "while IFS= read -r m; do\n",
    "  [ \"$m\" = Q ] && exit 0;\n",
    "  if [ \"$m\" = F ] && { [ -n \"$PS\" ] && [ -n \"$CT\" ] || [ \"$HAS_AUXV\" -eq 1 ]; }; then\n",
    "    printf 'HIPSSH_PROC_BEGIN\\n';\n",
    "    if [ \"$HAS_AWK\" -eq 1 ]; then\n",
    "      printf '%s\\n' /proc/[0-9]*/stat | awk 'BEGIN{cap=2048;u=0;kn=0;tr=0}{f=$0;s=\"\";while((getline l < f)>0){s=s l}close(f);if(s==\"\")next;p1=index(s,\" (\");if(p1<2)next;pid=substr(s,1,p1-1);rest=substr(s,p1+2);p2=0;off=0;tmp=rest;while((k=index(tmp,\") \"))>0){p2=off+k;off+=k+1;tmp=substr(tmp,k+2)}if(p2<1)next;comm=substr(rest,1,p2-1);gsub(/\\t/,\" \",comm);n=split(substr(rest,p2+2),a,\" \");if(n<22)next;row=\"C\\t\" pid \"\\t\" a[12] \"\\t\" a[13] \"\\t\" a[20] \"\\t\" a[22] \"\\t\" comm;if(a[22]+0>0){if(u<cap){print row;u++}else{tr=1}}else{if(kn<cap){ka[++kn]=row}else{tr=1}}}END{rem=cap-u;if(kn>rem){tr=1;kn=rem}for(j=1;j<=kn;j++){print ka[j]}printf \"HIPSSH_PROC_END\\t%d\\n\",tr}';\n",
    "    else\n",
    "      count=0; truncated=0;\n",
    "      for f in /proc/[0-9]*/stat; do\n",
    "        [ -r \"$f\" ] || continue;\n",
    "        if [ \"$count\" -ge 512 ]; then truncated=1; break; fi;\n",
    "        line=; while IFS= read -r part || [ -n \"$part\" ]; do line=\"$line$part\"; done < \"$f\";\n",
    "        printf 'P\\t%s\\n' \"$line\";\n",
    "        count=$((count+1));\n",
    "      done;\n",
    "      printf 'HIPSSH_PROC_END\\t%s\\n' \"$truncated\";\n",
    "    fi;\n",
    "    printf 'HIPSSH_PAGE_SIZE\\t%s\\n' \"$PS\";\n",
    "    printf 'HIPSSH_CLK_TCK\\t%s\\n' \"$CT\";\n",
    "  fi;\n",
    "  IFS=' ' read -r up rest < /proc/uptime;\n",
    "  printf 'HIPSSH_UPTIME\\t%s\\n' \"$up\";\n",
    "  cat /proc/stat /proc/meminfo;\n",
    "  printf 'HIPSSH_NET_BEGIN\\n';\n",
    "  cat /proc/net/dev;\n",
    "  for d in /sys/class/net/*/lower_*; do [ -e \"$d\" ] && printf 'HIPSSH_NET_LOWER\\t%s\\n' \"${d#/sys/class/net/}\"; done;\n",
    "  printf 'HIPSSH_NET_END\\nHIPSSH_SAMPLE_END\\n' || exit 0;\n",
    "done\n",
    "HIPSSH_SCRIPT_END\n",
);

async fn shutdown_monitor_channel<W: tokio::io::AsyncWrite + Unpin>(
    c_channel: &mut ClosingChannel,
    c_stdin: &mut W,
) {
    let _ = tokio::time::timeout(Duration::from_millis(120), async {
        let _ = c_stdin.write_all(b"Q\n").await;
        let _ = c_stdin.shutdown().await;
    })
    .await;
    c_channel.shutdown().await;
}

async fn monitor_stream(
    c_session: &Arc<LiveSession>,
    c_gen: u64,
    c_sampled: &mut bool,
    c_stop: &mut oneshot::Receiver<()>,
    c_foreground: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<MonitorStreamOutcome> {
    const READY_MARK: &[u8] = b"HIPSSH_READY\n";
    const SAMPLE_END: &[u8] = b"HIPSSH_SAMPLE_END\n";
    let z_handle = c_session.ssh_handle()?;
    // 守卫保证通道在出错、卡住、停止或会话结束时关闭, 不占用服务器会话名额.
    let z_opened = tokio::select! {
        biased;
        _ = &mut *c_stop => return Ok(MonitorStreamOutcome::Stopped),
        l_res = open_channel(&z_handle, 15) => l_res.context("打开监控通道超时")?,
    };
    let mut channel = ClosingChannel(Some(z_opened));
    tokio::select! {
        biased;
        _ = &mut *c_stop => {
            channel.shutdown().await;
            return Ok(MonitorStreamOutcome::Stopped);
        }
        l_res = tokio::time::timeout(Duration::from_secs(10), channel.exec(true, MONITOR_BOOTSTRAP_CMD)) => {
            l_res.context("启动远端监控命令超时")??;
        }
    }
    let mut z_stdin = channel.make_writer();
    let mut z_buffer = Vec::with_capacity(64 * 1024);
    let mut z_exit_code = None;
    // 阶段 1: 写入脚本文本并等待远端回传 HIPSSH_READY, 边写边收避免对端拒绝 exec 或退出 42 时写端遮蔽真实原因.
    let (z_startup_page_size, z_startup_clk_tck) = {
        let mut z_script_sent = false;
        let z_started = Instant::now();
        let mut z_write_fut = Box::pin(z_stdin.write_all(MONITOR_SCRIPT.as_bytes()));
        loop {
            if z_started.elapsed() >= Duration::from_secs(25) {
                channel.shutdown().await;
                bail!("远端监控无响应");
            }
            let z_message = tokio::select! {
                biased;
                _ = &mut *c_stop => {
                    channel.shutdown().await;
                    return Ok(MonitorStreamOutcome::Stopped);
                }
                _ = &mut z_write_fut, if !z_script_sent => {
                    z_script_sent = true;
                    continue;
                }
                l_res = tokio::time::timeout(Duration::from_secs(25).saturating_sub(z_started.elapsed()), channel.wait()) => {
                    match l_res {
                        Ok(l_msg) => l_msg,
                        Err(_) => {
                            channel.shutdown().await;
                            bail!("远端监控无响应");
                        }
                    }
                }
            };
            match z_message {
                Some(ChannelMsg::Data { data }) => {
                    let l_prev_len = z_buffer.len();
                    z_buffer.extend_from_slice(&data);
                    ensure!(z_buffer.len() <= 1024 * 1024, "远端监控采样输出超过1MiB上限");
                    let l_scan_from = l_prev_len.saturating_sub(READY_MARK.len().saturating_sub(1));
                    if let Some(l_rel) = z_buffer[l_scan_from..]
                        .windows(READY_MARK.len())
                        .position(|c| c == READY_MARK)
                    {
                        let l_ready_pos = l_scan_from + l_rel;
                        let l_params = parse_monitor_startup_params(&String::from_utf8_lossy(
                            &z_buffer[..l_ready_pos],
                        ));
                        let l_after = l_ready_pos + READY_MARK.len();
                        z_buffer.drain(..l_after);
                        break l_params;
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => z_exit_code = Some(exit_status),
                Some(ChannelMsg::Failure) => {
                    channel.shutdown().await;
                    return Ok(MonitorStreamOutcome::Unsupported("服务器拒绝执行监控命令".into()));
                }
                Some(ChannelMsg::Eof) => {}
                Some(ChannelMsg::Close) | None => {
                    if is_permanent_monitor_exit(*c_sampled, z_exit_code) {
                        return Ok(MonitorStreamOutcome::Unsupported("服务器不支持 /proc 系统监控".into()));
                    }
                    return Ok(MonitorStreamOutcome::Transient {
                        err: anyhow::anyhow!("远端监控已结束"),
                        exit_code: z_exit_code,
                    });
                }
                Some(_) => {}
            }
        }
    };

    // 阶段 2: 请求-应答前后台分级循环. 前台每秒采基础并每 3 秒采进程 ("F"), 后台每秒仅采基础与网络 ("L").
    let z_can_proc = z_startup_page_size > 0 && z_startup_clk_tck > 0;
    let mut z_previous: Option<ProcSample> = None;
    let mut z_previous_proc: Option<ProcProcessSample> = None;
    let mut z_last_proc_at: Option<Instant> = None;
    let mut z_fg_closed = false;
    loop {
        if !matches!(c_stop.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            shutdown_monitor_channel(&mut channel, &mut z_stdin).await;
            return Ok(MonitorStreamOutcome::Stopped);
        }
        let z_is_fg = *c_foreground.borrow_and_update();
        let z_want_proc = z_can_proc
            && z_is_fg
            && z_last_proc_at.is_none_or(|c| c.elapsed() >= Duration::from_millis(2800));
        let z_cmd: &[u8] = if z_want_proc { b"F\n" } else { b"L\n" };
        // 半双工锁步: 发起新一轮请求前清空缓冲, 防止意外噪声污染新帧.
        z_buffer.clear();
        let z_req_at = Instant::now();
        let z_write_err = tokio::select! {
            biased;
            _ = &mut *c_stop => {
                // 取消进行中的 ChannelTx::write_all 后不再复用 z_stdin 写 Q, 直接关闭通道释放远端.
                channel.shutdown().await;
                return Ok(MonitorStreamOutcome::Stopped);
            }
            l_res = tokio::time::timeout(Duration::from_secs(10), z_stdin.write_all(z_cmd)) => {
                match l_res {
                    Ok(Ok(())) => None,
                    Ok(Err(err)) => Some(anyhow::anyhow!("发送监控采样指令失败: {err}")),
                    Err(_) => {
                        channel.shutdown().await;
                        bail!("远端监控无响应");
                    }
                }
            }
        };
        // 写端已报错时进入独立 2 秒收尾循环, 仅回收远端 ExitStatus/Failure/Close, 绝不吞错或按写前时间提前超时.
        let z_wait_started = Instant::now();
        if let Some(l_err) = z_write_err {
            loop {
                let l_left = Duration::from_secs(2).saturating_sub(z_wait_started.elapsed());
                if l_left.is_zero() {
                    channel.shutdown().await;
                    return Ok(MonitorStreamOutcome::Transient {
                        err: l_err,
                        exit_code: z_exit_code,
                    });
                }
                let l_msg = tokio::select! {
                    biased;
                    _ = &mut *c_stop => {
                        channel.shutdown().await;
                        return Ok(MonitorStreamOutcome::Stopped);
                    }
                    l_res = tokio::time::timeout(l_left, channel.wait()) => match l_res {
                        Ok(l_m) => l_m,
                        Err(_) => {
                            channel.shutdown().await;
                            return Ok(MonitorStreamOutcome::Transient {
                                err: l_err,
                                exit_code: z_exit_code,
                            });
                        }
                    },
                };
                match l_msg {
                    Some(ChannelMsg::ExitStatus { exit_status }) => z_exit_code = Some(exit_status),
                    Some(ChannelMsg::Failure) => {
                        channel.shutdown().await;
                        return Ok(MonitorStreamOutcome::Unsupported("服务器拒绝执行监控命令".into()));
                    }
                    Some(ChannelMsg::Close) | None => {
                        if is_permanent_monitor_exit(*c_sampled, z_exit_code) {
                            return Ok(MonitorStreamOutcome::Unsupported("服务器不支持 /proc 系统监控".into()));
                        }
                        return Ok(MonitorStreamOutcome::Transient {
                            err: l_err,
                            exit_code: z_exit_code,
                        });
                    }
                    Some(_) => {}
                }
            }
        }
        // 等待本轮单帧响应 (跨国代理抖动或远端遍历进程耗时较长时留足 25 秒).
        let mut z_frame_done = false;
        while !z_frame_done {
            if z_wait_started.elapsed() >= Duration::from_secs(25) {
                channel.shutdown().await;
                bail!("远端监控无响应");
            }
            let z_message = tokio::select! {
                biased;
                _ = &mut *c_stop => {
                    shutdown_monitor_channel(&mut channel, &mut z_stdin).await;
                    return Ok(MonitorStreamOutcome::Stopped);
                }
                l_res = tokio::time::timeout(Duration::from_secs(25).saturating_sub(z_wait_started.elapsed()), channel.wait()) => {
                    match l_res {
                        Ok(l_msg) => l_msg,
                        Err(_) => {
                            channel.shutdown().await;
                            bail!("远端监控无响应");
                        }
                    }
                }
            };
            match z_message {
                Some(ChannelMsg::Data { data }) => {
                    let l_prev_len = z_buffer.len();
                    z_buffer.extend_from_slice(&data);
                    let mut l_scan_from = l_prev_len.saturating_sub(SAMPLE_END.len().saturating_sub(1));
                    let mut l_offset = 0usize;
                    while let Some(l_rel) = z_buffer[l_scan_from..]
                        .windows(SAMPLE_END.len())
                        .position(|c| c == SAMPLE_END)
                    {
                        let l_end = l_scan_from + l_rel;
                        let l_frame_len = l_end - l_offset;
                        ensure!(l_frame_len <= 1024 * 1024, "远端监控采样输出超过1MiB上限");
                        let l_sample = parse_proc_sample_with_defaults(
                            &String::from_utf8_lossy(&z_buffer[l_offset..l_end]),
                            z_startup_page_size,
                            z_startup_clk_tck,
                        )?;
                        apply_monitor_sample(c_session, c_gen, &mut z_previous, &mut z_previous_proc, l_sample);
                        *c_sampled = true;
                        z_frame_done = true;
                        l_offset = l_end + SAMPLE_END.len();
                        l_scan_from = l_offset;
                    }
                    if l_offset > 0 {
                        z_buffer.drain(..l_offset);
                    }
                    ensure!(z_buffer.len() <= 1024 * 1024, "远端监控采样输出超过1MiB上限");
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => z_exit_code = Some(exit_status),
                Some(ChannelMsg::Failure) => {
                    channel.shutdown().await;
                    return Ok(MonitorStreamOutcome::Unsupported("服务器拒绝执行监控命令".into()));
                }
                Some(ChannelMsg::Eof) => {}
                Some(ChannelMsg::Close) | None => {
                    if is_permanent_monitor_exit(*c_sampled, z_exit_code) {
                        return Ok(MonitorStreamOutcome::Unsupported("服务器不支持 /proc 系统监控".into()));
                    }
                    return Ok(MonitorStreamOutcome::Transient {
                        err: anyhow::anyhow!("远端监控已结束"),
                        exit_code: z_exit_code,
                    });
                }
                Some(_) => {}
            }
        }
        if z_want_proc {
            // 按发起时刻记录进程采样基点, 避免跨国 RTT 导致稳态前台每 3 秒漏拍或提前压缩网络曲线.
            z_last_proc_at = Some(z_req_at);
        }
        // 对齐 1 秒节拍; 仅当本轮后台 L 采样期间切入前台且缺近期进程数据时, 缩短等待至最多 400ms 尽快补采进程.
        let z_done_at = Instant::now();
        let mut z_next_due = (z_req_at + Duration::from_secs(1))
            .max(z_done_at + Duration::from_millis(200));
        let z_fast_due = z_done_at + Duration::from_millis(400);
        if z_can_proc
            && !z_is_fg
            && *c_foreground.borrow_and_update()
            && z_last_proc_at.is_none_or(|c| c.elapsed() >= Duration::from_millis(2800))
        {
            z_next_due = z_next_due.min(z_fast_due);
        }
        loop {
            let l_wait = z_next_due.saturating_duration_since(Instant::now());
            if l_wait.is_zero() {
                break;
            }
            tokio::select! {
                biased;
                _ = &mut *c_stop => {
                    shutdown_monitor_channel(&mut channel, &mut z_stdin).await;
                    return Ok(MonitorStreamOutcome::Stopped);
                }
                l_changed = c_foreground.changed(), if !z_fg_closed => {
                    match l_changed {
                        Ok(()) => {
                            if z_can_proc
                                && *c_foreground.borrow_and_update()
                                && z_last_proc_at.is_none_or(|c| c.elapsed() >= Duration::from_millis(2800))
                            {
                                z_next_due = z_next_due.min(z_fast_due);
                            }
                        }
                        Err(_) => {
                            // watch 发送端已被 disarm_monitor 释放: 关闭本分支守卫防止 biased select 空转.
                            z_fg_closed = true;
                        }
                    }
                }
                l_msg = channel.wait() => {
                    match l_msg {
                        Some(ChannelMsg::ExitStatus { exit_status }) => z_exit_code = Some(exit_status),
                        Some(ChannelMsg::Failure) => {
                            channel.shutdown().await;
                            return Ok(MonitorStreamOutcome::Unsupported("服务器拒绝执行监控命令".into()));
                        }
                        Some(ChannelMsg::Eof) => {}
                        Some(ChannelMsg::Close) | None => {
                            if is_permanent_monitor_exit(*c_sampled, z_exit_code) {
                                return Ok(MonitorStreamOutcome::Unsupported("服务器不支持 /proc 系统监控".into()));
                            }
                            return Ok(MonitorStreamOutcome::Transient {
                                err: anyhow::anyhow!("远端监控已结束"),
                                exit_code: z_exit_code,
                            });
                        }
                        Some(_) => {}
                    }
                }
                _ = tokio::time::sleep(l_wait) => break,
            }
        }
    }
}

// 两次采样的间隔: 优先用服务器运行时间, 缺少时退回本机收到的时间.
fn sample_elapsed_parts(
    c_new_uptime: Option<f64>,
    c_new_at: Instant,
    c_old_uptime: Option<f64>,
    c_old_at: Instant,
) -> f64 {
    match (c_new_uptime, c_old_uptime) {
        (Some(l_new), Some(l_old)) if l_new > l_old => (l_new - l_old).max(0.001),
        // 本机接收间隔: 积压的多帧集中到达时会接近 0, 产生尖峰; 远端脚本每次采样至少间隔 1 秒, 以此为下限.
        _ => c_new_at.duration_since(c_old_at).as_secs_f64().max(1.0),
    }
}

fn apply_monitor_sample(
    c_session: &LiveSession,
    c_gen: u64,
    c_previous: &mut Option<ProcSample>,
    c_previous_proc: &mut Option<ProcProcessSample>,
    mut z_sample: ProcSample,
) {
    let z_has_delta = c_previous.is_some();
    let (z_cpu_percent, z_rx_rate, z_tx_rate, mut z_interfaces) =
        if let Some(z_old) = c_previous.take() {
            let z_elapsed = sample_elapsed_parts(
                z_sample.uptime,
                z_sample.sampled_at,
                z_old.uptime,
                z_old.sampled_at,
            );
            let z_cpu_percent = if z_sample.cpu_total > z_old.cpu_total {
                (z_sample
                    .cpu_total
                    .saturating_sub(z_old.cpu_total)
                    .saturating_sub(z_sample.cpu_idle.saturating_sub(z_old.cpu_idle)))
                    as f64
                    / (z_sample.cpu_total - z_old.cpu_total) as f64
                    * 100.0
            } else {
                0.0
            };
            let z_old_interfaces: HashMap<&str, &InterfaceSample> = z_old
                .interfaces
                .iter()
                .map(|i| (i.name.as_str(), i))
                .collect();
            let (z_interfaces, z_rx, z_tx) = build_interface_metrics(
                &z_sample.interfaces,
                &z_old_interfaces,
                z_elapsed,
            );
            (z_cpu_percent.clamp(0.0, 100.0), z_rx, z_tx, z_interfaces)
        } else {
            let (z_interfaces, _, _) =
                build_interface_metrics(&z_sample.interfaces, &HashMap::new(), 1.0);
            (0.0, 0, 0, z_interfaces)
        };
    // 进程列表每 3 次采样才有一次, 其间沿用上一次的结果; 进程 CPU 按相邻两次进程采样计算.
    let z_processes = z_sample.has_processes.then(|| {
        let l_processes = match c_previous_proc.as_ref() {
            Some(l_old) => build_process_metrics(
                &z_sample,
                &l_old.processes,
                sample_elapsed_parts(
                    z_sample.uptime,
                    z_sample.sampled_at,
                    l_old.uptime,
                    l_old.sampled_at,
                ),
            ),
            None => build_process_metrics(&z_sample, &z_sample.processes, 1.0),
        };
        (l_processes, z_sample.processes_truncated || z_sample.processes.len() > 128)
    });
    // 沿用 monitor_ctrl -> monitor 固定锁序校验代次, 防止已停用的旧流在途包覆盖新流或已清空状态.
    let z_ctrl = lock_unpoison(&c_session.monitor_ctrl);
    if z_ctrl.generation == c_gen
        && let Ok(mut monitor) = c_session.monitor.lock()
    {
        let z_is_active = z_ctrl.active;
        // 写时复制: 绝大多数情况下引用计数为 1 (尤其后台会话), 直接拿回所有权零拷贝复用历史队列与进程 Arc.
        let mut z_prev = monitor
            .take()
            .map(|c| Arc::try_unwrap(c).unwrap_or_else(|l| (*l).clone()));
        let z_prior_valid = z_prev.as_ref().is_some_and(|m| m.memory_total_bytes > 0);
        // 最小化恢复或短暂断流重连后的首帧尚无增量: 保留已有历史与速率不注入伪 0 谷值, 待 1 秒后次帧写入真实速率.
        let z_keep_prior_rates = !z_has_delta && z_prior_valid;
        let mut history = z_prev
            .as_mut()
            .map(|m| std::mem::take(&mut m.history))
            .unwrap_or_default();
        if z_has_delta {
            history.push(z_rx_rate, z_tx_rate);
        }
        for z_interface in &mut z_interfaces {
            if let Some(z_old_monitor) = z_prev.as_mut()
                && let Some(z_old_interface) = z_old_monitor
                    .interfaces
                    .iter_mut()
                    .find(|i| i.name == z_interface.name)
            {
                z_interface.history = std::mem::take(&mut z_old_interface.history);
                if z_keep_prior_rates {
                    z_interface.rx_bytes_per_sec = z_old_interface.rx_bytes_per_sec;
                    z_interface.tx_bytes_per_sec = z_old_interface.tx_bytes_per_sec;
                }
            }
            if z_has_delta {
                z_interface
                    .history
                    .push(z_interface.rx_bytes_per_sec, z_interface.tx_bytes_per_sec);
            }
        }
        let z_eff_cpu = if z_keep_prior_rates {
            z_prev.as_ref().map_or(0.0, |m| m.cpu_percent)
        } else {
            z_cpu_percent
        };
        let z_eff_rx = if z_keep_prior_rates {
            z_prev.as_ref().map_or(0, |m| m.rx_bytes_per_sec)
        } else {
            z_rx_rate
        };
        let z_eff_tx = if z_keep_prior_rates {
            z_prev.as_ref().map_or(0, |m| m.tx_bytes_per_sec)
        } else {
            z_tx_rate
        };
        // 按值移出旧进程 Arc, 避免 std::mem::take 为轻量帧无谓分配空 ArcInner.
        let (z_procs, z_procs_rev, z_procs_truncated) = match (z_processes, z_prev) {
            (Some((l_processes, l_trunc)), l_prev) => (
                Arc::new(l_processes),
                l_prev.map_or(1, |m| m.processes_rev.wrapping_add(1)),
                l_trunc,
            ),
            (None, Some(m)) => (m.processes, m.processes_rev, m.processes_truncated),
            (None, None) => (Arc::new(Vec::new()), 0, false),
        };
        *monitor = Some(Arc::new(MonitorData {
            cpu_percent: z_eff_cpu,
            memory_used_bytes: z_sample.memory_used,
            memory_total_bytes: z_sample.memory_total,
            swap_used_bytes: z_sample.swap_used,
            swap_total_bytes: z_sample.swap_total,
            memory_cache_bytes: z_sample.memory_cache,
            rx_bytes_per_sec: z_eff_rx,
            tx_bytes_per_sec: z_eff_tx,
            processes_truncated: z_procs_truncated,
            processes: z_procs,
            processes_rev: z_procs_rev,
            interfaces: z_interfaces,
            interfaces_truncated: z_sample.interfaces_truncated,
            error: None,
            history,
        }));
        c_session.monitor_rev.fetch_add(1, Ordering::Release);
        // 仅活跃标签推进 active_monitor_rev 触发桌面侧栏刷新, 后台标签静默入缓存, 零界面重绘与零快照重建.
        if z_is_active {
            c_session.active_monitor_rev.fetch_add(1, Ordering::Release);
        }
    }
    drop(z_ctrl);
    if z_sample.has_processes {
        *c_previous_proc = Some(ProcProcessSample {
            processes: std::mem::take(&mut z_sample.processes),
            uptime: z_sample.uptime,
            sampled_at: z_sample.sampled_at,
        });
    }
    *c_previous = Some(z_sample);
}

fn apply_monitor_error(c_session: &LiveSession, c_gen: u64, err: &anyhow::Error) {
    let z_ctrl = lock_unpoison(&c_session.monitor_ctrl);
    if z_ctrl.generation != c_gen {
        return;
    }
    let z_is_active = z_ctrl.active;
    if let Ok(mut monitor) = c_session.monitor.lock() {
        let z_msg = safe_error(&format!("{err:#}"));
        let z_next = match monitor
            .take()
            .map(|c| Arc::try_unwrap(c).unwrap_or_else(|l| (*l).clone()))
        {
            Some(mut m) => {
                m.rx_bytes_per_sec = 0;
                m.tx_bytes_per_sec = 0;
                for l_iface in &mut m.interfaces {
                    l_iface.rx_bytes_per_sec = 0;
                    l_iface.tx_bytes_per_sec = 0;
                }
                m.error = Some(z_msg);
                m
            }
            None => MonitorData {
                cpu_percent: 0.0,
                memory_used_bytes: 0,
                memory_total_bytes: 0,
                swap_used_bytes: 0,
                swap_total_bytes: 0,
                memory_cache_bytes: 0,
                rx_bytes_per_sec: 0,
                tx_bytes_per_sec: 0,
                processes: Arc::new(Vec::new()),
                processes_rev: 0,
                processes_truncated: false,
                interfaces: Vec::new(),
                interfaces_truncated: false,
                error: Some(z_msg),
                history: MonitorHistory::default(),
            },
        };
        *monitor = Some(Arc::new(z_next));
        c_session.monitor_rev.fetch_add(1, Ordering::Release);
        if z_is_active {
            c_session.active_monitor_rev.fetch_add(1, Ordering::Release);
        }
    }
}

fn decode_hex_bytes(c_hex: &str, c_max_bytes: usize) -> Option<Vec<u8>> {
    let mut z_out = Vec::new();
    let mut z_hi: Option<u8> = None;
    for l_b in c_hex.bytes() {
        if l_b.is_ascii_whitespace() {
            continue;
        }
        let l_nibble = match l_b {
            b'0'..=b'9' => l_b - b'0',
            b'a'..=b'f' => l_b - b'a' + 10,
            b'A'..=b'F' => l_b - b'A' + 10,
            _ => return None,
        };
        if let Some(l_h) = z_hi.take() {
            if z_out.len() >= c_max_bytes {
                return None;
            }
            z_out.push((l_h << 4) | l_nibble);
        } else {
            z_hi = Some(l_nibble);
        }
    }
    if z_hi.is_some() {
        return None;
    }
    Some(z_out)
}

// 从远端 /proc/self/exe 前 6 字节 ELF 头 (字宽与字节序) 与 /proc/self/auxv 精确解码 AT_PAGESZ (6) 和 AT_CLKTCK (17).
// 兼容 32/64 位与大小端全部 Linux 架构 (含 ARM64 64K 页与 MIPS 大端路由), 严格校验合理范围, 绝不猜测硬编码值.
fn parse_elf_auxv(c_elf_hex: &str, c_auxv_hex: &str) -> Option<(Option<u64>, Option<u64>)> {
    const AT_NULL: u64 = 0;
    const AT_PAGESZ: u64 = 6;
    const AT_CLKTCK: u64 = 17;
    let z_elf = decode_hex_bytes(c_elf_hex, 64)?;
    if z_elf.len() < 6 || z_elf[0..4] != [0x7f, b'E', b'L', b'F'] {
        return None;
    }
    let z_word_size = match z_elf[4] {
        1 => 4usize,
        2 => 8usize,
        _ => return None,
    };
    let z_little_endian = match z_elf[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let z_auxv = decode_hex_bytes(c_auxv_hex, 64 * 1024)?;
    let z_pair_size = z_word_size * 2;
    if z_auxv.len() < z_pair_size {
        return None;
    }
    let z_read_word = |c_bytes: &[u8]| -> u64 {
        match (z_word_size, z_little_endian) {
            (4, true) => u32::from_le_bytes([c_bytes[0], c_bytes[1], c_bytes[2], c_bytes[3]]) as u64,
            (4, false) => u32::from_be_bytes([c_bytes[0], c_bytes[1], c_bytes[2], c_bytes[3]]) as u64,
            (8, true) => u64::from_le_bytes([
                c_bytes[0], c_bytes[1], c_bytes[2], c_bytes[3],
                c_bytes[4], c_bytes[5], c_bytes[6], c_bytes[7],
            ]),
            _ => u64::from_be_bytes([
                c_bytes[0], c_bytes[1], c_bytes[2], c_bytes[3],
                c_bytes[4], c_bytes[5], c_bytes[6], c_bytes[7],
            ]),
        }
    };
    let mut z_page_size = None;
    let mut z_clk_tck = None;
    for l_chunk in z_auxv.chunks_exact(z_pair_size) {
        let l_kind = z_read_word(&l_chunk[..z_word_size]);
        let l_val = z_read_word(&l_chunk[z_word_size..]);
        if l_kind == AT_NULL {
            break;
        }
        if l_kind == AT_PAGESZ
            && (4096..=1_048_576).contains(&l_val)
            && l_val.is_power_of_two()
        {
            z_page_size = Some(l_val);
        } else if l_kind == AT_CLKTCK && (1..=10_000).contains(&l_val) {
            z_clk_tck = Some(l_val);
        }
    }
    Some((z_page_size, z_clk_tck))
}

fn parse_monitor_startup_params(c_text: &str) -> (u64, u64) {
    let mut z_page_size = 0u64;
    let mut z_clk_tck = 0u64;
    let mut z_elf_hex: Option<&str> = None;
    let mut z_auxv_hex: Option<&str> = None;
    for l_line in c_text.lines() {
        if let Some(l_val) = l_line.strip_prefix("HIPSSH_PAGE_SIZE\t") {
            if let Ok(l_ps) = l_val.trim().parse::<u64>()
                && l_ps > 0
            {
                z_page_size = l_ps;
            }
        } else if let Some(l_val) = l_line.strip_prefix("HIPSSH_CLK_TCK\t") {
            if let Ok(l_ct) = l_val.trim().parse::<u64>()
                && l_ct > 0
            {
                z_clk_tck = l_ct;
            }
        } else if let Some(l_val) = l_line.strip_prefix("HIPSSH_ELF\t") {
            z_elf_hex = Some(l_val.trim());
        } else if let Some(l_val) = l_line.strip_prefix("HIPSSH_AUXV\t") {
            z_auxv_hex = Some(l_val.trim());
        }
    }
    if (z_page_size == 0 || z_clk_tck == 0)
        && let (Some(l_elf), Some(l_auxv)) = (z_elf_hex, z_auxv_hex)
        && let Some((l_ps, l_ct)) = parse_elf_auxv(l_elf, l_auxv)
    {
        if z_page_size == 0 {
            z_page_size = l_ps.unwrap_or(0);
        }
        if z_clk_tck == 0 {
            z_clk_tck = l_ct.unwrap_or(0);
        }
    }
    (z_page_size, z_clk_tck)
}

#[cfg(test)]
fn parse_proc_sample(c_text: &str) -> Result<ProcSample> {
    parse_proc_sample_with_defaults(c_text, 0, 0)
}

fn parse_proc_sample_with_defaults(
    c_text: &str,
    c_default_page_size: u64,
    c_default_clk_tck: u64,
) -> Result<ProcSample> {
    ensure!(c_text.lines().any(|c| c == "HIPSSH_NET_END"), "远端监控采样未完整返回");
    let z_has_processes = c_text.lines().any(|c| c.starts_with("HIPSSH_PROC_END\t"));
    let mut z_uptime = None;
    let mut z_cpu = None;
    // 逻辑 CPU 数 (/proc/stat 的 cpu0、cpu1… 行), 进程 CPU 换算为整机占比用.
    let mut z_cpu_count = 0u32;
    let mut z_mem_total = 0;
    let mut z_mem_available = None;
    // 旧内核 (3.14 之前) 没有 MemAvailable, 按空闲 + 缓冲 + 可回收缓存估算, 不显示成内存用满.
    let mut z_mem_free = 0;
    let mut z_buffers = 0;
    let mut z_swap_total = 0;
    let mut z_swap_free = 0;
    let mut z_cached = 0;
    let mut z_sreclaimable = 0;
    let mut z_shmem = 0;
    // 先分桶收集非虚拟口 (最多 256 个) 与虚拟口 (最多 33 个), 再结合内核 lower_* 依附关系把底层主网卡排在最前,
    // 防止容器 veth 或多口交换机 DSA/VLAN 子接口把物理主网卡挤出 32 槽上限.
    let mut z_non_virtual_interfaces = Vec::new();
    let mut z_virtual_interfaces = Vec::new();
    let mut z_net_lowers: Vec<(String, String)> = Vec::new();
    let mut z_interfaces_overflow = false;
    let mut z_raw_processes: Vec<(bool, &str)> = Vec::new();
    let mut z_processes = Vec::new();
    let mut z_processes_truncated = false;
    let mut z_page_size = c_default_page_size;
    let mut z_clock_ticks = c_default_clk_tck;
    let mut z_in_net = false;
    for line in c_text.lines() {
        if let Some(z_compact) = line.strip_prefix("C\t") {
            if z_raw_processes.len() < MAX_RAW_PROCESSES {
                z_raw_processes.push((true, z_compact));
            } else {
                z_processes_truncated = true;
            }
            continue;
        }
        if let Some(z_raw) = line.strip_prefix("P\t") {
            if z_raw_processes.len() < MAX_RAW_PROCESSES {
                z_raw_processes.push((false, z_raw));
            } else {
                z_processes_truncated = true;
            }
            continue;
        }
        if let Some(z_value) = line.strip_prefix("HIPSSH_PROC_END\t") {
            z_processes_truncated |= z_value == "1";
            continue;
        }
        if let Some(z_value) = line.strip_prefix("HIPSSH_UPTIME\t") {
            z_uptime = z_value.split_whitespace().next().and_then(|v| v.parse::<f64>().ok());
            continue;
        }
        if let Some(z_value) = line.strip_prefix("HIPSSH_PAGE_SIZE\t") {
            if let Ok(l_ps) = z_value.trim().parse::<u64>()
                && l_ps > 0
            {
                z_page_size = l_ps;
            }
            continue;
        }
        if let Some(z_value) = line.strip_prefix("HIPSSH_CLK_TCK\t") {
            if let Ok(l_ct) = z_value.trim().parse::<u64>()
                && l_ct > 0
            {
                z_clock_ticks = l_ct;
            }
            continue;
        }
        if line == "HIPSSH_NET_BEGIN" {
            z_in_net = true;
            continue;
        }
        if line == "HIPSSH_NET_END" {
            z_in_net = false;
            continue;
        }
        if line == "HIPSSH_PROC_BEGIN" {
            continue;
        }
        if z_in_net {
            if let Some(z_rel) = line.strip_prefix("HIPSSH_NET_LOWER\t") {
                if z_net_lowers.len() < 512
                    && let Some((l_upper, l_lower)) = z_rel.split_once("/lower_")
                {
                    let l_upper: String = l_upper
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(64)
                        .collect();
                    let l_lower: String = l_lower
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(64)
                        .collect();
                    if !l_upper.is_empty() && !l_lower.is_empty() && l_upper != l_lower {
                        z_net_lowers.push((l_upper, l_lower));
                    }
                }
                continue;
            }
            if let Some((z_name, z_values)) = line.rsplit_once(':') {
                let z_name = z_name.trim();
                if z_name != "lo" && !z_name.is_empty() {
                    let z_values: Vec<u64> = z_values
                        .split_whitespace()
                        .filter_map(|v| v.parse().ok())
                        .collect();
                    if z_values.len() >= 9 {
                        let l_clean_name: String = z_name
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(64)
                            .collect();
                        let l_sample = InterfaceSample {
                            name: l_clean_name,
                            rx_bytes: z_values[0],
                            tx_bytes: z_values[8],
                            layered: false,
                        };
                        if is_virtual_interface(&l_sample.name) {
                            if z_virtual_interfaces.len() < 33 {
                                z_virtual_interfaces.push(l_sample);
                            } else {
                                z_interfaces_overflow = true;
                            }
                        } else if z_non_virtual_interfaces.len() < 256 {
                            z_non_virtual_interfaces.push(l_sample);
                        } else {
                            z_interfaces_overflow = true;
                        }
                    }
                }
            }
            continue;
        }
        if line.strip_prefix("cpu").is_some_and(|c| c.starts_with(|l: char| l.is_ascii_digit())) {
            z_cpu_count += 1;
            continue;
        }
        if line.starts_with("cpu ") {
            let values: Vec<u64> = line
                .split_whitespace()
                .skip(1)
                .filter_map(|v| v.parse().ok())
                .collect();
            if values.len() >= 4 {
                // guest时间已经计入user/nice, 不重复累加末尾guest字段.
                let total = values
                    .iter()
                    .take(8)
                    .fold(0u64, |a, b| a.saturating_add(*b));
                let idle = values
                    .get(3)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(values.get(4).copied().unwrap_or(0));
                z_cpu = Some((total, idle));
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            match key {
                "MemTotal" | "MemAvailable" | "MemFree" | "Buffers" | "SwapTotal" | "SwapFree" | "Cached"
                | "SReclaimable" | "Shmem" => {
                    let z_value = value
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(0);
                    match key {
                        "MemTotal" => z_mem_total = z_value,
                        "MemAvailable" => z_mem_available = Some(z_value),
                        "MemFree" => z_mem_free = z_value,
                        "Buffers" => z_buffers = z_value,
                        "SwapTotal" => z_swap_total = z_value,
                        "SwapFree" => z_swap_free = z_value,
                        "Cached" => z_cached = z_value,
                        "SReclaimable" => z_sreclaimable = z_value,
                        "Shmem" => z_shmem = z_value,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
    let (cpu, idle) = z_cpu.context("远端 /proc/stat 不可用")?;
    ensure!(z_mem_total > 0, "远端 /proc/meminfo 不可用");
    let z_swap_total_bytes = z_swap_total.saturating_mul(1024);
    // R4: Alpine/BusyBox/OpenWrt 等精简环境缺少 getconf 时, 严禁硬编码 PAGESIZE=4096 (防 ARM64 64K 页算错 RSS);
    // 页大小或时钟频率缺失时仅降级跳过进程列表 (has_processes = false), 保全 CPU / 内存 / Cache / Swap / 网络采样正常.
    let z_has_processes = z_has_processes && z_page_size > 0 && z_clock_ticks > 0;
    if z_has_processes {
        for &(z_compact, z_raw) in z_raw_processes.iter().take(MAX_RAW_PROCESSES) {
            let l_parsed = if z_compact {
                parse_compact_process(z_raw, z_page_size)
            } else {
                parse_process_stat(z_raw, z_page_size)
            };
            if let Some(z_process) = l_parsed {
                z_processes.push(z_process);
            }
        }
    } else {
        z_processes_truncated = false;
    }
    let mut z_layered_names = std::collections::HashSet::new();
    if !z_net_lowers.is_empty() {
        let l_present_names: std::collections::HashSet<&str> = z_non_virtual_interfaces
            .iter()
            .chain(z_virtual_interfaces.iter())
            .map(|c| c.name.as_str())
            .collect();
        for (l_upper, l_lower) in &z_net_lowers {
            if l_lower != "lo" && l_present_names.contains(l_lower.as_str()) {
                z_layered_names.insert(l_upper.as_str());
            }
        }
    }
    let mut z_primary_interfaces = Vec::new();
    let mut z_layered_interfaces = Vec::new();
    for mut l_iface in z_non_virtual_interfaces {
        if z_layered_names.contains(l_iface.name.as_str()) {
            l_iface.layered = true;
            if z_layered_interfaces.len() < 33 {
                z_layered_interfaces.push(l_iface);
            } else {
                z_interfaces_overflow = true;
            }
        } else if z_primary_interfaces.len() < 33 {
            z_primary_interfaces.push(l_iface);
        } else {
            z_interfaces_overflow = true;
        }
    }
    for l_iface in &mut z_virtual_interfaces {
        if z_layered_names.contains(l_iface.name.as_str()) {
            l_iface.layered = true;
        }
    }
    let mut z_interfaces = z_primary_interfaces;
    z_interfaces.extend(z_layered_interfaces);
    z_interfaces.extend(z_virtual_interfaces);
    let z_interfaces_truncated = z_interfaces_overflow || z_interfaces.len() > 32;
    z_interfaces.truncate(32);
    let z_cache = z_cached.saturating_add(z_sreclaimable).saturating_sub(z_shmem);
    let z_available = z_mem_available.unwrap_or_else(|| z_mem_free.saturating_add(z_buffers).saturating_add(z_cache));
    Ok(ProcSample {
        cpu_total: cpu,
        cpu_idle: idle,
        memory_total: z_mem_total.saturating_mul(1024),
        memory_used: z_mem_total
            .saturating_sub(z_available)
            .saturating_mul(1024),
        swap_total: z_swap_total_bytes,
        swap_used: z_swap_total_bytes.saturating_sub(z_swap_free.saturating_mul(1024)),
        memory_cache: z_cache.saturating_mul(1024),
        interfaces: z_interfaces,
        interfaces_truncated: z_interfaces_truncated,
        processes: z_processes,
        processes_truncated: z_processes_truncated,
        clock_ticks: z_clock_ticks,
        cpu_count: z_cpu_count.max(1),
        has_processes: z_has_processes,
        uptime: z_uptime,
        sampled_at: Instant::now(),
    })
}

// 解析 awk 紧凑进程行: <pid>\t<utime>\t<stime>\t<starttime>\t<rss_pages>\t<comm>.
fn parse_compact_process(c_text: &str, c_page_size: u64) -> Option<RawProcess> {
    let mut z_parts = c_text.splitn(6, '\t');
    let z_pid = z_parts.next()?.parse::<u32>().ok()?;
    let z_utime = z_parts.next()?.parse::<u64>().ok()?;
    let z_stime = z_parts.next()?.parse::<u64>().ok()?;
    let z_start_time = z_parts.next()?.parse::<u64>().ok()?;
    let z_rss_pages = z_parts.next()?.parse::<i64>().ok()?.max(0) as u64;
    let z_name: String = z_parts
        .next()?
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    Some(RawProcess {
        pid: z_pid,
        name: z_name,
        ticks: z_utime.saturating_add(z_stime),
        start_time: z_start_time,
        rss_bytes: z_rss_pages.saturating_mul(c_page_size),
    })
}

fn parse_process_stat(c_text: &str, c_page_size: u64) -> Option<RawProcess> {
    let (z_pid, z_rest) = c_text.split_once(" (")?;
    let z_pid = z_pid.parse::<u32>().ok()?;
    let z_close = z_rest.rfind(") ")?;
    let z_name: String = z_rest[..z_close]
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    let z_fields: Vec<&str> = z_rest[z_close + 2..].split_whitespace().collect();
    if z_fields.len() <= 21 {
        return None;
    }
    let z_ticks = z_fields
        .get(11)?
        .parse::<u64>()
        .ok()?
        .saturating_add(z_fields.get(12)?.parse::<u64>().ok()?);
    let z_start_time = z_fields.get(19)?.parse::<u64>().ok()?;
    let z_rss_pages = z_fields.get(21)?.parse::<i64>().ok()?.max(0) as u64;
    Some(RawProcess {
        pid: z_pid,
        name: z_name,
        ticks: z_ticks,
        start_time: z_start_time,
        rss_bytes: z_rss_pages.saturating_mul(c_page_size),
    })
}

fn build_process_metrics(
    c_sample: &ProcSample,
    c_old_processes: &[RawProcess],
    c_elapsed: f64,
) -> Vec<ProcessMetric> {
    let z_old: HashMap<u32, &RawProcess> = c_old_processes.iter().map(|p| (p.pid, p)).collect();
    let z_len = c_sample.processes.len();
    let z_denom = c_sample.clock_ticks as f64 * c_elapsed * f64::from(c_sample.cpu_count);
    // 先仅计算轻量 (cpu_percent, rss_bytes), 选出至多 128 个展示进程后再克隆进程名, 避免为最多 2048 个进程构造双份 String.
    let z_scores: Vec<(f64, u64)> = c_sample
        .processes
        .iter()
        .map(|p| {
            let z_cpu = z_old
                .get(&p.pid)
                .filter(|old| old.start_time == p.start_time && p.ticks >= old.ticks)
                .map(|old| {
                    // 按整机占比 (所有逻辑 CPU 合计 100%) 并钳位到 0..=100, 避免采样时差导致单进程显示超过 100%.
                    (p.ticks.saturating_sub(old.ticks) as f64 * 100.0 / z_denom).clamp(0.0, 100.0)
                })
                .unwrap_or(0.0);
            (z_cpu, p.rss_bytes)
        })
        .collect();
    let mut z_cpu_order: Vec<usize> = (0..z_len).collect();
    z_cpu_order.sort_by(|a, b| {
        z_scores[*b]
            .0
            .partial_cmp(&z_scores[*a].0)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut z_mem_order: Vec<usize> = (0..z_len).collect();
    z_mem_order.sort_by_key(|i| std::cmp::Reverse(z_scores[*i].1));
    let mut z_picked = vec![false; z_len];
    let mut z_selected = Vec::with_capacity(128.min(z_len));
    for &i in z_cpu_order.iter().take(64).chain(z_mem_order.iter().take(64)) {
        if !z_picked[i] {
            z_picked[i] = true;
            z_selected.push(i);
        }
    }
    for &i in &z_cpu_order {
        if z_selected.len() >= 128 {
            break;
        }
        if !z_picked[i] {
            z_picked[i] = true;
            z_selected.push(i);
        }
    }
    let mut z_result: Vec<ProcessMetric> = z_selected
        .into_iter()
        .map(|i| {
            let p = &c_sample.processes[i];
            let (z_cpu, z_mem) = z_scores[i];
            ProcessMetric {
                pid: p.pid,
                name: p.name.clone(),
                cpu_percent: z_cpu,
                memory_bytes: z_mem,
            }
        })
        .collect();
    z_result.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
    });
    z_result
}

// 识别无内核 lower_* 依附关系的容器/VPN/L3 隧道/虚拟代理网卡:
// 二层叠加接口 (如 DSA lan4->eth0、网桥 br-lan/br0/vmbr0、Bond、VLAN) 优先由内核 /sys/class/net/*/lower_* 实测去重,
// 此处仅保留无 lower_* 关系的常规虚拟与隧道前缀, 避免堆砌网卡名称黑名单; 所有接口均保留在下拉列表中供单选查看.
fn is_virtual_interface(c_name: &str) -> bool {
    // 802.1Q VLAN 子接口 (如 eth0.1、eth0.2) 在无 /sys 时仍可安全识别为叠加口.
    if c_name.contains('.') {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "veth", "docker", "br-", "virbr", "cni", "flannel", "calico", "cali",
        "podman", "tun", "tap", "wg", "tailscale", "utun", "kube-ipvs", "vnet",
        "ppp", "ifb", "sit", "gre", "ip6tnl", "ip6gre", "erspan",
        "teql", "dummy", "zt", "mihomo", "Meta", "sing-",
    ];
    VIRTUAL_PREFIXES.iter().any(|c| c_name.starts_with(c))
}

fn is_secondary_interface(c_sample: &InterfaceSample) -> bool {
    c_sample.layered || is_virtual_interface(&c_sample.name)
}

fn build_interface_metrics(
    c_current: &[InterfaceSample],
    c_old: &HashMap<&str, &InterfaceSample>,
    c_elapsed: f64,
) -> (Vec<InterfaceMetric>, u64, u64) {
    let mut z_rx_total = 0u64;
    let mut z_tx_total = 0u64;
    // 若存在至少一张主网卡 (既非虚拟前缀也非内核 lower_* 依附口) 则仅汇总主网卡; 全部为次级接口时自动回退为全部非 lo 接口汇总.
    let z_has_primary = c_current
        .iter()
        .take(32)
        .any(|c| !is_secondary_interface(c));
    let z_interfaces = c_current
        .iter()
        .take(32)
        .map(|current| {
            let (z_rx_rate, z_tx_rate) = c_old
                .get(current.name.as_str())
                .map(|old| {
                    let z_rx = if current.rx_bytes >= old.rx_bytes {
                        ((current.rx_bytes - old.rx_bytes) as f64 / c_elapsed) as u64
                    } else {
                        0
                    };
                    let z_tx = if current.tx_bytes >= old.tx_bytes {
                        ((current.tx_bytes - old.tx_bytes) as f64 / c_elapsed) as u64
                    } else {
                        0
                    };
                    (z_rx, z_tx)
                })
                .unwrap_or((0, 0));
            if !z_has_primary || !is_secondary_interface(current) {
                z_rx_total = z_rx_total.saturating_add(z_rx_rate);
                z_tx_total = z_tx_total.saturating_add(z_tx_rate);
            }
            InterfaceMetric {
                name: current.name.clone(),
                rx_bytes: current.rx_bytes,
                tx_bytes: current.tx_bytes,
                rx_bytes_per_sec: z_rx_rate,
                tx_bytes_per_sec: z_tx_rate,
                history: RateHistory::default(),
            }
        })
        .collect();
    (z_interfaces, z_rx_total, z_tx_total)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use super::{
        AUTO_RECONNECT_MAX_ATTEMPTS, AUTO_RECONNECT_STABLE_SECS, AutoReconnectCheck, Backend,
        InterfaceSample, MONITOR_BOOTSTRAP_CMD, MONITOR_SCRIPT, MonitorData, MonitorHistory, ResumeSessionIdentity,
        SshLinkState, Task, Terminal, TerminalColor, ansi_rgb, apply_directory_progress_snapshot,
        apply_progress_update, auto_reconnect_delay_ms, build_file_owners_script,
        build_interface_metrics, build_posix_cp_script, build_posix_rm_script,
        check_local_download_metadata, collect_viewport_runs, color_hex,
        ensure_task_running_locked, is_browse_retryable, is_permanent_monitor_exit,
        is_pool_retired, is_sftp_subsystem_unavailable, is_transfer_cancelled,
        is_transfer_retryable, is_virtual_interface, is_windows_reserved_name, line_pending,
        mcp_cursor_sequence, mcp_monitor_summary, next_auto_reconnect_streak,
        normalize_terminal_command, parse_elf_auxv, parse_file_times,
        parse_monitor_startup_params, parse_osc7_cwd, parse_posix_tz, parse_proc_sample,
        parse_proc_sample_with_defaults, posix_single_quote, read_directory_pages, read_remote_entries,
        remote_part_path, run_data, runs_to_json, select_screen_cells, should_auto_reconnect,
        sleep_gap_secs, strip_bracketed_paste_end, strip_verbatim_str, trim_file_time_cache,
        validate_windows_path_segment, watch_sleep_duration,
    };
    use crate::transfer::{
        PoolError,
        resume::{part_tag_for, stable_short_hash},
        sftp::{MockFs, MockSftp, SftpClient, SftpError},
        telemetry::clamp_pre_commit_bytes,
        transport::interleave_happy_eyeballs_addrs,
    };

    #[test]
    fn normalize_terminal_command_unifies_crlf() {
        assert_eq!(normalize_terminal_command("echo 1\r\necho 2\r\n"), "echo 1\recho 2");
        assert_eq!(normalize_terminal_command("ls -la\n\n"), "ls -la");
        assert_eq!(normalize_terminal_command("pwd"), "pwd");
    }

    #[test]
    fn windows_reserved_and_segment_validation() {
        assert!(is_windows_reserved_name("con"));
        assert!(is_windows_reserved_name("CON .txt"));
        assert!(is_windows_reserved_name("NUL.log"));
        assert!(is_windows_reserved_name("com1"));
        assert!(is_windows_reserved_name("LPT²"));
        assert!(!is_windows_reserved_name("console.log"));

        assert!(validate_windows_path_segment("report_2026.csv").is_ok());
        assert!(validate_windows_path_segment("a.txt:ads").is_err());
        assert!(validate_windows_path_segment("bad?name").is_err());
        assert!(validate_windows_path_segment("trailing.").is_err());
        assert!(validate_windows_path_segment("trailing ").is_err());
        assert!(validate_windows_path_segment("CON").is_err());
        assert!(validate_windows_path_segment("COM9.txt").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_local_path_allows_drive_prefix_and_rejects_ads() {
        use super::validate_windows_local_path;
        use std::path::Path;

        assert!(validate_windows_local_path(Path::new(r"C:\Users\demo\report.txt")).is_ok());
        assert!(validate_windows_local_path(Path::new(r"C:\Users\demo\file.txt:hidden")).is_err());
        assert!(validate_windows_local_path(Path::new(r"C:\Users\demo\NUL")).is_err());
    }

    #[test]
    fn strip_verbatim_handles_drive_and_unc() {
        assert_eq!(strip_verbatim_str(r"\\?\C:\Users\demo"), r"C:\Users\demo");
        assert_eq!(strip_verbatim_str(r"\\?\UNC\server\share\a"), r"\\server\share\a");
        assert_eq!(strip_verbatim_str(r"D:\plain\path"), r"D:\plain\path");
    }

    #[test]
    fn osc7_cwd_parsing_and_validation() {
        assert_eq!(parse_osc7_cwd(b"file://prod-01/var/log/nginx/"), Some("/var/log/nginx".into()));
        assert_eq!(parse_osc7_cwd(b"file:///"), Some("/".into()));
        assert_eq!(
            parse_osc7_cwd(b"FILE://host/home/my%20dir/%E4%B8%AD%E6%96%87"),
            Some("/home/my dir/中文".into())
        );
        assert_eq!(parse_osc7_cwd(b"http://host/var/log"), None);
        assert_eq!(parse_osc7_cwd(b"file://host/var/../etc"), None);
        assert_eq!(parse_osc7_cwd(b"file://host/var/./log"), None);
        assert_eq!(parse_osc7_cwd(b"file://host/var/%00bad"), None);
        assert_eq!(parse_osc7_cwd(b"file://host/var/%0abad"), None);
        assert_eq!(parse_osc7_cwd(b"file://host/var/%2"), None);

        // 验证 Terminal 解析器同时支持 BEL (\x07) 与 ST (\x1b\\) 结束的 OSC 7 序列.
        let mut z_term = Terminal::new(24, 80, 100);
        z_term.process(b"\x1b]7;file://srv/opt/app\x07");
        assert_eq!(z_term.cwd.as_deref(), Some("/opt/app"));
        z_term.process(b"\x1b]7;file://srv/srv/%E6%97%A5%E5%BF%97\x1b\\");
        assert_eq!(z_term.cwd.as_deref(), Some("/srv/日志"));
    }

    #[test]
    fn auto_reconnect_guard_and_backoff_jitter() {
        let z_ok = AutoReconnectCheck {
            authenticated: true,
            user_closed: false,
            auth_failed: false,
            host_key_changed: false,
            has_reusable_auth: true,
            has_confirmed_fingerprint: true,
        };
        assert!(should_auto_reconnect(z_ok));
        assert!(!should_auto_reconnect(AutoReconnectCheck { authenticated: false, ..z_ok }));
        assert!(!should_auto_reconnect(AutoReconnectCheck { user_closed: true, ..z_ok }));
        assert!(!should_auto_reconnect(AutoReconnectCheck { auth_failed: true, ..z_ok }));
        assert!(!should_auto_reconnect(AutoReconnectCheck { host_key_changed: true, ..z_ok }));
        assert!(!should_auto_reconnect(AutoReconnectCheck { has_reusable_auth: false, ..z_ok }));
        assert!(!should_auto_reconnect(AutoReconnectCheck { has_confirmed_fingerprint: false, ..z_ok }));

        assert_eq!(auto_reconnect_delay_ms(1, 0.0), 1_125);
        assert_eq!(auto_reconnect_delay_ms(1, 0.5), 1_500);
        assert_eq!(auto_reconnect_delay_ms(1, 1.0), 1_875);
        assert_eq!(auto_reconnect_delay_ms(2, 0.5), 3_000);
        assert_eq!(auto_reconnect_delay_ms(3, 0.5), 6_000);
        assert_eq!(auto_reconnect_delay_ms(4, 0.5), 12_000);
        assert_eq!(auto_reconnect_delay_ms(5, 0.0), 18_000);
        assert_eq!(auto_reconnect_delay_ms(5, 1.0), 30_000);
    }

    #[test]
    fn sleep_gap_detection_across_platforms() {
        // 正常 3 秒 tick 不误判休眠.
        assert_eq!(sleep_gap_secs(3_050, 3_050, 3_050, 3_000), None);
        // Windows 10 秒短休眠: QPC (mono) 不断表, QueryUnbiasedInterruptTime (awake) 停表.
        assert_eq!(sleep_gap_secs(13_000, 3_000, 13_000, 3_000), Some(10));
        // macOS 休眠: mono 与 awake 均停表, 墙钟多跨超过 15 秒.
        assert_eq!(sleep_gap_secs(3_000, 3_000, 25_000, 3_000), Some(22));
        // 进程被冻结超过 25 秒.
        assert_eq!(sleep_gap_secs(30_000, 30_000, 30_000, 3_000), Some(27));
    }

    #[test]
    fn terminal_prepare_for_reconnect_preserves_history_and_resets_modes() {
        let mut z_term = Terminal::new(6, 40, 200);
        for l_i in 1..=12 {
            z_term.process(format!("history line {l_i}\r\n").as_bytes());
        }
        z_term.process(b"\x1b]7;file://host/var/www\x07");
        // 进入备用屏并开启各类交互模式.
        z_term.process(b"\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?1h\x1b[>4;2m\x1b[>1u\x1b[4 qvim-screen");
        assert!(z_term.parser.screen().alternate_screen());
        assert_ne!(z_term.key_mode(), 0);

        z_term.prepare_for_reconnect("已自动重连");

        let z_history = z_term.history_lines();
        assert!(z_history > 0, "重连后应保留历史行数");
        let z_screen = z_term.parser.screen();
        assert!(!z_screen.alternate_screen(), "重连后应退出备用屏");
        assert!(!z_screen.bracketed_paste());
        assert!(!z_screen.application_cursor());
        assert_eq!(super::mouse_mode(z_screen), 0);
        assert_eq!(z_term.key_mode(), 0);
        assert_eq!(z_term.cursor_shape, 0);
        assert_eq!(z_term.cwd.as_deref(), Some("/var/www"));
        assert!(z_screen.contents().contains("--- 已自动重连 ---"));
    }

    #[test]
    fn select_screen_cells_handles_wide_chars_wrapping_and_trailing_space() {
        let mut z_term = Terminal::new(6, 12, 50);
        // 第 0 行: "A中文B" (列: A=0, 中=1..=2, 文=3..=4, B=5)
        z_term.process("A中文B\r\n".as_bytes());
        // 第 1-2 行: 写入 15 个 'x' 触发自动折行 (第 1 行 12 列 wrapped, 第 2 行 3 列)
        z_term.process(b"xxxxxxxxxxxxxxx\r\n");
        // 第 3 行: 路径与空格
        z_term.process(b"/var/log ok");

        let z_screen = z_term.parser.screen();

        // 1) 起点落在宽字符 "中" 续格 (col=2), 终点落在 "文" 主格 (col=3): 应自动对齐为 col=1..=4 ("中文", 4 列).
        let z_wide = select_screen_cells(z_screen, (0, 2), (0, 3), false, 1024);
        assert_eq!(z_wide.text, "中文");
        assert_eq!(z_wide.spans.len(), 1);
        assert_eq!((z_wide.spans[0].row, z_wide.spans[0].col, z_wide.spans[0].cells), (0, 1, 4));

        // 2) 自动折行跨行拖选不插入换行符.
        let z_wrap = select_screen_cells(z_screen, (1, 0), (2, 2), false, 1024);
        assert_eq!(z_wrap.text, "xxxxxxxxxxxxxxx");

        // 3) 双击第 0 行行尾空白 (col=9): 返回空选区, 不反向吞词.
        let z_trail = select_screen_cells(z_screen, (0, 9), (0, 9), true, 1024);
        assert!(z_trail.spans.is_empty());
        assert!(z_trail.text.is_empty());

        // 4) 双击路径 "/var/log" 任意字符应选中完整路径.
        let z_path = select_screen_cells(z_screen, (3, 4), (3, 4), true, 1024);
        assert_eq!(z_path.text, "/var/log");
        assert_eq!((z_path.spans[0].col, z_path.spans[0].cells), (0, 8));

        // 5) 字节上限截断保持 UTF-8 边界合法.
        let z_cut = select_screen_cells(z_screen, (0, 0), (0, 5), false, 4);
        assert_eq!(z_cut.text, "A中");
        assert!(z_cut.truncated);
    }

    #[test]
    fn part_tag_and_name_prevent_long_filename_collisions() {
        // 前 200 UTF-8 字节完全相同的两个长中文文件名在同任务并发下必须生成互不碰撞且 <=255 字节的临时名.
        let z_prefix = "超长文档前缀".repeat(12); // 216 UTF-8 bytes
        assert!(z_prefix.len() > 200);
        let z_remote_a = format!("/data/{z_prefix}_part_A.bin");
        let z_remote_b = format!("/data/{z_prefix}_part_B.bin");

        let z_hash_a = stable_short_hash(&z_remote_a);
        let z_hash_b = stable_short_hash(&z_remote_b);
        assert_ne!(z_hash_a, z_hash_b);
        assert_eq!(z_hash_a, stable_short_hash(&z_remote_a), "同文件重试应生成稳定一致的临时名标签以支持续传");

        let z_tag_a = part_tag_for("12345678-aaaa-bbbb", &z_hash_a, 0);
        let z_tag_b = part_tag_for("12345678-aaaa-bbbb", &z_hash_b, 0);
        assert_ne!(z_tag_a, z_tag_b);

        let z_part_a = remote_part_path(&z_remote_a, &z_tag_a);
        let z_part_b = remote_part_path(&z_remote_b, &z_tag_b);
        assert_ne!(z_part_a, z_part_b);
        let z_base_a = z_part_a.rsplit_once('/').unwrap().1;
        let z_base_b = z_part_b.rsplit_once('/').unwrap().1;
        assert!(z_base_a.len() + 4 <= 255, "临时名加 .old 后必须 <=255 字节, 实际 {}", z_base_a.len() + 4);
        assert!(z_base_b.len() + 4 <= 255, "临时名加 .old 后必须 <=255 字节, 实际 {}", z_base_b.len() + 4);
    }

    #[test]
    fn ssh_link_state_detects_via_proxy_or_tun_and_route_label() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let z_direct = SshLinkState::default();
        z_direct.mark_route(
            false,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 50000)),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 22)),
        );
        assert!(!z_direct.via_proxy_or_tun());
        assert_eq!(z_direct.route_label(), "直连");

        let z_proxy = SshLinkState::default();
        z_proxy.mark_route(
            true,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 51000)),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 7890)),
        );
        assert!(z_proxy.via_proxy_or_tun());
        assert_eq!(z_proxy.route_label(), "代理");

        // Fake-IP 198.18.0.0/15 (198.18.x.x 与 198.19.x.x) 命中 TUN 透明代理识别.
        for l_octet in [18u8, 19u8] {
            let z_tun = SshLinkState::default();
            z_tun.mark_route(
                false,
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 52000)),
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, l_octet, 0, 42)), 22)),
            );
            assert!(z_tun.via_proxy_or_tun());
            assert_eq!(z_tun.route_label(), "TUN/Fake-IP");
        }

        // 边界外 198.17.x.x 与 198.20.x.x 不误判为 Fake-IP.
        for l_octet in [17u8, 20u8] {
            let z_edge = SshLinkState::default();
            z_edge.mark_route(
                false,
                None,
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, l_octet, 0, 1)), 22)),
            );
            assert!(!z_edge.via_proxy_or_tun());
        }
    }

    #[test]
    fn interleave_happy_eyeballs_addrs_alternates_families_and_dedups() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        let v6_a = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), 22);
        let v6_b = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)), 22);
        let v6_c = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3)), 22);
        let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 22);
        let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 22);

        // IPv6 居首且含重复记录: 去重并严格交替 IPv6/IPv4.
        assert_eq!(
            interleave_happy_eyeballs_addrs(vec![v6_a, v6_a, v6_b, v6_c, v4_a, v4_b, v4_a]),
            vec![v6_a, v4_a, v6_b, v4_b, v6_c]
        );
        // IPv4 居首时保留首族优先并紧接 IPv6 交替.
        assert_eq!(
            interleave_happy_eyeballs_addrs(vec![v4_a, v4_b, v6_a]),
            vec![v4_a, v6_a, v4_b]
        );
        // 单地址族保持原序.
        assert_eq!(interleave_happy_eyeballs_addrs(vec![v4_a, v4_b]), vec![v4_a, v4_b]);
    }

    #[test]
    fn transfer_clamp_cancel_and_pool_retired_classification() {
        // 提交前进度钳位: 非空文件最高报 total - 1, 空文件为 0.
        assert_eq!(clamp_pre_commit_bytes(1024, 1024), 1023);
        assert_eq!(clamp_pre_commit_bytes(500, 1024), 500);
        assert_eq!(clamp_pre_commit_bytes(0, 0), 0);

        // 连接池取消和流水线取消统一识别为任务取消.
        assert!(is_transfer_cancelled(&anyhow::Error::from(PoolError::Cancelled)));
        assert!(is_transfer_cancelled(&anyhow::anyhow!("任务已取消")));
        assert!(!is_transfer_cancelled(&anyhow::Error::from(PoolError::Retired)));

        // 旧池优雅退役与强制关闭严格区分: 仅 Retired 触发切会话续传, ForceClosed 立即终止.
        let z_retired = anyhow::Error::from(PoolError::Retired);
        let z_forced = anyhow::Error::from(PoolError::ForceClosed);
        assert!(is_pool_retired(&z_retired));
        assert!(!is_pool_retired(&z_forced));
        assert!(is_browse_retryable(&z_retired));
    }

    #[test]
    fn check_local_download_metadata_rejects_readonly_without_clearing() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let z_nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let z_dir = std::env::temp_dir().join(format!("hipssh-test-f8-{}-{z_nanos}", std::process::id()));
        std::fs::create_dir_all(&z_dir).expect("创建临时测试目录失败");
        let z_file = z_dir.join("readonly_target.bin");
        std::fs::write(&z_file, b"keep").expect("创建测试文件失败");

        struct Cleanup(std::path::PathBuf, std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(l_meta) = std::fs::symlink_metadata(&self.1) {
                    let mut l_perms = l_meta.permissions();
                    if l_perms.readonly() {
                        l_perms.set_readonly(false);
                        let _ = std::fs::set_permissions(&self.1, l_perms);
                    }
                }
                let _ = std::fs::remove_file(&self.1);
                let _ = std::fs::remove_dir(&self.0);
            }
        }
        let _z_cleanup = Cleanup(z_dir.clone(), z_file.clone());

        let z_file_meta = std::fs::symlink_metadata(&z_file).expect("读取普通文件元数据失败");
        assert!(check_local_download_metadata(&z_file_meta, false).is_err(), "不允许覆盖时应快败");
        assert!(check_local_download_metadata(&z_file_meta, true).is_ok(), "普通可写文件允许覆盖应通过");

        let z_dir_meta = std::fs::symlink_metadata(&z_dir).expect("读取目录元数据失败");
        assert!(check_local_download_metadata(&z_dir_meta, true).is_err(), "目标为目录时必须快败");

        #[cfg(windows)]
        {
            let mut z_perms = z_file_meta.permissions();
            z_perms.set_readonly(true);
            std::fs::set_permissions(&z_file, z_perms).expect("设置只读属性失败");

            let z_ro_meta = std::fs::symlink_metadata(&z_file).expect("读取只读文件元数据失败");
            let z_err = check_local_download_metadata(&z_ro_meta, true)
                .expect_err("Windows 只读目标必须预检快败");
            assert!(z_err.to_string().contains("只读"), "错误信息应明确提示只读: {z_err:#}");

            // 红线 2: 严禁静默清除 Windows 只读位, 校验后文件必须仍保持只读.
            assert!(
                std::fs::symlink_metadata(&z_file).expect("二次读取元数据失败").permissions().readonly(),
                "预检失败后不得静默清除目标文件的只读属性"
            );
        }
    }

    #[test]
    fn task_running_transition_and_resume_session_identity_guard() {
        use crate::model::{AdminPassword, AuthMethod, Connection};
        use std::time::Instant;

        let z_t0 = Instant::now();
        let (z_cancel_tx, _z_cancel_rx) = tokio::sync::oneshot::channel();
        let mut z_task = Task {
            task_id: "t1".into(),
            session_id: "s1".into(),
            connection: Connection {
                id: "c1".into(),
                name: "demo".into(),
                group: "默认".into(),
                host: "127.0.0.1".into(),
                port: 22,
                username: "root".into(),
                auth: AuthMethod::Password,
                private_key_path: None,
                proxy_id: None,
                admin_password: AdminPassword::None,
                mcp_allowed: false,
            },
            created_at_ms: 0,
            source: "user".into(),
            client: String::new(),
            kind: "upload".into(),
            label: "dir".into(),
            local: String::new(),
            started_at_ms: None,
            finished_at_ms: None,
            status: "retrying".into(),
            bytes: 0,
            total: Some(1_000_000),
            speed_bytes_per_sec: 999_999,
            last_progress_at: z_t0,
            directory: true,
            files_done: 0,
            files_failed: 0,
            files_total: 4,
            current: String::new(),
            file_bytes: 0,
            file_total: 0,
            transfer_diagnostics: None,
            transfer_retries: 0,
            last_transfer_error: None,
            via_main_link: false,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            exit_code: None,
            error: Some("重连中".into()),
            cancel: Some(z_cancel_tx),
            revision: 1,
            rev_atomic: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            state_rev: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            tasks_rev: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            running_transfers: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            running_transfer: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            done_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            task_output_bytes: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tracked_output_bytes: 0,
            counted_running: false,
        };
        ensure_task_running_locked(&mut z_task);
        assert_eq!(z_task.status, "running");
        assert!(z_task.error.is_none());
        assert_eq!(z_task.speed_bytes_per_sec, 0);
        assert!(z_task.started_at_ms.is_some());
        assert!(z_task.revision > 1, "切入 running 应推进任务修订号");
        assert_eq!(z_task.running_transfers.load(std::sync::atomic::Ordering::Relaxed), 1);
        // 触发取消后任务对外状态切为 cancelling, bump() 应立即扣减 running_transfers 计数.
        z_task.cancel.take();
        z_task.bump();
        assert_eq!(super::task_status(&z_task), "cancelling");
        assert_eq!(z_task.running_transfers.load(std::sync::atomic::Ordering::Relaxed), 0);

        // 切代理同指纹同目标允许续传; 指纹变化或 MCP 切代理严禁续传.
        let z_origin = ResumeSessionIdentity {
            connection_id: "c1".into(),
            host: "10.0.0.1".into(),
            port: 22,
            username: "root".into(),
            host_fingerprint: "SHA256:aaa".into(),
            proxy_id: Some("p1".into()),
            is_mcp: false,
        };
        let z_switched_proxy = ResumeSessionIdentity {
            proxy_id: Some("p2".into()),
            ..z_origin.clone()
        };
        assert!(z_origin.can_resume_across_reconnect(&z_switched_proxy).is_ok());

        let z_changed_fp = ResumeSessionIdentity {
            host_fingerprint: "SHA256:bbb".into(),
            ..z_origin.clone()
        };
        assert!(z_origin.can_resume_across_reconnect(&z_changed_fp).is_err());

        let z_mcp_origin = ResumeSessionIdentity {
            is_mcp: true,
            ..z_origin
        };
        assert!(z_mcp_origin.can_resume_across_reconnect(&z_switched_proxy).is_err());
    }

    #[tokio::test]
    async fn browse_sftp_v3_reads_remote_entries_and_handles_eof() {
        let z_fs = std::sync::Arc::new(std::sync::Mutex::new(MockFs::new()));
        {
            let mut z_guard = z_fs.lock().unwrap();
            z_guard.mkdir_all("/demo/sub");
            z_guard.put_file("/demo/hello.txt", b"world".to_vec());
        }
        let z_client = MockSftp::new(z_fs);
        let z_handle = z_client.opendir("/demo").await.unwrap();
        let (z_entries, z_truncated, _) = read_remote_entries(&z_client, &z_handle, false).await.unwrap();
        assert!(!z_truncated);
        assert_eq!(z_entries.len(), 2);
        let z_file = z_entries.iter().find(|e| e["name"] == "hello.txt").unwrap();
        assert_eq!(z_file["kind"], "file");
        assert_eq!(z_file["size"], 5);
        assert_eq!(z_file["mode"], 0o644);
        let z_dir = z_entries.iter().find(|e| e["name"] == "sub").unwrap();
        assert_eq!(z_dir["is_dir"], true);
        assert_eq!(z_dir["kind"], "directory");
        z_client.close_handle(&z_handle).await.unwrap();
    }

    #[test]
    fn auto_reconnect_streak_circuit_breaker_and_reset() {
        // 首次断线 (streak=0) 允许重连.
        assert_eq!(next_auto_reconnect_streak(0, 500), Some(0));
        // 短命断线保留累计计数, 达到 5 次后熔断返回 None.
        assert_eq!(next_auto_reconnect_streak(1, 1_000), Some(1));
        assert_eq!(next_auto_reconnect_streak(4, 29_999), Some(4));
        assert_eq!(next_auto_reconnect_streak(AUTO_RECONNECT_MAX_ATTEMPTS, 2_000), None);
        // 稳定存活满 30 秒后清零, 重新享有完整 5 次额度.
        assert_eq!(
            next_auto_reconnect_streak(AUTO_RECONNECT_MAX_ATTEMPTS, AUTO_RECONNECT_STABLE_SECS * 1000),
            Some(0)
        );
    }

    #[test]
    fn watch_sleep_duration_avoids_busy_spin() {
        use std::time::{Duration, Instant};

        let z_now = Instant::now();
        let z_tick = Duration::from_secs(3);
        // 常规无唤醒、无 quick_wake: 保持 3s 节拍.
        assert_eq!(watch_sleep_duration(false, None, None, z_now, z_tick), z_tick);
        // 无在途 ping 休眠唤醒: 精准睡到 2s 宽限点.
        assert_eq!(
            watch_sleep_duration(false, Some(z_now + Duration::from_secs(2)), None, z_now, z_tick),
            Duration::from_secs(2)
        );
        // 在途 quick_wake ping 截止点未到时夹在 tick 以内, 降级清掉后立即恢复 3s 节拍.
        assert_eq!(
            watch_sleep_duration(false, None, Some(z_now + Duration::from_millis(1200)), z_now, z_tick),
            Duration::from_millis(1200)
        );
    }

    #[test]
    fn terminal_history_base_aligns_selection_across_eviction() {
        // 小历史缓冲 (10 行, 视口 4 行) 验证未满与满缓冲淘汰旧行时的选区坐标补偿 (U1).
        let mut z_term = Terminal::new(4, 20, 10);
        for l_i in 0..8 {
            z_term.process(format!("line-{l_i:02}\r\n").as_bytes());
        }
        // 未满缓冲: 冻结当前底屏 (offset=0), 记下冻结帧基址.
        let z_base_unfilled = z_term.history_base();
        let z_frozen_row0 = select_screen_cells(z_term.parser.screen(), (0, 0), (0, 6), false, 256).text;
        // 拖选期间后台再输出 3 行 (仍在缓冲容量 10 行内).
        for l_i in 8..11 {
            z_term.process(format!("line-{l_i:02}\r\n").as_bytes());
        }
        let z_eff1 = z_term.effective_scroll_offset(0, Some(z_base_unfilled));
        assert_eq!(z_eff1, 3);
        z_term.parser.screen_mut().set_scrollback(z_eff1);
        assert_eq!(
            select_screen_cells(z_term.parser.screen(), (0, 0), (0, 6), false, 256).text,
            z_frozen_row0
        );
        z_term.parser.screen_mut().set_scrollback(0);

        // 刷满历史缓冲并继续输出淘汰旧行: history_lines 封顶在 10, 但 history_base 仍严格递增.
        for l_i in 11..30 {
            z_term.process(format!("line-{l_i:02}\r\n").as_bytes());
        }
        assert_eq!(z_term.history_lines(), 10);
        let z_base_full = z_term.history_base();
        let z_view_offset = 4usize;
        z_term.parser.screen_mut().set_scrollback(z_view_offset);
        let z_frozen_hist_row0 = select_screen_cells(z_term.parser.screen(), (0, 0), (0, 6), false, 256).text;
        z_term.parser.screen_mut().set_scrollback(0);

        // 满缓冲状态下后台继续输出 3 行 (顶部淘汰 3 行).
        for l_i in 30..33 {
            z_term.process(format!("line-{l_i:02}\r\n").as_bytes());
        }
        assert_eq!(z_term.history_lines(), 10);
        assert_eq!(z_term.history_base(), z_base_full + 3);
        let z_eff2 = z_term.effective_scroll_offset(z_view_offset, Some(z_base_full));
        assert_eq!(z_eff2, z_view_offset + 3);
        z_term.parser.screen_mut().set_scrollback(z_eff2);
        assert_eq!(
            select_screen_cells(z_term.parser.screen(), (0, 0), (0, 6), false, 256).text,
            z_frozen_hist_row0
        );
    }

    #[test]
    fn collect_viewport_runs_deduplicates_overlapping_pages() {
        use std::collections::HashSet;

        let mut z_term = Terminal::new(6, 20, 50);
        for l_i in 0..16 {
            z_term.process(format!("row-{l_i:02}\r\n").as_bytes());
        }
        let z_history = z_term.history_lines();
        // 分别测试距顶不足一页 (offset=z_history-1) 与距底不足一页 (offset=2).
        for z_offset in [z_history.saturating_sub(1), 2] {
            let z_screen = z_term.parser.screen_mut();
            z_screen.set_scrollback(z_offset);
            let z_runs = collect_viewport_runs(z_screen, 6, z_history, z_offset, false, 0);
            let mut z_seen = HashSet::new();
            for l_run in &z_runs {
                assert!(
                    z_seen.insert((l_run.row, l_run.col)),
                    "全局行 {} 列 {} 生成了重复 Run (offset={z_offset})",
                    l_run.row,
                    l_run.col
                );
            }
        }
    }

    #[test]
    fn select_screen_cells_trims_unwritten_wide_wrap_pad_but_keeps_explicit_space() {
        // 1) 5 列宽写 "abcd中文": 第 4 列未写入且 vt100 置 row_wrapped(0)=false, 跨行复制不吐出多余尾空格 "abcd ".
        let mut z_term = Terminal::new(4, 5, 20);
        z_term.process("abcd中文\r\n".as_bytes());
        assert!(!z_term.parser.screen().row_wrapped(0));
        let z_wide = select_screen_cells(z_term.parser.screen(), (0, 0), (1, 3), false, 256);
        assert_eq!(z_wide.text, "abcd\n中文");

        // 2) 显式空格恰好落在第 4 列并触发折行 ("abcd " + "ef"): 显式空格 has_contents()=true 必须完整保留.
        let mut z_term2 = Terminal::new(4, 5, 20);
        z_term2.process(b"abcd ef\r\n");
        assert!(z_term2.parser.screen().row_wrapped(0));
        let z_explicit = select_screen_cells(z_term2.parser.screen(), (0, 0), (1, 1), false, 256);
        assert_eq!(z_explicit.text, "abcd ef");

        // 3) 折行后擦除第 4 列 ('d'): 保留中间显式空格, 裁掉行尾被擦除的未写入格.
        let mut z_term3 = Terminal::new(4, 5, 20);
        z_term3.process(b"ab cde\x1b[1;5H\x1b[1X");
        assert!(!z_term3.parser.screen().row_wrapped(0));
        let z_erased = select_screen_cells(z_term3.parser.screen(), (0, 0), (0, 4), false, 256);
        assert_eq!(z_erased.text, "ab c");
    }

    #[test]
    fn terminal_color_conversion_and_flexoki_ansi_mapping() {
        // 1) vt100::Color -> TerminalColor 无损转换.
        assert_eq!(TerminalColor::from(vt100::Color::Default), TerminalColor::Default);
        assert_eq!(TerminalColor::from(vt100::Color::Idx(6)), TerminalColor::Ansi(6));
        assert_eq!(
            TerminalColor::from(vt100::Color::Rgb(0x3A, 0xA9, 0x9F)),
            TerminalColor::Rgb(0x3A, 0xA9, 0x9F)
        );

        // 2) Flexoki Dark 官方 ANSI 16 色与 16..255 标准色表映射.
        let z_expected_16 = [
            "#100f0f", "#d14d41", "#879a39", "#d0a215",
            "#4385be", "#ce5d97", "#3aa99f", "#878580",
            "#575653", "#e8705f", "#a0af54", "#dfb431",
            "#66a0c8", "#e47da8", "#5abdac", "#fffcf0",
        ];
        for (l_idx, l_hex) in z_expected_16.iter().enumerate() {
            assert_eq!(color_hex(TerminalColor::Ansi(l_idx as u8), "#100f0f"), *l_hex);
        }
        assert_eq!(ansi_rgb(16), (0, 0, 0));
        assert_eq!(ansi_rgb(196), (255, 0, 0));
        assert_eq!(ansi_rgb(231), (255, 255, 255));
        assert_eq!(ansi_rgb(232), (8, 8, 8));
        assert_eq!(ansi_rgb(255), (238, 238, 238));

        // 3) run_data 强类型字段、反显交换与 MCP runs_to_json 格式化一致性.
        let z_normal = run_data(
            0,
            (0, "err".into(), (vt100::Color::Idx(1), vt100::Color::Default, true, false, false, false, false), 3),
        );
        assert_eq!(z_normal.fg, TerminalColor::Ansi(1));
        assert_eq!(z_normal.bg, TerminalColor::Default);
        assert!(!z_normal.fg_default && z_normal.bg_default);

        let z_inv = run_data(
            1,
            (2, "hi".into(), (vt100::Color::Default, vt100::Color::Idx(6), false, false, true, false, false), 2),
        );
        assert_eq!(z_inv.fg, TerminalColor::Ansi(6));
        assert_eq!(z_inv.bg, TerminalColor::Default);
        assert!(!z_inv.fg_default && z_inv.bg_default);

        let z_rgb = run_data(
            2,
            (0, "x".into(), (vt100::Color::Rgb(0x12, 0x34, 0x56), vt100::Color::Default, false, false, false, false, false), 1),
        );
        assert_eq!(z_rgb.fg, TerminalColor::Rgb(0x12, 0x34, 0x56));

        let z_json = runs_to_json(vec![z_normal, z_inv, z_rgb]);
        assert_eq!(z_json[0]["fg"], "#d14d41");
        assert_eq!(z_json[0]["bg"], "#100f0f");
        assert_eq!(z_json[1]["fg"], "#3aa99f");
        assert_eq!(z_json[1]["bg"], "#cecdc3");
        assert_eq!(z_json[2]["fg"], "#123456");
    }

    #[test]
    fn r1_local_timed_out_io_error_is_not_retryable() {
        let z_disk_timeout = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "写入本地文件超时",
        ));
        assert!(!is_transfer_retryable(&z_disk_timeout), "本地写盘超时必须归类为不可重试错误");

        let z_net_reset = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset",
        ));
        assert!(is_transfer_retryable(&z_net_reset), "网络重置仍应归类为可重试错误");
    }

    #[test]
    fn r4_monitor_script_hoists_getconf_and_parse_degrades_without_params() {
        let z_loop_pos = MONITOR_SCRIPT
            .find("while IFS= read -r m; do")
            .expect("监控脚本应包含采样主循环");
        let z_ps_pos = MONITOR_SCRIPT.find("getconf PAGESIZE").expect("监控脚本应采集 PAGESIZE");
        let z_ct_pos = MONITOR_SCRIPT.find("getconf CLK_TCK").expect("监控脚本应采集 CLK_TCK");
        assert!(z_ps_pos < z_loop_pos, "PAGESIZE 必须外提至 while 循环前仅执行一次");
        assert!(z_ct_pos < z_loop_pos, "CLK_TCK 必须外提至 while 循环前仅执行一次");
        // 启动命令必须兼容 fish/csh/tcsh: 单引号内绝不含反斜杠、换行、感叹号.
        assert!(!MONITOR_BOOTSTRAP_CMD.contains('\\'));
        assert!(!MONITOR_BOOTSTRAP_CMD.contains('\n'));
        assert!(!MONITOR_BOOTSTRAP_CMD.contains('!'));
        assert!(MONITOR_SCRIPT.contains("HIPSSH_READY"));
        assert!(MONITOR_SCRIPT.ends_with("HIPSSH_SCRIPT_END\n"));

        // 缺少 PAGESIZE 与 CLK_TCK 时降级关闭进程列表且绝不硬编码 4096, CPU/内存/Swap/网络保持正常.
        let z_missing_both = concat!(
            "HIPSSH_UPTIME\t1234.50 2000.00\n",
            "HIPSSH_PAGE_SIZE\t\n",
            "HIPSSH_CLK_TCK\t\n",
            "cpu  100 10 20 800 5 1 2 0 0 0\n",
            "cpu0 50 5 10 400 2 0 1 0 0 0\n",
            "cpu1 50 5 10 400 3 1 1 0 0 0\n",
            "MemTotal:        8000000 kB\n",
            "MemAvailable:    4000000 kB\n",
            "SwapTotal:       2000000 kB\n",
            "SwapFree:        1500000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "Inter-|   Receive |  Transmit\n",
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n",
            "  eth0: 10240 100 0 0 0 0 0 0 20480 200 0 0 0 0 0 0\n",
            "HIPSSH_NET_END\n",
            "P\t1 (init) S 0 1 1 0 -1 0 0 0 0 0 10 20 0 0 20 0 1 0 100 0 256\n",
            "HIPSSH_PROC_END\t0\n",
        );
        let z_degraded = parse_proc_sample(z_missing_both).expect("缺 getconf 时仍应成功解析系统监控");
        assert!(!z_degraded.has_processes);
        assert!(z_degraded.processes.is_empty());
        assert_eq!(z_degraded.cpu_count, 2);
        assert_eq!(z_degraded.memory_total, 8_000_000 * 1024);
        assert_eq!(z_degraded.swap_total, 2_000_000 * 1024);
        assert_eq!(z_degraded.interfaces.len(), 1);

        // 具备有效参数时正常输出进程列表 (含 ARM64 64K 页大小按实采值换算).
        let z_full_text = z_missing_both
            .replace("HIPSSH_PAGE_SIZE\t\n", "HIPSSH_PAGE_SIZE\t65536\n")
            .replace("HIPSSH_CLK_TCK\t\n", "HIPSSH_CLK_TCK\t100\n");
        let z_full = parse_proc_sample(&z_full_text).expect("完整参数应解析成功");
        assert!(z_full.has_processes);
        assert_eq!(z_full.processes.len(), 1);
        assert_eq!(z_full.processes[0].rss_bytes, 256 * 65536);
    }

    #[test]
    fn r5_trim_file_time_cache_preserves_current_dir_timestamps() {
        let mut z_cache = HashMap::new();
        for l_ts in 1u64..=20 {
            z_cache.insert(l_ts, format!("old-{l_ts}"));
        }
        let z_current = [1001u64, 1002, 1003, 1004, 1005];
        for l_ts in z_current {
            z_cache.insert(l_ts, format!("cur-{l_ts}"));
        }
        trim_file_time_cache(&mut z_cache, &z_current, 8);
        assert_eq!(z_cache.len(), 8);
        for l_ts in z_current {
            assert_eq!(z_cache.get(&l_ts).map(String::as_str), Some(format!("cur-{l_ts}").as_str()));
        }
    }

    #[test]
    fn opt5_and_opt6_evicted_rows_anchors_runs_and_select_spans_text() {
        let mut z_term = Terminal::new(4, 16, 6);
        for l_i in 0..12 {
            z_term.process(format!("line-{l_i:02}\r\n").as_bytes());
        }
        let z_evicted_1 = z_term.evicted_rows();
        assert!(z_evicted_1 > 0, "满滚动缓冲后应产生正数 evicted_rows");
        let z_hist_1 = z_term.history_lines();
        let z_runs_1 = collect_viewport_runs(z_term.parser.screen_mut(), 4, z_hist_1, 0, false, z_evicted_1);
        let z_row_1 = z_runs_1
            .iter()
            .find(|c| c.text.contains("line-10"))
            .expect("视口应包含 line-10")
            .row;

        // 继续刷入 3 行并淘汰 3 行顶部历史: evicted_rows 递增 3, 存活行 line-10 的单调行号保持不变.
        for l_i in 12..15 {
            z_term.process(format!("line-{l_i:02}\r\n").as_bytes());
        }
        let z_evicted_2 = z_term.evicted_rows();
        assert_eq!(z_evicted_2, z_evicted_1 + 3);
        let z_hist_2 = z_term.history_lines();
        z_term.parser.screen_mut().set_scrollback(3);
        let z_runs_2 = collect_viewport_runs(z_term.parser.screen_mut(), 4, z_hist_2, 3, false, z_evicted_2);
        z_term.parser.screen_mut().set_scrollback(0);
        let z_row_2 = z_runs_2
            .iter()
            .find(|c| c.text.contains("line-10"))
            .expect("回滚后仍应看到 line-10")
            .row;
        assert_eq!(z_row_1, z_row_2, "滚动缓冲淘汰时存活行的全局单调行号必须保持稳定");

        // 切入备选屏时 evicted_rows 必须归零, 切回主屏后恢复.
        z_term.process(b"\x1b[?1049h");
        assert_eq!(z_term.evicted_rows(), 0);
        z_term.process(b"\x1b[?1049l");
        assert_eq!(z_term.evicted_rows(), z_evicted_2);

        // OPT6: Ground 整段切片拷贝 + 选区 spans_text 与宽字符对齐验证.
        let mut z_sel_term = Terminal::new(3, 16, 10);
        z_sel_term.process("plain \x1b[32mgreen\x1b[0m\r\nab中文cd".as_bytes());
        let z_sel = select_screen_cells(z_sel_term.parser.screen(), (0, 0), (1, 7), false, 256);
        assert_eq!(z_sel.text, "plain green\nab中文cd");
        assert_eq!(z_sel.spans_text, "plain green\nab中文cd");
    }

    #[test]
    fn h6_state_revision_ui_active_and_mcp_monitor_summary() {
        let z_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let z_dir = std::env::temp_dir().join(format!("hipshell-test-h6-{}-{z_nanos}", std::process::id()));
        let z_store = std::sync::Arc::new(crate::config::ConfigStore::load(z_dir.clone()).expect("创建临时配置库失败"));
        let z_backend = Backend::new(z_store);

        let z_rev0 = z_backend.state_revision();
        assert_eq!(z_backend.state_revision(), z_rev0, "空闲时 state_revision 不应无故自增");
        assert!(z_backend.task_output_revision("missing").is_none());

        z_backend.set_ui_active(false);
        let z_rev_paused = z_backend.state_revision();
        assert_eq!(z_rev_paused, z_rev0);
        z_backend.set_ui_active(true);
        assert!(z_backend.state_revision() > z_rev_paused, "最小化恢复应推进 state_revision");

        let z_monitor = MonitorData {
            cpu_percent: 32.5,
            memory_used_bytes: 2_000,
            memory_total_bytes: 8_000,
            swap_used_bytes: 100,
            swap_total_bytes: 1_000,
            memory_cache_bytes: 500,
            rx_bytes_per_sec: 1234,
            tx_bytes_per_sec: 5678,
            processes: std::sync::Arc::new(Vec::new()),
            processes_rev: 0,
            processes_truncated: false,
            interfaces: Vec::new(),
            interfaces_truncated: false,
            error: None,
            history: MonitorHistory::default(),
        };
        let z_summary = mcp_monitor_summary(&z_monitor);
        assert_eq!(z_summary["cpu_percent"], 32.5);
        assert_eq!(z_summary["rx_bytes_per_sec"], 1234);
        assert!(z_summary.get("history").is_none(), "MCP 摘要不得携带历史数组");
        assert!(z_summary.get("interfaces").is_none(), "MCP 摘要不得携带全网卡历史");
        assert!(z_summary.get("processes").is_none(), "MCP 摘要不得携带 128 进程列表");

        let _ = std::fs::remove_dir_all(&z_dir);
    }

    #[test]
    fn m7_prepare_for_reconnect_resets_extended_mouse_scroll_region_origin_and_autowrap() {
        let mut z_term = Terminal::new(6, 20, 100);
        z_term.process(b"HEADER-LINE-0\r\nline-1\r\n");
        // 开启 X10 鼠标 (?9h)、UTF-8 编码 (?1005h)、局部滚动区 (2..5)、原点模式 (?6h) 并关闭自动换行 (?7l).
        z_term.process(b"\x1b[?9h\x1b[?1005h\x1b[2;5r\x1b[?6h\x1b[?7linside");
        assert_eq!(super::mouse_mode(z_term.parser.screen()), 3);

        z_term.prepare_for_reconnect("已重新连接");

        let z_screen = z_term.parser.screen();
        assert_eq!(super::mouse_mode(z_screen), 0, "X10 与 UTF-8 鼠标模式应被彻底复位");
        assert!(
            z_screen.rows(0, 20).next().unwrap_or_default().starts_with("HEADER-LINE-0"),
            "DECSTBM/DECOM 复位后不得把光标归零覆盖首行内容"
        );
        assert!(z_screen.contents().contains("--- 已重新连接 ---"));

        // 写入超行宽文本验证 DECAWM (?7h) 已重新开启且不再被旧滚动区卡死.
        z_term.process(b"01234567890123456789WRAP\r\n");
        assert!(z_term.parser.screen().contents().contains("WRAP"));
    }

    #[tokio::test]
    async fn m12_read_directory_pages_slow_start_and_eof_drain() {
        use bytes::Bytes;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        use crate::transfer::{SftpAttrs, SftpDirEntry, SftpError, SftpHandle, SftpOpenFlags};
        use crate::transfer::sftp::{SftpFuture, SftpLimits, SftpStatusCode};

        struct OutOfOrderReaddir {
            calls: AtomicUsize,
            empty_mode: bool,
        }

        impl SftpClient for OutOfOrderReaddir {
            fn limits(&self) -> SftpLimits { SftpLimits::conservative_default() }
            fn has_posix_rename(&self) -> bool { false }
            fn open<'a>(&'a self, _: &'a str, _: SftpOpenFlags, _: SftpAttrs) -> SftpFuture<'a, SftpHandle> { unreachable!() }
            fn close_handle<'a>(&'a self, _: &'a SftpHandle) -> SftpFuture<'a, ()> { Box::pin(async { Ok(()) }) }
            fn read<'a>(&'a self, _: &'a SftpHandle, _: u64, _: u32) -> SftpFuture<'a, Bytes> { unreachable!() }
            fn write<'a>(&'a self, _: &'a SftpHandle, _: u64, _: Bytes) -> SftpFuture<'a, ()> { unreachable!() }
            fn stat<'a>(&'a self, _: &'a str) -> SftpFuture<'a, SftpAttrs> { unreachable!() }
            fn lstat<'a>(&'a self, _: &'a str) -> SftpFuture<'a, SftpAttrs> { unreachable!() }
            fn fstat<'a>(&'a self, _: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> { unreachable!() }
            fn setstat<'a>(&'a self, _: &'a str, _: SftpAttrs) -> SftpFuture<'a, ()> { unreachable!() }
            fn fsetstat<'a>(&'a self, _: &'a SftpHandle, _: SftpAttrs) -> SftpFuture<'a, ()> { unreachable!() }
            fn opendir<'a>(&'a self, _: &'a str) -> SftpFuture<'a, SftpHandle> { unreachable!() }
            fn readdir<'a>(&'a self, _: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
                let l_idx = self.calls.fetch_add(1, Ordering::AcqRel);
                let l_empty = self.empty_mode;
                Box::pin(async move {
                    if l_empty {
                        return Err(SftpError::status(SftpStatusCode::Eof, "EOF"));
                    }
                    match l_idx {
                        0 => Ok(vec![SftpDirEntry { filename: "a.txt".into(), longname: String::new(), attrs: SftpAttrs::default() }]),
                        // 模拟并发 worker pool (如 Go pkg/sftp): 第 2 个请求立刻回 EOF, 第 3 个请求稍晚才返回末页 b.txt.
                        1 => Err(SftpError::status(SftpStatusCode::Eof, "EOF")),
                        2 => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok(vec![SftpDirEntry { filename: "b.txt".into(), longname: String::new(), attrs: SftpAttrs::default() }])
                        }
                        _ => Err(SftpError::status(SftpStatusCode::Eof, "EOF")),
                    }
                })
            }
            fn mkdir<'a>(&'a self, _: &'a str, _: SftpAttrs) -> SftpFuture<'a, ()> { unreachable!() }
            fn rmdir<'a>(&'a self, _: &'a str) -> SftpFuture<'a, ()> { unreachable!() }
            fn remove<'a>(&'a self, _: &'a str) -> SftpFuture<'a, ()> { unreachable!() }
            fn rename<'a>(&'a self, _: &'a str, _: &'a str) -> SftpFuture<'a, ()> { unreachable!() }
            fn posix_rename<'a>(&'a self, _: &'a str, _: &'a str) -> SftpFuture<'a, ()> { unreachable!() }
            fn realpath<'a>(&'a self, _: &'a str) -> SftpFuture<'a, String> { unreachable!() }
            fn readlink<'a>(&'a self, _: &'a str) -> SftpFuture<'a, String> { unreachable!() }
            fn symlink<'a>(&'a self, _: &'a str, _: &'a str) -> SftpFuture<'a, ()> { unreachable!() }
            fn is_closed(&self) -> bool { false }
            fn abort(&self) {}
            fn close<'a>(&'a self) -> SftpFuture<'a, ()> { Box::pin(async { Ok(()) }) }
        }

        // 1) 空目录慢启动只发 1 次 readdir.
        let z_empty = OutOfOrderReaddir { calls: AtomicUsize::new(0), empty_mode: true };
        let z_handle = SftpHandle::from("h-empty");
        let mut z_seen = Vec::new();
        let z_trunc = read_directory_pages(&z_empty, &z_handle, Duration::from_secs(5), |c| {
            z_seen.extend(c.into_iter().map(|e| e.filename));
            Ok(false)
        }).await.unwrap();
        assert!(!z_trunc);
        assert!(z_seen.is_empty());
        assert_eq!(z_empty.calls.load(Ordering::Acquire), 1, "空目录首包即 EOF 时不得预发多余并发请求");

        // 2) 乱序 EOF 到达后必须排空在途请求, 不丢 b.txt.
        let z_ooo = OutOfOrderReaddir { calls: AtomicUsize::new(0), empty_mode: false };
        let mut z_names = Vec::new();
        read_directory_pages(&z_ooo, &z_handle, Duration::from_secs(5), |c| {
            z_names.extend(c.into_iter().map(|e| e.filename));
            Ok(false)
        }).await.unwrap();
        z_names.sort();
        assert_eq!(z_names, vec!["a.txt", "b.txt"]);
    }

    #[test]
    fn m13_posix_scripts_quote_safely_and_chunk() {
        assert_eq!(posix_single_quote("/tmp/a'b $HOME; rm"), "'/tmp/a'\\''b $HOME; rm'");
        let z_paths: Vec<String> = (0..70).map(|i| format!("/tmp/file {i}'s")).collect();
        let z_refs: Vec<&str> = z_paths.iter().map(String::as_str).collect();
        let z_rm = build_posix_rm_script(&z_refs);
        assert!(z_rm.contains("HIPSSH_RM_READY"));
        assert_eq!(z_rm.matches("rm -rf --").count(), 2, "70 项应自动拆分为 2 批 rm -rf");

        let z_cp = build_posix_cp_script("/data/a'b", "/data/dst dir");
        assert!(z_cp.contains("if [ -e \"$dst\" ] || [ -L \"$dst\" ]; then exit 17; fi"));
        assert!(z_cp.contains("exec cp -a -- \"$src\" \"$dst\""));
        assert!(!z_cp.contains(" -n "), "copy_file 脚本不得依赖 BusyBox 不支持的 cp -n");
    }

    #[test]
    fn m14_m15_monitor_compact_processes_and_permanent_exit_classification() {
        assert!(MONITOR_SCRIPT.contains("[ -n \"$PS\" ] && [ -n \"$CT\" ]"));
        assert!(MONITOR_SCRIPT.contains("cap=2048"));
        assert!(is_permanent_monitor_exit(false, Some(42)));
        assert!(is_permanent_monitor_exit(true, Some(42)));
        assert!(is_permanent_monitor_exit(false, Some(127)));
        assert!(is_permanent_monitor_exit(false, Some(9009)));
        assert!(!is_permanent_monitor_exit(true, Some(127)));
        assert!(!is_permanent_monitor_exit(false, Some(1)));

        // 验证紧凑格式 C\t 能完整解析超过 512 个进程且支持带空格与括号的进程名.
        let mut z_frame = String::from("HIPSSH_PROC_BEGIN\n");
        for l_pid in 1u32..=600 {
            z_frame.push_str(&format!("C\t{l_pid}\t10\t20\t100\t{l_pid}\tproc ({l_pid}) worker\n"));
        }
        z_frame.push_str(concat!(
            "HIPSSH_PROC_END\t0\n",
            "HIPSSH_PAGE_SIZE\t4096\n",
            "HIPSSH_CLK_TCK\t100\n",
            "HIPSSH_UPTIME\t1234.50 2000.00\n",
            "cpu  100 10 20 800 5 1 2 0 0 0\n",
            "cpu0 50 5 10 400 2 0 1 0 0 0\n",
            "MemTotal:        8000000 kB\n",
            "MemAvailable:    4000000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n",
            "HIPSSH_NET_END\n",
        ));
        let z_sample = parse_proc_sample(&z_frame).expect("紧凑进程帧解析应成功");
        assert!(z_sample.has_processes);
        assert!(!z_sample.processes_truncated);
        assert_eq!(z_sample.processes.len(), 600);
        assert_eq!(z_sample.processes[599].pid, 600);
        assert_eq!(z_sample.processes[599].name, "proc (600) worker");
        assert_eq!(z_sample.processes[599].rss_bytes, 600 * 4096);
        assert_eq!(z_sample.uptime, Some(1234.50));
    }

    #[test]
    fn m17_virtual_interface_filtering_and_all_virtual_fallback() {
        assert!(is_virtual_interface("veth1234"));
        assert!(is_virtual_interface("docker0"));
        assert!(is_virtual_interface("br-9f3a"));
        assert!(is_virtual_interface("wg0"));
        assert!(is_virtual_interface("tailscale0"));
        assert!(is_virtual_interface("kube-ipvs0"));
        assert!(!is_virtual_interface("eth0"));
        assert!(!is_virtual_interface("ens33"));
        assert!(!is_virtual_interface("enp0s3"));

        // 1) 混合宿主机: 默认汇总仅统计 eth0, 不叠加 docker0/veth/wg0 的 2x-3x 重复流量; 单网卡仍保留完整速率.
        let z_old_eth = InterfaceSample { name: "eth0".into(), rx_bytes: 1000, tx_bytes: 2000, layered: false };
        let z_old_doc = InterfaceSample { name: "docker0".into(), rx_bytes: 1000, tx_bytes: 2000, layered: false };
        let z_old_veth = InterfaceSample { name: "vethab12".into(), rx_bytes: 1000, tx_bytes: 2000, layered: false };
        let z_old_wg = InterfaceSample { name: "wg0".into(), rx_bytes: 500, tx_bytes: 500, layered: false };
        let z_old_map: HashMap<&str, &InterfaceSample> = [
            ("eth0", &z_old_eth),
            ("docker0", &z_old_doc),
            ("vethab12", &z_old_veth),
            ("wg0", &z_old_wg),
        ]
        .into_iter()
        .collect();
        let z_cur = vec![
            InterfaceSample { name: "eth0".into(), rx_bytes: 2000, tx_bytes: 5000, layered: false },
            InterfaceSample { name: "docker0".into(), rx_bytes: 2000, tx_bytes: 5000, layered: false },
            InterfaceSample { name: "vethab12".into(), rx_bytes: 2000, tx_bytes: 5000, layered: false },
            InterfaceSample { name: "wg0".into(), rx_bytes: 1500, tx_bytes: 1500, layered: false },
        ];
        let (z_ifaces, z_rx, z_tx) = build_interface_metrics(&z_cur, &z_old_map, 1.0);
        assert_eq!(z_ifaces.len(), 4);
        assert_eq!((z_rx, z_tx), (1000, 3000), "默认汇总应只计入物理网卡 eth0");
        assert_eq!(z_ifaces.iter().find(|c| c.name == "wg0").unwrap().rx_bytes_per_sec, 1000);

        // 2) 全虚拟接口环境 (如容器/仅 tun): 自动回退为汇总全部非 lo 接口.
        let z_virt_old_a = InterfaceSample { name: "tun0".into(), rx_bytes: 100, tx_bytes: 200, layered: false };
        let z_virt_old_b = InterfaceSample { name: "veth0".into(), rx_bytes: 300, tx_bytes: 400, layered: false };
        let z_virt_map: HashMap<&str, &InterfaceSample> = [("tun0", &z_virt_old_a), ("veth0", &z_virt_old_b)]
            .into_iter()
            .collect();
        let z_virt_cur = vec![
            InterfaceSample { name: "tun0".into(), rx_bytes: 600, tx_bytes: 700, layered: false },
            InterfaceSample { name: "veth0".into(), rx_bytes: 1300, tx_bytes: 1400, layered: false },
        ];
        let (_, z_vrx, z_vtx) = build_interface_metrics(&z_virt_cur, &z_virt_map, 1.0);
        assert_eq!((z_vrx, z_vtx), (1500, 1500));

        // 3) 超过 32 张 veth 时, 位于其后的 eth0 仍优先保留在 32 槽之内.
        let mut z_net_frame = String::from("cpu  100 10 20 800 5 1 2 0\nMemTotal: 1000 kB\nMemAvailable: 500 kB\nHIPSSH_NET_BEGIN\n");
        for l_i in 0..40 {
            z_net_frame.push_str(&format!("  veth{l_i:02}: 10 0 0 0 0 0 0 0 20 0 0 0 0 0 0 0\n"));
        }
        z_net_frame.push_str("  eth0: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\nHIPSSH_NET_END\n");
        let z_parsed = parse_proc_sample(&z_net_frame).unwrap();
        assert!(z_parsed.interfaces_truncated);
        assert_eq!(z_parsed.interfaces.len(), 32);
        assert_eq!(z_parsed.interfaces[0].name, "eth0");
    }

    #[test]
    fn l1_bracketed_paste_strip_mcp_cursor_and_esc_enter_line_pending() {
        assert_eq!(strip_bracketed_paste_end("a\u{1b}[\u{1b}[201~201~b"), "ab");
        assert_eq!(mcp_cursor_sequence("up", false).unwrap(), "\u{1b}[A");
        assert_eq!(mcp_cursor_sequence("up", true).unwrap(), "\u{1b}OA");
        assert_eq!(mcp_cursor_sequence("left", true).unwrap(), "\u{1b}OD");

        let mut z_line = (0usize, false, String::new());
        line_pending(&mut z_line, "echo hi\u{1b}\r", true);
        assert_eq!(z_line.0, 0, "Esc 后紧跟回车应正常清零未提交计数");
    }

    #[test]
    fn remove_connection_decoupled_from_active_session_and_cleans_offline_tab() {
        use crate::config::ConfigStore;
        use crate::model::{Actor, AdminPassword, AuthMethod, Connection};
        use serde_json::json;
        use std::sync::Arc;

        let z_rt = tokio::runtime::Runtime::new().unwrap();
        let z_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let z_dir = std::env::temp_dir().join(format!(
            "hipshell-test-remove-decoupled-{}-{z_nanos}",
            std::process::id()
        ));
        let z_store = Arc::new(ConfigStore::load(z_dir.clone()).unwrap());
        let z_backend = Backend::new(z_store.clone());
        let z_saved = z_store
            .save(
                Connection {
                    id: String::new(),
                    name: "prod-web".into(),
                    host: "192.168.10.99".into(),
                    port: 1,
                    username: "root".into(),
                    group: "生产".into(),
                    auth: AuthMethod::Password,
                    private_key_path: None,
                    mcp_allowed: true,
                    proxy_id: None,
                    admin_password: AdminPassword::None,
                },
                Some("pass"),
            )
            .unwrap();
        z_store
            .move_connection(&z_saved.id, "生产", vec![z_saved.id.clone()])
            .unwrap();

        z_rt.block_on(async {
            // 1) 标签 1 保持活动会话, 标签 2 断开并保留标签.
            let l_live = z_backend
                .call("connect", json!({"connection_id": z_saved.id}), Actor::User)
                .await
                .unwrap();
            let l_live_id = l_live["session_id"].as_str().unwrap().to_owned();
            let l_off = z_backend
                .call("connect", json!({"connection_id": z_saved.id}), Actor::User)
                .await
                .unwrap();
            let l_off_id = l_off["session_id"].as_str().unwrap().to_owned();
            let _ = z_backend
                .call("disconnect", json!({"session_id": l_off_id, "keep_tab": true}), Actor::User)
                .await
                .unwrap();

            // 2) 活动会话存在时直接删除连接配置应成功.
            let l_removed = z_backend
                .call("remove_connection", json!({"connection_id": z_saved.id}), Actor::User)
                .await
                .unwrap();
            assert_eq!(l_removed["removed"], json!(true));

            // 3) 列表、排序表与最近记录已移除; 标签 1 活动会话保留名称与主机继续使用; 标签 2 离线标签回落为空标签.
            let l_user_state = z_backend.call("state", json!({}), Actor::User).await.unwrap();
            assert!(l_user_state["connections"].as_array().unwrap().is_empty());
            let l_settings = z_store.settings().unwrap();
            assert!(!l_settings.recent_connections.contains(&z_saved.id));
            assert!(!l_settings.connection_order.contains(&z_saved.id));

            let l_sessions = l_user_state["sessions"].as_array().unwrap();
            let l_tab1 = l_sessions.iter().find(|c| c["session_id"] == l_live_id).unwrap();
            assert_eq!(l_tab1["empty"], json!(false));
            assert_eq!(l_tab1["name"], json!("prod-web"));
            assert_eq!(l_tab1["host"], json!("192.168.10.99"));

            let l_tab2 = l_sessions.iter().find(|c| c["session_id"] == l_off_id).unwrap();
            assert_eq!(l_tab2["empty"], json!(true));
            assert_eq!(l_tab2["status"], json!("empty"));
            assert!(l_tab2["connection_id"].is_null());

            // 4) MCP 侧立即撤销权限, 不再可见已删连接的会话.
            let l_mcp_state = z_backend.call("state", json!({}), Actor::Mcp).await.unwrap();
            assert!(l_mcp_state["sessions"].as_array().unwrap().is_empty());

            // 5) 活动标签后续断开并保留标签时, 自动转为干净空标签而非脏引用.
            let _ = z_backend
                .call("disconnect", json!({"session_id": l_live_id, "keep_tab": true}), Actor::User)
                .await
                .unwrap();
            let l_after = z_backend.call("state", json!({}), Actor::User).await.unwrap();
            let l_tab1_after = l_after["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["session_id"] == l_live_id)
                .unwrap();
            assert_eq!(l_tab1_after["empty"], json!(true));
            assert_eq!(l_tab1_after["status"], json!("empty"));
            assert!(l_tab1_after["connection_id"].is_null());
        });
        let _ = std::fs::remove_dir_all(&z_dir);
    }

    #[test]
    fn p0_4_directory_progress_no_double_decay_and_single_bump() {
        use crate::model::{AdminPassword, AuthMethod, Connection};
        use crate::transfer::{DirectoryProgressSnapshot, ProgressUpdate};
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        };
        use std::time::{Duration, Instant};

        let z_t0 = Instant::now();
        let (z_cancel_tx, _z_cancel_rx) = tokio::sync::oneshot::channel();
        let mut z_task = Task {
            task_id: "dir-p04".into(),
            session_id: "s1".into(),
            connection: Connection {
                id: "c1".into(),
                name: "demo".into(),
                group: "默认".into(),
                host: "127.0.0.1".into(),
                port: 22,
                username: "root".into(),
                auth: AuthMethod::Password,
                private_key_path: None,
                proxy_id: None,
                admin_password: AdminPassword::None,
                mcp_allowed: false,
            },
            created_at_ms: 0,
            source: "user".into(),
            client: String::new(),
            kind: "upload".into(),
            label: "/data".into(),
            local: String::new(),
            started_at_ms: None,
            finished_at_ms: None,
            status: "preparing".into(),
            bytes: 0,
            total: None,
            speed_bytes_per_sec: 0,
            last_progress_at: z_t0,
            directory: true,
            files_done: 0,
            files_failed: 0,
            files_total: 0,
            current: String::new(),
            file_bytes: 0,
            file_total: 0,
            transfer_diagnostics: None,
            transfer_retries: 0,
            last_transfer_error: None,
            via_main_link: false,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            exit_code: None,
            error: None,
            cancel: Some(z_cancel_tx),
            revision: 1,
            rev_atomic: Arc::new(AtomicU64::new(1)),
            state_rev: Arc::new(AtomicU64::new(1)),
            tasks_rev: Arc::new(AtomicU64::new(1)),
            running_transfers: Arc::new(AtomicUsize::new(0)),
            running_transfer: Arc::new(AtomicBool::new(false)),
            done_notify: Arc::new(tokio::sync::Notify::new()),
            task_output_bytes: Arc::new(AtomicUsize::new(0)),
            tracked_output_bytes: 0,
            counted_running: false,
        };

        // 1) 尚未收到数据回调前, 目录级快照仅在速度为 0 时提供兜底初值.
        let z_has_data = AtomicBool::new(false);
        assert!(apply_directory_progress_snapshot(
            &mut z_task,
            DirectoryProgressSnapshot {
                current_file: "init.bin".into(),
                files_total: 10,
                files_done: 0,
                files_failed: 0,
                bytes_done: 0,
                bytes_total: 2_000_000,
                speed_bytes_per_sec: 2_000_000,
            },
            false,
            z_has_data.load(Ordering::Acquire),
        ));
        assert_eq!(z_task.status, "running");
        assert_eq!(z_task.speed_bytes_per_sec, 2_000_000);

        // 2) 数据流 ProgressSink 推进后, 置位 has_data_progress 并由数据回调独占速率与 last_progress_at.
        apply_progress_update(
            &mut z_task,
            ProgressUpdate {
                reported_bytes: 512_000,
                actual_bytes: 512_000,
                total_bytes: 2_000_000,
                speed_bytes_per_sec: 10_000_000,
                is_data: true,
                committed: false,
            },
            false,
            true,
            Some(&z_has_data),
        );
        assert!(z_has_data.load(Ordering::Acquire));
        assert_eq!(z_task.speed_bytes_per_sec, 10_000_000);
        let z_ts_before = Instant::now().checked_sub(Duration::from_millis(800)).unwrap_or(z_t0);
        z_task.last_progress_at = z_ts_before;
        let z_rev_before = z_task.revision;

        // 3) 目录级快照只更新文件计数与当前文件名, 严禁覆写速率或重置 last_progress_at (防止双衰减), 且仅单次 bump.
        assert!(apply_directory_progress_snapshot(
            &mut z_task,
            DirectoryProgressSnapshot {
                current_file: "a.bin".into(),
                files_total: 10,
                files_done: 3,
                files_failed: 0,
                bytes_done: 512_000,
                bytes_total: 2_000_000,
                speed_bytes_per_sec: 1_234_567,
            },
            false,
            z_has_data.load(Ordering::Acquire),
        ));
        assert_eq!(z_task.files_done, 3);
        assert_eq!(z_task.current, "a.bin");
        assert_eq!(z_task.speed_bytes_per_sec, 10_000_000, "目录快照不得用衰减速率覆写实时数据速率");
        assert_eq!(z_task.last_progress_at, z_ts_before, "目录快照不得重置 last_progress_at");
        assert_eq!(z_task.revision, z_rev_before + 1, "单次目录快照只应触发 1 次 bump");

        // 4) 重复或滞后字节快照不得回退 bytes, 也不得重复 bump.
        assert!(!apply_directory_progress_snapshot(
            &mut z_task,
            DirectoryProgressSnapshot {
                current_file: "a.bin".into(),
                files_total: 10,
                files_done: 3,
                files_failed: 0,
                bytes_done: 400_000,
                bytes_total: 2_000_000,
                speed_bytes_per_sec: 500_000,
            },
            false,
            z_has_data.load(Ordering::Acquire),
        ));
        assert_eq!(z_task.bytes, 512_000);
        assert_eq!(z_task.revision, z_rev_before + 1);
    }

    #[test]
    fn p1_2_state_snapshot_section_revisions_and_cache_reuse() {
        use crate::config::ConfigStore;
        use crate::model::{Actor, AdminPassword, AuthMethod, Connection};
        use serde_json::json;
        use std::sync::Arc;

        let z_rt = tokio::runtime::Runtime::new().unwrap();
        let z_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let z_dir = std::env::temp_dir().join(format!(
            "hipshell-test-p12-snapshot-{}-{z_nanos}",
            std::process::id()
        ));
        let z_store = Arc::new(ConfigStore::load(z_dir.clone()).unwrap());
        let z_backend = Backend::new(z_store.clone());

        // 1) 无变化时连续读取 state_snapshot 应全部复用同一 Arc 缓存.
        let z_s1 = z_backend.state_snapshot().unwrap();
        let z_s2 = z_backend.state_snapshot().unwrap();
        assert_eq!(z_s1.connections_rev, z_s2.connections_rev);
        assert_eq!(z_s1.proxies_rev, z_s2.proxies_rev);
        assert_eq!(z_s1.settings_rev, z_s2.settings_rev);
        assert_eq!(z_s1.commands_rev, z_s2.commands_rev);
        assert_eq!(z_s1.sessions_rev, z_s2.sessions_rev);
        assert_eq!(z_s1.tasks_rev, z_s2.tasks_rev);
        assert_eq!(z_s1.mcp_status_rev, z_s2.mcp_status_rev);
        assert!(Arc::ptr_eq(&z_s1.connections, &z_s2.connections));
        assert!(Arc::ptr_eq(&z_s1.proxies, &z_s2.proxies));
        assert!(Arc::ptr_eq(&z_s1.settings, &z_s2.settings));
        assert!(Arc::ptr_eq(&z_s1.quick_commands, &z_s2.quick_commands));
        assert!(Arc::ptr_eq(&z_s1.command_groups, &z_s2.command_groups));
        assert!(Arc::ptr_eq(&z_s1.sessions, &z_s2.sessions));
        assert!(Arc::ptr_eq(&z_s1.tasks, &z_s2.tasks));
        assert!(Arc::ptr_eq(&z_s1.mcp_status, &z_s2.mcp_status));

        // 2) 仅修改设置: 仅 settings_rev 递增, 其余分区零重建且 settings_raw 立即生效.
        z_store.set_dark_theme(false).unwrap();
        assert!(!z_backend.settings_raw().dark_theme);
        let z_s3 = z_backend.state_snapshot().unwrap();
        assert!(z_s3.settings_rev > z_s2.settings_rev);
        assert!(!Arc::ptr_eq(&z_s3.settings, &z_s2.settings));
        assert!(Arc::ptr_eq(&z_s3.connections, &z_s2.connections));
        assert!(Arc::ptr_eq(&z_s3.proxies, &z_s2.proxies));
        assert!(Arc::ptr_eq(&z_s3.quick_commands, &z_s2.quick_commands));
        assert!(Arc::ptr_eq(&z_s3.sessions, &z_s2.sessions));
        assert!(Arc::ptr_eq(&z_s3.tasks, &z_s2.tasks));
        assert!(Arc::ptr_eq(&z_s3.mcp_status, &z_s2.mcp_status));

        // 3) 仅新增标签: 仅 sessions_rev 递增, 其余分区保持复用.
        z_rt.block_on(async {
            z_backend.call("new_tab", json!({}), Actor::User).await.unwrap();
        });
        let z_s4 = z_backend.state_snapshot().unwrap();
        assert!(z_s4.sessions_rev > z_s3.sessions_rev);
        assert!(!Arc::ptr_eq(&z_s4.sessions, &z_s3.sessions));
        assert!(Arc::ptr_eq(&z_s4.connections, &z_s3.connections));
        assert!(Arc::ptr_eq(&z_s4.settings, &z_s3.settings));
        assert!(Arc::ptr_eq(&z_s4.tasks, &z_s3.tasks));

        // 4) 修改连接: connections 与联动分区 settings/sessions 同步刷新, proxies/commands/tasks/mcp 仍复用.
        z_store
            .save(
                Connection {
                    id: String::new(),
                    name: "snap-srv".into(),
                    host: "10.0.0.5".into(),
                    port: 22,
                    username: "root".into(),
                    group: "测试".into(),
                    auth: AuthMethod::Password,
                    private_key_path: None,
                    mcp_allowed: false,
                    proxy_id: None,
                    admin_password: AdminPassword::None,
                },
                None,
            )
            .unwrap();
        let z_s5 = z_backend.state_snapshot().unwrap();
        assert!(z_s5.connections_rev > z_s4.connections_rev);
        assert!(z_s5.settings_rev > z_s4.settings_rev);
        assert!(z_s5.sessions_rev > z_s4.sessions_rev);
        assert!(Arc::ptr_eq(&z_s5.proxies, &z_s4.proxies));
        assert!(Arc::ptr_eq(&z_s5.quick_commands, &z_s4.quick_commands));
        assert!(Arc::ptr_eq(&z_s5.tasks, &z_s4.tasks));
        assert!(Arc::ptr_eq(&z_s5.mcp_status, &z_s4.mcp_status));

        // 5) state_json(Actor::User) 与 state_snapshot() 保持字段语义一致.
        let z_json = z_rt
            .block_on(z_backend.call("state", json!({}), Actor::User))
            .unwrap();
        assert_eq!(z_json["connections"], *z_s5.connections);
        assert_eq!(z_json["settings"], *z_s5.settings);
        assert_eq!(z_json["sessions"], *z_s5.sessions);
        assert_eq!(z_json["proxies"], *z_s5.proxies);
        assert_eq!(z_json["quick_commands"], *z_s5.quick_commands);

        let _ = std::fs::remove_dir_all(&z_dir);
    }

    #[test]
    fn monitor_background_keepalive_and_silent_cache_update() {
        use super::{LiveSession, LiveSessionInit, MonitorSyncAction, apply_monitor_sample, ensure_monitor};
        use crate::config::{ConfigStore, lock_unpoison};
        use crate::model::{Actor, AdminPassword, AuthMethod, Connection};
        use crate::transfer::TransferWriteStats;
        use std::sync::Arc;
        use std::sync::atomic::Ordering;

        let z_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let z_dir = std::env::temp_dir().join(format!(
            "hipshell-test-mon-bg-{}-{z_nanos}",
            std::process::id()
        ));
        let z_store = Arc::new(ConfigStore::load(z_dir.clone()).unwrap());
        let z_backend = Backend::new(z_store);

        let z_make_session = |c_id: &str| {
            let (l_tx, _l_rx) = tokio::sync::mpsc::channel(4);
            let (l_rtx, _l_rrx) = tokio::sync::watch::channel((24u16, 80u16));
            let l_session = LiveSession::new(LiveSessionInit {
                id: c_id.into(),
                link: z_backend.next_session_link(),
                history_bytes: 0,
                part_registry: z_backend.part_registry.clone(),
                transfer_auth: None,
                proxy: None,
                host_fingerprint: None,
                main_link: Arc::new(SshLinkState::default()),
                main_write_stats: Arc::new(TransferWriteStats::new()),
                connection: Connection {
                    id: format!("conn-{c_id}"),
                    name: c_id.into(),
                    host: "10.0.0.1".into(),
                    port: 22,
                    username: "root".into(),
                    group: "默认".into(),
                    auth: AuthMethod::Password,
                    private_key_path: None,
                    mcp_allowed: false,
                    proxy_id: None,
                    admin_password: AdminPassword::None,
                },
                actor: Actor::User,
                handle: None,
                socket: None,
                terminal_tx: l_tx,
                terminal_gen: 1,
                resize_tx: l_rtx,
                terminal: Terminal::new(24, 80, 1000),
                state_rev: z_backend.state_rev.clone(),
                sessions_rev: z_backend.sessions_rev.clone(),
                active_monitor_rev: z_backend.active_monitor_rev.clone(),
                connect_cancel: None,
                had_shell: true,
                auto_reconnect_streak: 0,
            });
            *lock_unpoison(&l_session.status) = "connected".into();
            l_session.shell.store(true, Ordering::Release);
            l_session.shell_ready.store(true, Ordering::Release);
            l_session
        };

        let z_s1 = z_make_session("tab-1");
        let z_s2 = z_make_session("tab-2");
        {
            let mut l_state = lock_unpoison(&z_backend.state);
            l_state.monitor_enabled = true;
            l_state.active_session_id = Some("tab-1".into());
            l_state.sessions.insert("tab-1".into(), z_s1.clone());
            l_state.sessions.insert("tab-2".into(), z_s2.clone());
        }

        // 模拟两会话均已启动监控: s1 为前台, s2 为后台.
        let (z_gen1, _z_stop1, mut z_fg1) = match ensure_monitor(&z_s1, true) {
            MonitorSyncAction::Start { generation, stop_rx, fg_rx } => (generation, stop_rx, fg_rx),
            _ => panic!("s1 首次应分配启动句柄"),
        };
        let (z_gen2, _z_stop2, mut z_fg2) = match ensure_monitor(&z_s2, false) {
            MonitorSyncAction::Start { generation, stop_rx, fg_rx } => (generation, stop_rx, fg_rx),
            _ => panic!("s2 首次应分配启动句柄"),
        };
        assert!(*z_fg1.borrow());
        assert!(!*z_fg2.borrow());

        let z_sample_with_proc = concat!(
            "HIPSSH_PROC_BEGIN\n",
            "C\t100\t10\t5\t1\t1024\tnginx\n",
            "HIPSSH_PROC_END\t0\n",
            "HIPSSH_PAGE_SIZE\t4096\n",
            "HIPSSH_CLK_TCK\t100\n",
            "HIPSSH_UPTIME\t100.00 200.00\n",
            "cpu  100 0 50 850 0 0 0 0 0 0\n",
            "cpu0 100 0 50 850 0 0 0 0 0 0\n",
            "MemTotal:        8000000 kB\n",
            "MemAvailable:    4000000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n",
            "HIPSSH_NET_END\n",
        );
        let z_sample_light = concat!(
            "HIPSSH_UPTIME\t101.00 202.00\n",
            "cpu  120 0 60 920 0 0 0 0 0 0\n",
            "cpu0 120 0 60 920 0 0 0 0 0 0\n",
            "MemTotal:        8000000 kB\n",
            "MemAvailable:    3800000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "  eth0: 5000 5 0 0 0 0 0 0 7000 5 0 0 0 0 0 0\n",
            "HIPSSH_NET_END\n",
        );

        let z_state_rev0 = z_backend.state_revision();
        let z_act_mon_rev0 = z_backend.active_monitor_revision();

        // 1) 后台标签 s2 连续两次采样: 写入历史曲线但不推进 state_revision 与 active_monitor_revision.
        let mut z_prev2 = None;
        let mut z_prev_proc2 = None;
        apply_monitor_sample(&z_s2, z_gen2, &mut z_prev2, &mut z_prev_proc2, parse_proc_sample(z_sample_with_proc).unwrap());
        apply_monitor_sample(&z_s2, z_gen2, &mut z_prev2, &mut z_prev_proc2, parse_proc_sample(z_sample_light).unwrap());
        assert_eq!(z_backend.state_revision(), z_state_rev0, "后台监控采样不得推进全局 state_revision");
        assert_eq!(z_backend.active_monitor_revision(), z_act_mon_rev0, "后台监控采样不得推进 active_monitor_revision");
        let z_snap2 = z_backend.monitor_snapshot("tab-2");
        assert_eq!(z_snap2.phase, super::MonitorPhase::ConnectedShell);
        assert_eq!(z_snap2.link, z_s2.link);
        assert!(z_snap2.rev >= 2);
        let z_mon2 = z_snap2.data.expect("后台会话应保留最新监控快照");
        assert_eq!(z_mon2.history.rx_bytes_per_sec.len(), 1);
        assert_eq!(z_mon2.rx_bytes_per_sec, 4000);
        assert_eq!(z_mon2.tx_bytes_per_sec, 5000);
        assert_eq!(z_mon2.processes.len(), 1);
        assert_eq!(z_mon2.processes_rev, 1);

        // 2) 前台标签 s1 采样: 仅推进 active_monitor_revision, 不推进 state_revision; 无进程帧零拷贝复用旧 processes Arc.
        let mut z_prev1 = None;
        let mut z_prev_proc1 = None;
        apply_monitor_sample(&z_s1, z_gen1, &mut z_prev1, &mut z_prev_proc1, parse_proc_sample(z_sample_with_proc).unwrap());
        let z_mon1_a = z_backend.monitor_snapshot("tab-1").data.unwrap();
        let z_act_mon_rev1 = z_backend.active_monitor_revision();
        assert!(z_act_mon_rev1 > z_act_mon_rev0, "前台采样应推进 active_monitor_revision");
        assert_eq!(z_backend.state_revision(), z_state_rev0, "前台监控采样不应重建全局 state_snapshot");
        apply_monitor_sample(&z_s1, z_gen1, &mut z_prev1, &mut z_prev_proc1, parse_proc_sample(z_sample_light).unwrap());
        let z_mon1_b = z_backend.monitor_snapshot("tab-1").data.unwrap();
        assert!(Arc::ptr_eq(&z_mon1_a.processes, &z_mon1_b.processes), "无进程帧应零拷贝复用旧进程 Arc");
        assert_eq!(z_mon1_a.processes_rev, z_mon1_b.processes_rev);

        // 3) 切换活跃标签 tab-1 -> tab-2: 两会话监控通道保持同一代次不停流、不清空, 仅动态切换前后台模式.
        {
            let mut l_state = lock_unpoison(&z_backend.state);
            l_state.active_session_id = Some("tab-2".into());
        }
        z_backend.sync_monitors();
        assert_eq!(lock_unpoison(&z_s1.monitor_ctrl).generation, z_gen1, "切走标签不应重启监控通道");
        assert_eq!(lock_unpoison(&z_s2.monitor_ctrl).generation, z_gen2, "切入标签不应重启监控通道");
        assert!(!*z_fg1.borrow_and_update(), "旧前台应降为后台模式");
        assert!(*z_fg2.borrow_and_update(), "新前台应升为前台模式");
        assert!(z_backend.monitor_snapshot("tab-1").data.is_some(), "切走标签数据应继续保留");
        assert!(z_backend.monitor_snapshot("tab-2").data.is_some(), "切入标签数据应瞬间可读");

        // 4) 窗口最小化暂停: 停止通道但保留全部在线会话历史曲线与监控快照.
        z_backend.set_ui_active(false);
        assert!(z_backend.monitor_snapshot("tab-1").data.is_some());
        assert!(z_backend.monitor_snapshot("tab-2").data.is_some());
        assert_eq!(z_backend.monitor_snapshot("non-existent").phase, super::MonitorPhase::Empty);

        let _ = std::fs::remove_dir_all(&z_dir);
    }

    #[test]
    fn monitor_script_single_line_concat_is_balanced() {
        let z_body_lines: Vec<&str> = MONITOR_SCRIPT
            .lines()
            .take_while(|c| *c != "HIPSSH_SCRIPT_END")
            .collect();
        assert!(!z_body_lines.is_empty());
        for l_line in &z_body_lines {
            let l_trim = l_line.trim();
            assert!(!l_trim.starts_with('#'), "单行拼接脚本不得包含 # 注释行");
            let l_valid_end = l_trim.ends_with(';')
                || l_trim.ends_with("do")
                || l_trim.ends_with("then")
                || l_trim == "else"
                || l_trim == "done";
            assert!(l_valid_end, "单行拼接行尾缺少显式分隔符: {l_trim}");
        }
        let z_joined = z_body_lines.join(" ");
        assert!(z_joined.contains("while IFS= read -r m; do"));
        assert!(z_joined.contains("printf 'HIPSSH_READY\\n'"));
        assert!(z_joined.contains("[ \"$m\" = Q ] && exit 0;"));
        assert!(z_joined.contains("[ \"$m\" = F ]"));
    }

    #[test]
    fn file_times_gnu_path_unchanged_and_fallback_posix_tz_and_offset() {
        // 1) 主力外网 Linux (GNU date/Python 3 批量路径) 输出格式与结果保持原样.
        let z_ts_list = [1_704_067_200u64, 1_719_792_000u64];
        let z_gnu_out = concat!(
            "HIPSSH_ZONE Asia/Shanghai\n",
            "HIPSSH_TIME 1798059599 2026-12-24 04:59 CST +0800\n",
            "HIPSSH_TIME 1704067200 2024-01-01 08:00 CST +0800\n",
            "HIPSSH_TIME 1719792000 2024-07-01 08:00 CST +0800\n",
        );
        let z_gnu = parse_file_times(z_gnu_out.as_bytes(), &z_ts_list).expect("GNU date 输出应正常解析");
        assert_eq!(z_gnu.timezone.as_deref(), Some("Asia/Shanghai (CST +0800)"));
        assert_eq!(z_gnu.formatted.get(&1_704_067_200).map(String::as_str), Some("2024-01-01 08:00 CST +0800"));
        assert_eq!(z_gnu.formatted.get(&1_719_792_000).map(String::as_str), Some("2024-07-01 08:00 CST +0800"));

        // 2) OpenWrt / ImmortalWrt 兜底 (无 GNU date/Python 3, /etc/TZ=CST-8 + 单次 date), 含非空目录与空目录 (/root).
        let z_owrt_out = concat!(
            "HIPSSH_ZONE Asia/Shanghai\n",
            "HIPSSH_POSIX_TZ CST-8\n",
            "HIPSSH_NOW_LOCAL 1798059599 2026-12-24 04:59:59 CST +0800\n",
        );
        let z_owrt = parse_file_times(z_owrt_out.as_bytes(), &z_ts_list).expect("OpenWrt CST-8 兜底应解析成功");
        assert_eq!(z_owrt.timezone.as_deref(), Some("Asia/Shanghai (CST +0800)"));
        assert_eq!(z_owrt.formatted.get(&1_704_067_200).map(String::as_str), Some("2024-01-01 08:00 CST +0800"));
        assert_eq!(z_owrt.formatted.get(&1_719_792_000).map(String::as_str), Some("2024-07-01 08:00 CST +0800"));
        assert!(z_owrt.hint.is_none());

        let z_owrt_empty = parse_file_times(z_owrt_out.as_bytes(), &[]).expect("空目录应正常解析服务器时区");
        assert_eq!(z_owrt_empty.timezone.as_deref(), Some("Asia/Shanghai (CST +0800)"));
        assert!(z_owrt_empty.formatted.is_empty());

        // 3) 北半球夏令时 POSIX TZ (EST5EDT,M3.2.0,M11.1.0): 冬令时 -0500, 夏令时 -0400, 负偏移跨 1970 边界准确.
        let z_us_ts = [0u64, 1_704_067_200u64, 1_719_792_000u64];
        let z_us_out = concat!(
            "HIPSSH_ZONE America/New_York\n",
            "HIPSSH_POSIX_TZ EST5EDT,M3.2.0,M11.1.0\n",
            "HIPSSH_NOW_LOCAL 1704067200 2023-12-31 19:00:00 EST -0500\n",
        );
        let z_us = parse_file_times(z_us_out.as_bytes(), &z_us_ts).expect("美东夏令时 POSIX TZ 应解析成功");
        assert_eq!(z_us.formatted.get(&0).map(String::as_str), Some("1969-12-31 19:00 EST -0500"));
        assert_eq!(z_us.formatted.get(&1_704_067_200).map(String::as_str), Some("2023-12-31 19:00 EST -0500"));
        assert_eq!(z_us.formatted.get(&1_719_792_000).map(String::as_str), Some("2024-06-30 20:00 EDT -0400"));

        // 4) 南半球跨年夏令时 POSIX TZ (AEST-10AEDT,M10.1.0,M4.1.0/3): 1 月为夏令时 +1100, 7 月为冬令时 +1000.
        let z_au_out = concat!(
            "HIPSSH_ZONE Australia/Sydney\n",
            "HIPSSH_POSIX_TZ AEST-10AEDT,M10.1.0,M4.1.0/3\n",
            "HIPSSH_NOW_LOCAL 1704067200 2024-01-01 11:00:00 AEDT +1100\n",
        );
        let z_au = parse_file_times(z_au_out.as_bytes(), &z_ts_list).expect("南半球夏令时 POSIX TZ 应解析成功");
        assert_eq!(z_au.formatted.get(&1_704_067_200).map(String::as_str), Some("2024-01-01 11:00 AEDT +1100"));
        assert_eq!(z_au.formatted.get(&1_719_792_000).map(String::as_str), Some("2024-07-01 10:00 AEST +1000"));

        // 5) 交叉校验防错选: 陈旧 /etc/TZ (UTC0) 与实测 date (+0800) 冲突时自动弃用陈旧 /etc/TZ, 信任实测偏移.
        let z_stale_tz_out = concat!(
            "HIPSSH_ZONE \n",
            "HIPSSH_POSIX_TZ UTC0\n",
            "HIPSSH_NOW_LOCAL 1704067200 2024-01-01 08:00:00 CST +0800\n",
        );
        let z_stale = parse_file_times(z_stale_tz_out.as_bytes(), &[1_704_067_200]).expect("冲突时应回退单次 date 偏移");
        assert_eq!(z_stale.timezone.as_deref(), Some("CST +0800"));
        assert_eq!(z_stale.formatted.get(&1_704_067_200).map(String::as_str), Some("2024-01-01 08:00 CST +0800"));

        // 6) 极旧 BusyBox 不支持 %z (原样输出 "%z") 时, 用同一次 date 的墙钟与 %s 精确算出 +0800 偏移.
        let z_no_pct_z = concat!(
            "HIPSSH_ZONE \n",
            "HIPSSH_POSIX_TZ \n",
            "HIPSSH_NOW_LOCAL 1704067200 2024-01-01 08:00:00 CST %z\n",
        );
        let z_legacy = parse_file_times(z_no_pct_z.as_bytes(), &[1_704_067_200]).expect("缺 %z 时应由墙钟与 %s 推出精确偏移");
        assert_eq!(z_legacy.timezone.as_deref(), Some("CST +0800"));
        assert_eq!(z_legacy.formatted.get(&1_704_067_200).map(String::as_str), Some("2024-01-01 08:00 CST +0800"));

        // 7) 尖括号缩写、半小时偏移与非法/无规则夏令时拒绝测试.
        assert_eq!(parse_posix_tz("<+08>-8").unwrap().std_utc_offset, 8 * 3600);
        assert_eq!(parse_posix_tz("IST-5:30").unwrap().std_utc_offset, 5 * 3600 + 1800);
        assert!(parse_posix_tz("EST5EDT").is_none(), "无切换规则的夏令时缩写不得猜测规则");
        assert!(parse_posix_tz("Asia/Shanghai").is_none(), "IANA 时区名不得误解析为 POSIX TZ");
        assert!(parse_posix_tz(":Asia/Shanghai").is_none());

        // 8) 精确夏令时切换边界 (切换前 1 秒 vs 切换瞬间)、M.5.d (4/5 周月)、J<n> (闰/平年)、<n> 与负/超 24h 切换时刻.
        // 2024-03-10 02:00 EST (-0500) = 2024-03-10 07:00:00 UTC = 1_710_054_000.
        // 2024-11-03 02:00 EDT (-0400) = 2024-11-03 06:00:00 UTC = 1_730_613_600.
        let z_us_tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        assert_eq!(z_us_tz.resolve(1_710_053_999), (-5 * 3600, "EST"));
        assert_eq!(z_us_tz.resolve(1_710_054_000), (-4 * 3600, "EDT"));
        assert_eq!(z_us_tz.resolve(1_730_613_599), (-4 * 3600, "EDT"));
        assert_eq!(z_us_tz.resolve(1_730_613_600), (-5 * 3600, "EST"));

        // M3.5.0: 2024 年 3 月有 5 个周日 (3 月 31 日); 2023 年 3 月只有 4 个周日 (3 月 26 日).
        let z_eu_tz = parse_posix_tz("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        // 2024-03-31 01:00 UTC (02:00 CET) = 1_711_846_800; 2023-03-26 01:00 UTC = 1_679_792_400.
        assert_eq!(z_eu_tz.resolve(1_711_846_799), (3600, "CET"));
        assert_eq!(z_eu_tz.resolve(1_711_846_800), (7200, "CEST"));
        assert_eq!(z_eu_tz.resolve(1_679_792_399), (3600, "CET"));
        assert_eq!(z_eu_tz.resolve(1_679_792_400), (7200, "CEST"));

        // J60 (闰年/平年均为 3 月 1 日) vs 零基 59 (闰年为 2 月 29 日, 平年为 3 月 1 日).
        let z_j_tz = parse_posix_tz("STD0DST,J60/0,J300/0").unwrap();
        // 2024 (闰年) 2024-02-29 23:59:59 UTC = 1_709_251_199; 2024-03-01 00:00:00 UTC = 1_709_251_200.
        assert_eq!(z_j_tz.resolve(1_709_251_199), (0, "STD"));
        assert_eq!(z_j_tz.resolve(1_709_251_200), (3600, "DST"));
        let z_z_tz = parse_posix_tz("STD0DST,59/0,300/0").unwrap();
        // 2024 (闰年) 2024-02-29 00:00:00 UTC = 1_709_164_800.
        assert_eq!(z_z_tz.resolve(1_709_164_799), (0, "STD"));
        assert_eq!(z_z_tz.resolve(1_709_164_800), (3600, "DST"));

        // 负时刻与 >=24h 切换时刻 (如格陵兰 M3.5.0/-1、圣地亚哥 M9.1.6/24).
        let z_gl_tz = parse_posix_tz("<-03>3<-02>,M3.5.0/-1,M10.5.0/0").unwrap();
        // 2024-03-31 00:00 - 1h = 2024-03-30 23:00 (-0300) = 2024-03-31 02:00:00 UTC = 1_711_850_400.
        assert_eq!(z_gl_tz.resolve(1_711_850_399), (-3 * 3600, "-03"));
        assert_eq!(z_gl_tz.resolve(1_711_850_400), (-2 * 3600, "-02"));
        let z_cl_tz = parse_posix_tz("<-04>4<-03>,M9.1.6/24,M4.1.6/24").unwrap();
        // 2024-09-07 24:00 (-0400) = 2024-09-08 04:00:00 UTC = 1_725_768_000.
        assert_eq!(z_cl_tz.resolve(1_725_767_999), (-4 * 3600, "-04"));
        assert_eq!(z_cl_tz.resolve(1_725_768_000), (-3 * 3600, "-03"));

        // 9) 极端/畸形输入安全边界: 超大 u64 时间戳不溢出 (负偏移扣减 5h, 正偏移钳位到 9999-12-31 23:59),
        // 越界 epoch 与非数字日期格式严格拒绝, 空/%Z 不重复输出偏移.
        let z_huge_us = parse_file_times(z_us_out.as_bytes(), &[u64::MAX]).expect("超大 u64 负偏移应安全钳位不溢出");
        assert_eq!(z_huge_us.formatted.get(&u64::MAX).map(String::as_str), Some("9999-12-31 18:59 EST -0500"));
        let z_huge_cn = parse_file_times(z_owrt_out.as_bytes(), &[u64::MAX]).expect("超大 u64 正偏移应安全钳位不溢出");
        assert_eq!(z_huge_cn.formatted.get(&u64::MAX).map(String::as_str), Some("9999-12-31 23:59 CST +0800"));

        let z_bad_epoch_min = format!("HIPSSH_ZONE \nHIPSSH_NOW_LOCAL {} 2024-01-01 08:00:00 CST\n", i64::MIN);
        assert!(parse_file_times(z_bad_epoch_min.as_bytes(), &[]).is_err());
        let z_bad_epoch_max = format!("HIPSSH_ZONE \nHIPSSH_POSIX_TZ EST5EDT,M3.2.0,M11.1.0\nHIPSSH_NOW_LOCAL {} 2024-01-01 08:00:00 EST -0500\n", i64::MAX);
        assert!(parse_file_times(z_bad_epoch_max.as_bytes(), &[]).is_err());
        let z_bad_sign_date = "HIPSSH_ZONE \nHIPSSH_NOW_LOCAL 1704067200 2024-+1-+1 +0:+0:+0 UTC +0000\n";
        assert!(parse_file_times(z_bad_sign_date.as_bytes(), &[]).is_err());

        let z_empty_abbr = concat!(
            "HIPSSH_ZONE \n",
            "HIPSSH_POSIX_TZ \n",
            "HIPSSH_NOW_LOCAL 1704067200 2024-01-01 08:00:00 %Z +0800\n",
        );
        let z_no_dup = parse_file_times(z_empty_abbr.as_bytes(), &[1_704_067_200]).expect("空缩写不应重复拼接偏移");
        assert_eq!(z_no_dup.timezone.as_deref(), Some("+0800"));
        assert_eq!(z_no_dup.formatted.get(&1_704_067_200).map(String::as_str), Some("2024-01-01 08:00 +0800"));
    }

    #[test]
    fn file_owners_script_keeps_getent_and_adds_etc_fallback() {
        let z_script = build_file_owners_script(&[('U', 0), ('G', 0), ('U', 65534)]);
        assert!(z_script.contains("command -v getent"));
        assert!(z_script.contains("getent passwd"));
        assert!(z_script.contains("getent group"));
        assert!(z_script.contains("/etc/passwd"));
        assert!(z_script.contains("/etc/group"));
        assert!(z_script.contains("id -un"));
        assert!(z_script.contains(" U:0 G:0 U:65534"));
    }

    #[test]
    fn monitor_script_auxv_and_smaps_fallback_and_elf_auxv_decoding() {
        let z_loop_pos = MONITOR_SCRIPT
            .find("while IFS= read -r m; do")
            .expect("监控脚本应包含采样主循环");
        let z_ps_pos = MONITOR_SCRIPT.find("getconf PAGESIZE").expect("应保留 getconf PAGESIZE");
        let z_ct_pos = MONITOR_SCRIPT.find("getconf CLK_TCK").expect("应保留 getconf CLK_TCK");
        let z_auxv_pos = MONITOR_SCRIPT.find("/proc/self/auxv").expect("应包含 /proc/self/auxv 兜底");
        let z_smaps_pos = MONITOR_SCRIPT.find("/proc/self/smaps").expect("应保留 /proc/self/smaps 二级兜底");
        let z_uname_pos = MONITOR_SCRIPT.find("uname -m").expect("应保留 uname -m 二级兜底");
        assert!(z_ps_pos < z_auxv_pos && z_ct_pos < z_auxv_pos && z_auxv_pos < z_loop_pos, "auxv 兜底必须位于 getconf 之后且外提至循环前");
        assert!(z_auxv_pos < z_smaps_pos && z_smaps_pos < z_loop_pos, "smaps 二级兜底应位于 auxv 之后");
        assert!(z_auxv_pos < z_uname_pos && z_uname_pos < z_loop_pos, "uname 二级兜底应位于 auxv 之后");
        assert!(MONITOR_SCRIPT.contains("HIPSSH_NET_LOWER"), "监控脚本应采集内核 lower_* 网卡层级关系");

        // 1) 64 位小端 ARM64 (ImmortalWrt N30 Pro 实测向量): AT_PAGESZ=4096, AT_CLKTCK=100.
        let z_n30_auxv = concat!(
            "0600000000000000", "0010000000000000", // AT_PAGESZ = 4096
            "1100000000000000", "6400000000000000", // AT_CLKTCK = 100
            "0000000000000000", "0000000000000000", // AT_NULL
        );
        assert_eq!(parse_elf_auxv("7f454c460201", z_n30_auxv), Some((Some(4096), Some(100))));

        // 2) 64 位小端 64K 页内核 (如 ARM64 64K 页): 精确解出 65536, 绝不硬编码 4096.
        let z_64k_auxv = concat!(
            "0600000000000000", "0000010000000000", // AT_PAGESZ = 65536
            "1100000000000000", "6400000000000000", // AT_CLKTCK = 100
            "0000000000000000", "0000000000000000", // AT_NULL
        );
        assert_eq!(parse_elf_auxv("7f454c460201", z_64k_auxv), Some((Some(65536), Some(100))));

        // 3) 32 位小端 ARMv7 与 32 位大端 MIPS (老款 OpenWrt 路由常见架构).
        let z_arm32_auxv = "060000000010000011000000640000000000000000000000";
        assert_eq!(parse_elf_auxv("7f454c460101", z_arm32_auxv), Some((Some(4096), Some(100))));
        let z_mips32_be_auxv = "000000060000100000000011000000640000000000000000";
        assert_eq!(parse_elf_auxv("7f454c460102", z_mips32_be_auxv), Some((Some(4096), Some(100))));

        // 4) 非法 ELF 头、奇数 hex、非法页大小安全拒绝.
        assert_eq!(parse_elf_auxv("000000000201", z_n30_auxv), None);
        assert_eq!(parse_elf_auxv("7f454c460301", z_n30_auxv), None);
        assert_eq!(parse_elf_auxv("7f454c460203", z_n30_auxv), None);
        assert_eq!(parse_elf_auxv("7f454c460201", "060"), None);
        let z_bad_ps = "0600000000000000c80000000000000000000000000000000000000000000000"; // 200 非 2 的幂且 <4096
        assert_eq!(parse_elf_auxv("7f454c460201", z_bad_ps), Some((None, None)));

        // 5) 启动段解码 + 采样帧默认参数回退 (模拟无 getconf 与无 smaps 的 N30 Pro 完整流).
        let z_startup = format!(
            "HIPSSH_ELF\t7f454c460201\nHIPSSH_AUXV\t{z_n30_auxv}\nHIPSSH_PAGE_SIZE\t\nHIPSSH_CLK_TCK\t\n"
        );
        let (z_ps, z_ct) = parse_monitor_startup_params(&z_startup);
        assert_eq!((z_ps, z_ct), (4096, 100));
        let z_frame = concat!(
            "HIPSSH_PROC_BEGIN\n",
            "C\t1\t10\t20\t1\t512\tprocd\n",
            "HIPSSH_PROC_END\t0\n",
            "HIPSSH_PAGE_SIZE\t\n",
            "HIPSSH_CLK_TCK\t\n",
            "HIPSSH_UPTIME\t100.00\n",
            "cpu  100 0 50 850 0 0 0 0 0 0\n",
            "cpu0 100 0 50 850 0 0 0 0 0 0\n",
            "MemTotal:        500000 kB\n",
            "MemAvailable:    250000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n",
            "HIPSSH_NET_END\n",
        );
        let z_parsed = parse_proc_sample_with_defaults(z_frame, z_ps, z_ct).unwrap();
        assert!(z_parsed.has_processes);
        assert_eq!(z_parsed.processes.len(), 1);
        assert_eq!(z_parsed.processes[0].name, "procd");
        assert_eq!(z_parsed.processes[0].rss_bytes, 512 * 4096);
    }

    #[test]
    fn interface_topology_dedup_via_sysfs_lower_and_virtual_filters() {
        for l_virt in [
            "eth0.1", "eth0.2", "wan.100", "pppoe-wan", "ppp0", "ifb4eth0", "ifb0",
            "sit0", "gre0", "ip6tnl0", "dummy0",
            "zt1234", "mihomo", "Meta", "sing-tun", "br-lan",
        ] {
            assert!(is_virtual_interface(l_virt), "应识别为虚拟叠加网卡: {l_virt}");
        }
        for l_phys in [
            "eth0", "eth1", "ens3", "ens33", "enp1s0", "eno1", "em1",
            "wlan0", "phy0-ap0", "ra0", "rax0", "lan1", "lan4", "wan", "venet0", "bond0",
        ] {
            assert!(!is_virtual_interface(l_phys), "不应按名称黑名单误杀常规网卡: {l_phys}");
        }

        // 真实旁路由 N30 Pro 拓扑: lan1..lan4 依附 eth0, br-wan 依附 eth1+lan4, br-lan 依附 lan1..lan3+rax0;
        // 外加独立物理 Wi-Fi 口 rax0 与仅依赖缺失下层的独立口 eth2 (不得误判为依附口).
        let z_frame1 = concat!(
            "cpu  100 0 50 850 0 0 0 0 0 0\n",
            "MemTotal:        500000 kB\n",
            "MemAvailable:    250000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "  lan4: 1000 10 0 0 0 0 0 0 2000 10 0 0 0 0 0 0\n",
            "  eth0: 1000 10 0 0 0 0 0 0 2000 10 0 0 0 0 0 0\n",
            "  eth1: 500 5 0 0 0 0 0 0 600 5 0 0 0 0 0 0\n",
            "  rax0: 200 2 0 0 0 0 0 0 300 2 0 0 0 0 0 0\n",
            "  br-wan: 1500 15 0 0 0 0 0 0 2600 15 0 0 0 0 0 0\n",
            "  br-lan: 200 2 0 0 0 0 0 0 300 2 0 0 0 0 0 0\n",
            "  bond0: 1500 15 0 0 0 0 0 0 2600 15 0 0 0 0 0 0\n",
            "  eth2: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n",
            "HIPSSH_NET_LOWER\tlan4/lower_eth0\n",
            "HIPSSH_NET_LOWER\tbr-wan/lower_eth1\n",
            "HIPSSH_NET_LOWER\tbr-wan/lower_lan4\n",
            "HIPSSH_NET_LOWER\tbr-lan/lower_rax0\n",
            "HIPSSH_NET_LOWER\tbond0/lower_eth0\n",
            "HIPSSH_NET_LOWER\tbond0/lower_eth1\n",
            "HIPSSH_NET_LOWER\teth2/lower_missing0\n",
            "HIPSSH_NET_END\n",
        );
        let z_frame2 = concat!(
            "cpu  120 0 60 920 0 0 0 0 0 0\n",
            "MemTotal:        500000 kB\n",
            "MemAvailable:    250000 kB\n",
            "HIPSSH_NET_BEGIN\n",
            "  lan4: 5000 50 0 0 0 0 0 0 8000 50 0 0 0 0 0 0\n",
            "  eth0: 5000 50 0 0 0 0 0 0 8000 50 0 0 0 0 0 0\n",
            "  eth1: 1500 15 0 0 0 0 0 0 1600 15 0 0 0 0 0 0\n",
            "  rax0: 700 7 0 0 0 0 0 0 900 7 0 0 0 0 0 0\n",
            "  br-wan: 6500 65 0 0 0 0 0 0 9600 65 0 0 0 0 0 0\n",
            "  br-lan: 700 7 0 0 0 0 0 0 900 7 0 0 0 0 0 0\n",
            "  bond0: 6500 65 0 0 0 0 0 0 9600 65 0 0 0 0 0 0\n",
            "  eth2: 300 3 0 0 0 0 0 0 400 3 0 0 0 0 0 0\n",
            "HIPSSH_NET_LOWER\tlan4/lower_eth0\n",
            "HIPSSH_NET_LOWER\tbr-wan/lower_eth1\n",
            "HIPSSH_NET_LOWER\tbr-wan/lower_lan4\n",
            "HIPSSH_NET_LOWER\tbr-lan/lower_rax0\n",
            "HIPSSH_NET_LOWER\tbond0/lower_eth0\n",
            "HIPSSH_NET_LOWER\tbond0/lower_eth1\n",
            "HIPSSH_NET_LOWER\teth2/lower_missing0\n",
            "HIPSSH_NET_END\n",
        );
        let z_s1 = parse_proc_sample(z_frame1).unwrap();
        let z_s2 = parse_proc_sample(z_frame2).unwrap();
        // 主网卡 eth0/eth1/rax0/eth2 排在依附口 lan4/bond0 与虚拟口 br-* 之前.
        let z_names: Vec<&str> = z_s2.interfaces.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(&z_names[..4], &["eth0", "eth1", "rax0", "eth2"]);
        assert!(z_s2.interfaces.iter().find(|c| c.name == "lan4").unwrap().layered);
        assert!(z_s2.interfaces.iter().find(|c| c.name == "bond0").unwrap().layered);
        assert!(!z_s2.interfaces.iter().find(|c| c.name == "eth2").unwrap().layered);

        let z_old_map: HashMap<&str, &InterfaceSample> = z_s1
            .interfaces
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        let (z_ifaces, z_rx, z_tx) = build_interface_metrics(&z_s2.interfaces, &z_old_map, 1.0);
        assert_eq!(z_ifaces.len(), 8, "所有接口均须保留在下拉列表供用户单选");
        // 只汇总 eth0 (4000/6000) + eth1 (1000/1000) + rax0 (500/600) + eth2 (200/300) = (5700, 7900), 不重复叠加 lan4/br-wan/br-lan/bond0.
        assert_eq!((z_rx, z_tx), (5700, 7900));
        // 单独查看 lan4 时仍显示其完整真实速率 (4000, 6000).
        let z_lan4 = z_ifaces.iter().find(|c| c.name == "lan4").unwrap();
        assert_eq!((z_lan4.rx_bytes_per_sec, z_lan4.tx_bytes_per_sec), (4000, 6000));
    }

    #[test]
    fn sftp_subsystem_unavailable_is_not_retryable_and_distinct_from_closed() {
        let z_unavail = anyhow::Error::new(SftpError::SubsystemUnavailable(
            "服务器未安装 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)".into(),
        ))
        .context("初始化 SFTP 通道失败");
        assert!(is_sftp_subsystem_unavailable(&z_unavail));
        assert!(!is_transfer_retryable(&z_unavail), "无 SFTP 服务属于永久不可重试错误");
        assert!(!is_browse_retryable(&z_unavail), "无 SFTP 服务不得触发外层目录浏览重试");

        let z_closed = anyhow::Error::new(SftpError::Closed).context("初始化 SFTP 通道失败");
        assert!(!is_sftp_subsystem_unavailable(&z_closed));
        assert!(is_transfer_retryable(&z_closed), "普通 SFTP 通道中断必须保持可重试");
        assert!(is_browse_retryable(&z_closed), "普通 SFTP 通道中断必须保持目录浏览可重试");
    }
}
