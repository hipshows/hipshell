use crate::{
    config::ConfigStore,
    model::{Actor, AdminPassword, AuthMethod, Connection},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use russh::{
    ChannelMsg, Disconnect, client,
    keys::{self, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use russh_sftp::client::RawSftpSession;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    io::SeekFrom,
    path::{Path, PathBuf},
    // 锁中毒只在持锁线程 panic 后出现, 数据仍可用, 统一直接取回而不逐处转换为错误.
    sync::{Arc, Mutex, PoisonError, Weak, atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering}},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::{Notify, Semaphore, mpsc, oneshot},
};
use zeroize::Zeroizing;

const MAX_SESSIONS: usize = 8;
const MAX_TASKS: usize = 2500;
// 一个文件夹传输任务最多包含的条目数 (文件与子目录合计), 扫描时超出即报错, 不做部分传输.
const MAX_DIRECTORY_ITEMS: usize = 200_000;
// 文件夹任务详情中保留的跳过或失败条目数.
const MAX_DIRECTORY_NOTES: usize = 200;
const MAX_TABS: usize = 32;
const MAX_INPUT: usize = 16 * 1024;
// 独立命令输出的默认保留量 (MCP 默认按此返回, 避免一次塞满上下文); 界面可要求更多, 上限 MAX_COMMAND_OUTPUT.
const MAX_OUTPUT: usize = 65_536;
const MAX_COMMAND_OUTPUT: usize = 1024 * 1024;
// 同一会话所有上传的在途写请求总数 (每个 ~32 KiB, 确认后即释放): 专用连接 192 个 (~6 MiB);
// 退回主连接时另用 48 个 (~1.5 MiB) 的总额度, 多个上传合计也不拖慢终端回显.
const UPLOAD_SESSION_INFLIGHT: usize = 192;
const UPLOAD_MAIN_INFLIGHT: usize = 48;
// 单文件上传上限控制在 OpenSSH 默认 2 MiB 通道窗口以内 (48 * ~32 KiB ≈ 1.5 MiB), 避免顶满窗口触发 russh 全局停发.
const UPLOAD_WINDOW: usize = 48;
const UPLOAD_MAIN_WINDOW: usize = 16;
// 留足 SFTP 写头与长句柄余量, 常见的 32 KiB SSH 通道包无需拆分.
const UPLOAD_CHUNK: usize = 32 * 1024 - 256;
// 下载使用与上传相同的 RawSftpSession 精确滑窗: 默认 32 KiB 匹配老服务器, 支持 limits@openssh.com 时最高协商到 64 KiB (2 个 32 KiB SSH 包), 避免大块队头阻塞与突发.
const DOWNLOAD_CHUNK: usize = 32 * 1024 - 128;
const DOWNLOAD_MAX_NEGOTIATED_CHUNK: usize = 64 * 1024 - 128;
// 独立连接与主连接下载在途字节预算: 独立连接 4 MiB (严格低于 16 MiB SSH 接收窗的 8 MiB 半窗水位), 主连接 1 MiB (低于 2 MiB 主通道窗口).
const DOWNLOAD_DEDICATED_INFLIGHT_BYTES: usize = 4 * 1024 * 1024;
const DOWNLOAD_MAIN_INFLIGHT_BYTES: usize = 1024 * 1024;
// 下载/上传滑窗排队系数默认回退值 (秒): 实际运行按本连接控制 RPC 的 1-RTT 采样经 adaptive_queue_seconds 动态推导.
const DOWNLOAD_QUEUE_SECONDS_DEFAULT: f64 = 1.2;
const UPLOAD_QUEUE_SECONDS_DEFAULT: f64 = 1.5;
// 下载/上传速率采样周期: 收窄采样窗口配合非对称 EWMA 加快掉速压窗响应.
const DOWNLOAD_RATE_SAMPLE: Duration = Duration::from_millis(500);
const UPLOAD_RATE_SAMPLE: Duration = Duration::from_millis(1000);
// 受控独立传输连接池参数 (O4): 纯后台自适应, 平时仅维护 1 条专连, 多并发/大文件分段按需错峰扩至最多 3 条.
const TRANSFER_POOL_MAX_CONNS: usize = 3;
const TRANSFER_POOL_IDLE_RETIRE: Duration = Duration::from_secs(120);
const TRANSFER_POOL_EXPAND_GAP: Duration = Duration::from_millis(200);
// 池内已有忙连时单飞扩容与错峰等待上限 (秒): 兼顾并发扩满 3 条专连与防辅连黑洞拖死.
const TRANSFER_POOL_BUSY_WAIT_MAX: Duration = Duration::from_secs(3);
// 大文件动态分片多连接下载参数 (O6): 仅用于 >= 12 MiB 已知长度的下载, 严禁用于上传.
// 三段渐进分片: 距文件末尾 >12 MiB 用 2 MiB, 3..=12 MiB 用 1 MiB, <=3 MiB 用 512 KiB (对齐写盘批大小).
const SEGMENTED_DOWNLOAD_MIN_BYTES: u64 = 12 * 1024 * 1024;
const SEGMENT_DOWNLOAD_CHUNK_SIZE: u64 = 2 * 1024 * 1024;
const SEGMENT_MID_CHUNK_SIZE: u64 = 1024 * 1024;
const SEGMENT_TAIL_CHUNK_SIZE: u64 = SEGMENT_WRITE_BATCH_BYTES as u64;
const SEGMENT_MID_TAIL_BYTES: u64 = 12 * 1024 * 1024;
const SEGMENT_FINE_TAIL_BYTES: u64 = 3 * 1024 * 1024;
// 多路分段下载单路在途字节预算 (2.5 MiB/路, 3 路合计 7.5 MiB), 平衡吞吐与内存/代理缓冲占用.
const SEGMENT_WORKER_INFLIGHT_BYTES: usize = 5 * 512 * 1024;
// 单路本地写盘聚合批大小与有界通道容量: 凑满 512 KiB 或分片结束发一次写请求, 收束至 16 (~9 MiB/任务) 兼顾刷盘抖动与内存峰值.
const SEGMENT_WRITE_BATCH_BYTES: usize = 512 * 1024;
const SEGMENT_WRITE_CHANNEL_CAP: usize = 16;
const SEGMENT_MAX_RETRIES: u32 = 3;
// 单条独立连接默认并发 SFTP 通道配额上限 (留出余量低于 OpenSSH 默认 MaxSessions=10), 遇 ChannelOpenFailure 时实时下调.
const LINK_CHANNEL_INITIAL_LIMIT: usize = 8;
// 直连双栈 Happy Eyeballs (RFC 8305) 竞速交错延迟 (毫秒).
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
// 文件夹内小文件受控并发阈值与并发度: 复用同条独立连接多通道并行, 消除高 RTT 代理下逐个文件串行往返放大.
const DIR_SMALL_FILE_LIMIT: u64 = 1024 * 1024;
const DIR_SMALL_FILE_CONCURRENCY: usize = 3;
// 上传下载自适应爬升的起始并发块数: 既能 1-2 个 RTT 拉满高速线路, 又能避免极慢线路起步即堆积大量在途请求.
const TRANSFER_INITIAL_WINDOW: usize = 8;
const TRANSFER_SPEED_SAMPLE: Duration = Duration::from_millis(250);
// 后端统一测速滑窗收窄至 1.5 秒 (由后端单层平滑主导, 避免与前端叠加导致 5-7 秒滞后).
const TRANSFER_SPEED_WINDOW: Duration = Duration::from_millis(1500);
const TRANSFER_STALL: Duration = Duration::from_secs(60);
const SSH_IO_TIMEOUT: Duration = Duration::from_secs(180);
// 传输遇到网络错误时连续自动重连续传的次数上限 (有新进度即重新计数).
const TRANSFER_RETRIES: u32 = 10;
// 传输用完的 SFTP 会话最多留这么久、这么多个 (与最大同时传输数一致); 过期的不再复用, 服务器也可能已回收.
const TRANSFER_IDLE: Duration = Duration::from_secs(60);
const TRANSFER_IDLE_MAX: usize = 16;
// 独立传输连接连续未收到数据的探活阈值 (毫秒): 直连 30 秒, 代理链路收紧至 12 秒以尽早识破代理静默掐线.
const TRANSFER_IDLE_PROBE_MS: u64 = 30_000;
const TRANSFER_PROXY_IDLE_PROBE_MS: u64 = 12_000;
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
// 纯 SSH 协议握手 (KEX + banner) 的网络超时上限, 不包含等待用户确认主机指纹的 120 秒.
const SSH_HANDSHAKE_NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_HANDSHAKE_TOTAL_CAP: Duration = Duration::from_secs(180);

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
    pub wrapped: Vec<u16>,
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
    command_slots: Arc<Semaphore>,
    // 终端有新输出时唤醒界面刷新; 只保留一个许可, 连续输出自然合并.
    pub(crate) terminal_changed: tokio::sync::Notify,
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
                let mut l_counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
                if l_counts.1 < l_counts.0 {
                    l_counts.1 += 1;
                    return TransferSlot(self);
                }
            }
            self.changed.notified().await;
        }
    }

    fn resize(&self, c_limit: usize) {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner).0 = c_limit;
        self.changed.notify_one();
    }
}

impl Drop for TransferSlot<'_> {
    fn drop(&mut self) {
        self.0.counts.lock().unwrap_or_else(PoisonError::into_inner).1 -= 1;
        self.0.changed.notify_one();
    }
}

#[derive(Default)]
struct State {
    sessions: HashMap<String, Arc<LiveSession>>,
    tabs: Vec<ConnectionTab>,
    // 正在执行手动重连的标签集合: 在全局状态锁内占坑, 防止双击或用户与 MCP 并发重入重连.
    reconnecting_tabs: HashSet<String>,
    tasks: HashMap<String, Arc<Mutex<Task>>>,
    active_session_id: Option<String>,
    // 监控侧栏是否展开: 与 active_session_id/sessions 共用同一把 state 锁, 避免启停竞态泄漏后台监控任务.
    monitor_enabled: bool,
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

struct LiveSession {
    id: String,
    // 会话代次 (建立时的毫秒时间戳): 同一标签重连沿用 ID, 界面据此识别旧文件列表需要作废.
    link: u64,
    // 目录读取和修改按连接串行, 一台慢服务器不影响其他连接.
    file_slot: Arc<tokio::sync::Mutex<()>>,
    // 目录浏览与文件操作复用的 SFTP 会话 (受 file_slot 串行保护), 省去每次开通道、启动和初始化的往返; 失效时重建.
    // 第二项为所在独立连接的对象地址 (主连接为 0), 该连接退役时摘除缓存 (见 retire_transfer); 第三项为通道是否仍存活.
    browse_sftp: Mutex<Option<(Arc<RawSftpSession>, usize, Arc<AtomicBool>)>>,
    file_details: Mutex<Option<FileDetailsTask>>,
    // 本终端历史按预算分配的字节数 (行数 x 列数 x 每格约 32 字节), 各终端合计用于新终端的额度计算.
    history_bytes: std::sync::atomic::AtomicUsize,
    // 传输专用 SSH 连接状态 (按需建立, 会话内复用; 仅微秒级持有同步锁, 探活与建连均在锁外执行, 并为后续多连接池预留边界).
    transfer: Mutex<TransferPoolState>,
    // 通过 limits@openssh.com 协商出的安全下载块大小缓存, 会话内仅首次下载时按需探测一次.
    sftp_download_chunk: Mutex<Option<usize>>,
    // 主连接认证成功后可重用的凭据, 只驻留内存.
    transfer_auth: Mutex<Option<TransferAuth>>,
    // 独立连接上成功传完的 SFTP 会话 (上传与下载统一复用 RawSftpSession), 下一个文件直接复用, 省去开通道、启动和初始化的往返.
    idle_sftp: Mutex<Vec<IdleSftp<(Arc<russh_sftp::client::RawSftpSession>, russh_sftp::protocol::Version)>>>,
    // 建立主连接时所用代理配置的快照 (含解密后的密码); 传输连接沿用, 代理修改或删除在新会话生效.
    proxy: Mutex<Option<Arc<ProxyRoute>>>,
    // 主连接已确认的主机指纹, 传输连接必须一致, 不再重复询问.
    host_fingerprint: Mutex<Option<String>>,
    main_link: Arc<SshLinkState>,
    // 同一会话的多个上传共用在途写请求名额 (每个约 32 KiB).
    upload_inflight: Arc<Semaphore>,
    upload_main_inflight: Arc<Semaphore>,
    connection: Connection,
    actor: Actor,
    status: Mutex<String>,
    handle: Mutex<Option<Arc<client::Handle<SshHandler>>>>,
    // 主连接套接字的副本, 断开时用于强制终止 (见 ssh_connect).
    socket: Mutex<Option<SshSocket>>,
    // 主连接最近一次 SSH 探活往返延迟 (毫秒), -1 表示尚未测量或已失效.
    latency_ms: AtomicI64,
    // 会话已强制关闭 (用户断开、认证失败、主机指纹变化、MCP 撤权) 的共享原子标记:
    // 正在建立的独立连接据此不再发布, 已进入 retire_transfer 的旧专连即使旧 LiveSession 已释放也会立刻强关;
    // 重连成功替换会话、5 次耗尽或熔断退役时不置此位, 让健康在途大文件平稳完成.
    transfer_force_closed: Arc<AtomicBool>,
    // 本会话当前并发运行中的文件传输任务数: >=2 时按需触发 O4 连接池懒扩容至 2-3 条专连.
    active_transfers: std::sync::atomic::AtomicUsize,
    // 本会话当前并发运行中的 >=32 MiB 大文件下载数: 用于自适应收敛单任务分段并发上限 (不误伤并发上传).
    active_large_downloads: std::sync::atomic::AtomicUsize,
    // 会话级连接池通道释放/归还通知: 供通道满额排队任务毫秒级唤醒并切换至先空闲的专连.
    pool_channel_changed: Arc<Notify>,
    terminal_tx: Mutex<Option<mpsc::Sender<TerminalInput>>>,
    // 终端通道代次: 每次打开终端换新值 (在 terminal_tx 锁内更新), 界面带上它写入, 旧终端的待发输入不会进入新终端.
    terminal_gen: AtomicU64,
    // 只保留最新尺寸: 发送端忙于大段输入时连续调整窗口, 中间尺寸可以丢弃, 最后一次不能丢.
    resize_tx: Mutex<Option<tokio::sync::watch::Sender<(u16, u16)>>>,
    terminal: Mutex<Terminal>,
    // 终端元数据轻量原子快照 (批解析/resize/reset/reconnect/recover 及同步输出/剪贴板变化时更新): 供 UI 无锁空闲早退.
    terminal_meta_seq: AtomicU64,
    terminal_sync_active: AtomicBool,
    terminal_clipboard_pending: AtomicBool,
    // 终端通道已打开或正在打开; 终端退出后 SSH 连接保留, 文件传输和独立命令照常使用.
    shell: AtomicBool,
    // 终端 PTY 与 Shell 已由服务端确认就绪: 仅在确认后才允许启动监控脚本, 避免登录握手或仅 SFTP 账号抢开监控通道.
    shell_ready: AtomicBool,
    shell_stop: Mutex<Option<oneshot::Sender<()>>>,
    // 监控任务控制: (代次, 停止信号). 代次递增保证快速收起再展开时旧任务收尾不会清除新任务句柄.
    monitor_ctrl: Mutex<(u64, Option<oneshot::Sender<()>>)>,
    // 远端已明确返回无 /proc (退出码 42), 再次展开侧栏时不重复拉起脚本.
    monitor_unsupported: AtomicBool,
    trust: Mutex<Option<TrustPrompt>>,
    // 正在等待用户确认主机指纹弹窗: 握手网络超时计时在此期间暂停, 不因人工思考触发误超时.
    trust_waiting: AtomicBool,
    // 待回答的认证请求: (随机请求标识, 提示, 回答通道). 三者放在一起: 状态快照拿到的提示与标识一定属于同一轮,
    // 界面带回标识在同一把锁内核对并取走, 迟到或重复的回答不会交给下一轮.
    auth_answers: Mutex<Option<(String, Vec<AuthPrompt>, oneshot::Sender<Vec<String>>)>>,
    connect_cancel: Mutex<Option<oneshot::Sender<()>>>,
    // 会话主动关闭广播: 唤醒正在建连或探活的传输连接任务立即中止, 避免关闭后残留后台建连.
    closed_notify: Arc<Notify>,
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
    monitor: Mutex<Option<Monitor>>,
    identity_cache: Mutex<HashMap<(char, u32), (Option<String>, Instant)>>,
    file_time_cache: tokio::sync::Mutex<Option<ServerFileTimes>>,
}

impl LiveSession {
    // 同步终端元数据原子量 (调用方持有 terminal 锁), 供桌面 25ms 轮询无锁早退且不漏刷 DEC 2026 与 OSC 52.
    fn sync_terminal_meta(&self, c_term: &Terminal, c_bump: bool) {
        self.terminal_sync_active.store(c_term.sync_since.is_some(), Ordering::Release);
        self.terminal_clipboard_pending.store(c_term.clipboard.is_some(), Ordering::Release);
        if c_bump {
            self.terminal_meta_seq.fetch_add(1, Ordering::Release);
        }
    }

    fn ssh_handle(&self) -> Result<Arc<client::Handle<SshHandler>>> {
        self.handle.lock().unwrap_or_else(PoisonError::into_inner).clone().context("SSH 尚未连接")
    }

    // 检查当前是否适合后台静默预热专连: 尚未建立专连、未关闭/退役、不在建连中且未处于失败冷却期.
    fn can_prewarm_transfer(&self) -> bool {
        let z_pool = self.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        !z_pool.retired
            && !self.transfer_force_closed.load(Ordering::Acquire)
            && z_pool.slots.is_empty()
            && z_pool.expanding.is_none()
            && z_pool.cooldown.as_ref().is_none_or(|c| Instant::now() >= c.0)
    }

    // 查询当前连接池允许的目录小文件并发上限: 汇总各健康专连配额并受 DIR_SMALL_FILE_CONCURRENCY 封顶.
    fn transfer_small_file_concurrency(&self) -> usize {
        let z_pool = self.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        if z_pool.slots.is_empty() {
            return DIR_SMALL_FILE_CONCURRENCY;
        }
        let z_sum: usize = z_pool
            .slots
            .iter()
            .filter(|c| !c.payload.link.handle.is_closed())
            .map(|c| c.payload.link.state.channel_quota.small_file_concurrency())
            .sum();
        if z_sum == 0 {
            DIR_SMALL_FILE_CONCURRENCY
        } else {
            z_sum.min(DIR_SMALL_FILE_CONCURRENCY)
        }
    }

    // 校验某条独立连接是否仍在当前连接池内且健康未标可疑 (锁序: 仅持 transfer).
    fn is_pool_link_healthy(&self, c_key: usize) -> bool {
        let z_pool = self.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        z_pool.is_healthy(c_key, |c| c.link.handle.is_closed())
    }

    // 读取连接池诊断快照: (当前活跃专连条数, 当前允许上限, 扩容降级原因).
    fn pool_diag_snapshot(&self) -> (usize, usize, Option<String>) {
        let z_pool = self.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let z_live = z_pool.slots.iter().filter(|c| !c.payload.link.handle.is_closed()).count();
        (z_live, z_pool.max_allowed_conns, z_pool.degrade_reason.clone())
    }

    // 读取考虑瞬态降级退避到期后的当前有效专连上限 (供分段下载启动决策判断是否尝试试探恢复).
    fn pool_effective_max_conns(&self) -> usize {
        self.transfer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .effective_max_conns(Instant::now())
    }

    // 按当前并发任务数与小文件批需求推导期望专连条数 (单小任务恒为 1, 零额外连接开销).
    fn desired_pool_conns(&self, c_parallel_batch: bool) -> usize {
        if c_parallel_batch {
            DIR_SMALL_FILE_CONCURRENCY
        } else {
            self.active_transfers.load(Ordering::Acquire).clamp(1, TRANSFER_POOL_MAX_CONNS)
        }
    }

    // 判断除当前满载连接与排斥列表外, 连接池是否还有其他存活专连可切换或仍具备扩容额度.
    fn can_switch_from_link(&self, c_current_key: usize, c_exclude: &[usize], c_desired_conns: usize) -> bool {
        let z_pool = self.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let z_has_other = z_pool
            .slots
            .iter()
            .any(|c| c.key != c_current_key && !c_exclude.contains(&c.key) && !c.payload.link.handle.is_closed());
        let z_can_grow = !z_pool.retired
            && !self.transfer_force_closed.load(Ordering::Acquire)
            && z_pool.slots.len() < c_desired_conns.clamp(1, z_pool.effective_max_conns(Instant::now()));
        z_has_other || z_can_grow
    }
}

// 专连句柄与其底层 TCP 套接字的配对载荷: 在同一把 transfer 锁内原子发布/摘除,
// 杜绝旧专连退役时误杀新专连套接字或泄漏旧套接字.
struct TransferPoolEntry {
    link: SshLink,
    socket: Option<SshSocket>,
}

// 连接池通用槽位 (生产与单元测试共用同一核心调度/降级/回收逻辑).
struct TransferPoolSlot<T> {
    key: usize,
    payload: T,
    suspect: bool,
    // 除已开 SFTP 通道外的显式占用计数 (如分段下载预留), 纳入负载均衡与闲置回收判据.
    reserved: usize,
    last_used_at: Instant,
}

enum PoolExpandPlan {
    ReuseExisting,
    Wait(Arc<Notify>),
    Stagger(Duration),
    Expand(Arc<Notify>, u32),
    Fallback(String),
}

// 受控独立传输连接池状态 (O4): 平时 1 条专连, 多并发/3 路小文件/大文件分段时按需单飞错峰扩至 2-3 条,
// 遇限静默收敛 max_allowed_conns 不触发 fail2ban, 辅助连接闲置 120s 后礼貌回收.
struct TransferPoolCore<T> {
    slots: Vec<TransferPoolSlot<T>>,
    max_allowed_conns: usize,
    degrade_reason: Option<String>,
    // 网络/超时类瞬态扩容失败的指数退避恢复点 (120s -> 300s -> 600s); None 表示未降级或认证拒连持久收敛.
    degrade_until: Option<Instant>,
    degrade_attempts: u32,
    // 仅当池中无任何健康专连 (第 1 条都建不起来) 时启用指数冷却退避: (截止时间, 原因, 连续失败次数).
    cooldown: Option<(Instant, String, u32)>,
    // 单飞扩容协调通知: 保证同一时刻至多 1 条新连接在建, 且建连全程无锁.
    expanding: Option<Arc<Notify>>,
    last_expand_at: Option<Instant>,
    // 旧会话已退役 (重连替换、5 次耗尽或熔断): 禁止再发布新建立的独立传输连接, 不影响已在途的大文件完成.
    retired: bool,
}

impl<T> Default for TransferPoolCore<T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            max_allowed_conns: TRANSFER_POOL_MAX_CONNS,
            degrade_reason: None,
            degrade_until: None,
            degrade_attempts: 0,
            cooldown: None,
            expanding: None,
            last_expand_at: None,
            retired: false,
        }
    }
}

type TransferPoolState = TransferPoolCore<TransferPoolEntry>;

impl<T> TransferPoolCore<T> {
    fn is_healthy(&self, c_key: usize, c_is_closed: impl Fn(&T) -> bool) -> bool {
        self.slots
            .iter()
            .any(|c| c.key == c_key && !c.suspect && !c_is_closed(&c.payload))
    }

    // 计算单槽真实忙负载: SftpStream 后台泵持有 ChannelPermit, 空闲 SFTP 仍计入 active, 必须扣减 idle_count 后再叠加预留与浏览占用.
    fn slot_busy_load(
        c_slot: &TransferPoolSlot<T>,
        c_active: usize,
        c_idle_count: usize,
        c_browse_load: usize,
    ) -> usize {
        c_active
            .saturating_sub(c_idle_count)
            .saturating_add(c_slot.reserved)
            .saturating_add(c_browse_load)
    }

    // 负载均衡选路: 优先健康 (!suspect)、未排斥、未满额 (active >= limit && idle == 0) 且真实忙负载最低的专连;
    // 真实负载相同时优先复用带空闲 SFTP 的连接 (idle_count > 0), 保障 0-RTT 通道复用.
    fn pick_best(
        &self,
        c_exclude: &[usize],
        c_is_closed: impl Fn(&T) -> bool,
        c_metrics: impl Fn(usize, &T) -> (usize, usize, usize, usize),
    ) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, l_s)| !c_is_closed(&l_s.payload))
            .min_by_key(|(l_idx, l_s)| {
                let (l_active, l_limit, l_idle, l_browse) = c_metrics(l_s.key, &l_s.payload);
                let l_excluded = c_exclude.contains(&l_s.key);
                let l_full = l_active >= l_limit.max(1) && l_idle == 0;
                let l_busy = Self::slot_busy_load(l_s, l_active, l_idle, l_browse);
                (l_s.suspect, l_excluded, l_full, l_busy, l_idle == 0, *l_idx)
            })
            .map(|(l_idx, _)| l_idx)
    }

    // 当前有效连接数上限: 网络/超时类瞬态降级到达退避时间后允许单飞单次试探 +1 条恢复上限.
    fn effective_max_conns(&self, c_now: Instant) -> usize {
        let z_base = self.max_allowed_conns.max(1);
        if self.degrade_until.is_some_and(|l_until| c_now >= l_until) {
            z_base.saturating_add(1).min(TRANSFER_POOL_MAX_CONNS)
        } else {
            z_base
        }
    }

    // 规划单飞错峰扩容: 保证同一时刻至多 1 个建连在进行且相邻扩容至少间隔 TRANSFER_POOL_EXPAND_GAP (200ms).
    fn plan_expand(
        &mut self,
        c_desired: usize,
        c_now: Instant,
        c_has_auth: bool,
        c_has_main: bool,
        c_force_closed: bool,
    ) -> PoolExpandPlan {
        if self.retired || c_force_closed {
            return PoolExpandPlan::Fallback("旧会话专连已退役".into());
        }
        let z_target = c_desired.clamp(1, self.effective_max_conns(c_now));
        if self.slots.len() >= z_target {
            return PoolExpandPlan::ReuseExisting;
        }
        if let Some(l_wait) = self.expanding.as_ref() {
            return PoolExpandPlan::Wait(l_wait.clone());
        }
        if !c_has_auth {
            return if self.slots.is_empty() {
                PoolExpandPlan::Fallback("当前认证方式不能自动建立独立连接".into())
            } else {
                PoolExpandPlan::ReuseExisting
            };
        }
        if self.slots.is_empty()
            && let Some((l_until, l_reason, _)) = self.cooldown.as_ref()
            && c_now < *l_until
            && c_has_main
        {
            return PoolExpandPlan::Fallback(l_reason.clone());
        }
        if !self.slots.is_empty()
            && let Some(l_last) = self.last_expand_at
        {
            let l_earliest = l_last + TRANSFER_POOL_EXPAND_GAP;
            if c_now < l_earliest {
                return PoolExpandPlan::Stagger(l_earliest.saturating_duration_since(c_now));
            }
        }
        let z_prev_fails = self.cooldown.as_ref().map_or(0, |c| c.2);
        let z_notify = Arc::new(Notify::new());
        self.expanding = Some(z_notify.clone());
        self.last_expand_at = Some(c_now);
        PoolExpandPlan::Expand(z_notify, z_prev_fails)
    }

    fn publish(&mut self, c_key: usize, c_payload: T, c_now: Instant, c_reserved: usize) -> Option<TransferPoolSlot<T>> {
        self.cooldown = None;
        let z_slot = TransferPoolSlot {
            key: c_key,
            payload: c_payload,
            suspect: false,
            reserved: c_reserved,
            last_used_at: c_now,
        };
        let z_replaced = if let Some(l_idx) = self.slots.iter().position(|c| c.key == c_key) {
            Some(std::mem::replace(&mut self.slots[l_idx], z_slot))
        } else {
            self.slots.push(z_slot);
            None
        };
        // 瞬态网络降级到期试探扩容成功: 恢复完整连接池上限并清空过期降级原因与退避计数.
        if self.degrade_until.is_some_and(|l_until| c_now >= l_until)
            || (self.degrade_until.is_some() && self.slots.len() > self.max_allowed_conns)
        {
            self.max_allowed_conns = TRANSFER_POOL_MAX_CONNS;
            self.degrade_reason = None;
            self.degrade_until = None;
            self.degrade_attempts = 0;
        }
        z_replaced
    }

    // 扩容失败处置:
    // - 池中仍有 >=1 条存活专连 (c_live_conns > 0) 时, 立刻将 max_allowed_conns 收敛至存活条数静默降级复用:
    //   * 认证拒连 (c_auth_rejected = true) 保持会话内持久收敛防 fail2ban;
    //   * 网络/超时类瞬态失败记录指数退避 degrade_until (120s -> 300s -> 600s), 到期允许单飞单次试探恢复.
    // - 若当前已无任何存活专连 (首次建连失败或整网闪断), 则走 15/30/60s 冷却退避且不误伤 max_allowed_conns.
    fn record_expand_failure(
        &mut self,
        c_now: Instant,
        c_live_conns: usize,
        c_prev_fails: u32,
        c_cooldown_secs: u64,
        c_auth_rejected: bool,
        c_reason: String,
    ) -> bool {
        if c_live_conns > 0 {
            self.max_allowed_conns = c_live_conns.max(1);
            self.degrade_reason = Some(c_reason);
            if c_auth_rejected {
                self.degrade_until = None;
            } else {
                self.degrade_attempts = self.degrade_attempts.saturating_add(1);
                let l_backoff = match self.degrade_attempts {
                    1 => 120,
                    2 => 300,
                    _ => 600,
                };
                self.degrade_until = Some(c_now + Duration::from_secs(l_backoff));
            }
            true
        } else {
            self.cooldown = Some((
                c_now + Duration::from_secs(c_cooldown_secs),
                c_reason,
                c_prev_fails.saturating_add(1),
            ));
            false
        }
    }

    fn mark_suspect(&mut self, c_key: usize) -> bool {
        if let Some(l_slot) = self.slots.iter_mut().find(|c| c.key == c_key) {
            l_slot.suspect = true;
            true
        } else {
            false
        }
    }

    fn clear_suspect(&mut self, c_key: usize, c_now: Instant) -> bool {
        if let Some(l_slot) = self.slots.iter_mut().find(|c| c.key == c_key) {
            l_slot.suspect = false;
            l_slot.last_used_at = c_now;
            true
        } else {
            false
        }
    }

    fn touch(&mut self, c_key: usize, c_now: Instant) {
        if let Some(l_slot) = self.slots.iter_mut().find(|c| c.key == c_key) {
            l_slot.last_used_at = c_now;
        }
    }

    fn take_by_key(&mut self, c_key: usize) -> Option<TransferPoolSlot<T>> {
        self.slots.iter().position(|c| c.key == c_key).map(|i| self.slots.remove(i))
    }

    fn drain_closed(&mut self, c_is_closed: impl Fn(&T) -> bool) -> Vec<TransferPoolSlot<T>> {
        let mut z_dead = Vec::new();
        let mut z_idx = 0;
        while z_idx < self.slots.len() {
            if c_is_closed(&self.slots[z_idx].payload) {
                z_dead.push(self.slots.remove(z_idx));
            } else {
                z_idx += 1;
            }
        }
        z_dead
    }

    // 回收索引 > 0 且闲置超 TRANSFER_POOL_IDLE_RETIRE (120s) 的无占用辅助专连, 保留索引 0 主专连.
    fn drain_idle_aux(
        &mut self,
        c_now: Instant,
        c_idle_count: impl Fn(usize) -> usize,
        c_active_channels: impl Fn(&T) -> usize,
    ) -> Vec<TransferPoolSlot<T>> {
        let mut z_retired = Vec::new();
        let mut z_idx = 1;
        while z_idx < self.slots.len() {
            let l_slot = &self.slots[z_idx];
            let l_busy = c_active_channels(&l_slot.payload)
                .saturating_sub(c_idle_count(l_slot.key))
                .saturating_add(l_slot.reserved);
            if l_busy == 0 && c_now.saturating_duration_since(l_slot.last_used_at) >= TRANSFER_POOL_IDLE_RETIRE {
                z_retired.push(self.slots.remove(z_idx));
            } else {
                z_idx += 1;
            }
        }
        z_retired
    }

    fn drain_all_for_retire(&mut self) -> Vec<TransferPoolSlot<T>> {
        self.retired = true;
        std::mem::take(&mut self.slots)
    }
}

// 会话活跃传输任务 RAII 计数守卫: 用于感知同会话并发传输任务 >=2 并自动按需触发 O4 连接池扩容.
struct ActiveTransferGuard {
    session: Arc<LiveSession>,
}

impl ActiveTransferGuard {
    fn enter(c_session: &Arc<LiveSession>) -> Self {
        c_session.active_transfers.fetch_add(1, Ordering::AcqRel);
        Self { session: c_session.clone() }
    }

    // 重连切换至新会话时同步迁移活跃传输计数 (先新 +1 再旧 -1, 保证新会话即时感知并发扩容需求).
    fn switch(&mut self, c_next: &Arc<LiveSession>) {
        if !Arc::ptr_eq(&self.session, c_next) {
            c_next.active_transfers.fetch_add(1, Ordering::AcqRel);
            self.session.active_transfers.fetch_sub(1, Ordering::AcqRel);
            self.session = c_next.clone();
        }
    }
}

impl Drop for ActiveTransferGuard {
    fn drop(&mut self) {
        self.session.active_transfers.fetch_sub(1, Ordering::AcqRel);
    }
}

// >= 12 MiB 大文件下载并发数 RAII 守卫 (OPT3): 独立于 active_transfers, 避免全双工并发上传或小文件下载误伤分段并发度.
struct ActiveLargeDownloadGuard {
    session: Arc<LiveSession>,
}

impl ActiveLargeDownloadGuard {
    fn enter(c_session: &Arc<LiveSession>) -> (Self, usize) {
        let z_count = c_session.active_large_downloads.fetch_add(1, Ordering::AcqRel) + 1;
        (Self { session: c_session.clone() }, z_count)
    }
}

impl Drop for ActiveLargeDownloadGuard {
    fn drop(&mut self) {
        self.session.active_large_downloads.fetch_sub(1, Ordering::AcqRel);
    }
}

// 按会话并发 >=12 MiB 大文件下载数自适应收敛单任务分段并发上限: 1 -> 3 路, 2 -> 2 路, >=3 -> 1 路.
fn adaptive_segment_cap(c_concurrent_large_downloads: usize) -> usize {
    match c_concurrent_large_downloads {
        0 | 1 => 3,
        2 => 2,
        _ => 1,
    }
}

// 连接池槽位预留 RAII 守卫: 保护分段下载持有的专连在打开通道前后不被误判闲置回收, 退出时同步刷新最近使用时间.
struct PoolReserveGuard {
    session: Arc<LiveSession>,
    key: usize,
}

impl Drop for PoolReserveGuard {
    fn drop(&mut self) {
        let mut z_pool = self.session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(l_slot) = z_pool.slots.iter_mut().find(|c| c.key == self.key) {
            l_slot.reserved = l_slot.reserved.saturating_sub(1);
            l_slot.last_used_at = Instant::now();
        }
    }
}

// 单条专连的动态通道并发配额: 遇服务端 ChannelOpenFailure 时实时下调并发上限与小文件批并发度,
// 让多任务与 3 路小文件在配额内排队复用通道, 不再盲目撞穿 MaxSessions.
struct LinkChannelQuota {
    inner: Mutex<LinkChannelQuotaState>,
    changed: Notify,
}

struct LinkChannelQuotaState {
    limit: usize,
    active: usize,
    small_file_cap: usize,
}

impl Default for LinkChannelQuota {
    fn default() -> Self {
        Self {
            inner: Mutex::new(LinkChannelQuotaState {
                limit: LINK_CHANNEL_INITIAL_LIMIT,
                active: 0,
                small_file_cap: DIR_SMALL_FILE_CONCURRENCY,
            }),
            changed: Notify::new(),
        }
    }
}

impl LinkChannelQuota {
    fn active(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).active
    }

    fn active_and_limit(&self) -> (usize, usize) {
        let z_state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (z_state.active, z_state.limit)
    }

    fn has_capacity(&self) -> bool {
        let z_state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        z_state.active < z_state.limit
    }

    fn small_file_concurrency(&self) -> usize {
        let z_state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        z_state.small_file_cap.min(z_state.limit).max(1)
    }

    #[cfg(test)]
    fn limit(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).limit
    }

    // 捕获服务端 ChannelOpenFailure: 按当前其余在途通道数实时收紧上限并把小文件并发降级为 1.
    // 返回除本次失败尝试外的其他在途通道数, 调用方据此判断是否排队等待归还.
    fn on_refused(&self, c_had_permit: bool) -> usize {
        let z_other = {
            let mut l_state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let l_other = if c_had_permit {
                l_state.active.saturating_sub(1)
            } else {
                l_state.active
            };
            l_state.limit = l_state.limit.min(l_other.max(1));
            l_state.small_file_cap = 1;
            l_other
        };
        self.changed.notify_waiters();
        z_other
    }

    fn notify_all(&self) {
        self.changed.notify_waiters();
    }
}

// 绑定到单条专连 SftpStream 生命周期的通道配额许可: 通道关闭后归还并唤醒同连与会话级排队任务.
struct ChannelPermit {
    state: Arc<SshLinkState>,
    pool_notify: Option<Arc<Notify>>,
}

impl Drop for ChannelPermit {
    fn drop(&mut self) {
        {
            let mut l_state = self.state.channel_quota.inner.lock().unwrap_or_else(PoisonError::into_inner);
            l_state.active = l_state.active.saturating_sub(1);
        }
        self.state.channel_quota.changed.notify_waiters();
        if let Some(l_notify) = &self.pool_notify {
            l_notify.notify_waiters();
        }
    }
}

// 代理配置与解密后的代理密码.
type ProxyRoute = (crate::config::Proxy, Option<Zeroizing<String>>);

#[derive(Clone)]
enum TransferAuth {
    Password(Zeroizing<String>),
    Key(Arc<keys::PrivateKey>),
}
// (所在连接, 放回时间, 通道是否仍存活, 写流即时中止句柄, 会话).
type IdleSftp<T> = (SshLink, Instant, Arc<AtomicBool>, SftpAbort, T);

#[derive(Clone)]
struct SshLink {
    handle: Arc<client::Handle<SshHandler>>,
    state: Arc<SshLinkState>,
    dedicated: bool,
}
impl SshLink {
    fn key(&self) -> usize {
        Arc::as_ptr(&self.handle) as usize
    }

    fn transfer_idle(&self) -> bool {
        let z_limit = if self.state.via_proxy_or_tun() {
            TRANSFER_PROXY_IDLE_PROBE_MS
        } else {
            TRANSFER_IDLE_PROBE_MS
        };
        mono_ms().saturating_sub(self.state.last_rx_mono()) >= z_limit
    }

    async fn probe_transfer(&self) -> bool {
        if self.handle.is_closed() || stale_opens(self.key(), Duration::from_secs(30)) != 0 {
            return false;
        }
        // 忙链豁免 (对齐 watch_connection): 近期有真实 TCP 收包且出站写入未卡死时,
        // 说明链路确实在正常收发, 避免慢上行写缓冲排队导致 6 秒 send_ping 误杀健康专连.
        if self.state.is_actively_flowing(5_000) {
            return true;
        }
        if !ssh_ping(&self.handle, 6).await {
            // 探活等待期间若恰好收到对端数据且 TCP 写入未卡死, 仍视为慢上行拥塞而非死链.
            if !self.handle.is_closed() && self.state.is_actively_flowing(5_000) {
                return true;
            }
            return false;
        }
        self.state.mark_pong();
        true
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
    // 单连接动态通道并发配额 (每条专连独立维护).
    channel_quota: LinkChannelQuota,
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
        let mut z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
        z_diag.via_proxy = c_via_proxy;
        z_diag.local_addr = c_local;
        z_diag.peer_addr = c_peer;
    }

    fn mark_authenticated(&self) {
        let mut z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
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
        let mut z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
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
        let mut z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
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

    // 近期有真实 TCP 收包且 TCP 写入未卡死时, 视为活跃忙链 (豁免短超时 send_ping 误判).
    fn is_actively_flowing(&self, c_window_ms: u64) -> bool {
        let z_rx = self.last_rx_mono();
        z_rx != 0 && mono_ms().saturating_sub(z_rx) < c_window_ms && self.tcp_write_stalled_ms() < 15_000
    }

    fn try_acquire_channel_with_notify(
        self: &Arc<Self>,
        c_pool_notify: Option<Arc<Notify>>,
    ) -> Option<ChannelPermit> {
        let mut z_state = self.channel_quota.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if z_state.active < z_state.limit {
            z_state.active += 1;
            Some(ChannelPermit {
                state: self.clone(),
                pool_notify: c_pool_notify,
            })
        } else {
            None
        }
    }

    fn mark_user_closed(&self) {
        self.user_closed.store(true, Ordering::Release);
        self.channel_quota.notify_all();
    }

    fn record_sleep(&self, c_secs: u64) {
        let mut z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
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
        self.diag.lock().unwrap_or_else(PoisonError::into_inner).error.is_some()
    }

    // 统一识别显式代理与系统级 TUN/Fake-IP (198.18.0.0/15) 透明代理, 供空闲探活、建连策略与主连保活共用.
    fn via_proxy_or_tun(&self) -> bool {
        let z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
        z_diag.via_proxy || is_fake_ip(z_diag.peer_addr) || is_fake_ip(z_diag.local_addr)
    }

    // 返回连接路由标签, 供传输诊断输出使用.
    fn route_label(&self) -> &'static str {
        let z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
        if z_diag.via_proxy {
            "代理"
        } else if is_fake_ip(z_diag.peer_addr) || is_fake_ip(z_diag.local_addr) {
            "TUN/Fake-IP"
        } else {
            "直连"
        }
    }

    fn has_authenticated(&self) -> bool {
        self.diag.lock().unwrap_or_else(PoisonError::into_inner).connected_mono != 0
    }

    // 返回自本次认证上线以来已存活的毫秒数; 尚未认证返回 0.
    fn uptime_ms(&self) -> u64 {
        let z_connected = self.diag.lock().unwrap_or_else(PoisonError::into_inner).connected_mono;
        if z_connected == 0 {
            0
        } else {
            mono_ms().saturating_sub(z_connected)
        }
    }

    fn error(&self) -> Option<String> {
        self.diag.lock().unwrap_or_else(PoisonError::into_inner).error.clone()
    }

    fn detail(&self) -> Option<String> {
        self.diag.lock().unwrap_or_else(PoisonError::into_inner).detail.clone()
    }

    fn set_error_once(&self, c_error: String, c_detail: Option<String>) -> bool {
        let mut z_diag = self.diag.lock().unwrap_or_else(PoisonError::into_inner);
        if z_diag.error.is_some() {
            return false;
        }
        z_diag.error = Some(c_error);
        z_diag.detail = c_detail;
        true
    }
}

// 补全后的目录条目, 以及服务器时区与时间提示.
type FileDetails = (Vec<Value>, (Option<String>, Option<String>));

#[derive(Default)]
struct BrowseOperation {
    channel: Option<Weak<RawSftpSession>>,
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
    // 传输专用连接: 只接受主连接已确认的主机指纹.
    transfer: bool,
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

// 3 路小文件并发批状态与原子进度协调:
// 1) 只要仍有健康在途子任务, 单文件重试不把共享任务覆盖为 retrying/preparing;
// 2) 各子任务按轻量原子变量实时累计已传字节并节流上报 Task, 消除慢直连下长达十余秒的进度冻结与速度归零.
#[derive(Default)]
struct ParallelBatchSync {
    active: AtomicUsize,
    retrying: AtomicUsize,
    inflight_bytes: AtomicU64,
    last_publish_mono: AtomicU64,
}

impl ParallelBatchSync {
    fn enter_worker(self: &Arc<Self>) -> Arc<ParallelFileProgress> {
        self.active.fetch_add(1, Ordering::AcqRel);
        Arc::new(ParallelFileProgress {
            sync: self.clone(),
            accounted: AtomicU64::new(0),
            actual_total: AtomicU64::new(u64::MAX),
            in_retry: AtomicBool::new(false),
        })
    }

    fn all_retrying(&self) -> bool {
        let z_active = self.active.load(Ordering::Acquire);
        z_active > 0 && self.retrying.load(Ordering::Acquire) >= z_active
    }

    fn inflight_bytes(&self) -> u64 {
        self.inflight_bytes.load(Ordering::Acquire)
    }

    // 按 150ms 节流将并发批原子在途字节同步到 Task 并采样测速, 避免 3 路子任务高频争抢 Task 锁.
    fn publish_progress(&self, c_task: &Arc<Mutex<Task>>, c_data: bool, c_force: bool) {
        let z_now_mono = mono_ms();
        if !c_force {
            let l_prev = self.last_publish_mono.load(Ordering::Relaxed);
            if z_now_mono.saturating_sub(l_prev) < 150 {
                return;
            }
            if self
                .last_publish_mono
                .compare_exchange(l_prev, z_now_mono, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        } else {
            self.last_publish_mono.store(z_now_mono, Ordering::Relaxed);
        }
        if let Ok(mut t) = c_task.lock() {
            let z_bytes = t.base_bytes.saturating_add(self.inflight_bytes());
            ensure_task_running_locked(&mut t);
            if c_data && z_bytes > t.bytes {
                sample_transfer_speed(&mut t, z_bytes, Instant::now());
            } else if z_bytes < t.bytes {
                t.speed_samples.clear();
                t.speed_bytes_per_sec = 0;
            }
            t.bytes = z_bytes;
            t.total = t.total.map(|c| c.max(z_bytes));
        }
    }
}

struct ParallelFileProgress {
    sync: Arc<ParallelBatchSync>,
    // 本文件当前已计入 sync.inflight_bytes 的字节数 (完成、失败或释放时精确收回).
    accounted: AtomicU64,
    // 打开文件后获取的真实总长度 (u64::MAX 表示尚未获取), 完成时按实传字节推进 base_bytes.
    actual_total: AtomicU64,
    // 覆盖退避等待与重连建连全过程的重试标记: 直到成功进入数据收发阶段才清除.
    in_retry: AtomicBool,
}

impl ParallelFileProgress {
    fn set_retrying(&self, c_retrying: bool) {
        let z_prev = self.in_retry.swap(c_retrying, Ordering::AcqRel);
        if c_retrying && !z_prev {
            self.sync.retrying.fetch_add(1, Ordering::AcqRel);
        } else if !c_retrying && z_prev {
            self.sync.retrying.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn set_actual_total(&self, c_total: u64) {
        self.actual_total.store(c_total, Ordering::Release);
    }

    fn actual_total(&self) -> Option<u64> {
        let z_val = self.actual_total.load(Ordering::Acquire);
        (z_val != u64::MAX).then_some(z_val)
    }

    // 原子更新本文件在途字节数并按节流同步到共享 Task.
    fn update_bytes(&self, c_task: &Arc<Mutex<Task>>, c_bytes: u64, c_data: bool) {
        let z_prev = self.accounted.swap(c_bytes, Ordering::AcqRel);
        if c_bytes > z_prev {
            self.sync.inflight_bytes.fetch_add(c_bytes - z_prev, Ordering::AcqRel);
        } else if c_bytes < z_prev {
            self.sync.inflight_bytes.fetch_sub(z_prev - c_bytes, Ordering::AcqRel);
        }
        if c_bytes != z_prev {
            self.sync.publish_progress(c_task, c_data, false);
        }
    }

    // 文件收尾时从在途池中精准收回本文件字节 (由调用方持 Task 锁并入 base_bytes 或丢弃).
    fn take_accounted(&self) -> u64 {
        let z_prev = self.accounted.swap(0, Ordering::AcqRel);
        if z_prev > 0 {
            self.sync.inflight_bytes.fetch_sub(z_prev, Ordering::AcqRel);
        }
        z_prev
    }
}

impl Drop for ParallelFileProgress {
    fn drop(&mut self) {
        self.set_retrying(false);
        self.take_accounted();
        self.sync.active.fetch_sub(1, Ordering::AcqRel);
    }
}

// 必须中止整个文件夹传输的致命标记: 仅用于底层链路重试耗尽、会话切换或授权撤销,
// 单文件提交不可确认错与 ChannelOpenFailure 均不带此标记, 避免连坐中止整批目录.
#[derive(Debug)]
struct TransferDirectoryFatal(String);

impl std::fmt::Display for TransferDirectoryFatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransferDirectoryFatal {}

// anyhow::Error::context(C) 在错误链中包装为 ContextError<C, E>, 必须用 downcast_ref 沿 context 链递归匹配.
fn is_directory_fatal_error(c_err: &anyhow::Error) -> bool {
    c_err.root_cause().to_string() == "任务已取消"
        || c_err.downcast_ref::<TransferDirectoryFatal>().is_some()
}
struct TerminalInput {
    data: Vec<u8>,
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
#[derive(Clone, Serialize)]
struct Monitor {
    cpu_percent: f64,
    memory_used_bytes: u64,
    memory_total_bytes: u64,
    swap_used_bytes: u64,
    swap_total_bytes: u64,
    memory_cache_bytes: u64,
    rx_bytes_per_sec: u64,
    tx_bytes_per_sec: u64,
    processes: Vec<ProcessMetric>,
    processes_truncated: bool,
    interfaces: Vec<InterfaceMetric>,
    interfaces_truncated: bool,
    error: Option<String>,
    history: MonitorHistory,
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
}
#[derive(Clone, Serialize)]
struct ProcessMetric {
    pid: u32,
    name: String,
    cpu_percent: f64,
    memory_bytes: u64,
}
#[derive(Clone, Serialize)]
struct InterfaceMetric {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_bytes_per_sec: u64,
    tx_bytes_per_sec: u64,
    history: InterfaceHistory,
}
#[derive(Clone, Default, Serialize)]
struct InterfaceHistory {
    rx_bytes_per_sec: VecDeque<u64>,
    tx_bytes_per_sec: VecDeque<u64>,
}
#[derive(Clone, Default, Serialize)]
struct MonitorHistory {
    cpu_percent: VecDeque<f64>,
    rx_bytes_per_sec: VecDeque<u64>,
    tx_bytes_per_sec: VecDeque<u64>,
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
                if let Some(z_cwd) = parse_osc7_cwd(z_payload) {
                    self.cwd = Some(z_cwd);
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
            wrapped: Vec::new(),
            runs: Vec::new(),
            clipboard: c_clipboard,
            cwd: self.cwd.clone(),
        }
    }

    // 同标签重连保留完整历史: 退出备用屏、复位鼠标/粘贴/键盘/光标模式, 写入灰字分隔线并保留 scrollback 与 cwd.
    fn prepare_for_reconnect(&mut self, c_notice: &str) {
        let (z_rows, z_cols) = screen_size(self.parser.screen());
        let z_ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if self.parser.screen().alternate_screen() {
                self.parser.process(b"\x1b[?1049l");
            }
            // 关闭鼠标上报、括号粘贴、应用光标, 恢复显示光标并清除前景色/背景色属性.
            self.parser.process(b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1015l\x1b[?2004l\x1b[?1l\x1b[?25h\x1b[0m");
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
        self.cwd = None;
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
    created_at: Instant,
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
    speed_samples: VecDeque<(Instant, u64)>,
    // 文件夹任务: bytes 与 total 为整个文件夹, 下面几项为文件计数和当前文件; base_bytes 是已结束文件的字节数.
    directory: bool,
    files_done: u64,
    files_failed: u64,
    files_total: u64,
    current: String,
    file_bytes: u64,
    file_total: u64,
    base_bytes: u64,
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
}

impl Backend {
    pub fn new(c_store: Arc<ConfigStore>) -> Arc<Self> {
        let z_transfers = c_store.settings().map_or(3, |c| c.transfer_concurrency as usize);
        Arc::new(Self {
            commands: crate::commands::CommandStore::new(c_store.directory().join("commands.json")),
            store: c_store,
            state: Mutex::new(State::default()),
            list_seq: AtomicU64::new(0),
            session_link_seq: AtomicU64::new(0),
            transfer_slots: TransferSlots::new(z_transfers),
            command_slots: Arc::new(Semaphore::new(4)),
            terminal_changed: tokio::sync::Notify::new(),
            mcp_http: tokio::sync::Mutex::new((None, Err("MCP 服务未启动".into()))),
        })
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

    // 界面同步监控侧栏展开状态: 仅在展开时对当前活跃且带终端的会话启动监控脚本.
    pub fn set_monitor_enabled(&self, c_enabled: bool) {
        {
            let mut l_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            l_state.monitor_enabled = c_enabled;
        }
        self.sync_monitors();
    }

    // 按监控开关与当前活跃标签启停各会话的远端监控通道:
    // 在持 state 锁内统一决定并更新各会话的 monitor_ctrl 代次与停止句柄, 锁外发送停止信号和派生任务, 避免 TOCTOU 竞态泄漏.
    fn sync_monitors(&self) {
        let mut z_to_start: Vec<(Arc<LiveSession>, u64, oneshot::Receiver<()>)> = Vec::new();
        let mut z_to_stop: Vec<(Arc<LiveSession>, Option<oneshot::Sender<()>>)> = Vec::new();
        {
            let l_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let l_enabled = l_state.monitor_enabled;
            let l_active = l_state.active_session_id.as_deref();
            for l_session in l_state.sessions.values() {
                let l_want = l_enabled
                    && l_active == Some(l_session.id.as_str())
                    && l_session.shell_ready.load(Ordering::Acquire)
                    && l_session.status.lock().is_ok_and(|c| c.as_str() == "connected");
                if l_want {
                    if let Some((l_gen, l_rx)) = reserve_monitor(l_session) {
                        z_to_start.push((l_session.clone(), l_gen, l_rx));
                    }
                } else {
                    let l_tx = disarm_monitor(l_session);
                    if l_tx.is_some() || !l_session.monitor_unsupported.load(Ordering::Acquire) {
                        z_to_stop.push((l_session.clone(), l_tx));
                    }
                }
            }
        }
        for (l_session, l_tx) in z_to_stop {
            if let Some(l_tx) = l_tx {
                let _ = l_tx.send(());
            }
            clear_monitor_if_idle(&l_session);
        }
        for (l_session, l_gen, l_rx) in z_to_start {
            spawn_monitor(l_session, l_gen, l_rx);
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
                let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let z_from = z_state.tabs.iter().position(|c| c.id == z_id).context("标签已关闭")?;
                let z_tab = z_state.tabs.remove(z_from);
                let z_at = z_state.tabs.iter().position(|c| c.id == z_before).unwrap_or(z_state.tabs.len());
                z_state.tabs.insert(z_at, z_tab);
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
                let mut z_tx = z_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner);
                ensure!(z_session.shell.load(Ordering::Acquire), "终端未打开");
                // 释放输入通道后写入任务关闭终端通道; 读取立即结束, 按"连接仍在"处理.
                z_tx.take();
                z_session.resize_tx.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(z_stop) = z_session.shell_stop.lock().unwrap_or_else(PoisonError::into_inner).take() {
                    let _ = z_stop.send(());
                }
                z_session.shell_ready.store(false, Ordering::Release);
                stop_monitor(&z_session);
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
            let z_log_result = match &z_result {
                Ok(l_value) => self.store.record_operation(c_actor, c_method, l_value),
                Err(_) => self
                    .store
                    .record_operation(c_actor, c_method, &json!({"success":false})),
            };
            if let Err(err) = z_log_result {
                eprintln!("操作记录保存失败: {err}");
            }
        }
        if let Some((z_client, (z_detail, z_info))) = z_activity {
            let z_error = z_result.as_ref().err().map(|err| safe_error(&err.to_string()).chars().take(500).collect()).unwrap_or_default();
            if let Ok(mut z_state) = self.state.lock() {
                z_state.mcp_activity.push_front((c_method.to_owned(), z_client, z_detail, z_result.is_ok(), epoch_ms(), z_info, z_error));
                z_state.mcp_activity.truncate(200);
            }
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
            let l_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            l_state.tasks.values().filter_map(|c_task| {
                let l_task = c_task.lock().ok()?;
                (l_task.source == "mcp" && l_task.cancel.is_some()).then(|| (c_task.clone(), l_task.connection.clone()))
            }).collect()
        };
        for (l_task, l_connection) in z_active {
            if !self.store.get(&l_connection.id).is_ok_and(|c| mcp_permits(&c, &l_connection))
                && let Ok(mut l_task) = l_task.lock()
                && let Some(l_cancel) = l_task.cancel.take()
            {
                let _ = l_cancel.send(());
            }
        }
    }

    // 关闭全局 MCP 服务时同步取消仍在排队或运行的 MCP 后台任务.
    fn cancel_all_mcp_tasks(&self) {
        let z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for l_task in z_state.tasks.values() {
            if let Ok(mut l_task) = l_task.lock()
                && l_task.source == "mcp"
                && let Some(l_cancel) = l_task.cancel.take()
            {
                let _ = l_cancel.send(());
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
        let z_bracketed = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner)
            .parser.screen().bracketed_paste();
        // 多行内容作为一次粘贴交给远端 Shell, 最后再按回车.
        let z_data = if z_bracketed {
            format!("\u{1b}[200~{z_command}\u{1b}[201~\r")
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
        ensure!(
            !self.state.lock().unwrap_or_else(PoisonError::into_inner)
                .sessions
                .values()
                .any(|s| s.connection.id == z_id),
            "连接正在使用，断开后再删除"
        );
        self.store.remove(z_id)?;
        Ok(json!({"removed": true}))
    }

    fn new_tab(&self, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(z_state.tabs.len() < MAX_TABS, "最多打开 32 个标签");
        let z_id = uuid::Uuid::new_v4().to_string();
        z_state.tabs.push(ConnectionTab {
            id: z_id.clone(),
            connection_id: None,
        });
        z_state.active_session_id = Some(z_id.clone());
        drop(z_state);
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
        let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
            let z_scrollback = self.store.settings().map(|c| c.terminal_scrollback as usize).unwrap_or(2000).clamp(1000, MAX_SCROLLBACK);
            // 按各终端已记录的分配额统计, 不需要锁住终端, 不会漏算. 宽度至少按 200 列估算, 窗口后来变宽也大多在额度内;
            // 超过时调整尺寸处会把实际占用记回. 最低 1000 行优先于总预算, 保证每个标签都有可用的历史.
            let z_used = z_state.sessions.values().map(|c| c.history_bytes.load(Ordering::Relaxed)).sum::<usize>();
            let z_width = usize::from(z_cols).max(200);
            let z_scrollback = z_scrollback.min((TERMINAL_HISTORY_BUDGET.saturating_sub(z_used) / (z_width * 32)).max(1000));
            (Terminal::new(z_rows, z_cols, z_scrollback), z_scrollback * z_width * 32)
        };
        let z_initial_cwd = z_terminal.cwd.clone();
        let z_files_only = c_args.get("files_only").and_then(Value::as_bool) == Some(true);
        let (z_tx, z_rx) = mpsc::channel::<TerminalInput>(32);
        let (z_resize_tx, z_resize_rx) = tokio::sync::watch::channel((0u16, 0u16));
        let (z_cancel_tx, z_cancel_rx) = oneshot::channel();
        let z_session = Arc::new(LiveSession {
            id: z_id.clone(),
            link: self.next_session_link(),
            file_slot: Arc::new(tokio::sync::Mutex::new(())),
            browse_sftp: Mutex::new(None),
            file_details: Mutex::new(None),
            history_bytes: std::sync::atomic::AtomicUsize::new(z_history_bytes),
            transfer: Mutex::new(TransferPoolState::default()),
            sftp_download_chunk: Mutex::new(None),
            transfer_auth: Mutex::new(None),
            idle_sftp: Mutex::new(Vec::new()),
            proxy: Mutex::new(None),
            host_fingerprint: Mutex::new(None),
            main_link: Arc::new(SshLinkState::default()),
            upload_inflight: Arc::new(Semaphore::new(UPLOAD_SESSION_INFLIGHT)),
            upload_main_inflight: Arc::new(Semaphore::new(UPLOAD_MAIN_INFLIGHT)),
            connection: z_conn,
            actor: c_actor,
            status: Mutex::new("connecting".into()),
            handle: Mutex::new(None),
            socket: Mutex::new(None),
            latency_ms: AtomicI64::new(-1),
            transfer_force_closed: Arc::new(AtomicBool::new(false)),
            active_transfers: std::sync::atomic::AtomicUsize::new(0),
            active_large_downloads: std::sync::atomic::AtomicUsize::new(0),
            pool_channel_changed: Arc::new(Notify::new()),
            terminal_tx: Mutex::new(Some(z_tx)),
            terminal_gen: AtomicU64::new(epoch_ms()),
            resize_tx: Mutex::new(Some(z_resize_tx)),
            terminal_sync_active: AtomicBool::new(z_terminal.sync_since.is_some()),
            terminal_clipboard_pending: AtomicBool::new(z_terminal.clipboard.is_some()),
            terminal_meta_seq: AtomicU64::new(1),
            terminal: Mutex::new(z_terminal),
            trust: Mutex::new(None),
            trust_waiting: AtomicBool::new(false),
            auth_answers: Mutex::new(None),
            shell: AtomicBool::new(false),
            shell_ready: AtomicBool::new(false),
            shell_stop: Mutex::new(None),
            monitor_ctrl: Mutex::new((0, None)),
            monitor_unsupported: AtomicBool::new(false),
            // 取消句柄在会话公开前装好: 刚登记就被断开时也能停下连接任务.
            connect_cancel: Mutex::new(Some(z_cancel_tx)),
            closed_notify: Arc::new(Notify::new()),
            drop_handled: AtomicBool::new(false),
            had_shell: AtomicBool::new(!z_files_only),
            reconnect_state: Mutex::new(AutoReconnectState::default()),
            reconnect_cancel: Mutex::new(None),
            auto_reconnect_streak: 0,
            cwd: Mutex::new(z_initial_cwd),
            lease: Mutex::new(None),
            last_user_input: Mutex::new(None),
            input_line: Mutex::new((0, false, String::new())),
            admin_input: Mutex::new(None),
            monitor: Mutex::new(None),
            identity_cache: Mutex::new(HashMap::new()),
            file_time_cache: tokio::sync::Mutex::new(None),
        });
        z_state.sessions.insert(z_id.clone(), z_session.clone());
        if c_args.get("focus").and_then(Value::as_bool) != Some(false) {
            z_state.active_session_id = Some(z_id.clone());
        }
        drop(z_state);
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
            let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
                self.0.lock().unwrap_or_else(PoisonError::into_inner).reconnecting_tabs.remove(&self.1);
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
                let mut l_slot = l_old.terminal.lock().unwrap_or_else(PoisonError::into_inner);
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
        let z_active = self.state.lock().unwrap_or_else(PoisonError::into_inner).active_session_id.as_deref() == Some(z_id.as_str());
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
            transfer: false,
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
        *c_session.proxy.lock().unwrap_or_else(PoisonError::into_inner) = z_proxy.clone();
        // TCP/代理建连与纯 SSH 握手各自独立限时 (30 秒), 仅在弹出指纹确认时暂停网络计时并保留 120 秒人工确认窗口.
        let z_connected = ssh_connect(
            &c_session.connection,
            z_proxy.as_deref(),
            z_handler,
            &c_session.socket,
            Some(&c_session.trust_waiting),
        )
        .await;
        // 握手由 russh 在后台任务里进行, 放弃等待后它可能仍在等指纹确认或卡在密钥交换: 撤下弹窗并关闭套接字, 让握手随之结束.
        if z_connected.is_err() {
            c_session.trust.lock().unwrap_or_else(PoisonError::into_inner).take();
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
                        *c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner) = Some(TransferAuth::Password(l_secret));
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
                            *c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner) = Some(TransferAuth::Password(l_secret));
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
                        *c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner) = Some(TransferAuth::Key(key));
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
        *c_session.handle.lock().unwrap_or_else(PoisonError::into_inner) = Some(z_handle.clone());
        watch_connection(&self, &c_session, &z_handle);
        // 仅文件传输: 不开终端和监控, 节省远端进程与带宽. 先清理再标记已连接: 标记后界面即可打开终端, 不能再被这里的清理摘掉.
        if c_files_only {
            shell_closed(&c_session, "");
            set_status(&c_session, "connected".into());
            return;
        }
        let z_stop = {
            let _l_tx = c_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner);
            c_session.shell.store(true, Ordering::Release);
            install_shell_stop(&c_session)
        };
        self.run_shell(&c_session, &z_handle, c_input, c_resize, z_stop).await;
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
                c_session.shell_stop.lock().unwrap_or_else(PoisonError::into_inner).take();
                if !c_handle.is_closed() && !c_session.main_link.has_error() {
                    for _ in 0..10 {
                        if c_handle.is_closed() || c_session.main_link.has_error() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                }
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
                let l_term = z_session_for_write.terminal.lock().unwrap_or_else(PoisonError::into_inner);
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
            let z_start = |c_bytes: Vec<u8>, c_actor: Actor, c_lease: Option<String>, c_password: bool| {
                let (z_allowed, z_at_prompt, z_writer) = (&z_allowed, &z_at_prompt, &z_writer);
                Box::pin(async move {
                    if c_actor == Actor::User && !c_password {
                        if z_allowed(c_actor, None) {
                            z_writer.data_bytes(c_bytes).await.map_err(std::io::Error::other)?;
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
                        Some(l_reply) => z_sending = Some(z_start(l_reply, Actor::User, None, false)),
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
                let mut l_term = c_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
                let l_prev_cwd = l_term.cwd.clone();
                let mut l_replies = Vec::new();
                for l_chunk in c_chunks {
                    let l_part = l_term.process(l_chunk);
                    if !l_part.is_empty() && l_replies.len() < 256 {
                        let l_room = 256 - l_replies.len();
                        l_replies.extend_from_slice(&l_part[..l_part.len().min(l_room)]);
                    }
                }
                let l_new_cwd = (l_term.cwd != l_prev_cwd).then(|| l_term.cwd.clone());
                let l_recovered = std::mem::take(&mut l_term.recovered).then(|| screen_size(l_term.parser.screen()));
                c_session.sync_terminal_meta(&l_term, true);
                (l_replies, l_recovered, l_new_cwd)
            };
            if let Some(l_cwd) = l_cwd {
                *c_session.cwd.lock().unwrap_or_else(PoisonError::into_inner) = l_cwd;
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
                    let l_slices: Vec<&[u8]> = z_batch.iter().map(|c| c.as_ref()).collect();
                    z_feed_batch(&l_slices);
                    z_batch.clear();
                    self.terminal_changed.notify_one();
                    if z_stopped || l_eof {
                        break;
                    }
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        drop(z_reader);
        c_session.shell_stop.lock().unwrap_or_else(PoisonError::into_inner).take();
        // 服务端在断连瞬间可能先发 ChannelMsg::Eof/Close 再断开底层 TCP, russh 也会晚几毫秒才把 Handle 标记为已关闭;
        // 只要不是本端主动关终端, 均短等确认底层连接是否已断, 避免误调 shell_closed 清空终端现场.
        if !z_stopped && !c_handle.is_closed() && !c_session.main_link.has_error() {
            for _ in 0..10 {
                if c_handle.is_closed() || c_session.main_link.has_error() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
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
        ensure!(z_session.status.lock().unwrap_or_else(PoisonError::into_inner).as_str() == "connected", "SSH会话尚未连接");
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
            let mut l_tx = z_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner);
            ensure!(!z_session.shell.swap(true, Ordering::AcqRel), "终端已打开");
            z_session.had_shell.store(true, Ordering::Release);
            // 同一毫秒内重开也要换代次.
            z_session.terminal_gen.fetch_max(epoch_ms().max(z_session.terminal_gen.load(Ordering::Acquire) + 1), Ordering::AcqRel);
            *l_tx = Some(z_tx);
            *z_session.resize_tx.lock().unwrap_or_else(PoisonError::into_inner) = Some(z_resize_tx);
            install_shell_stop(&z_session)
        };
        // 终端未打开前没有读取循环写画面, 清屏与尺寸同步放在锁外.
        {
            let mut l_term = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
            l_term.reset_screen();
            if let Some((l_rows, l_cols)) = z_req_size {
                l_term.resize(l_rows, l_cols);
                z_session.history_bytes.fetch_max(l_term.scrollback * usize::from(l_cols) * 32, Ordering::Relaxed);
            }
            z_session.sync_terminal_meta(&l_term, true);
        }
        *z_session.cwd.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *z_session.input_line.lock().unwrap_or_else(PoisonError::into_inner) = (0, false, String::new());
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
        let z_auth = c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let z_fp = c_session.host_fingerprint.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let z_proxy = c_session.proxy.lock().unwrap_or_else(PoisonError::into_inner).clone();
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
                let l_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
            let mut l_cancel = c_session.reconnect_cancel.lock().unwrap_or_else(PoisonError::into_inner);
            if c_session.main_link.user_closed.load(Ordering::Acquire) {
                return;
            }
            *l_cancel = Some(l_cancel_tx);
            drop(l_cancel);
            let mut l_rs = c_session.reconnect_state.lock().unwrap_or_else(PoisonError::into_inner);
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
            let mut l_slot = c_session.handle.lock().unwrap_or_else(PoisonError::into_inner);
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
            let mut l_rs = c_sess.reconnect_state.lock().unwrap_or_else(PoisonError::into_inner);
            l_rs.active = false;
            l_rs.next_retry_at_ms = None;
        };

        for l_attempt in (c_streak + 1)..=AUTO_RECONNECT_MAX_ATTEMPTS {
            let l_jitter = getrandom::u32().map(|v| f64::from(v) / f64::from(u32::MAX)).unwrap_or(0.5);
            let l_delay_ms = auto_reconnect_delay_ms(l_attempt, l_jitter);
            {
                let mut l_rs = c_session.reconnect_state.lock().unwrap_or_else(PoisonError::into_inner);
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
                let l_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
            c_session.reconnect_state.lock().unwrap_or_else(PoisonError::into_inner).next_retry_at_ms = None;

            let l_link = Arc::new(SshLinkState::default());
            let l_socket = SocketGuard(Mutex::new(None));
            let l_mismatch = Arc::new(AtomicBool::new(false));
            let l_handler = SshHandler {
                session: Arc::downgrade(&c_session),
                store: self.store.clone(),
                link: l_link.clone(),
                target: connection_target(&c_session.connection),
                transfer: false,
                confirmed_fingerprint: Some(c_fingerprint.clone()),
                host_key_mismatch: Some(l_mismatch.clone()),
            };
            let l_connected = tokio::select! {
                biased;
                _ = &mut c_cancel_rx => {
                    z_clear_state(&c_session);
                    return;
                }
                l_res = ssh_connect(&c_session.connection, c_proxy.as_deref(), l_handler, &l_socket.0, None) => l_res,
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
                let mut l_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
                        let mut l_slot = c_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
                        let l_prev = std::mem::replace(&mut *l_slot, Terminal::empty());
                        c_session.sync_terminal_meta(&l_slot, true);
                        l_prev
                    };
                    if c_want_shell {
                        l_term.prepare_for_reconnect("已自动重连");
                    }
                    let l_cwd = l_term.cwd.clone();
                    let l_bytes = c_session.history_bytes.load(Ordering::Relaxed);
                    let l_sync_active = l_term.sync_since.is_some();
                    let l_clip_pending = l_term.clipboard.is_some();
                    l_link.mark_authenticated();
                    let l_new_session = Arc::new(LiveSession {
                        id: c_session.id.clone(),
                        link: self.next_session_link(),
                        file_slot: Arc::new(tokio::sync::Mutex::new(())),
                        browse_sftp: Mutex::new(None),
                        file_details: Mutex::new(None),
                        history_bytes: std::sync::atomic::AtomicUsize::new(l_bytes),
                        transfer: Mutex::new(TransferPoolState::default()),
                        sftp_download_chunk: Mutex::new(*c_session.sftp_download_chunk.lock().unwrap_or_else(PoisonError::into_inner)),
                        transfer_auth: Mutex::new(Some(c_auth.clone())),
                        idle_sftp: Mutex::new(Vec::new()),
                        proxy: Mutex::new(c_proxy.clone()),
                        host_fingerprint: Mutex::new(Some(c_fingerprint.clone())),
                        main_link: l_link,
                        upload_inflight: Arc::new(Semaphore::new(UPLOAD_SESSION_INFLIGHT)),
                        upload_main_inflight: Arc::new(Semaphore::new(UPLOAD_MAIN_INFLIGHT)),
                        connection: c_session.connection.clone(),
                        actor: c_session.actor,
                        status: Mutex::new("connecting".into()),
                        handle: Mutex::new(Some(z_new_handle.clone())),
                        socket: Mutex::new(l_socket.take()),
                        latency_ms: AtomicI64::new(-1),
                        transfer_force_closed: Arc::new(AtomicBool::new(false)),
                        active_transfers: std::sync::atomic::AtomicUsize::new(0),
                        active_large_downloads: std::sync::atomic::AtomicUsize::new(0),
                        pool_channel_changed: Arc::new(Notify::new()),
                        terminal_tx: Mutex::new(Some(z_tx)),
                        terminal_gen: AtomicU64::new(epoch_ms().max(c_session.terminal_gen.load(Ordering::Acquire) + 1)),
                        resize_tx: Mutex::new(Some(z_resize_tx)),
                        terminal_meta_seq: AtomicU64::new(1),
                        terminal_sync_active: AtomicBool::new(l_sync_active),
                        terminal_clipboard_pending: AtomicBool::new(l_clip_pending),
                        terminal: Mutex::new(l_term),
                        trust: Mutex::new(None),
                        trust_waiting: AtomicBool::new(false),
                        auth_answers: Mutex::new(None),
                        shell: AtomicBool::new(false),
                        shell_ready: AtomicBool::new(false),
                        shell_stop: Mutex::new(None),
                        monitor_ctrl: Mutex::new((0, None)),
                        monitor_unsupported: AtomicBool::new(false),
                        connect_cancel: Mutex::new(None),
                        closed_notify: Arc::new(Notify::new()),
                        drop_handled: AtomicBool::new(false),
                        had_shell: AtomicBool::new(c_want_shell),
                        reconnect_state: Mutex::new(AutoReconnectState::default()),
                        reconnect_cancel: Mutex::new(None),
                        auto_reconnect_streak: l_attempt,
                        cwd: Mutex::new(l_cwd),
                        lease: Mutex::new(None),
                        last_user_input: Mutex::new(None),
                        input_line: Mutex::new((0, false, String::new())),
                        admin_input: Mutex::new(None),
                        monitor: Mutex::new(None),
                        identity_cache: Mutex::new(HashMap::new()),
                        file_time_cache: tokio::sync::Mutex::new(None),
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
            // 重连成功替换会话: 清空旧会话凭据/代理并将旧专连移交礼貌退役, 不置 transfer_force_closed,
            // 让健康在途大文件传完后再标 user_closed、发 Disconnect 并关套接字, 避免直接 Drop 写误报断连日志.
            retire_session_transfers(&c_session);
            watch_connection(&self, &z_new_session, &z_new_handle);
            if c_want_shell {
                let z_stop = {
                    let _l_tx = z_new_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner);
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
        *c_session.auth_answers.lock().unwrap_or_else(PoisonError::into_inner) = Some((uuid::Uuid::new_v4().to_string(), c_prompts, tx));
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
        let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(z_state.tabs.iter().any(|c| c.id == z_id), "标签已关闭");
        z_state.active_session_id = Some(z_id.clone());
        drop(z_state);
        self.sync_monitors();
        Ok(json!({"focused": true,"session_id":z_id}))
    }

    fn trust_host(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_decision = required_string(&c_args, "decision")?;
        let mut z_trust = z_session.trust.lock().unwrap_or_else(PoisonError::into_inner);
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
            let mut l_slot = z_session.auth_answers.lock().unwrap_or_else(PoisonError::into_inner);
            let l_id = c_args.get("auth_id").and_then(Value::as_str);
            l_slot.take_if(|c| Some(c.0.as_str()) == l_id).context("认证提示已失效, 请重新输入")?.2
        };
        let _ = z_tx.send(z_answers);
        Ok(json!({"submitted": true}))
    }

    fn read_terminal(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        if c_args.get("events_only").and_then(Value::as_bool) == Some(true) {
            require_user(c_actor)?;
        }
        let mut z_term = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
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
        let mut z_term = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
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
            z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner)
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
        let z_sync_expired = c_term.sync_since.is_some_and(|c| c.elapsed() >= Duration::from_millis(150));
        if z_sync_expired {
            c_term.sync_since = None;
            c_term.seq = c_term.seq.wrapping_add(1);
        }
        let z_clipboard = c_term.clipboard.take();
        if z_sync_expired || z_clipboard.is_some() {
            c_session.sync_terminal_meta(c_term, z_sync_expired);
        }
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
        let z_wrapped = (0..z_rows_clamped).filter(|r| !z_alternate && z_screen.row_wrapped(*r)).collect::<Vec<_>>();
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
            wrapped: z_wrapped,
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
        let z_sync_expired = c_term.sync_since.is_some_and(|c| c.elapsed() >= Duration::from_millis(150));
        if z_sync_expired {
            c_term.sync_since = None;
            c_term.seq = c_term.seq.wrapping_add(1);
        }
        // 每 25ms 轮询一次, 仅在有待写剪贴板时才读取连接配置复核权限.
        let z_clipboard = if c_actor == Actor::User {
            c_term.clipboard.take()
        } else { None };
        if z_sync_expired || z_clipboard.is_some() {
            c_session.sync_terminal_meta(c_term, z_sync_expired);
        }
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
            z_result["user_input_pending"] = json!(c_session.input_line.lock().unwrap_or_else(PoisonError::into_inner).0 > 0);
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
            let mut t = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
            t.resize(rows, cols);
            // 比分配时更宽: 历史行数无法在不丢内容的情况下缩减, 把实际占用记回, 之后新开的终端相应少分.
            z_session.history_bytes.fetch_max(t.scrollback * usize::from(cols) * 32, Ordering::Relaxed);
            z_session.sync_terminal_meta(&t, true);
        }
        if let Some(tx) = z_session.resize_tx.lock().unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            tx.send_replace((rows, cols));
        }
        Ok(json!({"rows":rows,"cols":cols}))
    }

    async fn write_terminal(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        ensure!(
            z_session.status.lock().unwrap_or_else(PoisonError::into_inner)
                .as_str()
                == "connected",
            "SSH会话尚未连接"
        );
        let z_data = required_string(&c_args, "data")?;
        ensure!(z_data.len() <= MAX_INPUT, "终端输入单次不能超过 16 KiB");
        let z_lease_id = {
            let mut z_user_input = z_session.last_user_input.lock().unwrap_or_else(PoisonError::into_inner);
            let mut z_lease_id = None;
            if c_actor == Actor::Mcp {
                ensure!(
                    z_user_input.is_none_or(|c_time| c_time.elapsed() >= Duration::from_millis(800)),
                    "用户正在输入, 请稍后再操作此终端"
                );
                let mut z_lease = z_session.lease.lock().unwrap_or_else(PoisonError::into_inner);
                // 授权检查在 session() 完成. 连续 AI 输入复用内部标识, 人工输入撤销排队数据.
                if z_lease.as_ref().is_none_or(|l| l.until <= Instant::now()) {
                    *z_lease = Some(Lease {
                        id: uuid::Uuid::new_v4().to_string(),
                        until: Instant::now(),
                    });
                }
                if let Some(z_current) = z_lease.as_mut() {
                    z_current.until = Instant::now() + Duration::from_secs(20);
                }
                z_lease_id = z_lease.as_ref().map(|l| l.id.clone());
            } else {
                *z_user_input = Some(Instant::now());
                *z_session.lease.lock().unwrap_or_else(PoisonError::into_inner) = None;
            }
            z_lease_id
        };
        let z_tx = {
            let l_tx = z_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner);
            // 界面带上发起输入时的终端代次; 期间终端已重开 (含 MCP 重开) 就不写入新终端.
            if let Some(l_gen) = c_args.get("terminal").and_then(Value::as_u64) {
                ensure!(l_gen == z_session.terminal_gen.load(Ordering::Acquire), "终端已重新打开, 之前的输入已取消");
            }
            l_tx.clone().context(if c_actor == Actor::Mcp {
                "该会话为仅文件连接, 终端未打开; 可用 run_command 执行命令"
            } else {
                "终端未打开, 可右键标签选择“重新连接终端”"
            })?
        };
        let z_input = TerminalInput {
            data: z_data.as_bytes().to_vec(),
            actor: c_actor,
            lease_id: z_lease_id,
            password: c_args.get("_password").and_then(Value::as_bool) == Some(true),
        };
        if c_actor == Actor::User {
            // 保留有界队列, 等待容量而不丢弃粘贴尾部或结束标记.
            z_tx.send(z_input).await.map_err(|_| anyhow::anyhow!("终端输入通道已关闭"))?;
        } else {
            z_tx.try_send(z_input).map_err(|_| anyhow::anyhow!("终端输入队列已满"))?;
        }
        // 输入已进入队列才更新, 被拒绝的请求不改变标记. 用户输入按顺序看结束时的状态;
        // MCP 自己输入的文字不算用户输入, 只有它提交或清空了这一行时才清除标记.
        // vim、less 等全屏程序里的按键不是命令行输入, 不计入.
        let z_alternate = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner).parser.screen().alternate_screen();
        let mut z_line = z_session.input_line.lock().unwrap_or_else(PoisonError::into_inner);
        if z_alternate {
            *z_line = (0, false, String::new());
        } else {
            line_pending(&mut z_line, z_data, c_actor == Actor::User);
        }
        drop(z_line);
        // 输入已进入该终端的发送队列 (按顺序发出); 发送前授权被撤销或终端关闭时剩余部分不再发送, 结果以 read_terminal 为准.
        Ok(json!({"queued": z_data.len()}))
    }

    // 向终端输入连接设置的管理员密码并回车. 密码只在本程序内取出写入终端, 不出现在 MCP 参数、返回值和操作记录中.
    async fn input_admin_password(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session_id = required_string(&c_args, "session_id")?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_conn = self.store.get(&z_session.connection.id)?;
        let mut z_data = match z_conn.admin_password {
            AdminPassword::None => bail!("此连接未设置管理员密码, 可在编辑连接中设置"),
            // 优先用本次登录实际使用的密码 (含连接时临时输入的), 其次是连接中保存的密码.
            AdminPassword::Login => {
                ensure!(z_conn.auth == AuthMethod::Password, "此连接不是密码登录, 管理员密码需单独设置");
                let l_login = match z_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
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
            let l_term = z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
            let l_screen = l_term.parser.screen();
            let l_row = usize::from(l_screen.cursor_position().0);
            l_screen.rows(0, screen_size(l_screen).1).nth(l_row).unwrap_or_default()
        };
        ensure!(password_prompt(&z_line), "终端当前不是密码提示, 未输入");
        if c_actor == Actor::Mcp {
            // 短时间内再次需要输入多半是密码错误, 交还用户处理, 避免触发锁定.
            let z_last = *z_session.admin_input.lock().unwrap_or_else(PoisonError::into_inner);
            ensure!(z_last.is_none_or(|c| c.elapsed() >= Duration::from_secs(15)), "距上次代填不足 15 秒, 可能密码错误, 请用户自行输入");
        }
        z_data.push('\r');
        // 带上密码标记: 写入任务真正发送前再核对一次密码提示 (排队期间提示可能已消失, 消失则不发送).
        self.write_terminal(json!({"session_id":z_session_id,"data":z_data.as_str(),"terminal":z_terminal,"_password":true}), c_actor).await?;
        if c_actor == Actor::Mcp {
            *z_session.admin_input.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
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
            let z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let z_tab = z_state.tabs.iter().find(|c| c.id == c_id).context("标签已关闭")?;
            (z_state.sessions.get(c_id).cloned(), z_tab.connection_id.clone())
        };
        // c_only_offline: 只处理已断开、失败或自动重连中的会话, 在线时不动它并返回 Skipped. 检查、授权和之后的摘除都针对取到的同一个对象.
        if c_only_offline && z_session.as_ref().is_some_and(|c| {
            let l_status = c.status.lock().unwrap_or_else(PoisonError::into_inner);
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
                ensure!(z_connection_id.and_then(|c| self.store.get(&c).ok()).is_some_and(|c| c.mcp_allowed), "此连接未授权 MCP");
            }
        }
        // 并发重连可能已在同一标签装入新会话: 只断开时不动它和它的任务; 关闭标签时连同新会话一并关闭.
        let (z_newer, z_removed) = {
            let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let z_newer = z_state.sessions.get(c_id).filter(|c| !z_session.as_ref().is_some_and(|l| Arc::ptr_eq(l, c))).cloned();
            // MCP 关闭标签时新会话的授权也要核对, 未授权就整体放弃, 不关闭用户的新连接.
            ensure!(
                !(c_close_tab && c_actor == Actor::Mcp && z_newer.as_ref().is_some_and(|c| !self.mcp_permitted(&c.connection))),
                "标签已重新连接, 请重试"
            );
            let z_removed = if z_newer.is_none() || c_close_tab {
                for z_task in z_state.tasks.values() {
                    if let Ok(mut z_task) = z_task.lock() {
                        if z_task.session_id == c_id && !(c_keep_transfers && matches!(z_task.kind.as_str(), "upload" | "download")) {
                            if let Some(z_cancel) = z_task.cancel.take() { let _ = z_cancel.send(()); }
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
            }
            (z_newer.filter(|_| c_close_tab), z_removed)
        };
        if let Some(z_newer) = &z_newer {
            close_session(z_newer, "disconnected", false, c_keep_transfers);
        }
        self.sync_monitors();
        for z_closed in z_session.iter().chain(z_newer.iter()) {
            let z_handle = z_closed.handle.lock().unwrap_or_else(PoisonError::into_inner).take();
            let z_socket = z_closed.socket.lock().unwrap_or_else(PoisonError::into_inner).take();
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
                    let _ = l_socket.stream.shutdown(std::net::Shutdown::Both);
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
        let z_task = self.task(z_task_id, c_actor)?;
        let z_deadline = Instant::now() + Duration::from_secs(z_wait);
        loop {
            {
                let l_task = z_task.lock().unwrap_or_else(PoisonError::into_inner);
                if matches!(l_task.status.as_str(), "completed" | "failed" | "cancelled") || Instant::now() >= z_deadline {
                    return Ok(serde_json::to_value(TaskView::from(&*l_task))?);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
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
                Err(err) if sftp_retryable(&err) => {
                    if let Some(l_raw) = l_operation.channel.and_then(|c| c.upgrade()) {
                        let l_link_key = drop_browse_sftp(&z_session, &l_raw);
                        if l_link_key != 0 {
                            mark_suspect_by_key(&z_session, l_link_key);
                        }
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
        let raw = self.browse_sftp(c_session, &z_handle).await?;
        c_operation.channel = Some(Arc::downgrade(&raw));
        // 请求尽量同时发出: 走代理时耗时取决于串行往返次数, 解析路径与打开目录并行, 各级上级目录也并行, 不随路径深度增加.
        // 放进独立任务: 外层被取消 (如 MCP 调用整体超时) 时仍会读完并关闭句柄, 复用的 SFTP 会话不会积累未关闭的目录句柄.
        // 读完先返回结果, 再关闭句柄; 名额到全部关闭才释放, 传输让出浏览通道时以此为准.
        let z_task_session = c_session.clone();
        let (z_result_tx, z_result_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _z_permit = z_permit;
            let (z_resolved, z_opened) = tokio::join!(
                resolve_remote_path(&raw, z_request.clone()),
                open_remote_directory(&raw, &z_task_session, z_request),
            );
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
                    .map(|c| tokio::spawn(read_tree_directory(raw.clone(), z_task_session.clone(), c)))
                    .collect::<Vec<_>>();
                let l_listed = read_remote_entries(&raw, &z_opened, z_dirs_only).await;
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
                .map(|c| tokio::spawn(close_remote_directory(raw.clone(), z_task_session.clone(), c)))
                .collect::<Vec<_>>();
            for l_task in z_closing {
                let _ = l_task.await;
            }
        });
        let (z_path, (mut entries, truncated, owner_ids), z_ancestors) = z_result_rx.await.context("读取目录任务异常")??;
        // 目录树只需子目录名, 上传"保留两者"只需已有文件名: 均不查属主和时间, 也不顶掉当前目录的补全槽位.
        // 读取期间标签已重连 (同一会话 ID 换了新连接): 旧连接的列表不再返回, 免得界面察觉重连前把它当新连接的列表启用文件操作.
        let z_current = || self.state.lock().unwrap_or_else(PoisonError::into_inner).sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, c_session));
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
            let mut l_slot = c_session.file_details.lock().unwrap_or_else(PoisonError::into_inner);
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
                    let mut l_slot = c_session.file_details.lock().unwrap_or_else(PoisonError::into_inner);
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
        // 浏览目录时后台静默预热独立传输连接, 下载起步即可直接走高速通道.
        if c_actor == Actor::User
            && c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).is_some()
            && c_session.can_prewarm_transfer()
        {
            let l_self = self.clone();
            let l_session = c_session.clone();
            tokio::spawn(async move {
                let _ = l_self.transfer_handle(&l_session, None).await;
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
        // 新建通道或借用独立连接上的浏览通道时仍持有 file_slot, 让出通道时可等查询结束.
        let z_cached = c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|c| c.1 == 0 && c.2.load(Ordering::Acquire))
            .map(|c| c.0.clone());
        let _z_permit;
        let z_sftp = match z_cached {
            Some(l_cached) => l_cached,
            None => {
                _z_permit = tokio::time::timeout(Duration::from_secs(15), c_session.file_slot.lock())
                    .await
                    .map_err(|_| anyhow::anyhow!("等待目录浏览通道超时"))?;
                self.browse_sftp(c_session, &c_session.ssh_handle()?).await?
            }
        };
        c_operation.channel = Some(Arc::downgrade(&z_sftp));
        let mut z_existing = Vec::new();
        for l_chunk in z_names.chunks(64) {
            let mut l_checks = l_chunk.iter().map(|l_name| {
                let l_sftp = &z_sftp;
                async move { remote_entry_exists(l_sftp, format!("{z_directory}/{l_name}")).await.map(|c| c.then_some(l_name)) }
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
                return Err(err);
            }
        }
        Ok(json!({"existing":z_existing}))
    }

    // 取目录读取的属主、时间补全结果, 只返回这两项, 界面就地更新, 不重读目录也不清空选择.
    async fn file_details(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_token = c_args.get("token").and_then(Value::as_u64).context("缺少 token")?;
        let (z_path, mut z_task) = z_session.file_details.lock().unwrap_or_else(PoisonError::into_inner)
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
        let (_z_permit, z_sftp) = self.lock_browse(c_session, c_operation).await?;
        let z_directory = resolve_remote_path(&z_sftp, z_parent.to_owned()).await?;
        ensure!(!z_directory.chars().any(char::is_control), "远端父目录返回的实际路径无效");
        let z_path = format!("{}/{z_name}", z_directory.trim_end_matches('/'));
        ensure!(z_path.len() <= 4096, "新路径过长");
        ensure!(!remote_entry_exists(&z_sftp, z_path.clone()).await?, "目标名称已存在");
        c_operation.write_started = true;
        if c_method == "create_directory" {
            tokio::time::timeout(
                Duration::from_secs(10),
                z_sftp.mkdir(
                    z_path.clone(),
                    russh_sftp::protocol::FileAttributes::default(),
                ),
            )
            .await
            .context("新建远端目录超时, 请刷新目录确认结果")??;
        } else {
            // 独占创建由服务器检查, 即使预检查后出现同名项也不覆盖.
            let z_flags = russh_sftp::protocol::OpenFlags::CREATE
                | russh_sftp::protocol::OpenFlags::WRITE
                | russh_sftp::protocol::OpenFlags::EXCLUDE;
            let z_file = tokio::time::timeout(
                Duration::from_secs(10),
                z_sftp.open(
                    z_path.clone(),
                    z_flags,
                    russh_sftp::protocol::FileAttributes::default(),
                ),
            )
            .await
            .context("新建远端文件超时, 请刷新目录确认结果")??;
            tokio::time::timeout(Duration::from_secs(3), z_sftp.close(z_file.handle))
                .await
                .context("空文件已创建, 关闭文件超时")?
                .context("空文件已创建, 关闭文件失败")?;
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
        let (_z_permit, z_sftp) = self.lock_browse(c_session, c_operation).await?;
        let z_attrs =
            tokio::time::timeout(Duration::from_secs(10), z_sftp.lstat(z_path.to_owned()))
                .await
                .context("检查远端文件超时")??;
        ensure!(!z_attrs.attrs.file_type().is_symlink(), "拒绝修改符号链接权限");
        let z_file_mode = z_attrs
            .attrs
            .permissions
            .context("远端文件未提供类型权限信息")?;
        let mut z_set_attrs = russh_sftp::protocol::FileAttributes::default();
        // 界面只编辑普通读写执行位, 保留未展示的文件类型及特殊权限位.
        z_set_attrs.permissions = Some((z_file_mode & 0o177000) | z_permissions as u32);
        c_operation.write_started = true;
        tokio::time::timeout(
            Duration::from_secs(10),
            z_sftp.setstat(z_path.to_owned(), z_set_attrs),
        )
        .await
        .context("修改远端权限超时")??;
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
        let (_z_permit, z_sftp) = self.lock_browse(c_session, c_operation).await?;
        ensure!(!remote_entry_exists(&z_sftp, z_new_path.clone()).await?, "目标名称已存在");
        c_operation.write_started = true;
        tokio::time::timeout(
            Duration::from_secs(10),
            z_sftp.rename(z_path.to_owned(), z_new_path.clone()),
        )
        .await
        .context("重命名远端文件超时")??;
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
        let (_z_permit, z_sftp) = self.lock_browse(c_session, c_operation).await?;
        c_operation.write_started = true;
        // 整体期限随项数增加; 到期后未开始的项标记为未处理.
        let z_deadline = tokio::time::Instant::now() + Duration::from_secs(30) + Duration::from_millis(100) * z_paths.len() as u32;
        let mut z_results = vec![Value::Null; z_paths.len()];
        let mut z_running = tokio::task::JoinSet::new();
        let mut z_next = 0;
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
                        let l_attrs = l_sftp.lstat(l_path.clone()).await?;
                        let l_kind = l_attrs.attrs.file_type();
                        if l_kind.is_dir() {
                            l_sftp.rmdir(l_path.clone()).await?;
                        } else if l_kind.is_symlink() || l_kind.is_file() {
                            l_sftp.remove(l_path.clone()).await?;
                        } else {
                            bail!("仅支持普通文件、符号链接或空目录")
                        }
                        Ok::<(), anyhow::Error>(())
                    };
                    let l_result = match tokio::time::timeout(l_remaining.min(Duration::from_secs(10)), l_operation).await {
                        Ok(Ok(())) => json!({"path":l_path,"success":true}),
                        Ok(Err(err)) => json!({"path":l_path,"success":false,"error":safe_error(&err.to_string())}),
                        Err(_) => json!({"path":l_path,"success":false,"error":"删除超时"}),
                    };
                    (i, l_result)
                });
            }
            if let Some(l_done) = z_running.join_next().await {
                let (i, l_result) = l_done.context("删除任务异常")?;
                z_results[i] = l_result;
            }
        }
        Ok(json!({"session_id":c_session.id,"results":z_results}))
    }

    async fn lock_browse<'a>(&self, c_session: &'a Arc<LiveSession>, c_operation: &mut BrowseOperation) -> Result<(tokio::sync::MutexGuard<'a, ()>, Arc<RawSftpSession>)> {
        // 与 list_files 一致增加 30 秒超时, 避免前序操作卡死导致新建/改名/删改永久挂起.
        let z_guard = tokio::time::timeout(Duration::from_secs(30), c_session.file_slot.lock())
            .await
            .map_err(|_| anyhow::anyhow!("等待其他文件操作完成超时"))?;
        let z_sftp = self.browse_sftp(c_session, &c_session.ssh_handle()?).await?;
        c_operation.channel = Some(Arc::downgrade(&z_sftp));
        Ok((z_guard, z_sftp))
    }

    // 快速删除: 由服务器执行 rm -rf, 可递归删除目录, 大量小文件时远快于逐项 SFTP 删除.
    // 路径经标准输入以 NUL 分隔交给 xargs, 不拼入命令行, 文件名中的空格、引号不会被 shell 解释.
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
        let mut z_input = Vec::new();
        for z_path in &z_paths {
            validate_remote_file_path(z_path)?;
            ensure!(z_path.starts_with('/'), "快速删除仅接受绝对路径");
            z_input.extend_from_slice(z_path.as_bytes());
            z_input.push(0);
        }
        // rm 只给出整体退出码, 无法区分单项成败; 失败时整批标记并附第一行错误.
        let z_error = exec_with_input(&z_session, "LC_ALL=C exec xargs -0 rm -rf --", &z_input, 300)
            .await
            .context("快速删除未完成, 服务器可能仍在删除, 请稍后刷新")?;
        let z_results = z_paths
            .iter()
            .map(|c| match &z_error {
                None => json!({"path":c,"success":true}),
                Some(l_error) => json!({"path":c,"success":false,"error":l_error}),
            })
            .collect::<Vec<_>>();
        Ok(json!({"session_id":z_session.id,"results":z_results}))
    }

    // 在同一目录创建副本: 目标名由界面按现有文件计算, cp -n 保证不覆盖已存在的文件.
    async fn copy_file(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(&c_args, c_actor)?;
        let z_source = required_string(&c_args, "path")?;
        let z_target = required_string(&c_args, "new_path")?;
        for z_path in [z_source, z_target] {
            validate_remote_file_path(z_path)?;
            ensure!(z_path.starts_with('/'), "仅接受绝对路径");
        }
        let z_input = format!("{z_source}\0{z_target}\0");
        if let Some(z_error) = exec_with_input(&z_session, "LC_ALL=C exec xargs -0 cp -a -n --", z_input.as_bytes(), 300).await? {
            bail!("创建副本失败: {z_error}");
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
            z_session.status.lock().unwrap_or_else(PoisonError::into_inner).as_str() == "connected",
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
            z_session.status.lock().unwrap_or_else(PoisonError::into_inner).as_str() == "connected",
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
        let mut z_task = z_task.lock().unwrap_or_else(PoisonError::into_inner);
        let z_requested = z_task.finished_at_ms.is_none() && z_task.cancel.take().is_some_and(|c| c.send(()).is_ok());
        Ok(json!({"cancel_requested":z_requested}))
    }

    fn get_task(&self, c_args: Value, c_actor: Actor) -> Result<Value> {
        let z_task = self.task(required_string(&c_args, "task_id")?, c_actor)?;
        let mut z_view = TaskView::from(&*z_task.lock().unwrap_or_else(PoisonError::into_inner));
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
        let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if z_state.tasks.len() == MAX_TASKS {
            let z_finished = z_state
                .tasks
                .iter()
                .filter_map(|(id, task)| {
                    task.lock().ok().and_then(|task| {
                        if matches!(task.status.as_str(), "completed" | "failed" | "cancelled") {
                            Some((task.created_at, id.clone()))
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
        let z_task = Arc::new(Mutex::new(Task {
            task_id: z_id.clone(),
            session_id: c_session.id.clone(),
            connection: c_session.connection.clone(),
            created_at_ms: epoch_ms(),
            created_at: Instant::now(),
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
            last_progress_at: Instant::now(),
            speed_samples: VecDeque::new(),
            directory: matches!(c_spec, TaskSpec::Transfer { directory: true, .. }),
            files_done: 0,
            files_failed: 0,
            files_total: 0,
            current: String::new(),
            file_bytes: 0,
            file_total: 0,
            base_bytes: 0,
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
        }));
        z_state.tasks.insert(z_id.clone(), z_task.clone());
        drop(z_state);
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
                .run_task(&c_session, &z_task, c_spec, &mut z_cancel_rx)
                .await;
            match z_run {
                Ok(()) => mark_task(&z_task, "completed", None),
                // 外层可能附加了连接断开原因, 按最内层判断是否为取消; 错误保留完整原因链 (含系统错误码), 便于判断失败原因.
                Err(err) => mark_task(
                    &z_task,
                    if err.root_cause().to_string() == "任务已取消" {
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

    // 已结束任务的输出合计不超过预算: 从最新的开始保留, 超出部分释放输出文字, 任务状态、退出码等保留.
    fn trim_task_outputs(&self) {
        let z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut z_done = z_state
            .tasks
            .values()
            .filter_map(|c| c.lock().ok().filter(|l| matches!(l.status.as_str(), "completed" | "failed" | "cancelled")).map(|l| (l.created_at, c.clone())))
            .collect::<Vec<_>>();
        z_done.sort_by_key(|c| std::cmp::Reverse(c.0));
        let mut z_kept = 0usize;
        for (_, l_task) in z_done {
            let Ok(mut l_task) = l_task.lock() else { continue };
            z_kept += l_task.stdout.len() + l_task.stderr.len() + l_task.transfer_diagnostics.as_ref().map_or(0, |(_, c)| c.len());
            if z_kept > TASK_OUTPUT_BUDGET && !(l_task.stdout.is_empty() && l_task.stderr.is_empty() && l_task.transfer_diagnostics.is_none()) {
                l_task.stdout = "(输出已释放: 只保留最近任务的输出)".into();
                l_task.stderr = String::new();
                l_task.transfer_diagnostics = None;
            }
        }
    }

    async fn run_task(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_spec: TaskSpec,
        c_cancel: &mut oneshot::Receiver<()>,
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
                    _ = &mut *c_cancel => bail!("任务已取消"),
                    z_result = open_channel(&z_handle, 15) => ClosingChannel(Some(z_result.context("打开命令通道超时")?)),
                };
                let z_started = tokio::select! {
                    biased;
                    _ = &mut *c_cancel => false,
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
                            _ = &mut *c_cancel => break Ok(false),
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
                let mut z_active_guard = ActiveTransferGuard::enter(c_session);
                let mut z_session = c_session.clone();
                if directory {
                    self.run_directory_transfer(&mut z_session, &mut z_active_guard, c_task, upload, local, remote, overwrite, c_cancel).await
                } else {
                    self.transfer_file(&mut z_session, Some(&mut z_active_guard), c_task, upload, local, remote, overwrite, c_cancel, None).await
                }
            }
        }
    }

    // 传输一个文件, 网络中断时自动重连续传; 标签重连后 c_session 换成新会话, 文件夹任务的后续文件沿用.
    // c_parallel: 文件夹 3 路并发小文件批传入单文件进度协调器, 实时原子上报在途字节并维持重试态覆盖建连期.
    async fn transfer_file(
        self: &Arc<Self>,
        c_session: &mut Arc<LiveSession>,
        mut c_active_guard: Option<&mut ActiveTransferGuard>,
        c_task: &Arc<Mutex<Task>>,
        upload: bool,
        local: PathBuf,
        remote: String,
        overwrite: bool,
        c_cancel: &mut oneshot::Receiver<()>,
        c_parallel: Option<Arc<ParallelFileProgress>>,
    ) -> Result<()> {
        let z_part = PartOwner::new(&remote);
        let z_committing = AtomicBool::new(false);
        // 标记当前是否正处于分段多连接下载阶段: 取消时需先广播停止信号并短等待单写盘任务释放 OS 文件句柄,
        // 确保 Windows 下 .hipssh-part 句柄已彻底关闭再执行删除.
        let z_segmented_active = AtomicBool::new(false);
        // 断点状态 (上传与单流下载用连续前缀 offset; 分段下载额外保留已完成并 flush 的区间位图 completed_ranges).
        let mut z_resume = TransferResume::default();
        // (会话, 远端句柄, 流中止句柄, 是否已进入数据写入阶段): 取消或写入脏流时立即截断并另开干净通道清理.
        let mut z_remote_part: Option<(Arc<RawSftpSession>, Option<String>, SftpAbort, bool)> = None;
        let mut z_failures = 0u32;
        let mut z_fast_switched = false;
        let z_result = loop {
            let l_before = z_resume.completed_bytes();
            let mut l_link_used = None;
            let mut l_reused_idle = false;
            let (l_stop_tx, l_stop_rx) = tokio::sync::watch::channel(false);
            let mut l_transfer = Box::pin(self.run_transfer(
                c_session,
                c_task,
                upload,
                local.clone(),
                remote.clone(),
                overwrite,
                &z_part,
                &z_committing,
                &z_segmented_active,
                l_stop_rx,
                &mut z_resume,
                &mut l_link_used,
                &mut l_reused_idle,
                &mut z_remote_part,
                c_parallel.as_ref(),
            ));
            // 进入提交阶段 (改名落盘) 后取消不再中断: 提交会照常完成, 等它结束才能如实报告结果并刷新目录.
            // 分段下载取消时先通过 l_stop_tx 通知所有 worker 与本地单写盘任务立刻中止并关闭文件句柄.
            let l_result = tokio::select! {
                biased;
                _ = &mut *c_cancel => {
                    if z_committing.load(Ordering::Acquire) {
                        l_transfer.as_mut().await
                    } else if z_segmented_active.load(Ordering::Acquire) {
                        let _ = l_stop_tx.send(true);
                        let _ = tokio::time::timeout(Duration::from_secs(3), l_transfer.as_mut()).await;
                        Err(anyhow::anyhow!("任务已取消"))
                    } else {
                        Err(anyhow::anyhow!("任务已取消"))
                    }
                }
                r = &mut l_transfer => r,
            };
            drop(l_transfer);
            let Err(err) = l_result else { break Ok(()) };
            // 取消、提交阶段出错 (临时文件已归提交处理) 和服务器明确拒绝、本地读写等非网络错误不重试.
            if !sftp_retryable(&err) {
                break Err(err);
            }
            let err = transfer_error(err, l_link_used.as_ref());
            if z_committing.load(Ordering::Acquire) {
                // 单文件提交不可确认错不带 TransferDirectoryFatal, 不连坐中止剩余目录 (F3).
                break Err(err);
            }
            let l_channel_refused = channel_open_refused(&err);
            if !l_channel_refused {
                mark_suspect(c_session, l_link_used.as_ref());
            }
            // 从空闲池复用的旧会话在首包 (0 进度前) 遇到网络错误, 多为代理静默掐断的半开句柄:
            // 跳过首次 2 秒退避立即换新连接重试一次 (每文件至多 1 次, 防止热循环).
            if l_reused_idle && !z_resume.has_progress() && !z_fast_switched && !l_channel_refused {
                z_fast_switched = true;
                if let Some((_, _, l_abort, _)) = z_remote_part.take() {
                    l_abort.abort();
                }
                continue;
            }
            // 本次有新进度就重新计数: 长时间传输中偶发的多次中断都能恢复, 连续失败才放弃.
            if z_resume.completed_bytes() > l_before {
                z_failures = 0;
            }
            z_failures += 1;
            // ChannelOpenFailure 已在 open_transfer_raw 内降级配额与排队等待: 若仍拒绝至多短重试 1 次即收口,
            // 不空烧 10 轮 (~210s), 且不带 TransferDirectoryFatal 避免连坐中止整批目录 (F2).
            if l_channel_refused && z_failures >= 2 {
                break Err(err);
            }
            if z_failures > TRANSFER_RETRIES {
                break Err(err.context(TransferDirectoryFatal(format!("自动重连 {TRANSFER_RETRIES} 次仍失败"))));
            }
            // 重试前立即中止并释放旧通道, 兼容单通道服务器并停止排空残余写队列.
            if let Some((_, _, l_abort, _)) = z_remote_part.take() {
                l_abort.abort();
            }
            if let Err(l_stop) = self.retry_wait(c_session, c_active_guard.as_deref_mut(), c_task, err, z_failures, c_cancel, c_parallel.as_ref()).await {
                break Err(l_stop);
            }
        };
        let z_cancelled = z_result.as_ref().is_err_and(|e| e.root_cause().to_string() == "任务已取消");
        // 失败或取消时只清理确认由本任务创建的临时文件 (取消会直接丢弃传输过程, 只能在此处理); 创建仍在进行时稍等它出结果.
        // 上传取消或已开始写数据时立即截断塞满待发块的旧写流, 另开干净通道执行 remove (F10).
        let mut z_leftover = Vec::new();
        let z_state = if z_result.is_err() { z_part.abandon().await } else { PART_NONE };
        if z_state == PART_OWNED {
            let l_tag = z_part.tag(c_task);
            let l_removed = tokio::time::timeout(Duration::from_secs(10), async {
                if upload {
                    let l_path = part_name(&remote, &l_tag);
                    if let Some((l_raw, l_handle, l_abort, l_write_dirty)) = z_remote_part.take() {
                        if z_cancelled || l_write_dirty {
                            // 立即截断旧写流并关闭 SSH 通道, 不再空耗待发队列中的 ~1.5 MiB 尾包.
                            l_abort.abort();
                            drop(l_raw);
                        } else if remove_remote_part(&l_raw, l_path.clone(), l_handle).await {
                            return true;
                        } else {
                            l_abort.abort();
                            drop(l_raw);
                        }
                    }
                    match self.open_transfer_raw(c_session, c_task, None, false).await {
                        Ok(l_clean) => {
                            let mut l_ok = remove_remote_part(&l_clean.raw, l_path.clone(), None).await;
                            if !l_ok {
                                // 若对端 (如 Windows OpenSSH) 仍在处理旧通道关闭, 稍等 1 RTT 再删一次.
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                l_ok = remove_remote_part(&l_clean.raw, l_path, None).await;
                            }
                            if l_ok && let Some((l_link, l_alive)) = l_clean.dedicated_link {
                                put_idle_sftp(c_session, l_link, l_alive, l_clean.abort, (l_clean.raw, l_clean.version));
                            } else {
                                l_clean.abort.abort();
                            }
                            l_ok
                        }
                        Err(_) => false,
                    }
                } else {
                    let l_path = local_part_path(&local, &l_tag);
                    match retry_local_file_change(|| tokio::fs::remove_file(&l_path)).await {
                        Ok(()) => true,
                        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
                    }
                }
            }).await.unwrap_or(false);
            if !l_removed {
                z_leftover.push(l_tag);
            }
        } else if let Some((_, _, l_abort, _)) = z_remote_part.take() {
            if z_result.is_err() {
                l_abort.abort();
            }
        }
        // 创建结果始终未能确认 (不能确认归属, 不删除) 或清理失败的临时文件可能遗留, 在任务结果里写明位置供用户核对.
        // 按交接时的快照判断, 之后状态再变 (迟到的创建自行删除) 也照样报告.
        let mut z_unknown = z_part.unknown_tags(c_task, matches!(z_state, PART_PENDING | PART_UNKNOWN));
        z_unknown.append(&mut z_leftover);
        if z_unknown.is_empty() {
            return z_result;
        }
        let z_paths = z_unknown
            .iter()
            .map(|c| if upload { part_name(&remote, c) } else { local_part_path(&local, c).display().to_string() })
            .collect::<Vec<_>>()
            .join(", ");
        let z_note = format!("临时文件创建结果未知或清理失败, 可能遗留: {z_paths}");
        if z_result.is_ok() {
            directory_note(&mut c_task.lock().unwrap_or_else(PoisonError::into_inner).stderr, z_note.clone());
        }
        z_result.map_err(|err| err.context(z_note))
    }

    // 网络错误后按次数退避等待, 再按需改用重连后的会话; 返回错误表示不再重试 (取消、换了服务器或账号、MCP 授权撤销).
    async fn retry_wait(
        &self,
        c_session: &mut Arc<LiveSession>,
        mut c_active_guard: Option<&mut ActiveTransferGuard>,
        c_task: &Arc<Mutex<Task>>,
        c_err: anyhow::Error,
        c_failures: u32,
        c_cancel: &mut oneshot::Receiver<()>,
        c_parallel: Option<&Arc<ParallelFileProgress>>,
    ) -> Result<()> {
        let z_err_text = safe_error(&format!("{c_err:#}"));
        // 并发批重试态覆盖退避等待与后续重连建连全过程, 直到下一轮 run_transfer 成功进入数据阶段才清除 (F12).
        if let Some(l_p) = c_parallel {
            l_p.set_retrying(true);
        }
        if c_parallel.is_none_or(|c| c.sync.all_retrying()) {
            mark_task(c_task, "retrying", Some(z_err_text));
        } else if let Ok(mut t) = c_task.lock() {
            // 并发批中仍有其余健康子任务在传输: 保留 running 状态不打断进度条与速率, 仅累加诊断记录.
            t.transfer_retries += 1;
            t.last_transfer_error = Some(z_err_text);
        }
        // 等待逐次加长 (2、4、8、16 秒, 之后每 30 秒), 合计约 4 分钟; 等待期间可取消.
        let z_wait = Duration::from_secs((1u64 << c_failures.min(5)).min(30));
        tokio::select! {
            biased;
            _ = &mut *c_cancel => bail!("任务已取消"),
            _ = tokio::time::sleep(z_wait) => {}
        }
        // 标签已重连: 只在仍是同一服务器和登录身份时改用新会话, MCP 任务还要求新连接仍有授权.
        // 重连过程中旧会话已移除、新会话尚未登记时沿用旧会话, 本次失败后继续等待.
        let z_current = self.state.lock().unwrap_or_else(PoisonError::into_inner).sessions.get(&c_session.id).cloned();
        // 新会话的主机指纹在握手完成后才有: 尚未确认时本轮仍沿用旧会话, 下次失败后再判断.
        let z_print = |c: &LiveSession| c.host_fingerprint.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(z_current) = z_current.filter(|c| c.link > c_session.link && z_print(c).is_some()) {
            // 同一地址和账号也可能换了一台机器 (指纹不同): 续传数据来自不同服务器会拼出错误的文件, 不能续传.
            if z_print(&z_current) != z_print(c_session) {
                return Err(c_err.context(TransferDirectoryFatal("标签已重新连接, 服务器主机指纹与原连接不同, 无法续传".into())));
            }
            let (z_same, z_mcp) = {
                let l_task = c_task.lock().unwrap_or_else(PoisonError::into_inner);
                let (l_old, l_new) = (&l_task.connection, &z_current.connection);
                let l_is_mcp = l_task.source == "mcp";
                // 已验证服务器主机指纹、连接 ID、主机、端口与账号一致: 用户手动切换代理重连同一服务器允许无缝续传; MCP 仍由 mcp_permitted 校验代理与授权.
                let l_same = l_old.id == l_new.id
                    && l_old.host == l_new.host
                    && l_old.port == l_new.port
                    && l_old.username == l_new.username
                    && (!l_is_mcp || l_old.proxy_id == l_new.proxy_id);
                (l_same, l_is_mcp)
            };
            if !z_same {
                return Err(c_err.context(TransferDirectoryFatal("标签已重新连接到其他服务器或账号, 无法续传".into())));
            }
            if z_mcp && !self.mcp_permitted(&z_current.connection) {
                return Err(c_err.context(TransferDirectoryFatal("MCP 授权已撤销".into())));
            }
            if let Some(l_guard) = c_active_guard.as_deref_mut() {
                l_guard.switch(&z_current);
            }
            *c_session = z_current;
        }
        // 并发批下若其余子任务已在 running 中, 不退回 preparing 覆盖共享状态; 仍保留 retrying 直到建连恢复.
        if c_parallel.is_none() {
            mark_task(c_task, "preparing", None);
        }
        Ok(())
    }

    // 文件夹占一个任务: 先扫描并建好目录结构, 再逐个文件走单文件传输 (临时文件、续传、自动重连都相同), 不受任务队列上限影响.
    // 独立连接可用且未被通道配额降级时, 对连续小文件 (<= 1 MiB) 启用受控并发流水线, 消除高 RTT 下逐个文件往返放大;
    // 大文件 (> 1 MiB)、通道降级或退回主连接时自动保持单路顺序跑满滑窗. 单个文件失败不影响其余文件, 结束时汇总.
    async fn run_directory_transfer(
        self: &Arc<Self>,
        c_session: &mut Arc<LiveSession>,
        c_active_guard: &mut ActiveTransferGuard,
        c_task: &Arc<Mutex<Task>>,
        c_upload: bool,
        c_local: PathBuf,
        c_remote: String,
        c_overwrite: bool,
        c_cancel: &mut oneshot::Receiver<()>,
    ) -> Result<()> {
        // 扫描和建目录阶段的网络中断同样退避重试; 上传的根目录若已由本任务建好, 重试时不当作"已存在".
        let mut z_root_made = ROOT_NONE;
        let mut z_failures = 0u32;
        let (z_files, z_notes, z_failed_dirs) = loop {
            let mut l_link_used = None;
            let l_result = tokio::select! {
                biased;
                _ = &mut *c_cancel => bail!("任务已取消"),
                l_result = self.prepare_directory(c_session, c_task, c_upload, &c_local, &c_remote, c_overwrite, &mut z_root_made, &mut l_link_used) => l_result,
            };
            let err = match l_result {
                Ok(l_prepared) => break l_prepared,
                Err(err) => err,
            };
            if !sftp_retryable(&err) {
                return Err(err);
            }
            let err = transfer_error(err, l_link_used.as_ref());
            z_failures += 1;
            let l_refused = channel_open_refused(&err);
            if l_refused && z_failures >= 2 {
                return Err(err);
            }
            if z_failures > TRANSFER_RETRIES {
                return Err(err.context(TransferDirectoryFatal(format!("自动重连 {TRANSFER_RETRIES} 次仍失败"))));
            }
            if !l_refused {
                mark_suspect(c_session, l_link_used.as_ref());
            }
            self.retry_wait(c_session, Some(c_active_guard), c_task, err, z_failures, c_cancel, None).await?;
        };
        {
            let mut l_task = c_task.lock().unwrap_or_else(PoisonError::into_inner);
            l_task.files_total = z_files.len() as u64;
            l_task.total = Some(z_files.iter().map(|c| c.2).sum());
            l_task.stderr = z_notes;
        }
        mark_task(c_task, "running", None);
        let mut z_failed = 0;
        let mut z_first_error = String::new();
        let mut z_queue: VecDeque<(PathBuf, String, u64)> = z_files.into();
        while !z_queue.is_empty() {
            let l_allow_parallel = c_session.transfer_small_file_concurrency() > 1
                && c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).is_some()
                && !c_task.lock().is_ok_and(|c| c.via_main_link);
            let l_parallel_small = l_allow_parallel
                && z_queue.len() >= 2
                && z_queue[0].2 <= DIR_SMALL_FILE_LIMIT
                && z_queue[1].2 <= DIR_SMALL_FILE_LIMIT;
            if l_parallel_small {
                let mut l_batch: VecDeque<(PathBuf, String, u64)> = VecDeque::new();
                while l_batch.len() < 24
                    && z_queue.front().is_some_and(|c| c.2 <= DIR_SMALL_FILE_LIMIT)
                {
                    if let Some(l_item) = z_queue.pop_front() {
                        l_batch.push_back(l_item);
                    }
                }
                let mut l_running = tokio::task::JoinSet::new();
                let mut l_cancels: HashMap<usize, oneshot::Sender<()>> = HashMap::new();
                let l_batch_sync = Arc::new(ParallelBatchSync::default());
                let mut l_job_id = 0usize;
                let mut l_fatal: Option<anyhow::Error> = None;
                let mut l_cancelled = false;
                // 批启动刷新测速时间锚点, 避免跨大文件或断连重试沿用陈旧起点压扁恢复速率.
                c_task.lock().unwrap_or_else(PoisonError::into_inner).last_progress_at = Instant::now();
                while !l_batch.is_empty() || !l_running.is_empty() {
                    let l_concurrency = c_session.transfer_small_file_concurrency();
                    let l_can_spawn = !l_cancelled
                        && l_fatal.is_none()
                        && l_concurrency > 1
                        && !c_task.lock().is_ok_and(|c| c.via_main_link);
                    while l_can_spawn && l_running.len() < l_concurrency {
                        if c_task.lock().unwrap_or_else(PoisonError::into_inner).cancel.is_none() {
                            l_cancelled = true;
                            cancel_all(&mut l_cancels);
                            break;
                        }
                        let Some((l_local, l_remote, l_size)) = l_batch.pop_front() else {
                            break;
                        };
                        let l_name = l_remote[c_remote.len() + 1..].to_owned();
                        {
                            let mut l_task = c_task.lock().unwrap_or_else(PoisonError::into_inner);
                            l_task.current = l_name.clone();
                            l_task.file_bytes = 0;
                            l_task.file_total = l_size;
                        }
                        let (l_tx, mut l_rx) = oneshot::channel();
                        let l_id = l_job_id;
                        l_job_id += 1;
                        l_cancels.insert(l_id, l_tx);
                        let l_self = self.clone();
                        let mut l_sess = c_session.clone();
                        let l_task = c_task.clone();
                        let l_progress = l_batch_sync.enter_worker();
                        l_running.spawn(async move {
                            let l_res = l_self
                                .transfer_file(
                                    &mut l_sess,
                                    None,
                                    &l_task,
                                    c_upload,
                                    l_local,
                                    l_remote,
                                    c_overwrite,
                                    &mut l_rx,
                                    Some(l_progress.clone()),
                                )
                                .await;
                            (l_id, l_name, l_size, l_sess, l_progress, l_res)
                        });
                    }
                    // 期间退回主连接或通道配额实时降级为 1 路时, 把未派发的小文件放回队列头部改走单路串行复用.
                    if !l_can_spawn && !l_batch.is_empty() && !l_cancelled && l_fatal.is_none() {
                        while let Some(l_item) = l_batch.pop_back() {
                            z_queue.push_front(l_item);
                        }
                    }
                    if l_running.is_empty() {
                        break;
                    }
                    let l_done = if l_cancelled {
                        l_running.join_next().await
                    } else {
                        tokio::select! {
                            biased;
                            _ = &mut *c_cancel => {
                                l_cancelled = true;
                                cancel_all(&mut l_cancels);
                                continue;
                            }
                            l_next = l_running.join_next() => l_next,
                        }
                    };
                    let Some(l_joined) = l_done else { break; };
                    let (l_id, l_name, l_size, l_sess, l_progress, l_res) = l_joined.context("文件夹并发传输任务异常")?;
                    l_cancels.remove(&l_id);
                    // 并发子任务可能乱序返回, 仅按会话代次单调升级, 避免旧会话倒退覆盖新会话, 并同步迁移活跃传输计数.
                    if l_sess.link > c_session.link {
                        c_active_guard.switch(&l_sess);
                        *c_session = l_sess;
                    }
                    // 仅对真正耗尽重试的链路失败或取消中止整批; 单文件提交异常或通道限额拒绝不连坐其余文件 (F2/F3).
                    if let Err(err) = &l_res && is_directory_fatal_error(err) {
                        l_progress.take_accounted();
                        if l_fatal.is_none() {
                            cancel_all(&mut l_cancels);
                            l_fatal = l_res.err();
                        }
                        continue;
                    }
                    let mut l_task = c_task.lock().unwrap_or_else(PoisonError::into_inner);
                    l_progress.take_accounted();
                    match l_res {
                        Ok(()) => {
                            let l_actual = l_progress.actual_total().unwrap_or(l_size);
                            l_task.total = l_task.total.map(|c| c.saturating_sub(l_size).saturating_add(l_actual));
                            l_task.base_bytes += l_actual;
                            l_task.files_done += 1;
                            let l_bytes = l_task.base_bytes.saturating_add(l_batch_sync.inflight_bytes());
                            l_task.bytes = l_bytes;
                            l_task.total = l_task.total.map(|c| c.max(l_bytes));
                            ensure_task_running_locked(&mut l_task);
                            if l_actual > 0 {
                                let l_now = Instant::now();
                                if l_task.speed_samples.is_empty()
                                    || l_task.speed_samples.back().is_some_and(|&(_, l_b)| l_bytes < l_b)
                                {
                                    let l_anchor = l_task.last_progress_at;
                                    l_task.speed_samples.clear();
                                    l_task.speed_bytes_per_sec = 0;
                                    l_task.speed_samples.push_back((
                                        l_anchor,
                                        l_bytes.saturating_sub(l_actual),
                                    ));
                                }
                                sample_transfer_speed(&mut l_task, l_bytes, l_now);
                            }
                        }
                        Err(err) => {
                            let l_error = safe_error(&format!("{err:#}"));
                            directory_note(&mut l_task.stderr, format!("失败 {l_name}: {l_error}"));
                            if z_failed == 0 {
                                z_first_error = l_error;
                            }
                            z_failed += 1;
                            l_task.files_failed += 1;
                            l_task.total = l_task.total.map(|c| c.saturating_sub(l_size));
                            let l_bytes = l_task.base_bytes.saturating_add(l_batch_sync.inflight_bytes());
                            if l_bytes < l_task.bytes {
                                l_task.speed_samples.clear();
                                l_task.speed_bytes_per_sec = 0;
                                l_task.last_progress_at = Instant::now();
                            }
                            l_task.bytes = l_bytes;
                        }
                    }
                }
                if l_cancelled {
                    bail!("任务已取消");
                }
                if let Some(err) = l_fatal {
                    return Err(err);
                }
                mark_task(c_task, "running", None);
                continue;
            }

            let Some((z_local, z_remote, z_size)) = z_queue.pop_front() else {
                break;
            };
            let z_name = z_remote[c_remote.len() + 1..].to_owned();
            {
                let mut l_task = c_task.lock().unwrap_or_else(PoisonError::into_inner);
                // 提交阶段收到的取消不打断当时的文件, 但接收端已被消耗不能再等待; 发送端被取走即表示已请求取消.
                ensure!(l_task.cancel.is_some(), "任务已取消");
                l_task.current = z_name.clone();
                l_task.file_bytes = 0;
                l_task.file_total = z_size;
            }
            let l_result = self.transfer_file(c_session, Some(c_active_guard), c_task, c_upload, z_local, z_remote, c_overwrite, c_cancel, None).await;
            if let Err(err) = &l_result && is_directory_fatal_error(err) {
                return l_result;
            }
            {
                let mut l_task = c_task.lock().unwrap_or_else(PoisonError::into_inner);
                match l_result {
                    Ok(()) => {
                        let l_actual = l_task.file_total;
                        l_task.total = l_task.total.map(|c| c.saturating_sub(z_size).saturating_add(l_actual));
                        l_task.base_bytes += l_actual;
                        l_task.files_done += 1;
                    }
                    Err(err) => {
                        let l_error = safe_error(&format!("{err:#}"));
                        directory_note(&mut l_task.stderr, format!("失败 {z_name}: {l_error}"));
                        if z_failed == 0 {
                            z_first_error = l_error;
                        }
                        z_failed += 1;
                        l_task.files_failed += 1;
                        l_task.total = l_task.total.map(|c| c.saturating_sub(z_size));
                        // 进度回退至 base_bytes 时同步清空测速样本, 避免下一批小文件采样与旧高点相减下溢.
                        l_task.speed_samples.clear();
                        l_task.speed_bytes_per_sec = 0;
                    }
                }
                l_task.bytes = l_task.base_bytes;
            }
            // 失败的文件可能停在准备或重连状态.
            mark_task(c_task, "running", None);
        }
        if z_failed_dirs != 0 {
            bail!("{z_failed_dirs} 个目录创建失败, {z_failed} 个文件传输失败, 详见错误输出");
        }
        ensure!(z_failed == 0, "{z_failed} 个文件传输失败, 其余文件已完成, 详见错误输出. 首个错误: {z_first_error}");
        Ok(())
    }

    // 扫描文件夹并建好目标目录结构, 返回文件列表 (本机路径, 远端路径, 大小) 与跳过项说明.
    // 符号链接不跟随, 避免循环和传出所选目录; 下载时目标的上级目录已由用户选定.
    async fn prepare_directory(
        &self,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_upload: bool,
        c_local: &Path,
        c_remote: &str,
        c_overwrite: bool,
        c_root_made: &mut u8,
        c_link_used: &mut Option<SshLink>,
    ) -> Result<(Vec<(PathBuf, String, u64)>, String, usize)> {
        use russh_sftp::{client::error::Error as SftpError, protocol::FileAttributes};
        if c_upload {
            let (l_local, l_remote, l_task) = (c_local.to_path_buf(), c_remote.to_owned(), c_task.clone());
            let (z_dirs, mut z_files, mut z_notes) = tokio::task::spawn_blocking(move || scan_local_directory(&l_local, &l_remote, &l_task))
                .await
                .context("扫描本地文件夹异常")??;
            // 建完目录后若是独立连接上的会话则放回 idle_upload, 首个文件直接复用省去再开通道和初始化往返;
            // 主连接或仅允许单通道的服务器仍会按需释放或让出通道.
            let z_sftp = self.open_transfer_raw(c_session, c_task, Some(c_link_used), false).await?;
            let (z_raw, z_version, z_link, z_abort) = (z_sftp.raw, z_sftp.version, z_sftp.dedicated_link, z_sftp.abort);
            let mut z_dirs_iter = z_dirs.into_iter();
            if let Some(z_root) = z_dirs_iter.next() {
                // 根目录的创建结果 (见 run_directory_transfer): 超时或断线时结果未知, 记下以便重试时如实提示.
                let mut z_unknown = || {
                    if *c_root_made == ROOT_NONE {
                        *c_root_made = ROOT_UNKNOWN;
                    }
                };
                // 超时保留原错误类型, 外层据此按网络错误重试.
                let l_made = match tokio::time::timeout(Duration::from_secs(15), z_raw.mkdir(z_root.clone(), FileAttributes::default())).await {
                    Ok(l_made) => l_made,
                    Err(err) => {
                        z_unknown();
                        return Err(anyhow::Error::new(err).context("新建远端目录超时"));
                    }
                };
                if let Err(err) = l_made {
                    // 超时、连接中断等非服务器明确答复的错误保留原类型返回, 由外层按网络错误重试.
                    if !sftp_definite(&err) {
                        z_unknown();
                        return Err(anyhow::Error::from(err).context("新建远端目录失败"));
                    }
                    // 未确认覆盖时根目录必须由本任务新建 (含之前中断的尝试), 不合并到已有目录.
                    // 之前的尝试创建结果未知时, 已存在的目录可能就是本任务建的, 如实提示由用户核对.
                    ensure!(
                        c_overwrite || *c_root_made == ROOT_MADE,
                        "{}: {err}",
                        if *c_root_made == ROOT_UNKNOWN {
                            "远端根目录在之前的中断中创建结果未知, 现已存在, 请核对后重试"
                        } else {
                            "远端目标已存在或无法创建"
                        }
                    );
                    let l_exists = match tokio::time::timeout(Duration::from_secs(15), z_raw.lstat(z_root)).await.context("检查远端目录超时")? {
                        Ok(l_attrs) => l_attrs.attrs.file_type().is_dir(),
                        Err(l_err) if sftp_definite(&l_err) => false,
                        Err(l_err) => return Err(anyhow::Error::from(l_err).context("检查远端目录失败")),
                    };
                    ensure!(l_exists, "新建远端目录失败: {err}");
                } else {
                    *c_root_made = ROOT_MADE;
                }
            }
            // 子目录按路径深度分层, 每层最多 16 并发创建. 父目录未就位的分支不再发请求.
            let mut z_ready = HashSet::from([c_remote.to_owned()]);
            let mut z_failed = 0;
            let mut z_layers: std::collections::BTreeMap<usize, Vec<String>> = std::collections::BTreeMap::new();
            for l_dir in z_dirs_iter {
                let l_depth = l_dir.bytes().filter(|c| *c == b'/').count();
                z_layers.entry(l_depth).or_default().push(l_dir);
            }
            for (_, l_layer) in z_layers {
                for l_chunk in l_layer.chunks(16) {
                    let mut l_jobs = tokio::task::JoinSet::new();
                    for l_dir in l_chunk {
                        if !l_dir.rsplit_once('/').is_some_and(|(c, _)| z_ready.contains(c)) {
                            continue;
                        }
                        let (l_raw, l_dir) = (z_raw.clone(), l_dir.clone());
                        l_jobs.spawn(async move {
                            let l_made = tokio::time::timeout(Duration::from_secs(15), l_raw.mkdir(l_dir.clone(), FileAttributes::default()))
                                .await
                                .map_err(|err| anyhow::Error::new(err).context("新建远端目录超时"))?;
                            let Err(err) = l_made else {
                                return Ok((l_dir, None));
                            };
                            if !sftp_definite(&err) {
                                return Err(anyhow::Error::from(err).context("新建远端目录失败"));
                            }
                            // 允许使用已有的真实目录, 避免沿符号链接写入目标树之外.
                            let l_exists = match tokio::time::timeout(Duration::from_secs(15), l_raw.lstat(l_dir.clone())).await.context("检查远端目录超时")? {
                                Ok(l_attrs) => l_attrs.attrs.file_type().is_dir(),
                                Err(l_err) if sftp_definite(&l_err) => false,
                                Err(l_err) => return Err(anyhow::Error::from(l_err).context("检查远端目录失败")),
                            };
                            let l_note = (!l_exists).then(|| format!("失败 {l_dir}: 新建目录失败: {err}"));
                            Ok((l_dir, l_note))
                        });
                    }
                    let mut l_error: Option<anyhow::Error> = None;
                    for l_done in l_jobs.join_all().await {
                        match l_done {
                            Ok((_, Some(l_note))) => {
                                z_failed += 1;
                                directory_note(&mut z_notes, l_note);
                            }
                            Ok((l_dir, None)) => { z_ready.insert(l_dir); }
                            Err(err) => { l_error.get_or_insert(err); }
                        }
                    }
                    if let Some(err) = l_error {
                        return Err(err);
                    }
                }
            }
            if let Some((l_link, l_alive)) = z_link {
                put_idle_sftp(c_session, l_link, l_alive, z_abort, (z_raw, z_version));
            }
            z_files.retain(|c| c.1.rsplit_once('/').is_some_and(|(l_parent, _)| z_ready.contains(l_parent)));
            return Ok((z_files, z_notes, z_failed));
        }
        const MAX_DIRECTORY_DEPTH: usize = 64;
        const DIR_SCAN_CONCURRENCY: usize = 8;
        let z_sftp = self.open_transfer_raw(c_session, c_task, Some(c_link_used), false).await?;
        let (z_raw, z_version, z_link, z_abort) = (z_sftp.raw, z_sftp.version, z_sftp.dedicated_link, z_sftp.abort);
        let mut z_files = Vec::new();
        let mut z_notes = String::new();
        // 记录 (深度, 本地路径): 并发扫描完成后先按深度/父先子后排序再批量创建本地子目录, 杜绝乱序跳过子目录 (OPT4).
        let mut z_dirs: Vec<(usize, PathBuf)> = Vec::new();
        let mut z_queue: VecDeque<(String, PathBuf, usize)> = VecDeque::new();
        let mut z_clean = true;

        // 统一解析单个目录的远端条目并校验符号链接、特殊文件、同名冲突、深度上限与总条目数 (含在途并发目录数).
        let z_collect_entries = |c_remote_dir: &str,
                                     c_local_dir: &Path,
                                     c_depth: usize,
                                     c_entries: Vec<russh_sftp::protocol::File>,
                                     c_in_flight: usize,
                                     c_files: &mut Vec<(PathBuf, String, u64)>,
                                     c_dirs: &mut Vec<(usize, PathBuf)>,
                                     c_queue: &mut VecDeque<(String, PathBuf, usize)>,
                                     c_notes: &mut String|
         -> Result<()> {
            c_dirs.push((c_depth, c_local_dir.to_path_buf()));
            // Windows 替换非法字符、不区分大小写的文件系统都可能让同目录两个远端名落到同一本机名, 后者不能覆盖前者.
            let mut l_seen = std::collections::HashSet::new();
            for l_entry in c_entries {
                let l_name = l_entry.filename;
                if l_name == "." || l_name == ".." {
                    continue;
                }
                let l_path = format!("{c_remote_dir}/{l_name}");
                // 文件名由服务器返回, 不可信: 含分隔符或跳转分量的名字不能拼进本机路径.
                if l_name.contains('/') || validate_remote_file_path(&l_path).is_err() {
                    directory_note(c_notes, format!("跳过 {l_path}: 文件名无效"));
                    continue;
                }
                let l_attrs = l_entry.attrs;
                let l_kind = l_attrs.file_type();
                if l_kind.is_symlink() {
                    directory_note(c_notes, format!("跳过 {l_path}: 符号链接"));
                    continue;
                }
                // 服务器未返回类型时按普通文件处理, 传输时再由实际文件信息确认.
                if l_kind.is_other() && l_attrs.permissions.is_some() {
                    directory_note(c_notes, format!("跳过 {l_path}: 特殊文件"));
                    continue;
                }
                let l_target = local_file_name(&l_name);
                if !l_seen.insert(local_name_key(&l_target)) {
                    directory_note(c_notes, format!("跳过 {l_path}: 本机同目录已有同名项"));
                    continue;
                }
                ensure!(
                    c_files.len() + c_dirs.len() + c_queue.len() + c_in_flight < MAX_DIRECTORY_ITEMS,
                    "文件夹超过 {MAX_DIRECTORY_ITEMS} 项, 请分批传输"
                );
                if l_kind.is_dir() {
                    // 限制最大深度, 防止 bind mount 环路或 READDIR 跟随符号链接的服务端无限展开.
                    if c_depth >= MAX_DIRECTORY_DEPTH {
                        directory_note(c_notes, format!("跳过 {l_path}: 目录层级超过 {MAX_DIRECTORY_DEPTH} 层"));
                        continue;
                    }
                    c_queue.push_back((l_path, c_local_dir.join(l_target), c_depth + 1));
                } else {
                    c_files.push((c_local_dir.join(l_target), l_path, l_attrs.size.unwrap_or(0)));
                }
            }
            Ok(())
        };

        // 根目录单独先读, 完整保留根目录无权限/不存在/网络错的原有报错语义.
        let (z_root_entries, z_root_closed) = read_remote_directory(&z_raw, c_remote).await?;
        z_clean &= z_root_closed;
        z_collect_entries(
            c_remote,
            c_local,
            0,
            z_root_entries,
            0,
            &mut z_files,
            &mut z_dirs,
            &mut z_queue,
            &mut z_notes,
        )?;

        // 子目录复用单条 Arc<RawSftpSession> 做有界 8 路并发遍历:
        // 遇服务端并发句柄上限拒绝且曾与兄弟目录并发执行时自动降并发至 1 重试; 异常或取消立即 abort_all.
        let mut z_max_conc = DIR_SCAN_CONCURRENCY;
        let mut z_in_flight = tokio::task::JoinSet::new();
        while !z_queue.is_empty() || !z_in_flight.is_empty() {
            while z_in_flight.len() < z_max_conc {
                let Some((l_remote, l_local, l_depth)) = z_queue.pop_front() else {
                    break;
                };
                let l_raw = z_raw.clone();
                let l_spawned_concurrent = dir_scan_spawn_concurrent(z_in_flight.len(), z_max_conc, z_queue.len());
                z_in_flight.spawn(async move {
                    let l_res = read_remote_directory(&l_raw, &l_remote).await;
                    (l_remote, l_local, l_depth, l_spawned_concurrent, l_res)
                });
            }
            let Some(l_joined) = z_in_flight.join_next().await else {
                break;
            };
            let (l_remote, l_local, l_depth, l_spawned_concurrent, l_res) = match l_joined {
                Ok(l_item) => l_item,
                Err(err) => {
                    z_in_flight.abort_all();
                    z_abort.abort();
                    return Err(anyhow::Error::new(err).context("扫描远端目录任务异常"));
                }
            };
            let l_concurrent = l_spawned_concurrent || !z_in_flight.is_empty();
            match l_res {
                Ok((l_entries, l_closed)) => {
                    z_clean &= l_closed;
                    if let Err(err) = z_collect_entries(
                        &l_remote,
                        &l_local,
                        l_depth,
                        l_entries,
                        z_in_flight.len(),
                        &mut z_files,
                        &mut z_dirs,
                        &mut z_queue,
                        &mut z_notes,
                    ) {
                        z_in_flight.abort_all();
                        z_abort.abort();
                        return Err(err);
                    }
                }
                Err(err) => {
                    let l_is_handle_refused = err.chain().any(|c| {
                        c.downcast_ref::<SftpError>().is_some_and(|e| {
                            matches!(e, SftpError::Status(l_s) if l_s.status_code == russh_sftp::protocol::StatusCode::Failure)
                        })
                    });
                    if l_is_handle_refused && l_concurrent {
                        // 服务端限制同会话并发打开目录句柄数: 降为单路串行并将所有受并发影响失败的目录放回队头各重试一次.
                        z_max_conc = 1;
                        z_queue.push_front((l_remote, l_local, l_depth));
                        continue;
                    }
                    let l_definite = err
                        .chain()
                        .any(|c| c.downcast_ref::<SftpError>().is_some_and(sftp_definite));
                    if !l_definite {
                        z_in_flight.abort_all();
                        z_abort.abort();
                        return Err(err);
                    }
                    z_clean = false;
                    directory_note(&mut z_notes, format!("跳过 {l_remote}: {err:#}"));
                }
            }
        }
        // 只在所有目录句柄均确认关闭后放回空闲池, 防止残留未关闭目录句柄污染后续复用.
        if z_clean && let Some((l_link, l_alive)) = z_link {
            put_idle_sftp(c_session, l_link, l_alive, z_abort, (z_raw, z_version));
        } else {
            z_abort.abort();
            drop(z_raw);
        }
        z_files.sort_by(|c_left, c_right| c_left.1.cmp(&c_right.1));
        // 并发扫描得到的子目录必须按深度父先子后排序, 保证 z_ready 校验按序放行全部子目录与文件 (OPT4).
        z_dirs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        if c_overwrite && let Some(l_parent) = c_local.parent() {
            tokio::fs::create_dir_all(l_parent).await.context("创建本地目标上级目录失败")?;
        }
        create_local_transfer_dir(c_local, c_overwrite).await.context("创建本地文件夹失败")?;
        let z_sub_dirs: Vec<PathBuf> = z_dirs.into_iter().skip(1).map(|(_, l_p)| l_p).collect();
        let z_root_local = c_local.to_path_buf();
        let (z_ready, z_failed, z_dir_notes) = tokio::task::spawn_blocking(move || {
            let mut l_ready = HashSet::from([z_root_local]);
            let mut l_failed = 0usize;
            let mut l_notes = Vec::new();
            for l_dir in z_sub_dirs {
                if !l_dir.parent().is_some_and(|c| l_ready.contains(c)) {
                    continue;
                }
                match create_local_transfer_dir_sync(&l_dir, true) {
                    Ok(()) => {
                        l_ready.insert(l_dir);
                    }
                    Err(err) => {
                        l_failed += 1;
                        l_notes.push(format!("失败 {}: {err:#}", l_dir.display()));
                    }
                }
            }
            (l_ready, l_failed, l_notes)
        })
        .await
        .context("批量创建本地子目录任务异常")?;
        for l_note in z_dir_notes {
            directory_note(&mut z_notes, l_note);
        }
        z_files.retain(|c| c.0.parent().is_some_and(|l_parent| z_ready.contains(l_parent)));
        Ok((z_files, z_notes, z_failed))
    }

    // 释放占用指定专连的目录浏览缓存通道: 仅在发生 ChannelOpenFailure 且浏览通道位于同一专连时调用.
    async fn release_browse_on_link(&self, c_session: &Arc<LiveSession>, c_key: usize, c_err: &anyhow::Error) -> Result<bool> {
        let z_has_browse = c_session
            .browse_sftp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|c| c.1 == c_key);
        if !z_has_browse {
            return Ok(false);
        }
        let _z_permit = tokio::time::timeout(Duration::from_secs(30), c_session.file_slot.lock())
            .await
            .with_context(|| format!("{c_err:#}, 等待目录浏览结束超时"))?;
        let mut z_browse = c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(z_browse.as_ref().is_some_and(|c| c.1 == c_key) && z_browse.take().is_some())
    }

    // 打开文件选择框时提前建好独立连接: 用户选文件的这段时间连接已就绪, 建不起来也已在等待之外得出结果.
    fn warm_transfer(self: &Arc<Self>, c_args: &Value, c_actor: Actor) -> Result<Value> {
        require_user(c_actor)?;
        let z_session = self.session_args(c_args, c_actor)?;
        if z_session.status.lock().unwrap_or_else(PoisonError::into_inner).as_str() != "connected" {
            return Ok(json!({}));
        }
        let z_self = self.clone();
        tokio::spawn(async move {
            let _ = z_self.transfer_handle(&z_session, None).await;
        });
        Ok(json!({}))
    }

    // 独立 SSH 连接池 (O4): 平时维护 1 条专连, 多并发任务/目录 3 路小文件/大文件分段按需单飞错峰扩至 2-3 条;
    // 已有 >=1 条健康专连时扩容遇限立刻静默收敛 max_allowed_conns, 绝不反复重连触发 fail2ban;
    // 仅连第 1 条专连都建不起来时才进入 15/30/60 秒冷却并回退主连接.
    async fn transfer_handle(&self, c_session: &Arc<LiveSession>, c_task: Option<&Arc<Mutex<Task>>>) -> Result<SshLink> {
        let (z_link, _z_reserve) = self.transfer_handle_with_options(c_session, c_task, 1, &[]).await?;
        Ok(z_link)
    }

    async fn expand_transfer_pool_once(
        &self,
        c_session: &Arc<LiveSession>,
        c_desired_conns: usize,
        c_has_main: bool,
        c_wait_policy: ExpandWaitPolicy,
        c_reserve: bool,
    ) -> Result<ExpandStep> {
        let z_closed_fut = c_session.closed_notify.notified();
        tokio::pin!(z_closed_fut);
        // 先注册等待队列再读取状态, 防止 close_session 在状态检查与 select! 之间触发 notify_waiters 丢唤醒.
        z_closed_fut.as_mut().enable();
        let z_has_auth = c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).is_some();
        let z_force_closed = c_session.transfer_force_closed.load(Ordering::Acquire);
        let z_plan = {
            let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
            l_pool.plan_expand(c_desired_conns, Instant::now(), z_has_auth, c_has_main, z_force_closed)
        };
        match z_plan {
            PoolExpandPlan::ReuseExisting => Ok(ExpandStep::ReuseExisting),
            PoolExpandPlan::Fallback(l_reason) => Ok(ExpandStep::Fallback(l_reason)),
            PoolExpandPlan::Stagger(l_delay) => {
                if let ExpandWaitPolicy::Until(l_deadline) = c_wait_policy {
                    let l_rem = l_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if l_rem < l_delay {
                        return Ok(ExpandStep::ReuseExisting);
                    }
                }
                tokio::select! {
                    biased;
                    _ = &mut z_closed_fut => Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                    _ = tokio::time::sleep(l_delay) => Ok(ExpandStep::Waited),
                }
            }
            PoolExpandPlan::Wait(l_notify) => {
                let l_notified = l_notify.notified();
                tokio::pin!(l_notified);
                // 先注册等待队列再加锁复检 expanding, 防止 ExpandingGuard::drop 释放锁后 notify_waiters 丢唤醒.
                l_notified.as_mut().enable();
                let l_still_expanding = c_session
                    .transfer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .expanding
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(c, &l_notify));
                if !l_still_expanding {
                    return Ok(ExpandStep::Waited);
                }
                match c_wait_policy {
                    ExpandWaitPolicy::Unlimited => tokio::select! {
                        biased;
                        _ = &mut z_closed_fut => Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                        _ = &mut l_notified => Ok(ExpandStep::Waited),
                    },
                    ExpandWaitPolicy::Until(l_deadline) => {
                        if tokio::time::Instant::now() >= l_deadline {
                            return Ok(ExpandStep::ReuseExisting);
                        }
                        tokio::select! {
                            biased;
                            _ = &mut z_closed_fut => Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                            _ = &mut l_notified => Ok(ExpandStep::Waited),
                            _ = tokio::time::sleep_until(l_deadline) => Ok(ExpandStep::ReuseExisting),
                        }
                    }
                }
            }
            PoolExpandPlan::Expand(l_notify, z_prev_fails) => {
                struct ExpandingGuard<'a>(&'a Mutex<TransferPoolState>, Arc<Notify>);
                impl Drop for ExpandingGuard<'_> {
                    fn drop(&mut self) {
                        let mut l_pool = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                        if l_pool.expanding.as_ref().is_some_and(|c| Arc::ptr_eq(c, &self.1)) {
                            l_pool.expanding = None;
                        }
                        drop(l_pool);
                        self.1.notify_waiters();
                    }
                }
                let _l_expanding_guard = ExpandingGuard(&c_session.transfer, l_notify);
                let Some(l_auth) = c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).clone() else {
                    let l_has_slots = !c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner).slots.is_empty();
                    return Ok(if l_has_slots {
                        ExpandStep::ReuseExisting
                    } else {
                        ExpandStep::Fallback("当前认证方式不能自动建立独立连接".into())
                    });
                };
                // 握手失败或被取消时, 守卫关闭套接字以结束 russh 后台任务.
                let l_socket = SocketGuard(Mutex::new(None));
                // 空池首条专连沿用 30 秒超时 (与主连一致); 池内已有存活专连时辅连单次超时收敛至 12 秒, 防防火墙 DROP 拖累扩容.
                let l_has_live = c_session
                    .transfer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .slots
                    .iter()
                    .any(|c| !c.payload.link.handle.is_closed());
                let l_wait = if l_has_live { Duration::from_secs(12) } else { Duration::from_secs(30) };
                let l_state = Arc::new(SshLinkState::default());
                let l_connected = tokio::select! {
                    biased;
                    _ = &mut z_closed_fut => return Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                    l_res = tokio::time::timeout(l_wait, self.connect_transfer(c_session, &l_socket.0, l_state.clone(), l_auth)) => l_res,
                };
                let (l_cooldown, l_auth_rejected, l_reason) = match l_connected {
                    Ok(Ok(Some(l_handle))) => {
                        let l_registered = self.state.lock().unwrap_or_else(PoisonError::into_inner)
                            .sessions.get(&c_session.id).is_some_and(|c| Arc::ptr_eq(c, c_session));
                        let l_link = SshLink { handle: Arc::new(l_handle), state: l_state.clone(), dedicated: true };
                        let l_key = l_link.key();
                        // 原子校验会话仍在线、未退役且未强关后, 在同一把 transfer 锁内配对发布句柄、套接字与初始预留占位.
                        let (l_can_publish, l_replaced, l_guard) = {
                            let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
                            if !l_registered
                                || l_pool.retired
                                || c_session.transfer_force_closed.load(Ordering::Acquire)
                            {
                                (false, None, None)
                            } else {
                                l_state.mark_authenticated();
                                l_state.mark_pong();
                                let l_prev = l_pool.publish(
                                    l_key,
                                    TransferPoolEntry {
                                        link: l_link.clone(),
                                        socket: l_socket.take(),
                                    },
                                    Instant::now(),
                                    usize::from(c_reserve),
                                );
                                let l_guard = c_reserve.then(|| PoolReserveGuard {
                                    session: c_session.clone(),
                                    key: l_key,
                                });
                                (true, l_prev, l_guard)
                            }
                        };
                        if let Some(l_old) = l_replaced {
                            retire_transfer(c_session, l_old);
                        }
                        if !l_can_publish {
                            l_state.mark_user_closed();
                            return Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接"));
                        }
                        return Ok(ExpandStep::Expanded(l_link, l_guard));
                    }
                    Ok(Ok(None)) => (60, true, "传输连接认证失败".into()),
                    Ok(Err(err)) => {
                        let l_next = z_prev_fails.saturating_add(1);
                        let l_cool = match l_next { 1 => 15, 2 => 30, _ => 60 };
                        (l_cool, false, safe_error(&format!("{err:#}")))
                    }
                    Err(_) => {
                        let l_next = z_prev_fails.saturating_add(1);
                        let l_cool = match l_next { 1 => 15, 2 => 30, _ => 60 };
                        (l_cool, false, "建立独立连接超时".into())
                    }
                };
                let l_degraded = {
                    let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
                    let l_live = l_pool.slots.iter().filter(|c| !c.payload.link.handle.is_closed()).count();
                    l_pool.record_expand_failure(
                        Instant::now(),
                        l_live,
                        z_prev_fails,
                        l_cooldown,
                        l_auth_rejected,
                        l_reason.clone(),
                    )
                };
                if l_degraded {
                    Ok(ExpandStep::ReuseExisting)
                } else {
                    Ok(ExpandStep::Fallback(l_reason))
                }
            }
        }
    }

    async fn transfer_handle_with_options(
        &self,
        c_session: &Arc<LiveSession>,
        c_task: Option<&Arc<Mutex<Task>>>,
        c_desired_conns: usize,
        c_exclude_keys: &[usize],
    ) -> Result<(SshLink, Option<PoolReserveGuard>)> {
        let z_main = c_session.handle.lock().unwrap_or_else(PoisonError::into_inner)
            .as_ref().filter(|c| !c.is_closed()).cloned();
        let z_closed_fut = c_session.closed_notify.notified();
        tokio::pin!(z_closed_fut);
        // 先注册等待队列再检查强关标志, 防止 close_session 在状态检查与 select! 之间触发 notify_waiters 丢唤醒.
        z_closed_fut.as_mut().enable();
        if c_session.transfer_force_closed.load(Ordering::Acquire) {
            return Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接"));
        }
        let z_desired = c_desired_conns.clamp(1, TRANSFER_POOL_MAX_CONNS);
        // 池内已有忙连时的单飞扩容累计等待截止点 (上限 3 秒): 超时后优雅回退复用已有健康专连.
        let mut z_busy_wait_deadline: Option<tokio::time::Instant> = None;

        let z_reason = loop {
            // 1) 在全局锁序 (transfer -> browse_sftp -> idle_sftp -> channel_quota) 下清理死连与过期空闲会话,
            //    按真实忙负载选路: 确定复用时原子占位 (reserved += 1), 需要扩容时不提前占旧连.
            let l_picked = match select_or_reserve_pool_slot(c_session, z_desired, c_exclude_keys, true) {
                PoolSelectOutcome::Picked(l_link, l_suspect, l_guard) => Some((l_link, l_suspect, l_guard)),
                PoolSelectOutcome::Empty => None,
                PoolSelectOutcome::ExpandNeeded { has_existing } => {
                    let l_wait_policy = if !has_existing {
                        ExpandWaitPolicy::Unlimited
                    } else {
                        let l_deadline = *z_busy_wait_deadline
                            .get_or_insert_with(|| tokio::time::Instant::now() + TRANSFER_POOL_BUSY_WAIT_MAX);
                        ExpandWaitPolicy::Until(l_deadline)
                    };
                    match self
                        .expand_transfer_pool_once(c_session, z_desired, z_main.is_some(), l_wait_policy, true)
                        .await?
                    {
                        ExpandStep::Expanded(l_link, l_guard) => return Ok((l_link, l_guard)),
                        ExpandStep::Waited => continue,
                        ExpandStep::Fallback(l_reason) if !has_existing => break l_reason,
                        ExpandStep::Fallback(_) | ExpandStep::ReuseExisting => {
                            // 扩容退回复用后, 重新在 transfer 锁内按当前真实忙负载原子选路并占位.
                            match select_or_reserve_pool_slot(c_session, z_desired, c_exclude_keys, false) {
                                PoolSelectOutcome::Picked(l_link, l_suspect, l_guard) => Some((l_link, l_suspect, l_guard)),
                                PoolSelectOutcome::Empty | PoolSelectOutcome::ExpandNeeded { .. } => None,
                            }
                        }
                    }
                }
            };
            let Some((l_link, l_suspect, l_guard)) = l_picked else {
                // 刚扩容失败或无槽位: 若确实无可用槽位则再核一次后回退主连.
                match self
                    .expand_transfer_pool_once(c_session, 1, z_main.is_some(), ExpandWaitPolicy::Unlimited, true)
                    .await?
                {
                    ExpandStep::Expanded(l_link, l_guard) => return Ok((l_link, l_guard)),
                    ExpandStep::Waited | ExpandStep::ReuseExisting => continue,
                    ExpandStep::Fallback(l_reason) => break l_reason,
                }
            };
            if l_link.handle.is_closed() {
                drop(l_guard);
                continue;
            }
            let l_key = l_link.key();
            if !l_suspect && !l_link.transfer_idle() {
                return Ok((l_link, Some(l_guard)));
            }
            // 整个 probe_transfer().await 期间持续持有 l_guard, 阻止其他并发任务同时判定该连接空闲撞车.
            let l_probed = tokio::select! {
                biased;
                _ = &mut z_closed_fut => return Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                l_ok = l_link.probe_transfer() => l_ok,
            };
            if l_probed {
                c_session
                    .transfer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear_suspect(l_key, Instant::now());
                return Ok((l_link, Some(l_guard)));
            }
            drop(l_guard);
            let l_retired = c_session
                .transfer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take_by_key(l_key);
            if let Some(l_old) = l_retired {
                retire_transfer(c_session, l_old);
            }
        };
        let z_main = z_main.filter(|c| !c.is_closed()).ok_or(russh::Error::Disconnect)
            .with_context(|| format!("SSH 尚未连接 ({z_reason})"))?;
        // 回退记在任务详情和摘要中, 便于界面直接提示传输变慢的原因.
        if let Some(Ok(mut l_task)) = c_task.map(|c| c.lock()) {
            l_task.via_main_link = true;
            l_task.stdout = format!("经主连接传输 ({z_reason}), 传输期间终端和监控可能变慢");
        }
        Ok((SshLink { handle: z_main, state: c_session.main_link.clone(), dedicated: false }, None))
    }

    // 先清理已关闭连接并对 suspect/transfer_idle 槽位探活剔除失联专连 (R6), 再交由扩容循环补足目标并发数.
    async fn probe_and_prune_pool_slots(&self, c_session: &Arc<LiveSession>) {
        let (z_dead, z_to_probe) = {
            let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
            let l_dead = l_pool.drain_closed(|c| c.link.handle.is_closed());
            let l_probe: Vec<(usize, SshLink)> = l_pool
                .slots
                .iter()
                .filter(|c| !c.payload.link.handle.is_closed() && (c.suspect || c.payload.link.transfer_idle()))
                .map(|c| (c.key, c.payload.link.clone()))
                .collect();
            (l_dead, l_probe)
        };
        for l_slot in z_dead {
            retire_transfer(c_session, l_slot);
        }
        for (l_key, l_link) in z_to_probe {
            if l_link.probe_transfer().await {
                c_session
                    .transfer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear_suspect(l_key, Instant::now());
            } else {
                let l_retired = c_session
                    .transfer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take_by_key(l_key);
                if let Some(l_old) = l_retired {
                    retire_transfer(c_session, l_old);
                }
            }
        }
    }

    // 为指定的池内健康专连增加 1 份预留计数并返回 (SshLink, PoolReserveGuard).
    fn reserve_pool_link(c_session: &Arc<LiveSession>, c_key: usize) -> Option<(SshLink, PoolReserveGuard)> {
        let mut z_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let z_slot = z_pool
            .slots
            .iter_mut()
            .find(|c| c.key == c_key && !c.suspect && !c.payload.link.handle.is_closed())?;
        z_slot.reserved = z_slot.reserved.saturating_add(1);
        z_slot.last_used_at = Instant::now();
        Some((
            z_slot.payload.link.clone(),
            PoolReserveGuard { session: c_session.clone(), key: c_key },
        ))
    }

    // 为大文件分段下载 (O6) 按需扩建并预留最多 c_target_conns (<=3) 条不同健康专连:
    // 先清理并探活剔除死连/可疑连再补扩至上限 (R6), 避免死连被踢后不补建导致退化单流.
    async fn ensure_pool_connections(
        &self,
        c_session: &Arc<LiveSession>,
        c_target_conns: usize,
        c_first_key: Option<usize>,
    ) -> Vec<(SshLink, PoolReserveGuard)> {
        let z_target = c_target_conns.clamp(1, TRANSFER_POOL_MAX_CONNS);
        let z_has_main = c_session
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|c| !c.is_closed());
        self.probe_and_prune_pool_slots(c_session).await;
        for _ in 0..(TRANSFER_POOL_MAX_CONNS * 4) {
            let (l_dead, l_need_more) = {
                let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
                let l_dead = l_pool.drain_closed(|c| c.link.handle.is_closed());
                let l_cap = z_target.min(l_pool.effective_max_conns(Instant::now()));
                let l_need = !l_pool.retired
                    && !c_session.transfer_force_closed.load(Ordering::Acquire)
                    && l_pool.slots.len() < l_cap;
                (l_dead, l_need)
            };
            for l_slot in l_dead {
                retire_transfer(c_session, l_slot);
            }
            if !l_need_more {
                break;
            }
            match self
                .expand_transfer_pool_once(c_session, z_target, z_has_main, ExpandWaitPolicy::Unlimited, false)
                .await
            {
                Ok(ExpandStep::Expanded(_, _)) | Ok(ExpandStep::Waited) => continue,
                Ok(ExpandStep::ReuseExisting) | Ok(ExpandStep::Fallback(_)) | Err(_) => break,
            }
        }
        let mut z_out = Vec::with_capacity(z_target);
        let mut z_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut z_keys: Vec<usize> = z_pool
            .slots
            .iter()
            .filter(|c| !c.suspect && !c.payload.link.handle.is_closed())
            .map(|c| c.key)
            .collect();
        if let Some(l_first) = c_first_key
            && let Some(l_pos) = z_keys.iter().position(|&k| k == l_first)
        {
            let l_item = z_keys.remove(l_pos);
            z_keys.insert(0, l_item);
        }
        z_keys.truncate(z_target);
        let z_now = Instant::now();
        for l_key in z_keys {
            if let Some(l_slot) = z_pool
                .slots
                .iter_mut()
                .find(|c| c.key == l_key && !c.suspect && !c.payload.link.handle.is_closed())
            {
                l_slot.reserved = l_slot.reserved.saturating_add(1);
                l_slot.last_used_at = z_now;
                z_out.push((
                    l_slot.payload.link.clone(),
                    PoolReserveGuard { session: c_session.clone(), key: l_key },
                ));
            }
        }
        z_out
    }

    // 取会话复用的浏览 SFTP 会话, 没有时新建 (首次加载失败或会话失效后, 刷新即在此重连文件部分). 调用方持有 file_slot, 不会并发重复创建.
    // 先在主连接上开; 主连接开不了新通道 (服务器会话名额已满、线路繁忙不回应) 时改用独立连接, 终端与监控不受影响.
    async fn browse_sftp(&self, c_session: &Arc<LiveSession>, c_handle: &Arc<client::Handle<SshHandler>>) -> Result<Arc<russh_sftp::client::RawSftpSession>> {
        {
            // 全局锁序: 先 transfer 后 browse_sftp, 避免反转死锁; 复用专连命中时同步 touch 防 120s 误退役 (R8).
            let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
            let mut l_slot = c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((l_sftp, l_link, l_alive)) = l_slot.as_ref() {
                let l_link_ok = if *l_link == 0 {
                    !c_handle.is_closed()
                } else {
                    l_pool.is_healthy(*l_link, |c| c.link.handle.is_closed())
                };
                if l_alive.load(Ordering::Acquire) && l_link_ok {
                    if *l_link != 0 {
                        l_pool.touch(*l_link, Instant::now());
                    }
                    return Ok(l_sftp.clone());
                }
                l_slot.take();
            }
        }
        // 第二项: 改用的独立连接 (对象地址), 主连接为 0.
        let (z_stream, z_link) = match open_sftp_stream(c_handle, None).await {
            Ok(l_stream) => (l_stream, 0),
            Err(err) => {
                let l_link = self.transfer_handle(c_session, None).await?;
                if !l_link.dedicated {
                    return Err(err);
                }
                // 不先验误杀健康空闲传输通道 (R8): 仅当服务端明确返回 ChannelOpenFailure 且该专连存在空闲通道时释放后重试一次.
                let l_stream = match open_sftp_stream(&l_link.handle, None).await {
                    Ok(l_stream) => l_stream,
                    Err(l_ded_err) if channel_open_refused(&l_ded_err) && has_idle_on(c_session, l_link.key()) => {
                        drop_idle_on(c_session, l_link.key());
                        open_sftp_stream(&l_link.handle, None)
                            .await
                            .with_context(|| format!("主连接{err:#}, 改用独立连接也失败"))?
                    }
                    Err(l_ded_err) => {
                        return Err(l_ded_err).with_context(|| format!("主连接{err:#}, 改用独立连接也失败"));
                    }
                };
                (l_stream, l_link.key())
            }
        };
        let z_alive = z_stream.alive();
        let z_sftp = russh_sftp::client::RawSftpSession::new(z_stream);
        z_sftp.set_timeout(20);
        tokio::time::timeout(Duration::from_secs(20), z_sftp.init())
            .await
            .context("初始化SFTP超时")??;
        let z_sftp = Arc::new(z_sftp);
        // 独立连接上的会话只在它仍在池内且健康时缓存: 同持 transfer 锁校验后再写 browse_sftp.
        let mut z_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        if z_link == 0 || z_pool.is_healthy(z_link, |c| c.link.handle.is_closed()) {
            if z_link != 0 {
                z_pool.touch(z_link, Instant::now());
            }
            *c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner) = Some((z_sftp.clone(), z_link, z_alive));
        }
        drop(z_pool);
        Ok(z_sftp)
    }

    // c_socket: 握手开始前存入套接字副本 (见 ssh_connect), 调用方超时放弃时据此关闭.
    async fn connect_transfer(&self, c_session: &Arc<LiveSession>, c_socket: &Mutex<Option<SshSocket>>, c_link: Arc<SshLinkState>, c_auth: TransferAuth) -> Result<Option<client::Handle<SshHandler>>> {
        let z_confirmed = c_session.host_fingerprint.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let z_handler = SshHandler {
            session: Arc::downgrade(c_session),
            store: self.store.clone(),
            link: c_link,
            target: connection_target(&c_session.connection),
            transfer: true,
            confirmed_fingerprint: z_confirmed,
            host_key_mismatch: None,
        };
        let z_user = &c_session.connection.username;
        let z_proxy = c_session.proxy.lock().unwrap_or_else(PoisonError::into_inner).clone();
        // 关闭会话时代理配置已清空: 不能当成直连, 否则会暴露本机地址.
        ensure!(z_proxy.is_some() || c_session.connection.proxy_id.is_none(), "会话已关闭, 不建立传输连接");
        let mut z_handle = ssh_connect(&c_session.connection, z_proxy.as_deref(), z_handler, c_socket, None).await?;
        let z_success = match c_auth {
            TransferAuth::Key(l_key) => authenticate_key(&mut z_handle, z_user, l_key, 10, 20).await?,
            TransferAuth::Password(l_password) => authenticate_password(&mut z_handle, z_user, l_password.as_str(), 20).await?,
        };
        Ok(z_success.then_some(z_handle))
    }

    // 打开或复用传输专用 SFTP 会话:
    // - 按会话当前并发任务数或小文件批需求在连接池内负载均衡选路并按需错峰扩容;
    // - 单连接遇 ChannelOpenFailure 时即时收紧配额, 优先切换/扩容到其他专连, 否则排队复用空闲通道;
    // - limits@openssh.com 仅在首次下载 (c_probe_limits = true) 时按需探测, 不再拖慢纯上传与目录扫描首传 1 RTT.
    async fn open_transfer_raw(
        &self,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_link_used: Option<&mut Option<SshLink>>,
        c_probe_limits: bool,
    ) -> Result<TransferSftp> {
        let z_desired = if c_link_used.is_some() {
            c_session.desired_pool_conns(false)
        } else {
            1
        };
        self.open_transfer_raw_with_options(c_session, c_task, c_link_used, c_probe_limits, z_desired).await
    }

    async fn open_transfer_raw_with_options(
        &self,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        mut c_link_used: Option<&mut Option<SshLink>>,
        c_probe_limits: bool,
        c_desired_conns: usize,
    ) -> Result<TransferSftp> {
        let mut z_refusals = 0u32;
        let mut z_idle_retry = false;
        let mut z_exclude: Vec<usize> = Vec::new();
        let (z_stream, z_link) = loop {
            let (l_used, l_reserve) = self
                .transfer_handle_with_options(
                    c_session,
                    c_link_used.is_some().then_some(c_task),
                    c_desired_conns,
                    &z_exclude,
                )
                .await?;
            record_transfer_link(c_task, c_link_used.as_deref_mut(), &l_used);
            let l_key = l_used.key();
            // 若池中无其他替代连接而选回了曾被排斥的专连, 立刻解除排斥以恢复该连接空闲通道复用.
            if l_used.dedicated
                && let Some(l_pos) = z_exclude.iter().position(|&k| k == l_key)
            {
                z_exclude.remove(l_pos);
            }
            // 先按真实忙负载选路并原子占位, 再对该精确专连尝试复用空闲 SFTP:
            // 取走空闲会话后 idle_count -= 1 即无缝接棒忙负载, 随即释放临时占位.
            if l_used.dedicated
                && let Some((l_link, l_alive, l_abort, (l_raw, l_version))) = take_idle_sftp(c_session, Some(l_key), &[]).await
            {
                drop(l_reserve);
                record_transfer_link(c_task, c_link_used.as_deref_mut(), &l_link);
                let l_chunk = if c_probe_limits {
                    probe_download_chunk(c_session, &l_raw, &l_version).await
                } else {
                    DOWNLOAD_CHUNK
                };
                return Ok(TransferSftp {
                    raw: l_raw,
                    version: l_version,
                    dedicated_link: Some((l_link, l_alive)),
                    abort: l_abort,
                    reused_idle: true,
                    download_chunk: l_chunk,
                });
            }
            let l_permit = if l_used.dedicated {
                if l_used.handle.is_closed() {
                    drop(l_reserve);
                    continue;
                }
                match l_used.state.try_acquire_channel_with_notify(Some(c_session.pool_channel_changed.clone())) {
                    Some(l_p) => {
                        // 申请到 ChannelPermit (active += 1) 后立即释放临时占位, 避免重复计账.
                        drop(l_reserve);
                        z_idle_retry = false;
                        Some(l_p)
                    }
                    None => {
                        // 进入通道配额满额等待分支前必须先释放临时占位, 避免等待期间虚增该连接忙负载.
                        drop(l_reserve);
                        if has_idle_on(c_session, l_key) {
                            if z_idle_retry {
                                drop_idle_on(c_session, l_key);
                                z_idle_retry = false;
                            } else {
                                z_idle_retry = true;
                                tokio::task::yield_now().await;
                            }
                            continue;
                        }
                        if l_used.handle.is_closed() {
                            return Err(anyhow::Error::new(russh::Error::Disconnect).context("独立传输连接已关闭"));
                        }
                        let l_notified = l_used.state.channel_quota.changed.notified();
                        let l_pool_notified = c_session.pool_channel_changed.notified();
                        tokio::pin!(l_notified);
                        tokio::pin!(l_pool_notified);
                        l_notified.as_mut().enable();
                        l_pool_notified.as_mut().enable();
                        if has_idle_on(c_session, l_key)
                            || has_any_idle_except(c_session, &z_exclude)
                            || l_used.state.channel_quota.has_capacity()
                            || l_used.handle.is_closed()
                        {
                            continue;
                        }
                        let l_closed = c_session.closed_notify.notified();
                        tokio::select! {
                            biased;
                            _ = l_closed => return Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                            _ = &mut l_notified => {}
                            _ = &mut l_pool_notified => {}
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        }
                        continue;
                    }
                }
            } else {
                drop(l_reserve);
                None
            };

            match open_sftp_channel(&l_used.handle).await {
                Ok(l_channel) => {
                    let l_stream = SftpStream::new(l_channel, l_used.handle.clone(), l_permit);
                    let l_dedicated = l_used.dedicated.then_some(l_used);
                    break (l_stream, l_dedicated);
                }
                Err(err) if l_used.dedicated && !l_used.handle.is_closed() && channel_open_refused(&err) => {
                    // 捕获 ChannelOpenFailure: 立刻将该连接并发上限降至其余在途数并把该连接小文件并发降级为 1.
                    let l_other_active = l_used.state.channel_quota.on_refused(l_permit.is_some());
                    drop(l_permit);
                    let l_had_idle = has_idle_on(c_session, l_key);
                    drop_idle_on(c_session, l_key);
                    let l_released_browse = self.release_browse_on_link(c_session, l_key, &err).await?;
                    z_refusals += 1;
                    // 仅当连接池内还有其他存活专连或仍具备扩容额度时才避开当前满载连接切换尝试;
                    // 单连接限流 (max_allowed_conns == 1) 下不加入 z_exclude, 避免阻塞后续健康空闲通道复用.
                    if c_desired_conns > 1
                        && !z_exclude.contains(&l_key)
                        && z_refusals <= 4
                        && c_session.can_switch_from_link(l_key, &z_exclude, c_desired_conns)
                    {
                        z_exclude.push(l_key);
                        continue;
                    }
                    if l_had_idle || l_released_browse {
                        if z_refusals <= 4 {
                            let l_wait_ms = (c_session.latency_ms.load(Ordering::Relaxed).max(0) as u64 + 250).clamp(300, 1200);
                            tokio::time::sleep(Duration::from_millis(l_wait_ms)).await;
                            continue;
                        }
                    } else if l_other_active > 0 {
                        if z_refusals <= 4 {
                            continue;
                        }
                    } else if z_refusals == 1 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => {
                    drop(l_permit);
                    if l_used.dedicated {
                        drop_idle_on(c_session, l_key);
                    }
                    return Err(err);
                }
            }
        };

        init_transfer_sftp(c_session, z_stream, z_link, c_probe_limits).await
    }

    // 在指定的独立传输连接上打开或复用 SFTP 会话 (供 O6 分段下载将多路 worker 严格分散到不同专连).
    async fn open_transfer_raw_on_link(
        &self,
        c_session: &Arc<LiveSession>,
        c_link: &SshLink,
        c_probe_limits: bool,
    ) -> Result<TransferSftp> {
        let z_key = c_link.key();
        let mut z_refusals = 0u32;
        let mut z_idle_retry = false;
        let z_stream = loop {
            if let Some((l_link, l_alive, l_abort, (l_raw, l_version))) = take_idle_sftp(c_session, Some(z_key), &[]).await {
                let l_chunk = if c_probe_limits {
                    probe_download_chunk(c_session, &l_raw, &l_version).await
                } else {
                    DOWNLOAD_CHUNK
                };
                return Ok(TransferSftp {
                    raw: l_raw,
                    version: l_version,
                    dedicated_link: Some((l_link, l_alive)),
                    abort: l_abort,
                    reused_idle: true,
                    download_chunk: l_chunk,
                });
            }
            if c_link.handle.is_closed() {
                return Err(anyhow::Error::new(russh::Error::Disconnect).context("独立传输连接已关闭"));
            }
            let l_permit = match c_link.state.try_acquire_channel_with_notify(Some(c_session.pool_channel_changed.clone())) {
                Some(l_p) => {
                    z_idle_retry = false;
                    Some(l_p)
                }
                None => {
                    if has_idle_on(c_session, z_key) {
                        if z_idle_retry {
                            drop_idle_on(c_session, z_key);
                            z_idle_retry = false;
                        } else {
                            z_idle_retry = true;
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                    let l_notified = c_link.state.channel_quota.changed.notified();
                    tokio::pin!(l_notified);
                    l_notified.as_mut().enable();
                    if has_idle_on(c_session, z_key)
                        || c_link.state.channel_quota.has_capacity()
                        || c_link.handle.is_closed()
                    {
                        continue;
                    }
                    let l_closed = c_session.closed_notify.notified();
                    tokio::select! {
                        biased;
                        _ = l_closed => return Err(anyhow::Error::new(russh::Error::Disconnect).context("SSH 尚未连接")),
                        _ = &mut l_notified => {}
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                    continue;
                }
            };
            match open_sftp_channel(&c_link.handle).await {
                Ok(l_channel) => break SftpStream::new(l_channel, c_link.handle.clone(), l_permit),
                Err(err) if !c_link.handle.is_closed() && channel_open_refused(&err) => {
                    let l_other_active = c_link.state.channel_quota.on_refused(l_permit.is_some());
                    drop(l_permit);
                    let l_had_idle = has_idle_on(c_session, z_key);
                    drop_idle_on(c_session, z_key);
                    let l_released_browse = self.release_browse_on_link(c_session, z_key, &err).await?;
                    z_refusals += 1;
                    if (l_had_idle || l_released_browse) && z_refusals <= 2 {
                        let l_wait_ms = (c_session.latency_ms.load(Ordering::Relaxed).max(0) as u64 + 250).clamp(300, 1200);
                        tokio::time::sleep(Duration::from_millis(l_wait_ms)).await;
                        continue;
                    }
                    if l_other_active > 0 && z_refusals <= 2 {
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => {
                    drop(l_permit);
                    drop_idle_on(c_session, z_key);
                    return Err(err);
                }
            }
        };
        init_transfer_sftp(c_session, z_stream, Some(c_link.clone()), c_probe_limits).await
    }

    // 传输先写同目录、带任务标识与文件名短哈希的临时文件 (排他创建), 完成后改为目标名: 中途失败或取消时目标保持原样.
    // c_part 记录临时文件的归属 (见 PartOwner), 调用方据此只清理确认属于本任务的文件; c_committing 表示已进入提交阶段.
    // c_resume 为断点 (见 run_task): 临时文件已存在时重新打开它, 从断点继续.
    async fn run_transfer(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_upload: bool,
        c_local: PathBuf,
        c_remote: String,
        c_overwrite: bool,
        c_part: &Arc<PartOwner>,
        c_committing: &AtomicBool,
        c_segmented_active: &AtomicBool,
        c_stop_rx: tokio::sync::watch::Receiver<bool>,
        c_resume: &mut TransferResume,
        c_link_used: &mut Option<SshLink>,
        c_reused_idle: &mut bool,
        c_remote_part: &mut Option<(Arc<RawSftpSession>, Option<String>, SftpAbort, bool)>,
        c_parallel: Option<&Arc<ParallelFileProgress>>,
    ) -> Result<()> {
        c_part.settle();
        let z_tag = c_part.tag(c_task);
        if c_upload {
            use russh_sftp::protocol::{FileAttributes, OpenFlags};
            let ((mut source, z_source), z_sftp) = tokio::try_join!(
                async {
                    ensure!(tokio::fs::metadata(&c_local).await?.is_file(), "上传源必须是普通文件");
                    let l_file = tokio::fs::File::open(&c_local).await?;
                    let l_metadata = l_file.metadata().await?;
                    ensure!(l_metadata.is_file(), "上传源必须是普通文件");
                    Ok((l_file, l_metadata))
                },
                // 上传路径不探测 limits@openssh.com, 省去首传 1 RTT (F5); 3 路小文件批按需分散至多专连 (O4).
                self.open_transfer_raw_with_options(
                    c_session,
                    c_task,
                    Some(c_link_used),
                    false,
                    c_session.desired_pool_conns(c_parallel.is_some()),
                ),
            )?;
            let (z_raw, z_version, z_link, z_abort) = (z_sftp.raw, z_sftp.version, z_sftp.dedicated_link, z_sftp.abort);
            *c_reused_idle = z_sftp.reused_idle;
            let z_remote_part = c_remote_part.insert((z_raw.clone(), None, z_abort.clone(), false));
            let total = z_source.len();
            if let Some(l_p) = c_parallel {
                l_p.set_actual_total(total);
            }
            let z_mtime = z_source.modified().ok().and_then(|c| c.duration_since(UNIX_EPOCH).ok()).map(|c| c.as_nanos() as u64);
            let mut z_start = resume_offset(c_resume, c_part.owned(), total, z_mtime)?;
            let z_check_resume = z_start > 0;
            let z_part = part_name(&c_remote, &z_tag);
            // 续传: 按读写方式打开 (不隐式创建), 之后全部按这个句柄操作, 不再按路径: 路径期间被替换也不会动到别的文件.
            // 先按句柄核对长度, 再比对断点前一段 (最多 32 KiB) 与本地源文件是否一致; 长度不足、无法确认或内容不符时,
            // 按句柄截断后从头重传. 已不存在时重新排他创建.
            let mut z_base_rtt: Option<Duration> = None;
            let mut z_record_rtt = |c_rtt: Duration| {
                z_base_rtt = Some(z_base_rtt.map_or(c_rtt, |l_prev| l_prev.min(c_rtt)));
            };
            let mut z_resumed = None;
            if z_start > 0 {
                let l_open_at = Instant::now();
                match tokio::time::timeout(Duration::from_secs(15), z_raw.open(z_part.clone(), OpenFlags::READ | OpenFlags::WRITE, FileAttributes::default())).await.context("打开远端临时文件超时")? {
                    Ok(l_opened) => {
                        z_record_rtt(l_open_at.elapsed());
                        z_remote_part.1 = Some(l_opened.handle.clone());
                        let l_fstat_at = Instant::now();
                        let l_size = tokio::time::timeout(Duration::from_secs(15), z_raw.fstat(l_opened.handle.clone()))
                            .await
                            .context("检查远端临时文件超时")??
                            .attrs
                            .size;
                        z_record_rtt(l_fstat_at.elapsed());
                        let l_tail = z_start.min(32 * 1024);
                        let l_same = l_size.is_some_and(|c| c >= z_start) && {
                            let mut l_local = vec![0u8; l_tail as usize];
                            source.seek(SeekFrom::Start(z_start - l_tail)).await.context("定位本地文件续传位置失败")?;
                            source.read_exact(&mut l_local).await.context("读取本地文件失败")?;
                            let l_remote = read_remote_exact(&z_raw, &l_opened.handle, z_start - l_tail, l_tail as usize, DOWNLOAD_CHUNK, Duration::from_secs(60)).await?;
                            l_remote == l_local
                        };
                        if !l_same {
                            z_start = 0;
                            c_resume.reset();
                            let l_attrs = FileAttributes { size: Some(0), ..FileAttributes::default() };
                            tokio::time::timeout(Duration::from_secs(15), z_raw.fsetstat(l_opened.handle.clone(), l_attrs))
                                .await
                                .context("截断远端临时文件超时")??;
                        }
                        z_resumed = Some(l_opened.handle);
                    }
                    Err(russh_sftp::client::error::Error::Status(l_status))
                        if l_status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
                    {
                        z_record_rtt(l_open_at.elapsed());
                        c_part.state.store(PART_NONE, Ordering::Release);
                        z_start = 0;
                        c_resume.reset();
                    }
                    Err(err) => return Err(anyhow::Error::from(err).context("打开远端临时文件失败")),
                }
            }
            // 已确认由本任务创建而需从头重传: 截断重写. 否则排他创建, 在独立任务里发出并由它登记结果 (见 PartOwner):
            // 调用方此时被取消, 结果也会落到归属记录里; 服务器明确拒绝 (如同名文件已存在) 记为未创建, 超时或断线记为结果未知,
            // 两者都不会被清理或截断.
            let z_open = async {
                if let Some(l_handle) = z_resumed {
                    return anyhow::Ok((l_handle, None));
                }
                let l_open_at = Instant::now();
                let l_opened = if c_part.owned() {
                    tokio::time::timeout(Duration::from_secs(15), z_raw.open(z_part.clone(), OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE, FileAttributes::default()))
                        .await
                        .context("打开远端临时文件超时")??
                } else {
                    let l_gen = c_part.round.load(Ordering::Acquire);
                    c_part.state.store(PART_PENDING, Ordering::Release);
                    let (l_raw, l_path, l_owner) = (z_raw.clone(), z_part.clone(), c_part.clone());
                    let l_created = tokio::spawn(async move {
                        let l_result = tokio::time::timeout(
                            Duration::from_secs(15),
                            l_raw.open(l_path.clone(), OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::EXCLUDE, FileAttributes::default()),
                        )
                        .await;
                        let l_cleanup = l_owner.record(l_gen, match &l_result {
                            Ok(Ok(_)) => PART_OWNED,
                            Ok(Err(err)) if sftp_definite(err) => PART_NONE,
                            _ => PART_UNKNOWN,
                        });
                        // 迟到的创建确认由创建任务清理, 对应文件名在外层按可能遗留报告.
                        if l_cleanup && let Ok(Ok(l_opened)) = &l_result {
                            let _ = tokio::time::timeout(Duration::from_secs(10), remove_remote_part(&l_raw, l_path, Some(l_opened.handle.clone()))).await;
                        }
                        l_result
                    });
                    l_created.await.context("创建远端临时文件任务异常")?.context("创建远端临时文件超时")??
                };
                let l_open_rtt = l_open_at.elapsed();
                z_remote_part.1 = Some(l_opened.handle.clone());
                Ok((l_opened.handle, Some(l_open_rtt)))
            };
            // 检查目标与打开临时文件同时发出, 省一次往返, 并借控制 RPC 零开销采样本连接真实 1-RTT.
            // 用 lstat 而非 stat: 识别悬空符号链接并避免沿符号链接覆写, 同时禁止把已有远端目录当作文件覆写.
            let ((z_stat, z_stat_rtt), z_opened) = tokio::join!(
                async {
                    let l_stat_at = Instant::now();
                    let l_res = tokio::time::timeout(Duration::from_secs(15), z_raw.lstat(c_remote.clone())).await;
                    (l_res, l_stat_at.elapsed())
                },
                z_open,
            );
            // 只有"不存在"算正常结果; 超时、权限和连接错误直接报错.
            let z_existing = match z_stat.context("检查远端目标超时")? {
                Ok(l_attrs) => {
                    z_record_rtt(z_stat_rtt);
                    Some(l_attrs)
                }
                Err(russh_sftp::client::error::Error::Status(l_status))
                    if l_status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
                {
                    z_record_rtt(z_stat_rtt);
                    None
                }
                Err(err) => return Err(anyhow::Error::from(err).context("检查远端目标失败")),
            };
            let z_exists = z_existing.is_some();
            ensure!(c_overwrite || !z_exists, "远端目标已存在");
            if let Some(l_existing) = &z_existing {
                let l_kind = l_existing.attrs.file_type();
                ensure!(!l_kind.is_dir(), "远端目标已是目录, 无法作为文件覆写");
                ensure!(!l_kind.is_symlink(), "远端目标是符号链接, 无法覆写");
            }
            let (z_handle, z_open_rtt) = z_opened?;
            if let Some(l_rtt) = z_open_rtt {
                z_record_rtt(l_rtt);
            }
            let z_upload_queue_seconds = adaptive_queue_seconds(z_base_rtt, true);
            // 仅续传需要定位, 首次打开的本地句柄已经在文件开头.
            if z_check_resume {
                source.seek(SeekFrom::Start(z_start)).await.context("定位本地文件续传位置失败")?;
            }
            if let Some(l_p) = c_parallel {
                l_p.set_retrying(false);
                l_p.update_bytes(c_task, z_start, false);
                ensure_task_running(c_task);
            } else {
                mark_task(c_task, "running", None);
                update_progress(c_task, z_start, total, false);
            }
            let (z_link_kind, z_route) = match c_link_used.as_ref() {
                Some(l_l) => (if l_l.dedicated { "专连" } else { "主连" }, l_l.state.route_label()),
                None => ("主连", c_session.main_link.route_label()),
            };
            // 进入数据写入阶段: 取消或中断时立即截断写流并另开干净通道清理临时文件 (F10).
            z_remote_part.3 = true;
            let z_written = async {
                let (z_sem, z_max_window, z_min_window) = if z_link.is_some() {
                    (&c_session.upload_inflight, UPLOAD_WINDOW, 8usize)
                } else {
                    (&c_session.upload_main_inflight, UPLOAD_MAIN_WINDOW, 4usize)
                };
                // 起始窗口快速爬升, 慢速线路按实测吞吐与 1-RTT 推导的排队系数限制在途量, 高速线路 1-2 个 RTT 拉满上限.
                let mut z_window = TRANSFER_INITIAL_WINDOW.min(z_max_window);
                let mut z_offset = z_start;
                let mut z_acked = z_start;
                // 只保留未确认块的偏移. 最早的未确认块是续传断点, 较晚的确认也能立即腾出发送名额.
                let mut z_unconfirmed = BTreeSet::new();
                // 只测本次实际发送的数据. 续传的已有字节不计入进度用时.
                let z_data_start = Instant::now();
                // 近窗滚动速率用于滑窗收放, 首块确认时重置采样起点, 配合非对称 EWMA 快速响应掉速.
                let mut z_rate_at = z_data_start;
                let mut z_rate_bytes = z_start;
                let mut z_first_ack_received = false;
                let mut z_recent_rate: Option<f64> = None;
                let z_send_size = total - z_start;
                let z_checkpoints = [z_send_size.div_ceil(20), z_send_size.div_ceil(4), z_send_size.div_ceil(2), z_send_size];
                let mut z_last_ack = None;
                let z_socket_writes = upload_socket_writes(c_session, z_link.as_ref().map(|(c, _)| &c.handle));
                let z_socket_start = z_socket_writes.as_ref().map(|c| c.lock().unwrap_or_else(PoisonError::into_inner).totals());
                // RAII 诊断守卫: 正常完成、出错或被取消丢弃 Future 时均写入诊断摘要 (F13).
                let mut z_diag = UploadDiagGuard {
                    task: c_task.clone(),
                    link_kind: z_link_kind,
                    route: z_route,
                    start: z_start,
                    send_size: z_send_size,
                    max_window: z_max_window,
                    data_start: z_data_start,
                    acked: z_start,
                    first_send: None,
                    first_ack: None,
                    longest_ack_gap: (Duration::ZERO, 0, 0),
                    confirmed_times: [None; 4],
                    socket_start: z_socket_start,
                    socket_samples: [None; 2],
                    published: false,
                };
                let (z_chunks_tx, mut z_chunks_rx) = mpsc::channel::<Result<Vec<u8>>>(32);
                let mut z_reader_set = tokio::task::JoinSet::new();
                z_reader_set.spawn(async move {
                    if let Err(err) = prefetch_upload(source, total - z_start, &z_chunks_tx).await {
                        let _ = z_chunks_tx.send(Err(err)).await;
                    }
                });
                let mut z_writes = FuturesUnordered::new();
                let mut z_reading = true;
                let z_ack_timeout = tokio::time::sleep(TRANSFER_STALL);
                tokio::pin!(z_ack_timeout);
                while z_reading || !z_writes.is_empty() {
                    // 等共享名额时继续收确认, 保留同一次 acquire 的排队位置, 避免其他文件不断抢回刚释放的名额.
                    let l_next = async {
                        let Some(l_chunk) = z_chunks_rx.recv().await else { return anyhow::Ok(None); };
                        let l_chunk = l_chunk?;
                        let l_permit = z_sem.clone().acquire_owned().await?;
                        Ok(Some((l_chunk, l_permit)))
                    };
                    tokio::pin!(l_next);
                    let l_request = loop {
                        if !z_reading && z_writes.is_empty() {
                            break None;
                        }
                        let l_target = transfer_target_window(
                            z_window,
                            z_max_window,
                            z_min_window,
                            z_acked - z_start,
                            z_data_start.elapsed(),
                            z_recent_rate,
                            UPLOAD_CHUNK,
                            z_upload_queue_seconds,
                        );
                        let l_can_queue = z_reading && z_writes.len() < l_target;
                        tokio::select! {
                            biased;
                            Some(l_first) = z_writes.next(), if !z_writes.is_empty() => {
                                let l_previous = z_acked;
                                let l_inflight = z_writes.len() + 1;
                                let mut l_acked_blocks = 0usize;
                                let l_recorded = (|| {
                                    let mut l_done = Some(l_first);
                                    while let Some(l_result) = l_done {
                                        let (l_offset, l_len) = l_result?;
                                        z_acked += l_len;
                                        l_acked_blocks += 1;
                                        z_unconfirmed.remove(&l_offset);
                                        l_done = z_writes.next().now_or_never().flatten();
                                    }
                                    anyhow::Ok(())
                                })();
                                let l_contiguous = z_unconfirmed.first().copied().unwrap_or(z_offset);
                                c_resume.offset = l_contiguous;
                                z_diag.acked = z_acked;
                                if let Some(l_p) = c_parallel {
                                    l_p.update_bytes(c_task, z_acked, true);
                                } else {
                                    update_progress(c_task, z_acked, total, true);
                                }
                                if z_acked > l_previous {
                                    if !z_first_ack_received {
                                        z_first_ack_received = true;
                                        z_rate_at = Instant::now();
                                        z_rate_bytes = z_acked;
                                    } else {
                                        let l_rate_dt = z_rate_at.elapsed();
                                        if l_rate_dt >= UPLOAD_RATE_SAMPLE {
                                            let l_sample = (z_acked - z_rate_bytes) as f64 / l_rate_dt.as_secs_f64();
                                            z_recent_rate = Some(smooth_transfer_rate(z_recent_rate, l_sample));
                                            z_rate_at = Instant::now();
                                            z_rate_bytes = z_acked;
                                        }
                                    }
                                    z_window = z_window.saturating_add(l_acked_blocks.saturating_mul(2)).min(z_max_window);
                                    z_ack_timeout.as_mut().reset(tokio::time::Instant::now() + TRANSFER_STALL);
                                    let l_elapsed = z_data_start.elapsed();
                                    z_diag.first_ack.get_or_insert(l_elapsed);
                                    if let Some(l_last) = z_last_ack.replace(l_elapsed) {
                                        let l_gap = l_elapsed - l_last;
                                        if l_gap > z_diag.longest_ack_gap.0 {
                                            z_diag.longest_ack_gap = (l_gap, l_previous, l_inflight);
                                        }
                                    }
                                    for (i, (l_time, l_target)) in z_diag.confirmed_times.iter_mut().zip(z_checkpoints).enumerate() {
                                        if l_time.is_none() && z_acked - z_start >= l_target {
                                            *l_time = Some(l_elapsed);
                                            if let (Some(l_sample), Some(l_writes)) = (z_diag.socket_samples.get_mut(i), &z_socket_writes) {
                                                let (l_bytes, l_wait) = l_writes.lock().unwrap_or_else(PoisonError::into_inner).totals();
                                                *l_sample = Some((z_offset - z_start, l_bytes, l_wait));
                                            }
                                        }
                                    }
                                }
                                l_recorded?;
                            }
                            _ = &mut z_ack_timeout, if !z_writes.is_empty() => {
                                // SSH 仍可能回应保活, 但 SFTP 不再确认写入. 从最后一个连续确认的断点重试.
                                return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "上传 60 秒未收到写入确认").into());
                            }
                            l_next = &mut l_next, if l_can_queue => break l_next?,
                        }
                    };
                    let Some((l_chunk, l_permit)) = l_request else {
                        z_reading = false;
                        continue;
                    };
                    let l_offset = z_offset;
                    let l_len = l_chunk.len() as u64;
                    if z_writes.is_empty() {
                        z_ack_timeout.as_mut().reset(tokio::time::Instant::now() + TRANSFER_STALL);
                    }
                    z_offset += l_len;
                    z_unconfirmed.insert(l_offset);
                    let (l_raw, l_handle) = (z_raw.clone(), z_handle.clone());
                    let mut l_write = Box::pin(async move {
                        let _l_permit = l_permit;
                        l_raw.write(l_handle, l_offset, l_chunk).await.context("写入远端文件失败")?;
                        anyhow::Ok((l_offset, l_len))
                    });
                    // RawSftpSession::write 在第一次轮询时入队. 按偏移顺序入队, 之后并发等待各自的确认.
                    z_diag.first_send.get_or_insert_with(|| z_data_start.elapsed());
                    let l_ready = l_write.as_mut().now_or_never();
                    z_writes.push(async move {
                        match l_ready {
                            Some(l_result) => l_result,
                            None => l_write.await,
                        }
                    });
                }
                if let Some(l_exit) = z_reader_set.join_next().await {
                    l_exit.context("读取本地文件任务异常")?;
                }
                ensure!(z_acked == total, "上传数据不完整");
                z_diag.publish(true);
                Ok::<_, anyhow::Error>(())
            }
            .await;
            // 写入已失败时仅短暂尝试关闭句柄 (3 秒), 避免断线或拥塞时再白等 60 秒才进入重试.
            let z_closed = tokio::time::timeout(
                Duration::from_secs(if z_written.is_ok() { 60 } else { 3 }),
                z_raw.close(z_handle),
            )
            .await;
            if matches!(z_closed, Ok(Ok(_))) {
                z_remote_part.1 = None;
            }
            z_written?;
            z_closed.context("关闭远端文件超时")?.context("关闭远端文件失败")?;
            // 经过续传的文件提交前核对长度, 不把缺段或多余数据的文件改为正式名.
            if z_start > 0 {
                let l_size = tokio::time::timeout(Duration::from_secs(60), z_raw.stat(z_part.clone()))
                    .await
                    .context("检查远端临时文件超时")??
                    .attrs
                    .size;
                ensure!(l_size.is_none_or(|c| c == total), "续传后远端临时文件长度不符");
            }
            // F3: 覆盖上传的 setstat(z_part) 前移到置 PART_NONE 与 c_committing = true 之前执行:
            // 此时目标文件尚未改动, 遇网络中断仍由外层正常清理/续传而不丢弃 100% 已传数据.
            if let Some(l_permissions) = z_existing.and_then(|c| c.attrs.permissions) {
                let l_attrs = FileAttributes { permissions: Some(l_permissions & 0o0777), ..FileAttributes::default() };
                let l_set = tokio::time::timeout(Duration::from_secs(60), z_raw.setstat(z_part.clone(), l_attrs))
                    .await
                    .context("设置远端文件权限超时")?;
                if let Err(err) = l_set && !sftp_definite(&err) {
                    return Err(anyhow::Error::from(err).context("设置远端文件权限失败"));
                }
            }
            // 提交阶段 (改名) 放进独立任务, 取消时等待实际结果, 避免留下旧文件已改名、新文件未就位的中间状态.
            // 临时文件此后归提交任务负责, 外层不再清理.
            c_part.state.store(PART_NONE, Ordering::Release);
            c_committing.store(true, Ordering::Release);
            let z_posix_rename = z_version.extensions.get("posix-rename@openssh.com").is_some_and(|c| c == "1");
            let z_commit = tokio::spawn(commit_upload(z_raw.clone(), z_part, c_remote, c_overwrite, z_exists, z_posix_rename));
            z_commit.await.context("提交上传任务异常")??;
            // 只放回成功结束的会话: 失败或取消时可能还有未完成的请求.
            if let Some((l_link, l_alive)) = z_link {
                put_idle_sftp(c_session, l_link, l_alive, z_abort, (z_raw, z_version));
            } else {
                z_abort.abort();
            }
        } else {
            use russh_sftp::protocol::{FileAttributes, OpenFlags};
            // F8: 用 symlink_metadata 预检悬空符号链接、Windows 目录符号链接 (mklink /D) 与只读目标, 命中直接快败.
            if let Ok(z_metadata) = tokio::fs::symlink_metadata(&c_local).await {
                check_local_download_metadata(&z_metadata, c_overwrite)?;
            }
            // 下载首次按需探测 limits@openssh.com (F5), 3 路小文件批或同会话多并发按需分散至连接池 (O4).
            let z_sftp = self
                .open_transfer_raw_with_options(
                    c_session,
                    c_task,
                    Some(c_link_used),
                    true,
                    c_session.desired_pool_conns(c_parallel.is_some()),
                )
                .await?;
            let (z_raw, z_version, z_link, z_download_chunk) = (z_sftp.raw, z_sftp.version, z_sftp.dedicated_link, z_sftp.download_chunk);
            *c_reused_idle = z_sftp.reused_idle;
            // 异常提前返回或取消时即时关闭下载 SFTP 通道并归还通道配额, 成功放回空闲池前再取出.
            struct AbortOnDrop(Option<SftpAbort>);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    if let Some(l_abort) = self.0.take() {
                        l_abort.abort();
                    }
                }
            }
            let mut z_abort_guard = AbortOnDrop(Some(z_sftp.abort));
            // 先打开再按句柄取信息: 按路径分别查询时, 路径恰好被替换会让长度检查与实际读取对应两个文件;
            // 同步记录 open 与 fstat 耗时取小值作为本连接无排队污染的真实 1-RTT 采样.
            let z_open_at = Instant::now();
            let z_handle = tokio::time::timeout(
                Duration::from_secs(15),
                z_raw.open(c_remote.clone(), OpenFlags::READ, FileAttributes::default()),
            )
            .await
            .context("打开远端源文件超时")??
            .handle;
            let z_open_rtt = z_open_at.elapsed();
            let z_fstat_at = Instant::now();
            let z_metadata = tokio::time::timeout(Duration::from_secs(15), z_raw.fstat(z_handle.clone()))
                .await
                .context("读取远端文件信息超时")??
                .attrs;
            let z_fstat_rtt = z_fstat_at.elapsed();
            let z_base_rtt = z_open_rtt.min(z_fstat_rtt);
            let z_download_queue_seconds = adaptive_queue_seconds(Some(z_base_rtt), false);
            // F11: 兼容不返回 Unix 权限位的非标/对象网关 SFTP 服务 (与 prepare_directory 保持一致).
            let z_is_regular = z_metadata.file_type().is_file()
                || (z_metadata.permissions.is_none() && z_metadata.size.is_some());
            ensure!(z_is_regular, "下载源必须是普通文件");
            let total = z_metadata.size.context("服务器未返回文件长度")?;
            if let Some(l_p) = c_parallel {
                l_p.set_actual_total(total);
            }
            // OPT3: 确认 total >= 12 MiB 后才计入并发大文件下载计数, 按并发大下载数自适应收敛分段路数 (1->3, 2->2, >=3->1),
            // 不与上传混计, 避免全双工慢上传误伤唯一大下载.
            let (_z_large_dl_guard, z_large_dl_cap) = if total >= SEGMENTED_DOWNLOAD_MIN_BYTES {
                let (l_guard, l_count) = ActiveLargeDownloadGuard::enter(c_session);
                (Some(l_guard), adaptive_segment_cap(l_count))
            } else {
                (None, 1)
            };
            // F15: 保留无 mtime 一致性校验 (必须从 0 重下), 同时记下诊断提示避免用户误以为死循环.
            let z_no_mtime_restart = c_part.owned() && c_resume.has_progress() && z_metadata.mtime.is_none();
            let z_remote_mtime = z_metadata.mtime.map(u64::from);
            let mut z_start = resume_offset(c_resume, c_part.owned(), total, z_remote_mtime)?;
            let z_part = local_part_path(&c_local, &z_tag);
            // 续传打开本任务已创建的临时文件 (不隐式创建):
            // - 若存在分段下载位图 (completed_ranges), 校验总长 == total 与首个已完成区间尾块后保留全部已完成分片;
            // - 否则按连续前缀校验尾块并截断至 z_start.
            let mut z_dest = None;
            if c_part.owned() {
                match tokio::fs::OpenOptions::new().read(true).write(true).open(&z_part).await {
                    Ok(mut l_dest) => {
                        let l_meta_len = l_dest.metadata().await.context("读取本地临时文件失败")?.len();
                        if !c_resume.completed_ranges.is_empty() {
                            let l_check_range = c_resume.completed_ranges.first().copied();
                            let l_same = l_meta_len == total
                                && match l_check_range {
                                    Some((l_rs, l_re)) if l_re > l_rs => {
                                        let l_tail = (l_re - l_rs).min(32 * 1024);
                                        let mut l_local = vec![0u8; l_tail as usize];
                                        l_dest.seek(SeekFrom::Start(l_re - l_tail)).await.context("定位本地临时文件失败")?;
                                        l_dest.read_exact(&mut l_local).await.context("读取本地临时文件失败")?;
                                        let l_remote = read_remote_exact(
                                            &z_raw,
                                            &z_handle,
                                            l_re - l_tail,
                                            l_tail as usize,
                                            DOWNLOAD_CHUNK,
                                            Duration::from_secs(60),
                                        )
                                        .await?;
                                        l_local == l_remote
                                    }
                                    _ => false,
                                };
                            if !l_same {
                                z_start = 0;
                                c_resume.reset();
                                l_dest.set_len(0).await.context("截断本地临时文件失败")?;
                                l_dest.seek(SeekFrom::Start(0)).await.context("定位本地临时文件失败")?;
                            }
                        } else {
                            // 源文件只按长度和秒级修改时间判断未变, 同一秒内改写且长度相同时分辨不出:
                            // 再比对断点前一段 (最多 32 KiB) 本地已写内容与远端当前内容, 不一致就从头下载.
                            let l_tail = z_start.min(32 * 1024);
                            let l_same = z_start == 0 || (l_meta_len >= z_start && {
                                let mut l_local = vec![0u8; l_tail as usize];
                                l_dest.seek(SeekFrom::Start(z_start - l_tail)).await.context("定位本地临时文件失败")?;
                                l_dest.read_exact(&mut l_local).await.context("读取本地临时文件失败")?;
                                let l_remote = read_remote_exact(
                                    &z_raw,
                                    &z_handle,
                                    z_start - l_tail,
                                    l_tail as usize,
                                    DOWNLOAD_CHUNK,
                                    Duration::from_secs(60),
                                )
                                .await?;
                                l_local == l_remote
                            });
                            if !l_same {
                                z_start = 0;
                                c_resume.reset();
                            }
                            l_dest.set_len(z_start).await.context("截断本地临时文件失败")?;
                            l_dest.seek(SeekFrom::Start(z_start)).await.context("定位本地临时文件失败")?;
                        }
                        z_dest = Some(l_dest);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        c_part.state.store(PART_NONE, Ordering::Release);
                        z_start = 0;
                        c_resume.reset();
                    }
                    Err(err) => return Err(anyhow::Error::from(err).context("打开本地临时文件失败")),
                }
            }
            let mut dest = match z_dest {
                Some(l_dest) => l_dest,
                // 排他创建放到阻塞线程并由它登记结果 (见 PartOwner): 目标在网络盘或卡住的挂载点上时不占用异步线程,
                // 调用方被取消时结果也会落到归属记录里. 同名文件已存在时报错且不记为本任务所有, 不会被清理.
                None => {
                    let l_gen = c_part.round.load(Ordering::Acquire);
                    c_part.state.store(PART_PENDING, Ordering::Release);
                    let (l_path, l_owner) = (z_part.clone(), c_part.clone());
                    let l_file = tokio::task::spawn_blocking(move || {
                        let l_result = std::fs::OpenOptions::new().write(true).create_new(true).open(&l_path);
                        // 建成时任务已结束或已换名: 没人再用这个文件, 自行删除.
                        if l_owner.record(l_gen, if l_result.is_ok() { PART_OWNED } else { PART_NONE }) {
                            drop(l_result);
                            let _ = std::fs::remove_file(&l_path);
                            return Err(std::io::ErrorKind::Interrupted.into());
                        }
                        l_result
                    })
                    .await
                    .context("创建本地临时文件任务异常")?
                    .context("创建本地临时文件失败")?;
                    tokio::fs::File::from_std(l_file)
                }
            };
            let z_initial_done = if c_resume.completed_ranges.is_empty() {
                z_start
            } else {
                c_resume.completed_bytes().min(total)
            };
            let z_reported_start = download_inflight_reported_bytes(z_initial_done, total);
            if let Some(l_p) = c_parallel {
                l_p.set_retrying(false);
                l_p.update_bytes(c_task, z_reported_start, false);
                ensure_task_running(c_task);
            } else {
                mark_task(c_task, "running", None);
                update_progress(c_task, z_reported_start, total, false);
            }
            let (z_link_kind, z_route) = match c_link_used.as_ref() {
                Some(l_l) => (if l_l.dedicated { "专连" } else { "主连" }, l_l.state.route_label()),
                None => ("主连", c_session.main_link.route_label()),
            };
            let (z_pool_conns, z_pool_max_allowed, z_pool_degraded) = c_session.pool_diag_snapshot();
            let z_data_start = Instant::now();
            // RAII 下载诊断守卫: 成功、失败或取消均写入完整指标 (含连接池条数、分段路数、降级原因、块长、短读、窗口峰值、路由与无 mtime 提示).
            let mut z_diag = DownloadDiagGuard {
                task: c_task.clone(),
                link_kind: z_link_kind,
                route: z_route,
                pool_conns: if z_link.is_some() { z_pool_conns.max(1) } else { 0 },
                pool_max_allowed: z_pool_max_allowed,
                segment_workers: 0,
                pool_degraded: z_pool_degraded,
                negotiated_chunk: z_download_chunk,
                current_chunk: z_download_chunk,
                short_reads: 0,
                peak_window: 0,
                start: z_initial_done,
                count: z_initial_done,
                total,
                data_start: z_data_start,
                read_elapsed: Duration::ZERO,
                write_elapsed: Duration::ZERO,
                no_mtime_restart: z_no_mtime_restart,
                atomic_count: None,
                atomic_short_reads: None,
                atomic_peak_window: None,
                atomic_min_chunk: None,
                atomic_read_ms: None,
                atomic_write_ms: None,
                published: false,
            };
            if z_no_mtime_restart {
                // 重连刚从头开始时即写入一次可见提示, 便于用户在任务运行期间查看详情了解原因.
                z_diag.publish_note_only();
            }

            // O6 + OPT2 + OPT3: 精确已知长度 >= 12 MiB 且可用独立连接、并发大下载允许 >= 2 路且池有效上限 >= 2,
            // 或续传已有分段位图时, 直接以首条已就绪专连零等待启动 Worker 0, 后台异步单飞探活补扩第 2/3 条专连动态接入;
            // 3 并发及以上大文件非位图续传自动收敛至 1 路直走顺序单流写盘, 消除 9 通道扇出与随机写盘抖动.
            let z_has_bitmap_resume = !c_resume.completed_ranges.is_empty();
            let z_has_auto_auth = c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).is_some();
            let z_pool_effective_max = c_session.pool_effective_max_conns();
            let z_target_workers = if z_has_auto_auth {
                z_large_dl_cap.clamp(1, TRANSFER_POOL_MAX_CONNS)
            } else {
                1
            };
            let z_try_segmented = z_link.is_some()
                && (z_has_bitmap_resume
                    || (total >= SEGMENTED_DOWNLOAD_MIN_BYTES
                        && z_has_auto_auth
                        && z_pool_effective_max >= 2
                        && z_target_workers >= 2));
            let z_seg_first = if z_try_segmented {
                let l_first_key = z_link.as_ref().map(|c| c.0.key());
                if let Some(l_reserved) = l_first_key.and_then(|k| Self::reserve_pool_link(c_session, k)) {
                    Some(l_reserved)
                } else if z_has_bitmap_resume {
                    self.ensure_pool_connections(c_session, z_target_workers, l_first_key)
                        .await
                        .into_iter()
                        .next()
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(z_first_pool_link) = z_seg_first {
                let mut z_initial_ranges = c_resume.completed_ranges.clone();
                if z_start > 0 {
                    merge_range(&mut z_initial_ranges, 0, z_start);
                }
                let z_std_file = dest.into_std().await;
                let z_first_sftp = TransferSftp {
                    raw: z_raw,
                    version: z_version,
                    dedicated_link: z_link,
                    abort: z_abort_guard.0.take().expect("下载通道中止句柄应存在"),
                    reused_idle: *c_reused_idle,
                    download_chunk: z_download_chunk,
                };
                self.run_segmented_download(
                    c_session,
                    c_task,
                    &c_remote,
                    total,
                    z_remote_mtime,
                    z_initial_ranges,
                    z_std_file,
                    z_first_sftp,
                    z_handle,
                    Some(z_base_rtt),
                    z_first_pool_link,
                    z_target_workers,
                    z_download_chunk,
                    c_parallel,
                    c_stop_rx,
                    c_segmented_active,
                    &mut z_diag,
                    c_resume,
                )
                .await?;
            } else {
                // 若此前为分段位图续传但当前已退回主连接无专连可用, 截断回已校验连续前缀 z_start 走单流续传.
                if z_has_bitmap_resume {
                    c_resume.completed_ranges.clear();
                    dest.set_len(z_start).await.context("截断本地临时文件失败")?;
                    dest.seek(SeekFrom::Start(z_start)).await.context("定位本地临时文件失败")?;
                    z_diag.start = z_start;
                    z_diag.count = z_start;
                }
                // 合并网络分块 (1 MiB 写缓冲, 与上传一致), 减少提交给本地文件的后台刷盘停顿.
                let mut dest = tokio::io::BufWriter::with_capacity(1024 * 1024, dest);
                let mut count = z_start;
                let z_dedicated = z_link.is_some();
                let z_budget = if z_dedicated { DOWNLOAD_DEDICATED_INFLIGHT_BYTES } else { DOWNLOAD_MAIN_INFLIGHT_BYTES };
                let mut z_pipe = SftpReadPipeline::new(
                    z_dedicated,
                    z_budget,
                    z_download_chunk,
                    z_data_start,
                    z_download_queue_seconds,
                );
                z_diag.peak_window = z_pipe.peak_window;
                let mut z_reader = SftpRangeReader::new(z_raw.clone(), z_handle.clone(), z_start, total, &mut z_pipe);
                let z_read_result: Result<()> = async {
                    while let Some((_, l_data)) = z_reader.next_chunk(None).await? {
                        // 本机磁盘超时按 TimedOut 报出, 重试判断据此与网络超时区分, 不进入网络退避.
                        let l_write_at = Instant::now();
                        tokio::time::timeout(TRANSFER_STALL, dest.write_all(&l_data))
                            .await
                            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "写入本地文件超时"))??;
                        z_diag.write_elapsed += l_write_at.elapsed();
                        count += l_data.len() as u64;
                        // F12: 在 flush / 远端 close / 本地 rename 完成前将上报字节钳制在 total - 1, 保 99% 显示.
                        let l_reported = download_inflight_reported_bytes(count, total);
                        if let Some(l_p) = c_parallel {
                            l_p.update_bytes(c_task, l_reported, true);
                        } else {
                            update_progress(c_task, l_reported, total, true);
                        }
                    }
                    Ok(())
                }
                .await;
                let z_pending_empty = z_reader.is_pending_empty();
                drop(z_reader);
                z_diag.count = count;
                z_diag.current_chunk = z_pipe.chunk_size;
                z_diag.short_reads = z_pipe.short_reads;
                z_diag.peak_window = z_pipe.peak_window;
                z_diag.read_elapsed = z_pipe.read_elapsed;
                // 读远端出错时也写完本地缓冲, 再更新续传断点, 避免重连后的截断与后台写入并发.
                let z_flush_at = Instant::now();
                tokio::time::timeout(TRANSFER_STALL, dest.flush())
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "刷新本地文件超时"))??;
                z_diag.write_elapsed += z_flush_at.elapsed();
                c_resume.offset = count;
                // 显式等待远端文件句柄关闭: 只有成功关闭且无残留请求的会话才会放回复用池, 避免污染下一次下载.
                let z_closed = tokio::time::timeout(
                    Duration::from_secs(if z_read_result.is_ok() { 15 } else { 3 }),
                    z_raw.close(z_handle),
                )
                .await;
                z_read_result?;
                ensure!(count == total, "下载源在传输期间被截断");
                drop(dest);
                // 只放回远端句柄已确认关闭、且无未完成请求的干净会话.
                if z_pending_empty
                    && matches!(z_closed, Ok(Ok(_)))
                    && let Some((l_link, l_alive)) = z_link
                    && let Some(l_abort) = z_abort_guard.0.take()
                {
                    put_idle_sftp(c_session, l_link, l_alive, l_abort, (z_raw, z_version));
                }
            }
            c_committing.store(true, Ordering::Release);
            // 不覆盖时先排他创建目标占住名字 (已存在则失败, 并发的同名下载只有一个能成功), 再用临时文件替换这个空占位;
            // 先检查再改名有空档, rename 本身会替换已有文件. 覆盖时 rename 直接替换, 不会出现目标缺失.
            // 提交放进独立任务: 取消只丢弃等待, 不会停在占位已建、改名未完成的中间状态留下空文件.
            // 临时文件仍由外层失败处理删除; 被提前删掉时这里改名失败并回收占位.
            let z_commit = tokio::spawn(async move {
                if !c_overwrite {
                    match tokio::fs::OpenOptions::new().write(true).create_new(true).open(&c_local).await {
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => bail!("本地目标已存在"),
                        Err(err) => return Err(anyhow::Error::from(err).context("创建本地目标失败")),
                    }
                }
                if let Err(err) = retry_local_file_change(|| tokio::fs::rename(&z_part, &c_local)).await {
                    if !c_overwrite {
                        let _ = tokio::fs::remove_file(&c_local).await;
                    }
                    return Err(anyhow::Error::from(err).context("本地文件改名失败"));
                }
                Ok(())
            });
            z_commit.await.context("提交下载任务异常")??;
            // 提交 (flush / 远端 close / 本地 rename) 全部完成后才推进上报字节至 total (F12).
            if c_parallel.is_none() {
                update_progress(c_task, total, total, total > 0);
            }
            z_diag.publish(true);
        }
        Ok(())
    }

    // O6 + R1/R2/R3/R6/R13 + OPT1/OPT2/OPT3:
    // 大文件动态分片多连接下载: Worker 0 复用已打开专连与句柄零等待起步, 后台异步单飞先探活剔除再补扩辅连动态加入;
    // 独立 OS 写盘线程 (不占 Tokio 阻塞池) 配合有界通道与 60s 写盘超时保护, 全部分片完成走独立 done 信号不误伤空闲通道归还.
    #[allow(clippy::too_many_arguments)]
    async fn run_segmented_download(
        self: &Arc<Self>,
        c_session: &Arc<LiveSession>,
        c_task: &Arc<Mutex<Task>>,
        c_remote: &str,
        c_total: u64,
        c_expected_mtime: Option<u64>,
        c_initial_completed: Vec<(u64, u64)>,
        c_file: std::fs::File,
        c_first_sftp: TransferSftp,
        c_first_handle: String,
        c_first_base_rtt: Option<Duration>,
        c_first_link: (SshLink, PoolReserveGuard),
        c_target_workers: usize,
        c_download_chunk: usize,
        c_parallel: Option<&Arc<ParallelFileProgress>>,
        mut c_stop_rx: tokio::sync::watch::Receiver<bool>,
        c_segmented_active: &AtomicBool,
        c_diag: &mut DownloadDiagGuard,
        c_resume: &mut TransferResume,
    ) -> Result<()> {
        use std::io::{Seek as _, Write as _};

        let z_scheduler = Arc::new(Mutex::new(SegmentScheduler::new(
            c_total,
            SEGMENT_DOWNLOAD_CHUNK_SIZE,
            &c_initial_completed,
            0,
        )));
        let z_sched_notify = Arc::new(Notify::new());
        let z_initial_done = z_scheduler.lock().unwrap_or_else(PoisonError::into_inner).completed_bytes();

        // 入口即建立 RAII 守卫并置 c_segmented_active = true, 立即托管 c_first_sftp.abort:
        // 确保预分配 set_len 或任意早期错误/取消路径均受协同退出与通道中止保护, 杜绝 Windows 句柄未关或通道泄漏.
        let (z_internal_stop_tx, z_internal_stop_rx) = tokio::sync::watch::channel(*c_stop_rx.borrow());
        // R2: 独立“全部分片完成”信号 (与 l_stop_tx 分离), 既即时终止尚在初始化阻塞的兄弟 Worker, 又不阻断健康 Worker 归还 idle_sftp.
        let (z_done_tx, mut z_done_rx) = tokio::sync::watch::channel(false);
        let z_writer_stop_flag = Arc::new(AtomicBool::new(*c_stop_rx.borrow()));
        let z_active_aborts: Arc<Mutex<Vec<SftpAbort>>> = Arc::new(Mutex::new(vec![c_first_sftp.abort.clone()]));

        struct SegmentedActiveGuard<'a> {
            active: &'a AtomicBool,
            writer_stop: Arc<AtomicBool>,
            stop_tx: tokio::sync::watch::Sender<bool>,
            done_tx: tokio::sync::watch::Sender<bool>,
            sched_notify: Arc<Notify>,
            aborts: Arc<Mutex<Vec<SftpAbort>>>,
            disarmed: bool,
        }
        impl SegmentedActiveGuard<'_> {
            fn disarm(&mut self) {
                self.disarmed = true;
                self.active.store(false, Ordering::Release);
            }
        }
        impl Drop for SegmentedActiveGuard<'_> {
            fn drop(&mut self) {
                self.active.store(false, Ordering::Release);
                if self.disarmed {
                    return;
                }
                self.writer_stop.store(true, Ordering::Release);
                let _ = self.stop_tx.send(true);
                let _ = self.done_tx.send(true);
                self.sched_notify.notify_waiters();
                let l_list = std::mem::take(&mut *self.aborts.lock().unwrap_or_else(PoisonError::into_inner));
                for l_abort in l_list {
                    l_abort.abort();
                }
            }
        }
        c_segmented_active.store(true, Ordering::Release);
        let mut z_active_guard = SegmentedActiveGuard {
            active: c_segmented_active,
            writer_stop: z_writer_stop_flag.clone(),
            stop_tx: z_internal_stop_tx.clone(),
            done_tx: z_done_tx.clone(),
            sched_notify: z_sched_notify.clone(),
            aborts: z_active_aborts.clone(),
            disarmed: false,
        };

        // 若位图已覆盖全部区间 (极罕见: 上次恰好写完最后一片后才断连), 无需重拉数据, 直接关闭句柄校验落盘.
        if z_scheduler.lock().unwrap_or_else(PoisonError::into_inner).is_complete() {
            if !*c_stop_rx.borrow() {
                let _ = tokio::time::timeout(Duration::from_secs(10), c_first_sftp.raw.close(c_first_handle)).await;
            }
            drop(c_file);
            return Ok(());
        }
        if *c_stop_rx.borrow() {
            drop(c_file);
            bail!("任务已取消");
        }

        // 先对 .hipssh-part 执行 set_len(total) 提前暴露磁盘空间不足 (位图续传已匹配 total 时跳过),
        // 全程受 c_segmented_active = true 协同取消保护, 任一分支退出前均保证 c_file OS 句柄已同步关闭.
        let z_file = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
            if c_file.metadata().ok().is_none_or(|m| m.len() != c_total) {
                if let Err(err) = c_file.set_len(c_total) {
                    drop(c_file);
                    return Err(err);
                }
            }
            Ok(c_file)
        })
        .await
        .context("预分配本地临时文件任务异常")?
        .context("预分配本地临时文件空间失败")?;

        if *c_stop_rx.borrow() {
            drop(z_file);
            bail!("任务已取消");
        }

        let z_target_workers = c_target_workers.clamp(1, TRANSFER_POOL_MAX_CONNS);
        c_diag.segment_workers = 1;

        let z_atomic_done = Arc::new(AtomicU64::new(z_initial_done));
        let z_last_report_ms = Arc::new(AtomicU64::new(0));
        let z_atomic_short_reads = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let z_atomic_peak_window = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let z_atomic_min_chunk = Arc::new(std::sync::atomic::AtomicUsize::new(c_download_chunk));
        let z_atomic_read_ms = Arc::new(AtomicU64::new(0));
        let z_atomic_write_ms = Arc::new(AtomicU64::new(0));
        c_diag.atomic_count = Some(z_atomic_done.clone());
        c_diag.atomic_short_reads = Some(z_atomic_short_reads.clone());
        c_diag.atomic_peak_window = Some(z_atomic_peak_window.clone());
        c_diag.atomic_min_chunk = Some(z_atomic_min_chunk.clone());
        c_diag.atomic_read_ms = Some(z_atomic_read_ms.clone());
        c_diag.atomic_write_ms = Some(z_atomic_write_ms.clone());

        // R1: 独立 OS 写盘线程 (不占用 Tokio 阻塞池) 独占 std::fs::File, 通过有界 mpsc 通道按 (offset, data) 落盘;
        // 线程启动失败先显式释放 z_file, 退出前必定先关闭 File 句柄再经 oneshot 回传结果.
        let (z_write_tx, mut z_write_rx) = mpsc::channel::<SegmentWriteMsg>(SEGMENT_WRITE_CHANNEL_CAP);
        let z_write_weak = z_write_tx.downgrade();
        let (z_writer_done_tx, mut z_writer_done_rx) = oneshot::channel::<std::io::Result<Vec<(u64, u64)>>>();
        let z_file_slot = Arc::new(Mutex::new(Some(z_file)));
        let z_writer_file_slot = z_file_slot.clone();
        let z_writer_stop_clone = z_writer_stop_flag.clone();
        let z_writer_notify_tx = z_internal_stop_tx.clone();
        let z_writer_ms_clone = z_atomic_write_ms.clone();
        let z_writer_initial = c_initial_completed;
        let z_writer_spawn = std::thread::Builder::new()
            .name("hipssh-seg-writer".into())
            .spawn(move || {
                let mut l_file = match z_writer_file_slot
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    Some(l_f) => l_f,
                    None => {
                        let _ = z_writer_done_tx.send(Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "本地写盘句柄缺失",
                        )));
                        return;
                    }
                };
                let mut l_written = z_writer_initial;
                let mut l_last_pos: Option<u64> = None;
                let mut l_result: Option<std::io::Result<Vec<(u64, u64)>>> = None;
                while let Some(l_msg) = z_write_rx.blocking_recv() {
                    if z_writer_stop_clone.load(Ordering::Acquire) {
                        break;
                    }
                    let l_t0 = Instant::now();
                    if l_last_pos != Some(l_msg.offset) {
                        if let Err(err) = l_file.seek(SeekFrom::Start(l_msg.offset)) {
                            z_writer_stop_clone.store(true, Ordering::Release);
                            let _ = z_writer_notify_tx.send(true);
                            drop(z_write_rx);
                            drop(l_file);
                            let _ = z_writer_done_tx.send(Err(err));
                            return;
                        }
                    }
                    if let Err(err) = l_file.write_all(&l_msg.data) {
                        z_writer_stop_clone.store(true, Ordering::Release);
                        let _ = z_writer_notify_tx.send(true);
                        drop(z_write_rx);
                        drop(l_file);
                        let _ = z_writer_done_tx.send(Err(err));
                        return;
                    }
                    let l_end = l_msg.offset + l_msg.data.len() as u64;
                    l_last_pos = Some(l_end);
                    merge_range(&mut l_written, l_msg.offset, l_end);
                    z_writer_ms_clone.fetch_add(l_t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                if !z_writer_stop_clone.load(Ordering::Acquire) {
                    let l_t0 = Instant::now();
                    if let Err(err) = l_file.flush() {
                        l_result = Some(Err(err));
                    } else {
                        z_writer_ms_clone.fetch_add(l_t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                    }
                }
                // 先释放 OS File 句柄再通过 oneshot 通知主任务, 保证 Windows 下随即清理 .hipssh-part 无句柄占用冲突.
                drop(l_file);
                let _ = z_writer_done_tx.send(l_result.unwrap_or(Ok(l_written)));
            });
        if let Err(err) = z_writer_spawn {
            drop(z_file_slot.lock().unwrap_or_else(PoisonError::into_inner).take());
            return Err(anyhow::Error::from(err).context("启动分段写盘线程失败"));
        }

        let z_ctx = Arc::new(SegmentedWorkerCtx {
            backend: self.clone(),
            session: c_session.clone(),
            task: c_task.clone(),
            remote: c_remote.to_owned(),
            total: c_total,
            expected_mtime: c_expected_mtime,
            download_chunk: c_download_chunk,
            parallel: c_parallel.cloned(),
            scheduler: z_scheduler.clone(),
            sched_notify: z_sched_notify.clone(),
            write_weak: z_write_weak,
            stop_tx: z_internal_stop_tx.clone(),
            done_tx: z_done_tx.clone(),
            writer_stop_flag: z_writer_stop_flag.clone(),
            aborts: z_active_aborts.clone(),
            atomic_done: z_atomic_done.clone(),
            last_report_ms: z_last_report_ms.clone(),
            short_reads: z_atomic_short_reads.clone(),
            peak_window: z_atomic_peak_window.clone(),
            min_chunk: z_atomic_min_chunk.clone(),
            read_ms: z_atomic_read_ms.clone(),
        });

        // OPT2: Worker 0 直接复用首条健康专连与已打开的 z_first_sftp/z_first_handle 零等待起步拉片.
        let z_first_link_key = c_first_link.0.key();
        let z_first_sftp_key = c_first_sftp.dedicated_link.as_ref().map(|c| c.0.key());
        let (z_preset_0, z_unused_first) = if z_first_sftp_key == Some(z_first_link_key) {
            (Some((c_first_sftp, c_first_handle, c_first_base_rtt)), None)
        } else {
            (None, Some(c_first_sftp))
        };
        if let Some(l_unused) = z_unused_first {
            l_unused.abort.abort();
        }
        let mut z_workers: tokio::task::JoinSet<(Option<anyhow::Error>, bool)> = tokio::task::JoinSet::new();
        {
            let l_ctx = z_ctx.clone();
            let l_w0_tx = z_preset_0.is_some().then(|| z_write_tx.clone());
            let l_stop_rx = z_internal_stop_rx.clone();
            let l_done_rx = z_done_rx.clone();
            z_workers.spawn(run_segmented_worker(l_ctx, c_first_link, z_preset_0, l_w0_tx, l_stop_rx, l_done_rx));
        }

        // OPT2 + R6: 若目标并发 >= 2 且剩余分片 >= 2, 在后台异步单飞先探活剔除死连再补扩第 2/3 条专连,
        // 每就绪 1 条即时推送给主循环动态追加 Worker; 取消或全部分片完成 (done) 时立即协作退出释放预留.
        let (z_aux_tx, mut z_aux_rx) = mpsc::channel::<(SshLink, PoolReserveGuard)>(TRANSFER_POOL_MAX_CONNS);
        let z_remaining_init = z_scheduler.lock().unwrap_or_else(PoisonError::into_inner).remaining_count();
        let mut z_expander: Option<tokio::task::JoinHandle<()>> = if z_target_workers >= 2 && z_remaining_init >= 2 {
            let l_self = self.clone();
            let l_session = c_session.clone();
            let l_scheduler = z_scheduler.clone();
            let mut l_stop_rx = z_internal_stop_rx.clone();
            let mut l_done_rx = z_done_rx.clone();
            Some(tokio::spawn(async move {
                let mut l_handed_keys = vec![z_first_link_key];
                let l_should_stop = |c_stop: &tokio::sync::watch::Receiver<bool>, c_done: &tokio::sync::watch::Receiver<bool>| {
                    *c_stop.borrow()
                        || *c_done.borrow()
                        || l_session.transfer_force_closed.load(Ordering::Acquire)
                        || l_scheduler.lock().unwrap_or_else(PoisonError::into_inner).remaining_count() < 2
                };
                if l_should_stop(&l_stop_rx, &l_done_rx) {
                    return;
                }
                // R6: 先清理已关闭并对 suspect || transfer_idle 槽位探活剔除死连, 再检查已有健康专连并补扩.
                tokio::select! {
                    biased;
                    _ = wait_watch_stop(Some(&mut l_stop_rx)) => return,
                    _ = wait_watch_stop(Some(&mut l_done_rx)) => return,
                    _ = l_self.probe_and_prune_pool_slots(&l_session) => {}
                }
                let l_has_main = l_session
                    .handle
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .is_some_and(|c| !c.is_closed());
                let mut l_expand_exhausted = false;
                for _ in 0..(TRANSFER_POOL_MAX_CONNS * 4) {
                    if l_handed_keys.len() >= z_target_workers || l_should_stop(&l_stop_rx, &l_done_rx) {
                        break;
                    }
                    // 遵循全局无环锁序 (transfer -> browse_sftp -> idle_sftp -> channel_quota) 清理失效槽位,
                    // 扣减空闲 SFTP 数按最低真实忙负载排序, 并按池并发需求扩满至多 3 条专连.
                    let mut l_discarded = Vec::new();
                    let (l_dead, l_existing, l_need_more, l_expand_desired) = {
                        let mut l_pool = l_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
                        let l_browse_key = l_session
                            .browse_sftp
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .as_ref()
                            .filter(|c| c.1 != 0 && c.2.load(Ordering::Acquire))
                            .map(|c| c.1);
                        let l_dead = l_pool.drain_closed(|c| c.link.handle.is_closed());
                        let mut l_idle = l_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner);
                        l_idle.retain(|c| {
                            let l_valid = !c.0.handle.is_closed()
                                && c.2.load(Ordering::Acquire)
                                && c.1.elapsed() < TRANSFER_IDLE
                                && l_pool.is_healthy(c.0.key(), |e| e.link.handle.is_closed());
                            if !l_valid {
                                l_discarded.push(c.3.clone());
                            }
                            l_valid
                        });
                        let mut l_candidates: Vec<(usize, bool, usize, usize)> = l_pool
                            .slots
                            .iter()
                            .enumerate()
                            .filter(|(_, c)| !c.suspect && !c.payload.link.handle.is_closed() && !l_handed_keys.contains(&c.key))
                            .map(|(l_idx, c)| {
                                let l_active = c.payload.link.state.channel_quota.active();
                                let l_idle_cnt = l_idle.iter().filter(|e| e.0.key() == c.key).count();
                                let l_browse = usize::from(l_browse_key == Some(c.key));
                                let l_busy = TransferPoolCore::slot_busy_load(c, l_active, l_idle_cnt, l_browse);
                                (l_busy, l_idle_cnt == 0, l_idx, c.key)
                            })
                            .collect();
                        l_candidates.sort_unstable();
                        let l_existing: Vec<(usize, usize)> = l_candidates
                            .into_iter()
                            .map(|(l_busy, _, _, l_key)| (l_key, l_busy))
                            .collect();
                        let l_expand_desired = z_target_workers.max(l_session.desired_pool_conns(false));
                        let l_cap = l_expand_desired.min(l_pool.effective_max_conns(Instant::now()));
                        let l_need = !l_expand_exhausted
                            && !l_pool.retired
                            && !l_session.transfer_force_closed.load(Ordering::Acquire)
                            && l_pool.slots.len() < l_cap;
                        (l_dead, l_existing, l_need, l_expand_desired)
                    };
                    for l_abort in l_discarded {
                        l_abort.abort();
                    }
                    for l_slot in l_dead {
                        retire_transfer(&l_session, l_slot);
                    }
                    // 优先立刻领取空闲专连; 若池仍有扩容空间且剩余候选均忙, 先扩建新专连摊平负载再回落复用忙连.
                    for (l_key, l_busy) in l_existing {
                        if l_handed_keys.len() >= z_target_workers || l_should_stop(&l_stop_rx, &l_done_rx) {
                            return;
                        }
                        if l_busy > 0 && l_need_more {
                            break;
                        }
                        if let Some(l_reserved) = Self::reserve_pool_link(&l_session, l_key) {
                            l_handed_keys.push(l_key);
                            if z_aux_tx.send(l_reserved).await.is_err() {
                                return;
                            }
                        }
                    }
                    if l_handed_keys.len() >= z_target_workers || l_should_stop(&l_stop_rx, &l_done_rx) {
                        break;
                    }
                    if !l_need_more {
                        break;
                    }
                    let l_step = tokio::select! {
                        biased;
                        _ = wait_watch_stop(Some(&mut l_stop_rx)) => return,
                        _ = wait_watch_stop(Some(&mut l_done_rx)) => return,
                        l_r = l_self.expand_transfer_pool_once(
                            &l_session,
                            l_expand_desired,
                            l_has_main,
                            ExpandWaitPolicy::Unlimited,
                            false,
                        ) => l_r,
                    };
                    match l_step {
                        Ok(ExpandStep::Expanded(_, _)) | Ok(ExpandStep::Waited) => continue,
                        Ok(ExpandStep::ReuseExisting) | Ok(ExpandStep::Fallback(_)) | Err(_) => {
                            l_expand_exhausted = true;
                            continue;
                        }
                    }
                }
            }))
        } else {
            drop(z_aux_tx);
            None
        };
        let mut z_aux_open = z_expander.is_some();
        // 主协程在有 Worker 存活且未完成/未取消期间保留强写发送端, 避免所有 Worker 仍在初始化阶段时 write_weak.upgrade() 提前失效;
        // 一旦收到 done、取消或全部 Worker 退出即立刻释放, 使独立写盘线程关闭通道落盘退出.
        let mut z_main_write_tx = Some(z_write_tx);

        let mut z_external_cancelled = false;
        let mut z_done_seen = *z_done_rx.borrow();
        let mut z_fatal_error: Option<anyhow::Error> = None;
        let mut z_last_net_error: Option<anyhow::Error> = None;
        while !z_workers.is_empty() {
            tokio::select! {
                biased;
                _ = wait_watch_stop(Some(&mut c_stop_rx)), if !z_external_cancelled => {
                    z_external_cancelled = true;
                    z_aux_open = false;
                    drop(z_main_write_tx.take());
                    z_writer_stop_flag.store(true, Ordering::Release);
                    let _ = z_internal_stop_tx.send(true);
                    let l_list = std::mem::take(&mut *z_active_aborts.lock().unwrap_or_else(PoisonError::into_inner));
                    for l_abort in l_list {
                        l_abort.abort();
                    }
                }
                _ = wait_watch_stop(Some(&mut z_done_rx)), if !z_done_seen => {
                    z_done_seen = true;
                    z_aux_open = false;
                    drop(z_main_write_tx.take());
                }
                l_aux = z_aux_rx.recv(), if z_aux_open => {
                    match l_aux {
                        Some(l_aux_link) => {
                            let l_still_need = !z_external_cancelled
                                && !*z_internal_stop_rx.borrow()
                                && !*z_done_rx.borrow()
                                && z_scheduler.lock().unwrap_or_else(PoisonError::into_inner).remaining_count() >= 2;
                            if l_still_need {
                                c_diag.segment_workers += 1;
                                let l_ctx = z_ctx.clone();
                                let l_stop_rx = z_internal_stop_rx.clone();
                                let l_done_rx = z_done_rx.clone();
                                // R2: 辅助 Worker 延迟到初始化成功后再通过 write_weak.upgrade() 持有强写发送端.
                                z_workers.spawn(run_segmented_worker(l_ctx, l_aux_link, None, None, l_stop_rx, l_done_rx));
                            } else {
                                drop(l_aux_link);
                            }
                        }
                        None => {
                            z_aux_open = false;
                        }
                    }
                }
                l_joined = z_workers.join_next() => {
                    match l_joined {
                        Some(Ok((Some(l_err), true))) => {
                            if z_fatal_error.is_none() {
                                z_fatal_error = Some(l_err);
                            }
                        }
                        Some(Ok((Some(l_err), false))) => {
                            z_last_net_error = Some(l_err);
                        }
                        Some(Ok((None, _))) => {}
                        Some(Err(l_join_err)) => {
                            z_scheduler.lock().unwrap_or_else(PoisonError::into_inner).abort("分段下载工作任务异常".into());
                            z_sched_notify.notify_waiters();
                            let _ = z_internal_stop_tx.send(true);
                            if z_fatal_error.is_none() {
                                z_fatal_error = Some(anyhow::Error::new(l_join_err).context("分段下载工作任务异常"));
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        // 所有 Worker 已退出: 立刻释放主写发送端与后台扩池任务, 使独立写盘线程收到通道关闭并尽快落盘关句柄.
        drop(z_main_write_tx.take());
        drop(z_aux_rx);
        if let Some(l_exp) = z_expander.take() {
            l_exp.abort();
        }
        if !z_external_cancelled && *c_stop_rx.borrow() {
            z_external_cancelled = true;
            z_writer_stop_flag.store(true, Ordering::Release);
            let _ = z_internal_stop_tx.send(true);
        }

        // R1: 等待写盘线程收尾期间继续监听迟到取消 (c_stop_rx): 收到取消立刻置 writer_stop_flag 跳过剩余批次与 flush(),
        // 随后仍同步等写盘线程关闭 OS File 句柄退出, 确保 Windows 下 .hipssh-part 无句柄残留.
        let z_writer_res = if z_external_cancelled {
            z_writer_done_rx.await.context("本地写盘任务异常")?
        } else {
            tokio::select! {
                biased;
                l_res = &mut z_writer_done_rx => l_res.context("本地写盘任务异常")?,
                _ = wait_watch_stop(Some(&mut c_stop_rx)) => {
                    z_external_cancelled = true;
                    z_writer_stop_flag.store(true, Ordering::Release);
                    let _ = z_internal_stop_tx.send(true);
                    z_writer_done_rx.await.context("本地写盘任务异常")?
                }
            }
        };
        // 全部 worker 与写盘线程已收尾: disarm 守卫跳过 Drop 广播, 不再触碰任何已归还空闲池的健康通道.
        z_active_guard.disarm();

        // 将聚合指标与最新连接池快照同步回 DownloadDiagGuard, 便于完成/中断/取消三种终态准确输出诊断.
        let (z_pool_conns, z_pool_max, z_pool_deg) = c_session.pool_diag_snapshot();
        c_diag.pool_conns = z_pool_conns.max(1);
        c_diag.pool_max_allowed = z_pool_max;
        c_diag.pool_degraded = z_pool_deg;
        c_diag.count = z_atomic_done.load(Ordering::Acquire).min(c_total);
        c_diag.short_reads = z_atomic_short_reads.load(Ordering::Relaxed);
        c_diag.peak_window = z_atomic_peak_window.load(Ordering::Relaxed);
        c_diag.current_chunk = z_atomic_min_chunk.load(Ordering::Relaxed);
        c_diag.read_elapsed = Duration::from_millis(z_atomic_read_ms.load(Ordering::Relaxed));
        c_diag.write_elapsed = Duration::from_millis(z_atomic_write_ms.load(Ordering::Relaxed));

        if z_external_cancelled {
            bail!("任务已取消");
        }
        let z_written_ranges = z_writer_res.context("写入本地文件失败")?;
        // 仅将经过写盘线程实际 write_all + flush 落盘的区间记入断点位图, 供任务级重试精准续传缺口.
        c_resume.completed_ranges = z_written_ranges.clone();
        c_resume.offset = contiguous_prefix(&z_written_ranges);

        if let Some(l_fatal) = z_fatal_error {
            return Err(l_fatal);
        }
        let z_sched_done = z_scheduler.lock().unwrap_or_else(PoisonError::into_inner).is_complete();
        if z_sched_done && ranges_cover_exact(&z_written_ranges, c_total) {
            c_diag.count = c_total;
            return Ok(());
        }
        if let Some(l_net) = z_last_net_error {
            return Err(l_net);
        }
        let z_abort_msg = z_scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .aborted
            .clone()
            .unwrap_or_else(|| "分段下载数据不完整".into());
        Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, z_abort_msg).into())
    }

    fn mcp_heartbeat(&self, c_args: &Value, c_actor: Actor) -> Result<Value> {
        ensure!(c_actor == Actor::Mcp, "仅 MCP 服务使用心跳");
        let z_id = required_string(c_args, "client_id")?;
        let z_name = c_args.get("name").and_then(Value::as_str).unwrap_or("AI 客户端");
        ensure!(z_id.len() <= 64, "客户端标识过长");
        let mut z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // 不再请求的客户端顺带清理, 防止异常客户端堆积.
        z_state.mcp_clients.retain(|_, c| c.1.elapsed() < Duration::from_secs(60));
        if z_state.mcp_clients.len() < 16 || z_state.mcp_clients.contains_key(z_id) {
            let l_name = z_name.chars().filter(|c| !c.is_control()).take(48).collect();
            z_state.mcp_clients.insert(z_id.to_owned(), (l_name, Instant::now()));
        }
        Ok(json!({"ok":true}))
    }

    // 侧栏记录: 对象 ("[分组] 服务器", 没有服务器时给简短说明) 与点击后浮层显示的执行内容 (输入、命令、路径或任务).
    fn mcp_activity_detail(&self, c_method: &str, c_args: &Value) -> (String, String) {
        let z_task = c_args.get("task_id").and_then(Value::as_str).and_then(|c| {
            let l_task = self.state.lock().ok()?.tasks.get(c).cloned()?;
            let l_task = l_task.lock().ok()?;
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
            // MCP 已把 key、enter 换算进 data, 控制键显示为符号.
            "write_terminal" => visible_keys(z_arg("data")),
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

    // 按设置启动、换端口或关闭 MCP 服务, 返回网址或未运行的原因. 先等旧监听任务结束 (端口释放) 再绑定新端口.
    pub async fn apply_mcp(self: &Arc<Self>) -> std::result::Result<String, String> {
        let mut z_http = self.mcp_http.lock().await;
        if let Some(l_task) = z_http.0.take() {
            l_task.abort();
            let _ = l_task.await;
        }
        crate::mcp::reset_diagnostics();
        if let Ok(mut l_state) = self.state.lock() {
            l_state.mcp_clients.clear();
        }
        let z_result = match self.store.settings() {
            Err(err) => Err(format!("{err:#}")),
            Ok(l_settings) if !l_settings.mcp_enabled => {
                self.cancel_all_mcp_tasks();
                crate::mcp::clear_persisted_sessions(self.data_dir());
                Err("MCP 服务已关闭".into())
            }
            Ok(l_settings) => match crate::mcp::start_http(self.clone(), l_settings.mcp_port).await {
                Ok((l_url, l_task)) => {
                    z_http.0 = Some(l_task);
                    Ok(l_url)
                }
                Err(err) => Err(format!("{err:#}")),
            },
        };
        self.set_mcp_running(z_result.is_ok());
        z_http.1 = z_result.clone();
        z_result
    }

    // 进程退出前立即停止 MCP 监听并释放端口, 保留持久化会话供下次启动无缝续接.
    pub async fn stop_mcp(&self) {
        let mut z_http = self.mcp_http.lock().await;
        if let Some(l_task) = z_http.0.take() {
            l_task.abort();
            let _ = l_task.await;
        }
        crate::mcp::reset_diagnostics();
        if let Ok(mut l_state) = self.state.lock() {
            l_state.mcp_running = false;
            l_state.mcp_clients.clear();
        }
        z_http.1 = Err("MCP 服务已关闭".into());
    }

    // 设置页修改开关与端口: 只由界面直接调用, 不经 call 分派, MCP 客户端无法改动自己的服务.
    pub async fn set_mcp(self: &Arc<Self>, c_enabled: bool, c_port: u16) -> Result<std::result::Result<String, String>> {
        self.store.set_mcp(c_enabled, c_port)?;
        Ok(self.apply_mcp().await)
    }

    pub async fn mcp_status(&self) -> std::result::Result<String, String> {
        self.mcp_http.lock().await.1.clone()
    }

    fn set_mcp_running(&self, c_running: bool) {
        if let Ok(mut z_state) = self.state.lock() {
            z_state.mcp_running = c_running;
        }
    }

    fn state_json(&self, c_actor: Actor) -> Result<Value> {
        let z_connections = self.store.list();
        let z_settings = self.store.settings()?;
        let (z_commands, z_command_groups, z_commands_error, z_proxies) = if c_actor == Actor::User {
            let (l_commands, l_groups, l_error) = match self
                .commands
                .list()
                .and_then(|c| self.commands.groups().map(|l_groups| (c, l_groups)))
            {
                Ok((l_commands, l_groups)) => (l_commands, l_groups, String::new()),
                Err(err) => (Vec::new(), Vec::new(), err.to_string()),
            };
            // 代理列表给界面选择用, 不含密码; 磁盘读取在获取全局状态锁前完成, 避免阻塞终端刷新.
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
            (l_commands, l_groups, l_error, l_proxies)
        } else {
            (Vec::new(), Vec::new(), String::new(), Vec::new())
        };
        // 仅在全局状态锁内克隆轻量索引与 Arc 句柄, 将全部 JSON 序列化、监控快照与任务排序移出锁外, 消除 500ms 轮询拖慢终端交互.
        let (z_tabs, z_session_map, z_task_arcs, z_active_raw, z_mcp_snapshot) = {
            let z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let l_tabs = z_state.tabs.clone();
            let l_sessions = z_state.sessions.clone();
            let l_tasks: Vec<Arc<Mutex<Task>>> = z_state.tasks.values().cloned().collect();
            let l_active = z_state.active_session_id.clone();
            let l_mcp = (c_actor == Actor::User).then(|| {
                (
                    z_state.mcp_running,
                    z_state
                        .mcp_clients
                        .values()
                        .filter(|c| c.1.elapsed() < Duration::from_secs(15))
                        .map(|c| c.0.clone())
                        .collect::<Vec<_>>(),
                    z_state.mcp_activity.iter().cloned().collect::<Vec<_>>(),
                )
            });
            (l_tabs, l_sessions, l_tasks, l_active, l_mcp)
        };
        let z_conn_map: HashMap<&str, &Connection> = z_connections.iter().map(|c| (c.id.as_str(), c)).collect();
        let mut sessions = Vec::with_capacity(z_tabs.len());
        for z_tab in &z_tabs {
            let Some(session) = z_session_map.get(&z_tab.id) else {
                let z_conn = z_tab
                    .connection_id
                    .as_deref()
                    .and_then(|c| z_conn_map.get(c).copied());
                // 已断开只剩标签的会话: MCP 也能看到已授权连接的标签, 才能用 reconnect 在原标签重连.
                if c_actor == Actor::User || z_conn.is_some_and(|c| c.mcp_allowed) {
                    sessions.push(json!({"session_id":z_tab.id,"connection_id":z_tab.connection_id,"name":z_conn.map(|c|c.name.as_str()).unwrap_or("快速连接"),"group":z_conn.map(|c|c.group.as_str()).unwrap_or(""),"status":if z_tab.connection_id.is_none(){"empty"}else{"disconnected"},"empty":z_tab.connection_id.is_none()}));
                }
                continue;
            };
            let z_allowed = z_conn_map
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
            let monitor = session
                .monitor
                .lock()
                .ok()
                .and_then(|m| m.as_ref().and_then(|m| serde_json::to_value(m).ok()));
            let z_owner = session
                .lease
                .lock()
                .ok()
                .and_then(|l| l.as_ref().map(|l| l.until > Instant::now()))
                .unwrap_or(false)
                && z_allowed;
            let z_latency = session.latency_ms.load(Ordering::Relaxed);
            let z_group = z_conn_map
                .get(session.connection.id.as_str())
                .map(|c| c.group.as_str())
                .unwrap_or(session.connection.group.as_str());
            let z_disconnect_detail = (c_actor == Actor::User).then(|| session.main_link.detail()).flatten();
            let z_reconnect = session.reconnect_state.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let z_cwd = session.cwd.lock().unwrap_or_else(PoisonError::into_inner).clone();
            sessions.push(json!({"session_id":session.id,"link":session.link,"terminal":session.terminal_gen.load(Ordering::Acquire),"connection_id":session.connection.id,"name":session.connection.name,"group":z_group,"status":session.status.lock().map(|s|s.clone()).unwrap_or_default(),"shell":session.shell.load(Ordering::Acquire),"empty":false,"owner":if z_owner{"mcp"}else{"user"},"trust":trust,"auth_prompts":prompts,"auth_id":auth_id,"monitor":monitor,"latency_ms":(z_latency >= 0).then_some(z_latency),"disconnect_detail":z_disconnect_detail,"reconnecting":z_reconnect.active,"reconnect_attempt":z_reconnect.attempt,"reconnect_max":z_reconnect.max_attempts,"reconnect_next_ms":z_reconnect.next_retry_at_ms,"cwd":z_cwd}));
        }
        let mut tasks: Vec<(Instant, Value)> = z_task_arcs
            .iter()
            .filter_map(|t| {
                t.lock().ok().and_then(|t| {
                    if c_actor == Actor::User
                        || z_conn_map
                            .get(t.connection.id.as_str())
                            .is_some_and(|c| mcp_permits(c, &t.connection))
                    {
                        let mut l_summary = task_summary(&t);
                        // 命令最长 16 KiB, 200 条历史会超过 MCP 结果上限而让 state 整体失败; MCP 只给摘要, 完整内容用 get_task.
                        if c_actor == Actor::Mcp && t.label.len() > 256 {
                            l_summary["label"] = json!(format!("{}…", &t.label[..t.label.floor_char_boundary(256)]));
                        }
                        Some((t.created_at, l_summary))
                    } else {
                        None
                    }
                })
            })
            .collect();
        tasks.sort_by(|a, b| b.0.cmp(&a.0));
        let z_tasks_total = tasks.len();
        let mut tasks: Vec<Value> = tasks.into_iter().map(|(_, task)| task).collect();
        // MAX_TASKS 可达 2500 (单批 2000 项), MCP 单次响应上限 1 MiB / 2 MiB: 优先保留进行中与最近任务, 防止 state 永久超限.
        const MCP_MAX_STATE_TASKS: usize = 200;
        let z_tasks_truncated = c_actor == Actor::Mcp && tasks.len() > MCP_MAX_STATE_TASKS;
        if z_tasks_truncated {
            let mut l_active = Vec::new();
            let mut l_done = Vec::new();
            for l_task in tasks {
                if matches!(l_task.get("status").and_then(Value::as_str), Some("queued" | "preparing" | "running" | "retrying" | "cancelling")) {
                    l_active.push(l_task);
                } else {
                    l_done.push(l_task);
                }
            }
            l_active.truncate(MCP_MAX_STATE_TASKS);
            let l_rest = MCP_MAX_STATE_TASKS.saturating_sub(l_active.len());
            l_active.extend(l_done.into_iter().take(l_rest));
            tasks = l_active;
        }
        // 当前标签已断开 (只剩标签) 时按标签记录的连接判断授权, 与上面 sessions 列出的离线标签一致.
        let active = z_active_raw.filter(|id| {
            c_actor == Actor::User
                || match z_session_map.get(id.as_str()) {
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
        let z_mcp_status = z_mcp_snapshot.map(|(l_running, l_clients, l_activity)| {
            json!({
                "running": l_running,
                "clients": l_clients,
                "activity": l_activity.iter().map(|(c_method,c_client,c_detail,c_ok,c_at,c_info,c_error)| json!({"method":c_method,"client":c_client,"detail":c_detail,"ok":c_ok,"at_ms":c_at,"info":c_info,"error":c_error})).collect::<Vec<_>>()
            })
        });
        let z_connections: Vec<_> = if c_actor == Actor::User {
            z_connections
        } else {
            z_connections
                .into_iter()
                .filter(|c| c.mcp_allowed)
                .collect()
        };
        if c_actor == Actor::Mcp {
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
            return Ok(z_result);
        }
        let mut z_result = json!({
            "connections":z_connections,"sessions":sessions,"tasks":tasks,"active_session_id":active,
            "quick_commands":z_commands,"quick_commands_error":z_commands_error,"settings":z_settings,
            "proxies":z_proxies,"command_groups":z_command_groups
        });
        if let Some(l_mcp_status) = z_mcp_status {
            z_result["mcp_status"] = l_mcp_status;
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
        let z_session = self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
    fn task(&self, c_id: &str, c_actor: Actor) -> Result<Arc<Mutex<Task>>> {
        let z_state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let z_task = z_state.tasks.get(c_id).cloned().context("任务不存在")?;
        if c_actor == Actor::Mcp {
            let task = z_task.lock().unwrap_or_else(PoisonError::into_inner);
            ensure!(self.mcp_permitted(&task.connection), "此连接未授权 MCP");
        }
        Ok(z_task)
    }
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
            self.transfer,
            &z_summary,
            &z_raw,
        );
        self.link.channel_quota.notify_all();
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
        // 本会话已确认过主机指纹 (含主连接密钥重协商与独立传输连接): 直接在内存核对,
        // 避免"本次信任"在重协商时改写在线状态并弹窗卡死, 重协商期间指纹变化则立即拒绝.
        if let Some(l_confirmed) = session.host_fingerprint.lock().unwrap_or_else(PoisonError::into_inner).as_deref() {
            let l_match = l_confirmed == z_fingerprint.as_str();
            if !l_match && let Some(l_flag) = &self.host_key_mismatch {
                l_flag.store(true, Ordering::Release);
            }
            return Ok(l_match);
        }
        if self.transfer {
            return Ok(false);
        }
        let z_known = self
            .store
            .known_host(&session.connection.host, session.connection.port)
            .ok()
            .flatten();
        if z_known.as_deref() == Some(z_fingerprint.as_str()) {
            *session.host_fingerprint.lock().unwrap_or_else(PoisonError::into_inner) = Some(z_fingerprint);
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
                    *session.host_fingerprint.lock().unwrap_or_else(PoisonError::into_inner) = Some(z_fingerprint);
                }
                Ok(z_accepted)
            }
            _ => {
                if let Ok(mut trust) = session.trust.lock() {
                    trust.take();
                }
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
// 在独立通道执行命令, 参数经标准输入传入而不拼进命令行. 成功返回 None, 失败返回 stderr 第一行.
async fn exec_with_input(c_session: &LiveSession, c_command: &str, c_input: &[u8], c_seconds: u64) -> Result<Option<String>> {
    let z_handle = c_session.ssh_handle()?;
    let (_, z_stderr, z_code) = tokio::time::timeout(Duration::from_secs(c_seconds), async {
        let mut z_channel = ClosingChannel(Some(open_channel(&z_handle, c_seconds).await.context("打开命令通道失败")?));
        exec_collect(&mut z_channel, c_command, c_input, 64 * 1024).await
    })
    .await
    .with_context(|| format!("命令超过 {c_seconds} 秒未完成"))??;
    Ok((z_code != Some(0)).then(|| {
        String::from_utf8_lossy(&z_stderr)
            .lines()
            .next()
            .unwrap_or("命令执行失败")
            .chars()
            .take(200)
            .collect()
    }))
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
    ensure!(
        !c_path.is_empty() && c_path.len() <= 4096,
        "远端路径长度无效"
    );
    ensure!(
        !c_path.chars().any(|c| c.is_control()),
        "远端路径包含控制字符"
    );
    ensure!(
        !c_path.split('/').any(|part| part == "." || part == ".."),
        "远端路径包含相对跳转分量"
    );
    ensure!(!c_path.ends_with('/'), "远端路径缺少文件名");
    Ok(())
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
}
// 终端结束但连接保留: 释放输入通道 (写入任务随之退出), 清空画面; 界面居中显示提示, 这里只写入失败原因.
// 装好终端的关闭信号. 调用方持 terminal_tx 锁并同时标记终端已打开, 与 close_terminal 互斥.
fn install_shell_stop(c_session: &LiveSession) -> oneshot::Receiver<()> {
    let (z_tx, z_rx) = oneshot::channel();
    *c_session.shell_stop.lock().unwrap_or_else(PoisonError::into_inner) = Some(z_tx);
    z_rx
}
// 清理完成后才标记终端已关闭: 先标记时并发的 open_terminal 会装好新终端的输入与尺寸通道, 随后又被这里取走.
// 请求远端整屏重绘: 先通知远端尺寸少一列, 300 毫秒后恢复为本地当前尺寸. 两次尺寸确实变化才会触发 SIGWINCH,
// 间隔让写入任务把两次分别发出 (尺寸通道只保留最新值). 期间用户调整尺寸时以用户的为准.
fn request_redraw(c_session: &Arc<LiveSession>, c_size: (u16, u16)) {
    let (z_rows, z_cols) = c_size;
    let z_nudge = if z_cols > 1 { z_cols - 1 } else { z_cols + 1 };
    let z_sent = c_session.resize_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(|c| c.send_replace((z_rows, z_nudge)));
    if z_sent.is_none() {
        return;
    }
    let z_session = c_session.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let l_size = screen_size(z_session.terminal.lock().unwrap_or_else(PoisonError::into_inner).parser.screen());
        if let Some(l_tx) = z_session.resize_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            l_tx.send_replace(l_size);
        }
    });
}

fn shell_closed(c_session: &LiveSession, c_notice: &str) {
    c_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner).take();
    c_session.resize_tx.lock().unwrap_or_else(PoisonError::into_inner).take();
    c_session.shell_ready.store(false, Ordering::Release);
    stop_monitor(c_session);
    // 清空旧画面并隐藏光标, 只留提示, 避免残留的光标停在旧位置像是还能输入.
    {
        let mut z_term = c_session.terminal.lock().unwrap_or_else(PoisonError::into_inner);
        z_term.reset_screen();
        z_term.parser.process(format!("\x1b[?25l\x1b[2m{c_notice}\x1b[0m").as_bytes());
        c_session.sync_terminal_meta(&z_term, true);
    }
    c_session.shell.store(false, Ordering::Release);
}

fn reserve_monitor(c_session: &LiveSession) -> Option<(u64, oneshot::Receiver<()>)> {
    if c_session.monitor_unsupported.load(Ordering::Acquire) {
        return None;
    }
    let mut l_ctrl = c_session.monitor_ctrl.lock().unwrap_or_else(PoisonError::into_inner);
    if l_ctrl.1.is_some() {
        return None;
    }
    l_ctrl.0 = l_ctrl.0.wrapping_add(1);
    let (l_tx, l_rx) = oneshot::channel();
    l_ctrl.1 = Some(l_tx);
    Some((l_ctrl.0, l_rx))
}

fn spawn_monitor(c_session: Arc<LiveSession>, c_gen: u64, c_stop_rx: oneshot::Receiver<()>) {
    let z_session = Arc::downgrade(&c_session);
    tokio::spawn(async move {
        monitor_loop(z_session.clone(), c_stop_rx).await;
        if let Some(l_session) = z_session.upgrade() {
            let mut l_ctrl = l_session.monitor_ctrl.lock().unwrap_or_else(PoisonError::into_inner);
            if l_ctrl.0 == c_gen {
                l_ctrl.1 = None;
            }
            // 停流收尾时若已无新监控接替且非 /proc 不支持, 清空旧采样, 防止在途包残留过期 MiniBar 或拼接断档曲线.
            if l_ctrl.1.is_none() && !l_session.monitor_unsupported.load(Ordering::Acquire) {
                *l_session.monitor.lock().unwrap_or_else(PoisonError::into_inner) = None;
            }
        }
    });
}

fn disarm_monitor(c_session: &LiveSession) -> Option<oneshot::Sender<()>> {
    let mut l_ctrl = c_session.monitor_ctrl.lock().unwrap_or_else(PoisonError::into_inner);
    l_ctrl.0 = l_ctrl.0.wrapping_add(1);
    l_ctrl.1.take()
}

fn clear_monitor_if_idle(c_session: &LiveSession) {
    if c_session.monitor_unsupported.load(Ordering::Acquire) {
        return;
    }
    let l_ctrl = c_session.monitor_ctrl.lock().unwrap_or_else(PoisonError::into_inner);
    if l_ctrl.1.is_none() {
        *c_session.monitor.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

fn stop_monitor(c_session: &LiveSession) {
    if let Some(l_tx) = disarm_monitor(c_session) {
        let _ = l_tx.send(());
    }
    clear_monitor_if_idle(c_session);
}

// russh 在连接结束、回应通道被释放时同样返回 Ok, 需要核对连接仍在.
async fn ssh_ping(c_handle: &client::Handle<SshHandler>, c_seconds: u64) -> bool {
    matches!(tokio::time::timeout(Duration::from_secs(c_seconds), c_handle.send_ping()).await, Ok(Ok(())))
        && !c_handle.is_closed()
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

fn tcp_write_stalled_ms(c_session: &LiveSession) -> u64 {
    c_session
        .socket
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .and_then(|c| c.writes.lock().ok()?.pending_since)
        .map_or(0, |c| c.elapsed().as_millis().min(u64::MAX as u128) as u64)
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
            if !l_session.handle.lock().unwrap_or_else(PoisonError::into_inner).as_ref().is_some_and(|c| Arc::ptr_eq(c, &z_handle)) {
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
            retire_idle_aux_transfers(&l_session, Instant::now());

            // 1) 处理刚完成的在途探活.
            if let Some(l_res) = l_ping_done {
                let l_sent = z_pending.take().map(|c| c.sent_at).unwrap_or_else(Instant::now);
                z_probed = Instant::now();
                z_wake_probe_at = None;
                if l_res.is_ok() && !z_handle.is_closed() {
                    z_missed = 0;
                    l_session.main_link.mark_pong();
                    let l_rtt = z_probed.saturating_duration_since(l_sent).as_millis().min(i64::MAX as u128) as i64;
                    l_session.latency_ms.store(l_rtt, Ordering::Relaxed);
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
                        let l_write_stalled = tcp_write_stalled_ms(&l_session);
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
            let l_connected = l_session.status.lock().unwrap_or_else(PoisonError::into_inner).as_str() == "connected";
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
                    l_session.handle.lock().unwrap_or_else(PoisonError::into_inner).take();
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
    let _z_tx = c_session.terminal_tx.lock().unwrap_or_else(PoisonError::into_inner);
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
    if *c_missed >= 2 {
        c_session.latency_ms.store(-1, Ordering::Relaxed);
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
    let z_diag = c_link.diag.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let z_rx_bytes = c_link.rx_bytes.load(Ordering::Relaxed);
    let z_tx_bytes = c_link.tx_bytes.load(Ordering::Relaxed);
    let z_data_mono = c_link.last_data_mono.load(Ordering::Relaxed);
    let z_pong_mono = c_link.last_pong_mono.load(Ordering::Relaxed);
    let z_tcp_rx_mono = c_link.last_tcp_rx_mono.load(Ordering::Relaxed);
    let z_tcp_tx_mono = c_link.last_tcp_tx_mono.load(Ordering::Relaxed);
    let z_rekeys = c_link.kex_count.load(Ordering::Relaxed).saturating_sub(1);

    let z_fake_ip = !z_diag.via_proxy && (is_fake_ip(z_diag.peer_addr) || is_fake_ip(z_diag.local_addr));
    let z_route = if z_diag.via_proxy {
        "经代理"
    } else if z_fake_ip {
        "直连 (命中 Fake-IP/TUN)"
    } else {
        "直连"
    };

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
    let z_addrs = match (z_diag.local_addr, z_diag.peer_addr) {
        (Some(l_local), Some(l_peer)) => format!("{l_local} -> {l_peer}"),
        (_, Some(l_peer)) => format!("-> {l_peer}"),
        _ => "-".into(),
    };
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
        let _l_guard = Z_LOG_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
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

fn is_fake_ip(c_addr: Option<std::net::SocketAddr>) -> bool {
    matches!(c_addr, Some(std::net::SocketAddr::V4(l_v4)) if {
        let l_ip = l_v4.ip().octets();
        l_ip[0] == 198 && (l_ip[1] & 0xfe) == 18
    })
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
    c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner).take();
    clear_idle_sftp(c_session);
    if let Some(l_task) = c_session.file_details.lock().unwrap_or_else(PoisonError::into_inner).take() {
        l_task.abort.abort();
    }
    if c_dropped {
        // 连接已判定失联: 关闭套接字, 确保残留的收发也随之结束.
        c_session.shell.store(false, Ordering::Release);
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
        let mut l_rs = c_session.reconnect_state.lock().unwrap_or_else(PoisonError::into_inner);
        l_rs.active = false;
        l_rs.next_retry_at_ms = None;
    }
    c_session.main_link.mark_user_closed();
    if c_keep_transfers {
        // 保留在途传输 (重连/立即重试): 礼貌退役专连池且不置 transfer_force_closed, 仅唤醒等待扩池/排队的旧协程切往新会话.
        retire_session_transfers(c_session);
        c_session.closed_notify.notify_waiters();
        return;
    }
    // 强制关闭会话: 同一把 transfer 锁内标记强制关闭并摘除池内全部专连与套接字,
    // 正在建连的独立连接不再发布, 已进入 retire_transfer 的旧专连也会经 transfer_force_closed + closed_notify 立刻中止.
    c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).take();
    c_session.proxy.lock().unwrap_or_else(PoisonError::into_inner).take();
    let z_slots = {
        let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        c_session.transfer_force_closed.store(true, Ordering::Release);
        l_pool.drain_all_for_retire()
    };
    c_session.closed_notify.notify_waiters();
    for l_slot in z_slots {
        let l_entry = l_slot.payload;
        l_entry.link.state.mark_user_closed();
        if let Some(l_socket) = &l_entry.socket {
            l_socket.link.mark_user_closed();
        }
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                l_entry.link.handle.disconnect(Disconnect::ByApplication, "关闭连接", "zh-CN"),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Some(l_socket) = l_entry.socket {
                let _ = l_socket.stream.shutdown(std::net::Shutdown::Both);
            }
        });
    }
}

// 礼貌退役旧会话的全部专连并清空内存凭据与代理配置 (用于重连成功替换会话、自动重连耗尽或熔断):
// 严禁置 transfer_force_closed = true, 使健康在途大文件与分段下载/commit_upload 平稳完成后再由 retire_transfer 礼貌断开.
fn retire_session_transfers(c_session: &Arc<LiveSession>) {
    c_session.transfer_auth.lock().unwrap_or_else(PoisonError::into_inner).take();
    c_session.proxy.lock().unwrap_or_else(PoisonError::into_inner).take();
    c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner).take();
    clear_idle_sftp(c_session);
    let z_slots = c_session
        .transfer
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain_all_for_retire();
    for l_slot in z_slots {
        retire_transfer(c_session, l_slot);
    }
}

// 退役探活失败、闲置超时或已替换的独立连接: 调用方在同一把 transfer 锁内配对摘除句柄与套接字, 杜绝偷杀新专连或泄漏旧套接字;
// 正在用它的健康在途大文件与后台 commit_upload 继续完成, 所有使用者释放后标记 user_closed、发送 Disconnect 并关闭对应套接字.
fn retire_transfer(c_session: &Arc<LiveSession>, c_slot: TransferPoolSlot<TransferPoolEntry>) {
    let z_key = c_slot.key;
    let z_handle = c_slot.payload.link.handle;
    let z_state = c_slot.payload.link.state;
    let z_socket = c_slot.payload.socket;
    // 摘除这条连接上的浏览缓存与空闲会话: 之后不会再缓存或放回它上面的会话; 在执行的浏览请求持自己的引用跑完.
    {
        let mut l_browse = c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner);
        if l_browse.as_ref().is_some_and(|c| c.1 == z_key) {
            l_browse.take();
        }
    }
    drop_idle_on(c_session, z_key);
    z_state.channel_quota.notify_all();
    c_session.pool_channel_changed.notify_waiters();
    let z_force_closed = c_session.transfer_force_closed.clone();
    let z_closed_notify = c_session.closed_notify.clone();
    tokio::spawn(async move {
        let z_closed_fut = z_closed_notify.notified();
        tokio::pin!(z_closed_fut);
        loop {
            // 先检查再休眠: 若已无任何在途传输使用, 立即礼貌断开而不空等 5 秒.
            // 仅在 close_session(..., false) 显式置 transfer_force_closed 时提前打断;
            // 重连替换或 5 次耗尽即使旧 LiveSession 已释放, 仍等待在途大文件与 commit_upload 自然收尾 (F1).
            let l_force_closed = z_force_closed.load(Ordering::Acquire);
            if Arc::strong_count(&z_handle) <= 1 + stale_opens(z_key, Duration::ZERO) || z_handle.is_closed() || l_force_closed {
                break;
            }
            tokio::select! {
                biased;
                _ = &mut z_closed_fut => {
                    if z_force_closed.load(Ordering::Acquire) {
                        break;
                    }
                    z_closed_fut.set(z_closed_notify.notified());
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
        // 仅在仍存活、准备主动回收时标记 user_closed, 保留已意外断开的真实诊断与日志.
        let z_was_alive = !z_handle.is_closed();
        if z_was_alive {
            z_state.mark_user_closed();
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), z_handle.disconnect(Disconnect::ByApplication, "关闭连接", "zh-CN")).await;
        if z_was_alive {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if let Some(l_socket) = z_socket {
            let _ = l_socket.stream.shutdown(std::net::Shutdown::Both);
        }
    });
}
// 网络类错误发生在独立连接上时在连接池条目中将其标为可疑: 复用前先探活, 同时在 transfer -> idle_sftp 锁序下移除其空闲会话,
// 与 put_idle_sftp 严格互斥, 标记之后不会再有会话放回这条连接.
fn mark_suspect(c_session: &LiveSession, c_link_used: Option<&SshLink>) {
    if let Some(l_link) = c_link_used.filter(|c| c.dedicated) {
        mark_suspect_by_key(c_session, l_link.key());
    }
}

fn mark_suspect_by_key(c_session: &LiveSession, c_key: usize) {
    if c_key == 0 {
        return;
    }
    let mut z_dropped = Vec::new();
    {
        let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        l_pool.mark_suspect(c_key);
        c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner).retain(|c| {
            if c.0.key() == c_key {
                z_dropped.push(c.3.clone());
                false
            } else {
                true
            }
        });
    }
    for l_abort in z_dropped {
        l_abort.abort();
    }
}
// 记下实际使用的连接. 尝试结束时只取这条连接的断开原因.
fn record_transfer_link(c_task: &Arc<Mutex<Task>>, c_link_used: Option<&mut Option<SshLink>>, c_link: &SshLink) {
    if let Some(l_used) = c_link_used {
        *l_used = Some(c_link.clone());
        if c_link.dedicated && let Ok(mut l_task) = c_task.lock() {
            l_task.via_main_link = false;
            l_task.stdout.clear();
            l_task.stdout.push_str("经独立 SSH 连接传输");
        }
    }
}
fn transfer_error(c_err: anyhow::Error, c_link: Option<&SshLink>) -> anyhow::Error {
    if let Some(l_link) = c_link
        && let Some(l_reason) = l_link.state.error()
    {
        let l_path = if l_link.dedicated { "独立传输连接" } else { "主 SSH 连接" };
        return c_err.context(format!("{l_path}已断开: {l_reason}"));
    }
    c_err
}
// 写入统计与用于强制断开的套接字副本一同发布, 避免把新连接的流量记进还在上传的旧连接.
struct SshSocket {
    stream: std::net::TcpStream,
    writes: Arc<Mutex<TcpWriteStats>>,
    link: Arc<SshLinkState>,
}
fn upload_socket_writes(
    c_session: &LiveSession,
    c_link: Option<&Arc<client::Handle<SshHandler>>>,
) -> Option<Arc<Mutex<TcpWriteStats>>> {
    if let Some(l_link) = c_link {
        let l_key = Arc::as_ptr(l_link) as usize;
        let l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        return l_pool
            .slots
            .iter()
            .find(|c| c.key == l_key)
            .and_then(|c| c.payload.socket.as_ref())
            .map(|c| c.writes.clone());
    }
    c_session.socket.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(|c| c.writes.clone())
}
// 待发布的套接字副本: 被丢弃 (调用方取消、建立失败、未能发布) 时标记主动关闭并终止套接字;
// 发布成功时用 take 转移所有权.
struct SocketGuard(Mutex<Option<SshSocket>>);
impl SocketGuard {
    fn take(&self) -> Option<SshSocket> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Some(l_socket) = self.take() {
            l_socket.link.mark_user_closed();
            let _ = l_socket.stream.shutdown(std::net::Shutdown::Both);
        }
    }
}
// 直接关闭主连接的套接字 (见 ssh_connect), russh 的读写随即出错, 会话任务结束.
fn kill_socket(c_session: &LiveSession) {
    if let Some(l_socket) = c_session.socket.lock().unwrap_or_else(PoisonError::into_inner).take() {
        let _ = l_socket.stream.shutdown(std::net::Shutdown::Both);
    }
}
fn safe_error(c_error: &str) -> String {
    c_error
        .chars()
        .filter(|c| !c.is_control())
        .take(512)
        .collect()
}

async fn authenticate_password(c_handle: &mut client::Handle<SshHandler>, c_user: &str, c_password: &str, c_seconds: u64) -> Result<bool> {
    Ok(tokio::time::timeout(Duration::from_secs(c_seconds), c_handle.authenticate_password(c_user, c_password))
        .await.context("SSH 密码认证超时")??.success())
}

async fn authenticate_key(c_handle: &mut client::Handle<SshHandler>, c_user: &str, c_key: Arc<keys::PrivateKey>, c_hash_seconds: u64, c_seconds: u64) -> Result<bool> {
    let z_hash = match tokio::time::timeout(Duration::from_secs(c_hash_seconds), c_handle.best_supported_rsa_hash()).await {
        Ok(Ok(Some(l_hash))) => l_hash,
        _ => None,
    };
    let z_key = PrivateKeyWithHashAlg::new(c_key, z_hash);
    Ok(tokio::time::timeout(Duration::from_secs(c_seconds), c_handle.authenticate_publickey(c_user, z_key))
        .await.context("SSH 公钥认证超时")??.success())
}
fn terminal_size(c_session: &LiveSession) -> (u16, u16) {
    screen_size(c_session.terminal.lock().unwrap_or_else(PoisonError::into_inner).parser.screen())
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
        task.stdout = output_text(c_stdout);
        task.stderr = output_text(c_stderr);
        task.truncated = c_truncated;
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
// 根据服务端 limits@openssh.com 返回的 (max_packet_len, max_read_len) 协商安全下载块长:
// 支持大包的服务端 (如 OpenSSH 9.0+) 提升至最高 64 KiB, 受限服务端允许下探至 4096 字节; 不支持或异常时回退 32 KiB.
fn negotiate_download_chunk(c_limits: Option<(u64, u64)>) -> usize {
    let Some((z_packet_len, z_read_len)) = c_limits else {
        return DOWNLOAD_CHUNK;
    };
    let mut z_cap = DOWNLOAD_MAX_NEGOTIATED_CHUNK as u64;
    if z_read_len > 0 {
        z_cap = z_cap.min(z_read_len);
    }
    if z_packet_len > 128 {
        z_cap = z_cap.min(z_packet_len - 128);
    } else if z_packet_len > 0 {
        z_cap = z_cap.min(4096);
    }
    (z_cap as usize).clamp(4096, DOWNLOAD_MAX_NEGOTIATED_CHUNK)
}

// 判断 limits@openssh.com 失败是否应落缓存回退默认块长:
// 服务端明确状态拒绝或协议格式/解码错误应缓存避免重复探测; 超时、断链或会话关闭不落缓存.
fn should_cache_limits_error(c_err: &russh_sftp::client::error::Error) -> bool {
    use russh_sftp::client::error::Error as SftpError;
    match c_err {
        SftpError::Status(_) => sftp_definite(c_err),
        SftpError::UnexpectedPacket => true,
        SftpError::UnexpectedBehavior(l_msg) => {
            !l_msg.starts_with("SendError:")
                && !l_msg.starts_with("RecvError:")
                && l_msg != "session closed"
        }
        SftpError::Timeout | SftpError::IO(_) | SftpError::Limited(_) => false,
    }
}

// 仅在首次下载时按需探测一次 limits@openssh.com 并缓存结果 (超时与临时网络错不落缓存).
async fn probe_download_chunk(
    c_session: &LiveSession,
    c_raw: &RawSftpSession,
    c_version: &russh_sftp::protocol::Version,
) -> usize {
    if let Some(l_cached) = *c_session.sftp_download_chunk.lock().unwrap_or_else(PoisonError::into_inner) {
        return l_cached;
    }
    if !c_version.extensions.contains_key("limits@openssh.com") {
        *c_session.sftp_download_chunk.lock().unwrap_or_else(PoisonError::into_inner) = Some(DOWNLOAD_CHUNK);
        return DOWNLOAD_CHUNK;
    }
    match tokio::time::timeout(Duration::from_secs(5), c_raw.limits()).await {
        Ok(Ok(l_limits)) => {
            let l_chunk = negotiate_download_chunk(Some((l_limits.max_packet_len, l_limits.max_read_len)));
            *c_session.sftp_download_chunk.lock().unwrap_or_else(PoisonError::into_inner) = Some(l_chunk);
            l_chunk
        }
        Ok(Err(l_err)) if should_cache_limits_error(&l_err) => {
            *c_session.sftp_download_chunk.lock().unwrap_or_else(PoisonError::into_inner) = Some(DOWNLOAD_CHUNK);
            DOWNLOAD_CHUNK
        }
        Ok(Err(_)) | Err(_) => DOWNLOAD_CHUNK,
    }
}

// 根据连接类型、在途字节预算与当前有效下载块长实时计算下载滑窗的 (最小窗口, 最大窗口):
// 单流专连预算 4 MiB, 主连预算 1 MiB, O6 多路分段下载单路预算 2.5 MiB; 短读降块长时重算避免预算缩水.
fn download_window_bounds_for_budget(c_dedicated: bool, c_inflight_bytes: usize, c_chunk_size: usize) -> (usize, usize) {
    let z_chunk = c_chunk_size.max(4096);
    if c_dedicated {
        let z_floor_max = if c_inflight_bytes >= DOWNLOAD_DEDICATED_INFLIGHT_BYTES { 24 } else { 16 };
        let z_max = (c_inflight_bytes / z_chunk).clamp(z_floor_max, 256);
        let z_min = (256 * 1024 / z_chunk).clamp(6, z_max);
        (z_min, z_max)
    } else {
        let z_max = (c_inflight_bytes / z_chunk).clamp(8, 64);
        let z_min = (128 * 1024 / z_chunk).clamp(4, z_max);
        (z_min, z_max)
    }
}

#[cfg(test)]
fn download_window_bounds(c_dedicated: bool, c_chunk_size: usize) -> (usize, usize) {
    let z_budget = if c_dedicated {
        DOWNLOAD_DEDICATED_INFLIGHT_BYTES
    } else {
        DOWNLOAD_MAIN_INFLIGHT_BYTES
    };
    download_window_bounds_for_budget(c_dedicated, z_budget, c_chunk_size)
}

// 单流下载与 O6 分段下载 worker 共用的自适应 SFTP 读流水线状态 (严禁复制两份下载滑窗逻辑).
struct SftpReadPipeline {
    dedicated: bool,
    inflight_budget: usize,
    chunk_size: usize,
    queue_seconds: f64,
    min_window: usize,
    max_window: usize,
    window: usize,
    data_start: Instant,
    rate_at: Instant,
    rate_bytes: u64,
    first_block_received: bool,
    recent_rate: Option<f64>,
    done_bytes: u64,
    short_reads: u32,
    peak_window: usize,
    read_elapsed: Duration,
}

impl SftpReadPipeline {
    fn new(
        c_dedicated: bool,
        c_inflight_budget: usize,
        c_chunk_size: usize,
        c_data_start: Instant,
        c_queue_seconds: f64,
    ) -> Self {
        let (z_min, z_max) = download_window_bounds_for_budget(c_dedicated, c_inflight_budget, c_chunk_size);
        let z_window = TRANSFER_INITIAL_WINDOW.max(z_min).min(z_max);
        Self {
            dedicated: c_dedicated,
            inflight_budget: c_inflight_budget,
            chunk_size: c_chunk_size,
            queue_seconds: c_queue_seconds,
            min_window: z_min,
            max_window: z_max,
            window: z_window,
            data_start: c_data_start,
            rate_at: c_data_start,
            rate_bytes: 0,
            first_block_received: false,
            recent_rate: None,
            done_bytes: 0,
            short_reads: 0,
            peak_window: z_window,
            read_elapsed: Duration::ZERO,
        }
    }

    fn target_window(&self, c_now: Instant) -> usize {
        transfer_target_window(
            self.window,
            self.max_window,
            self.min_window,
            self.done_bytes,
            c_now.saturating_duration_since(self.data_start),
            self.recent_rate,
            self.chunk_size,
            self.queue_seconds,
        )
    }

    fn record_received_bytes(&mut self, c_bytes: u64, c_now: Instant) {
        self.done_bytes += c_bytes;
        if !self.first_block_received {
            // 首块到达时重置采样起点, 避免将等待首包 1 RTT 空白期混入首个稳态速率样本压低窗口 (F5).
            self.first_block_received = true;
            self.rate_at = c_now;
            self.rate_bytes = self.done_bytes;
        } else {
            let l_rate_dt = c_now.saturating_duration_since(self.rate_at);
            if l_rate_dt >= DOWNLOAD_RATE_SAMPLE {
                let l_sample = (self.done_bytes - self.rate_bytes) as f64 / l_rate_dt.as_secs_f64();
                self.recent_rate = Some(smooth_transfer_rate(self.recent_rate, l_sample));
                self.rate_at = c_now;
                self.rate_bytes = self.done_bytes;
            }
        }
        self.window = self.window.saturating_add(2).min(self.max_window);
    }
}

type SftpReadFut = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = std::result::Result<russh_sftp::protocol::Data, russh_sftp::client::error::Error>,
            > + Send,
    >,
>;

async fn wait_watch_stop(c_cancel: Option<&mut tokio::sync::watch::Receiver<bool>>) {
    let Some(z_rx) = c_cancel else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *z_rx.borrow() {
            return;
        }
        if z_rx.changed().await.is_err() {
            return;
        }
    }
}

// 共用 SFTP 区间滑窗拉取器: 单流下载与 O6 分段 worker 共同复用同一套预派发、短读补读与 500ms 非对称 EWMA 调窗逻辑.
// pending 条目绑定所属分片起始偏移 (seg_start), 支持分段下载在当前片派发完且滑窗未满时非阻塞预领至多 1 片无缝续发 (OPT1).
struct SftpRangeReader<'a> {
    raw: Arc<RawSftpSession>,
    handle: String,
    dispatch_seg_start: u64,
    end: u64,
    next_offset: u64,
    pipe: &'a mut SftpReadPipeline,
    pending: VecDeque<(u64, u64, u32, SftpReadFut)>,
    eof: bool,
}

impl<'a> SftpRangeReader<'a> {
    fn new(
        c_raw: Arc<RawSftpSession>,
        c_handle: String,
        c_start: u64,
        c_end: u64,
        c_pipe: &'a mut SftpReadPipeline,
    ) -> Self {
        let z_cap = c_pipe.max_window;
        Self {
            raw: c_raw,
            handle: c_handle,
            dispatch_seg_start: c_start,
            end: c_end,
            next_offset: c_start,
            pipe: c_pipe,
            pending: VecDeque::with_capacity(z_cap),
            eof: false,
        }
    }

    fn set_range(&mut self, c_start: u64, c_end: u64) {
        self.dispatch_seg_start = c_start;
        self.next_offset = c_start;
        self.end = c_end;
        self.eof = false;
    }

    fn is_pending_empty(&self) -> bool {
        self.pending.is_empty()
    }

    async fn next_chunk(
        &mut self,
        c_cancel: Option<&mut tokio::sync::watch::Receiver<bool>>,
    ) -> Result<Option<(u64, Vec<u8>)>> {
        let z_seg_start = self.dispatch_seg_start;
        self.next_segment_chunk(z_seg_start, c_cancel, || None).await
    }

    // 拉取属于 c_seg_start 的下一数据块; 当当前派发区间已发完且滑窗仍有余量时,
    // 通过 c_try_prefetch 非阻塞预领至多 1 片下一分片并立刻续发 SSH_FXP_READ, 消除分片边界排空空泡.
    async fn next_segment_chunk(
        &mut self,
        c_seg_start: u64,
        mut c_cancel: Option<&mut tokio::sync::watch::Receiver<bool>>,
        mut c_try_prefetch: impl FnMut() -> Option<DownloadSegment>,
    ) -> Result<Option<(u64, Vec<u8>)>> {
        use russh_sftp::protocol::StatusCode;

        if self.eof {
            return Ok(None);
        }
        if c_cancel.as_deref().is_some_and(|r| *r.borrow()) {
            bail!("任务已取消");
        }
        let z_target = self.pipe.target_window(Instant::now());
        while self.pending.len() < z_target {
            if self.next_offset >= self.end {
                let Some(l_next) = c_try_prefetch() else {
                    break;
                };
                self.dispatch_seg_start = l_next.start;
                self.next_offset = l_next.start;
                self.end = l_next.end;
                if self.next_offset >= self.end {
                    break;
                }
            }
            let l_seg_start = self.dispatch_seg_start;
            let l_offset = self.next_offset;
            let l_len = (self.end - l_offset).min(self.pipe.chunk_size as u64) as u32;
            self.next_offset += l_len as u64;
            let (l_raw, l_handle) = (self.raw.clone(), self.handle.clone());
            let mut l_fut = Box::pin(async move { l_raw.read(l_handle, l_offset, l_len).await });
            // 首次轮询立即把 SSH_FXP_READ 送入出站队列, 实现多块并发在途.
            let l_ready = l_fut.as_mut().now_or_never();
            let l_fut: SftpReadFut = match l_ready {
                Some(l_result) => Box::pin(std::future::ready(l_result)),
                None => l_fut,
            };
            self.pending.push_back((l_seg_start, l_offset, l_len, l_fut));
        }
        self.pipe.peak_window = self.pipe.peak_window.max(self.pending.len());
        if self.pending.front().is_none_or(|c| c.0 != c_seg_start) {
            return Ok(None);
        }
        let Some((_, z_offset, z_expected, z_fut)) = self.pending.pop_front() else {
            return Ok(None);
        };
        let z_read_at = Instant::now();
        let z_read = tokio::select! {
            biased;
            _ = wait_watch_stop(c_cancel.as_deref_mut()) => bail!("任务已取消"),
            l_r = tokio::time::timeout(TRANSFER_STALL, z_fut) => l_r,
        };
        self.pipe.read_elapsed += z_read_at.elapsed();
        let mut z_data = match z_read {
            Ok(Ok(l_packet)) => l_packet.data,
            Ok(Err(russh_sftp::client::error::Error::Status(l_status)))
                if l_status.status_code == StatusCode::Eof =>
            {
                self.eof = true;
                return Ok(None);
            }
            Ok(Err(err)) => return Err(anyhow::Error::from(err).context("读取远端文件失败")),
            Err(err) => return Err(anyhow::Error::new(err).context("读取远端文件超时")),
        };
        if z_data.is_empty() {
            self.eof = true;
            return Ok(None);
        }
        // 防止异常或恶意服务端返回超过请求长度的数据导致后续并发块偏移错位.
        ensure!(z_data.len() <= z_expected as usize, "服务器返回的数据块长度超出请求范围");
        // 服务端单次返回少于请求长度 (短读): 就地补读缺口, 下调块长并实时按字节预算重算窗口上下限 (F5).
        if z_data.len() < z_expected as usize {
            self.pipe.short_reads = self.pipe.short_reads.saturating_add(1);
            let l_new_chunk = z_data.len().clamp(4096, DOWNLOAD_MAX_NEGOTIATED_CHUNK);
            if l_new_chunk != self.pipe.chunk_size {
                self.pipe.chunk_size = l_new_chunk;
                (self.pipe.min_window, self.pipe.max_window) = download_window_bounds_for_budget(
                    self.pipe.dedicated,
                    self.pipe.inflight_budget,
                    self.pipe.chunk_size,
                );
                self.pipe.window = self.pipe.window.max(self.pipe.min_window).min(self.pipe.max_window);
            }
            let l_gap = z_expected as usize - z_data.len();
            let l_gap_at = Instant::now();
            let l_gap_timeout = TRANSFER_STALL.saturating_sub(z_read_at.elapsed()).max(Duration::from_secs(10));
            let l_rest = tokio::select! {
                biased;
                _ = wait_watch_stop(c_cancel.as_deref_mut()) => bail!("任务已取消"),
                l_r = read_remote_exact(
                    &self.raw,
                    &self.handle,
                    z_offset + z_data.len() as u64,
                    l_gap,
                    self.pipe.chunk_size,
                    l_gap_timeout,
                ) => l_r?,
            };
            self.pipe.read_elapsed += l_gap_at.elapsed();
            z_data.extend_from_slice(&l_rest);
            if z_data.len() < z_expected as usize {
                self.eof = true;
            }
        }
        self.pipe.record_received_bytes(z_data.len() as u64, Instant::now());
        Ok(Some((z_offset, z_data)))
    }
}

// 字节区间合并/覆盖数学工具与大文件动态分片调度器 (O6, 纯逻辑可独立单测):
fn merge_range(c_ranges: &mut Vec<(u64, u64)>, c_start: u64, c_end: u64) {
    if c_start >= c_end {
        return;
    }
    c_ranges.push((c_start, c_end));
    c_ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut z_write = 0usize;
    for l_i in 0..c_ranges.len() {
        let (l_s, l_e) = c_ranges[l_i];
        if z_write == 0 || l_s > c_ranges[z_write - 1].1 {
            c_ranges[z_write] = (l_s, l_e);
            z_write += 1;
        } else if l_e > c_ranges[z_write - 1].1 {
            c_ranges[z_write - 1].1 = l_e;
        }
    }
    c_ranges.truncate(z_write);
}

fn contiguous_prefix(c_ranges: &[(u64, u64)]) -> u64 {
    match c_ranges.first().copied() {
        Some((0, l_end)) => l_end,
        _ => 0,
    }
}

fn ranges_cover_exact(c_ranges: &[(u64, u64)], c_total: u64) -> bool {
    if c_total == 0 {
        c_ranges.is_empty() || c_ranges == [(0, 0)]
    } else {
        c_ranges == [(0, c_total)]
    }
}

#[derive(Default, Clone, Debug)]
struct TransferResume {
    offset: u64,
    source: Option<(u64, u64)>,
    completed_ranges: Vec<(u64, u64)>,
}

impl TransferResume {
    fn reset(&mut self) {
        self.offset = 0;
        self.completed_ranges.clear();
    }

    fn completed_bytes(&self) -> u64 {
        if self.completed_ranges.is_empty() {
            self.offset
        } else {
            self.completed_ranges.iter().map(|&(s, e)| e.saturating_sub(s)).sum()
        }
    }

    fn has_progress(&self) -> bool {
        self.offset > 0 || !self.completed_ranges.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DownloadSegment {
    start: u64,
    end: u64,
    retries: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimOutcome {
    Segment(DownloadSegment),
    Wait,
    Done,
}

// 三段渐进分片终点计算: 距文件末尾 >12 MiB 用基础步长 (2 MiB), 3..=12 MiB 收束至 1 MiB,
// <=3 MiB 收束至 512 KiB (与写盘批大小对齐), 彻底收敛慢连接尾片锁定并 100% 兼容任意断点位图续传.
fn progressive_segment_end(c_cursor: u64, c_gap_end: u64, c_total: u64, c_base_chunk: u64) -> u64 {
    let z_base = c_base_chunk.max(1);
    let z_rem = c_total.saturating_sub(c_cursor);
    let z_step = if z_rem <= SEGMENT_FINE_TAIL_BYTES {
        z_base.min(SEGMENT_TAIL_CHUNK_SIZE)
    } else if z_rem <= SEGMENT_MID_TAIL_BYTES {
        z_base.min(SEGMENT_MID_CHUNK_SIZE)
    } else {
        z_base
    };
    c_cursor.saturating_add(z_step).min(c_gap_end)
}

// 动态工作窃取分片调度器: 将未完成区间按三段渐进步长 (2 MiB -> 1 MiB -> 512 KiB) 切分供 2-3 路 worker 动态领取,
// 单路网络故障时把剩余未写区间立刻放回队头交由其他健康 worker 接手, 不丢已写分片并数学级保证覆盖 [0..total).
struct SegmentScheduler {
    total: u64,
    pending: VecDeque<DownloadSegment>,
    inflight: HashMap<u64, DownloadSegment>,
    completed: Vec<(u64, u64)>,
    aborted: Option<String>,
}

impl SegmentScheduler {
    fn new(c_total: u64, c_chunk_size: u64, c_completed_ranges: &[(u64, u64)], c_prefix_offset: u64) -> Self {
        let mut z_completed = Vec::new();
        let z_prefix = c_prefix_offset.min(c_total);
        if z_prefix > 0 {
            merge_range(&mut z_completed, 0, z_prefix);
        }
        for &(l_s, l_e) in c_completed_ranges {
            let l_cs = l_s.min(c_total);
            let l_ce = l_e.min(c_total);
            if l_cs < l_ce {
                merge_range(&mut z_completed, l_cs, l_ce);
            }
        }
        let z_step = c_chunk_size.max(1);
        let mut z_pending = VecDeque::new();
        let mut z_cursor = 0u64;
        for &(l_s, l_e) in &z_completed {
            while z_cursor < l_s {
                let l_next = progressive_segment_end(z_cursor, l_s, c_total, z_step);
                z_pending.push_back(DownloadSegment { start: z_cursor, end: l_next, retries: 0 });
                z_cursor = l_next;
            }
            z_cursor = z_cursor.max(l_e);
        }
        while z_cursor < c_total {
            let l_next = progressive_segment_end(z_cursor, c_total, c_total, z_step);
            z_pending.push_back(DownloadSegment { start: z_cursor, end: l_next, retries: 0 });
            z_cursor = l_next;
        }
        Self {
            total: c_total,
            pending: z_pending,
            inflight: HashMap::new(),
            completed: z_completed,
            aborted: None,
        }
    }

    fn claim(&mut self) -> ClaimOutcome {
        if self.aborted.is_some() {
            return ClaimOutcome::Done;
        }
        if let Some(z_seg) = self.pending.pop_front() {
            self.inflight.insert(z_seg.start, z_seg);
            return ClaimOutcome::Segment(z_seg);
        }
        if !self.inflight.is_empty() {
            ClaimOutcome::Wait
        } else {
            ClaimOutcome::Done
        }
    }

    // 非阻塞预领至多 1 片下一待下载分片 (OPT1 跨分片边界无缝续发);
    // 仅剩 <= 2 片尾片时停用预领, 杜绝慢连接提前锁死最后 1-2 片.
    fn try_claim(&mut self) -> Option<DownloadSegment> {
        if self.aborted.is_some() || self.pending.len() <= 2 {
            return None;
        }
        let z_seg = self.pending.pop_front()?;
        self.inflight.insert(z_seg.start, z_seg);
        Some(z_seg)
    }

    // 将尚未动用的预领分片完整归还队头 (不消耗重试计数), 供其他健康 worker 立刻接手.
    fn return_unstarted(&mut self, c_seg_start: u64) {
        if let Some(l_seg) = self.inflight.remove(&c_seg_start) {
            self.pending.push_front(l_seg);
        }
    }

    fn complete_segment(&mut self, c_seg_start: u64) {
        if let Some(l_seg) = self.inflight.remove(&c_seg_start) {
            merge_range(&mut self.completed, l_seg.start, l_seg.end);
        }
    }

    // 分片中途失败回退: 保留 [seg.start..written_end) 已发送区间, 将剩余 [written_end..seg.end) 放回队头供其他 worker 立即窃取;
    // 若无进展连续失败超过 SEGMENT_MAX_RETRIES 则置 aborted 返回 false, 交由外层进入任务级位图续传.
    fn requeue_failed(&mut self, c_seg_start: u64, c_written_end: u64, c_reason: &str) -> bool {
        let Some(l_seg) = self.inflight.remove(&c_seg_start) else {
            return false;
        };
        let l_done = c_written_end.clamp(l_seg.start, l_seg.end);
        if l_done > l_seg.start {
            merge_range(&mut self.completed, l_seg.start, l_done);
        }
        if l_done >= l_seg.end {
            return true;
        }
        let l_next_retries = if l_done > l_seg.start { 0 } else { l_seg.retries.saturating_add(1) };
        if l_next_retries > SEGMENT_MAX_RETRIES {
            self.aborted.get_or_insert_with(|| c_reason.to_owned());
            return false;
        }
        self.pending.push_front(DownloadSegment {
            start: l_done,
            end: l_seg.end,
            retries: l_next_retries,
        });
        true
    }

    fn abort(&mut self, c_reason: String) {
        self.aborted.get_or_insert(c_reason);
    }

    fn remaining_count(&self) -> usize {
        self.pending.len() + self.inflight.len()
    }

    fn completed_bytes(&self) -> u64 {
        self.completed.iter().map(|&(s, e)| e.saturating_sub(s)).sum()
    }

    fn is_complete(&self) -> bool {
        self.pending.is_empty()
            && self.inflight.is_empty()
            && self.aborted.is_none()
            && ranges_cover_exact(&self.completed, self.total)
    }
}

struct SegmentWriteMsg {
    offset: u64,
    data: Vec<u8>,
}

enum SegmentSendOutcome {
    Sent,
    Stopped,
    Closed,
    TimedOut,
}

// 向独立 OS 写盘线程投递一批数据: 受 TRANSFER_STALL (60s) 与取消信号双重保护 (R1), 避免慢盘/SMB 挂起永久卡死任务与槽位.
async fn send_segment_batch(
    c_write_tx: &mpsc::Sender<SegmentWriteMsg>,
    c_msg: SegmentWriteMsg,
    c_stop_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> SegmentSendOutcome {
    tokio::select! {
        biased;
        _ = wait_watch_stop(Some(c_stop_rx)) => SegmentSendOutcome::Stopped,
        l_res = tokio::time::timeout(TRANSFER_STALL, c_write_tx.send(c_msg)) => match l_res {
            Ok(Ok(())) => SegmentSendOutcome::Sent,
            Ok(Err(_)) => SegmentSendOutcome::Closed,
            Err(_) => SegmentSendOutcome::TimedOut,
        },
    }
}

struct SegmentedWorkerCtx {
    backend: Arc<Backend>,
    session: Arc<LiveSession>,
    task: Arc<Mutex<Task>>,
    remote: String,
    total: u64,
    expected_mtime: Option<u64>,
    download_chunk: usize,
    parallel: Option<Arc<ParallelFileProgress>>,
    scheduler: Arc<Mutex<SegmentScheduler>>,
    sched_notify: Arc<Notify>,
    write_weak: mpsc::WeakSender<SegmentWriteMsg>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    done_tx: tokio::sync::watch::Sender<bool>,
    writer_stop_flag: Arc<AtomicBool>,
    aborts: Arc<Mutex<Vec<SftpAbort>>>,
    atomic_done: Arc<AtomicU64>,
    last_report_ms: Arc<AtomicU64>,
    short_reads: Arc<std::sync::atomic::AtomicU32>,
    peak_window: Arc<AtomicUsize>,
    min_chunk: Arc<AtomicUsize>,
    read_ms: Arc<AtomicU64>,
}

async fn run_segmented_worker(
    c_ctx: Arc<SegmentedWorkerCtx>,
    c_link_and_guard: (SshLink, PoolReserveGuard),
    c_preset: Option<(TransferSftp, String, Option<Duration>)>,
    c_initial_write_tx: Option<mpsc::Sender<SegmentWriteMsg>>,
    mut c_stop_rx: tokio::sync::watch::Receiver<bool>,
    mut c_done_rx: tokio::sync::watch::Receiver<bool>,
) -> (Option<anyhow::Error>, bool) {
    use russh_sftp::protocol::{FileAttributes, OpenFlags};

    let (z_link, _z_reserve_guard) = c_link_and_guard;
    struct WorkerAbortOnDrop(Option<SftpAbort>);
    impl Drop for WorkerAbortOnDrop {
        fn drop(&mut self) {
            if let Some(l_a) = self.0.take() {
                l_a.abort();
            }
        }
    }

    let (z_sftp, z_handle, z_base_rtt) = match c_preset {
        Some((l_s, l_h, l_rtt)) => (l_s, l_h, l_rtt),
        None => {
            if *c_stop_rx.borrow() || *c_done_rx.borrow() {
                return (None, false);
            }
            // R2: 初始化 3 处 select! 均同时监听 stop 与独立 done 信号, 避免收齐 100% 后仍干等通道配额或辅连黑洞.
            let l_opened_sftp = tokio::select! {
                biased;
                _ = wait_watch_stop(Some(&mut c_stop_rx)) => return (None, false),
                _ = wait_watch_stop(Some(&mut c_done_rx)) => return (None, false),
                l_res = c_ctx.backend.open_transfer_raw_on_link(&c_ctx.session, &z_link, false) => l_res,
            };
            let l_sftp = match l_opened_sftp {
                Ok(l_s) => l_s,
                Err(err) => {
                    if !channel_open_refused(&err) {
                        mark_suspect_by_key(&c_ctx.session, z_link.key());
                    }
                    return (Some(err), false);
                }
            };
            c_ctx.aborts.lock().unwrap_or_else(PoisonError::into_inner).push(l_sftp.abort.clone());
            let mut l_open_abort = WorkerAbortOnDrop(Some(l_sftp.abort.clone()));
            let l_open_at = Instant::now();
            let l_open_res = tokio::select! {
                biased;
                _ = wait_watch_stop(Some(&mut c_stop_rx)) => return (None, false),
                _ = wait_watch_stop(Some(&mut c_done_rx)) => return (None, false),
                l_r = tokio::time::timeout(
                    Duration::from_secs(15),
                    l_sftp.raw.open(c_ctx.remote.clone(), OpenFlags::READ, FileAttributes::default()),
                ) => l_r,
            };
            let l_handle = match l_open_res {
                Ok(Ok(l_h)) => l_h.handle,
                Ok(Err(err)) => {
                    let l_err = anyhow::Error::from(err).context("打开远端源文件失败");
                    if sftp_retryable(&l_err) {
                        mark_suspect_by_key(&c_ctx.session, z_link.key());
                        return (Some(l_err), false);
                    }
                    c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner).abort(format!("{l_err:#}"));
                    c_ctx.sched_notify.notify_waiters();
                    let _ = c_ctx.stop_tx.send(true);
                    return (Some(l_err), true);
                }
                Err(err) => {
                    mark_suspect_by_key(&c_ctx.session, z_link.key());
                    return (Some(anyhow::Error::new(err).context("打开远端源文件超时")), false);
                }
            };
            let l_open_rtt = l_open_at.elapsed();
            // 核对并发打开的句柄对应的远端文件长度与 mtime 一致, 防止启动瞬间远端文件被替换导致拼错内容.
            let l_fstat_at = Instant::now();
            let l_fstat_res = tokio::select! {
                biased;
                _ = wait_watch_stop(Some(&mut c_stop_rx)) => return (None, false),
                _ = wait_watch_stop(Some(&mut c_done_rx)) => return (None, false),
                l_r = tokio::time::timeout(Duration::from_secs(15), l_sftp.raw.fstat(l_handle.clone())) => l_r,
            };
            let l_fstat_rtt = match l_fstat_res {
                Ok(Ok(l_attrs)) => {
                    let l_rtt = l_fstat_at.elapsed();
                    let l_same_size = l_attrs.attrs.size == Some(c_ctx.total);
                    let l_same_mtime = c_ctx.expected_mtime.is_none() || l_attrs.attrs.mtime.map(u64::from) == c_ctx.expected_mtime;
                    if !l_same_size || !l_same_mtime {
                        let _ = tokio::time::timeout(Duration::from_secs(3), l_sftp.raw.close(l_handle)).await;
                        let l_err = anyhow::anyhow!("下载源在传输期间被修改");
                        c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner).abort(format!("{l_err:#}"));
                        c_ctx.sched_notify.notify_waiters();
                        let _ = c_ctx.stop_tx.send(true);
                        return (Some(l_err), true);
                    }
                    l_rtt
                }
                Ok(Err(err)) => {
                    mark_suspect_by_key(&c_ctx.session, z_link.key());
                    return (Some(anyhow::Error::from(err).context("读取远端文件信息失败")), false);
                }
                Err(err) => {
                    mark_suspect_by_key(&c_ctx.session, z_link.key());
                    return (Some(anyhow::Error::new(err).context("读取远端文件信息超时")), false);
                }
            };
            let _ = l_open_abort.0.take();
            (l_sftp, l_handle, Some(l_open_rtt.min(l_fstat_rtt)))
        }
    };

    let mut z_abort_guard = WorkerAbortOnDrop(Some(z_sftp.abort));
    let z_raw = z_sftp.raw;
    let z_version = z_sftp.version;
    let z_dedicated_link = z_sftp.dedicated_link;

    // R2: 延迟到初始化成功进入读取循环前才升级持有强写通道发送端; 若此时全部分片已完成导致通道已关闭, 礼貌归还空闲通道后退出.
    let z_write_tx = match c_initial_write_tx.or_else(|| c_ctx.write_weak.upgrade()) {
        Some(l_tx) => l_tx,
        None => {
            if !*c_stop_rx.borrow() {
                let l_closed = tokio::select! {
                    biased;
                    _ = wait_watch_stop(Some(&mut c_stop_rx)) => None,
                    l_r = tokio::time::timeout(Duration::from_secs(15), z_raw.close(z_handle)) => Some(l_r),
                };
                if matches!(l_closed, Some(Ok(Ok(_))))
                    && let Some((l_ded_link, l_alive)) = z_dedicated_link
                    && let Some(l_abort) = z_abort_guard.0.take()
                {
                    let l_removed = {
                        let mut l_list = c_ctx.aborts.lock().unwrap_or_else(PoisonError::into_inner);
                        let l_before = l_list.len();
                        l_list.retain(|c| !Arc::ptr_eq(&c.alive, &l_abort.alive));
                        l_list.len() < l_before
                    };
                    if l_removed && !*c_stop_rx.borrow() {
                        put_idle_sftp(&c_ctx.session, l_ded_link, l_alive, l_abort, (z_raw, z_version));
                    } else {
                        l_abort.abort();
                    }
                }
            }
            return (None, false);
        }
    };

    // 单路在途字节预算收束至 2.5 MiB (3 路合计 7.5 MiB), 结合本路真实 1-RTT 推导排队系数平衡吞吐与缓冲积压.
    let z_queue_seconds = adaptive_queue_seconds(z_base_rtt, false);
    let mut z_pipe = SftpReadPipeline::new(
        true,
        SEGMENT_WORKER_INFLIGHT_BYTES,
        c_ctx.download_chunk,
        Instant::now(),
        z_queue_seconds,
    );
    let mut z_reader = SftpRangeReader::new(z_raw.clone(), z_handle.clone(), 0, 0, &mut z_pipe);
    let mut z_prefetched_seg: Option<DownloadSegment> = None;
    let mut z_healthy_exit = true;
    let mut z_worker_err: Option<anyhow::Error> = None;
    let mut z_fatal_err = false;
    let mut z_prev_short_reads = 0u32;
    let mut z_prev_read_ms = 0u64;

    let z_return_prefetched = |c_pf: &mut Option<DownloadSegment>| {
        if let Some(l_pf) = c_pf.take() {
            c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner).return_unstarted(l_pf.start);
            c_ctx.sched_notify.notify_waiters();
        }
    };

    loop {
        if *c_stop_rx.borrow() {
            z_healthy_exit = false;
            break;
        }
        // OPT1: 优先直接接手已预领且请求已在途的下一分片 (零空泡); 否则向调度器领取或静默待命等待窃取尾片.
        let l_seg = if let Some(l_pf) = z_prefetched_seg.take() {
            l_pf
        } else {
            let l_notified = c_ctx.sched_notify.notified();
            tokio::pin!(l_notified);
            l_notified.as_mut().enable();
            let l_claim = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner).claim();
            match l_claim {
                ClaimOutcome::Segment(l_s) => {
                    z_reader.set_range(l_s.start, l_s.end);
                    l_s
                }
                ClaimOutcome::Done => break,
                ClaimOutcome::Wait => {
                    tokio::select! {
                        biased;
                        _ = wait_watch_stop(Some(&mut c_stop_rx)) => {
                            z_healthy_exit = false;
                            break;
                        }
                        _ = wait_watch_stop(Some(&mut c_done_rx)) => continue,
                        _ = &mut l_notified => continue,
                    }
                }
            }
        };

        let mut l_sent_offset = l_seg.start;
        let mut l_added_in_seg = 0u64;
        let mut l_batch_start = l_seg.start;
        let mut l_batch = Vec::with_capacity(SEGMENT_WRITE_BATCH_BYTES);
        let mut l_writer_closed = false;
        let mut l_write_timed_out = false;
        let mut l_chunk_stop_rx = c_stop_rx.clone();
        let l_pf_stop_rx = c_stop_rx.clone();

        let l_seg_res: Result<()> = async {
            loop {
                let l_next = z_reader
                    .next_segment_chunk(l_seg.start, Some(&mut c_stop_rx), || {
                        if z_prefetched_seg.is_some() || *l_pf_stop_rx.borrow() || *c_done_rx.borrow() {
                            return None;
                        }
                        let l_pf = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner).try_claim();
                        if let Some(l_s) = l_pf {
                            z_prefetched_seg = Some(l_s);
                        }
                        l_pf
                    })
                    .await?;
                let Some((l_off, l_data)) = l_next else {
                    break;
                };
                ensure!(l_batch_start + l_batch.len() as u64 == l_off, "分段下载块偏移不连续");
                let l_chunk_len = l_data.len() as u64;
                l_batch.extend_from_slice(&l_data);
                l_added_in_seg += l_chunk_len;
                let l_now_done = c_ctx.atomic_done.fetch_add(l_chunk_len, Ordering::AcqRel) + l_chunk_len;
                let l_now_ms = mono_ms();
                let l_prev_ms = c_ctx.last_report_ms.load(Ordering::Relaxed);
                if l_now_ms.saturating_sub(l_prev_ms) >= 120
                    && c_ctx.last_report_ms
                        .compare_exchange(l_prev_ms, l_now_ms, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    let l_reported = download_inflight_reported_bytes(l_now_done.min(c_ctx.total), c_ctx.total);
                    if let Some(l_p) = c_ctx.parallel.as_ref() {
                        l_p.update_bytes(&c_ctx.task, l_reported, true);
                    } else {
                        update_progress(&c_ctx.task, l_reported, c_ctx.total, true);
                    }
                }
                if l_batch.len() >= SEGMENT_WRITE_BATCH_BYTES {
                    let l_payload = std::mem::replace(&mut l_batch, Vec::with_capacity(SEGMENT_WRITE_BATCH_BYTES));
                    let l_len = l_payload.len() as u64;
                    let l_msg = SegmentWriteMsg { offset: l_batch_start, data: l_payload };
                    match send_segment_batch(&z_write_tx, l_msg, &mut l_chunk_stop_rx).await {
                        SegmentSendOutcome::Sent => {
                            l_sent_offset = l_batch_start + l_len;
                            l_batch_start = l_sent_offset;
                        }
                        SegmentSendOutcome::Stopped => bail!("任务已取消"),
                        SegmentSendOutcome::Closed => {
                            l_writer_closed = true;
                            bail!("本地写盘通道已关闭");
                        }
                        SegmentSendOutcome::TimedOut => {
                            l_write_timed_out = true;
                            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "写入本地文件超时").into());
                        }
                    }
                }
            }
            Ok(())
        }
        .await;

        // 将本地聚合缓冲里已完整收到的尾块送入写盘通道 (同样受 R1 60s 超时与取消保护).
        if !l_batch.is_empty() && !l_writer_closed && !l_write_timed_out && !*c_stop_rx.borrow() {
            let l_len = l_batch.len() as u64;
            let l_msg = SegmentWriteMsg { offset: l_batch_start, data: std::mem::take(&mut l_batch) };
            let mut l_flush_stop_rx = c_stop_rx.clone();
            match send_segment_batch(&z_write_tx, l_msg, &mut l_flush_stop_rx).await {
                SegmentSendOutcome::Sent => {
                    l_sent_offset = l_batch_start + l_len;
                }
                SegmentSendOutcome::Stopped => {}
                SegmentSendOutcome::Closed => {
                    l_writer_closed = true;
                }
                SegmentSendOutcome::TimedOut => {
                    l_write_timed_out = true;
                }
            }
        }
        // 按本分片累计加上的字节数与实际成功送入写盘线程的字节数精确做差回扣, 杜绝虚高进度或双计.
        let l_committed_in_seg = l_sent_offset.saturating_sub(l_seg.start);
        if l_added_in_seg > l_committed_in_seg {
            c_ctx.atomic_done.fetch_sub(l_added_in_seg - l_committed_in_seg, Ordering::AcqRel);
        }

        // 增量同步本路短读、窗口峰值、最小实落块长与读耗时至共享诊断原子量.
        let l_delta_sr = z_reader.pipe.short_reads.saturating_sub(z_prev_short_reads);
        if l_delta_sr > 0 {
            c_ctx.short_reads.fetch_add(l_delta_sr, Ordering::Relaxed);
            z_prev_short_reads = z_reader.pipe.short_reads;
        }
        c_ctx.peak_window.fetch_max(z_reader.pipe.peak_window, Ordering::Relaxed);
        c_ctx.min_chunk.fetch_min(z_reader.pipe.chunk_size, Ordering::Relaxed);
        let l_cur_read_ms = z_reader.pipe.read_elapsed.as_millis() as u64;
        let l_delta_rm = l_cur_read_ms.saturating_sub(z_prev_read_ms);
        if l_delta_rm > 0 {
            c_ctx.read_ms.fetch_add(l_delta_rm, Ordering::Relaxed);
            z_prev_read_ms = l_cur_read_ms;
        }

        // R1: 写盘通道 60s 超时属于不可重试本地磁盘卡死, 立刻置 writer_stop_flag 并广播全局停止.
        if l_write_timed_out {
            z_healthy_exit = false;
            let l_err: anyhow::Error = std::io::Error::new(std::io::ErrorKind::TimedOut, "写入本地文件超时").into();
            c_ctx.writer_stop_flag.store(true, Ordering::Release);
            {
                let mut l_s = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(l_pf) = z_prefetched_seg.take() {
                    l_s.return_unstarted(l_pf.start);
                }
                l_s.abort(format!("{l_err:#}"));
            }
            c_ctx.sched_notify.notify_waiters();
            let _ = c_ctx.stop_tx.send(true);
            z_worker_err = Some(l_err);
            z_fatal_err = true;
            break;
        }

        match l_seg_res {
            Ok(()) => {
                // R3: Ok(()) 分支必须先检查中止/写盘关闭标志, 避免兄弟 Worker 触发 stop 跳过尾批后误报致命“源被截断”删毁 .hipssh-part.
                if l_writer_closed || *c_stop_rx.borrow() {
                    z_healthy_exit = false;
                    z_return_prefetched(&mut z_prefetched_seg);
                    break;
                }
                if l_sent_offset == l_seg.end {
                    let l_all_done = {
                        let mut l_s = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner);
                        l_s.complete_segment(l_seg.start);
                        l_s.is_complete()
                    };
                    if l_all_done {
                        let _ = c_ctx.done_tx.send(true);
                    }
                    c_ctx.sched_notify.notify_waiters();
                } else {
                    z_healthy_exit = false;
                    let l_err = anyhow::anyhow!("下载源在传输期间被截断");
                    {
                        let mut l_s = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(l_pf) = z_prefetched_seg.take() {
                            l_s.return_unstarted(l_pf.start);
                        }
                        l_s.abort(format!("{l_err:#}"));
                    }
                    c_ctx.sched_notify.notify_waiters();
                    let _ = c_ctx.stop_tx.send(true);
                    z_worker_err = Some(l_err);
                    z_fatal_err = true;
                    break;
                }
            }
            Err(err) => {
                z_healthy_exit = false;
                if l_writer_closed || *c_stop_rx.borrow() || err.root_cause().to_string() == "任务已取消" {
                    {
                        let mut l_s = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(l_pf) = z_prefetched_seg.take() {
                            l_s.return_unstarted(l_pf.start);
                        }
                        l_s.abort("下载已中止".into());
                    }
                    c_ctx.sched_notify.notify_waiters();
                    break;
                }
                if !sftp_retryable(&err) {
                    {
                        let mut l_s = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(l_pf) = z_prefetched_seg.take() {
                            l_s.return_unstarted(l_pf.start);
                        }
                        l_s.abort(format!("{err:#}"));
                    }
                    c_ctx.sched_notify.notify_waiters();
                    let _ = c_ctx.stop_tx.send(true);
                    z_worker_err = Some(err);
                    z_fatal_err = true;
                    break;
                }
                // 单路网络抖动/断连: 标记该专连可疑, 将本分片未完区间与任何预领未动用分片一并归还调度器唤醒其他健康 Worker 窃取.
                mark_suspect_by_key(&c_ctx.session, z_link.key());
                let l_requeued = {
                    let mut l_s = c_ctx.scheduler.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(l_pf) = z_prefetched_seg.take() {
                        l_s.return_unstarted(l_pf.start);
                    }
                    l_s.requeue_failed(l_seg.start, l_sent_offset, &format!("{err:#}"))
                };
                c_ctx.sched_notify.notify_waiters();
                z_worker_err = Some(transfer_error(err, Some(&z_link)));
                if !l_requeued {
                    let _ = c_ctx.stop_tx.send(true);
                }
                break;
            }
        }
    }

    z_return_prefetched(&mut z_prefetched_seg);
    let z_all_pending_empty = z_reader.is_pending_empty();
    drop(z_reader);
    // 先释放写通道再处理远端句柄: 仅正常收尾且未取消时礼貌 close 以复用空闲通道; 异常退出由 WorkerAbortOnDrop 即时中止.
    drop(z_write_tx);
    if z_healthy_exit && !*c_stop_rx.borrow() {
        let l_closed = tokio::select! {
            biased;
            _ = wait_watch_stop(Some(&mut c_stop_rx)) => None,
            l_r = tokio::time::timeout(Duration::from_secs(15), z_raw.close(z_handle)) => Some(l_r),
        };
        if z_all_pending_empty
            && matches!(l_closed, Some(Ok(Ok(_))))
            && let Some((l_ded_link, l_alive)) = z_dedicated_link
            && let Some(l_abort) = z_abort_guard.0.take()
        {
            // R13: 归还 idle_sftp 前校验 aborts 列表确实移除了自身句柄且未中止, 杜绝与主协程取消 take() 的 TOCTOU 误杀.
            let l_removed = {
                let mut l_list = c_ctx.aborts.lock().unwrap_or_else(PoisonError::into_inner);
                let l_before = l_list.len();
                l_list.retain(|c| !Arc::ptr_eq(&c.alive, &l_abort.alive));
                l_list.len() < l_before
            };
            if l_removed && !*c_stop_rx.borrow() {
                put_idle_sftp(&c_ctx.session, l_ded_link, l_alive, l_abort, (z_raw, z_version));
            } else {
                l_abort.abort();
            }
        }
    }
    (z_worker_err, z_fatal_err)
}

// 下载提交 (flush、远端 close、本地 rename) 完成前将上报字节钳制在 total - 1 (空文件除外),
// 配合界面 99% 规则避免提前显示 100% 后卡在收尾阶段.
fn download_inflight_reported_bytes(c_count: u64, c_total: u64) -> u64 {
    if c_total > 0 {
        c_count.min(c_total.saturating_sub(1))
    } else {
        0
    }
}

// 基于真实 1-RTT 控制 RPC 采样推导无震荡 BDP 滑窗排队系数 (秒), 告别固定 3.5s/6.0s 盲灌:
// 下载: (base_rtt * 2.5).clamp(0.4, 2.0), 无采样时回退 1.2s;
// 上传: (base_rtt * 3.0).clamp(0.5, 2.5), 无采样时回退 1.5s (继续严守 UPLOAD_WINDOW = 48 硬顶).
fn adaptive_queue_seconds(c_base_rtt: Option<Duration>, c_upload: bool) -> f64 {
    match (c_base_rtt, c_upload) {
        (Some(l_rtt), false) => (l_rtt.as_secs_f64() * 2.5).clamp(0.4, 2.0),
        (None, false) => DOWNLOAD_QUEUE_SECONDS_DEFAULT,
        (Some(l_rtt), true) => (l_rtt.as_secs_f64() * 3.0).clamp(0.5, 2.5),
        (None, true) => UPLOAD_QUEUE_SECONDS_DEFAULT,
    }
}

// 非对称 EWMA 速率平滑: 速率下降时提高当前样本权重 (0.4/0.6) 快速刹车压窗, 上升时平稳回升 (0.6/0.4).
fn smooth_transfer_rate(c_prev: Option<f64>, c_sample: f64) -> f64 {
    match c_prev {
        Some(l_prev) if c_sample < l_prev => l_prev * 0.4 + c_sample * 0.6,
        Some(l_prev) => l_prev * 0.6 + c_sample * 0.4,
        None => c_sample,
    }
}

// 按 EWMA 平滑速率限制在途请求数:
// 冷启动尚无稳态近窗采样前不按裹挟首 RTT 与慢启动的全程均速压窗;
// 叠加最小保底窗 c_min_window 与 +4 块试探余量, 防止高 RTT 代理瞬时抖动把窗口压死在低谷.
fn transfer_target_window(
    c_window: usize,
    c_max_window: usize,
    c_min_window: usize,
    c_done_bytes: u64,
    c_elapsed: Duration,
    c_recent_rate: Option<f64>,
    c_chunk_size: usize,
    c_queue_seconds: f64,
) -> usize {
    if c_done_bytes < 256 * 1024 || (c_recent_rate.is_none() && c_elapsed < Duration::from_millis(1500)) {
        return c_window.min(c_max_window);
    }
    let z_rate = c_recent_rate.unwrap_or_else(|| c_done_bytes as f64 / c_elapsed.as_secs_f64());
    let z_cap = ((z_rate * c_queue_seconds / c_chunk_size.max(1) as f64) as usize).saturating_add(4);
    let z_floor = c_min_window.min(c_max_window).max(4.min(c_max_window));
    c_window.min(z_cap.clamp(z_floor, c_max_window))
}

// 从远端句柄按偏移读满指定字节数 (或遇 EOF 提前结束), 容忍服务端短读; 整体受 c_timeout 限制.
async fn read_remote_exact(
    c_raw: &RawSftpSession,
    c_handle: &str,
    c_offset: u64,
    c_len: usize,
    c_chunk_size: usize,
    c_timeout: Duration,
) -> Result<Vec<u8>> {
    use russh_sftp::{client::error::Error as SftpError, protocol::StatusCode};
    let z_deadline = tokio::time::Instant::now() + c_timeout;
    let mut z_out = Vec::with_capacity(c_len);
    let z_step = c_chunk_size.max(4096);
    while z_out.len() < c_len {
        let l_remaining = z_deadline.saturating_duration_since(tokio::time::Instant::now());
        if l_remaining.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "读取远端文件超时").into());
        }
        let l_want = (c_len - z_out.len()).min(z_step) as u32;
        let l_reply = tokio::time::timeout(l_remaining, c_raw.read(c_handle, c_offset + z_out.len() as u64, l_want))
            .await
            .map_err(|err| anyhow::Error::new(err).context("读取远端文件超时"))?;
        match l_reply {
            Ok(l_data) if l_data.data.is_empty() => break,
            Ok(l_data) => {
                ensure!(l_data.data.len() <= l_want as usize, "服务器返回的数据块长度超出请求范围");
                z_out.extend_from_slice(&l_data.data);
            }
            Err(SftpError::Status(l_status)) if l_status.status_code == StatusCode::Eof => break,
            Err(err) => return Err(anyhow::Error::from(err).context("读取远端文件失败")),
        }
    }
    Ok(z_out)
}

async fn prefetch_upload(
    mut c_source: impl tokio::io::AsyncRead + Unpin,
    c_bytes: u64,
    c_chunks: &mpsc::Sender<Result<Vec<u8>>>,
) -> Result<()> {
    let mut z_buffer = vec![0; c_bytes.min((UPLOAD_CHUNK * 16) as u64) as usize];
    let mut z_remaining = c_bytes;
    // 首批最多读一个包, 后续按批读盘. 磁盘短读时直接发已读到的字节.
    let mut z_batch = UPLOAD_CHUNK;
    while z_remaining > 0 {
        let l_target = z_remaining.min(z_batch as u64) as usize;
        let l_read = tokio::time::timeout(TRANSFER_STALL, c_source.read(&mut z_buffer[..l_target]))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "读取本地文件超时"))?
            .context("读取本地文件失败")?;
        ensure!(l_read != 0, "上传源在传输期间被截断");
        for l_chunk in z_buffer[..l_read].chunks(UPLOAD_CHUNK) {
            if c_chunks.send(Ok(l_chunk.to_vec())).await.is_err() {
                return Ok(());
            }
        }
        z_remaining -= l_read as u64;
        z_batch = z_buffer.len();
    }
    let z_extra = tokio::time::timeout(TRANSFER_STALL, c_source.read(&mut [0]))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "读取本地文件超时"))?
        .context("读取本地文件失败")?;
    ensure!(z_extra == 0, "上传源在传输期间被修改");
    Ok(())
}

// 上传诊断 RAII 守卫: 正常完成、报错或被取消丢弃 Future 时均写入诊断摘要 (含连接类型与路由).
struct UploadDiagGuard {
    task: Arc<Mutex<Task>>,
    link_kind: &'static str,
    route: &'static str,
    start: u64,
    send_size: u64,
    max_window: usize,
    data_start: Instant,
    acked: u64,
    first_send: Option<Duration>,
    first_ack: Option<Duration>,
    longest_ack_gap: (Duration, u64, usize),
    confirmed_times: [Option<Duration>; 4],
    socket_start: Option<(u64, Duration)>,
    socket_samples: [Option<(u64, u64, Duration)>; 2],
    published: bool,
}

impl UploadDiagGuard {
    fn publish(&mut self, c_completed: bool) {
        if self.published {
            return;
        }
        self.published = true;
        let z_elapsed = self.data_start.elapsed();
        let z_done = self.acked.saturating_sub(self.start);
        if c_completed && self.send_size == 0 {
            return;
        }
        if !c_completed && z_done == 0 && self.first_send.is_none() && z_elapsed < Duration::from_millis(200) {
            return;
        }
        let Ok(mut t) = self.task.lock() else { return };
        if t.directory && t.transfer_diagnostics.as_ref().is_some_and(|(l_dur, _)| z_elapsed <= *l_dur) {
            return;
        }
        use std::fmt::Write as _;
        let mut l_report = String::new();
        if t.directory {
            l_report.push_str("文件夹内传输用时最长的文件\n");
        }
        let l_state = if c_completed {
            "本次上传"
        } else if t.cancel.is_none() {
            "上传已取消"
        } else {
            "上传中断"
        };
        if c_completed {
            let _ = writeln!(l_report, "{l_state} {} 字节 · 连接: {} ({})", self.send_size, self.link_kind, self.route);
        } else {
            let _ = writeln!(
                l_report,
                "{l_state} (已确认 {z_done}/{} B) · 用时 {:.2} 秒 · 连接: {} ({})",
                self.send_size,
                z_elapsed.as_secs_f64(),
                self.link_kind,
                self.route,
            );
        }
        if self.start > 0 {
            let _ = writeln!(l_report, "续传起点 {} 字节 · 进度按本次上传计算", self.start);
        }
        if let Some(l_sent) = self.first_send {
            let _ = write!(l_report, "上传用时(秒)  首块入队 {:.2}", l_sent.as_secs_f64());
            if let Some(l_ack) = self.first_ack {
                let _ = write!(l_report, " · 首块确认 {:.2}", l_ack.as_secs_f64());
            }
            for (l_label, l_time) in ["5%", "25%", "50%", "100%"].into_iter().zip(self.confirmed_times) {
                if let Some(l_t) = l_time {
                    let _ = write!(l_report, " · {l_label} {:.2}", l_t.as_secs_f64());
                }
            }
        }
        let (l_gap, l_bytes, l_inflight) = self.longest_ack_gap;
        if !l_gap.is_zero() && self.send_size > 0 {
            let _ = write!(
                l_report,
                "\n最长确认间隔 {:.2} 秒 · 起始进度 {:.1}% · 当时待确认 {l_inflight}/{} 块",
                l_gap.as_secs_f64(),
                l_bytes.saturating_sub(self.start) as f64 * 100.0 / self.send_size as f64,
                self.max_window,
            );
        }
        if let Some((l_start_bytes, l_start_wait)) = self.socket_start {
            for (l_percent, l_sample) in [5, 25].into_iter().zip(self.socket_samples) {
                if let Some((l_queued, l_bytes, l_wait)) = l_sample {
                    let _ = write!(
                        l_report,
                        "\n{l_percent}% 累计 · SFTP 入队 {l_queued} B · 连接写入 TCP {} B · TCP 写入耗时 {:.2} 秒",
                        l_bytes.saturating_sub(l_start_bytes),
                        l_wait.saturating_sub(l_start_wait).as_secs_f64(),
                    );
                }
            }
        }
        t.transfer_diagnostics = Some((z_elapsed, l_report));
    }
}

impl Drop for UploadDiagGuard {
    fn drop(&mut self) {
        self.publish(false);
    }
}

// 下载诊断 RAII 守卫: 正常完成、报错或取消均记录完整指标 (连接池实建条数、分段路数、降级原因、协商块长、短读、窗口峰值、路由与无 mtime 提示).
struct DownloadDiagGuard {
    task: Arc<Mutex<Task>>,
    link_kind: &'static str,
    route: &'static str,
    pool_conns: usize,
    pool_max_allowed: usize,
    segment_workers: usize,
    pool_degraded: Option<String>,
    negotiated_chunk: usize,
    current_chunk: usize,
    short_reads: u32,
    peak_window: usize,
    start: u64,
    count: u64,
    total: u64,
    data_start: Instant,
    read_elapsed: Duration,
    write_elapsed: Duration,
    no_mtime_restart: bool,
    // 分段下载运行期间的实时原子镜像: 即使中途取消触发 Drop 也能读取最新已传字节与滑窗统计.
    atomic_count: Option<Arc<AtomicU64>>,
    atomic_short_reads: Option<Arc<std::sync::atomic::AtomicU32>>,
    atomic_peak_window: Option<Arc<std::sync::atomic::AtomicUsize>>,
    atomic_min_chunk: Option<Arc<std::sync::atomic::AtomicUsize>>,
    atomic_read_ms: Option<Arc<AtomicU64>>,
    atomic_write_ms: Option<Arc<AtomicU64>>,
    published: bool,
}

impl DownloadDiagGuard {
    fn publish_note_only(&self) {
        if let Ok(mut t) = self.task.lock()
            && (!t.directory || t.transfer_diagnostics.is_none())
        {
            t.transfer_diagnostics = Some((
                Duration::ZERO,
                format!(
                    "连接: {} ({}) · 协商块长 {} B\n提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载",
                    self.link_kind, self.route, self.negotiated_chunk,
                ),
            ));
        }
    }

    fn publish(&mut self, c_completed: bool) {
        if self.published {
            return;
        }
        self.published = true;
        if !c_completed {
            if let Some(l_c) = &self.atomic_count {
                self.count = self.count.max(l_c.load(Ordering::Acquire).min(self.total));
            }
            if let Some(l_sr) = &self.atomic_short_reads {
                self.short_reads = self.short_reads.max(l_sr.load(Ordering::Relaxed));
            }
            if let Some(l_pw) = &self.atomic_peak_window {
                self.peak_window = self.peak_window.max(l_pw.load(Ordering::Relaxed));
            }
            if let Some(l_mc) = &self.atomic_min_chunk {
                self.current_chunk = self.current_chunk.min(l_mc.load(Ordering::Relaxed));
            }
            if let Some(l_rm) = &self.atomic_read_ms {
                self.read_elapsed = self.read_elapsed.max(Duration::from_millis(l_rm.load(Ordering::Relaxed)));
            }
            if let Some(l_wm) = &self.atomic_write_ms {
                self.write_elapsed = self.write_elapsed.max(Duration::from_millis(l_wm.load(Ordering::Relaxed)));
            }
        }
        let z_elapsed = self.data_start.elapsed();
        let z_done = self.count.saturating_sub(self.start);
        if c_completed && z_done == 0 && !self.no_mtime_restart {
            return;
        }
        if !c_completed && z_done == 0 && !self.no_mtime_restart && z_elapsed < Duration::from_millis(200) {
            return;
        }
        let Ok(mut t) = self.task.lock() else { return };
        if t.directory
            && !self.no_mtime_restart
            && t.transfer_diagnostics.as_ref().is_some_and(|(l_dur, _)| z_elapsed <= *l_dur)
        {
            return;
        }
        let z_chunk_text = if self.current_chunk != self.negotiated_chunk {
            format!("{} B -> 实落 {} B", self.negotiated_chunk, self.current_chunk)
        } else {
            format!("{} B", self.negotiated_chunk)
        };
        let z_pool_text = if self.pool_conns > 0 {
            format!("{}, 池 {} 条", self.route, self.pool_conns)
        } else {
            self.route.to_owned()
        };
        let z_seg_text = if self.segment_workers >= 2 {
            format!(" · 分段 {} 路", self.segment_workers)
        } else {
            String::new()
        };
        let z_header = if c_completed {
            format!(
                "下载数据 {z_done} B · 用时 {:.2} 秒 · 等待远端数据 {:.2} 秒 · 等待本地写入 {:.2} 秒",
                z_elapsed.as_secs_f64(),
                self.read_elapsed.as_secs_f64(),
                self.write_elapsed.as_secs_f64(),
            )
        } else {
            let l_label = if t.cancel.is_none() { "下载已取消" } else { "下载中断" };
            format!(
                "{l_label} (已传 {}/{} B) · 用时 {:.2} 秒 · 等待远端数据 {:.2} 秒 · 等待本地写入 {:.2} 秒",
                self.count,
                self.total,
                z_elapsed.as_secs_f64(),
                self.read_elapsed.as_secs_f64(),
                self.write_elapsed.as_secs_f64(),
            )
        };
        let mut z_report = format!(
            "{z_header}\n连接: {} ({z_pool_text}){z_seg_text} · 协商块长 {z_chunk_text} · 短读 {} 次 · 窗口峰值 {} 块",
            self.link_kind, self.short_reads, self.peak_window,
        );
        if let Some(l_reason) = &self.pool_degraded {
            z_report.push_str(&format!(
                "\n连接池降级: 扩容受限已收敛至 {} 条专连 ({l_reason})",
                self.pool_max_allowed,
            ));
        }
        if self.no_mtime_restart {
            z_report.push_str("\n提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载");
        }
        t.transfer_diagnostics = Some((z_elapsed, z_report));
    }
}

impl Drop for DownloadDiagGuard {
    fn drop(&mut self) {
        self.publish(false);
    }
}

// 把上传完成的临时文件改为目标名; 失败时删除临时文件, 已存在的目标保持原样.
// 权限同步 (setstat) 已在进入提交阶段之前完成 (F3), 避免权限同步期网络抖动导致 100% 数据被丢弃.
async fn commit_upload(
    c_raw: Arc<russh_sftp::client::RawSftpSession>,
    c_part: String,
    c_remote: String,
    c_overwrite: bool,
    c_exists: bool,
    c_posix_rename: bool,
) -> Result<()> {
    use russh_sftp::{client::error::Error as SftpError, protocol::{Packet, StatusCode}};
    // 提交结果无法确认时保留临时文件 (里面是新数据), 失败处理不删除.
    let mut z_keep_part = false;
    let z_result = async {
        let z_rename = async |c_from: String, c_to: String| {
            tokio::time::timeout(Duration::from_secs(60), c_raw.rename(c_from, c_to))
                .await
                .context("远端文件改名超时")?
                .map(|_| ())
                .context("远端文件改名失败")
        };
        // 不支持 posix-rename 的覆盖替换: 旧文件先改备份名, 新文件就位后删备份; 失败时恢复旧文件.
        let z_backup_replace = async |c_keep_part: &mut bool| -> Result<()> {
            let l_backup = format!("{c_part}.old");
            let z_present = async |c_path: String| {
                match tokio::time::timeout(Duration::from_secs(30), c_raw.lstat(c_path)).await {
                    Ok(Ok(_)) => Some(true),
                    Ok(Err(SftpError::Status(l_status))) if l_status.status_code == StatusCode::NoSuchFile => Some(false),
                    _ => None,
                }
            };
            let z_unknown = |c_err: anyhow::Error| {
                c_err.context(format!("连接异常, 无法确认提交结果: 旧文件可能已改名为 {l_backup}, 新文件保留在 {c_part}, 请核对"))
            };
            if let Err(err) = z_rename(c_remote.clone(), l_backup.clone()).await {
                match (z_present(c_remote.clone()).await, z_present(l_backup.clone()).await) {
                    (Some(true), Some(false)) => return Err(err),
                    (Some(false), Some(true)) => {
                        if let Err(l_restore) = z_rename(l_backup.clone(), c_remote.clone()).await {
                            *c_keep_part = true;
                            return Err(z_unknown(err.context(format!("恢复旧文件失败: {l_restore:#}"))));
                        }
                        return Err(err);
                    }
                    _ => {
                        *c_keep_part = true;
                        return Err(z_unknown(err));
                    }
                }
            }
            if let Err(err) = z_rename(c_part.clone(), c_remote.clone()).await {
                match (z_present(c_part.clone()).await, z_present(c_remote.clone()).await) {
                    (Some(false), Some(true)) => {
                        return Err(err.context(format!("无法确认提交结果: 新文件可能已就位于 {c_remote}, 旧文件备份保留在 {l_backup}, 请核对后自行删除备份")));
                    }
                    (Some(true), Some(false)) => {
                        if let Err(l_restore) = z_rename(l_backup.clone(), c_remote.clone()).await {
                            *c_keep_part = true;
                            return Err(z_unknown(err.context(format!("恢复旧文件失败: {l_restore:#}"))));
                        }
                        return Err(err);
                    }
                    _ => {
                        *c_keep_part = true;
                        return Err(z_unknown(err));
                    }
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(60), c_raw.remove(l_backup)).await;
            Ok(())
        };

        if c_overwrite && c_exists && !c_posix_rename {
            return z_backup_replace(&mut z_keep_part).await;
        }
        let z_renamed = if c_overwrite && c_posix_rename {
            // OpenSSH 扩展允许原子覆盖. 普通改名仍由服务器检查同名冲突.
            let mut l_data = Vec::with_capacity(c_part.len() + c_remote.len() + 8);
            for l_path in [&c_part, &c_remote] {
                l_data.extend_from_slice(&(l_path.len() as u32).to_be_bytes());
                l_data.extend_from_slice(l_path.as_bytes());
            }
            tokio::time::timeout(Duration::from_secs(60), c_raw.extended("posix-rename@openssh.com", l_data))
                .await
                .context("远端文件改名超时")
                .and_then(|c| match c? {
                    Packet::Status(l_status) if l_status.status_code == StatusCode::Ok => Ok(()),
                    Packet::Status(l_status) => Err(SftpError::Status(l_status).into()),
                    _ => Err(SftpError::UnexpectedPacket.into()),
                })
        } else {
            z_rename(c_part.clone(), c_remote.clone()).await
        };
        if let Err(err) = z_renamed {
            // F16: 非 posix-rename 覆盖上传中途目标被他处新建时, 普通 rename 返回 Failure (SFTP v3 同名冲突),
            // 经 lstat 确认为非目录/非符号链接文件后转入备份替换分支, 不白白删掉 100% 已传数据.
            let l_is_failure = err
                .chain()
                .any(|c| matches!(c.downcast_ref::<SftpError>(), Some(SftpError::Status(s)) if s.status_code == StatusCode::Failure));
            if c_overwrite && !c_posix_rename && l_is_failure
                && let Ok(Ok(l_existing)) = tokio::time::timeout(Duration::from_secs(30), c_raw.lstat(c_remote.clone())).await
            {
                let l_kind = l_existing.attrs.file_type();
                ensure!(!l_kind.is_dir(), "远端目标已是目录, 无法作为文件覆写");
                ensure!(!l_kind.is_symlink(), "远端目标是符号链接, 无法覆写");
                return z_backup_replace(&mut z_keep_part).await;
            }
            // 服务器明确拒绝时照常清理. 超时或断线时保留临时文件, 供核对提交结果.
            if err.chain().any(|c| c.downcast_ref::<SftpError>().is_some_and(sftp_definite)) {
                return Err(err.context("远端目标已存在或无法改名"));
            }
            z_keep_part = true;
            return Err(err.context(format!("连接异常, 无法确认提交结果: 新文件可能已就位于 {c_remote}, 也可能仍在 {c_part}, 请核对")));
        }
        Ok(())
    }
    .await;
    if z_result.is_err() && !z_keep_part {
        let _ = tokio::time::timeout(Duration::from_secs(10), c_raw.remove(c_part)).await;
    }
    z_result
}
// 服务器明确答复的 SFTP 状态 (无权限、已存在、磁盘满等); 连接中断类状态不算, 超时与通道错误也不算.
fn sftp_definite(c_err: &russh_sftp::client::error::Error) -> bool {
    use russh_sftp::protocol::StatusCode;
    matches!(c_err, russh_sftp::client::error::Error::Status(l_status) if !matches!(l_status.status_code, StatusCode::NoConnection | StatusCode::ConnectionLost))
}
// 按本次操作返回的错误重试. 同一标签上的另一条连接可能同时断开, 与本次错误无关.
fn sftp_retryable(c_err: &anyhow::Error) -> bool {
    use russh_sftp::client::error::Error as SftpError;
    let z_network = |c: &SftpError| !sftp_definite(c) && !matches!(c, SftpError::Limited(_));
    c_err.chain().any(|c| {
        c.is::<tokio::time::error::Elapsed>()
            || c.is::<russh::Error>()
            || c.downcast_ref::<SftpError>().is_some_and(z_network)
            // SFTP 文件读取把库错误包在 io::Error 里.
            || c.downcast_ref::<std::io::Error>().is_some_and(|l| {
                l.get_ref().and_then(|l| l.downcast_ref::<SftpError>()).is_some_and(z_network)
                    || matches!(
                        l.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::NotConnected
                            | std::io::ErrorKind::UnexpectedEof
                    )
            })
    })
}
// 本次传输的起点: 临时文件已有续传数据时要求源文件 (长度, 修改时间) 与首次一致并返回断点; 否则从头开始并记下源文件信息.
// 取不到修改时间时无法判断源文件是否变过, 不续传, 每次从头开始.
fn resume_offset(c_resume: &mut TransferResume, c_owned: bool, c_size: u64, c_mtime: Option<u64>) -> Result<u64> {
    let z_source = c_mtime.map(|c| (c_size, c));
    if c_owned && c_resume.has_progress() && z_source.is_some() {
        ensure!(c_resume.source == z_source, "源文件在中断期间被修改, 无法续传");
        return Ok(c_resume.offset);
    }
    *c_resume = TransferResume {
        offset: 0,
        source: z_source,
        completed_ranges: Vec::new(),
    };
    Ok(0)
}
// 遍历本机文件夹, 返回待建的远端目录 (根在最前)、文件列表 (本机路径, 远端路径, 大小) 与跳过项说明.
fn scan_local_directory(c_local: &Path, c_remote: &str, c_task: &Mutex<Task>) -> Result<(Vec<String>, Vec<(PathBuf, String, u64)>, String)> {
    const MAX_DIRECTORY_DEPTH: usize = 64;
    let z_cancelled = || c_task.lock().unwrap_or_else(PoisonError::into_inner).cancel.is_none();
    let mut z_dirs = vec![c_remote.to_owned()];
    let mut z_files = Vec::new();
    let mut z_notes = String::new();
    let mut z_pending = vec![(c_local.to_path_buf(), c_remote.to_owned(), 0usize)];
    while let Some((l_local, l_remote, l_depth)) = z_pending.pop() {
        ensure!(!z_cancelled(), "任务已取消");
        let l_entries = match std::fs::read_dir(&l_local) {
            Ok(c) => c,
            Err(err) if l_local == c_local => return Err(anyhow::Error::from(err).context("读取上传文件夹失败")),
            Err(err) => {
                directory_note(&mut z_notes, format!("跳过 {}: {err}", l_local.display()));
                continue;
            }
        };
        for (i, l_entry) in l_entries.enumerate() {
            // spawn_blocking 一旦开始不能中止, 目录扫描主动检查取消, 大目录也能尽快释放线程.
            if i > 0 && i % 128 == 0 {
                ensure!(!z_cancelled(), "任务已取消");
            }
            let l_entry = match l_entry {
                Ok(c) => c,
                Err(err) => {
                    directory_note(&mut z_notes, format!("跳过 {} 中的一项: {err}", l_local.display()));
                    continue;
                }
            };
            let l_path = l_entry.path();
            let l_target = l_entry.file_name().to_str().map(|c| format!("{l_remote}/{c}"));
            let Some(l_target) = l_target.filter(|c| validate_remote_file_path(c).is_ok()) else {
                directory_note(&mut z_notes, format!("跳过 {}: 文件名无效", l_path.display()));
                continue;
            };
            let l_metadata = match std::fs::symlink_metadata(&l_path) {
                Ok(c) => c,
                Err(err) => {
                    directory_note(&mut z_notes, format!("跳过 {}: {err}", l_path.display()));
                    continue;
                }
            };
            ensure!(z_files.len() + z_dirs.len() < MAX_DIRECTORY_ITEMS, "文件夹超过 {MAX_DIRECTORY_ITEMS} 项, 请分批传输");
            if l_metadata.is_dir() {
                if l_depth >= MAX_DIRECTORY_DEPTH {
                    directory_note(&mut z_notes, format!("跳过 {}: 目录层级超过 {MAX_DIRECTORY_DEPTH} 层", l_path.display()));
                    continue;
                }
                z_dirs.push(l_target.clone());
                z_pending.push((l_path, l_target, l_depth + 1));
            } else if l_metadata.is_file() {
                z_files.push((l_path, l_target, l_metadata.len()));
            } else {
                directory_note(&mut z_notes, format!("跳过 {}: 符号链接或特殊文件", l_path.display()));
            }
        }
    }
    z_files.sort_by(|c_left, c_right| c_left.1.cmp(&c_right.1));
    Ok((z_dirs, z_files, z_notes))
}

async fn create_local_transfer_dir(c_path: &Path, c_reuse: bool) -> Result<()> {
    match tokio::fs::create_dir(c_path).await {
        Ok(()) => Ok(()),
        Err(err) if c_reuse => {
            // 按路径本身检查类型, 避免沿符号链接或 Windows 目录联接写入其他位置.
            let l_metadata = tokio::fs::symlink_metadata(c_path).await.map_err(|_| err)?;
            ensure!(l_metadata.is_dir(), "本地目标必须是普通目录");
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

// 同步本地目录创建 (供目录下载合并进单次 spawn_blocking 批量建子目录使用, 保留符号链接/联接防护).
fn create_local_transfer_dir_sync(c_path: &Path, c_reuse: bool) -> Result<()> {
    match std::fs::create_dir(c_path) {
        Ok(()) => Ok(()),
        Err(err) if c_reuse => {
            let l_metadata = std::fs::symlink_metadata(c_path).map_err(|_| err)?;
            ensure!(l_metadata.is_dir(), "本地目标必须是普通目录");
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

// 读出远端目录的全部条目, 并返回目录句柄是否已确认关闭; 打开失败原样返回, 由调用方区分权限问题和连接问题.
// OPT4: 判定本次派发的远端目录遍历任务是否与兄弟目录并发执行 (用于句柄上限拒绝后精准降并发重试且绝不漏目录/不死循环).
fn dir_scan_spawn_concurrent(c_in_flight: usize, c_max_conc: usize, c_remaining_queued: usize) -> bool {
    c_in_flight > 0 || (c_max_conc > 1 && c_remaining_queued > 0)
}

async fn read_remote_directory(c_raw: &russh_sftp::client::RawSftpSession, c_path: &str) -> Result<(Vec<russh_sftp::protocol::File>, bool)> {
    let z_handle = tokio::time::timeout(Duration::from_secs(15), c_raw.opendir(c_path.to_owned()))
        .await
        .context("打开远端目录超时")??
        .handle;
    let mut z_entries = Vec::new();
    let z_result = read_directory_pages(c_raw, &z_handle, Duration::from_secs(60), |c_files| {
        ensure!(z_entries.len() + c_files.len() <= MAX_DIRECTORY_ITEMS, "文件夹超过 {MAX_DIRECTORY_ITEMS} 项, 请分批传输");
        z_entries.extend(c_files);
        Ok(false)
    }).await;
    let z_closed = matches!(tokio::time::timeout(Duration::from_secs(10), c_raw.close(z_handle)).await, Ok(Ok(_)));
    z_result.map(|_| (z_entries, z_closed))
}
// 记录文件夹任务的跳过或失败项, 超出保留条数后只提示一次.
fn directory_note(c_notes: &mut String, c_text: String) {
    let z_lines = c_notes.lines().count();
    if z_lines < MAX_DIRECTORY_NOTES {
        c_notes.push_str(&safe_error(&c_text));
        c_notes.push('\n');
    } else if z_lines == MAX_DIRECTORY_NOTES {
        c_notes.push_str("... 其余条目已省略\n");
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
pub(crate) fn local_file_name(c_name: &str) -> String {
    if !cfg!(windows) {
        return c_name.to_owned();
    }
    let z_name = c_name
        .chars()
        .map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\') { '_' } else { c })
        .collect::<String>();
    // Windows 不允许文件名以点或空格结尾.
    let z_trimmed = z_name.trim_end_matches(['.', ' ']);
    if z_trimmed.is_empty() {
        return "_".into();
    }
    // 设备保留名会写到设备而不是文件, 加前缀避开.
    if is_windows_reserved_name(z_trimmed) { format!("_{z_trimmed}") } else { z_trimmed.to_owned() }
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
    #[cfg(all(target_os = "macos", feature = "desktop"))]
    let c_name = icu_normalizer::DecomposingNormalizerBorrowed::new_nfd().normalize(c_name);
    if cfg!(any(windows, target_os = "macos")) { c_name.to_lowercase() } else { c_name.to_string() }
}
// 下载本地目标预检 (F8): 识别悬空符号链接、Windows 目录符号链接 (mklink /D) 与只读目标并快败提示,
// 严禁静默清除 Windows 只读位强覆, 尊重本地文件保护属性.
fn check_local_download_metadata(c_metadata: &std::fs::Metadata, c_overwrite: bool) -> Result<()> {
    ensure!(c_overwrite, "本地目标已存在");
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        ensure!(!c_metadata.file_type().is_symlink_dir(), "本地目标是目录符号链接, 无法作为文件覆写");
    }
    ensure!(
        !c_metadata.is_dir() && (c_metadata.is_file() || c_metadata.file_type().is_symlink()),
        "本地目标必须是普通文件"
    );
    #[cfg(windows)]
    {
        ensure!(
            !c_metadata.permissions().readonly(),
            "本地目标文件为只读, 无法覆盖写入, 请先取消文件只读属性后重试"
        );
    }
    Ok(())
}

// 临时文件与目标同目录, 隐藏文件名带任务标识与完整路径短哈希: ".名称.任务前8位.短哈希.hipssh-part",
// 既保证同名并发任务互不干扰, 也消除目录 3 路并发下前 192 字节相同长文件名的碰撞 (F7).
struct PartOwner {
    // PART_NONE / PART_OWNED / PART_PENDING / PART_UNKNOWN.
    state: std::sync::atomic::AtomicU8,
    // 临时文件名代次, 结果未知时加一.
    round: std::sync::atomic::AtomicU32,
    // 任务已结束 (失败或取消后不再等待创建结果): 之后才成功的创建由创建任务自行删除.
    abandoned: AtomicBool,
    // 因结果未知而换名放弃的代次: 这些名字的文件可能遗留, 任务结束时报告.
    lost: Mutex<Vec<u32>>,
    // 基于完整文件路径的稳定短哈希 (同文件重试命中同一临时名支持续传, 同批不同长文件名互不碰撞).
    file_hash: String,
}
// 文件夹上传根目录的创建结果: 未创建 / 本任务已建成 / 中断时结果未知.
const ROOT_NONE: u8 = 0;
const ROOT_MADE: u8 = 1;
const ROOT_UNKNOWN: u8 = 2;
const PART_NONE: u8 = 0;
const PART_OWNED: u8 = 1;
const PART_PENDING: u8 = 2;
const PART_UNKNOWN: u8 = 3;
impl PartOwner {
    fn new(c_unique_path: &str) -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::atomic::AtomicU8::new(PART_NONE),
            round: std::sync::atomic::AtomicU32::new(0),
            abandoned: AtomicBool::new(false),
            lost: Mutex::new(Vec::new()),
            file_hash: stable_short_hash(c_unique_path),
        })
    }
    fn owned(&self) -> bool {
        self.state.load(Ordering::Acquire) == PART_OWNED
    }
    // 当前代次的临时文件标识 (任务标识前 8 位 + 完整路径短哈希, 换过名字时加代次).
    fn tag(&self, c_task: &Arc<Mutex<Task>>) -> String {
        part_tag(c_task, &self.file_hash, self.round.load(Ordering::Acquire))
    }
    // 每次尝试开始时调用: 上次创建结果未知或仍在进行时换用新名字并从头开始, 旧文件留在原处不清理 (记下以便报告).
    fn settle(&self) {
        if matches!(self.state.load(Ordering::Acquire), PART_PENDING | PART_UNKNOWN) {
            let z_old = self.round.fetch_add(1, Ordering::AcqRel);
            self.lost.lock().unwrap_or_else(PoisonError::into_inner).push(z_old);
            self.state.store(PART_NONE, Ordering::Release);
        }
    }
    // 可能遗留的临时文件标识: 换名放弃的各代次, c_current 为真时加上当前代次.
    fn unknown_tags(&self, c_task: &Arc<Mutex<Task>>, c_current: bool) -> Vec<String> {
        let mut z_rounds = self.lost.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if c_current {
            z_rounds.push(self.round.load(Ordering::Acquire));
        }
        z_rounds.into_iter().map(|c| part_tag(c_task, &self.file_hash, c)).collect()
    }
    // 创建任务登记结果: 期间已换名时不改状态 (旧名字的结果与当前文件无关).
    // 返回创建任务是否应自行删除刚建成的文件: 已换名 (这个文件不会再被使用) 或任务已结束 (没人再清理).
    // 与 abandon 交接清理责任: 两边都按 SeqCst 先写自己的标记再读对方的, 至少一方看到对方 (见 abandon).
    fn record(&self, c_gen: u32, c_state: u8) -> bool {
        let z_current = self.round.load(Ordering::Acquire) == c_gen;
        if z_current {
            self.state.store(c_state, Ordering::SeqCst);
        }
        c_state == PART_OWNED && (!z_current || self.abandoned.load(Ordering::SeqCst))
    }
    // 任务失败或取消时只短暂等待创建结果. 随后创建成功的由创建任务接手清理.
    // PART_OWNED: 由调用方删除; PART_PENDING / PART_UNKNOWN: 调用方按可能遗留报告. 此后才成功的创建由创建任务自行删除,
    // 它的删除结果无人等待, 但这个名字已按快照报告过, 不会漏报; 两边都删也无妨.
    async fn abandon(&self) -> u8 {
        let z_deadline = Instant::now() + Duration::from_secs(2);
        while self.state.load(Ordering::Acquire) == PART_PENDING && Instant::now() < z_deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.abandoned.store(true, Ordering::SeqCst);
        self.state.load(Ordering::SeqCst)
    }
}
// 64 位 FNV-1a 折叠为 12 位十六进制短哈希 (48 位), 跨平台确定且无额外分配.
fn stable_short_hash(c_input: &str) -> String {
    let mut z_hash: u64 = 0xcbf2_9ce4_8422_2325;
    for l_b in c_input.as_bytes() {
        z_hash ^= u64::from(*l_b);
        z_hash = z_hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let z_folded = (z_hash ^ (z_hash >> 48)) & 0xffff_ffff_ffff;
    format!("{z_folded:012x}")
}
fn part_tag_for(c_task_id: &str, c_file_hash: &str, c_round: u32) -> String {
    let z_base: String = c_task_id.chars().take(8).collect();
    match c_round {
        0 => format!("{z_base}.{c_file_hash}"),
        l_round => format!("{z_base}.{c_file_hash}-{l_round}"),
    }
}
fn part_tag(c_task: &Arc<Mutex<Task>>, c_file_hash: &str, c_round: u32) -> String {
    let z_id = c_task.lock().unwrap_or_else(PoisonError::into_inner).task_id.clone();
    part_tag_for(&z_id, c_file_hash, c_round)
}
fn part_name(c_remote: &str, c_tag: &str) -> String {
    match c_remote.rsplit_once('/') {
        Some((l_dir, l_name)) => format!("{l_dir}/.{}.{c_tag}.hipssh-part", part_stem(l_name)),
        None => format!(".{}.{c_tag}.hipssh-part", part_stem(c_remote)),
    }
}
fn local_part_path(c_local: &Path, c_tag: &str) -> PathBuf {
    let z_name = c_local.file_name().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
    c_local.with_file_name(format!(".{}.{c_tag}.hipssh-part", part_stem(&z_name)))
}
async fn remove_remote_part(c_raw: &RawSftpSession, c_path: String, c_handle: Option<String>) -> bool {
    use russh_sftp::{client::error::Error, protocol::StatusCode};
    if let Some(l_handle) = c_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), c_raw.close(l_handle)).await;
    }
    match c_raw.remove(c_path).await {
        Ok(_) => true,
        Err(Error::Status(l_status)) => l_status.status_code == StatusCode::NoSuchFile,
        Err(_) => false,
    }
}
// Windows 上杀毒软件、索引或同步服务可能占用刚关闭的文件, 改名和删除都需重试共享冲突.
async fn retry_local_file_change<F: std::future::Future<Output = std::io::Result<()>>>(mut c_operation: impl FnMut() -> F) -> std::io::Result<()> {
    let mut i = 0;
    loop {
        match c_operation().await {
            Err(err) if cfg!(windows) && i < 10 && matches!(err.raw_os_error(), Some(5 | 32)) => {
                i += 1;
                tokio::time::sleep(Duration::from_millis(100 * i)).await;
            }
            l_result => return l_result,
        }
    }
}
// 文件名上限常为 255 字节, 临时名含任务前缀(8) + 路径短哈希(12) + 固定后缀与 ".old" 共约 42 字节: 原名截到 192 字节留足余量.
fn part_stem(c_name: &str) -> &str {
    &c_name[..c_name.floor_char_boundary(192)]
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
    PENDING_OPENS.lock().unwrap_or_else(PoisonError::into_inner).entry(z_key).or_default().push(z_started);
    let z_handle = c_handle.clone();
    let z_open = tokio::spawn(async move {
        let l_result = z_handle.channel_open_session().await.map(|c| ClosingChannel(Some(c)));
        let mut l_pending = PENDING_OPENS.lock().unwrap_or_else(PoisonError::into_inner);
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
    PENDING_OPENS.lock().unwrap_or_else(PoisonError::into_inner).get(&c_key).map_or(0, |c| c.iter().filter(|l| l.elapsed() >= c_age).count())
}
fn channel_open_refused(c_err: &anyhow::Error) -> bool {
    c_err.chain().any(|c| matches!(c.downcast_ref::<russh::Error>(), Some(russh::Error::ChannelOpenFailure(_))))
}
// 传输 SFTP 会话返回值封装: 清晰携带会话、版本、专连存活标记、写流中止句柄、是否复用于空闲池与协商块长.
struct TransferSftp {
    raw: Arc<russh_sftp::client::RawSftpSession>,
    version: russh_sftp::protocol::Version,
    dedicated_link: Option<(SshLink, Arc<AtomicBool>)>,
    abort: SftpAbort,
    reused_idle: bool,
    download_chunk: usize,
}

// SFTP 通道流即时中止句柄: 取消上传或丢弃脏通道时立即截断写流并关闭 SSH 通道,
// 防止 russh-sftp 后台写任务继续空耗队列里残留的 ~1.5 MiB 待发上传块.
#[derive(Clone)]
struct SftpAbort {
    closed: Arc<Mutex<(bool, Option<std::task::Waker>)>>,
    alive: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl SftpAbort {
    fn abort(&self) {
        self.alive.store(false, Ordering::Release);
        let z_waker = {
            let mut l_closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
            l_closed.0 = true;
            l_closed.1.take()
        };
        if let Some(l_waker) = z_waker {
            l_waker.wake();
        }
        self.notify.notify_one();
    }
}

// 打开已启动 sftp 子系统的原始 SSH 通道. 守卫一直持有到子系统启动成功, 失败或超时时自动关闭不占 MaxSessions.
async fn open_sftp_channel(c_handle: &Arc<client::Handle<SshHandler>>) -> Result<russh::Channel<client::Msg>> {
    // 经代理高延迟或并发建通道时给足 20 秒窗口, 与终端通道保持一致, 失败原因一并报出.
    let mut z_channel = ClosingChannel(Some(open_channel(c_handle, 20).await.context("打开 SFTP 通道失败")?));
    // request_subsystem 只代表请求已入队; 等到服务器明确答复, 拒绝时在这里报错, 调用方的回退逻辑才能生效.
    tokio::time::timeout(Duration::from_secs(20), async {
        z_channel.request_subsystem(true, "sftp").await?;
        loop {
            match z_channel.wait().await {
                Some(ChannelMsg::Success) => return anyhow::Ok(()),
                Some(ChannelMsg::Failure) => bail!("服务器拒绝启动 SFTP 子系统"),
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "启动 SFTP 时通道已关闭").into());
                }
                Some(_) => {}
            }
        }
    })
    .await
    .context("启动SFTP超时")??;
    z_channel.0.take().context("通道已释放")
}

// 打开 SFTP 子系统通道流.
async fn open_sftp_stream(c_handle: &Arc<client::Handle<SshHandler>>, c_permit: Option<ChannelPermit>) -> Result<SftpStream> {
    let z_channel = open_sftp_channel(c_handle).await?;
    Ok(SftpStream::new(z_channel, c_handle.clone(), c_permit))
}

// SFTP 通道流. russh 的 ChannelStream 读写共用一个对象, russh-sftp 读取任务异常退出后写任务仍持有它, 读取端不释放也无人读取,
// 收到的数据塞满通道队列后 russh 主循环停止收包, 整条 SSH 连接 (终端、监控、保活) 随之卡住.
// 这里由后台任务持续读取通道转入队列: 流被丢弃或主动 abort 时立即关闭通道并释放单连接通道配额.
struct SftpStream {
    rx: mpsc::Receiver<Bytes>,
    pending: Bytes,
    tx: std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
    // (通道是否已结束, 等待中的写端唤醒器).
    closed: Arc<Mutex<(bool, Option<std::task::Waker>)>>,
    alive: Arc<AtomicBool>,
    abort_notify: Arc<Notify>,
    stall: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    // 所在连接的引用, 随 SFTP 会话 (含浏览缓存、空闲池、建目录) 存活: 独立连接退役时按引用计数判断是否仍有使用者 (见 retire_transfer).
    _link: Arc<client::Handle<SshHandler>>,
}
impl SftpStream {
    fn new(c_channel: russh::Channel<client::Msg>, c_link: Arc<client::Handle<SshHandler>>, c_permit: Option<ChannelPermit>) -> Self {
        let z_tx = Box::pin(c_channel.make_writer());
        let (mut z_reader, z_writer) = c_channel.split();
        // 扩大收包缓冲容量并放宽消费超时: 多块并发下载偶遇本机磁盘刷盘抖动时不误断通道.
        let (z_queue, z_rx) = mpsc::channel(256);
        let z_closed = Arc::new(Mutex::new((false, None::<std::task::Waker>)));
        let z_alive = Arc::new(AtomicBool::new(true));
        let z_abort_notify = Arc::new(Notify::new());
        let z_pump_closed = z_closed.clone();
        let z_pump_alive = z_alive.clone();
        let z_pump_abort = z_abort_notify.clone();
        tokio::spawn(async move {
            let z_aborted = z_pump_abort.notified();
            tokio::pin!(z_aborted);
            loop {
                if !z_pump_alive.load(Ordering::Acquire) {
                    break;
                }
                let l_message = tokio::select! {
                    biased;
                    _ = &mut z_aborted => break,
                    _ = z_queue.closed() => break,
                    l_message = z_reader.wait() => l_message,
                };
                match l_message {
                    Some(ChannelMsg::Data { data }) if !data.is_empty() => {
                        let l_sent = tokio::select! {
                            biased;
                            _ = &mut z_aborted => false,
                            l_res = tokio::time::timeout(Duration::from_secs(15), z_queue.send(data)) => matches!(l_res, Ok(Ok(()))),
                        };
                        if !l_sent {
                            break;
                        }
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                    Some(_) => {}
                }
            }
            // 先释放读取端与队列 (读取方随即读到结束), 唤醒等待中的写端, 再关闭通道并归还单连接通道配额.
            drop(z_reader);
            drop(z_queue);
            z_pump_alive.store(false, Ordering::Release);
            let l_waker = {
                let mut l_closed = z_pump_closed.lock().unwrap_or_else(PoisonError::into_inner);
                l_closed.0 = true;
                l_closed.1.take()
            };
            if let Some(l_waker) = l_waker { l_waker.wake(); }
            let _ = tokio::time::timeout(Duration::from_secs(2), z_writer.close()).await;
            drop(c_permit);
        });
        Self {
            rx: z_rx,
            pending: Bytes::new(),
            tx: z_tx,
            closed: z_closed,
            alive: z_alive,
            abort_notify: z_abort_notify,
            stall: None,
            _link: c_link,
        }
    }

    fn alive(&self) -> Arc<AtomicBool> {
        self.alive.clone()
    }

    fn abort_handle(&self) -> SftpAbort {
        SftpAbort {
            closed: self.closed.clone(),
            alive: self.alive.clone(),
            notify: self.abort_notify.clone(),
        }
    }
}
impl tokio::io::AsyncRead for SftpStream {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, c_cx: &mut std::task::Context<'_>, c_buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        while self.pending.is_empty() {
            match self.rx.poll_recv(c_cx) {
                std::task::Poll::Ready(Some(l_data)) => self.pending = l_data,
                // 队列结束即通道结束, 不填数据表示 EOF.
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let z_count = self.pending.len().min(c_buf.remaining());
        c_buf.put_slice(&self.pending[..z_count]);
        self.pending.advance(z_count);
        std::task::Poll::Ready(Ok(()))
    }
}
impl tokio::io::AsyncWrite for SftpStream {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, c_cx: &mut std::task::Context<'_>, c_buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let z_this = &mut *self;
        {
            let mut l_closed = z_this.closed.lock().unwrap_or_else(PoisonError::into_inner);
            if l_closed.0 {
                return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "SFTP 通道已结束")));
            }
            l_closed.1 = Some(c_cx.waker().clone());
        }
        match z_this.tx.as_mut().poll_write(c_cx, c_buf) {
            std::task::Poll::Pending => {
                let l_stall = z_this.stall.get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_secs(60))));
                if l_stall.as_mut().poll(c_cx).is_ready() {
                    z_this.stall = None;
                    // 按网络错误归类 (可重连续传), 与本机磁盘超时 (TimedOut, 不重试) 区分.
                    return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "SFTP 写入 60 秒无进展")));
                }
                std::task::Poll::Pending
            }
            l_ready => {
                z_this.stall = None;
                l_ready
            }
        }
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, c_cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.closed.lock().unwrap_or_else(PoisonError::into_inner).0 {
            return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "SFTP 通道已结束")));
        }
        self.tx.as_mut().poll_flush(c_cx)
    }
    // 关闭写端 (发送 EOF) 同样受通道结束通知和 60 秒停滞限制: russh-sftp 收尾时会等它完成, 出站卡住时不能一直悬着.
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, c_cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        let z_this = &mut *self;
        {
            let mut l_closed = z_this.closed.lock().unwrap_or_else(PoisonError::into_inner);
            if l_closed.0 {
                return std::task::Poll::Ready(Ok(()));
            }
            l_closed.1 = Some(c_cx.waker().clone());
        }
        match z_this.tx.as_mut().poll_shutdown(c_cx) {
            std::task::Poll::Pending => {
                let l_stall = z_this.stall.get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_secs(60))));
                if l_stall.as_mut().poll(c_cx).is_ready() {
                    z_this.stall = None;
                    return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "SFTP 关闭 60 秒无进展")));
                }
                std::task::Poll::Pending
            }
            l_ready => {
                z_this.stall = None;
                l_ready
            }
        }
    }
}
#[derive(Clone, Copy)]
enum ExpandWaitPolicy {
    // 无限等待单飞扩容与错峰 (空池或分段后台扩池任务使用).
    Unlimited,
    // 池内已有健康专连时的有限单飞扩容等待截止点 (上限 3 秒), 超时后优雅回退复用已有连接.
    Until(tokio::time::Instant),
}

enum PoolSelectOutcome {
    Picked(SshLink, bool, PoolReserveGuard),
    ExpandNeeded { has_existing: bool },
    Empty,
}

enum ExpandStep {
    Expanded(SshLink, Option<PoolReserveGuard>),
    ReuseExisting,
    Waited,
    Fallback(String),
}

// 在全局无环锁序 (transfer -> browse_sftp -> idle_sftp -> channel_quota) 下清理失效槽位与过期空闲会话,
// 按真实忙负载 (扣减空闲 SFTP 数) 选路: 需扩容时不提前占旧连; 确定复用时在同一把 transfer 锁内原子递增 reserved.
fn select_or_reserve_pool_slot(
    c_session: &Arc<LiveSession>,
    c_desired: usize,
    c_exclude_keys: &[usize],
    c_allow_expand: bool,
) -> PoolSelectOutcome {
    let mut z_discarded = Vec::new();
    let (z_dead, z_outcome) = {
        let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let l_browse_key = c_session
            .browse_sftp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|c| c.1 != 0 && c.2.load(Ordering::Acquire))
            .map(|c| c.1);
        let l_dead = l_pool.drain_closed(|c| c.link.handle.is_closed());
        let mut l_idle = c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner);
        l_idle.retain(|c| {
            let l_valid = !c.0.handle.is_closed()
                && c.2.load(Ordering::Acquire)
                && c.1.elapsed() < TRANSFER_IDLE
                && l_pool.is_healthy(c.0.key(), |e| e.link.handle.is_closed());
            if !l_valid {
                z_discarded.push(c.3.clone());
            }
            l_valid
        });
        let l_now = Instant::now();
        let l_target = c_desired.min(l_pool.effective_max_conns(l_now));
        let l_best_idx = l_pool.pick_best(
            c_exclude_keys,
            |c| c.link.handle.is_closed(),
            |l_key, c| {
                let (l_active, l_limit) = c.link.state.channel_quota.active_and_limit();
                let l_idle_cnt = l_idle.iter().filter(|e| e.0.key() == l_key).count();
                let l_browse = usize::from(l_browse_key == Some(l_key));
                (l_active, l_limit, l_idle_cnt, l_browse)
            },
        );
        let l_best_busy_or_excluded = l_best_idx.is_none_or(|l_i| {
            let l_s = &l_pool.slots[l_i];
            let l_active = l_s.payload.link.state.channel_quota.active();
            let l_idle_cnt = l_idle.iter().filter(|e| e.0.key() == l_s.key).count();
            let l_browse = usize::from(l_browse_key == Some(l_s.key));
            let l_load = TransferPoolCore::slot_busy_load(l_s, l_active, l_idle_cnt, l_browse);
            l_s.suspect || c_exclude_keys.contains(&l_s.key) || l_load > 0
        });
        let l_want_expand = c_allow_expand
            && !l_pool.retired
            && (l_pool.slots.is_empty()
                || (l_pool.slots.len() < l_target && l_best_busy_or_excluded));
        let l_outcome = if l_want_expand {
            PoolSelectOutcome::ExpandNeeded { has_existing: l_best_idx.is_some() }
        } else if let Some(l_i) = l_best_idx {
            let l_s = &mut l_pool.slots[l_i];
            l_s.reserved = l_s.reserved.saturating_add(1);
            if !l_s.suspect {
                l_s.last_used_at = l_now;
            }
            PoolSelectOutcome::Picked(
                l_s.payload.link.clone(),
                l_s.suspect,
                PoolReserveGuard { session: c_session.clone(), key: l_s.key },
            )
        } else {
            PoolSelectOutcome::Empty
        };
        (l_dead, l_outcome)
    };
    for l_abort in z_discarded {
        l_abort.abort();
    }
    for l_slot in z_dead {
        retire_transfer(c_session, l_slot);
    }
    z_outcome
}

async fn init_transfer_sftp(
    c_session: &LiveSession,
    c_stream: SftpStream,
    c_link: Option<SshLink>,
    c_probe_limits: bool,
) -> Result<TransferSftp> {
    let z_alive = c_stream.alive();
    let z_abort = c_stream.abort_handle();
    // 单请求超时放宽到 180 秒, 配合自适应滑窗, 慢速线路上正常排队的读写请求不会触发误超时.
    let z_raw = russh_sftp::client::RawSftpSession::new_with_config(
        c_stream,
        russh_sftp::client::Config { request_timeout_secs: 180, ..russh_sftp::client::Config::default() },
    );
    let z_version = match tokio::time::timeout(Duration::from_secs(20), z_raw.init()).await {
        Ok(Ok(l_v)) => l_v,
        Ok(Err(err)) => {
            z_abort.abort();
            return Err(err.into());
        }
        Err(err) => {
            z_abort.abort();
            return Err(anyhow::Error::new(err).context("建立SFTP会话超时"));
        }
    };
    let z_raw = Arc::new(z_raw);
    let z_chunk = if c_probe_limits {
        probe_download_chunk(c_session, &z_raw, &z_version).await
    } else {
        DOWNLOAD_CHUNK
    };
    Ok(TransferSftp {
        raw: z_raw,
        version: z_version,
        dedicated_link: c_link.map(|c| (c, z_alive)),
        abort: z_abort,
        reused_idle: false,
        download_chunk: z_chunk,
    })
}

// 取可用空闲 SFTP 会话 (支持按目标连接 c_only_key 精确匹配, 或跳过 c_exclude_keys 排斥列表):
// 锁序严格遵守 transfer -> idle_sftp; 连接已断/过期/已退役/已标可疑的条目同步清理并即时中止释放配额.
async fn take_idle_sftp(
    c_session: &Arc<LiveSession>,
    c_only_key: Option<usize>,
    c_exclude_keys: &[usize],
) -> Option<(SshLink, Arc<AtomicBool>, SftpAbort, (Arc<RawSftpSession>, russh_sftp::protocol::Version))> {
    let mut z_candidate = None;
    let mut z_discarded = Vec::new();
    {
        let mut z_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut z_idle = c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner);
        let z_now = Instant::now();
        // 先剔除过期、关闭、已退役或标可疑的条目.
        z_idle.retain(|c| {
            let l_key = c.0.key();
            let l_valid = !c.0.handle.is_closed()
                && c.2.load(Ordering::Acquire)
                && c.1.elapsed() < TRANSFER_IDLE
                && z_pool.is_healthy(l_key, |e| e.link.handle.is_closed());
            if !l_valid {
                z_discarded.push(c.3.clone());
            }
            l_valid
        });
        // 从后往前优先复用最近放回且符合筛选条件的健康连接空闲通道.
        if let Some(l_idx) = z_idle.iter().rposition(|c| {
            let l_key = c.0.key();
            c_only_key.is_none_or(|k| k == l_key) && !c_exclude_keys.contains(&l_key)
        }) {
            let (l_link, _, l_alive, l_abort, l_sftp) = z_idle.remove(l_idx);
            z_pool.touch(l_link.key(), z_now);
            z_candidate = Some((l_link, l_alive, l_abort, l_sftp));
        }
    }
    for l_abort in z_discarded {
        l_abort.abort();
    }
    let (z_link, z_alive, z_abort, z_sftp) = z_candidate?;
    let z_key = z_link.key();
    if z_link.transfer_idle() {
        if !c_session.is_pool_link_healthy(z_key) {
            z_abort.abort();
            return None;
        }
        if !z_link.probe_transfer().await {
            z_abort.abort();
            drop(z_sftp);
            let l_retired = c_session
                .transfer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take_by_key(z_key);
            if let Some(l_old) = l_retired {
                retire_transfer(c_session, l_old);
            }
            return None;
        }
    }
    if !c_session.is_pool_link_healthy(z_key) || z_link.handle.is_closed() || !z_alive.load(Ordering::Acquire) {
        z_abort.abort();
        return None;
    }
    Some((z_link, z_alive, z_abort, z_sftp))
}

// 空闲会话只在主连接在线、所在连接仍在连接池内且健康未标可疑时放回 (锁序: transfer -> idle_sftp -> status);
// 放回时同步刷新该连接 last_used_at 并唤醒排队任务直接复用; 拒绝放回时立即中止流以释放通道配额.
fn put_idle_sftp(
    c_session: &LiveSession,
    c_link: SshLink,
    c_alive: Arc<AtomicBool>,
    c_abort: SftpAbort,
    c_sftp: (Arc<RawSftpSession>, russh_sftp::protocol::Version),
) {
    let z_key = c_link.key();
    let z_notify = {
        let mut z_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let z_ok = z_pool.is_healthy(z_key, |e| e.link.handle.is_closed())
            && !c_link.handle.is_closed()
            && c_alive.load(Ordering::Acquire)
            && c_session.status.lock().unwrap_or_else(PoisonError::into_inner).as_str() == "connected";
        if !z_ok {
            drop(z_pool);
            c_abort.abort();
            return;
        }
        let mut z_idle = c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner);
        if z_idle.len() < TRANSFER_IDLE_MAX {
            let l_state = c_link.state.clone();
            let l_now = Instant::now();
            z_pool.touch(z_key, l_now);
            z_idle.push((c_link, l_now, c_alive, c_abort, c_sftp));
            Some(l_state)
        } else {
            drop(z_idle);
            drop(z_pool);
            c_abort.abort();
            None
        }
    };
    if let Some(l_state) = z_notify {
        l_state.channel_quota.notify_all();
        c_session.pool_channel_changed.notify_waiters();
    }
}

fn has_idle_on(c_session: &LiveSession, c_key: usize) -> bool {
    c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|c| c.0.key() == c_key)
}

fn has_any_idle_except(c_session: &LiveSession, c_exclude: &[usize]) -> bool {
    c_session
        .idle_sftp
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|c| !c_exclude.contains(&c.0.key()))
}

fn clear_idle_sftp(c_session: &LiveSession) {
    let z_old = std::mem::take(&mut *c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner));
    for (_, _, _, l_abort, _) in z_old {
        l_abort.abort();
    }
}

// 移除空闲池里位于某条独立连接 (按对象地址) 上的会话并即时释放其通道配额.
fn drop_idle_on(c_session: &LiveSession, c_key: usize) {
    let mut z_dropped = Vec::new();
    c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner).retain(|c| {
        if c.0.key() == c_key {
            z_dropped.push(c.3.clone());
            false
        } else {
            true
        }
    });
    for l_abort in z_dropped {
        l_abort.abort();
    }
}

// 定时巡检 (由 watch_connection 每 3 秒驱动, 严格遵循全局锁序 transfer -> browse_sftp -> idle_sftp -> channel_quota):
// 1) 清理超时/已断/已退役的空闲 SFTP 会话并即时归还通道配额;
// 2) 对索引 > 0 且无活跃占用 (含存活 browse_sftp 占用, R8)、闲置超 TRANSFER_POOL_IDLE_RETIRE (120s) 的辅助专连执行礼貌退役 (O4).
fn retire_idle_aux_transfers(c_session: &Arc<LiveSession>, c_now: Instant) {
    let mut z_dropped = Vec::new();
    let z_retired = {
        let mut l_pool = c_session.transfer.lock().unwrap_or_else(PoisonError::into_inner);
        let l_browse_key = c_session
            .browse_sftp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|c| c.1 != 0 && c.2.load(Ordering::Acquire))
            .map(|c| c.1);
        let mut l_idle = c_session.idle_sftp.lock().unwrap_or_else(PoisonError::into_inner);
        l_idle.retain(|c| {
            let l_valid = !c.0.handle.is_closed()
                && c.2.load(Ordering::Acquire)
                && c.1.elapsed() < TRANSFER_IDLE
                && l_pool.is_healthy(c.0.key(), |e| e.link.handle.is_closed());
            if !l_valid {
                z_dropped.push(c.3.clone());
            }
            l_valid
        });
        let mut l_dead = l_pool.drain_closed(|e| e.link.handle.is_closed());
        let l_aux = l_pool.drain_idle_aux(
            c_now,
            |l_key| l_idle.iter().filter(|c| c.0.key() == l_key).count(),
            |e| {
                e.link
                    .state
                    .channel_quota
                    .active()
                    .saturating_add(usize::from(l_browse_key == Some(e.link.key())))
            },
        );
        l_dead.extend(l_aux);
        l_dead
    };
    for l_abort in z_dropped {
        l_abort.abort();
    }
    for l_slot in z_retired {
        retire_transfer(c_session, l_slot);
    }
}

async fn resolve_remote_path(c_raw: &russh_sftp::client::RawSftpSession, c_path: String) -> Result<String> {
    let z_resolved = tokio::time::timeout(Duration::from_secs(20), c_raw.realpath(c_path))
        .await
        .context("解析远端目录超时")??;
    let z_path = z_resolved
        .files
        .into_iter()
        .next()
        .context("远端目录没有返回实际路径")?
        .filename;
    ensure!(!z_path.is_empty() && z_path.len() <= 4096, "远端目录路径无效");
    Ok(z_path)
}

async fn remote_entry_exists(c_raw: &RawSftpSession, c_path: String) -> Result<bool> {
    use russh_sftp::{client::error::Error, protocol::StatusCode};
    match tokio::time::timeout(Duration::from_secs(15), c_raw.lstat(c_path)).await.context("检查远端名称超时")? {
        Ok(_) => Ok(true),
        Err(Error::Status(l_status)) if l_status.status_code == StatusCode::NoSuchFile => Ok(false),
        Err(err) => Err(err.into()),
    }
}

async fn open_remote_directory(c_raw: &russh_sftp::client::RawSftpSession, c_session: &LiveSession, c_path: String) -> Result<String> {
    let z_opened = tokio::time::timeout(Duration::from_secs(20), c_raw.opendir(c_path))
        .await
        .context("打开远端目录超时")
        .and_then(|c| Ok(c?.handle));
    // 外层计时或 SFTP 库自身超时: 迟到的句柄无从关闭, 丢弃复用会话, 句柄随会话关闭释放.
    if z_opened.as_ref().is_err_and(sftp_retryable) {
        let l_link_key = drop_browse_sftp(c_session, c_raw);
        if l_link_key != 0 {
            mark_suspect_by_key(c_session, l_link_key);
        }
    }
    z_opened
}

// 只丢弃出错的那个复用会话并返回其所在独立连接地址 (主连接为 0): 期间其他请求已重建的新会话不受影响.
fn drop_browse_sftp(c_session: &LiveSession, c_raw: &russh_sftp::client::RawSftpSession) -> usize {
    let mut z_slot = c_session.browse_sftp.lock().unwrap_or_else(PoisonError::into_inner);
    if z_slot.as_ref().is_some_and(|c| std::ptr::eq(c.0.as_ref(), c_raw)) {
        return z_slot.take().map_or(0, |c| c.1);
    }
    0
}

// 同一目录连续发 4 个 READDIR, 按请求顺序消费回包. EOF 或达到上限时, 库会丢弃剩余请求的回包.
async fn read_directory_pages(
    c_raw: &RawSftpSession,
    c_handle: &str,
    c_timeout: Duration,
    mut c_page: impl FnMut(Vec<russh_sftp::protocol::File>) -> Result<bool>,
) -> Result<bool> {
    let z_pages = futures_util::stream::repeat_with(|| tokio::time::timeout(c_timeout, c_raw.readdir(c_handle))).buffered(4);
    tokio::pin!(z_pages);
    while let Some(l_page) = z_pages.next().await {
        match l_page.context("读取远端目录超时")? {
            Ok(l_page) => {
                if c_page(l_page.files)? { return Ok(true); }
            }
            Err(russh_sftp::client::error::Error::Status(l_status))
                if l_status.status_code == russh_sftp::protocol::StatusCode::Eof => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

async fn read_remote_entries(c_raw: &RawSftpSession, c_handle: &str, c_dirs_only: bool) -> Result<(Vec<Value>, bool, Vec<(Option<u32>, Option<u32>)>)> {
    let mut entries = Vec::with_capacity(128);
    let mut name_bytes = 0usize;
    let mut owner_ids = if c_dirs_only { Vec::new() } else { Vec::with_capacity(128) };
    let z_truncated = read_directory_pages(c_raw, c_handle, Duration::from_secs(20), |c_files| {
        for file in c_files {
            if file.filename == "." || file.filename == ".." {
                continue;
            }
            // 目录树的上限只统计目录, 不能让前面的普通文件挤掉后面的子目录.
            let l_kind = file.attrs.file_type();
            let l_is_dir = l_kind.is_dir();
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
            } else if l_kind.is_symlink() {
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
            let z_mode = file.attrs.permissions.map(|mode| mode & 0o777);
            entries.push(json!({"name":file.filename,"is_dir":l_is_dir,"kind":z_kind,"size":file.attrs.size.unwrap_or(0),"modified_time":z_modified_time,"permissions":z_permissions,"mode":z_mode,"owner":z_owner}));
        }
        Ok(false)
    }).await?;
    Ok((entries, z_truncated, owner_ids))
}

// 无论读取成功、出错还是超时都关闭目录句柄; 关闭失败时丢弃复用会话, 不留下未关闭的句柄.
async fn close_remote_directory(c_raw: Arc<russh_sftp::client::RawSftpSession>, c_session: Arc<LiveSession>, c_handle: String) {
    let z_closed = tokio::time::timeout(Duration::from_secs(8), c_raw.close(c_handle)).await;
    if !matches!(z_closed, Ok(Ok(_))) {
        let l_link_key = drop_browse_sftp(&c_session, &c_raw);
        if l_link_key != 0 {
            mark_suspect_by_key(&c_session, l_link_key);
        }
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
async fn read_tree_directory(c_raw: Arc<russh_sftp::client::RawSftpSession>, c_session: Arc<LiveSession>, c_path: String) -> (Option<Value>, Option<String>) {
    let Ok(z_handle) = open_remote_directory(&c_raw, &c_session, c_path.clone()).await else { return (None, None); };
    let z_listed = read_remote_entries(&c_raw, &z_handle, true).await.ok().map(|(mut l_dirs, l_truncated, _)| {
        sort_remote_entries(&mut l_dirs);
        json!({"path":c_path,"entries":l_dirs,"truncated":l_truncated})
    });
    (z_listed, Some(z_handle))
}

// RFC 8305 轻量 Happy Eyeballs 地址交错排序: 去重并按首地址所属地址族优先, IPv6 与 IPv4 严格交替排列.
fn interleave_happy_eyeballs_addrs(c_addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    let mut z_seen = HashSet::with_capacity(c_addrs.len());
    let mut z_v6 = Vec::new();
    let mut z_v4 = Vec::new();
    let mut z_first_v6: Option<bool> = None;
    for l_addr in c_addrs {
        if !z_seen.insert(l_addr) {
            continue;
        }
        let l_is_v6 = l_addr.is_ipv6();
        z_first_v6.get_or_insert(l_is_v6);
        if l_is_v6 {
            z_v6.push(l_addr);
        } else {
            z_v4.push(l_addr);
        }
    }
    let (mut z_primary, mut z_secondary) = if z_first_v6.unwrap_or(true) {
        (z_v6.into_iter(), z_v4.into_iter())
    } else {
        (z_v4.into_iter(), z_v6.into_iter())
    };
    let mut z_out = Vec::with_capacity(z_seen.len());
    loop {
        let l_a = z_primary.next();
        let l_b = z_secondary.next();
        if l_a.is_none() && l_b.is_none() {
            break;
        }
        if let Some(l_addr) = l_a {
            z_out.push(l_addr);
        }
        if let Some(l_addr) = l_b {
            z_out.push(l_addr);
        }
    }
    z_out
}

// 轻量 RFC 8305 Happy Eyeballs 直连 TCP 建连: 交替 IPv6/IPv4 并在 250ms 后并发竞速,
// 先连上者胜出并丢弃其余未完成尝试; 遇即时错误立即补发下一候选, 全部失败返回最后一个有效错误.
async fn connect_tcp_happy_eyeballs(
    c_host: &str,
    c_port: u16,
    c_timeout: Duration,
    c_timeout_label: &str,
) -> Result<tokio::net::TcpStream> {
    let z_deadline = tokio::time::Instant::now() + c_timeout;
    let z_addrs = if let Ok(l_ip) = c_host.parse::<std::net::IpAddr>() {
        vec![std::net::SocketAddr::new(l_ip, c_port)]
    } else {
        let l_resolved = tokio::time::timeout_at(z_deadline, tokio::net::lookup_host((c_host, c_port)))
            .await
            .map_err(|_| anyhow::anyhow!("{c_timeout_label}"))??;
        let mut l_list = interleave_happy_eyeballs_addrs(l_resolved.collect());
        l_list.truncate(16);
        l_list
    };
    ensure!(!z_addrs.is_empty(), "未解析到可用服务器地址");
    if z_addrs.len() == 1 {
        return tokio::time::timeout_at(z_deadline, tokio::net::TcpStream::connect(z_addrs[0]))
            .await
            .map_err(|_| anyhow::anyhow!("{c_timeout_label}"))?
            .map_err(Into::into);
    }

    let mut z_pending = FuturesUnordered::new();
    let mut z_next = 0usize;
    let mut z_last_err: Option<std::io::Error> = None;
    let z_push = |c_pending: &mut FuturesUnordered<_>, c_addr: std::net::SocketAddr| {
        c_pending.push(tokio::net::TcpStream::connect(c_addr));
    };
    z_push(&mut z_pending, z_addrs[z_next]);
    z_next += 1;

    let z_stagger = tokio::time::sleep(HAPPY_EYEBALLS_DELAY);
    tokio::pin!(z_stagger);
    let z_timeout_sleep = tokio::time::sleep_until(z_deadline);
    tokio::pin!(z_timeout_sleep);

    while z_next < z_addrs.len() || !z_pending.is_empty() {
        tokio::select! {
            biased;
            _ = &mut z_timeout_sleep => bail!("{c_timeout_label}"),
            Some(l_res) = z_pending.next(), if !z_pending.is_empty() => match l_res {
                Ok(l_stream) => return Ok(l_stream),
                Err(l_err) => {
                    z_last_err = Some(l_err);
                    // 当前全部在途尝试已快速失败: 立即补发下一候选, 不白等 250ms 节拍.
                    if z_pending.is_empty() && z_next < z_addrs.len() {
                        z_push(&mut z_pending, z_addrs[z_next]);
                        z_next += 1;
                        z_stagger.as_mut().reset(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY);
                    }
                }
            },
            _ = &mut z_stagger, if z_next < z_addrs.len() => {
                z_push(&mut z_pending, z_addrs[z_next]);
                z_next += 1;
                z_stagger.as_mut().reset(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY);
            }
        }
    }
    Err(z_last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("无法建立 TCP 连接")))
}

// 建立到服务器的 TCP 连接 (连接选了代理时经代理), 再完成 SSH 握手; 主连接与传输连接共用.
// TCP 建连、代理握手与纯 SSH 握手各自独立限时, 卡住时报出具体阶段; 仅在弹出主机指纹确认时暂停纯网络握手计时.
// c_socket: 握手开始前存入底层套接字的副本. russh 有通道积压时暂停处理出站队列, 断开消息可能一直发不出去;
// 握手卡住 (如停在密钥交换) 时外层放弃等待, russh 的后台任务仍在. 关闭副本 (shutdown) 可直接终止这些连接.
async fn ssh_connect(
    c_conn: &Connection,
    c_proxy: Option<&ProxyRoute>,
    c_handler: SshHandler,
    c_socket: &Mutex<Option<SshSocket>>,
    c_trust_waiting: Option<&AtomicBool>,
) -> Result<client::Handle<SshHandler>> {
    let z_stream = match c_proxy {
        None => {
            let l_timeout_msg = format!("连接服务器 {}:{} 超时", c_conn.host, c_conn.port);
            connect_tcp_happy_eyeballs(bare_host(&c_conn.host), c_conn.port, Duration::from_secs(30), &l_timeout_msg)
                .await
                .with_context(|| format!("无法连接服务器 {}:{}", c_conn.host, c_conn.port))?
        }
        Some((l_proxy, l_password)) => {
            proxy_stream(l_proxy, l_password.as_deref().map(String::as_str), &c_conn.host, c_conn.port)
                .await
                .with_context(|| format!("经代理「{}」连接失败", l_proxy.name))?
        }
    };
    let _ = z_stream.set_nodelay(true);
    let z_std = z_stream.into_std().context("读取连接套接字失败")?;
    configure_tcp_keepalive(&z_std);
    let z_writes = Arc::new(Mutex::new(TcpWriteStats::default()));
    let z_link = c_handler.link.clone();
    *c_socket.lock().unwrap_or_else(PoisonError::into_inner) = Some(SshSocket {
        stream: z_std.try_clone().context("复制连接套接字失败")?,
        writes: z_writes.clone(),
        link: z_link.clone(),
    });
    let z_local = z_std.local_addr().ok();
    let z_peer = z_std.peer_addr().ok();
    let z_stream = tokio::net::TcpStream::from_std(z_std).context("读取连接套接字失败")?;
    z_link.mark_route(c_proxy.is_some(), z_local, z_peer);
    let z_config = ssh_config(c_handler.transfer);
    // 独立传输连接写缓冲收束至 512 KiB (主连接保持 256 KiB): 兼顾加密/TCP 解耦与慢上行队头延迟, 防止阻塞探活.
    let z_write_buffer = if c_handler.transfer { 512 * 1024 } else { 256 * 1024 };
    let (z_read, z_write) = z_stream.into_split();
    let z_stream = buffer_ssh_writes(z_read, z_write, z_write_buffer, z_writes, z_link);
    wait_ssh_handshake(
        client::connect_stream(z_config, z_stream, c_handler),
        c_trust_waiting,
        SSH_HANDSHAKE_NETWORK_TIMEOUT,
        SSH_HANDSHAKE_TOTAL_CAP,
    )
    .await
}

// 拆分纯网络 SSH 握手超时与人工指纹确认等待:
// 仅在非弹窗确认期间累加网络耗时, 代理黑洞下 30 秒即可果断超时, 同时不影响用户 120 秒核对主机指纹.
async fn wait_ssh_handshake<F, T, E>(
    c_fut: F,
    c_trust_waiting: Option<&AtomicBool>,
    c_network_timeout: Duration,
    c_total_cap: Duration,
) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: Into<anyhow::Error>,
{
    tokio::pin!(c_fut);
    let mut z_tick = tokio::time::interval(Duration::from_millis(500));
    z_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut z_last = Instant::now();
    let z_started = z_last;
    let mut z_network_elapsed = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            l_res = &mut c_fut => return l_res.map_err(Into::into),
            _ = z_tick.tick() => {
                let l_now = Instant::now();
                let l_dt = l_now.saturating_duration_since(z_last);
                z_last = l_now;
                let l_waiting_user = c_trust_waiting.is_some_and(|c| c.load(Ordering::Acquire));
                if !l_waiting_user {
                    z_network_elapsed += l_dt;
                }
                if z_network_elapsed >= c_network_timeout || z_started.elapsed() >= c_total_cap {
                    bail!("SSH 握手超时");
                }
            }
        }
    }
}

// 同一连接所有出站字节, 含 SSH 协议开销和其他通道. write 成功只表示 TCP 接收了数据.
#[derive(Default)]
struct TcpWriteStats {
    bytes: u64,
    elapsed: Duration,
    pending_since: Option<Instant>,
}
impl TcpWriteStats {
    fn totals(&self) -> (u64, Duration) {
        (self.bytes, self.elapsed + self.pending_since.map_or(Duration::ZERO, |c| c.elapsed()))
    }
}

// russh 要等加密后的整批数据写入套接字, 才继续读服务器的确认和窗口更新.
// 用有界缓冲把 TCP 写入交给单独任务, 慢上行时收到的确认也能及时处理.
fn buffer_ssh_writes(
    c_read: tokio::net::tcp::OwnedReadHalf,
    mut c_write: tokio::net::tcp::OwnedWriteHalf,
    c_buffer_bytes: usize,
    c_stats: Arc<Mutex<TcpWriteStats>>,
    c_link: Arc<SshLinkState>,
) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static {
    use std::io;
    use tokio::io::AsyncBufReadExt;

    let (z_writer, z_reader) = tokio::io::duplex(c_buffer_bytes);
    let (z_wake_tx, z_wake_rx) = oneshot::channel();
    // 读写两端共享真实写错误 (保留错误副本而非消费销毁): 避免读写竞态把真实网络错误吞成 UnexpectedEof 或 BrokenPipe.
    let z_write_error: Arc<Mutex<Option<(io::ErrorKind, String)>>> = Arc::new(Mutex::new(None));
    let z_task_error = z_write_error.clone();
    let z_write_link = c_link.clone();
    tokio::spawn(async move {
        let mut z_reader = tokio::io::BufReader::with_capacity(64 * 1024, z_reader);
        let z_result = async {
            loop {
                let l_data = z_reader.fill_buf().await?;
                if l_data.is_empty() {
                    return c_write.shutdown().await;
                }
                // 按实际写入进展计时, 与独立连接的无活动超时一致. 写入中断时唤醒 SSH 读写端.
                let l_started = Instant::now();
                c_stats.lock().unwrap_or_else(PoisonError::into_inner).pending_since = Some(l_started);
                z_write_link.mark_tx_pending(true);
                let l_written = tokio::time::timeout(SSH_IO_TIMEOUT, c_write.write(l_data)).await;
                z_write_link.mark_tx_pending(false);
                {
                    let mut l_stats = c_stats.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Ok(Ok(l_count)) = l_written {
                        l_stats.bytes += l_count as u64;
                        if l_count > 0 {
                            z_write_link.mark_tcp_tx(l_count);
                        }
                    }
                    l_stats.elapsed += l_started.elapsed();
                    l_stats.pending_since = None;
                }
                let l_count = l_written
                    .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "SSH TCP 写入长时间无进展"))??;
                if l_count == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                z_reader.consume(l_count);
            }
        }.await;
        if let Err(err) = z_result {
            *z_task_error.lock().unwrap_or_else(PoisonError::into_inner) = Some((err.kind(), err.to_string()));
            let _ = z_wake_tx.send(());
            let _ = c_write.shutdown().await;
        }
    });
    tokio::io::join(
        SshSocketReader {
            // 前置 64 KiB 读缓冲, 降低直连高速流下的高频系统调用开销 (不阻塞小包交互回显).
            inner: tokio::io::BufReader::with_capacity(64 * 1024, c_read),
            write_wake: z_wake_rx,
            write_error: z_write_error.clone(),
            link: c_link,
            last_was_pending: true,
            rx_bytes_since_clock: 0,
            rx_reads_since_clock: 0,
        },
        SshSocketWriter { inner: z_writer, write_error: z_write_error },
    )
}

fn clone_write_error(c_slot: &Mutex<Option<(std::io::ErrorKind, String)>>) -> Option<std::io::Error> {
    c_slot
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|(l_kind, l_msg)| std::io::Error::new(*l_kind, l_msg.clone()))
}

struct SshSocketReader {
    inner: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    write_wake: oneshot::Receiver<()>,
    write_error: Arc<Mutex<Option<(std::io::ErrorKind, String)>>>,
    link: Arc<SshLinkState>,
    // 节流高频连续 Ready 读下的单调时钟采样, 同时保证每次等待网络后的首包即时刷新时间戳.
    last_was_pending: bool,
    rx_bytes_since_clock: usize,
    rx_reads_since_clock: u16,
}

impl tokio::io::AsyncRead for SshSocketReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        c_cx: &mut std::task::Context<'_>,
        c_buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.write_wake.is_terminated()
            && let std::task::Poll::Ready(Ok(())) = std::pin::Pin::new(&mut self.write_wake).poll(c_cx)
            && let Some(err) = clone_write_error(&self.write_error)
        {
            return std::task::Poll::Ready(Err(err));
        }
        let z_want = c_buf.remaining();
        let z_before = c_buf.filled().len();
        let z_read = std::pin::Pin::new(&mut self.inner).poll_read(c_cx, c_buf);
        match &z_read {
            std::task::Poll::Pending => {
                self.last_was_pending = true;
            }
            std::task::Poll::Ready(Ok(())) => {
                let l_got = c_buf.filled().len().saturating_sub(z_before);
                if l_got > 0 {
                    self.rx_bytes_since_clock = self.rx_bytes_since_clock.saturating_add(l_got);
                    self.rx_reads_since_clock = self.rx_reads_since_clock.saturating_add(1);
                    let l_refresh = self.last_was_pending
                        || self.rx_bytes_since_clock >= 64 * 1024
                        || self.rx_reads_since_clock >= 32;
                    self.last_was_pending = false;
                    if l_refresh {
                        self.rx_bytes_since_clock = 0;
                        self.rx_reads_since_clock = 0;
                    }
                    self.link.mark_tcp_rx(l_got, l_refresh);
                } else if z_want > 0 {
                    // 0 字节 EOF: 先核对写任务错误和内核 SO_ERROR, 避免真实网络错误被掩盖为 UnexpectedEof.
                    if let Some(err) = clone_write_error(&self.write_error) {
                        return std::task::Poll::Ready(Err(err));
                    }
                    if let Ok(Some(err)) = self.inner.get_ref().as_ref().take_error() {
                        return std::task::Poll::Ready(Err(err));
                    }
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        z_read
    }
}

struct SshSocketWriter {
    inner: tokio::io::DuplexStream,
    write_error: Arc<Mutex<Option<(std::io::ErrorKind, String)>>>,
}

impl SshSocketWriter {
    fn map_err(&self, c_err: std::io::Error) -> std::io::Error {
        if c_err.kind() == std::io::ErrorKind::BrokenPipe
            && let Some(l_err) = clone_write_error(&self.write_error)
        {
            return l_err;
        }
        c_err
    }
}

impl tokio::io::AsyncWrite for SshSocketWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        c_cx: &mut std::task::Context<'_>,
        c_buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner)
            .poll_write(c_cx, c_buf)
            .map_err(|err| self.map_err(err))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        c_cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner)
            .poll_flush(c_cx)
            .map_err(|err| self.map_err(err))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        c_cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner)
            .poll_shutdown(c_cx)
            .map_err(|err| self.map_err(err))
    }
}

// 开启系统级 TCP 保活: 空闲期间由内核定时发 TCP Keep-Alive 探测包, 防止 NAT 路由器或代理提前关闭长连接.
#[cfg(target_os = "macos")]
fn configure_tcp_keepalive(c_stream: &std::net::TcpStream) {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn setsockopt(c_fd: i32, c_level: i32, c_name: i32, c_val: *const c_void, c_len: u32) -> i32;
    }
    const SOL_SOCKET: i32 = 0xffff;
    const SO_KEEPALIVE: i32 = 0x0008;
    const IPPROTO_TCP: i32 = 6;
    const TCP_KEEPALIVE: i32 = 0x10;
    const TCP_KEEPINTVL: i32 = 0x101;
    const TCP_KEEPCNT: i32 = 0x102;

    let z_fd = c_stream.as_raw_fd();
    let z_on: i32 = 1;
    // 与 watch_connection 约 2-3 分钟的容忍窗口对齐, 避免短暂网络抖动被内核 TCP 保活在 45 秒误杀.
    let z_idle: i32 = 45;
    let z_interval: i32 = 15;
    let z_count: i32 = 6;
    let z_size = std::mem::size_of::<i32>() as u32;
    unsafe {
        setsockopt(z_fd, SOL_SOCKET, SO_KEEPALIVE, (&raw const z_on).cast(), z_size);
        setsockopt(z_fd, IPPROTO_TCP, TCP_KEEPALIVE, (&raw const z_idle).cast(), z_size);
        setsockopt(z_fd, IPPROTO_TCP, TCP_KEEPINTVL, (&raw const z_interval).cast(), z_size);
        setsockopt(z_fd, IPPROTO_TCP, TCP_KEEPCNT, (&raw const z_count).cast(), z_size);
    }
}

#[cfg(windows)]
fn configure_tcp_keepalive(c_stream: &std::net::TcpStream) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;

    #[repr(C)]
    struct TcpKeepalive {
        onoff: u32,
        keepalivetime: u32,
        keepaliveinterval: u32,
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            c_socket: usize,
            c_code: u32,
            c_in: *const c_void,
            c_in_len: u32,
            c_out: *mut c_void,
            c_out_len: u32,
            c_returned: *mut u32,
            c_overlapped: *mut c_void,
            c_completion: *mut c_void,
        ) -> i32;
    }
    const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;

    let z_socket = c_stream.as_raw_socket() as usize;
    let z_vals = TcpKeepalive { onoff: 1, keepalivetime: 45_000, keepaliveinterval: 15_000 };
    let mut z_bytes = 0u32;
    unsafe {
        WSAIoctl(
            z_socket,
            SIO_KEEPALIVE_VALS,
            (&raw const z_vals).cast(),
            std::mem::size_of::<TcpKeepalive>() as u32,
            std::ptr::null_mut(),
            0,
            &raw mut z_bytes,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

#[cfg(target_os = "linux")]
fn configure_tcp_keepalive(c_stream: &std::net::TcpStream) {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn setsockopt(c_fd: i32, c_level: i32, c_name: i32, c_val: *const c_void, c_len: u32) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_KEEPALIVE: i32 = 9;
    const IPPROTO_TCP: i32 = 6;
    const TCP_KEEPIDLE: i32 = 4;
    const TCP_KEEPINTVL: i32 = 5;
    const TCP_KEEPCNT: i32 = 6;

    let z_fd = c_stream.as_raw_fd();
    let z_on: i32 = 1;
    let z_idle: i32 = 45;
    let z_interval: i32 = 15;
    let z_count: i32 = 6;
    let z_size = std::mem::size_of::<i32>() as u32;
    unsafe {
        setsockopt(z_fd, SOL_SOCKET, SO_KEEPALIVE, (&raw const z_on).cast(), z_size);
        setsockopt(z_fd, IPPROTO_TCP, TCP_KEEPIDLE, (&raw const z_idle).cast(), z_size);
        setsockopt(z_fd, IPPROTO_TCP, TCP_KEEPINTVL, (&raw const z_interval).cast(), z_size);
        setsockopt(z_fd, IPPROTO_TCP, TCP_KEEPCNT, (&raw const z_count).cast(), z_size);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn configure_tcp_keepalive(_: &std::net::TcpStream) {}

// 地址可能写成带方括号的 IPv6 (如 [::1]): 去掉括号, 直连解析和代理握手都按裸地址处理.
fn bare_host(c_host: &str) -> &str {
    c_host.strip_prefix('[').and_then(|c| c.strip_suffix(']')).unwrap_or(c_host)
}

// 经代理打开到目标的隧道: SOCKS5 (可带用户名密码) 或 HTTP CONNECT. 握手完成后返回的连接直接承载 SSH.
// 本地代理切换节点或重载端口时可能瞬时拒绝或断流, 对瞬时网络错误做 1 次 400ms 短重试.
async fn proxy_stream(c_proxy: &crate::config::Proxy, c_password: Option<&str>, c_host: &str, c_port: u16) -> Result<tokio::net::TcpStream> {
    let mut z_last_err = None;
    for l_try in 0..2 {
        let l_attempt = async {
            let l_timeout_msg = format!("连接代理 {}:{} 超时", c_proxy.host, c_proxy.port);
            let mut l_stream = connect_tcp_happy_eyeballs(
                bare_host(&c_proxy.host),
                c_proxy.port,
                Duration::from_secs(15),
                &l_timeout_msg,
            )
            .await
            .with_context(|| format!("无法连接代理 {}:{}", c_proxy.host, c_proxy.port))?;
            // 握手前即禁用 Nagle 算法, 消除 SOCKS5/HTTP CONNECT 多轮小包往返的延迟 ACK 卡顿.
            let _ = l_stream.set_nodelay(true);
            tokio::time::timeout(Duration::from_secs(20), proxy_handshake(&mut l_stream, c_proxy, c_password, c_host, c_port))
                .await
                .map_err(|_| anyhow::anyhow!("代理无响应 (握手超过 20 秒)"))??;
            anyhow::Ok(l_stream)
        }
        .await;
        match l_attempt {
            Ok(l_stream) => return Ok(l_stream),
            Err(err) => {
                let l_transient = err.chain().any(|c| {
                    c.downcast_ref::<std::io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::UnexpectedEof
                        )
                    })
                });
                if l_try == 0 && l_transient {
                    z_last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(z_last_err.unwrap_or_else(|| anyhow::anyhow!("代理连接失败")))
}

async fn proxy_handshake(c_stream: &mut tokio::net::TcpStream, c_proxy: &crate::config::Proxy, c_password: Option<&str>, c_host: &str, c_port: u16) -> Result<()> {
    let c_host = bare_host(c_host);
    let z_user = c_proxy.username.as_str();
    let z_password = c_password.unwrap_or_default();
    if c_proxy.kind == "http" {
        // IPv6 地址在 CONNECT 目标中需加方括号.
        let z_target = if c_host.contains(':') { format!("[{c_host}]:{c_port}") } else { format!("{c_host}:{c_port}") };
        let mut z_request = Zeroizing::new(format!("CONNECT {z_target} HTTP/1.1\r\nHost: {z_target}\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n"));
        if !z_user.is_empty() {
            let l_token = Zeroizing::new(STANDARD.encode(format!("{z_user}:{z_password}")));
            z_request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", l_token.as_str()));
        }
        z_request.push_str("\r\n");
        c_stream.write_all(z_request.as_bytes()).await.context("发送代理请求失败")?;
        // 逐字节读到响应头结束 (兼容 CRLF 与 LF 结尾), 不多读隧道中随后到达的 SSH 数据.
        let mut z_head = Vec::with_capacity(256);
        while !z_head.ends_with(b"\r\n\r\n") && !z_head.ends_with(b"\n\n") {
            ensure!(z_head.len() < 8192, "代理响应头过长");
            z_head.push(c_stream.read_u8().await.context("代理关闭了连接")?);
        }
        let z_status = String::from_utf8_lossy(&z_head).lines().next().unwrap_or_default().to_owned();
        let z_code = z_status.split_whitespace().nth(1).unwrap_or_default();
        ensure!(z_code != "407", "代理需要认证, 或用户名密码错误");
        ensure!(z_code == "200", "代理拒绝连接: {}", safe_error(&z_status));
        return Ok(());
    }
    // SOCKS5: 协商认证方式 (无认证 / 用户名密码).
    let z_auth = !z_user.is_empty();
    c_stream.write_all(if z_auth { &[5, 2, 0, 2][..] } else { &[5, 1, 0][..] }).await.context("发送代理请求失败")?;
    let mut z_reply = [0u8; 2];
    c_stream.read_exact(&mut z_reply).await.context("代理关闭了连接")?;
    ensure!(z_reply[0] == 5, "代理不是 SOCKS5 代理");
    match z_reply[1] {
        0 => {}
        2 if z_auth => {
            ensure!(z_user.len() <= 255 && z_password.len() <= 255, "代理用户名或密码过长");
            let mut l_message = Zeroizing::new(vec![1u8, z_user.len() as u8]);
            l_message.extend_from_slice(z_user.as_bytes());
            l_message.push(z_password.len() as u8);
            l_message.extend_from_slice(z_password.as_bytes());
            c_stream.write_all(&l_message).await.context("发送代理认证失败")?;
            c_stream.read_exact(&mut z_reply).await.context("代理关闭了连接")?;
            // 用户名密码子协商的版本号为 1.
            ensure!(z_reply[0] == 1, "代理认证响应格式无效");
            ensure!(z_reply[1] == 0, "代理用户名或密码错误");
        }
        _ => bail!("代理不接受当前认证方式{}", if z_auth { "" } else { ", 可能需要用户名和密码" }),
    }
    // 连接请求: 地址为 IP 时按 IP 发送, 否则交给代理解析域名.
    let mut z_request = vec![5u8, 1, 0];
    match c_host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(l_ip)) => { z_request.push(1); z_request.extend_from_slice(&l_ip.octets()); }
        Ok(std::net::IpAddr::V6(l_ip)) => { z_request.push(4); z_request.extend_from_slice(&l_ip.octets()); }
        Err(_) => {
            ensure!(c_host.len() <= 255, "服务器地址过长");
            z_request.push(3);
            z_request.push(c_host.len() as u8);
            z_request.extend_from_slice(c_host.as_bytes());
        }
    }
    z_request.extend_from_slice(&c_port.to_be_bytes());
    c_stream.write_all(&z_request).await.context("发送代理请求失败")?;
    let mut z_head = [0u8; 4];
    c_stream.read_exact(&mut z_head).await.context("代理关闭了连接")?;
    ensure!(z_head[0] == 5 && z_head[2] == 0, "代理响应格式无效");
    let z_reason = match z_head[1] {
        0 => None,
        2 => Some("代理规则不允许"),
        3 => Some("代理所在网络不可达"),
        4 => Some("代理无法到达服务器"),
        5 => Some("服务器拒绝连接"),
        6 => Some("代理连接服务器超时"),
        _ => Some("代理连接失败"),
    };
    if let Some(l_reason) = z_reason {
        bail!("{l_reason} (SOCKS5 错误码 {})", z_head[1]);
    }
    // 跳过代理返回的绑定地址与端口.
    let z_skip = match z_head[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(c_stream.read_u8().await.context("代理关闭了连接")?),
        _ => bail!("代理响应格式无效"),
    } + 2;
    let mut z_rest = vec![0u8; z_skip];
    c_stream.read_exact(&mut z_rest).await.context("代理关闭了连接")?;
    Ok(())
}

// 主连接与传输连接共用的 SSH 参数.
fn ssh_config(c_transfer: bool) -> Arc<client::Config> {
    let mut z_config = client::Config::default();
    // 接收窗口决定下载在途数据上限, 剩一半时才补充. 主连接取 OpenSSH 默认的 2 MiB, 下载数据不会大量排在终端输出前面;
    // 传输专用连接上没有交互流量, 取 16 MiB, 高延迟线路上下载也能跑满带宽 (每个下载最多占用这么多缓冲).
    z_config.window_size = if c_transfer { 16 * 1024 * 1024 } else { 2 * 1024 * 1024 };
    z_config.maximum_packet_size = 32 * 1024;
    z_config.channel_buffer_size = if c_transfer { 512 } else { 64 };
    z_config.nodelay = true;
    // 默认 1 小时定时重协商在高延迟代理或频繁收发下容易与服务器严格密钥交换冲突并触发断流, 拉长到 24 小时 (仍保留 1 GiB 流量上限防 nonce 耗尽).
    z_config.limits.rekey_time_limit = Duration::from_secs(86_400);
    // 传输连接: 20 秒未收到任何数据发一次保活, 连续 6 次仍无数据 (约 120 秒) 判定失联;
    // 取消内置 inactivity_timeout: 系统休眠唤醒后 Windows QPC 不断表会误杀健康传输连接, 写卡死已有 180 秒写超时与 60 秒 SFTP 停滞兜底.
    // 主连接改由 watch_connection 探活, 同样不设内置保活与无活动超时.
    if c_transfer {
        z_config.keepalive_interval = Some(Duration::from_secs(20));
        z_config.keepalive_max = 6;
        z_config.inactivity_timeout = None;
    } else {
        z_config.keepalive_interval = None;
        z_config.inactivity_timeout = None;
    }
    // 旧服务器与网络设备 (CentOS 6、交换机、老 NAS) 只支持旧算法: 追加在默认列表之后, 作为兜底.
    // 协商取本端列表中第一个双方都支持的算法, 新服务器仍用安全算法; 算法列表受密钥交换签名保护, 中间人无法强迫降级.
    let mut z_kex = z_config.preferred.kex.to_vec();
    // 扩展标记 (ext-info-c 等) 不是真正的算法, 兜底算法插在它们之前.
    let z_at = z_kex.iter().position(|c| *c == russh::kex::EXTENSION_SUPPORT_AS_CLIENT).unwrap_or(z_kex.len());
    z_kex.splice(z_at..z_at, [
        russh::kex::ECDH_SHA2_NISTP256,
        russh::kex::ECDH_SHA2_NISTP384,
        russh::kex::ECDH_SHA2_NISTP521,
        russh::kex::DH_G14_SHA1,
        russh::kex::DH_GEX_SHA1,
        russh::kex::DH_G1_SHA1,
    ]);
    z_config.preferred.kex = z_kex.into();
    // 优先硬件加速的 AES-GCM, 降低大文件高速传输时的加解密 CPU 占用; 保留原有默认算法与老设备兜底.
    let mut z_cipher = vec![russh::cipher::AES_256_GCM, russh::cipher::AES_128_GCM];
    for l_cipher in z_config.preferred.cipher.iter().copied().chain([
        russh::cipher::AES_256_CBC,
        russh::cipher::AES_192_CBC,
        russh::cipher::AES_128_CBC,
    ]) {
        if !z_cipher.contains(&l_cipher) {
            z_cipher.push(l_cipher);
        }
    }
    z_config.preferred.cipher = z_cipher.into();
    let mut z_mac = z_config.preferred.mac.to_vec();
    z_mac.extend([russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1]);
    z_config.preferred.mac = z_mac.into();
    Arc::new(z_config)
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
// 向并发池内所有尚未结束的子任务广播取消信号.
fn cancel_all(c_cancels: &mut HashMap<usize, oneshot::Sender<()>>) {
    for (_, l_tx) in c_cancels.drain() {
        let _ = l_tx.send(());
    }
}

// 3 路并发小文件子任务进入数据传输或完成推进进度时, 将暂停在 preparing/retrying 的共享任务恢复为 running,
// 并重置测速采样起点, 避免把断线重连空窗期计入恢复后的测速分母 (F12).
fn ensure_task_running_locked(c_task: &mut Task) {
    if matches!(c_task.status.as_str(), "preparing" | "retrying") {
        c_task.status = "running".into();
        c_task.error = None;
        c_task.started_at_ms.get_or_insert_with(epoch_ms);
        c_task.speed_bytes_per_sec = 0;
        c_task.speed_samples.clear();
        c_task.last_progress_at = Instant::now();
    }
}

fn ensure_task_running(c_task: &Arc<Mutex<Task>>) {
    if let Ok(mut t) = c_task.lock() {
        ensure_task_running_locked(&mut t);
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
            // 重连后重新测速. 文件夹任务已在进行中时沿用采样, 否则连续的小文件测不出速度.
            if !z_was_running {
                t.last_progress_at = Instant::now();
                t.speed_samples.clear();
            }
        } else if matches!(c_status, "preparing" | "retrying") {
            t.speed_bytes_per_sec = 0;
            t.speed_samples.clear();
            if c_status == "retrying" {
                t.transfer_retries += 1;
                t.last_transfer_error = t.error.clone();
            }
        } else if matches!(c_status, "completed" | "failed" | "cancelled") {
            t.speed_bytes_per_sec = 0;
            t.speed_samples.clear();
            t.finished_at_ms = Some(epoch_ms());
        }
    }
}
// c_bytes、c_total 为当前文件的进度; 文件夹任务另累计到整个文件夹. c_data 表示已确认上传或写入的下载数据.
fn update_progress(c_task: &Arc<Mutex<Task>>, c_bytes: u64, c_total: u64, c_data: bool) {
    if let Ok(mut t) = c_task.lock() {
        let z_bytes = t.base_bytes + c_bytes;
        let z_now = Instant::now();
        if z_bytes < t.bytes || t.speed_samples.back().is_some_and(|&(_, l_bytes)| z_bytes < l_bytes)
            || (!c_data && z_bytes != t.bytes)
        {
            // 续传定位改变的进度不计入测速.
            t.speed_bytes_per_sec = 0;
            t.last_progress_at = z_now;
            t.speed_samples.clear();
        }
        if t.speed_samples.is_empty() {
            t.speed_samples.push_back((z_now, z_bytes));
        }
        if c_data && z_bytes > t.bytes {
            sample_transfer_speed(&mut t, z_bytes, z_now);
        }
        t.bytes = z_bytes;
        if t.directory {
            t.file_bytes = c_bytes;
            t.file_total = c_total;
            // 文件可能在扫描后变大.
            t.total = t.total.map(|c| c.max(z_bytes));
        } else {
            t.total = Some(c_total);
        }
    }
}
fn sample_transfer_speed(c_task: &mut Task, c_bytes: u64, c_now: Instant) {
    c_task.last_progress_at = c_now;
    let z_samples = &mut c_task.speed_samples;
    // 进度发生回退 (如大文件失败回退 bytes) 时重置采样窗口, 防止无符号减法下溢污染速率.
    if z_samples.back().is_some_and(|&(_, l_prev)| c_bytes < l_prev) {
        z_samples.clear();
        c_task.speed_bytes_per_sec = 0;
        z_samples.push_back((c_now, c_bytes));
        return;
    }
    if z_samples.back().is_some_and(|&(l_at, _)| c_now.duration_since(l_at) < TRANSFER_SPEED_SAMPLE) {
        return;
    }
    // 每 250 毫秒至多取一个点, 保留最接近滚动 1.5 秒窗口起点的前一个点.
    z_samples.push_back((c_now, c_bytes));
    while z_samples.get(1).is_some_and(|&(l_at, _)| c_now.duration_since(l_at) >= TRANSFER_SPEED_WINDOW) {
        z_samples.pop_front();
    }
    let (z_start, z_bytes) = z_samples[0];
    if c_now > z_start {
        c_task.speed_bytes_per_sec = (c_bytes.saturating_sub(z_bytes) as f64 / c_now.duration_since(z_start).as_secs_f64()) as u64;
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
    let mut z_runs = Vec::new();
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
        let mut run: Option<(u16, String, CellStyle, u16)> = None;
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
                if let Some(active) = run.take() {
                    c_runs.push(run_data(i32::from(r) + c_shift, active));
                }
                c += width;
                continue;
            }
            let can_extend = run.as_ref().is_some_and(
                |(start, run_text, run_style, run_width)| {
                    *run_style == style
                        && *start + *run_width == c
                        && width == 1
                        && run_text.is_ascii()
                        && text.is_ascii()
                },
            );
            if can_extend {
                if let Some((_, run_text, _, run_width)) = run.as_mut() {
                    run_text.push_str(text);
                    *run_width += width;
                }
            } else {
                if let Some(active) = run.take() {
                    c_runs.push(run_data(i32::from(r) + c_shift, active));
                }
                run = Some((c, text.to_owned(), style, width));
            }
            c += width;
        }
        if let Some(active) = run {
            c_runs.push(run_data(i32::from(r) + c_shift, active));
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
    // 时间戳仅走标准输入, 文件名和路径不会拼入远端命令. 两种工具都按日期查询本地时区规则.
    let z_command = r#"LC_ALL=C; export LC_ALL
z_timezone=${TZ-}
if [ -z "$z_timezone" ]; then
    z_timezone=$(readlink /etc/localtime 2>/dev/null)
    case "$z_timezone" in */zoneinfo/*) z_timezone=${z_timezone#*/zoneinfo/};; *) z_timezone=;; esac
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
    exit 127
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
            "服务器没有可用的 GNU date/Python 3 批量转换或命令执行失败"
        );
        Ok::<_, anyhow::Error>(z_output)
    })
    .await;
    drop(z_channel);
    let z_output = z_result.context("读取服务器文件时间超时")??;
    parse_file_times(&z_output, c_timestamps)
}

fn parse_file_times(c_output: &[u8], c_timestamps: &[u64]) -> Result<ServerFileTimes> {
    let z_text = std::str::from_utf8(c_output).context("服务器时间输出不是UTF-8")?;
    let mut z_zone = None;
    let mut z_current_zone = None;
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
        let Some(z_time) = z_line.strip_prefix("HIPSSH_TIME ") else {
            continue;
        };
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
    let mut z_specs = String::new();
    for (kind, id) in &z_missing {
        z_specs.push_str(&format!(" {kind}:{id}"));
    }
    let z_command = format!(
        "for spec in{z_specs}; do kind=${{spec%%:*}}; id=${{spec#*:}}; if [ \"$kind\" = U ]; then name=$(getent passwd \"$id\" 2>/dev/null | cut -d: -f1); [ -n \"$name\" ] || name=$(id -un \"$id\" 2>/dev/null); else name=$(getent group \"$id\" 2>/dev/null | cut -d: -f1); fi; case \"$name\" in *[!A-Za-z0-9_.@+-]*) name=;; esac; printf 'HIPSSH_ID\\t%s\\t%s\\t%s\\n' \"$kind\" \"$id\" \"$name\"; done"
    );
    // 只有正常退出 (退出码 0) 才算查询成功: 执行被拒绝或中途断开时输出不完整, 不能把漏掉的 ID 长期缓存为"没有名字".
    let z_channel_res = tokio::time::timeout(Duration::from_secs(12), open_channel(c_handle, 12)).await;
    let z_resolved = match z_channel_res {
        Ok(Ok(l_channel)) => {
            let mut l_guard = ClosingChannel(Some(l_channel));
            tokio::time::timeout(Duration::from_secs(12), exec_collect(&mut l_guard, &z_command, &[], 16 * 1024))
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

// 监控使用一条常驻通道: 远端脚本每秒输出一次 CPU、内存与网络, 每 3 次附带进程列表 (读取全部 /proc/*/stat 开销较大),
// 不必每次新开通道. 速率按服务器 /proc/uptime 计算, 不受网络延迟抖动影响. 通道中断后 3 秒重连, 连续失败时逐次放慢.
// 偶发中断自动重连且保留上次数据, 不提示; 连续约 15 秒取不到数据才显示"监控暂不可用".
async fn monitor_loop(c_session: Weak<LiveSession>, mut c_stop: oneshot::Receiver<()>) {
    let mut z_failed_since: Option<Instant> = None;
    // 连续快速结束的次数 (运行超过 15 秒才结束的不算).
    let mut z_streak = 0u32;
    let z_online = |c: &LiveSession| {
        c.status.lock().is_ok_and(|s| s.as_str() == "connected")
            && c.shell_ready.load(Ordering::Acquire)
            && c.handle.lock().unwrap_or_else(PoisonError::into_inner).as_ref().is_some_and(|l| !l.is_closed())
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
        let z_result = monitor_stream(&l_session, &mut z_sampled, &mut c_stop).await;
        if !z_online(&l_session) {
            return;
        }
        match z_result {
            Ok(None) => return,
            Ok(Some(false)) => {
                l_session.monitor_unsupported.store(true, Ordering::Release);
                apply_monitor_error(&l_session, &anyhow::anyhow!("服务器不支持 /proc 系统监控"));
                return;
            }
            Ok(Some(true)) => {}
            Err(err) => {
                let l_now = Instant::now();
                // 确实收到过采样且稳定运行超过 15 秒后才中断的, 以当前时刻作为新一轮失败起点.
                if z_sampled && z_started.elapsed() > Duration::from_secs(15) {
                    z_failed_since = None;
                    z_streak = 0;
                }
                let l_since = *z_failed_since.get_or_insert(if z_sampled { l_now } else { z_started });
                if l_since.elapsed() >= Duration::from_secs(15) {
                    apply_monitor_error(&l_session, &err);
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

// exec 2>/dev/null: 读取进程信息时进程恰好退出会产生错误输出, 不能混入采样数据.
// 启动先检查 /proc 可读性 (不支持时返回 42 停止重试), 并外提 getconf 至循环外仅执行一次 (R4); 输出末尾检测写管道失败以便通道关闭后远端进程立即退出.
const MONITOR_SCRIPT: &str = "exec 2>/dev/null; [ -r /proc/stat ] && [ -r /proc/meminfo ] || exit 42; PS=$(getconf PAGESIZE 2>/dev/null); CT=$(getconf CLK_TCK 2>/dev/null); i=0; while :; do if [ $((i % 3)) -eq 0 ]; then count=0; truncated=0; printf 'HIPSSH_PROC_BEGIN\\n'; for f in /proc/[0-9]*/stat; do [ -r \"$f\" ] || continue; if [ \"$count\" -ge 512 ]; then truncated=1; break; fi; line=; while IFS= read -r part || [ -n \"$part\" ]; do line=\"$line$part\"; done < \"$f\"; printf 'P\\t%s\\n' \"$line\"; count=$((count+1)); done; printf 'HIPSSH_PROC_END\\t%s\\n' \"$truncated\"; printf 'HIPSSH_PAGE_SIZE\\t%s\\n' \"$PS\"; printf 'HIPSSH_CLK_TCK\\t%s\\n' \"$CT\"; fi; read up rest < /proc/uptime; printf 'HIPSSH_UPTIME\\t%s\\n' \"$up\"; cat /proc/stat /proc/meminfo; printf 'HIPSSH_NET_BEGIN\\n'; cat /proc/net/dev; printf 'HIPSSH_NET_END\\nHIPSSH_SAMPLE_END\\n' || exit 0; i=$((i+1)); sleep 1; done";

async fn monitor_stream(c_session: &Arc<LiveSession>, c_sampled: &mut bool, c_stop: &mut oneshot::Receiver<()>) -> Result<Option<bool>> {
    const SAMPLE_END: &[u8] = b"HIPSSH_SAMPLE_END\n";
    let z_handle = c_session.ssh_handle()?;
    // 守卫保证通道在出错、卡住、停止或会话结束时关闭, 不占用服务器会话名额.
    let z_opened = tokio::select! {
        biased;
        _ = &mut *c_stop => return Ok(None),
        l_res = open_channel(&z_handle, 15) => l_res.context("打开监控通道超时")?,
    };
    let mut channel = ClosingChannel(Some(z_opened));
    tokio::select! {
        biased;
        _ = &mut *c_stop => return Ok(None),
        l_res = tokio::time::timeout(Duration::from_secs(10), channel.exec(true, MONITOR_SCRIPT)) => {
            l_res.context("启动远端监控命令超时")??;
        }
    }
    let mut z_previous: Option<ProcSample> = None;
    let mut z_previous_proc: Option<ProcSample> = None;
    let mut z_buffer = Vec::with_capacity(64 * 1024);
    let mut z_last_sample = Instant::now();
    let mut z_exit_code = None;
    loop {
        // 正常每秒都有完整采样; 按上一次完整采样计时, 持续有输出却凑不成采样时同样判定卡住, 关闭后重连.
        // 每轮先检查绝对期限: 剩余时间为 0 时 timeout 仍会先轮询一次读取, 消息不断时会一直越过期限.
        // 跨国代理抖动或远端遍历 512 进程耗时较长时留足 25 秒, 避免短暂抖动反复重启监控通道.
        ensure!(z_last_sample.elapsed() < Duration::from_secs(25), "远端监控无响应");
        let z_message = tokio::select! {
            biased;
            _ = &mut *c_stop => return Ok(None),
            l_res = tokio::time::timeout(Duration::from_secs(25).saturating_sub(z_last_sample.elapsed()), channel.wait()) => {
                l_res.context("远端监控无响应")?
            }
        };
        match z_message {
            Some(ChannelMsg::Data { data }) => {
                z_buffer.extend_from_slice(&data);
                while let Some(l_end) = z_buffer.windows(SAMPLE_END.len()).position(|c| c == SAMPLE_END) {
                    // 单帧上限在解析前检查, 一帧跨过上限且恰好带结束标记时也不会被解析.
                    ensure!(l_end <= 1024 * 1024, "远端监控采样输出超过1MiB上限");
                    let l_chunk = z_buffer.drain(..l_end + SAMPLE_END.len()).collect::<Vec<_>>();
                    let l_sample = parse_proc_sample(&String::from_utf8_lossy(&l_chunk))?;
                    apply_monitor_sample(c_session, &mut z_previous, &mut z_previous_proc, l_sample);
                    *c_sampled = true;
                    z_last_sample = Instant::now();
                }
                // 取出完整采样后再检查: 只限制单帧未完成部分的长度, 一次到达多帧时不误报.
                ensure!(z_buffer.len() <= 1024 * 1024, "远端监控采样输出超过1MiB上限");
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => z_exit_code = Some(exit_status),
            Some(ChannelMsg::Failure) => bail!("服务器拒绝执行监控命令"),
            // EOF 只代表没有更多输出, 退出码 (如 42 表示无 /proc) 可能紧随其后到达.
            Some(ChannelMsg::Eof) => {}
            Some(ChannelMsg::Close) | None => {
                if z_exit_code == Some(42) {
                    return Ok(Some(false));
                }
                bail!("远端监控已结束");
            }
            Some(_) => {}
        }
    }
}

// 两次采样的间隔: 优先用服务器运行时间, 缺少时退回本机收到的时间.
fn sample_elapsed(c_new: &ProcSample, c_old: &ProcSample) -> f64 {
    match (c_new.uptime, c_old.uptime) {
        (Some(l_new), Some(l_old)) if l_new > l_old => (l_new - l_old).max(0.001),
        // 本机接收间隔: 积压的多帧集中到达时会接近 0, 产生尖峰; 远端脚本每次采样至少间隔 1 秒, 以此为下限.
        _ => c_new.sampled_at.duration_since(c_old.sampled_at).as_secs_f64().max(1.0),
    }
}

fn apply_monitor_sample(
    c_session: &LiveSession,
    c_previous: &mut Option<ProcSample>,
    c_previous_proc: &mut Option<ProcSample>,
    z_sample: ProcSample,
) {
    let (z_cpu_percent, z_rx_rate, z_tx_rate, mut z_interfaces) =
        if let Some(z_old) = c_previous.take() {
            let z_elapsed = sample_elapsed(&z_sample, &z_old);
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
            Some(l_old) => build_process_metrics(&z_sample, l_old, sample_elapsed(&z_sample, l_old)),
            None => build_process_metrics(&z_sample, &z_sample, 1.0),
        };
        (l_processes, z_sample.processes_truncated || z_sample.processes.len() > 128)
    });
    if let Ok(mut monitor) = c_session.monitor.lock() {
        let mut history = monitor
            .as_ref()
            .map(|m| m.history.clone())
            .unwrap_or_default();
        push_monitor_history(&mut history, z_cpu_percent, z_rx_rate, z_tx_rate);
        for z_interface in &mut z_interfaces {
            if let Some(z_old_monitor) = monitor.as_ref() {
                if let Some(z_old_interface) = z_old_monitor
                    .interfaces
                    .iter()
                    .find(|i| i.name == z_interface.name)
                {
                    z_interface.history = z_old_interface.history.clone();
                }
            }
            push_interface_history(
                &mut z_interface.history,
                z_interface.rx_bytes_per_sec,
                z_interface.tx_bytes_per_sec,
            );
        }
        *monitor = Some(Monitor {
            cpu_percent: z_cpu_percent,
            memory_used_bytes: z_sample.memory_used,
            memory_total_bytes: z_sample.memory_total,
            swap_used_bytes: z_sample.swap_used,
            swap_total_bytes: z_sample.swap_total,
            memory_cache_bytes: z_sample.memory_cache,
            rx_bytes_per_sec: z_rx_rate,
            tx_bytes_per_sec: z_tx_rate,
            processes_truncated: z_processes.as_ref().map(|c| c.1).unwrap_or_else(|| monitor.as_ref().is_some_and(|m| m.processes_truncated)),
            processes: match z_processes {
                Some((l_processes, _)) => l_processes,
                None => monitor.as_ref().map(|m| m.processes.clone()).unwrap_or_default(),
            },
            interfaces: z_interfaces,
            interfaces_truncated: z_sample.interfaces_truncated,
            error: None,
            history,
        });
    }
    if z_sample.has_processes {
        *c_previous_proc = Some(z_sample.clone());
    }
    *c_previous = Some(z_sample);
}

fn apply_monitor_error(c_session: &LiveSession, err: &anyhow::Error) {
    if let Ok(mut monitor) = c_session.monitor.lock() {
        let prior = monitor.as_ref();
        *monitor = Some(Monitor {
            cpu_percent: prior.as_ref().map(|m| m.cpu_percent).unwrap_or(0.0),
            memory_used_bytes: prior.as_ref().map(|m| m.memory_used_bytes).unwrap_or(0),
            memory_total_bytes: prior
                .as_ref()
                .map(|m| m.memory_total_bytes)
                .unwrap_or(0),
            swap_used_bytes: prior.as_ref().map(|m| m.swap_used_bytes).unwrap_or(0),
            swap_total_bytes: prior.as_ref().map(|m| m.swap_total_bytes).unwrap_or(0),
            memory_cache_bytes: prior
                .as_ref()
                .map(|m| m.memory_cache_bytes)
                .unwrap_or(0),
            rx_bytes_per_sec: 0,
            tx_bytes_per_sec: 0,
            processes: prior.map(|m| m.processes.clone()).unwrap_or_default(),
            processes_truncated: prior.map(|m| m.processes_truncated).unwrap_or(false),
            interfaces: prior
                .map(|m| {
                    m.interfaces
                        .iter()
                        .cloned()
                        .map(|mut c_interface| {
                            c_interface.rx_bytes_per_sec = 0;
                            c_interface.tx_bytes_per_sec = 0;
                            c_interface
                        })
                        .collect()
                })
                .unwrap_or_default(),
            interfaces_truncated: prior
                .map(|m| m.interfaces_truncated)
                .unwrap_or(false),
            error: Some(safe_error(&format!("{err:#}"))),
            history: prior.map(|m| m.history.clone()).unwrap_or_default(),
        });
    }
}

fn push_monitor_history(c_history: &mut MonitorHistory, c_cpu: f64, c_rx: u64, c_tx: u64) {
    if c_history.cpu_percent.len() >= MAX_MONITOR_HISTORY {
        c_history.cpu_percent.pop_front();
        c_history.rx_bytes_per_sec.pop_front();
        c_history.tx_bytes_per_sec.pop_front();
    }
    c_history.cpu_percent.push_back(c_cpu);
    c_history.rx_bytes_per_sec.push_back(c_rx);
    c_history.tx_bytes_per_sec.push_back(c_tx);
}

fn parse_proc_sample(c_text: &str) -> Result<ProcSample> {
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
    let mut z_interfaces = Vec::new();
    let mut z_raw_processes = Vec::new();
    let mut z_processes = Vec::new();
    let mut z_processes_truncated = false;
    let mut z_page_size = 0u64;
    let mut z_clock_ticks = 0u64;
    let mut z_in_net = false;
    for line in c_text.lines() {
        if let Some(z_raw) = line.strip_prefix("P\t") {
            if z_raw_processes.len() < 512 {
                z_raw_processes.push(z_raw);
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
            z_uptime = z_value.trim().parse::<f64>().ok();
            continue;
        }
        if let Some(z_value) = line.strip_prefix("HIPSSH_PAGE_SIZE\t") {
            z_page_size = z_value.parse().unwrap_or(0);
            continue;
        }
        if let Some(z_value) = line.strip_prefix("HIPSSH_CLK_TCK\t") {
            z_clock_ticks = z_value.parse().unwrap_or(0);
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
            if let Some((z_name, z_values)) = line.split_once(':') {
                let z_name = z_name.trim();
                if z_name != "lo" && !z_name.is_empty() {
                    let z_values: Vec<u64> = z_values
                        .split_whitespace()
                        .filter_map(|v| v.parse().ok())
                        .collect();
                    if z_values.len() >= 9 {
                        if z_interfaces.len() < 33 {
                            z_interfaces.push(InterfaceSample {
                                name: z_name
                                    .chars()
                                    .filter(|c| !c.is_control())
                                    .take(64)
                                    .collect(),
                                rx_bytes: z_values[0],
                                tx_bytes: z_values[8],
                            });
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
        for z_raw in z_raw_processes.iter().take(512) {
            if let Some(z_process) = parse_process_stat(z_raw, z_page_size) {
                z_processes.push(z_process);
            }
        }
    } else {
        z_processes_truncated = false;
    }
    let z_interfaces_truncated = z_interfaces.len() > 32;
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
    c_old: &ProcSample,
    c_elapsed: f64,
) -> Vec<ProcessMetric> {
    let z_old: HashMap<u32, &RawProcess> = c_old.processes.iter().map(|p| (p.pid, p)).collect();
    let z_all: Vec<ProcessMetric> = c_sample
        .processes
        .iter()
        .map(|p| {
            let z_cpu = z_old
                .get(&p.pid)
                .filter(|old| old.start_time == p.start_time && p.ticks >= old.ticks)
                .map(|old| {
                    // 按整机占比 (所有逻辑 CPU 合计 100%), 与上方整机 CPU 使用率同一口径.
                    p.ticks.saturating_sub(old.ticks) as f64 * 100.0
                        / c_sample.clock_ticks as f64
                        / c_elapsed
                        / f64::from(c_sample.cpu_count)
                })
                .unwrap_or(0.0);
            ProcessMetric {
                pid: p.pid,
                name: p.name.clone(),
                cpu_percent: z_cpu,
                memory_bytes: p.rss_bytes,
            }
        })
        .collect();
    let mut z_cpu_order: Vec<usize> = (0..z_all.len()).collect();
    z_cpu_order.sort_by(|a, b| {
        z_all[*b]
            .cpu_percent
            .partial_cmp(&z_all[*a].cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut z_mem_order: Vec<usize> = (0..z_all.len()).collect();
    z_mem_order.sort_by_key(|i| std::cmp::Reverse(z_all[*i].memory_bytes));
    let mut z_selected = Vec::with_capacity(128);
    for i in z_cpu_order
        .iter()
        .take(64)
        .chain(z_mem_order.iter().take(64))
    {
        if !z_selected.contains(i) {
            z_selected.push(*i);
        }
    }
    for i in z_cpu_order.iter() {
        if z_selected.len() >= 128 {
            break;
        }
        if !z_selected.contains(i) {
            z_selected.push(*i);
        }
    }
    let mut z_result: Vec<ProcessMetric> =
        z_selected.into_iter().map(|i| z_all[i].clone()).collect();
    z_result.sort_by(|a, b| {
        b.cpu_percent
            .partial_cmp(&a.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
    });
    z_result
}

fn build_interface_metrics(
    c_current: &[InterfaceSample],
    c_old: &HashMap<&str, &InterfaceSample>,
    c_elapsed: f64,
) -> (Vec<InterfaceMetric>, u64, u64) {
    let mut z_rx_total = 0u64;
    let mut z_tx_total = 0u64;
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
            z_rx_total = z_rx_total.saturating_add(z_rx_rate);
            z_tx_total = z_tx_total.saturating_add(z_tx_rate);
            InterfaceMetric {
                name: current.name.clone(),
                rx_bytes: current.rx_bytes,
                tx_bytes: current.tx_bytes,
                rx_bytes_per_sec: z_rx_rate,
                tx_bytes_per_sec: z_tx_rate,
                history: InterfaceHistory::default(),
            }
        })
        .collect();
    (z_interfaces, z_rx_total, z_tx_total)
}

fn push_interface_history(c_history: &mut InterfaceHistory, c_rx: u64, c_tx: u64) {
    if c_history.rx_bytes_per_sec.len() >= MAX_MONITOR_HISTORY {
        c_history.rx_bytes_per_sec.pop_front();
        c_history.tx_bytes_per_sec.pop_front();
    }
    c_history.rx_bytes_per_sec.push_back(c_rx);
    c_history.tx_bytes_per_sec.push_back(c_tx);
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;
    use super::{
        AUTO_RECONNECT_MAX_ATTEMPTS, AUTO_RECONNECT_STABLE_SECS, AutoReconnectCheck, ClaimOutcome,
        DIR_SMALL_FILE_CONCURRENCY, DOWNLOAD_CHUNK, DOWNLOAD_DEDICATED_INFLIGHT_BYTES,
        DOWNLOAD_MAX_NEGOTIATED_CHUNK, DOWNLOAD_QUEUE_SECONDS_DEFAULT, DOWNLOAD_RATE_SAMPLE,
        LINK_CHANNEL_INITIAL_LIMIT, MONITOR_SCRIPT, ParallelBatchSync, PoolExpandPlan,
        SEGMENTED_DOWNLOAD_MIN_BYTES, SEGMENT_DOWNLOAD_CHUNK_SIZE, SEGMENT_MAX_RETRIES,
        SEGMENT_MID_CHUNK_SIZE, SEGMENT_TAIL_CHUNK_SIZE, SEGMENT_WORKER_INFLIGHT_BYTES,
        SEGMENT_WRITE_CHANNEL_CAP, SegmentScheduler, SftpReadPipeline, SshLinkState,
        TRANSFER_POOL_EXPAND_GAP, TRANSFER_POOL_IDLE_RETIRE, TRANSFER_POOL_MAX_CONNS, Task,
        Terminal, TerminalColor, TransferDirectoryFatal, TransferPoolCore, TransferResume,
        UPLOAD_CHUNK, UPLOAD_QUEUE_SECONDS_DEFAULT, UPLOAD_WINDOW, adaptive_queue_seconds,
        adaptive_segment_cap, ansi_rgb, auto_reconnect_delay_ms, cancel_all,
        check_local_download_metadata, collect_viewport_runs, color_hex, contiguous_prefix,
        dir_scan_spawn_concurrent, download_inflight_reported_bytes, download_window_bounds,
        download_window_bounds_for_budget, ensure_task_running_locked,
        interleave_happy_eyeballs_addrs, is_directory_fatal_error, is_windows_reserved_name,
        merge_range, negotiate_download_chunk, next_auto_reconnect_streak,
        normalize_terminal_command, parse_osc7_cwd, parse_proc_sample, part_name, part_tag_for,
        ranges_cover_exact, resume_offset, run_data, runs_to_json, sample_transfer_speed,
        select_screen_cells, sftp_retryable, should_auto_reconnect, should_cache_limits_error,
        sleep_gap_secs, smooth_transfer_rate, stable_short_hash, strip_verbatim_str,
        transfer_target_window, trim_file_time_cache, validate_windows_path_segment,
        watch_sleep_duration,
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
    fn negotiate_download_chunk_respects_server_limits() {
        use russh_sftp::{
            client::error::Error as SftpError,
            protocol::{Status, StatusCode},
        };
        assert_eq!(negotiate_download_chunk(None), DOWNLOAD_CHUNK);
        // OpenSSH 9+ 典型上限 (256 KiB): 封顶在 64 KiB - 128.
        assert_eq!(
            negotiate_download_chunk(Some((262_144, 261_120))),
            DOWNLOAD_MAX_NEGOTIATED_CHUNK
        );
        // 受限服务端返回 48 KiB read_len: 严格不超出服务端上限.
        assert_eq!(negotiate_download_chunk(Some((262_144, 49_152))), 49_152);
        // 32 KiB packet_len 扣除协议头 128 字节余量等于默认 32 KiB - 128.
        assert_eq!(negotiate_download_chunk(Some((32_768, 32_768))), DOWNLOAD_CHUNK);
        // F11: 受限服务端通告 <32 KiB 上限时严格遵循服务端限制, 最低保底 4096.
        assert_eq!(negotiate_download_chunk(Some((262_144, 16_384))), 16_384);
        assert_eq!(negotiate_download_chunk(Some((16_384, 32_768))), 16_256);
        assert_eq!(negotiate_download_chunk(Some((262_144, 2_048))), 4096);
        assert_eq!(negotiate_download_chunk(Some((100, 16_384))), 4096);

        // F11: limits 协议/状态错应缓存回退默认, 超时或连接断开类错误不缓存.
        assert!(should_cache_limits_error(&SftpError::UnexpectedPacket));
        assert!(should_cache_limits_error(&SftpError::UnexpectedBehavior("Bad message: invalid limits".into())));
        assert!(should_cache_limits_error(&SftpError::Status(Status {
            id: 1,
            status_code: StatusCode::OpUnsupported,
            error_message: "unsupported".into(),
            language_tag: String::new(),
        })));
        assert!(!should_cache_limits_error(&SftpError::Timeout));
        assert!(!should_cache_limits_error(&SftpError::IO("reset".into())));
        assert!(!should_cache_limits_error(&SftpError::UnexpectedBehavior("SendError: closed".into())));
        assert!(!should_cache_limits_error(&SftpError::UnexpectedBehavior("RecvError: closed".into())));
        assert!(!should_cache_limits_error(&SftpError::UnexpectedBehavior("session closed".into())));
        assert!(!should_cache_limits_error(&SftpError::Status(Status {
            id: 1,
            status_code: StatusCode::ConnectionLost,
            error_message: "lost".into(),
            language_tag: String::new(),
        })));
    }

    #[test]
    fn transfer_target_window_prevents_collapse_on_proxy_jitter() {
        use std::time::Duration;
        let z_q_direct = adaptive_queue_seconds(Some(Duration::from_millis(220)), false);
        let z_q_proxy = adaptive_queue_seconds(Some(Duration::from_millis(600)), false);
        let z_q_lan = adaptive_queue_seconds(Some(Duration::from_millis(5)), false);
        // 代理抖动导致瞬时测速骤降至 10 KB/s 时, 独立连接仍保留 min_window 保底, 不跌回 4 块锁死吞吐.
        let z_floor = transfer_target_window(
            64,
            64,
            6,
            1024 * 1024,
            Duration::from_secs(5),
            Some(10_000.0),
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_q_proxy,
        );
        assert_eq!(z_floor, 6);
        // 局域网 (5ms RTT -> 0.4s) 高速下仍可顶满 64 块 (4 MiB) 零降速.
        let z_lan_full = transfer_target_window(
            64,
            64,
            6,
            10 * 1024 * 1024,
            Duration::from_secs(2),
            Some(100_000_000.0),
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_q_lan,
        );
        assert_eq!(z_lan_full, 64);
        // 跨境直连 (220ms RTT -> 0.55s): 1.4 MB/s 时收敛在 ~15 块 (~1 MiB), 4 MB/s 时约 37 块 (~2.4 MiB), 告别 4 MiB 盲灌.
        let z_direct_mid = transfer_target_window(
            64,
            64,
            6,
            4 * 1024 * 1024,
            Duration::from_secs(5),
            Some(1_400_000.0),
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_q_direct,
        );
        assert_eq!(z_direct_mid, 15);
        let z_direct_fast = transfer_target_window(
            64,
            64,
            6,
            8 * 1024 * 1024,
            Duration::from_secs(5),
            Some(4_000_000.0),
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_q_direct,
        );
        assert_eq!(z_direct_fast, 37);
        // 高延迟代理 (600ms RTT -> 1.5s) 在 3 MB/s 时解锁满窗 64 块适配高 BDP.
        let z_proxy_full = transfer_target_window(
            64,
            64,
            6,
            8 * 1024 * 1024,
            Duration::from_secs(5),
            Some(3_000_000.0),
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_q_proxy,
        );
        assert_eq!(z_proxy_full, 64);
        // F5: 500..1500ms 冷启动尚无近窗稳态采样时, 不得用裹挟首 RTT 的全程均速提前把窗口压死.
        let z_cold = transfer_target_window(
            24,
            64,
            6,
            300 * 1024,
            Duration::from_millis(800),
            None,
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_q_direct,
        );
        assert_eq!(z_cold, 24);
    }

    #[test]
    fn download_window_bounds_recomputes_on_short_read() {
        // F5 + O3: 独立专连 4 MiB 预算下, 64 KiB 块为 64 窗; 短读降至 32 KiB / 16 KiB 时按字节预算同步放大窗口上限.
        let (z_min64, z_max64) = download_window_bounds(true, DOWNLOAD_MAX_NEGOTIATED_CHUNK);
        assert_eq!((z_min64, z_max64), (6, 64));
        let (z_min32, z_max32) = download_window_bounds(true, DOWNLOAD_CHUNK);
        assert_eq!((z_min32, z_max32), (8, 128));
        let (z_min16, z_max16) = download_window_bounds(true, 16 * 1024);
        assert_eq!((z_min16, z_max16), (16, 256));
        let (z_min4, z_max4) = download_window_bounds(true, 4096);
        assert_eq!((z_min4, z_max4), (64, 256));

        // 主连接 1 MiB 预算同样随短读重算并受 64 通道缓冲封顶.
        assert_eq!(download_window_bounds(false, DOWNLOAD_MAX_NEGOTIATED_CHUNK), (4, 16));
        assert_eq!(download_window_bounds(false, DOWNLOAD_CHUNK), (4, 32));
        assert_eq!(download_window_bounds(false, 16 * 1024), (8, 64));
    }

    #[test]
    fn part_tag_and_name_prevent_long_filename_collisions() {
        // F7: 前 200 UTF-8 字节完全相同的两个长中文文件名在同任务 3 路并发下必须生成互不碰撞且 <=255 字节的临时名.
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

        let z_part_a = part_name(&z_remote_a, &z_tag_a);
        let z_part_b = part_name(&z_remote_b, &z_tag_b);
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
    fn link_channel_quota_degrades_on_refusal_and_releases_permits() {
        let z_link = Arc::new(SshLinkState::default());
        assert_eq!(z_link.channel_quota.limit(), LINK_CHANNEL_INITIAL_LIMIT);
        assert_eq!(z_link.channel_quota.small_file_concurrency(), DIR_SMALL_FILE_CONCURRENCY);

        let z_p1 = z_link.try_acquire_channel_with_notify(None).expect("首通道应成功申请配额");
        let z_p2 = z_link.try_acquire_channel_with_notify(None).expect("第二通道应成功申请配额");
        // 模拟服务端 MaxSessions=1 拒绝第二通道: 配额立即收紧至 1, 批并发同步降级为 1.
        let z_other = z_link.channel_quota.on_refused(true);
        assert_eq!(z_other, 1);
        drop(z_p2);
        assert_eq!(z_link.channel_quota.limit(), 1);
        assert_eq!(z_link.channel_quota.small_file_concurrency(), 1);
        assert!(z_link.try_acquire_channel_with_notify(None).is_none(), "首通道未归还前不得再发放新配额");

        drop(z_p1);
        assert!(z_link.try_acquire_channel_with_notify(None).is_some(), "归还配额后排队任务应立刻获得许可");
    }

    #[test]
    fn download_clamp_and_directory_fatal_classification() {
        // F12: 非空文件提交前最高报 total - 1, 空文件为 0.
        assert_eq!(download_inflight_reported_bytes(1024, 1024), 1023);
        assert_eq!(download_inflight_reported_bytes(500, 1024), 500);
        assert_eq!(download_inflight_reported_bytes(0, 0), 0);

        // F2 + F3: 仅取消或带 TransferDirectoryFatal (含外层再套 context 包装) 的错误中止整批目录;
        // 普通可重试错误 (提交异常/通道拒绝) 不连坐.
        assert!(is_directory_fatal_error(&anyhow::anyhow!("任务已取消")));
        let z_fatal_direct = anyhow::Error::new(russh::Error::Disconnect)
            .context(TransferDirectoryFatal("自动重连 10 次仍失败".into()));
        assert!(is_directory_fatal_error(&z_fatal_direct));
        let z_fatal_wrapped = z_fatal_direct.context("目录传输外层包装");
        assert!(is_directory_fatal_error(&z_fatal_wrapped));
        assert!(!is_directory_fatal_error(&anyhow::Error::new(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::AdministrativelyProhibited
        ))));
        assert!(!is_directory_fatal_error(&anyhow::Error::new(russh::Error::Disconnect).context("无法确认提交结果")));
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
    fn segment_scheduler_splits_resumes_steals_and_proves_completeness() {
        let z_mb = 1024 * 1024u64;
        assert_eq!(SEGMENTED_DOWNLOAD_MIN_BYTES, 12 * z_mb);

        // 1) 边界大小: 空文件与小于尾片步长 512 KiB 的文件.
        let mut z_empty = SegmentScheduler::new(0, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 0);
        assert!(z_empty.is_complete());
        assert_eq!(z_empty.claim(), ClaimOutcome::Done);

        let mut z_small = SegmentScheduler::new(123_456, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 0);
        assert_eq!(z_small.remaining_count(), 1);
        let ClaimOutcome::Segment(z_s0) = z_small.claim() else {
            panic!("小文件应产出单片");
        };
        assert_eq!((z_s0.start, z_s0.end), (0, 123_456));
        assert_eq!(z_small.claim(), ClaimOutcome::Wait, "尾片在途时其余健康 worker 应进入 Wait 待命而非提前退出");
        z_small.complete_segment(z_s0.start);
        assert_eq!(z_small.claim(), ClaimOutcome::Done);
        assert!(z_small.is_complete());

        // 2) 非对齐大小 + 已有前缀续传: 跳过 [0..6 MiB), 距末尾 3..=12 MiB 按 1 MiB、<=3 MiB 按 512 KiB 渐进切分并精准封尾.
        let z_total = 13 * z_mb + 123;
        let mut z_pref = SegmentScheduler::new(z_total, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 6 * z_mb);
        assert_eq!(z_pref.completed_bytes(), 6 * z_mb);
        // [6M..11M) 5x1 MiB + [11M..13M) 4x512 KiB + [13M..13M+123) 1 尾片 = 10 片.
        assert_eq!(z_pref.remaining_count(), 10);
        let mut z_claimed = Vec::new();
        while let ClaimOutcome::Segment(l_seg) = z_pref.claim() {
            z_claimed.push(l_seg);
        }
        assert_eq!(z_claimed.len(), 10);
        assert_eq!((z_claimed[0].start, z_claimed[0].end), (6 * z_mb, 7 * z_mb));
        assert_eq!((z_claimed[4].start, z_claimed[4].end), (10 * z_mb, 11 * z_mb));
        assert_eq!((z_claimed[5].start, z_claimed[5].end), (11 * z_mb, 11 * z_mb + 512 * 1024));
        assert_eq!((z_claimed[9].start, z_claimed[9].end), (13 * z_mb, z_total));
        // 3) 尾部待命 Wait -> 单路故障回退 -> 健康 worker 窃取 Segment -> 完成后 Done 完整闭环.
        assert_eq!(z_pref.claim(), ClaimOutcome::Wait, "所有分片均在途时健康 worker 必须待命");
        assert!(!z_pref.is_complete(), "在途分片未完成前不得判定完成");

        // 中途单路故障部分回退 + 待命健康 worker 立即窃取剩余区间: 不丢已写 512 KiB 且有进展时重试计数清零.
        assert!(z_pref.requeue_failed(z_claimed[0].start, 6 * z_mb + 512 * 1024, "连接重置"));
        let ClaimOutcome::Segment(z_stolen) = z_pref.claim() else {
            panic!("待命健康 worker 应立刻窃取未写完的剩余分片");
        };
        assert_eq!((z_stolen.start, z_stolen.end, z_stolen.retries), (6 * z_mb + 512 * 1024, 7 * z_mb, 0));
        assert_eq!(z_pref.claim(), ClaimOutcome::Wait);
        for l_seg in &z_claimed[1..] {
            z_pref.complete_segment(l_seg.start);
        }
        assert_eq!(z_pref.claim(), ClaimOutcome::Wait, "尚有最后 1 片在途时仍应继续 Wait");
        z_pref.complete_segment(z_stolen.start);
        assert_eq!(z_pref.claim(), ClaimOutcome::Done, "全部分片完成后所有待命 worker 应获 Done 退出");
        assert!(z_pref.is_complete());

        // 4) 非连续已完成位图续传: 仅派发空洞区间, 绝不重下已完成分片, 且空洞仍按渐进步长切分.
        let mut z_bitmap = SegmentScheduler::new(
            16 * z_mb,
            SEGMENT_DOWNLOAD_CHUNK_SIZE,
            &[(0, 4 * z_mb), (8 * z_mb, 12 * z_mb)],
            0,
        );
        // [4M..8M) 4x1 MiB + [12M..13M) 1x1 MiB + [13M..16M) 6x512 KiB = 11 片.
        assert_eq!(z_bitmap.remaining_count(), 11);
        let mut z_gaps = Vec::new();
        while let ClaimOutcome::Segment(l_seg) = z_bitmap.claim() {
            assert!(
                (l_seg.start >= 4 * z_mb && l_seg.end <= 8 * z_mb)
                    || (l_seg.start >= 12 * z_mb && l_seg.end <= 16 * z_mb),
                "不得重下已完成区间: {:?}",
                l_seg
            );
            z_gaps.push(l_seg);
        }
        assert_eq!(z_gaps.len(), 11);
        for l_seg in z_gaps {
            z_bitmap.complete_segment(l_seg.start);
        }
        assert!(z_bitmap.is_complete());

        // 5) 单片零进展连续失败达到上限后置 aborted 停止派发, 且绝不误判完成.
        let mut z_fail = SegmentScheduler::new(8 * z_mb, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 0);
        for l_round in 0..=SEGMENT_MAX_RETRIES {
            let ClaimOutcome::Segment(l_seg) = z_fail.claim() else {
                panic!("未超重试上限前应可继续领取");
            };
            assert_eq!(l_seg.retries, l_round);
            let l_ok = z_fail.requeue_failed(l_seg.start, l_seg.start, "超时");
            assert_eq!(l_ok, l_round < SEGMENT_MAX_RETRIES);
        }
        assert_eq!(z_fail.claim(), ClaimOutcome::Done, "超限中止后不得再派发分片");
        assert!(!z_fail.is_complete());

        // 6) 区间合并与完整性数学证明 + F15 无 mtime 强制清空位图从 0 重下.
        let mut z_ranges = Vec::new();
        merge_range(&mut z_ranges, 8 * z_mb, 12 * z_mb);
        merge_range(&mut z_ranges, 0, 4 * z_mb);
        assert_eq!(contiguous_prefix(&z_ranges), 4 * z_mb);
        assert!(!ranges_cover_exact(&z_ranges, 12 * z_mb), "存在 [4M..8M) 空洞不得判定完整");
        merge_range(&mut z_ranges, 4 * z_mb, 8 * z_mb);
        assert_eq!(contiguous_prefix(&z_ranges), 12 * z_mb);
        assert!(ranges_cover_exact(&z_ranges, 12 * z_mb));

        let mut z_resume = TransferResume {
            offset: 4 * z_mb,
            source: Some((12 * z_mb, 1_700_000_000)),
            completed_ranges: vec![(0, 4 * z_mb), (8 * z_mb, 12 * z_mb)],
        };
        assert_eq!(z_resume.completed_bytes(), 8 * z_mb);
        // F15 红线: 远端无 mtime 时必须清空前缀与分片位图从 0 重下.
        assert_eq!(resume_offset(&mut z_resume, true, 12 * z_mb, None).unwrap(), 0);
        assert!(!z_resume.has_progress());
        assert!(z_resume.completed_ranges.is_empty());

        // O6 多路分段单路 2.5 MiB 在途预算与短读重算校验.
        assert_eq!(download_window_bounds_for_budget(true, SEGMENT_WORKER_INFLIGHT_BYTES, DOWNLOAD_MAX_NEGOTIATED_CHUNK), (6, 40));
        assert_eq!(download_window_bounds_for_budget(true, SEGMENT_WORKER_INFLIGHT_BYTES, DOWNLOAD_CHUNK), (8, 80));
        assert_eq!(download_window_bounds_for_budget(true, SEGMENT_WORKER_INFLIGHT_BYTES, 16 * 1024), (16, 160));
    }

    #[test]
    fn transfer_pool_core_load_balances_staggers_degrades_and_retires_aux() {
        use std::time::{Duration, Instant};

        #[derive(Clone)]
        struct FakeLink {
            closed: bool,
            active: usize,
            limit: usize,
            idle: usize,
            browse: usize,
        }

        let z_t0 = Instant::now();
        let mut z_pool: TransferPoolCore<FakeLink> = TransferPoolCore::default();
        assert_eq!(z_pool.max_allowed_conns, TRANSFER_POOL_MAX_CONNS);

        // 1) 首条专连按需单飞建连; 建连进行中并发请求获得 Wait, 避免重复并发认证.
        assert!(matches!(
            z_pool.plan_expand(1, z_t0, true, true, false),
            PoolExpandPlan::Expand(_, 0)
        ));
        assert!(matches!(
            z_pool.plan_expand(3, z_t0, true, true, false),
            PoolExpandPlan::Wait(_)
        ));
        z_pool.expanding = None;
        z_pool.publish(101, FakeLink { closed: false, active: 0, limit: 8, idle: 0, browse: 0 }, z_t0, 0);

        // 2) 单小任务 desired=1 时直接复用首条专连, 零额外连接开销.
        assert!(matches!(
            z_pool.plan_expand(1, z_t0 + Duration::from_secs(1), true, true, false),
            PoolExpandPlan::ReuseExisting
        ));

        // 3) 错峰保护: 距上次扩容 <200ms 返回 Stagger, 满 200ms 才允许扩容第 2 条.
        assert!(matches!(
            z_pool.plan_expand(3, z_t0 + Duration::from_millis(50), true, true, false),
            PoolExpandPlan::Stagger(d) if d >= Duration::from_millis(100)
        ));
        let z_t1 = z_t0 + TRANSFER_POOL_EXPAND_GAP;
        assert!(matches!(
            z_pool.plan_expand(3, z_t1, true, true, false),
            PoolExpandPlan::Expand(_, 0)
        ));
        z_pool.expanding = None;
        z_pool.publish(102, FakeLink { closed: false, active: 0, limit: 8, idle: 0, browse: 0 }, z_t1, 0);

        // 4) 第 3 条扩容遇限 (如 MaxStartups): 已有 >=1 条健康专连时立刻收敛 max_allowed_conns = 2 并记降级原因,
        // 不设冷却不反复撞击 fail2ban, 后续 desired=3 直接复用已有 2 条专连.
        let z_t2 = z_t1 + TRANSFER_POOL_EXPAND_GAP;
        assert!(matches!(
            z_pool.plan_expand(3, z_t2, true, true, false),
            PoolExpandPlan::Expand(_, 0)
        ));
        z_pool.expanding = None;
        assert!(z_pool.record_expand_failure(z_t2, 2, 0, 15, false, "MaxStartups".into()));
        assert_eq!(z_pool.max_allowed_conns, 2);
        assert_eq!(z_pool.degrade_reason.as_deref(), Some("MaxStartups"));
        assert!(z_pool.cooldown.is_none());
        assert!(matches!(
            z_pool.plan_expand(3, z_t2 + Duration::from_secs(1), true, true, false),
            PoolExpandPlan::ReuseExisting
        ));

        // 5) 负载均衡选路: 优先 !suspect、未排斥、未满额且真实忙负载最低的专连.
        z_pool.slots[0].payload.active = 2;
        z_pool.slots[1].payload.active = 0;
        let z_best = z_pool
            .pick_best(&[], |c| c.closed, |_, c| (c.active, c.limit, c.idle, c.browse))
            .expect("应选中负载更低的专连");
        assert_eq!(z_pool.slots[z_best].key, 102);
        // 显式排斥 102 时分散到 101.
        let z_disp = z_pool
            .pick_best(&[102], |c| c.closed, |_, c| (c.active, c.limit, c.idle, c.browse))
            .expect("排斥 102 后应选 101");
        assert_eq!(z_pool.slots[z_disp].key, 101);
        // 标记 102 可疑后自动避开, 优先健康 101.
        assert!(z_pool.mark_suspect(102));
        let z_healthy = z_pool
            .pick_best(&[], |c| c.closed, |_, c| (c.active, c.limit, c.idle, c.browse))
            .expect("应避开 suspect 连接");
        assert_eq!(z_pool.slots[z_healthy].key, 101);
        z_pool.clear_suspect(102, z_t2);

        // 6) 闲置辅助专连回收 (120s): 索引 0 主专连永久保留; 有 reserved 占用的辅助专连不回收;
        // 仅含空闲 idle_sftp (active == idle_count) 且无 reserved、闲置满 120s 的辅助专连被精确回收.
        z_pool.publish(103, FakeLink { closed: false, active: 1, limit: 8, idle: 1, browse: 0 }, z_t2, 0);
        z_pool.slots[0].payload.active = 0;
        z_pool.slots[0].last_used_at = z_t2;
        z_pool.slots[1].reserved = 1;
        z_pool.slots[1].last_used_at = z_t2;
        z_pool.slots[2].reserved = 0;
        z_pool.slots[2].last_used_at = z_t2;
        assert!(
            z_pool
                .drain_idle_aux(z_t2 + TRANSFER_POOL_IDLE_RETIRE - Duration::from_secs(1), |k| usize::from(k == 103), |c| c.active)
                .is_empty(),
            "未满 120s 不得提前回收辅助专连"
        );
        let z_retired_aux = z_pool.drain_idle_aux(
            z_t2 + TRANSFER_POOL_IDLE_RETIRE,
            |k| usize::from(k == 103),
            |c| c.active,
        );
        assert_eq!(z_retired_aux.len(), 1);
        assert_eq!(z_retired_aux[0].key, 103);
        assert_eq!(z_pool.slots.len(), 2, "主专连 101 与预留中的辅助专连 102 必须保留");

        // 7) 强关标记拦截新扩容; 礼貌退役摘除全部槽位并禁止后续发布.
        assert!(matches!(
            z_pool.plan_expand(2, z_t2, true, true, true),
            PoolExpandPlan::Fallback(_)
        ));
        let z_drained = z_pool.drain_all_for_retire();
        assert_eq!(z_drained.len(), 2);
        assert!(z_pool.retired);
        assert!(z_pool.slots.is_empty());
        assert!(matches!(
            z_pool.plan_expand(1, z_t2, true, true, false),
            PoolExpandPlan::Fallback(_)
        ));

        // 8) 对比首条专连失败 (无存活专连): 启用冷却退避并返回 false 交由调用方回退主连, 不误伤 max_allowed_conns.
        let mut z_empty_pool: TransferPoolCore<FakeLink> = TransferPoolCore::default();
        assert!(!z_empty_pool.record_expand_failure(z_t0, 0, 0, 15, false, "连接超时".into()));
        assert_eq!(z_empty_pool.max_allowed_conns, TRANSFER_POOL_MAX_CONNS);
        assert!(z_empty_pool.cooldown.is_some());
        assert!(matches!(
            z_empty_pool.plan_expand(1, z_t0 + Duration::from_secs(5), true, true, false),
            PoolExpandPlan::Fallback(_)
        ));
    }

    #[test]
    fn cancel_all_notifies_every_inflight_worker() {
        use std::collections::HashMap;
        use tokio::sync::oneshot;

        let mut z_cancels = HashMap::new();
        let mut z_rxs = Vec::new();
        for l_id in 0..3 {
            let (l_tx, l_rx) = oneshot::channel();
            z_cancels.insert(l_id, l_tx);
            z_rxs.push(l_rx);
        }
        cancel_all(&mut z_cancels);
        assert!(z_cancels.is_empty());
        for mut l_rx in z_rxs {
            assert!(l_rx.try_recv().is_ok(), "所有在途并发子任务均应收到取消信号");
        }
    }

    #[test]
    fn sample_transfer_speed_resets_without_underflow_on_rollback() {
        use crate::model::{AdminPassword, AuthMethod, Connection};
        use std::{collections::VecDeque, time::{Duration, Instant}};

        let z_t0 = Instant::now();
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
            created_at: z_t0,
            source: "user".into(),
            client: String::new(),
            kind: "upload".into(),
            label: "dir".into(),
            local: String::new(),
            started_at_ms: None,
            finished_at_ms: None,
            status: "running".into(),
            bytes: 0,
            total: Some(1_000_000),
            speed_bytes_per_sec: 500_000,
            last_progress_at: z_t0,
            speed_samples: VecDeque::from([(z_t0, 500_000)]),
            directory: true,
            files_done: 0,
            files_failed: 0,
            files_total: 4,
            current: String::new(),
            file_bytes: 0,
            file_total: 0,
            base_bytes: 0,
            transfer_diagnostics: None,
            transfer_retries: 0,
            last_transfer_error: None,
            via_main_link: false,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            exit_code: None,
            error: None,
            cancel: None,
        };
        // 模拟大文件部分上传后失败回退到 10_000 字节: 不应触发 u64 下溢, 而是重置采样窗口.
        let z_t1 = z_t0 + Duration::from_millis(500);
        sample_transfer_speed(&mut z_task, 10_000, z_t1);
        assert_eq!(z_task.speed_bytes_per_sec, 0);
        assert_eq!(z_task.speed_samples.len(), 1);
        assert_eq!(z_task.speed_samples[0].1, 10_000);

        // 后续正常增长恢复测速.
        let z_t2 = z_t1 + Duration::from_secs(1);
        sample_transfer_speed(&mut z_task, 110_000, z_t2);
        assert_eq!(z_task.speed_bytes_per_sec, 100_000);

        // 并发批状态恢复、原子进度累计与重试态覆盖建连期验证 (F12).
        let z_sync = std::sync::Arc::new(ParallelBatchSync::default());
        let z_w1 = z_sync.enter_worker();
        let z_w2 = z_sync.enter_worker();
        z_w1.set_retrying(true);
        assert!(!z_sync.all_retrying(), "尚有健康并发子任务时不应覆盖 running");
        z_w2.set_retrying(true);
        assert!(z_sync.all_retrying(), "全部并发子任务都在重试时应进入 retrying");
        z_w1.set_retrying(false);
        assert!(!z_sync.all_retrying());

        let z_shared_task = Arc::new(Mutex::new(z_task));
        z_w1.update_bytes(&z_shared_task, 40_000, true);
        z_w2.update_bytes(&z_shared_task, 25_000, true);
        assert_eq!(z_sync.inflight_bytes(), 65_000);
        assert_eq!(z_w1.take_accounted(), 40_000);
        assert_eq!(z_sync.inflight_bytes(), 25_000);
        drop(z_w2);
        assert_eq!(z_sync.inflight_bytes(), 0, "释放子任务进度器时必须精确回收剩余在途字节");
        drop(z_w1);

        let mut z_locked = z_shared_task.lock().unwrap();
        z_locked.status = "retrying".into();
        z_locked.speed_bytes_per_sec = 999_999;
        ensure_task_running_locked(&mut z_locked);
        assert_eq!(z_locked.status, "running");
        assert_eq!(z_locked.speed_bytes_per_sec, 0);
        assert!(z_locked.speed_samples.is_empty());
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
        assert!(!sftp_retryable(&z_disk_timeout), "本地写盘超时必须归类为不可重试错误");

        let z_net_reset = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset",
        ));
        assert!(sftp_retryable(&z_net_reset), "网络重置仍应归类为可重试错误");
    }

    #[test]
    fn r4_monitor_script_hoists_getconf_and_parse_degrades_without_params() {
        let z_loop_pos = MONITOR_SCRIPT.find("while :;").expect("监控脚本应包含采样主循环");
        let z_ps_pos = MONITOR_SCRIPT.find("getconf PAGESIZE").expect("监控脚本应采集 PAGESIZE");
        let z_ct_pos = MONITOR_SCRIPT.find("getconf CLK_TCK").expect("监控脚本应采集 CLK_TCK");
        assert!(z_ps_pos < z_loop_pos, "PAGESIZE 必须外提至 while 循环前仅执行一次");
        assert!(z_ct_pos < z_loop_pos, "CLK_TCK 必须外提至 while 循环前仅执行一次");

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
    fn r7_transfer_pool_transient_degrade_backs_off_and_recovers_while_auth_stays_capped() {
        use std::time::{Duration, Instant};

        #[derive(Clone)]
        struct DummyLink;

        let z_t0 = Instant::now();
        let mut z_pool: TransferPoolCore<DummyLink> = TransferPoolCore::default();
        z_pool.publish(1, DummyLink, z_t0, 0);

        // 第 1 次网络瞬态失败: 降级 120s, 未到期前复用已有连接, 到期允许单飞试探 +1.
        assert!(z_pool.record_expand_failure(z_t0, 1, 0, 15, false, "连接超时".into()));
        assert_eq!(z_pool.max_allowed_conns, 1);
        assert_eq!(z_pool.degrade_until, Some(z_t0 + Duration::from_secs(120)));
        assert!(matches!(
            z_pool.plan_expand(3, z_t0 + Duration::from_secs(119), true, true, false),
            PoolExpandPlan::ReuseExisting
        ));
        let z_t1 = z_t0 + Duration::from_secs(120);
        assert!(matches!(
            z_pool.plan_expand(3, z_t1, true, true, false),
            PoolExpandPlan::Expand(_, 0)
        ));
        z_pool.expanding = None;

        // 第 2 次失败 -> 300s 退避; 第 3 次失败 -> 600s 退避.
        assert!(z_pool.record_expand_failure(z_t1, 1, 0, 15, false, "连接超时".into()));
        assert_eq!(z_pool.degrade_until, Some(z_t1 + Duration::from_secs(300)));
        let z_t2 = z_t1 + Duration::from_secs(300);
        assert!(matches!(
            z_pool.plan_expand(3, z_t2, true, true, false),
            PoolExpandPlan::Expand(_, 0)
        ));
        z_pool.expanding = None;
        assert!(z_pool.record_expand_failure(z_t2, 1, 0, 15, false, "连接超时".into()));
        assert_eq!(z_pool.degrade_until, Some(z_t2 + Duration::from_secs(600)));

        // 到期试探成功发布新连接 -> 恢复 TRANSFER_POOL_MAX_CONNS 并清除降级状态.
        let z_t3 = z_t2 + Duration::from_secs(600);
        assert!(matches!(
            z_pool.plan_expand(3, z_t3, true, true, false),
            PoolExpandPlan::Expand(_, 0)
        ));
        z_pool.expanding = None;
        z_pool.publish(2, DummyLink, z_t3, 0);
        assert_eq!(z_pool.max_allowed_conns, TRANSFER_POOL_MAX_CONNS);
        assert!(z_pool.degrade_reason.is_none());
        assert!(z_pool.degrade_until.is_none());
        assert_eq!(z_pool.degrade_attempts, 0);

        // 认证拒连 (c_auth_rejected = true) 保持会话内持久收敛, 永不自动重试撞 fail2ban.
        assert!(z_pool.record_expand_failure(z_t3, 2, 0, 60, true, "传输连接认证失败".into()));
        assert_eq!(z_pool.max_allowed_conns, 2);
        assert!(z_pool.degrade_until.is_none());
        assert!(matches!(
            z_pool.plan_expand(3, z_t3 + Duration::from_secs(10_000), true, true, false),
            PoolExpandPlan::ReuseExisting
        ));
    }

    #[test]
    fn r12_channel_permit_drop_notifies_session_pool_notify() {
        let z_rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("应创建单线程运行时");
        z_rt.block_on(async {
            let z_link = Arc::new(SshLinkState::default());
            z_link.channel_quota.inner.lock().unwrap().limit = 1;
            let z_pool_notify = Arc::new(Notify::new());
            let z_permit = z_link
                .try_acquire_channel_with_notify(Some(z_pool_notify.clone()))
                .expect("首个配额应获取成功");
            assert!(z_link.try_acquire_channel_with_notify(Some(z_pool_notify.clone())).is_none());

            let z_wait = z_pool_notify.notified();
            tokio::pin!(z_wait);
            // 先完成注册再释放配额, 验证释放瞬间立刻唤醒会话级通知.
            z_wait.as_mut().enable();
            drop(z_permit);
            tokio::time::timeout(Duration::from_millis(200), z_wait)
                .await
                .expect("释放 ChannelPermit 后应立即唤醒 pool_channel_changed");
            assert!(z_link.try_acquire_channel_with_notify(None).is_some());
        });
    }

    #[test]
    fn opt1_segment_scheduler_try_claim_and_return_unstarted_preserves_retries() {
        let z_mb = 1024 * 1024u64;
        let mut z_sched = SegmentScheduler::new(12 * z_mb, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 0);
        // 12 MiB 按渐进切分: 9x1 MiB + 6x512 KiB = 15 片.
        assert_eq!(z_sched.remaining_count(), 15);
        let ClaimOutcome::Segment(z_s0) = z_sched.claim() else {
            panic!("应领到第 0 片");
        };
        assert_eq!((z_s0.start, z_s0.end), (0, z_mb));
        let z_prefetched = z_sched.try_claim().expect("待领分片 >2 时 try_claim 应非阻塞返回预领片");
        assert_eq!((z_prefetched.start, z_prefetched.end, z_prefetched.retries), (z_mb, 2 * z_mb, 0));

        // 归还未开始的预领片应放回队首且不消耗 retries.
        z_sched.return_unstarted(z_prefetched.start);
        let ClaimOutcome::Segment(z_reclaimed) = z_sched.claim() else {
            panic!("归还后的预领片应可立即重新领取");
        };
        assert_eq!((z_reclaimed.start, z_reclaimed.end, z_reclaimed.retries), (z_mb, 2 * z_mb, 0));

        // 连续预领直至仅剩最后 2 片: 第 13/14 片 (pending.len() <= 2) 严禁预领, 须由正常 claim() 领取.
        let mut z_inflight = vec![z_s0, z_reclaimed];
        while let Some(l_pf) = z_sched.try_claim() {
            z_inflight.push(l_pf);
        }
        assert_eq!(z_inflight.len(), 13, "最后 2 片尾片不得被 try_claim 预领");
        assert!(z_sched.try_claim().is_none(), "仅剩 <=2 片尾片时 try_claim 必须返回 None");
        let ClaimOutcome::Segment(z_tail1) = z_sched.claim() else { panic!("倒数第 2 片应可由 claim 领取"); };
        let ClaimOutcome::Segment(z_tail2) = z_sched.claim() else { panic!("最后 1 片应可由 claim 领取"); };
        assert_eq!((z_tail1.end - z_tail1.start, z_tail2.end - z_tail2.start), (512 * 1024, 512 * 1024));
        assert_eq!(z_sched.claim(), ClaimOutcome::Wait);
        for l_seg in z_inflight {
            z_sched.complete_segment(l_seg.start);
        }
        z_sched.complete_segment(z_tail1.start);
        z_sched.complete_segment(z_tail2.start);
        assert!(z_sched.is_complete());
    }

    #[test]
    fn opt3_adaptive_segment_cap_and_write_channel_cap() {
        assert_eq!(SEGMENT_WRITE_CHANNEL_CAP, 16);
        assert_eq!(adaptive_segment_cap(0), 3);
        assert_eq!(adaptive_segment_cap(1), 3);
        assert_eq!(adaptive_segment_cap(2), 2);
        assert_eq!(adaptive_segment_cap(3), 1);
        assert_eq!(adaptive_segment_cap(8), 1);
    }

    #[test]
    fn opt4_dir_scan_concurrent_downgrade_retries_all_affected_peers_once() {
        // 1) 同批首个目录虽在 in_flight==0 时派发, 但队列仍有兄弟目录且 max_conc>1, 必须标记为并发派发;
        //    即使兄弟目录先返回导致 in_flight 变空, 首目录遇句柄上限 Failure 仍会触发降并发重试.
        let z_first_concurrent = dir_scan_spawn_concurrent(0, 8, 2);
        let z_second_concurrent = dir_scan_spawn_concurrent(1, 8, 1);
        let z_third_concurrent = dir_scan_spawn_concurrent(2, 8, 0);
        assert!(z_first_concurrent && z_second_concurrent && z_third_concurrent);

        // 2) 多目录同时遇 Failure: 第 1 个降 z_max_conc=1 后, 同批已派发的第 2 个并发目录仍凭 l_concurrent=true 入队重试.
        let mut z_max_conc = 8usize;
        let mut z_retried = 0usize;
        for (l_spawned_concurrent, l_remaining_in_flight) in [
            (z_second_concurrent, 2usize),
            (z_third_concurrent, 1usize),
            (z_first_concurrent, 0usize),
        ] {
            let l_concurrent = l_spawned_concurrent || l_remaining_in_flight > 0;
            if l_concurrent {
                z_max_conc = 1;
                z_retried += 1;
            }
        }
        assert_eq!(z_max_conc, 1);
        assert_eq!(z_retried, 3);

        // 3) 降为单路串行 (max_conc==1) 后新派发的重试目录 spawned_concurrent=false 且 in_flight=0, 至多串行重试 1 次绝不死循环.
        assert!(!dir_scan_spawn_concurrent(0, z_max_conc, 2));
        // 4) 仅剩 1 个孤立目录时本身无并发兄弟, 不误判为并发失败.
        assert!(!dir_scan_spawn_concurrent(0, 8, 0));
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
    fn transfer_pool_busy_load_deducts_idle_and_reserves_atomically() {
        use std::time::Instant;

        #[derive(Clone)]
        struct MockSlot {
            closed: bool,
            active: usize,
            limit: usize,
            idle: usize,
            browse: usize,
        }

        let z_now = Instant::now();
        let mut z_pool: TransferPoolCore<MockSlot> = TransferPoolCore::default();

        // 1) 发布新专连时原子带上 reserved = 1: 真实忙负载立即可见为 1, 彻底消除并发 TOCTOU 撞车.
        z_pool.publish(201, MockSlot { closed: false, active: 0, limit: 8, idle: 0, browse: 0 }, z_now, 1);
        assert_eq!(z_pool.slots[0].reserved, 1);
        assert_eq!(TransferPoolCore::slot_busy_load(&z_pool.slots[0], 0, 0, 0), 1);

        // 2) 空闲 SFTP 仍占 channel_quota.active(): 扣减 idle_count 后真实忙负载为 0, 且即使 active == limit 也不误判满额.
        z_pool.slots[0].reserved = 0;
        z_pool.publish(202, MockSlot { closed: false, active: 1, limit: 1, idle: 1, browse: 0 }, z_now, 0);
        assert_eq!(TransferPoolCore::slot_busy_load(&z_pool.slots[1], 1, 1, 0), 0);

        // 3) 真实负载同为 0 时, pick_best 优先复用带空闲 SFTP 的专连 202 (0-RTT 复用), 而非无空闲通道的 201.
        let z_prefer_idle = z_pool
            .pick_best(&[], |c| c.closed, |_, c| (c.active, c.limit, c.idle, c.browse))
            .expect("同负载应优先带空闲 SFTP 专连");
        assert_eq!(z_pool.slots[z_prefer_idle].key, 202);

        // 4) 202 被原子占位 (reserved = 1) 后忙负载升至 1, 并发任务立刻改选空闲的 201 不撞车.
        z_pool.slots[1].reserved = 1;
        assert_eq!(TransferPoolCore::slot_busy_load(&z_pool.slots[1], 1, 1, 0), 1);
        let z_avoid_reserved = z_pool
            .pick_best(&[], |c| c.closed, |_, c| (c.active, c.limit, c.idle, c.browse))
            .expect("202 被占位后应选中空闲 201");
        assert_eq!(z_pool.slots[z_avoid_reserved].key, 201);

        // 5) 浏览会话占用计入 busy_load; 真正满额 (active >= limit && idle == 0) 排在未满额之后.
        z_pool.slots[0].payload = MockSlot { closed: false, active: 2, limit: 2, idle: 0, browse: 0 };
        z_pool.slots[1].reserved = 0;
        z_pool.slots[1].payload = MockSlot { closed: false, active: 2, limit: 2, idle: 1, browse: 1 };
        // 201: is_full=true, busy=2; 202: is_full=false (有 idle 可复用), busy=(2-1)+0+1=2.
        assert_eq!(TransferPoolCore::slot_busy_load(&z_pool.slots[1], 2, 1, 1), 2);
        let z_not_full = z_pool
            .pick_best(&[], |c| c.closed, |_, c| (c.active, c.limit, c.idle, c.browse))
            .expect("带空闲通道的未满额专连 202 应优先于真正满额的 201");
        assert_eq!(z_pool.slots[z_not_full].key, 202);
    }

    #[test]
    fn segment_scheduler_progressive_three_tier_split_and_tail_prefetch_gate() {
        let z_mb = 1024 * 1024u64;
        // 29.5 MiB 典型跨境测试文件: 验证 2 MiB -> 1 MiB -> 512 KiB 三段渐进全覆盖与尾 2 片禁预领.
        let z_total = 29 * z_mb + 512 * 1024;
        let mut z_sched = SegmentScheduler::new(z_total, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 0);
        let mut z_all = Vec::new();
        while let ClaimOutcome::Segment(l_seg) = z_sched.claim() {
            z_all.push(l_seg);
        }
        // [0..18M) 9x2 MiB + [18M..27M) 9x1 MiB + [27M..29.5M) 5x512 KiB = 23 片.
        assert_eq!(z_all.len(), 23);
        for (l_idx, l_seg) in z_all.iter().enumerate() {
            let l_len = l_seg.end - l_seg.start;
            if l_idx < 9 {
                assert_eq!(l_len, SEGMENT_DOWNLOAD_CHUNK_SIZE, "距末尾 >12 MiB 应为 2 MiB");
            } else if l_idx < 18 {
                assert_eq!(l_len, SEGMENT_MID_CHUNK_SIZE, "距末尾 3..=12 MiB 应为 1 MiB");
            } else {
                assert_eq!(l_len, SEGMENT_TAIL_CHUNK_SIZE, "距末尾 <=3 MiB 应为 512 KiB");
            }
        }
        let mut z_covered = Vec::new();
        for l_seg in &z_all {
            merge_range(&mut z_covered, l_seg.start, l_seg.end);
            z_sched.complete_segment(l_seg.start);
        }
        assert!(ranges_cover_exact(&z_covered, z_total));
        assert!(z_sched.is_complete());

        // 32 MiB 精确边界校验: 10x2 MiB + 9x1 MiB + 6x512 KiB = 25 片, 且 try_claim 严格在 pending == 2 时停领.
        let mut z_sched32 = SegmentScheduler::new(32 * z_mb, SEGMENT_DOWNLOAD_CHUNK_SIZE, &[], 0);
        assert_eq!(z_sched32.remaining_count(), 25);
        let mut z_prefetched_count = 0usize;
        while let Some(l_seg) = z_sched32.try_claim() {
            z_prefetched_count += 1;
            z_sched32.complete_segment(l_seg.start);
        }
        assert_eq!(z_prefetched_count, 23, "仅允许预领前 23 片, 最后 2 片 512 KiB 必须禁止预领");
        assert!(z_sched32.try_claim().is_none());
        let ClaimOutcome::Segment(z_last1) = z_sched32.claim() else { panic!("应领到倒数第 2 片"); };
        let ClaimOutcome::Segment(z_last2) = z_sched32.claim() else { panic!("应领到最后 1 片"); };
        assert_eq!((z_last1.start, z_last1.end), (31 * z_mb, 31 * z_mb + 512 * 1024));
        assert_eq!((z_last2.start, z_last2.end), (31 * z_mb + 512 * 1024, 32 * z_mb));
        z_sched32.complete_segment(z_last1.start);
        z_sched32.complete_segment(z_last2.start);
        assert!(z_sched32.is_complete());
    }

    #[test]
    fn adaptive_queue_seconds_bounds_for_lan_direct_proxy_and_default() {
        let z_eps = 1e-9;
        // 局域网 (5ms): 触及下界 0.4s / 0.5s.
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(5)), false) - 0.4).abs() < z_eps);
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(5)), true) - 0.5).abs() < z_eps);
        // 跨境直连 (220ms): 0.55s / 0.66s.
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(220)), false) - 0.55).abs() < z_eps);
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(220)), true) - 0.66).abs() < z_eps);
        // 高延迟代理 (600ms): 1.5s / 1.8s.
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(600)), false) - 1.5).abs() < z_eps);
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(600)), true) - 1.8).abs() < z_eps);
        // 极端高延迟抖动 (1500ms): 封顶 2.0s / 2.5s.
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(1500)), false) - 2.0).abs() < z_eps);
        assert!((adaptive_queue_seconds(Some(Duration::from_millis(1500)), true) - 2.5).abs() < z_eps);
        // 无采样缺省回退: 1.2s / 1.5s.
        assert!((adaptive_queue_seconds(None, false) - DOWNLOAD_QUEUE_SECONDS_DEFAULT).abs() < z_eps);
        assert!((adaptive_queue_seconds(None, true) - UPLOAD_QUEUE_SECONDS_DEFAULT).abs() < z_eps);
        // 上传硬顶 UPLOAD_WINDOW = 48 保持不变, 高速高 RTT 下绝不突破远端 2 MiB SSH 窗口保护.
        assert_eq!(UPLOAD_WINDOW, 48);
        let z_up_cap = transfer_target_window(
            UPLOAD_WINDOW,
            UPLOAD_WINDOW,
            8,
            8 * 1024 * 1024,
            Duration::from_secs(4),
            Some(20_000_000.0),
            UPLOAD_CHUNK,
            adaptive_queue_seconds(Some(Duration::from_millis(600)), true),
        );
        assert_eq!(z_up_cap, UPLOAD_WINDOW);
    }

    #[test]
    fn read_pipeline_500ms_asymmetric_ewma_brakes_fast_and_preserves_min_window() {
        use std::time::Instant;

        // 1) 非对称 EWMA 数学系数: 掉速 0.4/0.6 快刹, 回升 0.6/0.4 平稳.
        let z_drop = smooth_transfer_rate(Some(4_000_000.0), 200_000.0);
        assert!((z_drop - 1_720_000.0).abs() < 1e-6);
        let z_rise = smooth_transfer_rate(Some(1_000_000.0), 4_000_000.0);
        assert!((z_rise - 2_200_000.0).abs() < 1e-6);

        // 2) SftpReadPipeline 真实 500ms 采样周期 + 掉速 0.5-1.0s 快速压窗 + min_window 保底不崩窗.
        let z_t0 = Instant::now();
        let z_q = adaptive_queue_seconds(Some(Duration::from_millis(220)), false);
        let mut z_pipe = SftpReadPipeline::new(
            true,
            DOWNLOAD_DEDICATED_INFLIGHT_BYTES,
            DOWNLOAD_MAX_NEGOTIATED_CHUNK,
            z_t0,
            z_q,
        );
        z_pipe.window = z_pipe.max_window;
        assert_eq!(DOWNLOAD_RATE_SAMPLE, Duration::from_millis(500));

        // 首块到达于 t0 + 220ms: 重置采样起点, 避免将首 RTT 空白期混入样本.
        let z_t_first = z_t0 + Duration::from_millis(220);
        z_pipe.record_received_bytes(65_408, z_t_first);
        assert!(z_pipe.recent_rate.is_none());

        // 未满 500ms (499ms) 不触发采样; 满 500ms 采样到 4 MB/s 稳态.
        z_pipe.record_received_bytes(1_000_000, z_t_first + Duration::from_millis(499));
        assert!(z_pipe.recent_rate.is_none());
        let z_t_s1 = z_t_first + Duration::from_millis(500);
        z_pipe.record_received_bytes(1_000_000, z_t_s1);
        let z_rate_high = z_pipe.recent_rate.expect("满 500ms 应产出首个稳态速率");
        assert!((z_rate_high - 4_000_000.0).abs() < 1.0);
        let z_win_high = z_pipe.target_window(z_t_s1);
        assert_eq!(z_win_high, 37);

        // 突发丢包掉速至 200 KB/s: 单周期 500ms 即显著压窗, 1.0s 内快速收敛.
        let z_t_s2 = z_t_s1 + Duration::from_millis(500);
        z_pipe.record_received_bytes(100_000, z_t_s2);
        let z_win_brake1 = z_pipe.target_window(z_t_s2);
        assert!(z_win_brake1 < z_win_high / 2 + 2, "0.5s 掉速后应迅速压窗: {z_win_brake1} vs {z_win_high}");
        let z_t_s3 = z_t_s2 + Duration::from_millis(500);
        z_pipe.record_received_bytes(100_000, z_t_s3);
        let z_win_brake2 = z_pipe.target_window(z_t_s3);
        assert!(z_win_brake2 < z_win_brake1, "1.0s 持续低速应继续收窗: {z_win_brake2} vs {z_win_brake1}");

        // 极端骤降至 10 KB/s: 仍严守 min_window = 6 保底不崩窗.
        let mut z_t_cur = z_t_s3;
        for _ in 0..6 {
            z_t_cur += Duration::from_millis(500);
            z_pipe.record_received_bytes(5_000, z_t_cur);
        }
        assert_eq!(z_pipe.target_window(z_t_cur), z_pipe.min_window);
        assert_eq!(z_pipe.min_window, 6);
    }
}
