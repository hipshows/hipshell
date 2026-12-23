//! 单锁上下行硬泳道传输连接池与通道租约管理.
//!
//! 核心职责:
//! - 单一内部短临界区锁 `std::sync::Mutex<PoolInner>` 收拢槽位、双向负载计数、空闲 SFTP 通道队列、
//!   单飞扩容、低 `MaxSessions` 通道配额与退役生命周期 (绝不跨 `.await` 持锁, 与浏览面板/外层锁零耦合).
//! - TCP 级上下行硬泳道隔离: 总专连上限 `5`, 单向并发上限 `4` (留出对向硬泳道余量);
//!   `max_allowed > 1` 时严禁下载借用任何 `upload_busy > 0 || reserved_upload > 0` 的槽位;
//!   单连退化共连时实时上报 `degraded_shared` / `is_link_shared_bidirectional`, 供下载流压低在途预算保护上传 ACK.
//! - 对象安全 `PoolLinkHandle` + `LinkDialer` trait, 既可对接生产 `russh` 会话, 也可纯内存高覆盖单测.

use super::sftp::SftpClient;
use super::transport::TransferWriteStats;
use anyhow::{Error, Result};
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, watch};

/// 独立传输连接池总专连上限 (单向大文件并发上限 4, 始终保留至少 1 条对向硬泳道余量).
pub const TRANSFER_POOL_MAX_CONNS: usize = 5;
/// 单方向 (纯上传或纯下载) 独立传输连接并发上限.
pub const TRANSFER_SINGLE_DIR_MAX_CONNS: usize = 4;
/// 池内已有可用同向专连时等待其他任务单飞扩容或错峰的上限.
pub const TRANSFER_POOL_BUSY_WAIT_MAX: Duration = Duration::from_secs(3);
/// 辅助专连 (非 0 号主专连) 无占用闲置超过此时长后礼貌退役.
pub const TRANSFER_IDLE_AUX_TTL: Duration = Duration::from_secs(120);
/// 相邻专连扩容之间的最小错峰间隔, 避免突发建连触发 sshd `MaxStartups` 或 fail2ban.
pub const TRANSFER_POOL_EXPAND_GAP: Duration = Duration::from_millis(200);
/// 单条空闲 SFTP 通道缓存有效期, 过期通道不再复用并立即中止释放远端会话名额.
pub const TRANSFER_IDLE_CHANNEL_TTL: Duration = Duration::from_secs(60);
/// 单条专连最多缓存的空闲 SFTP 通道数 (5 条专连合计上限 20, 单连不占满默认 MaxSessions=10).
pub const TRANSFER_IDLE_CHANNELS_PER_LINK: usize = 4;
/// 单条专连默认并发 SFTP 通道配额上限 (低于 OpenSSH 默认 MaxSessions=10).
pub const LINK_DEFAULT_MAX_CHANNELS: usize = 8;
/// 主连接兜底通道并发上限 (允许 1 路上传 + 1 路下载并发且遇限额自动收紧至 1, 保护主终端带宽与 MaxSessions).
pub const FALLBACK_PRIMARY_MAX_CHANNELS: usize = 2;
/// 主连接兜底空闲 SFTP 通道短缓存有效期 (降低小文件逐个 open_sftp 开销, 结束后快速归还远端会话名额).
pub const FALLBACK_IDLE_CHANNEL_TTL: Duration = Duration::from_secs(15);
/// 单连退化双向共连时建议下载流压低的在途字节预算上限 (512 KiB), 保护上传 40 B `STATUS` ACK.
pub const SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP: usize = 512 * 1024;
/// 空池建立首条专连的建连超时上限.
pub const DIAL_FIRST_LINK_TIMEOUT: Duration = Duration::from_secs(30);
/// 池内已有存活专连时建立辅助专连的建连超时上限, 防止防火墙黑洞长期阻塞扩容.
pub const DIAL_AUX_LINK_TIMEOUT: Duration = Duration::from_secs(12);
/// 在既有专连上打开 SFTP 通道与握手的超时上限.
pub const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// 通道配额满额等待时的兜底唤醒间隔.
pub const CHANNEL_WAIT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// 遇 `ChannelOpenFailure` 释放空闲通道后的默认短退避间隔.
pub const CHANNEL_REFUSAL_BACKOFF: Duration = Duration::from_millis(300);
/// ECMP 劣质连接判定速率上限 (150 KiB/s): 仅实测低于此阈值且远慢于同向健康快连才踢除换端口.
pub const LEMON_MAX_BPS: u64 = 150 * 1024;
/// ECMP 劣质连接相对同向最快健康连接的速率倍数阈值 (慢于 5 倍以上).
pub const LEMON_PEER_RATIO: u64 = 5;
/// 同向健康快连速率样本有效期 (60s), 超期样本不再作为劣质连接判定基准.
pub const LEMON_SAMPLE_TTL: Duration = Duration::from_secs(60);

const MAX_CHANNEL_LIMIT_RETRIES: u32 = 4;
const MAX_DEAD_LINK_RETRIES: u32 = 4;

/// 对象安全异步 Future 统一别名.
pub type PoolFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

/// 传输方向硬泳道标识.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferLane {
    Upload,
    Download,
}

impl TransferLane {
    pub const fn opposite(self) -> Self {
        match self {
            Self::Upload => Self::Download,
            Self::Download => Self::Upload,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Upload => "上传",
            Self::Download => "下载",
        }
    }
}

/// 单条独立传输连接的静态/观测元数据.
#[derive(Clone, Debug)]
pub struct PoolLinkMeta {
    pub link_id: u64,
    pub via_proxy: bool,
    pub route_label: &'static str,
    pub remote_banner: String,
    pub supports_parallel_upload: bool,
    pub write_stats: Arc<TransferWriteStats>,
    pub max_channels: usize,
}

/// 连接池运行时配置 (生产直接用 `PoolConfig::default()`, 单测可注入极小间隔与上限加速覆盖).
#[derive(Clone, Debug)]
pub struct PoolConfig {
    pub max_conns: usize,
    pub single_dir_max_conns: usize,
    pub busy_wait_max: Duration,
    pub idle_aux_ttl: Duration,
    pub expand_gap: Duration,
    pub idle_channel_ttl: Duration,
    pub idle_channels_per_link: usize,
    pub dial_first_timeout: Duration,
    pub dial_aux_timeout: Duration,
    pub channel_open_timeout: Duration,
    pub channel_wait_retry_interval: Duration,
    pub channel_refusal_backoff: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_conns: TRANSFER_POOL_MAX_CONNS,
            single_dir_max_conns: TRANSFER_SINGLE_DIR_MAX_CONNS,
            busy_wait_max: TRANSFER_POOL_BUSY_WAIT_MAX,
            idle_aux_ttl: TRANSFER_IDLE_AUX_TTL,
            expand_gap: TRANSFER_POOL_EXPAND_GAP,
            idle_channel_ttl: TRANSFER_IDLE_CHANNEL_TTL,
            idle_channels_per_link: TRANSFER_IDLE_CHANNELS_PER_LINK,
            dial_first_timeout: DIAL_FIRST_LINK_TIMEOUT,
            dial_aux_timeout: DIAL_AUX_LINK_TIMEOUT,
            channel_open_timeout: CHANNEL_OPEN_TIMEOUT,
            channel_wait_retry_interval: CHANNEL_WAIT_RETRY_INTERVAL,
            channel_refusal_backoff: CHANNEL_REFUSAL_BACKOFF,
        }
    }
}

/// 连接池统一错误枚举 (挂在 `anyhow::Error` 内便于调用方透传或按类型精确匹配).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolError {
    Cancelled,
    Retired,
    ForceClosed,
    NoDistinctLink,
    ChannelOpenTimeout,
    LinkClosed,
    DialTimeout,
    DialFailed(String),
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("传输连接申请已取消"),
            Self::Retired => f.write_str("旧传输连接池已退役"),
            Self::ForceClosed => f.write_str("传输连接池已强制关闭"),
            Self::NoDistinctLink => f.write_str("暂无可分配的独立传输连接"),
            Self::ChannelOpenTimeout => f.write_str("打开 SFTP 通道超时"),
            Self::LinkClosed => f.write_str("独立传输连接已断开"),
            Self::DialTimeout => f.write_str("建立独立传输连接超时"),
            Self::DialFailed(reason) => write!(f, "建立独立传输连接失败: {reason}"),
        }
    }
}

impl std::error::Error for PoolError {}

/// 建连失败分类: 区分需持久收敛防 fail2ban 的拒连与可指数退避恢复的瞬态网络故障.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialErrorKind {
    Transient,
    AuthRejected,
    ConnectionLimit,
}

/// 供 `LinkDialer::dial_transfer_link` 可选返回的分类错误包装.
#[derive(Clone, Debug)]
pub struct PoolDialError {
    pub kind: DialErrorKind,
    pub message: String,
}

impl PoolDialError {
    pub fn transient(message: impl Into<String>) -> Self {
        Self {
            kind: DialErrorKind::Transient,
            message: message.into(),
        }
    }

    pub fn auth_rejected(message: impl Into<String>) -> Self {
        Self {
            kind: DialErrorKind::AuthRejected,
            message: message.into(),
        }
    }

    pub fn connection_limit(message: impl Into<String>) -> Self {
        Self {
            kind: DialErrorKind::ConnectionLimit,
            message: message.into(),
        }
    }
}

impl fmt::Display for PoolDialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PoolDialError {}

/// 供非 `russh` 实现或单元测试标记服务端 `MaxSessions` 通道限额拒绝 (`ChannelOpenFailure`).
#[derive(Clone, Debug)]
pub struct ChannelOpenLimitError {
    pub message: String,
}

impl ChannelOpenLimitError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ChannelOpenLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ChannelOpenLimitError {}

/// 判断错误是否源于外部取消信号.
pub fn is_pool_cancelled(err: &Error) -> bool {
    err.chain()
        .any(|cause| matches!(cause.downcast_ref::<PoolError>(), Some(PoolError::Cancelled)))
}

/// 判断错误是否为无可用额外独立专连 (多路 worker 可据此平滑按现有路数继续运行).
pub fn is_no_distinct_link(err: &Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<PoolError>(),
            Some(PoolError::NoDistinctLink)
        )
    })
}

/// 判断打开 SFTP 通道失败是否为服务端 `MaxSessions` / `ChannelOpenFailure` 限额拒绝.
pub fn is_channel_open_limit_error(err: &Error) -> bool {
    err.chain().any(|cause| {
        cause.is::<ChannelOpenLimitError>()
            || matches!(
                cause.downcast_ref::<russh::Error>(),
                Some(russh::Error::ChannelOpenFailure(_))
            )
    })
}

fn classify_dial_error(err: &Error) -> DialErrorKind {
    for cause in err.chain() {
        if let Some(dial_err) = cause.downcast_ref::<PoolDialError>() {
            return dial_err.kind;
        }
    }
    DialErrorKind::Transient
}

/// 对象安全的单条传输连接句柄: 统一封装生产 `russh` 会话与纯内存测试桩.
pub trait PoolLinkHandle: Send + Sync + 'static {
    fn meta(&self) -> &PoolLinkMeta;

    fn open_sftp(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>>;

    fn is_alive(&self) -> bool;

    /// 立即强制断开底层连接与套接字 (用于 `force_close` 或丢弃作废连接).
    fn force_close(&self);

    /// 礼貌断开连接 (在所有在途租约自然完成后由连接池调用, 默认回落 `force_close`).
    fn graceful_close(&self) {
        self.force_close();
    }

    /// 连接是否因长时间无下行报文需要在复用前执行一次轻量探活.
    fn needs_probe(&self) -> bool {
        false
    }

    /// 探活连接是否仍可达 (默认返回 `is_alive()`).
    fn probe_alive(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        let alive = self.is_alive();
        Box::pin(async move { alive })
    }
}

/// 对象安全的传输连接拨号器: 负责新建独立 SSH 传输连接并提供可选的主连接兜底.
pub trait LinkDialer: Send + Sync + 'static {
    fn dial_transfer_link(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>>;

    /// 当独立专连彻底无法建立 (例如当前认证方式不支持自动复用或对端拒连) 时返回主连接句柄平滑降级.
    fn fallback_primary_link(&self) -> Option<Arc<dyn PoolLinkHandle>> {
        None
    }

    /// 当前会话凭据是否具备自动拨号独立专连的能力 (如一次性交互认证时返回 `false`).
    fn can_dial_dedicated(&self) -> bool {
        true
    }
}

/// 单条槽位的观测快照 (供遥测与诊断报告使用).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolLinkSnapshot {
    pub link_id: u64,
    pub via_proxy: bool,
    pub route_label: &'static str,
    pub remote_banner: String,
    pub supports_parallel_upload: bool,
    pub upload_busy: usize,
    pub download_busy: usize,
    pub reserved_upload: usize,
    pub reserved_download: usize,
    pub idle_channels: usize,
    pub max_channels: usize,
    pub channel_limited: bool,
    pub suspect: bool,
    pub alive: bool,
    pub shared_bidirectional: bool,
}

/// 连接池整体观测快照 (供遥测与 `TransferReport` 报告池大小、并发度与路由).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSnapshot {
    pub active_links: usize,
    pub draining_links: usize,
    pub max_allowed_conns: usize,
    pub effective_max_conns: usize,
    pub max_download_workers: usize,
    pub max_upload_workers: usize,
    pub upload_busy_links: usize,
    pub download_busy_links: usize,
    pub total_upload_channels: usize,
    pub total_download_channels: usize,
    pub total_idle_channels: usize,
    pub expanding: bool,
    pub retired: bool,
    pub force_closed: bool,
    pub degrade_reason: Option<String>,
    pub route_label: Option<&'static str>,
    pub via_proxy: Option<bool>,
    pub links: Vec<PoolLinkSnapshot>,
}

// ============================================================================
// 内部单锁状态机
// ============================================================================

struct IdleChannel {
    sftp: Arc<dyn SftpClient>,
    returned_at: Instant,
}

struct LinkSlot {
    link: Arc<dyn PoolLinkHandle>,
    meta: PoolLinkMeta,
    upload_busy: usize,
    download_busy: usize,
    reserved_upload: usize,
    reserved_download: usize,
    idle_channels: VecDeque<IdleChannel>,
    max_channels: usize,
    channel_limited: bool,
    suspect: bool,
    retired: bool,
    last_download_sample: Option<(u64, Instant)>,
    last_upload_sample: Option<(u64, Instant)>,
    lemon: bool,
    last_used_at: Instant,
    shared_bidir: Arc<AtomicBool>,
}

impl LinkSlot {
    fn new(link: Arc<dyn PoolLinkHandle>, now: Instant) -> Self {
        let meta = link.meta().clone();
        let max_channels = if meta.max_channels == 0 {
            LINK_DEFAULT_MAX_CHANNELS
        } else {
            meta.max_channels
        };
        Self {
            link,
            meta,
            upload_busy: 0,
            download_busy: 0,
            reserved_upload: 0,
            reserved_download: 0,
            idle_channels: VecDeque::new(),
            max_channels,
            channel_limited: false,
            suspect: false,
            retired: false,
            last_download_sample: None,
            last_upload_sample: None,
            lemon: false,
            last_used_at: now,
            shared_bidir: Arc::new(AtomicBool::new(false)),
        }
    }

    fn sample_for_lane(&self, lane: TransferLane) -> Option<(u64, Instant)> {
        match lane {
            TransferLane::Download => self.last_download_sample,
            TransferLane::Upload => self.last_upload_sample,
        }
    }

    fn set_sample_for_lane(&mut self, lane: TransferLane, bytes_per_sec: u64, now: Instant) {
        match lane {
            TransferLane::Download => self.last_download_sample = Some((bytes_per_sec, now)),
            TransferLane::Upload => self.last_upload_sample = Some((bytes_per_sec, now)),
        }
    }

    fn upload_load(&self) -> usize {
        self.upload_busy.saturating_add(self.reserved_upload)
    }

    fn download_load(&self) -> usize {
        self.download_busy.saturating_add(self.reserved_download)
    }

    fn has_upload(&self) -> bool {
        self.upload_load() > 0
    }

    fn has_download(&self) -> bool {
        self.download_load() > 0
    }

    fn has_lane(&self, lane: TransferLane) -> bool {
        match lane {
            TransferLane::Upload => self.has_upload(),
            TransferLane::Download => self.has_download(),
        }
    }

    fn same_lane_load(&self, lane: TransferLane) -> usize {
        match lane {
            TransferLane::Upload => self.upload_load(),
            TransferLane::Download => self.download_load(),
        }
    }

    fn opposite_lane_load(&self, lane: TransferLane) -> usize {
        match lane {
            TransferLane::Upload => self.download_load(),
            TransferLane::Download => self.upload_load(),
        }
    }

    fn in_use_total(&self) -> usize {
        self.upload_load().saturating_add(self.download_load())
    }

    fn open_channels(&self) -> usize {
        self.in_use_total().saturating_add(self.idle_channels.len())
    }

    fn has_channel_capacity(&self) -> bool {
        !self.idle_channels.is_empty() || self.open_channels() < self.max_channels.max(1)
    }

    fn is_shared_bidirectional(&self) -> bool {
        self.has_upload() && self.has_download()
    }

    fn sync_shared_bidir(&self) {
        self.shared_bidir
            .store(self.is_shared_bidirectional(), Ordering::Release);
    }

    fn inc_busy(&mut self, lane: TransferLane) {
        match lane {
            TransferLane::Upload => self.upload_busy = self.upload_busy.saturating_add(1),
            TransferLane::Download => self.download_busy = self.download_busy.saturating_add(1),
        }
        self.sync_shared_bidir();
    }

    fn dec_busy(&mut self, lane: TransferLane) {
        match lane {
            TransferLane::Upload => self.upload_busy = self.upload_busy.saturating_sub(1),
            TransferLane::Download => self.download_busy = self.download_busy.saturating_sub(1),
        }
        self.sync_shared_bidir();
    }

    fn inc_reserved(&mut self, lane: TransferLane) {
        match lane {
            TransferLane::Upload => self.reserved_upload = self.reserved_upload.saturating_add(1),
            TransferLane::Download => {
                self.reserved_download = self.reserved_download.saturating_add(1)
            }
        }
        self.sync_shared_bidir();
    }

    fn dec_reserved(&mut self, lane: TransferLane) {
        match lane {
            TransferLane::Upload => self.reserved_upload = self.reserved_upload.saturating_sub(1),
            TransferLane::Download => {
                self.reserved_download = self.reserved_download.saturating_sub(1)
            }
        }
        self.sync_shared_bidir();
    }

    fn drain_idle_into(&mut self, out: &mut Vec<Arc<dyn SftpClient>>) -> usize {
        let count = self.idle_channels.len();
        while let Some(idle) = self.idle_channels.pop_front() {
            out.push(idle.sftp);
        }
        count
    }

    fn prune_idle(&mut self, now: Instant, ttl: Duration, out: &mut Vec<Arc<dyn SftpClient>>) {
        let mut keep = VecDeque::with_capacity(self.idle_channels.len());
        while let Some(idle) = self.idle_channels.pop_front() {
            let expired = now.saturating_duration_since(idle.returned_at) >= ttl;
            if self.suspect || self.retired || self.lemon || expired || idle.sftp.is_closed() {
                out.push(idle.sftp);
            } else {
                keep.push_back(idle);
            }
        }
        self.idle_channels = keep;
    }

    fn to_snapshot(&self) -> PoolLinkSnapshot {
        PoolLinkSnapshot {
            link_id: self.meta.link_id,
            via_proxy: self.meta.via_proxy,
            route_label: self.meta.route_label,
            remote_banner: self.meta.remote_banner.clone(),
            supports_parallel_upload: self.meta.supports_parallel_upload,
            upload_busy: self.upload_busy,
            download_busy: self.download_busy,
            reserved_upload: self.reserved_upload,
            reserved_download: self.reserved_download,
            idle_channels: self.idle_channels.len(),
            max_channels: self.max_channels,
            channel_limited: self.channel_limited,
            suspect: self.suspect,
            alive: self.link.is_alive(),
            shared_bidirectional: self.is_shared_bidirectional(),
        }
    }
}

struct CooldownState {
    until: Instant,
    reason: String,
    fails: u32,
}

/// 连接池内跨独立连接并行上传门控 3 的会话级实测结论.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParallelUploadSupport {
    /// 尚未执行门控 3 实测探针.
    Unknown,
    /// 门控 3 已证实服务端支持跨连接并发写同一远端临时文件.
    Verified,
    /// 门控 3 已证实服务端为隔离写句柄或明确不支持并发写, 本连接池后续直接走单流.
    Disabled(String),
}

struct PoolInner {
    slots: Vec<LinkSlot>,
    // 已从活跃池摘除 (优雅退役 / 失效替换) 但仍有在途租约的槽位, 待占用归零后自动调用 graceful_close().
    draining_slots: Vec<LinkSlot>,
    // 单飞扩容协调状态: 同一时刻至多 1 个建连在进行, 全程锁外执行.
    expanding: bool,
    expand_notify: Option<Arc<Notify>>,
    last_expand_at: Option<Instant>,
    // 池容量收敛与降级退避状态.
    max_allowed_conns: usize,
    degrade_reason: Option<String>,
    degrade_until: Option<Instant>,
    degrade_attempts: u32,
    cooldown: Option<CooldownState>,
    // 会话级并行上传门控 3 结论缓存.
    parallel_upload_support: ParallelUploadSupport,
    // 生命周期标记.
    retired: bool,
    force_closed: bool,
    // 主连接兜底通道的双向活跃计数、并发限额与单通道短缓存 (绝不关闭主 SSH 连接).
    fallback_link_id: Option<u64>,
    fallback_upload_busy: usize,
    fallback_download_busy: usize,
    fallback_opening: usize,
    fallback_max_channels: usize,
    fallback_idle_channel: Option<IdleChannel>,
    fallback_shared_bidir: Arc<AtomicBool>,
}

impl PoolInner {
    fn new(config: &PoolConfig) -> Self {
        Self {
            slots: Vec::new(),
            draining_slots: Vec::new(),
            expanding: false,
            expand_notify: None,
            last_expand_at: None,
            max_allowed_conns: config.max_conns.max(1),
            degrade_reason: None,
            degrade_until: None,
            degrade_attempts: 0,
            cooldown: None,
            parallel_upload_support: ParallelUploadSupport::Unknown,
            retired: false,
            force_closed: false,
            fallback_link_id: None,
            fallback_upload_busy: 0,
            fallback_download_busy: 0,
            fallback_opening: 0,
            fallback_max_channels: FALLBACK_PRIMARY_MAX_CHANNELS,
            fallback_idle_channel: None,
            fallback_shared_bidir: Arc::new(AtomicBool::new(false)),
        }
    }

    fn inc_fallback_busy(&mut self, lane: TransferLane) -> bool {
        match lane {
            TransferLane::Upload => {
                self.fallback_upload_busy = self.fallback_upload_busy.saturating_add(1);
            }
            TransferLane::Download => {
                self.fallback_download_busy = self.fallback_download_busy.saturating_add(1);
            }
        }
        let shared = self.fallback_upload_busy > 0 && self.fallback_download_busy > 0;
        self.fallback_shared_bidir.store(shared, Ordering::Release);
        shared
    }

    fn dec_fallback_busy(&mut self, lane: TransferLane) {
        match lane {
            TransferLane::Upload => {
                self.fallback_upload_busy = self.fallback_upload_busy.saturating_sub(1);
            }
            TransferLane::Download => {
                self.fallback_download_busy = self.fallback_download_busy.saturating_sub(1);
            }
        }
        let shared = self.fallback_upload_busy > 0 && self.fallback_download_busy > 0;
        self.fallback_shared_bidir.store(shared, Ordering::Release);
    }

    fn fallback_in_use(&self) -> usize {
        self.fallback_upload_busy
            .saturating_add(self.fallback_download_busy)
            .saturating_add(self.fallback_opening)
    }

    fn drain_fallback_idle(&mut self, to_abort: &mut Vec<Arc<dyn SftpClient>>) -> usize {
        if let Some(idle) = self.fallback_idle_channel.take() {
            to_abort.push(idle.sftp);
            1
        } else {
            0
        }
    }

    fn prune_fallback_idle(
        &mut self,
        now: Instant,
        idle_ttl: Duration,
        to_abort: &mut Vec<Arc<dyn SftpClient>>,
    ) {
        let ttl = idle_ttl.min(FALLBACK_IDLE_CHANNEL_TTL);
        let expired = self.fallback_idle_channel.as_ref().is_some_and(|idle| {
            idle.sftp.is_closed() || now.saturating_duration_since(idle.returned_at) >= ttl
        });
        if expired && let Some(stale) = self.fallback_idle_channel.take() {
            to_abort.push(stale.sftp);
        }
    }

    fn effective_max_conns(&self, config: &PoolConfig, now: Instant) -> usize {
        let cap = config.max_conns.max(1);
        let base = self.max_allowed_conns.clamp(1, cap);
        if self.degrade_until.is_some_and(|until| now >= until) {
            base.saturating_add(1).min(cap)
        } else {
            base
        }
    }

    fn max_download_workers(&self, config: &PoolConfig, now: Instant) -> usize {
        let max_allowed = self.effective_max_conns(config, now);
        let single_cap = config.single_dir_max_conns.min(max_allowed).max(1);
        if max_allowed <= 1 {
            return 1;
        }
        let active_upload_links = self
            .slots
            .iter()
            .filter(|s| !s.retired && !s.lemon && s.link.is_alive() && s.has_upload())
            .count();
        if active_upload_links == 0 {
            single_cap
        } else {
            max_allowed
                .saturating_sub(active_upload_links)
                .clamp(1, single_cap.min(3))
        }
    }

    fn max_upload_workers(&self, config: &PoolConfig, now: Instant) -> usize {
        let max_allowed = self.effective_max_conns(config, now);
        let single_cap = config.single_dir_max_conns.min(max_allowed).max(1);
        if max_allowed <= 1 {
            return 1;
        }
        let active_download_links = self
            .slots
            .iter()
            .filter(|s| !s.retired && !s.lemon && s.link.is_alive() && s.has_download())
            .count();
        if active_download_links == 0 {
            single_cap
        } else {
            max_allowed
                .saturating_sub(active_download_links)
                .clamp(1, single_cap)
        }
    }

    fn lane_worker_cap(&self, lane: TransferLane, config: &PoolConfig, now: Instant) -> usize {
        match lane {
            TransferLane::Download => self.max_download_workers(config, now),
            TransferLane::Upload => self.max_upload_workers(config, now),
        }
    }

    // 清理全部槽位中的过期/已关空闲 SFTP 通道与已死连接, 将需关闭对象归集由调用方在锁外释放.
    fn prune_all(
        &mut self,
        now: Instant,
        idle_ttl: Duration,
        to_abort: &mut Vec<Arc<dyn SftpClient>>,
    ) {
        let mut idx = 0;
        while idx < self.slots.len() {
            if !self.slots[idx].link.is_alive() {
                let mut dead = self.slots.remove(idx);
                dead.retired = true;
                dead.drain_idle_into(to_abort);
                if dead.in_use_total() > 0 {
                    self.draining_slots.push(dead);
                }
            } else {
                self.slots[idx].prune_idle(now, idle_ttl, to_abort);
                idx += 1;
            }
        }
        self.prune_fallback_idle(now, idle_ttl, to_abort);
    }

    fn pick_best_clean(
        &self,
        lane: TransferLane,
        exclude_primary: &[u64],
        exclude_temp: &[u64],
        allow_new_link: bool,
    ) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                !s.retired
                    && !s.lemon
                    && s.link.is_alive()
                    && s.opposite_lane_load(lane) == 0
                    && (allow_new_link || s.same_lane_load(lane) > 0)
                    && !exclude_primary.contains(&s.meta.link_id)
                    && !exclude_temp.contains(&s.meta.link_id)
            })
            .min_by_key(|(idx, s)| {
                (
                    s.suspect,
                    !s.has_channel_capacity(),
                    s.same_lane_load(lane),
                    s.idle_channels.is_empty(),
                    *idx,
                )
            })
            .map(|(idx, _)| idx)
    }

    fn pick_best_dirty(
        &self,
        lane: TransferLane,
        exclude_primary: &[u64],
        exclude_temp: &[u64],
    ) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                !s.retired
                    && !s.lemon
                    && s.link.is_alive()
                    && s.opposite_lane_load(lane) > 0
                    && !exclude_primary.contains(&s.meta.link_id)
                    && !exclude_temp.contains(&s.meta.link_id)
            })
            .min_by_key(|(idx, s)| {
                (
                    s.suspect,
                    !s.has_channel_capacity(),
                    s.in_use_total(),
                    s.idle_channels.is_empty(),
                    *idx,
                )
            })
            .map(|(idx, _)| idx)
    }

    fn publish_slot(
        &mut self,
        slot: LinkSlot,
        config: &PoolConfig,
        now: Instant,
        to_abort: &mut Vec<Arc<dyn SftpClient>>,
        to_close: &mut Vec<Arc<dyn PoolLinkHandle>>,
    ) {
        self.cooldown = None;
        let link_id = slot.meta.link_id;
        if let Some(pos) = self.slots.iter().position(|s| s.meta.link_id == link_id) {
            let mut replaced = std::mem::replace(&mut self.slots[pos], slot);
            replaced.retired = true;
            replaced.drain_idle_into(to_abort);
            if replaced.in_use_total() > 0 {
                self.draining_slots.push(replaced);
            } else {
                to_close.push(replaced.link);
            }
        } else {
            self.slots.push(slot);
        }

        // 瞬态网络降级到期试探扩容成功: 恢复完整连接池容量上限并清空历史降级计数.
        if self.degrade_until.is_some_and(|until| now >= until)
            || (self.degrade_until.is_some() && self.slots.len() > self.max_allowed_conns)
        {
            self.max_allowed_conns = config.max_conns.max(1);
            self.degrade_reason = None;
            self.degrade_until = None;
            self.degrade_attempts = 0;
        }
    }

    fn record_expand_failure(
        &mut self,
        now: Instant,
        prev_fails: u32,
        kind: DialErrorKind,
        reason: String,
    ) -> usize {
        let live_conns = self.slots.iter().filter(|s| s.link.is_alive()).count();
        if live_conns > 0 {
            self.max_allowed_conns = live_conns.max(1);
            self.degrade_reason = Some(reason);
            match kind {
                DialErrorKind::AuthRejected | DialErrorKind::ConnectionLimit => {
                    // 认证拒连或服务端连接数硬限制: 会话内持久收敛, 避免反复试探触发 fail2ban.
                    self.degrade_until = None;
                }
                DialErrorKind::Transient => {
                    self.degrade_attempts = self.degrade_attempts.saturating_add(1);
                    let backoff_secs = match self.degrade_attempts {
                        1 => 120,
                        2 => 300,
                        _ => 600,
                    };
                    self.degrade_until = Some(now + Duration::from_secs(backoff_secs));
                }
            }
        } else {
            let next_fails = prev_fails.saturating_add(1);
            let cooldown_secs = match kind {
                DialErrorKind::AuthRejected | DialErrorKind::ConnectionLimit => 60,
                DialErrorKind::Transient => match next_fails {
                    1 => 15,
                    2 => 30,
                    _ => 60,
                },
            };
            self.cooldown = Some(CooldownState {
                until: now + Duration::from_secs(cooldown_secs),
                reason,
                fails: next_fails,
            });
        }
        live_conns
    }

    fn clear_expanding(&mut self, expected: &Arc<Notify>) -> Option<Arc<Notify>> {
        if self
            .expand_notify
            .as_ref()
            .is_some_and(|n| Arc::ptr_eq(n, expected))
        {
            self.expanding = false;
            self.expand_notify.take()
        } else {
            None
        }
    }

    fn is_link_shared_bidirectional(&self, link_id: u64) -> bool {
        if let Some(slot) = self.slots.iter().find(|s| s.meta.link_id == link_id) {
            return slot.is_shared_bidirectional();
        }
        if let Some(slot) = self
            .draining_slots
            .iter()
            .find(|s| s.meta.link_id == link_id)
        {
            return slot.is_shared_bidirectional();
        }
        self.fallback_link_id == Some(link_id)
            && self.fallback_upload_busy > 0
            && self.fallback_download_busy > 0
    }

    // 统一判定在无干净非排斥槽位时是否允许退化共连:
    // - 只要池内仍有可用干净槽位或仍有扩容空间, 严禁借用对向忙碌槽位;
    // - 当池容量受限/降级至 slots.len() >= effective_max 且池内已无任何对向空闲槽位时,
    //   双向对称允许首路退化共连 (下载流自动实时感知 is_shared_bidirectional 压窗 <= 512 KiB 保护上传 ACK),
    //   避免 max_allowed 降级为 2/3/4 且上传占满槽位时下载被永久饿死.
    fn allow_degraded_dirty(
        &self,
        lane: TransferLane,
        effective_max: usize,
        require_distinct: bool,
        exclude_link_ids: &[u64],
    ) -> bool {
        let no_clean_anywhere = !self.slots.iter().any(|s| {
            !s.retired
                && !s.lemon
                && s.link.is_alive()
                && s.opposite_lane_load(lane) == 0
        });
        effective_max <= 1
            || (no_clean_anywhere
                && self.slots.len() >= effective_max
                && (!require_distinct || exclude_link_ids.is_empty()))
    }
}

struct PoolShared {
    dialer: Arc<dyn LinkDialer>,
    config: PoolConfig,
    inner: Mutex<PoolInner>,
    state_notify: Arc<Notify>,
    retired_tx: watch::Sender<bool>,
}

impl PoolShared {
    fn report_link_throughput_at(
        &self,
        link_id: u64,
        lane: TransferLane,
        bytes_per_sec: u64,
        now: Instant,
    ) -> bool {
        let mut to_abort = Vec::new();
        let mut to_graceful_close = Vec::new();
        let mut evicted = false;

        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if inner.retired || inner.force_closed {
                return false;
            }

            let Some(pos) = inner
                .slots
                .iter()
                .position(|s| s.meta.link_id == link_id && !s.retired && !s.lemon)
            else {
                return false;
            };

            inner.slots[pos].set_sample_for_lane(lane, bytes_per_sec, now);
            if !inner.slots[pos].link.is_alive() {
                return false;
            }

            // 严格防误杀: 仅当池内至少有 2 条存活健康连接, 本连 < 150 KiB/s,
            // 且存在同向 TTL 内健康快连样本 >= max(bytes_per_sec * 5, 150 KiB/s) 时才踢除.
            let live_count = inner
                .slots
                .iter()
                .filter(|s| !s.retired && !s.lemon && s.link.is_alive())
                .count();

            if live_count >= 2 && bytes_per_sec < LEMON_MAX_BPS {
                let fastest_peer_bps = inner
                    .slots
                    .iter()
                    .enumerate()
                    .filter(|(idx, s)| *idx != pos && !s.retired && !s.lemon && s.link.is_alive())
                    .filter_map(|(_, s)| s.sample_for_lane(lane))
                    .filter(|(_, sampled_at)| {
                        now.saturating_duration_since(*sampled_at) < LEMON_SAMPLE_TTL
                    })
                    .map(|(bps, _)| bps)
                    .max();

                let required_fast_bps = bytes_per_sec
                    .saturating_mul(LEMON_PEER_RATIO)
                    .max(LEMON_MAX_BPS);

                if fastest_peer_bps.is_some_and(|fastest| fastest >= required_fast_bps) {
                    let mut slot = inner.slots.remove(pos);
                    slot.lemon = true;
                    slot.retired = true;
                    slot.drain_idle_into(&mut to_abort);
                    if slot.in_use_total() > 0 {
                        inner.draining_slots.push(slot);
                    } else {
                        to_graceful_close.push(slot.link);
                    }
                    evicted = true;
                }
            }
        }

        abort_all(to_abort);
        graceful_close_all(to_graceful_close);
        if evicted {
            self.state_notify.notify_waiters();
        }
        evicted
    }
}

/// 单锁上下行硬泳道传输连接池句柄 (内部由 `Arc` 共享, 可低成本克隆).
#[derive(Clone)]
pub struct TransferPool {
    shared: Arc<PoolShared>,
}

impl fmt::Debug for TransferPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferPool")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl TransferPool {
    /// 使用默认生产参数 (`TRANSFER_POOL_MAX_CONNS = 5`, `TRANSFER_SINGLE_DIR_MAX_CONNS = 4`) 创建连接池.
    pub fn new(dialer: Arc<dyn LinkDialer>) -> Self {
        Self::with_config(dialer, PoolConfig::default())
    }

    /// 使用自定义配置创建连接池 (如测试单连退化、零错峰间隔、短 TTL).
    pub fn with_config(dialer: Arc<dyn LinkDialer>, mut config: PoolConfig) -> Self {
        config.max_conns = config.max_conns.max(1);
        config.single_dir_max_conns = config.single_dir_max_conns.clamp(1, config.max_conns);
        let (retired_tx, _) = watch::channel(false);
        let inner = PoolInner::new(&config);
        Self {
            shared: Arc::new(PoolShared {
                dialer,
                config,
                inner: Mutex::new(inner),
                state_notify: Arc::new(Notify::new()),
                retired_tx,
            }),
        }
    }

    /// 返回当前生效的连接池配置.
    pub fn config(&self) -> &PoolConfig {
        &self.shared.config
    }

    /// 申请指定泳道的 SFTP 通道租约 (优先同向干净空闲连接与 0-RTT 空闲通道复用, 必要时按泳道配额单飞扩容).
    pub async fn acquire_channel(
        &self,
        lane: TransferLane,
        cancel: &watch::Receiver<bool>,
    ) -> Result<ChannelLease> {
        self.acquire_channel_internal(lane, &[], false, cancel)
            .await
    }

    /// 申请落在与 `exclude_link_ids` 互异 TCP 连接上的 SFTP 通道租约, 供多路分段下载与多路并行上传使用.
    pub async fn acquire_distinct_channel(
        &self,
        lane: TransferLane,
        exclude_link_ids: &[u64],
        cancel: &watch::Receiver<bool>,
    ) -> Result<ChannelLease> {
        self.acquire_channel_internal(lane, exclude_link_ids, true, cancel)
            .await
    }

    /// 返回当前允许的最大下载分段 worker 路数:
    /// - 无活跃上传时为 `min(TRANSFER_SINGLE_DIR_MAX_CONNS, max_allowed)`;
    /// - 一旦存在活跃上传, 自动退让为 `max_allowed.saturating_sub(active_upload_links).clamp(1, single_cap.min(3))` (`max_allowed == 1` 时为 `1`).
    pub fn max_download_workers(&self) -> usize {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        inner.max_download_workers(&self.shared.config, Instant::now())
    }

    /// 返回当前允许的最大上传多路并行 worker 路数:
    /// - 无活跃下载时为 `min(TRANSFER_SINGLE_DIR_MAX_CONNS, max_allowed)`;
    /// - 一旦存在活跃下载, 精确返回 `max_allowed.saturating_sub(active_download_links).clamp(1, single_cap)` (`max_allowed == 1` 时为 `1`).
    pub fn max_upload_workers(&self) -> usize {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        inner.max_upload_workers(&self.shared.config, Instant::now())
    }

    /// 上报指定专连在指定方向上的近期实测吞吐速率 (bytes/s), 触发 ECMP 劣质连接自动踢除换端口检测.
    ///
    /// 严防误杀: 仅当池内至少有 2 条存活连接、本连实测速率 `< LEMON_MAX_BPS` (`150 KiB/s`)
    /// 且存在另一条同向 `LEMON_SAMPLE_TTL` (`60s`) 内健康快连样本 `>= max(5x, LEMON_MAX_BPS)` 时才移出活跃池并礼貌排空关闭.
    pub fn report_link_throughput(&self, link_id: u64, lane: TransferLane, bytes_per_sec: u64) {
        self.shared
            .report_link_throughput_at(link_id, lane, bytes_per_sec, Instant::now());
    }

    /// 等待连接池状态变化 (如连接归还、劣质连接踢除、扩容完成) 或超时, 供后台动态扩路避免忙等轮询.
    ///
    /// 严格先 `pin! + enable()` 注册 `state_notify` 再进入 `tokio::select!`, 杜绝唤醒丢失与忙等:
    /// - 外部取消或连接池已退役/强关时返回 `false`;
    /// - 收到状态变更通知或到达 `timeout` 时返回 `true`.
    pub async fn wait_for_pool_change(
        &self,
        cancel: &watch::Receiver<bool>,
        timeout: Duration,
    ) -> bool {
        if is_cancelled(cancel) || self.is_retired() {
            return false;
        }
        let mut cancel_rx = cancel.clone();
        let mut retired_rx = self.shared.retired_tx.subscribe();
        let state_notified = self.shared.state_notify.notified();
        tokio::pin!(state_notified);
        state_notified.as_mut().enable();

        if is_cancelled(&cancel_rx) || self.is_retired() {
            return false;
        }

        tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => false,
            _ = wait_watch_true(&mut retired_rx) => false,
            _ = &mut state_notified => true,
            _ = tokio::time::sleep(timeout) => true,
        }
    }

    /// 实时查询指定连接当前是否处于上下行双向共连状态 (供正在运行的下载流动态压低在途预算至 `<= 512 KiB`).
    pub fn is_link_shared_bidirectional(&self, link_id: u64) -> bool {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        inner.is_link_shared_bidirectional(link_id)
    }

    /// 结合当前池内通道限额与主连接兜底状态计算建议的小文件并发数 (主连兜底或低 `MaxSessions` 单连下自动收敛至 1).
    pub fn recommended_small_file_concurrency(&self, default_concurrency: usize) -> usize {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let has_live_dedicated = inner.slots.iter().any(|s| s.link.is_alive());
        let in_fallback_primary = !has_live_dedicated
            && (!self.shared.dialer.can_dial_dedicated()
                || inner.cooldown.as_ref().is_some_and(|c| now < c.until)
                || inner.fallback_in_use() > 0
                || inner.fallback_idle_channel.is_some());
        if in_fallback_primary {
            return 1;
        }
        let effective_max = inner.effective_max_conns(&self.shared.config, now);
        if effective_max <= 1
            && inner
                .slots
                .iter()
                .any(|s| s.link.is_alive() && (s.channel_limited || s.max_channels <= 1))
        {
            return 1;
        }
        let min_channels = inner
            .slots
            .iter()
            .filter(|s| s.link.is_alive())
            .map(|s| s.max_channels.max(1))
            .min()
            .unwrap_or(LINK_DEFAULT_MAX_CHANNELS);
        default_concurrency
            .min(min_channels.saturating_mul(effective_max).max(1))
            .max(1)
    }

    /// 后台预热 1 条独立传输专连 (幂等且遵循单飞锁, 池内已有存活专连或已退役时立即返回 `Ok(())`).
    pub async fn warm_one(&self) -> Result<()> {
        let mut retired_rx = self.shared.retired_tx.subscribe();
        loop {
            let mut to_abort = Vec::new();
            let action = {
                let mut inner = self
                    .shared
                    .inner
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                inner.prune_all(now, self.shared.config.idle_channel_ttl, &mut to_abort);

                if inner.retired
                    || inner.force_closed
                    || !self.shared.dialer.can_dial_dedicated()
                    || !inner.slots.is_empty()
                {
                    WarmAction::Done
                } else if let Some(notify) = inner.expand_notify.clone() {
                    WarmAction::Wait(notify)
                } else if let Some(cool) = inner.cooldown.as_ref()
                    && now < cool.until
                {
                    WarmAction::Done
                } else {
                    let notify = Arc::new(Notify::new());
                    let prev_fails = inner.cooldown.as_ref().map_or(0, |c| c.fails);
                    inner.expanding = true;
                    inner.expand_notify = Some(notify.clone());
                    inner.last_expand_at = Some(now);
                    WarmAction::Dial { notify, prev_fails }
                }
            };
            abort_all(to_abort);

            match action {
                WarmAction::Done => return Ok(()),
                WarmAction::Wait(notify) => {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let still_expanding = {
                        let inner = self
                            .shared
                            .inner
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        !inner.retired
                            && !inner.force_closed
                            && inner.expanding
                            && inner
                                .expand_notify
                                .as_ref()
                                .is_some_and(|n| Arc::ptr_eq(n, &notify))
                    };
                    if !still_expanding {
                        continue;
                    }
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut retired_rx) => return Ok(()),
                        _ = &mut notified => {}
                    }
                }
                WarmAction::Dial { notify, prev_fails } => {
                    let guard = ExpandGuard::new(self.shared.clone(), notify.clone());
                    let dial_timeout = self.shared.config.dial_first_timeout;
                    let dial_res = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut retired_rx) => return Ok(()),
                        res = tokio::time::timeout(dial_timeout, self.shared.dialer.dial_transfer_link()) => res,
                    };
                    match dial_res {
                        Ok(Ok(link)) if link.is_alive() => {
                            let mut to_abort = Vec::new();
                            let mut to_close = Vec::new();
                            let mut close_new = false;
                            let notify_to_wake;
                            {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if inner.retired || inner.force_closed {
                                    close_new = true;
                                } else {
                                    let now = Instant::now();
                                    let slot = LinkSlot::new(link.clone(), now);
                                    inner.publish_slot(
                                        slot,
                                        &self.shared.config,
                                        now,
                                        &mut to_abort,
                                        &mut to_close,
                                    );
                                }
                                notify_to_wake = inner.clear_expanding(&notify);
                            }
                            guard.disarm();
                            abort_all(to_abort);
                            graceful_close_all(to_close);
                            if close_new {
                                link.force_close();
                            }
                            if let Some(n) = notify_to_wake {
                                n.notify_waiters();
                            }
                            self.shared.state_notify.notify_waiters();
                            return Ok(());
                        }
                        Ok(Ok(_dead_link)) => {
                            let reason = PoolError::LinkClosed.to_string();
                            {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                inner.record_expand_failure(
                                    Instant::now(),
                                    prev_fails,
                                    DialErrorKind::Transient,
                                    reason,
                                );
                            }
                            drop(guard);
                            return Err(PoolError::LinkClosed.into());
                        }
                        Ok(Err(err)) => {
                            let kind = classify_dial_error(&err);
                            {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                inner.record_expand_failure(
                                    Instant::now(),
                                    prev_fails,
                                    kind,
                                    format!("{err:#}"),
                                );
                            }
                            drop(guard);
                            return Err(err);
                        }
                        Err(_) => {
                            {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                inner.record_expand_failure(
                                    Instant::now(),
                                    prev_fails,
                                    DialErrorKind::Transient,
                                    PoolError::DialTimeout.to_string(),
                                );
                            }
                            drop(guard);
                            return Err(PoolError::DialTimeout.into());
                        }
                    }
                }
            }
        }
    }

    /// 优雅退役连接池 (切代理/重连切换前调用):
    /// 不再分配新通道, 立即清理全部空闲通道与无占用连接; 仍在运行中的租约平稳完成后自动断开底层连接.
    pub fn retire_graceful(&self) {
        let mut to_abort = Vec::new();
        let mut to_graceful_close = Vec::new();
        let expand_notify;
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.retired = true;
            expand_notify = inner.expand_notify.clone();
            let slots = std::mem::take(&mut inner.slots);
            for mut slot in slots {
                slot.retired = true;
                slot.drain_idle_into(&mut to_abort);
                if slot.in_use_total() == 0 {
                    to_graceful_close.push(slot.link);
                } else {
                    inner.draining_slots.push(slot);
                }
            }
            inner.drain_fallback_idle(&mut to_abort);
        }
        let _ = self.shared.retired_tx.send(true);
        abort_all(to_abort);
        graceful_close_all(to_graceful_close);
        if let Some(n) = expand_notify {
            n.notify_waiters();
        }
        self.shared.state_notify.notify_waiters();
    }

    /// 强制关闭连接池: 立即唤醒全部等待者并强关所有专连 (含退役排空中的连接) 与全部空闲通道.
    pub fn force_close(&self) {
        let mut to_abort = Vec::new();
        let mut to_force_close = Vec::new();
        let expand_notify;
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.retired = true;
            inner.force_closed = true;
            expand_notify = inner.expand_notify.clone();
            let slots = std::mem::take(&mut inner.slots);
            let draining = std::mem::take(&mut inner.draining_slots);
            for mut slot in slots.into_iter().chain(draining.into_iter()) {
                slot.retired = true;
                slot.shared_bidir.store(false, Ordering::Release);
                slot.drain_idle_into(&mut to_abort);
                to_force_close.push(slot.link);
            }
            inner.drain_fallback_idle(&mut to_abort);
        }
        let _ = self.shared.retired_tx.send(true);
        abort_all(to_abort);
        force_close_all(to_force_close);
        if let Some(n) = expand_notify {
            n.notify_waiters();
        }
        self.shared.state_notify.notify_waiters();
    }

    /// 定时巡检回收过期空闲 SFTP 通道、失效连接与超时空闲的辅助专连 (保留 0 号主专连).
    pub fn retire_idle_aux(&self) -> usize {
        self.retire_idle_aux_at(Instant::now())
    }

    /// 按指定时钟基准执行空闲辅连与过期空闲通道回收 (便于确定性单元测试).
    pub fn retire_idle_aux_at(&self, now: Instant) -> usize {
        let mut to_abort = Vec::new();
        let mut to_graceful_close = Vec::new();
        let retired_count;
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let before_slots = inner.slots.len();
            inner.prune_all(now, self.shared.config.idle_channel_ttl, &mut to_abort);
            let dead_removed = before_slots.saturating_sub(inner.slots.len());

            let mut aux_removed = 0usize;
            let mut idx = 1usize;
            while idx < inner.slots.len() {
                let idle_too_long = inner.slots[idx].in_use_total() == 0
                    && now.saturating_duration_since(inner.slots[idx].last_used_at)
                        >= self.shared.config.idle_aux_ttl;
                if idle_too_long {
                    let mut slot = inner.slots.remove(idx);
                    slot.retired = true;
                    slot.drain_idle_into(&mut to_abort);
                    to_graceful_close.push(slot.link);
                    aux_removed += 1;
                } else {
                    idx += 1;
                }
            }
            retired_count = dead_removed.saturating_add(aux_removed);
        }
        let had_changes = !to_abort.is_empty() || !to_graceful_close.is_empty() || retired_count > 0;
        abort_all(to_abort);
        graceful_close_all(to_graceful_close);
        if had_changes {
            self.shared.state_notify.notify_waiters();
        }
        retired_count
    }

    /// 捕获指定专连上的低 `MaxSessions` / `ChannelOpenFailure`:
    /// 立即清空该连空闲 SFTP 通道释放远端名额, 将该连 `max_channels` 收紧至当前在途占用数 (至少为 1), 并唤醒等待者.
    /// 返回收敛后的 `max_channels` (若该连已不在池中则返回 0).
    pub fn on_link_open_channel_limit(&self, link_id: u64) -> usize {
        self.on_link_open_channel_limit_detail(link_id).0
    }

    fn on_link_open_channel_limit_detail(&self, link_id: u64) -> (usize, usize, usize) {
        let mut to_abort = Vec::new();
        let (new_limit, drained_idle, other_in_use) = {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = inner.slots.iter_mut().find(|s| s.meta.link_id == link_id) {
                let drained = slot.drain_idle_into(&mut to_abort);
                let in_use = slot.in_use_total();
                slot.max_channels = slot.max_channels.min(in_use.max(1));
                slot.channel_limited = true;
                (slot.max_channels, drained, in_use)
            } else {
                (0, 0, 0)
            }
        };
        abort_all(to_abort);
        self.shared.state_notify.notify_waiters();
        (new_limit, drained_idle, other_in_use)
    }

    /// 将指定专连标记为可疑 (下次复用前强制探活) 并立即丢弃其全部空闲 SFTP 通道.
    pub fn mark_link_suspect(&self, link_id: u64) {
        let mut to_abort = Vec::new();
        let changed = {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = inner.slots.iter_mut().find(|s| s.meta.link_id == link_id) {
                slot.suspect = true;
                slot.drain_idle_into(&mut to_abort);
                true
            } else {
                false
            }
        };
        abort_all(to_abort);
        if changed {
            self.shared.state_notify.notify_waiters();
        }
    }

    /// 查询当前连接池的并行上传门控 3 实测结论缓存.
    pub fn parallel_upload_support(&self) -> ParallelUploadSupport {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .parallel_upload_support
            .clone()
    }

    /// 门控 3 通过后记录本连接池支持并行上传 (若已被显式禁用则保持禁用).
    pub fn mark_parallel_upload_verified(&self) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(inner.parallel_upload_support, ParallelUploadSupport::Unknown) {
            inner.parallel_upload_support = ParallelUploadSupport::Verified;
        }
    }

    /// 门控 3 证实服务端存在隔离写句柄或拒绝并发写后, 会话内禁用并行上传防止重复探针重置.
    pub fn disable_parallel_upload(&self, reason: impl Into<String>) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !matches!(
            inner.parallel_upload_support,
            ParallelUploadSupport::Disabled(_)
        ) {
            inner.parallel_upload_support = ParallelUploadSupport::Disabled(reason.into());
        }
    }

    pub fn is_retired(&self) -> bool {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retired
    }

    pub fn is_force_closed(&self) -> bool {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .force_closed
    }

    /// 零分配快速判断池内是否存在活跃或排空中的独立传输专连 (供高频进度回调判定主连兜底态).
    pub fn has_dedicated_links(&self) -> bool {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        !inner.slots.is_empty() || !inner.draining_slots.is_empty()
    }

    /// 导出连接池实时快照, 供遥测与诊断报告读取.
    pub fn snapshot(&self) -> PoolSnapshot {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let links: Vec<PoolLinkSnapshot> = inner.slots.iter().map(LinkSlot::to_snapshot).collect();
        let upload_busy_links = links
            .iter()
            .filter(|l| l.alive && (l.upload_busy + l.reserved_upload) > 0)
            .count();
        let download_busy_links = links
            .iter()
            .filter(|l| l.alive && (l.download_busy + l.reserved_download) > 0)
            .count();
        let total_upload_channels = links.iter().map(|l| l.upload_busy).sum();
        let total_download_channels = links.iter().map(|l| l.download_busy).sum();
        let total_idle_channels = links.iter().map(|l| l.idle_channels).sum();
        let first_link = links.first();
        PoolSnapshot {
            active_links: links.len(),
            draining_links: inner.draining_slots.len(),
            max_allowed_conns: inner.max_allowed_conns,
            effective_max_conns: inner.effective_max_conns(&self.shared.config, now),
            max_download_workers: inner.max_download_workers(&self.shared.config, now),
            max_upload_workers: inner.max_upload_workers(&self.shared.config, now),
            upload_busy_links,
            download_busy_links,
            total_upload_channels,
            total_download_channels,
            total_idle_channels,
            expanding: inner.expanding,
            retired: inner.retired,
            force_closed: inner.force_closed,
            degrade_reason: inner.degrade_reason.clone(),
            route_label: first_link.map(|l| l.route_label),
            via_proxy: first_link.map(|l| l.via_proxy),
            links,
        }
    }

    // ------------------------------------------------------------------------
    // 核心单锁选路 + 扩池 + 开通道状态机
    // ------------------------------------------------------------------------

    async fn acquire_channel_internal(
        &self,
        lane: TransferLane,
        exclude_link_ids: &[u64],
        require_distinct: bool,
        cancel: &watch::Receiver<bool>,
    ) -> Result<ChannelLease> {
        let mut cancel_rx = cancel.clone();
        let mut retired_rx = self.shared.retired_tx.subscribe();
        let mut busy_wait_deadline: Option<tokio::time::Instant> = None;
        let mut expand_wait_timed_out = false;
        let mut temp_exclude: Vec<u64> = Vec::new();
        let mut channel_refusals: u32 = 0;
        let mut dead_link_retries: u32 = 0;

        loop {
            if is_cancelled(&cancel_rx) {
                return Err(PoolError::Cancelled.into());
            }

            // 在加锁决策前先注册 state_notify 监听队列:
            // 若 plan_acquire_step 返回 WaitState, 既杜绝丢唤醒, 又消除与 plan_acquire_step 脱节的二次复检忙等循环.
            let state_notified = self.shared.state_notify.notified();
            tokio::pin!(state_notified);
            state_notified.as_mut().enable();

            let mut to_abort = Vec::new();
            let plan = self.plan_acquire_step(
                lane,
                exclude_link_ids,
                &mut temp_exclude,
                require_distinct,
                expand_wait_timed_out,
                &mut to_abort,
            );
            abort_all(to_abort);

            match plan {
                AcquirePlan::Error(err) => return Err(err.into()),
                AcquirePlan::ImmediateLease(lease) => return Ok(lease),

                AcquirePlan::WaitExpand {
                    notify,
                    has_clean_fallback,
                } => {
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    // 先 enable() 再加锁复检 expanding, 彻底杜绝 Notify 丢唤醒.
                    notified.as_mut().enable();
                    let still_expanding = {
                        let inner = self
                            .shared
                            .inner
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        !inner.retired
                            && !inner.force_closed
                            && inner.expanding
                            && inner
                                .expand_notify
                                .as_ref()
                                .is_some_and(|n| Arc::ptr_eq(n, &notify))
                    };
                    if !still_expanding {
                        continue;
                    }
                    if has_clean_fallback {
                        let deadline = *busy_wait_deadline.get_or_insert_with(|| {
                            tokio::time::Instant::now() + self.shared.config.busy_wait_max
                        });
                        if tokio::time::Instant::now() >= deadline {
                            expand_wait_timed_out = true;
                            continue;
                        }
                        tokio::select! {
                            biased;
                            _ = wait_watch_true(&mut cancel_rx) => return Err(PoolError::Cancelled.into()),
                            _ = wait_watch_true(&mut retired_rx) => continue,
                            _ = &mut notified => {}
                            _ = tokio::time::sleep_until(deadline) => {
                                expand_wait_timed_out = true;
                            }
                        }
                    } else {
                        // 尚无可用干净槽位时必须等待正在进行的扩容完成或失败收敛, 严禁提前超时破坏硬泳道隔离.
                        tokio::select! {
                            biased;
                            _ = wait_watch_true(&mut cancel_rx) => return Err(PoolError::Cancelled.into()),
                            _ = wait_watch_true(&mut retired_rx) => continue,
                            _ = &mut notified => {}
                        }
                    }
                }

                AcquirePlan::Stagger {
                    delay,
                    has_clean_fallback,
                } => {
                    if has_clean_fallback {
                        let deadline = *busy_wait_deadline.get_or_insert_with(|| {
                            tokio::time::Instant::now() + self.shared.config.busy_wait_max
                        });
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining < delay {
                            expand_wait_timed_out = true;
                            continue;
                        }
                    }
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut cancel_rx) => return Err(PoolError::Cancelled.into()),
                        _ = wait_watch_true(&mut retired_rx) => continue,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }

                AcquirePlan::WaitState => {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut cancel_rx) => return Err(PoolError::Cancelled.into()),
                        _ = wait_watch_true(&mut retired_rx) => continue,
                        _ = &mut state_notified => {}
                        _ = tokio::time::sleep(self.shared.config.channel_wait_retry_interval) => {}
                    }
                }

                AcquirePlan::DoExpand {
                    notify,
                    prev_fails,
                    has_live,
                } => {
                    let guard = ExpandGuard::new(self.shared.clone(), notify.clone());
                    let dial_timeout = if has_live {
                        self.shared.config.dial_aux_timeout
                    } else {
                        self.shared.config.dial_first_timeout
                    };
                    let dial_res = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut cancel_rx) => return Err(PoolError::Cancelled.into()),
                        _ = wait_watch_true(&mut retired_rx) => continue,
                        res = tokio::time::timeout(dial_timeout, self.shared.dialer.dial_transfer_link()) => res,
                    };

                    match dial_res {
                        Ok(Ok(link)) if link.is_alive() => {
                            let meta = link.meta().clone();
                            let excluded_new =
                                require_distinct && exclude_link_ids.contains(&meta.link_id);
                            let mut to_abort = Vec::new();
                            let mut to_close = Vec::new();
                            let mut rejected_retired = None;
                            let mut reserved_guard = None;
                            let notify_to_wake;
                            {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                if inner.force_closed {
                                    rejected_retired = Some(PoolError::ForceClosed);
                                } else if inner.retired {
                                    rejected_retired = Some(PoolError::Retired);
                                } else {
                                    let now = Instant::now();
                                    let mut slot = LinkSlot::new(link.clone(), now);
                                    if !excluded_new {
                                        // 发布瞬间原子预占该新连, 杜绝其他等待者抢走新连并立刻阻止对向泳道侵入.
                                        slot.inc_reserved(lane);
                                        reserved_guard = Some(ReserveGuard::new(
                                            self.shared.clone(),
                                            meta.link_id,
                                            lane,
                                        ));
                                    }
                                    inner.publish_slot(
                                        slot,
                                        &self.shared.config,
                                        now,
                                        &mut to_abort,
                                        &mut to_close,
                                    );
                                }
                                notify_to_wake = inner.clear_expanding(&notify);
                            }
                            guard.disarm();
                            abort_all(to_abort);
                            graceful_close_all(to_close);
                            if let Some(n) = notify_to_wake {
                                n.notify_waiters();
                            }
                            self.shared.state_notify.notify_waiters();

                            if let Some(err) = rejected_retired {
                                link.force_close();
                                return Err(err.into());
                            }
                            if excluded_new {
                                return Err(PoolError::NoDistinctLink.into());
                            }
                            let reserve = reserved_guard.expect("新发布槽位必须持有预占守卫");
                            match self
                                .open_on_reserved_slot(
                                    lane,
                                    link,
                                    meta,
                                    false,
                                    None,
                                    reserve,
                                    &mut cancel_rx,
                                    &mut retired_rx,
                                )
                                .await?
                            {
                                OpenOutcome::Lease(lease) => return Ok(lease),
                                OpenOutcome::RetryLimit {
                                    link_id,
                                    err,
                                    drained_idle,
                                    other_in_use,
                                } => {
                                    self.handle_channel_limit_retry(
                                        lane,
                                        link_id,
                                        err,
                                        drained_idle,
                                        other_in_use,
                                        exclude_link_ids,
                                        &mut temp_exclude,
                                        &mut channel_refusals,
                                        &mut cancel_rx,
                                        &mut retired_rx,
                                    )
                                    .await?;
                                }
                                OpenOutcome::RetryDeadLink => {
                                    dead_link_retries += 1;
                                    if dead_link_retries > MAX_DEAD_LINK_RETRIES {
                                        return Err(PoolError::LinkClosed.into());
                                    }
                                }
                            }
                        }
                        Ok(Ok(_dead_link)) => {
                            let reason = PoolError::LinkClosed.to_string();
                            let live = {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                inner.record_expand_failure(
                                    Instant::now(),
                                    prev_fails,
                                    DialErrorKind::Transient,
                                    reason,
                                )
                            };
                            drop(guard);
                            if live == 0 && self.shared.dialer.fallback_primary_link().is_none() {
                                return Err(PoolError::LinkClosed.into());
                            }
                        }
                        Ok(Err(err)) => {
                            let kind = classify_dial_error(&err);
                            let reason = format!("{err:#}");
                            let live = {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                inner.record_expand_failure(Instant::now(), prev_fails, kind, reason)
                            };
                            drop(guard);
                            if live == 0 && self.shared.dialer.fallback_primary_link().is_none() {
                                return Err(err);
                            }
                        }
                        Err(_) => {
                            let reason = PoolError::DialTimeout.to_string();
                            let live = {
                                let mut inner = self
                                    .shared
                                    .inner
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                inner.record_expand_failure(
                                    Instant::now(),
                                    prev_fails,
                                    DialErrorKind::Transient,
                                    reason,
                                )
                            };
                            drop(guard);
                            if live == 0 && self.shared.dialer.fallback_primary_link().is_none() {
                                return Err(PoolError::DialTimeout.into());
                            }
                        }
                    }
                }

                AcquirePlan::UseReserved {
                    link,
                    meta,
                    needs_probe,
                    popped_idle,
                    reserve,
                } => {
                    match self
                        .open_on_reserved_slot(
                            lane,
                            link,
                            meta,
                            needs_probe,
                            popped_idle,
                            reserve,
                            &mut cancel_rx,
                            &mut retired_rx,
                        )
                        .await?
                    {
                        OpenOutcome::Lease(lease) => return Ok(lease),
                        OpenOutcome::RetryLimit {
                            link_id,
                            err,
                            drained_idle,
                            other_in_use,
                        } => {
                            self.handle_channel_limit_retry(
                                lane,
                                link_id,
                                err,
                                drained_idle,
                                other_in_use,
                                exclude_link_ids,
                                &mut temp_exclude,
                                &mut channel_refusals,
                                &mut cancel_rx,
                                &mut retired_rx,
                            )
                            .await?;
                        }
                        OpenOutcome::RetryDeadLink => {
                            dead_link_retries += 1;
                            if dead_link_retries > MAX_DEAD_LINK_RETRIES {
                                return Err(PoolError::LinkClosed.into());
                            }
                        }
                    }
                }

                AcquirePlan::FallbackPrimary { reason } => {
                    if let Some(lease) = self
                        .acquire_on_fallback_primary(
                            lane,
                            exclude_link_ids,
                            require_distinct,
                            reason,
                            &mut cancel_rx,
                            &mut retired_rx,
                        )
                        .await?
                    {
                        return Ok(lease);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_acquire_step(
        &self,
        lane: TransferLane,
        exclude_link_ids: &[u64],
        temp_exclude: &mut Vec<u64>,
        require_distinct: bool,
        expand_wait_timed_out: bool,
        to_abort: &mut Vec<Arc<dyn SftpClient>>,
    ) -> AcquirePlan {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if inner.force_closed {
            return AcquirePlan::Error(PoolError::ForceClosed);
        }
        if inner.retired {
            return AcquirePlan::Error(PoolError::Retired);
        }

        let now = Instant::now();
        inner.prune_all(now, self.shared.config.idle_channel_ttl, to_abort);

        let effective_max = inner.effective_max_conns(&self.shared.config, now);
        let lane_cap = inner.lane_worker_cap(lane, &self.shared.config, now);
        let my_active_links = inner
            .slots
            .iter()
            .filter(|s| !s.retired && !s.lemon && s.link.is_alive() && s.has_lane(lane))
            .count();
        let my_clean_active_links = inner
            .slots
            .iter()
            .filter(|s| {
                !s.retired
                    && !s.lemon
                    && s.link.is_alive()
                    && s.has_lane(lane)
                    && s.opposite_lane_load(lane) == 0
            })
            .count();
        let allow_new_link = my_clean_active_links < lane_cap;

        let mut best_clean =
            inner.pick_best_clean(lane, exclude_link_ids, temp_exclude, allow_new_link);
        if best_clean.is_none() && !temp_exclude.is_empty() {
            temp_exclude.clear();
            best_clean =
                inner.pick_best_clean(lane, exclude_link_ids, temp_exclude, allow_new_link);
        }

        // 1) 已有完全空闲、健康、无对向占用且有通道余量的干净槽位 -> 直接选用 (含 0-RTT 空闲通道快路径).
        if let Some(idx) = best_clean {
            let slot = &inner.slots[idx];
            if !slot.suspect && slot.same_lane_load(lane) == 0 && slot.has_channel_capacity() {
                return self.claim_slot_locked(&mut inner, idx, lane, now);
            }
        }

        // 2) 判断是否具备并需要触发单飞扩容:
        //    - 空池首连必扩;
        //    - 无干净非排斥槽位时必扩;
        //    - 现有干净槽均忙/满额/可疑, 且本泳道尚未达 lane_cap 时扩建新专连摊平负载.
        let can_dial = self.shared.dialer.can_dial_dedicated();
        let has_slot_room = inner.slots.len() < effective_max;
        let lane_can_grow = my_active_links == 0 || my_active_links < lane_cap;
        let in_empty_cooldown = inner.slots.is_empty()
            && inner.cooldown.as_ref().is_some_and(|c| now < c.until)
            && self.shared.dialer.fallback_primary_link().is_some();
        // 只有具备通道余量的干净槽才可作为 busy_wait_max 超时后的即时复用兜底.
        let has_clean_fallback = !require_distinct
            && best_clean.is_some_and(|idx| inner.slots[idx].has_channel_capacity());
        let allow_expand = can_dial
            && has_slot_room
            && lane_can_grow
            && !in_empty_cooldown
            && !(expand_wait_timed_out && has_clean_fallback);

        let want_expand = inner.slots.is_empty()
            || best_clean.is_none()
            || best_clean.is_some_and(|idx| {
                let s = &inner.slots[idx];
                s.suspect || s.same_lane_load(lane) > 0 || !s.has_channel_capacity()
            });

        if allow_expand && want_expand {
            if let Some(notify) = inner.expand_notify.clone() {
                return AcquirePlan::WaitExpand {
                    notify,
                    has_clean_fallback,
                };
            }
            if !inner.slots.is_empty()
                && let Some(last) = inner.last_expand_at
                && !self.shared.config.expand_gap.is_zero()
            {
                let earliest = last + self.shared.config.expand_gap;
                if now < earliest {
                    return AcquirePlan::Stagger {
                        delay: earliest.saturating_duration_since(now),
                        has_clean_fallback,
                    };
                }
            }
            let prev_fails = inner.cooldown.as_ref().map_or(0, |c| c.fails);
            let has_live = !inner.slots.is_empty();
            let notify = Arc::new(Notify::new());
            inner.expanding = true;
            inner.expand_notify = Some(notify.clone());
            inner.last_expand_at = Some(now);
            return AcquirePlan::DoExpand {
                notify,
                prev_fails,
                has_live,
            };
        }

        // 3) 无法或无需继续扩容, 但存在干净同向槽位 -> 复用该槽 (满额时等待同槽或池内通道释放).
        if let Some(idx) = best_clean {
            if inner.slots[idx].has_channel_capacity() {
                return self.claim_slot_locked(&mut inner, idx, lane, now);
            }
            return AcquirePlan::WaitState;
        }

        // 4) 空池且无法拨号 (不支持重复认证或处于建连冷却期) -> 尝试主连接平滑兜底.
        if inner.slots.is_empty() {
            let reason = if !can_dial {
                "当前认证方式不能自动建立独立传输连接".to_owned()
            } else if let Some(cool) = inner.cooldown.as_ref() {
                cool.reason.clone()
            } else {
                "独立传输连接池为空".to_owned()
            };
            return AcquirePlan::FallbackPrimary { reason };
        }

        // 5) 池内已有活跃专连但无干净非排斥槽位: 严格判定是否允许单连退化共连.
        let allow_degraded_dirty =
            inner.allow_degraded_dirty(lane, effective_max, require_distinct, exclude_link_ids);

        if allow_degraded_dirty {
            let mut best_dirty = inner.pick_best_dirty(lane, exclude_link_ids, temp_exclude);
            if best_dirty.is_none() && !temp_exclude.is_empty() {
                temp_exclude.clear();
                best_dirty = inner.pick_best_dirty(lane, exclude_link_ids, temp_exclude);
            }
            if let Some(idx) = best_dirty {
                if inner.slots[idx].has_channel_capacity() {
                    return self.claim_slot_locked(&mut inner, idx, lane, now);
                }
                return AcquirePlan::WaitState;
            }
        }

        if require_distinct {
            return AcquirePlan::Error(PoolError::NoDistinctLink);
        }

        // 存在并发扩容中 (例如因临时条件未达) 或对向占满受限池且禁止借用 -> 等待状态变化唤醒.
        if let Some(notify) = inner.expand_notify.clone() {
            return AcquirePlan::WaitExpand {
                notify,
                has_clean_fallback: false,
            };
        }
        AcquirePlan::WaitState
    }

    fn claim_slot_locked(
        &self,
        inner: &mut PoolInner,
        idx: usize,
        lane: TransferLane,
        now: Instant,
    ) -> AcquirePlan {
        let slot = &mut inner.slots[idx];
        let needs_probe = slot.suspect || slot.link.needs_probe();
        let popped_idle = if !slot.suspect {
            slot.idle_channels.pop_back().map(|idle| idle.sftp)
        } else {
            None
        };

        if !needs_probe
            && popped_idle
                .as_ref()
                .is_some_and(|sftp| !sftp.is_closed())
        {
            let sftp = popped_idle.expect("已确认存在可用空闲 SFTP 通道");
            slot.inc_busy(lane);
            slot.last_used_at = now;
            let degraded_shared = slot.is_shared_bidirectional();
            let shared_bidir = Arc::clone(&slot.shared_bidir);
            let meta = slot.meta.clone();
            return AcquirePlan::ImmediateLease(ChannelLease {
                shared: self.shared.clone(),
                sftp,
                meta,
                lane,
                degraded_shared,
                shared_bidir,
                reused_idle: true,
                fallback_primary: false,
                healthy: AtomicBool::new(true),
                released: AtomicBool::new(false),
            });
        }

        slot.inc_reserved(lane);
        if !slot.suspect {
            slot.last_used_at = now;
        }
        let link = slot.link.clone();
        let meta = slot.meta.clone();
        let reserve = ReserveGuard::new(self.shared.clone(), meta.link_id, lane);
        AcquirePlan::UseReserved {
            link,
            meta,
            needs_probe,
            popped_idle,
            reserve,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_on_reserved_slot(
        &self,
        lane: TransferLane,
        link: Arc<dyn PoolLinkHandle>,
        meta: PoolLinkMeta,
        needs_probe: bool,
        mut popped_idle: Option<Arc<dyn SftpClient>>,
        reserve: ReserveGuard,
        cancel_rx: &mut watch::Receiver<bool>,
        retired_rx: &mut watch::Receiver<bool>,
    ) -> Result<OpenOutcome> {
        if needs_probe {
            let probed = tokio::select! {
                biased;
                _ = wait_watch_true(cancel_rx) => {
                    if let Some(sftp) = popped_idle.take() {
                        sftp.abort();
                    }
                    return Err(PoolError::Cancelled.into());
                }
                _ = wait_watch_true(retired_rx) => {
                    if let Some(sftp) = popped_idle.take() {
                        sftp.abort();
                    }
                    return Err(self.retired_error().into());
                }
                ok = link.probe_alive() => ok,
            };

            if !probed {
                if let Some(sftp) = popped_idle.take() {
                    sftp.abort();
                }
                drop(reserve);
                self.remove_dead_link(meta.link_id);
                return Ok(OpenOutcome::RetryDeadLink);
            }

            if let Some(sftp) = popped_idle.take() {
                if !sftp.is_closed() {
                    return self.promote_reserved_to_lease(reserve, meta, lane, sftp, true, true);
                }
                sftp.abort();
            } else {
                let mut inner = self
                    .shared
                    .inner
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(slot) = inner
                    .slots
                    .iter_mut()
                    .find(|s| s.meta.link_id == meta.link_id)
                {
                    slot.suspect = false;
                    slot.last_used_at = Instant::now();
                }
            }
        } else if let Some(sftp) = popped_idle.take() {
            // popped_idle 仅在已关闭时才落入此处, 立即中止并重开.
            sftp.abort();
        }

        let open_res = tokio::select! {
            biased;
            _ = wait_watch_true(cancel_rx) => return Err(PoolError::Cancelled.into()),
            _ = wait_watch_true(retired_rx) => return Err(self.retired_error().into()),
            res = tokio::time::timeout(self.shared.config.channel_open_timeout, link.open_sftp()) => res,
        };

        match open_res {
            Ok(Ok(sftp)) => {
                if sftp.is_closed() {
                    sftp.abort();
                    drop(reserve);
                    if !link.is_alive() {
                        self.remove_dead_link(meta.link_id);
                        return Ok(OpenOutcome::RetryDeadLink);
                    }
                    self.mark_link_suspect(meta.link_id);
                    return Err(PoolError::LinkClosed.into());
                }
                self.promote_reserved_to_lease(reserve, meta, lane, sftp, false, false)
            }
            Ok(Err(err)) if link.is_alive() && is_channel_open_limit_error(&err) => {
                // 先释放预占计数再收紧通道上限, 确保 in_use_total 精确反映其余在途通道数.
                drop(reserve);
                let (_, drained_idle, other_in_use) =
                    self.on_link_open_channel_limit_detail(meta.link_id);
                Ok(OpenOutcome::RetryLimit {
                    link_id: meta.link_id,
                    err,
                    drained_idle,
                    other_in_use,
                })
            }
            Ok(Err(err)) => {
                drop(reserve);
                if !link.is_alive() {
                    self.remove_dead_link(meta.link_id);
                    return Ok(OpenOutcome::RetryDeadLink);
                }
                if super::sftp::is_sftp_subsystem_unavailable(&err) {
                    self.remove_unused_link_gracefully(meta.link_id);
                } else {
                    self.mark_link_suspect(meta.link_id);
                }
                Err(err)
            }
            Err(_) => {
                drop(reserve);
                self.mark_link_suspect(meta.link_id);
                Err(PoolError::ChannelOpenTimeout.into())
            }
        }
    }

    fn promote_reserved_to_lease(
        &self,
        reserve: ReserveGuard,
        meta: PoolLinkMeta,
        lane: TransferLane,
        sftp: Arc<dyn SftpClient>,
        reused_idle: bool,
        clear_suspect: bool,
    ) -> Result<OpenOutcome> {
        let now = Instant::now();
        let outcome = {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if inner.force_closed {
                Err(PoolError::ForceClosed)
            } else if inner.retired {
                Err(PoolError::Retired)
            } else if let Some(slot) = inner
                .slots
                .iter_mut()
                .find(|s| s.meta.link_id == meta.link_id && s.link.is_alive())
            {
                slot.dec_reserved(lane);
                slot.inc_busy(lane);
                slot.last_used_at = now;
                if clear_suspect {
                    slot.suspect = false;
                }
                let degraded_shared = slot.is_shared_bidirectional();
                let shared_bidir = Arc::clone(&slot.shared_bidir);
                reserve.disarm();
                Ok(ChannelLease {
                    shared: self.shared.clone(),
                    sftp: sftp.clone(),
                    meta,
                    lane,
                    degraded_shared,
                    shared_bidir,
                    reused_idle,
                    fallback_primary: false,
                    healthy: AtomicBool::new(true),
                    released: AtomicBool::new(false),
                })
            } else {
                Err(PoolError::LinkClosed)
            }
        };

        match outcome {
            Ok(lease) => {
                self.shared.state_notify.notify_waiters();
                Ok(OpenOutcome::Lease(lease))
            }
            Err(PoolError::LinkClosed) => {
                sftp.abort();
                drop(reserve);
                Ok(OpenOutcome::RetryDeadLink)
            }
            Err(err) => {
                sftp.abort();
                drop(reserve);
                Err(err.into())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_channel_limit_retry(
        &self,
        lane: TransferLane,
        link_id: u64,
        err: Error,
        drained_idle: usize,
        other_in_use: usize,
        exclude_link_ids: &[u64],
        temp_exclude: &mut Vec<u64>,
        channel_refusals: &mut u32,
        cancel_rx: &mut watch::Receiver<bool>,
        retired_rx: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        *channel_refusals = channel_refusals.saturating_add(1);
        if *channel_refusals > MAX_CHANNEL_LIMIT_RETRIES {
            return Err(err);
        }

        // 若池内存在其他干净槽或仍可扩容, 优先暂时避开满载连接并切往其他连接;
        // 单连限额 (max_allowed == 1) 下不加入 temp_exclude, 确保能立刻排队复用空闲通道.
        let can_switch_away = {
            let inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            let effective_max = inner.effective_max_conns(&self.shared.config, now);
            let lane_cap = inner.lane_worker_cap(lane, &self.shared.config, now);
            let my_active_links = inner
                .slots
                .iter()
                .filter(|s| !s.retired && !s.lemon && s.link.is_alive() && s.has_lane(lane))
                .count();
            let my_clean_active_links = inner
                .slots
                .iter()
                .filter(|s| {
                    !s.retired
                        && !s.lemon
                        && s.link.is_alive()
                        && s.has_lane(lane)
                        && s.opposite_lane_load(lane) == 0
                })
                .count();
            let allow_new_link = my_clean_active_links < lane_cap;
            let has_other_clean = inner.slots.iter().any(|s| {
                s.meta.link_id != link_id
                    && !s.retired
                    && !s.lemon
                    && !exclude_link_ids.contains(&s.meta.link_id)
                    && !temp_exclude.contains(&s.meta.link_id)
                    && s.link.is_alive()
                    && s.opposite_lane_load(lane) == 0
                    && (allow_new_link || s.same_lane_load(lane) > 0)
                    && s.has_channel_capacity()
            });
            let can_grow = self.shared.dialer.can_dial_dedicated()
                && inner.slots.len() < effective_max
                && (my_active_links == 0 || my_active_links < lane_cap);
            has_other_clean || can_grow
        };

        if can_switch_away && !temp_exclude.contains(&link_id) {
            temp_exclude.push(link_id);
            return Ok(());
        }

        if drained_idle > 0 || (other_in_use == 0 && *channel_refusals == 1) {
            let backoff = self.shared.config.channel_refusal_backoff;
            if !backoff.is_zero() {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(cancel_rx) => return Err(PoolError::Cancelled.into()),
                    _ = wait_watch_true(retired_rx) => return Err(self.retired_error().into()),
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
            return Ok(());
        }

        if other_in_use > 0 {
            return Ok(());
        }

        Err(err)
    }

    async fn acquire_on_fallback_primary(
        &self,
        lane: TransferLane,
        exclude_link_ids: &[u64],
        require_distinct: bool,
        reason: String,
        cancel_rx: &mut watch::Receiver<bool>,
        retired_rx: &mut watch::Receiver<bool>,
    ) -> Result<Option<ChannelLease>> {
        enum FallbackStep {
            Reused {
                sftp: Arc<dyn SftpClient>,
                degraded_shared: bool,
                shared_bidir: Arc<AtomicBool>,
            },
            Open(FallbackReserveGuard),
            Wait(Duration),
            RetryDedicated,
            Err(PoolError),
        }

        let mut channel_refusals = 0u32;
        let mut zero_in_use_refusals = 0u32;
        loop {
            if is_cancelled(cancel_rx) {
                return Err(PoolError::Cancelled.into());
            }
            if is_cancelled(retired_rx) {
                return Err(self.retired_error().into());
            }

            let Some(primary) = self.shared.dialer.fallback_primary_link() else {
                return Err(PoolError::DialFailed(reason).into());
            };
            if !primary.is_alive() {
                return Err(PoolError::DialFailed(reason).into());
            }
            let meta = primary.meta().clone();
            if require_distinct && exclude_link_ids.contains(&meta.link_id) {
                return Err(PoolError::NoDistinctLink.into());
            }

            let state_notified = self.shared.state_notify.notified();
            tokio::pin!(state_notified);
            state_notified.as_mut().enable();

            let mut to_abort = Vec::new();
            let step = {
                let mut inner = self
                    .shared
                    .inner
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if inner.force_closed {
                    FallbackStep::Err(PoolError::ForceClosed)
                } else if inner.retired {
                    FallbackStep::Err(PoolError::Retired)
                } else {
                    let now = Instant::now();
                    inner.prune_fallback_idle(
                        now,
                        self.shared.config.idle_channel_ttl,
                        &mut to_abort,
                    );
                    let can_dial_dedicated = self.shared.dialer.can_dial_dedicated();
                    let can_retry_dedicated = can_dial_dedicated
                        && (inner.slots.iter().any(|s| s.link.is_alive())
                            || inner.cooldown.as_ref().is_none_or(|c| now >= c.until));
                    if can_retry_dedicated {
                        // 专连池已有存活槽位或建连冷却已到期, 退回外层重新规划专连扩容或复用.
                        FallbackStep::RetryDedicated
                    } else {
                        if inner.fallback_link_id != Some(meta.link_id) {
                            inner.drain_fallback_idle(&mut to_abort);
                            inner.fallback_shared_bidir.store(false, Ordering::Release);
                            inner.fallback_shared_bidir = Arc::new(AtomicBool::new(false));
                            inner.fallback_link_id = Some(meta.link_id);
                            let cap = if meta.max_channels == 0 {
                                FALLBACK_PRIMARY_MAX_CHANNELS
                            } else {
                                meta.max_channels
                                    .min(FALLBACK_PRIMARY_MAX_CHANNELS)
                                    .max(1)
                            };
                            inner.fallback_max_channels = cap;
                        }
                        let cap = inner.fallback_max_channels.max(1);
                        if inner.fallback_in_use() < cap {
                            if let Some(idle) = inner.fallback_idle_channel.take() {
                                let degraded_shared = inner.inc_fallback_busy(lane);
                                let shared_bidir = Arc::clone(&inner.fallback_shared_bidir);
                                FallbackStep::Reused {
                                    sftp: idle.sftp,
                                    degraded_shared,
                                    shared_bidir,
                                }
                            } else {
                                inner.fallback_opening = inner.fallback_opening.saturating_add(1);
                                FallbackStep::Open(FallbackReserveGuard::new(self.shared.clone()))
                            }
                        } else {
                            // 等待时长受剩余冷却时间封顶, 避免冷却结束后仍多睡一整轮重试间隔.
                            let retry_interval = self.shared.config.channel_wait_retry_interval;
                            let wait_for = if can_dial_dedicated {
                                inner.cooldown.as_ref().map_or(retry_interval, |c| {
                                    c.until
                                        .saturating_duration_since(now)
                                        .min(retry_interval)
                                })
                            } else {
                                retry_interval
                            };
                            FallbackStep::Wait(wait_for)
                        }
                    }
                }
            };
            abort_all(to_abort);

            match step {
                FallbackStep::Err(err) => return Err(err.into()),
                FallbackStep::RetryDedicated => return Ok(None),
                FallbackStep::Reused {
                    sftp,
                    degraded_shared,
                    shared_bidir,
                } => {
                    return Ok(Some(ChannelLease {
                        shared: self.shared.clone(),
                        sftp,
                        meta,
                        lane,
                        degraded_shared,
                        shared_bidir,
                        reused_idle: true,
                        fallback_primary: true,
                        healthy: AtomicBool::new(true),
                        released: AtomicBool::new(false),
                    }));
                }
                FallbackStep::Wait(wait_for) => {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(cancel_rx) => return Err(PoolError::Cancelled.into()),
                        _ = wait_watch_true(retired_rx) => return Err(self.retired_error().into()),
                        _ = &mut state_notified => {}
                        _ = tokio::time::sleep(wait_for) => {}
                    }
                }
                FallbackStep::Open(reserve) => {
                    let open_res = tokio::select! {
                        biased;
                        _ = wait_watch_true(cancel_rx) => return Err(PoolError::Cancelled.into()),
                        _ = wait_watch_true(retired_rx) => return Err(self.retired_error().into()),
                        res = tokio::time::timeout(self.shared.config.channel_open_timeout, primary.open_sftp()) => res,
                    };
                    let sftp = match open_res {
                        Ok(Ok(sftp)) => sftp,
                        Ok(Err(err)) => {
                            drop(reserve);
                            if !primary.is_alive() {
                                return Err(err);
                            }
                            if is_channel_open_limit_error(&err) {
                                let mut to_abort = Vec::new();
                                let (drained_idle, other_in_use) = {
                                    let mut inner = self
                                        .shared
                                        .inner
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    let drained = inner.drain_fallback_idle(&mut to_abort);
                                    let in_use = inner.fallback_in_use();
                                    inner.fallback_max_channels =
                                        inner.fallback_max_channels.min(in_use.max(1));
                                    (drained, in_use)
                                };
                                abort_all(to_abort);
                                self.shared.state_notify.notify_waiters();

                                channel_refusals = channel_refusals.saturating_add(1);
                                if channel_refusals > MAX_CHANNEL_LIMIT_RETRIES {
                                    return Err(err);
                                }
                                if other_in_use == 0 {
                                    zero_in_use_refusals = zero_in_use_refusals.saturating_add(1);
                                }
                                if drained_idle > 0
                                    || (other_in_use == 0 && zero_in_use_refusals == 1)
                                {
                                    let backoff = self.shared.config.channel_refusal_backoff;
                                    if !backoff.is_zero() {
                                        tokio::select! {
                                            biased;
                                            _ = wait_watch_true(cancel_rx) => return Err(PoolError::Cancelled.into()),
                                            _ = wait_watch_true(retired_rx) => return Err(self.retired_error().into()),
                                            _ = tokio::time::sleep(backoff) => {}
                                        }
                                    }
                                    continue;
                                }
                                if other_in_use > 0 {
                                    continue;
                                }
                            }
                            return Err(err);
                        }
                        Err(_) => {
                            drop(reserve);
                            return Err(PoolError::ChannelOpenTimeout.into());
                        }
                    };

                    let commit_res = {
                        let mut inner = self
                            .shared
                            .inner
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        if inner.force_closed {
                            Err(PoolError::ForceClosed)
                        } else if inner.retired {
                            Err(PoolError::Retired)
                        } else {
                            reserve.disarm();
                            inner.fallback_opening = inner.fallback_opening.saturating_sub(1);
                            if inner.fallback_link_id != Some(meta.link_id) {
                                inner.fallback_shared_bidir.store(false, Ordering::Release);
                                inner.fallback_shared_bidir = Arc::new(AtomicBool::new(false));
                                inner.fallback_link_id = Some(meta.link_id);
                            }
                            let degraded_shared = inner.inc_fallback_busy(lane);
                            Ok((degraded_shared, Arc::clone(&inner.fallback_shared_bidir)))
                        }
                    };

                    match commit_res {
                        Ok((degraded_shared, shared_bidir)) => {
                            self.shared.state_notify.notify_waiters();
                            return Ok(Some(ChannelLease {
                                shared: self.shared.clone(),
                                sftp,
                                meta,
                                lane,
                                degraded_shared,
                                shared_bidir,
                                reused_idle: false,
                                fallback_primary: true,
                                healthy: AtomicBool::new(true),
                                released: AtomicBool::new(false),
                            }));
                        }
                        Err(err) => {
                            sftp.abort();
                            drop(reserve);
                            return Err(err.into());
                        }
                    }
                }
            }
        }
    }

    fn remove_dead_link(&self, link_id: u64) {
        let mut to_abort = Vec::new();
        let mut to_close = Vec::new();
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(pos) = inner.slots.iter().position(|s| s.meta.link_id == link_id) {
                let mut slot = inner.slots.remove(pos);
                slot.retired = true;
                slot.drain_idle_into(&mut to_abort);
                if slot.in_use_total() > 0 {
                    inner.draining_slots.push(slot);
                } else {
                    to_close.push(slot.link);
                }
            }
        }
        abort_all(to_abort);
        force_close_all(to_close);
        self.shared.state_notify.notify_waiters();
    }

    // 服务端缺少 SFTP 子系统时移除尚未承载任何通道的独立专连并礼貌断开, 避免遗留常驻僵尸 slots[0].
    fn remove_unused_link_gracefully(&self, link_id: u64) {
        let mut to_close = Vec::new();
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(pos) = inner.slots.iter().position(|s| {
                s.meta.link_id == link_id
                    && s.in_use_total() == 0
                    && s.idle_channels.is_empty()
            }) {
                let mut slot = inner.slots.remove(pos);
                slot.retired = true;
                to_close.push(slot.link);
            }
        }
        if !to_close.is_empty() {
            graceful_close_all(to_close);
            self.shared.state_notify.notify_waiters();
        }
    }

    fn retired_error(&self) -> PoolError {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if inner.force_closed {
            PoolError::ForceClosed
        } else {
            PoolError::Retired
        }
    }
}

enum WarmAction {
    Done,
    Wait(Arc<Notify>),
    Dial { notify: Arc<Notify>, prev_fails: u32 },
}

enum AcquirePlan {
    Error(PoolError),
    ImmediateLease(ChannelLease),
    WaitExpand {
        notify: Arc<Notify>,
        has_clean_fallback: bool,
    },
    Stagger {
        delay: Duration,
        has_clean_fallback: bool,
    },
    WaitState,
    DoExpand {
        notify: Arc<Notify>,
        prev_fails: u32,
        has_live: bool,
    },
    UseReserved {
        link: Arc<dyn PoolLinkHandle>,
        meta: PoolLinkMeta,
        needs_probe: bool,
        popped_idle: Option<Arc<dyn SftpClient>>,
        reserve: ReserveGuard,
    },
    FallbackPrimary {
        reason: String,
    },
}

enum OpenOutcome {
    Lease(ChannelLease),
    RetryLimit {
        link_id: u64,
        err: Error,
        drained_idle: usize,
        other_in_use: usize,
    },
    RetryDeadLink,
}

// ============================================================================
// RAII 守卫: ChannelLease / ReserveGuard / ExpandGuard
// ============================================================================

/// RAII SFTP 通道租约:
/// `Drop` 时自动递减方向计数; 若通道健康且连接池未退役且未超槽内空闲上限则回收入空闲队列实现 0-RTT 复用,
/// 否则同步调用 `abort()` 丢弃并唤醒等待者; 若所属连接已进入优雅退役排空态且计数归零则自动触发 `graceful_close()`.
pub struct ChannelLease {
    shared: Arc<PoolShared>,
    pub sftp: Arc<dyn SftpClient>,
    pub meta: PoolLinkMeta,
    pub lane: TransferLane,
    pub degraded_shared: bool,
    shared_bidir: Arc<AtomicBool>,
    reused_idle: bool,
    fallback_primary: bool,
    healthy: AtomicBool,
    released: AtomicBool,
}

impl fmt::Debug for ChannelLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelLease")
            .field("link_id", &self.meta.link_id)
            .field("lane", &self.lane)
            .field("degraded_shared", &self.degraded_shared)
            .field("reused_idle", &self.reused_idle)
            .field("fallback_primary", &self.fallback_primary)
            .field("healthy", &self.healthy.load(Ordering::Acquire))
            .finish()
    }
}

impl ChannelLease {
    pub fn link_id(&self) -> u64 {
        self.meta.link_id
    }

    pub fn sftp(&self) -> &Arc<dyn SftpClient> {
        &self.sftp
    }

    /// 是否通过槽内空闲队列 0-RTT 复用取得.
    pub fn reused_idle(&self) -> bool {
        self.reused_idle
    }

    /// 是否经由主连接兜底取得 (非独立传输专连).
    pub fn is_fallback_primary(&self) -> bool {
        self.fallback_primary
    }

    /// 无锁实时判断本租约所在连接当前是否存在双向共连 (供运行中下载流动态压低在途预算至 `<= 512 KiB`,
    /// 对向任务结束后即刻恢复 `false`, 避免下载在上传完成后继续被限流).
    pub fn is_shared_bidirectional(&self) -> bool {
        self.shared_bidir.load(Ordering::Acquire)
    }

    /// 上报本租约所在专连在当前方向上的近期实测吞吐速率 (bytes/s), 透传给连接池执行 ECMP 劣质连接检测.
    pub fn report_throughput(&self, bytes_per_sec: u64) {
        if self.fallback_primary {
            return;
        }
        self.shared.report_link_throughput_at(
            self.meta.link_id,
            self.lane,
            bytes_per_sec,
            Instant::now(),
        );
    }

    /// 标记通道不健康: 租约释放时绝不回收入空闲队列, 直接中止丢弃.
    pub fn mark_unhealthy(&self) {
        self.healthy.store(false, Ordering::Release);
    }

    /// 标记通道不健康并将底层连接标为可疑 (清空该连空闲通道, 下次复用前先探活).
    pub fn mark_link_suspect(&self) {
        self.mark_unhealthy();
        let mut to_abort = Vec::new();
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if self.fallback_primary {
                if inner.fallback_link_id == Some(self.meta.link_id) {
                    inner.drain_fallback_idle(&mut to_abort);
                }
            } else if let Some(slot) = inner
                .slots
                .iter_mut()
                .find(|s| s.meta.link_id == self.meta.link_id)
            {
                slot.suspect = true;
                slot.drain_idle_into(&mut to_abort);
            }
        }
        abort_all(to_abort);
        self.shared.state_notify.notify_waiters();
    }

    /// 立即标记不健康、中止底层 SFTP 通道并归还槽位计数 (绝不回收至空闲队列).
    pub fn take_and_discard(self) {
        self.mark_unhealthy();
        self.release_once();
    }

    fn release_once(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }

        let healthy = self.healthy.load(Ordering::Acquire) && !self.sftp.is_closed();
        if self.fallback_primary {
            let primary_matches = healthy
                && self
                    .shared
                    .dialer
                    .fallback_primary_link()
                    .is_some_and(|p| p.is_alive() && p.meta().link_id == self.meta.link_id);
            let now = Instant::now();
            let mut to_abort = Vec::new();
            let mut recycled = false;
            {
                let mut inner = self
                    .shared
                    .inner
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                inner.dec_fallback_busy(self.lane);
                inner.prune_fallback_idle(
                    now,
                    self.shared.config.idle_channel_ttl,
                    &mut to_abort,
                );
                let pool_stopped = inner.retired || inner.force_closed;
                if primary_matches
                    && !pool_stopped
                    && inner.fallback_link_id == Some(self.meta.link_id)
                    && inner.fallback_idle_channel.is_none()
                    && inner.fallback_in_use() < inner.fallback_max_channels.max(1)
                {
                    inner.fallback_idle_channel = Some(IdleChannel {
                        sftp: self.sftp.clone(),
                        returned_at: now,
                    });
                    recycled = true;
                }
            }
            abort_all(to_abort);
            // 未复用进短缓存的兜底通道立即中止释放远端会话名额, 但绝不关闭主 SSH 连接.
            if !recycled {
                self.sftp.abort();
            }
            self.shared.state_notify.notify_waiters();
            return;
        }

        let now = Instant::now();
        let mut to_abort = Vec::new();
        let mut to_graceful_close = Vec::new();
        let mut should_notify = false;

        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);

            let pool_stopped = inner.retired || inner.force_closed;
            if let Some(idx) = inner
                .slots
                .iter()
                .position(|s| s.meta.link_id == self.meta.link_id)
            {
                let slot = &mut inner.slots[idx];
                slot.dec_busy(self.lane);
                slot.last_used_at = now;
                should_notify = true;

                let link_alive = slot.link.is_alive();
                let can_recycle = healthy
                    && !pool_stopped
                    && !slot.retired
                    && !slot.lemon
                    && !slot.suspect
                    && link_alive
                    && slot.idle_channels.len() < self.shared.config.idle_channels_per_link
                    && slot.open_channels() < slot.max_channels.max(1);

                if can_recycle {
                    slot.idle_channels.push_back(IdleChannel {
                        sftp: self.sftp.clone(),
                        returned_at: now,
                    });
                } else {
                    to_abort.push(self.sftp.clone());
                }

                if !link_alive && slot.in_use_total() == 0 {
                    let mut dead = inner.slots.remove(idx);
                    dead.retired = true;
                    dead.drain_idle_into(&mut to_abort);
                }
            } else if let Some(idx) = inner
                .draining_slots
                .iter()
                .position(|s| s.meta.link_id == self.meta.link_id)
            {
                let slot = &mut inner.draining_slots[idx];
                slot.dec_busy(self.lane);
                slot.last_used_at = now;
                to_abort.push(self.sftp.clone());
                should_notify = true;

                if slot.in_use_total() == 0 {
                    let finished = inner.draining_slots.remove(idx);
                    to_graceful_close.push(finished.link);
                }
            } else {
                to_abort.push(self.sftp.clone());
            }
        }

        abort_all(to_abort);
        graceful_close_all(to_graceful_close);
        if should_notify {
            self.shared.state_notify.notify_waiters();
        }
    }
}

impl Drop for ChannelLease {
    fn drop(&mut self) {
        self.release_once();
    }
}

// 异步探活与打开 SFTP 通道期间的槽位预占 RAII 守卫: 中途取消或出错时自动递减 reserved 并唤醒等待者.
struct ReserveGuard {
    shared: Arc<PoolShared>,
    link_id: u64,
    lane: TransferLane,
    active: AtomicBool,
}

impl ReserveGuard {
    fn new(shared: Arc<PoolShared>, link_id: u64, lane: TransferLane) -> Self {
        Self {
            shared,
            link_id,
            lane,
            active: AtomicBool::new(true),
        }
    }

    fn disarm(&self) {
        self.active.store(false, Ordering::Release);
    }
}

impl Drop for ReserveGuard {
    fn drop(&mut self) {
        if !self.active.swap(false, Ordering::AcqRel) {
            return;
        }
        let mut to_graceful_close = Vec::new();
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = inner
                .slots
                .iter_mut()
                .find(|s| s.meta.link_id == self.link_id)
            {
                slot.dec_reserved(self.lane);
                slot.last_used_at = Instant::now();
            } else if let Some(idx) = inner
                .draining_slots
                .iter()
                .position(|s| s.meta.link_id == self.link_id)
            {
                let slot = &mut inner.draining_slots[idx];
                slot.dec_reserved(self.lane);
                slot.last_used_at = Instant::now();
                if slot.in_use_total() == 0 {
                    let finished = inner.draining_slots.remove(idx);
                    to_graceful_close.push(finished.link);
                }
            }
        }
        graceful_close_all(to_graceful_close);
        self.shared.state_notify.notify_waiters();
    }
}

// 主连接兜底通道打开预留 RAII 守卫: open_sftp 失败或被取消时自动归还 fallback_opening 计数并唤醒等待者.
struct FallbackReserveGuard {
    shared: Arc<PoolShared>,
    active: AtomicBool,
}

impl FallbackReserveGuard {
    fn new(shared: Arc<PoolShared>) -> Self {
        Self {
            shared,
            active: AtomicBool::new(true),
        }
    }

    fn disarm(&self) {
        self.active.store(false, Ordering::Release);
    }
}

impl Drop for FallbackReserveGuard {
    fn drop(&mut self) {
        if !self.active.swap(false, Ordering::AcqRel) {
            return;
        }
        {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.fallback_opening = inner.fallback_opening.saturating_sub(1);
        }
        self.shared.state_notify.notify_waiters();
    }
}

// 单飞扩容 RAII 守卫: 拨号任务无论成功、失败或取消退出, 均保证释放 expanding 标志并唤醒全部等待者.
struct ExpandGuard {
    shared: Arc<PoolShared>,
    notify: Arc<Notify>,
    active: AtomicBool,
}

impl ExpandGuard {
    fn new(shared: Arc<PoolShared>, notify: Arc<Notify>) -> Self {
        Self {
            shared,
            notify,
            active: AtomicBool::new(true),
        }
    }

    fn disarm(&self) {
        self.active.store(false, Ordering::Release);
    }
}

impl Drop for ExpandGuard {
    fn drop(&mut self) {
        if !self.active.swap(false, Ordering::AcqRel) {
            return;
        }
        let notify = {
            let mut inner = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.clear_expanding(&self.notify)
        };
        if let Some(n) = notify {
            n.notify_waiters();
        } else {
            self.notify.notify_waiters();
        }
        self.shared.state_notify.notify_waiters();
    }
}

// ============================================================================
// 内部辅助函数
// ============================================================================

fn is_cancelled(rx: &watch::Receiver<bool>) -> bool {
    *rx.borrow()
}

use super::telemetry::wait_cancelled as wait_watch_true;

fn abort_all(clients: Vec<Arc<dyn SftpClient>>) {
    for client in clients {
        client.abort();
    }
}

fn graceful_close_all(links: Vec<Arc<dyn PoolLinkHandle>>) {
    for link in links {
        link.graceful_close();
    }
}

fn force_close_all(links: Vec<Arc<dyn PoolLinkHandle>>) {
    for link in links {
        link.force_close();
    }
}

// ============================================================================
// 高覆盖单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::sftp::{MockFs, MockSftp};
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    fn test_config() -> PoolConfig {
        PoolConfig {
            expand_gap: Duration::ZERO,
            channel_refusal_backoff: Duration::from_millis(5),
            channel_wait_retry_interval: Duration::from_millis(200),
            ..PoolConfig::default()
        }
    }

    struct FakeLink {
        meta: PoolLinkMeta,
        fs: Arc<Mutex<MockFs>>,
        alive: AtomicBool,
        force_closed_count: AtomicUsize,
        graceful_closed_count: AtomicUsize,
        open_count: AtomicUsize,
        // 模拟远端 MaxSessions 通道上限 (None 表示不限).
        server_channel_cap: Option<usize>,
        inject_next_limit_error: AtomicBool,
        opened_clients: Mutex<Vec<Arc<MockSftp>>>,
        open_delay: Mutex<Duration>,
    }

    impl FakeLink {
        fn new(link_id: u64, fs: Arc<Mutex<MockFs>>, max_channels: usize) -> Arc<Self> {
            Arc::new(Self {
                meta: PoolLinkMeta {
                    link_id,
                    via_proxy: false,
                    route_label: "直连",
                    remote_banner: "SSH-2.0-OpenSSH_9.6".to_owned(),
                    supports_parallel_upload: true,
                    write_stats: Arc::new(TransferWriteStats::new()),
                    max_channels,
                },
                fs,
                alive: AtomicBool::new(true),
                force_closed_count: AtomicUsize::new(0),
                graceful_closed_count: AtomicUsize::new(0),
                open_count: AtomicUsize::new(0),
                server_channel_cap: None,
                inject_next_limit_error: AtomicBool::new(false),
                opened_clients: Mutex::new(Vec::new()),
                open_delay: Mutex::new(Duration::ZERO),
            })
        }

        fn with_server_cap(
            link_id: u64,
            fs: Arc<Mutex<MockFs>>,
            advertised_max_channels: usize,
            server_cap: usize,
        ) -> Arc<Self> {
            Arc::new(Self {
                meta: PoolLinkMeta {
                    link_id,
                    via_proxy: false,
                    route_label: "直连",
                    remote_banner: "SSH-2.0-OpenSSH_9.6".to_owned(),
                    supports_parallel_upload: true,
                    write_stats: Arc::new(TransferWriteStats::new()),
                    max_channels: advertised_max_channels,
                },
                fs,
                alive: AtomicBool::new(true),
                force_closed_count: AtomicUsize::new(0),
                graceful_closed_count: AtomicUsize::new(0),
                open_count: AtomicUsize::new(0),
                server_channel_cap: Some(server_cap),
                inject_next_limit_error: AtomicBool::new(false),
                opened_clients: Mutex::new(Vec::new()),
                open_delay: Mutex::new(Duration::ZERO),
            })
        }

        fn inject_limit_error_once(&self) {
            self.inject_next_limit_error.store(true, Ordering::Release);
        }

        fn force_closed(&self) -> usize {
            self.force_closed_count.load(Ordering::Acquire)
        }

        fn graceful_closed(&self) -> usize {
            self.graceful_closed_count.load(Ordering::Acquire)
        }

        fn opens(&self) -> usize {
            self.open_count.load(Ordering::Acquire)
        }
    }

    impl PoolLinkHandle for FakeLink {
        fn meta(&self) -> &PoolLinkMeta {
            &self.meta
        }

        fn open_sftp(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>> {
            Box::pin(async move {
                let delay = *self
                    .open_delay
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if !self.is_alive() {
                    return Err(PoolError::LinkClosed.into());
                }
                if self.inject_next_limit_error.swap(false, Ordering::AcqRel) {
                    return Err(Error::new(ChannelOpenLimitError::new(
                        "injected one-shot ChannelOpenFailure",
                    )));
                }
                if let Some(cap) = self.server_channel_cap {
                    let mut list = self
                        .opened_clients
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    list.retain(|c| !c.is_closed());
                    if list.len() >= cap {
                        return Err(Error::new(ChannelOpenLimitError::new(
                            "simulated MaxSessions limit reached",
                        )));
                    }
                    let client = Arc::new(MockSftp::new(self.fs.clone()));
                    list.push(client.clone());
                    self.open_count.fetch_add(1, Ordering::AcqRel);
                    return Ok(client as Arc<dyn SftpClient>);
                }
                self.open_count.fetch_add(1, Ordering::AcqRel);
                let client = Arc::new(MockSftp::new(self.fs.clone()));
                Ok(client as Arc<dyn SftpClient>)
            })
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        fn force_close(&self) {
            self.alive.store(false, Ordering::Release);
            self.force_closed_count.fetch_add(1, Ordering::AcqRel);
            let list = self
                .opened_clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for client in list.iter() {
                client.abort();
            }
        }

        fn graceful_close(&self) {
            self.alive.store(false, Ordering::Release);
            self.graceful_closed_count.fetch_add(1, Ordering::AcqRel);
            let list = self
                .opened_clients
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for client in list.iter() {
                client.abort();
            }
        }
    }

    struct DialGate {
        started: Notify,
        release: Notify,
        released: AtomicBool,
    }

    impl DialGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                started: Notify::new(),
                release: Notify::new(),
                released: AtomicBool::new(false),
            })
        }

        fn release_all(&self) {
            self.released.store(true, Ordering::Release);
            self.release.notify_waiters();
        }
    }

    struct FakeDialer {
        fs: Arc<Mutex<MockFs>>,
        next_id: AtomicU64,
        dial_attempts: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        links: Mutex<Vec<Arc<FakeLink>>>,
        fail_first: AtomicUsize,
        fail_after: Option<usize>,
        fail_kind: DialErrorKind,
        server_channel_cap: Option<usize>,
        advertised_max_channels: usize,
        gate: Mutex<Option<Arc<DialGate>>>,
        fallback_primary: Mutex<Option<Arc<FakeLink>>>,
        can_dial: AtomicBool,
    }

    impl FakeDialer {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                fs: MockFs::shared(),
                next_id: AtomicU64::new(1),
                dial_attempts: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                links: Mutex::new(Vec::new()),
                fail_first: AtomicUsize::new(0),
                fail_after: None,
                fail_kind: DialErrorKind::Transient,
                server_channel_cap: None,
                advertised_max_channels: LINK_DEFAULT_MAX_CHANNELS,
                gate: Mutex::new(None),
                fallback_primary: Mutex::new(None),
                can_dial: AtomicBool::new(true),
            })
        }

        fn with_fail_after(limit: usize, kind: DialErrorKind) -> Arc<Self> {
            Arc::new(Self {
                fs: MockFs::shared(),
                next_id: AtomicU64::new(1),
                dial_attempts: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                links: Mutex::new(Vec::new()),
                fail_first: AtomicUsize::new(0),
                fail_after: Some(limit),
                fail_kind: kind,
                server_channel_cap: None,
                advertised_max_channels: LINK_DEFAULT_MAX_CHANNELS,
                gate: Mutex::new(None),
                fallback_primary: Mutex::new(None),
                can_dial: AtomicBool::new(true),
            })
        }

        fn with_server_channel_cap(cap: usize) -> Arc<Self> {
            Arc::new(Self {
                fs: MockFs::shared(),
                next_id: AtomicU64::new(1),
                dial_attempts: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                links: Mutex::new(Vec::new()),
                fail_first: AtomicUsize::new(0),
                fail_after: None,
                fail_kind: DialErrorKind::Transient,
                server_channel_cap: Some(cap),
                advertised_max_channels: LINK_DEFAULT_MAX_CHANNELS,
                gate: Mutex::new(None),
                fallback_primary: Mutex::new(None),
                can_dial: AtomicBool::new(true),
            })
        }

        fn with_max_channels(max_channels: usize) -> Arc<Self> {
            Arc::new(Self {
                fs: MockFs::shared(),
                next_id: AtomicU64::new(1),
                dial_attempts: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                links: Mutex::new(Vec::new()),
                fail_first: AtomicUsize::new(0),
                fail_after: None,
                fail_kind: DialErrorKind::Transient,
                server_channel_cap: None,
                advertised_max_channels: max_channels,
                gate: Mutex::new(None),
                fallback_primary: Mutex::new(None),
                can_dial: AtomicBool::new(true),
            })
        }

        fn set_fail_first(&self, count: usize) {
            self.fail_first.store(count, Ordering::Release);
        }

        fn set_gate(&self, gate: Option<Arc<DialGate>>) {
            *self.gate.lock().unwrap_or_else(PoisonError::into_inner) = gate;
        }

        fn set_fallback_primary(&self, link: Arc<FakeLink>) {
            *self
                .fallback_primary
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(link);
        }

        fn created_links(&self) -> Vec<Arc<FakeLink>> {
            self.links
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl LinkDialer for FakeDialer {
        fn dial_transfer_link(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>>
        {
            Box::pin(async move {
                let current = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                self.max_in_flight.fetch_max(current, Ordering::AcqRel);
                struct InFlightDrop<'a>(&'a AtomicUsize);
                impl Drop for InFlightDrop<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _drop_guard = InFlightDrop(&self.in_flight);

                let attempt = self.dial_attempts.fetch_add(1, Ordering::AcqRel);
                let gate = self
                    .gate
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(gate) = gate {
                    let fut = gate.release.notified();
                    tokio::pin!(fut);
                    fut.as_mut().enable();
                    gate.started.notify_waiters();
                    if !gate.released.load(Ordering::Acquire) {
                        fut.await;
                    }
                }

                if attempt < self.fail_first.load(Ordering::Acquire) {
                    return Err(Error::new(PoolDialError {
                        kind: self.fail_kind,
                        message: format!("transient dial failure at attempt {attempt}"),
                    }));
                }

                if let Some(limit) = self.fail_after
                    && attempt >= limit
                {
                    return Err(Error::new(PoolDialError {
                        kind: self.fail_kind,
                        message: format!("dial rejected at attempt {attempt}"),
                    }));
                }

                let id = self.next_id.fetch_add(1, Ordering::AcqRel);
                let link = if let Some(cap) = self.server_channel_cap {
                    FakeLink::with_server_cap(
                        id,
                        self.fs.clone(),
                        self.advertised_max_channels,
                        cap,
                    )
                } else {
                    FakeLink::new(id, self.fs.clone(), self.advertised_max_channels)
                };
                self.links
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(link.clone());
                Ok(link as Arc<dyn PoolLinkHandle>)
            })
        }

        fn fallback_primary_link(&self) -> Option<Arc<dyn PoolLinkHandle>> {
            self.fallback_primary
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .map(|l| l as Arc<dyn PoolLinkHandle>)
        }

        fn can_dial_dedicated(&self) -> bool {
            self.can_dial.load(Ordering::Acquire)
        }
    }

    #[tokio::test]
    async fn upload_then_download_never_steals_upload_link() {
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        assert_eq!(pool.max_download_workers(), 4);
        assert_eq!(pool.max_upload_workers(), 4);

        // 1) 上传先占 Link 1.
        let up1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up1.link_id(), 1);
        assert!(!up1.degraded_shared);
        // 活跃上传出现后, 下载分段上限自动从 4 退让至 3 (保留第 5 条连接余量给上传).
        assert_eq!(pool.max_download_workers(), 3);

        // 2) 下载连申 4 路: 严禁抢占 Link 1, 且只扩出 Link 2/3/4 保留第 5 条余量给上传.
        let dl1 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        let dl2 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        let dl3 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        let dl4 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();

        assert_ne!(dl1.link_id(), 1);
        assert_ne!(dl2.link_id(), 1);
        assert_ne!(dl3.link_id(), 1);
        assert_ne!(dl4.link_id(), 1);
        assert_ne!(dl1.link_id(), dl2.link_id());
        assert_ne!(dl2.link_id(), dl3.link_id());
        assert_ne!(dl1.link_id(), dl3.link_id());
        assert!(
            !dl1.degraded_shared
                && !dl2.degraded_shared
                && !dl3.degraded_shared
                && !dl4.degraded_shared
        );
        assert!(!pool.is_link_shared_bidirectional(1));
        assert_eq!(pool.snapshot().active_links, 4);

        // 3) 即使显式申请第 4 条独立下载连 (排斥 dl1/dl2/dl3), 也绝不借用 Link 1 或侵占第 5 条余量.
        let dl_extra = pool
            .acquire_distinct_channel(
                TransferLane::Download,
                &[dl1.link_id(), dl2.link_id(), dl3.link_id()],
                &cancel_rx,
            )
            .await;
        assert!(is_no_distinct_link(&dl_extra.unwrap_err()));

        // 4) 此时第 2 路并行上传仍可扩出干净的 Link 5, 达成 2 上 + 3 下完全物理隔离.
        assert_eq!(pool.max_upload_workers(), 2);
        let up2 = pool
            .acquire_distinct_channel(TransferLane::Upload, &[up1.link_id()], &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up2.link_id(), 5);
        assert!(!up2.degraded_shared);
        assert_eq!(pool.snapshot().active_links, 5);
    }

    #[tokio::test]
    async fn download_then_upload_expands_clean_fifth_link() {
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 下载先占满单向上限 4 条专连 (Link 1, 2, 3, 4).
        let dl1 = pool
            .acquire_distinct_channel(TransferLane::Download, &[], &cancel_rx)
            .await
            .unwrap();
        let dl2 = pool
            .acquire_distinct_channel(TransferLane::Download, &[dl1.link_id()], &cancel_rx)
            .await
            .unwrap();
        let dl3 = pool
            .acquire_distinct_channel(
                TransferLane::Download,
                &[dl1.link_id(), dl2.link_id()],
                &cancel_rx,
            )
            .await
            .unwrap();
        let dl4 = pool
            .acquire_distinct_channel(
                TransferLane::Download,
                &[dl1.link_id(), dl2.link_id(), dl3.link_id()],
                &cancel_rx,
            )
            .await
            .unwrap();
        assert_eq!(
            [dl1.link_id(), dl2.link_id(), dl3.link_id(), dl4.link_id()],
            [1, 2, 3, 4]
        );
        assert_eq!(pool.snapshot().active_links, 4);
        assert_eq!(pool.max_upload_workers(), 1);

        // 2) 上传此时申连 -> 扩出第 5 条独立纯净连接, 绝不挤进下载连.
        let up = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up.link_id(), 5);
        assert!(!up.degraded_shared);
        for id in 1..=5 {
            assert!(!pool.is_link_shared_bidirectional(id));
        }
        assert_eq!(pool.max_download_workers(), 3);
        assert_eq!(pool.max_upload_workers(), 1);

        // 3) 若再有额外上传 (非独立), 复用干净的 Link 5 而非挤入下载连 1..=4.
        let up2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up2.link_id(), 5);
        assert!(!up2.degraded_shared);
    }

    #[tokio::test]
    async fn single_link_degradation_triggers_shared_bidirectional_flag() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 场景 A: 显式 max_conns = 1.
        let mut cfg = test_config();
        cfg.max_conns = 1;
        cfg.single_dir_max_conns = 1;
        let pool = TransferPool::with_config(FakeDialer::new(), cfg);
        assert_eq!(pool.max_download_workers(), 1);
        assert_eq!(pool.max_upload_workers(), 1);

        let dl = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(dl.link_id(), 1);
        assert!(!dl.degraded_shared);
        assert!(!pool.is_link_shared_bidirectional(1));

        let up = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up.link_id(), 1);
        assert!(up.degraded_shared);
        assert!(pool.is_link_shared_bidirectional(1));
        // 已在跑的下载租约也能实时感知共连状态以压低在途预算.
        assert!(dl.is_shared_bidirectional());

        drop(up);
        assert!(!pool.is_link_shared_bidirectional(1));
        assert!(!dl.is_shared_bidirectional());
        drop(dl);

        // 场景 B: 默认 max_conns = 5, 但第 2 条备连建连失败 (认证/连接数拒连) 收敛至 1 后平滑退化共连.
        let dialer = FakeDialer::with_fail_after(1, DialErrorKind::ConnectionLimit);
        let pool2 = TransferPool::with_config(dialer, test_config());
        let up_only = pool2
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up_only.link_id(), 1);

        let dl_degraded = pool2
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(dl_degraded.link_id(), 1);
        assert!(dl_degraded.degraded_shared);
        assert!(pool2.is_link_shared_bidirectional(1));
        assert_eq!(pool2.snapshot().max_allowed_conns, 1);
    }

    #[tokio::test]
    async fn acquire_distinct_channel_returns_four_distinct_links() {
        let pool = TransferPool::with_config(FakeDialer::new(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let mut held = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..4 {
            let lease = pool
                .acquire_distinct_channel(TransferLane::Download, &ids, &cancel_rx)
                .await
                .unwrap();
            assert!(!ids.contains(&lease.link_id()));
            ids.push(lease.link_id());
            held.push(lease);
        }
        assert_eq!(ids, vec![1, 2, 3, 4]);

        // 单方向已达 4 路硬上限, 第 5 路 distinct 返回 NoDistinctLink (留出第 5 条给对向泳道).
        let fifth = pool
            .acquire_distinct_channel(TransferLane::Download, &ids, &cancel_rx)
            .await;
        assert!(is_no_distinct_link(&fifth.unwrap_err()));
        drop(held);
    }

    #[tokio::test]
    async fn idle_channel_zero_rtt_reuse_and_unhealthy_discard() {
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 首次申请新建 SFTP 通道.
        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert!(!l1.reused_idle());
        let sftp1 = l1.sftp.clone();
        let link = dialer.created_links()[0].clone();
        assert_eq!(link.opens(), 1);
        drop(l1);

        // Drop 后回收入槽内空闲队列, 不关闭通道.
        assert!(!sftp1.is_closed());
        assert_eq!(pool.snapshot().total_idle_channels, 1);

        // 2) 再次申请直接 0-RTT 复用同一条 SFTP 通道.
        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert!(l2.reused_idle());
        assert!(Arc::ptr_eq(&l2.sftp, &sftp1));
        assert_eq!(link.opens(), 1);
        assert_eq!(pool.snapshot().total_idle_channels, 0);

        // 3) 标记不健康后 Drop -> 中止丢弃而不入空闲队列.
        l2.mark_unhealthy();
        drop(l2);
        assert!(sftp1.is_closed());
        assert_eq!(pool.snapshot().total_idle_channels, 0);

        // 4) 下次申请重新打开新通道; 调用 take_and_discard() 立即中止并清零计数.
        let l3 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert!(!l3.reused_idle());
        assert_eq!(link.opens(), 2);
        let sftp3 = l3.sftp.clone();
        l3.take_and_discard();
        assert!(sftp3.is_closed());
        assert_eq!(pool.snapshot().total_upload_channels, 0);
        assert_eq!(pool.snapshot().total_idle_channels, 0);
    }

    #[tokio::test]
    async fn single_flight_expansion_race_and_cancel_wakes_waiter() {
        // 场景 A: 3 个并发申请落空池 -> 同一时刻仅 1 个拨号在途 (单飞).
        let dialer = FakeDialer::new();
        let gate = DialGate::new();
        dialer.set_gate(Some(gate.clone()));
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let started = gate.started.notified();
        tokio::pin!(started);
        started.as_mut().enable();

        let p1 = pool.clone();
        let c1 = cancel_rx.clone();
        let t1 = tokio::spawn(async move { p1.acquire_channel(TransferLane::Upload, &c1).await });
        started.await;

        let p2 = pool.clone();
        let c2 = cancel_rx.clone();
        let t2 = tokio::spawn(async move { p2.acquire_channel(TransferLane::Upload, &c2).await });

        let p3 = pool.clone();
        let c3 = cancel_rx.clone();
        let t3 = tokio::spawn(async move { p3.acquire_channel(TransferLane::Upload, &c3).await });

        tokio::time::sleep(Duration::from_millis(20)).await;
        // 并发等待期间单飞严格成立: 最多仅 1 条建连在进行.
        assert_eq!(dialer.max_in_flight.load(Ordering::Acquire), 1);
        assert_eq!(dialer.dial_attempts.load(Ordering::Acquire), 1);

        gate.release_all();
        let l1 = t1.await.unwrap().unwrap();
        let l2 = t2.await.unwrap().unwrap();
        let l3 = t3.await.unwrap().unwrap();
        assert_eq!(dialer.max_in_flight.load(Ordering::Acquire), 1);
        let mut ids = vec![l1.link_id(), l2.link_id(), l3.link_id()];
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 2, 3]);
        drop((l1, l2, l3));

        // 场景 B: 主拨号者被取消 -> ExpandGuard 立即释放锁并唤醒等待者接棒建连成功.
        let dialer2 = FakeDialer::new();
        let gate2 = DialGate::new();
        dialer2.set_gate(Some(gate2.clone()));
        let pool2 = TransferPool::with_config(dialer2.clone(), test_config());

        let (tx_a, rx_a) = watch::channel(false);
        let (_tx_b, rx_b) = watch::channel(false);

        let started2 = gate2.started.notified();
        tokio::pin!(started2);
        started2.as_mut().enable();

        let pa = pool2.clone();
        let ta = tokio::spawn(async move { pa.acquire_channel(TransferLane::Upload, &rx_a).await });
        started2.await;

        let pb = pool2.clone();
        let tb = tokio::spawn(async move { pb.acquire_channel(TransferLane::Upload, &rx_b).await });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 放开后续拨号闸门并取消首位拨号者 A.
        dialer2.set_gate(None);
        let _ = tx_a.send(true);
        let err_a = ta.await.unwrap().unwrap_err();
        assert!(is_pool_cancelled(&err_a));

        // 等待者 B 立即被唤醒并接棒完成建连.
        let lb = tokio::time::timeout(Duration::from_secs(2), tb)
            .await
            .expect("等待者 B 不应因 A 取消而卡死")
            .unwrap()
            .unwrap();
        assert_eq!(lb.link_id(), 1);
    }

    #[tokio::test]
    async fn retire_graceful_and_force_close_zero_leak() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 场景 A: retire_graceful 不打断在途租约, 全部归还后自动礼貌关连.
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l1_idle = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let idle_sftp = l1_idle.sftp.clone();
        drop(l1_idle); // 回到 Link 1 或 Link 2 空闲池 (slot 1/2 均有空闲).
        drop(l2); // Link 2 变为完全空闲.

        let links = dialer.created_links();
        let link1 = links[0].clone();
        let link2 = links[1].clone();

        pool.retire_graceful();
        assert!(pool.is_retired());
        assert!(!pool.is_force_closed());
        // Link 2 无在途租约 -> 立即礼貌关闭; Link 1 仍有 l1 在途 -> 暂不关闭, 挂入 draining_slots.
        assert_eq!(link2.graceful_closed(), 1);
        assert_eq!(link1.graceful_closed(), 0);
        assert!(idle_sftp.is_closed());
        assert_eq!(pool.snapshot().active_links, 0);
        assert_eq!(pool.snapshot().draining_links, 1);

        // 新申请立即拒绝.
        let err = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap_err();
        assert!(matches!(err.downcast_ref::<PoolError>(), Some(PoolError::Retired)));

        // 在途租约完成后, Link 1 自动完成礼貌关闭且零泄漏.
        let l1_sftp = l1.sftp.clone();
        drop(l1);
        assert!(l1_sftp.is_closed());
        assert_eq!(link1.graceful_closed(), 1);
        assert_eq!(pool.snapshot().draining_links, 0);

        // 场景 B: force_close 立即唤醒阻塞等待者并强关所有连接 (含在途连接).
        let mut cfg = test_config();
        cfg.max_conns = 1;
        cfg.single_dir_max_conns = 1;
        let dialer2 = FakeDialer::with_server_channel_cap(1);
        let pool2 = TransferPool::with_config(dialer2.clone(), cfg);

        let active = pool2
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let p_wait = pool2.clone();
        let c_wait = cancel_rx.clone();
        let waiter =
            tokio::spawn(async move { p_wait.acquire_channel(TransferLane::Upload, &c_wait).await });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let link_fc = dialer2.created_links()[0].clone();
        pool2.force_close();
        assert!(pool2.is_force_closed());
        assert_eq!(link_fc.force_closed(), 1);

        let wait_err = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("force_close 必须立即唤醒排队等待者")
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            wait_err.downcast_ref::<PoolError>(),
            Some(PoolError::ForceClosed)
        ));
        drop(active);
        assert_eq!(pool2.snapshot().active_links, 0);
        assert_eq!(pool2.snapshot().draining_links, 0);
    }

    #[tokio::test]
    async fn low_max_sessions_converges_quota_and_reuses_channel() {
        let mut cfg = test_config();
        cfg.max_conns = 1;
        cfg.single_dir_max_conns = 1;
        let dialer = FakeDialer::with_server_channel_cap(1);
        let pool = TransferPool::with_config(dialer.clone(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let first = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let first_sftp = first.sftp.clone();

        let p2 = pool.clone();
        let c2 = cancel_rx.clone();
        let waiter =
            tokio::spawn(async move { p2.acquire_channel(TransferLane::Upload, &c2).await });

        // 等待第 2 次开通道触发 ChannelOpenLimitError 并自动收敛 max_channels -> 1.
        for _ in 0..50 {
            if pool.snapshot().links[0].max_channels == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pool.snapshot().links[0].max_channels, 1);
        assert!(pool.snapshot().links[0].channel_limited);
        assert_eq!(pool.recommended_small_file_concurrency(3), 1);

        // 归还第 1 条租约后, 排队者立刻 0-RTT 复用同一条 SFTP 通道.
        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("归还通道后必须立刻唤醒排队任务")
            .unwrap()
            .unwrap();
        assert!(second.reused_idle());
        assert!(Arc::ptr_eq(&second.sftp, &first_sftp));
    }

    #[tokio::test]
    async fn retire_idle_aux_keeps_primary_slot_and_reaps_expired_aux() {
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l3 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(pool.snapshot().active_links, 3);

        // 释放 slot 0 (Link 1) 与 slot 2 (Link 3), 仅保持 slot 1 (Link 2) 忙碌.
        drop(l1);
        drop(l3);

        let links = dialer.created_links();
        let future_now = Instant::now() + TRANSFER_IDLE_AUX_TTL + Duration::from_secs(1);
        let retired = pool.retire_idle_aux_at(future_now);
        assert_eq!(retired, 1);
        // slot 0 主专连保留, slot 1 忙碌辅连保留, slot 2 超时闲置辅连退役.
        assert_eq!(links[0].graceful_closed(), 0);
        assert_eq!(links[1].graceful_closed(), 0);
        assert_eq!(links[2].graceful_closed(), 1);
        assert_eq!(pool.snapshot().active_links, 2);
        drop(l2);
    }

    #[tokio::test]
    async fn fallback_primary_and_warm_one_work_cleanly() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 后台预热幂等且不重复拨号.
        let dialer_warm = FakeDialer::new();
        let pool_warm = TransferPool::with_config(dialer_warm.clone(), test_config());
        pool_warm.warm_one().await.unwrap();
        pool_warm.warm_one().await.unwrap();
        assert_eq!(dialer_warm.dial_attempts.load(Ordering::Acquire), 1);
        assert_eq!(pool_warm.snapshot().active_links, 1);

        // 2) 无法建立独立专连时平滑降级到主连接, 归还租约时不关闭主 SSH 连接.
        let dialer_fb = FakeDialer::with_fail_after(0, DialErrorKind::AuthRejected);
        let primary = FakeLink::new(999, MockFs::shared(), 8);
        dialer_fb.set_fallback_primary(primary.clone());
        let pool_fb = TransferPool::with_config(dialer_fb, test_config());

        let dl = pool_fb
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(dl.link_id(), 999);
        assert!(dl.is_fallback_primary());
        assert!(!dl.degraded_shared);

        let up = pool_fb
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up.link_id(), 999);
        assert!(up.is_fallback_primary());
        assert!(up.degraded_shared);
        assert!(pool_fb.is_link_shared_bidirectional(999));

        drop(up);
        drop(dl);
        assert!(primary.is_alive());
        assert_eq!(primary.force_closed(), 0);
        assert_eq!(primary.graceful_closed(), 0);
    }

    #[tokio::test]
    async fn degraded_shared_live_query_recovers_after_opposite_lane_finishes() {
        let mut cfg = test_config();
        cfg.max_conns = 1;
        cfg.single_dir_max_conns = 1;
        let pool = TransferPool::with_config(FakeDialer::new(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 先上传再下载 -> 下载租约以 degraded_shared = true 获得.
        let up = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let dl = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert!(dl.degraded_shared);
        assert!(dl.is_shared_bidirectional());

        // 上传结束后, 历史标记 degraded_shared 保持 true, 但实时查询立即恢复 false 供下载释放全速窗口.
        drop(up);
        assert!(dl.degraded_shared);
        assert!(!dl.is_shared_bidirectional());
        assert!(!pool.is_link_shared_bidirectional(dl.link_id()));
    }

    #[tokio::test]
    async fn busy_wait_timeout_reuses_clean_same_lane_and_never_touches_upload_link() {
        let mut cfg = test_config();
        cfg.busy_wait_max = Duration::from_millis(40);
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // Link 1 归上传, Link 2 归下载 1.
        let up = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let dl1 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up.link_id(), 1);
        assert_eq!(dl1.link_id(), 2);

        // 卡住 Link 3 拨号, 让 dl2 占住单飞扩容, dl3 等待超过 busy_wait_max 后应复用干净 Link 2 而非抢 Link 1.
        let gate = DialGate::new();
        dialer.set_gate(Some(gate.clone()));
        let started = gate.started.notified();
        tokio::pin!(started);
        started.as_mut().enable();

        let p2 = pool.clone();
        let c2 = cancel_rx.clone();
        let t2 = tokio::spawn(async move { p2.acquire_channel(TransferLane::Download, &c2).await });
        started.await;

        let dl3 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(dl3.link_id(), 2);
        assert!(!dl3.degraded_shared);
        assert!(!pool.is_link_shared_bidirectional(1));

        gate.release_all();
        let dl2 = t2.await.unwrap().unwrap();
        assert_eq!(dl2.link_id(), 3);
        assert!(!pool.is_link_shared_bidirectional(1));
    }

    #[tokio::test]
    async fn suspect_dead_link_is_evicted_and_replaced_transparently() {
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(l1.link_id(), 1);
        let link1 = dialer.created_links()[0].clone();
        l1.mark_link_suspect();
        drop(l1);

        // 模拟 Link 1 实际已经断开: 下次申请探活失败后应自动剔除并扩建 Link 2.
        link1.alive.store(false, Ordering::Release);
        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(l2.link_id(), 2);
        assert_eq!(pool.snapshot().active_links, 1);
    }

    #[tokio::test]
    async fn retire_during_inflight_dial_closes_late_link_without_leak() {
        let dialer = FakeDialer::new();
        let gate = DialGate::new();
        dialer.set_gate(Some(gate.clone()));
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let started = gate.started.notified();
        tokio::pin!(started);
        started.as_mut().enable();

        let p = pool.clone();
        let c = cancel_rx.clone();
        let dial_task =
            tokio::spawn(async move { p.acquire_channel(TransferLane::Upload, &c).await });
        started.await;

        // 拨号进行中触发优雅退役: 拨号任务立刻以 Retired 返回, 且 expanding 清零无残余.
        pool.retire_graceful();
        let err = tokio::time::timeout(Duration::from_secs(2), dial_task)
            .await
            .expect("retire_graceful 必须立即中断在途拨号")
            .unwrap()
            .unwrap_err();
        assert!(matches!(err.downcast_ref::<PoolError>(), Some(PoolError::Retired)));
        assert!(!pool.snapshot().expanding);
        assert_eq!(pool.snapshot().active_links, 0);
        gate.release_all();
    }

    #[test]
    fn recognizes_russh_channel_open_failure_as_limit_error() {
        let russh_err = Error::new(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::AdministrativelyProhibited,
        ));
        assert!(is_channel_open_limit_error(&russh_err));
        let custom_err = Error::new(ChannelOpenLimitError::new("MaxSessions=1"));
        assert!(is_channel_open_limit_error(&custom_err));
        let other_err = anyhow::anyhow!("network reset");
        assert!(!is_channel_open_limit_error(&other_err));
    }

    // 回归 P0-1: 在单线程运行时下验证, 当干净槽已满通道且另一任务慢扩超 busy_wait_max 时,
    // 等待者绝不陷入零让出忙等死循环 (单线程执行器若忙等会彻底饿死定时器).
    #[tokio::test(flavor = "current_thread")]
    async fn full_clean_link_during_slow_expand_never_busy_spins() {
        let mut cfg = test_config();
        cfg.busy_wait_max = Duration::from_millis(25);
        let dialer = FakeDialer::with_max_channels(1);
        let pool = TransferPool::with_config(dialer.clone(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // Link 1 通道满额 (max_channels = 1, upload_busy = 1 -> !has_channel_capacity()).
        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(l1.link_id(), 1);

        // 卡住 Link 2 拨号超过 busy_wait_max.
        let gate = DialGate::new();
        dialer.set_gate(Some(gate.clone()));
        let started = gate.started.notified();
        tokio::pin!(started);
        started.as_mut().enable();

        let pa = pool.clone();
        let ca = cancel_rx.clone();
        let task_a = tokio::spawn(async move { pa.acquire_channel(TransferLane::Upload, &ca).await });
        started.await;

        // Task B 进入 WaitExpand; 若误把满额 Link 1 当成兜底并在 WaitState 忙等, 单线程运行时会直接卡死超时.
        let pb = pool.clone();
        let cb = cancel_rx.clone();
        let task_b = tokio::spawn(async move { pb.acquire_channel(TransferLane::Upload, &cb).await });

        // 等待超过 busy_wait_max (25ms), 确认单线程执行器仍可正常推进定时器并放行拨号闸门.
        tokio::time::sleep(Duration::from_millis(60)).await;
        dialer.set_gate(None);
        gate.release_all();

        let la = tokio::time::timeout(Duration::from_secs(2), task_a)
            .await
            .expect("Task A 不应被忙等饿死")
            .unwrap()
            .unwrap();
        let lb = tokio::time::timeout(Duration::from_secs(2), task_b)
            .await
            .expect("Task B 不应忙等或卡死")
            .unwrap()
            .unwrap();
        assert_eq!(la.link_id(), 2);
        assert_eq!(lb.link_id(), 3);
        drop((l1, la, lb));
    }

    // 回归 P0-2: 在单线程运行时下验证, Link 1 遇 ChannelOpenFailure 收紧为 max_channels=1 (in_use=0)
    // 且 Link 2 满通道时, 绝不因 temp_exclude 与 WaitState 脱节陷入 100% CPU 忙等死循环.
    #[tokio::test(flavor = "current_thread")]
    async fn channel_limit_temp_exclude_with_full_peer_never_busy_spins() {
        let mut cfg = test_config();
        cfg.max_conns = 2;
        cfg.single_dir_max_conns = 2;
        cfg.channel_refusal_backoff = Duration::from_millis(10);
        let dialer = FakeDialer::with_max_channels(1);
        let pool = TransferPool::with_config(dialer.clone(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 先建立 Link 1 与 Link 2 (max_channels = 1).
        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(l1.link_id(), 1);
        assert_eq!(l2.link_id(), 2);

        // 让 Link 1 丢弃空闲通道变为空闲 (in_use=0, idle=0) 并注入一次 ChannelOpenFailure,
        // 同时保持 Link 2 持续满额 (upload_busy=1, max_channels=1 -> !has_channel_capacity()).
        l1.take_and_discard();
        let link1 = dialer.created_links()[0].clone();
        link1.inject_limit_error_once();

        // 发起申请: 命中 Link 1 -> 遇 ChannelOpenFailure -> 不切往满额 Link 2 也不在 WaitState 忙等,
        // 退避 10ms 后重开 Link 1 成功; 同时单线程定时器任务可正常穿插执行.
        let p = pool.clone();
        let c = cancel_rx.clone();
        let task = tokio::spawn(async move { p.acquire_channel(TransferLane::Upload, &c).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let acquired = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("遇 ChannelOpenFailure 且对端满通道时绝不能忙等死循环")
            .unwrap()
            .unwrap();
        assert_eq!(acquired.link_id(), 1);
        drop((acquired, l2));
    }

    // 额外验证: 即便 Link 1 已进入 temp_exclude 且并发竞争令 Link 2 瞬间满通道,
    // WaitState 直接挂起于先置 enable() 的 state_notify, 单线程运行时零忙等并在 Link 2 归还后立刻唤醒.
    #[tokio::test(flavor = "current_thread")]
    async fn temp_exclude_wait_state_parks_cleanly_and_wakes_on_peer_release() {
        let mut cfg = test_config();
        cfg.max_conns = 2;
        cfg.single_dir_max_conns = 2;
        cfg.channel_refusal_backoff = Duration::from_millis(5);
        let dialer = FakeDialer::with_max_channels(1);
        let pool = TransferPool::with_config(dialer.clone(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(l1.link_id(), 1);
        assert_eq!(l2.link_id(), 2);

        // Link 1 与 Link 2 均置为空闲无缓存; Link 1 慢退并注入一次 ChannelOpenFailure,
        // 在 Link 1 open_sftp 延迟期间抢占 Link 2 -> 验证无论先后顺序均不忙等且最终拿到通道.
        l1.take_and_discard();
        l2.take_and_discard();
        let links = dialer.created_links();
        *links[0]
            .open_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Duration::from_millis(20);
        links[0].inject_limit_error_once();

        let p1 = pool.clone();
        let c1 = cancel_rx.clone();
        let waiter = tokio::spawn(async move { p1.acquire_channel(TransferLane::Upload, &c1).await });

        // 等待 waiter 占住 Link 1 并开始 open_sftp, 此时 Link 2 立即被另一并发请求占满.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let holder = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(holder.link_id(), 2);

        // 放行 waiter 遇限与等待, 再释放 holder: 若任何路径存在零让出忙等, 此 sleep 永远不会返回.
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(holder);

        let got = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("WaitState 必须优雅挂起并在对端释放后唤醒")
            .unwrap()
            .unwrap();
        assert!(got.link_id() == 1 || got.link_id() == 2);
    }

    #[tokio::test]
    async fn max_upload_and_download_workers_exact_quota() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 默认 5/4 配置: 按当前对向活跃连接数精确计算剩余可用配额.
        let pool = TransferPool::with_config(FakeDialer::new(), test_config());
        assert_eq!(pool.config().max_conns, 5);
        assert_eq!(pool.config().single_dir_max_conns, 4);
        assert_eq!(pool.max_upload_workers(), 4);
        assert_eq!(pool.max_download_workers(), 4);

        let mut dls = Vec::new();
        let mut dl_ids = Vec::new();
        for (idx, expected_up_quota) in [(0, 4), (1, 3), (2, 2), (3, 1)] {
            let lease = pool
                .acquire_distinct_channel(TransferLane::Download, &dl_ids, &cancel_rx)
                .await
                .unwrap();
            dl_ids.push(lease.link_id());
            dls.push(lease);
            assert_eq!(
                pool.max_upload_workers(),
                expected_up_quota,
                "active_download_links = {} 时 max_upload_workers 必须精确等于 {expected_up_quota}",
                idx + 1
            );
        }
        // 4 条下载活跃时, 仅剩 1 条干净连给上传; 上传占满第 5 条后, 申第 2 路必须报 NoDistinctLink.
        let up1 = pool
            .acquire_distinct_channel(TransferLane::Upload, &[], &cancel_rx)
            .await
            .unwrap();
        assert_eq!(up1.link_id(), 5);
        let up2_err = pool
            .acquire_distinct_channel(TransferLane::Upload, &[up1.link_id()], &cancel_rx)
            .await
            .unwrap_err();
        assert!(is_no_distinct_link(&up2_err));

        // 释放 1 条下载后, max_upload_workers 立刻恢复为 2, 上传可直接补扩第 2 路.
        dls.pop();
        assert_eq!(pool.max_upload_workers(), 2);
        let up2 = pool
            .acquire_distinct_channel(TransferLane::Upload, &[up1.link_id()], &cancel_rx)
            .await
            .unwrap();
        assert_ne!(up2.link_id(), up1.link_id());

        // 全部释放后池内已有 5 条空闲连, 单向下载仍严格限 4 路 (绝不吃掉第 5 条对向保留余量).
        drop(up2);
        drop(up1);
        drop(dls);
        assert_eq!(pool.snapshot().active_links, 5);

        let mut full_dls = Vec::new();
        let mut full_ids = Vec::new();
        for _ in 0..4 {
            let lease = pool
                .acquire_distinct_channel(TransferLane::Download, &full_ids, &cancel_rx)
                .await
                .unwrap();
            full_ids.push(lease.link_id());
            full_dls.push(lease);
        }
        let extra_dl = pool
            .acquire_distinct_channel(TransferLane::Download, &full_ids, &cancel_rx)
            .await;
        assert!(is_no_distinct_link(&extra_dl.unwrap_err()));
        drop(full_dls);

        // 2) 对称校验活跃上传 1..=4 时 max_download_workers = (5 - u).clamp(1, 3).
        let mut ups = Vec::new();
        let mut up_ids = Vec::new();
        for expected_dl_quota in [3, 3, 2, 1] {
            let lease = pool
                .acquire_distinct_channel(TransferLane::Upload, &up_ids, &cancel_rx)
                .await
                .unwrap();
            up_ids.push(lease.link_id());
            ups.push(lease);
            assert_eq!(pool.max_download_workers(), expected_dl_quota);
        }
        drop(ups);

        // 3) 回归校验: max_conns = 4, single_dir_max_conns = 3 且 3 条下载活跃时,
        //    max_upload_workers 必须精确返回 1 (不再因旧式 .min(2) 虚报 2).
        let mut cfg4 = test_config();
        cfg4.max_conns = 4;
        cfg4.single_dir_max_conns = 3;
        let pool4 = TransferPool::with_config(FakeDialer::new(), cfg4);
        let mut d4 = Vec::new();
        let mut ids4 = Vec::new();
        for expected_up in [3, 2, 1] {
            let lease = pool4
                .acquire_distinct_channel(TransferLane::Download, &ids4, &cancel_rx)
                .await
                .unwrap();
            ids4.push(lease.link_id());
            d4.push(lease);
            assert_eq!(pool4.max_upload_workers(), expected_up);
        }
        drop(d4);
    }

    #[tokio::test]
    async fn lemon_eviction_fast_vs_slow_replaces_bad_link_with_fresh_dial() {
        let mut cfg = test_config();
        cfg.max_conns = 2;
        cfg.single_dir_max_conns = 2;
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), cfg);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 建立 2 条下载专连 (Link 1 与 Link 2) 达到池容量上限, 并在 Link 2 额外留 1 条空闲缓存通道验证同步清理.
        let fast = pool
            .acquire_distinct_channel(TransferLane::Download, &[], &cancel_rx)
            .await
            .unwrap();
        let slow = pool
            .acquire_distinct_channel(TransferLane::Download, &[fast.link_id()], &cancel_rx)
            .await
            .unwrap();
        assert_eq!((fast.link_id(), slow.link_id()), (1, 2));

        // 池已满 2 条连且排斥 Link 1 -> 必然复用 Link 2 开新通道, 归还后在 Link 2 上缓存 1 条空闲通道.
        let extra_on_slow = pool
            .acquire_distinct_channel(TransferLane::Download, &[fast.link_id()], &cancel_rx)
            .await
            .unwrap();
        assert_eq!(extra_on_slow.link_id(), 2);
        let slow_idle_sftp = extra_on_slow.sftp.clone();
        drop(extra_on_slow);
        assert!(!slow_idle_sftp.is_closed());
        assert_eq!(pool.snapshot().total_idle_channels, 1);

        let links = dialer.created_links();
        let link1 = links[0].clone();
        let link2 = links[1].clone();

        // Link 1 上报 1 MiB/s (健康快连), Link 2 上报 30 KiB/s (< 150 KiB/s 且慢于 5x) -> 精准踢除 Link 2.
        fast.report_throughput(1024 * 1024);
        slow.report_throughput(30 * 1024);

        // Link 2 立即移出活跃池进入 draining_slots, 空闲通道立即 abort, 且在途租约尚未结束前不关底层连接.
        assert!(slow_idle_sftp.is_closed());
        assert_eq!(pool.snapshot().active_links, 1);
        assert_eq!(pool.snapshot().draining_links, 1);
        assert_eq!(pool.snapshot().total_idle_channels, 0);
        assert_eq!(link1.graceful_closed(), 0);
        assert_eq!(link2.graceful_closed(), 0);

        // 立刻申请第 2 条独立下载连 -> 自动重拨全新 Link 3 (换新 TCP 端口/ECMP 路径), 绝不复用到 Link 2.
        let fresh = pool
            .acquire_distinct_channel(TransferLane::Download, &[fast.link_id()], &cancel_rx)
            .await
            .unwrap();
        assert_eq!(fresh.link_id(), 3);
        assert_eq!(pool.snapshot().active_links, 2);

        // 坏连租约归还后: 其 SFTP 通道直接 abort (绝不放回空闲队列), 排空归零并自动 graceful_close().
        let slow_active_sftp = slow.sftp.clone();
        drop(slow);
        assert!(slow_active_sftp.is_closed());
        assert_eq!(link2.graceful_closed(), 1);
        assert_eq!(pool.snapshot().draining_links, 0);
        assert_eq!(pool.snapshot().total_idle_channels, 0);

        // 验证空槽直接踢除路径: 归还 Link 3 形成空闲缓存通道, 再通过 report_link_throughput 判劣 -> 立刻关闭零排空残留.
        let fresh_sftp = fresh.sftp.clone();
        drop(fresh);
        assert!(!fresh_sftp.is_closed());
        let link3 = dialer.created_links()[2].clone();
        pool.report_link_throughput(3, TransferLane::Download, 20 * 1024);
        assert!(fresh_sftp.is_closed());
        assert_eq!(link3.graceful_closed(), 1);
        assert_eq!(pool.snapshot().active_links, 1);
        assert_eq!(pool.snapshot().draining_links, 0);

        drop(fast);
    }

    #[tokio::test]
    async fn lemon_eviction_anti_false_positive_guards() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 护栏 1: 单连接 30 KiB/s 或 0 B/s 绝不误杀 (永不踢除最后一条唯一连接).
        let dialer1 = FakeDialer::new();
        let pool1 = TransferPool::with_config(dialer1.clone(), test_config());
        let solo = pool1
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        solo.report_throughput(30 * 1024);
        solo.report_throughput(0);
        assert_eq!(pool1.snapshot().active_links, 1);
        assert_eq!(pool1.snapshot().draining_links, 0);
        assert_eq!(dialer1.created_links()[0].graceful_closed(), 0);
        drop(solo);

        // 护栏 2: 两条连接同慢 (80 KiB/s vs 100 KiB/s) 未达 5 倍差距 -> 均不误杀.
        let dialer2 = FakeDialer::new();
        let pool2 = TransferPool::with_config(dialer2.clone(), test_config());
        let l1 = pool2
            .acquire_distinct_channel(TransferLane::Download, &[], &cancel_rx)
            .await
            .unwrap();
        let l2 = pool2
            .acquire_distinct_channel(TransferLane::Download, &[l1.link_id()], &cancel_rx)
            .await
            .unwrap();
        l1.report_throughput(80 * 1024);
        l2.report_throughput(100 * 1024);
        l1.report_throughput(80 * 1024);
        assert_eq!(pool2.snapshot().active_links, 2);
        assert_eq!(pool2.snapshot().draining_links, 0);

        // 护栏 3: 全局慢网/弱网无健康快连 (>= 150 KiB/s) 时, 即便倍差 >= 5x 也绝不误杀抖动
        // (覆盖 0 B/s vs 0 B/s、10 KiB/s vs 60 KiB/s 与 1 B/s vs 10 B/s).
        l1.report_throughput(0);
        l2.report_throughput(0);
        assert_eq!(pool2.snapshot().active_links, 2);

        l1.report_throughput(60 * 1024);
        l2.report_throughput(10 * 1024);
        assert_eq!(pool2.snapshot().active_links, 2);
        assert_eq!(pool2.snapshot().draining_links, 0);

        l1.report_throughput(10);
        l2.report_throughput(1);
        assert_eq!(pool2.snapshot().active_links, 2);
        assert_eq!(pool2.snapshot().draining_links, 0);

        // 护栏 4: 跨方向样本隔离 (Link 1 上传 1 MiB/s 绝不触发 Link 2 下载 30 KiB/s 踢除).
        pool2.report_link_throughput(l1.link_id(), TransferLane::Upload, 1024 * 1024);
        l2.report_throughput(30 * 1024);
        assert_eq!(pool2.snapshot().active_links, 2);

        // 护栏 5: 达到 LEMON_MAX_BPS (150 KiB/s) 即使慢于快连 5 倍以上也绝不误杀.
        l1.report_throughput(2 * 1024 * 1024);
        l2.report_throughput(LEMON_MAX_BPS);
        assert_eq!(pool2.snapshot().active_links, 2);

        // 护栏 6: 快连样本超过 LEMON_SAMPLE_TTL (60s) 过期后不作为判定基准 -> 不误杀.
        let t0 = Instant::now();
        assert!(!pool2.shared.report_link_throughput_at(
            l1.link_id(),
            TransferLane::Download,
            1024 * 1024,
            t0,
        ));
        assert!(!pool2.shared.report_link_throughput_at(
            l2.link_id(),
            TransferLane::Download,
            30 * 1024,
            t0 + LEMON_SAMPLE_TTL + Duration::from_secs(1),
        ));
        assert_eq!(pool2.snapshot().active_links, 2);

        // 护栏 7: 对端已断活时池内仅剩 1 条存活连接 -> 绝不误杀唯一存活连.
        let links2 = dialer2.created_links();
        l1.report_throughput(1024 * 1024);
        links2[0].alive.store(false, Ordering::Release);
        l2.report_throughput(30 * 1024);
        assert_eq!(links2[1].graceful_closed(), 0);
        assert!(pool2.snapshot().links.iter().any(|s| s.link_id == 2));
        drop((l1, l2));

        // 护栏 8: 主连接兜底租约调用 report_throughput 为安全空操作, 绝不关闭主连接.
        let dialer_fb = FakeDialer::with_fail_after(0, DialErrorKind::AuthRejected);
        let primary = FakeLink::new(777, MockFs::shared(), 8);
        dialer_fb.set_fallback_primary(primary.clone());
        let pool_fb = TransferPool::with_config(dialer_fb, test_config());
        let fb_lease = pool_fb
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        fb_lease.report_throughput(10 * 1024);
        drop(fb_lease);
        assert!(primary.is_alive());
        assert_eq!(primary.graceful_closed(), 0);
        assert_eq!(primary.force_closed(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wait_for_pool_change_wakes_on_release_eviction_cancel_and_timeout() {
        let dialer = FakeDialer::new();
        let pool = TransferPool::with_config(dialer.clone(), test_config());
        let (cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 下载释放连接时立刻唤醒等待者并返回 true (远早于 5s 超时).
        let dl = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        let p1 = pool.clone();
        let c1 = cancel_rx.clone();
        let started = Instant::now();
        let waiter = tokio::spawn(async move {
            p1.wait_for_pool_change(&c1, Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(dl);
        let woke = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("归还连接必须立即唤醒 wait_for_pool_change")
            .unwrap();
        assert!(woke);
        assert!(started.elapsed() < Duration::from_secs(2));

        // 2) 劣质连接踢除时同样立刻唤醒等待者并返回 true.
        let l1 = pool
            .acquire_distinct_channel(TransferLane::Download, &[], &cancel_rx)
            .await
            .unwrap();
        let l2 = pool
            .acquire_distinct_channel(TransferLane::Download, &[l1.link_id()], &cancel_rx)
            .await
            .unwrap();
        l1.report_throughput(1024 * 1024);
        let p2 = pool.clone();
        let c2 = cancel_rx.clone();
        let evict_waiter = tokio::spawn(async move {
            p2.wait_for_pool_change(&c2, Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        l2.report_throughput(25 * 1024);
        let evict_woke = tokio::time::timeout(Duration::from_secs(1), evict_waiter)
            .await
            .expect("劣质连接踢除必须立即唤醒 wait_for_pool_change")
            .unwrap();
        assert!(evict_woke);
        drop((l1, l2));

        // 3) 无事件发生时按 timeout 正常返回 true 且单线程运行时零忙等.
        let timed_out = tokio::time::timeout(
            Duration::from_secs(1),
            pool.wait_for_pool_change(&cancel_rx, Duration::from_millis(30)),
        )
        .await
        .expect("超时等待不应挂死");
        assert!(timed_out);

        // 4) 收到取消信号立刻唤醒并返回 false; 已取消状态下直接返回 false.
        let p3 = pool.clone();
        let c3 = cancel_rx.clone();
        let cancel_waiter = tokio::spawn(async move {
            p3.wait_for_pool_change(&c3, Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = cancel_tx.send(true);
        let cancel_res = tokio::time::timeout(Duration::from_secs(1), cancel_waiter)
            .await
            .expect("取消必须立即唤醒 wait_for_pool_change")
            .unwrap();
        assert!(!cancel_res);
        assert!(
            !pool
                .wait_for_pool_change(&cancel_rx, Duration::from_secs(5))
                .await
        );

        // 5) 连接池退役时同样立刻返回 false.
        let (_cancel_tx2, cancel_rx2) = watch::channel(false);
        let p4 = pool.clone();
        let c4 = cancel_rx2.clone();
        let retire_waiter = tokio::spawn(async move {
            p4.wait_for_pool_change(&c4, Duration::from_secs(5)).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        pool.retire_graceful();
        let retire_res = tokio::time::timeout(Duration::from_secs(1), retire_waiter)
            .await
            .expect("连接池退役必须立即唤醒 wait_for_pool_change")
            .unwrap();
        assert!(!retire_res);
    }

    #[tokio::test]
    async fn degraded_pool_2_to_4_links_never_starves_download_under_active_uploads() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        for cap in [2usize, 3, 4] {
            let dialer = FakeDialer::with_fail_after(cap, DialErrorKind::ConnectionLimit);
            let pool = TransferPool::with_config(dialer, test_config());

            // 上传先占满全部 cap 条专连; 随后下载首路尝试扩第 cap+1 条触发 ConnectionLimit 降级至 max_allowed = cap,
            // 绝不能在 WaitState 中永久饿死, 必须对称退化为 degraded_shared = true 并立即返回.
            let mut ups = Vec::new();
            let mut up_ids = Vec::new();
            for _ in 0..cap {
                let u = pool
                    .acquire_distinct_channel(TransferLane::Upload, &up_ids, &cancel_rx)
                    .await
                    .unwrap();
                up_ids.push(u.link_id());
                ups.push(u);
            }

            let dl1 = tokio::time::timeout(
                Duration::from_secs(1),
                pool.acquire_channel(TransferLane::Download, &cancel_rx),
            )
            .await
            .expect("降级池满载上传时下载首路绝不能饿死")
            .unwrap();
            assert_eq!(pool.snapshot().max_allowed_conns, cap);
            assert!(dl1.degraded_shared);
            assert!(dl1.is_shared_bidirectional());

            // 额外多路独立下载 (exclude 非空) 仍不得继续侵入其余上传槽位.
            let dl2 = pool
                .acquire_distinct_channel(TransferLane::Download, &[dl1.link_id()], &cancel_rx)
                .await;
            assert!(is_no_distinct_link(&dl2.unwrap_err()));

            drop(dl1);
            drop(ups);
        }
    }

    #[test]
    fn parallel_upload_support_state_transitions() {
        let pool = TransferPool::with_config(FakeDialer::new(), test_config());
        assert_eq!(pool.parallel_upload_support(), ParallelUploadSupport::Unknown);

        pool.mark_parallel_upload_verified();
        assert_eq!(
            pool.parallel_upload_support(),
            ParallelUploadSupport::Verified
        );

        pool.disable_parallel_upload("fstat probe mismatch");
        assert_eq!(
            pool.parallel_upload_support(),
            ParallelUploadSupport::Disabled("fstat probe mismatch".into())
        );

        // 禁用后不得被后续 verified 覆盖.
        pool.mark_parallel_upload_verified();
        assert_eq!(
            pool.parallel_upload_support(),
            ParallelUploadSupport::Disabled("fstat probe mismatch".into())
        );
    }

    #[tokio::test]
    async fn fallback_primary_caps_concurrency_reuses_idle_and_handles_channel_limit() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 无法拨专连 (如非可复用认证) 时, 建议小文件并发必须直接收敛至 1, 且顺序租约 0-RTT 复用单条兜底通道.
        let dialer = FakeDialer::new();
        dialer.can_dial.store(false, Ordering::Release);
        let primary = FakeLink::new(700, MockFs::shared(), 8);
        dialer.set_fallback_primary(primary.clone());
        let pool = TransferPool::with_config(dialer, test_config());

        assert_eq!(pool.recommended_small_file_concurrency(6), 1);

        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert!(l1.is_fallback_primary());
        assert!(!l1.reused_idle());
        assert_eq!(primary.opens(), 1);
        drop(l1);

        let l2 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert!(l2.is_fallback_primary());
        assert!(l2.reused_idle(), "健康主连兜底通道应被下一次顺序请求 0-RTT 复用");
        assert_eq!(primary.opens(), 1);

        // 2) 并发租约严格受 FALLBACK_PRIMARY_MAX_CHANNELS (2) 限制, 第 3 个请求须等待直至前序释放并复用.
        let l3 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(primary.opens(), 2);

        let pool_c = pool.clone();
        let cancel_c = cancel_rx.clone();
        let waiter = tokio::spawn(async move {
            pool_c
                .acquire_channel(TransferLane::Upload, &cancel_c)
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!waiter.is_finished(), "达到主连兜底并发上限后第 3 路必须排队等待");

        drop(l2);
        let l4 = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("释放兜底通道后等待方应立即唤醒")
            .unwrap()
            .unwrap();
        assert!(l4.reused_idle(), "前序健康通道归还后等待方应直接复用");
        assert_eq!(primary.opens(), 2);
        drop(l3);
        drop(l4);

        // 池优雅退役必须清理缓存的兜底空闲通道, 且绝不关闭主 SSH 连接.
        pool.retire_graceful();
        assert!(primary.is_alive());
        assert_eq!(primary.force_closed(), 0);
        assert_eq!(primary.graceful_closed(), 0);

        // 3) 服务端主连仅允许 1 条 SFTP 通道 (MaxSessions 紧张) 时, 遇 ChannelOpenFailure 须收紧至 1 并在前序释放后无损复用.
        let dialer_cap1 = FakeDialer::with_fail_after(0, DialErrorKind::AuthRejected);
        let primary_cap1 = FakeLink::with_server_cap(701, MockFs::shared(), 8, 1);
        dialer_cap1.set_fallback_primary(primary_cap1.clone());
        let pool_cap1 = TransferPool::with_config(dialer_cap1, test_config());

        let first = pool_cap1
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(primary_cap1.opens(), 1);
        // 首次建专连失败进入退避冷却期后, 建议小文件并发也必须降为 1.
        assert_eq!(pool_cap1.recommended_small_file_concurrency(6), 1);

        let pool_cap1_c = pool_cap1.clone();
        let cancel_cap1_c = cancel_rx.clone();
        let second_task = tokio::spawn(async move {
            pool_cap1_c
                .acquire_channel(TransferLane::Upload, &cancel_cap1_c)
                .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !second_task.is_finished(),
            "主连仅剩 1 条 SFTP 名额时并发第 2 路遇 ChannelOpenFailure 应收紧并等待复用"
        );

        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(1), second_task)
            .await
            .expect("释放唯一主连通道后第 2 路应复用成功")
            .unwrap()
            .unwrap();
        assert!(second.is_fallback_primary());
        assert!(second.reused_idle());
        assert_eq!(primary_cap1.opens(), 1);
        drop(second);
        assert!(primary_cap1.is_alive());
        assert_eq!(primary_cap1.force_closed(), 0);
    }

    #[tokio::test]
    async fn fallback_waiter_exits_to_dedicated_link_when_cooldown_expires_or_slot_appears() {
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        // 1) 瞬态建专连失败进入冷却期并占满主连兜底通道后, 排队等待方在冷却到期时应及时退出兜底循环并建立专连,
        //    且不会在冷却结束后额外多睡一整轮 channel_wait_retry_interval.
        let dialer = FakeDialer::new();
        dialer.set_fail_first(1);
        let primary = FakeLink::new(800, MockFs::shared(), 8);
        dialer.set_fallback_primary(primary.clone());
        let cfg = PoolConfig {
            channel_wait_retry_interval: Duration::from_secs(5),
            ..test_config()
        };
        let pool = TransferPool::with_config(dialer.clone(), cfg.clone());

        let l1 = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let l2 = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert!(l1.is_fallback_primary());
        assert!(l2.is_fallback_primary());
        assert_eq!(dialer.dial_attempts.load(Ordering::Acquire), 1);

        // 将冷却截止点缩短至 120ms (远小于 5s 重试间隔), 验证等待方在两路兜底租约全程未释放时仍能准时退出并切回专连.
        {
            let mut inner = pool
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let cool = inner.cooldown.as_mut().expect("瞬态拨号失败后应处于冷却期");
            cool.until = Instant::now() + Duration::from_millis(120);
        }

        let pool_c = pool.clone();
        let cancel_c = cancel_rx.clone();
        let waiter = tokio::spawn(async move {
            pool_c
                .acquire_channel(TransferLane::Upload, &cancel_c)
                .await
        });

        let l3 = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("冷却到期后等待方应退出主连兜底并迅速建立专连, 而非空等 5s 或长任务结束")
            .unwrap()
            .unwrap();
        assert!(!l3.is_fallback_primary(), "冷却到期后应切回独立专连而非继续走主连兜底");
        assert_ne!(l3.link_id(), primary.meta.link_id);
        assert_eq!(dialer.dial_attempts.load(Ordering::Acquire), 2);
        // 确认前两路主连兜底租约全程保持占用.
        assert!(l1.is_fallback_primary());
        assert!(l2.is_fallback_primary());
        drop(l3);
        drop(l2);
        drop(l1);

        // 2) 排队任务已停在主连兜底等待中时, 若专连池出现新存活槽位并广播状态变化, 应立即唤醒并改用该专连.
        let dialer2 = FakeDialer::new();
        dialer2.set_fail_first(1);
        let primary2 = FakeLink::new(801, MockFs::shared(), 8);
        dialer2.set_fallback_primary(primary2.clone());
        let pool2 = TransferPool::with_config(dialer2, cfg);

        let f1 = pool2
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        let f2 = pool2
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert!(f1.is_fallback_primary());
        assert!(f2.is_fallback_primary());

        let pool2_c = pool2.clone();
        let cancel2_c = cancel_rx.clone();
        let waiter2 = tokio::spawn(async move {
            pool2_c
                .acquire_channel(TransferLane::Upload, &cancel2_c)
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !waiter2.is_finished(),
            "冷却期内且主连兜底通道占满时第 3 路必须处于等待状态"
        );

        let dedicated = FakeLink::new(802, MockFs::shared(), 8);
        {
            let mut inner = pool2
                .shared
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut to_abort = Vec::new();
            let mut to_close = Vec::new();
            inner.publish_slot(
                LinkSlot::new(dedicated.clone() as Arc<dyn PoolLinkHandle>, Instant::now()),
                &pool2.shared.config,
                Instant::now(),
                &mut to_abort,
                &mut to_close,
            );
            assert!(to_abort.is_empty());
            assert!(to_close.is_empty());
        }
        pool2.shared.state_notify.notify_waiters();

        let l_ded = tokio::time::timeout(Duration::from_secs(1), waiter2)
            .await
            .expect("新专连发布并唤醒后等待方应立即退出主连兜底")
            .unwrap()
            .unwrap();
        assert!(!l_ded.is_fallback_primary());
        assert_eq!(l_ded.link_id(), 802);
        assert_eq!(dedicated.opens(), 1);
        // 确认主连兜底的两路长租约仍未被释放.
        assert!(f1.is_fallback_primary());
        assert!(f2.is_fallback_primary());
        drop(l_ded);
        drop(f2);
        drop(f1);
    }

    #[tokio::test]
    async fn has_dedicated_links_and_lock_free_shared_bidirectional_stay_synced() {
        let dialer = FakeDialer::new();
        let cfg = PoolConfig {
            max_conns: 1,
            single_dir_max_conns: 1,
            expand_gap: Duration::ZERO,
            ..PoolConfig::default()
        };
        let pool = TransferPool::with_config(dialer, cfg);
        assert!(!pool.has_dedicated_links());

        let (_tx, cancel_rx) = watch::channel(false);
        let dl = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert!(pool.has_dedicated_links());
        assert!(!dl.is_shared_bidirectional());
        assert!(!pool.is_link_shared_bidirectional(dl.link_id()));

        let ul = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .unwrap();
        assert_eq!(dl.link_id(), ul.link_id());
        assert!(dl.is_shared_bidirectional());
        assert!(ul.is_shared_bidirectional());
        assert!(pool.is_link_shared_bidirectional(dl.link_id()));

        drop(ul);
        assert!(!dl.is_shared_bidirectional());
        assert!(!pool.is_link_shared_bidirectional(dl.link_id()));
        drop(dl);
    }

    #[tokio::test]
    async fn subsystem_unavailable_removes_unused_dedicated_slot_without_retry_or_suspect() {
        struct NoSftpLink {
            meta: PoolLinkMeta,
            opens: AtomicUsize,
            graceful_closed: AtomicUsize,
        }

        impl PoolLinkHandle for NoSftpLink {
            fn meta(&self) -> &PoolLinkMeta {
                &self.meta
            }
            fn open_sftp(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>> {
                self.opens.fetch_add(1, Ordering::AcqRel);
                Box::pin(async {
                    Err(Error::new(super::super::sftp::SftpError::SubsystemUnavailable(
                        "服务器未安装 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)".into(),
                    )))
                })
            }
            fn is_alive(&self) -> bool {
                true
            }
            fn force_close(&self) {}
            fn graceful_close(&self) {
                self.graceful_closed.fetch_add(1, Ordering::AcqRel);
            }
        }

        struct NoSftpDialer {
            link: Arc<NoSftpLink>,
            dials: AtomicUsize,
        }

        impl LinkDialer for NoSftpDialer {
            fn dial_transfer_link(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>> {
                self.dials.fetch_add(1, Ordering::AcqRel);
                let link = Arc::clone(&self.link);
                Box::pin(async move { Ok(link as Arc<dyn PoolLinkHandle>) })
            }
        }

        let link = Arc::new(NoSftpLink {
            meta: PoolLinkMeta {
                link_id: 901,
                via_proxy: false,
                route_label: "直连",
                remote_banner: "SSH-2.0-dropbear_2022.83".into(),
                supports_parallel_upload: false,
                write_stats: Arc::new(TransferWriteStats::new()),
                max_channels: 4,
            },
            opens: AtomicUsize::new(0),
            graceful_closed: AtomicUsize::new(0),
        });
        let dialer = Arc::new(NoSftpDialer {
            link: Arc::clone(&link),
            dials: AtomicUsize::new(0),
        });
        let pool = TransferPool::new(dialer.clone());
        let (_tx, cancel_rx) = watch::channel(false);

        let err = pool
            .acquire_channel(TransferLane::Upload, &cancel_rx)
            .await
            .err()
            .expect("无 SFTP 服务时申请通道必须报错");
        assert!(super::super::sftp::is_sftp_subsystem_unavailable(&err));
        assert_eq!(dialer.dials.load(Ordering::Acquire), 1, "不得重复拨号重试");
        assert_eq!(link.opens.load(Ordering::Acquire), 1, "不得重复打开 SFTP 通道");
        assert_eq!(link.graceful_closed.load(Ordering::Acquire), 1, "不可用专连应立即礼貌关闭");
        assert!(!pool.has_dedicated_links(), "不得在 slots[0] 遗留常驻僵尸专连");
    }
}
