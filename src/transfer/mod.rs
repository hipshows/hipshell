//! 高性能对称文件传输引擎门面与生产级 `russh` 拨号实现.
//!
//! 模块拓扑:
//! - `transport`: 底层 TCP 建连、代理握手、Windows `SO_SNDBUF`/ISB 调优、解耦写缓冲、无锁流量统计与对端 Banner 白名单.
//! - `sftp`: 零拷贝 SFTP v3 协议客户端 (`RusshSftpV3`) 与对象安全 `SftpClient` trait.
//! - `pool`: 单锁上下行硬泳道传输连接池 (`TransferPool`) 与 RAII 通道租约 (`ChannelLease`).
//! - `telemetry`: 统一取消令牌 (`CancellationToken`)、1.5s 滑窗测速汇流 (`ProgressSink`) 与上下行对称诊断报告 (`TransferReport`).
//! - `resume`: 进程内临时文件独占注册表 (`PartOwnerRegistry`)、断点区间集合 (`TransferResume`)、32 KiB 尾块校验与跨平台原子提交.
//! - `pipeline`: 统一单流/多路分段下载与 Phase 3 4 门控并行上传流水线 (`run_download` / `run_upload`).
//! - `directory`: 分层并发 `mkdir`、有界并发 `readdir`、多连接小文件并发快路径与单文件故障隔离目录引擎.

pub mod directory;
pub mod pipeline;
pub mod pool;
pub mod resume;
pub mod sftp;
pub mod telemetry;
pub mod transport;

use anyhow::{Context, Error, Result};
use russh::{
    Disconnect, client,
    keys::{self, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use std::{
    collections::HashMap,
    future::Future,
    net::Shutdown,
    path::Path,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, oneshot};
use zeroize::Zeroizing;

pub use directory::{
    DirectoryProgressCallback, DirectoryProgressSnapshot, DirectoryTransferOptions,
    DirectoryTransferOutcome, run_directory_download, run_directory_upload,
};
pub use pipeline::{
    DownloadOutcome, DownloadRequest, UploadOutcome, UploadRequest, is_pool_retired,
    is_pool_stopped, is_transfer_cancelled, is_transfer_commit_uncertain, is_transfer_retryable,
    run_download, run_upload,
};
pub use pool::{
    ChannelLease, LINK_DEFAULT_MAX_CHANNELS, LinkDialer, ParallelUploadSupport, PoolConfig,
    PoolDialError, PoolError, PoolLinkHandle, PoolLinkMeta, PoolSnapshot, TransferLane,
    TransferPool,
};
pub use resume::{
    CommitUncertainError, PartOwnerRegistry, ResumeSessionIdentity, TransferResume,
    is_commit_uncertain, local_part_path, part_meta_path, part_tag, remote_part_path,
    retry_local_file_change,
};
pub use sftp::{
    DEFAULT_HANDSHAKE_TIMEOUT, RusshSftpV3, SftpAttrs, SftpClient, SftpDirEntry, SftpError,
    SftpHandle, SftpLimits, SftpOpenFlags, SftpStatusCode,
};
pub use telemetry::{
    CancellationToken, ProgressCallback, ProgressSink, ProgressUpdate, ReportPublishCallback,
    TransferDirection, TransferOutcome, TransferReport,
};
pub use transport::{
    LinkRole, LinkTrafficObserver, LinkTrafficState, PreparedTcpLink, ProxyRoute, RemoteBannerCell,
    TransferWriteStats, WriteMetricsSnapshot,
};

/// 单会话上传通道在途写块并发信号量上限 (防止多并发上传同时把高延迟链路内存打满).
pub const SESSION_UPLOAD_INFLIGHT_PERMITS: usize = 192;
/// 独立传输连接无代理/直连空闲超过此时长复用前探活 (30s).
const TRANSFER_IDLE_PROBE_MS: u64 = 30_000;
/// 代理或 TUN/Fake-IP 透明代理链路空闲超过此时长复用前探活 (12s).
const TRANSFER_PROXY_IDLE_PROBE_MS: u64 = 12_000;
/// 探活时近期活跃流量豁免窗口 (5s).
const TRANSFER_FLOW_EXEMPT_MS: u64 = 5_000;
/// 单次 `send_ping` 探活超时 (6s).
const TRANSFER_PING_TIMEOUT: Duration = Duration::from_secs(6);
/// 单条连接未答复 `channel_open_session` 超此时长即计为陈旧挂起 (30s).
const TRANSFER_STALE_OPEN_AGE: Duration = Duration::from_secs(30);
/// 单条连接陈旧未答复 `channel_open_session` 上限 (4 次), 达到后判定连接僵死拒绝继续堆发.
const TRANSFER_STALE_OPEN_LIMIT: usize = 4;

// 各连接 (按 Arc<client::Handle> 对象地址) 在途 `channel_open_session` 的发出时刻;
// 后台打开任务持有 Arc<client::Handle>, 条目存在期间对象地址不会被释放复用.
static PENDING_TRANSFER_OPENS: LazyLock<Mutex<HashMap<usize, Vec<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn stale_transfer_opens(key: usize, age: Duration) -> usize {
    PENDING_TRANSFER_OPENS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
        .map_or(0, |list| list.iter().filter(|t| t.elapsed() >= age).count())
}

struct PendingTransferOpenGuard {
    key: usize,
    started: Instant,
    active: bool,
}

impl PendingTransferOpenGuard {
    fn register(key: usize) -> Self {
        let started = Instant::now();
        PENDING_TRANSFER_OPENS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key)
            .or_default()
            .push(started);
        Self {
            key,
            started,
            active: true,
        }
    }

    fn finish(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut map = PENDING_TRANSFER_OPENS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = map.get_mut(&self.key) {
            if let Some(pos) = list.iter().position(|t| *t == self.started) {
                list.swap_remove(pos);
            }
            if list.is_empty() {
                map.remove(&self.key);
            }
        }
    }
}

impl Drop for PendingTransferOpenGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

/// 先丢弃读取半部防止有界通道满载阻塞 `russh` 主循环, 再后台异步发送 `SSH_MSG_CHANNEL_CLOSE` 归还远端 `MaxSessions`.
fn close_channel_detached(channel: russh::Channel<client::Msg>) {
    let (_, writer) = channel.split();
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(10), writer.close()).await;
        });
    }
}

/// 通道打开/握手阶段自动关闭守卫: 避免任何取消、超时或早退路径直接 drop `russh::Channel` 泄漏远端会话名额.
struct ClosingSftpChannel(Option<russh::Channel<client::Msg>>);

impl ClosingSftpChannel {
    fn take(&mut self) -> Option<russh::Channel<client::Msg>> {
        self.0.take()
    }
}

impl Drop for ClosingSftpChannel {
    fn drop(&mut self) {
        if let Some(channel) = self.0.take() {
            close_channel_detached(channel);
        }
    }
}

/// 在独立后台任务内完成 `RusshSftpV3::start_on_channel`:
/// 即使调用方在 `select!`/超时/任务 `abort` 中提前丢弃 Future, 后台任务仍会收尾关闭或中止迟到通道, 杜绝 `MaxSessions` 泄漏.
async fn start_sftp_on_channel_drop_safe(
    channel: russh::Channel<client::Msg>,
    deadline: tokio::time::Instant,
) -> Result<Arc<dyn SftpClient>> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        close_channel_detached(channel);
        return Err(PoolError::ChannelOpenTimeout.into());
    }
    let (tx, rx) = oneshot::channel::<Result<Arc<dyn SftpClient>>>();
    tokio::spawn(async move {
        if tx.is_closed() {
            close_channel_detached(channel);
            return;
        }
        let res = RusshSftpV3::start_on_channel(channel, remaining)
            .await
            .map(|c| Arc::new(c) as Arc<dyn SftpClient>)
            .context("初始化 SFTP 通道失败");
        if let Err(Ok(unsent_client)) = tx.send(res) {
            unsent_client.abort();
        }
    });
    match tokio::time::timeout_at(deadline, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(PoolError::LinkClosed.into()),
        Err(_) => Err(PoolError::ChannelOpenTimeout.into()),
    }
}

/// 在持有 `Arc<client::Handle<H>>` 的连接上防泄漏地打开 SFTP v3 通道:
/// 将 `channel_open_session` 与 SFTP 握手整体托管给独立后台任务, 任何外层取消/超时均自动关闭迟到通道并追踪陈旧挂起数.
pub async fn open_sftp_channel_v3_arc<H: client::Handler + 'static>(
    handle: Arc<client::Handle<H>>,
    timeout: Duration,
) -> Result<Arc<dyn SftpClient>> {
    let key = Arc::as_ptr(&handle) as usize;
    if stale_transfer_opens(key, TRANSFER_STALE_OPEN_AGE) >= TRANSFER_STALE_OPEN_LIMIT {
        return Err(Error::new(russh::Error::SendError).context("服务器长时间未答复通道打开请求"));
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let (tx, rx) = oneshot::channel::<Result<Arc<dyn SftpClient>>>();
    tokio::spawn(async move {
        let mut pending_guard = PendingTransferOpenGuard::register(key);
        let opened = handle.channel_open_session().await;
        pending_guard.finish();
        let mut ch_guard = match opened {
            Ok(channel) => ClosingSftpChannel(Some(channel)),
            Err(err) => {
                let _ = tx.send(Err(Error::from(err).context("打开 SFTP 通道失败")));
                return;
            }
        };
        if tx.is_closed() {
            return;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = tx.send(Err(PoolError::ChannelOpenTimeout.into()));
            return;
        }
        let Some(channel) = ch_guard.take() else {
            return;
        };
        let res = RusshSftpV3::start_on_channel(channel, remaining)
            .await
            .map(|c| Arc::new(c) as Arc<dyn SftpClient>)
            .context("初始化 SFTP 通道失败");
        if let Err(Ok(unsent_client)) = tx.send(res) {
            unsent_client.abort();
        }
    });
    match tokio::time::timeout_at(deadline, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(PoolError::LinkClosed.into()),
        Err(_) => Err(PoolError::ChannelOpenTimeout.into()),
    }
}

static NEXT_POOL_LINK_ID: AtomicU64 = AtomicU64::new(1);

/// 分配进程内全局唯一且单调递增的连接池链接 ID (避免裸指针地址复用冲突).
pub fn next_pool_link_id() -> u64 {
    NEXT_POOL_LINK_ID.fetch_add(1, Ordering::Relaxed)
}

/// 独立传输连接自动建连使用的内存认证凭据 (会话强制关闭或退役时立即清空).
#[derive(Clone)]
pub enum TransferAuth {
    Password(Zeroizing<String>),
    Key(Arc<keys::PrivateKey>),
}

/// 独立传输连接异常断开时上报给上层的诊断快照 (供断连日志留痕).
#[derive(Clone, Debug)]
pub struct TransferLinkDisconnect {
    pub link_id: u64,
    pub via_proxy: bool,
    pub local_addr: Option<std::net::SocketAddr>,
    pub peer_addr: Option<std::net::SocketAddr>,
    pub remote_banner: String,
    pub cipher: String,
    pub kex: String,
    pub strict_kex: bool,
    pub kex_count: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub uptime_ms: u64,
    pub summary: String,
    pub raw_reason: String,
}

/// 独立传输连接断连回调类型.
pub type TransferDisconnectHook = Arc<dyn Fn(&TransferLinkDisconnect) + Send + Sync>;
/// 建连/重协商时用于复核 MCP 授权是否仍然有效的回调类型.
pub type McpPermitCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// 在已认证的 `russh` 会话句柄上打开 SFTP v3 通道并完成握手 (保留 `russh::Error::ChannelOpenFailure` 以便池识别限额).
pub async fn open_sftp_channel_v3<H: client::Handler + 'static>(
    handle: &client::Handle<H>,
    timeout: Duration,
) -> Result<Arc<dyn SftpClient>> {
    let deadline = tokio::time::Instant::now() + timeout;
    let channel = tokio::time::timeout_at(deadline, handle.channel_open_session())
        .await
        .map_err(|_| Error::from(PoolError::ChannelOpenTimeout))?
        .context("打开 SFTP 通道失败")?;
    start_sftp_on_channel_drop_safe(channel, deadline).await
}

/// 使用密码执行 SSH 认证 (供主连接与独立传输连接共用).
pub async fn authenticate_password<H: client::Handler>(
    handle: &mut client::Handle<H>,
    user: &str,
    password: &str,
    timeout_secs: u64,
) -> Result<bool> {
    Ok(tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        handle.authenticate_password(user, password),
    )
    .await
    .context("SSH 密码认证超时")??
    .success())
}

/// 使用私钥执行 SSH 公钥认证 (自动协商最佳 RSA 摘要算法, 供主连接与独立传输连接共用).
pub async fn authenticate_key<H: client::Handler>(
    handle: &mut client::Handle<H>,
    user: &str,
    key: Arc<keys::PrivateKey>,
    hash_timeout_secs: u64,
    auth_timeout_secs: u64,
) -> Result<bool> {
    let hash = match tokio::time::timeout(
        Duration::from_secs(hash_timeout_secs),
        handle.best_supported_rsa_hash(),
    )
    .await
    {
        Ok(Ok(Some(alg))) => alg,
        _ => None,
    };
    let key_with_alg = PrivateKeyWithHashAlg::new(key, hash);
    Ok(tokio::time::timeout(
        Duration::from_secs(auth_timeout_secs),
        handle.authenticate_publickey(user, key_with_alg),
    )
    .await
    .context("SSH 公钥认证超时")??
    .success())
}

fn host_key_fingerprint(key: &PublicKeyOrCertificate) -> String {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => {
            key.fingerprint(HashAlg::Sha256).to_string()
        }
        PublicKeyOrCertificate::Certificate(cert) => keys::PublicKey::from(cert.public_key().clone())
            .fingerprint(HashAlg::Sha256)
            .to_string(),
    }
}

fn sanitize_line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(512).collect()
}

// ============================================================================
// 1. 独立传输连接 SSH Handler 与链接句柄 RusshPoolLinkHandle
// ============================================================================

#[derive(Default)]
struct TransferKexDiag {
    cipher: String,
    kex: String,
    strict_kex: bool,
    kex_count: u64,
}

/// 独立传输专用 SSH 连接的 `russh::client::Handler`:
/// - `kex_done` 通过 `RemoteBannerCell::record_from_session` 精确采集远端 Banner 供并行上传门控使用;
/// - `check_server_key` 严格校验与主连接一致的 SHA-256 指纹 (及可选 MCP 授权复核), 不弹窗;
/// - `disconnected` 仅在非本端主动关闭且已完成认证时上报诊断快照.
pub struct TransferSshHandler {
    link_id: u64,
    via_proxy: bool,
    local_addr: Option<std::net::SocketAddr>,
    peer_addr: Option<std::net::SocketAddr>,
    traffic: Arc<LinkTrafficState>,
    banner: Arc<RemoteBannerCell>,
    confirmed_fingerprint: String,
    mcp_permit_check: Option<McpPermitCheck>,
    user_closed: Arc<AtomicBool>,
    authenticated: Arc<AtomicBool>,
    connected_at: Arc<Mutex<Option<Instant>>>,
    kex_diag: Mutex<TransferKexDiag>,
    disconnect_hook: Option<TransferDisconnectHook>,
}

impl client::Handler for TransferSshHandler {
    type Error = russh::Error;

    async fn data(
        &mut self,
        _channel: russh::ChannelId,
        _data: &[u8],
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.traffic.on_tcp_rx(0, true);
        Ok(())
    }

    async fn extended_data(
        &mut self,
        _channel: russh::ChannelId,
        _ext: u32,
        _data: &[u8],
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.traffic.on_tcp_rx(0, true);
        Ok(())
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.banner.record_from_session(session);
        self.traffic.on_tcp_rx(0, true);
        let mut diag = self.kex_diag.lock().unwrap_or_else(PoisonError::into_inner);
        diag.kex_count = diag.kex_count.saturating_add(1);
        diag.cipher = names.cipher.as_ref().to_owned();
        diag.kex = names.kex.as_ref().to_owned();
        diag.strict_kex = names.strict_kex();
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        if let Some(check) = &self.mcp_permit_check
            && !check()
        {
            return Ok(false);
        }
        Ok(host_key_fingerprint(key) == self.confirmed_fingerprint)
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> std::result::Result<(), Self::Error> {
        let (summary, raw_reason, result) = match reason {
            client::DisconnectReason::ReceivedDisconnect(info) => {
                let msg = sanitize_line(&info.message);
                (
                    format!("服务器断开 ({:?}) {msg}", info.reason_code),
                    format!("ReceivedDisconnect({:?}: {msg})", info.reason_code),
                    Ok(()),
                )
            }
            client::DisconnectReason::Error(err) => {
                let raw = sanitize_line(&err.to_string());
                (format!("独立传输连接异常断开: {raw}"), raw, Err(err))
            }
        };

        if !self.user_closed.load(Ordering::Acquire)
            && self.authenticated.load(Ordering::Acquire)
            && let Some(hook) = &self.disconnect_hook
        {
            let diag = self.kex_diag.lock().unwrap_or_else(PoisonError::into_inner);
            let uptime_ms = self
                .connected_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .map_or(0, |t| t.elapsed().as_millis().min(u64::MAX as u128) as u64);
            let snapshot = TransferLinkDisconnect {
                link_id: self.link_id,
                via_proxy: self.via_proxy,
                local_addr: self.local_addr,
                peer_addr: self.peer_addr,
                remote_banner: self.banner.as_str().to_owned(),
                cipher: diag.cipher.clone(),
                kex: diag.kex.clone(),
                strict_kex: diag.strict_kex,
                kex_count: diag.kex_count,
                rx_bytes: self.traffic.rx_bytes.load(Ordering::Relaxed),
                tx_bytes: self.traffic.tx_bytes.load(Ordering::Relaxed),
                uptime_ms,
                summary,
                raw_reason,
            };
            hook(&snapshot);
        }

        result
    }
}

/// 生产级 `PoolLinkHandle` 实现: 同时支持独立传输专连与主连接兜底句柄.
/// 主连接兜底句柄 (`is_fallback_primary == true`) 严格禁止 `force_close` / `graceful_close` 关闭主会话.
pub struct RusshPoolLinkHandle<H: client::Handler + 'static> {
    handle: Arc<client::Handle<H>>,
    meta: PoolLinkMeta,
    shutdown_socket: Option<Arc<Mutex<Option<std::net::TcpStream>>>>,
    user_closed: Option<Arc<AtomicBool>>,
    traffic: Option<Arc<LinkTrafficState>>,
    via_proxy_or_tun: bool,
    is_fallback_primary: bool,
}

impl<H: client::Handler + 'static> RusshPoolLinkHandle<H> {
    /// 封装独立传输专连句柄.
    #[allow(clippy::too_many_arguments)]
    pub fn dedicated(
        handle: Arc<client::Handle<H>>,
        meta: PoolLinkMeta,
        shutdown_socket: std::net::TcpStream,
        user_closed: Arc<AtomicBool>,
        traffic: Arc<LinkTrafficState>,
        via_proxy_or_tun: bool,
    ) -> Self {
        Self {
            handle,
            meta,
            shutdown_socket: Some(Arc::new(Mutex::new(Some(shutdown_socket)))),
            user_closed: Some(user_closed),
            traffic: Some(traffic),
            via_proxy_or_tun,
            is_fallback_primary: false,
        }
    }

    /// 封装主 SSH 连接作为连接池降级兜底句柄 (仅开 SFTP 通道, 永不关闭主连接).
    #[allow(clippy::too_many_arguments)]
    pub fn fallback_primary(
        handle: Arc<client::Handle<H>>,
        link_id: u64,
        via_proxy: bool,
        route_label: &'static str,
        remote_banner: String,
        supports_parallel_upload: bool,
        write_stats: Arc<TransferWriteStats>,
    ) -> Self {
        Self {
            handle,
            meta: PoolLinkMeta {
                link_id,
                via_proxy,
                route_label,
                remote_banner,
                supports_parallel_upload,
                write_stats,
                max_channels: LINK_DEFAULT_MAX_CHANNELS,
            },
            shutdown_socket: None,
            user_closed: None,
            traffic: None,
            via_proxy_or_tun: via_proxy || route_label == "TUN/Fake-IP",
            is_fallback_primary: true,
        }
    }

    fn close_dedicated_link(&self, graceful: bool) {
        if self.is_fallback_primary {
            return;
        }
        if let Some(flag) = &self.user_closed {
            flag.store(true, Ordering::Release);
        }
        let socket = self
            .shutdown_socket
            .as_ref()
            .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take());
        let handle = Arc::clone(&self.handle);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                if !handle.is_closed() {
                    let wait = if graceful {
                        Duration::from_secs(2)
                    } else {
                        Duration::from_millis(800)
                    };
                    let _ = tokio::time::timeout(
                        wait,
                        handle.disconnect(Disconnect::ByApplication, "关闭连接", "zh-CN"),
                    )
                    .await;
                    if graceful {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
                if let Some(sock) = socket {
                    let _ = sock.shutdown(Shutdown::Both);
                }
            });
        } else if let Some(sock) = socket {
            let _ = sock.shutdown(Shutdown::Both);
        }
    }
}

impl<H: client::Handler + 'static> PoolLinkHandle for RusshPoolLinkHandle<H> {
    fn meta(&self) -> &PoolLinkMeta {
        &self.meta
    }

    fn open_sftp(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>> {
        let handle = Arc::clone(&self.handle);
        Box::pin(async move { open_sftp_channel_v3_arc(handle, pool::CHANNEL_OPEN_TIMEOUT).await })
    }

    fn is_alive(&self) -> bool {
        !self.handle.is_closed()
    }

    fn force_close(&self) {
        self.close_dedicated_link(false);
    }

    fn graceful_close(&self) {
        self.close_dedicated_link(true);
    }

    fn needs_probe(&self) -> bool {
        if self.is_fallback_primary {
            return false;
        }
        let Some(traffic) = &self.traffic else {
            return false;
        };
        let limit_ms = if self.via_proxy_or_tun {
            TRANSFER_PROXY_IDLE_PROBE_MS
        } else {
            TRANSFER_IDLE_PROBE_MS
        };
        !traffic.is_actively_flowing(limit_ms)
    }

    fn probe_alive(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return false;
            }
            if self.is_fallback_primary {
                return true;
            }
            let key = Arc::as_ptr(&self.handle) as usize;
            if stale_transfer_opens(key, TRANSFER_STALE_OPEN_AGE) >= TRANSFER_STALE_OPEN_LIMIT {
                return false;
            }
            if let Some(traffic) = &self.traffic
                && traffic.is_actively_flowing(TRANSFER_FLOW_EXEMPT_MS)
            {
                return true;
            }
            // russh::Handle::send_ping 在连接断连丢弃回包通道时仍会返回 Ok(()), 必须复检 !is_closed().
            let ping_ok = matches!(
                tokio::time::timeout(TRANSFER_PING_TIMEOUT, self.handle.send_ping()).await,
                Ok(Ok(()))
            ) && !self.handle.is_closed();
            if ping_ok {
                if let Some(traffic) = &self.traffic {
                    traffic.on_tcp_rx(0, true);
                }
                return true;
            }
            if !self.handle.is_closed()
                && let Some(traffic) = &self.traffic
                && traffic.is_actively_flowing(TRANSFER_FLOW_EXEMPT_MS)
            {
                return true;
            }
            false
        })
    }
}

// ============================================================================
// 2. 生产级独立传输连接拨号器 RusshLinkDialer
// ============================================================================

/// 构造 `RusshLinkDialer` 所需的会话拨号配置.
pub struct RusshDialConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub proxy: Option<ProxyRoute>,
    pub auth: Option<TransferAuth>,
    pub confirmed_fingerprint: String,
    pub mcp_permit_check: Option<McpPermitCheck>,
    pub disconnect_hook: Option<TransferDisconnectHook>,
    pub fallback_primary: Option<Arc<dyn PoolLinkHandle>>,
    pub max_channels_per_link: usize,
}

/// 生产级 `LinkDialer` 实现:
/// - 使用 `transport::open_ssh_tcp_stream(..., LinkRole::Transfer)` + `wrap_buffered_ssh_stream` + `build_ssh_config(LinkRole::Transfer)` 拨号专连;
/// - 在 `kex_done` 中通过 `RemoteBannerCell::record_from_session` 自动采集远端 Banner 并计算 `supports_parallel_upload`;
/// - 当无法建立独立专连 (一次性 MFA / 认证受限 / 对端拒连) 时提供 `fallback_primary_link` 平滑退回主连接兜底.
pub struct RusshLinkDialer {
    cfg: RusshDialConfig,
}

impl RusshLinkDialer {
    pub fn new(mut cfg: RusshDialConfig) -> Self {
        if cfg.max_channels_per_link == 0 {
            cfg.max_channels_per_link = LINK_DEFAULT_MAX_CHANNELS;
        }
        Self { cfg }
    }
}

/// 握手与认证阶段套接字自动清理守卫: 失败或外层取消时立即关闭底层 TCP 套接字避免泄漏.
struct DialSocketGuard {
    socket: Option<std::net::TcpStream>,
    user_closed: Arc<AtomicBool>,
}

impl DialSocketGuard {
    fn new(socket: std::net::TcpStream, user_closed: Arc<AtomicBool>) -> Self {
        Self {
            socket: Some(socket),
            user_closed,
        }
    }

    fn take(&mut self) -> Option<std::net::TcpStream> {
        self.socket.take()
    }
}

impl Drop for DialSocketGuard {
    fn drop(&mut self) {
        if let Some(sock) = self.socket.take() {
            self.user_closed.store(true, Ordering::Release);
            let _ = sock.shutdown(Shutdown::Both);
        }
    }
}

impl LinkDialer for RusshLinkDialer {
    fn dial_transfer_link(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>> {
        Box::pin(async move {
            let Some(auth) = self.cfg.auth.clone() else {
                return Err(
                    PoolDialError::auth_rejected("当前认证方式不能自动建立独立传输连接").into(),
                );
            };
            if self.cfg.confirmed_fingerprint.is_empty() {
                return Err(
                    PoolDialError::auth_rejected("缺少已确认的服务器主机指纹, 无法建立独立传输连接")
                        .into(),
                );
            }
            if let Some(check) = &self.cfg.mcp_permit_check
                && !check()
            {
                return Err(PoolDialError::auth_rejected("当前连接未授权 MCP 操作").into());
            }

            let prepared = transport::open_ssh_tcp_stream(
                &self.cfg.host,
                self.cfg.port,
                self.cfg.proxy.as_ref(),
                LinkRole::Transfer,
            )
            .await?;

            let link_id = next_pool_link_id();
            let write_stats = Arc::new(TransferWriteStats::new());
            if let Some(sndbuf) = prepared.initial_sndbuf {
                write_stats.record_initial_sndbuf(sndbuf);
            }
            let traffic = Arc::new(LinkTrafficState::new());
            let banner = Arc::new(RemoteBannerCell::new());
            let user_closed = Arc::new(AtomicBool::new(false));
            let authenticated = Arc::new(AtomicBool::new(false));
            let connected_at = Arc::new(Mutex::new(None));

            let via_proxy = prepared.via_proxy;
            let route_label = prepared.route_label;
            let local_addr = prepared.local_addr;
            let peer_addr = prepared.peer_addr;
            let via_proxy_or_tun = via_proxy
                || transport::is_fake_ip(peer_addr)
                || transport::is_fake_ip(local_addr);

            let mut socket_guard =
                DialSocketGuard::new(prepared.shutdown_handle, Arc::clone(&user_closed));

            let buffered = transport::wrap_buffered_ssh_stream(
                prepared.stream,
                LinkRole::Transfer,
                Arc::clone(&write_stats),
                Arc::clone(&traffic),
            );
            let ssh_config = transport::build_ssh_config(LinkRole::Transfer);
            let handler = TransferSshHandler {
                link_id,
                via_proxy,
                local_addr,
                peer_addr,
                traffic: Arc::clone(&traffic),
                banner: Arc::clone(&banner),
                confirmed_fingerprint: self.cfg.confirmed_fingerprint.clone(),
                mcp_permit_check: self.cfg.mcp_permit_check.clone(),
                user_closed: Arc::clone(&user_closed),
                authenticated: Arc::clone(&authenticated),
                connected_at: Arc::clone(&connected_at),
                kex_diag: Mutex::new(TransferKexDiag::default()),
                disconnect_hook: self.cfg.disconnect_hook.clone(),
            };

            let mut handle = transport::wait_ssh_handshake(
                client::connect_stream(ssh_config, buffered, handler),
                None,
                transport::SSH_HANDSHAKE_NETWORK_TIMEOUT,
                transport::SSH_HANDSHAKE_TOTAL_CAP,
            )
            .await?;

            let auth_ok = match auth {
                TransferAuth::Key(key) => {
                    authenticate_key(&mut handle, &self.cfg.username, key, 10, 20).await?
                }
                TransferAuth::Password(password) => {
                    authenticate_password(&mut handle, &self.cfg.username, password.as_str(), 20)
                        .await?
                }
            };
            if !auth_ok {
                return Err(
                    PoolDialError::auth_rejected("独立传输连接认证被服务器拒绝").into(),
                );
            }

            *connected_at.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
            authenticated.store(true, Ordering::Release);

            let Some(shutdown_socket) = socket_guard.take() else {
                return Err(PoolError::LinkClosed.into());
            };
            let remote_banner = banner.as_str().to_owned();
            let supports_parallel_upload = banner.supports_parallel_upload();

            let meta = PoolLinkMeta {
                link_id,
                via_proxy,
                route_label,
                remote_banner,
                supports_parallel_upload,
                write_stats,
                max_channels: self.cfg.max_channels_per_link,
            };
            let link = RusshPoolLinkHandle::dedicated(
                Arc::new(handle),
                meta,
                shutdown_socket,
                user_closed,
                traffic,
                via_proxy_or_tun,
            );
            Ok(Arc::new(link) as Arc<dyn PoolLinkHandle>)
        })
    }

    fn fallback_primary_link(&self) -> Option<Arc<dyn PoolLinkHandle>> {
        self.cfg
            .fallback_primary
            .as_ref()
            .filter(|link| link.is_alive())
            .cloned()
    }

    fn can_dial_dedicated(&self) -> bool {
        self.cfg.auth.is_some() && !self.cfg.confirmed_fingerprint.is_empty()
    }
}

// ============================================================================
// 3. 会话级传输门面 SessionTransferHub
// ============================================================================

#[derive(Default)]
struct HubPoolState {
    active: Option<TransferPool>,
    draining: Vec<(u64, TransferPool)>,
    next_draining_id: u64,
}

/// 单会话文件传输引擎统一门面:
/// 收拢连接池切换/优雅退役/强制关闭、进程内临时文件互斥注册表、全局上传并发信号量与文件/目录传输入口.
pub struct SessionTransferHub {
    pool_state: Mutex<HubPoolState>,
    can_dial_dedicated: AtomicBool,
    part_registry: PartOwnerRegistry,
    upload_inflight: Arc<Semaphore>,
    force_closed: AtomicBool,
}

impl Default for SessionTransferHub {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionTransferHub {
    /// 创建带独立 `PartOwnerRegistry` 的传输门面 (适合独立会话或单元测试).
    pub fn new() -> Self {
        Self::with_part_registry(PartOwnerRegistry::new())
    }

    /// 创建共享进程级 `PartOwnerRegistry` 的传输门面 (防止多标签同时覆盖同一本机 `.hipssh-part`).
    pub fn with_part_registry(part_registry: PartOwnerRegistry) -> Self {
        Self {
            pool_state: Mutex::new(HubPoolState::default()),
            can_dial_dedicated: AtomicBool::new(false),
            part_registry,
            upload_inflight: Arc::new(Semaphore::new(SESSION_UPLOAD_INFLIGHT_PERMITS)),
            force_closed: AtomicBool::new(false),
        }
    }

    /// 获取当前活跃连接池句柄 (已退役或未建连时返回 `None`).
    pub fn pool(&self) -> Option<TransferPool> {
        self.pool_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .clone()
    }

    /// 返回当前会话使用的临时文件独占注册表.
    pub fn part_registry(&self) -> &PartOwnerRegistry {
        &self.part_registry
    }

    /// 返回单会话共享的上传在途写块并发信号量 (默认 192 许可).
    pub fn upload_inflight(&self) -> Arc<Semaphore> {
        Arc::clone(&self.upload_inflight)
    }

    /// 当前会话凭据是否具备自动拨号独立传输专连的能力.
    pub fn can_dial_dedicated(&self) -> bool {
        self.can_dial_dedicated.load(Ordering::Acquire)
    }

    /// 判断当前会话连接池是否正处于主连接兜底模式 (无活跃或排空中的独立传输专连).
    /// 供运行中任务在进度回调阶段实时同步 `TaskView.main_link`, 同时兼容优雅退役后仍在独立专连上排空的任务.
    pub fn is_using_main_link(&self) -> bool {
        let (active, draining) = {
            let state = self
                .pool_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (state.active.clone(), state.draining.clone())
        };
        if let Some(pool) = active {
            let snap = pool.snapshot();
            if snap.active_links > 0 || snap.draining_links > 0 {
                return false;
            }
        }
        if draining.is_empty() {
            return true;
        }
        let mut any_dedicated = false;
        let mut finished_ids = Vec::new();
        for (id, pool) in &draining {
            let snap = pool.snapshot();
            if snap.active_links > 0 || snap.draining_links > 0 {
                any_dedicated = true;
            } else {
                finished_ids.push(*id);
            }
        }
        if !finished_ids.is_empty() {
            let mut state = self
                .pool_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.draining.retain(|(id, _)| !finished_ids.contains(id));
        }
        !any_dedicated
    }

    fn prune_finished_draining_pools(&self) {
        let candidates = {
            let state = self
                .pool_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.draining.clone()
        };
        if candidates.is_empty() {
            return;
        }
        let finished_ids: Vec<u64> = candidates
            .into_iter()
            .filter_map(|(id, pool)| {
                let snap = pool.snapshot();
                (snap.active_links == 0 && snap.draining_links == 0).then_some(id)
            })
            .collect();
        if finished_ids.is_empty() {
            return;
        }
        let mut state = self
            .pool_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.draining.retain(|(id, _)| !finished_ids.contains(id));
    }

    /// 门面是否已被强制关闭 (主动断开/关标签/认证失效/MCP 撤权).
    pub fn is_force_closed(&self) -> bool {
        self.force_closed.load(Ordering::Acquire)
    }

    /// 后台预热 1 条独立传输专连 (未就绪或已退役时幂等返回 `Ok(())`).
    pub async fn warm_one(&self) -> Result<()> {
        let Some(pool) = self.pool() else {
            return Ok(());
        };
        pool.warm_one().await
    }

    /// 单文件上传入口 (自动挂载会话共享上传并发信号量).
    pub async fn upload_file(
        &self,
        req: &UploadRequest,
        resume: &mut TransferResume,
        cancel: CancellationToken,
        progress: Arc<ProgressSink>,
        on_report: Option<ReportPublishCallback>,
    ) -> Result<UploadOutcome> {
        let pool = self.require_pool()?;
        let mut effective_req = req.clone();
        if effective_req.inflight_semaphore.is_none() {
            effective_req.inflight_semaphore = Some(Arc::clone(&self.upload_inflight));
        }
        run_upload(
            &pool,
            &self.part_registry,
            &effective_req,
            resume,
            cancel,
            progress,
            on_report,
        )
        .await
    }

    /// 单文件下载入口.
    pub async fn download_file(
        &self,
        req: &DownloadRequest,
        resume: &mut TransferResume,
        cancel: CancellationToken,
        progress: Arc<ProgressSink>,
        on_report: Option<ReportPublishCallback>,
    ) -> Result<DownloadOutcome> {
        let pool = self.require_pool()?;
        run_download(
            &pool,
            &self.part_registry,
            req,
            resume,
            cancel,
            progress,
            on_report,
        )
        .await
    }

    /// 目录上传入口 (自动挂载会话共享上传并发信号量).
    pub async fn upload_directory(
        &self,
        local_root: &Path,
        remote_root: &str,
        opts: &DirectoryTransferOptions,
        cancel: CancellationToken,
        progress: Option<Arc<ProgressSink>>,
        on_progress: Option<DirectoryProgressCallback>,
    ) -> Result<DirectoryTransferOutcome> {
        let pool = self.require_pool()?;
        let mut effective_opts = opts.clone();
        if effective_opts.upload_inflight_semaphore.is_none() {
            effective_opts.upload_inflight_semaphore = Some(Arc::clone(&self.upload_inflight));
        }
        run_directory_upload(
            &pool,
            &self.part_registry,
            local_root,
            remote_root,
            &effective_opts,
            cancel,
            progress,
            on_progress,
        )
        .await
    }

    /// 目录下载入口.
    pub async fn download_directory(
        &self,
        remote_root: &str,
        local_root: &Path,
        opts: &DirectoryTransferOptions,
        cancel: CancellationToken,
        progress: Option<Arc<ProgressSink>>,
        on_progress: Option<DirectoryProgressCallback>,
    ) -> Result<DirectoryTransferOutcome> {
        let pool = self.require_pool()?;
        run_directory_download(
            &pool,
            &self.part_registry,
            remote_root,
            local_root,
            opts,
            cancel,
            progress,
            on_progress,
        )
        .await
    }

    /// 切代理或重连切换时调用: 原子切换为新连接池并优雅退役旧连接池 (不强杀健康在途大文件).
    pub fn retire_and_replace_pool(
        &self,
        next_pool: Option<TransferPool>,
        can_dial_dedicated: bool,
    ) {
        let (old_pool, reject_new, force_close_draining) = {
            let mut state = self
                .pool_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if self.force_closed.load(Ordering::Acquire) {
                self.can_dial_dedicated.store(false, Ordering::Release);
                let draining = std::mem::take(&mut state.draining);
                (state.active.take(), next_pool, draining)
            } else {
                self.can_dial_dedicated
                    .store(next_pool.is_some() && can_dial_dedicated, Ordering::Release);
                (std::mem::replace(&mut state.active, next_pool), None, Vec::new())
            }
        };
        for (_, pool) in force_close_draining {
            pool.force_close();
        }
        if let Some(old) = old_pool {
            old.retire_graceful();
            let snap = old.snapshot();
            if snap.active_links > 0 || snap.draining_links > 0 {
                let mut must_force_close = false;
                {
                    let mut state = self
                        .pool_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if self.force_closed.load(Ordering::Acquire) {
                        must_force_close = true;
                    } else {
                        let id = state.next_draining_id;
                        state.next_draining_id = state.next_draining_id.saturating_add(1);
                        state.draining.push((id, old.clone()));
                    }
                }
                if must_force_close {
                    old.force_close();
                }
            }
        }
        if let Some(rejected) = reject_new {
            rejected.force_close();
        }
        self.prune_finished_draining_pools();
    }

    /// 优雅退役当前连接池 (不再派发新通道, 在途任务自然完成后断开底层连接).
    pub fn retire_graceful(&self) {
        self.retire_and_replace_pool(None, false);
    }

    /// 强制关闭当前连接池与所有排空中旧池并禁止后续再安装新池 (主动断开/关标签/认证失效/MCP 撤权).
    pub fn force_close(&self) {
        let (old_pool, draining) = {
            let mut state = self
                .pool_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.force_closed.store(true, Ordering::Release);
            self.can_dial_dedicated.store(false, Ordering::Release);
            (state.active.take(), std::mem::take(&mut state.draining))
        };
        if let Some(old) = old_pool {
            old.force_close();
        }
        for (_, pool) in draining {
            pool.force_close();
        }
    }

    /// 定时巡检清理过期空闲 SFTP 通道、已死连接与超时空闲的辅助专连 (保留 0 号主专连).
    pub fn retire_idle_aux(&self) -> usize {
        self.prune_finished_draining_pools();
        match self.pool() {
            Some(pool) => pool.retire_idle_aux(),
            None => 0,
        }
    }

    fn require_pool(&self) -> Result<TransferPool> {
        if self.force_closed.load(Ordering::Acquire) {
            return Err(PoolError::ForceClosed.into());
        }
        self.pool().ok_or_else(|| PoolError::Retired.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::sftp::{MockFs, MockSftp};
    use std::sync::atomic::AtomicUsize;

    struct HubMockLink {
        meta: PoolLinkMeta,
        fs: Arc<Mutex<MockFs>>,
        alive: Arc<AtomicBool>,
        closed_count: Arc<AtomicUsize>,
    }

    impl PoolLinkHandle for HubMockLink {
        fn meta(&self) -> &PoolLinkMeta {
            &self.meta
        }

        fn open_sftp(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>> {
            let fs = Arc::clone(&self.fs);
            Box::pin(async move { Ok(Arc::new(MockSftp::new(fs)) as Arc<dyn SftpClient>) })
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        fn force_close(&self) {
            if self.alive.swap(false, Ordering::AcqRel) {
                self.closed_count.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    struct HubMockDialer {
        fs: Arc<Mutex<MockFs>>,
        closed_count: Arc<AtomicUsize>,
        dial_count: Arc<AtomicUsize>,
    }

    impl LinkDialer for HubMockDialer {
        fn dial_transfer_link(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>> {
            let fs = Arc::clone(&self.fs);
            let closed_count = Arc::clone(&self.closed_count);
            self.dial_count.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let link = HubMockLink {
                    meta: PoolLinkMeta {
                        link_id: next_pool_link_id(),
                        via_proxy: false,
                        route_label: "直连",
                        remote_banner: "SSH-2.0-OpenSSH_9.6".into(),
                        supports_parallel_upload: true,
                        write_stats: Arc::new(TransferWriteStats::new()),
                        max_channels: LINK_DEFAULT_MAX_CHANNELS,
                    },
                    fs,
                    alive: Arc::new(AtomicBool::new(true)),
                    closed_count,
                };
                Ok(Arc::new(link) as Arc<dyn PoolLinkHandle>)
            })
        }
    }

    fn temp_test_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hipshell_transfer_hub_{tag}_{}_{}",
            std::process::id(),
            next_pool_link_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn session_transfer_hub_upload_download_and_pool_lifecycle() {
        let fs = Arc::new(Mutex::new(MockFs::new()));
        fs.lock().unwrap().mkdir_all("/remote");
        let closed1 = Arc::new(AtomicUsize::new(0));
        let dial1 = Arc::new(AtomicUsize::new(0));
        let dialer1 = Arc::new(HubMockDialer {
            fs: Arc::clone(&fs),
            closed_count: Arc::clone(&closed1),
            dial_count: Arc::clone(&dial1),
        });
        let pool1 = TransferPool::with_config(
            dialer1,
            PoolConfig {
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let hub = SessionTransferHub::new();
        assert!(hub.pool().is_none());
        assert!(!hub.can_dial_dedicated());

        hub.retire_and_replace_pool(Some(pool1.clone()), true);
        assert!(hub.can_dial_dedicated());
        hub.warm_one().await.unwrap();
        assert_eq!(dial1.load(Ordering::Acquire), 1);

        let root = temp_test_dir("roundtrip");
        let src_path = root.join("sample.bin");
        let dst_path = root.join("downloaded.bin");
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();

        let up_req = UploadRequest::new(&src_path, "/remote/sample.bin", "task-up", "sess-1", true);
        let mut up_resume = TransferResume::default();
        let up_res = hub
            .upload_file(
                &up_req,
                &mut up_resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .unwrap();
        assert_eq!(up_res.total_bytes, payload.len() as u64);

        let down_req = DownloadRequest::new(&dst_path, "/remote/sample.bin", "task-dn", true);
        let mut down_resume = TransferResume::default();
        let down_res = hub
            .download_file(
                &down_req,
                &mut down_resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .unwrap();
        assert_eq!(down_res.total_bytes, payload.len() as u64);
        assert_eq!(std::fs::read(&dst_path).unwrap(), payload);

        // 切换连接池: 旧池应优雅退役并关闭已有空闲专连.
        let closed2 = Arc::new(AtomicUsize::new(0));
        let dial2 = Arc::new(AtomicUsize::new(0));
        let pool2 = TransferPool::new(Arc::new(HubMockDialer {
            fs: Arc::clone(&fs),
            closed_count: Arc::clone(&closed2),
            dial_count: Arc::clone(&dial2),
        }));
        hub.retire_and_replace_pool(Some(pool2.clone()), true);
        assert!(pool1.is_retired());
        assert_eq!(closed1.load(Ordering::Acquire), 1);
        assert!(!pool2.is_retired());

        // 强制关闭后拒绝后续安装新池并立即强关传入池.
        hub.warm_one().await.unwrap();
        hub.force_close();
        assert!(hub.is_force_closed());
        assert!(pool2.is_force_closed());
        assert_eq!(closed2.load(Ordering::Acquire), 1);

        let closed3 = Arc::new(AtomicUsize::new(0));
        let pool3 = TransferPool::new(Arc::new(HubMockDialer {
            fs,
            closed_count: closed3,
            dial_count: Arc::new(AtomicUsize::new(0)),
        }));
        hub.retire_and_replace_pool(Some(pool3.clone()), true);
        assert!(pool3.is_force_closed());
        assert!(hub.pool().is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn session_transfer_hub_directory_roundtrip() {
        let fs = Arc::new(Mutex::new(MockFs::new()));
        fs.lock().unwrap().mkdir_all("/remote");
        let pool = TransferPool::with_config(
            Arc::new(HubMockDialer {
                fs: Arc::clone(&fs),
                closed_count: Arc::new(AtomicUsize::new(0)),
                dial_count: Arc::new(AtomicUsize::new(0)),
            }),
            PoolConfig {
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );
        let hub = SessionTransferHub::new();
        hub.retire_and_replace_pool(Some(pool), true);

        let root = temp_test_dir("dir");
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        std::fs::create_dir_all(src_dir.join("sub")).unwrap();
        std::fs::write(src_dir.join("a.txt"), b"hello-a").unwrap();
        std::fs::write(src_dir.join("sub").join("b.txt"), b"hello-b").unwrap();

        let opts = DirectoryTransferOptions::new("dir-up", "sess-dir", true);
        let up_out = hub
            .upload_directory(
                &src_dir,
                "/remote/dir",
                &opts,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(up_out.files_completed, 2);
        assert!(!up_out.has_failures());

        let dn_opts = DirectoryTransferOptions::new("dir-dn", "sess-dir", true);
        let dn_out = hub
            .download_directory(
                "/remote/dir",
                &dst_dir,
                &dn_opts,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(dn_out.files_completed, 2);
        assert!(!dn_out.has_failures());
        assert_eq!(std::fs::read(dst_dir.join("a.txt")).unwrap(), b"hello-a");
        assert_eq!(
            std::fs::read(dst_dir.join("sub").join("b.txt")).unwrap(),
            b"hello-b"
        );
        assert_eq!(hub.retire_idle_aux(), 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn session_transfer_hub_reports_main_link_fallback_live_during_transfer() {
        struct FallbackOnlyDialer {
            primary: Arc<dyn PoolLinkHandle>,
        }

        impl LinkDialer for FallbackOnlyDialer {
            fn dial_transfer_link(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>>
            {
                Box::pin(async { Err(anyhow::anyhow!("专连不可用")) })
            }

            fn can_dial_dedicated(&self) -> bool {
                false
            }

            fn fallback_primary_link(&self) -> Option<Arc<dyn PoolLinkHandle>> {
                Some(Arc::clone(&self.primary))
            }
        }

        let fs = Arc::new(Mutex::new(MockFs::new()));
        fs.lock().unwrap().mkdir_all("/remote");
        let primary = Arc::new(HubMockLink {
            meta: PoolLinkMeta {
                link_id: next_pool_link_id(),
                via_proxy: false,
                route_label: "直连",
                remote_banner: "SSH-2.0-OpenSSH_9.6".into(),
                supports_parallel_upload: true,
                write_stats: Arc::new(TransferWriteStats::new()),
                max_channels: LINK_DEFAULT_MAX_CHANNELS,
            },
            fs: Arc::clone(&fs),
            alive: Arc::new(AtomicBool::new(true)),
            closed_count: Arc::new(AtomicUsize::new(0)),
        });

        let pool = TransferPool::new(Arc::new(FallbackOnlyDialer { primary }));
        let hub = Arc::new(SessionTransferHub::new());
        hub.retire_and_replace_pool(Some(pool), false);
        assert!(hub.is_using_main_link());

        let root = temp_test_dir("main_link_live");
        let src = root.join("main.bin");
        let payload = vec![0x5Au8; 64 * 1024];
        std::fs::write(&src, &payload).unwrap();

        let observed_main_link = Arc::new(AtomicBool::new(false));
        let observed_flag = Arc::clone(&observed_main_link);
        let hub_in_cb = Arc::clone(&hub);
        let progress = Arc::new(ProgressSink::new(
            payload.len() as u64,
            Arc::new(move |u| {
                if u.is_data && hub_in_cb.is_using_main_link() {
                    observed_flag.store(true, Ordering::Release);
                }
            }),
        ));

        let req = UploadRequest::new(&src, "/remote/main.bin", "task-main", "sess-main", true);
        let mut resume = TransferResume::default();
        let out = hub
            .upload_file(&req, &mut resume, CancellationToken::new(), progress, None)
            .await
            .unwrap();
        assert!(!out.report.dedicated_link);
        assert!(
            observed_main_link.load(Ordering::Acquire),
            "运行期间进度回调应实时识别主连接兜底状态"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn session_transfer_hub_non_overwrite_dir_retry_shares_root_created() {
        let fs = Arc::new(Mutex::new(MockFs::new()));
        fs.lock().unwrap().mkdir_all("/remote/existing");
        let pool1 = TransferPool::with_config(
            Arc::new(HubMockDialer {
                fs: Arc::clone(&fs),
                closed_count: Arc::new(AtomicUsize::new(0)),
                dial_count: Arc::new(AtomicUsize::new(0)),
            }),
            PoolConfig {
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );
        let hub = SessionTransferHub::new();
        hub.retire_and_replace_pool(Some(pool1), true);

        let root = temp_test_dir("dir_root_created");
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"alpha").unwrap();

        // 1) 目标目录原本已存在且 overwrite=false -> 仍应严格拒绝.
        let reject_opts = DirectoryTransferOptions::new("dir-reject", "sess-1", false);
        assert!(
            hub.upload_directory(
                &src,
                "/remote/existing",
                &reject_opts,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .is_err()
        );
        assert!(!reject_opts.root_created.load(Ordering::Acquire));

        // 2) 新目标首次由本任务建好根目录后, 切换新连接池并以相同 root_created 重试 -> 应成功复用不碰撞.
        let shared_root_created = Arc::new(AtomicBool::new(false));
        let mut opts1 = DirectoryTransferOptions::new("dir-retry", "sess-1", false);
        opts1.root_created = Arc::clone(&shared_root_created);
        let out1 = hub
            .upload_directory(
                &src,
                "/remote/fresh",
                &opts1,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out1.files_completed, 1);
        assert!(shared_root_created.load(Ordering::Acquire));

        let pool2 = TransferPool::with_config(
            Arc::new(HubMockDialer {
                fs: Arc::clone(&fs),
                closed_count: Arc::new(AtomicUsize::new(0)),
                dial_count: Arc::new(AtomicUsize::new(0)),
            }),
            PoolConfig {
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );
        hub.retire_and_replace_pool(Some(pool2), true);
        let mut opts2 = DirectoryTransferOptions::new("dir-retry", "sess-2", false);
        opts2.root_created = Arc::clone(&shared_root_created);
        let out2 = hub
            .upload_directory(
                &src,
                "/remote/fresh",
                &opts2,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(out2.files_completed, 1);
        assert!(!out2.has_failures());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn session_transfer_hub_is_using_main_link_stays_false_while_dedicated_pool_drains() {
        let fs = Arc::new(Mutex::new(MockFs::new()));
        let closed = Arc::new(AtomicUsize::new(0));
        let pool = TransferPool::with_config(
            Arc::new(HubMockDialer {
                fs,
                closed_count: Arc::clone(&closed),
                dial_count: Arc::new(AtomicUsize::new(0)),
            }),
            PoolConfig {
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let hub = SessionTransferHub::new();
        hub.retire_and_replace_pool(Some(pool.clone()), true);

        let (_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let lease = pool
            .acquire_channel(TransferLane::Download, &cancel_rx)
            .await
            .unwrap();
        assert!(!hub.is_using_main_link());

        // 优雅退役后专连仍在排空中: is_using_main_link 必须继续返回 false, 防止 UI 误切主连接徽标.
        hub.retire_graceful();
        assert!(hub.pool().is_none());
        assert!(!hub.is_using_main_link());
        assert_eq!(closed.load(Ordering::Acquire), 0);

        // 排空租约释放后底层连接自动关闭, 且 is_using_main_link 立即恢复为 true 并回收排空池引用.
        drop(lease);
        assert_eq!(closed.load(Ordering::Acquire), 1);
        assert!(hub.is_using_main_link());
        assert!(
            hub.pool_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .draining
                .is_empty()
        );
    }
}
