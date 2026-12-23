// SSH 传输底层原语: 角色区分、Windows TCP 发送缓冲调优、写缓冲解耦、无锁统计、代理与建连配置.

use crate::config::Proxy;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream::FuturesUnordered};
use russh::client;
use std::{
    collections::HashSet,
    future::Future,
    io,
    net::{IpAddr, Shutdown, SocketAddr},
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::oneshot,
};
use zeroize::Zeroizing;

// 代理配置与解密后密码的组合路由.
pub type ProxyRoute = (Proxy, Option<Zeroizing<String>>);

// 主连接保持轻量 256 KiB 写缓冲, 避免排队拉高终端交互回显延迟.
pub const PRIMARY_DUPLEX_BYTES: usize = 256 * 1024;
// 传输连接写缓冲 2.5 MiB (2,621,440 B), 严格大于 OpenSSH 单通道 2 MiB 窗上限,
// 根除 russh flush_or_timeout 阻塞读循环导致的次生卡死.
pub const TRANSFER_DUPLEX_BYTES: usize = 2_621_440;

// 写任务从 duplex 抽取单批送入 TCP 套接字的缓冲上限.
pub const PRIMARY_WRITE_CHUNK_BYTES: usize = 64 * 1024;
pub const TRANSFER_WRITE_CHUNK_BYTES: usize = 256 * 1024;
// 前置读缓冲大小, 降低高速直连下的高频系统调用开销 (不延迟小包交互回显).
pub const SSH_READ_BUFFER_BYTES: usize = 64 * 1024;

// Windows 传输专连 SO_SNDBUF 初始下限 (2 MiB) 与 ISB 动态跟踪上限 (4 MiB).
pub const TRANSFER_SNDBUF_INITIAL: usize = 2 * 1024 * 1024;
pub const TRANSFER_SNDBUF_MAX: usize = 4 * 1024 * 1024;
// Windows 持续活跃写入时的 SIO_IDEAL_SEND_BACKLOG_QUERY 最小轮询间隔与触发写入字节门槛.
pub const TRANSFER_ISB_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub const TRANSFER_ISB_MIN_WRITE_BYTES: usize = 64 * 1024;
// Winsock2 SIO_IDEAL_SEND_BACKLOG_QUERY = _IOR('t', 123, ULONG).
pub const SIO_IDEAL_SEND_BACKLOG_QUERY: u32 = 0x4004_747B;

// 直连双栈 Happy Eyeballs (RFC 8305) 竞速交错延迟.
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
// TCP 建连、代理握手、SSH 握手与单次出站写入超时上限.
pub const DIRECT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const PROXY_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
pub const SSH_HANDSHAKE_NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
pub const SSH_HANDSHAKE_TOTAL_CAP: Duration = Duration::from_secs(180);
pub const SSH_IO_TIMEOUT: Duration = Duration::from_secs(180);

// 区分主交互连接与文件传输专连: 决定 SSH 窗口、写缓冲尺寸及 Windows SO_SNDBUF 调优策略.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkRole {
    // 主交互连接: 终端回显优先, 不改大 SO_SNDBUF, 保持轻量写缓冲.
    Primary,
    // 文件传输专用连接: 吞吐优先, Windows 上调优 SO_SNDBUF 并启用 2.5 MiB 写缓冲.
    Transfer,
}

impl LinkRole {
    pub const fn is_transfer(self) -> bool {
        matches!(self, Self::Transfer)
    }

    pub const fn duplex_buffer_bytes(self) -> usize {
        match self {
            Self::Primary => PRIMARY_DUPLEX_BYTES,
            Self::Transfer => TRANSFER_DUPLEX_BYTES,
        }
    }

    pub const fn write_chunk_bytes(self) -> usize {
        match self {
            Self::Primary => PRIMARY_WRITE_CHUNK_BYTES,
            Self::Transfer => TRANSFER_WRITE_CHUNK_BYTES,
        }
    }
}

// 单调时钟纳秒 (自进程内首次调用起, 从 1 起计, 0 表示未记录), 供无锁写耗时与活跃统计共用.
fn mono_ns() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed().as_nanos().min(u64::MAX as u128 - 1) as u64 + 1
}

fn mono_ms() -> u64 {
    mono_ns() / 1_000_000 + 1
}

// 过滤控制字符并截断长度, 防止对端 Banner 或代理状态行带入不可见控制序列.
pub(crate) fn sanitize_single_line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(512).collect()
}

// 写统计快照与差值结构: 累计量 (bytes_written, write_wait_ns) 做区间差值, 套接字水位保留最新观测值.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteMetricsSnapshot {
    pub bytes_written: u64,
    pub write_wait_ns: u64,
    pub sndbuf_initial: usize,
    pub sndbuf_current: usize,
    pub sndbuf_peak: usize,
    pub isb_peak: usize,
}

impl WriteMetricsSnapshot {
    pub const fn write_wait(&self) -> Duration {
        Duration::from_nanos(self.write_wait_ns)
    }

    pub fn delta_since(&self, baseline: &Self) -> Self {
        Self {
            bytes_written: self.bytes_written.saturating_sub(baseline.bytes_written),
            write_wait_ns: self.write_wait_ns.saturating_sub(baseline.write_wait_ns),
            sndbuf_initial: self.sndbuf_initial,
            sndbuf_current: self.sndbuf_current,
            sndbuf_peak: self.sndbuf_peak,
            isb_peak: self.isb_peak,
        }
    }
}

// 全原子无锁 TCP 出站写入统计, 彻底取代热路径加锁的 TcpWriteStats.
#[derive(Debug, Default)]
pub struct TransferWriteStats {
    pub bytes_written: AtomicU64,
    pub write_wait_ns: AtomicU64,
    pub sndbuf_initial: AtomicUsize,
    pub sndbuf_current: AtomicUsize,
    pub sndbuf_peak: AtomicUsize,
    pub isb_peak: AtomicUsize,
    // 当前正在阻塞写入 TCP 套接字的开始单调纳秒 (0 表示无阻塞写), 配合 write_seq 实现无锁一致读取.
    pending_since_ns: AtomicU64,
    write_seq: AtomicU64,
}

impl TransferWriteStats {
    pub const fn new() -> Self {
        Self {
            bytes_written: AtomicU64::new(0),
            write_wait_ns: AtomicU64::new(0),
            sndbuf_initial: AtomicUsize::new(0),
            sndbuf_current: AtomicUsize::new(0),
            sndbuf_peak: AtomicUsize::new(0),
            isb_peak: AtomicUsize::new(0),
            pending_since_ns: AtomicU64::new(0),
            write_seq: AtomicU64::new(0),
        }
    }

    // 记录建连后初次调优生效的 SO_SNDBUF (仅首次非零值锁定 sndbuf_initial), 并同步当前值与峰值.
    pub fn record_initial_sndbuf(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let _ = self
            .sndbuf_initial
            .compare_exchange(0, bytes, Ordering::Relaxed, Ordering::Relaxed);
        self.record_sndbuf(bytes);
    }

    // 记录扩容后的最新 SO_SNDBUF 并更新峰值.
    pub fn record_sndbuf(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.sndbuf_current.store(bytes, Ordering::Relaxed);
        self.sndbuf_peak.fetch_max(bytes, Ordering::Relaxed);
    }

    // 记录 Windows 内核建议的理想发送积压 (ISB) 峰值.
    pub fn record_isb(&self, bytes: usize) {
        if bytes > 0 {
            self.isb_peak.fetch_max(bytes, Ordering::Relaxed);
        }
    }

    // 直接累加一次已完成的写字节与耗时 (无在途写场景或测试使用).
    pub fn record_write(&self, bytes: u64, elapsed_ns: u64) {
        if bytes > 0 {
            self.bytes_written.fetch_add(bytes, Ordering::Relaxed);
        }
        if elapsed_ns > 0 {
            self.write_wait_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        }
    }

    fn begin_write(&self, start_ns: u64) {
        self.pending_since_ns.store(start_ns, Ordering::Release);
    }

    fn finish_write(&self, bytes: u64, elapsed_ns: u64) {
        // 单写者轻量序列号: 奇数表示正在提交本轮写入, 读端快照据此避免把已提交耗时与在途耗时双计.
        self.write_seq.fetch_add(1, Ordering::Relaxed);
        std::sync::atomic::fence(Ordering::Release);
        self.pending_since_ns.store(0, Ordering::Relaxed);
        if bytes > 0 {
            self.bytes_written.fetch_add(bytes, Ordering::Relaxed);
        }
        if elapsed_ns > 0 {
            self.write_wait_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        }
        self.write_seq.fetch_add(1, Ordering::Release);
    }

    fn read_consistent_totals(&self) -> (u64, u64) {
        for _ in 0..8 {
            let seq1 = self.write_seq.load(Ordering::Acquire);
            if seq1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let bytes = self.bytes_written.load(Ordering::Relaxed);
            let wait = self.write_wait_ns.load(Ordering::Relaxed);
            let pending = self.pending_since_ns.load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            let seq2 = self.write_seq.load(Ordering::Relaxed);
            if seq1 == seq2 {
                let in_flight = if pending != 0 {
                    mono_ns().saturating_sub(pending)
                } else {
                    0
                };
                return (bytes, wait.saturating_add(in_flight));
            }
        }
        (
            self.bytes_written.load(Ordering::Relaxed),
            self.write_wait_ns.load(Ordering::Relaxed),
        )
    }

    pub fn snapshot(&self) -> WriteMetricsSnapshot {
        let (bytes_written, write_wait_ns) = self.read_consistent_totals();
        WriteMetricsSnapshot {
            bytes_written,
            write_wait_ns,
            sndbuf_initial: self.sndbuf_initial.load(Ordering::Relaxed),
            sndbuf_current: self.sndbuf_current.load(Ordering::Relaxed),
            sndbuf_peak: self.sndbuf_peak.load(Ordering::Relaxed),
            isb_peak: self.isb_peak.load(Ordering::Relaxed),
        }
    }

    pub fn delta_since(&self, baseline: &WriteMetricsSnapshot) -> WriteMetricsSnapshot {
        self.snapshot().delta_since(baseline)
    }
}

// 底层 TCP 读写活跃度回调: 供 SshLinkState、连接池探活豁免及断连诊断无锁复用.
pub trait LinkTrafficObserver: Send + Sync + 'static {
    fn on_tcp_rx(&self, bytes: usize, refresh_clock: bool);
    fn on_tcp_tx(&self, bytes: usize);
    fn on_tx_pending(&self, pending: bool);
}

// 空观察者: 用于无需跟踪连接活跃状态的调用或单测.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopTrafficObserver;

impl LinkTrafficObserver for NoopTrafficObserver {
    fn on_tcp_rx(&self, _bytes: usize, _refresh_clock: bool) {}
    fn on_tcp_tx(&self, _bytes: usize) {}
    fn on_tx_pending(&self, _pending: bool) {}
}

// 通用无锁连接流量计数器: 可直接作为独立连接池的底层流量观察者或嵌入 SshLinkState.
#[derive(Debug, Default)]
pub struct LinkTrafficState {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub last_tcp_rx_mono: AtomicU64,
    pub last_tcp_tx_mono: AtomicU64,
    pub tx_pending_since_mono: AtomicU64,
}

impl LinkTrafficState {
    pub const fn new() -> Self {
        Self {
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            last_tcp_rx_mono: AtomicU64::new(0),
            last_tcp_tx_mono: AtomicU64::new(0),
            tx_pending_since_mono: AtomicU64::new(0),
        }
    }

    pub fn tcp_write_stalled_ms(&self) -> u64 {
        let since = self.tx_pending_since_mono.load(Ordering::Relaxed);
        if since == 0 {
            0
        } else {
            mono_ms().saturating_sub(since)
        }
    }

    pub fn is_actively_flowing(&self, window_ms: u64) -> bool {
        let rx = self.last_tcp_rx_mono.load(Ordering::Relaxed);
        rx != 0 && mono_ms().saturating_sub(rx) < window_ms && self.tcp_write_stalled_ms() < 15_000
    }
}

impl LinkTrafficObserver for LinkTrafficState {
    fn on_tcp_rx(&self, bytes: usize, refresh_clock: bool) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        if refresh_clock {
            self.last_tcp_rx_mono.store(mono_ms(), Ordering::Relaxed);
        }
    }

    fn on_tcp_tx(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.last_tcp_tx_mono.store(mono_ms(), Ordering::Relaxed);
    }

    fn on_tx_pending(&self, pending: bool) {
        self.tx_pending_since_mono
            .store(if pending { mono_ms() } else { 0 }, Ordering::Relaxed);
    }
}

// 计算 Windows 传输连接单调扩容目标 SO_SNDBUF:
// 仅当内核建议的 ideal 严格大于 current 且钳位至 [TRANSFER_SNDBUF_INITIAL, TRANSFER_SNDBUF_MAX] 后仍大于 current 时返回 Some(target).
pub fn compute_target_sndbuf(current: usize, ideal: usize) -> Option<usize> {
    if ideal <= current {
        return None;
    }
    let target = ideal.clamp(TRANSFER_SNDBUF_INITIAL, TRANSFER_SNDBUF_MAX);
    (target > current).then_some(target)
}

#[cfg(windows)]
mod win_sock {
    use super::SIO_IDEAL_SEND_BACKLOG_QUERY;
    use std::ffi::c_void;

    pub(super) const SOL_SOCKET: i32 = 0xffff;
    pub(super) const SO_SNDBUF: i32 = 0x1001;
    pub(super) const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
    pub(super) const INVALID_SOCKET: usize = usize::MAX;

    #[repr(C)]
    pub(super) struct TcpKeepalive {
        pub onoff: u32,
        pub keepalivetime: u32,
        pub keepaliveinterval: u32,
    }

    // 64 位与 32 位 Windows 上 SOCKET (UINT_PTR) 均与 usize 同宽, 直接链接系统 ws2_32.dll 零额外依赖.
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        pub(super) fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const c_void,
            optlen: i32,
        ) -> i32;

        pub(super) fn getsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *mut c_void,
            optlen: *mut i32,
        ) -> i32;

        pub(super) fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
            lp_completion_routine: *mut c_void,
        ) -> i32;
    }

    pub(super) fn get_raw_sndbuf(raw_socket: usize) -> Option<usize> {
        if raw_socket == INVALID_SOCKET {
            return None;
        }
        let mut val: i32 = 0;
        let mut len: i32 = std::mem::size_of::<i32>() as i32;
        let rc = unsafe {
            getsockopt(
                raw_socket,
                SOL_SOCKET,
                SO_SNDBUF,
                (&raw mut val).cast(),
                &raw mut len,
            )
        };
        if rc == 0 && len == std::mem::size_of::<i32>() as i32 && val > 0 {
            Some(val as usize)
        } else {
            None
        }
    }

    pub(super) fn set_raw_sndbuf(raw_socket: usize, bytes: usize) -> bool {
        if raw_socket == INVALID_SOCKET {
            return false;
        }
        let Ok(val) = i32::try_from(bytes) else {
            return false;
        };
        if val <= 0 {
            return false;
        }
        let rc = unsafe {
            setsockopt(
                raw_socket,
                SOL_SOCKET,
                SO_SNDBUF,
                (&raw const val).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        rc == 0
    }

    pub(super) fn query_raw_ideal_send_backlog(raw_socket: usize) -> Option<usize> {
        if raw_socket == INVALID_SOCKET {
            return None;
        }
        let mut ideal: u32 = 0;
        let mut returned: u32 = 0;
        let rc = unsafe {
            WSAIoctl(
                raw_socket,
                SIO_IDEAL_SEND_BACKLOG_QUERY,
                std::ptr::null(),
                0,
                (&raw mut ideal).cast(),
                std::mem::size_of::<u32>() as u32,
                &raw mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == 0 && returned as usize == std::mem::size_of::<u32>() {
            Some(ideal as usize)
        } else {
            None
        }
    }

    pub(super) fn configure_raw_keepalive(raw_socket: usize) {
        if raw_socket == INVALID_SOCKET {
            return;
        }
        let vals = TcpKeepalive {
            onoff: 1,
            keepalivetime: 45_000,
            keepaliveinterval: 15_000,
        };
        let mut bytes_returned = 0u32;
        unsafe {
            WSAIoctl(
                raw_socket,
                SIO_KEEPALIVE_VALS,
                (&raw const vals).cast(),
                std::mem::size_of::<TcpKeepalive>() as u32,
                std::ptr::null_mut(),
                0,
                &raw mut bytes_returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }
}

// 读取 TCP 套接字当前生效的 SO_SNDBUF (仅 Windows 返回真实字节数, 非 Windows 返回 None).
#[cfg(windows)]
pub fn query_tcp_sndbuf(stream: &TcpStream) -> Option<usize> {
    use std::os::windows::io::AsRawSocket;
    win_sock::get_raw_sndbuf(stream.as_raw_socket() as usize)
}

#[cfg(not(windows))]
pub fn query_tcp_sndbuf(_stream: &TcpStream) -> Option<usize> {
    None
}

// 安全提取底层裸句柄 (仅 Windows 有效, 用于在宿主存活期间即时调用 Winsock 诊断/调优, 切勿跨生命周期缓存).
#[cfg(windows)]
pub fn raw_socket_of(stream: &TcpStream) -> Option<usize> {
    use std::os::windows::io::AsRawSocket;
    let raw = stream.as_raw_socket() as usize;
    (raw != win_sock::INVALID_SOCKET).then_some(raw)
}

#[cfg(not(windows))]
pub fn raw_socket_of(_stream: &TcpStream) -> Option<usize> {
    None
}

// Windows 传输专用连接建连调优: 将非阻塞 TcpStream 的 SO_SNDBUF 提升至至少 2 MiB 并回读真实生效值.
// 失败静默返回当前值或 None, 不中断建连; 非 Windows 严禁手动设置 SO_SNDBUF/SO_RCVBUF 以保护内核 Auto-Tuning.
#[cfg(windows)]
pub fn tune_transfer_tcp_socket(stream: &TcpStream) -> Option<usize> {
    use std::os::windows::io::AsRawSocket;
    let raw = stream.as_raw_socket() as usize;
    if let Some(current) = win_sock::get_raw_sndbuf(raw)
        && current >= TRANSFER_SNDBUF_INITIAL
    {
        return Some(current);
    }
    let _ = win_sock::set_raw_sndbuf(raw, TRANSFER_SNDBUF_INITIAL);
    win_sock::get_raw_sndbuf(raw)
}

#[cfg(not(windows))]
pub fn tune_transfer_tcp_socket(_stream: &TcpStream) -> Option<usize> {
    None
}

// Windows 周期查询内核理想发送积压 (SIO_IDEAL_SEND_BACKLOG_QUERY), 在 [2 MiB, 4 MiB] 内单调扩容 SO_SNDBUF.
// 调用方必须保证 raw_socket 在调用期间仍然存活有效; 非 Windows 严格为空操作.
#[cfg(windows)]
pub fn poll_and_update_ideal_sndbuf(raw_socket: usize, stats: &TransferWriteStats) {
    let Some(ideal) = win_sock::query_raw_ideal_send_backlog(raw_socket) else {
        return;
    };
    stats.record_isb(ideal);
    let mut current = stats.sndbuf_current.load(Ordering::Relaxed);
    if current == 0
        && let Some(observed) = win_sock::get_raw_sndbuf(raw_socket)
    {
        stats.record_sndbuf(observed);
        current = observed;
    }
    if let Some(target) = compute_target_sndbuf(current, ideal)
        && win_sock::set_raw_sndbuf(raw_socket, target)
    {
        let effective = win_sock::get_raw_sndbuf(raw_socket).unwrap_or(target);
        stats.record_sndbuf(effective);
    }
}

#[cfg(not(windows))]
pub fn poll_and_update_ideal_sndbuf(_raw_socket: usize, _stats: &TransferWriteStats) {}

// 开启系统级 TCP KeepAlive: 空闲期间由内核定时探活, 防止 NAT 或代理静默回收长连接.
#[cfg(target_os = "macos")]
fn configure_raw_tcp_keepalive(fd: i32) {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, val: *const c_void, len: u32) -> i32;
    }
    const SOL_SOCKET: i32 = 0xffff;
    const SO_KEEPALIVE: i32 = 0x0008;
    const IPPROTO_TCP: i32 = 6;
    const TCP_KEEPALIVE: i32 = 0x10;
    const TCP_KEEPINTVL: i32 = 0x101;
    const TCP_KEEPCNT: i32 = 0x102;

    let on: i32 = 1;
    let idle: i32 = 45;
    let interval: i32 = 15;
    let count: i32 = 6;
    let size = std::mem::size_of::<i32>() as u32;
    unsafe {
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (&raw const on).cast(), size);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, (&raw const idle).cast(), size);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (&raw const interval).cast(), size);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, (&raw const count).cast(), size);
    }
}

#[cfg(target_os = "linux")]
fn configure_raw_tcp_keepalive(fd: i32) {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, val: *const c_void, len: u32) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_KEEPALIVE: i32 = 9;
    const IPPROTO_TCP: i32 = 6;
    const TCP_KEEPIDLE: i32 = 4;
    const TCP_KEEPINTVL: i32 = 5;
    const TCP_KEEPCNT: i32 = 6;

    let on: i32 = 1;
    let idle: i32 = 45;
    let interval: i32 = 15;
    let count: i32 = 6;
    let size = std::mem::size_of::<i32>() as u32;
    unsafe {
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (&raw const on).cast(), size);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, (&raw const idle).cast(), size);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (&raw const interval).cast(), size);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, (&raw const count).cast(), size);
    }
}

#[cfg(windows)]
pub fn configure_tcp_keepalive(stream: &std::net::TcpStream) {
    use std::os::windows::io::AsRawSocket;
    win_sock::configure_raw_keepalive(stream.as_raw_socket() as usize);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn configure_tcp_keepalive(stream: &std::net::TcpStream) {
    use std::os::fd::AsRawFd;
    configure_raw_tcp_keepalive(stream.as_raw_fd());
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn configure_tcp_keepalive(_stream: &std::net::TcpStream) {}

#[cfg(windows)]
fn maybe_poll_isb(
    write_half: &OwnedWriteHalf,
    role: LinkRole,
    stats: &TransferWriteStats,
    written: usize,
    bytes_since_isb: &mut usize,
    last_isb_poll: &mut Instant,
) {
    use std::os::windows::io::AsRawSocket;
    if role != LinkRole::Transfer {
        return;
    }
    *bytes_since_isb = bytes_since_isb.saturating_add(written);
    if *bytes_since_isb >= TRANSFER_ISB_MIN_WRITE_BYTES
        && last_isb_poll.elapsed() >= TRANSFER_ISB_POLL_INTERVAL
    {
        *last_isb_poll = Instant::now();
        *bytes_since_isb = 0;
        // 通过 OwnedWriteHalf::as_ref() 安全借用存活的 &TcpStream 获取句柄, 绝不保存悬空裸句柄.
        let raw = write_half.as_ref().as_raw_socket() as usize;
        poll_and_update_ideal_sndbuf(raw, stats);
    }
}

#[cfg(not(windows))]
fn maybe_poll_isb(
    _write_half: &OwnedWriteHalf,
    _role: LinkRole,
    _stats: &TransferWriteStats,
    _written: usize,
    _bytes_since_isb: &mut usize,
    _last_isb_poll: &mut Instant,
) {
}

// 为 russh 包装解耦写泵的缓冲流:
// - LinkRole::Transfer: 建连即调优 Windows SO_SNDBUF (2 MiB) 并启用 2.5 MiB duplex 写缓冲, 活跃写入时每 >= 1s 跟进 ISB;
// - LinkRole::Primary: 保持 256 KiB 轻量缓冲且不改大 SO_SNDBUF, 保障终端回显低延迟.
pub fn wrap_buffered_ssh_stream<O: LinkTrafficObserver>(
    stream: TcpStream,
    role: LinkRole,
    stats: Arc<TransferWriteStats>,
    observer: Arc<O>,
) -> impl AsyncRead + AsyncWrite + Send + Unpin + 'static {
    wrap_buffered_ssh_stream_with_timeout(stream, role, stats, observer, SSH_IO_TIMEOUT)
}

pub fn wrap_buffered_ssh_stream_with_timeout<O: LinkTrafficObserver>(
    stream: TcpStream,
    role: LinkRole,
    stats: Arc<TransferWriteStats>,
    observer: Arc<O>,
    io_timeout: Duration,
) -> impl AsyncRead + AsyncWrite + Send + Unpin + 'static {
    if role == LinkRole::Transfer
        && let Some(sndbuf) = tune_transfer_tcp_socket(&stream)
    {
        stats.record_initial_sndbuf(sndbuf);
    }

    let (read_half, mut write_half) = stream.into_split();
    let (duplex_writer, duplex_reader) = tokio::io::duplex(role.duplex_buffer_bytes());
    let (wake_tx, wake_rx) = oneshot::channel();
    // 读写两端共享真实写错误副本: 避免读写竞态把真实网络错误吞成 UnexpectedEof 或 BrokenPipe.
    let write_error: Arc<Mutex<Option<(io::ErrorKind, String)>>> = Arc::new(Mutex::new(None));
    let task_error = write_error.clone();
    let task_observer = observer.clone();

    tokio::spawn(async move {
        let mut buf_reader =
            tokio::io::BufReader::with_capacity(role.write_chunk_bytes(), duplex_reader);
        let mut last_isb_poll = Instant::now();
        let mut bytes_since_isb: usize = 0;

        let result = async {
            loop {
                let data = buf_reader.fill_buf().await?;
                if data.is_empty() {
                    return write_half.shutdown().await;
                }
                let start_ns = mono_ns();
                stats.begin_write(start_ns);
                task_observer.on_tx_pending(true);
                let write_res = tokio::time::timeout(io_timeout, write_half.write(data)).await;
                task_observer.on_tx_pending(false);
                let elapsed_ns = mono_ns().saturating_sub(start_ns);

                match &write_res {
                    Ok(Ok(count)) => {
                        stats.finish_write(*count as u64, elapsed_ns);
                        if *count > 0 {
                            task_observer.on_tcp_tx(*count);
                            maybe_poll_isb(
                                &write_half,
                                role,
                                &stats,
                                *count,
                                &mut bytes_since_isb,
                                &mut last_isb_poll,
                            );
                        }
                    }
                    _ => {
                        stats.finish_write(0, elapsed_ns);
                    }
                }

                let count = write_res.map_err(|_| {
                    io::Error::new(io::ErrorKind::ConnectionAborted, "SSH TCP 写入长时间无进展")
                })??;
                if count == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                buf_reader.consume(count);
            }
        }
        .await;

        if let Err(err) = result {
            *task_error.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((err.kind(), err.to_string()));
            let _ = wake_tx.send(());
            let _ = write_half.shutdown().await;
        }
    });

    tokio::io::join(
        SshSocketReader {
            inner: tokio::io::BufReader::with_capacity(SSH_READ_BUFFER_BYTES, read_half),
            write_wake: wake_rx,
            write_error: write_error.clone(),
            observer,
            last_was_pending: true,
            rx_bytes_since_clock: 0,
            rx_reads_since_clock: 0,
        },
        SshSocketWriter {
            inner: duplex_writer,
            write_error,
        },
    )
}

fn clone_write_error(slot: &Mutex<Option<(io::ErrorKind, String)>>) -> Option<io::Error> {
    slot.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|(kind, msg)| io::Error::new(*kind, msg.clone()))
}

struct SshSocketReader<O: LinkTrafficObserver> {
    inner: tokio::io::BufReader<OwnedReadHalf>,
    write_wake: oneshot::Receiver<()>,
    write_error: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
    observer: Arc<O>,
    // 节流高频连续 Ready 读下的单调时钟采样, 同时保证每次等待网络后的首包即时刷新时间戳.
    last_was_pending: bool,
    rx_bytes_since_clock: usize,
    rx_reads_since_clock: u16,
}

impl<O: LinkTrafficObserver> AsyncRead for SshSocketReader<O> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.write_wake.is_terminated()
            && let Poll::Ready(Ok(())) = Pin::new(&mut self.write_wake).poll(cx)
            && let Some(err) = clone_write_error(&self.write_error)
        {
            return Poll::Ready(Err(err));
        }
        let want = buf.remaining();
        let before = buf.filled().len();
        let read = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &read {
            Poll::Pending => {
                self.last_was_pending = true;
            }
            Poll::Ready(Ok(())) => {
                let got = buf.filled().len().saturating_sub(before);
                if got > 0 {
                    self.rx_bytes_since_clock = self.rx_bytes_since_clock.saturating_add(got);
                    self.rx_reads_since_clock = self.rx_reads_since_clock.saturating_add(1);
                    let refresh = self.last_was_pending
                        || self.rx_bytes_since_clock >= 64 * 1024
                        || self.rx_reads_since_clock >= 32;
                    self.last_was_pending = false;
                    if refresh {
                        self.rx_bytes_since_clock = 0;
                        self.rx_reads_since_clock = 0;
                    }
                    self.observer.on_tcp_rx(got, refresh);
                } else if want > 0 {
                    // 0 字节 EOF: 先核对写任务错误和内核 SO_ERROR, 避免真实网络错误被掩盖为 UnexpectedEof.
                    if let Some(err) = clone_write_error(&self.write_error) {
                        return Poll::Ready(Err(err));
                    }
                    if let Ok(Some(err)) = self.inner.get_ref().as_ref().take_error() {
                        return Poll::Ready(Err(err));
                    }
                }
            }
            Poll::Ready(Err(_)) => {}
        }
        read
    }
}

struct SshSocketWriter {
    inner: tokio::io::DuplexStream,
    write_error: Arc<Mutex<Option<(io::ErrorKind, String)>>>,
}

impl SshSocketWriter {
    fn map_err(&self, err: io::Error) -> io::Error {
        if err.kind() == io::ErrorKind::BrokenPipe
            && let Some(real_err) = clone_write_error(&self.write_error)
        {
            return real_err;
        }
        err
    }
}

impl AsyncWrite for SshSocketWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(|err| self.map_err(err))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|err| self.map_err(err))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(|err| self.map_err(err))
    }
}

// 解码并清洗对端 SSH Identification Banner (russh 0.65.4 通过 Handler::kex_done 中的 session.remote_sshid() 获取).
pub fn decode_remote_sshid(raw_sshid: &[u8]) -> String {
    sanitize_single_line(&String::from_utf8_lossy(raw_sshid))
        .trim()
        .to_owned()
}

// 无锁单次写入的对端 Banner 槽位: 初始 KEX 完成后即固化, 供多连接并行上传门控零锁查询.
#[derive(Debug, Default)]
pub struct RemoteBannerCell {
    banner: OnceLock<String>,
}

impl RemoteBannerCell {
    pub const fn new() -> Self {
        Self {
            banner: OnceLock::new(),
        }
    }

    pub fn record_raw(&self, raw_sshid: &[u8]) {
        let decoded = decode_remote_sshid(raw_sshid);
        if !decoded.is_empty() {
            let _ = self.banner.set(decoded);
        }
    }

    pub fn record_from_session(&self, session: &client::Session) {
        self.record_raw(session.remote_sshid());
    }

    pub fn as_str(&self) -> &str {
        self.banner.get().map_or("", String::as_str)
    }

    pub fn supports_parallel_upload(&self) -> bool {
        supports_parallel_upload_banner(self.as_str())
    }

    pub fn is_dropbear(&self) -> bool {
        is_dropbear_banner(self.as_str())
    }
}

// 识别嵌入式/软路由常见的 Dropbear SSH 服务端 Banner (如 SSH-2.0-dropbear_2022.83),
// 供连接池按服务端能力温和收敛并发专连数, 不影响常规 OpenSSH 服务器.
pub fn is_dropbear_banner(banner: &str) -> bool {
    banner.to_ascii_lowercase().contains("dropbear")
}

// 多连接并行上传 (OpenWriterAt) 对端 Banner 白名单校验:
// 严格仅放行 POSIX OpenSSH_ 服务器 (如 SSH-2.0-OpenSSH_8.9p1 Ubuntu-... 或 OpenSSH_9.6),
// 严格拦截 Windows OpenSSH、云对象存储网关、第三方/Go SFTP 服务器与空 Banner, 防止多句柄覆盖导致静默损坏.
pub fn supports_parallel_upload_banner(banner: &str) -> bool {
    let trimmed = banner.trim();
    if trimmed.is_empty() {
        return false;
    }

    // 兼容完整线缆 Banner (SSH-2.0-... / SSH-1.99-...) 与已去前缀的 softwareversion (如 OpenSSH_9.6).
    let software_and_comments = if let Some(after_ssh) = trimmed.strip_prefix("SSH-") {
        let Some((proto, rest)) = after_ssh.split_once('-') else {
            return false;
        };
        if proto != "2.0" && proto != "1.99" {
            return false;
        }
        rest
    } else {
        trimmed
    };

    // softwareversion 必须以 "OpenSSH_" 开头并紧跟版本号数字 (天然排除 OpenSSH_for_Windows 与包装代理).
    let software = software_and_comments
        .split_ascii_whitespace()
        .next()
        .unwrap_or("");
    let Some(version_suffix) = software.strip_prefix("OpenSSH_") else {
        return false;
    };
    if !version_suffix
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_digit)
    {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "windows",
        "aws",
        "azure",
        "sftpgo",
        "filezilla",
        "winscp",
        "dropbear",
        "bitvise",
        "maverick",
        "crushftp",
        "golang",
        "gosftp",
    ];
    if BLOCKED_SUBSTRINGS.iter().any(|needle| lower.contains(needle)) {
        return false;
    }
    // 对 "Go" 按非字母数字词边界匹配, 既拦截 SSH-2.0-Go / OpenSSH_8.9-Go, 又不误杀 DragonFly 等合法 POSIX 注释.
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == "go")
    {
        return false;
    }

    true
}

// 去除 IPv6 字面量外层方括号, 直连解析与代理握手均按裸地址处理.
pub fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

// 识别 RFC 2544 / 常见系统级 TUN Fake-IP 段 (198.18.0.0/15).
pub fn is_fake_ip(addr: Option<SocketAddr>) -> bool {
    matches!(addr, Some(SocketAddr::V4(v4)) if {
        let ip = v4.ip().octets();
        ip[0] == 198 && (ip[1] & 0xfe) == 18
    })
}

// 返回连接路由标签, 供传输诊断报告与探活策略共用.
pub fn route_label(
    via_proxy: bool,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
) -> &'static str {
    if via_proxy {
        "代理"
    } else if is_fake_ip(peer_addr) || is_fake_ip(local_addr) {
        "TUN/Fake-IP"
    } else {
        "直连"
    }
}

// RFC 8305 轻量 Happy Eyeballs 地址交错排序: 去重并按首地址所属地址族优先, IPv6 与 IPv4 严格交替排列.
pub fn interleave_happy_eyeballs_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::with_capacity(addrs.len());
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    let mut first_v6: Option<bool> = None;
    for addr in addrs {
        if !seen.insert(addr) {
            continue;
        }
        let is_v6 = addr.is_ipv6();
        first_v6.get_or_insert(is_v6);
        if is_v6 {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }
    let (mut primary, mut secondary) = if first_v6.unwrap_or(true) {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    let mut out = Vec::with_capacity(seen.len());
    loop {
        let a = primary.next();
        let b = secondary.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            out.push(addr);
        }
        if let Some(addr) = b {
            out.push(addr);
        }
    }
    out
}

// 轻量 RFC 8305 Happy Eyeballs 直连 TCP 建连: 交替 IPv6/IPv4 并在 250ms 后并发竞速.
pub async fn connect_tcp_happy_eyeballs(
    host: &str,
    port: u16,
    timeout: Duration,
    timeout_label: &str,
) -> Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let resolved = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| anyhow::anyhow!("{timeout_label}"))??;
        let mut list = interleave_happy_eyeballs_addrs(resolved.collect());
        list.truncate(16);
        list
    };
    ensure!(!addrs.is_empty(), "未解析到可用服务器地址");
    if addrs.len() == 1 {
        return tokio::time::timeout_at(deadline, TcpStream::connect(addrs[0]))
            .await
            .map_err(|_| anyhow::anyhow!("{timeout_label}"))?
            .map_err(Into::into);
    }

    let mut pending = FuturesUnordered::new();
    let mut next = 0usize;
    let mut last_err: Option<io::Error> = None;
    pending.push(TcpStream::connect(addrs[next]));
    next += 1;

    let stagger = tokio::time::sleep(HAPPY_EYEBALLS_DELAY);
    tokio::pin!(stagger);
    let timeout_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(timeout_sleep);

    while next < addrs.len() || !pending.is_empty() {
        tokio::select! {
            biased;
            _ = &mut timeout_sleep => bail!("{timeout_label}"),
            Some(res) = pending.next(), if !pending.is_empty() => match res {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    last_err = Some(err);
                    // 当前在途尝试全部快速失败: 立即补发下一候选, 不白等 250ms 节拍.
                    if pending.is_empty() && next < addrs.len() {
                        pending.push(TcpStream::connect(addrs[next]));
                        next += 1;
                        stagger.as_mut().reset(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY);
                    }
                }
            },
            _ = &mut stagger, if next < addrs.len() => {
                pending.push(TcpStream::connect(addrs[next]));
                next += 1;
                stagger.as_mut().reset(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY);
            }
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("无法建立 TCP 连接")))
}

// 经 SOCKS5 或 HTTP CONNECT 代理建立到目标的隧道, 返回底层 TcpStream 供统一调优并承载 SSH.
// 本地代理切换节点或重载端口时可能瞬时拒绝或断流, 对瞬时网络错误做 1 次 400ms 短重试.
pub async fn connect_proxy_stream(
    proxy: &Proxy,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let mut last_err = None;
    for attempt_idx in 0..2 {
        let attempt = async {
            let timeout_msg = format!("连接代理 {}:{} 超时", proxy.host, proxy.port);
            let mut stream = connect_tcp_happy_eyeballs(
                bare_host(&proxy.host),
                proxy.port,
                PROXY_TCP_CONNECT_TIMEOUT,
                &timeout_msg,
            )
            .await
            .with_context(|| format!("无法连接代理 {}:{}", proxy.host, proxy.port))?;
            // 握手前即禁用 Nagle 算法, 消除 SOCKS5/HTTP CONNECT 多轮小包往返的延迟 ACK 卡顿.
            let _ = stream.set_nodelay(true);
            tokio::time::timeout(
                PROXY_HANDSHAKE_TIMEOUT,
                proxy_handshake(&mut stream, proxy, password, target_host, target_port),
            )
            .await
            .map_err(|_| anyhow::anyhow!("代理无响应 (握手超过 20 秒)"))??;
            anyhow::Ok(stream)
        }
        .await;

        match attempt {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                let transient = err.chain().any(|cause| {
                    cause.downcast_ref::<io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::UnexpectedEof
                        )
                    })
                });
                if attempt_idx == 0 && transient {
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("代理连接失败")))
}

async fn proxy_handshake(
    stream: &mut TcpStream,
    proxy: &Proxy,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    let host = bare_host(target_host);
    let user = proxy.username.as_str();
    let password = password.unwrap_or_default();

    if proxy.kind == "http" {
        let target = if host.contains(':') {
            format!("[{host}]:{target_port}")
        } else {
            format!("{host}:{target_port}")
        };
        let mut request = Zeroizing::new(format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n"
        ));
        if !user.is_empty() {
            let token = Zeroizing::new(STANDARD.encode(format!("{user}:{password}")));
            request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", token.as_str()));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .context("发送代理请求失败")?;

        // 逐字节读到响应头结束 (兼容 CRLF 与 LF), 不多读隧道中随后到达的 SSH 数据.
        let mut head = Vec::with_capacity(256);
        while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
            ensure!(head.len() < 8192, "代理响应头过长");
            head.push(stream.read_u8().await.context("代理关闭了连接")?);
        }
        let status = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        let code = status.split_whitespace().nth(1).unwrap_or_default();
        ensure!(code != "407", "代理需要认证, 或用户名密码错误");
        ensure!(
            code == "200",
            "代理拒绝连接: {}",
            sanitize_single_line(&status)
        );
        return Ok(());
    }

    // SOCKS5: 协商认证方式 (无认证 / 用户名密码).
    let use_auth = !user.is_empty();
    stream
        .write_all(if use_auth {
            &[5, 2, 0, 2][..]
        } else {
            &[5, 1, 0][..]
        })
        .await
        .context("发送代理请求失败")?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .context("代理关闭了连接")?;
    ensure!(reply[0] == 5, "代理不是 SOCKS5 代理");
    match reply[1] {
        0 => {}
        2 if use_auth => {
            ensure!(
                user.len() <= 255 && password.len() <= 255,
                "代理用户名或密码过长"
            );
            let mut message = Zeroizing::new(vec![1u8, user.len() as u8]);
            message.extend_from_slice(user.as_bytes());
            message.push(password.len() as u8);
            message.extend_from_slice(password.as_bytes());
            stream
                .write_all(&message)
                .await
                .context("发送代理认证失败")?;
            stream
                .read_exact(&mut reply)
                .await
                .context("代理关闭了连接")?;
            ensure!(reply[0] == 1, "代理认证响应格式无效");
            ensure!(reply[1] == 0, "代理用户名或密码错误");
        }
        _ => bail!(
            "代理不接受当前认证方式{}",
            if use_auth {
                ""
            } else {
                ", 可能需要用户名和密码"
            }
        ),
    }

    // 连接请求: 地址为 IP 时按 IP 发送, 否则交给代理解析域名.
    let mut request = vec![5u8, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            ensure!(host.len() <= 255, "服务器地址过长");
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .context("发送代理请求失败")?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("代理关闭了连接")?;
    ensure!(head[0] == 5 && head[2] == 0, "代理响应格式无效");
    let reason = match head[1] {
        0 => None,
        2 => Some("代理规则不允许"),
        3 => Some("代理所在网络不可达"),
        4 => Some("代理无法到达服务器"),
        5 => Some("服务器拒绝连接"),
        6 => Some("代理连接服务器超时"),
        _ => Some("代理连接失败"),
    };
    if let Some(msg) = reason {
        bail!("{msg} (SOCKS5 错误码 {})", head[1]);
    }

    // 跳过代理返回的绑定地址与端口.
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await.context("代理关闭了连接")?),
        _ => bail!("代理响应格式无效"),
    } + 2;
    let mut rest = vec![0u8; skip];
    stream
        .read_exact(&mut rest)
        .await
        .context("代理关闭了连接")?;
    Ok(())
}

// 完成 TCP 建连与套接字调优后的中间结果: 供直连与代理连接共用.
pub struct PreparedTcpLink {
    pub stream: TcpStream,
    // 套接字副本: 握手卡住或强制断连时直接 shutdown 终止底层连接.
    pub shutdown_handle: std::net::TcpStream,
    pub via_proxy: bool,
    pub local_addr: Option<SocketAddr>,
    pub peer_addr: Option<SocketAddr>,
    pub route_label: &'static str,
    pub initial_sndbuf: Option<usize>,
}

impl PreparedTcpLink {
    pub fn force_shutdown(&self) {
        let _ = self.shutdown_handle.shutdown(Shutdown::Both);
    }
}

// 建立并调优底层 TCP 连接 (直连或经代理): 统一完成 TCP_NODELAY、KeepAlive、副本克隆与 Windows 传输发送缓冲调优.
pub async fn open_ssh_tcp_stream(
    host: &str,
    port: u16,
    proxy: Option<&ProxyRoute>,
    role: LinkRole,
) -> Result<PreparedTcpLink> {
    let stream = match proxy {
        None => {
            let timeout_msg = format!("连接服务器 {host}:{port} 超时");
            connect_tcp_happy_eyeballs(
                bare_host(host),
                port,
                DIRECT_TCP_CONNECT_TIMEOUT,
                &timeout_msg,
            )
            .await
            .with_context(|| format!("无法连接服务器 {host}:{port}"))?
        }
        Some((proxy_cfg, password)) => connect_proxy_stream(
            proxy_cfg,
            password.as_deref().map(String::as_str),
            host,
            port,
        )
        .await
        .with_context(|| format!("经代理「{}」连接失败", proxy_cfg.name))?,
    };

    let _ = stream.set_nodelay(true);
    let std_stream = stream.into_std().context("读取连接套接字失败")?;
    configure_tcp_keepalive(&std_stream);
    let shutdown_handle = std_stream.try_clone().context("复制连接套接字失败")?;
    let local_addr = std_stream.local_addr().ok();
    let peer_addr = std_stream.peer_addr().ok();
    let stream = TcpStream::from_std(std_stream).context("读取连接套接字失败")?;
    let initial_sndbuf = if role == LinkRole::Transfer {
        tune_transfer_tcp_socket(&stream)
    } else {
        None
    };
    let via_proxy = proxy.is_some();
    let route = route_label(via_proxy, local_addr, peer_addr);

    Ok(PreparedTcpLink {
        stream,
        shutdown_handle,
        via_proxy,
        local_addr,
        peer_addr,
        route_label: route,
        initial_sndbuf,
    })
}

// 拆分纯网络 SSH 握手超时与人工指纹确认等待:
// 仅在非弹窗确认期间累加网络耗时, 黑洞下快速超时, 同时不影响用户 120 秒核对主机指纹.
pub async fn wait_ssh_handshake<F, T, E>(
    fut: F,
    trust_waiting: Option<&AtomicBool>,
    network_timeout: Duration,
    total_cap: Duration,
) -> Result<T>
where
    F: Future<Output = std::result::Result<T, E>>,
    E: Into<anyhow::Error>,
{
    tokio::pin!(fut);
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = Instant::now();
    let started = last;
    let mut network_elapsed = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            res = &mut fut => return res.map_err(Into::into),
            _ = tick.tick() => {
                let now = Instant::now();
                let dt = now.saturating_duration_since(last);
                last = now;
                let waiting_user = trust_waiting.is_some_and(|flag| flag.load(Ordering::Acquire));
                if !waiting_user {
                    network_elapsed += dt;
                }
                if network_elapsed >= network_timeout || started.elapsed() >= total_cap {
                    bail!("SSH 握手超时");
                }
            }
        }
    }
}

// 主连接与独立传输连接共用的 russh 客户端配置: 按 LinkRole 区分窗口、通道队列与保活策略.
pub fn build_ssh_config(role: LinkRole) -> Arc<client::Config> {
    let transfer = role.is_transfer();
    let mut config = client::Config::default();
    // 接收窗口决定下载在途数据上限, 剩一半时补充. 主连接保持 2 MiB 避免阻塞终端回显; 传输专连取 16 MiB 拉满高延迟下载.
    config.window_size = if transfer {
        16 * 1024 * 1024
    } else {
        2 * 1024 * 1024
    };
    config.maximum_packet_size = 32 * 1024;
    config.channel_buffer_size = if transfer { 512 } else { 64 };
    config.nodelay = true;
    // 默认 1 小时定时重协商在高延迟代理或频繁收发下易与严格密钥交换冲突, 拉长到 24 小时 (仍保留 1 GiB 流量上限).
    config.limits.rekey_time_limit = Duration::from_secs(86_400);
    // 传输连接启用 20s x 6 保活; 取消内置 inactivity_timeout 避免休眠唤醒后 Windows QPC 误杀健康连接.
    if transfer {
        config.keepalive_interval = Some(Duration::from_secs(20));
        config.keepalive_max = 6;
        config.inactivity_timeout = None;
    } else {
        config.keepalive_interval = None;
        config.inactivity_timeout = None;
    }

    // 兼容旧服务器与网络设备 (追加在默认安全算法列表之后作为兜底, 扩展标记保留在末尾).
    let mut kex = config.preferred.kex.to_vec();
    let at = kex
        .iter()
        .position(|alg| *alg == russh::kex::EXTENSION_SUPPORT_AS_CLIENT)
        .unwrap_or(kex.len());
    kex.splice(
        at..at,
        [
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::ECDH_SHA2_NISTP384,
            russh::kex::ECDH_SHA2_NISTP521,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_GEX_SHA1,
            russh::kex::DH_G1_SHA1,
        ],
    );
    config.preferred.kex = kex.into();

    // 优先硬件加速的 AES-GCM, 降低大文件高速传输加解密开销; 保留默认算法与老设备兜底.
    let mut cipher = vec![russh::cipher::AES_256_GCM, russh::cipher::AES_128_GCM];
    for alg in config.preferred.cipher.iter().copied().chain([
        russh::cipher::AES_256_CBC,
        russh::cipher::AES_192_CBC,
        russh::cipher::AES_128_CBC,
    ]) {
        if !cipher.contains(&alg) {
            cipher.push(alg);
        }
    }
    config.preferred.cipher = cipher.into();

    let mut mac = config.preferred.mac.to_vec();
    mac.extend([russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1]);
    config.preferred.mac = mac.into();
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpListener;

    #[test]
    fn parallel_upload_banner_whitelist_accepts_posix_openssh_only() {
        let allowed = [
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
            "SSH-2.0-OpenSSH_9.6",
            "OpenSSH_9.6",
            "SSH-2.0-OpenSSH_9.8p1 Debian-8",
            "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3",
            "SSH-2.0-OpenSSH_9.7p1 FreeBSD-20240701",
            "SSH-2.0-OpenSSH_8.9p1 DragonFly",
            "SSH-2.0-OpenSSH_10.0p1",
            "SSH-1.99-OpenSSH_7.4",
            "  SSH-2.0-OpenSSH_9.3p1\r\n",
        ];
        for banner in allowed {
            assert!(
                supports_parallel_upload_banner(banner),
                "应允许 POSIX OpenSSH Banner: {banner:?}"
            );
        }

        let rejected = [
            "",
            "   \r\n\t",
            "SSH-2.0-OpenSSH_for_Windows_8.1",
            "SSH-2.0-OpenSSH_for_Windows_9.5",
            "OpenSSH_for_Windows_8.1",
            "SSH-2.0-OpenSSH_9.2p1 Windows",
            "SSH-2.0-OpenSSH_9.2p1 windows-build",
            "SSH-2.0-AWS_SFTP_1.1",
            "SSH-2.0-OpenSSH_8.9p1 AWS",
            "SSH-2.0-AzureSSH_1.0.0",
            "SSH-2.0-OpenSSH_8.9p1 Azure",
            "SSH-2.0-SFTPGo_2.6.0",
            "SSH-2.0-OpenSSH_8.9p1 SFTPGo",
            "SSH-2.0-FileZilla_3.0",
            "SSH-2.0-OpenSSH_8.9p1 FileZilla",
            "SSH-2.0-WinSCP_release_5.21",
            "SSH-2.0-OpenSSH_8.9p1 WinSCP",
            "SSH-2.0-dropbear_2022.83",
            "SSH-2.0-OpenSSH_8.9p1 Dropbear",
            "SSH-2.0-1.91 sshlib: Bitvise SSH Server",
            "SSH-2.0-OpenSSH_8.9p1 Bitvise",
            "SSH-2.0-Maverick_SSHD",
            "SSH-2.0-OpenSSH_8.9p1 Maverick",
            "SSH-2.0-Go",
            "SSH-2.0-Go-1.22",
            "SSH-2.0-OpenSSH_8.9p1 Go",
            "SSH-2.0-OpenSSH_8.9p1-Go-gateway",
            "SSH-2.0-OpenSSH_8.9p1 Golang",
            "SSH-2.0-CrushFTPSSHD",
            "SSH-2.0-OpenSSH_8.9p1 crushftp",
            "SSH-2.0-OpenSSH_",
            "SSH-1.5-OpenSSH_3.0",
            "SSH-2.0-CustomProxy-OpenSSH_9.6",
            "SSH-2.0-openssh_9.6",
        ];
        for banner in rejected {
            assert!(
                !supports_parallel_upload_banner(banner),
                "应拒绝非 POSIX OpenSSH Banner: {banner:?}"
            );
        }
    }

    #[test]
    fn remote_banner_cell_records_once_and_sanitizes() {
        let cell = RemoteBannerCell::new();
        assert_eq!(cell.as_str(), "");
        assert!(!cell.supports_parallel_upload());

        cell.record_raw(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\x07\r\n");
        assert_eq!(cell.as_str(), "SSH-2.0-OpenSSH_9.6p1 Ubuntu");
        assert!(cell.supports_parallel_upload());

        // 二次写入不覆盖首次 KEX 记录的真实对端 Banner.
        cell.record_raw(b"SSH-2.0-OpenSSH_for_Windows_9.5");
        assert_eq!(cell.as_str(), "SSH-2.0-OpenSSH_9.6p1 Ubuntu");
        assert!(cell.supports_parallel_upload());
    }

    #[test]
    fn compute_target_sndbuf_clamps_and_is_monotonic() {
        // 低于或等于当前值: 严禁缩容或重复 setsockopt.
        assert_eq!(compute_target_sndbuf(TRANSFER_SNDBUF_INITIAL, 0), None);
        assert_eq!(
            compute_target_sndbuf(TRANSFER_SNDBUF_INITIAL, 64 * 1024),
            None
        );
        assert_eq!(
            compute_target_sndbuf(TRANSFER_SNDBUF_INITIAL, TRANSFER_SNDBUF_INITIAL),
            None
        );

        // 介于 2 MiB 与 4 MiB 之间: 精确跟进 ISB.
        assert_eq!(
            compute_target_sndbuf(TRANSFER_SNDBUF_INITIAL, 3 * 1024 * 1024),
            Some(3 * 1024 * 1024)
        );
        // 超过 4 MiB: 钳位至 TRANSFER_SNDBUF_MAX.
        assert_eq!(
            compute_target_sndbuf(TRANSFER_SNDBUF_INITIAL, 8 * 1024 * 1024),
            Some(TRANSFER_SNDBUF_MAX)
        );
        // 已达 4 MiB 上限: 不再触发扩容.
        assert_eq!(
            compute_target_sndbuf(TRANSFER_SNDBUF_MAX, 16 * 1024 * 1024),
            None
        );
        // 当前值高于初始值但 ISB 回落: 保持单调不缩容.
        assert_eq!(
            compute_target_sndbuf(3 * 1024 * 1024, 2_500_000),
            None
        );
        // 当前值被系统预设高于上限: 绝不回缩到 TRANSFER_SNDBUF_MAX.
        assert_eq!(
            compute_target_sndbuf(6 * 1024 * 1024, 8 * 1024 * 1024),
            None
        );
        // 若初始值仍为默认 64 KiB 且 ISB 增长: 至少抬升至 TRANSFER_SNDBUF_INITIAL.
        assert_eq!(
            compute_target_sndbuf(64 * 1024, 128 * 1024),
            Some(TRANSFER_SNDBUF_INITIAL)
        );
    }

    #[test]
    fn transfer_write_stats_snapshot_and_delta_work_lock_free() {
        let stats = TransferWriteStats::new();
        stats.record_initial_sndbuf(TRANSFER_SNDBUF_INITIAL);
        // 再次调用 record_initial_sndbuf 不覆盖初始值, 但更新当前值与峰值.
        stats.record_initial_sndbuf(3 * 1024 * 1024);
        stats.record_write(100_000, 2_500_000);
        stats.record_isb(2_500_000);

        let base = stats.snapshot();
        assert_eq!(base.bytes_written, 100_000);
        assert_eq!(base.write_wait_ns, 2_500_000);
        assert_eq!(base.write_wait(), Duration::from_nanos(2_500_000));
        assert_eq!(base.sndbuf_initial, TRANSFER_SNDBUF_INITIAL);
        assert_eq!(base.sndbuf_current, 3 * 1024 * 1024);
        assert_eq!(base.sndbuf_peak, 3 * 1024 * 1024);
        assert_eq!(base.isb_peak, 2_500_000);

        stats.record_write(250_000, 7_500_000);
        stats.record_sndbuf(TRANSFER_SNDBUF_MAX);
        stats.record_isb(5 * 1024 * 1024);
        stats.record_isb(1_000_000); // 峰值单调保留.

        let delta = stats.delta_since(&base);
        assert_eq!(delta.bytes_written, 250_000);
        assert_eq!(delta.write_wait_ns, 7_500_000);
        assert_eq!(delta.write_wait(), Duration::from_nanos(7_500_000));
        assert_eq!(delta.sndbuf_initial, TRANSFER_SNDBUF_INITIAL);
        assert_eq!(delta.sndbuf_current, TRANSFER_SNDBUF_MAX);
        assert_eq!(delta.sndbuf_peak, TRANSFER_SNDBUF_MAX);
        assert_eq!(delta.isb_peak, 5 * 1024 * 1024);

        // 在途阻塞写计时: begin_write 后 snapshot 应计入在途耗时, finish_write 后不双计.
        let t0 = mono_ns();
        stats.begin_write(t0);
        std::thread::sleep(Duration::from_millis(2));
        let mid = stats.snapshot();
        assert!(
            mid.write_wait_ns > 10_000_000,
            "在途写入期间 snapshot 应计入实时阻塞耗时, 实际 {} ns",
            mid.write_wait_ns
        );
        stats.finish_write(4096, 6_000_000);
        let after = stats.snapshot();
        assert_eq!(after.bytes_written, 354_096);
        assert_eq!(after.write_wait_ns, 16_000_000);
    }

    #[test]
    fn link_role_and_ssh_config_match_expectations() {
        assert!(!LinkRole::Primary.is_transfer());
        assert!(LinkRole::Transfer.is_transfer());
        assert_eq!(LinkRole::Primary.duplex_buffer_bytes(), PRIMARY_DUPLEX_BYTES);
        assert_eq!(LinkRole::Transfer.duplex_buffer_bytes(), TRANSFER_DUPLEX_BYTES);
        assert!(TRANSFER_DUPLEX_BYTES > 2 * 1024 * 1024);

        let primary_cfg = build_ssh_config(LinkRole::Primary);
        assert_eq!(primary_cfg.window_size, 2 * 1024 * 1024);
        assert_eq!(primary_cfg.channel_buffer_size, 64);
        assert!(primary_cfg.keepalive_interval.is_none());
        assert!(primary_cfg.nodelay);

        let transfer_cfg = build_ssh_config(LinkRole::Transfer);
        assert_eq!(transfer_cfg.window_size, 16 * 1024 * 1024);
        assert_eq!(transfer_cfg.channel_buffer_size, 512);
        assert_eq!(transfer_cfg.keepalive_interval, Some(Duration::from_secs(20)));
        assert_eq!(transfer_cfg.keepalive_max, 6);
        assert!(transfer_cfg.inactivity_timeout.is_none());
        assert_eq!(transfer_cfg.preferred.cipher[0], russh::cipher::AES_256_GCM);
    }

    #[test]
    fn happy_eyeballs_and_route_helpers_work() {
        let v6_a = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 22);
        let v6_b = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), 22);
        let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 22);
        let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 22);
        assert_eq!(
            interleave_happy_eyeballs_addrs(vec![v6_a, v6_a, v6_b, v4_a, v4_b, v4_a]),
            vec![v6_a, v4_a, v6_b, v4_b]
        );
        assert_eq!(bare_host("[::1]"), "::1");
        assert_eq!(bare_host("example.com"), "example.com");

        let fake = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 22));
        let real = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 22));
        assert!(is_fake_ip(fake));
        assert!(!is_fake_ip(real));
        assert_eq!(route_label(true, None, real), "代理");
        assert_eq!(route_label(false, None, fake), "TUN/Fake-IP");
        assert_eq!(route_label(false, None, real), "直连");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_loopback_tune_sndbuf_and_isb_poll_succeed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定回环端口失败");
        let addr = listener.local_addr().expect("读取监听地址失败");
        let accept_task = tokio::spawn(async move { listener.accept().await });

        let client = TcpStream::connect(addr).await.expect("连接回环端口失败");
        let (_server, _) = accept_task.await.expect("接收任务异常").expect("接收连接失败");

        let before = query_tcp_sndbuf(&client).expect("应能读取默认 SO_SNDBUF");
        assert!(before > 0);

        let tuned = tune_transfer_tcp_socket(&client).expect("应能调优并读取生效 SO_SNDBUF");
        assert!(
            tuned >= TRANSFER_SNDBUF_INITIAL,
            "调优后 SO_SNDBUF 应 >= 2 MiB, 实际为 {tuned} B (调优前 {before} B)"
        );
        assert_eq!(query_tcp_sndbuf(&client), Some(tuned));

        let stats = TransferWriteStats::new();
        stats.record_initial_sndbuf(tuned);
        let raw = raw_socket_of(&client).expect("应能获取有效 Windows SOCKET");
        poll_and_update_ideal_sndbuf(raw, &stats);

        let snap = stats.snapshot();
        assert_eq!(snap.sndbuf_initial, tuned);
        assert!(snap.sndbuf_current >= TRANSFER_SNDBUF_INITIAL);
        assert!(snap.sndbuf_peak >= TRANSFER_SNDBUF_INITIAL);
    }

    #[tokio::test]
    async fn wrap_buffered_ssh_stream_transfers_data_and_records_metrics() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定回环端口失败");
        let addr = listener.local_addr().expect("读取监听地址失败");

        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("接收连接失败");
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = sock.read(&mut buf).await.expect("服务端读取失败");
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.expect("服务端回写失败");
            }
        });

        let client = TcpStream::connect(addr).await.expect("连接回环端口失败");
        let stats = Arc::new(TransferWriteStats::new());
        let observer = Arc::new(LinkTrafficState::new());
        let mut buffered =
            wrap_buffered_ssh_stream(client, LinkRole::Transfer, stats.clone(), observer.clone());

        let payload = vec![0x5Au8; 128 * 1024];
        buffered.write_all(&payload).await.expect("缓冲流写入失败");
        buffered.flush().await.expect("缓冲流刷新失败");

        let mut received = vec![0u8; payload.len()];
        buffered
            .read_exact(&mut received)
            .await
            .expect("缓冲流读取回显失败");
        assert_eq!(received, payload);

        buffered.shutdown().await.expect("关闭写入端失败");
        echo_task.await.expect("回显任务异常");

        let snap = stats.snapshot();
        assert_eq!(snap.bytes_written, payload.len() as u64);
        assert_eq!(observer.tx_bytes.load(Ordering::Relaxed), payload.len() as u64);
        assert_eq!(observer.rx_bytes.load(Ordering::Relaxed), payload.len() as u64);
        #[cfg(windows)]
        {
            assert!(
                snap.sndbuf_initial >= TRANSFER_SNDBUF_INITIAL,
                "Transfer 角色应自动完成 2 MiB 初始 SO_SNDBUF 调优"
            );
            assert!(snap.sndbuf_peak >= TRANSFER_SNDBUF_INITIAL);
        }
        #[cfg(not(windows))]
        {
            assert_eq!(snap.sndbuf_initial, 0);
        }
    }

    #[tokio::test]
    async fn primary_role_keeps_default_sndbuf_and_open_tcp_stream_works() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定回环端口失败");
        let port = listener.local_addr().expect("读取监听端口失败").port();
        let accept_task = tokio::spawn(async move {
            let (_s1, _) = listener.accept().await.expect("接收主连接失败");
            let (_s2, _) = listener.accept().await.expect("接收传输连接失败");
        });

        let primary_link = open_ssh_tcp_stream("127.0.0.1", port, None, LinkRole::Primary)
            .await
            .expect("建立主连接 TCP 失败");
        assert!(!primary_link.via_proxy);
        assert_eq!(primary_link.route_label, "直连");
        assert_eq!(primary_link.initial_sndbuf, None);
        #[cfg(windows)]
        {
            let primary_sndbuf = query_tcp_sndbuf(&primary_link.stream).expect("应能读取主连接 SO_SNDBUF");
            assert!(
                primary_sndbuf < TRANSFER_SNDBUF_INITIAL,
                "主连接不应改大 SO_SNDBUF, 实际为 {primary_sndbuf} B"
            );
        }
        let primary_stats = Arc::new(TransferWriteStats::new());
        let primary_shutdown = primary_link.shutdown_handle;
        let _primary_wrapped = wrap_buffered_ssh_stream(
            primary_link.stream,
            LinkRole::Primary,
            primary_stats.clone(),
            Arc::new(NoopTrafficObserver),
        );
        assert_eq!(primary_stats.snapshot().sndbuf_initial, 0);
        let _ = primary_shutdown.shutdown(Shutdown::Both);

        let transfer_link = open_ssh_tcp_stream("127.0.0.1", port, None, LinkRole::Transfer)
            .await
            .expect("建立传输连接 TCP 失败");
        assert_eq!(transfer_link.route_label, "直连");
        #[cfg(windows)]
        {
            let initial = transfer_link
                .initial_sndbuf
                .expect("Windows 传输连接应返回生效 SO_SNDBUF");
            assert!(initial >= TRANSFER_SNDBUF_INITIAL);
        }
        #[cfg(not(windows))]
        {
            assert_eq!(transfer_link.initial_sndbuf, None);
        }
        transfer_link.force_shutdown();
        accept_task.await.expect("接收任务异常");
    }

    #[test]
    fn dropbear_banner_detection_isolates_from_openssh() {
        assert!(is_dropbear_banner("SSH-2.0-dropbear_2022.83"));
        assert!(is_dropbear_banner("SSH-2.0-Dropbear_2024.85"));
        assert!(!is_dropbear_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"));
        assert!(!is_dropbear_banner(""));

        let cell = RemoteBannerCell::new();
        assert!(!cell.is_dropbear());
        cell.record_raw(b"SSH-2.0-dropbear_2022.83\r\n");
        assert!(cell.is_dropbear());
        assert!(!cell.supports_parallel_upload());
    }
}
