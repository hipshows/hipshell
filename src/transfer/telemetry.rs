//! 传输取消令牌、进度汇流测速与上下行对称诊断报告.
//!
//! 职责边界:
//! - `CancellationToken`: 基于 `tokio::sync::watch` 的轻量可克隆取消令牌, 支持父子级联并原生导出 `watch::Receiver<bool>` 对接连接池.
//! - `SpeedWindow` / `ProgressSink` / `clamp_pre_commit_bytes`: 唯一 1.5s 滑窗测速、多 worker 原子字节累加、120ms 节流回调与双向对称 99% 提交前钳位.
//! - `TransferReport` / `TransferReportGuard`: 唯一上下行对称诊断报告 (取代原 `UploadDiagGuard` 与 `DownloadDiagGuard`), 输出前缀天然兼容 `crate::i18n::localize_transfer_output`.

use super::transport::WriteMetricsSnapshot;
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    sync::{
        Arc, LazyLock, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// 测速滚动滑窗时长 (1.5 秒).
pub const TRANSFER_SPEED_WINDOW: Duration = Duration::from_millis(1500);
/// 测速最小采样步长 (250 毫秒).
pub const TRANSFER_SPEED_SAMPLE: Duration = Duration::from_millis(250);
/// 进度回调默认节流间隔 (120 毫秒).
pub const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(120);
/// 无新进度推进时开始平滑衰减速率的阈值 (1.5 秒).
pub const SPEED_DECAY_AFTER: Duration = Duration::from_millis(1500);
/// 无新进度推进时速率归零的停滞阈值 (6 秒).
pub const SPEED_STALL_TIMEOUT: Duration = Duration::from_secs(6);

// 进程内单调毫秒时钟 (从 1 起计, 0 表示尚未触发过节流上报).
fn mono_ms() -> u64 {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);
    ORIGIN.elapsed().as_millis().min(u64::MAX as u128 - 1) as u64 + 1
}

// ============================================================================
// 1. 统一取消令牌 CancellationToken
// ============================================================================

struct CancellationNode {
    tx: watch::Sender<bool>,
    children: Mutex<Vec<Weak<CancellationNode>>>,
}

/// 基于 `tokio::sync::watch` 的轻量可克隆取消令牌, 支持父子单向级联与 `watch::Receiver<bool>` 原生互通.
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<CancellationNode>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancellationToken {
    /// 创建一个尚未取消的新令牌.
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(CancellationNode {
                tx,
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    /// 触发取消并同步级联取消所有存活子令牌; 多次调用幂等.
    pub fn cancel(&self) {
        let mut stack = vec![Arc::clone(&self.inner)];
        while let Some(node) = stack.pop() {
            let _ = node.tx.send_if_modified(|cancelled| {
                if *cancelled {
                    false
                } else {
                    *cancelled = true;
                    true
                }
            });
            let drained = {
                let mut children = node
                    .children
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                std::mem::take(&mut *children)
            };
            for weak in drained {
                if let Some(child) = weak.upgrade() {
                    stack.push(child);
                }
            }
        }
    }

    /// 同步查询令牌是否已进入取消态.
    pub fn is_cancelled(&self) -> bool {
        *self.inner.tx.borrow()
    }

    /// 订阅底层 `watch::Receiver<bool>` (`true` 表示已取消), 供连接池与子协程零转换复用.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.inner.tx.subscribe()
    }

    /// 返回在取消触发 (或令牌全部持有者被释放) 时立即就绪的独立 Future.
    pub fn cancelled(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.subscribe();
        async move {
            wait_cancelled(&mut rx).await;
        }
    }

    /// 创建从属于当前令牌的子令牌: 父取消自动级联子取消, 子取消不影响父令牌.
    pub fn child_token(&self) -> Self {
        let mut children = self
            .inner
            .children
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // 在持锁期间复检父取消态, 与 `cancel()` 先置 watch 再排空 children 形成严格先后序, 零竞态丢取消.
        // 注意: watch::Sender::send 在无活跃 Receiver 时不会更新值, 已取消分支直接以 true 构造通道.
        if *self.inner.tx.borrow() {
            let (tx, _) = watch::channel(true);
            return Self {
                inner: Arc::new(CancellationNode {
                    tx,
                    children: Mutex::new(Vec::new()),
                }),
            };
        }
        let (tx, _) = watch::channel(false);
        let child = Arc::new(CancellationNode {
            tx,
            children: Mutex::new(Vec::new()),
        });
        children.retain(|w| w.strong_count() > 0);
        children.push(Arc::downgrade(&child));
        Self { inner: child }
    }
}

/// 异步等待任意 `watch::Receiver<bool>` 变为 `true` 或发送端关闭.
pub async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

// ============================================================================
// 2. 双向 99% 钳位、滑窗测速 SpeedWindow 与进度汇流 ProgressSink
// ============================================================================

/// 双向统一的提交前 99% 钳位函数:
/// 在 `total > 0` 且尚未调用 `mark_committed()` 前, 对外上报字节严格不超过 `total - 1`,
/// 防止 `flush` / `close` / `rename` 收尾阶段提前显示 100% 造成 UI 假完成.
pub fn clamp_pre_commit_bytes(done: u64, total: u64) -> u64 {
    if total > 0 {
        done.min(total.saturating_sub(1))
    } else {
        0
    }
}

fn safe_f64_to_u64(value: f64) -> u64 {
    if !value.is_finite() || value <= 0.0 {
        0
    } else if value >= u64::MAX as f64 {
        u64::MAX
    } else {
        value as u64
    }
}

fn safe_rate_bytes_per_sec(delta_bytes: u64, elapsed_secs: f64) -> u64 {
    if delta_bytes == 0 || !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return 0;
    }
    safe_f64_to_u64(delta_bytes as f64 / elapsed_secs)
}

/// 1.5 秒滚动滑窗瞬时测速器: 全路径防除零、防 NaN、防无符号下溢与停滞平滑衰减.
#[derive(Clone, Debug)]
pub struct SpeedWindow {
    window: Duration,
    sample_interval: Duration,
    samples: VecDeque<(Instant, u64)>,
    last_progress_at: Option<Instant>,
    speed_bytes_per_sec: u64,
}

impl Default for SpeedWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedWindow {
    /// 使用默认 `TRANSFER_SPEED_WINDOW` (1500ms) 与 `TRANSFER_SPEED_SAMPLE` (250ms) 创建测速滑窗.
    pub fn new() -> Self {
        Self::with_config(TRANSFER_SPEED_WINDOW, TRANSFER_SPEED_SAMPLE)
    }

    /// 使用自定义窗口与采样步长创建测速滑窗 (单测或定制场景使用).
    pub fn with_config(window: Duration, sample_interval: Duration) -> Self {
        Self {
            window: window.max(Duration::from_millis(1)),
            sample_interval,
            samples: VecDeque::new(),
            last_progress_at: None,
            speed_bytes_per_sec: 0,
        }
    }

    /// 重置滑窗起点 (续传定位、重连恢复或进度回退时调用, 避免非数据跳变污染瞬时速率).
    pub fn reset(&mut self, bytes: u64) {
        self.reset_at(Instant::now(), bytes);
    }

    /// 在指定单调时刻重置滑窗起点.
    pub fn reset_at(&mut self, now: Instant, bytes: u64) {
        self.samples.clear();
        self.samples.push_back((now, bytes));
        self.last_progress_at = Some(now);
        self.speed_bytes_per_sec = 0;
    }

    /// 记录当前累计传输字节并返回最新瞬时速率 (字节/秒).
    pub fn record(&mut self, bytes: u64) -> u64 {
        self.record_at(Instant::now(), bytes)
    }

    /// 在指定单调时刻记录累计字节并计算滚动窗口速率 (字节/秒).
    pub fn record_at(&mut self, now: Instant, bytes: u64) -> u64 {
        let Some(&(last_at, last_bytes)) = self.samples.back() else {
            self.samples.push_back((now, bytes));
            self.last_progress_at = Some(now);
            self.speed_bytes_per_sec = 0;
            return 0;
        };

        // 进度回退或时钟倒退时立即清空重采, 防止无符号减法下溢或负时间差.
        if bytes < last_bytes || now < last_at {
            self.reset_at(now, bytes);
            return 0;
        }

        if bytes == last_bytes {
            return self.current_speed_at(now);
        }

        self.last_progress_at = Some(now);
        if now.saturating_duration_since(last_at) < self.sample_interval {
            return self.speed_bytes_per_sec;
        }

        self.samples.push_back((now, bytes));
        while self
            .samples
            .get(1)
            .is_some_and(|&(at, _)| now.saturating_duration_since(at) >= self.window)
        {
            self.samples.pop_front();
        }

        if let Some(&(start_at, start_bytes)) = self.samples.front() {
            let dt = now.saturating_duration_since(start_at).as_secs_f64();
            self.speed_bytes_per_sec =
                safe_rate_bytes_per_sec(bytes.saturating_sub(start_bytes), dt);
        }
        self.speed_bytes_per_sec
    }

    /// 读取考虑停滞平滑衰减后的当前瞬时速率 (超过 1.5s 按比例衰减, 超过 6s 归零).
    pub fn current_speed(&self) -> u64 {
        self.current_speed_at(Instant::now())
    }

    /// 读取在指定单调时刻衰减后的瞬时速率.
    pub fn current_speed_at(&self, now: Instant) -> u64 {
        if self.speed_bytes_per_sec == 0 {
            return 0;
        }
        let Some(last) = self.last_progress_at else {
            return 0;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed > SPEED_STALL_TIMEOUT {
            0
        } else if elapsed > SPEED_DECAY_AFTER {
            let decay_secs = SPEED_DECAY_AFTER.as_secs_f64();
            let elapsed_secs = elapsed.as_secs_f64();
            if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
                return self.speed_bytes_per_sec;
            }
            safe_f64_to_u64(self.speed_bytes_per_sec as f64 * decay_secs / elapsed_secs)
        } else {
            self.speed_bytes_per_sec
        }
    }

    /// 返回最近一次采样计算得到的未衰减原始速率.
    pub fn last_sampled_speed(&self) -> u64 {
        self.speed_bytes_per_sec
    }
}

/// 进度汇流对外推送的快照结构.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgressUpdate {
    /// 经双向 99% 提交前钳位后对外展示的进度字节 (`committed == true` 时等于 `total_bytes`).
    pub reported_bytes: u64,
    /// 实际累计确认/写入字节 (未钳位).
    pub actual_bytes: u64,
    /// 目标总字节数.
    pub total_bytes: u64,
    /// 1.5s 滚动滑窗瞬时速率 (字节/秒).
    pub speed_bytes_per_sec: u64,
    /// 是否为真实数据传输推进 (`false` 表示续传定位或重置, 不计入外部测速).
    pub is_data: bool,
    /// 是否已完成最终原子提交 (`flush` / `close` / `rename`).
    pub committed: bool,
}

/// 进度节流同步回调类型.
pub type ProgressCallback = Arc<dyn Fn(ProgressUpdate) + Send + Sync>;

/// 多 worker 共享的唯一进度汇流器:
/// 热路径采用纯原子累加与无锁节流判断, 每 120ms 至多触发一次测速更新与回调推送.
pub struct ProgressSink {
    done: AtomicU64,
    total: AtomicU64,
    committed: AtomicBool,
    last_emit_ms: AtomicU64,
    throttle_ms: u64,
    speed: Mutex<SpeedWindow>,
    callback: Option<ProgressCallback>,
}

impl fmt::Debug for ProgressSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProgressSink")
            .field("done", &self.done_bytes())
            .field("total", &self.total_bytes())
            .field("committed", &self.is_committed())
            .field("throttle_ms", &self.throttle_ms)
            .finish()
    }
}

impl ProgressSink {
    /// 创建带默认 120ms 节流间隔的进度汇流器.
    pub fn new(total: u64, callback: ProgressCallback) -> Self {
        Self::with_throttle(total, PROGRESS_THROTTLE_INTERVAL, callback)
    }

    /// 创建带自定义节流间隔的进度汇流器.
    pub fn with_throttle(total: u64, throttle: Duration, callback: ProgressCallback) -> Self {
        Self {
            done: AtomicU64::new(0),
            total: AtomicU64::new(total),
            committed: AtomicBool::new(false),
            last_emit_ms: AtomicU64::new(0),
            throttle_ms: throttle.as_millis().min(u64::MAX as u128) as u64,
            speed: Mutex::new(SpeedWindow::new()),
            callback: Some(callback),
        }
    }

    /// 创建不带外部回调的纯统计进度汇流器 (供测试或无 UI 场景使用).
    pub fn noop(total: u64) -> Self {
        Self {
            done: AtomicU64::new(0),
            total: AtomicU64::new(total),
            committed: AtomicBool::new(false),
            last_emit_ms: AtomicU64::new(0),
            throttle_ms: PROGRESS_THROTTLE_INTERVAL.as_millis() as u64,
            speed: Mutex::new(SpeedWindow::new()),
            callback: None,
        }
    }

    /// 更新总字节数 (如打开文件后获知精确长度).
    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Release);
    }

    /// 返回当前目标总字节数.
    pub fn total_bytes(&self) -> u64 {
        self.total.load(Ordering::Acquire)
    }

    /// 返回当前底层实际累计字节数 (未钳位).
    pub fn done_bytes(&self) -> u64 {
        self.done.load(Ordering::Acquire)
    }

    /// 返回经提交前 99% 钳位规则处理后的对外上报字节数.
    pub fn reported_bytes(&self) -> u64 {
        let done = self.done.load(Ordering::Acquire);
        let total = self.total.load(Ordering::Acquire);
        if self.committed.load(Ordering::Acquire) {
            total
        } else {
            clamp_pre_commit_bytes(done, total)
        }
    }

    /// 返回是否已完成最终原子提交.
    pub fn is_committed(&self) -> bool {
        self.committed.load(Ordering::Acquire)
    }

    /// 查询当前衰减后的瞬时速率 (字节/秒).
    pub fn current_speed(&self) -> u64 {
        self.speed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .current_speed()
    }

    /// 返回当前完整进度快照 (不触发回调).
    pub fn snapshot(&self) -> ProgressUpdate {
        let actual = self.done.load(Ordering::Acquire);
        let total = self.total.load(Ordering::Acquire);
        let committed = self.committed.load(Ordering::Acquire);
        let reported = if committed {
            total
        } else {
            clamp_pre_commit_bytes(actual, total)
        };
        let speed = self.current_speed();
        ProgressUpdate {
            reported_bytes: reported,
            actual_bytes: actual,
            total_bytes: total,
            speed_bytes_per_sec: speed,
            is_data: actual > 0,
            committed,
        }
    }

    /// 多 worker 并发原子累加新确认/写入字节, 按 120ms 节流同步进度与瞬时速率.
    pub fn add_bytes(&self, delta: u64) -> u64 {
        if delta == 0 {
            return self.done.load(Ordering::Acquire);
        }
        let next = self
            .done
            .fetch_add(delta, Ordering::AcqRel)
            .saturating_add(delta);
        self.maybe_emit_throttled();
        next
    }

    /// 原子设置当前已完成字节数 (单流确认推进或重试回退), 按 120ms 节流同步.
    pub fn set_done_bytes(&self, done: u64) {
        self.done.store(done, Ordering::Release);
        self.maybe_emit_throttled();
    }

    /// 回退已累计字节 (用于目录传输内单文件续传起点回退或重置重传, 防止父目录进度重复累加超额).
    /// 同步重置测速滑窗基线并立即推送非数据定位 (`is_data = false`), 避免无符号下溢或虚假速率峰值.
    pub fn rewind_bytes(&self, delta: u64) -> u64 {
        if delta == 0 {
            return self.done.load(Ordering::Acquire);
        }
        let mut cur = self.done.load(Ordering::Acquire);
        let next = loop {
            let target = cur.saturating_sub(delta);
            match self.done.compare_exchange_weak(
                cur,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break target,
                Err(actual) => cur = actual,
            }
        };
        self.committed.store(false, Ordering::Release);
        let total = self.total.load(Ordering::Acquire);
        let now = Instant::now();
        {
            let mut speed = self.speed.lock().unwrap_or_else(PoisonError::into_inner);
            speed.reset_at(now, next);
        }
        self.last_emit_ms.store(mono_ms(), Ordering::Release);
        self.invoke_callback(ProgressUpdate {
            reported_bytes: clamp_pre_commit_bytes(next, total),
            actual_bytes: next,
            total_bytes: total,
            speed_bytes_per_sec: 0,
            is_data: false,
            committed: false,
        });
        next
    }

    /// 设置续传初始偏移: 重置测速滑窗起点并立即上报非数据定位 (`is_data = false`), 不产生虚假速率峰值.
    pub fn set_resume_offset(&self, offset: u64) {
        self.committed.store(false, Ordering::Release);
        self.done.store(offset, Ordering::Release);
        let total = self.total.load(Ordering::Acquire);
        let now = Instant::now();
        {
            let mut speed = self.speed.lock().unwrap_or_else(PoisonError::into_inner);
            speed.reset_at(now, offset);
        }
        self.last_emit_ms.store(mono_ms(), Ordering::Release);
        self.invoke_callback(ProgressUpdate {
            reported_bytes: clamp_pre_commit_bytes(offset, total),
            actual_bytes: offset,
            total_bytes: total,
            speed_bytes_per_sec: 0,
            is_data: false,
            committed: false,
        });
    }

    /// 绕过 120ms 节流立即刷新当前进度与速率到回调.
    pub fn flush_now(&self) {
        self.last_emit_ms.store(mono_ms(), Ordering::Release);
        self.emit_current(true);
    }

    /// 标记最终提交 (`flush` / `close` / `rename`) 已全部完成, 解除 99% 钳位并立即推送 `100%` (`total`).
    pub fn mark_committed(&self, total: u64) {
        self.total.store(total, Ordering::Release);
        self.done.store(total, Ordering::Release);
        self.committed.store(true, Ordering::Release);
        let now = Instant::now();
        let speed = {
            let mut win = self.speed.lock().unwrap_or_else(PoisonError::into_inner);
            if total > 0 {
                win.record_at(now, total)
            } else {
                win.current_speed_at(now)
            }
        };
        self.last_emit_ms.store(mono_ms(), Ordering::Release);
        self.invoke_callback(ProgressUpdate {
            reported_bytes: total,
            actual_bytes: total,
            total_bytes: total,
            speed_bytes_per_sec: speed,
            is_data: total > 0,
            committed: true,
        });
    }

    fn maybe_emit_throttled(&self) {
        let now_ms = mono_ms();
        let last = self.last_emit_ms.load(Ordering::Acquire);
        if last != 0 && now_ms.saturating_sub(last) < self.throttle_ms {
            return;
        }
        if self
            .last_emit_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        self.emit_current(true);
    }

    fn emit_current(&self, is_data: bool) {
        let actual = self.done.load(Ordering::Acquire);
        let total = self.total.load(Ordering::Acquire);
        let committed = self.committed.load(Ordering::Acquire);
        let now = Instant::now();
        let speed = {
            let mut win = self.speed.lock().unwrap_or_else(PoisonError::into_inner);
            if is_data {
                win.record_at(now, actual)
            } else {
                win.reset_at(now, actual);
                0
            }
        };
        let reported = if committed {
            total
        } else {
            clamp_pre_commit_bytes(actual, total)
        };
        self.invoke_callback(ProgressUpdate {
            reported_bytes: reported,
            actual_bytes: actual,
            total_bytes: total,
            speed_bytes_per_sec: speed,
            is_data,
            committed,
        });
    }

    fn invoke_callback(&self, update: ProgressUpdate) {
        if let Some(cb) = &self.callback {
            cb(update);
        }
    }
}

// ============================================================================
// 3. 唯一上下行对称诊断报告 TransferReport 与 RAII 守卫 TransferReportGuard
// ============================================================================

/// 传输方向.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferDirection {
    Upload,
    Download,
}

/// 传输诊断终态.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TransferOutcome {
    #[default]
    InProgress,
    Completed,
    Cancelled,
    Interrupted,
}

/// 传输里程碑耗时记录 (相对本次数据传输起点).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MilestoneTimings {
    pub first_queued: Option<Duration>,
    pub first_acked: Option<Duration>,
    pub pct_5: Option<Duration>,
    pub pct_25: Option<Duration>,
    pub pct_50: Option<Duration>,
    pub pct_100: Option<Duration>,
}

/// 最长确认间隔采样 (用于定位 RTO、代理拥塞或窗口停滞).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongestAckGap {
    pub duration: Duration,
    /// 该间隔开始时本次会话已确认字节数.
    pub session_bytes: u64,
    /// 该间隔发生时的在途待确认块数.
    pub inflight_chunks: usize,
    /// 当时的滑窗上限块数.
    pub max_window: usize,
}

/// 5% / 25% 里程碑节点处的无锁 TCP 写统计差值快照.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpWriteCheckpoint {
    pub percent: u8,
    pub sftp_queued_bytes: u64,
    pub tcp_written_bytes: u64,
    pub tcp_write_wait: Duration,
}

/// 唯一上下行对称传输诊断报告:
/// 合并原 `UploadDiagGuard` 与 `DownloadDiagGuard`, 输出行前缀严格对齐 `src/i18n.rs:188-436`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferReport {
    pub direction: TransferDirection,
    pub outcome: TransferOutcome,
    pub in_directory: bool,
    pub total_bytes: u64,
    pub resume_offset: u64,
    /// 本次会话实际传输字节 (已扣除 `resume_offset`).
    pub transferred_bytes: u64,
    pub elapsed: Duration,
    /// 下载路径等待远端数据累计耗时.
    pub remote_wait: Duration,
    /// 下载路径等待本地磁盘写入累计耗时.
    pub local_write_wait: Duration,
    /// `true` 表示独立传输连接 (`专连`), `false` 表示主交互连接 (`主连`).
    pub dedicated_link: bool,
    /// 连接路由标签 (`直连` / `代理` / `TUN/Fake-IP`).
    pub route_label: &'static str,
    /// 连接池实建专连路数 (`0` 表示未走池/主连接).
    pub pool_conns: usize,
    /// 并发分片路数 (`>= 2` 时在报告中展示 `分段 N 路`).
    pub segment_workers: usize,
    /// 连接池降级信息: `(收敛上限路数, 原因)`.
    pub pool_degraded: Option<(usize, String)>,
    /// 大文件并行上传退回单流的原因 (为空表示未触发降级或本身走单流).
    pub parallel_upload_fallback: Option<String>,
    /// 经 `limits@openssh.com` 与 32 KiB 包对齐后的协商块长 (`read_chunk`/`write_chunk`).
    pub negotiated_chunk: usize,
    /// 实际生效块长 (如遇服务端短读下调时小于 `negotiated_chunk`).
    pub effective_chunk: usize,
    /// 下载路径观测到的服务端短读次数.
    pub short_reads: u32,
    /// 实测在途窗口峰值 (块).
    pub peak_window: usize,
    /// 滑窗配置上限 (块).
    pub max_window: usize,
    /// 建连控制 RPC 采样观测到的最小 1-RTT (毫秒).
    pub base_rtt_ms: Option<u64>,
    /// Windows 传输连接初始生效 `SO_SNDBUF` (非 Windows 或为 0 时自动省略).
    pub sndbuf_initial: usize,
    /// Windows 传输连接峰值 `SO_SNDBUF` (非 Windows 或为 0 时自动省略).
    pub sndbuf_peak: usize,
    /// Windows 内核 `SIO_IDEAL_SEND_BACKLOG_QUERY` 观测峰值 (非 Windows 或为 0 时自动省略).
    pub isb_peak: usize,
    pub milestones: MilestoneTimings,
    pub longest_ack_gap: Option<LongestAckGap>,
    pub tcp_checkpoints: Vec<TcpWriteCheckpoint>,
    /// 服务端未返回 `mtime` 导致重连从头下载的提示标记.
    pub no_mtime_restart: bool,
    // 内部增量跟踪字段: 供 `record_ack_progress` 自动计算最长确认间隔.
    last_ack_elapsed: Option<Duration>,
    last_acked_session_bytes: u64,
}

impl TransferReport {
    /// 创建新的对称传输报告.
    pub fn new(direction: TransferDirection, total_bytes: u64, resume_offset: u64) -> Self {
        let clamped_resume = resume_offset.min(total_bytes);
        Self {
            direction,
            outcome: TransferOutcome::InProgress,
            in_directory: false,
            total_bytes,
            resume_offset: clamped_resume,
            transferred_bytes: 0,
            elapsed: Duration::ZERO,
            remote_wait: Duration::ZERO,
            local_write_wait: Duration::ZERO,
            dedicated_link: false,
            route_label: "直连",
            pool_conns: 0,
            segment_workers: 1,
            pool_degraded: None,
            parallel_upload_fallback: None,
            negotiated_chunk: 0,
            effective_chunk: 0,
            short_reads: 0,
            peak_window: 0,
            max_window: 0,
            base_rtt_ms: None,
            sndbuf_initial: 0,
            sndbuf_peak: 0,
            isb_peak: 0,
            milestones: MilestoneTimings::default(),
            longest_ack_gap: None,
            tcp_checkpoints: Vec::new(),
            no_mtime_restart: false,
            last_ack_elapsed: None,
            last_acked_session_bytes: 0,
        }
    }

    /// 本次会话需要传输的目标字节数 (`total_bytes - resume_offset`).
    pub fn session_target_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.resume_offset)
    }

    /// 含续传起点在内的累计总进度字节数 (`resume_offset + transferred_bytes`).
    pub fn total_progress_bytes(&self) -> u64 {
        self.resume_offset
            .saturating_add(self.transferred_bytes)
            .min(self.total_bytes.max(self.resume_offset))
    }

    /// 记录连接类型、路由标签与连接池实建路数.
    pub fn set_link(&mut self, dedicated: bool, route_label: &'static str, pool_conns: usize) {
        self.dedicated_link = dedicated;
        self.route_label = route_label;
        self.pool_conns = if dedicated { pool_conns } else { 0 };
    }

    /// 记录协商块长与实际生效块长.
    pub fn set_chunks(&mut self, negotiated: usize, effective: usize) {
        self.negotiated_chunk = negotiated;
        self.effective_chunk = if effective == 0 {
            negotiated
        } else {
            effective
        };
    }

    /// 更新当前滑窗峰值与配置上限.
    pub fn record_window(&mut self, peak: usize, max: usize) {
        self.peak_window = self.peak_window.max(peak);
        self.max_window = self.max_window.max(max);
    }

    /// 采样最小 1-RTT 观测值 (多次调用自动保留最小值).
    pub fn record_base_rtt(&mut self, rtt: Duration) {
        let ms = rtt.as_millis().min(u64::MAX as u128) as u64;
        self.base_rtt_ms = Some(self.base_rtt_ms.map_or(ms, |prev| prev.min(ms)));
    }

    /// 设置并发分片路数.
    pub fn set_segment_workers(&mut self, workers: usize) {
        self.segment_workers = workers.max(1);
    }

    /// 记录连接池扩容受限降级信息.
    pub fn set_pool_degraded(&mut self, max_allowed: usize, reason: impl Into<String>) {
        self.pool_degraded = Some((max_allowed, reason.into()));
    }

    /// 记录并行上传退回单流的原因.
    pub fn set_parallel_upload_fallback(&mut self, reason: impl Into<String>) {
        self.parallel_upload_fallback = Some(reason.into());
    }

    /// 合并 `transport::WriteMetricsSnapshot` 中的 Windows 发送缓冲遥测 (`SO_SNDBUF` 与 ISB 峰值).
    pub fn apply_write_metrics(&mut self, snap: &WriteMetricsSnapshot) {
        if self.sndbuf_initial == 0 && snap.sndbuf_initial > 0 {
            self.sndbuf_initial = snap.sndbuf_initial;
        }
        self.sndbuf_peak = self
            .sndbuf_peak
            .max(snap.sndbuf_peak)
            .max(snap.sndbuf_current);
        self.isb_peak = self.isb_peak.max(snap.isb_peak);
    }

    /// 记录首块入队耗时 (仅首次有效).
    pub fn record_first_queued(&mut self, elapsed: Duration) {
        self.milestones.first_queued.get_or_insert(elapsed);
    }

    /// 显式记录 5% 或 25% 节点的无锁 TCP 写统计差值快照.
    pub fn record_tcp_checkpoint(
        &mut self,
        percent: u8,
        sftp_queued_bytes: u64,
        delta: &WriteMetricsSnapshot,
    ) {
        self.apply_write_metrics(delta);
        if self.tcp_checkpoints.iter().any(|c| c.percent == percent) {
            return;
        }
        self.tcp_checkpoints.push(TcpWriteCheckpoint {
            percent,
            sftp_queued_bytes,
            tcp_written_bytes: delta.bytes_written,
            tcp_write_wait: delta.write_wait(),
        });
    }

    /// 推进一次确认进度, 自动维护里程碑 (首块确认 / 5% / 25% / 50% / 100%)、最长确认间隔与 5%/25% TCP 写快照.
    pub fn record_ack_progress(
        &mut self,
        session_acked: u64,
        sftp_queued_bytes: u64,
        elapsed: Duration,
        inflight_chunks: usize,
        write_delta: Option<&WriteMetricsSnapshot>,
    ) {
        if let Some(delta) = write_delta {
            self.apply_write_metrics(delta);
        }
        self.peak_window = self.peak_window.max(inflight_chunks);
        let prev_acked = self.last_acked_session_bytes;
        if session_acked <= prev_acked {
            return;
        }
        self.transferred_bytes = self.transferred_bytes.max(session_acked);
        self.last_acked_session_bytes = session_acked;

        self.milestones.first_acked.get_or_insert(elapsed);
        if let Some(prev_at) = self.last_ack_elapsed.replace(elapsed) {
            let gap = elapsed.saturating_sub(prev_at);
            if self
                .longest_ack_gap
                .is_none_or(|existing| gap > existing.duration)
            {
                self.longest_ack_gap = Some(LongestAckGap {
                    duration: gap,
                    session_bytes: prev_acked,
                    inflight_chunks,
                    max_window: self.max_window.max(self.peak_window),
                });
            }
        }

        let target = self.session_target_bytes();
        if target == 0 {
            return;
        }
        let thresholds = [
            target.div_ceil(20),
            target.div_ceil(4),
            target.div_ceil(2),
            target,
        ];
        if self.milestones.pct_5.is_none() && session_acked >= thresholds[0] {
            self.milestones.pct_5 = Some(elapsed);
            if let Some(delta) = write_delta {
                self.record_tcp_checkpoint(5, sftp_queued_bytes, delta);
            }
        }
        if self.milestones.pct_25.is_none() && session_acked >= thresholds[1] {
            self.milestones.pct_25 = Some(elapsed);
            if let Some(delta) = write_delta {
                self.record_tcp_checkpoint(25, sftp_queued_bytes, delta);
            }
        }
        if self.milestones.pct_50.is_none() && session_acked >= thresholds[2] {
            self.milestones.pct_50 = Some(elapsed);
        }
        if self.milestones.pct_100.is_none() && session_acked >= thresholds[3] {
            self.milestones.pct_100 = Some(elapsed);
        }
    }

    /// 重置本次会话的进度与里程碑采样 (例如并行上传门控 3 降级截断重传时清零旧阶段遥测).
    pub fn reset_transfer_progress(&mut self, resume_offset: u64) {
        self.resume_offset = resume_offset.min(self.total_bytes);
        self.transferred_bytes = 0;
        self.peak_window = 0;
        self.max_window = 0;
        self.milestones = MilestoneTimings::default();
        self.longest_ack_gap = None;
        self.tcp_checkpoints.clear();
        self.last_ack_elapsed = None;
        self.last_acked_session_bytes = 0;
    }

    /// 标记传输终态与总耗时.
    pub fn finish(&mut self, outcome: TransferOutcome, elapsed: Duration) {
        self.outcome = outcome;
        self.elapsed = elapsed;
        if self.max_window > 0 {
            self.max_window = self.max_window.max(self.peak_window);
        }
        if outcome == TransferOutcome::Completed {
            let target = self.session_target_bytes();
            self.transferred_bytes = self.transferred_bytes.max(target);
        }
    }

    /// 判断本条诊断是否值得展示 (过滤 0 字节秒完成或 200ms 内尚未发包即瞬退的噪音).
    pub fn should_publish(&self) -> bool {
        let target = self.session_target_bytes();
        match self.outcome {
            TransferOutcome::Completed => {
                !(target == 0 && self.transferred_bytes == 0 && !self.no_mtime_restart)
            }
            TransferOutcome::Cancelled
            | TransferOutcome::Interrupted
            | TransferOutcome::InProgress => {
                !(self.transferred_bytes == 0
                    && self.milestones.first_queued.is_none()
                    && !self.no_mtime_restart
                    && self.elapsed < Duration::from_millis(200))
            }
        }
    }

    /// 生成重连因缺失 `mtime` 从头下载时的即时提示文案 (与 `i18n.rs:361,375` 完全对齐).
    pub fn format_no_mtime_note(&self) -> String {
        format!(
            "连接: {} · 协商块长 {} B\n提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载",
            self.format_link_spec(),
            self.negotiated_chunk,
        )
    }

    /// 格式化简洁、对称、天然兼容 `src/i18n.rs:188-436` 前缀规则的诊断摘要.
    pub fn format_summary(&self) -> String {
        let mut lines = Vec::new();
        if self.in_directory {
            lines.push("文件夹内传输用时最长的文件".to_owned());
        }

        let link_spec = self.format_link_spec();
        let session_target = self.session_target_bytes();
        let completed = self.outcome == TransferOutcome::Completed;

        match self.direction {
            TransferDirection::Upload => {
                if completed {
                    let bytes = if session_target > 0 {
                        session_target
                    } else {
                        self.transferred_bytes
                    };
                    lines.push(format!("本次上传 {bytes} 字节 · 连接: {link_spec}"));
                } else {
                    let label = if self.outcome == TransferOutcome::Cancelled {
                        "上传已取消"
                    } else {
                        "上传中断"
                    };
                    lines.push(format!(
                        "{label} (已确认 {}/{session_target} B) · 用时 {:.2} 秒 · 连接: {link_spec}",
                        self.transferred_bytes,
                        self.elapsed.as_secs_f64(),
                    ));
                }
                if self.resume_offset > 0 {
                    lines.push(format!(
                        "续传起点 {} 字节 · 进度按本次上传计算",
                        self.resume_offset
                    ));
                }
            }
            TransferDirection::Download => {
                if completed {
                    lines.push(format!(
                        "下载数据 {} B · 用时 {:.2} 秒 · 等待远端数据 {:.2} 秒 · 等待本地写入 {:.2} 秒",
                        self.transferred_bytes,
                        self.elapsed.as_secs_f64(),
                        self.remote_wait.as_secs_f64(),
                        self.local_write_wait.as_secs_f64(),
                    ));
                } else {
                    let label = if self.outcome == TransferOutcome::Cancelled {
                        "下载已取消"
                    } else {
                        "下载中断"
                    };
                    lines.push(format!(
                        "{label} (已传 {}/{} B) · 用时 {:.2} 秒 · 等待远端数据 {:.2} 秒 · 等待本地写入 {:.2} 秒",
                        self.total_progress_bytes(),
                        self.total_bytes,
                        self.elapsed.as_secs_f64(),
                        self.remote_wait.as_secs_f64(),
                        self.local_write_wait.as_secs_f64(),
                    ));
                }
            }
        }

        // 统一链路与协商参数明细行 (天然命中 i18n.rs:361-365 的 `连接: ... · 协商块长 ...` 规则).
        if self.direction == TransferDirection::Download || self.negotiated_chunk > 0 {
            let chunk_text =
                if self.effective_chunk > 0 && self.effective_chunk != self.negotiated_chunk {
                    format!("{} B -> 实落 {} B", self.negotiated_chunk, self.effective_chunk)
                } else {
                    format!("{} B", self.negotiated_chunk)
                };
            let mut detail = format!("连接: {link_spec}");
            if self.segment_workers >= 2 {
                detail.push_str(&format!(" · 分段 {} 路", self.segment_workers));
            }
            detail.push_str(&format!(" · 协商块长 {chunk_text}"));
            if self.direction == TransferDirection::Download || self.short_reads > 0 {
                detail.push_str(&format!(" · 短读 {} 次", self.short_reads));
            }
            detail.push_str(&format!(" · 窗口峰值 {} 块", self.peak_window));
            if self.max_window > 0 {
                let cap = self.max_window.max(self.peak_window);
                detail.push_str(&format!(" (max {cap})"));
            }
            if let Some(rtt_ms) = self.base_rtt_ms {
                detail.push_str(&format!(" · RTT {rtt_ms} ms"));
            }
            if self.direction == TransferDirection::Download && self.resume_offset > 0 {
                detail.push_str(&format!(" · resume {} B", self.resume_offset));
            }
            lines.push(detail);
        }

        // 里程碑耗时行 (命中 i18n.rs:310-315 的 `上传用时(秒)  首块入队 ...` 规则).
        if let Some(first_queued) = self.milestones.first_queued {
            let mut timing = format!("上传用时(秒)  首块入队 {:.2}", first_queued.as_secs_f64());
            if let Some(first_acked) = self.milestones.first_acked {
                timing.push_str(&format!(" · 首块确认 {:.2}", first_acked.as_secs_f64()));
            }
            for (label, value) in [
                ("5%", self.milestones.pct_5),
                ("25%", self.milestones.pct_25),
                ("50%", self.milestones.pct_50),
                ("100%", self.milestones.pct_100),
            ] {
                if let Some(t) = value {
                    timing.push_str(&format!(" · {label} {:.2}", t.as_secs_f64()));
                }
            }
            lines.push(timing);
        }

        // 最长确认间隔行 (命中 i18n.rs:316-325 的 `最长确认间隔 ... 块` 规则).
        if let Some(gap) = &self.longest_ack_gap
            && !gap.duration.is_zero()
            && session_target > 0
        {
            let pct = (gap.session_bytes as f64 * 100.0 / session_target as f64).clamp(0.0, 100.0);
            let window_cap = gap
                .max_window
                .max(self.max_window)
                .max(gap.inflight_chunks);
            lines.push(format!(
                "最长确认间隔 {:.2} 秒 · 起始进度 {:.1}% · 当时待确认 {}/{} 块",
                gap.duration.as_secs_f64(),
                pct,
                gap.inflight_chunks,
                window_cap,
            ));
        }

        // 5% 与 25% 节点无锁 TCP 写统计差值快照 (命中 i18n.rs:326-335 规则).
        for cp in &self.tcp_checkpoints {
            lines.push(format!(
                "{}% 累计 · SFTP 入队 {} B · 连接写入 TCP {} B · TCP 写入耗时 {:.2} 秒",
                cp.percent,
                cp.sftp_queued_bytes,
                cp.tcp_written_bytes,
                cp.tcp_write_wait.as_secs_f64(),
            ));
        }

        // Windows 发送缓冲遥测: 非 Windows 或全为 0 时自动省略, 不刷屏 (英文界面由 i18n 映射).
        if self.sndbuf_initial > 0 || self.sndbuf_peak > 0 || self.isb_peak > 0 {
            let mut parts = Vec::with_capacity(3);
            if self.sndbuf_initial > 0 {
                parts.push(format!("初始 {}", format_buffer_size(self.sndbuf_initial)));
            }
            if self.sndbuf_peak > 0 {
                parts.push(format!("峰值 {}", format_buffer_size(self.sndbuf_peak)));
            }
            if self.isb_peak > 0 {
                parts.push(format!("ISB 峰值 {}", format_buffer_size(self.isb_peak)));
            }
            lines.push(format!("TCP 发送缓冲 (SO_SNDBUF): {}", parts.join(" · ")));
        }

        // 并行上传退回单流原因 (统一使用中文基准标签, 英文界面由 i18n 映射).
        if let Some(reason) = &self.parallel_upload_fallback {
            lines.push(format!("并行上传降级为单流 ({reason})"));
        }

        // 连接池扩容降级行 (命中 i18n.rs:366-374 规则).
        if let Some((max_allowed, reason)) = &self.pool_degraded {
            lines.push(format!(
                "连接池降级: 扩容受限已收敛至 {max_allowed} 条专连 ({reason})"
            ));
        }

        // 缺失 mtime 重连重下提示 (命中 i18n.rs:375-377 规则).
        if self.no_mtime_restart {
            lines.push(
                "提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载"
                    .to_owned(),
            );
        }

        lines.join("\n")
    }

    fn format_link_spec(&self) -> String {
        let kind = if self.dedicated_link { "专连" } else { "主连" };
        if self.dedicated_link && self.pool_conns > 0 {
            format!("{kind} ({}, 池 {} 条)", self.route_label, self.pool_conns)
        } else {
            format!("{kind} ({})", self.route_label)
        }
    }
}

fn format_buffer_size(bytes: usize) -> String {
    if bytes >= 1024 && bytes.is_multiple_of(1024) {
        format!("{} KiB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

/// 诊断报告发布回调: 参数为 `(传输耗时, 格式化诊断文本)`.
pub type ReportPublishCallback = Arc<dyn Fn(Duration, String) + Send + Sync>;

/// 对称诊断 RAII 守卫: 无论正常完成、出错返回还是取消丢弃 Future, 均只发布一次诊断摘要.
pub struct TransferReportGuard {
    report: TransferReport,
    started_at: Instant,
    cancel: Option<CancellationToken>,
    on_publish: Option<ReportPublishCallback>,
    published: bool,
}

impl TransferReportGuard {
    pub fn new(
        report: TransferReport,
        started_at: Instant,
        cancel: Option<CancellationToken>,
        on_publish: Option<ReportPublishCallback>,
    ) -> Self {
        Self {
            report,
            started_at,
            cancel,
            on_publish,
            published: false,
        }
    }

    pub fn report(&self) -> &TransferReport {
        &self.report
    }

    pub fn report_mut(&mut self) -> &mut TransferReport {
        &mut self.report
    }

    /// 标记传输正常完成并立即发布诊断摘要.
    pub fn publish_completed(&mut self) {
        self.publish_with_outcome(TransferOutcome::Completed);
    }

    /// 按指定终态发布诊断摘要 (幂等, 重复调用忽略).
    pub fn publish_with_outcome(&mut self, outcome: TransferOutcome) {
        if self.published {
            return;
        }
        self.published = true;
        let elapsed = self.started_at.elapsed();
        self.report.finish(outcome, elapsed);
        if !self.report.should_publish() {
            return;
        }
        if let Some(cb) = &self.on_publish {
            cb(elapsed, self.report.format_summary());
        }
    }
}

impl Drop for TransferReportGuard {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        let outcome = if self
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            TransferOutcome::Cancelled
        } else {
            TransferOutcome::Interrupted
        };
        self.publish_with_outcome(outcome);
    }
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn cancellation_token_watch_and_child_cascade() {
        let parent = CancellationToken::new();
        let child = parent.child_token();
        let grand_child = child.child_token();
        let mut parent_rx = parent.subscribe();
        let mut child_rx = child.subscribe();

        assert!(!parent.is_cancelled());
        assert!(!child.is_cancelled());
        assert!(!*parent_rx.borrow());
        assert!(!*child_rx.borrow());

        // 子取消不影响父令牌, 但级联孙令牌.
        let isolated = parent.child_token();
        let isolated_child = isolated.child_token();
        isolated.cancel();
        assert!(isolated.is_cancelled());
        assert!(isolated_child.is_cancelled());
        assert!(!parent.is_cancelled());
        assert!(!child.is_cancelled());

        // 父取消同时唤醒 watch 订阅者、cancelled() Future 与所有后代子令牌.
        let waiter = tokio::spawn(grand_child.cancelled());
        parent.cancel();
        assert!(parent.is_cancelled());
        assert!(child.is_cancelled());
        assert!(grand_child.is_cancelled());

        wait_cancelled(&mut parent_rx).await;
        wait_cancelled(&mut child_rx).await;
        waiter.await.expect("子令牌 cancelled future 应正常完成");

        // 已取消的父令牌再派生子令牌时应立即可见取消态.
        let late_child = parent.child_token();
        assert!(late_child.is_cancelled());
        assert!(*late_child.subscribe().borrow());
        late_child.cancelled().await;

        // 无任何订阅者时调用 cancel() 同样必须持久化取消态, 后续 subscribe 立即为 true.
        let no_sub = CancellationToken::new();
        no_sub.cancel();
        assert!(no_sub.is_cancelled());
        assert!(*no_sub.subscribe().borrow());
    }

    #[test]
    fn clamp_pre_commit_bytes_enforces_symmetric_99_percent_cap() {
        // 空文件恒为 0.
        assert_eq!(clamp_pre_commit_bytes(0, 0), 0);
        assert_eq!(clamp_pre_commit_bytes(1024, 0), 0);
        // 单字节文件提交前也严格钳位为 0 (< total).
        assert_eq!(clamp_pre_commit_bytes(0, 1), 0);
        assert_eq!(clamp_pre_commit_bytes(1, 1), 0);
        // 普通大文件在达到或超出 total 时统一钳制在 total - 1.
        assert_eq!(clamp_pre_commit_bytes(500, 1000), 500);
        assert_eq!(clamp_pre_commit_bytes(999, 1000), 999);
        assert_eq!(clamp_pre_commit_bytes(1000, 1000), 999);
        assert_eq!(clamp_pre_commit_bytes(2048, 1000), 999);
    }

    #[test]
    fn speed_window_no_nan_zero_div_rollback_and_decay() {
        let t0 = Instant::now();
        let mut win = SpeedWindow::new();

        // 初始 0 时间差与零推进不得除零或溢出.
        assert_eq!(win.current_speed_at(t0), 0);
        assert_eq!(win.record_at(t0, 0), 0);
        assert_eq!(win.record_at(t0, 64 * 1024), 0);

        // 未满 250ms 采样间隔暂不更新速率; 满 500ms 产生精确 2 MiB/s 速率.
        assert_eq!(win.record_at(t0 + Duration::from_millis(100), 256 * 1024), 0);
        let speed_500ms = win.record_at(t0 + Duration::from_millis(500), 1024 * 1024);
        assert_eq!(speed_500ms, 2 * 1024 * 1024);

        // 超过 1.5s 滑窗后旧点被弹出, 只按最近 1.5s 区间算速率.
        let t1 = t0 + Duration::from_millis(1000);
        let _ = win.record_at(t1, 2 * 1024 * 1024);
        let t2 = t0 + Duration::from_millis(2000);
        let _ = win.record_at(t2, 6 * 1024 * 1024); // 1s 内传 4 MiB
        let t3 = t0 + Duration::from_millis(2600);
        let recent = win.record_at(t3, 6 * 1024 * 1024 + 2_400_000);
        assert!(recent > 3_500_000 && recent < 4_500_000, "unexpected rate: {recent}");

        // 超过 1.5s 无进展平滑衰减, 超过 6s 归 0.
        let decayed = win.current_speed_at(t3 + Duration::from_secs(3));
        assert!(decayed > 0 && decayed < recent);
        assert_eq!(win.current_speed_at(t3 + Duration::from_secs(7)), 0);

        // 进度回退时清空滑窗避免无符号下溢.
        assert_eq!(win.record_at(t3 + Duration::from_millis(100), 1024), 0);
        assert_eq!(win.current_speed_at(t3 + Duration::from_millis(100)), 0);
    }

    #[test]
    fn progress_sink_atomic_concurrency_throttle_clamp_and_commit() {
        let updates: Arc<Mutex<Vec<ProgressUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let updates_clone = Arc::clone(&updates);
        let call_count = Arc::new(AtomicUsize::new(0));
        let count_clone = Arc::clone(&call_count);

        let sink = Arc::new(ProgressSink::with_throttle(
            4_000,
            Duration::from_millis(120),
            Arc::new(move |u| {
                count_clone.fetch_add(1, Ordering::Relaxed);
                updates_clone
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(u);
            }),
        ));

        // 4 个线程并发累计到恰好 total (4000 B), 验证原子总和准确且提交前被钳制在 3999 B.
        std::thread::scope(|s| {
            for _ in 0..4 {
                let sink = Arc::clone(&sink);
                s.spawn(move || {
                    for _ in 0..100 {
                        sink.add_bytes(10);
                    }
                });
            }
        });
        assert_eq!(sink.done_bytes(), 4_000);
        assert_eq!(sink.reported_bytes(), 3_999);
        assert!(!sink.is_committed());
        // 节流生效: 400 次高频 add_bytes 不会触发 400 次回调.
        assert!(call_count.load(Ordering::Relaxed) <= 8);

        sink.flush_now();
        {
            let list = updates.lock().unwrap_or_else(PoisonError::into_inner);
            let last = list.last().copied().expect("flush_now 应推送更新");
            assert_eq!(last.actual_bytes, 4_000);
            assert_eq!(last.reported_bytes, 3_999);
            assert!(!last.committed);
        }

        // 提交完成后解除 99% 钳位并立刻上报 4000 / 4000.
        sink.mark_committed(4_000);
        assert!(sink.is_committed());
        assert_eq!(sink.reported_bytes(), 4_000);
        let last = updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .copied()
            .expect("mark_committed 应推送更新");
        assert_eq!(last.reported_bytes, 4_000);
        assert_eq!(last.total_bytes, 4_000);
        assert!(last.committed);

        // 续传定位重设不把已有偏移当成瞬时速度.
        sink.set_resume_offset(1_024);
        assert!(!sink.is_committed());
        assert_eq!(sink.reported_bytes(), 1_024);
        let resumed = updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .copied()
            .expect("set_resume_offset 应推送更新");
        assert!(!resumed.is_data);
        assert_eq!(resumed.speed_bytes_per_sec, 0);
    }

    #[test]
    fn transfer_report_upload_format_matches_i18n_prefixes_and_windows_telemetry() {
        let mut report = TransferReport::new(TransferDirection::Upload, 24_000_000, 4_000_000);
        report.in_directory = true;
        report.set_link(true, "直连", 3);
        report.set_chunks(130_816, 130_816);
        report.record_window(48, 48);
        report.record_base_rtt(Duration::from_millis(195));
        report.record_first_queued(Duration::from_millis(10));

        let snap_5 = WriteMetricsSnapshot {
            bytes_written: 1_050_000,
            write_wait_ns: 40_000_000,
            sndbuf_initial: 2 * 1024 * 1024,
            sndbuf_current: 2 * 1024 * 1024,
            sndbuf_peak: 2 * 1024 * 1024,
            isb_peak: 2 * 1024 * 1024,
        };
        report.record_ack_progress(
            1_000_000,
            1_048_576,
            Duration::from_millis(850),
            16,
            Some(&snap_5),
        );

        let snap_25 = WriteMetricsSnapshot {
            bytes_written: 5_050_000,
            write_wait_ns: 150_000_000,
            sndbuf_initial: 2 * 1024 * 1024,
            sndbuf_current: 4 * 1024 * 1024,
            sndbuf_peak: 4 * 1024 * 1024,
            isb_peak: 3 * 1024 * 1024,
        };
        report.record_ack_progress(
            5_000_000,
            5_120_000,
            Duration::from_millis(3200),
            48,
            Some(&snap_25),
        );
        report.record_ack_progress(10_000_000, 10_000_000, Duration::from_secs(6), 48, None);
        report.record_ack_progress(20_000_000, 20_000_000, Duration::from_secs(12), 48, None);
        report.set_parallel_upload_fallback("fstat probe mismatch");
        report.finish(TransferOutcome::Completed, Duration::from_secs(12));

        let text = report.format_summary();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "文件夹内传输用时最长的文件");
        assert_eq!(lines[1], "本次上传 20000000 字节 · 连接: 专连 (直连, 池 3 条)");
        assert_eq!(lines[2], "续传起点 4000000 字节 · 进度按本次上传计算");
        assert!(lines[3].starts_with("连接: 专连 (直连, 池 3 条) · 协商块长 130816 B · 窗口峰值 48 块 (max 48) · RTT 195 ms"));
        assert!(lines[4].starts_with("上传用时(秒)  首块入队 0.01 · 首块确认 0.85 · 5% 0.85 · 25% 3.20 · 50% 6.00 · 100% 12.00"));
        assert!(lines[5].starts_with("最长确认间隔 ") && lines[5].ends_with(" 块"));
        assert_eq!(
            lines[6],
            "5% 累计 · SFTP 入队 1048576 B · 连接写入 TCP 1050000 B · TCP 写入耗时 0.04 秒"
        );
        assert_eq!(
            lines[7],
            "25% 累计 · SFTP 入队 5120000 B · 连接写入 TCP 5050000 B · TCP 写入耗时 0.15 秒"
        );
        assert_eq!(
            lines[8],
            "TCP 发送缓冲 (SO_SNDBUF): 初始 2048 KiB · 峰值 4096 KiB · ISB 峰值 3072 KiB"
        );
        assert_eq!(lines[9], "并行上传降级为单流 (fstat probe mismatch)");
    }

    #[test]
    fn transfer_report_download_omits_zero_sndbuf_and_guard_publishes_on_drop() {
        let mut report = TransferReport::new(TransferDirection::Download, 4_194_304, 0);
        report.set_link(true, "直连", 3);
        report.set_segment_workers(3);
        report.set_chunks(65_280, 32_768);
        report.short_reads = 2;
        report.record_window(40, 64);
        report.remote_wait = Duration::from_millis(1900);
        report.local_write_wait = Duration::from_millis(150);
        report.set_pool_degraded(2, "建立独立连接超时");
        report.no_mtime_restart = true;
        report.finish(TransferOutcome::Completed, Duration::from_millis(2500));

        let text = report.format_summary();
        assert!(text.contains(
            "下载数据 4194304 B · 用时 2.50 秒 · 等待远端数据 1.90 秒 · 等待本地写入 0.15 秒"
        ));
        assert!(text.contains(
            "连接: 专连 (直连, 池 3 条) · 分段 3 路 · 协商块长 65280 B -> 实落 32768 B · 短读 2 次 · 窗口峰值 40 块 (max 64)"
        ));
        assert!(text.contains("连接池降级: 扩容受限已收敛至 2 条专连 (建立独立连接超时)"));
        assert!(text.contains("提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载"));
        // 非 Windows 或发送缓冲统计全为 0 时不得输出 SO_SNDBUF 行.
        assert!(!text.contains("SO_SNDBUF"));

        // 验证 RAII 守卫在取消态 Drop 时自动发布 `上传已取消` 摘要.
        let published: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let pub_clone = Arc::clone(&published);
        let cancel = CancellationToken::new();
        cancel.cancel();
        {
            let mut r = TransferReport::new(TransferDirection::Upload, 200, 0);
            r.set_link(false, "TUN/Fake-IP", 0);
            r.transferred_bytes = 100;
            let _guard = TransferReportGuard::new(
                r,
                Instant::now(),
                Some(cancel),
                Some(Arc::new(move |_, summary| {
                    pub_clone
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(summary);
                })),
            );
        }
        let entries = published.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(entries.len(), 1);
        assert!(
            entries[0].starts_with("上传已取消 (已确认 100/200 B) · 用时 "),
            "unexpected summary: {}",
            entries[0]
        );
        assert!(entries[0].contains(" · 连接: 主连 (TUN/Fake-IP)"));
    }

    #[test]
    fn transfer_report_aligns_multi_worker_max_window_and_reset_progress() {
        let mut report = TransferReport::new(TransferDirection::Upload, 24_000_000, 1_000_000);
        report.set_link(true, "直连", 4);
        report.set_segment_workers(3);
        report.set_chunks(130_816, 130_816);
        // 即使先记入单路 max=12, 汇总后峰值 31 块不得出现 (max 12) 这种峰值大于上限的异常显示.
        report.record_window(31, 12);
        report.finish(TransferOutcome::Completed, Duration::from_secs(10));
        assert!(report.max_window >= report.peak_window);
        let summary = report.format_summary();
        assert!(
            summary.contains("窗口峰值 31 块 (max 31)"),
            "summary={summary}"
        );

        // 重置进度后里程碑与旧已确认字节一并清零, 再次推进可正常记录新里程碑.
        report.reset_transfer_progress(0);
        assert_eq!(report.resume_offset, 0);
        assert_eq!(report.transferred_bytes, 0);
        assert_eq!(report.peak_window, 0);
        assert_eq!(report.max_window, 0);
        report.record_window(0, 12);
        report.record_ack_progress(1_200_000, 1_200_000, Duration::from_millis(400), 4, None);
        assert!(report.milestones.first_acked.is_some());
        assert!(report.milestones.pct_5.is_some());
    }

    #[test]
    fn progress_sink_rewind_bytes_clamps_and_emits_non_data_reset() {
        let updates = Arc::new(Mutex::new(Vec::<ProgressUpdate>::new()));
        let updates_c = Arc::clone(&updates);
        let sink = ProgressSink::with_throttle(
            10_000,
            Duration::from_millis(0),
            Arc::new(move |u| {
                updates_c
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(u);
            }),
        );
        sink.add_bytes(6_000);
        assert_eq!(sink.done_bytes(), 6_000);

        let after_rewind = sink.rewind_bytes(2_500);
        assert_eq!(after_rewind, 3_500);
        assert_eq!(sink.done_bytes(), 3_500);
        assert_eq!(sink.reported_bytes(), 3_500);

        // 超过当前已累计字节时钳位至 0, 绝不下溢.
        let clamped = sink.rewind_bytes(99_999);
        assert_eq!(clamped, 0);
        assert_eq!(sink.done_bytes(), 0);
        assert_eq!(sink.reported_bytes(), 0);

        let recorded = updates.lock().unwrap_or_else(PoisonError::into_inner);
        let last = recorded.last().copied().unwrap();
        assert!(!last.is_data);
        assert!(!last.committed);
        assert_eq!(last.actual_bytes, 0);
        assert_eq!(last.speed_bytes_per_sec, 0);
    }
}
