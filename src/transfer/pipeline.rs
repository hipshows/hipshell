//! 对称文件传输流水线引擎: 统一分片调度, 字节预算滑窗, 专职本地 I/O 线程, 分段下载与 4 门控并行上传.
//!
//! 职责边界:
//! - `RangeScheduler`: 统一单流与多路的三段渐进分片调度器 (`2 MiB -> 1 MiB -> 512 KiB`), 支持尾部防拖尾,
//!   中途失联无损退片与 256 KiB 页对齐切片, 直接由 `TransferResume` 区间集合构造.
//! - `WindowController`: 统一上下行字节预算滑窗控制器 (`500ms` 采样 + 非对称 EWMA + 基于首个 ACK 的冷启动保护
//!   + 1-RTT 排队系数 + `is_shared_bidirectional` 512 KiB 退化压窗).
//! - `LocalFileWorker`: 独立 OS 线程执行本地预读 (上传) 与定位写 (下载), 退出前经 `spawn_blocking` 同步 `join()`
//!   确保文件句柄 100% 关闭, 消除 Windows 删除/改名 `.hipssh-part` 共享冲突.
//! - `run_download` / `run_upload`: 对称单流/多路下载与 Phase 3 4 门控并行上传引擎.

use super::pool::{
    ChannelLease, ParallelUploadSupport, PoolError, SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP,
    TRANSFER_SINGLE_DIR_MAX_CONNS, TransferLane, TransferPool, is_channel_open_limit_error,
    is_no_distinct_link, is_pool_cancelled,
};
use super::resume::{
    ByteRange, PartOwnerRegistry, RangeSet, ResumeSourceDecision, TransferResume,
    check_local_download_target, commit_download_with_options, commit_upload_with_options,
    is_commit_uncertain, local_part_path, part_meta_path, part_tag, remote_part_path,
    tail_verify_range, verify_download_resume_tail, verify_upload_resume_tail,
};
use super::sftp::{
    SFTP_DEFAULT_CHUNK, SFTP_DOWNLOAD_CAP_CHUNK, SFTP_MIN_CHUNK, SFTP_UPLOAD_CAP_CHUNK, SftpAttrs,
    SftpClient, SftpError, SftpHandle, SftpLimits, SftpOpenFlags,
};
use super::telemetry::{
    CancellationToken, ProgressSink, ReportPublishCallback, TransferDirection, TransferOutcome,
    TransferReport, TransferReportGuard, wait_cancelled,
};
use super::transport::{TransferWriteStats, WriteMetricsSnapshot};
use anyhow::{Context, Error, Result, ensure};
use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, stream::FuturesUnordered};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fmt,
    future::Future,
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, UNIX_EPOCH},
};
use tokio::{
    io::AsyncSeekExt,
    sync::{Notify, Semaphore, mpsc, oneshot, watch},
};

/// 上下行统一的分段/并行传输最小文件门槛 (12 MiB).
pub const SEGMENTED_MIN_BYTES: u64 = 12 * 1024 * 1024;
/// 距文件末尾 > 12 MiB 时采用的基础分片大小 (2 MiB).
pub const SEGMENT_BASE_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
/// 距文件末尾 3..=12 MiB 时收束的中段分片大小 (1 MiB).
pub const SEGMENT_MID_CHUNK_BYTES: u64 = 1024 * 1024;
/// 距文件末尾 <= 3 MiB 时收束的尾部精细分片大小 (512 KiB).
pub const SEGMENT_TAIL_CHUNK_BYTES: u64 = 512 * 1024;
/// 中段渐进收束门槛 (距末尾 12 MiB).
pub const SEGMENT_MID_TAIL_BYTES: u64 = 12 * 1024 * 1024;
/// 尾段渐进收束门槛 (距末尾 3 MiB).
pub const SEGMENT_FINE_TAIL_BYTES: u64 = 3 * 1024 * 1024;
/// 并行上传门控 2 要求的最小切片页对齐粒度 (256 KiB).
pub const PARALLEL_UPLOAD_PAGE_ALIGN: u64 = 256 * 1024;
/// 并行上传最大 worker 路数硬顶 (对齐连接池单向并发上限 4).
pub const PARALLEL_UPLOAD_MAX_WORKERS: usize = 4;
/// 单分片无进展连续失败允许的重试上限.
pub const SEGMENT_MAX_RETRIES: u32 = 3;

/// 下载尾片竞速接管: 空闲快连自身最低实测速率门槛 (200 KiB/s).
pub const HEDGE_FAST_MIN_BPS: u64 = 200 * 1024;
/// 下载尾片竞速接管: 慢片剩余未落盘最小字节门槛 (64 KiB).
pub const HEDGE_MIN_REMAINING_BYTES: u64 = 64 * 1024;
/// 下载尾片竞速接管: 无速率样本前需等待的最小已运行时长 (2s).
pub const HEDGE_MIN_ELAPSED: Duration = Duration::from_secs(2);
/// 下载尾片竞速接管: 绝对低速辅助门槛 (慢片 < 100 KiB/s 且快连 >= 400 KiB/s).
pub const HEDGE_SLOW_ABS_BPS: u64 = 100 * 1024;
pub const HEDGE_FAST_ABS_BPS: u64 = 400 * 1024;
/// worker 周期性向连接池上报吞吐速率 (供 Lemon Eviction 判断) 的时间间隔 (3s).
pub const THROUGHPUT_REPORT_INTERVAL: Duration = Duration::from_secs(3);
/// 尾部等待态下快连复检是否满足 2s 竞速门槛的唤醒间隔 (仅在 pending 已空时生效).
const HEDGE_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// 下载热路径向调度器同步在途活跃时间戳的最小节流间隔 (250ms, 远小于 2s 失速阈值).
const INFLIGHT_PROGRESS_UPDATE_INTERVAL: Duration = Duration::from_millis(250);

/// 上下行统一的滑窗吞吐采样周期 (500ms).
pub const WINDOW_RATE_SAMPLE_INTERVAL: Duration = Duration::from_millis(500);
/// 下载滑窗冷启动初始并发块数.
pub const WINDOW_INITIAL_CHUNKS: usize = 8;
/// 上传滑窗冷启动初始在途字节预算 (256 KiB, 130,816 B 下为 2 块, 64 KiB 下为 4 块, 收到首包 ACK 快速倍增).
pub const WINDOW_UPLOAD_INITIAL_BYTES: usize = 256 * 1024;
/// 冷启动保护退出所需的最小已确认字节门槛 (256 KiB).
pub const WINDOW_COLD_START_MIN_BYTES: u64 = 256 * 1024;
/// 冷启动保护退出所需的首个 ACK 后最小稳态采样数.
pub const WINDOW_COLD_START_MIN_SAMPLES: u32 = 2;
/// 冷启动保护退出所需的首个 ACK 后保底观察时长 (1.5s).
pub const WINDOW_COLD_START_MIN_POST_ACK: Duration = Duration::from_millis(1500);

/// 上传单流专连在途字节预算 (1.5 MiB, 安全压在 OpenSSH 2 MiB 通道窗以内).
pub const UPLOAD_DEDICATED_INFLIGHT_BYTES: usize = 1_572_864;
/// 上传退回主连接时的在途字节预算 (512 KiB).
pub const UPLOAD_MAIN_INFLIGHT_BYTES: usize = 512 * 1024;
/// 下载单流专连在途字节预算 (4 MiB).
pub const DOWNLOAD_DEDICATED_INFLIGHT_BYTES: usize = 4 * 1024 * 1024;
/// 分段下载单 worker 在途字节预算 (2.5 MiB).
pub const DOWNLOAD_SEGMENT_INFLIGHT_BYTES: usize = 5 * 512 * 1024;
/// 下载退回主连接时的在途字节预算 (1 MiB).
pub const DOWNLOAD_MAIN_INFLIGHT_BYTES: usize = 1024 * 1024;

/// 无 1-RTT 采样时的下载/上传滑窗排队系数默认回退值 (秒).
pub const DOWNLOAD_QUEUE_SECONDS_DEFAULT: f64 = 1.2;
pub const UPLOAD_QUEUE_SECONDS_DEFAULT: f64 = 1.5;

/// 本地写盘聚合批大小与专职本地 I/O 线程有界通道容量.
pub const LOCAL_WRITE_BATCH_BYTES: usize = 512 * 1024;
pub const LOCAL_READ_BATCH_BYTES: usize = 512 * 1024;
pub const LOCAL_IO_CHANNEL_CAP: usize = 16;

/// 数据块确认/读取停滞超时, 控制 RPC 超时与句柄关闭超时.
pub const TRANSFER_STALL_TIMEOUT: Duration = Duration::from_secs(60);
pub const CONTROL_OP_TIMEOUT: Duration = Duration::from_secs(15);
pub const CLOSE_HANDLE_OK_TIMEOUT: Duration = Duration::from_secs(60);
pub const CLOSE_HANDLE_ERR_TIMEOUT: Duration = Duration::from_secs(3);
/// 下载被竞速淘汰或丢弃在途读的 worker 关句柄短超时 (500ms), 避免卡在 TCP 积压旧读包后拖慢 99% 提交.
pub const CLOSE_HANDLE_OUTRACED_TIMEOUT: Duration = Duration::from_millis(500);

// ============================================================================
// 1. 错误分类与判定辅助
// ============================================================================

/// 传输流水线错误分类, 供上层重试循环与目录故障隔离直接识别.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferErrorKind {
    Cancelled,
    RetryableNetwork,
    Definite,
    LocalIo,
    SourceChanged,
    CommitUncertain,
}

/// 挂在 `anyhow::Error` 内的结构化传输错误标记.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferFailure {
    pub kind: TransferErrorKind,
    pub message: String,
}

impl TransferFailure {
    pub fn new(kind: TransferErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn cancelled() -> Self {
        Self::new(TransferErrorKind::Cancelled, "任务已取消")
    }

    pub fn retryable(message: impl Into<String>) -> Self {
        Self::new(TransferErrorKind::RetryableNetwork, message)
    }

    pub fn definite(message: impl Into<String>) -> Self {
        Self::new(TransferErrorKind::Definite, message)
    }

    pub fn local_io(message: impl Into<String>) -> Self {
        Self::new(TransferErrorKind::LocalIo, message)
    }

    pub fn source_changed(message: impl Into<String>) -> Self {
        Self::new(TransferErrorKind::SourceChanged, message)
    }

    pub fn commit_uncertain(message: impl Into<String>) -> Self {
        Self::new(TransferErrorKind::CommitUncertain, message)
    }
}

impl fmt::Display for TransferFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TransferFailure {}

/// 判断错误是否源于取消信号.
pub fn is_transfer_cancelled(err: &Error) -> bool {
    is_pool_cancelled(err)
        || matches!(
            err.downcast_ref::<TransferFailure>(),
            Some(TransferFailure {
                kind: TransferErrorKind::Cancelled,
                ..
            })
        )
        || err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<TransferFailure>(),
                Some(TransferFailure {
                    kind: TransferErrorKind::Cancelled,
                    ..
                })
            )
        })
        || err.root_cause().to_string() == "任务已取消"
}

/// 判断错误是否源于提交改名阶段连接异常导致结果未知 (严禁外层盲目自动重试).
pub fn is_transfer_commit_uncertain(err: &Error) -> bool {
    is_commit_uncertain(err)
        || matches!(
            err.downcast_ref::<TransferFailure>(),
            Some(TransferFailure {
                kind: TransferErrorKind::CommitUncertain,
                ..
            })
        )
        || err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<TransferFailure>(),
                Some(TransferFailure {
                    kind: TransferErrorKind::CommitUncertain,
                    ..
                })
            )
        })
}

/// 判断错误是否源于连接池已退役或强制关闭 (整任务/整目录需立即停止).
pub fn is_pool_stopped(err: &Error) -> bool {
    matches!(
        err.downcast_ref::<PoolError>(),
        Some(PoolError::Retired | PoolError::ForceClosed)
    ) || err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<PoolError>(),
            Some(PoolError::Retired | PoolError::ForceClosed)
        )
    })
}

/// 判断错误是否源于旧连接池优雅退役 (切代理或重连切换期间应保留断点供新会话续传).
pub fn is_pool_retired(err: &Error) -> bool {
    matches!(err.downcast_ref::<PoolError>(), Some(PoolError::Retired))
        || err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<PoolError>(),
                Some(PoolError::Retired)
            )
        })
}

/// 判断错误是否为可重试的传输/网络中断或超时类故障.
pub fn is_transfer_retryable(err: &Error) -> bool {
    if is_transfer_cancelled(err) || is_pool_stopped(err) || is_transfer_commit_uncertain(err) {
        return false;
    }
    if let Some(failure) = err.downcast_ref::<TransferFailure>() {
        return failure.kind == TransferErrorKind::RetryableNetwork;
    }
    for cause in err.chain() {
        if let Some(failure) = cause.downcast_ref::<TransferFailure>() {
            return failure.kind == TransferErrorKind::RetryableNetwork;
        }
        if let Some(sftp_err) = cause.downcast_ref::<SftpError>() {
            return sftp_err.is_transport_lost();
        }
    }
    err.chain().any(|cause| {
        cause.is::<tokio::time::error::Elapsed>()
            || cause.is::<russh::Error>()
            || matches!(
                cause.downcast_ref::<PoolError>(),
                Some(
                    PoolError::LinkClosed
                        | PoolError::ChannelOpenTimeout
                        | PoolError::DialTimeout
                        | PoolError::DialFailed(_)
                )
            )
            || cause.downcast_ref::<io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::UnexpectedEof
                )
            })
    })
}

/// 判断错误是否为服务端通道限额拒绝 (`MaxSessions` / `ChannelOpenFailure`).
pub fn is_channel_limit_error(err: &Error) -> bool {
    is_channel_open_limit_error(err)
}

// ============================================================================
// 2. 统一渐进分片调度器 RangeScheduler
// ============================================================================

/// 单个待传输或传输中的分片任务.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentTask {
    pub range: ByteRange,
    pub retries: u32,
}

impl SegmentTask {
    pub const fn new(range: ByteRange) -> Self {
        Self { range, retries: 0 }
    }

    pub const fn start(self) -> u64 {
        self.range.start
    }

    pub const fn end(self) -> u64 {
        self.range.end
    }

    pub const fn len(self) -> u64 {
        self.range.len()
    }

    pub const fn is_empty(self) -> bool {
        self.range.is_empty()
    }
}

/// 分片领取结果.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOutcome {
    Segment(SegmentTask),
    Wait,
    Done,
}

/// 下载尾片竞速接管任务: 由健康快连从当前已落盘偏移 `resume_from` 接力直冲 `seg_end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HedgeSegmentTask {
    pub seg_start: u64,
    pub resume_from: u64,
    pub seg_end: u64,
}

#[derive(Clone, Copy, Debug)]
struct InflightSegment {
    task: SegmentTask,
    flushed_end: u64,
    reserved_end: u64,
    rate_bps: u64,
    has_rate_sample: bool,
    started_at: Instant,
    last_progress_at: Instant,
    hedged: bool,
    active_runners: u8,
}

impl InflightSegment {
    fn new(task: SegmentTask, now: Instant) -> Self {
        Self {
            task,
            flushed_end: task.start(),
            reserved_end: task.start(),
            rate_bps: 0,
            has_rate_sample: false,
            started_at: now,
            last_progress_at: now,
            hedged: false,
            active_runners: 1,
        }
    }
}

/// 计算三段渐进分片终点:
/// - 距末尾 `> 12 MiB` 用 `base_chunk` (默认 `2 MiB`);
/// - 距末尾 `3..=12 MiB` 收束至 `1 MiB`;
/// - 距末尾 `<= 3 MiB` 收束至 `512 KiB`.
/// 若 `align > 1` 且未到达缺口终点 `gap_end`, 将内部分片边界对齐至 `align` 倍数 (满足并行上传 `>= 256 KiB` 页对齐).
pub fn progressive_segment_end(
    cursor: u64,
    gap_end: u64,
    total: u64,
    base_chunk: u64,
    align: u64,
) -> u64 {
    if cursor >= gap_end {
        return gap_end;
    }
    let base = base_chunk.max(1);
    let rem = total.saturating_sub(cursor);
    let step = if rem <= SEGMENT_FINE_TAIL_BYTES {
        base.min(SEGMENT_TAIL_CHUNK_BYTES)
    } else if rem <= SEGMENT_MID_TAIL_BYTES {
        base.min(SEGMENT_MID_CHUNK_BYTES)
    } else {
        base
    };
    let raw_end = cursor.saturating_add(step).min(gap_end);
    if align > 1 && raw_end < gap_end {
        let down = (raw_end / align).saturating_mul(align);
        if down > cursor {
            return down;
        }
        let up = ((cursor / align).saturating_add(1)).saturating_mul(align);
        return up.min(gap_end);
    }
    raw_end
}

/// 统一渐进分片调度器: 单流与多路下载/并行上传共用同一套覆盖数学, 保证 `[0, total)` 零重叠零漏字节.
#[derive(Clone, Debug)]
pub struct RangeScheduler {
    total: u64,
    pending: VecDeque<SegmentTask>,
    inflight: HashMap<u64, InflightSegment>,
    completed: RangeSet,
    accounted_progress: RangeSet,
    completed_segments: HashSet<u64>,
    highest_dispatched_end: u64,
    aborted: Option<String>,
}

impl RangeScheduler {
    /// 直接从 `TransferResume` 构造渐进分片调度器 (默认 `2 MiB -> 1 MiB -> 512 KiB`, 边界 256 KiB 对齐).
    pub fn from_resume(resume: &TransferResume) -> Self {
        Self::with_options(
            resume.total_size,
            &resume.completed,
            SEGMENT_BASE_CHUNK_BYTES,
            PARALLEL_UPLOAD_PAGE_ALIGN,
        )
    }

    /// 构造单流顺序分片调度器 (直接按 `missing_ranges` 整段顺序派发, 零分片切换开销).
    pub fn single_stream_from_resume(resume: &TransferResume) -> Self {
        let base = resume.total_size.max(1);
        Self::with_options(resume.total_size, &resume.completed, base, 1)
    }

    /// 从总长度与已完成区间集合构造渐进分片调度器.
    pub fn new(total: u64, completed: &RangeSet) -> Self {
        Self::with_options(
            total,
            completed,
            SEGMENT_BASE_CHUNK_BYTES,
            PARALLEL_UPLOAD_PAGE_ALIGN,
        )
    }

    /// 使用自定义基础分片长度与边界对齐粒度构造调度器.
    pub fn with_options(total: u64, completed: &RangeSet, base_chunk: u64, align: u64) -> Self {
        let mut normalized = completed.clone();
        normalized.clamp_to(total);
        let highest_dispatched_end = normalized.max_end();
        let accounted_progress = normalized.clone();
        let mut pending = VecDeque::new();
        for gap in normalized.missing_ranges(total) {
            let mut cursor = gap.start;
            while cursor < gap.end {
                let next = progressive_segment_end(cursor, gap.end, total, base_chunk, align);
                if next <= cursor {
                    break;
                }
                pending.push_back(SegmentTask::new(ByteRange::new(cursor, next)));
                cursor = next;
            }
        }
        Self {
            total,
            pending,
            inflight: HashMap::new(),
            completed: normalized,
            accounted_progress,
            completed_segments: HashSet::new(),
            highest_dispatched_end,
            aborted: None,
        }
    }

    /// 常规领取下一待处理分片; 若队列空但仍有在途分片则返回 `Wait`, 全部完成或已中止返回 `Done`.
    pub fn claim(&mut self) -> ClaimOutcome {
        if self.aborted.is_some() {
            return ClaimOutcome::Done;
        }
        if let Some(seg) = self.pending.pop_front() {
            self.highest_dispatched_end = self.highest_dispatched_end.max(seg.end());
            self.inflight
                .insert(seg.start(), InflightSegment::new(seg, Instant::now()));
            return ClaimOutcome::Segment(seg);
        }
        if !self.inflight.is_empty() {
            ClaimOutcome::Wait
        } else {
            ClaimOutcome::Done
        }
    }

    /// 尾部防拖尾非阻塞预领: 当 `pending.len() <= 2` 时严格返回 `None`, 杜绝慢连接提前锁死最后 1-2 片.
    pub fn try_claim_prefetch(&mut self) -> Option<SegmentTask> {
        if self.aborted.is_some() || self.pending.len() <= 2 {
            return None;
        }
        let seg = self.pending.pop_front()?;
        self.highest_dispatched_end = self.highest_dispatched_end.max(seg.end());
        self.inflight
            .insert(seg.start(), InflightSegment::new(seg, Instant::now()));
        Some(seg)
    }

    /// 为并行上传门控 3 领取一个满足非零, `>= 256 KiB` 页对齐且严格位于 `min_start` 之后的探针分片:
    /// 确保 `probe_offset + probe_len > initial_remote_size`, 杜绝续传含尾余量或非连续区间时 `fstat` 假阳性.
    pub fn claim_aligned_probe(&mut self, min_align: u64, min_start: u64) -> Option<SegmentTask> {
        if self.aborted.is_some() {
            return None;
        }
        let align = min_align.max(1);
        let floor = align.max(min_start);
        let pos = self.pending.iter().position(|seg| {
            seg.start() >= floor && seg.start().is_multiple_of(align) && !seg.is_empty()
        })?;
        let seg = self.pending.remove(pos)?;
        self.highest_dispatched_end = self.highest_dispatched_end.max(seg.end());
        self.inflight
            .insert(seg.start(), InflightSegment::new(seg, Instant::now()));
        Some(seg)
    }

    /// 检查当前待派发队列末尾是否存在满足异步门控 3 尾片探针约束的页对齐分片.
    pub fn has_tail_aligned_probe(&self, min_align: u64, min_start: u64) -> bool {
        if self.aborted.is_some() {
            return false;
        }
        let align = min_align.max(1);
        let floor = align.max(min_start).max(self.highest_dispatched_end);
        self.pending.back().is_some_and(|seg| {
            seg.start() >= floor && seg.start().is_multiple_of(align) && !seg.is_empty()
        })
    }

    /// 为后台异步门控 3 领取队列尾部最后一个未开始的页对齐分片:
    /// 严格要求 `seg.start() >= min_align.max(min_start).max(highest_dispatched_end)` 且为队尾最后一片,
    /// 确保先起步的 Worker 0 在数学上绝不可能写到 `probe_offset + probe_len`, 杜绝 `fstat` 假阳性.
    pub fn claim_tail_aligned_probe(
        &mut self,
        min_align: u64,
        min_start: u64,
    ) -> Option<SegmentTask> {
        if !self.has_tail_aligned_probe(min_align, min_start) {
            return None;
        }
        let seg = self.pending.pop_back()?;
        self.highest_dispatched_end = self.highest_dispatched_end.max(seg.end());
        self.inflight
            .insert(seg.start(), InflightSegment::new(seg, Instant::now()));
        Some(seg)
    }

    /// 将尚未启动的预领/探针分片无损归还队列 (按偏移顺序放回队头或队尾, 不消耗重试次数):
    /// - 若该片已由竞速对端完成直接返回;
    /// - 若仍有竞速接管者在途 (`active_runners > 1`), 仅递减活跃计数, 不移除在途条目也不重复塞回队列;
    /// - 若仅剩自身持有 (`active_runners <= 1`), 保留已落盘 `flushed_end` 进展再把剩余区间放回队列.
    pub fn return_unstarted(&mut self, seg_start: u64) {
        if self.completed_segments.contains(&seg_start) {
            return;
        }
        if let Some(entry) = self.inflight.get_mut(&seg_start)
            && entry.active_runners > 1
        {
            entry.active_runners = entry.active_runners.saturating_sub(1);
            return;
        }
        if let Some(entry) = self.inflight.remove(&seg_start) {
            let seg = entry.task;
            let done = entry.flushed_end.clamp(seg.start(), seg.end());
            if done > seg.start() {
                self.completed.insert(seg.start(), done);
            }
            if done >= seg.end() {
                self.completed_segments.insert(seg_start);
                return;
            }
            let remaining = SegmentTask {
                range: ByteRange::new(done, seg.end()),
                retries: seg.retries,
            };
            if self.pending.back().is_some_and(|b| remaining.start() >= b.end()) {
                self.pending.push_back(remaining);
            } else {
                self.pending.push_front(remaining);
            }
        }
    }

    /// 新分片起步时填入该连接历史稳态速率 (仅作初始参考, 不刷新 `last_progress_at`, 避免后续卡顿豁免失速接管).
    pub fn seed_inflight_rate(&mut self, seg_start: u64, rate_bps: u64) {
        if rate_bps == 0 {
            return;
        }
        if let Some(entry) = self.inflight.get_mut(&seg_start)
            && !entry.has_rate_sample
        {
            entry.rate_bps = rate_bps;
            entry.has_rate_sample = true;
        }
    }

    /// 实时更新在途分片的已落盘偏移、实测速率与最近活跃时间 (供下载尾片竞速接管判断是否拖尾或失速).
    pub fn update_inflight_progress(&mut self, seg_start: u64, flushed_end: u64, rate_bps: u64) {
        self.update_inflight_progress_at(seg_start, flushed_end, rate_bps, Instant::now());
    }

    /// 在指定单调时刻更新在途分片进展与速率样本 (便于确定性单测).
    pub fn update_inflight_progress_at(
        &mut self,
        seg_start: u64,
        flushed_end: u64,
        rate_bps: u64,
        now: Instant,
    ) {
        if let Some(entry) = self.inflight.get_mut(&seg_start) {
            let clamped = flushed_end.clamp(entry.task.start(), entry.task.end());
            if clamped > entry.flushed_end {
                entry.flushed_end = clamped;
            }
            entry.last_progress_at = now;
            if rate_bps > 0 {
                entry.rate_bps = rate_bps;
                entry.has_rate_sample = true;
            }
        }
    }

    /// 推进上传分片在调度器锁内的预留上界 (例如门控 3 探针已写入前缀), 防止尾部窃取越界覆盖已写区间.
    pub fn advance_upload_reserved(&mut self, seg_start: u64, reserved_end: u64) {
        if let Some(entry) = self.inflight.get_mut(&seg_start) {
            let clamped = reserved_end.clamp(entry.task.start(), entry.task.end());
            entry.reserved_end = entry.reserved_end.max(clamped);
        }
    }

    /// 上传分片在调度器锁内预留下一段待读/待派发区间 `[next_offset, new_reserved_end)`:
    /// - 单流非页对齐模式 (`align <= 1`) 始终按 `batch_bytes` (512 KiB) 步进, 避免 `pending` 为空时退化为 1 字节读盘;
    /// - 并行页对齐模式 (`align > 1`) 在 `pending` 非空时按 `batch_bytes` 步进, `pending` 为空进入尾段时按 `align` (256 KiB) 步进,
    ///   便于空闲快连即时窃取未预留尾部且数学上绝不重叠写入.
    pub fn reserve_upload_span(
        &mut self,
        seg_start: u64,
        next_offset: u64,
        batch_bytes: u64,
        align: u64,
    ) -> Option<(u64, u64)> {
        let entry = self.inflight.get_mut(&seg_start)?;
        let cur_end = entry.task.end();
        if next_offset >= cur_end {
            entry.reserved_end = entry.reserved_end.max(cur_end);
            return None;
        }
        let target = if align <= 1 {
            next_offset
                .saturating_add(batch_bytes.max(1))
                .min(cur_end)
        } else {
            let pages = if self.pending.is_empty() {
                1
            } else {
                (batch_bytes / align).max(1)
            };
            ((next_offset / align).saturating_add(pages))
                .saturating_mul(align)
                .min(cur_end)
        };
        let new_reserved = entry.reserved_end.max(target).min(cur_end);
        entry.reserved_end = new_reserved;
        if new_reserved > next_offset {
            Some((new_reserved, cur_end))
        } else {
            None
        }
    }

    /// 并行上传尾段零重叠工作窃取:
    /// 当 `pending` 已空且有空闲快连时, 在调度器锁内寻找仍有 `>= min_align` (256 KiB) 未预留尾部的在途上传片,
    /// 切取 `[split_at, old_end)` (满足 `split_at >= align_up(reserved_end, min_align)` 且页对齐) 并同步收缩原片终点.
    pub fn try_steal_upload_tail(&mut self, min_align: u64) -> Option<SegmentTask> {
        if self.aborted.is_some() || !self.pending.is_empty() {
            return None;
        }
        let align = min_align.max(1);
        let best = self
            .inflight
            .iter()
            .filter_map(|(&seg_start, entry)| {
                let min_keep = entry.task.start().saturating_add(align);
                let floor = entry
                    .reserved_end
                    .max(min_keep)
                    .div_ceil(align)
                    .saturating_mul(align);
                let unreserved = entry.task.end().saturating_sub(floor);
                if unreserved < align {
                    return None;
                }
                Some((unreserved, seg_start, floor, entry.task.end()))
            })
            .max_by_key(|&(unreserved, seg_start, _, _)| {
                (unreserved, std::cmp::Reverse(seg_start))
            })?;

        let (unreserved, victim_start, floor, old_end) = best;
        let split_at = if unreserved >= align.saturating_mul(2) {
            let half_pages = (unreserved / align) / 2;
            floor.saturating_add(half_pages.saturating_mul(align))
        } else {
            floor
        };
        if split_at >= old_end || split_at < floor {
            return None;
        }

        let victim = self.inflight.get_mut(&victim_start)?;
        victim.task.range.end = split_at;
        let stolen = SegmentTask::new(ByteRange::new(split_at, old_end));
        self.inflight
            .insert(stolen.start(), InflightSegment::new(stolen, Instant::now()));
        Some(stolen)
    }

    /// 按 `seg_start` 查表退回取消或随连失败的在途分片:
    /// 严格以调度器当前权威 `entry.task.end()` (含尾部被窃取后的收缩终点) 为准, 不消耗重试次数且绝不把已窃取尾段重复入队.
    pub fn requeue_cancelled(&mut self, seg_start: u64, done_end: u64) {
        if self.completed_segments.contains(&seg_start) {
            return;
        }
        if let Some(entry) = self.inflight.get_mut(&seg_start)
            && entry.active_runners > 1
        {
            entry.active_runners = entry.active_runners.saturating_sub(1);
            let done = done_end.clamp(entry.task.start(), entry.task.end());
            entry.flushed_end = entry.flushed_end.max(done);
            return;
        }
        if let Some(entry) = self.inflight.remove(&seg_start) {
            let seg = entry.task;
            let done = done_end.max(entry.flushed_end).clamp(seg.start(), seg.end());
            if done > seg.start() {
                self.completed.insert(seg.start(), done);
            }
            if done < seg.end() {
                self.pending.push_front(SegmentTask {
                    range: ByteRange::new(done, seg.end()),
                    retries: seg.retries,
                });
            } else {
                self.completed_segments.insert(seg_start);
            }
        }
    }

    /// 查询指定分片是否已由自身或竞速接管者完整写完.
    pub fn is_segment_complete(&self, seg_start: u64) -> bool {
        self.completed_segments.contains(&seg_start)
    }

    /// 查询当前是否仍存在尚未被竞速接管的在途分片.
    pub fn has_unhedged_inflight(&self) -> bool {
        self.inflight.values().any(|entry| {
            !entry.hedged && entry.task.end().saturating_sub(entry.flushed_end) >= HEDGE_MIN_REMAINING_BYTES
        })
    }

    /// 在 `pending` 已空且当前空闲 worker 为健康快连 (`>= 200 KiB/s`) 时, 尝试认领 1 个拖尾慢片或失速片竞速接管任务.
    /// 每慢片至多允许 1 个竞速接管者 (`hedged = true`), 严防并发风暴与无谓重复流量.
    pub fn try_claim_hedge(
        &mut self,
        fast_rate_bps: u64,
        now: Instant,
    ) -> Option<HedgeSegmentTask> {
        if self.aborted.is_some()
            || !self.pending.is_empty()
            || fast_rate_bps < HEDGE_FAST_MIN_BPS
        {
            return None;
        }
        let best_key = self
            .inflight
            .iter()
            .filter(|(_, entry)| {
                if entry.hedged {
                    return false;
                }
                let remaining = entry.task.end().saturating_sub(entry.flushed_end);
                if remaining < HEDGE_MIN_REMAINING_BYTES {
                    return false;
                }
                // 连续 2s 无新数据进展即判定失速 (即使该连接历史速率很高), 杜绝前 95% 正常、尾段卡死干等 60s.
                let idle = now.saturating_duration_since(entry.last_progress_at);
                if idle >= HEDGE_MIN_ELAPSED {
                    return true;
                }
                let elapsed = now.saturating_duration_since(entry.started_at);
                if elapsed < HEDGE_MIN_ELAPSED && !entry.has_rate_sample {
                    return false;
                }
                entry.rate_bps < fast_rate_bps / 4
                    || (entry.rate_bps < HEDGE_SLOW_ABS_BPS && fast_rate_bps >= HEDGE_FAST_ABS_BPS)
            })
            .min_by_key(|&(seg_start, entry)| {
                let effective_rate = if now.saturating_duration_since(entry.last_progress_at)
                    >= HEDGE_MIN_ELAPSED
                {
                    0
                } else {
                    entry.rate_bps
                };
                (
                    effective_rate,
                    std::cmp::Reverse(entry.task.end().saturating_sub(entry.flushed_end)),
                    *seg_start,
                )
            })
            .map(|(&seg_start, _)| seg_start)?;

        let entry = self.inflight.get_mut(&best_key)?;
        entry.hedged = true;
        entry.active_runners = entry.active_runners.saturating_add(1);
        Some(HedgeSegmentTask {
            seg_start: entry.task.start(),
            resume_from: entry.flushed_end,
            seg_end: entry.task.end(),
        })
    }

    /// 对 `[start, end)` 做区间去重记账, 仅返回净新增未计入进度条的字节数, 防止尾片竞速导致进度与测速双倍计数.
    pub fn record_unique_progress(&mut self, start: u64, end: u64) -> u64 {
        let s = start.min(self.total);
        let e = end.min(self.total);
        if s >= e {
            return 0;
        }
        let before = self.accounted_progress.completed_bytes();
        self.accounted_progress.insert(s, e);
        let after = self.accounted_progress.completed_bytes();
        after.saturating_sub(before)
    }

    /// 将某 worker 未完成的区间无损退回待分配队列头部, 供其他健康 worker 立即窃取接手.
    pub fn requeue(&mut self, range: ByteRange) {
        if range.is_empty() {
            return;
        }
        let clamped = ByteRange::new(range.start.min(self.total), range.end.min(self.total));
        if clamped.is_empty() {
            return;
        }
        let matching_key = self
            .inflight
            .iter()
            .find(|(_, entry)| entry.task.start() <= clamped.start && clamped.end <= entry.task.end())
            .map(|(&k, _)| k);
        if let Some(key) = matching_key {
            if let Some(entry) = self.inflight.get_mut(&key)
                && entry.active_runners > 1
            {
                entry.active_runners = entry.active_runners.saturating_sub(1);
                let done = clamped.start.clamp(entry.task.start(), entry.task.end());
                entry.flushed_end = entry.flushed_end.max(done);
                return;
            }
            if let Some(entry) = self.inflight.remove(&key) {
                let seg = entry.task;
                let done = clamped.start.max(entry.flushed_end).clamp(seg.start(), seg.end());
                if done > seg.start() {
                    self.completed.insert(seg.start(), done);
                }
                if done < seg.end() {
                    self.pending.push_front(SegmentTask {
                        range: ByteRange::new(done, seg.end()),
                        retries: seg.retries,
                    });
                } else {
                    self.completed_segments.insert(key);
                }
                return;
            }
        }
        if !self.completed_segments.contains(&clamped.start) {
            self.pending.push_front(SegmentTask::new(clamped));
        }
    }

    /// 标记指定分片已完整确认/落盘 (幂等, 竞速双方任一先完成即登记).
    pub fn complete(&mut self, seg_start: u64) {
        if let Some(entry) = self.inflight.remove(&seg_start) {
            self.completed.insert(entry.task.start(), entry.task.end());
            self.completed_segments.insert(seg_start);
        }
    }

    /// 分片中途失败回退: 保留 `[seg.start, done_end)` 已确认进展, 将剩余 `[done_end, seg.end)` 退回队头;
    /// 若该分片已有另一竞速者仍在运行, 仅递减活跃执行者计数且不扰动竞速者;
    /// 若无进展连续失败超过 `SEGMENT_MAX_RETRIES`, 标记中止并返回 `false`.
    pub fn requeue_failed(&mut self, seg_start: u64, done_end: u64, reason: &str) -> bool {
        if self.completed_segments.contains(&seg_start) {
            return true;
        }
        if let Some(entry) = self.inflight.get_mut(&seg_start)
            && entry.active_runners > 1
        {
            entry.active_runners = entry.active_runners.saturating_sub(1);
            let done = done_end.clamp(entry.task.start(), entry.task.end());
            entry.flushed_end = entry.flushed_end.max(done);
            return true;
        }
        let Some(entry) = self.inflight.remove(&seg_start) else {
            return false;
        };
        let seg = entry.task;
        let done = done_end.max(entry.flushed_end).clamp(seg.start(), seg.end());
        if done > seg.start() {
            self.completed.insert(seg.start(), done);
        }
        if done >= seg.end() {
            self.completed_segments.insert(seg_start);
            return true;
        }
        let next_retries = if done > seg.start() {
            0
        } else {
            seg.retries.saturating_add(1)
        };
        if next_retries > SEGMENT_MAX_RETRIES {
            self.aborted.get_or_insert_with(|| reason.to_owned());
            return false;
        }
        self.pending.push_front(SegmentTask {
            range: ByteRange::new(done, seg.end()),
            retries: next_retries,
        });
        true
    }

    pub fn highest_dispatched_end(&self) -> u64 {
        self.highest_dispatched_end
    }

    pub fn abort(&mut self, reason: impl Into<String>) {
        self.aborted.get_or_insert_with(|| reason.into());
    }

    pub fn abort_reason(&self) -> Option<&str> {
        self.aborted.as_deref()
    }

    pub fn total_bytes(&self) -> u64 {
        self.total
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    pub fn remaining_count(&self) -> usize {
        self.pending.len().saturating_add(self.inflight.len())
    }

    pub fn completed_ranges(&self) -> &RangeSet {
        &self.completed
    }

    pub fn completed_bytes(&self) -> u64 {
        self.completed.completed_bytes()
    }

    pub fn is_complete(&self) -> bool {
        self.pending.is_empty()
            && self.inflight.is_empty()
            && self.aborted.is_none()
            && self.completed.is_complete(self.total)
    }
}

// ============================================================================
// 3. 统一字节预算滑窗控制器 WindowController (修复根因 #5)
// ============================================================================

/// 滑窗字节预算档位.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowProfile {
    UploadDedicated,
    UploadMain,
    DownloadDedicated,
    DownloadSegmentedWorker,
    DownloadMain,
}

impl WindowProfile {
    pub const fn direction(self) -> TransferDirection {
        match self {
            Self::UploadDedicated | Self::UploadMain => TransferDirection::Upload,
            Self::DownloadDedicated | Self::DownloadSegmentedWorker | Self::DownloadMain => {
                TransferDirection::Download
            }
        }
    }

    pub const fn is_dedicated(self) -> bool {
        matches!(
            self,
            Self::UploadDedicated | Self::DownloadDedicated | Self::DownloadSegmentedWorker
        )
    }

    pub const fn inflight_budget_bytes(self) -> usize {
        match self {
            Self::UploadDedicated => UPLOAD_DEDICATED_INFLIGHT_BYTES,
            Self::UploadMain => UPLOAD_MAIN_INFLIGHT_BYTES,
            Self::DownloadDedicated => DOWNLOAD_DEDICATED_INFLIGHT_BYTES,
            Self::DownloadSegmentedWorker => DOWNLOAD_SEGMENT_INFLIGHT_BYTES,
            Self::DownloadMain => DOWNLOAD_MAIN_INFLIGHT_BYTES,
        }
    }
}

/// 按传输方向与服务端 `limits@openssh.com` 参数协商 32 KiB 包对齐块长:
/// - 下载上限 `65,280 B` (`2 * 32_768 - 256`);
/// - 上传上限 `130,816 B` (`4 * 32_768 - 256`).
pub fn negotiated_chunk_for(direction: TransferDirection, limits: &SftpLimits) -> usize {
    match direction {
        TransferDirection::Download => {
            limits.negotiated_read_chunk(SFTP_DEFAULT_CHUNK, SFTP_DOWNLOAD_CAP_CHUNK)
        }
        TransferDirection::Upload => {
            limits.negotiated_write_chunk(SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK)
        }
    }
}

/// 基于零额外往返采集的 1-RTT (`min(open, fstat/lstat)`) 推导滑窗排队系数 (秒):
/// - 下载: `(rtt * 2.5).clamp(0.4, 2.0)`, 无采样回退 `1.2s`;
/// - 上传: `(rtt * 3.0).clamp(0.5, 2.5)`, 无采样回退 `1.5s`.
pub fn adaptive_queue_seconds(base_rtt: Option<Duration>, direction: TransferDirection) -> f64 {
    match (base_rtt, direction) {
        (Some(rtt), TransferDirection::Download) => {
            let secs = rtt.as_secs_f64();
            if secs.is_finite() {
                (secs * 2.5).clamp(0.4, 2.0)
            } else {
                DOWNLOAD_QUEUE_SECONDS_DEFAULT
            }
        }
        (None, TransferDirection::Download) => DOWNLOAD_QUEUE_SECONDS_DEFAULT,
        (Some(rtt), TransferDirection::Upload) => {
            let secs = rtt.as_secs_f64();
            if secs.is_finite() {
                (secs * 3.0).clamp(0.5, 2.5)
            } else {
                UPLOAD_QUEUE_SECONDS_DEFAULT
            }
        }
        (None, TransferDirection::Upload) => UPLOAD_QUEUE_SECONDS_DEFAULT,
    }
}

/// 非对称 EWMA 平滑速率: 掉速时 `0.4/0.6` 快刹防积压, 升速时 `0.6/0.4` 平稳恢复, 严防 NaN/Inf.
pub fn smooth_transfer_rate(prev: Option<f64>, sample: f64) -> Option<f64> {
    if !sample.is_finite() || sample <= 0.0 {
        return prev;
    }
    let next = match prev {
        Some(p) if p.is_finite() && p > 0.0 => {
            if sample < p {
                p * 0.4 + sample * 0.6
            } else {
                p * 0.6 + sample * 0.4
            }
        }
        _ => sample,
    };
    next.is_finite().then_some(next)
}

fn compute_window_bounds(profile: WindowProfile, budget_bytes: usize, chunk_size: usize) -> (usize, usize) {
    let chunk = chunk_size.max(SFTP_MIN_CHUNK);
    let max_by_budget = (budget_bytes / chunk).max(1);
    let max_window = match profile {
        WindowProfile::UploadDedicated => max_by_budget.min(128),
        WindowProfile::UploadMain => max_by_budget.min(64),
        WindowProfile::DownloadDedicated | WindowProfile::DownloadSegmentedWorker => {
            max_by_budget.min(256)
        }
        WindowProfile::DownloadMain => max_by_budget.min(64),
    };
    let min_bytes = if profile.is_dedicated() {
        256 * 1024
    } else {
        128 * 1024
    };
    let min_floor = if profile.is_dedicated() { 4 } else { 2 };
    let min_window = (min_bytes / chunk).max(min_floor).min(max_window);
    (min_window, max_window)
}

/// 统一上下行字节预算滑窗控制器:
/// - 统一 `500ms` 采样周期与非对称 EWMA (`0.4/0.6` 掉速快刹, `0.6/0.4` 升速恢复);
/// - 冷启动保护以首个 ACK 到达后的有效采样数与累计确认时间为准, 根治首包 RTO (如 2.65s) 误穿透锁死底窗;
/// - 下载侧每次调窗实时检查 `shared_bidirectional`, 单连双向共享时立即压至 `<= 512 KiB` 保护上传 ACK.
#[derive(Clone, Debug)]
pub struct WindowController {
    profile: WindowProfile,
    inflight_budget: usize,
    negotiated_chunk: usize,
    chunk_size: usize,
    queue_seconds: f64,
    min_window: usize,
    max_window: usize,
    window: usize,
    first_ack_at: Option<Instant>,
    rate_at: Option<Instant>,
    rate_bytes: u64,
    ack_samples: u32,
    recent_rate: Option<f64>,
    acked_bytes: u64,
    short_reads: u32,
    peak_window: usize,
}

impl WindowController {
    pub fn new(
        profile: WindowProfile,
        limits: &SftpLimits,
        base_rtt: Option<Duration>,
    ) -> Self {
        let chunk = negotiated_chunk_for(profile.direction(), limits);
        Self::with_chunk(profile, chunk, base_rtt)
    }

    pub fn with_chunk(
        profile: WindowProfile,
        negotiated_chunk: usize,
        base_rtt: Option<Duration>,
    ) -> Self {
        let chunk = negotiated_chunk.max(SFTP_MIN_CHUNK);
        let budget = profile.inflight_budget_bytes();
        let (min_window, max_window) = compute_window_bounds(profile, budget, chunk);
        let initial = match profile.direction() {
            TransferDirection::Upload => (WINDOW_UPLOAD_INITIAL_BYTES / chunk).clamp(1, max_window),
            TransferDirection::Download => WINDOW_INITIAL_CHUNKS.max(min_window).min(max_window),
        };
        Self {
            profile,
            inflight_budget: budget,
            negotiated_chunk: chunk,
            chunk_size: chunk,
            queue_seconds: adaptive_queue_seconds(base_rtt, profile.direction()),
            min_window,
            max_window,
            window: initial,
            first_ack_at: None,
            rate_at: None,
            rate_bytes: 0,
            ack_samples: 0,
            recent_rate: None,
            acked_bytes: 0,
            short_reads: 0,
            peak_window: 0,
        }
    }

    pub fn direction(&self) -> TransferDirection {
        self.profile.direction()
    }

    pub fn negotiated_chunk(&self) -> usize {
        self.negotiated_chunk
    }

    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    pub fn queue_seconds(&self) -> f64 {
        self.queue_seconds
    }

    pub fn min_window(&self) -> usize {
        self.min_window
    }

    pub fn max_window(&self) -> usize {
        self.max_window
    }

    pub fn current_window(&self) -> usize {
        self.window
    }

    pub fn peak_window(&self) -> usize {
        self.peak_window
    }

    pub fn short_reads(&self) -> u32 {
        self.short_reads
    }

    pub fn recent_rate(&self) -> Option<f64> {
        self.recent_rate
    }

    pub fn ack_samples(&self) -> u32 {
        self.ack_samples
    }

    /// 返回当前生效在途字节预算 (下载处于双向单连共享态时立即压至 `<= 512 KiB`).
    pub fn effective_budget_bytes(&self, shared_bidirectional: bool) -> usize {
        if self.profile.direction() == TransferDirection::Download && shared_bidirectional {
            self.inflight_budget.min(SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP)
        } else {
            self.inflight_budget
        }
    }

    /// 返回当前生效的最大窗口块数 (确保双向共享态下 `max_chunks * chunk_size <= 512 KiB`).
    pub fn effective_max_window(&self, shared_bidirectional: bool) -> usize {
        if self.profile.direction() == TransferDirection::Download && shared_bidirectional {
            let capped_budget = self.inflight_budget.min(SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP);
            (capped_budget / self.chunk_size.max(SFTP_MIN_CHUNK))
                .clamp(1, self.max_window)
        } else {
            self.max_window
        }
    }

    /// 判断当前是否仍处于冷启动保护期:
    /// 严格以首个 ACK 到达后的有效 500ms 稳态采样为依据, 绝不拿含首包 RTO 的墙钟均速压窗.
    pub fn is_in_cold_start(&self, now: Instant) -> bool {
        let Some(first_ack) = self.first_ack_at else {
            return true;
        };
        if self.acked_bytes < WINDOW_COLD_START_MIN_BYTES {
            return true;
        }
        if self.recent_rate.is_none() {
            return true;
        }
        let post_ack = now.saturating_duration_since(first_ack);
        self.ack_samples < WINDOW_COLD_START_MIN_SAMPLES && post_ack < WINDOW_COLD_START_MIN_POST_ACK
    }

    /// 计算当前允许的最大在途请求块数.
    pub fn target_window(&self, now: Instant, shared_bidirectional: bool) -> usize {
        let eff_max = self.effective_max_window(shared_bidirectional);
        if self.is_in_cold_start(now) {
            return self.window.min(eff_max).max(1);
        }
        let Some(rate) = self.recent_rate else {
            return self.window.min(eff_max).max(1);
        };
        let chunk = self.chunk_size.max(SFTP_MIN_CHUNK) as f64;
        let raw_chunks = rate * self.queue_seconds / chunk;
        let bdp_chunks = if raw_chunks.is_finite() && raw_chunks > 0.0 {
            raw_chunks.min(eff_max as f64) as usize
        } else {
            0
        };
        let cap = bdp_chunks.saturating_add(4);
        let floor = self.min_window.min(eff_max).max(1);
        self.window.min(cap.clamp(floor, eff_max)).max(1)
    }

    /// 记录一批已确认/已读取字节并推进 500ms 非对称 EWMA 与爬窗.
    pub fn record_ack(&mut self, bytes: u64, acked_blocks: usize, now: Instant) {
        if bytes == 0 && acked_blocks == 0 {
            return;
        }
        self.acked_bytes = self.acked_bytes.saturating_add(bytes);
        if self.first_ack_at.is_none() {
            // 首个 ACK 到达时锚定稳态采样起点, 彻底隔离首包 RTO / 握手延迟污染.
            self.first_ack_at = Some(now);
            self.rate_at = Some(now);
            self.rate_bytes = self.acked_bytes;
        } else if let Some(prev_at) = self.rate_at {
            let dt = now.saturating_duration_since(prev_at);
            if dt >= WINDOW_RATE_SAMPLE_INTERVAL {
                let dt_secs = dt.as_secs_f64();
                let delta = self.acked_bytes.saturating_sub(self.rate_bytes);
                if dt_secs.is_finite() && dt_secs > 0.0 && delta > 0 {
                    let sample = delta as f64 / dt_secs;
                    self.recent_rate = smooth_transfer_rate(self.recent_rate, sample);
                    self.ack_samples = self.ack_samples.saturating_add(1);
                }
                self.rate_at = Some(now);
                self.rate_bytes = self.acked_bytes;
            }
        }
        let step = acked_blocks.max(1).saturating_mul(2);
        self.window = self.window.saturating_add(step).min(self.max_window);
    }

    /// 记录实际在途块数峰值.
    pub fn record_inflight(&mut self, inflight_chunks: usize) {
        self.peak_window = self.peak_window.max(inflight_chunks);
    }

    /// 服务端短读时同步下调生效块长并按原字节预算重算窗口上下限, 避免预算缩水.
    pub fn on_short_read(&mut self, observed_len: usize) {
        self.short_reads = self.short_reads.saturating_add(1);
        let new_chunk = observed_len.clamp(SFTP_MIN_CHUNK, SFTP_DOWNLOAD_CAP_CHUNK);
        if new_chunk != self.chunk_size {
            self.chunk_size = new_chunk;
            let (new_min, new_max) =
                compute_window_bounds(self.profile, self.inflight_budget, self.chunk_size);
            self.min_window = new_min;
            self.max_window = new_max;
            self.window = self.window.clamp(self.min_window, self.max_window);
        }
    }
}

// ============================================================================
// 4. 本地文件专职工作线程 LocalFileWorker (独立 OS 线程 + 同步 join 关句柄)
// ============================================================================

enum LocalIoCmd {
    Write {
        offset: u64,
        data: Bytes,
    },
    ReadChunk {
        offset: u64,
        len: usize,
        reply: oneshot::Sender<io::Result<Bytes>>,
    },
    VerifyLength {
        expected: u64,
        reply: oneshot::Sender<io::Result<()>>,
    },
    Shutdown,
}

/// 专职本地 I/O 线程的统计汇总.
#[derive(Clone, Debug, Default)]
pub struct LocalFileSummary {
    pub written_ranges: RangeSet,
    pub io_elapsed: Duration,
    pub bytes_processed: u64,
}

/// 可克隆的本地 I/O 客户端句柄, 供多路下载/上传 worker 并发投递读写请求.
#[derive(Clone)]
pub struct LocalFileClient {
    tx: mpsc::Sender<LocalIoCmd>,
    stop: Arc<AtomicBool>,
}

impl LocalFileClient {
    /// 投递下载定位写批次 (受停滞超时与取消令牌双重保护).
    pub async fn write_batch(
        &self,
        offset: u64,
        data: Bytes,
        cancel: &CancellationToken,
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        if self.stop.load(Ordering::Acquire) {
            return Err(TransferFailure::local_io("本地文件写入线程已中止").into());
        }
        let mut cancel_rx = cancel.subscribe();
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => Err(TransferFailure::cancelled().into()),
            res = tokio::time::timeout(
                TRANSFER_STALL_TIMEOUT,
                self.tx.send(LocalIoCmd::Write { offset, data }),
            ) => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(TransferFailure::local_io("本地文件写入通道已关闭").into()),
                Err(_) => Err(TransferFailure::local_io("本地磁盘写入超时").into()),
            }
        }
    }

    /// 投递上传定位预读请求 (单批非阻塞回传 `Bytes`, 零拷贝切片复用).
    pub async fn read_chunk(
        &self,
        offset: u64,
        len: usize,
        cancel: &CancellationToken,
    ) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        if self.stop.load(Ordering::Acquire) {
            return Err(TransferFailure::local_io("本地文件读取线程已中止").into());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut cancel_rx = cancel.subscribe();
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => return Err(TransferFailure::cancelled().into()),
            res = tokio::time::timeout(
                TRANSFER_STALL_TIMEOUT,
                self.tx.send(LocalIoCmd::ReadChunk { offset, len, reply: reply_tx }),
            ) => match res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(TransferFailure::local_io("本地文件读取通道已关闭").into()),
                Err(_) => return Err(TransferFailure::local_io("本地文件读取排队超时").into()),
            }
        }
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => Err(TransferFailure::cancelled().into()),
            res = tokio::time::timeout(TRANSFER_STALL_TIMEOUT, reply_rx) => match res {
                Ok(Ok(Ok(bytes))) => Ok(bytes),
                Ok(Ok(Err(err))) => {
                    if err.kind() == io::ErrorKind::UnexpectedEof {
                        Err(TransferFailure::source_changed("上传源在传输期间被截断").into())
                    } else {
                        Err(Error::from(err).context("读取本地文件失败"))
                    }
                }
                Ok(Err(_)) => Err(TransferFailure::local_io("本地文件读取线程异常退出").into()),
                Err(_) => Err(TransferFailure::local_io("读取本地文件超时").into()),
            }
        }
    }

    /// 校验上传完成时本地文件总长度未发生变化 (防止传输期间源文件被追加或截断).
    pub async fn verify_length(&self, expected: u64) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(LocalIoCmd::VerifyLength {
                expected,
                reply: reply_tx,
            })
            .await
            .map_err(|_| TransferFailure::local_io("本地文件读取通道已关闭"))?;
        match reply_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(TransferFailure::source_changed(err.to_string()).into()),
            Err(_) => Err(TransferFailure::local_io("本地文件读取线程异常退出").into()),
        }
    }
}

/// 专职本地文件工作线程: 独占 `std::fs::File`, 退出前必先关闭请求通道并经 `spawn_blocking` 同步 `join()`.
pub struct LocalFileWorker {
    tx: Option<mpsc::Sender<LocalIoCmd>>,
    stop: Arc<AtomicBool>,
    flush_on_exit: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<io::Result<LocalFileSummary>>>,
}

impl LocalFileWorker {
    /// 启动本地下载定位写工作线程.
    pub fn spawn_writer(file: std::fs::File, initial_written: RangeSet) -> Result<Self> {
        Self::spawn_internal("hipssh-local-writer", file, Some(initial_written))
    }

    /// 启动本地上传预读工作线程.
    pub fn spawn_reader(file: std::fs::File) -> Result<Self> {
        Self::spawn_internal("hipssh-local-reader", file, None)
    }

    fn spawn_internal(
        thread_name: &str,
        mut file: std::fs::File,
        initial_written: Option<RangeSet>,
    ) -> Result<Self> {
        let (tx, mut rx) = mpsc::channel::<LocalIoCmd>(LOCAL_IO_CHANNEL_CAP);
        let stop = Arc::new(AtomicBool::new(false));
        let flush_on_exit = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_flush = Arc::clone(&flush_on_exit);
        let is_writer = initial_written.is_some();
        let mut written = initial_written.unwrap_or_default();

        let join = std::thread::Builder::new()
            .name(thread_name.to_owned())
            .spawn(move || -> io::Result<LocalFileSummary> {
                let mut last_pos: Option<u64> = None;
                let mut io_elapsed = Duration::ZERO;
                let mut bytes_processed = 0u64;
                let mut fatal_err: Option<io::Error> = None;

                while let Some(cmd) = rx.blocking_recv() {
                    if thread_stop.load(Ordering::Acquire) || matches!(cmd, LocalIoCmd::Shutdown) {
                        break;
                    }
                    let t0 = Instant::now();
                    match cmd {
                        LocalIoCmd::Write { offset, data } => {
                            if last_pos != Some(offset)
                                && let Err(err) = file.seek(SeekFrom::Start(offset))
                            {
                                thread_stop.store(true, Ordering::Release);
                                fatal_err = Some(err);
                                break;
                            }
                            if let Err(err) = file.write_all(&data) {
                                thread_stop.store(true, Ordering::Release);
                                fatal_err = Some(err);
                                break;
                            }
                            let len = data.len() as u64;
                            let end = offset.saturating_add(len);
                            last_pos = Some(end);
                            written.insert(offset, end);
                            bytes_processed = bytes_processed.saturating_add(len);
                            io_elapsed += t0.elapsed();
                        }
                        LocalIoCmd::ReadChunk { offset, len, reply } => {
                            let res = (|| -> io::Result<Bytes> {
                                if last_pos != Some(offset) {
                                    file.seek(SeekFrom::Start(offset))?;
                                }
                                let mut buf = BytesMut::zeroed(len);
                                let mut filled = 0usize;
                                while filled < len {
                                    let n = file.read(&mut buf[filled..])?;
                                    if n == 0 {
                                        return Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "上传源在传输期间被截断",
                                        ));
                                    }
                                    filled += n;
                                }
                                last_pos = Some(offset.saturating_add(filled as u64));
                                bytes_processed = bytes_processed.saturating_add(filled as u64);
                                Ok(buf.freeze())
                            })();
                            io_elapsed += t0.elapsed();
                            let _ = reply.send(res);
                        }
                        LocalIoCmd::VerifyLength { expected, reply } => {
                            let res = match file.metadata() {
                                Ok(meta) if meta.len() == expected => Ok(()),
                                Ok(_) => Err(io::Error::other("上传源在传输期间被修改")),
                                Err(err) => Err(err),
                            };
                            io_elapsed += t0.elapsed();
                            let _ = reply.send(res);
                        }
                        LocalIoCmd::Shutdown => break,
                    }
                }

                if fatal_err.is_none()
                    && is_writer
                    && !thread_stop.load(Ordering::Acquire)
                    && thread_flush.load(Ordering::Acquire)
                {
                    let t0 = Instant::now();
                    if let Err(err) = file.flush() {
                        fatal_err = Some(err);
                    }
                    io_elapsed += t0.elapsed();
                }

                // 显式先关闭接收端与 OS 文件句柄, 确保 join 返回瞬间系统句柄已 100% 释放.
                drop(rx);
                drop(file);

                match fatal_err {
                    Some(err) => Err(err),
                    None => Ok(LocalFileSummary {
                        written_ranges: written,
                        io_elapsed,
                        bytes_processed,
                    }),
                }
            })
            .context("启动本地文件专职工作线程失败")?;

        Ok(Self {
            tx: Some(tx),
            stop,
            flush_on_exit,
            join: Some(join),
        })
    }

    /// 克隆客户端句柄供 worker 使用 (调用 `finish` 前必须先释放全部客户端克隆).
    pub fn client(&self) -> Result<LocalFileClient> {
        let tx = self
            .tx
            .as_ref()
            .context("本地文件工作线程已关闭")?
            .clone();
        Ok(LocalFileClient {
            tx,
            stop: Arc::clone(&self.stop),
        })
    }

    /// 发出立即停止信号 (跳过队列中尚未落盘的写批次与最终 flush).
    pub fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// 正常/异常/取消收尾:
    /// 1. 按 `flush` 决定是否刷盘或立即跳过剩余批次;
    /// 2. 关闭请求发送通道;
    /// 3. 经 `tokio::task::spawn_blocking` 同步 `join()` OS 线程, 100% 确保本地文件句柄已关闭后再返回.
    pub async fn finish(mut self, flush: bool) -> Result<LocalFileSummary> {
        if flush {
            self.flush_on_exit.store(true, Ordering::Release);
            drop(self.tx.take());
        } else {
            self.stop.store(true, Ordering::Release);
            if let Some(tx) = self.tx.take() {
                let _ = tx.try_send(LocalIoCmd::Shutdown);
            }
        }
        let Some(handle) = self.join.take() else {
            return Ok(LocalFileSummary::default());
        };
        let joined = tokio::task::spawn_blocking(move || handle.join())
            .await
            .context("等待本地文件线程退出异常")?
            .map_err(|_| anyhow::anyhow!("本地文件工作线程发生 panic"))?;
        joined.map_err(|err| Error::from(err).context("本地文件读写失败"))
    }
}

impl Drop for LocalFileWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(LocalIoCmd::Shutdown);
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

// ============================================================================
// 5. 下载引擎 run_download (单流 + 多路分段下载)
// ============================================================================

/// 单文件下载请求参数.
#[derive(Clone, Debug)]
pub struct DownloadRequest {
    pub local_path: PathBuf,
    pub remote_path: String,
    pub task_id: String,
    pub overwrite: bool,
    pub in_directory: bool,
    pub part_round: u32,
    pub max_workers_override: Option<usize>,
    pub persist_resume_meta: bool,
}

impl DownloadRequest {
    pub fn new(
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
        task_id: impl Into<String>,
        overwrite: bool,
    ) -> Self {
        Self {
            local_path: local_path.into(),
            remote_path: remote_path.into(),
            task_id: task_id.into(),
            overwrite,
            in_directory: false,
            part_round: 0,
            max_workers_override: None,
            persist_resume_meta: true,
        }
    }
}

/// 单文件下载完成结果.
#[derive(Clone, Debug)]
pub struct DownloadOutcome {
    pub total_bytes: u64,
    pub resumed_bytes: u64,
    pub transferred_bytes: u64,
    pub workers_used: usize,
    pub report: TransferReport,
}

/// 统一单流与多路分段下载引擎:
/// - 覆盖 0 B 空文件, 32 KiB 尾块校验续传, `< 12 MiB` 单流与 `>= 12 MiB` 动态扩至 `pool.max_download_workers()` 路互异专连;
/// - 实时感知 `lease.is_shared_bidirectional()`, 单连双向共连时自动将下载在途压至 `<= 512 KiB`;
/// - 取消或报错时先同步 `join()` `LocalFileWorker` 100% 关闭句柄, 再清理或保留 `.hipssh-part`.
pub async fn run_download(
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    req: &DownloadRequest,
    resume: &mut TransferResume,
    cancel: CancellationToken,
    progress: Arc<ProgressSink>,
    on_report: Option<ReportPublishCallback>,
) -> Result<DownloadOutcome> {
    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }

    // 1. 预检本地最终目标 (防止覆写目录, Windows 目录符号链接或只读文件).
    if let Ok(existing) = tokio::fs::symlink_metadata(&req.local_path).await {
        check_local_download_target(&existing, req.overwrite)
            .map_err(|err| err.context(TransferFailure::definite("本地目标预检失败")))?;
    }

    let tag = part_tag(&req.task_id, &req.remote_path, req.part_round);
    let part_path = local_part_path(&req.local_path, &tag);
    let meta_path = part_meta_path(&part_path);
    let had_existing_part =
        resume.has_progress() || tokio::fs::try_exists(&part_path).await.unwrap_or(false);
    let part_owner = part_registry.acquire_local(&part_path)?;

    let cancel_rx = cancel.subscribe();
    let lease0 = match pool
        .acquire_channel(TransferLane::Download, &cancel_rx)
        .await
    {
        Ok(lease) => lease,
        Err(err) => {
            if had_existing_part && (is_transfer_retryable(&err) || is_pool_retired(&err)) {
                part_owner.keep_on_drop();
            }
            return Err(err);
        }
    };
    let snap0 = pool.snapshot();
    let dedicated = !lease0.is_fallback_primary();
    let negotiated_chunk = negotiated_chunk_for(TransferDirection::Download, &lease0.sftp.limits());

    // 2. 打开远端文件并 fstat, 零额外往返采样 1-RTT.
    let (handle0, open_rtt) = match timed_cancel(
        CONTROL_OP_TIMEOUT,
        &cancel,
        lease0
            .sftp
            .open(&req.remote_path, SftpOpenFlags::READ, SftpAttrs::default()),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            if is_transfer_retryable(&err) {
                lease0.mark_link_suspect();
            }
            if had_existing_part && (is_transfer_retryable(&err) || is_pool_retired(&err)) {
                part_owner.keep_on_drop();
            }
            return Err(err.context("打开远端源文件失败"));
        }
    };

    let (remote_attrs, fstat_rtt) = match timed_cancel(
        CONTROL_OP_TIMEOUT,
        &cancel,
        lease0.sftp.fstat(&handle0),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            if is_transfer_retryable(&err) {
                lease0.mark_link_suspect();
            }
            if had_existing_part && (is_transfer_retryable(&err) || is_pool_retired(&err)) {
                part_owner.keep_on_drop();
            }
            return Err(err.context("读取远端文件信息失败"));
        }
    };
    let base_rtt = open_rtt.min(fstat_rtt);

    if !remote_attrs.is_regular_or_unknown() {
        close_handle_or_mark_unhealthy(&lease0, &handle0).await;
        return Err(TransferFailure::definite("下载源必须是普通文件").into());
    }
    let total = match remote_attrs.size {
        Some(sz) => sz,
        None => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            return Err(TransferFailure::definite("服务器未返回文件长度").into());
        }
    };
    let remote_mtime = remote_attrs.mtime.map(u64::from);
    progress.set_total(total);

    // 3. 0 B 空文件快路径.
    if total == 0 {
        if !matches!(
            tokio::time::timeout(CLOSE_HANDLE_OK_TIMEOUT, lease0.sftp.close_handle(&handle0)).await,
            Ok(Ok(()))
        ) {
            lease0.mark_unhealthy();
        }
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        {
            let _empty = tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&part_path)
                .await
                .context("创建本地空临时文件失败")?;
        }
        commit_download_with_options(&part_path, &req.local_path, 0, req.overwrite).await?;
        part_owner.mark_committed();
        progress.mark_committed(0);
        let mut report = TransferReport::new(TransferDirection::Download, 0, 0);
        report.in_directory = req.in_directory;
        report.set_link(dedicated, lease0.meta.route_label, snap0.active_links);
        report.set_chunks(negotiated_chunk, negotiated_chunk);
        report.record_base_rtt(base_rtt);
        report.finish(TransferOutcome::Completed, Duration::ZERO);
        return Ok(DownloadOutcome {
            total_bytes: 0,
            resumed_bytes: 0,
            transferred_bytes: 0,
            workers_used: 1,
            report,
        });
    }

    // 4. 续传元数据加载, 源文件身份校验与 32 KiB 尾块校验.
    let part_exists = tokio::fs::try_exists(&part_path).await.unwrap_or(false);
    if !resume.has_progress()
        && part_exists
        && req.persist_resume_meta
        && let Some(loaded) = TransferResume::load_meta_if_matching(&meta_path, total, remote_mtime)
    {
        *resume = loaded;
    }

    let decision = match resume.prepare_retry(part_exists, total, remote_mtime) {
        Ok(d) => d,
        Err(err) => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            return Err(err.context(TransferFailure::source_changed("源文件已变化")));
        }
    };
    let no_mtime_restart = decision == ResumeSourceDecision::RestartMissingMtime;

    // 统一收口本地临时文件准备阶段的所有早退错误, 确保远端 handle0 必被关闭或标记通道不健康后才释放 lease0.
    let local_part = match async {
        if part_exists {
            let mut file = tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&part_path)
                .await
                .context("打开本地临时文件失败")?;
            let local_len = file
                .metadata()
                .await
                .context("读取本地临时文件失败")?
                .len();
            if decision == ResumeSourceDecision::Resume && resume.has_progress() {
                verify_download_resume_tail(
                    &mut file,
                    local_len,
                    total,
                    lease0.sftp.as_ref(),
                    &handle0,
                    resume,
                    negotiated_chunk,
                )
                .await?;
            } else {
                file.set_len(0).await.context("截断本地临时文件失败")?;
                file.seek(SeekFrom::Start(0))
                    .await
                    .context("定位本地临时文件失败")?;
            }
            Ok::<_, Error>(file)
        } else {
            resume.total_size = total;
            resume.source_mtime = remote_mtime;
            tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&part_path)
                .await
                .context("创建本地临时文件失败")
        }
    }
    .await
    {
        Ok(file) => file,
        Err(err) => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            if is_transfer_retryable(&err) {
                lease0.mark_link_suspect();
                part_owner.keep_on_drop();
            } else if part_exists && is_pool_retired(&err) {
                part_owner.keep_on_drop();
            }
            return Err(err);
        }
    };

    let resumed_bytes = resume.completed_bytes().min(total);
    progress.set_resume_offset(resumed_bytes);

    let data_start = Instant::now();
    let mut initial_report = TransferReport::new(TransferDirection::Download, total, resumed_bytes);
    initial_report.in_directory = req.in_directory;
    initial_report.no_mtime_restart = no_mtime_restart;
    initial_report.set_link(dedicated, lease0.meta.route_label, snap0.active_links);
    initial_report.set_chunks(negotiated_chunk, negotiated_chunk);
    initial_report.record_base_rtt(base_rtt);
    if let Some(reason) = snap0.degrade_reason.clone() {
        initial_report.set_pool_degraded(snap0.max_allowed_conns, reason);
    }
    let mut report_guard = TransferReportGuard::new(
        initial_report,
        data_start,
        Some(cancel.clone()),
        on_report,
    );

    // 极罕见: 上次恰好写完全部区间后断连 -> 无需重传数据, 直接关闭句柄提交.
    if resume.is_complete() {
        drop(local_part);
        if !matches!(
            tokio::time::timeout(CLOSE_HANDLE_OK_TIMEOUT, lease0.sftp.close_handle(&handle0)).await,
            Ok(Ok(()))
        ) {
            lease0.mark_unhealthy();
        }
        commit_download_with_options(&part_path, &req.local_path, total, req.overwrite).await?;
        part_owner.mark_committed();
        progress.mark_committed(total);
        report_guard.publish_completed();
        return Ok(DownloadOutcome {
            total_bytes: total,
            resumed_bytes,
            transferred_bytes: 0,
            workers_used: 1,
            report: report_guard.report().clone(),
        });
    }

    // 5. 判定单流 vs 多路分段下载.
    let has_non_prefix_resume = resume.completed.len() > 1
        || (resume.completed.len() == 1 && resume.contiguous_prefix() == 0);
    let desired_workers = req
        .max_workers_override
        .unwrap_or(TRANSFER_SINGLE_DIR_MAX_CONNS)
        .min(pool.config().single_dir_max_conns)
        .clamp(1, TRANSFER_SINGLE_DIR_MAX_CONNS);
    let can_expand_later = pool.config().max_conns >= 2
        && (snap0.effective_max_conns >= 2 || snap0.upload_busy_links > 0 || snap0.draining_links > 0);
    let use_segmented = dedicated
        && (has_non_prefix_resume
            || (total >= SEGMENTED_MIN_BYTES && desired_workers >= 2 && can_expand_later));

    if use_segmented {
        let cur_len = match local_part.metadata().await {
            Ok(meta) => meta.len(),
            Err(err) => {
                drop(local_part);
                close_handle_or_mark_unhealthy(&lease0, &handle0).await;
                return Err(Error::from(err).context("读取本地临时文件失败"));
            }
        };
        if cur_len != total {
            if let Err(err) = local_part.set_len(total).await {
                drop(local_part);
                close_handle_or_mark_unhealthy(&lease0, &handle0).await;
                let _ = part_owner.cleanup_local_now().await;
                return Err(Error::from(err).context("预分配本地临时文件空间失败"));
            }
        }
    }

    let std_file = local_part.into_std().await;
    let local_worker = match LocalFileWorker::spawn_writer(std_file, resume.completed.clone()) {
        Ok(w) => w,
        Err(err) => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            return Err(err);
        }
    };
    let local_client = match local_worker.client() {
        Ok(c) => c,
        Err(err) => {
            let _ = local_worker.finish(false).await;
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            return Err(err);
        }
    };

    let scheduler = Arc::new(Mutex::new(if use_segmented {
        RangeScheduler::from_resume(resume)
    } else {
        RangeScheduler::single_stream_from_resume(resume)
    }));
    let sched_notify = Arc::new(Notify::new());
    let worker_cancel = cancel.child_token();
    let active_sftps = ActiveSftpRegistry::new();
    let active_inflight = Arc::new(AtomicUsize::new(0));

    let agg = Arc::new(DownloadAggMetrics::new(negotiated_chunk));
    let worker_profile = if use_segmented {
        WindowProfile::DownloadSegmentedWorker
    } else if dedicated {
        WindowProfile::DownloadDedicated
    } else {
        WindowProfile::DownloadMain
    };

    let ctx = Arc::new(DownloadWorkerCtx {
        remote_path: req.remote_path.clone(),
        total,
        expected_mtime: remote_mtime,
        profile: worker_profile,
        scheduler: Arc::clone(&scheduler),
        sched_notify: Arc::clone(&sched_notify),
        local_client: local_client.clone(),
        progress: Arc::clone(&progress),
        agg: Arc::clone(&agg),
        active_inflight: Arc::clone(&active_inflight),
    });

    // 启动 Worker 0 (零等待直接复用已打开的 lease0 + handle0).
    let mut workers: tokio::task::JoinSet<WorkerExit> = tokio::task::JoinSet::new();
    let mut workers_used = 1usize;
    let link0_id = lease0.link_id();
    {
        let w_ctx = Arc::clone(&ctx);
        let w_cancel = worker_cancel.clone();
        let guard0 = active_sftps.register(lease0.sftp.clone());
        workers.spawn(async move {
            run_download_worker(w_ctx, lease0, guard0, Some((handle0, base_rtt)), w_cancel).await
        });
    }

    // 动态扩路: 分段模式下并发通过 `acquire_distinct_channel` 补齐辅助 worker,
    // 遇对向占池返回 `NoDistinctLink` 时在剩余未派发分片 >= 2 前通过 `wait_for_pool_change` 动态补扩.
    let (aux_tx, mut aux_rx) = mpsc::channel::<ChannelLease>(TRANSFER_SINGLE_DIR_MAX_CONNS);
    let mut expander: Option<tokio::task::JoinHandle<()>> =
        if use_segmented && desired_workers >= 2 {
            let exp_pool = pool.clone();
            let exp_sched = Arc::clone(&scheduler);
            let exp_cancel = worker_cancel.clone();
            Some(tokio::spawn(async move {
                let mut used_links = vec![link0_id];
                let cancel_rx = exp_cancel.subscribe();
                while used_links.len() < desired_workers {
                    if exp_cancel.is_cancelled() {
                        break;
                    }
                    let (pending, remaining) = {
                        let s = exp_sched.lock().unwrap_or_else(PoisonError::into_inner);
                        (s.pending_count(), s.remaining_count())
                    };
                    if remaining < 2 {
                        break;
                    }
                    let snap = exp_pool.snapshot();
                    let current_cap = snap.max_download_workers.min(desired_workers);
                    if used_links.len() >= current_cap {
                        let ceiling = exp_pool
                            .config()
                            .single_dir_max_conns
                            .min(snap.effective_max_conns)
                            .min(desired_workers);
                        let may_grow = used_links.len() < ceiling
                            && (snap.upload_busy_links > 0 || snap.draining_links > 0);
                        if !may_grow || pending < 2 {
                            break;
                        }
                        if !exp_pool
                            .wait_for_pool_change(&cancel_rx, Duration::from_secs(1))
                            .await
                        {
                            break;
                        }
                        continue;
                    }
                    match exp_pool
                        .acquire_distinct_channel(TransferLane::Download, &used_links, &cancel_rx)
                        .await
                    {
                        Ok(aux_lease) => {
                            used_links.push(aux_lease.link_id());
                            if aux_tx.send(aux_lease).await.is_err() {
                                break;
                            }
                        }
                        Err(err) if is_pool_cancelled(&err) => break,
                        Err(err) if is_no_distinct_link(&err) => {
                            let pending_now = exp_sched
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .pending_count();
                            let snap = exp_pool.snapshot();
                            let ceiling = exp_pool
                                .config()
                                .single_dir_max_conns
                                .min(snap.effective_max_conns)
                                .min(desired_workers);
                            let may_grow = used_links.len() < ceiling
                                && (snap.upload_busy_links > 0
                                    || snap.draining_links > 0
                                    || snap.expanding
                                    || snap.active_links < snap.effective_max_conns);
                            if pending_now < 2 || !may_grow {
                                break;
                            }
                            if !exp_pool
                                .wait_for_pool_change(&cancel_rx, Duration::from_secs(1))
                                .await
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }))
        } else {
            drop(aux_tx);
            None
        };

    // 释放主协程持有的 local_client 克隆, 以便所有 worker 退出后可立刻通过 drop(local_worker.tx) 触发落盘线程收尾.
    drop(local_client);

    let mut aux_open = expander.is_some();
    let mut fatal_err: Option<Error> = None;
    let mut last_net_err: Option<Error> = None;
    let mut cancel_notified = false;
    let mut outer_cancel_rx = cancel.subscribe();

    while !workers.is_empty() {
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut outer_cancel_rx), if !cancel_notified => {
                cancel_notified = true;
                aux_open = false;
                local_worker.signal_stop();
                worker_cancel.cancel();
                sched_notify.notify_waiters();
                active_sftps.abort_all();
            }
            maybe_aux = aux_rx.recv(), if aux_open => {
                match maybe_aux {
                    Some(aux_lease) => {
                        let need = !worker_cancel.is_cancelled()
                            && scheduler
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .remaining_count()
                                >= 2;
                        if need {
                            workers_used += 1;
                            let aux_guard = active_sftps.register(aux_lease.sftp.clone());
                            let w_ctx = Arc::clone(&ctx);
                            let w_cancel = worker_cancel.clone();
                            workers.spawn(async move {
                                run_download_worker(w_ctx, aux_lease, aux_guard, None, w_cancel)
                                    .await
                            });
                        } else {
                            drop(aux_lease);
                        }
                    }
                    None => aux_open = false,
                }
            }
            joined = workers.join_next() => {
                match joined {
                    Some(Ok(WorkerExit::Done)) => {}
                    Some(Ok(WorkerExit::NetError(err))) => {
                        last_net_err = Some(err);
                        sched_notify.notify_waiters();
                    }
                    Some(Ok(WorkerExit::Fatal(err))) => {
                        if fatal_err.is_none() {
                            fatal_err = Some(err);
                        }
                        aux_open = false;
                        worker_cancel.cancel();
                        sched_notify.notify_waiters();
                        active_sftps.abort_all();
                    }
                    Some(Err(join_err)) => {
                        if fatal_err.is_none() {
                            fatal_err = Some(Error::from(join_err).context("下载工作任务异常"));
                        }
                        aux_open = false;
                        worker_cancel.cancel();
                        sched_notify.notify_waiters();
                        active_sftps.abort_all();
                    }
                    None => break,
                }
            }
        }
    }

    worker_cancel.cancel();
    drop(aux_rx);
    if let Some(exp) = expander.take() {
        exp.abort();
        let _ = exp.await;
    }
    drop(ctx);

    let all_complete = !cancel.is_cancelled()
        && fatal_err.is_none()
        && scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_complete();

    // 必须先同步 join LocalFileWorker 确保本地 OS 文件句柄 100% 关闭, 再做清理/保存元数据/改名提交!
    let io_res = local_worker.finish(all_complete).await;

    // 汇总遥测与真实落盘区间.
    let snap_end = pool.snapshot();
    {
        let r = report_guard.report_mut();
        r.set_link(dedicated, lease0_route_from_snap(&snap_end, r.route_label), snap_end.active_links);
        r.set_segment_workers(workers_used);
        r.set_chunks(negotiated_chunk, agg.min_chunk.load(Ordering::Relaxed));
        r.short_reads = agg.short_reads.load(Ordering::Relaxed);
        r.record_window(
            agg.peak_window.load(Ordering::Relaxed),
            agg.max_window
                .load(Ordering::Relaxed)
                .saturating_mul(workers_used),
        );
        r.remote_wait = Duration::from_millis(agg.remote_wait_ms.load(Ordering::Relaxed));
        if let Ok(summary) = &io_res {
            r.local_write_wait = summary.io_elapsed;
            r.transferred_bytes = summary
                .written_ranges
                .completed_bytes()
                .saturating_sub(resumed_bytes);
        }
    }

    if let Ok(summary) = &io_res {
        resume.total_size = total;
        resume.source_mtime = remote_mtime;
        resume.completed = summary.written_ranges.clone();
    }

    // 取消收尾: 句柄已 100% 关闭, 立即同步删除 .hipssh-part 与 .meta.
    if cancel.is_cancelled() {
        let _ = part_owner.cleanup_local_now().await;
        report_guard.publish_with_outcome(TransferOutcome::Cancelled);
        return Err(TransferFailure::cancelled().into());
    }

    let summary = match io_res {
        Ok(s) => s,
        Err(err) => {
            let _ = part_owner.cleanup_local_now().await;
            report_guard.publish_with_outcome(TransferOutcome::Interrupted);
            return Err(err);
        }
    };

    if let Some(err) = fatal_err {
        handle_download_error_cleanup(&part_owner, &part_path, &meta_path, resume, req, &err).await;
        report_guard.publish_with_outcome(TransferOutcome::Interrupted);
        return Err(err);
    }

    if !summary.written_ranges.is_complete(total) {
        let err = last_net_err.unwrap_or_else(|| {
            let reason = scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .abort_reason()
                .unwrap_or("下载数据不完整")
                .to_owned();
            TransferFailure::retryable(reason).into()
        });
        handle_download_error_cleanup(&part_owner, &part_path, &meta_path, resume, req, &err).await;
        report_guard.publish_with_outcome(TransferOutcome::Interrupted);
        return Err(err);
    }

    // 6. 原子提交 (长度强校验 + 跨平台替换 + 清理 .meta), 完成后解除 99% 钳位推送 100%.
    if let Err(err) = commit_download_with_options(&part_path, &req.local_path, total, req.overwrite).await
    {
        if is_transfer_retryable(&err) || is_pool_retired(&err) {
            part_owner.keep_on_drop();
        } else {
            let _ = part_owner.cleanup_local_now().await;
        }
        report_guard.publish_with_outcome(TransferOutcome::Interrupted);
        return Err(err);
    }

    part_owner.mark_committed();
    progress.mark_committed(total);
    report_guard.publish_completed();

    Ok(DownloadOutcome {
        total_bytes: total,
        resumed_bytes,
        transferred_bytes: total.saturating_sub(resumed_bytes),
        workers_used,
        report: report_guard.report().clone(),
    })
}

async fn handle_download_error_cleanup(
    part_owner: &super::resume::PartOwner,
    part_path: &PathBuf,
    meta_path: &PathBuf,
    resume: &mut TransferResume,
    req: &DownloadRequest,
    err: &Error,
) {
    if (is_transfer_retryable(err) || is_pool_retired(err))
        && resume.has_progress()
        && resume.source_mtime.is_some()
    {
        if let Some(slice) = resume.completed.tail_verify_slice() {
            let part_clone = part_path.clone();
            if let Ok(Ok(tail_bytes)) = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
                let mut f = std::fs::File::open(&part_clone)?;
                f.seek(SeekFrom::Start(slice.start))?;
                let mut buf = vec![0u8; slice.len() as usize];
                f.read_exact(&mut buf)?;
                Ok(buf)
            })
            .await
            {
                resume.set_tail_checksum(slice.start, &tail_bytes);
            }
        }
        if req.persist_resume_meta {
            let _ = resume.save_meta_async(meta_path).await;
        }
        part_owner.keep_on_drop();
    } else {
        let _ = part_owner.cleanup_local_now().await;
    }
}

enum WorkerExit {
    Done,
    NetError(Error),
    Fatal(Error),
}

struct DownloadAggMetrics {
    short_reads: AtomicU32,
    peak_window: AtomicUsize,
    max_window: AtomicUsize,
    min_chunk: AtomicUsize,
    remote_wait_ms: AtomicU64,
}

impl DownloadAggMetrics {
    fn new(initial_chunk: usize) -> Self {
        Self {
            short_reads: AtomicU32::new(0),
            peak_window: AtomicUsize::new(0),
            max_window: AtomicUsize::new(0),
            min_chunk: AtomicUsize::new(initial_chunk),
            remote_wait_ms: AtomicU64::new(0),
        }
    }
}

struct DownloadWorkerCtx {
    remote_path: String,
    total: u64,
    expected_mtime: Option<u64>,
    profile: WindowProfile,
    scheduler: Arc<Mutex<RangeScheduler>>,
    sched_notify: Arc<Notify>,
    local_client: LocalFileClient,
    progress: Arc<ProgressSink>,
    agg: Arc<DownloadAggMetrics>,
    active_inflight: Arc<AtomicUsize>,
}

struct InflightSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl InflightSlotGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> (Self, usize) {
        let current = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        (
            Self {
                counter: Arc::clone(counter),
            },
            current,
        )
    }
}

impl Drop for InflightSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

fn window_recent_rate_bps(window: &WindowController) -> Option<u64> {
    window
        .recent_rate()
        .filter(|rate| rate.is_finite() && *rate > 0.0)
        .map(|rate| rate.min(u64::MAX as f64) as u64)
}

fn elapsed_rate_bps(bytes: u64, elapsed: Duration) -> Option<u64> {
    let secs = elapsed.as_secs_f64();
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    Some(((bytes as f64) / secs).min(u64::MAX as f64) as u64)
}

fn estimate_worker_rate_bps(window: &WindowController, bytes: u64, elapsed: Duration) -> u64 {
    if let Some(rate) = window_recent_rate_bps(window) {
        return rate;
    }
    if bytes == 0 || (elapsed < WINDOW_RATE_SAMPLE_INTERVAL && bytes < 64 * 1024) {
        return 0;
    }
    elapsed_rate_bps(bytes, elapsed).unwrap_or(0)
}

fn sampled_inflight_rate_bps(
    window: &WindowController,
    seg_bytes: u64,
    seg_elapsed: Duration,
) -> u64 {
    if let Some(rate) = window_recent_rate_bps(window) {
        return rate;
    }
    if seg_elapsed < WINDOW_RATE_SAMPLE_INTERVAL || seg_bytes == 0 {
        return 0;
    }
    elapsed_rate_bps(seg_bytes, seg_elapsed).unwrap_or(0)
}

fn sampled_pool_report_rate(
    window: &WindowController,
    seg_bytes: u64,
    seg_elapsed: Duration,
) -> Option<u64> {
    if let Some(rate) = window_recent_rate_bps(window) {
        return Some(rate);
    }
    if seg_elapsed < WINDOW_RATE_SAMPLE_INTERVAL {
        return None;
    }
    elapsed_rate_bps(seg_bytes, seg_elapsed)
}

enum DownloadWork {
    Segment(SegmentTask),
    Hedge(HedgeSegmentTask),
}

struct ReadCompletion {
    seg_start: u64,
    offset: u64,
    expected: u32,
    res: Result<Bytes, SftpError>,
}

type BoxedReadFut = Pin<Box<dyn Future<Output = ReadCompletion> + Send>>;

#[allow(clippy::too_many_arguments)]
fn push_read_fut(
    sftp: &Arc<dyn SftpClient>,
    handle: &SftpHandle,
    seg_start: u64,
    offset: u64,
    expected: u32,
    active_inflight: &Arc<AtomicUsize>,
    agg: &DownloadAggMetrics,
    inflight: &mut FuturesUnordered<BoxedReadFut>,
    stall_timeout: &mut Pin<&mut tokio::time::Sleep>,
) {
    let sftp_c = Arc::clone(sftp);
    let h = handle.clone();
    let (slot_guard, cur_total) = InflightSlotGuard::acquire(active_inflight);
    agg.peak_window.fetch_max(cur_total, Ordering::Relaxed);
    let fut: BoxedReadFut = Box::pin(async move {
        let _slot = slot_guard;
        let res = sftp_c.read(&h, offset, expected).await;
        ReadCompletion {
            seg_start,
            offset,
            expected,
            res,
        }
    });
    if inflight.is_empty() {
        stall_timeout
            .as_mut()
            .reset(tokio::time::Instant::now() + TRANSFER_STALL_TIMEOUT);
    }
    inflight.push(fut);
}

async fn run_download_worker(
    ctx: Arc<DownloadWorkerCtx>,
    lease: ChannelLease,
    active_guard: ActiveSftpGuard,
    preset: Option<(SftpHandle, Duration)>,
    cancel: CancellationToken,
) -> WorkerExit {
    // 严格保证 active_guard 先于 lease 析构注销, 避免健康通道回池复用后被旧任务 abort 误杀.
    let lease = lease;
    let active_guard = active_guard;
    let (handle, base_rtt) = match preset {
        Some(p) => p,
        None => {
            let opened = match timed_cancel(
                CONTROL_OP_TIMEOUT,
                &cancel,
                lease
                    .sftp
                    .open(&ctx.remote_path, SftpOpenFlags::READ, SftpAttrs::default()),
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    if is_transfer_cancelled(&err) {
                        return WorkerExit::Done;
                    }
                    if is_transfer_retryable(&err) {
                        lease.mark_link_suspect();
                        return WorkerExit::NetError(err);
                    }
                    return WorkerExit::Fatal(err);
                }
            };
            let (h, open_rtt) = opened;
            let (attrs, fstat_rtt) = match timed_cancel(
                CONTROL_OP_TIMEOUT,
                &cancel,
                lease.sftp.fstat(&h),
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    close_handle_or_mark_unhealthy(&lease, &h).await;
                    if is_transfer_cancelled(&err) {
                        return WorkerExit::Done;
                    }
                    if is_transfer_retryable(&err) {
                        lease.mark_link_suspect();
                        return WorkerExit::NetError(err);
                    }
                    return WorkerExit::Fatal(err);
                }
            };
            let mtime_match = ctx.expected_mtime.is_none()
                || attrs.mtime.map(u64::from) == ctx.expected_mtime;
            if attrs.size != Some(ctx.total) || !mtime_match {
                close_handle_or_mark_unhealthy(&lease, &h).await;
                let err: Error = TransferFailure::source_changed("源文件在下载期间被修改").into();
                ctx.scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .abort(err.to_string());
                return WorkerExit::Fatal(err);
            }
            (h, open_rtt.min(fstat_rtt))
        }
    };

    let mut window = WindowController::new(ctx.profile, &lease.sftp.limits(), Some(base_rtt));
    ctx.agg
        .max_window
        .fetch_max(window.max_window(), Ordering::Relaxed);

    let mut prefetched: Option<SegmentTask> = None;
    let mut inflight: FuturesUnordered<BoxedReadFut> = FuturesUnordered::new();
    let mut ready_chunks: BTreeMap<u64, Bytes> = BTreeMap::new();
    let mut ready_bytes: usize = 0;
    let mut gap_map: BTreeMap<u64, (u64, u32)> = BTreeMap::new();
    let mut dispatch_seg_start: u64 = 0;
    let mut dispatch_next_offset: u64 = 0;
    let mut dispatch_end: u64 = 0;
    let mut worker_exit = WorkerExit::Done;
    let mut worker_bytes: u64 = 0;
    let mut worker_started_at: Option<Instant> = None;
    let mut last_pool_report_at = Instant::now();
    let mut was_outraced = false;
    let mut had_abandoned_inflight = false;

    'outer: loop {
        if cancel.is_cancelled() {
            if let Some(pf) = prefetched.take() {
                ctx.scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .return_unstarted(pf.start());
            }
            break;
        }

        // 优先使用上轮预领的分片; 否则向调度器申领新分片, pending 已空时健康快连可尝试接管拖尾慢片.
        let work = if let Some(pf) = prefetched.take() {
            DownloadWork::Segment(pf)
        } else {
            loop {
                let notified = ctx.sched_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let worker_elapsed = worker_started_at.map_or(Duration::ZERO, |t| t.elapsed());
                let fast_rate = estimate_worker_rate_bps(&window, worker_bytes, worker_elapsed);
                enum WaitDecision {
                    Work(DownloadWork),
                    Done,
                    Wait { poll_hedge: bool },
                }
                let decision = {
                    let mut sched = ctx
                        .scheduler
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    match sched.claim() {
                        ClaimOutcome::Segment(seg) => {
                            dispatch_seg_start = seg.start();
                            dispatch_next_offset = seg.start();
                            dispatch_end = seg.end();
                            WaitDecision::Work(DownloadWork::Segment(seg))
                        }
                        ClaimOutcome::Done => WaitDecision::Done,
                        ClaimOutcome::Wait => {
                            if let Some(hedge) = sched.try_claim_hedge(fast_rate, Instant::now()) {
                                dispatch_seg_start = hedge.seg_start;
                                dispatch_next_offset = hedge.resume_from;
                                dispatch_end = hedge.seg_end;
                                ready_chunks.clear();
                                ready_bytes = 0;
                                gap_map.clear();
                                WaitDecision::Work(DownloadWork::Hedge(hedge))
                            } else {
                                let poll_hedge = fast_rate >= HEDGE_FAST_MIN_BPS
                                    && sched.has_unhedged_inflight();
                                WaitDecision::Wait { poll_hedge }
                            }
                        }
                    }
                };
                match decision {
                    WaitDecision::Work(w) => break w,
                    WaitDecision::Done => break 'outer,
                    WaitDecision::Wait { poll_hedge } => {
                        let mut cancel_rx = cancel.subscribe();
                        if poll_hedge {
                            tokio::select! {
                                biased;
                                _ = wait_cancelled(&mut cancel_rx) => break 'outer,
                                _ = &mut notified => {}
                                _ = tokio::time::sleep(HEDGE_WAIT_POLL_INTERVAL) => {}
                            }
                        } else {
                            tokio::select! {
                                biased;
                                _ = wait_cancelled(&mut cancel_rx) => break 'outer,
                                _ = &mut notified => {}
                            }
                        }
                    }
                }
            }
        };

        let (is_hedge, seg_start, start_offset, seg_end) = match work {
            DownloadWork::Segment(seg) => (false, seg.start(), seg.start(), seg.end()),
            DownloadWork::Hedge(hedge) => (true, hedge.seg_start, hedge.resume_from, hedge.seg_end),
        };
        let mut received_end = start_offset;
        let mut batch_offset = start_offset;
        let mut batch_buf = BytesMut::with_capacity(
            LOCAL_WRITE_BATCH_BYTES.min(seg_end.saturating_sub(start_offset) as usize),
        );
        let mut flushed_end = start_offset;
        let mut seg_err: Option<Error> = None;
        let mut seg_completed_by_peer = false;
        let seg_started_at = Instant::now();
        let mut last_sched_progress_at = seg_started_at;
        let mut seg_bytes: u64 = 0;
        let stall_timeout = tokio::time::sleep(TRANSFER_STALL_TIMEOUT);
        tokio::pin!(stall_timeout);

        // 若本连接已有历史速率样本, 新片起步仅作参考 (不刷新 last_progress_at, 避免后续卡顿豁免 2s 失速接管).
        if !is_hedge
            && let Some(known_rate) = window_recent_rate_bps(&window)
        {
            ctx.scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .seed_inflight_rate(seg_start, known_rate);
        }

        while received_end < seg_end {
            if cancel.is_cancelled() {
                seg_err = Some(TransferFailure::cancelled().into());
                break;
            }
            if ctx
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_segment_complete(seg_start)
            {
                seg_completed_by_peer = true;
                break;
            }

            // 1. 先按偏移顺序排干已到达的连续块并批量写入本地文件 (按连续跨度合并去重记账减少锁竞争).
            while received_end < seg_end {
                let span_start = received_end;
                let mut flush_now = false;
                while received_end < seg_end {
                    let Some(chunk) = ready_chunks.remove(&received_end) else {
                        break;
                    };
                    ready_bytes = ready_bytes.saturating_sub(chunk.len());
                    let got = chunk.len() as u64;
                    let next_received = received_end.saturating_add(got);
                    if next_received > seg_end {
                        seg_err = Some(
                            TransferFailure::definite("服务器返回的数据块长度超出请求范围").into(),
                        );
                        break;
                    }
                    if batch_buf.is_empty() {
                        batch_offset = received_end;
                    }
                    batch_buf.extend_from_slice(&chunk);
                    received_end = next_received;
                    if batch_buf.len() >= LOCAL_WRITE_BATCH_BYTES || received_end >= seg_end {
                        flush_now = true;
                        break;
                    }
                }
                if received_end > span_start {
                    let (already_done, unique_delta) = {
                        let mut sched = ctx
                            .scheduler
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        if sched.is_segment_complete(seg_start) {
                            (true, 0)
                        } else {
                            (false, sched.record_unique_progress(span_start, received_end))
                        }
                    };
                    if already_done {
                        seg_completed_by_peer = true;
                        break;
                    }
                    if unique_delta > 0 {
                        ctx.progress.add_bytes(unique_delta);
                    }
                }
                if seg_err.is_some() || !flush_now {
                    break;
                }
                let chunk_bytes = batch_buf.split().freeze();
                let chunk_len = chunk_bytes.len() as u64;
                if let Err(err) = ctx
                    .local_client
                    .write_batch(batch_offset, chunk_bytes, &cancel)
                    .await
                {
                    seg_err = Some(err);
                    break;
                }
                flushed_end = batch_offset.saturating_add(chunk_len);
                batch_offset = flushed_end;
                let now_flush = Instant::now();
                let sample_rate = if is_hedge {
                    0
                } else {
                    sampled_inflight_rate_bps(&window, seg_bytes, seg_started_at.elapsed())
                };
                ctx.scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .update_inflight_progress_at(seg_start, flushed_end, sample_rate, now_flush);
                last_sched_progress_at = now_flush;
            }
            if seg_completed_by_peer || seg_err.is_some() || received_end >= seg_end {
                break;
            }

            // 2. 每次填充窗口前实时查询是否处于单连双向共连态, 自动压低下载在途至 <= 512 KiB.
            let shared_bidir = lease.is_shared_bidirectional();
            let target = window.target_window(Instant::now(), shared_bidir);

            // 优先派发阻塞队头 `received_end` 的短读缺口 (即使窗口收缩也不饿死当前分片).
            if let Some((g_seg_start, g_want)) = gap_map.remove(&received_end) {
                push_read_fut(
                    &lease.sftp,
                    &handle,
                    g_seg_start,
                    received_end,
                    g_want,
                    &ctx.active_inflight,
                    &ctx.agg,
                    &mut inflight,
                    &mut stall_timeout,
                );
            }
            while inflight.len() < target {
                let Some((g_off, (g_seg_start, g_want))) = gap_map.pop_first() else {
                    break;
                };
                push_read_fut(
                    &lease.sftp,
                    &handle,
                    g_seg_start,
                    g_off,
                    g_want,
                    &ctx.active_inflight,
                    &ctx.agg,
                    &mut inflight,
                    &mut stall_timeout,
                );
            }

            let ready_cap = window
                .max_window()
                .saturating_mul(window.chunk_size().max(SFTP_MIN_CHUNK))
                .max(LOCAL_WRITE_BATCH_BYTES * 2);

            while inflight.len() < target {
                if dispatch_next_offset >= dispatch_end {
                    if !is_hedge && prefetched.is_none() && ready_bytes < ready_cap {
                        let next_pf = ctx
                            .scheduler
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .try_claim_prefetch();
                        if let Some(pf) = next_pf {
                            dispatch_seg_start = pf.start();
                            dispatch_next_offset = pf.start();
                            dispatch_end = pf.end();
                            prefetched = Some(pf);
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                // 无论单流还是分段模式均强制受 ready_cap 背压约束, 防止乱序/短读服务端令 ready_chunks 无界膨胀;
                // 仅在已有在途读或已越过队头 received_end 时触发, 绝不饿死队头缺口补读.
                if ready_bytes >= ready_cap
                    && (!inflight.is_empty() || dispatch_next_offset > received_end)
                {
                    break;
                }
                let off = dispatch_next_offset;
                let want = (dispatch_end - off).min(window.chunk_size() as u64) as u32;
                dispatch_next_offset += want as u64;
                push_read_fut(
                    &lease.sftp,
                    &handle,
                    dispatch_seg_start,
                    off,
                    want,
                    &ctx.active_inflight,
                    &ctx.agg,
                    &mut inflight,
                    &mut stall_timeout,
                );
            }
            window.record_inflight(inflight.len());
            ctx.agg
                .peak_window
                .fetch_max(window.peak_window(), Ordering::Relaxed);

            if inflight.is_empty() {
                if ctx
                    .scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_segment_complete(seg_start)
                {
                    seg_completed_by_peer = true;
                    break;
                }
                seg_err = Some(TransferFailure::retryable("下载分片读队列提前耗尽").into());
                break;
            }

            // 3. 通过 FuturesUnordered 真实 waker 持续推进全部在途读帧与短读补读,
            // 同时监听 sched_notify, 一旦竞速对端先完成本片即毫秒级优雅退出, 不干等慢包.
            let peer_notified = ctx.sched_notify.notified();
            tokio::pin!(peer_notified);
            peer_notified.as_mut().enable();
            if ctx
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_segment_complete(seg_start)
            {
                seg_completed_by_peer = true;
                break;
            }

            let read_at = Instant::now();
            let mut cancel_rx = cancel.subscribe();
            let first_done = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx) => {
                    seg_err = Some(TransferFailure::cancelled().into());
                    break;
                }
                _ = &mut peer_notified => {
                    if ctx
                        .scheduler
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_segment_complete(seg_start)
                    {
                        seg_completed_by_peer = true;
                        break;
                    }
                    continue;
                }
                done = inflight.next() => done,
                _ = &mut stall_timeout => {
                    seg_err = Some(TransferFailure::retryable("读取远端文件超时").into());
                    break;
                }
            };
            ctx.agg
                .remote_wait_ms
                .fetch_add(read_at.elapsed().as_millis() as u64, Ordering::Relaxed);

            let Some(first_comp) = first_done else {
                seg_err = Some(TransferFailure::retryable("下载分片读队列提前耗尽").into());
                break;
            };
            stall_timeout
                .as_mut()
                .reset(tokio::time::Instant::now() + TRANSFER_STALL_TIMEOUT);

            let mut cur = Some(first_comp);
            let mut batch_got_data = false;
            let mut batch_now = Instant::now();
            while let Some(comp) = cur {
                let data = match comp.res {
                    Ok(bytes) if !bytes.is_empty() => bytes,
                    Ok(_) => {
                        seg_err = Some(TransferFailure::source_changed("远端文件提前到达末尾").into());
                        break;
                    }
                    Err(err) if err.is_eof() => {
                        seg_err = Some(TransferFailure::source_changed("远端文件提前到达末尾").into());
                        break;
                    }
                    Err(err) => {
                        seg_err = Some(Error::from(err).context("读取远端文件失败"));
                        break;
                    }
                };
                if data.len() > comp.expected as usize {
                    seg_err = Some(
                        TransferFailure::definite("服务器返回的数据块长度超出请求范围").into(),
                    );
                    break;
                }

                let got = data.len() as u64;
                let now = Instant::now();
                batch_got_data = true;
                batch_now = now;
                worker_started_at.get_or_insert(now);
                worker_bytes = worker_bytes.saturating_add(got);
                seg_bytes = seg_bytes.saturating_add(got);
                window.record_ack(got, 1, now);

                if data.len() < comp.expected as usize {
                    // 服务端短读: 下调块长并将剩余缺口拆入同一 FuturesUnordered 补读, 避免阻塞轮询导致通道锁死.
                    window.on_short_read(data.len());
                    ctx.agg.short_reads.fetch_add(1, Ordering::Relaxed);
                    ctx.agg
                        .min_chunk
                        .fetch_min(window.chunk_size(), Ordering::Relaxed);
                    ctx.agg
                        .max_window
                        .fetch_max(window.max_window(), Ordering::Relaxed);

                    let mut gap_off = comp.offset.saturating_add(got);
                    let gap_end = comp.offset.saturating_add(u64::from(comp.expected));
                    let sub_chunk = window.chunk_size().max(SFTP_MIN_CHUNK) as u64;
                    while gap_off < gap_end {
                        let want = (gap_end - gap_off).min(sub_chunk) as u32;
                        gap_map.insert(gap_off, (comp.seg_start, want));
                        gap_off += u64::from(want);
                    }
                }

                ready_bytes = ready_bytes.saturating_add(data.len());
                ready_chunks.insert(comp.offset, data);

                cur = poll_ready_stream(&mut inflight).await;
            }
            if batch_got_data {
                if !is_hedge {
                    let sample_rate =
                        sampled_inflight_rate_bps(&window, seg_bytes, seg_started_at.elapsed());
                    let slow_trigger = sample_rate > 0 && sample_rate < HEDGE_SLOW_ABS_BPS;
                    if slow_trigger
                        || batch_now.saturating_duration_since(last_sched_progress_at)
                            >= INFLIGHT_PROGRESS_UPDATE_INTERVAL
                    {
                        let should_wake_hedgers = {
                            let mut sched = ctx
                                .scheduler
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            sched.update_inflight_progress_at(
                                seg_start,
                                flushed_end,
                                sample_rate,
                                batch_now,
                            );
                            slow_trigger && sched.pending_count() == 0
                        };
                        last_sched_progress_at = batch_now;
                        if should_wake_hedgers {
                            ctx.sched_notify.notify_waiters();
                        }
                    }
                }
                if batch_now.saturating_duration_since(last_pool_report_at)
                    >= THROUGHPUT_REPORT_INTERVAL
                    && let Some(rate) =
                        sampled_pool_report_rate(&window, seg_bytes, seg_started_at.elapsed())
                {
                    lease.report_throughput(rate);
                    last_pool_report_at = batch_now;
                }
            }
            if seg_err.is_some() {
                break;
            }
        }

        if seg_completed_by_peer {
            // 竞速落败优雅退出本片: 绝不报错、不标记连接异常;
            // 仅对非接管者 (`!is_hedge`) 且已有有效速率采样 (`Some(rate)`) 时上报低速供 Lemon Eviction 识别,
            // 严防快连竞速者 (`is_hedge == true`) 或刚切入预领片 (< 500ms, seg_bytes == 0) 误报 0 B/s 被误杀!
            if !is_hedge {
                was_outraced = true;
            }
            if let Some(pf) = prefetched.take() {
                ctx.scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .return_unstarted(pf.start());
            }
            if !inflight.is_empty() {
                had_abandoned_inflight = true;
            }
            inflight.clear();
            ready_chunks.clear();
            ready_bytes = 0;
            gap_map.clear();
            if !is_hedge
                && let Some(slow_rate) =
                    sampled_pool_report_rate(&window, seg_bytes, seg_started_at.elapsed())
            {
                lease.report_throughput(slow_rate);
                last_pool_report_at = Instant::now();
            }
            continue 'outer;
        }

        if let Some(err) = seg_err {
            let already_done = ctx
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_segment_complete(seg_start);
            // 先归还未启动的预领分片, 再把本分片未落盘尾部无损退回调度器供健康 worker 窃取!
            if !already_done
                && !batch_buf.is_empty()
                && !cancel.is_cancelled()
                && is_transfer_retryable(&err)
            {
                let chunk_bytes = batch_buf.split().freeze();
                let chunk_len = chunk_bytes.len() as u64;
                if ctx
                    .local_client
                    .write_batch(batch_offset, chunk_bytes, &cancel)
                    .await
                    .is_ok()
                {
                    flushed_end = batch_offset.saturating_add(chunk_len);
                }
            }
            if let Some(pf) = prefetched.take() {
                ctx.scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .return_unstarted(pf.start());
            }
            inflight.clear();
            ready_chunks.clear();
            gap_map.clear();
            if is_transfer_cancelled(&err) {
                if !already_done {
                    ctx.scheduler
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .requeue(ByteRange::new(flushed_end, seg_end));
                }
                worker_exit = WorkerExit::Done;
            } else if is_transfer_retryable(&err) {
                lease.mark_link_suspect();
                let ok = ctx
                    .scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .requeue_failed(seg_start, flushed_end, &format!("{err:#}"));
                ctx.sched_notify.notify_waiters();
                worker_exit = if ok {
                    WorkerExit::NetError(err)
                } else {
                    WorkerExit::Fatal(err)
                };
            } else {
                lease.mark_unhealthy();
                ctx.scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .abort(format!("{err:#}"));
                ctx.sched_notify.notify_waiters();
                worker_exit = WorkerExit::Fatal(err);
            }
            break;
        }

        // 本方完整写完当前分片: 幂等标记完成并立刻唤醒竞速对端与等待队列, 同步上报吞吐速率.
        {
            let mut sched = ctx
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !sched.is_segment_complete(seg_start) {
                sched.complete(seg_start);
            }
        }
        ctx.sched_notify.notify_waiters();
        let worker_elapsed = worker_started_at.map_or_else(|| seg_started_at.elapsed(), |t| t.elapsed());
        let done_rate = estimate_worker_rate_bps(&window, worker_bytes, worker_elapsed);
        if done_rate > 0 {
            lease.report_throughput(done_rate);
            last_pool_report_at = Instant::now();
        }
    }

    // 清理挂起读请求与远端文件句柄:
    // 被竞速淘汰或曾丢弃在途读的 worker 采用 500ms 短超时关句柄, 避免阻塞在 TCP 积压旧包后拖慢 99% 提交.
    if !inflight.is_empty() {
        had_abandoned_inflight = true;
    }
    inflight.clear();
    ready_chunks.clear();
    gap_map.clear();
    let close_timeout = if was_outraced || had_abandoned_inflight {
        CLOSE_HANDLE_OUTRACED_TIMEOUT
    } else if matches!(worker_exit, WorkerExit::Done) && !cancel.is_cancelled() {
        CLOSE_HANDLE_OK_TIMEOUT
    } else {
        CLOSE_HANDLE_ERR_TIMEOUT
    };
    if !matches!(
        tokio::time::timeout(close_timeout, lease.sftp.close_handle(&handle)).await,
        Ok(Ok(()))
    ) {
        lease.mark_unhealthy();
    }
    drop(active_guard);
    worker_exit
}

// ============================================================================
// 6. 上传引擎 run_upload (单流 + Phase 3 4 门控并行上传)
// ============================================================================

/// 单文件上传请求参数.
#[derive(Clone, Debug)]
pub struct UploadRequest {
    pub local_path: PathBuf,
    pub remote_path: String,
    pub task_id: String,
    pub session_scope: String,
    pub overwrite: bool,
    pub in_directory: bool,
    pub part_round: u32,
    pub max_workers_override: Option<usize>,
    pub inflight_semaphore: Option<Arc<Semaphore>>,
}

impl UploadRequest {
    pub fn new(
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
        task_id: impl Into<String>,
        session_scope: impl Into<String>,
        overwrite: bool,
    ) -> Self {
        Self {
            local_path: local_path.into(),
            remote_path: remote_path.into(),
            task_id: task_id.into(),
            session_scope: session_scope.into(),
            overwrite,
            in_directory: false,
            part_round: 0,
            max_workers_override: None,
            inflight_semaphore: None,
        }
    }
}

/// 单文件上传完成结果.
#[derive(Clone, Debug)]
pub struct UploadOutcome {
    pub total_bytes: u64,
    pub resumed_bytes: u64,
    pub transferred_bytes: u64,
    pub workers_used: usize,
    pub parallel_fallback_reason: Option<String>,
    pub report: TransferReport,
}

/// 统一单流与 Phase 3 4 门控并行上传引擎:
/// 1. 门控 1: POSIX OpenSSH Banner 白名单 (`supports_parallel_upload == true`) + 连接池上传并发配额 >= 2;
/// 2. 门控 2: 切片边界 >= 256 KiB 页对齐无重叠区间;
/// 3. 门控 3: Worker 1 仅以 `WRITE` 打开同一 `.hipssh-part`, 向非零对齐偏移写入真实源文件块后由 Worker 0 `fstat`
///    校验 `attrs.size >= probe_offset + probe_len`, 任意异常或长度不可见即刻关闭隔离句柄并无损退回单流;
/// 4. 门控 4: 全部 worker `close_handle` 后经 `commit_upload_with_options` 先 `stat(part_path)` 核验 `size == total` 再原子改名.
pub async fn run_upload(
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    req: &UploadRequest,
    resume: &mut TransferResume,
    cancel: CancellationToken,
    progress: Arc<ProgressSink>,
    on_report: Option<ReportPublishCallback>,
) -> Result<UploadOutcome> {
    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }

    // 1. 校验并打开本地源文件.
    let src_meta = tokio::fs::metadata(&req.local_path)
        .await
        .context("读取本地源文件失败")?;
    ensure!(src_meta.is_file(), "上传源必须是普通文件");
    let mut local_file = tokio::fs::File::open(&req.local_path)
        .await
        .context("打开本地源文件失败")?;
    let file_meta = local_file
        .metadata()
        .await
        .context("读取本地源文件失败")?;
    ensure!(file_meta.is_file(), "上传源必须是普通文件");
    let total = file_meta.len();
    let local_mtime = file_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64);
    progress.set_total(total);

    let tag = part_tag(&req.task_id, &req.remote_path, req.part_round);
    let part_path = remote_part_path(&req.remote_path, &tag);
    let part_owner = part_registry.acquire_remote(&req.session_scope, &part_path)?;

    let cancel_rx = cancel.subscribe();
    let lease0 = pool
        .acquire_channel(TransferLane::Upload, &cancel_rx)
        .await?;
    let snap0 = pool.snapshot();
    let dedicated = !lease0.is_fallback_primary();
    let negotiated_chunk = negotiated_chunk_for(TransferDirection::Upload, &lease0.sftp.limits());

    let write_stats_trackers = Arc::new(Mutex::new(vec![(
        lease0.meta.write_stats.clone(),
        lease0.meta.write_stats.snapshot(),
    )]));

    // 2. 预检远端最终目标 (`lstat`, 同步采样 1-RTT): 识别非覆盖冲突, 目录与符号链接, 并记录覆写需保留权限.
    let (existing_target, lstat_rtt) = {
        let t0 = Instant::now();
        let mut c_rx = cancel.subscribe();
        let res = tokio::select! {
            biased;
            _ = wait_cancelled(&mut c_rx) => return Err(TransferFailure::cancelled().into()),
            r = tokio::time::timeout(CONTROL_OP_TIMEOUT, lease0.sftp.lstat(&req.remote_path)) => r,
        };
        let rtt = t0.elapsed();
        match res {
            Ok(Ok(attrs)) => (Some(attrs), rtt),
            Ok(Err(err)) if err.is_not_found() => (None, rtt),
            Ok(Err(err)) => {
                if err.is_transport_lost() {
                    lease0.mark_link_suspect();
                }
                return Err(Error::from(err).context("检查远端目标失败"));
            }
            Err(_) => {
                lease0.mark_link_suspect();
                return Err(TransferFailure::retryable("检查远端目标超时").into());
            }
        }
    };

    if let Some(existing) = &existing_target {
        if !req.overwrite {
            return Err(TransferFailure::definite("远端目标已存在").into());
        }
        if existing.is_dir() {
            return Err(TransferFailure::definite("远端目标已是目录, 无法作为文件覆写").into());
        }
        if existing.is_symlink() {
            return Err(TransferFailure::definite("远端目标是符号链接, 无法覆写").into());
        }
    }
    let preserve_perms = existing_target.as_ref().and_then(|a| a.permissions);

    // 3. 0 B 空文件快路径.
    if total == 0 {
        drop(local_file);
        let (h0, _) = timed_cancel(
            CONTROL_OP_TIMEOUT,
            &cancel,
            lease0.sftp.open(
                &part_path,
                SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::TRUNC,
                SftpAttrs::default(),
            ),
        )
        .await
        .context("创建远端空临时文件失败")?;
        let close_res =
            tokio::time::timeout(CLOSE_HANDLE_OK_TIMEOUT, lease0.sftp.close_handle(&h0)).await;
        if !matches!(close_res, Ok(Ok(()))) {
            lease0.mark_unhealthy();
            let _ = part_owner.cleanup_remote_now(lease0.sftp.as_ref(), None).await;
            return Err(TransferFailure::retryable("关闭远端空临时文件失败").into());
        }
        if let Err(err) = commit_upload_with_options(
            lease0.sftp.as_ref(),
            &part_path,
            &req.remote_path,
            0,
            preserve_perms,
            req.overwrite,
        )
        .await
        {
            if is_transfer_commit_uncertain(&err)
                || is_transfer_retryable(&err)
                || is_pool_retired(&err)
            {
                if is_transfer_commit_uncertain(&err) || is_transfer_retryable(&err) {
                    lease0.mark_link_suspect();
                }
                part_owner.keep_on_drop();
            } else {
                let _ = part_owner.cleanup_remote_now(lease0.sftp.as_ref(), None).await;
            }
            return Err(err);
        }
        part_owner.mark_committed();
        progress.mark_committed(0);
        let mut report = TransferReport::new(TransferDirection::Upload, 0, 0);
        report.in_directory = req.in_directory;
        report.set_link(dedicated, lease0.meta.route_label, snap0.active_links);
        report.set_chunks(negotiated_chunk, negotiated_chunk);
        report.record_base_rtt(lstat_rtt);
        report.finish(TransferOutcome::Completed, Duration::ZERO);
        return Ok(UploadOutcome {
            total_bytes: 0,
            resumed_bytes: 0,
            transferred_bytes: 0,
            workers_used: 1,
            parallel_fallback_reason: None,
            report,
        });
    }

    // 4. 断点续传校验与 Worker 0 临时文件打开.
    let mut base_rtt = lstat_rtt;
    let had_progress = resume.has_progress();
    let decision = resume
        .prepare_retry(had_progress, total, local_mtime)
        .map_err(|err| err.context(TransferFailure::source_changed("源文件已变化")))?;

    let mut handle0: Option<SftpHandle> = None;
    let mut initial_remote_size: u64 = 0;
    if decision == ResumeSourceDecision::Resume {
        let open_at = Instant::now();
        let mut c_rx = cancel.subscribe();
        let opened = tokio::select! {
            biased;
            _ = wait_cancelled(&mut c_rx) => return Err(TransferFailure::cancelled().into()),
            r = tokio::time::timeout(
                CONTROL_OP_TIMEOUT,
                lease0.sftp.open(
                    &part_path,
                    SftpOpenFlags::READ | SftpOpenFlags::WRITE,
                    SftpAttrs::default(),
                ),
            ) => r,
        };
        match opened {
            Ok(Ok(h)) => {
                base_rtt = base_rtt.min(open_at.elapsed());
                let (attrs, fstat_rtt) = match timed_cancel(
                    CONTROL_OP_TIMEOUT,
                    &cancel,
                    lease0.sftp.fstat(&h),
                )
                .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        close_handle_or_mark_unhealthy(&lease0, &h).await;
                        if is_transfer_retryable(&err) {
                            lease0.mark_link_suspect();
                            part_owner.keep_on_drop();
                        }
                        return Err(err.context("检查远端临时文件失败"));
                    }
                };
                base_rtt = base_rtt.min(fstat_rtt);
                match verify_upload_resume_tail(
                    &mut local_file,
                    lease0.sftp.as_ref(),
                    &h,
                    attrs.size,
                    resume,
                    SFTP_DEFAULT_CHUNK,
                )
                .await
                {
                    Ok(true) => {
                        initial_remote_size = attrs.size.unwrap_or(total);
                    }
                    Ok(false) => {
                        resume.total_size = total;
                        resume.source_mtime = local_mtime;
                        initial_remote_size = 0;
                    }
                    Err(err) => {
                        close_handle_or_mark_unhealthy(&lease0, &h).await;
                        if is_transfer_retryable(&err) {
                            lease0.mark_link_suspect();
                            part_owner.keep_on_drop();
                        }
                        return Err(err);
                    }
                }
                handle0 = Some(h);
            }
            Ok(Err(err)) if err.is_not_found() => {
                base_rtt = base_rtt.min(open_at.elapsed());
                resume.reset();
                resume.total_size = total;
                resume.source_mtime = local_mtime;
            }
            Ok(Err(err)) => {
                if err.is_transport_lost() {
                    lease0.mark_link_suspect();
                    part_owner.keep_on_drop();
                }
                return Err(Error::from(err).context("打开远端临时文件失败"));
            }
            Err(_) => {
                lease0.mark_link_suspect();
                part_owner.keep_on_drop();
                return Err(TransferFailure::retryable("打开远端临时文件超时").into());
            }
        }
    }

    let handle0 = match handle0 {
        Some(h) => h,
        None => {
            resume.total_size = total;
            resume.source_mtime = local_mtime;
            match timed_cancel(
                CONTROL_OP_TIMEOUT,
                &cancel,
                lease0.sftp.open(
                    &part_path,
                    SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::TRUNC,
                    SftpAttrs::default(),
                ),
            )
            .await
            {
                Ok((h, rtt)) => {
                    base_rtt = base_rtt.min(rtt);
                    h
                }
                Err(err) => {
                    if is_transfer_retryable(&err) {
                        lease0.mark_link_suspect();
                    }
                    return Err(err.context("创建远端临时文件失败"));
                }
            }
        }
    };

    let mut resumed_bytes = resume.completed_bytes().min(total);
    progress.set_resume_offset(resumed_bytes);

    let data_start = Instant::now();
    let mut initial_report = TransferReport::new(TransferDirection::Upload, total, resumed_bytes);
    initial_report.in_directory = req.in_directory;
    initial_report.set_link(dedicated, lease0.meta.route_label, snap0.active_links);
    initial_report.set_chunks(negotiated_chunk, negotiated_chunk);
    initial_report.record_base_rtt(base_rtt);
    if let Some(reason) = snap0.degrade_reason.clone() {
        initial_report.set_pool_degraded(snap0.max_allowed_conns, reason);
    }
    let report_state = Arc::new(Mutex::new(TransferReportGuard::new(
        initial_report,
        data_start,
        Some(cancel.clone()),
        on_report,
    )));

    // 若断点已覆盖全部区间, 直接关闭句柄走门控 4 校验提交.
    if resume.is_complete() {
        drop(local_file);
        match tokio::time::timeout(CLOSE_HANDLE_OK_TIMEOUT, lease0.sftp.close_handle(&handle0))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                lease0.mark_unhealthy();
                if err.is_transport_lost() {
                    lease0.mark_link_suspect();
                    part_owner.keep_on_drop();
                } else {
                    let _ = cleanup_remote_after_failure(pool, &part_owner, None).await;
                }
                report_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .publish_with_outcome(TransferOutcome::Interrupted);
                return Err(Error::from(err).context("关闭远端临时文件失败"));
            }
            Err(_) => {
                lease0.mark_unhealthy();
                lease0.mark_link_suspect();
                part_owner.keep_on_drop();
                report_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .publish_with_outcome(TransferOutcome::Interrupted);
                return Err(TransferFailure::retryable("关闭远端临时文件超时").into());
            }
        }
        if let Err(err) = commit_upload_with_options(
            lease0.sftp.as_ref(),
            &part_path,
            &req.remote_path,
            total,
            preserve_perms,
            req.overwrite,
        )
        .await
        {
            let keep = is_transfer_commit_uncertain(&err)
                || is_transfer_retryable(&err)
                || is_pool_retired(&err);
            let suspect = is_transfer_commit_uncertain(&err) || is_transfer_retryable(&err);
            finalize_upload_failure(
                pool,
                &part_owner,
                Some(&lease0),
                &report_state,
                &err,
                keep,
                suspect,
            )
            .await;
            return Err(err);
        }
        part_owner.mark_committed();
        progress.mark_committed(total);
        let final_report = {
            let mut g = report_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.publish_completed();
            g.report().clone()
        };
        return Ok(UploadOutcome {
            total_bytes: total,
            resumed_bytes,
            transferred_bytes: 0,
            workers_used: 1,
            parallel_fallback_reason: None,
            report: final_report,
        });
    }

    // 5. 启动专职本地预读线程 LocalFileWorker (任何失败前先尝试关闭 handle0, 失败则标记通道不健康).
    let std_file = local_file.into_std().await;
    let local_worker = match LocalFileWorker::spawn_reader(std_file) {
        Ok(w) => w,
        Err(err) => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            return Err(err);
        }
    };
    let local_client = match local_worker.client() {
        Ok(c) => c,
        Err(err) => {
            close_handle_or_mark_unhealthy(&lease0, &handle0).await;
            let _ = local_worker.finish(false).await;
            return Err(err);
        }
    };

    // 6. 零等待起步 + 后台异步门控 3 动态扩路判定 (门控 1/2/3/4 完整保留).
    let desired_cap = req
        .max_workers_override
        .unwrap_or(PARALLEL_UPLOAD_MAX_WORKERS)
        .min(PARALLEL_UPLOAD_MAX_WORKERS)
        .min(pool.config().single_dir_max_conns)
        .max(1);

    let pool_parallel_support = pool.parallel_upload_support();
    let gate3_already_verified = !matches!(pool_parallel_support, ParallelUploadSupport::Disabled(_))
        && (matches!(pool_parallel_support, ParallelUploadSupport::Verified)
            || resume.parallel_upload_verified);
    let mut gate3_verified_this_run = gate3_already_verified;
    let mut parallel_fallback_reason: Option<String> = None;
    let want_parallel = total >= SEGMENTED_MIN_BYTES
        && total.saturating_sub(resumed_bytes) >= PARALLEL_UPLOAD_PAGE_ALIGN * 2;
    let mut try_async_parallel = false;
    let mut initial_scheduler = if want_parallel {
        RangeScheduler::from_resume(resume)
    } else {
        RangeScheduler::single_stream_from_resume(resume)
    };

    if want_parallel {
        if !dedicated {
            parallel_fallback_reason = Some("fallback primary link".into());
        } else if let ParallelUploadSupport::Disabled(reason) = pool_parallel_support {
            parallel_fallback_reason = Some(reason);
        } else if !lease0.meta.supports_parallel_upload {
            let banner = if lease0.meta.remote_banner.is_empty() {
                "unknown".to_owned()
            } else {
                lease0.meta.remote_banner.clone()
            };
            parallel_fallback_reason = Some(format!("banner not whitelisted: {banner}"));
        } else if req.max_workers_override == Some(1) {
            // 调用方显式限制单路时不记录降级告警.
        } else if desired_cap < 2
            || pool.config().max_conns < 2
            || (snap0.effective_max_conns < 2
                && snap0.download_busy_links == 0
                && snap0.draining_links == 0)
        {
            parallel_fallback_reason = Some("pool upload worker quota < 2".into());
        } else if !gate3_already_verified
            && !initial_scheduler
                .has_tail_aligned_probe(PARALLEL_UPLOAD_PAGE_ALIGN, initial_remote_size)
        {
            parallel_fallback_reason = Some("no aligned probe offset beyond remote size".into());
        } else {
            try_async_parallel = true;
        }
    }

    if let Some(reason) = &parallel_fallback_reason {
        report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .report_mut()
            .set_parallel_upload_fallback(reason.clone());
    }

    if !try_async_parallel {
        // 确定走单流: 直接按缺口整段顺序写入, 零额外分片切换开销.
        initial_scheduler = RangeScheduler::single_stream_from_resume(resume);
    }

    let worker_profile = if dedicated {
        WindowProfile::UploadDedicated
    } else {
        WindowProfile::UploadMain
    };

    let mut cur_lease0 = Some(lease0);
    let mut cur_handle0 = Some(handle0);
    let mut cur_try_parallel = try_async_parallel;
    let mut cur_scheduler = initial_scheduler;
    let mut workers_used = 1usize;
    let mut fatal_err: Option<Error> = None;
    let mut close_err: Option<Error> = None;
    let mut last_net_err: Option<Error> = None;
    let mut remote_dirty_abort = false;
    let mut retained_commit_lease: Option<ChannelLease> = None;
    let final_scheduler: Arc<Mutex<RangeScheduler>>;
    let final_per_worker_max: Arc<AtomicUsize>;

    // 最多两轮: 第 1 轮零等待起步并后台异步门控 3 扩路; 若门控 3 测出隔离句柄 (`FallbackReset`),
    // 先完整停住 Worker 0 并关闭 handle0/handle1, 再以 CREAT|WRITE|TRUNC 重开进入第 2 轮干净单流重写.
    loop {
        let Some(lease0) = cur_lease0.take() else {
            let err = TransferFailure::retryable("缺少上传初始通道租约").into();
            if last_net_err.is_none() {
                last_net_err = Some(err);
            }
            final_scheduler = Arc::new(Mutex::new(cur_scheduler));
            final_per_worker_max = Arc::new(AtomicUsize::new(0));
            break;
        };
        let Some(handle0) = cur_handle0.take() else {
            let err = TransferFailure::retryable("缺少上传初始远端句柄").into();
            if last_net_err.is_none() {
                last_net_err = Some(err);
            }
            retained_commit_lease = Some(lease0);
            final_scheduler = Arc::new(Mutex::new(cur_scheduler));
            final_per_worker_max = Arc::new(AtomicUsize::new(0));
            break;
        };

        let handle0_arc = Arc::new(handle0);
        let link0_id = lease0.link_id();
        let scheduler = Arc::new(Mutex::new(cur_scheduler));
        let sched_notify = Arc::new(Notify::new());
        let worker_cancel = cancel.child_token();

        let session_acked = Arc::new(AtomicU64::new(0));
        let session_queued = Arc::new(AtomicU64::new(0));
        let active_inflight = Arc::new(AtomicUsize::new(0));
        let started_workers = Arc::new(AtomicUsize::new(0));
        let per_worker_max_window = Arc::new(AtomicUsize::new(0));
        let active_sftps = ActiveSftpRegistry::new();
        let gate3_remote_dirty = Arc::new(AtomicBool::new(false));
        let soft_reset = Arc::new(AtomicBool::new(false));
        let gate3_verified_flag = Arc::new(AtomicBool::new(gate3_verified_this_run));

        let ctx = Arc::new(UploadWorkerCtx {
            part_path: part_path.clone(),
            profile: worker_profile,
            session_target: total.saturating_sub(resumed_bytes),
            parallel_align: cur_try_parallel,
            data_start,
            outer_cancel: cancel.clone(),
            soft_reset: Arc::clone(&soft_reset),
            gate3_verified: Arc::clone(&gate3_verified_flag),
            first_queued_recorded: AtomicBool::new(false),
            tcp_cp5_recorded: AtomicBool::new(false),
            tcp_cp25_recorded: AtomicBool::new(false),
            scheduler: Arc::clone(&scheduler),
            sched_notify: Arc::clone(&sched_notify),
            local_client: local_client.clone(),
            progress: Arc::clone(&progress),
            report_state: Arc::clone(&report_state),
            write_stats_trackers: Arc::clone(&write_stats_trackers),
            session_acked: Arc::clone(&session_acked),
            session_queued: Arc::clone(&session_queued),
            active_inflight: Arc::clone(&active_inflight),
            started_workers: Arc::clone(&started_workers),
            per_worker_max_window: Arc::clone(&per_worker_max_window),
            inflight_semaphore: req.inflight_semaphore.clone(),
        });

        // 后台异步扩路与门控 3: 先排入任务队列以零延迟并跑, 绝不阻塞 Worker 0 在 t = 0.00s 发第 1 块.
        let (expand_tx, mut expand_rx) = mpsc::channel::<UploadExpandEvent>(8);
        let expand_cancel = worker_cancel.child_token();
        let mut expander: Option<tokio::task::JoinHandle<()>> = if cur_try_parallel {
            let exp_pool = pool.clone();
            let exp_lease0_sftp = lease0.sftp.clone();
            let exp_handle0 = Arc::clone(&handle0_arc);
            let exp_part_path = part_path.clone();
            let exp_sched = Arc::clone(&scheduler);
            let exp_notify = Arc::clone(&sched_notify);
            let exp_local = local_client.clone();
            let exp_cancel = expand_cancel.clone();
            let exp_dirty = Arc::clone(&gate3_remote_dirty);
            let exp_gate3_verified = gate3_verified_this_run;
            Some(tokio::spawn(async move {
                run_upload_expander(
                    exp_pool,
                    exp_lease0_sftp,
                    exp_handle0,
                    link0_id,
                    exp_part_path,
                    initial_remote_size,
                    desired_cap,
                    exp_gate3_verified,
                    exp_sched,
                    exp_notify,
                    exp_local,
                    exp_cancel,
                    exp_dirty,
                    expand_tx,
                )
                .await;
            }))
        } else {
            drop(expand_tx);
            None
        };

        let mut workers: tokio::task::JoinSet<UploadWorkerExit> = tokio::task::JoinSet::new();
        workers_used = 1;

        // 零等待起步: 立即启动 Worker 0 开传第 0 片.
        {
            let w_ctx = Arc::clone(&ctx);
            let w_cancel = worker_cancel.clone();
            let w_handle0 = Arc::clone(&handle0_arc);
            let guard0 = active_sftps.register(lease0.sftp.clone());
            workers.spawn(async move {
                run_upload_worker(
                    w_ctx,
                    lease0,
                    guard0,
                    Some((w_handle0, base_rtt)),
                    None,
                    w_cancel,
                )
                .await
            });
        }

        let mut expand_open = expander.is_some();
        let mut cancel_notified = false;
        let mut cancel_abort_armed = false;
        let cancel_abort_sleep = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(cancel_abort_sleep);
        let mut outer_cancel_rx = cancel.subscribe();
        let mut reset_reason: Option<String> = None;
        let mut reusable_lease0: Option<ChannelLease> = None;

        while !workers.is_empty() {
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut outer_cancel_rx), if !cancel_notified => {
                    cancel_notified = true;
                    expand_open = false;
                    local_worker.signal_stop();
                    worker_cancel.cancel();
                    sched_notify.notify_waiters();
                    // 先给存活 worker 500ms 正常关闭远端句柄避免句柄泄漏; 超时再强行中止卡死通道.
                    cancel_abort_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_millis(500));
                    cancel_abort_armed = true;
                }
                _ = &mut cancel_abort_sleep, if cancel_abort_armed => {
                    cancel_abort_armed = false;
                    active_sftps.abort_all();
                }
                maybe_ev = expand_rx.recv(), if expand_open => {
                    match maybe_ev {
                        Some(UploadExpandEvent::Gate3Passed {
                            lease1,
                            handle1,
                            probe_seg,
                            next_start,
                            probe_len,
                            worker1_rtt,
                        }) => {
                            pool.mark_parallel_upload_verified();
                            gate3_verified_this_run = true;
                            gate3_verified_flag.store(true, Ordering::Release);
                            if worker_cancel.is_cancelled() || cancel.is_cancelled() || reset_reason.is_some() {
                                close_handle_or_mark_unhealthy(&lease1, &handle1).await;
                                drop(lease1);
                            } else {
                                workers_used += 1;
                                let guard1 = active_sftps.register(lease1.sftp.clone());
                                write_stats_trackers
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push((
                                        lease1.meta.write_stats.clone(),
                                        lease1.meta.write_stats.snapshot(),
                                    ));
                                // 零浪费字节: 探针写入的真实内容块立刻计入进度与遥测里程碑.
                                progress.add_bytes(probe_len);
                                let total_acked = session_acked
                                    .fetch_add(probe_len, Ordering::AcqRel)
                                    .saturating_add(probe_len);
                                let total_queued = session_queued
                                    .fetch_add(probe_len, Ordering::AcqRel)
                                    .saturating_add(probe_len);
                                ctx.first_queued_recorded.store(true, Ordering::Release);
                                {
                                    let elapsed = data_start.elapsed();
                                    let delta = collect_write_metrics_delta(&write_stats_trackers);
                                    let cur_in = active_inflight.load(Ordering::Relaxed).max(1);
                                    let mut g = report_state
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    g.report_mut().record_first_queued(elapsed);
                                    g.report_mut().record_ack_progress(
                                        total_acked,
                                        total_queued,
                                        elapsed,
                                        cur_in,
                                        Some(&delta),
                                    );
                                    if g.report().milestones.pct_5.is_some() {
                                        ctx.tcp_cp5_recorded.store(true, Ordering::Release);
                                    }
                                    if g.report().milestones.pct_25.is_some() {
                                        ctx.tcp_cp25_recorded.store(true, Ordering::Release);
                                    }
                                }
                                if next_start >= probe_seg.end() {
                                    scheduler
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .complete(probe_seg.start());
                                    sched_notify.notify_waiters();
                                } else {
                                    scheduler
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .advance_upload_reserved(probe_seg.start(), next_start);
                                }
                                let initial_work =
                                    (next_start < probe_seg.end()).then_some((probe_seg, next_start));
                                let w_ctx = Arc::clone(&ctx);
                                let w_cancel = worker_cancel.clone();
                                workers.spawn(async move {
                                    run_upload_worker(
                                        w_ctx,
                                        lease1,
                                        guard1,
                                        Some((Arc::new(handle1), worker1_rtt)),
                                        initial_work,
                                        w_cancel,
                                    )
                                    .await
                                });
                            }
                        }
                        Some(UploadExpandEvent::AuxWorker(aux_lease)) => {
                            let need = !worker_cancel.is_cancelled()
                                && reset_reason.is_none()
                                && scheduler
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .pending_count()
                                    >= 1;
                            if need {
                                workers_used += 1;
                                let aux_guard = active_sftps.register(aux_lease.sftp.clone());
                                write_stats_trackers
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push((
                                        aux_lease.meta.write_stats.clone(),
                                        aux_lease.meta.write_stats.snapshot(),
                                    ));
                                let w_ctx = Arc::clone(&ctx);
                                let w_cancel = worker_cancel.clone();
                                workers.spawn(async move {
                                    run_upload_worker(
                                        w_ctx, aux_lease, aux_guard, None, None, w_cancel,
                                    )
                                    .await
                                });
                            } else {
                                drop(aux_lease);
                            }
                        }
                        Some(UploadExpandEvent::FallbackSoft { reason }) => {
                            expand_open = false;
                            if parallel_fallback_reason.is_none() {
                                parallel_fallback_reason = Some(reason.clone());
                                report_state
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .report_mut()
                                    .set_parallel_upload_fallback(reason);
                            }
                        }
                        Some(UploadExpandEvent::FallbackReset { reason }) => {
                            // 门控 3 测出隔离句柄且 handle1 已安全关闭: 置 soft_reset 软停 Worker 0
                            // (以 CLOSE_HANDLE_OK_TIMEOUT 排空关闭 handle0, 不中止 SFTP/不关预读线程),
                            // 待确认 handle0 100% 关闭成功后再进入第 2 轮 CREAT|WRITE|TRUNC 单流重传.
                            expand_open = false;
                            if reset_reason.is_none() {
                                reset_reason = Some(reason);
                            }
                            soft_reset.store(true, Ordering::Release);
                            worker_cancel.cancel();
                            sched_notify.notify_waiters();
                        }
                        Some(UploadExpandEvent::Error { err, remote_dirty }) => {
                            expand_open = false;
                            if remote_dirty {
                                remote_dirty_abort = true;
                            }
                            if !is_transfer_cancelled(&err) {
                                if is_transfer_retryable(&err) {
                                    if last_net_err.is_none() {
                                        last_net_err = Some(err);
                                    }
                                    if remote_dirty {
                                        worker_cancel.cancel();
                                        sched_notify.notify_waiters();
                                    }
                                } else {
                                    if fatal_err.is_none() {
                                        fatal_err = Some(err);
                                    }
                                    worker_cancel.cancel();
                                    sched_notify.notify_waiters();
                                    active_sftps.abort_all();
                                }
                            }
                        }
                        None => expand_open = false,
                    }
                }
                joined = workers.join_next() => {
                    match joined {
                        Some(Ok(UploadWorkerExit::Done(lease))) => {
                            if reset_reason.is_some() {
                                if reusable_lease0.is_none() && !lease.sftp.is_closed() {
                                    reusable_lease0 = Some(lease);
                                }
                            } else if retained_commit_lease.is_none() && !lease.sftp.is_closed() {
                                retained_commit_lease = Some(lease);
                            }
                        }
                        Some(Ok(UploadWorkerExit::Cancelled)) => {}
                        Some(Ok(UploadWorkerExit::NetError(err))) => {
                            last_net_err = Some(err);
                            sched_notify.notify_waiters();
                        }
                        Some(Ok(UploadWorkerExit::CloseError(err))) => {
                            if close_err.is_none() {
                                close_err = Some(err);
                            }
                            expand_open = false;
                            sched_notify.notify_waiters();
                        }
                        Some(Ok(UploadWorkerExit::AuxOpenRejected(err))) => {
                            // 辅助并发句柄 open(WRITE) 被远端明确拒绝 (如跨挂载点文件锁/FUSE/对象存储不允许并发写打开):
                            // 仅停止继续扩路并让已打开的 Worker 0 (或其余健康并发路) 无损收尾, 绝不连坐中止整文件上传.
                            // 写阶段明确报错 (如磁盘满/配额耗尽) 仍走 UploadWorkerExit::Fatal 立即中止.
                            expand_cancel.cancel();
                            expand_open = false;
                            while let Ok(ev) = expand_rx.try_recv() {
                                if let UploadExpandEvent::AuxWorker(aux_lease) = ev {
                                    drop(aux_lease);
                                }
                            }
                            workers_used = workers_used.saturating_sub(1).max(1);
                            if workers_used == 1 && parallel_fallback_reason.is_none() {
                                let reason = format!("aux concurrent open rejected: {err:#}");
                                parallel_fallback_reason = Some(reason.clone());
                                report_state
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .report_mut()
                                    .set_parallel_upload_fallback(reason);
                            }
                            sched_notify.notify_waiters();
                        }
                        Some(Ok(UploadWorkerExit::Fatal(err))) => {
                            if fatal_err.is_none() {
                                fatal_err = Some(err);
                            }
                            expand_open = false;
                            worker_cancel.cancel();
                            sched_notify.notify_waiters();
                            active_sftps.abort_all();
                        }
                        Some(Err(join_err)) => {
                            if fatal_err.is_none() {
                                fatal_err = Some(Error::from(join_err).context("上传工作任务异常"));
                            }
                            expand_open = false;
                            worker_cancel.cancel();
                            sched_notify.notify_waiters();
                            active_sftps.abort_all();
                        }
                        None => break,
                    }
                }
            }
        }

        // 排干扩路通道中已送达但尚未消费的事件 (防止快速单流结束时漏记降级原因或泄漏 handle1).
        while let Ok(ev) = expand_rx.try_recv() {
            match ev {
                UploadExpandEvent::Gate3Passed { lease1, handle1, .. } => {
                    pool.mark_parallel_upload_verified();
                    gate3_verified_this_run = true;
                    close_handle_or_mark_unhealthy(&lease1, &handle1).await;
                    drop(lease1);
                }
                UploadExpandEvent::AuxWorker(aux_lease) => drop(aux_lease),
                UploadExpandEvent::FallbackSoft { reason } => {
                    if parallel_fallback_reason.is_none() && reset_reason.is_none() {
                        parallel_fallback_reason = Some(reason.clone());
                        report_state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .report_mut()
                            .set_parallel_upload_fallback(reason);
                    }
                }
                UploadExpandEvent::FallbackReset { reason } => {
                    if reset_reason.is_none() {
                        reset_reason = Some(reason);
                    }
                }
                UploadExpandEvent::Error { err, remote_dirty } => {
                    if remote_dirty {
                        remote_dirty_abort = true;
                    }
                    if !is_transfer_cancelled(&err) {
                        if is_transfer_retryable(&err) {
                            if last_net_err.is_none() {
                                last_net_err = Some(err);
                            }
                        } else if fatal_err.is_none() {
                            fatal_err = Some(err);
                        }
                    }
                }
            }
        }

        worker_cancel.cancel();
        drop(expand_rx);
        if let Some(mut exp) = expander.take() {
            tokio::select! {
                _ = &mut exp => {}
                _ = tokio::time::sleep(CLOSE_HANDLE_ERR_TIMEOUT + Duration::from_secs(1)) => {
                    exp.abort();
                    let _ = exp.await;
                }
            }
        }
        drop(ctx);

        // 若后台门控 3 测出隔离句柄且未触发外部取消/致命错误:
        // 严格核验 handle0 与 handle1 均已确认关闭成功 (无 close_err/last_net_err/remote_dirty_abort 且归还健康 lease0),
        // 严禁在旧句柄未关净或租约不健康时进入第 2 轮 CREAT|WRITE|TRUNC!
        if let Some(reason) = reset_reason.take()
            && !cancel.is_cancelled()
            && fatal_err.is_none()
        {
            if close_err.is_some() || last_net_err.is_some() || remote_dirty_abort {
                remote_dirty_abort = true;
                final_scheduler = scheduler;
                final_per_worker_max = per_worker_max_window;
                break;
            }
            let Some(next_lease) = reusable_lease0.take().filter(|l| !l.sftp.is_closed()) else {
                remote_dirty_abort = true;
                if last_net_err.is_none() {
                    last_net_err = Some(
                        TransferFailure::retryable("并行上传降级重置时未确认主句柄安全关闭").into(),
                    );
                }
                final_scheduler = scheduler;
                final_per_worker_max = per_worker_max_window;
                break;
            };
            parallel_fallback_reason = Some(reason.clone());
            let flags = SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::TRUNC;
            let reopened = match timed_cancel(
                CONTROL_OP_TIMEOUT,
                &cancel,
                next_lease.sftp.open(&part_path, flags, SftpAttrs::default()),
            )
            .await
            {
                Ok((h, _)) => h,
                Err(err) => {
                    remote_dirty_abort = true;
                    if !is_transfer_cancelled(&err) {
                        if is_transfer_retryable(&err) {
                            next_lease.mark_link_suspect();
                            last_net_err = Some(err.context("并行上传降级单流时重开远端临时文件失败"));
                        } else {
                            fatal_err = Some(err.context("并行上传降级单流时重开远端临时文件失败"));
                        }
                    }
                    retained_commit_lease = Some(next_lease);
                    final_scheduler = scheduler;
                    final_per_worker_max = per_worker_max_window;
                    break;
                }
            };
            resume.reset();
            resume.total_size = total;
            resume.source_mtime = local_mtime;
            gate3_verified_this_run = false;
            resumed_bytes = 0;
            progress.set_resume_offset(0);
            {
                let mut g = report_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let r = g.report_mut();
                r.reset_transfer_progress(0);
                r.set_parallel_upload_fallback(reason);
            }
            {
                let mut trackers = write_stats_trackers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                trackers.clear();
                trackers.push((
                    next_lease.meta.write_stats.clone(),
                    next_lease.meta.write_stats.snapshot(),
                ));
            }
            cur_lease0 = Some(next_lease);
            cur_handle0 = Some(reopened);
            cur_try_parallel = false;
            cur_scheduler = RangeScheduler::single_stream_from_resume(resume);
            close_err = None;
            last_net_err = None;
            remote_dirty_abort = false;
            continue;
        }

        if gate3_remote_dirty.load(Ordering::Acquire) {
            remote_dirty_abort = true;
        }
        final_scheduler = scheduler;
        final_per_worker_max = per_worker_max_window;
        break;
    }

    let all_complete = !cancel.is_cancelled()
        && fatal_err.is_none()
        && close_err.is_none()
        && !remote_dirty_abort
        && final_scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_complete();

    // 全部 worker 完成后校验源文件未在上传期间被修改, 随后释放全部客户端克隆并同步 join LocalFileWorker.
    let size_verify_res = if all_complete {
        local_client.verify_length(total).await
    } else {
        Ok(())
    };
    drop(local_client);
    let _ = local_worker.finish(false).await;

    // 同步确认区间回 TransferResume, 并刷新最终连接池与多路总窗口上限/Windows SO_SNDBUF 遥测.
    if remote_dirty_abort {
        resume.reset();
        resume.total_size = total;
        resume.source_mtime = local_mtime;
    } else {
        let sched = final_scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        resume.total_size = total;
        resume.source_mtime = local_mtime;
        resume.completed = sched.completed_ranges().clone();
        resume.parallel_upload_verified = gate3_verified_this_run;
    }
    let final_metrics = collect_write_metrics_delta(&write_stats_trackers);
    let snap_end = pool.snapshot();
    {
        let mut g = report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let r = g.report_mut();
        r.set_link(
            dedicated,
            lease0_route_from_snap(&snap_end, r.route_label),
            snap_end.active_links,
        );
        r.set_segment_workers(workers_used);
        let per_worker_max = final_per_worker_max.load(Ordering::Relaxed);
        if per_worker_max > 0 {
            r.record_window(0, per_worker_max.saturating_mul(workers_used));
        }
        r.apply_write_metrics(&final_metrics);
        r.transferred_bytes = resume.completed_bytes().saturating_sub(resumed_bytes);
    }

    if cancel.is_cancelled() {
        let _ = cleanup_remote_after_failure(pool, &part_owner, retained_commit_lease.as_ref()).await;
        report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .publish_with_outcome(TransferOutcome::Cancelled);
        return Err(TransferFailure::cancelled().into());
    }

    if let Err(err) = size_verify_res {
        let _ = cleanup_remote_after_failure(pool, &part_owner, retained_commit_lease.as_ref()).await;
        report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .publish_with_outcome(TransferOutcome::Interrupted);
        return Err(err);
    }

    if let Some(err) = fatal_err {
        let keep = (is_transfer_retryable(&err) || is_pool_retired(&err)) && resume.has_progress();
        finalize_upload_failure(
            pool,
            &part_owner,
            retained_commit_lease.as_ref(),
            &report_state,
            &err,
            keep,
            false,
        )
        .await;
        return Err(err);
    }

    if !all_complete {
        let err = close_err.or(last_net_err).unwrap_or_else(|| {
            let reason = final_scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .abort_reason()
                .unwrap_or("上传数据不完整")
                .to_owned();
            TransferFailure::retryable(reason).into()
        });
        let keep = (is_transfer_retryable(&err) || is_pool_retired(&err)) && resume.has_progress();
        finalize_upload_failure(
            pool,
            &part_owner,
            retained_commit_lease.as_ref(),
            &report_state,
            &err,
            keep,
            false,
        )
        .await;
        return Err(err);
    }

    // 7. 门控 4: 全员句柄均已关闭后, 仅通过持有中的通道租约执行 stat(part_path) 长度强校验 + 权限同步 + 原子改名.
    let commit_sftp: Arc<dyn SftpClient> = if let Some(lease) = retained_commit_lease
        .as_ref()
        .filter(|l| !l.sftp.is_closed())
    {
        lease.sftp.clone()
    } else {
        drop(retained_commit_lease.take());
        match pool
            .acquire_channel(TransferLane::Upload, &cancel.subscribe())
            .await
        {
            Ok(fresh) => {
                let sftp = fresh.sftp.clone();
                retained_commit_lease = Some(fresh);
                sftp
            }
            Err(err) => {
                let keep = is_transfer_retryable(&err) || is_pool_retired(&err);
                finalize_upload_failure(pool, &part_owner, None, &report_state, &err, keep, false)
                    .await;
                return Err(err);
            }
        }
    };

    if let Err(err) = commit_upload_with_options(
        commit_sftp.as_ref(),
        &part_path,
        &req.remote_path,
        total,
        preserve_perms,
        req.overwrite,
    )
    .await
    {
        let keep = is_transfer_commit_uncertain(&err)
            || is_transfer_retryable(&err)
            || is_pool_retired(&err);
        let suspect = is_transfer_commit_uncertain(&err) || is_transfer_retryable(&err);
        finalize_upload_failure(
            pool,
            &part_owner,
            retained_commit_lease.as_ref(),
            &report_state,
            &err,
            keep,
            suspect,
        )
        .await;
        return Err(err);
    }

    part_owner.mark_committed();
    progress.mark_committed(total);
    let final_report = {
        let mut g = report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.publish_completed();
        g.report().clone()
    };

    Ok(UploadOutcome {
        total_bytes: total,
        resumed_bytes,
        transferred_bytes: total.saturating_sub(resumed_bytes),
        workers_used,
        parallel_fallback_reason,
        report: final_report,
    })
}

enum UploadExpandEvent {
    Gate3Passed {
        lease1: ChannelLease,
        handle1: SftpHandle,
        probe_seg: SegmentTask,
        next_start: u64,
        probe_len: u64,
        worker1_rtt: Duration,
    },
    AuxWorker(ChannelLease),
    FallbackSoft {
        reason: String,
    },
    FallbackReset {
        reason: String,
    },
    Error {
        err: Error,
        remote_dirty: bool,
    },
}

/// 后台异步上传扩路协程:
/// 1. 遇 `NoDistinctLink` 或对向下载占池时通过 `wait_for_pool_change` 动态等待释放并重试, 根治撞下载永久锁死单流;
/// 2. 拿到第 2 条连接后从队列尾部领取最后一个页对齐分片执行零假阳性门控 3 探针 (`fstat(&handle0)`);
/// 3. 门控 3 通过后立刻拉起 Worker 1 并按连接池配额动态扩至最多 `PARALLEL_UPLOAD_MAX_WORKERS` (4) 路.
#[allow(clippy::too_many_arguments)]
async fn run_upload_expander(
    pool: TransferPool,
    lease0_sftp: Arc<dyn SftpClient>,
    handle0: Arc<SftpHandle>,
    link0_id: u64,
    part_path: String,
    initial_remote_size: u64,
    desired_cap: usize,
    initial_gate3_passed: bool,
    scheduler: Arc<Mutex<RangeScheduler>>,
    sched_notify: Arc<Notify>,
    local_client: LocalFileClient,
    cancel: CancellationToken,
    remote_dirty_flag: Arc<AtomicBool>,
    expand_tx: mpsc::Sender<UploadExpandEvent>,
) {
    let mut used_links = vec![link0_id];
    let mut gate3_passed = initial_gate3_passed;
    let cancel_rx = cancel.subscribe();

    while used_links.len() < desired_cap {
        if cancel.is_cancelled() {
            break;
        }
        let pending = scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending_count();
        if pending < 2 {
            break;
        }

        let snap = pool.snapshot();
        let current_cap = snap.max_upload_workers.min(desired_cap);
        if used_links.len() >= current_cap {
            let ceiling = pool
                .config()
                .single_dir_max_conns
                .min(snap.effective_max_conns)
                .min(desired_cap);
            let may_grow = used_links.len() < ceiling
                && (snap.download_busy_links > 0 || snap.draining_links > 0);
            if !may_grow {
                if !gate3_passed {
                    let _ = expand_tx
                        .send(UploadExpandEvent::FallbackSoft {
                            reason: "pool upload worker quota < 2".into(),
                        })
                        .await;
                }
                break;
            }
            if !pool
                .wait_for_pool_change(&cancel_rx, Duration::from_secs(1))
                .await
            {
                break;
            }
            continue;
        }

        match pool
            .acquire_distinct_channel(TransferLane::Upload, &used_links, &cancel_rx)
            .await
        {
            Ok(aux_lease) => {
                if !aux_lease.meta.supports_parallel_upload {
                    if !gate3_passed {
                        let _ = expand_tx
                            .send(UploadExpandEvent::FallbackSoft {
                                reason: format!(
                                    "aux link banner not whitelisted: {}",
                                    aux_lease.meta.remote_banner
                                ),
                            })
                            .await;
                    }
                    break;
                }

                if !gate3_passed {
                    let link1_id = aux_lease.link_id();
                    let ev = run_async_gate3_probe(
                        &pool,
                        &lease0_sftp,
                        &handle0,
                        link0_id,
                        aux_lease,
                        &part_path,
                        initial_remote_size,
                        &scheduler,
                        &sched_notify,
                        &local_client,
                        &cancel,
                        &remote_dirty_flag,
                    )
                    .await;
                    let Some(ev) = ev else {
                        break;
                    };
                    let passed = matches!(ev, UploadExpandEvent::Gate3Passed { .. });
                    if passed {
                        gate3_passed = true;
                        used_links.push(link1_id);
                    }
                    if let Err(mpsc::error::SendError(unsent)) = expand_tx.send(ev).await {
                        if let UploadExpandEvent::Gate3Passed {
                            lease1, handle1, ..
                        } = unsent
                        {
                            close_handle_or_mark_unhealthy(&lease1, &handle1).await;
                            drop(lease1);
                        }
                        break;
                    }
                    if !passed {
                        break;
                    }
                } else {
                    used_links.push(aux_lease.link_id());
                    if expand_tx
                        .send(UploadExpandEvent::AuxWorker(aux_lease))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Err(err) if is_pool_cancelled(&err) => break,
            Err(err) if is_no_distinct_link(&err) => {
                let pending_now = scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pending_count();
                let snap = pool.snapshot();
                let ceiling = pool
                    .config()
                    .single_dir_max_conns
                    .min(snap.effective_max_conns)
                    .min(desired_cap);
                let may_grow = used_links.len() < ceiling
                    && (snap.download_busy_links > 0
                        || snap.draining_links > 0
                        || snap.expanding
                        || snap.active_links < snap.effective_max_conns);
                if pending_now < 2 || !may_grow {
                    if !gate3_passed && !may_grow {
                        let _ = expand_tx
                            .send(UploadExpandEvent::FallbackSoft {
                                reason: format!("distinct channel unavailable: {err:#}"),
                            })
                            .await;
                    }
                    break;
                }
                if !pool
                    .wait_for_pool_change(&cancel_rx, Duration::from_secs(1))
                    .await
                {
                    break;
                }
            }
            Err(err) => {
                if !gate3_passed {
                    let _ = expand_tx
                        .send(UploadExpandEvent::FallbackSoft {
                            reason: format!("distinct channel unavailable: {err:#}"),
                        })
                        .await;
                }
                break;
            }
        }
    }
}

/// 异步门控 3 尾片一致性探针:
/// 从队尾领取最后一个 `>= max(256 KiB, initial_remote_size, highest_dispatched_end)` 的页对齐分片,
/// Worker 1 仅以 `WRITE` 打开写入真实源文件块, 随后由 `lease0_sftp.fstat(&handle0)` 核验长度增长.
#[allow(clippy::too_many_arguments)]
async fn run_async_gate3_probe(
    pool: &TransferPool,
    lease0_sftp: &Arc<dyn SftpClient>,
    handle0: &Arc<SftpHandle>,
    link0_id: u64,
    lease1: ChannelLease,
    part_path: &str,
    initial_remote_size: u64,
    scheduler: &Arc<Mutex<RangeScheduler>>,
    sched_notify: &Arc<Notify>,
    local_client: &LocalFileClient,
    cancel: &CancellationToken,
    remote_dirty_flag: &Arc<AtomicBool>,
) -> Option<UploadExpandEvent> {
    let Some(probe_seg) = scheduler
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .claim_tail_aligned_probe(PARALLEL_UPLOAD_PAGE_ALIGN, initial_remote_size)
    else {
        drop(lease1);
        return if initial_remote_size > 0 {
            Some(UploadExpandEvent::FallbackSoft {
                reason: "no aligned probe offset beyond remote size".into(),
            })
        } else {
            None
        };
    };

    // Worker 1 严格仅以 WRITE 打开 (不带 CREAT / TRUNC / APPEND).
    let (handle1, open1_rtt) = match timed_cancel(
        CONTROL_OP_TIMEOUT,
        cancel,
        lease1
            .sftp
            .open(part_path, SftpOpenFlags::WRITE, SftpAttrs::default()),
    )
    .await
    {
        Ok(v) => v,
        Err(err) if is_transfer_cancelled(&err) => {
            scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .return_unstarted(probe_seg.start());
            sched_notify.notify_waiters();
            return None;
        }
        Err(err) => {
            scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .return_unstarted(probe_seg.start());
            sched_notify.notify_waiters();
            let reason = format!("concurrent open rejected: {err:#}");
            if is_transfer_retryable(&err) {
                lease1.mark_link_suspect();
            } else {
                pool.disable_parallel_upload(reason.clone());
            }
            return Some(UploadExpandEvent::FallbackSoft { reason });
        }
    };

    // 读取探针偏移处的真实源文件内容块 (零浪费字节); 失败或取消前必须先关闭 handle1.
    let w1_chunk = negotiated_chunk_for(TransferDirection::Upload, &lease1.sftp.limits());
    let probe_len = (probe_seg.len() as usize).min(w1_chunk);
    let probe_offset = probe_seg.start();
    let probe_bytes = match local_client
        .read_chunk(probe_offset, probe_len, cancel)
        .await
    {
        Ok(bytes) => bytes,
        Err(err) => {
            if !close_handle_quick(lease1.sftp.as_ref(), &handle1).await {
                lease1.mark_unhealthy();
            }
            scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .return_unstarted(probe_seg.start());
            sched_notify.notify_waiters();
            return if is_transfer_cancelled(&err) {
                None
            } else {
                Some(UploadExpandEvent::Error {
                    err,
                    remote_dirty: false,
                })
            };
        }
    };

    // 一旦 Worker 1 发起写入, 远端临时文件进入脏写待验态; 若探针未通过必须截断重开防止隔离句柄覆写损坏前缀.
    remote_dirty_flag.store(true, Ordering::Release);
    let write1_rtt = match timed_cancel(
        CONTROL_OP_TIMEOUT,
        cancel,
        lease1.sftp.write(&handle1, probe_offset, probe_bytes),
    )
    .await
    {
        Ok(((), rtt)) => rtt,
        Err(err) if is_transfer_cancelled(&err) => {
            if !close_handle_quick(lease1.sftp.as_ref(), &handle1).await {
                lease1.mark_unhealthy();
            }
            scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .return_unstarted(probe_seg.start());
            sched_notify.notify_waiters();
            return None;
        }
        Err(err) => {
            let reason = format!("probe write failed: {err:#}");
            if is_transfer_retryable(&err) {
                lease1.mark_link_suspect();
            } else {
                pool.disable_parallel_upload(reason.clone());
            }
            // 保持 probe_seg 在 inflight 中直至主循环停止 Worker 0, 杜绝误提交;
            // 必须确认 handle1 安全关闭后才允许发 FallbackReset, 否则置 remote_dirty 返回可重试错误.
            return close_probe_handle_for_reset(lease1, &handle1, cancel, reason).await;
        }
    };

    // 核心跨句柄一致性核验: 通过共享的 lease0_sftp + Arc<SftpHandle> 执行 fstat, 验证长度已推进到尾片偏移.
    let expected_min_size = probe_offset.saturating_add(probe_len as u64);
    let fstat_res = timed_cancel(
        CONTROL_OP_TIMEOUT,
        cancel,
        lease0_sftp.fstat(handle0.as_ref()),
    )
    .await;
    match fstat_res {
        Ok((attrs, _)) if attrs.size.is_some_and(|sz| sz >= expected_min_size) => {
            remote_dirty_flag.store(false, Ordering::Release);
            let probe_len_u64 = probe_len as u64;
            let next_start = probe_offset.saturating_add(probe_len_u64);
            Some(UploadExpandEvent::Gate3Passed {
                lease1,
                handle1,
                probe_seg,
                next_start,
                probe_len: probe_len_u64,
                worker1_rtt: open1_rtt.min(write1_rtt),
            })
        }
        Ok(_) => {
            // 拦截云对象存储/隔离句柄网关: 记忆本池不支持并行上传, 先确认关净 handle1 并释放 lease1, 再通知主循环停住 Worker 0 并 TRUNC 重开.
            let reason = "fstat probe mismatch (isolated writer handles)".to_owned();
            pool.disable_parallel_upload(reason.clone());
            close_probe_handle_for_reset(lease1, &handle1, cancel, reason).await
        }
        Err(err) if is_transfer_cancelled(&err) => {
            if !close_handle_quick(lease1.sftp.as_ref(), &handle1).await {
                lease1.mark_unhealthy();
            }
            scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .return_unstarted(probe_seg.start());
            sched_notify.notify_waiters();
            None
        }
        Err(err) if is_transfer_retryable(&err) => {
            if !close_handle_quick(lease1.sftp.as_ref(), &handle1).await {
                lease1.mark_unhealthy();
            }
            drop(lease1);
            pool.mark_link_suspect(link0_id);
            Some(UploadExpandEvent::Error {
                err: err.context("并行上传探针 fstat 失败"),
                remote_dirty: true,
            })
        }
        Err(err) => {
            let reason = format!("fstat probe rejected: {err:#}");
            pool.disable_parallel_upload(reason.clone());
            close_probe_handle_for_reset(lease1, &handle1, cancel, reason).await
        }
    }
}

/// 门控 3 降级重置前强制确认探针句柄 `handle1` 已关闭 (使用 `CLOSE_HANDLE_OK_TIMEOUT` 并响应取消):
/// 若关闭失败或超时, 标记连接不健康立即中止通道并禁止进入第 2 轮 `TRUNC`, 改为置 `remote_dirty` 返回可重试错误.
async fn close_probe_handle_for_reset(
    lease1: ChannelLease,
    handle1: &SftpHandle,
    cancel: &CancellationToken,
    reset_reason: String,
) -> Option<UploadExpandEvent> {
    match timed_cancel(
        CLOSE_HANDLE_OK_TIMEOUT,
        cancel,
        lease1.sftp.close_handle(handle1),
    )
    .await
    {
        Ok(((), _)) => {
            drop(lease1);
            Some(UploadExpandEvent::FallbackReset {
                reason: reset_reason,
            })
        }
        Err(err) => {
            lease1.mark_unhealthy();
            if is_transfer_retryable(&err) {
                lease1.mark_link_suspect();
            }
            drop(lease1);
            if is_transfer_cancelled(&err) {
                None
            } else {
                Some(UploadExpandEvent::Error {
                    err: TransferFailure::retryable(format!(
                        "并行上传降级关闭探针句柄失败: {err:#}"
                    ))
                    .into(),
                    remote_dirty: true,
                })
            }
        }
    }
}

enum UploadWorkerExit {
    Done(ChannelLease),
    Cancelled,
    NetError(Error),
    CloseError(Error),
    AuxOpenRejected(Error),
    Fatal(Error),
}

struct UploadWorkerCtx {
    part_path: String,
    profile: WindowProfile,
    session_target: u64,
    parallel_align: bool,
    data_start: Instant,
    outer_cancel: CancellationToken,
    soft_reset: Arc<AtomicBool>,
    gate3_verified: Arc<AtomicBool>,
    first_queued_recorded: AtomicBool,
    tcp_cp5_recorded: AtomicBool,
    tcp_cp25_recorded: AtomicBool,
    scheduler: Arc<Mutex<RangeScheduler>>,
    sched_notify: Arc<Notify>,
    local_client: LocalFileClient,
    progress: Arc<ProgressSink>,
    report_state: Arc<Mutex<TransferReportGuard>>,
    write_stats_trackers: Arc<Mutex<Vec<(Arc<TransferWriteStats>, WriteMetricsSnapshot)>>>,
    session_acked: Arc<AtomicU64>,
    session_queued: Arc<AtomicU64>,
    active_inflight: Arc<AtomicUsize>,
    started_workers: Arc<AtomicUsize>,
    per_worker_max_window: Arc<AtomicUsize>,
    inflight_semaphore: Option<Arc<Semaphore>>,
}

struct ActiveUploadSeg {
    seg_start: u64,
    seg_end: u64,
    next_offset: u64,
    reserved_end: u64,
    unconfirmed: BTreeSet<u64>,
    dispatched_any: bool,
    dispatch_done: bool,
}

impl ActiveUploadSeg {
    fn new(seg: SegmentTask, start_offset: u64) -> Self {
        Self {
            seg_start: seg.start(),
            seg_end: seg.end(),
            next_offset: start_offset,
            reserved_end: start_offset,
            unconfirmed: BTreeSet::new(),
            dispatched_any: start_offset > seg.start(),
            dispatch_done: start_offset >= seg.end(),
        }
    }

    fn confirmed_end(&self) -> u64 {
        self.unconfirmed.first().copied().unwrap_or(self.next_offset)
    }

    fn is_complete(&self) -> bool {
        self.dispatch_done && self.unconfirmed.is_empty()
    }
}

type BoxedWriteFut = Pin<Box<dyn Future<Output = Result<(u64, u64, u64), SftpError>> + Send>>;

async fn run_upload_worker(
    ctx: Arc<UploadWorkerCtx>,
    lease: ChannelLease,
    active_guard: ActiveSftpGuard,
    preset: Option<(Arc<SftpHandle>, Duration)>,
    mut initial_work: Option<(SegmentTask, u64)>,
    cancel: CancellationToken,
) -> UploadWorkerExit {
    // 保证函数任何路径退出或取消时 active_guard 严格先于 lease 析构, 避免归还池复用通道被误 abort.
    let lease = lease;
    let active_guard = active_guard;

    let (handle, base_rtt) = match preset {
        Some(p) => p,
        None => {
            match timed_cancel(
                CONTROL_OP_TIMEOUT,
                &cancel,
                lease
                    .sftp
                    .open(&ctx.part_path, SftpOpenFlags::WRITE, SftpAttrs::default()),
            )
            .await
            {
                Ok((h, rtt)) => (Arc::new(h), rtt),
                Err(err) => {
                    if is_transfer_cancelled(&err) {
                        return UploadWorkerExit::Cancelled;
                    }
                    if is_transfer_retryable(&err) {
                        lease.mark_link_suspect();
                        return UploadWorkerExit::NetError(err);
                    }
                    // 仅对辅助并发句柄 open(WRITE) 明确拒绝执行软降级 (不破坏通道健康度, 也不误伤写阶段真实 Fatal).
                    return UploadWorkerExit::AuxOpenRejected(err);
                }
            }
        }
    };

    let mut window = WindowController::new(ctx.profile, &lease.sftp.limits(), Some(base_rtt));
    {
        let per_worker_max = window.max_window();
        ctx.per_worker_max_window
            .fetch_max(per_worker_max, Ordering::Relaxed);
        let active_workers = ctx
            .started_workers
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let mut g = ctx
            .report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.report_mut()
            .record_window(0, per_worker_max.saturating_mul(active_workers));
    }

    let mut worker_err: Option<(Error, bool)> = None;
    let mut active_segs: VecDeque<ActiveUploadSeg> = VecDeque::with_capacity(2);
    let mut inflight: FuturesUnordered<BoxedWriteFut> = FuturesUnordered::new();
    let mut read_buf = Bytes::new();
    let mut read_buf_seg_start: u64 = 0;
    let mut read_buf_offset: u64 = 0;
    let mut worker_bytes: u64 = 0;
    let mut worker_started_at: Option<Instant> = None;
    let mut last_pool_report_at = Instant::now();
    let mut seg_err: Option<Error> = None;
    let reserve_align = if ctx.parallel_align {
        PARALLEL_UPLOAD_PAGE_ALIGN
    } else {
        1
    };

    if let Some((seg, start_offset)) = initial_work.take() {
        active_segs.push_back(ActiveUploadSeg::new(seg, start_offset));
    }

    let ack_timeout = tokio::time::sleep(TRANSFER_STALL_TIMEOUT);
    tokio::pin!(ack_timeout);

    'outer: loop {
        complete_finished_upload_segs(
            &ctx,
            &lease,
            &window,
            &mut active_segs,
            worker_bytes,
            worker_started_at,
            &mut last_pool_report_at,
        );

        if cancel.is_cancelled() {
            if !active_segs.is_empty() || !inflight.is_empty() {
                seg_err = Some(TransferFailure::cancelled().into());
            }
            break;
        }

        if active_segs.is_empty() {
            loop {
                let notified = ctx.sched_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let can_steal = ctx.gate3_verified.load(Ordering::Acquire)
                    && ctx.started_workers.load(Ordering::Relaxed) >= 2;
                let outcome = {
                    let mut sched = ctx
                        .scheduler
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    match sched.claim() {
                        ClaimOutcome::Segment(s) => ClaimOutcome::Segment(s),
                        ClaimOutcome::Done => ClaimOutcome::Done,
                        ClaimOutcome::Wait => {
                            if can_steal
                                && let Some(stolen) =
                                    sched.try_steal_upload_tail(PARALLEL_UPLOAD_PAGE_ALIGN)
                            {
                                ClaimOutcome::Segment(stolen)
                            } else {
                                ClaimOutcome::Wait
                            }
                        }
                    }
                };
                match outcome {
                    ClaimOutcome::Segment(s) => {
                        active_segs.push_back(ActiveUploadSeg::new(s, s.start()));
                        break;
                    }
                    ClaimOutcome::Done => break 'outer,
                    ClaimOutcome::Wait => {
                        let mut cancel_rx = cancel.subscribe();
                        tokio::select! {
                            biased;
                            _ = wait_cancelled(&mut cancel_rx) => break 'outer,
                            _ = &mut notified => {}
                        }
                    }
                }
            }
            continue;
        }

        // 跨分片无缝流水线: 当前片全部派发后不等待排空至 0, 在 `pending > 2` 时立即预领下一片并继续填满同一在途窗口.
        if active_segs.back().is_some_and(|s| s.dispatch_done) && active_segs.len() < 2 {
            let next_pf = ctx
                .scheduler
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .try_claim_prefetch();
            if let Some(pf) = next_pf {
                active_segs.push_back(ActiveUploadSeg::new(pf, pf.start()));
            }
        }

        let target = window.target_window(Instant::now(), false);
        let disp_state = active_segs
            .back()
            .filter(|s| !s.dispatch_done)
            .map(|s| (s.seg_start, s.next_offset, s.reserved_end));

        if let Some((disp_seg_start, disp_next, mut disp_reserved)) = disp_state
            && inflight.len() < target
        {
            // 在调度器锁内先预留待读/待派发区间, 保证 `read_buf` 与派发偏移严格不越界且与尾部窃取零重叠.
            if disp_next >= disp_reserved {
                let batch_want = LOCAL_READ_BATCH_BYTES.max(window.chunk_size() * 4) as u64;
                let reserved = ctx
                    .scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .reserve_upload_span(disp_seg_start, disp_next, batch_want, reserve_align);
                match reserved {
                    Some((new_res, cur_end)) => {
                        if let Some(seg) = active_segs.back_mut() {
                            seg.reserved_end = new_res;
                            seg.seg_end = cur_end;
                        }
                        disp_reserved = new_res;
                    }
                    None => {
                        if let Some(seg) = active_segs.back_mut() {
                            seg.dispatch_done = true;
                        }
                        continue;
                    }
                }
            }

            if read_buf.is_empty()
                || read_buf_seg_start != disp_seg_start
                || read_buf_offset != disp_next
            {
                let want_batch = (disp_reserved - disp_next)
                    .min(LOCAL_READ_BATCH_BYTES.max(window.chunk_size() * 4) as u64)
                    as usize;
                match ctx.local_client.read_chunk(disp_next, want_batch, &cancel).await {
                    Ok(batch) => {
                        read_buf = batch;
                        read_buf_seg_start = disp_seg_start;
                        read_buf_offset = disp_next;
                    }
                    Err(err) => {
                        seg_err = Some(err);
                        break;
                    }
                }
            }

            // 若存在会话级在途信号量, 优先先收已到达确认再排队获取名额, 避免饥饿.
            let permit = if let Some(sem) = &ctx.inflight_semaphore {
                let acquire_fut = sem.clone().acquire_owned();
                tokio::pin!(acquire_fut);
                let mut cancel_rx = cancel.subscribe();
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_cancelled(&mut cancel_rx) => {
                            seg_err = Some(TransferFailure::cancelled().into());
                            break None;
                        }
                        Some(done_res) = inflight.next(), if !inflight.is_empty() => {
                            if let Err(err) = process_upload_ack_batch(
                                &ctx,
                                &lease,
                                &mut window,
                                &mut active_segs,
                                &mut inflight,
                                done_res,
                                &mut worker_started_at,
                                &mut worker_bytes,
                                &mut last_pool_report_at,
                            )
                            .await
                            {
                                seg_err = Some(err);
                                break None;
                            }
                            ack_timeout
                                .as_mut()
                                .reset(tokio::time::Instant::now() + TRANSFER_STALL_TIMEOUT);
                        }
                        _ = &mut ack_timeout, if !inflight.is_empty() => {
                            seg_err = Some(TransferFailure::retryable("上传 60 秒未收到写入确认").into());
                            break None;
                        }
                        p = &mut acquire_fut => {
                            match p {
                                Ok(permit) => break Some(permit),
                                Err(_) => {
                                    seg_err = Some(TransferFailure::cancelled().into());
                                    break None;
                                }
                            }
                        }
                    }
                }
            } else {
                None
            };

            if seg_err.is_some() {
                break;
            }

            let take_len = read_buf
                .len()
                .min(window.chunk_size())
                .min((disp_reserved - disp_next) as usize);
            let chunk = read_buf.split_to(take_len);
            let chunk_offset = disp_next;
            read_buf_offset += take_len as u64;

            if let Some(seg) = active_segs.back_mut() {
                seg.next_offset += take_len as u64;
                seg.unconfirmed.insert(chunk_offset);
                seg.dispatched_any = true;
                if seg.next_offset >= seg.seg_end {
                    seg.dispatch_done = true;
                }
            }

            if inflight.is_empty() {
                ack_timeout
                    .as_mut()
                    .reset(tokio::time::Instant::now() + TRANSFER_STALL_TIMEOUT);
            }
            ctx.session_queued
                .fetch_add(take_len as u64, Ordering::Relaxed);
            let (slot_guard, _) = InflightSlotGuard::acquire(&ctx.active_inflight);
            if !ctx.first_queued_recorded.swap(true, Ordering::AcqRel) {
                let elapsed = ctx.data_start.elapsed();
                let mut g = ctx
                    .report_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                g.report_mut().record_first_queued(elapsed);
            }

            let sftp = lease.sftp.clone();
            let h = Arc::clone(&handle);
            let chunk_len = take_len as u64;
            let write_fut: BoxedWriteFut = Box::pin(async move {
                let _permit = permit;
                let _slot = slot_guard;
                let res = sftp.write(h.as_ref(), chunk_offset, chunk).await;
                res.map(|()| (disp_seg_start, chunk_offset, chunk_len))
            });
            // 直接推入 FuturesUnordered, 由真实任务 waker 驱动并发发送与确认, 避免 noop waker 泊锁.
            inflight.push(write_fut);
            window.record_inflight(inflight.len());
            continue;
        }

        if inflight.is_empty() {
            continue;
        }

        // 窗口已满或当前片与预领片均已派发完毕: 等待写入确认, 超时或取消.
        let mut cancel_rx = cancel.subscribe();
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                seg_err = Some(TransferFailure::cancelled().into());
                break;
            }
            Some(done_res) = inflight.next(), if !inflight.is_empty() => {
                if let Err(err) = process_upload_ack_batch(
                    &ctx,
                    &lease,
                    &mut window,
                    &mut active_segs,
                    &mut inflight,
                    done_res,
                    &mut worker_started_at,
                    &mut worker_bytes,
                    &mut last_pool_report_at,
                )
                .await
                {
                    seg_err = Some(err);
                    break;
                }
                ack_timeout
                    .as_mut()
                    .reset(tokio::time::Instant::now() + TRANSFER_STALL_TIMEOUT);
            }
            _ = &mut ack_timeout, if !inflight.is_empty() => {
                seg_err = Some(TransferFailure::retryable("上传 60 秒未收到写入确认").into());
                break;
            }
        }
    }

    if let Some(err) = seg_err {
        // 软重置期间 (非外部取消) 先在有界超时内排空本句柄在途 WRITE 确认, 避免 close_handle 前后
        // 残留未确认写请求引起服务端乱序处理; 超时或收到外部取消时再直接清空.
        if !inflight.is_empty()
            && ctx.soft_reset.load(Ordering::Acquire)
            && !ctx.outer_cancel.is_cancelled()
        {
            let mut outer_rx = ctx.outer_cancel.subscribe();
            let drain_sleep = tokio::time::sleep(CLOSE_HANDLE_ERR_TIMEOUT);
            tokio::pin!(drain_sleep);
            while !inflight.is_empty() {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut outer_rx) => break,
                    _ = &mut drain_sleep => break,
                    done = inflight.next() => {
                        match done {
                            Some(Ok((seg_start, offset, _))) => {
                                if let Some(seg) = active_segs.iter_mut().find(|s| s.seg_start == seg_start) {
                                    seg.unconfirmed.remove(&offset);
                                }
                            }
                            Some(Err(_)) => {}
                            None => break,
                        }
                    }
                }
            }
        }
        // 丢弃未完成在途写 (InflightSlotGuard RAII 自动精准归还 active_inflight).
        inflight.clear();
        if is_transfer_cancelled(&err) {
            {
                let mut sched = ctx
                    .scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for seg in active_segs.drain(..) {
                    if !seg.dispatched_any {
                        sched.return_unstarted(seg.seg_start);
                    } else {
                        sched.requeue_cancelled(seg.seg_start, seg.confirmed_end());
                    }
                }
            }
            ctx.sched_notify.notify_waiters();
            worker_err = None;
        } else if is_transfer_retryable(&err) {
            lease.mark_link_suspect();
            let reason = format!("{err:#}");
            let mut ok = true;
            {
                let mut sched = ctx
                    .scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for (idx, seg) in active_segs.drain(..).enumerate() {
                    if !seg.dispatched_any {
                        sched.return_unstarted(seg.seg_start);
                    } else if idx == 0 {
                        ok &= sched.requeue_failed(seg.seg_start, seg.confirmed_end(), &reason);
                    } else {
                        // 预领次片随同连接故障无损退回, 保留已确认前缀且不重复累加原片无进展重试次数.
                        sched.requeue_cancelled(seg.seg_start, seg.confirmed_end());
                    }
                }
            }
            ctx.sched_notify.notify_waiters();
            worker_err = Some((err, !ok));
        } else {
            lease.mark_unhealthy();
            {
                let mut sched = ctx
                    .scheduler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for seg in active_segs.drain(..) {
                    if !seg.dispatched_any {
                        sched.return_unstarted(seg.seg_start);
                    } else {
                        sched.requeue_cancelled(seg.seg_start, seg.confirmed_end());
                    }
                }
                sched.abort(format!("{err:#}"));
            }
            ctx.sched_notify.notify_waiters();
            worker_err = Some((err, true));
        }
    }

    // 门控 4 强约束与 FallbackReset 软停句柄关闭:
    // - 正常完成与 FallbackReset 软停均使用 CLOSE_HANDLE_OK_TIMEOUT (60s, 软停同时响应外部用户取消);
    // - 任何路径只要 close_handle 未返回 Ok(Ok(())) 绝不交回租约复用, 立即 mark_unhealthy + drop 中止通道.
    let is_outer_cancelled = ctx.outer_cancel.is_cancelled();
    let is_soft_reset = ctx.soft_reset.load(Ordering::Acquire) && !is_outer_cancelled;
    let ok_so_far = worker_err.is_none() && !cancel.is_cancelled();
    if ok_so_far {
        let close_res = tokio::time::timeout(
            CLOSE_HANDLE_OK_TIMEOUT,
            lease.sftp.close_handle(handle.as_ref()),
        )
        .await;
        match close_res {
            Ok(Ok(())) => {
                drop(active_guard);
                UploadWorkerExit::Done(lease)
            }
            Ok(Err(err)) => {
                lease.mark_unhealthy();
                drop(active_guard);
                drop(lease);
                if err.is_transport_lost() {
                    UploadWorkerExit::CloseError(
                        Error::from(err).context("关闭远端临时文件失败"),
                    )
                } else {
                    UploadWorkerExit::Fatal(Error::from(err).context("关闭远端临时文件失败"))
                }
            }
            Err(_) => {
                lease.mark_unhealthy();
                lease.mark_link_suspect();
                drop(active_guard);
                drop(lease);
                UploadWorkerExit::CloseError(
                    TransferFailure::retryable("关闭远端临时文件超时").into(),
                )
            }
        }
    } else if is_soft_reset {
        match timed_cancel(
            CLOSE_HANDLE_OK_TIMEOUT,
            &ctx.outer_cancel,
            lease.sftp.close_handle(handle.as_ref()),
        )
        .await
        {
            Ok(((), _)) => match worker_err {
                Some((err, true)) => {
                    drop(active_guard);
                    drop(lease);
                    UploadWorkerExit::Fatal(err)
                }
                Some((err, false)) => {
                    drop(active_guard);
                    drop(lease);
                    UploadWorkerExit::NetError(err)
                }
                None => {
                    drop(active_guard);
                    UploadWorkerExit::Done(lease)
                }
            },
            Err(err) => {
                lease.mark_unhealthy();
                if is_transfer_retryable(&err) {
                    lease.mark_link_suspect();
                }
                drop(active_guard);
                drop(lease);
                if is_transfer_cancelled(&err) {
                    UploadWorkerExit::Cancelled
                } else {
                    UploadWorkerExit::CloseError(
                        TransferFailure::retryable(format!("并行上传降级关闭主句柄失败: {err:#}"))
                            .into(),
                    )
                }
            }
        }
    } else {
        let close_res = tokio::time::timeout(
            CLOSE_HANDLE_ERR_TIMEOUT,
            lease.sftp.close_handle(handle.as_ref()),
        )
        .await;
        if !matches!(close_res, Ok(Ok(()))) {
            lease.mark_unhealthy();
        }
        drop(active_guard);
        drop(lease);
        match worker_err {
            Some((err, true)) => UploadWorkerExit::Fatal(err),
            Some((err, false)) => UploadWorkerExit::NetError(err),
            None => UploadWorkerExit::Cancelled,
        }
    }
}

fn complete_finished_upload_segs(
    ctx: &UploadWorkerCtx,
    lease: &ChannelLease,
    window: &WindowController,
    active_segs: &mut VecDeque<ActiveUploadSeg>,
    worker_bytes: u64,
    worker_started_at: Option<Instant>,
    last_pool_report_at: &mut Instant,
) {
    let mut completed_starts = Vec::new();
    active_segs.retain(|seg| {
        if seg.is_complete() {
            completed_starts.push(seg.seg_start);
            false
        } else {
            true
        }
    });
    if completed_starts.is_empty() {
        return;
    }
    {
        let mut sched = ctx
            .scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for seg_start in completed_starts {
            sched.complete(seg_start);
        }
    }
    ctx.sched_notify.notify_waiters();
    if let Some(started) = worker_started_at {
        let done_rate = estimate_worker_rate_bps(window, worker_bytes, started.elapsed());
        if done_rate > 0 {
            lease.report_throughput(done_rate);
            *last_pool_report_at = Instant::now();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_upload_ack_batch(
    ctx: &UploadWorkerCtx,
    lease: &ChannelLease,
    window: &mut WindowController,
    active_segs: &mut VecDeque<ActiveUploadSeg>,
    inflight: &mut FuturesUnordered<BoxedWriteFut>,
    first: Result<(u64, u64, u64), SftpError>,
    worker_started_at: &mut Option<Instant>,
    worker_bytes: &mut u64,
    last_pool_report_at: &mut Instant,
) -> Result<()> {
    let acked = handle_upload_acks(ctx, window, active_segs, inflight, first).await?;
    if acked > 0 {
        let now = Instant::now();
        let started = *worker_started_at.get_or_insert(now);
        *worker_bytes = worker_bytes.saturating_add(acked);
        if now.saturating_duration_since(*last_pool_report_at) >= THROUGHPUT_REPORT_INTERVAL
            && let Some(rate) =
                sampled_pool_report_rate(window, *worker_bytes, now.saturating_duration_since(started))
        {
            lease.report_throughput(rate);
            *last_pool_report_at = now;
        }
    }
    complete_finished_upload_segs(
        ctx,
        lease,
        window,
        active_segs,
        *worker_bytes,
        *worker_started_at,
        last_pool_report_at,
    );
    Ok(())
}

async fn handle_upload_acks(
    ctx: &UploadWorkerCtx,
    window: &mut WindowController,
    active_segs: &mut VecDeque<ActiveUploadSeg>,
    inflight: &mut FuturesUnordered<BoxedWriteFut>,
    first: Result<(u64, u64, u64), SftpError>,
) -> Result<u64> {
    let mut batch_bytes = 0u64;
    let mut batch_blocks = 0usize;
    let mut first_err: Option<SftpError> = None;

    let mut cur = Some(first);
    while let Some(res) = cur {
        match res {
            Ok((seg_start, offset, len)) => {
                if let Some(seg) = active_segs.iter_mut().find(|s| s.seg_start == seg_start) {
                    seg.unconfirmed.remove(&offset);
                }
                batch_bytes = batch_bytes.saturating_add(len);
                batch_blocks = batch_blocks.saturating_add(1);
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        cur = poll_ready_stream(inflight).await;
    }

    if batch_bytes > 0 {
        let now = Instant::now();
        window.record_ack(batch_bytes, batch_blocks, now);
        ctx.progress.add_bytes(batch_bytes);
        let total_session_acked = ctx
            .session_acked
            .fetch_add(batch_bytes, Ordering::AcqRel)
            .saturating_add(batch_bytes);
        let total_session_queued = ctx.session_queued.load(Ordering::Acquire);
        let cur_inflight = ctx.active_inflight.load(Ordering::Relaxed).max(inflight.len());
        let elapsed = ctx.data_start.elapsed();
        // 仅在跨越 5% / 25% 里程碑节点时加锁采样全路 TCP 写统计 (收尾阶段仍会全量汇总峰值指标).
        let need_tcp_metrics = ctx.session_target > 0
            && ((!ctx.tcp_cp5_recorded.load(Ordering::Acquire)
                && total_session_acked >= ctx.session_target.div_ceil(20))
                || (!ctx.tcp_cp25_recorded.load(Ordering::Acquire)
                    && total_session_acked >= ctx.session_target.div_ceil(4)));
        let write_delta =
            need_tcp_metrics.then(|| collect_write_metrics_delta(&ctx.write_stats_trackers));

        let mut g = ctx
            .report_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.report_mut().record_ack_progress(
            total_session_acked,
            total_session_queued,
            elapsed,
            cur_inflight.max(window.peak_window()),
            write_delta.as_ref(),
        );
        if write_delta.is_some() {
            if g.report().milestones.pct_5.is_some() {
                ctx.tcp_cp5_recorded.store(true, Ordering::Release);
            }
            if g.report().milestones.pct_25.is_some() {
                ctx.tcp_cp25_recorded.store(true, Ordering::Release);
            }
        }
    }

    if let Some(err) = first_err {
        return Err(Error::from(err).context("写入远端文件失败"));
    }
    Ok(batch_bytes)
}

#[allow(clippy::too_many_arguments)]
async fn finalize_upload_failure(
    pool: &TransferPool,
    part_owner: &super::resume::PartOwner,
    lease: Option<&ChannelLease>,
    report_state: &Mutex<TransferReportGuard>,
    err: &Error,
    keep_part: bool,
    mark_suspect: bool,
) {
    if keep_part {
        if mark_suspect && let Some(l) = lease {
            l.mark_link_suspect();
        }
        part_owner.keep_on_drop();
    } else {
        let _ = cleanup_remote_after_failure(pool, part_owner, lease).await;
    }
    let outcome = if is_transfer_cancelled(err) {
        TransferOutcome::Cancelled
    } else {
        TransferOutcome::Interrupted
    };
    report_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .publish_with_outcome(outcome);
}

// ============================================================================
// 7. 内部工具函数
// ============================================================================

pub(crate) async fn timed_cancel<T>(
    timeout: Duration,
    cancel: &CancellationToken,
    fut: impl Future<Output = Result<T, SftpError>>,
) -> Result<(T, Duration)> {
    let started = Instant::now();
    let mut cancel_rx = cancel.subscribe();
    tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => Err(TransferFailure::cancelled().into()),
        res = tokio::time::timeout(timeout, fut) => match res {
            Ok(Ok(val)) => Ok((val, started.elapsed())),
            Ok(Err(err)) => Err(Error::from(err)),
            Err(_) => Err(TransferFailure::retryable("SFTP 操作超时").into()),
        }
    }
}

async fn poll_ready_stream<S>(stream: &mut S) -> Option<S::Item>
where
    S: Stream + Unpin,
{
    std::future::poll_fn(|cx| match Pin::new(&mut *stream).poll_next(cx) {
        std::task::Poll::Ready(opt) => std::task::Poll::Ready(opt),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await
}

async fn close_handle_quick(sftp: &dyn SftpClient, handle: &SftpHandle) -> bool {
    matches!(
        tokio::time::timeout(CLOSE_HANDLE_ERR_TIMEOUT, sftp.close_handle(handle)).await,
        Ok(Ok(()))
    )
}

/// 尝试在短超时内关闭远端句柄; 若关闭失败或超时则标记通道不健康, 防止泄漏句柄的通道被放回连接池复用.
async fn close_handle_or_mark_unhealthy(lease: &ChannelLease, handle: &SftpHandle) {
    if !close_handle_quick(lease.sftp.as_ref(), handle).await {
        lease.mark_unhealthy();
    }
}

/// 活跃 SFTP 通道注册表: 绑定到每个 worker 生命周期, 在 worker 归还 `ChannelLease` 前通过
/// `ActiveSftpGuard` 自动注销, 杜绝取消/致命错误触发 `abort_all()` 时误杀已被其他任务复用的通道.
#[derive(Clone, Default)]
struct ActiveSftpRegistry {
    inner: Arc<Mutex<ActiveSftpRegistryInner>>,
}

#[derive(Default)]
struct ActiveSftpRegistryInner {
    next_id: u64,
    entries: HashMap<u64, Arc<dyn SftpClient>>,
}

struct ActiveSftpGuard {
    registry: Arc<Mutex<ActiveSftpRegistryInner>>,
    id: u64,
}

impl ActiveSftpRegistry {
    fn new() -> Self {
        Self::default()
    }

    fn register(&self, sftp: Arc<dyn SftpClient>) -> ActiveSftpGuard {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let id = g.next_id;
        g.next_id = g.next_id.wrapping_add(1);
        g.entries.insert(id, sftp);
        ActiveSftpGuard {
            registry: Arc::clone(&self.inner),
            id,
        }
    }

    fn abort_all(&self) {
        let list: Vec<Arc<dyn SftpClient>> = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.entries.values().cloned().collect()
        };
        for sftp in list {
            sftp.abort();
        }
    }
}

impl Drop for ActiveSftpGuard {
    fn drop(&mut self) {
        let mut g = self
            .registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.entries.remove(&self.id);
    }
}

async fn cleanup_remote_after_failure(
    pool: &TransferPool,
    part_owner: &super::resume::PartOwner,
    existing_lease: Option<&ChannelLease>,
) {
    if let Some(lease) = existing_lease
        && !lease.sftp.is_closed()
        && part_owner.cleanup_remote_now(lease.sftp.as_ref(), None).await
    {
        return;
    }
    // 必须保活发送端至 acquire_channel 结束, 避免匿名 `_` 立即 drop 触发 wait_watch_true 误判 Cancelled.
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    if let Ok(Ok(fresh)) = tokio::time::timeout(
        Duration::from_secs(5),
        pool.acquire_channel(TransferLane::Upload, &cancel_rx),
    )
    .await
    {
        let _ = part_owner.cleanup_remote_now(fresh.sftp.as_ref(), None).await;
    }
}

fn collect_write_metrics_delta(
    trackers: &Mutex<Vec<(Arc<TransferWriteStats>, WriteMetricsSnapshot)>>,
) -> WriteMetricsSnapshot {
    let guard = trackers.lock().unwrap_or_else(PoisonError::into_inner);
    let mut combined = WriteMetricsSnapshot::default();
    for (stats, baseline) in guard.iter() {
        let d = stats.delta_since(baseline);
        combined.bytes_written = combined.bytes_written.saturating_add(d.bytes_written);
        combined.write_wait_ns = combined.write_wait_ns.saturating_add(d.write_wait_ns);
        if combined.sndbuf_initial == 0 && d.sndbuf_initial > 0 {
            combined.sndbuf_initial = d.sndbuf_initial;
        }
        combined.sndbuf_current = combined.sndbuf_current.max(d.sndbuf_current);
        combined.sndbuf_peak = combined.sndbuf_peak.max(d.sndbuf_peak);
        combined.isb_peak = combined.isb_peak.max(d.isb_peak);
    }
    combined
}

fn lease0_route_from_snap(snap: &super::pool::PoolSnapshot, fallback: &'static str) -> &'static str {
    snap.route_label.unwrap_or(fallback)
}

/// 生成供断点续传落盘使用的单区间尾块校验切片 (转导出自 `resume::tail_verify_range`).
pub fn compute_tail_verify_range(range: ByteRange) -> Option<ByteRange> {
    tail_verify_range(range)
}

// ============================================================================
// 单元测试与故障注入全矩阵验证
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::pool::{LinkDialer, PoolConfig, PoolLinkHandle, PoolLinkMeta};
    use super::super::sftp::{MockFs, MockOpKind, MockSftp, MockSftpConfig, SftpDirEntry, SftpFuture, SftpStatusCode};
    use super::super::telemetry::ProgressUpdate;
    use super::super::transport::supports_parallel_upload_banner;
    use std::sync::atomic::AtomicU64;

    fn unique_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hipssh-pipeline-test-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("应能创建临时目录");
        dir
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_pattern_data(len: usize, seed: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity(len);
        for i in 0..len {
            let v = ((i.wrapping_mul(31) ^ (i >> 7) ^ (i >> 15)).wrapping_add(seed as usize)) as u8;
            buf.push(v);
        }
        buf
    }

    type SftpFactory = Arc<dyn Fn(u64, usize) -> Arc<MockSftp> + Send + Sync>;
    type DynSftpFactory = Arc<dyn Fn(u64, usize) -> Arc<dyn SftpClient> + Send + Sync>;

    struct MockPoolLink {
        meta: PoolLinkMeta,
        alive: AtomicBool,
        open_seq: AtomicUsize,
        factory: DynSftpFactory,
    }

    impl PoolLinkHandle for MockPoolLink {
        fn meta(&self) -> &PoolLinkMeta {
            &self.meta
        }

        fn open_sftp(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>> {
            let seq = self.open_seq.fetch_add(1, Ordering::Relaxed);
            let client = (self.factory)(self.meta.link_id, seq);
            Box::pin(async move { Ok(client) })
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        fn force_close(&self) {
            self.alive.store(false, Ordering::Release);
        }
    }

    struct MockPoolDialer {
        next_id: AtomicU64,
        banner: String,
        factory: DynSftpFactory,
    }

    impl MockPoolDialer {
        fn new(banner: &str, fs: Arc<Mutex<MockFs>>, cfg: MockSftpConfig) -> Self {
            let factory: DynSftpFactory = Arc::new(move |_link_id, _seq| {
                Arc::new(MockSftp::with_config(fs.clone(), cfg.clone())) as Arc<dyn SftpClient>
            });
            Self {
                next_id: AtomicU64::new(1),
                banner: banner.to_owned(),
                factory,
            }
        }

        fn with_factory(banner: &str, factory: SftpFactory) -> Self {
            let dyn_factory: DynSftpFactory =
                Arc::new(move |link_id, seq| (factory)(link_id, seq) as Arc<dyn SftpClient>);
            Self {
                next_id: AtomicU64::new(1),
                banner: banner.to_owned(),
                factory: dyn_factory,
            }
        }

        fn with_dyn_factory(banner: &str, factory: DynSftpFactory) -> Self {
            Self {
                next_id: AtomicU64::new(1),
                banner: banner.to_owned(),
                factory,
            }
        }
    }

    impl LinkDialer for MockPoolDialer {
        fn dial_transfer_link(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let banner = self.banner.clone();
            let supports_parallel = supports_parallel_upload_banner(&banner);
            let factory = Arc::clone(&self.factory);
            Box::pin(async move {
                let link = Arc::new(MockPoolLink {
                    meta: PoolLinkMeta {
                        link_id: id,
                        via_proxy: false,
                        route_label: "直连",
                        remote_banner: banner,
                        supports_parallel_upload: supports_parallel,
                        write_stats: Arc::new(TransferWriteStats::new()),
                        max_channels: 8,
                    },
                    alive: AtomicBool::new(true),
                    open_seq: AtomicUsize::new(0),
                    factory,
                });
                Ok(link as Arc<dyn PoolLinkHandle>)
            })
        }
    }

    fn fast_pool_config(max_conns: usize) -> PoolConfig {
        PoolConfig {
            max_conns,
            single_dir_max_conns: max_conns.min(3),
            expand_gap: Duration::ZERO,
            channel_refusal_backoff: Duration::from_millis(5),
            ..PoolConfig::default()
        }
    }

    fn openssh_limits() -> SftpLimits {
        SftpLimits {
            max_packet_len: 262_144,
            max_read_len: 261_120,
            max_write_len: 261_120,
            open_handles: 1024,
        }
    }

    #[test]
    fn range_scheduler_progressive_slicing_tail_guard_and_requeue() {
        let total = 20 * 1024 * 1024 + 12_345;
        let resume = TransferResume::new(total, Some(100));
        let mut sched = RangeScheduler::from_resume(&resume);

        let mut all_ranges = Vec::new();
        let mut seen_2m = false;
        let mut seen_1m = false;
        let mut seen_512k = false;

        // 先连续领取全部片并校验三段渐进尺寸与 256 KiB 对齐.
        let mut cloned = sched.clone();
        while let ClaimOutcome::Segment(seg) = cloned.claim() {
            if seg.start() > 0 {
                assert_eq!(seg.start() % PARALLEL_UPLOAD_PAGE_ALIGN, 0);
            }
            if seg.end() < total {
                assert_eq!(seg.end() % PARALLEL_UPLOAD_PAGE_ALIGN, 0);
            }
            match seg.len() {
                SEGMENT_BASE_CHUNK_BYTES => seen_2m = true,
                SEGMENT_MID_CHUNK_BYTES => seen_1m = true,
                SEGMENT_TAIL_CHUNK_BYTES => seen_512k = true,
                _ => {}
            }
            all_ranges.push(seg.range);
            cloned.complete(seg.start());
        }
        assert!(seen_2m && seen_1m && seen_512k);
        assert!(cloned.is_complete());
        // 校验零重叠零漏字节覆盖 [0, total).
        let covered = RangeSet::from_ranges(all_ranges);
        assert!(covered.is_complete(total));

        // 尾部防拖尾: pending <= 2 时 try_claim_prefetch 必须严格返回 None.
        while sched.pending_count() > 2 {
            let pf = sched
                .try_claim_prefetch()
                .expect("pending > 2 时应允许预领");
            sched.complete(pf.start());
        }
        assert_eq!(sched.pending_count(), 2);
        assert!(sched.try_claim_prefetch().is_none());

        // 领取 1 片后模拟中途失败退回剩余区间.
        let ClaimOutcome::Segment(seg) = sched.claim() else {
            panic!("应能领取剩余分片");
        };
        let mid = seg.start() + 65_536;
        sched.requeue(ByteRange::new(mid, seg.end()));
        let ClaimOutcome::Segment(retried) = sched.claim() else {
            panic!("退回区间应立即可被窃取");
        };
        assert_eq!(retried.range, ByteRange::new(mid, seg.end()));
        sched.complete(retried.start());
        let ClaimOutcome::Segment(last) = sched.claim() else {
            panic!("应能领取最后一片");
        };
        sched.complete(last.start());
        assert!(sched.is_complete());
    }

    #[test]
    fn window_controller_cold_start_survives_2_7s_rto_and_enforces_shared_bidir_cap() {
        let limits = openssh_limits();
        assert_eq!(
            negotiated_chunk_for(TransferDirection::Download, &limits),
            65_280
        );
        assert_eq!(
            negotiated_chunk_for(TransferDirection::Upload, &limits),
            130_816
        );

        // 场景 1: 冷启动首包 2.7s RTO 延迟绝不击穿保护把窗口锁死在 8 块!
        let conservative = SftpLimits::conservative_default();
        let mut up = WindowController::new(
            WindowProfile::UploadDedicated,
            &conservative,
            Some(Duration::from_millis(200)),
        );
        assert_eq!(up.chunk_size(), 32_512);
        assert_eq!(up.max_window(), 48); // 1.5 MiB / 32,512 = 48

        let t0 = Instant::now();
        // 首包在 t0 + 2.7s 才确认 (8 块 = 260 KiB > 256 KiB):
        // 旧算法会因 elapsed >= 1.5s 误穿透并用 260 KiB / 2.7s 锁死在 8 块;
        // 新算法以首个 ACK 之后的有效样本为准, 必须继续放开爬窗!
        let t_first_ack = t0 + Duration::from_millis(2700);
        up.record_ack(8 * 32_512, 8, t_first_ack);
        assert!(up.is_in_cold_start(t_first_ack));
        let win_after_rto = up.target_window(t_first_ack, false);
        assert!(
            win_after_rto > WINDOW_INITIAL_CHUNKS,
            "2.7s 首包 RTO 后窗口应继续爬升而非锁死在 8 块, 实际={win_after_rto}"
        );

        // 随后在首个 ACK 后 500ms 和 1000ms 采集两个正常高速稳态样本 (~4 MiB/s).
        let t_s1 = t_first_ack + Duration::from_millis(500);
        up.record_ack(2 * 1024 * 1024, 16, t_s1);
        assert_eq!(up.ack_samples(), 1);
        let t_s2 = t_s1 + Duration::from_millis(500);
        up.record_ack(2 * 1024 * 1024, 16, t_s2);
        assert_eq!(up.ack_samples(), 2);
        assert!(!up.is_in_cold_start(t_s2));
        assert!(up.target_window(t_s2, false) >= 32);

        // 验证非对称 EWMA: 掉速 0.4/0.6 刹车快于升速 0.6/0.4 恢复, 且无 NaN / 除零.
        let prev_rate = up.recent_rate().expect("应有稳态速率");
        let t_drop = t_s2 + Duration::from_millis(500);
        up.record_ack(100 * 1024, 4, t_drop); // 骤降至 ~200 KiB/s
        let dropped_rate = up.recent_rate().unwrap();
        assert!(dropped_rate.is_finite() && dropped_rate < prev_rate * 0.55);
        // 零时间间隔不得产生 NaN.
        up.record_ack(32_512, 1, t_drop);
        assert!(up.recent_rate().unwrap().is_finite());

        // 场景 2: 下载处于 is_shared_bidirectional = true 时在途预算严格 <= 512 KiB, 解除后立即恢复.
        let mut dl = WindowController::new(
            WindowProfile::DownloadDedicated,
            &limits,
            Some(Duration::from_millis(50)),
        );
        let t_dl = Instant::now();
        dl.record_ack(512 * 1024, 16, t_dl);
        let normal_win = dl.target_window(t_dl, false);
        assert!(normal_win * dl.chunk_size() > SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP);
        let shared_win = dl.target_window(t_dl, true);
        assert!(
            shared_win * dl.chunk_size() <= SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP,
            "双向共享态下载在途预算必须 <= 512 KiB, 实际={} B",
            shared_win * dl.chunk_size()
        );
        assert_eq!(dl.effective_budget_bytes(true), SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP);
    }

    #[tokio::test]
    async fn single_stream_upload_download_empty_file_and_99_percent_clamp() {
        let tmp = TempDirGuard(unique_temp_dir("single"));
        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/work");
        let cfg = MockSftpConfig {
            limits: openssh_limits(),
            ..MockSftpConfig::default()
        };
        let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
        let pool = TransferPool::with_config(dialer, fast_pool_config(4));
        let registry = PartOwnerRegistry::new();

        // 1) 0 B 空文件上传与下载.
        let empty_src = tmp.0.join("empty.bin");
        std::fs::write(&empty_src, b"").unwrap();
        let mut up_resume = TransferResume::default();
        let up_empty = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&empty_src, "/work/empty.bin", "task-e1", "s1", true),
            &mut up_resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(0)),
            None,
        )
        .await
        .expect("0 B 空文件上传应成功");
        assert_eq!(up_empty.total_bytes, 0);
        assert_eq!(fs.lock().unwrap().read_file("/work/empty.bin"), Some(vec![]));

        let empty_dst = tmp.0.join("empty-dl.bin");
        let mut dl_resume = TransferResume::default();
        let dl_empty = run_download(
            &pool,
            &registry,
            &DownloadRequest::new(&empty_dst, "/work/empty.bin", "task-e2", true),
            &mut dl_resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(0)),
            None,
        )
        .await
        .expect("0 B 空文件下载应成功");
        assert_eq!(dl_empty.total_bytes, 0);
        assert_eq!(std::fs::read(&empty_dst).unwrap(), b"");

        // 2) 单流 1.5 MiB 上传与下载: 验证字节 100% 一致与双向 99% 提交前钳位.
        let payload = make_pattern_data(1_536_000, 0x3A);
        let src_path = tmp.0.join("sample.bin");
        std::fs::write(&src_path, &payload).unwrap();

        let up_updates: Arc<Mutex<Vec<ProgressUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let up_updates_cb = Arc::clone(&up_updates);
        let up_sink = Arc::new(ProgressSink::with_throttle(
            payload.len() as u64,
            Duration::ZERO,
            Arc::new(move |u| {
                up_updates_cb.lock().unwrap().push(u);
            }),
        ));
        let mut up_resume2 = TransferResume::default();
        let up_res = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src_path, "/work/sample.bin", "task-u1", "s1", true),
            &mut up_resume2,
            CancellationToken::new(),
            up_sink,
            None,
        )
        .await
        .expect("单流上传应成功");
        assert_eq!(up_res.total_bytes, payload.len() as u64);
        assert_eq!(up_res.workers_used, 1);
        assert_eq!(up_res.report.negotiated_chunk, 130_816);
        assert_eq!(fs.lock().unwrap().read_file("/work/sample.bin"), Some(payload.clone()));
        {
            let list = up_updates.lock().unwrap();
            assert!(!list.is_empty());
            for u in list.iter().filter(|u| !u.committed) {
                assert!(
                    u.reported_bytes < payload.len() as u64,
                    "上传提交前必须严格钳位 < total"
                );
            }
            let last = list.last().unwrap();
            assert!(last.committed && last.reported_bytes == payload.len() as u64);
        }

        let dl_updates: Arc<Mutex<Vec<ProgressUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let dl_updates_cb = Arc::clone(&dl_updates);
        let dl_sink = Arc::new(ProgressSink::with_throttle(
            payload.len() as u64,
            Duration::ZERO,
            Arc::new(move |u| {
                dl_updates_cb.lock().unwrap().push(u);
            }),
        ));
        let dst_path = tmp.0.join("sample-dl.bin");
        let mut dl_resume2 = TransferResume::default();
        let dl_res = run_download(
            &pool,
            &registry,
            &DownloadRequest::new(&dst_path, "/work/sample.bin", "task-d1", true),
            &mut dl_resume2,
            CancellationToken::new(),
            dl_sink,
            None,
        )
        .await
        .expect("单流下载应成功");
        assert_eq!(dl_res.total_bytes, payload.len() as u64);
        assert_eq!(dl_res.report.negotiated_chunk, 65_280);
        assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
        {
            let list = dl_updates.lock().unwrap();
            for u in list.iter().filter(|u| !u.committed) {
                assert!(
                    u.reported_bytes < payload.len() as u64,
                    "下载提交前必须严格钳位 < total"
                );
            }
            let last = list.last().unwrap();
            assert!(last.committed && last.reported_bytes == payload.len() as u64);
        }
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn download_enforces_shared_bidirectional_512k_inflight_cap_with_live_pool() {
        let tmp = TempDirGuard(unique_temp_dir("bidir"));
        let fs = MockFs::shared();
        let payload = make_pattern_data(2 * 1024 * 1024, 0x55);
        fs.lock().unwrap().put_file("/big.bin", payload.clone());

        let cfg = MockSftpConfig {
            limits: openssh_limits(),
            read_delay: Duration::from_millis(1),
            ..MockSftpConfig::default()
        };
        let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
        // 强制单连池 (max_conns = 1), 模拟服务端限单连退化共连.
        let pool = TransferPool::with_config(dialer, fast_pool_config(1));
        let registry = PartOwnerRegistry::new();

        // 先占住该单连的 Upload 泳道, 使同连上的 Download 实时观测到 is_shared_bidirectional() == true.
        let cancel = CancellationToken::new();
        let upload_lease = pool
            .acquire_channel(TransferLane::Upload, &cancel.subscribe())
            .await
            .expect("上传应取得单连租约");

        let dst_path = tmp.0.join("big-dl.bin");
        let mut resume = TransferResume::default();
        let outcome = run_download(
            &pool,
            &registry,
            &DownloadRequest::new(&dst_path, "/big.bin", "task-bidir", true),
            &mut resume,
            cancel,
            Arc::new(ProgressSink::noop(payload.len() as u64)),
            None,
        )
        .await
        .expect("双向退化共连下载应成功");

        drop(upload_lease);
        assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
        let peak_inflight_bytes = outcome.report.peak_window * outcome.report.effective_chunk;
        assert!(
            peak_inflight_bytes <= SHARED_BIDIR_DOWNLOAD_INFLIGHT_CAP,
            "双向单连共享态下载峰值在途字节应 <= 512 KiB, 实际={peak_inflight_bytes} B (peak_window={}, chunk={})",
            outcome.report.peak_window,
            outcome.report.effective_chunk
        );
    }

    #[tokio::test]
    async fn parallel_upload_four_gates_full_matrix() {
        let tmp = TempDirGuard(unique_temp_dir("par-up"));
        let payload = make_pattern_data(12 * 1024 * 1024 + 9_876, 0x9C);
        let src_path = tmp.0.join("large.bin");
        std::fs::write(&src_path, &payload).unwrap();
        let registry = PartOwnerRegistry::new();

        // 矩阵 A: POSIX OpenSSH_9.6 + 共享 MockFs -> 2-3 路并行成功, 字节 100% 一致, 零句柄泄漏.
        {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/posix");
            let cfg = MockSftpConfig {
                limits: openssh_limits(),
                write_delay: Duration::from_millis(1),
                ..MockSftpConfig::default()
            };
            let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6p1 Ubuntu", fs.clone(), cfg));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let mut resume = TransferResume::default();
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src_path, "/posix/large.bin", "par-a", "s-a", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("POSIX 共享 inode 并行上传应成功");
            assert!(
                out.workers_used >= 2 && out.workers_used <= 3,
                "应启用 2-3 路并行上传, 实际={}",
                out.workers_used
            );
            assert!(out.parallel_fallback_reason.is_none());
            assert_eq!(fs.lock().unwrap().read_file("/posix/large.bin"), Some(payload.clone()));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }

        // 矩阵 B: OpenSSH_for_Windows & AWS_SFTP Banner -> 门控 1 自动走单流并记录降级原因.
        for (tag, banner) in [
            ("win", "SSH-2.0-OpenSSH_for_Windows_9.5"),
            ("aws", "SSH-2.0-AWS_SFTP_1.1"),
        ] {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/gate1");
            let cfg = MockSftpConfig {
                limits: openssh_limits(),
                ..MockSftpConfig::default()
            };
            let dialer = Arc::new(MockPoolDialer::new(banner, fs.clone(), cfg));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let mut resume = TransferResume::default();
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src_path, format!("/gate1/{tag}.bin"), format!("par-{tag}"), tag, true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("门控 1 单流回落上传应成功");
            assert_eq!(out.workers_used, 1);
            assert!(
                out.parallel_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("banner")),
                "应记录 Banner 门控原因: {:?}",
                out.parallel_fallback_reason
            );
            assert_eq!(
                fs.lock().unwrap().read_file(&format!("/gate1/{tag}.bin")),
                Some(payload.clone())
            );
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }

        // 矩阵 C: MockFs::set_fail_concurrent_writer_open(PermissionDenied) -> 门控 3 无损降单流.
        {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/deny");
            fs.lock()
                .unwrap()
                .set_fail_concurrent_writer_open(Some(SftpStatusCode::PermissionDenied));
            let cfg = MockSftpConfig {
                limits: openssh_limits(),
                ..MockSftpConfig::default()
            };
            let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let mut resume = TransferResume::default();
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src_path, "/deny/large.bin", "par-c", "s-c", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("并发写打开被拒时应自动无损降单流成功");
            assert_eq!(out.workers_used, 1);
            assert!(
                out.parallel_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("concurrent open rejected")),
                "应记录并发打开拒连原因: {:?}",
                out.parallel_fallback_reason
            );
            assert_eq!(fs.lock().unwrap().read_file("/deny/large.bin"), Some(payload.clone()));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }

        // 矩阵 D: MockFs::set_isolate_concurrent_writers(true) (云对象存储静默隔离句柄) ->
        // Worker 0 fstat 探针拦截并触发门控 3 无损降单流, 最终文件字节 100% 一致!
        {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/s3");
            fs.lock().unwrap().set_isolate_concurrent_writers(true);
            let cfg = MockSftpConfig {
                limits: openssh_limits(),
                ..MockSftpConfig::default()
            };
            let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let mut resume = TransferResume::default();
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src_path, "/s3/large.bin", "par-d", "s-d", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("静默隔离句柄网关应由 fstat 探针拦下并无损降单流成功");
            assert_eq!(out.workers_used, 1);
            assert!(
                out.parallel_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("fstat probe mismatch")),
                "应记录 fstat 探针不匹配原因: {:?}",
                out.parallel_fallback_reason
            );
            assert_eq!(fs.lock().unwrap().read_file("/s3/large.bin"), Some(payload.clone()));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }
    }

    #[tokio::test]
    async fn segmented_download_requeue_on_disconnect_range_resume_and_cancel_join_deletes_part() {
        let tmp = TempDirGuard(unique_temp_dir("seg-dl"));
        let payload = make_pattern_data(12 * 1024 * 1024 + 33_333, 0x42);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/bundle.iso", payload.clone());
        let registry = PartOwnerRegistry::new();

        // 1) 3 路分段下载 + Worker 2 (link_id == 2) 中途读 3 次即断连退片, 其余健康 worker 窃取并无损完成.
        {
            let fs_f = fs.clone();
            let factory: SftpFactory = Arc::new(move |link_id, _seq| {
                let client = MockSftp::with_config(
                    fs_f.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        read_delay: Duration::from_millis(1),
                        ..MockSftpConfig::default()
                    },
                );
                if link_id == 2 {
                    client.disconnect_after_reads(3);
                }
                Arc::new(client)
            });
            let dialer = Arc::new(MockPoolDialer::with_factory("SSH-2.0-OpenSSH_9.6", factory));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let dst = tmp.0.join("requeue.iso");
            let mut resume = TransferResume::default();
            let out = run_download(
                &pool,
                &registry,
                &DownloadRequest::new(&dst, "/bundle.iso", "seg-1", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("单路中途断连退片后应由其余健康 worker 完成下载");
            assert!(out.workers_used >= 2);
            assert_eq!(std::fs::read(&dst).unwrap(), payload);
        }

        // 2) 全链路中途断连保留 .hipssh-part + .meta -> 二次调用直接区间续传剩余部分并校验 100% 字节一致.
        {
            let fs_f = fs.clone();
            let cut_mode = Arc::new(AtomicBool::new(true));
            let cut_clone = Arc::clone(&cut_mode);
            let factory: SftpFactory = Arc::new(move |_link_id, _seq| {
                let client = MockSftp::with_config(
                    fs_f.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        ..MockSftpConfig::default()
                    },
                );
                if cut_clone.load(Ordering::Acquire) {
                    client.disconnect_after_reads(40);
                }
                Arc::new(client)
            });
            let dialer = Arc::new(MockPoolDialer::with_factory("SSH-2.0-OpenSSH_9.6", factory));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let dst = tmp.0.join("resume.iso");
            let req = DownloadRequest::new(&dst, "/bundle.iso", "seg-res", true);
            let part = local_part_path(&dst, &part_tag(&req.task_id, &req.remote_path, 0));
            let meta = part_meta_path(&part);

            let mut resume = TransferResume::default();
            let first_err = run_download(
                &pool,
                &registry,
                &req,
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect_err("首轮全路断连应返回可重试错误");
            assert!(is_transfer_retryable(&first_err));
            assert!(resume.completed_bytes() > 0 && resume.completed_bytes() < payload.len() as u64);
            assert!(part.exists(), "可续传断线应保留 .hipssh-part");
            assert!(meta.exists(), "可续传断线应保留 .meta");

            // 关闭断连故障, 用全新的 TransferResume::default() 测试自动从 .meta 恢复 + 32 KiB 尾块校验续传.
            cut_mode.store(false, Ordering::Release);
            let mut resumed_state = TransferResume::default();
            let second_out = run_download(
                &pool,
                &registry,
                &req,
                &mut resumed_state,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("断点续传应成功完成");
            assert!(second_out.resumed_bytes > 0);
            assert!(second_out.transferred_bytes < payload.len() as u64);
            assert_eq!(std::fs::read(&dst).unwrap(), payload);
            assert!(!part.exists());
            assert!(!meta.exists());
        }

        // 3) 取消时同步 join LocalFileWorker 关闭句柄并立即成功删除 .hipssh-part (无 Windows 句柄占用报错).
        {
            let cfg = MockSftpConfig {
                limits: openssh_limits(),
                read_delay: Duration::from_millis(15),
                ..MockSftpConfig::default()
            };
            let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let dst = tmp.0.join("cancel.iso");
            let req = DownloadRequest::new(&dst, "/bundle.iso", "seg-can", true);
            let part = local_part_path(&dst, &part_tag(&req.task_id, &req.remote_path, 0));
            let meta = part_meta_path(&part);

            let cancel = CancellationToken::new();
            let cancel_trigger = cancel.clone();
            let progress = Arc::new(ProgressSink::noop(payload.len() as u64));
            let progress_watch = Arc::clone(&progress);
            tokio::spawn(async move {
                while progress_watch.done_bytes() < 512 * 1024 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                cancel_trigger.cancel();
            });

            let mut resume = TransferResume::default();
            let err = run_download(
                &pool,
                &registry,
                &req,
                &mut resume,
                cancel,
                progress,
                None,
            )
            .await
            .expect_err("取消后下载应返回取消错误");
            assert!(is_transfer_cancelled(&err));
            assert!(!part.exists(), "取消同步 join LocalFileWorker 后 .hipssh-part 应立即删除成功");
            assert!(!meta.exists(), "取消后 .meta 应立即清理");
            assert!(!dst.exists());
        }
    }

    #[tokio::test]
    async fn parallel_upload_disconnect_requeue_resume_checkpoints_and_download_short_read() {
        let tmp = TempDirGuard(unique_temp_dir("edge-cases"));
        let registry = PartOwnerRegistry::new();

        // 1) 并行上传途中 Worker 1 (link_id == 2) 写 4 块后断连退片, Worker 0/2 无损接管完成.
        {
            let payload = make_pattern_data(12 * 1024 * 1024 + 16_384, 0x7E);
            let src = tmp.0.join("par-cut.bin");
            std::fs::write(&src, &payload).unwrap();
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/parcut");
            let fs_f = fs.clone();
            let factory: SftpFactory = Arc::new(move |link_id, _seq| {
                let client = MockSftp::with_config(
                    fs_f.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        write_delay: Duration::from_millis(1),
                        ..MockSftpConfig::default()
                    },
                );
                if link_id == 2 {
                    client.disconnect_after_writes(4);
                }
                Arc::new(client)
            });
            let dialer = Arc::new(MockPoolDialer::with_factory("SSH-2.0-OpenSSH_9.6", factory));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let mut resume = TransferResume::default();
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src, "/parcut/file.bin", "up-requeue", "s-r", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("并行上传辅助 worker 中途断连退片后应由健康 worker 无损完成");
            assert!(out.workers_used >= 2);
            assert_eq!(fs.lock().unwrap().read_file("/parcut/file.bin"), Some(payload));
            // Worker 1 通道已主动模拟断连, MockSftp 不自动回收已断连通道上的 1 个旧句柄; 其余健康 worker 须 0 泄漏.
            assert!(fs.lock().unwrap().open_handle_count() <= 1);
        }

        // 2) 上传中断保留远端 .hipssh-part -> 32 KiB 尾块校验续传 + 5%/25% TCP 写统计与 Windows SO_SNDBUF 遥测.
        {
            let payload = make_pattern_data(2 * 1024 * 1024 + 5_000, 0x19);
            let src = tmp.0.join("up-res.bin");
            std::fs::write(&src, &payload).unwrap();
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/upres");
            let cut = Arc::new(AtomicBool::new(true));
            let cut_c = Arc::clone(&cut);
            let fs_f = fs.clone();
            let factory: SftpFactory = Arc::new(move |_link_id, _seq| {
                let client = MockSftp::with_config(
                    fs_f.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        ..MockSftpConfig::default()
                    },
                );
                if cut_c.load(Ordering::Acquire) {
                    client.disconnect_after_writes(5);
                }
                Arc::new(client)
            });
            let dialer = Arc::new(MockPoolDialer::with_factory("SSH-2.0-OpenSSH_9.6", factory));
            let pool = TransferPool::with_config(dialer, fast_pool_config(2));

            let req = UploadRequest::new(&src, "/upres/file.bin", "up-res-1", "s-res", true);
            let mut resume = TransferResume::default();
            let err = run_upload(
                &pool,
                &registry,
                &req,
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect_err("首轮断连应返回可重试错误");
            assert!(is_transfer_retryable(&err));
            assert!(resume.completed_bytes() > 0 && resume.completed_bytes() < payload.len() as u64);

            // 预热并在传输连接 write_stats 写入模拟的 Windows SO_SNDBUF / ISB / TCP 写指标.
            cut.store(false, Ordering::Release);
            let lease_probe = pool
                .acquire_channel(TransferLane::Upload, &CancellationToken::new().subscribe())
                .await
                .unwrap();
            lease_probe.meta.write_stats.record_initial_sndbuf(2 * 1024 * 1024);
            lease_probe.meta.write_stats.record_sndbuf(4 * 1024 * 1024);
            lease_probe.meta.write_stats.record_isb(3 * 1024 * 1024);
            lease_probe.meta.write_stats.record_write(1_000_000, 25_000_000);
            drop(lease_probe);

            let out = run_upload(
                &pool,
                &registry,
                &req,
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("上传断点续传应成功");
            assert!(out.resumed_bytes > 0);
            assert!(out.transferred_bytes < payload.len() as u64);
            assert!(out.report.milestones.first_queued.is_some());
            assert!(out.report.milestones.first_acked.is_some());
            assert!(out.report.milestones.pct_5.is_some());
            assert!(out.report.milestones.pct_25.is_some());
            assert_eq!(out.report.tcp_checkpoints.len(), 2);
            assert_eq!(out.report.sndbuf_initial, 2 * 1024 * 1024);
            assert_eq!(out.report.sndbuf_peak, 4 * 1024 * 1024);
            assert_eq!(out.report.isb_peak, 3 * 1024 * 1024);
            assert_eq!(fs.lock().unwrap().read_file("/upres/file.bin"), Some(payload));
        }

        // 3) 下载短读适配: 服务端强限 max_read_chunk = 16 KiB, 滑窗应下调块长并无损补读缺口.
        {
            let payload = make_pattern_data(400_000, 0xC3);
            let fs = MockFs::shared();
            fs.lock().unwrap().put_file("/short.bin", payload.clone());
            let cfg = MockSftpConfig {
                limits: openssh_limits(),
                max_read_chunk: Some(16_384),
                ..MockSftpConfig::default()
            };
            let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
            let pool = TransferPool::with_config(dialer, fast_pool_config(2));
            let dst = tmp.0.join("short-dl.bin");
            let mut resume = TransferResume::default();
            let out = run_download(
                &pool,
                &registry,
                &DownloadRequest::new(&dst, "/short.bin", "dl-short", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            )
            .await
            .expect("服务端短读下下载应自动适配并完成");
            assert!(out.report.short_reads >= 1);
            assert_eq!(out.report.effective_chunk, 16_384);
            assert_eq!(std::fs::read(&dst).unwrap(), payload);
        }
    }

    /// 模拟 RusshSftpV3 `write_serialize` 互斥锁 + coop 屈服 + 乱序回包的包装器,
    /// 验证下载流水线在短读并发下绝不因 noop waker 泊锁而自锁.
    struct SerializedShortReadSftp {
        inner: Arc<MockSftp>,
        write_serialize: Arc<tokio::sync::Mutex<()>>,
    }

    impl SftpClient for SerializedShortReadSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            let inner = Arc::clone(&self.inner);
            let lock = Arc::clone(&self.write_serialize);
            let h = handle.clone();
            Box::pin(async move {
                // 模拟发送帧时持有 write_serialize 并在通道窗口/coop 处返回 Pending!
                {
                    let _guard = lock.lock().await;
                    tokio::task::yield_now().await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                // 模拟乱序回包: 靠前偏移略慢于靠后偏移.
                let jitter_ms = (3 - ((offset / 16_384) % 4)) as u64;
                if jitter_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                }
                inner.read(&h, offset, len).await
            })
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    /// 门控 3 阶段精确触发取消的包装器: 当 Worker 1 仅以 `WRITE` 打开远端临时文件后, 在其 `write` 阶段触发取消.
    struct CancelOnGate3WriteSftp {
        inner: Arc<MockSftp>,
        cancel: CancellationToken,
        trigger_on_write: bool,
    }

    impl SftpClient for CancelOnGate3WriteSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            self.inner.read(handle, offset, len)
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            if self.trigger_on_write {
                let cancel = self.cancel.clone();
                let inner = Arc::clone(&self.inner);
                let h = handle.clone();
                return Box::pin(async move {
                    cancel.cancel();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    inner.write(&h, offset, data).await
                });
            }
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn p0_1_resume_gate3_isolated_writers_no_false_positive_and_no_prefix_corruption() {
        let tmp = TempDirGuard(unique_temp_dir("p0-1-gate3"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024usize;
        let payload = make_pattern_data(total, 0xA5);
        let src = tmp.0.join("src-14m.bin");
        std::fs::write(&src, &payload).unwrap();
        let local_mtime = std::fs::metadata(&src)
            .unwrap()
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64);

        // 单元测试 RangeScheduler::claim_aligned_probe 的 min_start 约束.
        {
            let mut r = TransferResume::new(total as u64, local_mtime);
            r.completed.insert(0, 2 * 1024 * 1024);
            r.completed.insert(6 * 1024 * 1024, 8 * 1024 * 1024);
            let mut sched = RangeScheduler::from_resume(&r);
            let seg = sched
                .claim_aligned_probe(PARALLEL_UPLOAD_PAGE_ALIGN, 8 * 1024 * 1024)
                .expect("应跳过 < 8 MiB 的缺口并选取 >= 8 MiB 的对齐分片");
            assert!(seg.start() >= 8 * 1024 * 1024);
            assert_eq!(seg.start() % PARALLEL_UPLOAD_PAGE_ALIGN, 0);
            let mut sched_full = RangeScheduler::from_resume(&r);
            assert!(
                sched_full
                    .claim_aligned_probe(PARALLEL_UPLOAD_PAGE_ALIGN, total as u64)
                    .is_none(),
                "当远端长度已达 total 时必须拒绝探针"
            );
        }

        // 场景 A: 非连续区间续传 [0..2M) + [6M..8M) (remote_size = 8 MiB) + isolate_concurrent_writers(true).
        // 门控 3 必须在 >= 8 MiB 探针拦截隔离句柄, 强制 TRUNC 重开并重置 resume, 最终 100% 字节一致且零句柄泄漏!
        {
            let fs = MockFs::shared();
            let remote_path = "/p01a/file.bin";
            let tag = part_tag("p01-a", remote_path, 0);
            let part_path = remote_part_path(remote_path, &tag);
            let mut remote_init = vec![0u8; 8 * 1024 * 1024];
            remote_init[..2 * 1024 * 1024].copy_from_slice(&payload[..2 * 1024 * 1024]);
            remote_init[6 * 1024 * 1024..8 * 1024 * 1024]
                .copy_from_slice(&payload[6 * 1024 * 1024..8 * 1024 * 1024]);
            {
                let mut g = fs.lock().unwrap();
                g.mkdir_all("/p01a");
                g.put_file(&part_path, remote_init);
                g.set_isolate_concurrent_writers(true);
            }

            let mut resume = TransferResume::new(total as u64, local_mtime);
            resume.completed.insert(0, 2 * 1024 * 1024);
            resume.completed.insert(6 * 1024 * 1024, 8 * 1024 * 1024);

            let dialer = Arc::new(MockPoolDialer::new(
                "SSH-2.0-OpenSSH_9.6",
                fs.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src, remote_path, "p01-a", "s1", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(total as u64)),
                None,
            )
            .await
            .expect("非连续续传在隔离句柄降级后应无损完成");

            assert_eq!(out.workers_used, 1, "隔离句柄下绝不能假阳性放行并行上传");
            assert_eq!(out.resumed_bytes, 0, "降级截断重传后 resumed_bytes 应归零");
            assert!(
                out.parallel_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("fstat")),
                "应记录 fstat 探针不匹配原因: {:?}",
                out.parallel_fallback_reason
            );
            assert_eq!(fs.lock().unwrap().read_file(remote_path), Some(payload.clone()));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }

        // 场景 B: 连续前缀续传 [0..2M) 但远端带未确认尾余量 (remote_size = 5 MiB) + isolate_concurrent_writers(true).
        {
            let fs = MockFs::shared();
            let remote_path = "/p01b/file.bin";
            let tag = part_tag("p01-b", remote_path, 0);
            let part_path = remote_part_path(remote_path, &tag);
            let mut remote_init = vec![0xEEu8; 5 * 1024 * 1024];
            remote_init[..2 * 1024 * 1024].copy_from_slice(&payload[..2 * 1024 * 1024]);
            {
                let mut g = fs.lock().unwrap();
                g.mkdir_all("/p01b");
                g.put_file(&part_path, remote_init);
                g.set_isolate_concurrent_writers(true);
            }

            let mut resume = TransferResume::new(total as u64, local_mtime);
            resume.completed.insert(0, 2 * 1024 * 1024);

            let dialer = Arc::new(MockPoolDialer::new(
                "SSH-2.0-OpenSSH_9.6",
                fs.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src, remote_path, "p01-b", "s1", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(total as u64)),
                None,
            )
            .await
            .expect("带尾余量续传在隔离句柄降级后应无损完成");

            assert_eq!(out.workers_used, 1);
            assert_eq!(out.resumed_bytes, 0);
            assert!(
                out.parallel_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("fstat")),
                "应记录 fstat 探针拦截原因: {:?}",
                out.parallel_fallback_reason
            );
            assert_eq!(fs.lock().unwrap().read_file(remote_path), Some(payload.clone()));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }

        // 场景 C: 续传时远端长度已达 total (remote_size == total), 无偏移可令文件增长 -> 直接拒绝探针回落单流.
        {
            let fs = MockFs::shared();
            let remote_path = "/p01c/file.bin";
            let tag = part_tag("p01-c", remote_path, 0);
            let part_path = remote_part_path(remote_path, &tag);
            let mut remote_init = vec![0xCCu8; total];
            remote_init[..2 * 1024 * 1024].copy_from_slice(&payload[..2 * 1024 * 1024]);
            {
                let mut g = fs.lock().unwrap();
                g.mkdir_all("/p01c");
                g.put_file(&part_path, remote_init);
                g.set_isolate_concurrent_writers(true);
            }

            let mut resume = TransferResume::new(total as u64, local_mtime);
            resume.completed.insert(0, 2 * 1024 * 1024);

            let dialer = Arc::new(MockPoolDialer::new(
                "SSH-2.0-OpenSSH_9.6",
                fs.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let out = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src, remote_path, "p01-c", "s1", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(total as u64)),
                None,
            )
            .await
            .expect("remote_size == total 续传应回落单流并无损覆盖写完");

            assert_eq!(out.workers_used, 1);
            assert_eq!(out.resumed_bytes, 2 * 1024 * 1024);
            assert!(
                out.parallel_fallback_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("beyond remote size")),
                "应记录跳过探针原因: {:?}",
                out.parallel_fallback_reason
            );
            assert_eq!(fs.lock().unwrap().read_file(remote_path), Some(payload));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }
    }

    #[tokio::test]
    async fn p0_2_gate3_cancel_and_local_file_worker_finish_never_deadlocks() {
        let tmp = TempDirGuard(unique_temp_dir("p0-2-deadlock"));
        let registry = PartOwnerRegistry::new();

        // 1) 直接测试 LocalFileWorker::finish(false) 在仍有活跃 LocalFileClient 克隆时绝不死锁.
        {
            let file_path = tmp.0.join("worker-shutdown.bin");
            std::fs::write(&file_path, b"shutdown-test-payload").unwrap();
            let std_file = std::fs::File::open(&file_path).unwrap();
            let worker = LocalFileWorker::spawn_reader(std_file).unwrap();
            let _still_alive_client = worker.client().unwrap();
            tokio::time::timeout(Duration::from_secs(2), worker.finish(false))
                .await
                .expect("存在未释放 LocalFileClient 时 finish(false) 不得死锁")
                .expect("LocalFileWorker 应正常退出");
        }

        // 2) 门控 3 探针期间触发取消: 必须在 3s 内返回 Cancelled, 零死锁且零句柄泄漏.
        {
            let payload = make_pattern_data(12 * 1024 * 1024 + 65_536, 0x3D);
            let src = tmp.0.join("gate3-cancel.bin");
            std::fs::write(&src, &payload).unwrap();
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/p02");
            let cancel = CancellationToken::new();
            let cancel_f = cancel.clone();
            let fs_f = fs.clone();
            let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
                let inner = Arc::new(MockSftp::with_config(
                    fs_f.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        ..MockSftpConfig::default()
                    },
                ));
                Arc::new(CancelOnGate3WriteSftp {
                    inner,
                    cancel: cancel_f.clone(),
                    trigger_on_write: link_id == 2,
                }) as Arc<dyn SftpClient>
            });
            let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
                "SSH-2.0-OpenSSH_9.6",
                factory,
            ));
            let pool = TransferPool::with_config(dialer, fast_pool_config(4));
            let mut resume = TransferResume::default();
            let err = tokio::time::timeout(
                Duration::from_secs(3),
                run_upload(
                    &pool,
                    &registry,
                    &UploadRequest::new(&src, "/p02/file.bin", "p02-c", "s1", true),
                    &mut resume,
                    cancel,
                    Arc::new(ProgressSink::noop(payload.len() as u64)),
                    None,
                ),
            )
            .await
            .expect("门控 3 阶段取消必须在 3s 内返回而不得死锁")
            .expect_err("取消应返回错误");
            assert!(is_transfer_cancelled(&err));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }
    }

    #[tokio::test]
    async fn p0_3_upload_close_handle_failure_blocks_commit_gate4() {
        let tmp = TempDirGuard(unique_temp_dir("p0-3-gate4"));
        let registry = PartOwnerRegistry::new();
        let payload = make_pattern_data(256 * 1024 + 777, 0x6B);
        let src = tmp.0.join("gate4.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/gate4");
        let inject_close_fail = Arc::new(AtomicBool::new(true));
        let inject_c = Arc::clone(&inject_close_fail);
        let fs_f = fs.clone();
        let factory: SftpFactory = Arc::new(move |_link_id, _seq| {
            let client = MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            );
            if inject_c.swap(false, Ordering::AcqRel) {
                client.inject_next_error(MockOpKind::CloseHandle, SftpError::Closed);
            }
            Arc::new(client)
        });
        let dialer = Arc::new(MockPoolDialer::with_factory("SSH-2.0-OpenSSH_9.6", factory));
        let pool = TransferPool::with_config(dialer, fast_pool_config(2));

        let req = UploadRequest::new(&src, "/gate4/final.bin", "p03-close", "s1", true);
        let mut resume = TransferResume::default();
        let err = run_upload(
            &pool,
            &registry,
            &req,
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(payload.len() as u64)),
            None,
        )
        .await
        .expect_err("close_handle 失败时门控 4 必须阻止提交并返回可重试错误");
        assert!(is_transfer_retryable(&err), "close_handle 断连应可重试: {err:#}");
        assert!(
            fs.lock().unwrap().read_file("/gate4/final.bin").is_none(),
            "门控 4 违背: close_handle 失败后绝不可将临时文件改名落地"
        );

        // 重试时连接健康: 校验后正常关闭句柄并原子改名落地.
        let out = run_upload(
            &pool,
            &registry,
            &req,
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(payload.len() as u64)),
            None,
        )
        .await
        .expect("重试且 close_handle 成功后应原子提交");
        assert_eq!(out.total_bytes, payload.len() as u64);
        assert_eq!(fs.lock().unwrap().read_file("/gate4/final.bin"), Some(payload));
    }

    #[tokio::test]
    async fn p0_4_download_short_read_with_serialized_write_lock_never_deadlocks() {
        let tmp = TempDirGuard(unique_temp_dir("p0-4-short"));
        let registry = PartOwnerRegistry::new();
        let payload = make_pattern_data(1536 * 1024 + 1234, 0x91);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/p04/short-lock.bin", payload.clone());

        let fs_f = fs.clone();
        let factory: DynSftpFactory = Arc::new(move |_link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    max_read_chunk: Some(16_384),
                    ..MockSftpConfig::default()
                },
            ));
            Arc::new(SerializedShortReadSftp {
                inner,
                write_serialize: Arc::new(tokio::sync::Mutex::new(())),
            }) as Arc<dyn SftpClient>
        });
        let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(dialer, fast_pool_config(2));

        let dst = tmp.0.join("short-lock.bin");
        let mut resume = TransferResume::default();
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            run_download(
                &pool,
                &registry,
                &DownloadRequest::new(&dst, "/p04/short-lock.bin", "p04-dl", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(payload.len() as u64)),
                None,
            ),
        )
        .await
        .expect("串行写锁 + 乱序 + 短读下载绝不得自锁超时")
        .expect("下载应完整成功");

        assert!(out.report.short_reads >= 1);
        assert_eq!(out.report.effective_chunk, 16_384);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    /// 模拟单 TCP 限速慢连接 (串行化读延迟 + 小单次读长), 用于验证下载尾片竞速接管与 Lemon Eviction.
    struct SlowThrottledReadSftp {
        inner: Arc<MockSftp>,
        throttle_lock: Arc<tokio::sync::Mutex<()>>,
        per_read_delay: Duration,
        max_chunk: usize,
    }

    impl SftpClient for SlowThrottledReadSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            let inner = Arc::clone(&self.inner);
            let lock = Arc::clone(&self.throttle_lock);
            let delay = self.per_read_delay;
            let cap = self.max_chunk as u32;
            let h = handle.clone();
            Box::pin(async move {
                let _guard = lock.lock().await;
                tokio::time::sleep(delay).await;
                inner.read(&h, offset, len.min(cap)).await
            })
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    /// 记录首个写包到达时间与累计写入字节的包装器, 用于验证上传零等待起步与延迟门控 3 隔离回滚.
    struct TrackedWriteSftp {
        inner: Arc<MockSftp>,
        first_write_at: Arc<Mutex<Option<Instant>>>,
        written_bytes: Arc<AtomicU64>,
    }

    impl SftpClient for TrackedWriteSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            self.inner.read(handle, offset, len)
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            let mut slot = self
                .first_write_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            slot.get_or_insert_with(Instant::now);
            drop(slot);
            self.written_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    /// 辅助连接延迟拨号器: 第 1 条连接即时建立, 后续辅助连接延迟指定时长建立, 用于精确构造异步门控 3 并发窗口.
    struct DelayedAuxDialer {
        next_id: AtomicU64,
        banner: String,
        aux_dial_delay: Duration,
        factory: DynSftpFactory,
    }

    impl LinkDialer for DelayedAuxDialer {
        fn dial_transfer_link(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let banner = self.banner.clone();
            let supports_parallel = supports_parallel_upload_banner(&banner);
            let delay = if id > 1 {
                self.aux_dial_delay
            } else {
                Duration::ZERO
            };
            let factory = Arc::clone(&self.factory);
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let link = Arc::new(MockPoolLink {
                    meta: PoolLinkMeta {
                        link_id: id,
                        via_proxy: false,
                        route_label: "直连",
                        remote_banner: banner,
                        supports_parallel_upload: supports_parallel,
                        write_stats: Arc::new(TransferWriteStats::new()),
                        max_channels: 8,
                    },
                    alive: AtomicBool::new(true),
                    open_seq: AtomicUsize::new(0),
                    factory,
                });
                Ok(link as Arc<dyn PoolLinkHandle>)
            })
        }
    }

    #[test]
    fn range_scheduler_tail_hedging_dedup_and_tail_probe_invariants() {
        let total = 14 * 1024 * 1024u64;
        let resume = TransferResume::new(total, Some(42));
        let mut sched = RangeScheduler::from_resume(&resume);

        // 1) claim_tail_aligned_probe 严格领取队尾最后一片, 且满足 >= max(align, initial_remote, highest_dispatched_end).
        let ClaimOutcome::Segment(first) = sched.claim() else {
            panic!("应能领取第 0 片");
        };
        assert_eq!(first.start(), 0);
        assert_eq!(sched.highest_dispatched_end(), first.end());
        let tail_probe = sched
            .claim_tail_aligned_probe(PARALLEL_UPLOAD_PAGE_ALIGN, 4 * 1024 * 1024)
            .expect("应能从队尾领取页对齐探针分片");
        assert_eq!(tail_probe.end(), total);
        assert!(tail_probe.start() >= 4 * 1024 * 1024);
        assert_eq!(tail_probe.start() % PARALLEL_UPLOAD_PAGE_ALIGN, 0);
        // 归还队尾探针后应放回队尾保持顺序.
        sched.return_unstarted(tail_probe.start());

        // 2) pending 非空时严禁触发尾片竞速.
        let now = Instant::now();
        assert!(sched.try_claim_hedge(1_000_000, now + Duration::from_secs(5)).is_none());

        // 领空其余所有分片并全部完成, 仅留 first 在途.
        while let ClaimOutcome::Segment(seg) = sched.claim() {
            sched.complete(seg.start());
        }
        assert_eq!(sched.pending_count(), 0);
        assert_eq!(sched.inflight_count(), 1);

        // 自身速率不足 200 KiB/s 不得接管.
        assert!(
            sched
                .try_claim_hedge(150 * 1024, now + Duration::from_secs(5))
                .is_none()
        );
        // 未满 2s 且无低速采样时不得接管.
        assert!(
            sched
                .try_claim_hedge(1_000_000, now + Duration::from_millis(500))
                .is_none()
        );
        // 写入低速样本 (28 KiB/s) + 已落盘 128 KiB 后立即满足接管条件.
        sched.update_inflight_progress(first.start(), 128 * 1024, 28 * 1024);
        let hedge = sched
            .try_claim_hedge(985 * 1024, now + Duration::from_millis(600))
            .expect("低速拖尾分片应被健康快连接管");
        assert_eq!(hedge.seg_start, first.start());
        assert_eq!(hedge.resume_from, 128 * 1024);
        assert_eq!(hedge.seg_end, first.end());
        // 同一慢片最多允许 1 个竞速接管者, 防止并发风暴.
        assert!(
            sched
                .try_claim_hedge(985 * 1024, now + Duration::from_secs(10))
                .is_none()
        );

        // 3) record_unique_progress 严格按区间去重, 重叠写入不重复计数且总计不超过 total.
        assert_eq!(sched.record_unique_progress(0, 128 * 1024), 128 * 1024);
        assert_eq!(sched.record_unique_progress(64 * 1024, 256 * 1024), 128 * 1024);
        assert_eq!(sched.record_unique_progress(0, 256 * 1024), 0);

        // 任一方先完成即登记 is_segment_complete.
        assert!(!sched.is_segment_complete(first.start()));
        sched.complete(first.start());
        assert!(sched.is_segment_complete(first.start()));
        assert!(sched.is_complete());

        // 4) 完全卡死 (0 B/s 且无速率样本) 的慢片在运行 >= 2s 后同样应触发竞速接管.
        let mut frozen_sched = RangeScheduler::from_resume(&resume);
        let ClaimOutcome::Segment(frozen_seg) = frozen_sched.claim() else {
            panic!("应能领取第 0 片");
        };
        while let ClaimOutcome::Segment(seg) = frozen_sched.claim() {
            frozen_sched.complete(seg.start());
        }
        assert!(
            frozen_sched
                .try_claim_hedge(500 * 1024, Instant::now() + Duration::from_secs(1))
                .is_none()
        );
        let frozen_hedge = frozen_sched
            .try_claim_hedge(500 * 1024, Instant::now() + Duration::from_secs(3))
            .expect("卡死满 2s 的 0 B/s 分片应被健康快连接管");
        assert_eq!(frozen_hedge.seg_start, frozen_seg.start());
        assert_eq!(frozen_hedge.resume_from, frozen_seg.start());
        assert_eq!(frozen_hedge.seg_end, frozen_seg.end());
    }

    #[tokio::test]
    async fn download_tail_hedging_fast_link_takes_over_slow_link_without_double_progress() {
        let tmp = TempDirGuard(unique_temp_dir("tail-hedge"));
        let registry = PartOwnerRegistry::new();
        let total = 12 * 1024 * 1024 + 65_536;
        let payload = make_pattern_data(total, 0x6D);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/hedge/archive.bin", payload.clone());

        let fs_f = fs.clone();
        let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    read_delay: if link_id == 1 {
                        Duration::from_millis(1)
                    } else {
                        Duration::ZERO
                    },
                    ..MockSftpConfig::default()
                },
            ));
            if link_id == 2 {
                // 慢连接: 每次串行读 16 KiB 耗时 550ms (~29 KiB/s), 若无尾片竞速接管,
                // 仅 1 MiB 单片就需 ~35 秒; 有竞速接管后快连在 ~1s 内接管秒收尾.
                Arc::new(SlowThrottledReadSftp {
                    inner,
                    throttle_lock: Arc::new(tokio::sync::Mutex::new(())),
                    per_read_delay: Duration::from_millis(550),
                    max_chunk: 16 * 1024,
                }) as Arc<dyn SftpClient>
            } else {
                inner as Arc<dyn SftpClient>
            }
        });
        let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(
            dialer,
            PoolConfig {
                max_conns: 2,
                single_dir_max_conns: 2,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let updates: Arc<Mutex<Vec<ProgressUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let updates_cb = Arc::clone(&updates);
        let progress = Arc::new(ProgressSink::with_throttle(
            total as u64,
            Duration::ZERO,
            Arc::new(move |u| {
                updates_cb.lock().unwrap().push(u);
            }),
        ));

        let dst = tmp.0.join("archive.bin");
        let mut resume = TransferResume::default();
        let started = Instant::now();
        let out = tokio::time::timeout(
            Duration::from_secs(8),
            run_download(
                &pool,
                &registry,
                &DownloadRequest::new(&dst, "/hedge/archive.bin", "hedge-1", true),
                &mut resume,
                CancellationToken::new(),
                Arc::clone(&progress),
                None,
            ),
        )
        .await
        .expect("快连尾片竞速接管应在 8s 内完成 (远快于慢连单独 35s 拖尾)")
        .expect("尾片竞速下载应无损成功");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(6),
            "尾片竞速接管应显著缩短耗时, 实际={elapsed:?}"
        );
        assert_eq!(out.workers_used, 2);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        assert_eq!(progress.done_bytes(), total as u64);
        assert!(out.report.max_window >= out.report.peak_window);

        // 严防 ProgressSink 双倍计字节: 全程 actual_bytes 永不超 total, 提交前严格 < total.
        {
            let list = updates.lock().unwrap();
            assert!(!list.is_empty());
            for u in list.iter() {
                assert!(
                    u.actual_bytes <= total as u64,
                    "ProgressSink 严禁超额双计: actual={} > total={total}",
                    u.actual_bytes
                );
                if !u.committed {
                    assert!(u.reported_bytes < total as u64);
                }
            }
            let last = list.last().unwrap();
            assert!(last.committed && last.reported_bytes == total as u64);
        }

        // 验证慢连 (link_id == 2) 被淘汰退出时上报低速并触发 Lemon Eviction 移出活跃池.
        let snap = pool.snapshot();
        assert!(
            !snap.links.iter().any(|l| l.link_id == 2),
            "被竞速淘汰的极慢连接应由 Lemon Eviction 移出活跃池: {:?}",
            snap.links
        );
    }

    #[tokio::test]
    async fn upload_zero_wait_start_and_dynamic_expand_after_download_releases() {
        let tmp = TempDirGuard(unique_temp_dir("up-dyn-exp"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024;
        let payload = make_pattern_data(total, 0x51);
        let src = tmp.0.join("dyn-14m.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/dyn");
        let first_write_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let first_write_clone = Arc::clone(&first_write_at);
        let written_total = Arc::new(AtomicU64::new(0));
        let written_clone = Arc::clone(&written_total);
        let fs_f = fs.clone();
        let factory: DynSftpFactory = Arc::new(move |_link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    // 跨分片无排空流水线下 14 MiB (~113 块) 在 6ms 延迟下不足 60ms 即已单流传完;
                    // 设 60ms 典型公网 RTT, 确保 200ms 下载释放时文件仍处于传输中段以真实检验后台动态扩容.
                    write_delay: Duration::from_millis(60),
                    ..MockSftpConfig::default()
                },
            ));
            Arc::new(TrackedWriteSftp {
                inner,
                first_write_at: Arc::clone(&first_write_clone),
                written_bytes: Arc::clone(&written_clone),
            }) as Arc<dyn SftpClient>
        });
        let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(
            dialer,
            PoolConfig {
                max_conns: 4,
                single_dir_max_conns: 4,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        // 先用 3 条下载租约占满 4 连池中的 3 条连接, 模拟 mev300 上传起步撞下载收尾 (此时上传配额为 1).
        let dl_cancel = CancellationToken::new();
        let no_cancel = dl_cancel.subscribe();
        let dl1 = pool
            .acquire_channel(TransferLane::Download, &no_cancel)
            .await
            .unwrap();
        let dl2 = pool
            .acquire_distinct_channel(TransferLane::Download, &[dl1.link_id()], &no_cancel)
            .await
            .unwrap();
        let dl3 = pool
            .acquire_distinct_channel(
                TransferLane::Download,
                &[dl1.link_id(), dl2.link_id()],
                &no_cancel,
            )
            .await
            .unwrap();
        assert_eq!(pool.max_upload_workers(), 1);

        // 200ms 后模拟下载完成释放连接.
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(dl1);
            drop(dl2);
            drop(dl3);
        });

        let started = Instant::now();
        let mut resume = TransferResume::default();
        let out = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, "/dyn/file.bin", "dyn-up-1", "s-dyn", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("零等待起步 + 后台动态扩路上传应成功");
        releaser.await.unwrap();

        let first_write_delay = first_write_at
            .lock()
            .unwrap()
            .expect("Worker 0 应已发起写入")
            .saturating_duration_since(started);
        assert!(
            first_write_delay < Duration::from_millis(160),
            "Worker 0 必须在 t=0 立刻开传 (远早于 200ms 下载释放), 实际首写延迟={first_write_delay:?}"
        );
        assert!(
            out.workers_used >= 2,
            "下载 200ms 释放后后台必须通过门控 3 自动扩至多路并行, 实际 workers_used={}",
            out.workers_used
        );
        assert!(out.parallel_fallback_reason.is_none());
        assert_eq!(fs.lock().unwrap().read_file("/dyn/file.bin"), Some(payload));
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        assert!(out.report.max_window >= out.report.peak_window);
    }

    #[tokio::test]
    async fn upload_async_gate3_isolated_writers_resets_cleanly_after_worker0_writes() {
        let tmp = TempDirGuard(unique_temp_dir("async-iso"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024;
        let payload = make_pattern_data(total, 0x8B);
        let src = tmp.0.join("iso-14m.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        {
            let mut g = fs.lock().unwrap();
            g.mkdir_all("/async-s3");
            g.set_isolate_concurrent_writers(true);
        }
        let first_write_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let link1_written = Arc::new(AtomicU64::new(0));
        let link1_written_f = Arc::clone(&link1_written);
        let written_before_link2 = Arc::new(AtomicU64::new(0));
        let written_before_link2_f = Arc::clone(&written_before_link2);
        let first_write_f = Arc::clone(&first_write_at);
        let fs_f = fs.clone();
        let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
            if link_id == 2 {
                written_before_link2_f.store(
                    link1_written_f.load(Ordering::Acquire),
                    Ordering::Release,
                );
            }
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    write_delay: Duration::from_millis(2),
                    ..MockSftpConfig::default()
                },
            ));
            if link_id == 1 {
                Arc::new(TrackedWriteSftp {
                    inner,
                    first_write_at: Arc::clone(&first_write_f),
                    written_bytes: Arc::clone(&link1_written_f),
                }) as Arc<dyn SftpClient>
            } else {
                inner as Arc<dyn SftpClient>
            }
        });
        let dialer = Arc::new(DelayedAuxDialer {
            next_id: AtomicU64::new(1),
            banner: "SSH-2.0-OpenSSH_9.6".to_owned(),
            aux_dial_delay: Duration::from_millis(120),
            factory,
        });
        let pool = TransferPool::with_config(
            dialer,
            PoolConfig {
                max_conns: 4,
                single_dir_max_conns: 4,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let mut resume = TransferResume::default();
        let out = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, "/async-s3/file.bin", "async-iso-1", "s-iso", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("Worker 0 已开传后异步门控 3 测出隔离句柄应截断重传并 100% 无损完成");

        assert!(
            written_before_link2.load(Ordering::Acquire) > 0,
            "在 Worker 1 完成拨号进入门控 3 前, Worker 0 应已实际写出数据"
        );
        assert_eq!(out.workers_used, 1);
        assert_eq!(out.resumed_bytes, 0);
        assert!(
            out.parallel_fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("fstat probe mismatch")),
            "应记录 fstat 探针不匹配原因: {:?}",
            out.parallel_fallback_reason
        );
        assert_eq!(
            fs.lock().unwrap().read_file("/async-s3/file.bin"),
            Some(payload)
        );
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn window_controller_upload_cold_start_256k_and_multi_worker_max_window() {
        // 1) 上传冷启动初始窗严格按 WINDOW_UPLOAD_INITIAL_BYTES (256 KiB) 收敛:
        // 130,816 B -> 2 块, 65,536 B -> 4 块, 32,512 B -> 8 块; 下载仍保持 WINDOW_INITIAL_CHUNKS (8 块).
        let t0 = Instant::now();
        let mut up_128k = WindowController::with_chunk(
            WindowProfile::UploadDedicated,
            SFTP_UPLOAD_CAP_CHUNK,
            Some(Duration::from_millis(80)),
        );
        assert_eq!(up_128k.current_window(), 2);
        assert_eq!(up_128k.target_window(t0, false), 2);
        assert_eq!(up_128k.max_window(), 12);
        // 收到首包 ACK 即快速倍增爬窗.
        up_128k.record_ack(SFTP_UPLOAD_CAP_CHUNK as u64, 1, t0 + Duration::from_millis(80));
        assert!(up_128k.current_window() >= 4);

        let up_64k = WindowController::with_chunk(
            WindowProfile::UploadDedicated,
            65_536,
            Some(Duration::from_millis(80)),
        );
        assert_eq!(up_64k.current_window(), 4);

        let up_32k = WindowController::with_chunk(
            WindowProfile::UploadDedicated,
            32_512,
            Some(Duration::from_millis(80)),
        );
        assert_eq!(up_32k.current_window(), 8);

        let dl_64k = WindowController::with_chunk(
            WindowProfile::DownloadDedicated,
            SFTP_DOWNLOAD_CAP_CHUNK,
            Some(Duration::from_millis(80)),
        );
        assert_eq!(dl_64k.current_window(), WINDOW_INITIAL_CHUNKS);

        // 2) 多路 (最多 4 路) 并行上传报告中 max_window 必须对齐总上限且严格 >= peak_window.
        let tmp = TempDirGuard(unique_temp_dir("max-win-4w"));
        let registry = PartOwnerRegistry::new();
        let total = 16 * 1024 * 1024;
        let payload = make_pattern_data(total, 0x2F);
        let src = tmp.0.join("win-16m.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/win");
        let cfg = MockSftpConfig {
            limits: openssh_limits(),
            write_delay: Duration::from_millis(3),
            ..MockSftpConfig::default()
        };
        let dialer = Arc::new(MockPoolDialer::new("SSH-2.0-OpenSSH_9.6", fs.clone(), cfg));
        let pool = TransferPool::with_config(
            dialer,
            PoolConfig {
                max_conns: 5,
                single_dir_max_conns: 4,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );
        let mut resume = TransferResume::default();
        let out = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, "/win/file.bin", "win-up-4", "s-win", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("4 路并行上传应成功");

        assert!(
            out.workers_used >= 2 && out.workers_used <= PARALLEL_UPLOAD_MAX_WORKERS,
            "应启用 2..=4 路并行上传, 实际={}",
            out.workers_used
        );
        assert!(
            out.report.max_window >= out.report.peak_window,
            "多路汇总 max_window ({}) 必须 >= peak_window ({})",
            out.report.max_window,
            out.report.peak_window
        );
        assert_eq!(out.report.max_window, 12 * out.workers_used);
        let summary = out.report.format_summary();
        assert!(summary.contains(&format!("(max {})", out.report.max_window)));
        assert_eq!(fs.lock().unwrap().read_file("/win/file.bin"), Some(payload));
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    /// 统计 TRUNC 打开次数并按需注入 close_handle 失败的包装器, 用于验证 FallbackReset 严禁复用不健康租约或误进第 2 轮 TRUNC.
    struct TrackTruncAndFailCloseSftp {
        inner: Arc<MockSftp>,
        trunc_opens: Arc<AtomicUsize>,
        fail_close: bool,
    }

    impl SftpClient for TrackTruncAndFailCloseSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            if flags.contains(SftpOpenFlags::TRUNC) {
                self.trunc_opens.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            if self.fail_close {
                return Box::pin(async { Err(SftpError::Closed) });
            }
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            self.inner.read(handle, offset, len)
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn upload_fallback_reset_close_handle_failure_never_reuses_lease_or_truncates() {
        let tmp = TempDirGuard(unique_temp_dir("reset-close-fail"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024;
        let payload = make_pattern_data(total, 0xD4);
        let src = tmp.0.join("reset-fail-14m.bin");
        std::fs::write(&src, &payload).unwrap();

        // 子场景 A: FallbackReset 期间主句柄 handle0 (link_id == 1) close_handle 失败 ->
        // 绝不复用不健康租约、绝不进入第 2 轮 TRUNC, 必须置 remote_dirty_abort 清零 resume 并返回可重试错误!
        for (tag, fail_link_id) in [("handle0", 1u64), ("handle1", 2u64)] {
            let fs = MockFs::shared();
            {
                let mut g = fs.lock().unwrap();
                g.mkdir_all("/reset-fail");
                g.set_isolate_concurrent_writers(true);
            }
            let trunc_opens = Arc::new(AtomicUsize::new(0));
            let trunc_f = Arc::clone(&trunc_opens);
            let fs_f = fs.clone();
            let link1_sftp_cell: Arc<Mutex<Option<Arc<MockSftp>>>> = Arc::new(Mutex::new(None));
            let link1_cell_f = Arc::clone(&link1_sftp_cell);
            let factory: DynSftpFactory = Arc::new(move |link_id, seq| {
                let inner = Arc::new(MockSftp::with_config(
                    fs_f.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        write_delay: Duration::from_millis(2),
                        ..MockSftpConfig::default()
                    },
                ));
                if link_id == 1 && seq == 0 {
                    *link1_cell_f.lock().unwrap() = Some(Arc::clone(&inner));
                }
                Arc::new(TrackTruncAndFailCloseSftp {
                    inner,
                    trunc_opens: Arc::clone(&trunc_f),
                    fail_close: link_id == fail_link_id && seq == 0,
                }) as Arc<dyn SftpClient>
            });
            let dialer = Arc::new(DelayedAuxDialer {
                next_id: AtomicU64::new(1),
                banner: "SSH-2.0-OpenSSH_9.6".to_owned(),
                aux_dial_delay: Duration::from_millis(80),
                factory,
            });
            let pool = TransferPool::with_config(
                dialer,
                PoolConfig {
                    max_conns: 4,
                    single_dir_max_conns: 4,
                    expand_gap: Duration::ZERO,
                    ..PoolConfig::default()
                },
            );

            let remote = format!("/reset-fail/{tag}.bin");
            let mut resume = TransferResume::default();
            let err = run_upload(
                &pool,
                &registry,
                &UploadRequest::new(&src, &remote, format!("rf-{tag}"), "s-rf", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(total as u64)),
                None,
            )
            .await
            .expect_err("FallbackReset 期间关闭句柄失败必须中止并交外层重试");

            assert!(
                is_transfer_retryable(&err),
                "[{tag}] 句柄关闭失败应返回可重试错误, 实际: {err:#}"
            );
            assert_eq!(
                trunc_opens.load(Ordering::Relaxed),
                1,
                "[{tag}] 句柄未关净时严禁进入第 2 轮 TRUNC 重开"
            );
            assert_eq!(
                resume.completed_bytes(),
                0,
                "[{tag}] 脏写中止必须清零 resume 避免下轮续传损坏前缀"
            );
            assert!(
                fs.lock().unwrap().read_file(&remote).is_none(),
                "[{tag}] 失败路径绝不可落地目标文件"
            );
            if fail_link_id == 1 {
                let sftp1 = link1_sftp_cell
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("应已建立 link 1 首通道");
                assert!(
                    sftp1.is_closed(),
                    "[{tag}] handle0 关闭失败后该不健康通道必须被中止丢弃而绝不回池复用"
                );
            }
        }
    }

    #[test]
    fn range_scheduler_return_unstarted_respects_active_hedge_and_flushed_progress() {
        let total = 14 * 1024 * 1024u64;
        let resume = TransferResume::new(total, Some(7));

        // 1) 预领分片 B 已被快连竞速接管 (active_runners == 2) 时, 原持有者调 return_unstarted(B):
        //    必须仅递减 active_runners 而不从 inflight 移除、不塞回 pending, 待快连完成后整体 is_complete.
        {
            let mut sched = RangeScheduler::from_resume(&resume);
            let ClaimOutcome::Segment(seg_a) = sched.claim() else {
                panic!("应能领取分片 A");
            };
            let seg_b = sched.try_claim_prefetch().expect("应能预领分片 B");
            while let ClaimOutcome::Segment(s) = sched.claim() {
                sched.complete(s.start());
            }
            sched.complete(seg_a.start());
            assert_eq!(sched.pending_count(), 0);
            assert_eq!(sched.inflight_count(), 1);

            let now = Instant::now();
            sched.update_inflight_progress(seg_b.start(), seg_b.start(), 20 * 1024);
            let hedge = sched
                .try_claim_hedge(900 * 1024, now + Duration::from_secs(3))
                .expect("快连应接管在途预领分片 B");
            assert_eq!(hedge.seg_start, seg_b.start());

            // 慢连退出前归还未启动的预领分片 B: 不得破坏快连的在途状态或重复回队!
            sched.return_unstarted(seg_b.start());
            assert_eq!(sched.pending_count(), 0);
            assert_eq!(sched.inflight_count(), 1);
            assert!(!sched.is_segment_complete(seg_b.start()));

            sched.complete(seg_b.start());
            assert!(sched.is_segment_complete(seg_b.start()));
            assert!(sched.is_complete());
        }

        // 2) 分片已被对端完成时, 延迟到达的 return_unstarted 必须为空操作.
        {
            let mut sched = RangeScheduler::from_resume(&resume);
            let ClaimOutcome::Segment(seg) = sched.claim() else {
                panic!("应能领取分片");
            };
            while let ClaimOutcome::Segment(s) = sched.claim() {
                sched.complete(s.start());
            }
            sched.complete(seg.start());
            assert!(sched.is_complete());
            sched.return_unstarted(seg.start());
            assert_eq!(sched.pending_count(), 0);
            assert!(sched.is_complete());
        }

        // 3) active_runners == 1 且已有部分 flushed_end 进展时, return_unstarted 须保留已落盘前缀仅回队剩余区间.
        {
            let mut sched = RangeScheduler::from_resume(&resume);
            let ClaimOutcome::Segment(seg) = sched.claim() else {
                panic!("应能领取分片");
            };
            let flushed = seg.start() + 256 * 1024;
            sched.update_inflight_progress(seg.start(), flushed, 500 * 1024);
            sched.return_unstarted(seg.start());
            let ClaimOutcome::Segment(reclaimed) = sched.claim() else {
                panic!("应能重新领取剩余区间");
            };
            assert_eq!(reclaimed.range, ByteRange::new(flushed, seg.end()));
        }
    }

    /// 模拟动态切速的下载包装器:
    /// - 链接 2 首块极慢 (600ms / 16 KiB, 触发快连竞速接管), 待链接 1 作为竞速者切入后立即全速冲线反超;
    /// - 链接 1 跑完主体 (< 500ms, recent_rate 仍为 None) 后以 `is_hedge == true` 且 `seg_bytes == 0` 落败退出.
    struct RaceReversalReadSftp {
        inner: Arc<MockSftp>,
        link_id: u64,
        hedge_trigger_offset: Arc<AtomicU64>,
        link2_first_slow_done: Arc<AtomicBool>,
        hedge_entered: Arc<AtomicBool>,
        hedge_notify: Arc<Notify>,
    }

    impl SftpClient for RaceReversalReadSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            let inner = Arc::clone(&self.inner);
            let h = handle.clone();
            let link_id = self.link_id;
            let trigger = Arc::clone(&self.hedge_trigger_offset);
            let slow_done = Arc::clone(&self.link2_first_slow_done);
            let hedge_entered = Arc::clone(&self.hedge_entered);
            let hedge_notify = Arc::clone(&self.hedge_notify);
            Box::pin(async move {
                if link_id == 2 {
                    let _ = trigger.compare_exchange(
                        u64::MAX,
                        offset,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    );
                    if !slow_done.swap(true, Ordering::AcqRel) {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        return inner.read(&h, offset, len.min(16 * 1024)).await;
                    }
                    // 等 link 1 真正以 is_hedge 进入该片后再高速冲线, 确保精确覆盖 is_hedge 0 B 落败路径.
                    if !hedge_entered.load(Ordering::Acquire) {
                        let notified = hedge_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !hedge_entered.load(Ordering::Acquire) {
                            let _ = tokio::time::timeout(Duration::from_millis(800), notified).await;
                        }
                    }
                    inner.read(&h, offset, len).await
                } else {
                    let seg_off = trigger.load(Ordering::Acquire);
                    if seg_off != u64::MAX
                        && offset >= seg_off
                        && offset < seg_off + 2 * 1024 * 1024
                    {
                        hedge_entered.store(true, Ordering::Release);
                        hedge_notify.notify_waiters();
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    inner.read(&h, offset, len).await
                }
            })
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn download_hedge_loser_fast_link_not_falsely_evicted_on_zero_bytes() {
        let tmp = TempDirGuard(unique_temp_dir("hedge-no-evict"));
        let registry = PartOwnerRegistry::new();
        let total = 12 * 1024 * 1024 + 65_536;
        let payload = make_pattern_data(total, 0x77);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/race/file.bin", payload.clone());

        let trigger = Arc::new(AtomicU64::new(u64::MAX));
        let slow_done = Arc::new(AtomicBool::new(false));
        let hedge_entered = Arc::new(AtomicBool::new(false));
        let hedge_notify = Arc::new(Notify::new());
        let fs_f = fs.clone();
        let trigger_f = Arc::clone(&trigger);
        let slow_done_f = Arc::clone(&slow_done);
        let hedge_entered_f = Arc::clone(&hedge_entered);
        let hedge_notify_f = Arc::clone(&hedge_notify);
        let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            Arc::new(RaceReversalReadSftp {
                inner,
                link_id,
                hedge_trigger_offset: Arc::clone(&trigger_f),
                link2_first_slow_done: Arc::clone(&slow_done_f),
                hedge_entered: Arc::clone(&hedge_entered_f),
                hedge_notify: Arc::clone(&hedge_notify_f),
            }) as Arc<dyn SftpClient>
        });
        let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(
            dialer,
            PoolConfig {
                max_conns: 2,
                single_dir_max_conns: 2,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let dst = tmp.0.join("race.bin");
        let mut resume = TransferResume::default();
        let out = run_download(
            &pool,
            &registry,
            &DownloadRequest::new(&dst, "/race/file.bin", "race-1", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("竞速反超场景下载应无损完成");

        assert_eq!(out.workers_used, 2);
        assert!(
            hedge_entered.load(Ordering::Acquire),
            "link 1 应已作为竞速接管者切入 link 2 分片"
        );
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        // 关键回归断言: 健康快连 link 1 作为竞速接管者以 0 B 落败退出后绝不得误报 0 B/s 被 Lemon Eviction 踢出池!
        let snap = pool.snapshot();
        assert!(
            snap.links.iter().any(|l| l.link_id == 1),
            "健康快连 link 1 绝不得因竞速落败被误杀踢出池: {:?}",
            snap.links
        );
    }

    #[test]
    fn active_sftp_guard_unregisters_before_lease_recycle_so_abort_never_kills_sibling() {
        let fs = MockFs::shared();
        let sftp_recycled = Arc::new(MockSftp::new(fs.clone()));
        let sftp_active = Arc::new(MockSftp::new(fs));

        let registry = ActiveSftpRegistry::new();
        let guard_recycled = registry.register(sftp_recycled.clone());
        let _guard_active = registry.register(sftp_active.clone());

        // 模拟 worker 完成并在归还 ChannelLease 前析构 ActiveSftpGuard.
        drop(guard_recycled);
        registry.abort_all();

        assert!(
            !sftp_recycled.is_closed(),
            "已注销并归还连接池的通道绝不能被后续 abort_all 误杀"
        );
        assert!(
            sftp_active.is_closed(),
            "仍在活跃表中的通道必须被 abort_all 中止"
        );
    }

    #[tokio::test]
    async fn run_upload_commit_uncertain_is_not_retryable_and_preserves_part() {
        let tmp = TempDirGuard(unique_temp_dir("commit-uncertain"));
        let registry = PartOwnerRegistry::new();
        let payload = make_pattern_data(128 * 1024, 0x33);
        let src = tmp.0.join("small.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/uncertain");
        let injected = Arc::new(AtomicBool::new(true));
        let fs_f = fs.clone();
        let injected_f = Arc::clone(&injected);
        let factory: SftpFactory = Arc::new(move |_link_id, _seq| {
            let client = MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            );
            if injected_f.swap(false, Ordering::AcqRel) {
                client.inject_next_error(MockOpKind::PosixRename, SftpError::Closed);
            }
            Arc::new(client)
        });
        let dialer = Arc::new(MockPoolDialer::with_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(dialer, fast_pool_config(2));

        let remote_path = "/uncertain/file.bin";
        let tag = part_tag("unc-1", remote_path, 0);
        let part_path = remote_part_path(remote_path, &tag);
        let mut resume = TransferResume::default();
        let err = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, remote_path, "unc-1", "s-unc", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(payload.len() as u64)),
            None,
        )
        .await
        .expect_err("rename 阶段断连必须返回提交结果未知错误");

        assert!(
            is_transfer_commit_uncertain(&err),
            "应识别为提交结果未知错误: {err:#}"
        );
        assert!(
            !is_transfer_retryable(&err),
            "提交结果未知错误严禁被外层判定为可自动重试: {err:#}"
        );
        assert_eq!(
            fs.lock().unwrap().read_file(&part_path),
            Some(payload),
            "提交结果未知时必须保留远端 .hipssh-part 供人工核对"
        );
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn run_download_local_open_error_closes_remote_handle_on_recycled_channel() {
        let tmp = TempDirGuard(unique_temp_dir("dl-open-err"));
        let registry = PartOwnerRegistry::new();
        let payload = make_pattern_data(64 * 1024, 0x5A);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/dl/file.bin", payload.clone());

        let dialer = Arc::new(MockPoolDialer::new(
            "SSH-2.0-OpenSSH_9.6",
            fs.clone(),
            MockSftpConfig {
                limits: openssh_limits(),
                ..MockSftpConfig::default()
            },
        ));
        let pool = TransferPool::with_config(dialer, fast_pool_config(2));

        // 指向不存在的父目录, 使本地 .hipssh-part 打开在已打开远端 handle0 之后失败.
        let dst = tmp.0.join("missing-parent-dir").join("out.bin");
        let mut resume = TransferResume::default();
        let err = run_download(
            &pool,
            &registry,
            &DownloadRequest::new(&dst, "/dl/file.bin", "dl-err-1", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(payload.len() as u64)),
            None,
        )
        .await
        .expect_err("本地目标父目录不存在时下载应失败");
        assert!(!is_transfer_retryable(&err));
        assert_eq!(
            fs.lock().unwrap().open_handle_count(),
            0,
            "本地创建临时文件失败前必须关闭已打开的远端句柄"
        );

        let (_tx, no_cancel) = watch::channel(false);
        let lease = pool
            .acquire_channel(TransferLane::Download, &no_cancel)
            .await
            .expect("归还的健康通道应可继续复用");
        assert!(!lease.sftp.is_closed());
    }

    struct OutOfOrderCapSftp {
        inner: Arc<MockSftp>,
        zero_hit: Arc<AtomicBool>,
        zero_entered: Arc<Notify>,
        release_zero: Arc<Notify>,
        zero_released: Arc<AtomicBool>,
        max_dispatched_before_release: Arc<AtomicU64>,
    }

    impl SftpClient for OutOfOrderCapSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(&'a self, handle: &'a SftpHandle, offset: u64, len: u32) -> SftpFuture<'a, Bytes> {
            let inner = Arc::clone(&self.inner);
            let h = handle.clone();
            let zero_hit = Arc::clone(&self.zero_hit);
            let zero_entered = Arc::clone(&self.zero_entered);
            let release_zero = Arc::clone(&self.release_zero);
            let zero_released = Arc::clone(&self.zero_released);
            let max_dispatched = Arc::clone(&self.max_dispatched_before_release);
            if !zero_released.load(Ordering::Acquire) {
                max_dispatched.fetch_max(offset.saturating_add(len as u64), Ordering::AcqRel);
            }
            Box::pin(async move {
                if offset == 0 && !zero_released.load(Ordering::Acquire) {
                    let notified = release_zero.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !zero_hit.swap(true, Ordering::AcqRel) {
                        zero_entered.notify_one();
                    }
                    if !zero_released.load(Ordering::Acquire) {
                        notified.await;
                    }
                }
                inner.read(&h, offset, len).await
            })
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn single_stream_download_enforces_ready_cap_on_out_of_order_reads() {
        let tmp = TempDirGuard(unique_temp_dir("dl-ready-cap"));
        let registry = PartOwnerRegistry::new();
        // 8 MiB < SEGMENTED_MIN_BYTES (10 MiB), 强制走单流下载且远大于 4 MiB ready_cap.
        let total = 8 * 1024 * 1024usize;
        let payload = make_pattern_data(total, 0x2D);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/cap/file.bin", payload.clone());

        let zero_hit = Arc::new(AtomicBool::new(false));
        let zero_entered = Arc::new(Notify::new());
        let release_zero = Arc::new(Notify::new());
        let zero_released = Arc::new(AtomicBool::new(false));
        let max_dispatched = Arc::new(AtomicU64::new(0));
        let fs_f = fs.clone();
        let zh_f = Arc::clone(&zero_hit);
        let ze_f = Arc::clone(&zero_entered);
        let rz_f = Arc::clone(&release_zero);
        let zr_f = Arc::clone(&zero_released);
        let md_f = Arc::clone(&max_dispatched);
        let factory: DynSftpFactory = Arc::new(move |_link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            Arc::new(OutOfOrderCapSftp {
                inner,
                zero_hit: Arc::clone(&zh_f),
                zero_entered: Arc::clone(&ze_f),
                release_zero: Arc::clone(&rz_f),
                zero_released: Arc::clone(&zr_f),
                max_dispatched_before_release: Arc::clone(&md_f),
            }) as Arc<dyn SftpClient>
        });
        let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(dialer, fast_pool_config(1));

        let dst = tmp.0.join("cap.bin");
        let pool_c = pool.clone();
        let dst_c = dst.clone();
        let dl_task = tokio::spawn(async move {
            let mut resume = TransferResume::default();
            run_download(
                &pool_c,
                &registry,
                &DownloadRequest::new(&dst_c, "/cap/file.bin", "cap-1", true),
                &mut resume,
                CancellationToken::new(),
                Arc::new(ProgressSink::noop(total as u64)),
                None,
            )
            .await
        });

        // 等待 offset 0 卡住并让后续乱序块填满 ready_cap 背压上限.
        zero_entered.notified().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let dispatched_while_blocked = max_dispatched.load(Ordering::Acquire);
        assert!(
            dispatched_while_blocked < total as u64,
            "单流下载在队头卡住时必须受 ready_cap 背压约束, 不得将整文件全部派发入 ready_chunks: dispatched={dispatched_while_blocked}, total={total}"
        );

        zero_released.store(true, Ordering::Release);
        release_zero.notify_waiters();

        let out = dl_task
            .await
            .unwrap()
            .expect("放行队头读块后单流下载应无损完成");
        assert_eq!(out.workers_used, 1);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    struct FailAfterTailCompleteSftp {
        inner: Arc<MockSftp>,
        link_id: u64,
        total: u64,
        inject_enabled: Arc<AtomicBool>,
        tail_done: Arc<AtomicBool>,
        tail_notify: Arc<Notify>,
    }

    impl SftpClient for FailAfterTailCompleteSftp {
        fn limits(&self) -> SftpLimits {
            self.inner.limits()
        }
        fn has_posix_rename(&self) -> bool {
            self.inner.has_posix_rename()
        }
        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(&'a self, handle: &'a SftpHandle, offset: u64, len: u32) -> SftpFuture<'a, Bytes> {
            self.inner.read(handle, offset, len)
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            let inner = Arc::clone(&self.inner);
            let h = handle.clone();
            let link_id = self.link_id;
            let total = self.total;
            let inject_enabled = Arc::clone(&self.inject_enabled);
            let tail_done = Arc::clone(&self.tail_done);
            let tail_notify = Arc::clone(&self.tail_notify);
            Box::pin(async move {
                if inject_enabled.load(Ordering::Acquire) {
                    let end = offset.saturating_add(data.len() as u64);
                    // 门控 3 尾片写满文件末尾后立即触发断连, 构造 remote_size == total 的中途断点.
                    if end >= total {
                        let res = inner.write(&h, offset, data).await;
                        tail_done.store(true, Ordering::Release);
                        tail_notify.notify_waiters();
                        return res;
                    }
                    // 非尾片区域在写完首 2 MiB 后等待尾片写到 total, 再统一模拟网络断开.
                    if (link_id == 1 || offset < total.saturating_sub(1024 * 1024))
                        && offset >= 2 * 1024 * 1024
                    {
                        if !tail_done.load(Ordering::Acquire) {
                            let notified = tail_notify.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            if !tail_done.load(Ordering::Acquire) {
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(5), notified).await;
                            }
                        }
                        if tail_done.load(Ordering::Acquire) {
                            return Err(SftpError::Closed);
                        }
                    } else if tail_done.load(Ordering::Acquire) {
                        return Err(SftpError::Closed);
                    }
                }
                inner.write(&h, offset, data).await
            })
        }
        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn parallel_upload_resumes_in_parallel_after_gate3_verified_even_when_remote_size_equals_total() {
        let tmp = TempDirGuard(unique_temp_dir("par-resume"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024usize;
        let payload = make_pattern_data(total, 0x91);
        let src = tmp.0.join("par-14m.bin");
        std::fs::write(&src, &payload).unwrap();
        let local_mtime = std::fs::metadata(&src)
            .unwrap()
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64);

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/par-res");
        let inject_enabled = Arc::new(AtomicBool::new(true));
        let tail_done = Arc::new(AtomicBool::new(false));
        let tail_notify = Arc::new(Notify::new());
        let fs_f = fs.clone();
        let ie_f = Arc::clone(&inject_enabled);
        let td_f = Arc::clone(&tail_done);
        let tn_f = Arc::clone(&tail_notify);
        let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            Arc::new(FailAfterTailCompleteSftp {
                inner,
                link_id,
                total: total as u64,
                inject_enabled: Arc::clone(&ie_f),
                tail_done: Arc::clone(&td_f),
                tail_notify: Arc::clone(&tn_f),
            }) as Arc<dyn SftpClient>
        });
        let dialer = Arc::new(MockPoolDialer::with_dyn_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool1 = TransferPool::with_config(dialer, fast_pool_config(4));

        // 1) 首轮上传通过门控 3 并写满末尾 (remote_size == total) 后模拟中途断连.
        let remote_path = "/par-res/file1.bin";
        let tag1 = part_tag("par-res-1", remote_path, 0);
        let part_path1 = remote_part_path(remote_path, &tag1);
        let mut resume = TransferResume::default();
        let err1 = run_upload(
            &pool1,
            &registry,
            &UploadRequest::new(&src, remote_path, "par-res-1", "s-par", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect_err("首轮应在尾片写满后按注入断连中断");
        assert!(is_transfer_retryable(&err1), "应为可重试网络中断: {err1:#}");
        assert!(
            resume.parallel_upload_verified,
            "门控 3 通过后中断必须把 parallel_upload_verified 持久化到 TransferResume"
        );
        assert_eq!(
            pool1.parallel_upload_support(),
            ParallelUploadSupport::Verified,
            "连接池必须缓存门控 3 已验证状态"
        );
        let part_len = fs
            .lock()
            .unwrap()
            .read_file(&part_path1)
            .expect("中断后应保留远端临时文件")
            .len();
        assert_eq!(part_len, total, "中断时远端临时文件长度应已等于 total");

        // 2) 在全新未验证的连接池上携带同一 resume 续传 (模拟切代理/重连换池), 必须跳过门控 3 保持多路并行!
        let dialer2 = Arc::new(MockPoolDialer::new(
            "SSH-2.0-OpenSSH_9.6",
            fs.clone(),
            MockSftpConfig {
                limits: openssh_limits(),
                ..MockSftpConfig::default()
            },
        ));
        let pool2 = TransferPool::with_config(dialer2, fast_pool_config(4));
        assert_eq!(pool2.parallel_upload_support(), ParallelUploadSupport::Unknown);

        let out2 = run_upload(
            &pool2,
            &registry,
            &UploadRequest::new(&src, remote_path, "par-res-1", "s-par", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("新池携带已验证 resume 续传应成功");
        assert!(
            out2.workers_used >= 2,
            "即使 remote_size == total 且换池, 携带已验证 resume 也必须保持多路并行, 实际 workers_used={}",
            out2.workers_used
        );
        assert!(
            out2.parallel_fallback_reason.is_none(),
            "不应再因 beyond remote size 降级单流: {:?}",
            out2.parallel_fallback_reason
        );
        assert_eq!(fs.lock().unwrap().read_file(remote_path), Some(payload.clone()));
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);

        // 3) 在原已验证连接池 pool1 上, 即使新文件 resume.parallel_upload_verified == false 且 remote_size == total,
        //    也应直接命中池级 Verified 缓存继续多路并行!
        inject_enabled.store(false, Ordering::Release);
        let remote_path2 = "/par-res/file2.bin";
        let tag2 = part_tag("par-res-2", remote_path2, 0);
        let part_path2 = remote_part_path(remote_path2, &tag2);
        let mut pre_part = vec![0xAAu8; total];
        pre_part[..2 * 1024 * 1024].copy_from_slice(&payload[..2 * 1024 * 1024]);
        fs.lock().unwrap().put_file(&part_path2, pre_part);
        let mut resume2 = TransferResume::new(total as u64, local_mtime);
        resume2.completed.insert(0, 2 * 1024 * 1024);
        assert!(!resume2.parallel_upload_verified);

        let out3 = run_upload(
            &pool1,
            &registry,
            &UploadRequest::new(&src, remote_path2, "par-res-2", "s-par", true),
            &mut resume2,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("命中池级 Verified 缓存的续传应成功");
        assert!(
            out3.workers_used >= 2,
            "池级 Verified 缓存应允许 remote_size == total 直接多路并行, 实际 workers_used={}",
            out3.workers_used
        );
        assert!(out3.parallel_fallback_reason.is_none());
        assert_eq!(fs.lock().unwrap().read_file(remote_path2), Some(payload));
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn gate3_isolated_writers_disables_parallel_upload_on_pool_for_subsequent_uploads() {
        let tmp = TempDirGuard(unique_temp_dir("gate3-disable"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024usize;
        let payload = make_pattern_data(total, 0x6E);
        let src = tmp.0.join("iso-cache.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        {
            let mut g = fs.lock().unwrap();
            g.mkdir_all("/iso-cache");
            g.set_isolate_concurrent_writers(true);
        }
        let aux_opens = Arc::new(AtomicUsize::new(0));
        let fs_f = fs.clone();
        let aux_opens_f = Arc::clone(&aux_opens);
        let factory: SftpFactory = Arc::new(move |link_id, _seq| {
            if link_id >= 2 {
                aux_opens_f.fetch_add(1, Ordering::AcqRel);
            }
            Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ))
        });
        let dialer = Arc::new(MockPoolDialer::with_factory(
            "SSH-2.0-OpenSSH_9.6",
            factory,
        ));
        let pool = TransferPool::with_config(dialer, fast_pool_config(4));

        // 第 1 次上传触发门控 3 识别隔离句柄并降级单流, 同步在池级缓存 Disabled.
        let mut resume1 = TransferResume::default();
        let out1 = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, "/iso-cache/file1.bin", "iso-1", "s-iso", true),
            &mut resume1,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("首次隔离句柄降级上传应成功");
        assert_eq!(out1.workers_used, 1);
        assert!(
            matches!(
                pool.parallel_upload_support(),
                ParallelUploadSupport::Disabled(ref r) if r.contains("fstat")
            ),
            "池级状态必须记住门控 3 隔离句柄禁用结论: {:?}",
            pool.parallel_upload_support()
        );
        assert_eq!(fs.lock().unwrap().read_file("/iso-cache/file1.bin"), Some(payload.clone()));

        // 第 2 次上传复用同一连接池: 必须直接走单流, 绝不再打开辅助连接重复做门控 3 + TRUNC 重传.
        let aux_before = aux_opens.load(Ordering::Acquire);
        let mut resume2 = TransferResume::default();
        let out2 = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, "/iso-cache/file2.bin", "iso-2", "s-iso", true),
            &mut resume2,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("同池后续上传应直接单流完成");
        assert_eq!(out2.workers_used, 1);
        assert!(
            out2.parallel_fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("fstat")),
            "应透传池级禁用原因: {:?}",
            out2.parallel_fallback_reason
        );
        assert_eq!(
            aux_opens.load(Ordering::Acquire),
            aux_before,
            "池级 Disabled 后同池后续上传绝不得再次打开辅助连接执行门控 3 探针"
        );
        assert_eq!(fs.lock().unwrap().read_file("/iso-cache/file2.bin"), Some(payload));
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn aux_worker_open_rejected_falls_back_softly_and_write_error_stays_fatal() {
        #[derive(Clone, Copy)]
        enum AuxFaultMode {
            RejectOpen,
            FailWrite,
        }

        struct AuxFaultSftp {
            inner: Arc<MockSftp>,
            link_id: u64,
            mode: AuxFaultMode,
            aux_fault_hits: Arc<AtomicUsize>,
        }

        impl SftpClient for AuxFaultSftp {
            fn limits(&self) -> SftpLimits {
                self.inner.limits()
            }
            fn has_posix_rename(&self) -> bool {
                self.inner.has_posix_rename()
            }
            fn open<'a>(
                &'a self,
                path: &'a str,
                flags: SftpOpenFlags,
                attrs: SftpAttrs,
            ) -> SftpFuture<'a, SftpHandle> {
                if self.link_id >= 2 && matches!(self.mode, AuxFaultMode::RejectOpen) {
                    self.aux_fault_hits.fetch_add(1, Ordering::AcqRel);
                    return Box::pin(async {
                        Err(SftpError::status(
                            SftpStatusCode::PermissionDenied,
                            "concurrent write handle denied on this mount",
                        ))
                    });
                }
                self.inner.open(path, flags, attrs)
            }
            fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
                self.inner.close_handle(handle)
            }
            fn read<'a>(
                &'a self,
                handle: &'a SftpHandle,
                offset: u64,
                len: u32,
            ) -> SftpFuture<'a, Bytes> {
                self.inner.read(handle, offset, len)
            }
            fn write<'a>(
                &'a self,
                handle: &'a SftpHandle,
                offset: u64,
                data: Bytes,
            ) -> SftpFuture<'a, ()> {
                if self.link_id >= 2 && matches!(self.mode, AuxFaultMode::FailWrite) {
                    self.aux_fault_hits.fetch_add(1, Ordering::AcqRel);
                    return Box::pin(async {
                        Err(SftpError::status(
                            SftpStatusCode::Failure,
                            "disk quota exceeded / no space left",
                        ))
                    });
                }
                let inner = Arc::clone(&self.inner);
                let handle = handle.clone();
                let slow_worker0 = self.link_id == 1;
                Box::pin(async move {
                    if slow_worker0 {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    inner.write(&handle, offset, data).await
                })
            }
            fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
                self.inner.stat(path)
            }
            fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
                self.inner.lstat(path)
            }
            fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
                self.inner.fstat(handle)
            }
            fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.setstat(path, attrs)
            }
            fn fsetstat<'a>(
                &'a self,
                handle: &'a SftpHandle,
                attrs: SftpAttrs,
            ) -> SftpFuture<'a, ()> {
                self.inner.fsetstat(handle, attrs)
            }
            fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
                self.inner.opendir(path)
            }
            fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
                self.inner.readdir(handle)
            }
            fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.mkdir(path, attrs)
            }
            fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.rmdir(path)
            }
            fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.remove(path)
            }
            fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.rename(old_path, new_path)
            }
            fn posix_rename<'a>(
                &'a self,
                old_path: &'a str,
                new_path: &'a str,
            ) -> SftpFuture<'a, ()> {
                self.inner.posix_rename(old_path, new_path)
            }
            fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
                self.inner.realpath(path)
            }
            fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
                self.inner.readlink(path)
            }
            fn symlink<'a>(
                &'a self,
                link_path: &'a str,
                target_path: &'a str,
            ) -> SftpFuture<'a, ()> {
                self.inner.symlink(link_path, target_path)
            }
            fn is_closed(&self) -> bool {
                self.inner.is_closed()
            }
            fn abort(&self) {
                self.inner.abort()
            }
            fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
                self.inner.close()
            }
        }

        let tmp = TempDirGuard(unique_temp_dir("m10-aux-open"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024usize;
        let payload = make_pattern_data(total, 0x91);
        let src = tmp.0.join("mount-b.bin");
        std::fs::write(&src, &payload).unwrap();

        // 1) 连接池已缓存 ParallelUploadSupport::Verified, 辅助 worker 在另一挂载点 open(WRITE) 被拒:
        //    必须软降级让 Worker 0 无损完成整文件上传, 且保留池级 Verified 给其他挂载点.
        let fs1 = MockFs::shared();
        fs1.lock().unwrap().mkdir_all("/mount-b");
        let open_reject_hits = Arc::new(AtomicUsize::new(0));
        let fs1_c = fs1.clone();
        let hits1 = Arc::clone(&open_reject_hits);
        let factory1: DynSftpFactory = Arc::new(move |link_id, _seq| {
            Arc::new(AuxFaultSftp {
                inner: Arc::new(MockSftp::with_config(
                    fs1_c.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        ..MockSftpConfig::default()
                    },
                )),
                link_id,
                mode: AuxFaultMode::RejectOpen,
                aux_fault_hits: Arc::clone(&hits1),
            }) as Arc<dyn SftpClient>
        });
        let pool1 = TransferPool::with_config(
            Arc::new(MockPoolDialer::with_dyn_factory("SSH-2.0-OpenSSH_9.6", factory1)),
            fast_pool_config(4),
        );
        pool1.mark_parallel_upload_verified();

        let mut resume1 = TransferResume::default();
        let out = run_upload(
            &pool1,
            &registry,
            &UploadRequest::new(&src, "/mount-b/file.bin", "m10-soft", "s-m10", true),
            &mut resume1,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("辅助句柄 open(WRITE) 被拒应软降级由 Worker 0 完成上传");
        assert!(open_reject_hits.load(Ordering::Acquire) >= 1);
        assert_eq!(out.workers_used, 1);
        assert!(
            out.parallel_fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("aux concurrent open rejected")),
            "应记录辅助打开拒绝的降级原因: {:?}",
            out.parallel_fallback_reason
        );
        assert_eq!(
            pool1.parallel_upload_support(),
            ParallelUploadSupport::Verified,
            "单挂载点拒绝并发打开不应永久污染全会话池级 Verified 缓存"
        );
        assert_eq!(fs1.lock().unwrap().read_file("/mount-b/file.bin"), Some(payload));
        assert_eq!(fs1.lock().unwrap().open_handle_count(), 0);

        // 2) 写阶段明确报错 (如磁盘满/配额耗尽) 必须维持 Fatal 立即中止, 绝不静默降级.
        let fs2 = MockFs::shared();
        fs2.lock().unwrap().mkdir_all("/mount-full");
        let write_fail_hits = Arc::new(AtomicUsize::new(0));
        let fs2_c = fs2.clone();
        let hits2 = Arc::clone(&write_fail_hits);
        let factory2: DynSftpFactory = Arc::new(move |link_id, _seq| {
            Arc::new(AuxFaultSftp {
                inner: Arc::new(MockSftp::with_config(
                    fs2_c.clone(),
                    MockSftpConfig {
                        limits: openssh_limits(),
                        ..MockSftpConfig::default()
                    },
                )),
                link_id,
                mode: AuxFaultMode::FailWrite,
                aux_fault_hits: Arc::clone(&hits2),
            }) as Arc<dyn SftpClient>
        });
        let pool2 = TransferPool::with_config(
            Arc::new(MockPoolDialer::with_dyn_factory("SSH-2.0-OpenSSH_9.6", factory2)),
            fast_pool_config(4),
        );
        pool2.mark_parallel_upload_verified();

        let mut resume2 = TransferResume::default();
        let err = run_upload(
            &pool2,
            &registry,
            &UploadRequest::new(&src, "/mount-full/file.bin", "m10-fatal", "s-m10", true),
            &mut resume2,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect_err("写阶段磁盘满/配额耗尽必须作为 Fatal 立即失败");
        assert!(write_fail_hits.load(Ordering::Acquire) >= 1);
        assert!(!is_transfer_retryable(&err), "写阶段明确拒绝不得误判为可重试: {err:#}");
        assert!(
            fs2.lock().unwrap().read_file("/mount-full/file.bin").is_none(),
            "Fatal 中止后不得提交目标文件"
        );
        let part2 = remote_part_path(
            "/mount-full/file.bin",
            &part_tag("m10-fatal", "/mount-full/file.bin", 0),
        );
        assert!(
            fs2.lock().unwrap().read_file(&part2).is_none(),
            "Fatal 中止后应清理远端 .hipssh-part 临时文件"
        );
    }

    #[test]
    fn range_scheduler_upload_tail_steal_and_requeue_cancelled_zero_overlap() {
        let total = 16 * 1024 * 1024u64;
        let resume = TransferResume::new(total, Some(77));
        let mut sched = RangeScheduler::from_resume(&resume);

        let ClaimOutcome::Segment(first) = sched.claim() else {
            panic!("应能领取首片");
        };
        assert_eq!(first.start(), 0);
        assert!(first.end() >= 2 * 1024 * 1024);

        // pending 非空时: reserve 按 batch_bytes (512 KiB) 步进, 且严禁窃取尾部.
        let (reserved1, end1) = sched
            .reserve_upload_span(first.start(), 0, 512 * 1024, PARALLEL_UPLOAD_PAGE_ALIGN)
            .expect("应成功预留首个 512 KiB 批次");
        assert_eq!(reserved1, 512 * 1024);
        assert_eq!(end1, first.end());
        assert!(
            sched.try_steal_upload_tail(PARALLEL_UPLOAD_PAGE_ALIGN).is_none(),
            "pending 非空时不得触发上传尾段窃取"
        );

        // 领空并完成其余全部分片, 仅留 first 在途进入尾段.
        while let ClaimOutcome::Segment(seg) = sched.claim() {
            sched.complete(seg.start());
        }
        assert_eq!(sched.pending_count(), 0);
        assert_eq!(sched.inflight_count(), 1);

        // pending 为空时: reserve 自动收紧为 1 页 (256 KiB) 步进, 释放未预留尾部给空闲快连窃取.
        let (reserved2, end2) = sched
            .reserve_upload_span(
                first.start(),
                reserved1,
                512 * 1024,
                PARALLEL_UPLOAD_PAGE_ALIGN,
            )
            .expect("尾段应按单页 256 KiB 预留");
        assert_eq!(reserved2, reserved1 + PARALLEL_UPLOAD_PAGE_ALIGN);
        assert_eq!(end2, first.end());

        // 窃取尾段: 必须页对齐、不越过 reserved2 + 1 页下界、且同步收缩原片终点.
        let stolen = sched
            .try_steal_upload_tail(PARALLEL_UPLOAD_PAGE_ALIGN)
            .expect("尾段有充足未预留空间时应成功切取后半段");
        assert_eq!(stolen.start() % PARALLEL_UPLOAD_PAGE_ALIGN, 0);
        assert_eq!(stolen.end(), first.end());
        assert!(stolen.start() >= reserved2);
        assert!(stolen.start() > first.start());

        // 原片继续预留直到被收缩后的新终点 stolen.start(), 到达后返回 None, 数学保证零重叠写.
        let mut cursor = reserved2;
        while let Some((next_res, cur_end)) = sched.reserve_upload_span(
            first.start(),
            cursor,
            512 * 1024,
            PARALLEL_UPLOAD_PAGE_ALIGN,
        ) {
            assert_eq!(cur_end, stolen.start());
            assert!(next_res <= stolen.start());
            cursor = next_res;
        }
        assert_eq!(cursor, stolen.start());

        // 原片若在 reserved2 处被取消/软重置: requeue_cancelled 必须以调度器收缩后权威终点 stolen.start() 为准,
        // 绝不得把已被窃取的 [stolen.start(), first.end()) 重复退回 pending!
        sched.requeue_cancelled(first.start(), reserved2);
        let ClaimOutcome::Segment(requeued) = sched.claim() else {
            panic!("原片未完成前缀应无损退回 pending 头部");
        };
        assert_eq!(requeued.start(), reserved2);
        assert_eq!(requeued.end(), stolen.start());
        assert_eq!(requeued.retries, 0);

        sched.complete(requeued.start());
        sched.complete(stolen.start());
        assert!(sched.is_complete());

        // 回归验证: 单流上传 (single_stream_from_resume, align = 1) 在 pending 为空时必须按 batch_bytes (512 KiB) 步进,
        // 绝不得退化为每次 1 字节读盘和写包!
        let single_total = 16 * 1024 * 1024 + 1234u64;
        let single_resume = TransferResume::new(single_total, Some(78));
        let mut single_sched = RangeScheduler::single_stream_from_resume(&single_resume);
        let ClaimOutcome::Segment(single_seg) = single_sched.claim() else {
            panic!("单流调度器应能领取首片");
        };
        while let ClaimOutcome::Segment(seg) = single_sched.claim() {
            single_sched.complete(seg.start());
        }
        assert_eq!(single_sched.pending_count(), 0);
        assert!(single_seg.end() >= 2 * 512 * 1024);
        let (s_res1, s_end1) = single_sched
            .reserve_upload_span(single_seg.start(), 0, 512 * 1024, 1)
            .expect("单流首批应预留完整 512 KiB");
        assert_eq!(s_res1, 512 * 1024);
        assert_eq!(s_end1, single_seg.end());
        let (s_res2, _) = single_sched
            .reserve_upload_span(single_seg.start(), s_res1, 512 * 1024, 1)
            .expect("单流第二批应预留至 1 MiB");
        assert_eq!(s_res2, 1024 * 1024);
    }

    #[test]
    fn download_tail_hedging_detects_stalled_previously_fast_worker_after_2s() {
        let total = 14 * 1024 * 1024u64;
        let resume = TransferResume::new(total, Some(88));
        let mut sched = RangeScheduler::from_resume(&resume);

        let ClaimOutcome::Segment(first) = sched.claim() else {
            panic!("应能领取首片");
        };
        while let ClaimOutcome::Segment(seg) = sched.claim() {
            sched.complete(seg.start());
        }

        // 模拟该连接起步继承高历史速率 (10 MB/s) 并以高速率推进到 256 KiB 后彻底卡死停滞.
        let t0 = Instant::now();
        sched.seed_inflight_rate(first.start(), 10 * 1024 * 1024);
        sched.update_inflight_progress_at(first.start(), 256 * 1024, 10 * 1024 * 1024, t0);

        // 停滞未满 2s 时不误判接管.
        assert!(
            sched
                .try_claim_hedge(10 * 1024 * 1024, t0 + Duration::from_millis(1900))
                .is_none(),
            "高历史速率分片停滞未满 2s 不得误触发竞速接管"
        );

        // 停滞满 2s 后, 即使 rate_bps 仍冻结在 10 MB/s, 也必须立即判定失速接管.
        let hedge = sched
            .try_claim_hedge(10 * 1024 * 1024, t0 + HEDGE_MIN_ELAPSED)
            .expect("连续 2s 无新进展的在途分片必须触发失速接管");
        assert_eq!(hedge.seg_start, first.start());
        assert_eq!(hedge.resume_from, 256 * 1024);
        assert_eq!(hedge.seg_end, first.end());

        // 仅 seed_inflight_rate (未产生真实进展) 不刷新 last_progress_at, 满 2s 同样应被接管.
        let mut sched2 = RangeScheduler::from_resume(&resume);
        let ClaimOutcome::Segment(s2) = sched2.claim() else {
            panic!("应能领取首片");
        };
        while let ClaimOutcome::Segment(seg) = sched2.claim() {
            sched2.complete(seg.start());
        }
        sched2.seed_inflight_rate(s2.start(), 10 * 1024 * 1024);
        let hedge2 = sched2
            .try_claim_hedge(10 * 1024 * 1024, Instant::now() + HEDGE_MIN_ELAPSED + Duration::from_millis(100))
            .expect("仅有历史速率种子而 2s 零真实进展的在途分片必须触发失速接管");
        assert_eq!(hedge2.seg_start, s2.start());
        assert_eq!(hedge2.resume_from, s2.start());
    }

    #[tokio::test]
    async fn upload_parallel_cross_segment_pipeline_and_tail_steal_completes_cleanly() {
        struct UploadStealCheckSftp {
            inner: Arc<MockSftp>,
            link_id: u64,
            slow_lock: Arc<tokio::sync::Mutex<()>>,
            per_write_delay: Duration,
            written_ranges: Arc<Mutex<Vec<(u64, u64)>>>,
            link_bytes: Arc<Mutex<HashMap<u64, u64>>>,
        }

        impl SftpClient for UploadStealCheckSftp {
            fn limits(&self) -> SftpLimits {
                self.inner.limits()
            }
            fn has_posix_rename(&self) -> bool {
                self.inner.has_posix_rename()
            }
            fn open<'a>(
                &'a self,
                path: &'a str,
                flags: SftpOpenFlags,
                attrs: SftpAttrs,
            ) -> SftpFuture<'a, SftpHandle> {
                self.inner.open(path, flags, attrs)
            }
            fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
                self.inner.close_handle(handle)
            }
            fn read<'a>(
                &'a self,
                handle: &'a SftpHandle,
                offset: u64,
                len: u32,
            ) -> SftpFuture<'a, Bytes> {
                self.inner.read(handle, offset, len)
            }
            fn write<'a>(
                &'a self,
                handle: &'a SftpHandle,
                offset: u64,
                data: Bytes,
            ) -> SftpFuture<'a, ()> {
                let inner = Arc::clone(&self.inner);
                let lock = Arc::clone(&self.slow_lock);
                let delay = self.per_write_delay;
                let ranges = Arc::clone(&self.written_ranges);
                let link_bytes = Arc::clone(&self.link_bytes);
                let link_id = self.link_id;
                let len = data.len() as u64;
                let h = handle.clone();
                Box::pin(async move {
                    if !delay.is_zero() {
                        let _guard = lock.lock().await;
                        tokio::time::sleep(delay).await;
                    }
                    let res = inner.write(&h, offset, data).await;
                    if res.is_ok() {
                        ranges.lock().unwrap().push((offset, offset + len));
                        *link_bytes.lock().unwrap().entry(link_id).or_default() += len;
                    }
                    res
                })
            }
            fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
                self.inner.stat(path)
            }
            fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
                self.inner.lstat(path)
            }
            fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
                self.inner.fstat(handle)
            }
            fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.setstat(path, attrs)
            }
            fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.fsetstat(handle, attrs)
            }
            fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
                self.inner.opendir(path)
            }
            fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
                self.inner.readdir(handle)
            }
            fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.mkdir(path, attrs)
            }
            fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.rmdir(path)
            }
            fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.remove(path)
            }
            fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.rename(old_path, new_path)
            }
            fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.posix_rename(old_path, new_path)
            }
            fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
                self.inner.realpath(path)
            }
            fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
                self.inner.readlink(path)
            }
            fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.symlink(link_path, target_path)
            }
            fn is_closed(&self) -> bool {
                self.inner.is_closed()
            }
            fn abort(&self) {
                self.inner.abort()
            }
            fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
                self.inner.close()
            }
        }

        let tmp = TempDirGuard(unique_temp_dir("upload-steal"));
        let registry = PartOwnerRegistry::new();
        let total = 14 * 1024 * 1024 + 12_345;
        let payload = make_pattern_data(total, 0x5C);
        let src = tmp.0.join("steal.bin");
        std::fs::write(&src, &payload).unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/steal");
        let written_ranges = Arc::new(Mutex::new(Vec::new()));
        let link_bytes = Arc::new(Mutex::new(HashMap::new()));

        let fs_f = fs.clone();
        let ranges_f = Arc::clone(&written_ranges);
        let bytes_f = Arc::clone(&link_bytes);
        let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    ..MockSftpConfig::default()
                },
            ));
            Arc::new(UploadStealCheckSftp {
                inner,
                link_id,
                slow_lock: Arc::new(tokio::sync::Mutex::new(())),
                // link 2 串行限速, 促使快连 link 1 跨分片无排空跑完并窃取 link 2 未预留尾段.
                per_write_delay: if link_id == 2 {
                    Duration::from_millis(6)
                } else {
                    Duration::ZERO
                },
                written_ranges: Arc::clone(&ranges_f),
                link_bytes: Arc::clone(&bytes_f),
            }) as Arc<dyn SftpClient>
        });
        let pool = TransferPool::with_config(
            Arc::new(MockPoolDialer::with_dyn_factory("SSH-2.0-OpenSSH_9.6", factory)),
            PoolConfig {
                max_conns: 2,
                single_dir_max_conns: 2,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let mut resume = TransferResume::default();
        let out = run_upload(
            &pool,
            &registry,
            &UploadRequest::new(&src, "/steal/out.bin", "steal-1", "s-steal", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("并行上传跨分片流水线与尾段窃取应无损完成");

        assert_eq!(out.workers_used, 2);
        assert_eq!(out.total_bytes, total as u64);
        assert_eq!(fs.lock().unwrap().read_file("/steal/out.bin"), Some(payload));
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);

        // 核验全部写入区间严格零重叠且无遗漏覆盖 [0, total).
        let mut ranges = written_ranges.lock().unwrap().clone();
        ranges.sort_unstable_by_key(|&(s, e)| (s, e));
        let mut covered = 0u64;
        for (s, e) in ranges {
            assert_eq!(
                s, covered,
                "并行上传写区间必须严格连续零重叠: 期望起点 {covered}, 实际 [{s}, {e})"
            );
            covered = e;
        }
        assert_eq!(covered, total as u64);
        assert!(
            link_bytes.lock().unwrap().len() >= 2,
            "两条连接均应参与上传数据写入"
        );
    }

    #[tokio::test]
    async fn download_outraced_close_handle_bounded_to_500ms() {
        struct SlowReadHangCloseSftp {
            inner: Arc<MockSftp>,
            throttle_lock: Arc<tokio::sync::Mutex<()>>,
            per_read_delay: Duration,
            max_chunk: usize,
            close_delay: Duration,
            close_calls: Arc<AtomicUsize>,
        }

        impl SftpClient for SlowReadHangCloseSftp {
            fn limits(&self) -> SftpLimits {
                self.inner.limits()
            }
            fn has_posix_rename(&self) -> bool {
                self.inner.has_posix_rename()
            }
            fn open<'a>(
                &'a self,
                path: &'a str,
                flags: SftpOpenFlags,
                attrs: SftpAttrs,
            ) -> SftpFuture<'a, SftpHandle> {
                self.inner.open(path, flags, attrs)
            }
            fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
                let inner = Arc::clone(&self.inner);
                let delay = self.close_delay;
                let calls = Arc::clone(&self.close_calls);
                let h = handle.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::AcqRel);
                    tokio::time::sleep(delay).await;
                    inner.close_handle(&h).await
                })
            }
            fn read<'a>(
                &'a self,
                handle: &'a SftpHandle,
                offset: u64,
                len: u32,
            ) -> SftpFuture<'a, Bytes> {
                let inner = Arc::clone(&self.inner);
                let lock = Arc::clone(&self.throttle_lock);
                let delay = self.per_read_delay;
                let cap = self.max_chunk as u32;
                let h = handle.clone();
                Box::pin(async move {
                    let _guard = lock.lock().await;
                    tokio::time::sleep(delay).await;
                    inner.read(&h, offset, len.min(cap)).await
                })
            }
            fn write<'a>(
                &'a self,
                handle: &'a SftpHandle,
                offset: u64,
                data: Bytes,
            ) -> SftpFuture<'a, ()> {
                self.inner.write(handle, offset, data)
            }
            fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
                self.inner.stat(path)
            }
            fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
                self.inner.lstat(path)
            }
            fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
                self.inner.fstat(handle)
            }
            fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.setstat(path, attrs)
            }
            fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.fsetstat(handle, attrs)
            }
            fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
                self.inner.opendir(path)
            }
            fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
                self.inner.readdir(handle)
            }
            fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
                self.inner.mkdir(path, attrs)
            }
            fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.rmdir(path)
            }
            fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.remove(path)
            }
            fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.rename(old_path, new_path)
            }
            fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.posix_rename(old_path, new_path)
            }
            fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
                self.inner.realpath(path)
            }
            fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
                self.inner.readlink(path)
            }
            fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
                self.inner.symlink(link_path, target_path)
            }
            fn is_closed(&self) -> bool {
                self.inner.is_closed()
            }
            fn abort(&self) {
                self.inner.abort()
            }
            fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
                self.inner.close()
            }
        }

        let tmp = TempDirGuard(unique_temp_dir("outraced-close"));
        let registry = PartOwnerRegistry::new();
        let total = 12 * 1024 * 1024 + 65_536;
        let payload = make_pattern_data(total, 0x3A);
        let fs = MockFs::shared();
        fs.lock().unwrap().put_file("/hangclose/data.bin", payload.clone());

        let slow_close_calls = Arc::new(AtomicUsize::new(0));
        let fs_f = fs.clone();
        let calls_f = Arc::clone(&slow_close_calls);
        let factory: DynSftpFactory = Arc::new(move |link_id, _seq| {
            let inner = Arc::new(MockSftp::with_config(
                fs_f.clone(),
                MockSftpConfig {
                    limits: openssh_limits(),
                    read_delay: if link_id == 1 {
                        Duration::from_millis(1)
                    } else {
                        Duration::ZERO
                    },
                    ..MockSftpConfig::default()
                },
            ));
            if link_id == 2 {
                Arc::new(SlowReadHangCloseSftp {
                    inner,
                    throttle_lock: Arc::new(tokio::sync::Mutex::new(())),
                    per_read_delay: Duration::from_millis(550),
                    max_chunk: 16_384,
                    // 模拟拥塞慢连接上 close_handle 卡死 5s, 验证被反超后在 500ms 上限果断截断不拖尾.
                    close_delay: Duration::from_secs(5),
                    close_calls: Arc::clone(&calls_f),
                }) as Arc<dyn SftpClient>
            } else {
                inner as Arc<dyn SftpClient>
            }
        });
        let pool = TransferPool::with_config(
            Arc::new(MockPoolDialer::with_dyn_factory("SSH-2.0-OpenSSH_9.6", factory)),
            PoolConfig {
                max_conns: 2,
                single_dir_max_conns: 2,
                expand_gap: Duration::ZERO,
                ..PoolConfig::default()
            },
        );

        let dst = tmp.0.join("data.bin");
        let mut resume = TransferResume::default();
        let started = Instant::now();
        let out = run_download(
            &pool,
            &registry,
            &DownloadRequest::new(&dst, "/hangclose/data.bin", "hc-1", true),
            &mut resume,
            CancellationToken::new(),
            Arc::new(ProgressSink::noop(total as u64)),
            None,
        )
        .await
        .expect("慢通道被竞速反超且关句柄卡死时仍应在 500ms 窗口内快速完成提交");
        let elapsed = started.elapsed();

        assert_eq!(out.workers_used, 2);
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert!(
            slow_close_calls.load(Ordering::Acquire) >= 1,
            "落败慢通道应尝试过 close_handle 并在 500ms 超时处截断"
        );
        assert!(
            elapsed < Duration::from_millis(2600),
            "被反超慢通道关句柄应受 CLOSE_HANDLE_OUTRACED_TIMEOUT ({:?}) 约束, 不得卡满 3s/5s, 实际 {:?}",
            CLOSE_HANDLE_OUTRACED_TIMEOUT,
            elapsed
        );
    }
}
