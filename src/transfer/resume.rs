//! 断点续传状态机、临时文件独占归属、32 KiB 尾块校验与跨平台原子提交.
//!
//! 职责边界:
//! - `PartOwnerRegistry` / `PartOwner`: 进程内规范化临时文件互斥锁与 RAII 清理守卫,
//!   支持可续传断线保留 (`keep_on_drop`) 与取消/终态失败清理 (`.hipssh-part` + `.meta`).
//! - `ByteRange` / `RangeSet` / `TransferResumeMeta` / `TransferResume`:
//!   单流 (`[(0, offset)]`) 与多分片并行传输共享的统一区间集合、JSON 元数据持久化与代理切换身份校验.
//! - 32 KiB 尾块一致性校验 (`TAIL_VERIFY_BYTES`) 与 `read_remote_exact`:
//!   续传前逐字节校验末尾至多 32 KiB, 任何不匹配立即安全退回 0 偏移重传.
//! - `commit_upload` / `commit_download`:
//!   提交前严格核对长度 `== expected_size`, 统一远端 `posix-rename@openssh.com`/备份替换与本地跨平台原子替换.

use super::sftp::{SftpAttrs, SftpClient, SftpError, SftpHandle};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::HashSet,
    ffi::OsString,
    fmt,
    future::Future,
    io::{self, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// 临时文件统一后缀 (沿用现有 `.hipssh-part` 规则).
pub const PART_FILE_SUFFIX: &str = ".hipssh-part";
/// 本地断点元数据伴生文件后缀 (拼接在 `.hipssh-part` 之后形成 `.hipssh-part.meta`).
pub const PART_META_SUFFIX: &str = ".meta";
/// 临时文件名原始词干最大字节数 (255 B 文件名上限内为前缀/哈希/后缀/`.old`/`.meta` 留足余量).
pub const PART_STEM_MAX_BYTES: usize = 192;
/// 续传前尾块字节一致性校验上限 (32 KiB).
pub const TAIL_VERIFY_BYTES: usize = 32 * 1024;
/// 断点元数据 JSON 结构版本号.
pub const RESUME_META_VERSION: u32 = 1;
/// 原子提交阶段单次远端 RPC 超时上限.
pub const COMMIT_OP_TIMEOUT: Duration = Duration::from_secs(60);
/// 续传探测 / `lstat` 单次远端 RPC 超时上限.
pub const PROBE_OP_TIMEOUT: Duration = Duration::from_secs(30);

// ============================================================================
// 1. 临时文件名生成与路径规范化工具
// ============================================================================

/// 64 位 FNV-1a 折叠为 12 位十六进制短哈希 (48 位), 跨平台确定且无额外分配.
pub fn stable_short_hash(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let folded = (hash ^ (hash >> 48)) & 0xffff_ffff_ffff;
    format!("{folded:012x}")
}

/// 截断原始文件名至 `PART_STEM_MAX_BYTES` 内的安全 UTF-8 字符边界.
pub fn part_stem(name: &str) -> &str {
    &name[..name.floor_char_boundary(PART_STEM_MAX_BYTES)]
}

/// 构造临时文件标识: 任务 ID 前 8 字符 + 完整路径短哈希 (+ 可选代次).
pub fn part_tag_for(task_id: &str, file_hash: &str, round: u32) -> String {
    let base: String = task_id.chars().take(8).collect();
    match round {
        0 => format!("{base}.{file_hash}"),
        r => format!("{base}.{file_hash}-{r}"),
    }
}

/// 基于任务 ID 与唯一完整路径生成临时文件标识.
pub fn part_tag(task_id: &str, unique_path: &str, round: u32) -> String {
    part_tag_for(task_id, &stable_short_hash(unique_path), round)
}

/// 生成与目标同目录的远端隐藏临时文件路径: `.<stem>.<tag>.hipssh-part`.
pub fn remote_part_path(remote_path: &str, tag: &str) -> String {
    match remote_path.rsplit_once('/') {
        Some((dir, name)) => format!("{dir}/.{}.{tag}{PART_FILE_SUFFIX}", part_stem(name)),
        None => format!(".{}.{tag}{PART_FILE_SUFFIX}", part_stem(remote_path)),
    }
}

/// 生成与目标同目录的本机隐藏临时文件路径: `.<stem>.<tag>.hipssh-part`.
pub fn local_part_path(local_path: &Path, tag: &str) -> PathBuf {
    let name = local_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    local_path.with_file_name(format!(".{}.{tag}{PART_FILE_SUFFIX}", part_stem(&name)))
}

/// 根据 `.hipssh-part` 临时文件路径推导对应的 `.meta` 断点元数据文件路径.
pub fn part_meta_path(part_path: &Path) -> PathBuf {
    let mut raw: OsString = part_path.as_os_str().to_os_string();
    raw.push(PART_META_SUFFIX);
    PathBuf::from(raw)
}

fn strip_windows_verbatim(text: &str) -> String {
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        text.to_owned()
    }
}

/// 规范化本地临时文件互斥注册键 (剥离 Windows `\\?\` 前缀、统一斜杠、macOS NFD 归一化并在大小写不敏感平台上折叠小写).
pub fn normalize_local_part_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if cfg!(windows) {
        strip_windows_verbatim(&raw)
    } else {
        raw.into_owned()
    };
    let unified = stripped.replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();
    let is_unc = unified.starts_with("//");
    let is_abs = unified.starts_with('/');
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            other => segments.push(other),
        }
    }
    let normalized = if is_unc {
        format!("//{}", segments.join("/"))
    } else if is_abs {
        format!("/{}", segments.join("/"))
    } else {
        segments.join("/")
    };
    #[cfg(target_os = "macos")]
    let normalized = icu_normalizer::DecomposingNormalizerBorrowed::new_nfd()
        .normalize(&normalized)
        .into_owned();
    let folded = if cfg!(any(windows, target_os = "macos")) {
        normalized.to_lowercase()
    } else {
        normalized
    };
    format!("local:{folded}")
}

/// 规范化远端临时文件互斥注册键 (按会话隔离域 + 折叠多余斜杠).
pub fn normalize_remote_part_key(session_scope: &str, remote_path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in remote_path.split('/') {
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    let norm = if parts.is_empty() {
        "/".to_owned()
    } else if remote_path.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    };
    format!("remote:{session_scope}:{norm}")
}

// ============================================================================
// 2. 进程内临时文件独占注册表 PartOwnerRegistry 与 RAII 守卫 PartOwner
// ============================================================================

/// 进程级临时文件独占注册表: 防止同一会话或本机路径下两个并发任务同时写同一个 `.hipssh-part`.
#[derive(Clone, Debug, Default)]
pub struct PartOwnerRegistry {
    active: Arc<Mutex<HashSet<String>>>,
}

enum PartTarget {
    Local(PathBuf),
    Remote(String),
    Custom,
}

/// 远端临时文件在同步 `Drop` 时可选触发的异步清理回调钩子.
pub type RemoteCleanupHook = Arc<dyn Fn(String) + Send + Sync>;

/// 临时文件独占所有权 RAII 守卫:
/// - 默认在 `Drop` 时删除本地 `.hipssh-part` 与 `.meta` (或触发远端清理钩子) 并释放注册表占位;
/// - 可续传断线时调用 `keep_on_drop()` 保留 `.hipssh-part` + `.meta`, 仍释放注册表占位供下一次重试接管.
pub struct PartOwner {
    registry: Arc<Mutex<HashSet<String>>>,
    key: String,
    target: PartTarget,
    keep: AtomicBool,
    cleaned: AtomicBool,
    remote_cleanup_hook: Option<RemoteCleanupHook>,
}

impl fmt::Debug for PartOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartOwner")
            .field("key", &self.key)
            .field("keep", &self.is_kept_on_drop())
            .field("cleaned", &self.cleaned.load(Ordering::Acquire))
            .finish()
    }
}

impl PartOwnerRegistry {
    /// 创建一个空的临时文件独占注册表.
    pub fn new() -> Self {
        Self::default()
    }

    /// 申请本机 `.hipssh-part` 临时文件的独占所有权.
    pub fn acquire_local(&self, part_path: impl Into<PathBuf>) -> Result<PartOwner> {
        let path = part_path.into();
        let key = normalize_local_part_key(&path);
        self.insert_guard(key, PartTarget::Local(path))
    }

    /// 申请指定会话下远端 `.hipssh-part` 临时文件的独占所有权.
    pub fn acquire_remote(
        &self,
        session_scope: &str,
        remote_part_path: impl Into<String>,
    ) -> Result<PartOwner> {
        let path = remote_part_path.into();
        let key = normalize_remote_part_key(session_scope, &path);
        self.insert_guard(key, PartTarget::Remote(path))
    }

    /// 按自定义规范化键申请独占占位 (适合跨模块自定义隔离键或测试).
    pub fn acquire_key(&self, key: impl Into<String>) -> Result<PartOwner> {
        self.insert_guard(key.into(), PartTarget::Custom)
    }

    /// 检查给定规范化键当前是否已被占用.
    pub fn is_locked(&self, key: &str) -> bool {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(key)
    }

    /// 检查给定本机临时文件路径是否已被占用.
    pub fn is_local_locked(&self, part_path: &Path) -> bool {
        self.is_locked(&normalize_local_part_key(part_path))
    }

    /// 检查给定远端临时文件路径在对应会话域下是否已被占用.
    pub fn is_remote_locked(&self, session_scope: &str, remote_part_path: &str) -> bool {
        self.is_locked(&normalize_remote_part_key(session_scope, remote_part_path))
    }

    /// 返回当前已注册的活跃临时文件占位数量.
    pub fn active_count(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn insert_guard(&self, key: String, target: PartTarget) -> Result<PartOwner> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure!(
            active.insert(key.clone()),
            "临时文件正被另一个传输任务占用: {key}"
        );
        Ok(PartOwner {
            registry: Arc::clone(&self.active),
            key,
            target,
            keep: AtomicBool::new(false),
            cleaned: AtomicBool::new(false),
            remote_cleanup_hook: None,
        })
    }
}

impl PartOwner {
    /// 返回规范化注册键.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// 若为本机临时文件守卫, 返回其 `.hipssh-part` 路径.
    pub fn local_path(&self) -> Option<&Path> {
        match &self.target {
            PartTarget::Local(path) => Some(path.as_path()),
            _ => None,
        }
    }

    /// 若为远端临时文件守卫, 返回其远端 `.hipssh-part` 路径.
    pub fn remote_path(&self) -> Option<&str> {
        match &self.target {
            PartTarget::Remote(path) => Some(path.as_str()),
            _ => None,
        }
    }

    /// 若为本机临时文件守卫, 返回其伴生 `.meta` 断点文件路径.
    pub fn meta_path(&self) -> Option<PathBuf> {
        self.local_path().map(part_meta_path)
    }

    /// 标记可续传断线保留: `Drop` 时保留 `.hipssh-part` 与 `.meta`, 仅释放注册表独占占位.
    pub fn keep_on_drop(&self) {
        self.keep.store(true, Ordering::Release);
    }

    /// 恢复默认清理策略: `Drop` 时删除 `.hipssh-part` 与 `.meta` 并释放注册表独占占位.
    pub fn cleanup_on_drop(&self) {
        self.keep.store(false, Ordering::Release);
    }

    /// 标记临时文件已原子提交为最终目标: 不再删除原临时路径, `Drop` 时仅释放注册表占位.
    pub fn mark_committed(&self) {
        self.keep.store(true, Ordering::Release);
        self.cleaned.store(true, Ordering::Release);
    }

    /// 查询当前是否设置为 `Drop` 时保留临时文件.
    pub fn is_kept_on_drop(&self) -> bool {
        self.keep.load(Ordering::Acquire)
    }

    /// 为远端临时文件附加可选同步 `Drop` 清理回调 (未调 `keep_on_drop` 且未显式清理时触发).
    pub fn set_remote_cleanup_hook(&mut self, hook: RemoteCleanupHook) {
        self.remote_cleanup_hook = Some(hook);
    }

    /// 异步清理本机 `.hipssh-part` 与 `.meta` (含 Windows 共享冲突重试), 避免 `Drop` 重复删除.
    pub async fn cleanup_local_now(&self) -> Result<()> {
        let Some(path) = self.local_path() else {
            return Ok(());
        };
        if self.cleaned.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let part_path = path.to_path_buf();
        let meta_path = part_meta_path(&part_path);
        if let Err(err) = retry_local_file_change(|| tokio::fs::remove_file(&part_path)).await
            && err.kind() != io::ErrorKind::NotFound
        {
            return Err(anyhow::Error::from(err).context("清理本地临时文件失败"));
        }
        let _ = retry_local_file_change(|| tokio::fs::remove_file(&meta_path)).await;
        Ok(())
    }

    /// 异步清理远端 `.hipssh-part` (可选先关闭句柄再 `remove`), `NoSuchFile` 视为已清理成功.
    pub async fn cleanup_remote_now(
        &self,
        sftp: &dyn SftpClient,
        handle: Option<&SftpHandle>,
    ) -> bool {
        let Some(path) = self.remote_path() else {
            return true;
        };
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), sftp.close_handle(h)).await;
        }
        let removed = match tokio::time::timeout(Duration::from_secs(10), sftp.remove(path)).await {
            Ok(Ok(())) => true,
            Ok(Err(err)) => err.is_not_found(),
            Err(_) => false,
        };
        if removed {
            self.cleaned.store(true, Ordering::Release);
        }
        removed
    }
}

impl Drop for PartOwner {
    fn drop(&mut self) {
        if !self.keep.load(Ordering::Acquire) && !self.cleaned.swap(true, Ordering::AcqRel) {
            match &self.target {
                PartTarget::Local(path) => {
                    let _ = std::fs::remove_file(path);
                    let _ = std::fs::remove_file(part_meta_path(path));
                }
                PartTarget::Remote(path) => {
                    if let Some(hook) = &self.remote_cleanup_hook {
                        hook(path.clone());
                    }
                }
                PartTarget::Custom => {}
            }
        }
        self.registry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

// ============================================================================
// 3. 统一区间集合 RangeSet、元数据 TransferResumeMeta 与 TransferResume
// ============================================================================

/// 半开字节区间 `[start, end)`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    pub const fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// 规范化的已完成半开字节区间集合 (单流续传即 `[(0, offset)]` 特例):
/// 内部始终保持按起点严格升序、无空区间、且相邻/重叠区间已自动合并.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RangeSet {
    ranges: Vec<ByteRange>,
}

impl<'de> Deserialize<'de> for RangeSet {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Vec::<ByteRange>::deserialize(deserializer)?;
        Ok(Self::from_ranges(raw))
    }
}

impl RangeSet {
    /// 创建空区间集合.
    pub fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    /// 构造单流前缀特例 `[(0, offset)]` (`offset == 0` 时为空集合).
    pub fn single_prefix(offset: u64) -> Self {
        let mut set = Self::new();
        set.insert(0, offset);
        set
    }

    /// 从任意顺序/可能重叠的区间迭代器规范化构造 `RangeSet`.
    pub fn from_ranges(iter: impl IntoIterator<Item = ByteRange>) -> Self {
        let mut set = Self::new();
        for range in iter {
            set.insert_range(range);
        }
        set
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn ranges(&self) -> &[ByteRange] {
        &self.ranges
    }

    /// 插入半开区间 `[start, end)`, 自动丢弃空区间并合并相邻或重叠区间.
    pub fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        // O(1) 尾部顺序追加/合并快路径, 避免顺序下载/上传每次插入触发全表排序.
        match self.ranges.last_mut() {
            None => {
                self.ranges.push(ByteRange::new(start, end));
                return;
            }
            Some(last) if start == last.end => {
                last.end = end;
                return;
            }
            Some(last) if start > last.end => {
                self.ranges.push(ByteRange::new(start, end));
                return;
            }
            Some(last) if start >= last.start && start <= last.end => {
                if end > last.end {
                    last.end = end;
                }
                return;
            }
            Some(_) => {}
        }
        self.ranges.push(ByteRange::new(start, end));
        self.normalize();
    }

    /// 插入一个 `ByteRange`, 自动规范化合并.
    pub fn insert_range(&mut self, range: ByteRange) {
        self.insert(range.start, range.end);
    }

    /// 将所有区间裁剪到 `[0, total)` 范围内.
    pub fn clamp_to(&mut self, total: u64) {
        self.ranges.retain_mut(|r| {
            r.start = r.start.min(total);
            r.end = r.end.min(total);
            r.start < r.end
        });
        self.normalize();
    }

    /// 返回全部已完成区间的总字节数.
    pub fn completed_bytes(&self) -> u64 {
        self.ranges
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.len()))
    }

    /// 返回从偏移 `0` 开始的最大连续已完成前缀长度.
    pub fn contiguous_prefix(&self) -> u64 {
        match self.ranges.first() {
            Some(first) if first.start == 0 => first.end,
            _ => 0,
        }
    }

    /// 返回当前记录到的最大结束偏移 (`0` 表示集合为空).
    pub fn max_end(&self) -> u64 {
        self.ranges.last().map_or(0, |r| r.end)
    }

    /// 计算在 `[0, total)` 内尚未完成的全部缺口区间.
    pub fn missing_ranges(&self, total: u64) -> Vec<ByteRange> {
        if total == 0 {
            return Vec::new();
        }
        let mut missing = Vec::new();
        let mut cursor = 0u64;
        for range in &self.ranges {
            if range.start >= total {
                break;
            }
            if range.start > cursor {
                missing.push(ByteRange::new(cursor, range.start));
            }
            cursor = cursor.max(range.end.min(total));
            if cursor >= total {
                break;
            }
        }
        if cursor < total {
            missing.push(ByteRange::new(cursor, total));
        }
        missing
    }

    /// 判断区间集合是否恰好无缺口且无越界地覆盖 `[0, total)`.
    pub fn is_complete(&self, total: u64) -> bool {
        if total == 0 {
            self.ranges.is_empty()
        } else {
            self.ranges.len() == 1 && self.ranges[0].start == 0 && self.ranges[0].end == total
        }
    }

    /// 返回首个已完成区间 (用于分段续传校验).
    pub fn first_range(&self) -> Option<ByteRange> {
        self.ranges.first().copied()
    }

    /// 计算用于 32 KiB 尾块一致性校验的目标切片:
    /// 优先取连续前缀末尾至多 32 KiB; 若无 0 起点连续前缀则取首个已完成区间末尾至多 32 KiB.
    pub fn tail_verify_slice(&self) -> Option<ByteRange> {
        let prefix = self.contiguous_prefix();
        if prefix > 0 {
            return tail_verify_range(ByteRange::new(0, prefix));
        }
        self.first_range().and_then(tail_verify_range)
    }

    fn normalize(&mut self) {
        self.ranges.retain(|r| r.start < r.end);
        if self.ranges.len() <= 1 {
            return;
        }
        self.ranges.sort_unstable_by_key(|r| (r.start, r.end));
        let mut write = 0usize;
        for i in 0..self.ranges.len() {
            let cur = self.ranges[i];
            if write == 0 || cur.start > self.ranges[write - 1].end {
                self.ranges[write] = cur;
                write += 1;
            } else if cur.end > self.ranges[write - 1].end {
                self.ranges[write - 1].end = cur.end;
            }
        }
        self.ranges.truncate(write);
    }
}

/// 可持久化 JSON 断点元数据 (兼容本地 `.hipssh-part.meta` 与远端上传续传状态判定).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResumeMeta {
    pub version: u32,
    pub total_size: u64,
    pub source_mtime: Option<u64>,
    pub completed: RangeSet,
    pub tail_offset: u64,
    pub tail_checksum_md5: Option<String>,
}

impl Default for TransferResumeMeta {
    fn default() -> Self {
        Self::new(0, None)
    }
}

impl TransferResumeMeta {
    pub fn new(total_size: u64, source_mtime: Option<u64>) -> Self {
        Self {
            version: RESUME_META_VERSION,
            total_size,
            source_mtime,
            completed: RangeSet::new(),
            tail_offset: 0,
            tail_checksum_md5: None,
        }
    }

    /// 构造单流顺序传输特例的断点元数据 (`completed = [(0, offset)]`).
    pub fn single_stream(total_size: u64, source_mtime: Option<u64>, offset: u64) -> Self {
        let clamped = offset.min(total_size);
        Self {
            version: RESUME_META_VERSION,
            total_size,
            source_mtime,
            completed: RangeSet::single_prefix(clamped),
            tail_offset: clamped.saturating_sub(TAIL_VERIFY_BYTES as u64),
            tail_checksum_md5: None,
        }
    }

    pub fn has_progress(&self) -> bool {
        !self.completed.is_empty()
    }

    pub fn completed_bytes(&self) -> u64 {
        self.completed.completed_bytes()
    }

    pub fn contiguous_prefix(&self) -> u64 {
        self.completed.contiguous_prefix()
    }

    pub fn reset(&mut self) {
        self.completed.clear();
        self.tail_offset = 0;
        self.tail_checksum_md5 = None;
    }

    /// 校验当前断点元数据是否与最新源文件身份一致;
    /// 若服务端未返回 `mtime` (`None`), 一律视为无法证明源文件未变而拒绝续传.
    pub fn matches_source(&self, total_size: u64, source_mtime: Option<u64>) -> bool {
        self.version == RESUME_META_VERSION
            && self.total_size == total_size
            && source_mtime.is_some()
            && self.source_mtime == source_mtime
    }

    /// 记录指定偏移处的尾块 MD5 校验摘要 (通常为 `tail_verify_slice()` 对应的末尾至多 32 KiB).
    pub fn set_tail_checksum(&mut self, tail_offset: u64, tail_bytes: &[u8]) {
        self.tail_offset = tail_offset;
        self.tail_checksum_md5 = if tail_bytes.is_empty() {
            None
        } else {
            Some(md5_hex(tail_bytes))
        };
    }

    /// 校验实读尾块字节是否与元数据中保存的 MD5 一致.
    pub fn verify_tail_checksum(&self, actual_tail_bytes: &[u8]) -> bool {
        let Some(expected) = self.tail_checksum_md5.as_deref() else {
            return false;
        };
        !actual_tail_bytes.is_empty() && md5_hex(actual_tail_bytes).eq_ignore_ascii_case(expected)
    }

    /// 序列化为 JSON 字符串.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).context("序列化断点元数据失败")
    }

    /// 从 JSON 字符串反序列化并校验版本号与区间合法性.
    pub fn from_json(text: &str) -> Result<Self> {
        let mut meta: Self = serde_json::from_str(text).context("解析断点元数据失败")?;
        ensure!(
            meta.version == RESUME_META_VERSION,
            "不支持的断点元数据版本: {}",
            meta.version
        );
        meta.completed.clamp_to(meta.total_size);
        Ok(meta)
    }

    /// 原子落盘写入 `.meta` 文件 (先写同目录 `.tmp` 再改名替换, Windows 含共享冲突重试).
    pub fn save_to_path(&self, meta_path: &Path) -> Result<()> {
        let json = self.to_json()?;
        let mut tmp_raw = meta_path.as_os_str().to_os_string();
        tmp_raw.push(".tmp");
        let tmp_path = PathBuf::from(tmp_raw);
        retry_local_file_change_sync(|| std::fs::write(&tmp_path, json.as_bytes()))
            .context("写入断点元数据临时文件失败")?;
        if let Err(err) = retry_local_file_change_sync(|| std::fs::rename(&tmp_path, meta_path)) {
            let _ = retry_local_file_change_sync(|| std::fs::remove_file(&tmp_path));
            return Err(anyhow::Error::from(err).context("保存断点元数据失败"));
        }
        Ok(())
    }

    /// 异步原子落盘写入 `.meta` 文件 (通过 `tokio::fs` 卸载出异步工作线程, 并在 Windows 上重试共享冲突).
    pub async fn save_to_path_async(&self, meta_path: &Path) -> Result<()> {
        let json = self.to_json()?;
        let mut tmp_raw = meta_path.as_os_str().to_os_string();
        tmp_raw.push(".tmp");
        let tmp_path = PathBuf::from(tmp_raw);
        retry_local_file_change(|| tokio::fs::write(&tmp_path, json.as_bytes()))
            .await
            .context("写入断点元数据临时文件失败")?;
        if let Err(err) =
            retry_local_file_change(|| tokio::fs::rename(&tmp_path, meta_path)).await
        {
            let _ = retry_local_file_change(|| tokio::fs::remove_file(&tmp_path)).await;
            return Err(anyhow::Error::from(err).context("保存断点元数据失败"));
        }
        Ok(())
    }

    /// 从磁盘读取 `.meta` 文件; 不存在时返回 `Ok(None)`.
    pub fn load_from_path(meta_path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(meta_path) {
            Ok(text) => Self::from_json(&text).map(Some),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(anyhow::Error::from(err).context("读取断点元数据失败")),
        }
    }

    /// 容错加载 `.meta`: 文件缺失、损坏或版本不兼容时静默返回 `None`, 交由上层安全退回从 0 重传.
    pub fn load_valid_or_none(meta_path: &Path) -> Option<Self> {
        Self::load_from_path(meta_path).ok().flatten()
    }

    /// 尽力删除 `.meta` 伴生文件 (忽略不存在错误).
    pub fn remove_meta_file(meta_path: &Path) {
        let _ = std::fs::remove_file(meta_path);
    }
}

/// 续传前源文件身份核验结果.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeSourceDecision {
    /// 无有效历史进度或未持有原临时文件, 从偏移 0 开始新传.
    StartFresh,
    /// 源文件长度与 `mtime` 均一致, 可进入尾块校验并续传.
    Resume,
    /// 服务端未返回 `mtime`, 无法保证文件未被修改, 已清空断点并从 0 重传.
    RestartMissingMtime,
}

/// 传输任务内存与磁盘统一的断点续传状态 (单流传输仅使用 `RangeSet::single_prefix(offset)` 特例).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferResume {
    pub total_size: u64,
    pub source_mtime: Option<u64>,
    pub completed: RangeSet,
    pub tail_offset: u64,
    pub tail_checksum_md5: Option<String>,
    /// 本传输在同服务器身份下是否已通过并行上传门控 3 跨句柄实测 (避免续传时因远端已扩长至 total 被永久锁死单流).
    pub parallel_upload_verified: bool,
}

impl TransferResume {
    pub fn new(total_size: u64, source_mtime: Option<u64>) -> Self {
        Self {
            total_size,
            source_mtime,
            completed: RangeSet::new(),
            tail_offset: 0,
            tail_checksum_md5: None,
            parallel_upload_verified: false,
        }
    }

    pub fn from_meta(meta: TransferResumeMeta) -> Self {
        Self {
            total_size: meta.total_size,
            source_mtime: meta.source_mtime,
            completed: meta.completed,
            tail_offset: meta.tail_offset,
            tail_checksum_md5: meta.tail_checksum_md5,
            parallel_upload_verified: false,
        }
    }

    pub fn to_meta(&self) -> TransferResumeMeta {
        TransferResumeMeta {
            version: RESUME_META_VERSION,
            total_size: self.total_size,
            source_mtime: self.source_mtime,
            completed: self.completed.clone(),
            tail_offset: self.tail_offset,
            tail_checksum_md5: self.tail_checksum_md5.clone(),
        }
    }

    /// 单流顺序模式更新已确认连续前缀 (`[(0, offset)]`).
    pub fn set_contiguous_offset(&mut self, offset: u64) {
        let clamped = if self.total_size > 0 {
            offset.min(self.total_size)
        } else {
            offset
        };
        self.completed = RangeSet::single_prefix(clamped);
    }

    /// 并行/分段模式合并一个已确认落盘区间 `[start, end)`.
    pub fn record_completed_range(&mut self, start: u64, end: u64) {
        self.completed.insert(start, end);
        if self.total_size > 0 {
            self.completed.clamp_to(self.total_size);
        }
    }

    pub fn completed_bytes(&self) -> u64 {
        self.completed.completed_bytes()
    }

    pub fn contiguous_prefix(&self) -> u64 {
        self.completed.contiguous_prefix()
    }

    pub fn missing_ranges(&self) -> Vec<ByteRange> {
        self.completed.missing_ranges(self.total_size)
    }

    pub fn has_progress(&self) -> bool {
        !self.completed.is_empty()
    }

    pub fn is_complete(&self) -> bool {
        self.completed.is_complete(self.total_size)
    }

    pub fn reset(&mut self) {
        self.completed.clear();
        self.tail_offset = 0;
        self.tail_checksum_md5 = None;
        self.parallel_upload_verified = false;
    }

    pub fn set_tail_checksum(&mut self, tail_offset: u64, tail_bytes: &[u8]) {
        self.tail_offset = tail_offset;
        self.tail_checksum_md5 = if tail_bytes.is_empty() {
            None
        } else {
            Some(md5_hex(tail_bytes))
        };
    }

    /// 重连重试前校验源文件 `(total_size, source_mtime)`:
    /// - 若有历史进度且服务端缺失 `mtime`: 重置断点并返回 `RestartMissingMtime`;
    /// - 若有历史进度且源文件大小或 `mtime` 在中断期间发生变化: 返回错误阻止错拼;
    /// - 否则保持或初始化当前断点并返回决策.
    pub fn prepare_retry(
        &mut self,
        part_owned: bool,
        total_size: u64,
        source_mtime: Option<u64>,
    ) -> Result<ResumeSourceDecision> {
        if part_owned && self.has_progress() {
            let Some(mtime) = source_mtime else {
                *self = Self::new(total_size, None);
                return Ok(ResumeSourceDecision::RestartMissingMtime);
            };
            if self.source_mtime.is_some() {
                ensure!(
                    self.total_size == total_size && self.source_mtime == Some(mtime),
                    "源文件在中断期间被修改, 无法续传"
                );
                return Ok(ResumeSourceDecision::Resume);
            }
        }
        *self = Self::new(total_size, source_mtime);
        Ok(ResumeSourceDecision::StartFresh)
    }

    /// 将当前断点持久化到 `.hipssh-part.meta`.
    pub fn save_meta(&self, meta_path: &Path) -> Result<()> {
        self.to_meta().save_to_path(meta_path)
    }

    /// 异步将当前断点持久化到 `.hipssh-part.meta` (不阻塞 Tokio 工作线程).
    pub async fn save_meta_async(&self, meta_path: &Path) -> Result<()> {
        self.to_meta().save_to_path_async(meta_path).await
    }

    /// 尝试从磁盘 `.meta` 恢复断点: 仅当文件有效且匹配当前 `(total_size, source_mtime)` 时采用.
    pub fn load_meta_if_matching(
        meta_path: &Path,
        total_size: u64,
        source_mtime: Option<u64>,
    ) -> Option<Self> {
        let meta = TransferResumeMeta::load_valid_or_none(meta_path)?;
        if meta.has_progress() && meta.matches_source(total_size, source_mtime) {
            Some(Self::from_meta(meta))
        } else {
            None
        }
    }
}

/// 跨重连续传会话身份核验:
/// 当主机指纹、连接 ID、地址、端口与账号均未变化时, 允许用户手动切换代理后无缝续传;
/// MCP 任务仍要求代理配置保持一致.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumeSessionIdentity {
    pub connection_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub host_fingerprint: String,
    pub proxy_id: Option<String>,
    pub is_mcp: bool,
}

impl ResumeSessionIdentity {
    /// 校验重连后的新会话是否允许无缝续传既有断点.
    pub fn can_resume_across_reconnect(&self, next: &Self) -> Result<()> {
        ensure!(
            self.host_fingerprint == next.host_fingerprint,
            "标签已重新连接, 服务器主机指纹与原连接不同, 无法续传"
        );
        let same_target = self.connection_id == next.connection_id
            && self.host == next.host
            && self.port == next.port
            && self.username == next.username
            && (!self.is_mcp || self.proxy_id == next.proxy_id);
        ensure!(
            same_target,
            "标签已重新连接到其他服务器或账号, 无法续传"
        );
        Ok(())
    }
}

// ============================================================================
// 4. 32 KiB 尾块一致性校验与远端定长读取
// ============================================================================

/// 计算字节切片的 32 位小写十六进制 MD5 摘要.
pub fn md5_hex(data: &[u8]) -> String {
    format!("{:x}", md5::compute(data))
}

/// 计算指定已完成区间末尾至多 `TAIL_VERIFY_BYTES` (32 KiB) 的校验子区间.
pub fn tail_verify_range(range: ByteRange) -> Option<ByteRange> {
    if range.is_empty() {
        return None;
    }
    let tail_len = range.len().min(TAIL_VERIFY_BYTES as u64);
    Some(ByteRange::new(range.end - tail_len, range.end))
}

/// 严格逐字节比对尾块内容 (要求非空且长度与全部字节完全一致).
pub fn verify_tail_bytes(expected: &[u8], actual: &[u8]) -> bool {
    !expected.is_empty() && expected.len() == actual.len() && expected == actual
}

/// 从远端 SFTP 文件句柄按偏移读取精确长度 `len` (容忍短读, 遇 EOF 提前返回), 整体受 `timeout` 限制.
pub async fn read_remote_exact(
    sftp: &dyn SftpClient,
    handle: &SftpHandle,
    offset: u64,
    len: usize,
    chunk_size: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out = Vec::with_capacity(len);
    let step = chunk_size.max(4096);
    while out.len() < len {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "读取远端文件超时").into());
        }
        let want = (len - out.len()).min(step) as u32;
        let reply = tokio::time::timeout(
            remaining,
            sftp.read(handle, offset.saturating_add(out.len() as u64), want),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "读取远端文件超时"))?;
        match reply {
            Ok(data) if data.is_empty() => break,
            Ok(data) => {
                ensure!(
                    data.len() <= want as usize,
                    "服务器返回的数据块长度超出请求范围"
                );
                out.extend_from_slice(&data);
            }
            Err(err) if err.is_eof() => break,
            Err(err) => return Err(anyhow::Error::from(err).context("读取远端文件失败")),
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn verify_resume_tail_match(
    local_file: &mut tokio::fs::File,
    sftp: &dyn SftpClient,
    remote_handle: &SftpHandle,
    resume: &TransferResume,
    slice: ByteRange,
    chunk_size: usize,
    seek_ctx: &'static str,
    read_ctx: &'static str,
) -> Result<bool> {
    let want = usize::try_from(slice.len()).context("尾块长度超出内存范围")?;
    let mut local_tail = vec![0u8; want];
    local_file
        .seek(SeekFrom::Start(slice.start))
        .await
        .context(seek_ctx)?;
    local_file
        .read_exact(&mut local_tail)
        .await
        .context(read_ctx)?;

    let remote_tail = read_remote_exact(
        sftp,
        remote_handle,
        slice.start,
        want,
        chunk_size,
        COMMIT_OP_TIMEOUT,
    )
    .await?;

    let md5_ok = match &resume.tail_checksum_md5 {
        Some(expected) if resume.tail_offset == slice.start => {
            md5_hex(&local_tail).eq_ignore_ascii_case(expected)
        }
        _ => true,
    };
    Ok(md5_ok && verify_tail_bytes(&local_tail, &remote_tail))
}

/// 上传续传前 32 KiB 尾块一致性校验:
/// 比对本地源文件与远端 `.hipssh-part` 已有前缀末尾至多 32 KiB 字节;
/// 若远端长度不足/异常或尾块字节不匹配, 自动清空 `resume` 并将远端临时文件截断为 0, 返回 `Ok(false)`.
pub async fn verify_upload_resume_tail(
    local_file: &mut tokio::fs::File,
    sftp: &dyn SftpClient,
    remote_handle: &SftpHandle,
    remote_size: Option<u64>,
    resume: &mut TransferResume,
    chunk_size: usize,
) -> Result<bool> {
    let Some(slice) = resume.completed.tail_verify_slice() else {
        return Ok(false);
    };
    let max_end = resume.completed.max_end();
    let size_ok = remote_size.is_some_and(|sz| {
        sz >= max_end && (resume.total_size == 0 || sz <= resume.total_size)
    });
    let matched = if size_ok {
        verify_resume_tail_match(
            local_file,
            sftp,
            remote_handle,
            resume,
            slice,
            chunk_size,
            "定位本地文件续传位置失败",
            "读取本地文件失败",
        )
        .await?
    } else {
        false
    };

    if !matched {
        resume.reset();
        tokio::time::timeout(
            PROBE_OP_TIMEOUT,
            sftp.fsetstat(remote_handle, SftpAttrs::with_size(0)),
        )
        .await
        .context("截断远端临时文件超时")?
        .context("截断远端临时文件失败")?;
        return Ok(false);
    }
    Ok(true)
}

/// 下载续传前 32 KiB 尾块一致性校验:
/// - 单流连续前缀要求 `local_len >= prefix`, 校验通过后截断至 `prefix` 并定位至 `prefix`;
/// - 分段区间断点要求 `local_len == expected_total` 且首段尾块匹配;
/// - 任何长度异常或尾块字节不匹配时自动清空 `resume` 并将本地临时文件截断为 0, 返回 `Ok(false)`.
pub async fn verify_download_resume_tail(
    local_part: &mut tokio::fs::File,
    local_len: u64,
    expected_total: u64,
    sftp: &dyn SftpClient,
    remote_handle: &SftpHandle,
    resume: &mut TransferResume,
    chunk_size: usize,
) -> Result<bool> {
    let Some(slice) = resume.completed.tail_verify_slice() else {
        return Ok(false);
    };
    let is_single_prefix =
        resume.completed.len() == 1 && resume.completed.contiguous_prefix() > 0;
    let size_ok = if is_single_prefix {
        local_len >= slice.end
    } else {
        local_len == expected_total && slice.end <= expected_total
    };

    let matched = if size_ok {
        verify_resume_tail_match(
            local_part,
            sftp,
            remote_handle,
            resume,
            slice,
            chunk_size,
            "定位本地临时文件失败",
            "读取本地临时文件失败",
        )
        .await?
    } else {
        false
    };

    if !matched {
        resume.reset();
        local_part
            .set_len(0)
            .await
            .context("截断本地临时文件失败")?;
        local_part
            .seek(SeekFrom::Start(0))
            .await
            .context("定位本地临时文件失败")?;
        return Ok(false);
    }

    if is_single_prefix {
        let prefix = resume.contiguous_prefix();
        if local_len != prefix {
            local_part
                .set_len(prefix)
                .await
                .context("截断本地临时文件失败")?;
        }
        local_part
            .seek(SeekFrom::Start(prefix))
            .await
            .context("定位本地临时文件失败")?;
    }
    Ok(true)
}

// ============================================================================
// 5. 统一原子提交 commit_upload 与 commit_download
// ============================================================================

/// 远端提交改名阶段连接异常/超时的结构化标记错误: 目标文件可能已就位也可能未提交, 严禁外层盲目自动重试.
#[derive(Debug)]
pub struct CommitUncertainError {
    pub message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl CommitUncertainError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    /// 将底层原因包入独立的 `CommitUncertainError` 错误节点 (而非 `anyhow::ContextError`),
    /// 确保即使再被外层 `.context(...)` 包装, `is_commit_uncertain` 仍可通过 `err.chain()` 稳定识别.
    pub fn wrap(message: impl Into<String>, source: anyhow::Error) -> anyhow::Error {
        let boxed: Box<dyn std::error::Error + Send + Sync + 'static> = source.into();
        anyhow::Error::new(Self {
            message: message.into(),
            source: Some(boxed),
        })
    }
}

impl fmt::Display for CommitUncertainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CommitUncertainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// 判断错误链中是否包含提交结果未知标记 (`CommitUncertainError`).
pub fn is_commit_uncertain(err: &anyhow::Error) -> bool {
    err.is::<CommitUncertainError>()
        || err.chain().any(|cause| cause.is::<CommitUncertainError>())
}

/// 远端上传原子提交 (允许覆盖已有普通文件目标):
/// 1. `stat(part_path)` 严格校验 `size == expected_size`, 杜绝截断或错长文件落地;
/// 2. 改名前按需通过 `setstat` 恢复低 9 位权限 (服务端明确拒绝权限修改时静默忽略);
/// 3. 优先 `sftp.rename_replacing` (`posix-rename@openssh.com`), 非 POSIX 服务端遇 `Failure` 时执行安全备份替换.
pub async fn commit_upload(
    sftp: &dyn SftpClient,
    part_path: &str,
    final_path: &str,
    expected_size: u64,
    permissions: Option<u32>,
) -> Result<()> {
    commit_upload_with_options(sftp, part_path, final_path, expected_size, permissions, true).await
}

/// 远端上传原子提交 (支持显式指定是否允许覆盖已有目标).
pub async fn commit_upload_with_options(
    sftp: &dyn SftpClient,
    part_path: &str,
    final_path: &str,
    expected_size: u64,
    permissions: Option<u32>,
    overwrite: bool,
) -> Result<()> {
    // 1. 严格校验远端临时文件最终长度 == expected_size.
    let stat = tokio::time::timeout(COMMIT_OP_TIMEOUT, sftp.stat(part_path))
        .await
        .context("检查远端临时文件超时")?
        .context("检查远端临时文件失败")?;
    let actual_size = stat.size.context("服务器未返回文件长度")?;
    ensure!(
        actual_size == expected_size,
        "续传后远端临时文件长度不符: 期望 {expected_size} B, 实际 {actual_size} B"
    );

    // 2. 改名前先按需同步权限, 避免目标文件被替换后权限设置阶段发生网络中断.
    if let Some(perms) = permissions {
        let mode = perms & 0o0777;
        let set_res = tokio::time::timeout(
            COMMIT_OP_TIMEOUT,
            sftp.setstat(part_path, SftpAttrs::with_permissions(mode)),
        )
        .await
        .context("设置远端文件权限超时")?;
        if let Err(err) = set_res
            && !err.is_definite()
        {
            return Err(anyhow::Error::from(err).context("设置远端文件权限失败"));
        }
    }

    // 3. 优先原子覆盖改名; 非覆盖模式走标准 rename 由服务器保证不覆盖已有目标.
    let rename_res = if overwrite {
        tokio::time::timeout(COMMIT_OP_TIMEOUT, sftp.rename_replacing(part_path, final_path))
            .await
            .context("远端文件改名超时")
    } else {
        tokio::time::timeout(COMMIT_OP_TIMEOUT, sftp.rename(part_path, final_path))
            .await
            .context("远端文件改名超时")
    };

    let err = match rename_res {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(err)) => err,
        Err(timeout_err) => {
            return Err(CommitUncertainError::wrap(
                format!(
                    "连接异常, 无法确认提交结果: 新文件可能已就位于 {final_path}, 也可能仍在 {part_path}, 请核对"
                ),
                timeout_err,
            ));
        }
    };

    // 非 POSIX 服务器在覆盖已有目标时标准 rename 返回 Failure (或扩展返回 OpUnsupported):
    // 经 lstat 确认为非目录/非符号链接后执行安全备份替换 (旧 -> .old, 新 -> 目标, 删 .old; 失败回滚旧文件).
    if overwrite && (err.is_failure() || err.is_unsupported()) {
        if let Ok(Ok(existing)) =
            tokio::time::timeout(PROBE_OP_TIMEOUT, sftp.lstat(final_path)).await
        {
            ensure!(!existing.is_dir(), "远端目标已是目录, 无法作为文件覆写");
            ensure!(!existing.is_symlink(), "远端目标是符号链接, 无法覆写");
            return backup_replace_remote(sftp, part_path, final_path).await;
        }
    }

    if err.is_definite() {
        return Err(anyhow::Error::from(err).context("远端目标已存在或无法改名"));
    }
    Err(CommitUncertainError::wrap(
        format!(
            "连接异常, 无法确认提交结果: 新文件可能已就位于 {final_path}, 也可能仍在 {part_path}, 请核对"
        ),
        anyhow::Error::from(err),
    ))
}

async fn remote_path_present(sftp: &dyn SftpClient, path: &str) -> Option<bool> {
    match tokio::time::timeout(PROBE_OP_TIMEOUT, sftp.lstat(path)).await {
        Ok(Ok(_)) => Some(true),
        Ok(Err(err)) if err.is_not_found() => Some(false),
        _ => None,
    }
}

async fn rename_remote_timed(sftp: &dyn SftpClient, from: &str, to: &str) -> Result<(), SftpError> {
    match tokio::time::timeout(COMMIT_OP_TIMEOUT, sftp.rename(from, to)).await {
        Ok(res) => res,
        Err(_) => Err(SftpError::Timeout),
    }
}

async fn backup_replace_remote(
    sftp: &dyn SftpClient,
    part_path: &str,
    final_path: &str,
) -> Result<()> {
    let backup_path = format!("{part_path}.old");
    let unknown_err = |err: anyhow::Error| {
        CommitUncertainError::wrap(
            format!(
                "连接异常, 无法确认提交结果: 旧文件可能已改名为 {backup_path}, 新文件保留在 {part_path}, 请核对"
            ),
            err,
        )
    };

    // 步骤 1: 旧目标移至备份名.
    if let Err(err) = rename_remote_timed(sftp, final_path, &backup_path).await {
        let base = anyhow::Error::from(err).context("远端文件改名失败");
        match (
            remote_path_present(sftp, final_path).await,
            remote_path_present(sftp, &backup_path).await,
        ) {
            (Some(true), Some(false)) => return Err(base),
            (Some(false), Some(true)) => {
                if let Err(restore_err) = rename_remote_timed(sftp, &backup_path, final_path).await
                {
                    return Err(unknown_err(
                        base.context(format!("恢复旧文件失败: {restore_err}")),
                    ));
                }
                return Err(base);
            }
            _ => return Err(unknown_err(base)),
        }
    }

    // 步骤 2: 新临时文件移至最终目标名.
    if let Err(err) = rename_remote_timed(sftp, part_path, final_path).await {
        let base = anyhow::Error::from(err).context("远端文件改名失败");
        match (
            remote_path_present(sftp, part_path).await,
            remote_path_present(sftp, final_path).await,
        ) {
            (Some(false), Some(true)) => {
                return Err(CommitUncertainError::wrap(
                    format!(
                        "无法确认提交结果: 新文件可能已就位于 {final_path}, 旧文件备份保留在 {backup_path}, 请核对后自行删除备份"
                    ),
                    base,
                ));
            }
            (_, Some(false)) => {
                if let Err(restore_err) = rename_remote_timed(sftp, &backup_path, final_path).await
                {
                    return Err(unknown_err(
                        base.context(format!("恢复旧文件失败: {restore_err}")),
                    ));
                }
                return Err(base);
            }
            _ => return Err(unknown_err(base)),
        }
    }

    // 步骤 3: 尽力删除旧备份文件 (新文件已就位, 删备份失败不回滚成功结果).
    let _ = tokio::time::timeout(COMMIT_OP_TIMEOUT, sftp.remove(&backup_path)).await;
    Ok(())
}

fn retry_local_file_change_sync<F>(mut op: F) -> io::Result<()>
where
    F: FnMut() -> io::Result<()>,
{
    let mut attempt = 0u64;
    loop {
        match op() {
            Err(err)
                if cfg!(windows)
                    && attempt < 10
                    && matches!(err.raw_os_error(), Some(5 | 32)) =>
            {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50 * attempt));
            }
            result => return result,
        }
    }
}

/// Windows 上杀毒软件、索引或同步服务可能短暂占用刚关闭的文件, 改名与删除需对共享/拒绝冲突做短退避重试.
pub async fn retry_local_file_change<F, Fut>(mut op: F) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let mut attempt = 0u64;
    loop {
        match op().await {
            Err(err)
                if cfg!(windows)
                    && attempt < 10
                    && matches!(err.raw_os_error(), Some(5 | 32)) =>
            {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100 * attempt)).await;
            }
            result => return result,
        }
    }
}

/// 下载本地目标预检: 识别目录、Windows 目录符号链接 (`mklink /D`) 与只读保护文件并立即报错,
/// 严禁静默清除 Windows 只读位强行覆写.
pub fn check_local_download_target(metadata: &std::fs::Metadata, overwrite: bool) -> Result<()> {
    ensure!(overwrite, "本地目标已存在");
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        ensure!(
            !metadata.file_type().is_symlink_dir(),
            "本地目标是目录符号链接, 无法作为文件覆写"
        );
    }
    ensure!(
        !metadata.is_dir() && (metadata.is_file() || metadata.file_type().is_symlink()),
        "本地目标必须是普通文件"
    );
    #[cfg(windows)]
    {
        ensure!(
            !metadata.permissions().readonly(),
            "本地目标文件为只读, 无法覆盖写入, 请先取消文件只读属性后重试"
        );
    }
    Ok(())
}

/// 本地下载原子提交 (允许覆盖已有可写普通文件):
/// 1. 严格校验 `.hipssh-part` 长度 `== expected_size`;
/// 2. 跨平台原子替换目标 (Windows 预检只读/目录符号链接、处理共享冲突重试与清晰报错);
/// 3. 提交成功后同步清理伴生 `.meta` 断点文件.
pub async fn commit_download(
    part_path: &Path,
    final_path: &Path,
    expected_size: u64,
) -> Result<()> {
    commit_download_with_options(part_path, final_path, expected_size, true).await
}

/// 本地下载原子提交 (支持显式指定是否允许覆盖已有目标).
pub async fn commit_download_with_options(
    part_path: &Path,
    final_path: &Path,
    expected_size: u64,
    overwrite: bool,
) -> Result<()> {
    let part_meta = tokio::fs::metadata(part_path)
        .await
        .context("读取本地临时文件失败")?;
    ensure!(part_meta.is_file(), "本地临时文件必须是普通文件");
    ensure!(
        part_meta.len() == expected_size,
        "本地临时文件长度不符: 期望 {} B, 实际 {} B",
        expected_size,
        part_meta.len()
    );

    if let Ok(existing) = tokio::fs::symlink_metadata(final_path).await {
        check_local_download_target(&existing, overwrite)?;
    }

    if !overwrite {
        // 非覆盖模式先排他占位避免竞态覆写; 若改名失败则回收该空占位.
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(final_path)
            .await
        {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => bail!("本地目标已存在"),
            Err(err) => return Err(anyhow::Error::from(err).context("创建本地目标失败")),
        }
        if let Err(err) = retry_local_file_change(|| tokio::fs::rename(part_path, final_path)).await
        {
            if let Err(rm_err) =
                retry_local_file_change(|| tokio::fs::remove_file(final_path)).await
                && rm_err.kind() != io::ErrorKind::NotFound
            {
                return Err(anyhow::Error::from(err).context(format!(
                    "本地文件改名失败 (且清理占位文件失败: {rm_err})"
                )));
            }
            return Err(anyhow::Error::from(err).context("本地文件改名失败"));
        }
    } else if let Err(err) =
        retry_local_file_change(|| tokio::fs::rename(part_path, final_path)).await
    {
        #[cfg(windows)]
        {
            if let Ok(meta) = tokio::fs::symlink_metadata(final_path).await
                && meta.permissions().readonly()
            {
                bail!("本地目标文件为只读, 无法覆盖写入, 请先取消文件只读属性后重试");
            }
            if err.raw_os_error() == Some(32) {
                return Err(
                    anyhow::Error::from(err).context("本地文件改名失败: 目标文件正被其他程序占用")
                );
            }
        }
        return Err(anyhow::Error::from(err).context("本地文件改名失败"));
    }

    // 提交成功后同步清理伴生 `.meta` 断点文件 (忽略不存在).
    let meta_path = part_meta_path(part_path);
    let _ = retry_local_file_change(|| tokio::fs::remove_file(&meta_path)).await;
    Ok(())
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::sftp::{
        SftpOpenFlags, SftpStatusCode,
        mock::{MockFs, MockOpKind, MockSftp, MockSftpConfig},
    };
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    fn unique_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("hipssh-resume-test-{label}-{pid}-{id}"));
        std::fs::create_dir_all(&dir).expect("应能创建临时测试目录");
        dir
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn range_set_merges_unordered_overlaps_computes_holes_and_single_stream_case() {
        let mut set = RangeSet::new();
        assert!(set.is_empty());
        assert_eq!(set.completed_bytes(), 0);
        assert_eq!(set.contiguous_prefix(), 0);
        assert!(set.is_complete(0));
        assert!(!set.is_complete(100));

        // 乱序插入重叠、相邻与空区间.
        set.insert(500, 500); // 空区间忽略
        set.insert(800, 600); // 反向区间忽略
        set.insert(400, 600);
        set.insert(100, 250);
        set.insert(200, 400); // 与 [100,250) 重叠且与 [400,600) 相邻 -> 合并为 [100,600)
        assert_eq!(set.ranges(), &[ByteRange::new(100, 600)]);
        assert_eq!(set.completed_bytes(), 500);
        assert_eq!(set.contiguous_prefix(), 0);
        assert_eq!(
            set.missing_ranges(1000),
            vec![ByteRange::new(0, 100), ByteRange::new(600, 1000)]
        );
        assert!(!set.is_complete(1000));

        // 补齐头部 [0, 100) 后连续前缀立刻跃升至 600.
        set.insert(0, 100);
        assert_eq!(set.ranges(), &[ByteRange::new(0, 600)]);
        assert_eq!(set.contiguous_prefix(), 600);
        assert_eq!(set.missing_ranges(1000), vec![ByteRange::new(600, 1000)]);

        // 补齐尾段 [600, 1000) -> 完整覆盖.
        set.insert(600, 1000);
        assert!(set.is_complete(1000));
        assert!(set.missing_ranges(1000).is_empty());

        // 单流只是 [(0, offset)] 特例.
        let single = RangeSet::single_prefix(4096);
        assert_eq!(single.ranges(), &[ByteRange::new(0, 4096)]);
        assert_eq!(single.contiguous_prefix(), 4096);
        assert_eq!(single.completed_bytes(), 4096);
        assert_eq!(single.missing_ranges(8192), vec![ByteRange::new(4096, 8192)]);
    }

    #[test]
    fn transfer_resume_meta_json_roundtrip_normalizes_and_validates_source() {
        let tmp = TempDirGuard(unique_temp_dir("meta"));
        let part_path = local_part_path(&tmp.0.join("archive.tar.gz"), "12345678.abcdef012345");
        let meta_path = part_meta_path(&part_path);
        assert!(meta_path.to_string_lossy().ends_with(".hipssh-part.meta"));

        let mut meta = TransferResumeMeta::new(100_000, Some(1_700_000_123));
        meta.completed.insert(40_000, 60_000);
        meta.completed.insert(0, 40_000);
        let tail_payload = vec![0x5Au8; TAIL_VERIFY_BYTES];
        meta.set_tail_checksum(60_000 - TAIL_VERIFY_BYTES as u64, &tail_payload);

        meta.save_to_path(&meta_path).expect("应能原子保存断点元数据");
        let loaded = TransferResumeMeta::load_from_path(&meta_path)
            .expect("读取元数据不应报错")
            .expect("应读取到元数据");
        assert_eq!(loaded, meta);
        assert_eq!(loaded.contiguous_prefix(), 60_000);
        assert!(loaded.matches_source(100_000, Some(1_700_000_123)));
        assert!(!loaded.matches_source(100_000, None));
        assert!(!loaded.matches_source(100_001, Some(1_700_000_123)));
        assert!(loaded.verify_tail_checksum(&tail_payload));

        let mut tampered = tail_payload.clone();
        tampered[TAIL_VERIFY_BYTES - 1] ^= 0xFF;
        assert!(!loaded.verify_tail_checksum(&tampered));

        // 乱序重叠的原始 JSON 反序列化时应自动归一化合并.
        let messy_json = r#"{"version":1,"total_size":1000,"source_mtime":42,"completed":[{"start":200,"end":400},{"start":0,"end":250}],"tail_offset":0,"tail_checksum_md5":null}"#;
        let parsed = TransferResumeMeta::from_json(messy_json).expect("应能归一化乱序区间");
        assert_eq!(parsed.completed.ranges(), &[ByteRange::new(0, 400)]);
    }

    #[test]
    fn resume_session_identity_allows_user_proxy_switch_but_blocks_fingerprint_change() {
        let base = ResumeSessionIdentity {
            connection_id: "conn-1".into(),
            host: "1.2.3.4".into(),
            port: 22,
            username: "root".into(),
            host_fingerprint: "SHA256:abc".into(),
            proxy_id: None,
            is_mcp: false,
        };
        let mut switched_proxy = base.clone();
        switched_proxy.proxy_id = Some("proxy-hk".into());
        assert!(base.can_resume_across_reconnect(&switched_proxy).is_ok());

        let mut changed_fp = base.clone();
        changed_fp.host_fingerprint = "SHA256:evil".into();
        assert!(base.can_resume_across_reconnect(&changed_fp).is_err());

        let mut mcp_base = base.clone();
        mcp_base.is_mcp = true;
        let mut mcp_switched = mcp_base.clone();
        mcp_switched.proxy_id = Some("proxy-hk".into());
        assert!(mcp_base.can_resume_across_reconnect(&mcp_switched).is_err());
    }

    #[test]
    fn part_owner_registry_prevents_collision_and_honors_keep_vs_cleanup_on_drop() {
        let tmp = TempDirGuard(unique_temp_dir("owner"));
        let part_path = tmp.0.join(".sample.11111111.aaaaaaaaaaaa.hipssh-part");
        let meta_path = part_meta_path(&part_path);
        std::fs::write(&part_path, b"partial-data").expect("创建测试临时文件");
        std::fs::write(&meta_path, b"{}").expect("创建测试元数据文件");

        let registry = PartOwnerRegistry::new();
        {
            let owner = registry
                .acquire_local(&part_path)
                .expect("首次申请本地临时文件锁应成功");
            assert!(registry.is_local_locked(&part_path));
            assert_eq!(registry.active_count(), 1);
            // 并发第二任务申请同一路径必须被拒绝.
            assert!(registry.acquire_local(&part_path).is_err());
            // 可续传断线标记 keep_on_drop: 释放占位但保留文件.
            owner.keep_on_drop();
        }
        assert!(!registry.is_local_locked(&part_path));
        assert_eq!(registry.active_count(), 0);
        assert!(part_path.exists());
        assert!(meta_path.exists());

        // 重试再次获取后默认 drop (取消/终态失败): 删除 .hipssh-part 与 .meta 并释放锁.
        {
            let owner2 = registry
                .acquire_local(&part_path)
                .expect("释放后应允许重试重新申请");
            assert!(!owner2.is_kept_on_drop());
        }
        assert!(!registry.is_local_locked(&part_path));
        assert!(!part_path.exists());
        assert!(!meta_path.exists());

        // 远端路径按会话作用域互斥且规范化重复斜杠.
        let r1 = registry
            .acquire_remote("sess-1", "/var/tmp//.a.hipssh-part")
            .expect("远端首次申请应成功");
        assert!(registry.acquire_remote("sess-1", "/var/tmp/.a.hipssh-part").is_err());
        let r2 = registry
            .acquire_remote("sess-2", "/var/tmp/.a.hipssh-part")
            .expect("不同会话域应互不冲突");
        drop(r1);
        drop(r2);
        assert_eq!(registry.active_count(), 0);

        #[cfg(windows)]
        {
            let k1 = normalize_local_part_key(Path::new(r"\\?\C:\Temp\.\.a.hipssh-part"));
            let k2 = normalize_local_part_key(Path::new("c:/temp//.a.hipssh-part"));
            assert_eq!(k1, k2);
        }
    }

    #[test]
    fn transfer_resume_prepare_retry_covers_fresh_resume_missing_mtime_and_modified_source() {
        let mut r = TransferResume::new(1000, Some(10));
        assert_eq!(
            r.prepare_retry(false, 1000, Some(10)).expect("首次应从头开始"),
            ResumeSourceDecision::StartFresh
        );

        r.set_contiguous_offset(500);
        assert_eq!(
            r.prepare_retry(true, 1000, Some(10)).expect("同大小同 mtime 应允许续传"),
            ResumeSourceDecision::Resume
        );
        assert_eq!(r.contiguous_prefix(), 500);

        // 源文件在中断期间发生变化必须拒绝续传.
        let err = r
            .prepare_retry(true, 1000, Some(11))
            .expect_err("mtime 变化必须报错");
        assert!(err.to_string().contains("源文件在中断期间被修改"));

        // 服务端缺失 mtime 时重置进度并返回 RestartMissingMtime.
        assert_eq!(
            r.prepare_retry(true, 1000, None).expect("缺失 mtime 应安全重传"),
            ResumeSourceDecision::RestartMissingMtime
        );
        assert!(!r.has_progress());
    }

    #[tokio::test]
    async fn tail_32k_verification_accepts_match_and_resets_on_tamper() {
        let tmp = TempDirGuard(unique_temp_dir("tail32k"));
        let total = (TAIL_VERIFY_BYTES * 2 + 1024) as u64;
        let mut payload = vec![0u8; total as usize];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xFF) as u8;
        }
        let prefix = (TAIL_VERIFY_BYTES + 4096) as u64;

        let local_src = tmp.0.join("src.bin");
        std::fs::write(&local_src, &payload).expect("写入源文件");

        let fs = MockFs::shared();
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/upload/.src.hipssh-part", &payload[..prefix as usize]);
        let sftp = MockSftp::new(Arc::clone(&fs));
        let handle = sftp
            .open(
                "/upload/.src.hipssh-part",
                SftpOpenFlags::READ | SftpOpenFlags::WRITE,
                SftpAttrs::default(),
            )
            .await
            .expect("打开远端临时文件");

        // 1. 尾块完全匹配 -> 校验通过并保留断点.
        let mut local_file = tokio::fs::File::open(&local_src).await.expect("打开源文件");
        let mut resume = TransferResume::new(total, Some(100));
        resume.set_contiguous_offset(prefix);
        let ok = verify_upload_resume_tail(
            &mut local_file,
            &sftp,
            &handle,
            Some(prefix),
            &mut resume,
            16 * 1024,
        )
        .await
        .expect("尾块匹配校验不应出错");
        assert!(ok);
        assert_eq!(resume.contiguous_prefix(), prefix);

        // 2. 篡改远端尾块最后一个字节 -> 立即拒接、重置断点并截断远端临时文件为 0.
        let mut bad_remote = payload[..prefix as usize].to_vec();
        bad_remote[(prefix - 1) as usize] ^= 0x01;
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/upload/.src-bad.hipssh-part", bad_remote);
        let bad_handle = sftp
            .open(
                "/upload/.src-bad.hipssh-part",
                SftpOpenFlags::READ | SftpOpenFlags::WRITE,
                SftpAttrs::default(),
            )
            .await
            .expect("打开被篡改的远端临时文件");
        let ok_bad = verify_upload_resume_tail(
            &mut local_file,
            &sftp,
            &bad_handle,
            Some(prefix),
            &mut resume,
            16 * 1024,
        )
        .await
        .expect("篡改校验应安全回退而非抛致命错");
        assert!(!ok_bad);
        assert!(!resume.has_progress());
        assert_eq!(
            sftp.fstat(&bad_handle).await.expect("fstat").size,
            Some(0),
            "篡改后远端临时文件应被安全截断为 0"
        );

        // 3. 下载侧 32 KiB 尾块校验: 正常截断尾部未确认余量 vs 篡改重置为 0.
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/remote/dl.bin", payload.clone());
        let dl_remote = sftp
            .open("/remote/dl.bin", SftpOpenFlags::READ, SftpAttrs::default())
            .await
            .expect("打开远端下载源");
        let dl_part_path = tmp.0.join(".dl.hipssh-part");
        let mut with_extra = payload[..prefix as usize].to_vec();
        with_extra.extend_from_slice(b"uncommitted-tail");
        std::fs::write(&dl_part_path, &with_extra).expect("写入本地下载临时文件");

        let mut dl_file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dl_part_path)
            .await
            .expect("打开本地临时文件");
        let mut dl_resume = TransferResume::new(total, Some(200));
        dl_resume.set_contiguous_offset(prefix);
        let dl_ok = verify_download_resume_tail(
            &mut dl_file,
            with_extra.len() as u64,
            total,
            &sftp,
            &dl_remote,
            &mut dl_resume,
            16 * 1024,
        )
        .await
        .expect("下载尾块匹配应成功");
        assert!(dl_ok);
        assert_eq!(
            dl_file.metadata().await.expect("meta").len(),
            prefix,
            "单流下载匹配后应截去未确认余量"
        );

        // 篡改本地下载临时文件尾块 -> 退回 0 且文件长度归 0.
        let mut tampered_local = payload[..prefix as usize].to_vec();
        tampered_local[(prefix - 10) as usize] ^= 0xFF;
        std::fs::write(&dl_part_path, &tampered_local).expect("覆写篡改临时文件");
        let mut dl_file_bad = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dl_part_path)
            .await
            .expect("打开篡改本地文件");
        let dl_bad_ok = verify_download_resume_tail(
            &mut dl_file_bad,
            prefix,
            total,
            &sftp,
            &dl_remote,
            &mut dl_resume,
            16 * 1024,
        )
        .await
        .expect("下载尾块篡改应安全回退");
        assert!(!dl_bad_ok);
        assert!(!dl_resume.has_progress());
        assert_eq!(dl_file_bad.metadata().await.expect("meta").len(), 0);

        // 4. 分段非连续区间断点 (仅第二段 [32K..64K+1K) 已落盘且文件已预分配至 total):
        //    校验通过保留位图, 篡改该段尾字节则归零重置.
        let seg_start = TAIL_VERIFY_BYTES as u64;
        let seg_end = total;
        let mut sparse = vec![0u8; total as usize];
        sparse[seg_start as usize..seg_end as usize]
            .copy_from_slice(&payload[seg_start as usize..seg_end as usize]);
        std::fs::write(&dl_part_path, &sparse).expect("写入分段临时文件");
        let mut seg_file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dl_part_path)
            .await
            .expect("打开分段临时文件");
        let mut seg_resume = TransferResume::new(total, Some(200));
        seg_resume.record_completed_range(seg_start, seg_end);
        let seg_ok = verify_download_resume_tail(
            &mut seg_file,
            total,
            total,
            &sftp,
            &dl_remote,
            &mut seg_resume,
            16 * 1024,
        )
        .await
        .expect("分段尾块校验不应出错");
        assert!(seg_ok);
        assert_eq!(
            seg_resume.completed.ranges(),
            &[ByteRange::new(seg_start, seg_end)]
        );
    }

    #[tokio::test]
    async fn commit_upload_rejects_size_mismatch_and_supports_posix_and_backup_replace() {
        let fs = MockFs::shared();
        {
            let mut guard = fs.lock().unwrap_or_else(PoisonError::into_inner);
            guard.put_file("/data/target.bin", b"old-content".to_vec());
            guard.put_file("/data/.target.hipssh-part", b"truncated".to_vec());
        }
        let sftp_posix = MockSftp::new(Arc::clone(&fs));

        // 1. 长度不符必须拒绝提交且保持原目标完好.
        let err = commit_upload(
            &sftp_posix,
            "/data/.target.hipssh-part",
            "/data/target.bin",
            1024,
            Some(0o640),
        )
        .await
        .expect_err("长度不符不得提交");
        assert!(err.to_string().contains("长度不符"));
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_file("/data/target.bin"),
            Some(b"old-content".to_vec())
        );

        // 2. POSIX 服务端正常原子覆盖提交并同步权限.
        let new_bytes = b"brand-new-payload-12345".to_vec();
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/data/.target.hipssh-part", new_bytes.clone());
        commit_upload(
            &sftp_posix,
            "/data/.target.hipssh-part",
            "/data/target.bin",
            new_bytes.len() as u64,
            Some(0o640),
        )
        .await
        .expect("POSIX 原子提交应成功");
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_file("/data/target.bin"),
            Some(new_bytes)
        );
        assert!(
            !fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .exists("/data/.target.hipssh-part")
        );
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .attrs("/data/target.bin")
                .and_then(|a| a.mode_bits()),
            Some(0o640)
        );
        assert_eq!(sftp_posix.counts().posix_renames, 1);

        // 3. 非 POSIX 服务端 (rename 遇已存在目标报 Failure) 走安全备份替换并清理 .old.
        let non_posix_cfg = MockSftpConfig {
            posix_rename: false,
            ..MockSftpConfig::default()
        };
        let sftp_legacy = MockSftp::with_config(Arc::clone(&fs), non_posix_cfg);
        let v2_bytes = b"legacy-server-v2-payload".to_vec();
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/data/.target.v2.hipssh-part", v2_bytes.clone());
        commit_upload(
            &sftp_legacy,
            "/data/.target.v2.hipssh-part",
            "/data/target.bin",
            v2_bytes.len() as u64,
            None,
        )
        .await
        .expect("非 POSIX 备份替换应成功");
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_file("/data/target.bin"),
            Some(v2_bytes)
        );
        assert!(
            !fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .exists("/data/.target.v2.hipssh-part.old")
        );

        // 4. 备份替换中途第二步 (part -> final) 改名失败时自动将 .old 恢复回原目标名.
        let v3_bytes = b"should-rollback".to_vec();
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/data/.target.v3.hipssh-part", v3_bytes.clone());
        let sftp_rollback = MockSftp::with_config(
            Arc::clone(&fs),
            MockSftpConfig {
                posix_rename: false,
                ..MockSftpConfig::default()
            },
        );
        // backup_replace_remote 第 1 步 rename (final -> .old) 正常成功;
        // 通过让 part 不存在于第 2 步之前的故障不好直接插入中间, 我们直接先测标准两步:
        // 先放一次无错走完 rename(final->.old), 再验证当 backup_replace_remote 第 2 步返回 Failure 时旧文件恢复.
        // 借助先手动验证 backup_replace_remote 恢复分支:
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/data/rb.bin", b"precious-old-data".to_vec());
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/data/.rb.hipssh-part", b"new-candidate".to_vec());
        // 首次 rename(rb.bin -> .rb.hipssh-part.old) 若报错, 验证不损坏原文件;
        sftp_rollback.inject_next_error(
            MockOpKind::Rename,
            SftpError::status(SftpStatusCode::PermissionDenied, "denied"),
        );
        let err_step1 = backup_replace_remote(&sftp_rollback, "/data/.rb.hipssh-part", "/data/rb.bin")
            .await
            .expect_err("步骤 1 拒绝改名应返回错误");
        assert!(err_step1.to_string().contains("改名失败"));
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_file("/data/rb.bin"),
            Some(b"precious-old-data".to_vec())
        );
        // 再次验证真实恢复路径: 旧目标移到 .old 后, 新文件 (不存在的路径) 移入失败时 .old 必须被恢复回 rb.bin.
        let err_step2 =
            backup_replace_remote(&sftp_rollback, "/data/.missing-part", "/data/rb.bin")
                .await
                .expect_err("步骤 2 失败应返回错误并恢复旧文件");
        let _ = err_step2;
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_file("/data/rb.bin"),
            Some(b"precious-old-data".to_vec()),
            "步骤 2 改名失败时必须保留原目标文件完好"
        );
        // 正常提交 v3 验证无残留.
        commit_upload(
            &sftp_rollback,
            "/data/.target.v3.hipssh-part",
            "/data/target.bin",
            v3_bytes.len() as u64,
            None,
        )
        .await
        .expect("正常备份替换提交应成功");
        // 5. 非覆盖模式即使服务端支持 posix-rename 也绝不得覆写已存在目标.
        let no_ow_bytes = b"should-not-overwrite".to_vec();
        fs.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put_file("/data/.target.noow.hipssh-part", no_ow_bytes.clone());
        let no_ow_err = commit_upload_with_options(
            &sftp_posix,
            "/data/.target.noow.hipssh-part",
            "/data/target.bin",
            no_ow_bytes.len() as u64,
            None,
            false,
        )
        .await
        .expect_err("非覆盖模式必须拒绝覆写已存在远端目标");
        assert!(no_ow_err.to_string().contains("已存在或无法改名"));
        assert_eq!(
            fs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_file("/data/target.bin"),
            Some(v3_bytes)
        );
    }

    #[tokio::test]
    async fn commit_download_validates_size_replaces_existing_cleans_meta_and_checks_readonly() {
        let tmp = TempDirGuard(unique_temp_dir("commit-dl"));
        let final_path = tmp.0.join("report.bin");
        let part_path = tmp.0.join(".report.11111111.bbbbbbbbbbbb.hipssh-part");
        let meta_path = part_meta_path(&part_path);

        std::fs::write(&final_path, b"old-file").expect("写入旧目标文件");
        std::fs::write(&part_path, b"new-content-123456").expect("写入下载临时文件");
        std::fs::write(&meta_path, b"{\"version\":1}").expect("写入伴生元数据");

        // 1. 长度不符拒绝提交且不破坏旧目标与元数据.
        let mismatch = commit_download(&part_path, &final_path, 999)
            .await
            .expect_err("长度不符应拒绝提交");
        assert!(mismatch.to_string().contains("长度不符"));
        assert_eq!(std::fs::read(&final_path).expect("read"), b"old-file");
        assert!(part_path.exists());
        assert!(meta_path.exists());

        // 2. 非覆盖模式遇到已存在目标直接报错.
        let no_ow = commit_download_with_options(&part_path, &final_path, 18, false)
            .await
            .expect_err("非覆盖模式不得覆写已有目标");
        assert!(no_ow.to_string().contains("本地目标已存在"));

        // 3. 覆盖模式原子替换成功并同步清理 .meta.
        commit_download(&part_path, &final_path, 18)
            .await
            .expect("覆盖提交应成功");
        assert_eq!(std::fs::read(&final_path).expect("read"), b"new-content-123456");
        assert!(!part_path.exists());
        assert!(!meta_path.exists());

        // 4. Windows 下只读目标文件必须明确报错并拒绝静默去只读强覆.
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&final_path).expect("meta").permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(&final_path, perms).expect("设只读属性");

            let ro_part = tmp.0.join(".report.22222222.cccccccccccc.hipssh-part");
            std::fs::write(&ro_part, b"overwrite-attempt").expect("写入新临时文件");
            let ro_err = commit_download(&ro_part, &final_path, 17)
                .await
                .expect_err("只读目标应拒绝覆写");
            assert!(ro_err.to_string().contains("只读"));
            assert_eq!(std::fs::read(&final_path).expect("read"), b"new-content-123456");

            // 恢复写权限确保临时目录清理顺畅.
            let mut writable = std::fs::metadata(&final_path).expect("meta").permissions();
            writable.set_readonly(false);
            std::fs::set_permissions(&final_path, writable).expect("恢复可写");
        }
    }

    #[tokio::test]
    async fn commit_upload_marks_transport_lost_as_commit_uncertain() {
        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/uncertain");
        fs.lock()
            .unwrap()
            .put_file("/uncertain/.a.part", b"hello-world".to_vec());

        let sftp = MockSftp::with_config(
            fs,
            MockSftpConfig {
                posix_rename: true,
                ..MockSftpConfig::default()
            },
        );
        sftp.inject_next_error(MockOpKind::PosixRename, SftpError::Closed);

        let err = commit_upload(&sftp, "/uncertain/.a.part", "/uncertain/a.bin", 11, None)
            .await
            .expect_err("改名期间连接中断必须报错");
        assert!(
            is_commit_uncertain(&err),
            "改名期间断连必须带有 CommitUncertainError 标记: {err:#}"
        );
        assert!(err.to_string().contains("无法确认提交结果"));
        // 外层继续叠加 anyhow `.context(...)` 后仍必须保持可识别.
        let nested = err.context("外层上传任务失败");
        assert!(
            is_commit_uncertain(&nested),
            "叠加外层 context 后仍必须能识别 CommitUncertainError: {nested:#}"
        );
        // 兼容直接 `.context(CommitUncertainError::new(...))` 的调用方式.
        let via_ctx = anyhow::Error::from(SftpError::Closed)
            .context(CommitUncertainError::new("无法确认提交结果: test"));
        assert!(is_commit_uncertain(&via_ctx));
    }

    #[tokio::test]
    async fn transfer_resume_save_meta_async_roundtrip() {
        let tmp = TempDirGuard(unique_temp_dir("meta-async"));
        let part_path = local_part_path(&tmp.0.join("async.bin"), "12345678.abcdef012345");
        let meta_path = part_meta_path(&part_path);

        let mut resume = TransferResume::new(4096, Some(12345));
        resume.completed.insert(0, 2048);
        resume.save_meta_async(&meta_path).await.expect("异步保存断点元数据应成功");

        let loaded = TransferResume::load_meta_if_matching(&meta_path, 4096, Some(12345))
            .expect("异步保存后应能正常加载匹配断点");
        assert_eq!(loaded.completed_bytes(), 2048);

        let mut verified = loaded;
        verified.parallel_upload_verified = true;
        verified.reset();
        assert!(!verified.parallel_upload_verified);
        assert_eq!(verified.completed_bytes(), 0);
    }

    #[test]
    fn range_set_insert_tail_fast_path_matches_general_merge() {
        let mut rs = RangeSet::new();
        // 连续尾部追加 (O(1) 快路径)
        rs.insert(0, 64);
        rs.insert(64, 128);
        rs.insert(100, 192); // 与尾段部分重叠延伸
        assert_eq!(rs.ranges(), &[ByteRange::new(0, 192)]);

        // 尾部无重叠新段 (O(1) 追加)
        rs.insert(256, 320);
        rs.insert(320, 384);
        assert_eq!(
            rs.ranges(),
            &[ByteRange::new(0, 192), ByteRange::new(256, 384)]
        );

        // 完全被尾段包含的幂等插入
        rs.insert(260, 300);
        assert_eq!(
            rs.ranges(),
            &[ByteRange::new(0, 192), ByteRange::new(256, 384)]
        );

        // 跨越缺口的乱序插入走通用合并路径
        rs.insert(192, 256);
        assert_eq!(rs.ranges(), &[ByteRange::new(0, 384)]);
        assert_eq!(rs.completed_bytes(), 384);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn normalize_local_part_key_folds_macos_nfd_and_nfc_equally() {
        let nfc = Path::new("/Users/test/caf\u{00E9}.hipssh-part");
        let nfd = Path::new("/Users/test/cafe\u{0301}.hipssh-part");
        assert_eq!(normalize_local_part_key(nfc), normalize_local_part_key(nfd));
    }
}
