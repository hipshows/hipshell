//! 目录传输引擎: 分层并发 `mkdir`, 有界并发 `readdir` 自动降级, 多连接小文件并发快路径与单文件故障隔离.
//!
//! 职责边界:
//! - `scan_local_directory` / `scan_remote_directory` / `create_remote_dirs_layered`:
//!   保留现有符号链接不跟随, 特殊文件过滤, 最大深度 64, 最大条目数 200,000, Windows 非法字符与保留名转义,
//!   以及大小写不敏感平台同名冲突去重语义.
//! - `run_directory_upload` / `run_directory_download`:
//!   分层并发建目录 (每层至多 16 并发) + 有界并发扫描 (至多 8 并发, 遇句柄受限自动降至 1) +
//!   多连接小文件并发快路径 (受 `pool.recommended_small_file_concurrency` 与上层上限双约束) +
//!   大文件直通 `pipeline::run_upload` / `run_download` + 单文件故障隔离 + 单一 `CancellationToken` 瞬时收尾.

use super::pipeline::{
    CLOSE_HANDLE_ERR_TIMEOUT, CLOSE_HANDLE_OK_TIMEOUT, CONTROL_OP_TIMEOUT, DownloadRequest,
    TransferFailure, UploadRequest, is_pool_stopped, is_transfer_cancelled, is_transfer_retryable,
    negotiated_chunk_for, run_download, run_upload,
};
use super::pool::{ChannelLease, TransferLane, TransferPool};
use super::resume::{
    PartOwnerRegistry, TransferResume, check_local_download_target, commit_download_with_options,
    commit_upload_with_options, local_part_path, part_tag, read_remote_exact, remote_part_path,
};
use super::sftp::{
    SFTP_MIN_CHUNK, SftpAttrs, SftpClient, SftpDirEntry, SftpError, SftpHandle, SftpOpenFlags,
    SftpStatusCode,
};
use super::telemetry::{
    CancellationToken, ProgressSink, TransferDirection, TransferReport, wait_cancelled,
};
use anyhow::{Context, Error, Result, ensure};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// 单次目录传输允许包含的最大条目数 (文件与子目录合计).
pub const MAX_DIRECTORY_ITEMS: usize = 200_000;
/// 单次目录传输允许递归的最大层级 (防止 bind mount 环路或非标服务端循环).
pub const MAX_DIRECTORY_DEPTH: usize = 64;
/// 摘要文本中最多保留的跳过/失败记录条数.
pub const MAX_DIRECTORY_NOTES: usize = 200;
/// 分层并发 `mkdir` 每层默认最大并发度.
pub const DIR_MKDIR_CONCURRENCY: usize = 16;
/// 有界并发 `readdir` 默认最大并发度.
pub const DIR_READDIR_CONCURRENCY: usize = 8;
/// 目录内小文件轻量快路径默认字节门槛 (1 MiB).
pub const DIR_SMALL_FILE_THRESHOLD: u64 = 1024 * 1024;
/// 目录内小文件并发工作池默认上限 (受连接池 `recommended_small_file_concurrency` 动态约束).
pub const DIR_DEFAULT_SMALL_FILE_CONCURRENCY: usize = 6;
/// 目录单次控制操作超时 (15s).
pub const DIR_OP_TIMEOUT: Duration = Duration::from_secs(15);
/// 单目录分页 `readdir` 总超时 (60s).
pub const DIR_READDIR_PAGE_TIMEOUT: Duration = Duration::from_secs(60);

// ============================================================================
// 1. 公开数据结构与规划/结果类型
// ============================================================================

/// 目录规划中的单个子目录条目.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryDirEntry {
    pub depth: usize,
    pub local_path: PathBuf,
    pub remote_path: String,
}

/// 目录规划中的单个普通文件条目.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryFileEntry {
    pub local_path: PathBuf,
    pub remote_path: String,
    pub relative_path: String,
    pub size: u64,
}

/// 目录扫描规划结果 (供上传与下载共用).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryTransferPlan {
    /// 按深度升序排列的目录列表 (根目录在最前).
    pub dirs: Vec<DirectoryDirEntry>,
    /// 按远端路径升序排列的普通文件列表.
    pub files: Vec<DirectoryFileEntry>,
    /// 计划传输的文件总字节数.
    pub total_bytes: u64,
    /// 扫描阶段跳过项说明 (符号链接, 特殊文件, 非法名, 同名冲突, 超深等).
    pub skipped_notes: Vec<String>,
}

/// 目录传输单项类别.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryItemKind {
    Directory,
    File,
}

/// 目录传输单项终态.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryItemStatus {
    Completed,
    Skipped,
    Failed,
}

/// 单个目录或文件的执行记录 (主要用于失败清单与审计).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryItemReport {
    pub kind: DirectoryItemKind,
    pub status: DirectoryItemStatus,
    pub relative_path: String,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub bytes: u64,
    pub error: Option<String>,
}

/// 目录传输进度快照 (可选回调推送给任务状态视图).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryProgressSnapshot {
    pub current_file: String,
    pub files_total: usize,
    pub files_done: usize,
    pub files_failed: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bytes_per_sec: u64,
}

/// 目录级进度回调类型.
pub type DirectoryProgressCallback = Arc<dyn Fn(DirectoryProgressSnapshot) + Send + Sync>;

/// 目录传输运行选项.
#[derive(Clone, Debug)]
pub struct DirectoryTransferOptions {
    pub task_id: String,
    pub session_scope: String,
    pub overwrite: bool,
    /// 记录本任务是否已成功创建目标根目录:
    /// `overwrite == false` 时内部重试或外层重连重试透传同一原子标志, 允许复用已建根目录与续重子文件, 同时对原本已存在的目录仍严格拒绝.
    pub root_created: Arc<AtomicBool>,
    pub small_file_threshold: u64,
    pub small_file_concurrency: usize,
    pub mkdir_concurrency: usize,
    pub readdir_concurrency: usize,
    pub item_max_retries: u32,
    pub upload_inflight_semaphore: Option<Arc<Semaphore>>,
}

impl DirectoryTransferOptions {
    pub fn new(
        task_id: impl Into<String>,
        session_scope: impl Into<String>,
        overwrite: bool,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            session_scope: session_scope.into(),
            overwrite,
            root_created: Arc::new(AtomicBool::new(false)),
            small_file_threshold: DIR_SMALL_FILE_THRESHOLD,
            small_file_concurrency: DIR_DEFAULT_SMALL_FILE_CONCURRENCY,
            mkdir_concurrency: DIR_MKDIR_CONCURRENCY,
            readdir_concurrency: DIR_READDIR_CONCURRENCY,
            item_max_retries: 2,
            upload_inflight_semaphore: None,
        }
    }

    /// 当前生效的覆盖策略 (`overwrite || root_created`).
    pub fn effective_overwrite(&self) -> bool {
        self.overwrite || self.root_created.load(Ordering::Acquire)
    }
}

/// 目录传输完成汇总结果.
#[derive(Clone, Debug)]
pub struct DirectoryTransferOutcome {
    pub files_total: usize,
    pub files_completed: usize,
    pub files_failed: usize,
    pub dirs_created: usize,
    pub dirs_failed: usize,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub skipped_notes: Vec<String>,
    pub failed_items: Vec<DirectoryItemReport>,
    pub slowest_report: Option<(Duration, TransferReport)>,
}

impl DirectoryTransferOutcome {
    /// 是否有任何目录创建或单文件传输失败.
    pub fn has_failures(&self) -> bool {
        self.dirs_failed > 0 || self.files_failed > 0
    }

    /// 格式化兼容既有目录任务详情 (`stderr`) 的跳过与失败清单 (最多保留 `MAX_DIRECTORY_NOTES` 条).
    pub fn format_notes(&self) -> String {
        let mut out = String::new();
        let mut lines = 0usize;
        let mut push_line = |text: String| {
            if lines < MAX_DIRECTORY_NOTES {
                out.push_str(&sanitize_note(&text));
                out.push('\n');
                lines += 1;
            } else if lines == MAX_DIRECTORY_NOTES {
                out.push_str("... 其余条目已省略\n");
                lines += 1;
            }
        };
        for note in &self.skipped_notes {
            push_line(note.clone());
        }
        for item in &self.failed_items {
            let reason = item.error.as_deref().unwrap_or("传输失败");
            push_line(format!("失败 {}: {reason}", item.relative_path));
        }
        out
    }
}

// ============================================================================
// 2. 路径与文件名校验规则 (与原 backend.rs 100% 行为对齐)
// ============================================================================

/// 校验远端文件路径合法性: 非空, <= 4096 B, 无控制字符, 无 `.`/`..` 相对跳转且不以 `/` 结尾.
pub fn validate_remote_file_path(path: &str) -> Result<()> {
    ensure!(!path.is_empty() && path.len() <= 4096, "远端路径长度无效");
    ensure!(!path.chars().any(char::is_control), "远端路径包含控制字符");
    ensure!(
        !path.split('/').any(|part| part == "." || part == ".."),
        "远端路径包含相对跳转分量"
    );
    ensure!(!path.ends_with('/'), "远端路径缺少文件名");
    Ok(())
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
}

/// 远端文件名转本机安全文件名 (Windows 替换非法字符, 去尾部点/空格并规避设备保留名).
pub fn sanitize_local_file_name(name: &str) -> String {
    if !cfg!(windows) {
        return name.to_owned();
    }
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return "_".to_owned();
    }
    if is_windows_reserved_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// 本机同目录同名冲突比较键 (Windows/macOS 大小写折叠, macOS desktop 启用 NFD 归一化).
pub fn local_collision_key(name: &str) -> String {
    #[cfg(all(target_os = "macos", feature = "desktop"))]
    let name = icu_normalizer::DecomposingNormalizerBorrowed::new_nfd().normalize(name);
    if cfg!(any(windows, target_os = "macos")) {
        name.to_lowercase()
    } else {
        name.to_string()
    }
}

fn sanitize_note(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect()
}

fn relative_remote_name(remote_root: &str, full_remote: &str) -> String {
    let trimmed_root = remote_root.trim_end_matches('/');
    if let Some(rest) = full_remote.strip_prefix(trimmed_root)
        && let Some(stripped) = rest.strip_prefix('/')
    {
        return stripped.to_owned();
    }
    full_remote.to_owned()
}

fn join_remote_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", parent.trim_end_matches('/'))
    }
}

fn remote_parent(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) => Some("/"),
        Some((p, _)) => Some(p),
        None => None,
    }
}

fn remote_depth(path: &str) -> usize {
    path.trim_end_matches('/')
        .bytes()
        .filter(|&b| b == b'/')
        .count()
}

fn create_local_dir_safe_sync(path: &Path, reuse_existing: bool) -> Result<()> {
    match std::fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if reuse_existing => {
            // 按路径本身检查类型, 避免沿符号链接或 Windows 目录联接写入目标树之外.
            let meta = std::fs::symlink_metadata(path).map_err(|_| err)?;
            ensure!(meta.is_dir(), "本地目标必须是普通目录");
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

// ============================================================================
// 3. 本地目录扫描, 远端分层并发 mkdir 与有界并发 readdir
// ============================================================================

/// 扫描本地文件夹生成上传计划 (不跟随符号链接, 忽略特殊文件, 严守 64 层与 200,000 项上限).
pub fn scan_local_directory(
    local_root: &Path,
    remote_root: &str,
    cancel: &CancellationToken,
) -> Result<DirectoryTransferPlan> {
    let remote_norm = remote_root.trim_end_matches('/');
    let remote_norm = if remote_norm.is_empty() {
        "/"
    } else {
        remote_norm
    };
    let mut plan = DirectoryTransferPlan {
        dirs: vec![DirectoryDirEntry {
            depth: 0,
            local_path: local_root.to_path_buf(),
            remote_path: remote_norm.to_owned(),
        }],
        files: Vec::new(),
        total_bytes: 0,
        skipped_notes: Vec::new(),
    };
    let mut stack = vec![(local_root.to_path_buf(), remote_norm.to_owned(), 0usize)];

    while let Some((cur_local, cur_remote, depth)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        let entries = match std::fs::read_dir(&cur_local) {
            Ok(rd) => rd,
            Err(err) if cur_local == local_root => {
                return Err(Error::from(err).context("读取上传文件夹失败"));
            }
            Err(err) => {
                plan.skipped_notes
                    .push(format!("跳过 {}: {err}", cur_local.display()));
                continue;
            }
        };

        for (idx, entry_res) in entries.enumerate() {
            if idx > 0 && idx.is_multiple_of(128) && cancel.is_cancelled() {
                return Err(TransferFailure::cancelled().into());
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    plan.skipped_notes
                        .push(format!("跳过 {} 中的一项: {err}", cur_local.display()));
                    continue;
                }
            };
            let path = entry.path();
            let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
                plan.skipped_notes
                    .push(format!("跳过 {}: 文件名包含无效编码", path.display()));
                continue;
            };
            let target_remote = join_remote_path(&cur_remote, &name_str);
            if name_str.contains('/') || validate_remote_file_path(&target_remote).is_err() {
                plan.skipped_notes
                    .push(format!("跳过 {}: 文件名无效", path.display()));
                continue;
            }
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    plan.skipped_notes
                        .push(format!("跳过 {}: {err}", path.display()));
                    continue;
                }
            };
            ensure!(
                plan.files.len() + plan.dirs.len() < MAX_DIRECTORY_ITEMS,
                "文件夹超过 {MAX_DIRECTORY_ITEMS} 项, 请分批传输"
            );
            if meta.is_dir() {
                if depth >= MAX_DIRECTORY_DEPTH {
                    plan.skipped_notes.push(format!(
                        "跳过 {}: 目录层级超过 {MAX_DIRECTORY_DEPTH} 层",
                        path.display()
                    ));
                    continue;
                }
                plan.dirs.push(DirectoryDirEntry {
                    depth: depth + 1,
                    local_path: path.clone(),
                    remote_path: target_remote.clone(),
                });
                stack.push((path, target_remote, depth + 1));
            } else if meta.is_file() {
                let len = meta.len();
                plan.total_bytes = plan.total_bytes.saturating_add(len);
                let rel = relative_remote_name(remote_norm, &target_remote);
                plan.files.push(DirectoryFileEntry {
                    local_path: path,
                    remote_path: target_remote,
                    relative_path: rel,
                    size: len,
                });
            } else {
                plan.skipped_notes
                    .push(format!("跳过 {}: 符号链接或特殊文件", path.display()));
            }
        }
    }

    plan.dirs
        .sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.remote_path.cmp(&b.remote_path)));
    plan.files.sort_by(|a, b| a.remote_path.cmp(&b.remote_path));
    Ok(plan)
}

/// 分层并发 `mkdir` 创建结果.
#[derive(Clone, Debug, Default)]
pub struct LayeredMkdirOutcome {
    pub ready_dirs: HashSet<String>,
    pub dirs_created: usize,
    pub failed_dirs: Vec<DirectoryItemReport>,
}

/// 按目录深度分层并发创建远端目录树:
/// - 根目录先单独创建并校验 `overwrite` 语义;
/// - 子目录按深度升序分层, 每层最多 `concurrency.clamp(1, 16)` 并发, 父目录未就位则跳过其子树;
/// - 已存在的真实目录 (`lstat.is_dir()`) 视为幂等成功 (符号链接/普通文件拒绝复用).
pub async fn create_remote_dirs_layered(
    sftp: &Arc<dyn SftpClient>,
    remote_root: &str,
    dirs: &[DirectoryDirEntry],
    overwrite: bool,
    concurrency: usize,
    cancel: &CancellationToken,
) -> Result<LayeredMkdirOutcome> {
    create_remote_dirs_layered_with_flag(sftp, remote_root, dirs, overwrite, None, concurrency, cancel).await
}

async fn create_remote_dirs_layered_with_flag(
    sftp: &Arc<dyn SftpClient>,
    remote_root: &str,
    dirs: &[DirectoryDirEntry],
    overwrite: bool,
    root_created: Option<&AtomicBool>,
    concurrency: usize,
    cancel: &CancellationToken,
) -> Result<LayeredMkdirOutcome> {
    let max_conc = concurrency.clamp(1, DIR_MKDIR_CONCURRENCY);
    let root_norm = remote_root.trim_end_matches('/');
    let root_norm = if root_norm.is_empty() { "/" } else { root_norm };

    let mut outcome = LayeredMkdirOutcome::default();
    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }

    // 1. 根目录创建: 未确认覆盖且本任务尚未建好根目录时必须新建, 不可静默合并入已有目录.
    let allow_existing_root =
        overwrite || root_created.is_some_and(|flag| flag.load(Ordering::Acquire));
    let root_entry = dirs.first();
    if let Some(root) = root_entry
        && root.remote_path != "/"
    {
        match timed_sftp(
            DIR_OP_TIMEOUT,
            cancel,
            sftp.mkdir(&root.remote_path, SftpAttrs::default()),
        )
        .await
        {
            Ok(()) => {
                if let Some(flag) = root_created {
                    flag.store(true, Ordering::Release);
                }
                outcome.dirs_created += 1;
            }
            Err(err) if is_transfer_cancelled(&err) => return Err(err),
            Err(err) => {
                if !is_definite_sftp(&err) {
                    return Err(err.context("新建远端根目录失败"));
                }
                ensure!(allow_existing_root, "远端目标已存在或无法创建: {err:#}");
                let attrs = timed_sftp(DIR_OP_TIMEOUT, cancel, sftp.lstat(&root.remote_path))
                    .await
                    .context("检查远端根目录失败")?;
                ensure!(attrs.is_dir(), "远端目标已存在且不是目录");
            }
        }
    }
    outcome.ready_dirs.insert(root_norm.to_owned());

    // 2. 子目录按远端路径深度分层并发创建.
    let mut layers: BTreeMap<usize, Vec<&DirectoryDirEntry>> = BTreeMap::new();
    for entry in dirs.iter().skip(1) {
        let d = remote_depth(&entry.remote_path);
        layers.entry(d).or_default().push(entry);
    }

    for (_, layer) in layers {
        for chunk in layer.chunks(max_conc) {
            if cancel.is_cancelled() {
                return Err(TransferFailure::cancelled().into());
            }
            let mut jobs = tokio::task::JoinSet::new();
            for entry in chunk {
                let parent_ok = remote_parent(&entry.remote_path)
                    .is_some_and(|p| outcome.ready_dirs.contains(p));
                if !parent_ok {
                    continue;
                }
                let sftp_c = Arc::clone(sftp);
                let dir_path = entry.remote_path.clone();
                let local_path = entry.local_path.clone();
                let rel = relative_remote_name(root_norm, &dir_path);
                let job_cancel = cancel.clone();
                jobs.spawn(async move {
                    let res = timed_sftp(
                        DIR_OP_TIMEOUT,
                        &job_cancel,
                        sftp_c.mkdir(&dir_path, SftpAttrs::default()),
                    )
                    .await;
                    match res {
                        Ok(()) => Ok((dir_path, local_path, rel, true, None)),
                        Err(err) if is_transfer_cancelled(&err) => Err(err),
                        Err(err) => {
                            if !is_definite_sftp(&err) {
                                return Err(err.context("新建远端目录失败"));
                            }
                            // 幂等检查: 已存在的真实目录直接放行, 禁止沿符号链接写入外部路径.
                            match timed_sftp(DIR_OP_TIMEOUT, &job_cancel, sftp_c.lstat(&dir_path)).await {
                                Ok(attrs) if attrs.is_dir() => {
                                    Ok((dir_path, local_path, rel, false, None))
                                }
                                Ok(_) => Ok((
                                    dir_path,
                                    local_path,
                                    rel,
                                    false,
                                    Some(format!("新建目录失败: 目标已存在且不是目录 ({err:#})")),
                                )),
                                Err(stat_err) if !is_definite_sftp(&stat_err) => Err(stat_err),
                                Err(_) => Ok((
                                    dir_path,
                                    local_path,
                                    rel,
                                    false,
                                    Some(format!("新建目录失败: {err:#}")),
                                )),
                            }
                        }
                    }
                });
            }

            let mut fatal: Option<Error> = None;
            let mut cancel_rx = cancel.subscribe();
            while !jobs.is_empty() {
                tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => {
                        jobs.abort_all();
                        while jobs.join_next().await.is_some() {}
                        return Err(TransferFailure::cancelled().into());
                    }
                    joined = jobs.join_next() => {
                        match joined {
                            Some(Ok(Ok((dir_path, _, _, newly_created, None)))) => {
                                outcome.ready_dirs.insert(dir_path);
                                if newly_created {
                                    outcome.dirs_created += 1;
                                }
                            }
                            Some(Ok(Ok((dir_path, local_path, rel, _, Some(reason))))) => {
                                outcome.failed_dirs.push(DirectoryItemReport {
                                    kind: DirectoryItemKind::Directory,
                                    status: DirectoryItemStatus::Failed,
                                    relative_path: rel,
                                    local_path,
                                    remote_path: dir_path,
                                    bytes: 0,
                                    error: Some(reason),
                                });
                            }
                            Some(Ok(Err(err))) => {
                                if fatal.is_none() {
                                    fatal = Some(err);
                                }
                            }
                            Some(Err(join_err)) => {
                                if fatal.is_none() {
                                    fatal = Some(Error::from(join_err).context("并发创建远端目录任务异常"));
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            if let Some(err) = fatal {
                return Err(err);
            }
        }
    }

    Ok(outcome)
}

/// 读取单个远端目录的所有分页条目, 保证关闭目录句柄并返回 `(entries, handle_closed_cleanly)`.
async fn read_remote_dir_entries(
    sftp: &Arc<dyn SftpClient>,
    remote_dir: &str,
    cancel: &CancellationToken,
) -> Result<(Vec<SftpDirEntry>, bool)> {
    let handle = timed_sftp(DIR_OP_TIMEOUT, cancel, sftp.opendir(remote_dir))
        .await
        .with_context(|| format!("打开远端目录失败: {remote_dir}"))?;

    let deadline = tokio::time::Instant::now() + DIR_READDIR_PAGE_TIMEOUT;
    let mut entries = Vec::new();
    let read_res: Result<()> = async {
        loop {
            if cancel.is_cancelled() {
                return Err(TransferFailure::cancelled().into());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(TransferFailure::retryable("读取远端目录超时").into());
            }
            let page = timed_sftp(remaining, cancel, sftp.readdir(&handle)).await?;
            if page.is_empty() {
                break;
            }
            ensure!(
                entries.len().saturating_add(page.len()) <= MAX_DIRECTORY_ITEMS,
                "文件夹超过 {MAX_DIRECTORY_ITEMS} 项, 请分批传输"
            );
            entries.extend(page);
        }
        Ok(())
    }
    .await;

    let closed = matches!(
        tokio::time::timeout(Duration::from_secs(10), sftp.close_handle(&handle)).await,
        Ok(Ok(()))
    );
    read_res.map(|()| (entries, closed))
}

/// 有界并发扫描远端目录树:
/// - 最多 `concurrency.clamp(1, 8)` 并发 `readdir`;
/// - 遇服务端并发目录句柄上限拒绝 (`Failure`) 或通道受限时自动将并发度降至 1 并无损重试受影响目录;
/// - 不跟随符号链接, 跳过特殊文件与无效名/同名冲突, 严守深度 64 与总条目 200,000 上限.
pub async fn scan_remote_directory(
    pool: &TransferPool,
    remote_root: &str,
    local_root: &Path,
    concurrency: usize,
    cancel: &CancellationToken,
) -> Result<DirectoryTransferPlan> {
    let remote_norm = remote_root.trim_end_matches('/');
    let remote_norm = if remote_norm.is_empty() {
        "/"
    } else {
        remote_norm
    };

    let cancel_rx = cancel.subscribe();
    let mut lease = pool
        .acquire_channel(TransferLane::Download, &cancel_rx)
        .await?;

    let mut plan = DirectoryTransferPlan::default();
    let mut queue: VecDeque<(String, PathBuf, usize)> = VecDeque::new();
    let mut all_handles_closed = true;

    // 统一收集单目录条目并校验符号链接, 特殊文件, 路径安全, 本机同名冲突与深度/条目上限.
    let collect_entries = |remote_dir: &str,
                           local_dir: &Path,
                           depth: usize,
                           entries: Vec<SftpDirEntry>,
                           in_flight: usize,
                           plan: &mut DirectoryTransferPlan,
                           queue: &mut VecDeque<(String, PathBuf, usize)>|
     -> Result<()> {
        plan.dirs.push(DirectoryDirEntry {
            depth,
            local_path: local_dir.to_path_buf(),
            remote_path: remote_dir.to_owned(),
        });
        let mut seen_local_names: HashSet<String> = HashSet::new();
        for entry in entries {
            let name = entry.filename;
            if name == "." || name == ".." {
                continue;
            }
            let full_remote = join_remote_path(remote_dir, &name);
            if name.contains('/') || validate_remote_file_path(&full_remote).is_err() {
                plan.skipped_notes
                    .push(format!("跳过 {full_remote}: 文件名无效"));
                continue;
            }
            if entry.attrs.is_symlink() {
                plan.skipped_notes
                    .push(format!("跳过 {full_remote}: 符号链接"));
                continue;
            }
            if entry.attrs.is_other() && entry.attrs.permissions.is_some() {
                plan.skipped_notes
                    .push(format!("跳过 {full_remote}: 特殊文件"));
                continue;
            }
            let local_name = sanitize_local_file_name(&name);
            if !seen_local_names.insert(local_collision_key(&local_name)) {
                plan.skipped_notes
                    .push(format!("跳过 {full_remote}: 本机同目录已有同名项"));
                continue;
            }
            ensure!(
                plan.files.len() + plan.dirs.len() + queue.len() + in_flight < MAX_DIRECTORY_ITEMS,
                "文件夹超过 {MAX_DIRECTORY_ITEMS} 项, 请分批传输"
            );
            if entry.attrs.is_dir() {
                if depth >= MAX_DIRECTORY_DEPTH {
                    plan.skipped_notes.push(format!(
                        "跳过 {full_remote}: 目录层级超过 {MAX_DIRECTORY_DEPTH} 层"
                    ));
                    continue;
                }
                queue.push_back((full_remote, local_dir.join(local_name), depth + 1));
            } else {
                let sz = entry.attrs.size.unwrap_or(0);
                plan.total_bytes = plan.total_bytes.saturating_add(sz);
                let rel = relative_remote_name(remote_norm, &full_remote);
                plan.files.push(DirectoryFileEntry {
                    local_path: local_dir.join(local_name),
                    remote_path: full_remote,
                    relative_path: rel,
                    size: sz,
                });
            }
        }
        Ok(())
    };

    // 1. 根目录先单独扫描, 完整保留根目录不存在/无权限的直接报错语义.
    let (root_entries, root_closed) =
        read_remote_dir_entries(&lease.sftp, remote_norm, cancel).await?;
    all_handles_closed &= root_closed;
    collect_entries(
        remote_norm,
        local_root,
        0,
        root_entries,
        0,
        &mut plan,
        &mut queue,
    )?;

    // 2. 子目录有界并发扫描 (上限 8, 遇服务端并发限制自动降并发度至 1 无损重试).
    let mut max_conc = concurrency.clamp(1, DIR_READDIR_CONCURRENCY);
    let mut channel_recoveries = 0u32;
    let mut in_flight = tokio::task::JoinSet::new();
    let mut in_flight_dirs: HashMap<tokio::task::Id, (String, PathBuf, usize)> = HashMap::new();
    let mut cancel_rx = cancel.subscribe();

    while !queue.is_empty() || !in_flight.is_empty() {
        if cancel.is_cancelled() {
            in_flight.abort_all();
            while in_flight.join_next().await.is_some() {}
            in_flight_dirs.clear();
            lease.mark_unhealthy();
            return Err(TransferFailure::cancelled().into());
        }

        while in_flight.len() < max_conc {
            let Some((r_dir, l_dir, depth)) = queue.pop_front() else {
                break;
            };
            let spawned_concurrent =
                in_flight.len() > 0 || (max_conc > 1 && !queue.is_empty());
            let sftp_c = lease.sftp.clone();
            let job_cancel = cancel.clone();
            let r_dir_task = r_dir.clone();
            let l_dir_task = l_dir.clone();
            let handle = in_flight.spawn(async move {
                let res = read_remote_dir_entries(&sftp_c, &r_dir_task, &job_cancel).await;
                (r_dir_task, l_dir_task, depth, spawned_concurrent, res)
            });
            in_flight_dirs.insert(handle.id(), (r_dir, l_dir, depth));
        }

        let joined = tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                in_flight.abort_all();
                while in_flight.join_next().await.is_some() {}
                in_flight_dirs.clear();
                lease.mark_unhealthy();
                return Err(TransferFailure::cancelled().into());
            }
            next = in_flight.join_next_with_id() => next,
        };
        let Some(joined) = joined else {
            break;
        };
        let (r_dir, l_dir, depth, spawned_concurrent, res) = match joined {
            Ok((task_id, item)) => {
                in_flight_dirs.remove(&task_id);
                item
            }
            Err(err) => {
                in_flight.abort_all();
                while in_flight.join_next().await.is_some() {}
                in_flight_dirs.clear();
                lease.mark_unhealthy();
                return Err(Error::from(err).context("扫描远端目录任务异常"));
            }
        };
        let was_concurrent = spawned_concurrent || !in_flight.is_empty();

        match res {
            Ok((entries, closed)) => {
                all_handles_closed &= closed;
                if let Err(err) = collect_entries(
                    &r_dir,
                    &l_dir,
                    depth,
                    entries,
                    in_flight.len(),
                    &mut plan,
                    &mut queue,
                ) {
                    in_flight.abort_all();
                    while in_flight.join_next().await.is_some() {}
                    in_flight_dirs.clear();
                    lease.mark_unhealthy();
                    return Err(err);
                }
            }
            Err(err) if is_transfer_cancelled(&err) => {
                in_flight.abort_all();
                while in_flight.join_next().await.is_some() {}
                in_flight_dirs.clear();
                lease.mark_unhealthy();
                return Err(err);
            }
            Err(err) => {
                let is_handle_limit = is_sftp_failure(&err);
                if is_handle_limit && was_concurrent {
                    // 服务端限制同会话并发目录句柄数: 自动降为单路串行并无损放回队头重试.
                    max_conc = 1;
                    queue.push_front((r_dir, l_dir, depth));
                    continue;
                }
                if is_transfer_retryable(&err) && channel_recoveries < 2 {
                    // 通道受限或瞬断: 降并发至 1, 中止其余在途扫描并将全部未完成子目录与当前目录无损放回队列!
                    channel_recoveries += 1;
                    max_conc = 1;
                    in_flight.abort_all();
                    while in_flight.join_next_with_id().await.is_some() {}
                    let mut restored: Vec<(String, PathBuf, usize)> =
                        in_flight_dirs.drain().map(|(_, item)| item).collect();
                    restored.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));
                    for item in restored.into_iter().rev() {
                        queue.push_front(item);
                    }
                    lease.mark_link_suspect();
                    drop(lease);
                    lease = pool
                        .acquire_channel(TransferLane::Download, &cancel.subscribe())
                        .await?;
                    queue.push_front((r_dir, l_dir, depth));
                    continue;
                }
                if !is_definite_sftp(&err) {
                    in_flight.abort_all();
                    while in_flight.join_next().await.is_some() {}
                    in_flight_dirs.clear();
                    lease.mark_link_suspect();
                    return Err(err);
                }
                // 单个子目录无权限/已删除: 隔离记录跳过, 不连坐其余兄弟目录.
                all_handles_closed = false;
                plan.skipped_notes.push(format!("跳过 {r_dir}: {err:#}"));
            }
        }
    }

    if !all_handles_closed {
        lease.mark_unhealthy();
    }

    plan.dirs
        .sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.local_path.cmp(&b.local_path)));
    plan.files.sort_by(|a, b| a.remote_path.cmp(&b.remote_path));
    Ok(plan)
}

// ============================================================================
// 4. 目录上传入口 run_directory_upload
// ============================================================================

/// 目录上传引擎:
/// 1. 扫描本地目录树;
/// 2. 分层并发 `mkdir` (每层最多 16 并发, 已存在视为幂等成功);
/// 3. 小文件进入受 `pool.recommended_small_file_concurrency` 约束的多连接并发快路径池,
///    大文件直通 `pipeline::run_upload` (含 4 门控并行上传与断点校验);
/// 4. 单文件瞬断自动有限重试, 终态失败隔离记入 `failed_items` 绝不连坐健康文件, 全程响应单一 `CancellationToken`.
pub async fn run_directory_upload(
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    local_root: &Path,
    remote_root: &str,
    opts: &DirectoryTransferOptions,
    cancel: CancellationToken,
    progress: Option<Arc<ProgressSink>>,
    on_progress: Option<DirectoryProgressCallback>,
) -> Result<DirectoryTransferOutcome> {
    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }

    // 1. 在阻塞池中扫描本地目录 (响应取消令牌).
    let local_owned = local_root.to_path_buf();
    let remote_owned = remote_root.to_owned();
    let scan_cancel = cancel.clone();
    let mut plan = tokio::task::spawn_blocking(move || {
        scan_local_directory(&local_owned, &remote_owned, &scan_cancel)
    })
    .await
    .context("扫描本地目录任务异常")??;

    // 2. 分层并发建远端目录树 (遇瞬断可换连重试).
    let mkdir_res = {
        let mut attempt = 0u32;
        loop {
            let lease = pool
                .acquire_channel(TransferLane::Upload, &cancel.subscribe())
                .await?;
            match create_remote_dirs_layered_with_flag(
                &lease.sftp,
                remote_root,
                &plan.dirs,
                opts.overwrite,
                Some(opts.root_created.as_ref()),
                opts.mkdir_concurrency,
                &cancel,
            )
            .await
            {
                Ok(res) => break res,
                Err(err) if is_transfer_cancelled(&err) || is_pool_stopped(&err) => return Err(err),
                Err(err) if is_transfer_retryable(&err) && attempt < opts.item_max_retries => {
                    attempt += 1;
                    lease.mark_link_suspect();
                    drop(lease);
                    sleep_or_cancel(Duration::from_millis(150 * u64::from(attempt)), &cancel).await?;
                }
                Err(err) => {
                    if is_transfer_retryable(&err) {
                        lease.mark_link_suspect();
                    }
                    return Err(err);
                }
            }
        }
    };

    // 仅保留父目录已就位的文件.
    plan.files.retain(|f| {
        remote_parent(&f.remote_path).is_some_and(|p| mkdir_res.ready_dirs.contains(p))
    });
    plan.total_bytes = plan.files.iter().map(|f| f.size).sum();

    if let Some(sink) = &progress {
        sink.set_total(plan.total_bytes);
    }

    let mut outcome = DirectoryTransferOutcome {
        files_total: plan.files.len(),
        files_completed: 0,
        files_failed: 0,
        dirs_created: mkdir_res.dirs_created,
        dirs_failed: mkdir_res.failed_dirs.len(),
        total_bytes: plan.total_bytes,
        transferred_bytes: 0,
        skipped_notes: plan.skipped_notes,
        failed_items: mkdir_res.failed_dirs,
        slowest_report: None,
    };
    emit_dir_progress(on_progress.as_ref(), "", &outcome, progress.as_ref());

    // 3. 调度文件传输: 小文件并发批 + 大文件独立全能力流水线.
    execute_directory_files(
        TransferDirection::Upload,
        pool,
        part_registry,
        plan.files,
        opts,
        &cancel,
        progress.as_ref(),
        on_progress.as_ref(),
        &mut outcome,
    )
    .await?;

    if let Some(sink) = &progress
        && !outcome.has_failures()
    {
        sink.mark_committed(outcome.transferred_bytes);
        emit_dir_progress(on_progress.as_ref(), "", &outcome, progress.as_ref());
    }

    Ok(outcome)
}

// ============================================================================
// 5. 目录下载入口 run_directory_download
// ============================================================================

/// 目录下载引擎:
/// 1. 有界并发 `readdir` 扫描远端目录树 (上限 8, 遇句柄限制自动降至 1);
/// 2. 在本地按深度父先子后创建目标目录 (防符号链接/Windows 联接穿越);
/// 3. 小文件进入多连接并发快路径池, 大文件直通 `pipeline::run_download` (含多路分段与断点校验);
/// 4. 单文件故障隔离 + 单一 `CancellationToken` 瞬时终止与安全收尾.
pub async fn run_directory_download(
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    remote_root: &str,
    local_root: &Path,
    opts: &DirectoryTransferOptions,
    cancel: CancellationToken,
    progress: Option<Arc<ProgressSink>>,
    on_progress: Option<DirectoryProgressCallback>,
) -> Result<DirectoryTransferOutcome> {
    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }

    // 1. 有界并发扫描远端目录树.
    let mut plan = scan_remote_directory(
        pool,
        remote_root,
        local_root,
        opts.readdir_concurrency,
        &cancel,
    )
    .await?;

    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }

    // 2. 在本地父先子后创建目录树.
    let root_local = local_root.to_path_buf();
    let allow_existing_root = opts.effective_overwrite();
    let root_created_flag = Arc::clone(&opts.root_created);
    let dirs_to_make = plan.dirs.clone();
    let (ready_local, dirs_created, failed_dirs) = tokio::task::spawn_blocking(move || -> Result<_> {
        if allow_existing_root && let Some(parent) = root_local.parent() {
            std::fs::create_dir_all(parent).context("创建本地目标上级目录失败")?;
        }
        create_local_dir_safe_sync(&root_local, allow_existing_root).context("创建本地文件夹失败")?;
        root_created_flag.store(true, Ordering::Release);
        let mut ready = HashSet::from([root_local.clone()]);
        let mut created = 1usize;
        let mut failed = Vec::new();
        for dir in dirs_to_make.into_iter().skip(1) {
            let parent_ok = dir
                .local_path
                .parent()
                .is_some_and(|p| ready.contains(p));
            if !parent_ok {
                continue;
            }
            match create_local_dir_safe_sync(&dir.local_path, true) {
                Ok(()) => {
                    ready.insert(dir.local_path);
                    created += 1;
                }
                Err(err) => {
                    failed.push(DirectoryItemReport {
                        kind: DirectoryItemKind::Directory,
                        status: DirectoryItemStatus::Failed,
                        relative_path: dir.local_path.display().to_string(),
                        local_path: dir.local_path,
                        remote_path: dir.remote_path,
                        bytes: 0,
                        error: Some(format!("{err:#}")),
                    });
                }
            }
        }
        Ok((ready, created, failed))
    })
    .await
    .context("创建本地目录树任务异常")??;

    plan.files.retain(|f| {
        f.local_path
            .parent()
            .is_some_and(|p| ready_local.contains(p))
    });
    plan.total_bytes = plan.files.iter().map(|f| f.size).sum();

    if let Some(sink) = &progress {
        sink.set_total(plan.total_bytes);
    }

    let mut outcome = DirectoryTransferOutcome {
        files_total: plan.files.len(),
        files_completed: 0,
        files_failed: 0,
        dirs_created,
        dirs_failed: failed_dirs.len(),
        total_bytes: plan.total_bytes,
        transferred_bytes: 0,
        skipped_notes: plan.skipped_notes,
        failed_items: failed_dirs,
        slowest_report: None,
    };
    emit_dir_progress(on_progress.as_ref(), "", &outcome, progress.as_ref());

    // 3. 调度文件传输: 小文件并发批 + 大文件独立全能力流水线.
    execute_directory_files(
        TransferDirection::Download,
        pool,
        part_registry,
        plan.files,
        opts,
        &cancel,
        progress.as_ref(),
        on_progress.as_ref(),
        &mut outcome,
    )
    .await?;

    if let Some(sink) = &progress
        && !outcome.has_failures()
    {
        sink.mark_committed(outcome.transferred_bytes);
        emit_dir_progress(on_progress.as_ref(), "", &outcome, progress.as_ref());
    }

    Ok(outcome)
}

// ============================================================================
// 6. 多连接小文件并发工作池 + 轻量快路径 + 大文件直通
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn execute_directory_files(
    direction: TransferDirection,
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    files: Vec<DirectoryFileEntry>,
    opts: &DirectoryTransferOptions,
    cancel: &CancellationToken,
    progress: Option<&Arc<ProgressSink>>,
    on_progress: Option<&DirectoryProgressCallback>,
    outcome: &mut DirectoryTransferOutcome,
) -> Result<()> {
    let mut small_queue: VecDeque<DirectoryFileEntry> = VecDeque::new();
    let mut large_queue: VecDeque<DirectoryFileEntry> = VecDeque::new();
    for item in files {
        if item.size <= opts.small_file_threshold {
            small_queue.push_back(item);
        } else {
            large_queue.push_back(item);
        }
    }

    // 第一阶段: 小文件进入受 `pool.recommended_small_file_concurrency` 与上层上限双约束的有界并发池.
    if !small_queue.is_empty() {
        let mut running = tokio::task::JoinSet::new();
        let mut cancel_rx = cancel.subscribe();
        let mut stop_fatal: Option<Error> = None;

        while !small_queue.is_empty() || !running.is_empty() {
            if cancel.is_cancelled() {
                break;
            }

            let target_conc = pool
                .recommended_small_file_concurrency(opts.small_file_concurrency)
                .min(opts.small_file_concurrency)
                .max(1);

            while stop_fatal.is_none() && running.len() < target_conc {
                let Some(entry) = small_queue.pop_front() else {
                    break;
                };
                let pool_c = pool.clone();
                let reg_c = part_registry.clone();
                let opts_c = opts.clone();
                let child_cancel = cancel.child_token();
                let prog_c = progress.cloned();
                running.spawn(async move {
                    let started = Instant::now();
                    let res = transfer_small_file_with_retry(
                        direction,
                        &pool_c,
                        &reg_c,
                        &entry,
                        &opts_c,
                        child_cancel,
                        prog_c,
                    )
                    .await;
                    (entry, started.elapsed(), res)
                });
            }

            if running.is_empty() {
                break;
            }

            let joined = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx) => {
                    break;
                }
                next = running.join_next() => next,
            };
            let Some(joined) = joined else {
                break;
            };
            let (entry, elapsed, res) = joined.context("目录小文件并发任务异常")?;
            match res {
                Ok((actual_bytes, maybe_report)) => {
                    outcome.files_completed += 1;
                    outcome.transferred_bytes =
                        outcome.transferred_bytes.saturating_add(actual_bytes);
                    if let Some(report) = maybe_report {
                        update_slowest_report(&mut outcome.slowest_report, elapsed, report);
                    }
                    emit_dir_progress(on_progress, &entry.relative_path, outcome, progress);
                }
                Err(err) if is_transfer_cancelled(&err) => {
                    stop_fatal = Some(err);
                    break;
                }
                Err(err) if is_pool_stopped(&err) => {
                    stop_fatal = Some(err);
                    break;
                }
                Err(err) => {
                    // 故障隔离: 单文件失败绝不连坐整批健康文件!
                    outcome.files_failed += 1;
                    outcome.failed_items.push(DirectoryItemReport {
                        kind: DirectoryItemKind::File,
                        status: DirectoryItemStatus::Failed,
                        relative_path: entry.relative_path.clone(),
                        local_path: entry.local_path,
                        remote_path: entry.remote_path,
                        bytes: entry.size,
                        error: Some(format!("{err:#}")),
                    });
                    emit_dir_progress(on_progress, &entry.relative_path, outcome, progress);
                }
            }
        }

        // 若因取消或连接池退役提前退出, 等待所有已派发小文件 worker 安全收尾关闭句柄.
        if cancel.is_cancelled() || stop_fatal.is_some() {
            while running.join_next().await.is_some() {}
            if cancel.is_cancelled() {
                return Err(TransferFailure::cancelled().into());
            }
            if let Some(err) = stop_fatal {
                return Err(err);
            }
        }
    }

    // 第二阶段: 大文件顺序执行全能力 `pipeline::run_upload` / `run_download` (吃满多路分段与并行上传).
    for entry in large_queue {
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        emit_dir_progress(on_progress, &entry.relative_path, outcome, progress);
        let started = Instant::now();
        let res = transfer_large_file_with_retry(
            direction,
            pool,
            part_registry,
            &entry,
            opts,
            cancel,
            progress,
        )
        .await;
        match res {
            Ok((actual_bytes, report)) => {
                outcome.files_completed += 1;
                outcome.transferred_bytes = outcome.transferred_bytes.saturating_add(actual_bytes);
                update_slowest_report(&mut outcome.slowest_report, started.elapsed(), report);
                emit_dir_progress(on_progress, &entry.relative_path, outcome, progress);
            }
            Err(err) if is_transfer_cancelled(&err) || is_pool_stopped(&err) => return Err(err),
            Err(err) => {
                outcome.files_failed += 1;
                outcome.failed_items.push(DirectoryItemReport {
                    kind: DirectoryItemKind::File,
                    status: DirectoryItemStatus::Failed,
                    relative_path: entry.relative_path.clone(),
                    local_path: entry.local_path,
                    remote_path: entry.remote_path,
                    bytes: entry.size,
                    error: Some(format!("{err:#}")),
                });
                emit_dir_progress(on_progress, &entry.relative_path, outcome, progress);
            }
        }
    }

    Ok(())
}

async fn transfer_small_file_with_retry(
    direction: TransferDirection,
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    entry: &DirectoryFileEntry,
    opts: &DirectoryTransferOptions,
    cancel: CancellationToken,
    progress: Option<Arc<ProgressSink>>,
) -> Result<(u64, Option<TransferReport>)> {
    let mut attempt = 0u32;
    loop {
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        let res = match direction {
            TransferDirection::Upload => {
                upload_small_file_fast(pool, part_registry, entry, opts, &cancel, progress.as_ref())
                    .await
            }
            TransferDirection::Download => {
                download_small_file_fast(
                    pool,
                    part_registry,
                    entry,
                    opts,
                    &cancel,
                    progress.as_ref(),
                )
                .await
            }
        };
        match res {
            Ok(val) => return Ok(val),
            Err(err) if is_transfer_cancelled(&err) || is_pool_stopped(&err) => return Err(err),
            Err(err) if is_transfer_retryable(&err) && attempt < opts.item_max_retries => {
                attempt += 1;
                sleep_or_cancel(Duration::from_millis(150 * u64::from(attempt)), &cancel).await?;
            }
            Err(err) => return Err(err),
        }
    }
}

/// 小文件上传轻量快路径:
/// 一次读入内存 -> `open(part)` 与 `lstat(target)` 并发 (1 RTT) -> 全块流水线 `write` (<=128 KiB 仅 1 帧) ->
/// `close_handle` -> 按需权限同步与 `rename_replacing` (避免无意义 `fstat`/`setstat` 往返).
async fn upload_small_file_fast(
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    entry: &DirectoryFileEntry,
    opts: &DirectoryTransferOptions,
    cancel: &CancellationToken,
    progress: Option<&Arc<ProgressSink>>,
) -> Result<(u64, Option<TransferReport>)> {
    let meta = tokio::fs::metadata(&entry.local_path)
        .await
        .context("读取本地小文件失败")?;
    ensure!(meta.is_file(), "上传源必须是普通文件");
    let effective_overwrite = opts.effective_overwrite();
    // 若扫描后文件增大超过小文件门槛, 无缝改走全能力 pipeline::run_upload.
    if meta.len() > opts.small_file_threshold {
        let mut req = UploadRequest::new(
            &entry.local_path,
            &entry.remote_path,
            &opts.task_id,
            &opts.session_scope,
            effective_overwrite,
        );
        req.in_directory = true;
        req.inflight_semaphore = opts.upload_inflight_semaphore.clone();
        let mut resume = TransferResume::default();
        let file_sink = make_forwarding_sink(meta.len(), progress);
        let out = run_upload(
            pool,
            part_registry,
            &req,
            &mut resume,
            cancel.clone(),
            file_sink,
            None,
        )
        .await?;
        return Ok((out.total_bytes, Some(out.report)));
    }

    let raw = tokio::fs::read(&entry.local_path)
        .await
        .context("读取本地小文件失败")?;
    let data = Bytes::from(raw);
    let total = data.len() as u64;

    let tag = part_tag(&opts.task_id, &entry.remote_path, 0);
    let part_path = remote_part_path(&entry.remote_path, &tag);
    let part_owner = part_registry.acquire_remote(&opts.session_scope, &part_path)?;

    let lease = pool
        .acquire_channel(TransferLane::Upload, &cancel.subscribe())
        .await?;
    let chunk_size =
        negotiated_chunk_for(TransferDirection::Upload, &lease.sftp.limits()).max(SFTP_MIN_CHUNK);

    // 并发执行目标检查 `lstat` 与临时文件创建 `open`, 仅需 1 RTT.
    let (lstat_res, open_res) = tokio::join!(
        timed_sftp(DIR_OP_TIMEOUT, cancel, lease.sftp.lstat(&entry.remote_path)),
        timed_sftp(
            DIR_OP_TIMEOUT,
            cancel,
            lease.sftp.open(
                &part_path,
                SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::TRUNC,
                SftpAttrs::default(),
            ),
        ),
    );

    let existing_target = match lstat_res {
        Ok(attrs) => Some(attrs),
        Err(err) if is_sftp_not_found(&err) => None,
        Err(err) => {
            if let Ok(h) = open_res {
                let _ = part_owner.cleanup_remote_now(lease.sftp.as_ref(), Some(&h)).await;
            }
            if is_transfer_retryable(&err) {
                lease.mark_link_suspect();
            }
            return Err(err.context("检查远端目标失败"));
        }
    };

    if let Some(existing) = &existing_target {
        let invalid = !effective_overwrite || existing.is_dir() || existing.is_symlink();
        if invalid {
            if let Ok(h) = open_res {
                let _ = part_owner.cleanup_remote_now(lease.sftp.as_ref(), Some(&h)).await;
            }
            if !effective_overwrite {
                return Err(TransferFailure::definite("远端目标已存在").into());
            }
            if existing.is_dir() {
                return Err(TransferFailure::definite("远端目标已是目录, 无法作为文件覆写").into());
            }
            return Err(TransferFailure::definite("远端目标是符号链接, 无法覆写").into());
        }
    }

    let handle = match open_res {
        Ok(h) => h,
        Err(err) => {
            if is_transfer_retryable(&err) {
                lease.mark_link_suspect();
            }
            return Err(err.context("创建远端小文件临时路径失败"));
        }
    };

    // 流水线并发写入全部切片 (<= 128 KiB 仅 1 次 write 往返).
    let write_res: Result<()> = if !data.is_empty() {
        let mut inflight = FuturesUnordered::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + chunk_size).min(data.len());
            let slice = data.slice(offset..end);
            let sftp_c = lease.sftp.clone();
            let h_c = handle.clone();
            let off_u64 = offset as u64;
            inflight.push(async move { sftp_c.write(&h_c, off_u64, slice).await });
            offset = end;
        }
        let mut cancel_rx = cancel.subscribe();
        let mut first_err: Option<Error> = None;
        while !inflight.is_empty() {
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx) => {
                    first_err = Some(TransferFailure::cancelled().into());
                    break;
                }
                next = tokio::time::timeout(CONTROL_OP_TIMEOUT, inflight.next()) => {
                    match next {
                        Ok(Some(Ok(()))) => {}
                        Ok(Some(Err(err))) => {
                            if first_err.is_none() {
                                first_err = Some(Error::from(err).context("写入远端小文件失败"));
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            if first_err.is_none() {
                                first_err = Some(TransferFailure::retryable("写入远端小文件超时").into());
                            }
                            break;
                        }
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    } else {
        Ok(())
    };

    if let Err(err) = write_res {
        let _ = part_owner
            .cleanup_remote_now(lease.sftp.as_ref(), Some(&handle))
            .await;
        if is_transfer_retryable(&err) {
            lease.mark_link_suspect();
        }
        return Err(err);
    }

    if let Err(err) = timed_sftp(
        CLOSE_HANDLE_OK_TIMEOUT,
        cancel,
        lease.sftp.close_handle(&handle),
    )
    .await
    {
        lease.mark_unhealthy();
        let _ = part_owner.cleanup_remote_now(lease.sftp.as_ref(), None).await;
        return Err(err.context("关闭远端小文件句柄失败"));
    }

    let preserve_perms = existing_target.as_ref().and_then(|a| a.permissions);
    // 快路径提交: 无需额外 stat 往返; 仅在覆写且存在原权限时执行 setstat, 优先直接 posix_rename.
    if let Err(err) = commit_small_upload_fast(
        &lease,
        &part_path,
        &entry.remote_path,
        total,
        preserve_perms,
        effective_overwrite,
        cancel,
    )
    .await
    {
        let _ = part_owner.cleanup_remote_now(lease.sftp.as_ref(), None).await;
        if is_transfer_retryable(&err) {
            lease.mark_link_suspect();
        }
        return Err(err);
    }

    part_owner.mark_committed();
    if let Some(sink) = progress {
        sink.add_bytes(total);
    }
    Ok((total, None))
}

async fn commit_small_upload_fast(
    lease: &ChannelLease,
    part_path: &str,
    final_path: &str,
    expected_size: u64,
    permissions: Option<u32>,
    overwrite: bool,
    cancel: &CancellationToken,
) -> Result<()> {
    if let Some(perms) = permissions {
        let mode = perms & 0o0777;
        match timed_sftp(
            CONTROL_OP_TIMEOUT,
            cancel,
            lease
                .sftp
                .setstat(part_path, SftpAttrs::with_permissions(mode)),
        )
        .await
        {
            Ok(()) => {}
            Err(err) if is_definite_sftp(&err) => {}
            Err(err) => return Err(err.context("设置远端小文件权限失败")),
        }
    }

    let rename_res = if overwrite {
        timed_sftp(
            CONTROL_OP_TIMEOUT,
            cancel,
            lease.sftp.rename_replacing(part_path, final_path),
        )
        .await
    } else {
        timed_sftp(
            CONTROL_OP_TIMEOUT,
            cancel,
            lease.sftp.rename(part_path, final_path),
        )
        .await
    };

    match rename_res {
        Ok(()) => Ok(()),
        Err(err) if is_transfer_cancelled(&err) => Err(err),
        Err(err)
            if overwrite
                && (is_sftp_failure(&err)
                    || err
                        .chain()
                        .any(|c| c.downcast_ref::<SftpError>().is_some_and(SftpError::is_unsupported))) =>
        {
            // 非 POSIX 服务器覆写回退统一安全备份替换逻辑.
            commit_upload_with_options(
                lease.sftp.as_ref(),
                part_path,
                final_path,
                expected_size,
                None,
                overwrite,
            )
            .await
        }
        Err(err) => Err(err.context("提交远端小文件改名失败")),
    }
}

/// 小文件下载轻量快路径:
/// `open` -> `fstat` 与首块 `read` 并发 (1 RTT; `<= 64 KiB` 文件一次取完) -> 写临时文件并原子提交.
async fn download_small_file_fast(
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    entry: &DirectoryFileEntry,
    opts: &DirectoryTransferOptions,
    cancel: &CancellationToken,
    progress: Option<&Arc<ProgressSink>>,
) -> Result<(u64, Option<TransferReport>)> {
    let effective_overwrite = opts.effective_overwrite();
    if let Ok(existing) = tokio::fs::symlink_metadata(&entry.local_path).await {
        check_local_download_target(&existing, effective_overwrite)
            .map_err(|err| err.context(TransferFailure::definite("本地目标预检失败")))?;
    }

    let lease = pool
        .acquire_channel(TransferLane::Download, &cancel.subscribe())
        .await?;
    let chunk_size =
        negotiated_chunk_for(TransferDirection::Download, &lease.sftp.limits()).max(SFTP_MIN_CHUNK);

    let handle = match timed_sftp(
        DIR_OP_TIMEOUT,
        cancel,
        lease
            .sftp
            .open(&entry.remote_path, SftpOpenFlags::READ, SftpAttrs::default()),
    )
    .await
    {
        Ok(h) => h,
        Err(err) => {
            if is_transfer_retryable(&err) {
                lease.mark_link_suspect();
            }
            return Err(err.context("打开远端小文件失败"));
        }
    };

    // 并发执行 fstat 与首块 read: 小于等于协商块长 (如 64 KiB) 的文件仅需 1 RTT 即取回元数据与完整正文!
    let first_want = if entry.size == 0 {
        chunk_size as u32
    } else {
        entry.size.min(chunk_size as u64) as u32
    };
    let (fstat_res, first_read_res) = tokio::join!(
        timed_sftp(DIR_OP_TIMEOUT, cancel, lease.sftp.fstat(&handle)),
        timed_sftp(DIR_OP_TIMEOUT, cancel, lease.sftp.read(&handle, 0, first_want)),
    );

    let attrs = match fstat_res {
        Ok(a) => a,
        Err(err) => {
            close_handle_silent(lease.sftp.as_ref(), &handle).await;
            if is_transfer_retryable(&err) {
                lease.mark_link_suspect();
            }
            return Err(err.context("获取远端小文件属性失败"));
        }
    };

    if !attrs.is_regular_or_unknown() {
        close_handle_silent(lease.sftp.as_ref(), &handle).await;
        return Err(TransferFailure::definite("下载源必须是普通文件").into());
    }
    let Some(actual_total) = attrs.size else {
        close_handle_silent(lease.sftp.as_ref(), &handle).await;
        return Err(TransferFailure::definite("服务器未返回文件长度").into());
    };

    // 若远端文件扫描后增长超过小文件门槛, 立即关闭句柄并无缝委托给 pipeline::run_download.
    if actual_total > opts.small_file_threshold {
        close_handle_silent(lease.sftp.as_ref(), &handle).await;
        drop(lease);
        let mut req = DownloadRequest::new(
            &entry.local_path,
            &entry.remote_path,
            &opts.task_id,
            effective_overwrite,
        );
        req.in_directory = true;
        let mut resume = TransferResume::default();
        let file_sink = make_forwarding_sink(actual_total, progress);
        let out = run_download(
            pool,
            part_registry,
            &req,
            &mut resume,
            cancel.clone(),
            file_sink,
            None,
        )
        .await?;
        return Ok((out.total_bytes, Some(out.report)));
    }

    let mut payload = Vec::with_capacity(actual_total as usize);
    if actual_total > 0 {
        let first_chunk = match first_read_res {
            Ok(bytes) => bytes,
            Err(err) => {
                close_handle_silent(lease.sftp.as_ref(), &handle).await;
                if is_transfer_retryable(&err) {
                    lease.mark_link_suspect();
                }
                return Err(err.context("读取远端小文件失败"));
            }
        };
        let take = first_chunk.len().min(actual_total as usize);
        payload.extend_from_slice(&first_chunk[..take]);

        if (payload.len() as u64) < actual_total {
            let remaining_len = (actual_total as usize) - payload.len();
            let mut cancel_rx = cancel.subscribe();
            let rest = tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel_rx) => Err(TransferFailure::cancelled().into()),
                r = read_remote_exact(
                    lease.sftp.as_ref(),
                    &handle,
                    payload.len() as u64,
                    remaining_len,
                    chunk_size,
                    CONTROL_OP_TIMEOUT,
                ) => r,
            };
            let rest = match rest {
                Ok(r) => r,
                Err(err) => {
                    close_handle_silent(lease.sftp.as_ref(), &handle).await;
                    if is_transfer_retryable(&err) {
                        lease.mark_link_suspect();
                    }
                    return Err(err);
                }
            };
            payload.extend_from_slice(&rest);
        }
    }

    let close_ok = matches!(
        tokio::time::timeout(CLOSE_HANDLE_OK_TIMEOUT, lease.sftp.close_handle(&handle)).await,
        Ok(Ok(()))
    );
    if !close_ok {
        lease.mark_unhealthy();
    }

    if cancel.is_cancelled() {
        return Err(TransferFailure::cancelled().into());
    }
    ensure!(
        payload.len() as u64 == actual_total,
        "远端小文件读取长度不符: 期望 {actual_total} B, 实际 {} B",
        payload.len()
    );

    let tag = part_tag(&opts.task_id, &entry.remote_path, 0);
    let part_path = local_part_path(&entry.local_path, &tag);
    let part_owner = part_registry.acquire_local(&part_path)?;

    let part_write_path = part_path.clone();
    tokio::task::spawn_blocking(move || std::fs::write(&part_write_path, &payload))
        .await
        .context("写入本地小文件任务异常")?
        .context("写入本地小文件失败")?;

    commit_download_with_options(
        &part_path,
        &entry.local_path,
        actual_total,
        effective_overwrite,
    )
    .await?;
    part_owner.mark_committed();

    if let Some(sink) = progress {
        sink.add_bytes(actual_total);
    }
    Ok((actual_total, None))
}

async fn transfer_large_file_with_retry(
    direction: TransferDirection,
    pool: &TransferPool,
    part_registry: &PartOwnerRegistry,
    entry: &DirectoryFileEntry,
    opts: &DirectoryTransferOptions,
    cancel: &CancellationToken,
    progress: Option<&Arc<ProgressSink>>,
) -> Result<(u64, TransferReport)> {
    let mut resume = TransferResume::default();
    let mut attempt = 0u32;
    loop {
        if cancel.is_cancelled() {
            return Err(TransferFailure::cancelled().into());
        }
        let file_sink = make_forwarding_sink(entry.size, progress);
        let effective_overwrite = opts.effective_overwrite();
        let res = match direction {
            TransferDirection::Upload => {
                let mut req = UploadRequest::new(
                    &entry.local_path,
                    &entry.remote_path,
                    &opts.task_id,
                    &opts.session_scope,
                    effective_overwrite,
                );
                req.in_directory = true;
                req.inflight_semaphore = opts.upload_inflight_semaphore.clone();
                run_upload(
                    pool,
                    part_registry,
                    &req,
                    &mut resume,
                    cancel.child_token(),
                    file_sink,
                    None,
                )
                .await
                .map(|o| (o.total_bytes, o.report))
            }
            TransferDirection::Download => {
                let mut req = DownloadRequest::new(
                    &entry.local_path,
                    &entry.remote_path,
                    &opts.task_id,
                    effective_overwrite,
                );
                req.in_directory = true;
                run_download(
                    pool,
                    part_registry,
                    &req,
                    &mut resume,
                    cancel.child_token(),
                    file_sink,
                    None,
                )
                .await
                .map(|o| (o.total_bytes, o.report))
            }
        };

        match res {
            Ok(val) => return Ok(val),
            Err(err) if is_transfer_cancelled(&err) || is_pool_stopped(&err) => return Err(err),
            Err(err) if is_transfer_retryable(&err) && attempt < opts.item_max_retries => {
                attempt += 1;
                sleep_or_cancel(Duration::from_millis(200 * u64::from(attempt)), cancel).await?;
            }
            Err(err) => return Err(err),
        }
    }
}

// ============================================================================
// 7. 内部工具函数
// ============================================================================

fn make_forwarding_sink(total: u64, parent: Option<&Arc<ProgressSink>>) -> Arc<ProgressSink> {
    let Some(parent_sink) = parent else {
        return Arc::new(ProgressSink::noop(total));
    };
    let parent_clone = Arc::clone(parent_sink);
    let last_actual = Arc::new(Mutex::new(0u64));
    Arc::new(ProgressSink::new(
        total,
        Arc::new(move |u| {
            let mut prev = last_actual
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !u.is_data {
                // 续传起点同步或重置通知 (`set_resume_offset`): 仅对齐基线, 绝不重复累加父目录进度与测速.
                *prev = u.actual_bytes;
                return;
            }
            if u.actual_bytes > *prev {
                let delta = u.actual_bytes - *prev;
                *prev = u.actual_bytes;
                parent_clone.add_bytes(delta);
            }
        }),
    ))
}

fn update_slowest_report(
    slot: &mut Option<(Duration, TransferReport)>,
    elapsed: Duration,
    report: TransferReport,
) {
    if slot.as_ref().is_none_or(|(prev, _)| elapsed > *prev) {
        *slot = Some((elapsed, report));
    }
}

fn emit_dir_progress(
    cb: Option<&DirectoryProgressCallback>,
    current_file: &str,
    outcome: &DirectoryTransferOutcome,
    progress: Option<&Arc<ProgressSink>>,
) {
    let Some(cb) = cb else {
        return;
    };
    let (bytes_done, speed) = match progress {
        Some(sink) => (sink.reported_bytes(), sink.current_speed()),
        None => (outcome.transferred_bytes, 0),
    };
    cb(DirectoryProgressSnapshot {
        current_file: current_file.to_owned(),
        files_total: outcome.files_total,
        files_done: outcome.files_completed,
        files_failed: outcome.files_failed,
        bytes_done,
        bytes_total: outcome.total_bytes,
        speed_bytes_per_sec: speed,
    });
}

async fn timed_sftp<T>(
    timeout: Duration,
    cancel: &CancellationToken,
    fut: impl Future<Output = Result<T, SftpError>>,
) -> Result<T> {
    let mut cancel_rx = cancel.subscribe();
    tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => Err(TransferFailure::cancelled().into()),
        res = tokio::time::timeout(timeout, fut) => match res {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(Error::from(err)),
            Err(_) => Err(TransferFailure::retryable("SFTP 操作超时").into()),
        }
    }
}

async fn close_handle_silent(sftp: &dyn SftpClient, handle: &SftpHandle) {
    let _ = tokio::time::timeout(CLOSE_HANDLE_ERR_TIMEOUT, sftp.close_handle(handle)).await;
}

async fn sleep_or_cancel(delay: Duration, cancel: &CancellationToken) -> Result<()> {
    let mut cancel_rx = cancel.subscribe();
    tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => Err(TransferFailure::cancelled().into()),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

fn is_definite_sftp(err: &Error) -> bool {
    err.chain()
        .any(|c| c.downcast_ref::<SftpError>().is_some_and(SftpError::is_definite))
}

fn is_sftp_not_found(err: &Error) -> bool {
    err.chain()
        .any(|c| c.downcast_ref::<SftpError>().is_some_and(SftpError::is_not_found))
}

fn is_sftp_failure(err: &Error) -> bool {
    err.chain().any(|c| {
        c.downcast_ref::<SftpError>()
            .is_some_and(|e| e.status_code() == Some(SftpStatusCode::Failure))
    })
}

// ============================================================================
// 单元测试与目录并发/故障隔离验证
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::pool::{LinkDialer, PoolConfig, PoolLinkHandle, PoolLinkMeta};
    use super::super::sftp::{MockFs, MockSftp, MockSftpConfig, SftpLimits};
    use super::super::transport::{TransferWriteStats, supports_parallel_upload_banner};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    fn unique_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hipssh-dir-test-{label}-{}-{id}",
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

    type DirSftpFactory = Arc<dyn Fn(u64, usize) -> Arc<dyn SftpClient> + Send + Sync>;

    struct TestDirLink {
        meta: PoolLinkMeta,
        alive: AtomicBool,
        open_seq: AtomicUsize,
        factory: DirSftpFactory,
    }

    impl PoolLinkHandle for TestDirLink {
        fn meta(&self) -> &PoolLinkMeta {
            &self.meta
        }

        fn open_sftp(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SftpClient>, Error>> + Send + '_>> {
            let seq = self.open_seq.fetch_add(1, Ordering::Relaxed);
            let sftp = (self.factory)(self.meta.link_id, seq);
            Box::pin(async move { Ok(sftp) })
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::Acquire)
        }

        fn force_close(&self) {
            self.alive.store(false, Ordering::Release);
        }
    }

    struct TestDirDialer {
        next_id: AtomicU64,
        factory: DirSftpFactory,
    }

    impl TestDirDialer {
        fn new(fs: Arc<Mutex<MockFs>>, cfg: MockSftpConfig) -> Self {
            let factory: DirSftpFactory = Arc::new(move |_, _| {
                Arc::new(MockSftp::with_config(fs.clone(), cfg.clone())) as Arc<dyn SftpClient>
            });
            Self {
                next_id: AtomicU64::new(1),
                factory,
            }
        }

        fn with_factory(factory: DirSftpFactory) -> Self {
            Self {
                next_id: AtomicU64::new(1),
                factory,
            }
        }
    }

    impl LinkDialer for TestDirDialer {
        fn dial_transfer_link(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn PoolLinkHandle>, Error>> + Send + '_>> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let factory = Arc::clone(&self.factory);
            Box::pin(async move {
                let banner = "SSH-2.0-OpenSSH_9.6".to_owned();
                let link = Arc::new(TestDirLink {
                    meta: PoolLinkMeta {
                        link_id: id,
                        via_proxy: false,
                        route_label: "直连",
                        remote_banner: banner.clone(),
                        supports_parallel_upload: supports_parallel_upload_banner(&banner),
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

    fn fast_pool(dialer: Arc<dyn LinkDialer>, max_conns: usize) -> TransferPool {
        TransferPool::with_config(
            dialer,
            PoolConfig {
                max_conns,
                single_dir_max_conns: max_conns.min(3),
                expand_gap: Duration::ZERO,
                channel_refusal_backoff: Duration::from_millis(5),
                ..PoolConfig::default()
            },
        )
    }

    fn openssh_cfg() -> MockSftpConfig {
        MockSftpConfig {
            limits: SftpLimits {
                max_packet_len: 262_144,
                max_read_len: 261_120,
                max_write_len: 261_120,
                open_handles: 1024,
            },
            ..MockSftpConfig::default()
        }
    }

    /// 包装 `MockSftp` 以按精确远端路径注入单文件失败, 验证目录单文件故障隔离.
    struct PathFaultSftp {
        inner: Arc<MockSftp>,
        fail_path_contains: String,
    }

    impl SftpClient for PathFaultSftp {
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
        ) -> super::super::sftp::SftpFuture<'a, SftpHandle> {
            if path.contains(&self.fail_path_contains) {
                return Box::pin(async {
                    Err(SftpError::status(
                        SftpStatusCode::PermissionDenied,
                        "模拟单文件权限拒绝",
                    ))
                });
            }
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> super::super::sftp::SftpFuture<'a, Bytes> {
            self.inner.read(handle, offset, len)
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> super::super::sftp::SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(
            &'a self,
            path: &'a str,
            attrs: SftpAttrs,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(
            &'a self,
            handle: &'a SftpHandle,
            attrs: SftpAttrs,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, SftpHandle> {
            self.inner.opendir(path)
        }
        fn readdir<'a>(
            &'a self,
            handle: &'a SftpHandle,
        ) -> super::super::sftp::SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(
            &'a self,
            path: &'a str,
            attrs: SftpAttrs,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(
            &'a self,
            old_path: &'a str,
            new_path: &'a str,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(
            &'a self,
            old_path: &'a str,
            new_path: &'a str,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(
            &'a self,
            link_path: &'a str,
            target_path: &'a str,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn directory_upload_layered_mkdir_small_file_pool_and_large_file_mixed() {
        let tmp = TempDirGuard(unique_temp_dir("dir-up"));
        let src = tmp.0.join("project");
        std::fs::create_dir_all(&src).unwrap();

        // 构造多层目录 (其中第 1 层有 20 个子目录超过 16 并发上限, 校验分层与分片创建).
        for i in 0..20 {
            let d = src.join(format!("sub-{i:02}")).join("nested");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(format!("f-{i:02}.txt")), format!("payload-{i:02}")).unwrap();
        }
        // 包含 0 B 空文件与大于 small_file_threshold 的文件 (覆盖快路径与全能力 pipeline).
        std::fs::write(src.join("empty.dat"), b"").unwrap();
        let big_payload = vec![0xABu8; 300_000];
        std::fs::write(src.join("big.bin"), &big_payload).unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/dest");
        // 预先存在一个真实子目录 sub-00, 验证幂等成功.
        fs.lock().unwrap().mkdir_all("/dest/project/sub-00");

        let dialer = Arc::new(TestDirDialer::new(fs.clone(), openssh_cfg()));
        let pool = fast_pool(dialer, 4);
        let registry = PartOwnerRegistry::new();

        let mut opts = DirectoryTransferOptions::new("dir-u1", "s1", true);
        opts.small_file_threshold = 64 * 1024; // 让 big.bin 走完整 pipeline::run_upload

        let sink = Arc::new(ProgressSink::noop(0));
        let out = run_directory_upload(
            &pool,
            &registry,
            &src,
            "/dest/project",
            &opts,
            CancellationToken::new(),
            Some(Arc::clone(&sink)),
            None,
        )
        .await
        .expect("目录上传应成功");

        assert!(!out.has_failures());
        assert_eq!(out.files_total, 22);
        assert_eq!(out.files_completed, 22);
        assert_eq!(out.files_failed, 0);
        assert!(out.slowest_report.is_some());
        assert!(sink.is_committed());

        let guard = fs.lock().unwrap();
        assert_eq!(guard.read_file("/dest/project/empty.dat"), Some(vec![]));
        assert_eq!(guard.read_file("/dest/project/big.bin"), Some(big_payload));
        for i in 0..20 {
            let remote = format!("/dest/project/sub-{i:02}/nested/f-{i:02}.txt");
            assert_eq!(
                guard.read_file(&remote),
                Some(format!("payload-{i:02}").into_bytes())
            );
        }
        assert_eq!(guard.open_handle_count(), 0);
    }

    #[tokio::test]
    async fn directory_download_bounded_readdir_auto_degrade_symlink_skip_and_small_pool() {
        let tmp = TempDirGuard(unique_temp_dir("dir-dl"));
        let fs = MockFs::shared();
        {
            let mut g = fs.lock().unwrap();
            for i in 0..12 {
                g.put_file(
                    &format!("/srv/d{i:02}/leaf/item.txt"),
                    format!("remote-content-{i:02}").into_bytes(),
                );
            }
            g.put_file("/srv/zero.bin", vec![]);
            // 放入符号链接与环形符号链接, 验证跳过不循环.
            g.put_symlink("/srv/loop_link", "/srv");
            g.put_symlink("/srv/d00/file_link", "/srv/zero.bin");
        }

        // 故障注入: 服务端强制同时仅允许打开 1 个目录句柄 -> 迫使 8 并发 readdir 自动降级至 1 且 0 漏项!
        let mut cfg = openssh_cfg();
        cfg.max_open_dir_handles = Some(1);
        cfg.delay = Duration::from_millis(2);
        let dialer = Arc::new(TestDirDialer::new(fs.clone(), cfg));
        let pool = fast_pool(dialer, 4);
        let registry = PartOwnerRegistry::new();

        let dst = tmp.0.join("downloaded");
        let opts = DirectoryTransferOptions::new("dir-d1", "s1", true);
        let out = run_directory_download(
            &pool,
            &registry,
            "/srv",
            &dst,
            &opts,
            CancellationToken::new(),
            None,
            None,
        )
        .await
        .expect("目录下载在句柄受限自动降级后应全部成功");

        assert!(!out.has_failures());
        assert_eq!(out.files_total, 13);
        assert_eq!(out.files_completed, 13);
        assert!(
            out.skipped_notes.iter().any(|n| n.contains("loop_link")),
            "应跳过目录符号链接: {:?}",
            out.skipped_notes
        );
        assert_eq!(std::fs::read(dst.join("zero.bin")).unwrap(), b"");
        for i in 0..12 {
            let p = dst.join(format!("d{i:02}")).join("leaf").join("item.txt");
            assert_eq!(
                std::fs::read(&p).unwrap(),
                format!("remote-content-{i:02}").into_bytes()
            );
        }
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
    }

    #[tokio::test]
    async fn directory_fault_isolation_and_cancel_closure() {
        let tmp = TempDirGuard(unique_temp_dir("dir-iso"));
        let src = tmp.0.join("batch");
        std::fs::create_dir_all(&src).unwrap();
        for i in 0..10 {
            std::fs::write(
                src.join(format!("file-{i:02}.txt")),
                format!("data-chunk-{i:02}"),
            )
            .unwrap();
        }
        std::fs::write(src.join("poison-file.txt"), b"should-fail").unwrap();

        // 1) 单文件故障隔离: poison-file.txt 返回 PermissionDenied, 其余 10 个健康文件必须全部成功!
        {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/iso");
            let fs_f = fs.clone();
            let factory: DirSftpFactory = Arc::new(move |_, _| {
                let inner = Arc::new(MockSftp::with_config(fs_f.clone(), openssh_cfg()));
                Arc::new(PathFaultSftp {
                    inner,
                    fail_path_contains: "poison-file".to_owned(),
                }) as Arc<dyn SftpClient>
            });
            let dialer = Arc::new(TestDirDialer::with_factory(factory));
            let pool = fast_pool(dialer, 4);
            let registry = PartOwnerRegistry::new();
            let opts = DirectoryTransferOptions::new("dir-iso", "s1", true);

            let out = run_directory_upload(
                &pool,
                &registry,
                &src,
                "/iso/batch",
                &opts,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .expect("单文件失败应被隔离, 目录主流程应正常汇总完成");

            assert_eq!(out.files_total, 11);
            assert_eq!(out.files_completed, 10);
            assert_eq!(out.files_failed, 1);
            assert_eq!(out.failed_items.len(), 1);
            assert!(out.failed_items[0].relative_path.contains("poison-file"));
            assert!(out.format_notes().contains("失败 poison-file.txt"));
            let guard = fs.lock().unwrap();
            for i in 0..10 {
                assert_eq!(
                    guard.read_file(&format!("/iso/batch/file-{i:02}.txt")),
                    Some(format!("data-chunk-{i:02}").into_bytes())
                );
            }
            assert_eq!(guard.open_handle_count(), 0);
        }

        // 2) 取消闭环: 目录上传中途取消应立即返回 Cancelled 且零残留打开句柄.
        {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/can");
            let mut cfg = openssh_cfg();
            cfg.delay = Duration::from_millis(20);
            let dialer = Arc::new(TestDirDialer::new(fs.clone(), cfg));
            let pool = fast_pool(dialer, 4);
            let registry = PartOwnerRegistry::new();
            let opts = DirectoryTransferOptions::new("dir-can", "s1", true);

            let cancel = CancellationToken::new();
            let trigger = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(35)).await;
                trigger.cancel();
            });

            let err = run_directory_upload(
                &pool,
                &registry,
                &src,
                "/can/batch",
                &opts,
                cancel,
                None,
                None,
            )
            .await
            .expect_err("中途取消应返回取消错误");
            assert!(is_transfer_cancelled(&err));
            assert_eq!(fs.lock().unwrap().open_handle_count(), 0);
        }

        // 3) 非覆盖模式拒绝已存在的根目录 + 单文件瞬态断连自动重试成功.
        {
            let fs = MockFs::shared();
            fs.lock().unwrap().mkdir_all("/noover/batch");
            let dialer = Arc::new(TestDirDialer::new(fs.clone(), openssh_cfg()));
            let pool = fast_pool(dialer, 2);
            let registry = PartOwnerRegistry::new();
            let opts = DirectoryTransferOptions::new("dir-noover", "s1", false);
            assert!(
                run_directory_upload(
                    &pool,
                    &registry,
                    &src,
                    "/noover/batch",
                    &opts,
                    CancellationToken::new(),
                    None,
                    None,
                )
                .await
                .is_err(),
                "非覆盖模式上传到已存在根目录应拒绝"
            );

            // 单文件遇到一次瞬态 Write Closed 自动重试后整目录 100% 完成.
            let injected = Arc::new(AtomicBool::new(false));
            let injected_c = Arc::clone(&injected);
            let fs_retry = MockFs::shared();
            fs_retry.lock().unwrap().mkdir_all("/retry");
            let fs_rf = fs_retry.clone();
            let factory: DirSftpFactory = Arc::new(move |_, _| {
                let client = Arc::new(MockSftp::with_config(fs_rf.clone(), openssh_cfg()));
                if !injected_c.swap(true, Ordering::AcqRel) {
                    client.inject_next_error(
                        super::super::sftp::MockOpKind::Write,
                        SftpError::Closed,
                    );
                }
                client as Arc<dyn SftpClient>
            });
            let retry_pool = fast_pool(Arc::new(TestDirDialer::with_factory(factory)), 3);
            let retry_opts = DirectoryTransferOptions::new("dir-ret", "s1", true);
            let out = run_directory_upload(
                &retry_pool,
                &registry,
                &src,
                "/retry/batch",
                &retry_opts,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .expect("单文件瞬断自动重试后整目录应成功");
            assert!(!out.has_failures());
            assert_eq!(out.files_completed, 11);
            {
                let g = fs_retry.lock().unwrap();
                for i in 0..10 {
                    assert_eq!(
                        g.read_file(&format!("/retry/batch/file-{i:02}.txt")),
                        Some(format!("data-chunk-{i:02}").into_bytes())
                    );
                }
                assert_eq!(
                    g.read_file("/retry/batch/poison-file.txt"),
                    Some(b"should-fail".to_vec())
                );
                // 仅被注入 SftpError::Closed 的那 1 条死通道在 MockFs 中遗留 1 个句柄, 其余健康通道须 0 泄漏.
                assert!(g.open_handle_count() <= 1);
            }
        }
    }

    /// 包装 `MockSftp`, 按 `opendir` / `mkdir` 顺序精准注入单次瞬断 (`SftpError::Closed`), 或在非零偏移 `read` 上延迟.
    struct DirOpFaultSftp {
        inner: Arc<MockSftp>,
        fail_opendir_on: Option<(Arc<AtomicUsize>, usize)>,
        fail_mkdir_on: Option<(Arc<AtomicUsize>, usize)>,
        slow_nonzero_read: Duration,
    }

    impl SftpClient for DirOpFaultSftp {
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
        ) -> super::super::sftp::SftpFuture<'a, SftpHandle> {
            self.inner.open(path, flags, attrs)
        }
        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.close_handle(handle)
        }
        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> super::super::sftp::SftpFuture<'a, Bytes> {
            if offset > 0 && !self.slow_nonzero_read.is_zero() {
                let inner = Arc::clone(&self.inner);
                let h = handle.clone();
                let d = self.slow_nonzero_read;
                return Box::pin(async move {
                    tokio::time::sleep(d).await;
                    inner.read(&h, offset, len).await
                });
            }
            self.inner.read(handle, offset, len)
        }
        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.write(handle, offset, data)
        }
        fn stat<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, SftpAttrs> {
            self.inner.stat(path)
        }
        fn lstat<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, SftpAttrs> {
            self.inner.lstat(path)
        }
        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> super::super::sftp::SftpFuture<'a, SftpAttrs> {
            self.inner.fstat(handle)
        }
        fn setstat<'a>(
            &'a self,
            path: &'a str,
            attrs: SftpAttrs,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.setstat(path, attrs)
        }
        fn fsetstat<'a>(
            &'a self,
            handle: &'a SftpHandle,
            attrs: SftpAttrs,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.fsetstat(handle, attrs)
        }
        fn opendir<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, SftpHandle> {
            if let Some((counter, target)) = &self.fail_opendir_on {
                let seq = counter.fetch_add(1, Ordering::AcqRel) + 1;
                if seq == *target {
                    self.inner.simulate_disconnect();
                    return Box::pin(async { Err(SftpError::Closed) });
                }
            }
            self.inner.opendir(path)
        }
        fn readdir<'a>(
            &'a self,
            handle: &'a SftpHandle,
        ) -> super::super::sftp::SftpFuture<'a, Vec<SftpDirEntry>> {
            self.inner.readdir(handle)
        }
        fn mkdir<'a>(
            &'a self,
            path: &'a str,
            attrs: SftpAttrs,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            if let Some((counter, target)) = &self.fail_mkdir_on {
                let seq = counter.fetch_add(1, Ordering::AcqRel) + 1;
                if seq == *target {
                    self.inner.simulate_disconnect();
                    return Box::pin(async { Err(SftpError::Closed) });
                }
            }
            self.inner.mkdir(path, attrs)
        }
        fn rmdir<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.rmdir(path)
        }
        fn remove<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.remove(path)
        }
        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.rename(old_path, new_path)
        }
        fn posix_rename<'a>(
            &'a self,
            old_path: &'a str,
            new_path: &'a str,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.posix_rename(old_path, new_path)
        }
        fn realpath<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, String> {
            self.inner.realpath(path)
        }
        fn readlink<'a>(&'a self, path: &'a str) -> super::super::sftp::SftpFuture<'a, String> {
            self.inner.readlink(path)
        }
        fn symlink<'a>(
            &'a self,
            link_path: &'a str,
            target_path: &'a str,
        ) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.symlink(link_path, target_path)
        }
        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }
        fn abort(&self) {
            self.inner.abort()
        }
        fn close<'a>(&'a self) -> super::super::sftp::SftpFuture<'a, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    async fn p0_5_scan_remote_directory_channel_recovery_preserves_inflight_subdirs() {
        let tmp = TempDirGuard(unique_temp_dir("p0-5-recover"));
        let fs = MockFs::shared();
        {
            let mut g = fs.lock().unwrap();
            for i in 0..16 {
                g.put_file(
                    &format!("/recover/d{i:02}/a.txt"),
                    format!("a-{i:02}").into_bytes(),
                );
                g.put_file(
                    &format!("/recover/d{i:02}/b.txt"),
                    format!("b-{i:02}").into_bytes(),
                );
            }
        }

        // 8 并发扫描子目录期间在第 4 次 opendir (根目录 1 次 + 第 3 个并发子目录) 注入通道瞬断,
        // 迫使其余 7 个在途子目录被 abort_all, 验证全部 16 个子目录 32 个文件零遗漏!
        let opendir_seq = Arc::new(AtomicUsize::new(0));
        let opendir_seq_f = Arc::clone(&opendir_seq);
        let fs_f = fs.clone();
        let factory: DirSftpFactory = Arc::new(move |_link_id, _seq| {
            let mut cfg = openssh_cfg();
            cfg.delay = Duration::from_millis(10);
            let inner = Arc::new(MockSftp::with_config(fs_f.clone(), cfg));
            Arc::new(DirOpFaultSftp {
                inner,
                fail_opendir_on: Some((Arc::clone(&opendir_seq_f), 4)),
                fail_mkdir_on: None,
                slow_nonzero_read: Duration::ZERO,
            }) as Arc<dyn SftpClient>
        });
        let pool = fast_pool(Arc::new(TestDirDialer::with_factory(factory)), 3);
        let registry = PartOwnerRegistry::new();
        let dst = tmp.0.join("recovered");
        let mut opts = DirectoryTransferOptions::new("p05-rec", "s1", true);
        opts.readdir_concurrency = 8;

        let out = run_directory_download(
            &pool,
            &registry,
            "/recover",
            &dst,
            &opts,
            CancellationToken::new(),
            None,
            None,
        )
        .await
        .expect("并发扫描中途断连恢复后应无损完成");

        assert!(!out.has_failures());
        assert_eq!(out.files_total, 32, "绝不可在通道恢复时丢弃在途子目录");
        assert_eq!(out.files_completed, 32);
        for i in 0..16 {
            assert_eq!(
                std::fs::read(dst.join(format!("d{i:02}")).join("a.txt")).unwrap(),
                format!("a-{i:02}").into_bytes()
            );
            assert_eq!(
                std::fs::read(dst.join(format!("d{i:02}")).join("b.txt")).unwrap(),
                format!("b-{i:02}").into_bytes()
            );
        }
    }

    #[tokio::test]
    async fn p1_1_non_overwrite_mkdir_retry_and_root_created_flag() {
        let tmp = TempDirGuard(unique_temp_dir("p1-1-root"));
        let src = tmp.0.join("src");
        std::fs::create_dir_all(src.join("sub1")).unwrap();
        std::fs::create_dir_all(src.join("sub2")).unwrap();
        std::fs::write(src.join("root.txt"), b"root-data").unwrap();
        std::fs::write(src.join("sub1").join("a.txt"), b"sub1-data").unwrap();
        std::fs::write(src.join("sub2").join("b.txt"), b"sub2-data").unwrap();

        let fs = MockFs::shared();
        fs.lock().unwrap().mkdir_all("/noover-retry");
        let mkdir_seq = Arc::new(AtomicUsize::new(0));
        let mkdir_seq_f = Arc::clone(&mkdir_seq);
        let fs_f = fs.clone();
        let factory: DirSftpFactory = Arc::new(move |_, _| {
            let inner = Arc::new(MockSftp::with_config(fs_f.clone(), openssh_cfg()));
            Arc::new(DirOpFaultSftp {
                inner,
                fail_opendir_on: None,
                // 第 1 次 mkdir 建好根目录, 第 2 次 mkdir 建子目录触发瞬断重试!
                fail_mkdir_on: Some((Arc::clone(&mkdir_seq_f), 2)),
                slow_nonzero_read: Duration::ZERO,
            }) as Arc<dyn SftpClient>
        });
        let pool = fast_pool(Arc::new(TestDirDialer::with_factory(factory)), 3);
        let registry = PartOwnerRegistry::new();

        let opts = DirectoryTransferOptions::new("p11-up", "s1", false);
        assert!(!opts.root_created.load(Ordering::Acquire));

        let out = run_directory_upload(
            &pool,
            &registry,
            &src,
            "/noover-retry/root",
            &opts,
            CancellationToken::new(),
            None,
            None,
        )
        .await
        .expect("非覆盖模式根目录已建好后子目录瞬断重试不得误报根目录已存在");
        assert!(!out.has_failures());
        assert_eq!(out.files_completed, 3);
        assert!(opts.root_created.load(Ordering::Acquire));
        assert!(opts.effective_overwrite());

        // 模拟外层切连/重连重试复用同一 opts (overwrite=false 但 root_created=true): 仍应平滑完成.
        let out_retry = run_directory_upload(
            &pool,
            &registry,
            &src,
            "/noover-retry/root",
            &opts,
            CancellationToken::new(),
            None,
            None,
        )
        .await
        .expect("透传同一 root_created 的外层重试应平滑续重");
        assert_eq!(out_retry.files_completed, 3);

        // 对同一已存在远端目录, 崭新任务 (overwrite=false, root_created=false) 仍须严格拒绝!
        let fresh_opts = DirectoryTransferOptions::new("p11-fresh", "s1", false);
        assert!(
            run_directory_upload(
                &pool,
                &registry,
                &src,
                "/noover-retry/root",
                &fresh_opts,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .is_err(),
            "未建根目录的新任务在非覆盖模式下仍须拒绝已存在目录"
        );
        assert!(!fresh_opts.root_created.load(Ordering::Acquire));

        // 对称校验目录下载侧 root_created.
        {
            let mut g = fs.lock().unwrap();
            g.put_file("/dl-src/root/root.txt", b"root-data".to_vec());
            g.put_file("/dl-src/root/sub1/a.txt", b"sub1-data".to_vec());
            g.put_file("/dl-src/root/sub2/b.txt", b"sub2-data".to_vec());
        }
        let dst = tmp.0.join("dl-root");
        let dl_opts = DirectoryTransferOptions::new("p11-dl", "s1", false);
        let dl_out = run_directory_download(
            &pool,
            &registry,
            "/dl-src/root",
            &dst,
            &dl_opts,
            CancellationToken::new(),
            None,
            None,
        )
        .await
        .expect("非覆盖目录下载到新目录应成功");
        assert_eq!(dl_out.files_completed, 3, "dl_out={dl_out:?}");
        assert!(dl_opts.root_created.load(Ordering::Acquire));

        // 透传同一 dl_opts 外层重试应平滑复用根目录并覆写已传文件; 崭新非覆盖任务应拒绝.
        let dl_retry = run_directory_download(
            &pool,
            &registry,
            "/dl-src/root",
            &dst,
            &dl_opts,
            CancellationToken::new(),
            None,
            None,
        )
        .await
        .expect("透传同一 root_created 的目录下载外层重试应成功");
        assert_eq!(dl_retry.files_completed, 3);

        let dl_fresh = DirectoryTransferOptions::new("p11-dl-fresh", "s1", false);
        assert!(
            run_directory_download(
                &pool,
                &registry,
                "/dl-src/root",
                &dst,
                &dl_fresh,
                CancellationToken::new(),
                None,
                None,
            )
            .await
            .is_err(),
            "非覆盖目录下载到已存在本地目录的新任务应严格拒绝"
        );
    }

    #[test]
    fn p1_1_forwarding_sink_no_resume_double_count_and_pre_commit_clamp() {
        let parent = Arc::new(ProgressSink::noop(10_000));
        let child1 = make_forwarding_sink(10_000, Some(&parent));
        child1.add_bytes(4_000);
        child1.flush_now();
        assert_eq!(parent.done_bytes(), 4_000);

        // 模拟大文件重试重建转发 sink 并调用 set_resume_offset(4_000): 不得双倍累加到 8_000!
        let child2 = make_forwarding_sink(10_000, Some(&parent));
        child2.set_resume_offset(4_000);
        assert_eq!(
            parent.done_bytes(),
            4_000,
            "非数据续传定位不得重复累加父目录进度"
        );

        child2.add_bytes(6_000);
        child2.flush_now();
        assert_eq!(parent.done_bytes(), 10_000);

        // emit_dir_progress 在未提交前必须严格执行 99% 钳位 (bytes_done < total), 提交后解除钳位至 100%.
        let snaps = Arc::new(Mutex::new(Vec::<DirectoryProgressSnapshot>::new()));
        let snaps_c = Arc::clone(&snaps);
        let cb: DirectoryProgressCallback = Arc::new(move |s| {
            snaps_c.lock().unwrap().push(s);
        });
        let outcome = DirectoryTransferOutcome {
            files_total: 1,
            files_completed: 1,
            files_failed: 0,
            dirs_created: 1,
            dirs_failed: 0,
            total_bytes: 10_000,
            transferred_bytes: 10_000,
            skipped_notes: Vec::new(),
            failed_items: Vec::new(),
            slowest_report: None,
        };
        emit_dir_progress(Some(&cb), "big.bin", &outcome, Some(&parent));
        parent.mark_committed(10_000);
        emit_dir_progress(Some(&cb), "", &outcome, Some(&parent));

        let recorded = snaps.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(
            recorded[0].bytes_done < 10_000,
            "提交前 emit_dir_progress 必须钳位至 < total, 实际 {}",
            recorded[0].bytes_done
        );
        assert_eq!(recorded[1].bytes_done, 10_000);
    }

    #[tokio::test]
    async fn p1_1_download_small_file_fast_cancel_during_multichunk_read() {
        let tmp = TempDirGuard(unique_temp_dir("p1-1-cancel"));
        let fs = MockFs::shared();
        // 512 KiB 小文件 (超过 64 KiB 首块, 会进入 read_remote_exact 补读循环).
        fs.lock().unwrap().put_file("/slowsmall/chunked.bin", vec![0x5Au8; 512 * 1024]);

        let fs_f = fs.clone();
        let factory: DirSftpFactory = Arc::new(move |_, _| {
            let inner = Arc::new(MockSftp::with_config(fs_f.clone(), openssh_cfg()));
            Arc::new(DirOpFaultSftp {
                inner,
                fail_opendir_on: None,
                fail_mkdir_on: None,
                // 非零偏移读故意阻塞 5s (若未接入 wait_cancelled 会卡满 5s-15s).
                slow_nonzero_read: Duration::from_secs(5),
            }) as Arc<dyn SftpClient>
        });
        let pool = fast_pool(Arc::new(TestDirDialer::with_factory(factory)), 2);
        let registry = PartOwnerRegistry::new();
        let dst = tmp.0.join("cancel-dl");
        let opts = DirectoryTransferOptions::new("p11-can", "s1", true);

        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            trigger.cancel();
        });

        let started = Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            run_directory_download(
                &pool,
                &registry,
                "/slowsmall",
                &dst,
                &opts,
                cancel,
                None,
                None,
            ),
        )
        .await
        .expect("多块小文件快路径在取消时必须即时中止而不得卡满超时")
        .expect_err("取消应返回错误");
        assert!(is_transfer_cancelled(&err));
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "取消响应应迅速, 实际 {:?}",
            started.elapsed()
        );
    }
}
