//! 零拷贝 SFTP v3 协议客户端与对象安全抽象层.
//!
//! 职责边界:
//! - 定义跨模块共享的数据类型 (`SftpHandle`/`SftpOpenFlags`/`SftpAttrs`/`SftpDirEntry`/`SftpLimits`/`SftpError`)
//!   与对象安全的 `SftpClient` trait, 供文件传输引擎、目录浏览面板与 `MockSftp` 单元测试统一使用.
//! - 基于 `russh 0.65.4` `Channel::split()` 实现精简零拷贝 `RusshSftpV3`:
//!   每条通道配备 1 个后台读分发任务与 1 个后台串行写任务, 保障调用方丢弃 Future 不破坏帧边界,
//!   并以有界队列串联 `ChannelWriteHalf::data_bytes` 保持自然背压.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client};
use std::{
    collections::HashMap,
    fmt,
    future::Future,
    ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign},
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

/// SFTP v3 协议版本号 (draft-ietf-secsh-filexfer-02).
pub const SFTP_PROTOCOL_VERSION: u32 = 3;
/// 单帧 SFTP 载荷长度硬上限 (16 MiB), 防范畸形/恶意超长帧导致 OOM.
pub const MAX_SFTP_FRAME: usize = 16 * 1024 * 1024;
/// OpenSSH 通道默认最大包长 (32 KiB).
pub const SFTP_SSH_PACKET_ALIGN: usize = 32_768;
/// 为 SFTP 帧头与长句柄预留的余量字节数 (256 B), 防止叠加 29 B 写头后拆出尾包.
pub const SFTP_FRAME_HEADROOM: usize = 256;
/// 受限服务端的最小读写块下限 (4 KiB).
pub const SFTP_MIN_CHUNK: usize = 4_096;
/// 保守默认块长: `1 * 32_768 - 256 = 32_512`.
pub const SFTP_DEFAULT_CHUNK: usize = SFTP_SSH_PACKET_ALIGN - SFTP_FRAME_HEADROOM;
/// 下载协商块长推荐上限: `2 * 32_768 - 256 = 65_280`.
pub const SFTP_DOWNLOAD_CAP_CHUNK: usize = 2 * SFTP_SSH_PACKET_ALIGN - SFTP_FRAME_HEADROOM;
/// 上传协商块长推荐上限: `4 * 32_768 - 256 = 130_816`.
pub const SFTP_UPLOAD_CAP_CHUNK: usize = 4 * SFTP_SSH_PACKET_ALIGN - SFTP_FRAME_HEADROOM;
/// 默认 SFTP 握手超时.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// 初始化阶段探测 `limits@openssh.com` 的默认超时.
pub const DEFAULT_LIMITS_TIMEOUT: Duration = Duration::from_secs(5);

// SFTP v3 协议报文类型编号 (draft-ietf-secsh-filexfer-02).
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_FSETSTAT: u8 = 10;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_READLINK: u8 = 19;
const SSH_FXP_SYMLINK: u8 = 20;

const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;

const SSH_FXP_EXTENDED: u8 = 200;
const SSH_FXP_EXTENDED_REPLY: u8 = 201;

// ATTRS 字段存在位掩码.
const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

// POSIX 文件类型位掩码.
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;
const S_IFLNK: u32 = 0o120_000;

// OpenSSH 扩展名常量.
const EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";
const EXT_LIMITS: &str = "limits@openssh.com";

// 发送 SSH ChannelMsg::Close 的超时上限, 避免对端假死拖慢通道清理.
const CHANNEL_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
// 后台写协程的常规请求有界队列容量, 保持与上游窗口匹配的背压.
const SFTP_WRITE_QUEUE_CAP: usize = 64;
// 迟到孤儿句柄自动补发 SSH_FXP_CLOSE 的高优先级有界队列容量.
const SFTP_ORPHAN_CLOSE_QUEUE_CAP: usize = 32;

/// 对象安全 `SftpClient` trait 统一返回的装箱异步 Future 类型.
pub type SftpFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SftpError>> + Send + 'a>>;

/// SFTP 不透明文件/目录句柄: 严格按 RFC 允许任意二进制字节序列, 不强转 UTF-8.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SftpHandle(pub Bytes);

impl SftpHandle {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Bytes> for SftpHandle {
    fn from(value: Bytes) -> Self {
        Self(value)
    }
}

impl From<Vec<u8>> for SftpHandle {
    fn from(value: Vec<u8>) -> Self {
        Self(Bytes::from(value))
    }
}

impl From<&[u8]> for SftpHandle {
    fn from(value: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(value))
    }
}

impl From<&str> for SftpHandle {
    fn from(value: &str) -> Self {
        Self(Bytes::copy_from_slice(value.as_bytes()))
    }
}

impl From<String> for SftpHandle {
    fn from(value: String) -> Self {
        Self(Bytes::from(value))
    }
}

/// SFTP v3 `SSH_FXP_OPEN` 标志位集合 (`SSH_FXF_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SftpOpenFlags(u32);

impl SftpOpenFlags {
    pub const READ: Self = Self(0x0000_0001);
    pub const WRITE: Self = Self(0x0000_0002);
    pub const APPEND: Self = Self(0x0000_0004);
    pub const CREAT: Self = Self(0x0000_0008);
    pub const TRUNC: Self = Self(0x0000_0010);
    pub const EXCL: Self = Self(0x0000_0020);

    const ALL_KNOWN: u32 = Self::READ.0
        | Self::WRITE.0
        | Self::APPEND.0
        | Self::CREAT.0
        | Self::TRUNC.0
        | Self::EXCL.0;

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_KNOWN)
    }

    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for SftpOpenFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for SftpOpenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for SftpOpenFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for SftpOpenFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// SFTP v3 文件属性 (`ATTRS`), 所有字段按 bitmask 可选出现.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SftpAttrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl SftpAttrs {
    pub fn with_size(size: u64) -> Self {
        Self {
            size: Some(size),
            ..Self::default()
        }
    }

    pub fn with_permissions(permissions: u32) -> Self {
        Self {
            permissions: Some(permissions),
            ..Self::default()
        }
    }

    /// 严格按 POSIX `S_IFMT` (`0o170000`) 掩码判断是否为目录, 避免把 socket/块设备误判为目录.
    pub fn is_dir(&self) -> bool {
        self.permissions.is_some_and(|m| (m & S_IFMT) == S_IFDIR)
    }

    /// 判断是否为符号链接.
    pub fn is_symlink(&self) -> bool {
        self.permissions.is_some_and(|m| (m & S_IFMT) == S_IFLNK)
    }

    /// 判断是否为普通文件.
    pub fn is_file(&self) -> bool {
        self.permissions.is_some_and(|m| (m & S_IFMT) == S_IFREG)
    }

    /// 判断是否为已明确标注为 FIFO/设备/socket 等特殊文件类型 (未携带类型位时不误判为特殊文件).
    pub fn is_other(&self) -> bool {
        self.permissions.is_some_and(|m| {
            let kind = m & S_IFMT;
            kind != 0 && !matches!(kind, S_IFDIR | S_IFREG | S_IFLNK)
        })
    }

    /// 兼容不返回 Unix 权限位或仅返回权限位不含 S_IFMT 类型位的对象存储/Go/非标 SFTP 网关:
    /// 普通文件, 或未携带文件类型位 (permissions 为 None 或 mode & S_IFMT == 0) 且带 size 视为可下载普通文件.
    pub fn is_regular_or_unknown(&self) -> bool {
        self.is_file()
            || (self.size.is_some() && self.permissions.is_none_or(|m| (m & S_IFMT) == 0))
    }

    /// 返回低 9 位 `rwxrwxrwx` 权限掩码.
    pub fn mode_bits(&self) -> Option<u32> {
        self.permissions.map(|m| m & 0o777)
    }
}

/// `SSH_FXP_READDIR` 返回的单个目录项.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpDirEntry {
    pub filename: String,
    pub longname: String,
    pub attrs: SftpAttrs,
}

/// 服务端通过 `limits@openssh.com` 通告的传输限制 (0 表示服务端未显式指定).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SftpLimits {
    pub max_packet_len: u64,
    pub max_read_len: u64,
    pub max_write_len: u64,
    pub open_handles: u64,
}

impl Default for SftpLimits {
    fn default() -> Self {
        Self::conservative_default()
    }
}

impl SftpLimits {
    /// 不支持 `limits@openssh.com` 或探测失败时的保守默认值 (对齐单 SSH 32 KiB 包).
    pub const fn conservative_default() -> Self {
        Self {
            max_packet_len: SFTP_SSH_PACKET_ALIGN as u64,
            max_read_len: SFTP_DEFAULT_CHUNK as u64,
            max_write_len: SFTP_DEFAULT_CHUNK as u64,
            open_handles: 0,
        }
    }

    /// 结合 `max_packet_len` 与 `max_read_len` 计算有效读载荷上限 (0 表示未限制).
    pub fn effective_read_limit(&self) -> u64 {
        combine_packet_and_op_limit(self.max_packet_len, self.max_read_len)
    }

    /// 结合 `max_packet_len` 与 `max_write_len` 计算有效写载荷上限 (0 表示未限制).
    pub fn effective_write_limit(&self) -> u64 {
        combine_packet_and_op_limit(self.max_packet_len, self.max_write_len)
    }

    /// 推导对齐到 `N * 32_768 - 256` 的安全下载块长.
    pub fn negotiated_read_chunk(&self, default_len: usize, cap_len: usize) -> usize {
        aligned_sftp_chunk(self.effective_read_limit(), default_len, cap_len)
    }

    /// 推导对齐到 `N * 32_768 - 256` 的安全上传块长.
    pub fn negotiated_write_chunk(&self, default_len: usize, cap_len: usize) -> usize {
        aligned_sftp_chunk(self.effective_write_limit(), default_len, cap_len)
    }
}

fn combine_packet_and_op_limit(max_packet_len: u64, op_len: u64) -> u64 {
    let packet_cap = if max_packet_len == 0 {
        0
    } else if max_packet_len > SFTP_FRAME_HEADROOM as u64 {
        max_packet_len - SFTP_FRAME_HEADROOM as u64
    } else {
        SFTP_MIN_CHUNK as u64
    };
    match (packet_cap, op_len) {
        (0, 0) => 0,
        (0, op) => op,
        (pkt, 0) => pkt,
        (pkt, op) => pkt.min(op),
    }
}

/// 将服务端协商上限对齐到 `N * 32_768 - 256` (如 `32_512`、`65_280`、`130_816`).
///
/// 原因: OpenSSH 通道最大包长为 `32 KiB`, 若直接发 `64 KiB`/`128 KiB` 载荷,
/// 叠加 ~29 B SFTP 写头会多切出 1 个 29 B 尾包. 扣除 256 B 帧头余量后恰好整除 32 KiB.
/// 当 `limit == 0` (未通告) 时以 `default_len` 为候选; 当上限低于 `32_512` (受限服务端) 时
/// 直接按实际值与 `4_096` 下限夹紧, 不强行放大也不缩水.
pub fn aligned_sftp_chunk(limit: u64, default_len: usize, cap_len: usize) -> usize {
    let cap = cap_len.max(SFTP_MIN_CHUNK);
    let raw = if limit == 0 {
        default_len
    } else {
        usize::try_from(limit).unwrap_or(usize::MAX)
    };
    let bounded = raw.min(cap);
    if bounded < SFTP_DEFAULT_CHUNK {
        return bounded.max(SFTP_MIN_CHUNK);
    }
    let slots = bounded.saturating_add(SFTP_FRAME_HEADROOM) / SFTP_SSH_PACKET_ALIGN;
    slots
        .saturating_mul(SFTP_SSH_PACKET_ALIGN)
        .saturating_sub(SFTP_FRAME_HEADROOM)
        .max(SFTP_MIN_CHUNK)
}

/// SFTP v3 `SSH_FXP_STATUS` 状态码.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SftpStatusCode {
    Ok,
    Eof,
    NoSuchFile,
    PermissionDenied,
    Failure,
    BadMessage,
    NoConnection,
    ConnectionLost,
    OpUnsupported,
    Other(u32),
}

impl SftpStatusCode {
    pub const fn from_u32(code: u32) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            4 => Self::Failure,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            other => Self::Other(other),
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Eof => 1,
            Self::NoSuchFile => 2,
            Self::PermissionDenied => 3,
            Self::Failure => 4,
            Self::BadMessage => 5,
            Self::NoConnection => 6,
            Self::ConnectionLost => 7,
            Self::OpUnsupported => 8,
            Self::Other(code) => code,
        }
    }
}

impl fmt::Display for SftpStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("Ok"),
            Self::Eof => f.write_str("EOF"),
            Self::NoSuchFile => f.write_str("No such file"),
            Self::PermissionDenied => f.write_str("Permission denied"),
            Self::Failure => f.write_str("Failure"),
            Self::BadMessage => f.write_str("Bad message"),
            Self::NoConnection => f.write_str("No connection"),
            Self::ConnectionLost => f.write_str("Connection lost"),
            Self::OpUnsupported => f.write_str("Operation unsupported"),
            Self::Other(code) => write!(f, "Status({code})"),
        }
    }
}

/// SFTP 协议与传输统一错误类型.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SftpError {
    Status {
        code: SftpStatusCode,
        message: String,
    },
    /// 服务端明确未启用、拒绝或未安装 SFTP 子系统 (永久不可重试, 禁止重复补拨与重试).
    SubsystemUnavailable(String),
    Closed,
    Protocol(String),
    Timeout,
    Io(String),
}

impl SftpError {
    pub fn status(code: SftpStatusCode, message: impl Into<String>) -> Self {
        Self::Status {
            code,
            message: message.into(),
        }
    }

    pub fn status_code(&self) -> Option<SftpStatusCode> {
        match self {
            Self::Status { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: SftpStatusCode::NoSuchFile,
                ..
            }
        )
    }

    pub fn is_eof(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: SftpStatusCode::Eof,
                ..
            }
        )
    }

    pub fn is_unsupported(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: SftpStatusCode::OpUnsupported,
                ..
            }
        )
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: SftpStatusCode::PermissionDenied,
                ..
            }
        )
    }

    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: SftpStatusCode::Failure,
                ..
            }
        )
    }

    pub fn is_subsystem_unavailable(&self) -> bool {
        matches!(self, Self::SubsystemUnavailable(_))
    }

    /// 是否为服务端明确答复的业务/协议状态 (无权限、不存在、同名冲突、未安装 SFTP 等), 非连接中断类错误.
    pub fn is_definite(&self) -> bool {
        matches!(
            self,
            Self::SubsystemUnavailable(_)
                | Self::Status {
                    code: SftpStatusCode::Ok
                        | SftpStatusCode::Eof
                        | SftpStatusCode::NoSuchFile
                        | SftpStatusCode::PermissionDenied
                        | SftpStatusCode::Failure
                        | SftpStatusCode::BadMessage
                        | SftpStatusCode::OpUnsupported
                        | SftpStatusCode::Other(_),
                    ..
                }
        )
    }

    /// 是否为底层通道/网络中断或超时类可重试传输错误.
    pub fn is_transport_lost(&self) -> bool {
        matches!(
            self,
            Self::Closed
                | Self::Timeout
                | Self::Io(_)
                | Self::Status {
                    code: SftpStatusCode::NoConnection | SftpStatusCode::ConnectionLost,
                    ..
                }
        )
    }
}

/// 判断错误链中是否包含服务端 SFTP 子系统不可用 (未启用或未安装).
pub fn is_sftp_subsystem_unavailable(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<SftpError>().is_some_and(SftpError::is_subsystem_unavailable))
}

impl fmt::Display for SftpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status { code, message } => {
                if message.is_empty() {
                    write!(f, "SFTP {code}")
                } else {
                    write!(f, "SFTP {code}: {message}")
                }
            }
            Self::SubsystemUnavailable(msg) => f.write_str(msg),
            Self::Closed => f.write_str("SFTP 通道已关闭"),
            Self::Protocol(msg) => write!(f, "SFTP 协议错误: {msg}"),
            Self::Timeout => f.write_str("SFTP 操作超时"),
            Self::Io(msg) => write!(f, "SFTP 传输错误: {msg}"),
        }
    }
}

impl std::error::Error for SftpError {}

/// 对象安全的 SFTP v3 客户端接口, 同时支撑生产 `RusshSftpV3`、浏览面板与 `MockSftp` 单测.
pub trait SftpClient: Send + Sync {
    /// 同步返回握手阶段协商好的服务端限制参数.
    fn limits(&self) -> SftpLimits;

    /// 同步返回服务端是否通告 `posix-rename@openssh.com` (版本 `"1"`).
    fn has_posix_rename(&self) -> bool;

    fn open<'a>(
        &'a self,
        path: &'a str,
        flags: SftpOpenFlags,
        attrs: SftpAttrs,
    ) -> SftpFuture<'a, SftpHandle>;

    fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()>;

    /// 读取远端文件片段; 遇到 `SSH_FX_EOF` 返回空 `Bytes`.
    fn read<'a>(&'a self, handle: &'a SftpHandle, offset: u64, len: u32) -> SftpFuture<'a, Bytes>;

    /// 零拷贝接收 `Bytes` 写入远端文件指定偏移.
    fn write<'a>(&'a self, handle: &'a SftpHandle, offset: u64, data: Bytes) -> SftpFuture<'a, ()>;

    fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs>;

    fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs>;

    fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs>;

    fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()>;

    fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()>;

    fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle>;

    /// 读取目录下一页条目; 遇到 `SSH_FX_EOF` 返回空 `Vec`.
    fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>>;

    fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()>;

    fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()>;

    fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()>;

    /// 标准 SFTP v3 `SSH_FXP_RENAME` (按 RFC 不覆盖已存在目标).
    fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()>;

    /// OpenSSH `posix-rename@openssh.com` 原子覆盖改名; 服务端不支持时返回 `OpUnsupported`.
    fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()>;

    fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String>;

    fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String>;

    /// 创建符号链接 (按 SFTP v3 RFC 线序发送 `link_path` 与 `target_path`; 注意 OpenSSH `sftp-server` 历史实现参数顺序相反).
    fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()>;

    fn is_closed(&self) -> bool;

    /// 非阻塞立即中止通道并唤醒全部挂起请求返回 `SftpError::Closed` (供 `Drop` 守卫使用).
    fn abort(&self);

    /// 立即关闭通道、唤醒全部挂起请求返回 `SftpError::Closed`, 并发送 SSH 通道关闭通知.
    fn close<'a>(&'a self) -> SftpFuture<'a, ()>;

    /// 自动覆盖语义改名: 服务端通告 `posix-rename@openssh.com` 时走扩展原子改名, 否则回退标准 `rename`.
    fn rename_replacing<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
        if self.has_posix_rename() {
            self.posix_rename(old_path, new_path)
        } else {
            self.rename(old_path, new_path)
        }
    }
}

// ============================================================================
// SFTP v3 二进制帧编解码 (零拷贝解包 + 增量流重组)
// ============================================================================

/// 增量 SFTP 长度前缀帧重组器: 严格处理跨 SSH 包分片、单包粘连多帧与超长帧防护.
pub(crate) struct FrameDecoder {
    buf: BytesMut,
}

impl FrameDecoder {
    pub(crate) fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    /// 喂入一段 SSH `ChannelMsg::Data` 字节流, 将全部完整帧 (不含 4 B 长度头) 追加到 `out`.
    pub(crate) fn push_and_drain(
        &mut self,
        mut chunk: Bytes,
        out: &mut Vec<Bytes>,
    ) -> Result<(), SftpError> {
        if chunk.is_empty() {
            return Ok(());
        }
        // 快路径: 残留缓冲为空时直接从 `chunk` 零拷贝切出所有完整帧 (常见于 32 KiB 读响应和 40 B 写确认).
        if self.buf.is_empty() {
            while chunk.len() >= 4 {
                let frame_len = parse_frame_len(&chunk[..4])?;
                let total = 4 + frame_len;
                if chunk.len() < total {
                    break;
                }
                let mut frame = chunk.split_to(total);
                frame.advance(4);
                out.push(frame);
            }
            if !chunk.is_empty() {
                // 仅在存在跨包半帧时拷贝剩余碎片, 并预留本次完整帧空间避免二次扩容.
                if chunk.len() >= 4 {
                    let frame_len = parse_frame_len(&chunk[..4])?;
                    self.buf.reserve(4 + frame_len);
                }
                self.buf.extend_from_slice(&chunk);
            }
            return Ok(());
        }

        // 慢路径: 跨包分片拼装.
        self.buf.extend_from_slice(&chunk);
        while self.buf.len() >= 4 {
            let frame_len = parse_frame_len(&self.buf[..4])?;
            let total = 4 + frame_len;
            if self.buf.len() < total {
                break;
            }
            let mut frame = self.buf.split_to(total).freeze();
            frame.advance(4);
            out.push(frame);
        }
        if self.buf.is_empty() {
            // `split_to` 留下的空 `BytesMut` 仍可能持有原大块 `KIND_ARC` 引用, 直接替换为零分配空缓冲立刻释放.
            self.buf = BytesMut::new();
        }
        Ok(())
    }
}

fn parse_frame_len(header: &[u8]) -> Result<usize, SftpError> {
    let raw = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if raw == 0 {
        return Err(SftpError::Protocol("收到长度为 0 的空 SFTP 帧".into()));
    }
    if raw > MAX_SFTP_FRAME {
        return Err(SftpError::Protocol(format!(
            "SFTP 帧长度 {raw} 超过安全上限 {MAX_SFTP_FRAME}"
        )));
    }
    Ok(raw)
}

fn checked_u32_len(len: usize, field: &str) -> Result<u32, SftpError> {
    u32::try_from(len)
        .map_err(|_| SftpError::Protocol(format!("SFTP 字段 {field} 长度超出 u32 上限")))
}

fn attrs_encoded_len(attrs: &SftpAttrs) -> usize {
    let mut len = 4; // flags
    if attrs.size.is_some() {
        len += 8;
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        len += 8;
    }
    if attrs.permissions.is_some() {
        len += 4;
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        len += 8;
    }
    len
}

fn put_bytes_string(buf: &mut BytesMut, data: &[u8]) -> Result<(), SftpError> {
    let len = checked_u32_len(data.len(), "string")?;
    buf.put_u32(len);
    buf.put_slice(data);
    Ok(())
}

fn put_attrs(buf: &mut BytesMut, attrs: &SftpAttrs) {
    let mut flags = 0u32;
    if attrs.size.is_some() {
        flags |= SSH_FILEXFER_ATTR_SIZE;
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        flags |= SSH_FILEXFER_ATTR_UIDGID;
    }
    if attrs.permissions.is_some() {
        flags |= SSH_FILEXFER_ATTR_PERMISSIONS;
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        flags |= SSH_FILEXFER_ATTR_ACMODTIME;
    }
    buf.put_u32(flags);
    if let Some(size) = attrs.size {
        buf.put_u64(size);
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        buf.put_u32(attrs.uid.unwrap_or(0));
        buf.put_u32(attrs.gid.unwrap_or(0));
    }
    if let Some(permissions) = attrs.permissions {
        buf.put_u32(permissions);
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        buf.put_u32(attrs.atime.unwrap_or(0));
        buf.put_u32(attrs.mtime.unwrap_or(0));
    }
}

fn encode_frame(
    packet_type: u8,
    request_id: Option<u32>,
    body_extra_len: usize,
    write_body: impl FnOnce(&mut BytesMut) -> Result<(), SftpError>,
) -> Result<Bytes, SftpError> {
    let header_len: usize = 1 + if request_id.is_some() { 4 } else { 0 };
    let body_len = header_len
        .checked_add(body_extra_len)
        .ok_or_else(|| SftpError::Protocol("SFTP 请求帧长度溢出".into()))?;
    let body_len_u32 = checked_u32_len(body_len, "frame")?;
    let mut buf = BytesMut::with_capacity(4 + body_len);
    buf.put_u32(body_len_u32);
    buf.put_u8(packet_type);
    if let Some(id) = request_id {
        buf.put_u32(id);
    }
    write_body(&mut buf)?;
    // 二次核对长度头与实际写入长度一致, 杜绝任何手工计算偏差.
    let actual_body = buf.len() - 4;
    debug_assert_eq!(actual_body, body_len);
    if actual_body != body_len {
        let actual_u32 = checked_u32_len(actual_body, "frame")?;
        buf[..4].copy_from_slice(&actual_u32.to_be_bytes());
    }
    Ok(buf.freeze())
}

fn read_u32(buf: &mut Bytes) -> Result<u32, SftpError> {
    if buf.remaining() < 4 {
        return Err(SftpError::Protocol("SFTP 帧意外截断 (缺少 u32)".into()));
    }
    Ok(buf.get_u32())
}

fn read_u64(buf: &mut Bytes) -> Result<u64, SftpError> {
    if buf.remaining() < 8 {
        return Err(SftpError::Protocol("SFTP 帧意外截断 (缺少 u64)".into()));
    }
    Ok(buf.get_u64())
}

/// 零拷贝读取长度前缀字节串 (`Bytes::split_to`).
fn read_bytes(buf: &mut Bytes) -> Result<Bytes, SftpError> {
    let len = read_u32(buf)? as usize;
    if buf.remaining() < len {
        return Err(SftpError::Protocol(format!(
            "SFTP 字符串声明长度 {len} 超出剩余字节 {}",
            buf.remaining()
        )));
    }
    Ok(buf.split_to(len))
}

/// 对非 UTF-8 文件名/长名/错误信息做安全 lossy 容错解码, 不阻断整个帧解析.
fn read_string_lossy(buf: &mut Bytes) -> Result<String, SftpError> {
    let raw = read_bytes(buf)?;
    Ok(match std::str::from_utf8(&raw) {
        Ok(valid) => valid.to_owned(),
        Err(_) => String::from_utf8_lossy(&raw).into_owned(),
    })
}

fn decode_attrs(buf: &mut Bytes) -> Result<SftpAttrs, SftpError> {
    let flags = read_u32(buf)?;
    let size = if (flags & SSH_FILEXFER_ATTR_SIZE) != 0 {
        Some(read_u64(buf)?)
    } else {
        None
    };
    let (uid, gid) = if (flags & SSH_FILEXFER_ATTR_UIDGID) != 0 {
        (Some(read_u32(buf)?), Some(read_u32(buf)?))
    } else {
        (None, None)
    };
    let permissions = if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0 {
        Some(read_u32(buf)?)
    } else {
        None
    };
    let (atime, mtime) = if (flags & SSH_FILEXFER_ATTR_ACMODTIME) != 0 {
        (Some(read_u32(buf)?), Some(read_u32(buf)?))
    } else {
        (None, None)
    };
    if (flags & SSH_FILEXFER_ATTR_EXTENDED) != 0 {
        let ext_count = read_u32(buf)? as usize;
        // 每对扩展属性至少占 8 B (2 个 u32 长度头), 先校验边界防恶意超大 count 死循环.
        if ext_count > buf.remaining() / 8 {
            return Err(SftpError::Protocol(format!(
                "SFTP ATTRS 扩展属性数 {ext_count} 超出剩余帧长度"
            )));
        }
        for _ in 0..ext_count {
            let _ext_type = read_bytes(buf)?;
            let _ext_data = read_bytes(buf)?;
        }
    }
    Ok(SftpAttrs {
        size,
        uid,
        gid,
        permissions,
        atime,
        mtime,
    })
}

/// 解码 `SSH_FXP_STATUS`: 兼容 v3 完整包、v2 短包 (仅 4 B 状态码) 以及缺 language_tag 的遗留实现.
fn decode_status(mut payload: Bytes) -> Result<(SftpStatusCode, String), SftpError> {
    let code = SftpStatusCode::from_u32(read_u32(&mut payload)?);
    let message = if payload.has_remaining() {
        read_string_lossy(&mut payload)?
    } else {
        String::new()
    };
    if payload.has_remaining() {
        let _lang = read_bytes(&mut payload)?;
    }
    Ok((code, message))
}

fn decode_version(mut frame: Bytes) -> Result<(u32, HashMap<String, String>), SftpError> {
    if !frame.has_remaining() {
        return Err(SftpError::Protocol("握手响应为空帧".into()));
    }
    let packet_type = frame.get_u8();
    if packet_type != SSH_FXP_VERSION {
        return Err(SftpError::Protocol(format!(
            "期望 SSH_FXP_VERSION(2), 实际收到类型 {packet_type}"
        )));
    }
    let version = read_u32(&mut frame)?;
    if version == 0 {
        return Err(SftpError::Protocol("服务端返回无效 SFTP 版本号 0".into()));
    }
    let mut extensions = HashMap::new();
    while frame.has_remaining() {
        let name = read_string_lossy(&mut frame)?;
        let data = read_string_lossy(&mut frame)?;
        extensions.insert(name, data);
    }
    Ok((version, extensions))
}

fn decode_name_entries(mut payload: Bytes) -> Result<Vec<SftpDirEntry>, SftpError> {
    let count = read_u32(&mut payload)? as usize;
    // 每条 NAME 至少含 filename(4) + longname(4) + attrs.flags(4) = 12 B, 先校验再预分配防 OOM.
    if count > payload.remaining() / 12 {
        return Err(SftpError::Protocol(format!(
            "SFTP NAME 条目数 {count} 超出剩余帧长度"
        )));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let filename = read_string_lossy(&mut payload)?;
        let longname = read_string_lossy(&mut payload)?;
        let attrs = decode_attrs(&mut payload)?;
        entries.push(SftpDirEntry {
            filename,
            longname,
            attrs,
        });
    }
    Ok(entries)
}

fn decode_limits_reply(mut payload: Bytes) -> Result<SftpLimits, SftpError> {
    let max_packet_len = read_u64(&mut payload)?;
    let max_read_len = read_u64(&mut payload)?;
    let max_write_len = read_u64(&mut payload)?;
    let open_handles = read_u64(&mut payload)?;
    Ok(SftpLimits {
        max_packet_len,
        max_read_len,
        max_write_len,
        open_handles,
    })
}

fn map_russh_err(err: russh::Error) -> SftpError {
    match err {
        russh::Error::SendError
        | russh::Error::Disconnect
        | russh::Error::HUP
        | russh::Error::WrongChannel => SftpError::Closed,
        russh::Error::ConnectionTimeout
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout => SftpError::Timeout,
        other => SftpError::Io(other.to_string()),
    }
}

// ============================================================================
// 生产零拷贝 RusshSftpV3 客户端
// ============================================================================

struct RawReply {
    packet_type: u8,
    payload: Bytes,
}

enum FrameReader {
    Russh(ChannelReadHalf),
    #[cfg(test)]
    Test(tokio::sync::mpsc::Receiver<ChannelMsg>),
}

impl FrameReader {
    async fn wait(&mut self) -> Option<ChannelMsg> {
        match self {
            Self::Russh(read_half) => read_half.wait().await,
            #[cfg(test)]
            Self::Test(rx) => rx.recv().await,
        }
    }
}

enum FrameWriter {
    Russh(ChannelWriteHalf<client::Msg>),
    #[cfg(test)]
    Test {
        tx: tokio::sync::mpsc::Sender<Bytes>,
        closed_flag: Arc<AtomicBool>,
    },
}

impl FrameWriter {
    async fn write_frame(&self, frame: Bytes) -> Result<(), SftpError> {
        match self {
            Self::Russh(write_half) => write_half.data_bytes(frame).await.map_err(map_russh_err),
            #[cfg(test)]
            Self::Test { tx, .. } => tx.send(frame).await.map_err(|_| SftpError::Closed),
        }
    }

    async fn close(&self) {
        match self {
            Self::Russh(write_half) => {
                let _ = write_half.close().await;
            }
            #[cfg(test)]
            Self::Test { closed_flag, .. } => {
                closed_flag.store(true, Ordering::Release);
            }
        }
    }
}

struct SharedState {
    closed: AtomicBool,
    close_sent: AtomicBool,
    close_tx: watch::Sender<bool>,
    pending: Mutex<HashMap<u32, oneshot::Sender<Result<RawReply, SftpError>>>>,
    pending_writes: AtomicUsize,
    next_id: AtomicU32,
}

impl SharedState {
    fn new() -> Self {
        let (close_tx, _) = watch::channel(false);
        Self {
            closed: AtomicBool::new(false),
            close_sent: AtomicBool::new(false),
            close_tx,
            pending: Mutex::new(HashMap::new()),
            pending_writes: AtomicUsize::new(0),
            next_id: AtomicU32::new(1),
        }
    }

    /// 原子标记关闭、唤醒全部挂起请求并通知读/写协程立刻退出.
    fn shutdown(&self, reason: SftpError) {
        self.closed.store(true, Ordering::SeqCst);
        let waiters = {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let _ = self.close_tx.send(true);
        for (_, tx) in waiters {
            let _ = tx.send(Err(reason.clone()));
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn has_pending_writes(&self) -> bool {
        self.pending_writes.load(Ordering::Acquire) > 0
    }

    async fn send_channel_close_once(&self, writer: &FrameWriter) {
        if !self.close_sent.swap(true, Ordering::AcqRel) {
            let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, writer.close()).await;
        }
    }
}

/// 请求取消/超时清理守卫:
/// 若调用方在消费回包前丢弃 Future, 立即摘除 `pending` 条目并检查 `oneshot` 缓冲中是否已有已落地但未消费的
/// `SSH_FXP_HANDLE`; 若存在则补发 `SSH_FXP_CLOSE` (队列满或已关闭时关闭通道兜底), 彻底消除 `tx.send` 与取消竞态.
struct PendingRequestGuard {
    id: u32,
    shared: Arc<SharedState>,
    orphan_close_tx: mpsc::Sender<Bytes>,
    rx: oneshot::Receiver<Result<RawReply, SftpError>>,
    active: bool,
}

impl PendingRequestGuard {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingRequestGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        {
            let mut guard = self
                .shared
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.remove(&self.id);
        }
        self.rx.close();
        if let Ok(Ok(reply)) = self.rx.try_recv()
            && let Err(err) = enqueue_orphan_handle_close(&self.shared, &self.orphan_close_tx, reply)
        {
            self.shared.shutdown(err);
        }
    }
}

/// 跟踪已发起但尚未由写协程刷入底层通道的常规请求计数:
/// 调用方入队前递增, 入队成功后由写协程接管并在写完后递减, 入队前取消时自动回退.
struct PendingWriteGuard {
    shared: Arc<SharedState>,
    active: bool,
}

impl PendingWriteGuard {
    fn new(shared: Arc<SharedState>) -> Self {
        shared.pending_writes.fetch_add(1, Ordering::AcqRel);
        Self {
            shared,
            active: true,
        }
    }

    fn adopt(shared: Arc<SharedState>) -> Self {
        Self {
            shared,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingWriteGuard {
    fn drop(&mut self) {
        if self.active {
            self.shared.pending_writes.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

use super::telemetry::wait_cancelled as wait_closed;

/// 基于 `russh 0.65.4` `Channel::split()` 的高性能零拷贝 SFTP v3 客户端.
///
/// 并发与背压设计:
/// - 每条通道配备 1 个后台读分发任务, 直接从 `ChannelReadHalf::wait()` 增量重组并按 `request_id` 投递 `oneshot`;
///   若 `open`/`opendir` 的调用方已超时或取消, 读任务收到迟到 `SSH_FXP_HANDLE` 时会自动补发 `SSH_FXP_CLOSE`.
/// - 写路径由独立后台写协程通过有界通道串行刷入 `ChannelWriteHalf::data_bytes`:
///   调用方取消或丢弃 Future 仅从有界队列/等待表中退出, 永不撕裂正在发送的多包 SFTP 帧, 也不误杀健康会话.
pub struct RusshSftpV3 {
    writer: Arc<FrameWriter>,
    write_tx: mpsc::Sender<Bytes>,
    orphan_close_tx: mpsc::Sender<Bytes>,
    shared: Arc<SharedState>,
    server_version: u32,
    extensions: HashMap<String, String>,
    limits: SftpLimits,
    has_posix_rename: bool,
    has_limits_extension: bool,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
}

fn append_handshake_stderr(buf: &mut Vec<u8>, data: &[u8]) {
    const MAX_STDERR: usize = 512;
    let room = MAX_STDERR.saturating_sub(buf.len());
    if room > 0 {
        buf.extend_from_slice(&data[..data.len().min(room)]);
    }
}

// 仅当握手期间尚未收到任何 SFTP 数据字节且满足以下任一明确缺失条件时, 才归类为未安装 SFTP 服务:
// 1. 远端退出码为 POSIX 命令不可执行/不存在 (126/127);
// 2. 远端非零退出且 stderr 同时提及 sftp 与二进制缺失措辞 (not found / no such file / cannot execute / does not exist),
//    或明确返回 subsystem request failed.
// 普通网络断连、资源耗尽 (如 "sftp-server: Too many open files") 或无关路径缺失仍严格归类为 SftpError::Closed 保留重试.
fn classify_handshake_close(
    received_any_data: bool,
    exit_status: Option<u32>,
    stderr_buf: &[u8],
) -> SftpError {
    if !received_any_data {
        let missing_code = matches!(exit_status, Some(126 | 127));
        let missing_stderr = exit_status.is_some_and(|c| c != 0) && {
            let lower = String::from_utf8_lossy(stderr_buf).to_ascii_lowercase();
            let missing_phrase = lower.contains("not found")
                || lower.contains("no such file")
                || lower.contains("cannot execute")
                || lower.contains("does not exist");
            (lower.contains("sftp") && missing_phrase)
                || lower.contains("subsystem request failed")
        };
        if missing_code || missing_stderr {
            return SftpError::SubsystemUnavailable(
                "服务器未安装 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)".into(),
            );
        }
    }
    SftpError::Closed
}

impl RusshSftpV3 {
    /// 在已启动 `"sftp"` 子系统的 SSH 通道上执行 SFTP v3 握手与 `limits@openssh.com` 探测.
    pub async fn new(channel: Channel<client::Msg>) -> Result<Self, SftpError> {
        Self::new_with_timeout(channel, DEFAULT_HANDSHAKE_TIMEOUT).await
    }

    /// 带自定义握手超时的构造入口.
    pub async fn new_with_timeout(
        channel: Channel<client::Msg>,
        handshake_timeout: Duration,
    ) -> Result<Self, SftpError> {
        let (read_half, write_half) = channel.split();
        Self::init_from_parts(
            FrameReader::Russh(read_half),
            FrameWriter::Russh(write_half),
            handshake_timeout,
        )
        .await
    }

    /// 在新打开的 SSH session 通道上请求启动 `"sftp"` 子系统, 确认成功后完成 SFTP v3 握手.
    pub async fn start_on_channel(
        mut channel: Channel<client::Msg>,
        timeout: Duration,
    ) -> Result<Self, SftpError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let subsys_res = tokio::time::timeout_at(deadline, async {
            channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(map_russh_err)?;
            let mut exit_status = None;
            let mut stderr_buf = Vec::new();
            let mut eof_deadline: Option<tokio::time::Instant> = None;
            let eof_grace = (timeout / 4).min(Duration::from_millis(300));
            loop {
                let msg = if let Some(grace_until) = eof_deadline {
                    let left = grace_until.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        return Err(classify_handshake_close(false, exit_status, &stderr_buf));
                    }
                    match tokio::time::timeout(left, channel.wait()).await {
                        Ok(m) => m,
                        Err(_) => {
                            return Err(classify_handshake_close(false, exit_status, &stderr_buf));
                        }
                    }
                } else {
                    channel.wait().await
                };
                match msg {
                    Some(ChannelMsg::Success) => return Ok(()),
                    Some(ChannelMsg::Failure) => {
                        return Err(SftpError::SubsystemUnavailable(
                            "服务器未启用 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)"
                                .into(),
                        ));
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        append_handshake_stderr(&mut stderr_buf, &data);
                    }
                    Some(ChannelMsg::ExitStatus { exit_status: code }) => {
                        exit_status = Some(code);
                    }
                    Some(ChannelMsg::Eof) => {
                        eof_deadline.get_or_insert_with(|| tokio::time::Instant::now() + eof_grace);
                    }
                    Some(ChannelMsg::Close) | None => {
                        return Err(classify_handshake_close(false, exit_status, &stderr_buf));
                    }
                    Some(_) => {}
                }
            }
        })
        .await;
        match subsys_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                return Err(err);
            }
            Err(_) => {
                let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
                return Err(SftpError::Timeout);
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, channel.close()).await;
            return Err(SftpError::Timeout);
        }
        Self::new_with_timeout(channel, remaining).await
    }

    async fn init_from_parts(
        mut reader: FrameReader,
        writer: FrameWriter,
        handshake_timeout: Duration,
    ) -> Result<Self, SftpError> {
        let init_frame = encode_frame(SSH_FXP_INIT, None, 4, |buf| {
            buf.put_u32(SFTP_PROTOCOL_VERSION);
            Ok(())
        })?;

        let mut decoder = FrameDecoder::new();
        let mut initial_frames = Vec::new();
        let eof_grace = (handshake_timeout / 4).min(Duration::from_millis(300));

        let handshake_res = tokio::time::timeout(handshake_timeout, async {
            let mut received_any_data = false;
            let mut exit_status = None;
            let mut stderr_buf = Vec::new();
            let mut eof_deadline: Option<tokio::time::Instant> = None;
            if let Err(err) = writer.write_frame(init_frame).await {
                if matches!(err, SftpError::Closed) {
                    // 远端可能因缺少 sftp-server 在收到 SSH_FXP_INIT 前即关闭通道, 短暂排空读端以捕获退出码与 stderr.
                    let drain_deadline = tokio::time::Instant::now() + eof_grace;
                    loop {
                        let left = drain_deadline
                            .saturating_duration_since(tokio::time::Instant::now());
                        if left.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(left, reader.wait()).await {
                            Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                                append_handshake_stderr(&mut stderr_buf, &data);
                            }
                            Ok(Some(ChannelMsg::ExitStatus { exit_status: code })) => {
                                exit_status = Some(code);
                            }
                            Ok(Some(ChannelMsg::Data { data })) => {
                                if !data.is_empty() {
                                    received_any_data = true;
                                }
                            }
                            Ok(Some(ChannelMsg::Close) | None) | Err(_) => break,
                            Ok(Some(_)) => {}
                        }
                    }
                    return Err(classify_handshake_close(
                        received_any_data,
                        exit_status,
                        &stderr_buf,
                    ));
                }
                return Err(err);
            }
            loop {
                if !initial_frames.is_empty() {
                    let version_frame = initial_frames.remove(0);
                    return decode_version(version_frame);
                }
                let msg = if let Some(grace_until) = eof_deadline {
                    let left = grace_until.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        return Err(classify_handshake_close(
                            received_any_data,
                            exit_status,
                            &stderr_buf,
                        ));
                    }
                    match tokio::time::timeout(left, reader.wait()).await {
                        Ok(m) => m,
                        Err(_) => {
                            return Err(classify_handshake_close(
                                received_any_data,
                                exit_status,
                                &stderr_buf,
                            ));
                        }
                    }
                } else {
                    reader.wait().await
                };
                match msg {
                    Some(ChannelMsg::Data { data }) => {
                        if !data.is_empty() {
                            received_any_data = true;
                        }
                        decoder.push_and_drain(data, &mut initial_frames)?;
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        append_handshake_stderr(&mut stderr_buf, &data);
                    }
                    Some(ChannelMsg::ExitStatus { exit_status: code }) => {
                        exit_status = Some(code);
                    }
                    Some(ChannelMsg::Eof) => {
                        eof_deadline.get_or_insert_with(|| tokio::time::Instant::now() + eof_grace);
                    }
                    Some(ChannelMsg::Close) | None => {
                        return Err(classify_handshake_close(
                            received_any_data,
                            exit_status,
                            &stderr_buf,
                        ));
                    }
                    Some(_) => {}
                }
            }
        })
        .await;

        let (server_version, extensions) = match handshake_res {
            Ok(Ok(parsed)) => parsed,
            Ok(Err(err)) => {
                let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, writer.close()).await;
                return Err(err);
            }
            Err(_) => {
                let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, writer.close()).await;
                return Err(SftpError::Timeout);
            }
        };

        let has_posix_rename = extensions
            .get(EXT_POSIX_RENAME)
            .is_some_and(|v| v == "1");
        let has_limits_extension = extensions.contains_key(EXT_LIMITS);

        let writer = Arc::new(writer);
        let shared = Arc::new(SharedState::new());
        let (write_tx, write_rx) = mpsc::channel(SFTP_WRITE_QUEUE_CAP);
        let (orphan_close_tx, orphan_close_rx) = mpsc::channel(SFTP_ORPHAN_CLOSE_QUEUE_CAP);

        let reader_task = spawn_reader_task(
            reader,
            writer.clone(),
            shared.clone(),
            orphan_close_tx.clone(),
            decoder,
            initial_frames,
        );
        let writer_task = spawn_writer_task(write_rx, orphan_close_rx, writer.clone(), shared.clone());

        let mut client = Self {
            writer,
            write_tx,
            orphan_close_tx,
            shared,
            server_version,
            extensions,
            limits: SftpLimits::conservative_default(),
            has_posix_rename,
            has_limits_extension,
            reader_task: Mutex::new(Some(reader_task)),
            writer_task: Mutex::new(Some(writer_task)),
        };

        // 服务端通告 limits@openssh.com 时在初始化内顺带探测一次:
        // 仅当服务端明确业务状态拒绝或探针发包已完成、仅等回包超时且底层通道仍健康时静默回落保守默认值;
        // 遇通道断连、协议错包或写帧本身卡死阻塞至超时时立即清理并向上报错, 避免向缓存返回死客户端.
        if has_limits_extension {
            let probe_timeout = handshake_timeout.min(DEFAULT_LIMITS_TIMEOUT);
            match tokio::time::timeout(probe_timeout, client.query_limits()).await {
                Ok(Ok(limits)) => {
                    client.limits = limits;
                }
                Ok(Err(err)) if err.is_definite() => {
                    if client.is_closed() {
                        let _ = client.close().await;
                        return Err(SftpError::Closed);
                    }
                }
                Err(_) => {
                    if client.is_closed() || client.shared.has_pending_writes() {
                        let _ = client.close().await;
                        return Err(SftpError::Closed);
                    }
                }
                Ok(Err(err)) => {
                    let _ = client.close().await;
                    return Err(err);
                }
            }
        }

        Ok(client)
    }

    pub fn server_version(&self) -> u32 {
        self.server_version
    }

    pub fn extensions(&self) -> &HashMap<String, String> {
        &self.extensions
    }

    pub fn has_limits_extension(&self) -> bool {
        self.has_limits_extension
    }

    async fn query_limits(&self) -> Result<SftpLimits, SftpError> {
        let reply = self
            .send_request(SSH_FXP_EXTENDED, 4 + EXT_LIMITS.len(), |buf| {
                put_bytes_string(buf, EXT_LIMITS.as_bytes())
            })
            .await?;
        match reply.packet_type {
            SSH_FXP_EXTENDED_REPLY => decode_limits_reply(reply.payload),
            SSH_FXP_STATUS => {
                let (code, message) = decode_status(reply.payload)?;
                if code == SftpStatusCode::Ok {
                    Err(SftpError::Protocol(
                        "limits@openssh.com 返回了意外的 STATUS(Ok)".into(),
                    ))
                } else {
                    Err(SftpError::status(code, message))
                }
            }
            other => Err(SftpError::Protocol(format!(
                "limits@openssh.com 收到意外报文类型 {other}"
            ))),
        }
    }

    async fn send_request(
        &self,
        packet_type: u8,
        body_extra_len: usize,
        write_body: impl FnOnce(&mut BytesMut) -> Result<(), SftpError>,
    ) -> Result<RawReply, SftpError> {
        let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode_frame(packet_type, Some(id), body_extra_len, write_body)?;
        let (tx, rx) = oneshot::channel();

        // 在 pending 锁内检查 closed 并注册, 与 SharedState::shutdown 构成无竞态全序, 杜绝孤儿挂起.
        {
            let mut pending = self
                .shared
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if self.shared.closed.load(Ordering::SeqCst) {
                return Err(SftpError::Closed);
            }
            pending.insert(id, tx);
        }
        let mut pending_guard = PendingRequestGuard {
            id,
            shared: self.shared.clone(),
            orphan_close_tx: self.orphan_close_tx.clone(),
            rx,
            active: true,
        };

        let mut close_rx = self.shared.close_tx.subscribe();
        let mut write_guard = PendingWriteGuard::new(self.shared.clone());
        let enqueue_res = tokio::select! {
            biased;
            _ = wait_closed(&mut close_rx) => Err(()),
            res = self.write_tx.send(frame) => res.map_err(|_| ()),
        };
        if enqueue_res.is_err() {
            // 若通道已由读/写协程因具体错误关闭, 优先透出原始错误而非笼统的 Closed.
            return match pending_guard.rx.try_recv() {
                Ok(Err(err)) => {
                    pending_guard.disarm();
                    Err(err)
                }
                _ => Err(SftpError::Closed),
            };
        }
        write_guard.disarm();

        match (&mut pending_guard.rx).await {
            Ok(Ok(reply)) => {
                pending_guard.disarm();
                Ok(reply)
            }
            Ok(Err(err)) => {
                pending_guard.disarm();
                Err(err)
            }
            Err(_) => Err(SftpError::Closed),
        }
    }

    async fn expect_status_ok(
        &self,
        packet_type: u8,
        body_extra_len: usize,
        write_body: impl FnOnce(&mut BytesMut) -> Result<(), SftpError>,
    ) -> Result<(), SftpError> {
        let reply = self
            .send_request(packet_type, body_extra_len, write_body)
            .await?;
        expect_status_ok_reply(reply)
    }

    async fn expect_handle(
        &self,
        packet_type: u8,
        body_extra_len: usize,
        write_body: impl FnOnce(&mut BytesMut) -> Result<(), SftpError>,
    ) -> Result<SftpHandle, SftpError> {
        let reply = self
            .send_request(packet_type, body_extra_len, write_body)
            .await?;
        match reply.packet_type {
            SSH_FXP_HANDLE => {
                let mut payload = reply.payload;
                let raw_handle = read_bytes(&mut payload)?;
                Ok(SftpHandle(raw_handle))
            }
            SSH_FXP_STATUS => Err(unexpected_status_error(reply.payload, "HANDLE")),
            other => Err(SftpError::Protocol(format!(
                "期望 SSH_FXP_HANDLE, 实际收到类型 {other}"
            ))),
        }
    }

    async fn expect_attrs(
        &self,
        packet_type: u8,
        body_extra_len: usize,
        write_body: impl FnOnce(&mut BytesMut) -> Result<(), SftpError>,
    ) -> Result<SftpAttrs, SftpError> {
        let reply = self
            .send_request(packet_type, body_extra_len, write_body)
            .await?;
        match reply.packet_type {
            SSH_FXP_ATTRS => {
                let mut payload = reply.payload;
                decode_attrs(&mut payload)
            }
            SSH_FXP_STATUS => Err(unexpected_status_error(reply.payload, "ATTRS")),
            other => Err(SftpError::Protocol(format!(
                "期望 SSH_FXP_ATTRS, 实际收到类型 {other}"
            ))),
        }
    }

    async fn expect_single_name(
        &self,
        packet_type: u8,
        body_extra_len: usize,
        write_body: impl FnOnce(&mut BytesMut) -> Result<(), SftpError>,
    ) -> Result<String, SftpError> {
        let reply = self
            .send_request(packet_type, body_extra_len, write_body)
            .await?;
        match reply.packet_type {
            SSH_FXP_NAME => {
                let entries = decode_name_entries(reply.payload)?;
                entries
                    .into_iter()
                    .next()
                    .map(|e| e.filename)
                    .ok_or_else(|| SftpError::Protocol("SSH_FXP_NAME 未返回路径条目".into()))
            }
            SSH_FXP_STATUS => Err(unexpected_status_error(reply.payload, "NAME")),
            other => Err(SftpError::Protocol(format!(
                "期望 SSH_FXP_NAME, 实际收到类型 {other}"
            ))),
        }
    }
}

fn expect_status_ok_reply(reply: RawReply) -> Result<(), SftpError> {
    match reply.packet_type {
        SSH_FXP_STATUS => {
            let (code, message) = decode_status(reply.payload)?;
            if code == SftpStatusCode::Ok {
                Ok(())
            } else {
                Err(SftpError::status(code, message))
            }
        }
        other => Err(SftpError::Protocol(format!(
            "期望 SSH_FXP_STATUS, 实际收到类型 {other}"
        ))),
    }
}

fn unexpected_status_error(payload: Bytes, expected: &str) -> SftpError {
    match decode_status(payload) {
        Ok((SftpStatusCode::Ok, _)) => {
            SftpError::Protocol(format!("期望 SSH_FXP_{expected}, 却收到 STATUS(Ok)"))
        }
        Ok((code, message)) => SftpError::status(code, message),
        Err(err) => err,
    }
}

fn enqueue_orphan_handle_close(
    shared: &SharedState,
    orphan_close_tx: &mpsc::Sender<Bytes>,
    mut reply: RawReply,
) -> Result<(), SftpError> {
    if reply.packet_type != SSH_FXP_HANDLE {
        return Ok(());
    }
    // open/opendir 调用方已超时或取消, 但服务端返回了有效句柄:
    // 通过高优先级队列补发 SSH_FXP_CLOSE 归还远端 FD; 队列满或已关闭时主动关通道兜底.
    let raw_handle = read_bytes(&mut reply.payload)?;
    let close_id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let close_frame =
        encode_frame(SSH_FXP_CLOSE, Some(close_id), 4 + raw_handle.len(), |buf| {
            put_bytes_string(buf, raw_handle.as_ref())
        })?;
    if orphan_close_tx.try_send(close_frame).is_err() {
        return Err(SftpError::Closed);
    }
    Ok(())
}

fn dispatch_reply_frame(
    shared: &SharedState,
    orphan_close_tx: &mpsc::Sender<Bytes>,
    mut frame: Bytes,
) -> Result<(), SftpError> {
    if frame.remaining() < 5 {
        return Err(SftpError::Protocol(format!(
            "SFTP 响应帧过短 ({} B < 5 B)",
            frame.remaining()
        )));
    }
    let packet_type = frame.get_u8();
    let request_id = frame.get_u32();
    let waiter = {
        let mut pending = shared
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.remove(&request_id)
    };
    let reply = RawReply {
        packet_type,
        payload: frame,
    };
    let orphaned = match waiter {
        Some(tx) => match tx.send(Ok(reply)) {
            Ok(()) => None,
            Err(Ok(unclaimed)) => Some(unclaimed),
            Err(Err(_)) => None,
        },
        None => Some(reply),
    };
    if let Some(unclaimed) = orphaned {
        enqueue_orphan_handle_close(shared, orphan_close_tx, unclaimed)?;
    }
    Ok(())
}

fn spawn_writer_task(
    mut write_rx: mpsc::Receiver<Bytes>,
    mut orphan_close_rx: mpsc::Receiver<Bytes>,
    writer: Arc<FrameWriter>,
    shared: Arc<SharedState>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut close_rx = shared.close_tx.subscribe();
        let mut orphan_open = true;
        loop {
            if shared.is_closed() {
                break;
            }
            enum OutboundFrame {
                OrphanClose(Bytes),
                Request(Bytes),
            }
            let next = tokio::select! {
                biased;
                _ = wait_closed(&mut close_rx) => break,
                maybe = orphan_close_rx.recv(), if orphan_open => match maybe {
                    Some(frame) => OutboundFrame::OrphanClose(frame),
                    None => {
                        orphan_open = false;
                        continue;
                    }
                },
                maybe = write_rx.recv() => match maybe {
                    Some(frame) => OutboundFrame::Request(frame),
                    None => break,
                },
            };
            let (frame, pending_guard) = match next {
                OutboundFrame::OrphanClose(frame) => (frame, None),
                OutboundFrame::Request(frame) => {
                    (frame, Some(PendingWriteGuard::adopt(shared.clone())))
                }
            };
            let write_res = tokio::select! {
                biased;
                _ = wait_closed(&mut close_rx) => Err(SftpError::Closed),
                res = writer.write_frame(frame) => res,
            };
            drop(pending_guard);
            if let Err(err) = write_res {
                shared.shutdown(err);
                break;
            }
        }
        shared.send_channel_close_once(&writer).await;
    })
}

fn spawn_reader_task(
    mut reader: FrameReader,
    writer: Arc<FrameWriter>,
    shared: Arc<SharedState>,
    orphan_close_tx: mpsc::Sender<Bytes>,
    mut decoder: FrameDecoder,
    initial_frames: Vec<Bytes>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut close_rx = shared.close_tx.subscribe();
        let mut frames = initial_frames;
        let mut exit_error = SftpError::Closed;

        // 优先派发握手阶段粘包附带的帧 (若存在).
        for frame in frames.drain(..) {
            if let Err(err) = dispatch_reply_frame(&shared, &orphan_close_tx, frame) {
                exit_error = err;
                shared.shutdown(exit_error);
                drop(reader);
                shared.send_channel_close_once(&writer).await;
                return;
            }
        }

        loop {
            if shared.is_closed() {
                break;
            }
            let msg = tokio::select! {
                biased;
                _ = wait_closed(&mut close_rx) => break,
                msg = reader.wait() => msg,
            };
            match msg {
                Some(ChannelMsg::Data { data }) => {
                    if let Err(err) = decoder.push_and_drain(data, &mut frames) {
                        exit_error = err;
                        break;
                    }
                    let mut proto_err = None;
                    for frame in frames.drain(..) {
                        if let Err(err) = dispatch_reply_frame(&shared, &orphan_close_tx, frame) {
                            proto_err = Some(err);
                            break;
                        }
                    }
                    if let Some(err) = proto_err {
                        exit_error = err;
                        break;
                    }
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                // 忽略服务端 stderr (ExtendedData) 及窗口调整/退出码等非数据消息, 不中断会话.
                Some(_) => {}
            }
        }

        // 先释放读半部再唤醒所有在途请求, 最后礼貌发送 ChannelMsg::Close 归还服务端 MaxSessions 槽位.
        drop(reader);
        shared.shutdown(exit_error);
        shared.send_channel_close_once(&writer).await;
    })
}

impl Drop for RusshSftpV3 {
    fn drop(&mut self) {
        // 触发读/写任务优雅退出并释放通道半部与发送 ChannelMsg::Close; 不强行 abort 以保留关通道收尾.
        self.shared.shutdown(SftpError::Closed);
        let _ = self
            .reader_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let _ = self
            .writer_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

impl SftpClient for RusshSftpV3 {
    fn limits(&self) -> SftpLimits {
        self.limits
    }

    fn has_posix_rename(&self) -> bool {
        self.has_posix_rename
    }

    fn open<'a>(
        &'a self,
        path: &'a str,
        flags: SftpOpenFlags,
        attrs: SftpAttrs,
    ) -> SftpFuture<'a, SftpHandle> {
        Box::pin(async move {
            let extra = 4 + path.len() + 4 + attrs_encoded_len(&attrs);
            self.expect_handle(SSH_FXP_OPEN, extra, |buf| {
                put_bytes_string(buf, path.as_bytes())?;
                buf.put_u32(flags.bits());
                put_attrs(buf, &attrs);
                Ok(())
            })
            .await
        })
    }

    fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            self.expect_status_ok(SSH_FXP_CLOSE, 4 + handle.len(), |buf| {
                put_bytes_string(buf, handle.as_bytes())
            })
            .await
        })
    }

    fn read<'a>(&'a self, handle: &'a SftpHandle, offset: u64, len: u32) -> SftpFuture<'a, Bytes> {
        Box::pin(async move {
            if self.is_closed() {
                return Err(SftpError::Closed);
            }
            if len == 0 {
                return Ok(Bytes::new());
            }
            let reply = self
                .send_request(SSH_FXP_READ, 4 + handle.len() + 8 + 4, |buf| {
                    put_bytes_string(buf, handle.as_bytes())?;
                    buf.put_u64(offset);
                    buf.put_u32(len);
                    Ok(())
                })
                .await?;
            match reply.packet_type {
                SSH_FXP_DATA => {
                    let mut payload = reply.payload;
                    read_bytes(&mut payload)
                }
                SSH_FXP_STATUS => {
                    let (code, message) = decode_status(reply.payload)?;
                    if code == SftpStatusCode::Eof {
                        Ok(Bytes::new())
                    } else if code == SftpStatusCode::Ok {
                        Err(SftpError::Protocol(
                            "期望 SSH_FXP_DATA, 却收到 STATUS(Ok)".into(),
                        ))
                    } else {
                        Err(SftpError::status(code, message))
                    }
                }
                other => Err(SftpError::Protocol(format!(
                    "期望 SSH_FXP_DATA, 实际收到类型 {other}"
                ))),
            }
        })
    }

    fn write<'a>(&'a self, handle: &'a SftpHandle, offset: u64, data: Bytes) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            let extra = 4 + handle.len() + 8 + 4 + data.len();
            self.expect_status_ok(SSH_FXP_WRITE, extra, |buf| {
                put_bytes_string(buf, handle.as_bytes())?;
                buf.put_u64(offset);
                put_bytes_string(buf, data.as_ref())
            })
            .await
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
        Box::pin(async move {
            self.expect_attrs(SSH_FXP_STAT, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
        Box::pin(async move {
            self.expect_attrs(SSH_FXP_LSTAT, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
        Box::pin(async move {
            self.expect_attrs(SSH_FXP_FSTAT, 4 + handle.len(), |buf| {
                put_bytes_string(buf, handle.as_bytes())
            })
            .await
        })
    }

    fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            let extra = 4 + path.len() + attrs_encoded_len(&attrs);
            self.expect_status_ok(SSH_FXP_SETSTAT, extra, |buf| {
                put_bytes_string(buf, path.as_bytes())?;
                put_attrs(buf, &attrs);
                Ok(())
            })
            .await
        })
    }

    fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            let extra = 4 + handle.len() + attrs_encoded_len(&attrs);
            self.expect_status_ok(SSH_FXP_FSETSTAT, extra, |buf| {
                put_bytes_string(buf, handle.as_bytes())?;
                put_attrs(buf, &attrs);
                Ok(())
            })
            .await
        })
    }

    fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
        Box::pin(async move {
            self.expect_handle(SSH_FXP_OPENDIR, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
        Box::pin(async move {
            let reply = self
                .send_request(SSH_FXP_READDIR, 4 + handle.len(), |buf| {
                    put_bytes_string(buf, handle.as_bytes())
                })
                .await?;
            match reply.packet_type {
                SSH_FXP_NAME => decode_name_entries(reply.payload),
                SSH_FXP_STATUS => {
                    let (code, message) = decode_status(reply.payload)?;
                    if code == SftpStatusCode::Eof {
                        Ok(Vec::new())
                    } else if code == SftpStatusCode::Ok {
                        Err(SftpError::Protocol(
                            "期望 SSH_FXP_NAME, 却收到 STATUS(Ok)".into(),
                        ))
                    } else {
                        Err(SftpError::status(code, message))
                    }
                }
                other => Err(SftpError::Protocol(format!(
                    "期望 SSH_FXP_NAME, 实际收到类型 {other}"
                ))),
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            let extra = 4 + path.len() + attrs_encoded_len(&attrs);
            self.expect_status_ok(SSH_FXP_MKDIR, extra, |buf| {
                put_bytes_string(buf, path.as_bytes())?;
                put_attrs(buf, &attrs);
                Ok(())
            })
            .await
        })
    }

    fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            self.expect_status_ok(SSH_FXP_RMDIR, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            self.expect_status_ok(SSH_FXP_REMOVE, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            let extra = 4 + old_path.len() + 4 + new_path.len();
            self.expect_status_ok(SSH_FXP_RENAME, extra, |buf| {
                put_bytes_string(buf, old_path.as_bytes())?;
                put_bytes_string(buf, new_path.as_bytes())
            })
            .await
        })
    }

    fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            if !self.has_posix_rename {
                return Err(SftpError::status(
                    SftpStatusCode::OpUnsupported,
                    "服务端未通告 posix-rename@openssh.com",
                ));
            }
            let extra = 4 + EXT_POSIX_RENAME.len() + 4 + old_path.len() + 4 + new_path.len();
            self.expect_status_ok(SSH_FXP_EXTENDED, extra, |buf| {
                put_bytes_string(buf, EXT_POSIX_RENAME.as_bytes())?;
                put_bytes_string(buf, old_path.as_bytes())?;
                put_bytes_string(buf, new_path.as_bytes())
            })
            .await
        })
    }

    fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
        Box::pin(async move {
            self.expect_single_name(SSH_FXP_REALPATH, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
        Box::pin(async move {
            self.expect_single_name(SSH_FXP_READLINK, 4 + path.len(), |buf| {
                put_bytes_string(buf, path.as_bytes())
            })
            .await
        })
    }

    fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            let extra = 4 + link_path.len() + 4 + target_path.len();
            self.expect_status_ok(SSH_FXP_SYMLINK, extra, |buf| {
                put_bytes_string(buf, link_path.as_bytes())?;
                put_bytes_string(buf, target_path.as_bytes())
            })
            .await
        })
    }

    fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    fn abort(&self) {
        self.shared.shutdown(SftpError::Closed);
    }

    fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
        Box::pin(async move {
            self.shared.shutdown(SftpError::Closed);
            self.shared.send_channel_close_once(&self.writer).await;
            let reader = self
                .reader_task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let writer = self
                .writer_task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, async {
                if let Some(task) = reader {
                    let _ = task.await;
                }
                if let Some(task) = writer {
                    let _ = task.await;
                }
            })
            .await;
            Ok(())
        })
    }
}

// ============================================================================
// 测试共享替身 MockSftp (供 pool/pipeline/resume/directory 单测共用)
// ============================================================================

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::{
        collections::{BTreeMap, VecDeque},
        sync::atomic::{AtomicU64, AtomicUsize},
    };

    /// 可按操作类型定向注入故障的枚举键.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum MockOpKind {
        Open,
        CloseHandle,
        Read,
        Write,
        Stat,
        Lstat,
        Fstat,
        Setstat,
        Fsetstat,
        Opendir,
        Readdir,
        Mkdir,
        Rmdir,
        Remove,
        Rename,
        PosixRename,
        Realpath,
        Readlink,
        Symlink,
    }

    /// `MockSftp` 操作计数快照.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct MockOpCounts {
        pub opens: usize,
        pub closes: usize,
        pub reads: usize,
        pub writes: usize,
        pub bytes_read: u64,
        pub bytes_written: u64,
        pub stats: usize,
        pub lstats: usize,
        pub fstats: usize,
        pub setstats: usize,
        pub fsetstats: usize,
        pub opendirs: usize,
        pub readdirs: usize,
        pub mkdirs: usize,
        pub rmdirs: usize,
        pub removes: usize,
        pub renames: usize,
        pub posix_renames: usize,
        pub realpaths: usize,
        pub readlinks: usize,
        pub symlinks: usize,
    }

    /// `MockSftp` 行为配置与故障注入参数.
    #[derive(Clone, Debug)]
    pub struct MockSftpConfig {
        pub limits: SftpLimits,
        pub posix_rename: bool,
        pub delay: Duration,
        pub read_delay: Duration,
        pub write_delay: Duration,
        /// 若设置, 单次 `read` 最多返回该字节数, 用于模拟服务端短读.
        pub max_read_chunk: Option<usize>,
        /// 单次 `readdir` 最多返回的条目数, 用于覆盖多页遍历与 EOF.
        pub readdir_page_size: usize,
        /// 模拟不返回 mtime 的非标网关.
        pub omit_mtime: bool,
        /// 模拟不返回 Unix 权限位的对象存储网关.
        pub omit_permissions: bool,
        /// 单连接允许同时打开的目录句柄上限, 超出返回 `Failure` 触发降并发测试.
        pub max_open_dir_handles: Option<usize>,
        /// `readdir` 是否包含 `.` 和 `..` 伪条目 (默认 false, 开启可测试过滤逻辑).
        pub include_dot_entries: bool,
    }

    impl Default for MockSftpConfig {
        fn default() -> Self {
            Self {
                limits: SftpLimits {
                    max_packet_len: 262_144,
                    max_read_len: 261_120,
                    max_write_len: 261_120,
                    open_handles: 1024,
                },
                posix_rename: true,
                delay: Duration::ZERO,
                read_delay: Duration::ZERO,
                write_delay: Duration::ZERO,
                max_read_chunk: None,
                readdir_page_size: 64,
                omit_mtime: false,
                omit_permissions: false,
                max_open_dir_handles: None,
                include_dot_entries: false,
            }
        }
    }

    #[derive(Clone, Debug)]
    struct MockInode {
        data: Vec<u8>,
        attrs: SftpAttrs,
    }

    #[derive(Clone, Debug)]
    enum MockNode {
        File(Arc<Mutex<MockInode>>),
        Dir { attrs: SftpAttrs },
        Symlink { target: String, attrs: SftpAttrs },
    }

    struct OpenFileHandle {
        path: String,
        flags: SftpOpenFlags,
        /// 指向共享 inode 或 (故障注入模式下) 隔离的私有写入缓冲.
        inode: Arc<Mutex<MockInode>>,
        isolated: bool,
    }

    struct OpenDirHandle {
        entries: Vec<SftpDirEntry>,
        cursor: usize,
    }

    /// 跨多连接共享的内存虚拟文件系统.
    ///
    /// - 默认模拟 POSIX OpenSSH: 同路径多次 `OPEN(WRITE)` 共享同一 `Arc<Mutex<MockInode>>`,
    ///   连接 1 的写入对连接 0 的 `fstat` 立即立即可见.
    /// - 打开 `set_isolate_concurrent_writers(true)` 后模拟云对象存储 SFTP 网关:
    ///   并发第二写句柄落入独立私有缓冲并在关闭时覆写目标, 使连接 0 的 `fstat` 探针发现长度不可见并降级单流.
    pub struct MockFs {
        nodes: BTreeMap<String, MockNode>,
        file_handles: HashMap<Bytes, OpenFileHandle>,
        dir_handles: HashMap<Bytes, OpenDirHandle>,
        next_handle_id: u64,
        clock_mtime: u32,
        /// 若为 true, 当同一路径已有活跃写句柄时, 新打开的写句柄使用独立缓冲 (不共享 inode).
        pub isolate_concurrent_writers: bool,
        /// 若设置, 当同一路径已有活跃写句柄时, 新的写 `open` 直接返回该状态码拒绝 (模拟并发写拒连).
        pub fail_concurrent_writer_open: Option<SftpStatusCode>,
        /// 记录每次写入 `(path, offset, len)` 以便核验并发分片写入覆盖情况.
        pub write_records: Vec<(String, u64, usize)>,
    }

    impl Default for MockFs {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MockFs {
        pub fn new() -> Self {
            let mut nodes = BTreeMap::new();
            nodes.insert(
                "/".into(),
                MockNode::Dir {
                    attrs: default_dir_attrs(1_700_000_000),
                },
            );
            Self {
                nodes,
                file_handles: HashMap::new(),
                dir_handles: HashMap::new(),
                next_handle_id: 1,
                clock_mtime: 1_700_000_001,
                isolate_concurrent_writers: false,
                fail_concurrent_writer_open: None,
                write_records: Vec::new(),
            }
        }

        pub fn shared() -> Arc<Mutex<Self>> {
            Arc::new(Mutex::new(Self::new()))
        }

        pub fn set_isolate_concurrent_writers(&mut self, isolate: bool) {
            self.isolate_concurrent_writers = isolate;
        }

        pub fn set_fail_concurrent_writer_open(&mut self, code: Option<SftpStatusCode>) {
            self.fail_concurrent_writer_open = code;
        }

        pub fn mkdir_all(&mut self, path: &str) {
            let norm = normalize_mock_path(path);
            let mut cur = String::new();
            for seg in norm.split('/').filter(|s| !s.is_empty()) {
                cur.push('/');
                cur.push_str(seg);
                self.nodes.entry(cur.clone()).or_insert_with(|| MockNode::Dir {
                    attrs: default_dir_attrs(self.clock_mtime),
                });
            }
        }

        pub fn put_file(&mut self, path: &str, data: impl Into<Vec<u8>>) {
            let data = data.into();
            let attrs = default_file_attrs(data.len() as u64, self.clock_mtime);
            self.put_file_with_attrs(path, data, attrs);
        }

        pub fn put_file_with_attrs(
            &mut self,
            path: &str,
            data: impl Into<Vec<u8>>,
            mut attrs: SftpAttrs,
        ) {
            let norm = normalize_mock_path(path);
            if let Some(parent) = parent_mock_path(&norm) {
                self.mkdir_all(&parent);
            }
            let data = data.into();
            if attrs.size.is_none() {
                attrs.size = Some(data.len() as u64);
            }
            if attrs.permissions.is_none() {
                attrs.permissions = Some(S_IFREG | 0o644);
            }
            let inode = Arc::new(Mutex::new(MockInode { data, attrs }));
            self.nodes.insert(norm, MockNode::File(inode));
        }

        pub fn put_symlink(&mut self, link_path: &str, target_path: &str) {
            let norm = normalize_mock_path(link_path);
            if let Some(parent) = parent_mock_path(&norm) {
                self.mkdir_all(&parent);
            }
            self.nodes.insert(
                norm,
                MockNode::Symlink {
                    target: target_path.to_owned(),
                    attrs: SftpAttrs {
                        size: Some(target_path.len() as u64),
                        uid: Some(1000),
                        gid: Some(1000),
                        permissions: Some(S_IFLNK | 0o777),
                        atime: Some(self.clock_mtime),
                        mtime: Some(self.clock_mtime),
                    },
                },
            );
        }

        pub fn read_file(&self, path: &str) -> Option<Vec<u8>> {
            let norm = normalize_mock_path(path);
            match self.nodes.get(&norm) {
                Some(MockNode::File(inode)) => {
                    Some(inode.lock().unwrap_or_else(PoisonError::into_inner).data.clone())
                }
                _ => None,
            }
        }

        pub fn exists(&self, path: &str) -> bool {
            let norm = normalize_mock_path(path);
            self.nodes.contains_key(&norm)
        }

        pub fn attrs(&self, path: &str) -> Option<SftpAttrs> {
            let norm = normalize_mock_path(path);
            self.node_attrs(&norm)
        }

        pub fn open_handle_count(&self) -> usize {
            self.file_handles.len() + self.dir_handles.len()
        }

        pub fn open_dir_count(&self) -> usize {
            self.dir_handles.len()
        }

        fn alloc_handle(&mut self) -> SftpHandle {
            let id = self.next_handle_id;
            self.next_handle_id += 1;
            // 使用含非 UTF-8 字节的二进制句柄, 同步验证调用方不把句柄当 UTF-8 字符串处理.
            let mut raw = Vec::with_capacity(10);
            raw.extend_from_slice(&[0xFF, 0x00]);
            raw.extend_from_slice(&id.to_be_bytes());
            SftpHandle(Bytes::from(raw))
        }

        fn next_mtime(&mut self) -> u32 {
            self.clock_mtime = self.clock_mtime.saturating_add(1);
            self.clock_mtime
        }

        fn has_active_writer(&self, norm_path: &str) -> bool {
            self.file_handles
                .values()
                .any(|h| h.path == norm_path && h.flags.contains(SftpOpenFlags::WRITE))
        }

        fn resolve_symlink_path(&self, path: &str) -> Result<String, SftpError> {
            let mut current = normalize_mock_path(path);
            for _ in 0..16 {
                match self.nodes.get(&current) {
                    Some(MockNode::Symlink { target, .. }) => {
                        if target.starts_with('/') {
                            current = normalize_mock_path(target);
                        } else {
                            let parent = parent_mock_path(&current).unwrap_or_else(|| "/".into());
                            current = normalize_mock_path(&format!("{parent}/{target}"));
                        }
                    }
                    Some(_) => return Ok(current),
                    None => {
                        return Err(SftpError::status(
                            SftpStatusCode::NoSuchFile,
                            format!("路径不存在: {current}"),
                        ));
                    }
                }
            }
            Err(SftpError::status(SftpStatusCode::Failure, "符号链接层级过深"))
        }

        fn node_attrs(&self, norm: &str) -> Option<SftpAttrs> {
            match self.nodes.get(norm)? {
                MockNode::File(inode) => {
                    Some(inode.lock().unwrap_or_else(PoisonError::into_inner).attrs.clone())
                }
                MockNode::Dir { attrs } | MockNode::Symlink { attrs, .. } => Some(attrs.clone()),
            }
        }
    }

    fn default_file_attrs(size: u64, mtime: u32) -> SftpAttrs {
        SftpAttrs {
            size: Some(size),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(S_IFREG | 0o644),
            atime: Some(mtime),
            mtime: Some(mtime),
        }
    }

    fn default_dir_attrs(mtime: u32) -> SftpAttrs {
        SftpAttrs {
            size: Some(4096),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(S_IFDIR | 0o755),
            atime: Some(mtime),
            mtime: Some(mtime),
        }
    }

    fn normalize_mock_path(path: &str) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for seg in path.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            "/".into()
        } else {
            format!("/{}", parts.join("/"))
        }
    }

    fn parent_mock_path(norm: &str) -> Option<String> {
        if norm == "/" {
            return None;
        }
        match norm.rsplit_once('/') {
            Some(("", _)) => Some("/".into()),
            Some((parent, _)) => Some(parent.to_owned()),
            None => None,
        }
    }

    fn apply_attrs_patch(target: &mut SftpAttrs, patch: &SftpAttrs, data: Option<&mut Vec<u8>>) {
        if let Some(size) = patch.size {
            target.size = Some(size);
            if let Some(buf) = data {
                buf.resize(size as usize, 0);
            }
        }
        if let Some(uid) = patch.uid {
            target.uid = Some(uid);
        }
        if let Some(gid) = patch.gid {
            target.gid = Some(gid);
        }
        if let Some(perms) = patch.permissions {
            target.permissions = Some(perms);
        }
        if let Some(atime) = patch.atime {
            target.atime = Some(atime);
        }
        if let Some(mtime) = patch.mtime {
            target.mtime = Some(mtime);
        }
    }

    fn filter_attrs(mut attrs: SftpAttrs, cfg: &MockSftpConfig) -> SftpAttrs {
        if cfg.omit_mtime {
            attrs.mtime = None;
            attrs.atime = None;
        }
        if cfg.omit_permissions {
            attrs.permissions = None;
        }
        attrs
    }

    #[derive(Default)]
    struct AtomicCounts {
        opens: AtomicUsize,
        closes: AtomicUsize,
        reads: AtomicUsize,
        writes: AtomicUsize,
        bytes_read: AtomicU64,
        bytes_written: AtomicU64,
        stats: AtomicUsize,
        lstats: AtomicUsize,
        fstats: AtomicUsize,
        setstats: AtomicUsize,
        fsetstats: AtomicUsize,
        opendirs: AtomicUsize,
        readdirs: AtomicUsize,
        mkdirs: AtomicUsize,
        rmdirs: AtomicUsize,
        removes: AtomicUsize,
        renames: AtomicUsize,
        posix_renames: AtomicUsize,
        realpaths: AtomicUsize,
        readlinks: AtomicUsize,
        symlinks: AtomicUsize,
    }

    impl AtomicCounts {
        fn snapshot(&self) -> MockOpCounts {
            MockOpCounts {
                opens: self.opens.load(Ordering::Relaxed),
                closes: self.closes.load(Ordering::Relaxed),
                reads: self.reads.load(Ordering::Relaxed),
                writes: self.writes.load(Ordering::Relaxed),
                bytes_read: self.bytes_read.load(Ordering::Relaxed),
                bytes_written: self.bytes_written.load(Ordering::Relaxed),
                stats: self.stats.load(Ordering::Relaxed),
                lstats: self.lstats.load(Ordering::Relaxed),
                fstats: self.fstats.load(Ordering::Relaxed),
                setstats: self.setstats.load(Ordering::Relaxed),
                fsetstats: self.fsetstats.load(Ordering::Relaxed),
                opendirs: self.opendirs.load(Ordering::Relaxed),
                readdirs: self.readdirs.load(Ordering::Relaxed),
                mkdirs: self.mkdirs.load(Ordering::Relaxed),
                rmdirs: self.rmdirs.load(Ordering::Relaxed),
                removes: self.removes.load(Ordering::Relaxed),
                renames: self.renames.load(Ordering::Relaxed),
                posix_renames: self.posix_renames.load(Ordering::Relaxed),
                realpaths: self.realpaths.load(Ordering::Relaxed),
                readlinks: self.readlinks.load(Ordering::Relaxed),
                symlinks: self.symlinks.load(Ordering::Relaxed),
            }
        }
    }

    #[derive(Default)]
    struct MockFaultState {
        injected_errors: HashMap<MockOpKind, VecDeque<SftpError>>,
        disconnect_after_writes: Option<usize>,
        disconnect_after_reads: Option<usize>,
    }

    /// 供后续 `pool`/`pipeline`/`resume`/`directory` 单测共用的完整内存 `SftpClient` 实现.
    pub struct MockSftp {
        fs: Arc<Mutex<MockFs>>,
        config: Mutex<MockSftpConfig>,
        faults: Mutex<MockFaultState>,
        counts: AtomicCounts,
        closed: AtomicBool,
        close_tx: watch::Sender<bool>,
        open_dirs_on_client: AtomicUsize,
    }

    impl MockSftp {
        pub fn new(fs: Arc<Mutex<MockFs>>) -> Self {
            Self::with_config(fs, MockSftpConfig::default())
        }

        pub fn with_config(fs: Arc<Mutex<MockFs>>, config: MockSftpConfig) -> Self {
            let (close_tx, _) = watch::channel(false);
            Self {
                fs,
                config: Mutex::new(config),
                faults: Mutex::new(MockFaultState::default()),
                counts: AtomicCounts::default(),
                closed: AtomicBool::new(false),
                close_tx,
                open_dirs_on_client: AtomicUsize::new(0),
            }
        }

        pub fn fs(&self) -> &Arc<Mutex<MockFs>> {
            &self.fs
        }

        pub fn counts(&self) -> MockOpCounts {
            self.counts.snapshot()
        }

        pub fn set_delay(&self, delay: Duration) {
            self.config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .delay = delay;
        }

        pub fn set_read_delay(&self, delay: Duration) {
            self.config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .read_delay = delay;
        }

        pub fn set_write_delay(&self, delay: Duration) {
            self.config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .write_delay = delay;
        }

        /// 按 FIFO 队列为指定操作注入下一次返回的错误.
        pub fn inject_next_error(&self, op: MockOpKind, err: SftpError) {
            self.faults
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .injected_errors
                .entry(op)
                .or_default()
                .push_back(err);
        }

        /// 写入指定次数成功后模拟中途断连 (下一次写起返回 `SftpError::Closed` 且 `is_closed() == true`).
        pub fn disconnect_after_writes(&self, writes: usize) {
            self.faults
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .disconnect_after_writes = Some(writes);
        }

        /// 读取指定次数成功后模拟中途断连.
        pub fn disconnect_after_reads(&self, reads: usize) {
            self.faults
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .disconnect_after_reads = Some(reads);
        }

        /// 立即模拟对端断连并瞬时唤醒所有处于注入延迟中的在途操作.
        pub fn simulate_disconnect(&self) {
            self.mark_closed();
        }

        fn mark_closed(&self) {
            self.closed.store(true, Ordering::SeqCst);
            let _ = self.close_tx.send(true);
        }

        fn config_snapshot(&self) -> MockSftpConfig {
            self.config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        async fn before_op(&self, op: MockOpKind) -> Result<MockSftpConfig, SftpError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(SftpError::Closed);
            }
            let cfg = self.config_snapshot();
            let extra_delay = match op {
                MockOpKind::Read => cfg.read_delay,
                MockOpKind::Write => cfg.write_delay,
                _ => Duration::ZERO,
            };
            let total_delay = cfg.delay.saturating_add(extra_delay);
            if !total_delay.is_zero() {
                let mut close_rx = self.close_tx.subscribe();
                tokio::select! {
                    biased;
                    _ = wait_closed(&mut close_rx) => return Err(SftpError::Closed),
                    _ = tokio::time::sleep(total_delay) => {}
                }
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(SftpError::Closed);
            }
            let injected = self
                .faults
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .injected_errors
                .get_mut(&op)
                .and_then(VecDeque::pop_front);
            if let Some(err) = injected {
                if matches!(err, SftpError::Closed) {
                    self.mark_closed();
                }
                return Err(err);
            }
            Ok(cfg)
        }
    }

    impl SftpClient for MockSftp {
        fn limits(&self) -> SftpLimits {
            self.config_snapshot().limits
        }

        fn has_posix_rename(&self) -> bool {
            self.config_snapshot().posix_rename
        }

        fn open<'a>(
            &'a self,
            path: &'a str,
            flags: SftpOpenFlags,
            attrs: SftpAttrs,
        ) -> SftpFuture<'a, SftpHandle> {
            Box::pin(async move {
                self.counts.opens.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Open).await?;
                let norm = normalize_mock_path(path);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                let parent = parent_mock_path(&norm).ok_or_else(|| {
                    SftpError::status(SftpStatusCode::Failure, "无法将根目录作为文件打开")
                })?;
                if !matches!(fs.nodes.get(&parent), Some(MockNode::Dir { .. })) {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("父目录不存在: {parent}"),
                    ));
                }

                let existing = fs.nodes.get(&norm).cloned();
                let (inode, isolated) = match existing {
                    Some(MockNode::Dir { .. }) => {
                        return Err(SftpError::status(
                            SftpStatusCode::Failure,
                            "目标路径是目录",
                        ));
                    }
                    Some(MockNode::Symlink { .. }) => {
                        if flags.contains(SftpOpenFlags::CREAT)
                            && flags.contains(SftpOpenFlags::EXCL)
                        {
                            return Err(SftpError::status(
                                SftpStatusCode::Failure,
                                "路径已存在符号链接 (EXCL)",
                            ));
                        }
                        let resolved = fs.resolve_symlink_path(&norm)?;
                        match fs.nodes.get(&resolved).cloned() {
                            Some(MockNode::File(inode)) => (inode, false),
                            _ => {
                                return Err(SftpError::status(
                                    SftpStatusCode::Failure,
                                    "符号链接目标不是普通文件",
                                ));
                            }
                        }
                    }
                    Some(MockNode::File(shared_inode)) => {
                        if flags.contains(SftpOpenFlags::CREAT)
                            && flags.contains(SftpOpenFlags::EXCL)
                        {
                            return Err(SftpError::status(
                                SftpStatusCode::Failure,
                                "文件已存在 (EXCL)",
                            ));
                        }
                        if flags.contains(SftpOpenFlags::WRITE) && fs.has_active_writer(&norm) {
                            if let Some(code) = fs.fail_concurrent_writer_open {
                                return Err(SftpError::status(code, "服务端拒绝并发写打开"));
                            }
                            if fs.isolate_concurrent_writers {
                                // 模拟云对象存储 SFTP 网关: 第二写句柄进入私有独立缓冲, 不共享 inode.
                                let snapshot = shared_inode
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .clone();
                                (Arc::new(Mutex::new(snapshot)), true)
                            } else {
                                if flags.contains(SftpOpenFlags::TRUNC) {
                                    let mut guard = shared_inode
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    guard.data.clear();
                                    guard.attrs.size = Some(0);
                                }
                                (shared_inode, false)
                            }
                        } else {
                            if flags.contains(SftpOpenFlags::TRUNC) {
                                let mut guard = shared_inode
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                guard.data.clear();
                                guard.attrs.size = Some(0);
                            }
                            (shared_inode, false)
                        }
                    }
                    None => {
                        if !flags.contains(SftpOpenFlags::CREAT) {
                            return Err(SftpError::status(
                                SftpStatusCode::NoSuchFile,
                                format!("文件不存在: {norm}"),
                            ));
                        }
                        let mtime = fs.next_mtime();
                        let mut file_attrs = default_file_attrs(0, mtime);
                        apply_attrs_patch(&mut file_attrs, &attrs, None);
                        if file_attrs.permissions.is_none() {
                            file_attrs.permissions = Some(S_IFREG | 0o644);
                        } else if let Some(p) = file_attrs.permissions
                            && (p & S_IFMT) == 0
                        {
                            file_attrs.permissions = Some(S_IFREG | p);
                        }
                        let inode = Arc::new(Mutex::new(MockInode {
                            data: Vec::new(),
                            attrs: file_attrs,
                        }));
                        fs.nodes.insert(norm.clone(), MockNode::File(inode.clone()));
                        (inode, false)
                    }
                };

                let handle = fs.alloc_handle();
                fs.file_handles.insert(
                    handle.0.clone(),
                    OpenFileHandle {
                        path: norm,
                        flags,
                        inode,
                        isolated,
                    },
                );
                Ok(handle)
            })
        }

        fn close_handle<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.closes.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::CloseHandle).await?;
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(fh) = fs.file_handles.remove(&handle.0) {
                    // 模拟对象存储网关在 close 时独立对象覆盖同名键.
                    if fh.isolated && fh.flags.contains(SftpOpenFlags::WRITE) {
                        fs.nodes.insert(fh.path, MockNode::File(fh.inode));
                    }
                    return Ok(());
                }
                if fs.dir_handles.remove(&handle.0).is_some() {
                    let mut cur = self.open_dirs_on_client.load(Ordering::Relaxed);
                    while cur > 0 {
                        match self.open_dirs_on_client.compare_exchange_weak(
                            cur,
                            cur - 1,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                    return Ok(());
                }
                Err(SftpError::status(SftpStatusCode::Failure, "无效句柄"))
            })
        }

        fn read<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            len: u32,
        ) -> SftpFuture<'a, Bytes> {
            Box::pin(async move {
                let read_idx = self.counts.reads.fetch_add(1, Ordering::Relaxed) + 1;
                let cfg = self.before_op(MockOpKind::Read).await?;
                {
                    let faults = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
                    if faults
                        .disconnect_after_reads
                        .is_some_and(|limit| read_idx > limit)
                    {
                        self.mark_closed();
                        return Err(SftpError::Closed);
                    }
                }
                if len == 0 {
                    return Ok(Bytes::new());
                }
                let inode = {
                    let fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                    fs.file_handles
                        .get(&handle.0)
                        .map(|h| h.inode.clone())
                        .ok_or_else(|| SftpError::status(SftpStatusCode::Failure, "无效文件句柄"))?
                };
                let guard = inode.lock().unwrap_or_else(PoisonError::into_inner);
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= guard.data.len() {
                    return Ok(Bytes::new());
                }
                let mut take = (len as usize).min(guard.data.len() - start);
                if let Some(cap) = cfg.max_read_chunk {
                    take = take.min(cap.max(1));
                }
                let out = Bytes::copy_from_slice(&guard.data[start..start + take]);
                self.counts
                    .bytes_read
                    .fetch_add(out.len() as u64, Ordering::Relaxed);
                Ok(out)
            })
        }

        fn write<'a>(
            &'a self,
            handle: &'a SftpHandle,
            offset: u64,
            data: Bytes,
        ) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                let write_idx = self.counts.writes.fetch_add(1, Ordering::Relaxed) + 1;
                let _cfg = self.before_op(MockOpKind::Write).await?;
                {
                    let faults = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
                    if faults
                        .disconnect_after_writes
                        .is_some_and(|limit| write_idx > limit)
                    {
                        self.mark_closed();
                        return Err(SftpError::Closed);
                    }
                }
                let (inode, path, append, mtime) = {
                    let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                    let mtime = fs.next_mtime();
                    let fh = fs
                        .file_handles
                        .get(&handle.0)
                        .ok_or_else(|| SftpError::status(SftpStatusCode::Failure, "无效文件句柄"))?;
                    if !fh.flags.contains(SftpOpenFlags::WRITE) {
                        return Err(SftpError::status(
                            SftpStatusCode::PermissionDenied,
                            "句柄未以写模式打开",
                        ));
                    }
                    let info = (
                        fh.inode.clone(),
                        fh.path.clone(),
                        fh.flags.contains(SftpOpenFlags::APPEND),
                        mtime,
                    );
                    fs.write_records.push((info.1.clone(), offset, data.len()));
                    info
                };
                let _ = path;
                let mut guard = inode.lock().unwrap_or_else(PoisonError::into_inner);
                let start = if append {
                    guard.data.len()
                } else {
                    usize::try_from(offset)
                        .map_err(|_| SftpError::status(SftpStatusCode::Failure, "偏移溢出"))?
                };
                let end = start
                    .checked_add(data.len())
                    .ok_or_else(|| SftpError::status(SftpStatusCode::Failure, "写入范围溢出"))?;
                if guard.data.len() < end {
                    guard.data.resize(end, 0);
                }
                guard.data[start..end].copy_from_slice(&data);
                guard.attrs.size = Some(guard.data.len() as u64);
                guard.attrs.mtime = Some(mtime);
                self.counts
                    .bytes_written
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                Ok(())
            })
        }

        fn stat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            Box::pin(async move {
                self.counts.stats.fetch_add(1, Ordering::Relaxed);
                let cfg = self.before_op(MockOpKind::Stat).await?;
                let fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                let resolved = fs.resolve_symlink_path(path)?;
                let attrs = fs.node_attrs(&resolved).ok_or_else(|| {
                    SftpError::status(SftpStatusCode::NoSuchFile, format!("路径不存在: {path}"))
                })?;
                Ok(filter_attrs(attrs, &cfg))
            })
        }

        fn lstat<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpAttrs> {
            Box::pin(async move {
                self.counts.lstats.fetch_add(1, Ordering::Relaxed);
                let cfg = self.before_op(MockOpKind::Lstat).await?;
                let norm = normalize_mock_path(path);
                let fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                let attrs = fs.node_attrs(&norm).ok_or_else(|| {
                    SftpError::status(SftpStatusCode::NoSuchFile, format!("路径不存在: {norm}"))
                })?;
                Ok(filter_attrs(attrs, &cfg))
            })
        }

        fn fstat<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, SftpAttrs> {
            Box::pin(async move {
                self.counts.fstats.fetch_add(1, Ordering::Relaxed);
                let cfg = self.before_op(MockOpKind::Fstat).await?;
                let inode = {
                    let fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                    fs.file_handles
                        .get(&handle.0)
                        .map(|h| h.inode.clone())
                        .ok_or_else(|| SftpError::status(SftpStatusCode::Failure, "无效文件句柄"))?
                };
                let attrs = inode
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .attrs
                    .clone();
                Ok(filter_attrs(attrs, &cfg))
            })
        }

        fn setstat<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.setstats.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Setstat).await?;
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                let resolved = fs.resolve_symlink_path(path)?;
                match fs.nodes.get_mut(&resolved) {
                    Some(MockNode::File(inode)) => {
                        let mut guard = inode.lock().unwrap_or_else(PoisonError::into_inner);
                        let MockInode {
                            data,
                            attrs: node_attrs,
                        } = &mut *guard;
                        apply_attrs_patch(node_attrs, &attrs, Some(data));
                        Ok(())
                    }
                    Some(MockNode::Dir { attrs: node_attrs })
                    | Some(MockNode::Symlink {
                        attrs: node_attrs, ..
                    }) => {
                        apply_attrs_patch(node_attrs, &attrs, None);
                        Ok(())
                    }
                    None => Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("路径不存在: {path}"),
                    )),
                }
            })
        }

        fn fsetstat<'a>(&'a self, handle: &'a SftpHandle, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.fsetstats.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Fsetstat).await?;
                let inode = {
                    let fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                    fs.file_handles
                        .get(&handle.0)
                        .map(|h| h.inode.clone())
                        .ok_or_else(|| SftpError::status(SftpStatusCode::Failure, "无效文件句柄"))?
                };
                let mut guard = inode.lock().unwrap_or_else(PoisonError::into_inner);
                let MockInode {
                    data,
                    attrs: node_attrs,
                } = &mut *guard;
                apply_attrs_patch(node_attrs, &attrs, Some(data));
                Ok(())
            })
        }

        fn opendir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, SftpHandle> {
            Box::pin(async move {
                self.counts.opendirs.fetch_add(1, Ordering::Relaxed);
                let cfg = self.before_op(MockOpKind::Opendir).await?;
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(limit) = cfg.max_open_dir_handles
                    && self.open_dirs_on_client.load(Ordering::Relaxed) >= limit
                {
                    return Err(SftpError::status(
                        SftpStatusCode::Failure,
                        "同时打开目录句柄数超出限制",
                    ));
                }
                let resolved = fs.resolve_symlink_path(path)?;
                if !matches!(fs.nodes.get(&resolved), Some(MockNode::Dir { .. })) {
                    return Err(SftpError::status(
                        SftpStatusCode::Failure,
                        format!("目标不是目录: {resolved}"),
                    ));
                }
                let prefix = if resolved == "/" {
                    "/".to_owned()
                } else {
                    format!("{resolved}/")
                };
                let mut entries = Vec::new();
                if cfg.include_dot_entries {
                    let dot_attrs = filter_attrs(default_dir_attrs(fs.clock_mtime), &cfg);
                    entries.push(SftpDirEntry {
                        filename: ".".into(),
                        longname: ".".into(),
                        attrs: dot_attrs.clone(),
                    });
                    entries.push(SftpDirEntry {
                        filename: "..".into(),
                        longname: "..".into(),
                        attrs: dot_attrs,
                    });
                }
                for (node_path, _) in &fs.nodes {
                    if let Some(rest) = node_path.strip_prefix(&prefix)
                        && !rest.is_empty()
                        && !rest.contains('/')
                        && let Some(attrs) = fs.node_attrs(node_path)
                    {
                        let filtered = filter_attrs(attrs, &cfg);
                        entries.push(SftpDirEntry {
                            filename: rest.to_owned(),
                            longname: rest.to_owned(),
                            attrs: filtered,
                        });
                    }
                }
                let handle = fs.alloc_handle();
                fs.dir_handles
                    .insert(handle.0.clone(), OpenDirHandle { entries, cursor: 0 });
                self.open_dirs_on_client.fetch_add(1, Ordering::Relaxed);
                Ok(handle)
            })
        }

        fn readdir<'a>(&'a self, handle: &'a SftpHandle) -> SftpFuture<'a, Vec<SftpDirEntry>> {
            Box::pin(async move {
                self.counts.readdirs.fetch_add(1, Ordering::Relaxed);
                let cfg = self.before_op(MockOpKind::Readdir).await?;
                let page_size = cfg.readdir_page_size.max(1);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                let dir = fs
                    .dir_handles
                    .get_mut(&handle.0)
                    .ok_or_else(|| SftpError::status(SftpStatusCode::Failure, "无效目录句柄"))?;
                if dir.cursor >= dir.entries.len() {
                    return Ok(Vec::new());
                }
                let end = (dir.cursor + page_size).min(dir.entries.len());
                let page = dir.entries[dir.cursor..end].to_vec();
                dir.cursor = end;
                Ok(page)
            })
        }

        fn mkdir<'a>(&'a self, path: &'a str, attrs: SftpAttrs) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.mkdirs.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Mkdir).await?;
                let norm = normalize_mock_path(path);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                if fs.nodes.contains_key(&norm) {
                    return Err(SftpError::status(
                        SftpStatusCode::Failure,
                        format!("目标已存在: {norm}"),
                    ));
                }
                let parent = parent_mock_path(&norm).ok_or_else(|| {
                    SftpError::status(SftpStatusCode::Failure, "无法创建根目录")
                })?;
                if !matches!(fs.nodes.get(&parent), Some(MockNode::Dir { .. })) {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("父目录不存在: {parent}"),
                    ));
                }
                let mtime = fs.next_mtime();
                let mut dir_attrs = default_dir_attrs(mtime);
                apply_attrs_patch(&mut dir_attrs, &attrs, None);
                if let Some(p) = dir_attrs.permissions
                    && (p & S_IFMT) == 0
                {
                    dir_attrs.permissions = Some(S_IFDIR | p);
                }
                fs.nodes.insert(norm, MockNode::Dir { attrs: dir_attrs });
                Ok(())
            })
        }

        fn rmdir<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.rmdirs.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Rmdir).await?;
                let norm = normalize_mock_path(path);
                if norm == "/" {
                    return Err(SftpError::status(
                        SftpStatusCode::PermissionDenied,
                        "禁止删除根目录",
                    ));
                }
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                match fs.nodes.get(&norm) {
                    None => {
                        return Err(SftpError::status(
                            SftpStatusCode::NoSuchFile,
                            format!("目录不存在: {norm}"),
                        ));
                    }
                    Some(MockNode::Dir { .. }) => {}
                    Some(_) => {
                        return Err(SftpError::status(
                            SftpStatusCode::Failure,
                            format!("目标不是目录: {norm}"),
                        ));
                    }
                }
                let prefix = format!("{norm}/");
                if fs.nodes.keys().any(|k| k.starts_with(&prefix)) {
                    return Err(SftpError::status(SftpStatusCode::Failure, "目录非空"));
                }
                fs.nodes.remove(&norm);
                Ok(())
            })
        }

        fn remove<'a>(&'a self, path: &'a str) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.removes.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Remove).await?;
                let norm = normalize_mock_path(path);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                match fs.nodes.get(&norm) {
                    None => Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("文件不存在: {norm}"),
                    )),
                    Some(MockNode::Dir { .. }) => Err(SftpError::status(
                        SftpStatusCode::Failure,
                        "不能用 remove 删除目录",
                    )),
                    Some(_) => {
                        fs.nodes.remove(&norm);
                        Ok(())
                    }
                }
            })
        }

        fn rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.renames.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Rename).await?;
                let old_norm = normalize_mock_path(old_path);
                let new_norm = normalize_mock_path(new_path);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                if !fs.nodes.contains_key(&old_norm) {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("源路径不存在: {old_norm}"),
                    ));
                }
                if fs.nodes.contains_key(&new_norm) {
                    return Err(SftpError::status(
                        SftpStatusCode::Failure,
                        format!("目标已存在: {new_norm}"),
                    ));
                }
                if let Some(parent) = parent_mock_path(&new_norm)
                    && !matches!(fs.nodes.get(&parent), Some(MockNode::Dir { .. }))
                {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("目标父目录不存在: {parent}"),
                    ));
                }
                move_mock_subtree(&mut fs.nodes, &old_norm, &new_norm);
                Ok(())
            })
        }

        fn posix_rename<'a>(&'a self, old_path: &'a str, new_path: &'a str) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.posix_renames.fetch_add(1, Ordering::Relaxed);
                let cfg = self.before_op(MockOpKind::PosixRename).await?;
                if !cfg.posix_rename {
                    return Err(SftpError::status(
                        SftpStatusCode::OpUnsupported,
                        "服务端未通告 posix-rename@openssh.com",
                    ));
                }
                let old_norm = normalize_mock_path(old_path);
                let new_norm = normalize_mock_path(new_path);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                if !fs.nodes.contains_key(&old_norm) {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("源路径不存在: {old_norm}"),
                    ));
                }
                if let Some(parent) = parent_mock_path(&new_norm)
                    && !matches!(fs.nodes.get(&parent), Some(MockNode::Dir { .. }))
                {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("目标父目录不存在: {parent}"),
                    ));
                }
                if matches!(fs.nodes.get(&new_norm), Some(MockNode::Dir { .. })) {
                    let prefix = format!("{new_norm}/");
                    if fs.nodes.keys().any(|k| k.starts_with(&prefix)) {
                        return Err(SftpError::status(
                            SftpStatusCode::Failure,
                            "无法覆盖非空目录",
                        ));
                    }
                }
                if old_norm != new_norm {
                    fs.nodes.remove(&new_norm);
                    move_mock_subtree(&mut fs.nodes, &old_norm, &new_norm);
                }
                Ok(())
            })
        }

        fn realpath<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            Box::pin(async move {
                self.counts.realpaths.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Realpath).await?;
                Ok(normalize_mock_path(path))
            })
        }

        fn readlink<'a>(&'a self, path: &'a str) -> SftpFuture<'a, String> {
            Box::pin(async move {
                self.counts.readlinks.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Readlink).await?;
                let norm = normalize_mock_path(path);
                let fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                match fs.nodes.get(&norm) {
                    Some(MockNode::Symlink { target, .. }) => Ok(target.clone()),
                    Some(_) => Err(SftpError::status(
                        SftpStatusCode::Failure,
                        "目标不是符号链接",
                    )),
                    None => Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("路径不存在: {norm}"),
                    )),
                }
            })
        }

        fn symlink<'a>(&'a self, link_path: &'a str, target_path: &'a str) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.counts.symlinks.fetch_add(1, Ordering::Relaxed);
                let _cfg = self.before_op(MockOpKind::Symlink).await?;
                let norm = normalize_mock_path(link_path);
                let mut fs = self.fs.lock().unwrap_or_else(PoisonError::into_inner);
                if fs.nodes.contains_key(&norm) {
                    return Err(SftpError::status(SftpStatusCode::Failure, "链接路径已存在"));
                }
                let parent = parent_mock_path(&norm).ok_or_else(|| {
                    SftpError::status(SftpStatusCode::Failure, "无法在根目录创建符号链接")
                })?;
                if !matches!(fs.nodes.get(&parent), Some(MockNode::Dir { .. })) {
                    return Err(SftpError::status(
                        SftpStatusCode::NoSuchFile,
                        format!("父目录不存在: {parent}"),
                    ));
                }
                fs.put_symlink(&norm, target_path);
                Ok(())
            })
        }

        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::Acquire)
        }

        fn abort(&self) {
            self.mark_closed();
        }

        fn close<'a>(&'a self) -> SftpFuture<'a, ()> {
            Box::pin(async move {
                self.mark_closed();
                Ok(())
            })
        }
    }

    fn move_mock_subtree(nodes: &mut BTreeMap<String, MockNode>, old_norm: &str, new_norm: &str) {
        let Some(root) = nodes.remove(old_norm) else {
            return;
        };
        let is_dir = matches!(root, MockNode::Dir { .. });
        nodes.insert(new_norm.to_owned(), root);
        if is_dir {
            let old_prefix = format!("{old_norm}/");
            let children: Vec<String> = nodes
                .keys()
                .filter(|k| k.starts_with(&old_prefix))
                .cloned()
                .collect();
            for key in children {
                if let Some(node) = nodes.remove(&key) {
                    let suffix = &key[old_prefix.len()..];
                    nodes.insert(format!("{new_norm}/{suffix}"), node);
                }
            }
        }
    }
}

#[cfg(test)]
pub use mock::{MockFs, MockOpCounts, MockOpKind, MockSftp, MockSftpConfig};

// ============================================================================
// 协议与替身单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    fn make_wire_frame(packet_type: u8, payload: &[u8]) -> Bytes {
        let body_len = 1 + payload.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(packet_type);
        buf.put_slice(payload);
        buf.freeze()
    }

    fn make_reply_frame(packet_type: u8, request_id: u32, body: &[u8]) -> Bytes {
        let mut payload = BytesMut::with_capacity(4 + body.len());
        payload.put_u32(request_id);
        payload.put_slice(body);
        make_wire_frame(packet_type, &payload)
    }

    fn make_version_frame(version: u32, exts: &[(&str, &str)]) -> Bytes {
        let mut payload = BytesMut::new();
        payload.put_u32(version);
        for (k, v) in exts {
            payload.put_u32(k.len() as u32);
            payload.put_slice(k.as_bytes());
            payload.put_u32(v.len() as u32);
            payload.put_slice(v.as_bytes());
        }
        make_wire_frame(SSH_FXP_VERSION, &payload)
    }

    fn make_status_v3_frame(id: u32, code: u32, msg: &str, lang: &str) -> Bytes {
        let mut body = BytesMut::new();
        body.put_u32(code);
        body.put_u32(msg.len() as u32);
        body.put_slice(msg.as_bytes());
        body.put_u32(lang.len() as u32);
        body.put_slice(lang.as_bytes());
        make_reply_frame(SSH_FXP_STATUS, id, &body)
    }

    fn make_status_v2_short_frame(id: u32, code: u32) -> Bytes {
        let mut body = BytesMut::with_capacity(4);
        body.put_u32(code);
        make_reply_frame(SSH_FXP_STATUS, id, &body)
    }

    fn make_test_pair() -> (
        FrameReader,
        FrameWriter,
        mpsc::Sender<ChannelMsg>,
        mpsc::Receiver<Bytes>,
        Arc<AtomicBool>,
    ) {
        let (server_to_client_tx, server_to_client_rx) = mpsc::channel(32);
        let (client_to_server_tx, client_to_server_rx) = mpsc::channel(32);
        let closed_flag = Arc::new(AtomicBool::new(false));
        (
            FrameReader::Test(server_to_client_rx),
            FrameWriter::Test {
                tx: client_to_server_tx,
                closed_flag: closed_flag.clone(),
            },
            server_to_client_tx,
            client_to_server_rx,
            closed_flag,
        )
    }

    fn parse_client_request(mut raw: Bytes) -> (u8, u32, Bytes) {
        let len = raw.get_u32() as usize;
        assert_eq!(len, raw.len());
        let packet_type = raw.get_u8();
        let req_id = raw.get_u32();
        (packet_type, req_id, raw)
    }

    #[test]
    fn aligned_sftp_chunk_aligns_to_32k_minus_256_boundaries() {
        // 未通告限制时回落 default_len 并严格对齐.
        assert_eq!(
            aligned_sftp_chunk(0, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            32_512
        );
        assert_eq!(
            aligned_sftp_chunk(0, 32_768, SFTP_UPLOAD_CAP_CHUNK),
            32_512
        );
        // OpenSSH 典型上限 261_120: 下载封顶 65_280, 上传封顶 130_816.
        assert_eq!(
            aligned_sftp_chunk(261_120, SFTP_DEFAULT_CHUNK, SFTP_DOWNLOAD_CAP_CHUNK),
            65_280
        );
        assert_eq!(
            aligned_sftp_chunk(261_120, SFTP_DEFAULT_CHUNK, 65_536),
            65_280
        );
        assert_eq!(
            aligned_sftp_chunk(261_120, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            130_816
        );
        assert_eq!(
            aligned_sftp_chunk(261_120, SFTP_DEFAULT_CHUNK, 131_072),
            130_816
        );
        // 关键临界点: 65_280 对齐为 2*32K-256, 少 1 字节 (65_279) 退回 1*32K-256 = 32_512 防拆尾包.
        assert_eq!(
            aligned_sftp_chunk(65_280, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            65_280
        );
        assert_eq!(
            aligned_sftp_chunk(65_279, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            32_512
        );
        assert_eq!(
            aligned_sftp_chunk(32_768, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            32_512
        );
        // 低于单包余量的受限服务端按实际值与 4096 下限夹紧.
        assert_eq!(
            aligned_sftp_chunk(16_384, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            16_384
        );
        assert_eq!(
            aligned_sftp_chunk(2_048, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            4_096
        );
        assert_eq!(
            aligned_sftp_chunk(u64::MAX, SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            130_816
        );
        // 验证 SftpLimits 结合 max_packet_len 与 max_write_len 推导对齐块长.
        let openssh = SftpLimits {
            max_packet_len: 262_144,
            max_read_len: 261_120,
            max_write_len: 261_120,
            open_handles: 1019,
        };
        assert_eq!(
            openssh.negotiated_read_chunk(SFTP_DEFAULT_CHUNK, SFTP_DOWNLOAD_CAP_CHUNK),
            65_280
        );
        assert_eq!(
            openssh.negotiated_write_chunk(SFTP_DEFAULT_CHUNK, SFTP_UPLOAD_CAP_CHUNK),
            130_816
        );
        // 极小 max_packet_len 夹紧至 4096.
        let tiny_pkt = SftpLimits {
            max_packet_len: 100,
            max_read_len: 16_384,
            max_write_len: 16_384,
            open_handles: 0,
        };
        assert_eq!(
            tiny_pkt.negotiated_read_chunk(SFTP_DEFAULT_CHUNK, SFTP_DOWNLOAD_CAP_CHUNK),
            4_096
        );
    }

    #[test]
    fn rfc_golden_frame_codec_and_partial_attrs_with_extended_skip() {
        // 构造带 SIZE + PERMISSIONS + EXTENDED (2 对扩展属性) 的 ATTRS, 跳过 uid/gid/atime/mtime.
        let mut raw = BytesMut::new();
        raw.put_u32(
            SSH_FILEXFER_ATTR_SIZE
                | SSH_FILEXFER_ATTR_PERMISSIONS
                | SSH_FILEXFER_ATTR_EXTENDED,
        );
        raw.put_u64(0x0123_4567_89AB_CDEF);
        raw.put_u32(S_IFREG | 0o640);
        raw.put_u32(2); // 2 组扩展属性
        put_bytes_string(&mut raw, b"acl@example.com").unwrap();
        put_bytes_string(&mut raw, b"\x01\x02\x03").unwrap();
        put_bytes_string(&mut raw, b"vendor@test").unwrap();
        put_bytes_string(&mut raw, b"").unwrap();
        // 紧随其后放一个哨兵字节确认扩展属性恰好跳完, 不多不少.
        raw.put_u8(0xAA);

        let mut buf = raw.freeze();
        let attrs = decode_attrs(&mut buf).expect("含 EXTENDED 的部分 ATTRS 应正确解码");
        assert_eq!(attrs.size, Some(0x0123_4567_89AB_CDEF));
        assert_eq!(attrs.uid, None);
        assert_eq!(attrs.gid, None);
        assert_eq!(attrs.permissions, Some(S_IFREG | 0o640));
        assert_eq!(attrs.atime, None);
        assert_eq!(attrs.mtime, None);
        assert!(attrs.is_file());
        assert!(!attrs.is_dir());
        assert!(!attrs.is_symlink());
        assert!(!attrs.is_other());
        assert_eq!(attrs.mode_bits(), Some(0o640));
        assert_eq!(buf.as_ref(), &[0xAA]);

        // POSIX S_IFMT 精确掩码: S_IFSOCK (0o140000) 含 DIR 位 0o040000, 但绝不能误判为目录.
        let sock_attrs = SftpAttrs::with_permissions(0o140_755);
        assert!(!sock_attrs.is_dir());
        assert!(!sock_attrs.is_file());
        assert!(sock_attrs.is_other());

        // 校验编码出的 ATTRS 黄金字节序列.
        let mut encoded = BytesMut::new();
        let sample = SftpAttrs {
            size: Some(42),
            uid: Some(1000),
            gid: Some(1001),
            permissions: Some(S_IFDIR | 0o755),
            atime: Some(100),
            mtime: Some(200),
        };
        put_attrs(&mut encoded, &sample);
        assert_eq!(encoded.len(), attrs_encoded_len(&sample));
        let mut roundtrip = encoded.freeze();
        assert_eq!(decode_attrs(&mut roundtrip).unwrap(), sample);
        assert!(!roundtrip.has_remaining());
    }

    #[test]
    fn frame_decoder_handles_fragmentation_coalescing_and_oversized_guard() {
        let f1 = make_reply_frame(SSH_FXP_STATUS, 1, &[0, 0, 0, 0]);
        let f2 = make_reply_frame(SSH_FXP_DATA, 2, &[0, 0, 0, 3, b'a', b'b', b'c']);

        // 1) 单 SSH 包粘连两帧 (零拷贝快路径).
        let mut coalesced = BytesMut::new();
        coalesced.extend_from_slice(&f1);
        coalesced.extend_from_slice(&f2);
        let mut decoder = FrameDecoder::new();
        let mut out = Vec::new();
        decoder.push_and_drain(coalesced.freeze(), &mut out).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0][0], SSH_FXP_STATUS);
        assert_eq!(out[1][0], SSH_FXP_DATA);

        // 2) 逐字节极端拆片重组 (覆盖长度头跨片与载荷跨片).
        let mut stream = BytesMut::new();
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&f2);
        let stream = stream.freeze();
        let mut frag_decoder = FrameDecoder::new();
        let mut frag_out = Vec::new();
        for i in 0..stream.len() {
            frag_decoder
                .push_and_drain(stream.slice(i..i + 1), &mut frag_out)
                .unwrap();
        }
        assert_eq!(frag_out, out);

        // 3) 长度为 0 或超过 MAX_SFTP_FRAME 的畸形帧必须立刻拒绝.
        let mut bad_zero = FrameDecoder::new();
        let err = bad_zero
            .push_and_drain(Bytes::from_static(&[0, 0, 0, 0]), &mut Vec::new())
            .unwrap_err();
        assert!(matches!(err, SftpError::Protocol(_)));

        let mut bad_huge = FrameDecoder::new();
        let huge_len = ((MAX_SFTP_FRAME as u32) + 1).to_be_bytes();
        let err = bad_huge
            .push_and_drain(Bytes::copy_from_slice(&huge_len), &mut Vec::new())
            .unwrap_err();
        assert!(matches!(err, SftpError::Protocol(_)));
    }

    #[test]
    fn decode_v2_short_status_and_non_utf8_name() {
        // v2 短 STATUS (无 message/lang_tag).
        let mut raw = make_status_v2_short_frame(9, 2);
        raw.advance(9); // 跳过 len(4) + type(1) + id(4)
        let (code, msg) = decode_status(raw).expect("v2 短 STATUS 应解码成功");
        assert_eq!(code, SftpStatusCode::NoSuchFile);
        assert!(msg.is_empty());

        // 非 UTF-8 文件名容错解码 (如遗留 GBK/Latin-1 目录项).
        let mut name_payload = BytesMut::new();
        name_payload.put_u32(1);
        put_bytes_string(&mut name_payload, &[0x61, 0xFF, 0xFE, 0x2E, 0x74, 0x78, 0x74]).unwrap();
        put_bytes_string(&mut name_payload, &[0x80, 0x81]).unwrap();
        name_payload.put_u32(0); // 空 ATTRS
        let entries = decode_name_entries(name_payload.freeze()).expect("非 UTF-8 名称应容错解码");
        assert_eq!(entries.len(), 1);
        assert!(entries[0].filename.starts_with('a'));
        assert!(entries[0].filename.ends_with(".txt"));
        assert!(entries[0].filename.contains('\u{FFFD}'));
    }

    #[tokio::test]
    async fn russh_sftp_v3_handshake_limits_posix_rename_and_out_of_order_replies() {
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();

        // 模拟远端 SFTP 服务端协程: 处理 INIT -> limits -> 乱序响应 -> posix-rename -> EOF 读/目录.
        let server_task = tokio::spawn(async move {
            // 1) 接收 SSH_FXP_INIT 并拆两片发送 SSH_FXP_VERSION (测试握手跨片重组).
            let init_raw = server_rx.recv().await.expect("应收到 INIT");
            assert_eq!(init_raw.as_ref(), &[0, 0, 0, 5, SSH_FXP_INIT, 0, 0, 0, 3]);
            let ver = make_version_frame(
                3,
                &[
                    (EXT_POSIX_RENAME, "1"),
                    (EXT_LIMITS, "1"),
                ],
            );
            server_tx
                .send(ChannelMsg::Data {
                    data: ver.slice(..7),
                })
                .await
                .unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: ver.slice(7..),
                })
                .await
                .unwrap();

            // 2) 初始化阶段自动发出 limits@openssh.com.
            let limits_req = server_rx.recv().await.expect("应收到 limits 请求");
            let (ptype, req_id, mut body) = parse_client_request(limits_req);
            assert_eq!(ptype, SSH_FXP_EXTENDED);
            assert_eq!(read_string_lossy(&mut body).unwrap(), EXT_LIMITS);
            let mut limits_body = BytesMut::with_capacity(32);
            limits_body.put_u64(262_144);
            limits_body.put_u64(261_120);
            limits_body.put_u64(131_072);
            limits_body.put_u64(512);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_EXTENDED_REPLY, req_id, &limits_body),
                })
                .await
                .unwrap();

            // 3) 接收两个并发 STAT 请求并故意逆序 (先回第二个, 再回第一个) 粘包回传.
            let req_a = server_rx.recv().await.unwrap();
            let req_b = server_rx.recv().await.unwrap();
            let (ta, id_a, mut ba) = parse_client_request(req_a);
            let (tb, id_b, mut bb) = parse_client_request(req_b);
            assert_eq!(ta, SSH_FXP_STAT);
            assert_eq!(tb, SSH_FXP_STAT);
            let path_a = read_string_lossy(&mut ba).unwrap();
            let path_b = read_string_lossy(&mut bb).unwrap();
            let size_for = |p: &str| if p == "/a" { 111u64 } else { 222u64 };

            let mut attr_b = BytesMut::new();
            put_attrs(&mut attr_b, &SftpAttrs::with_size(size_for(&path_b)));
            let mut attr_a = BytesMut::new();
            put_attrs(&mut attr_a, &SftpAttrs::with_size(size_for(&path_a)));

            let mut combined = BytesMut::new();
            combined.extend_from_slice(&make_reply_frame(SSH_FXP_ATTRS, id_b, &attr_b));
            combined.extend_from_slice(&make_reply_frame(SSH_FXP_ATTRS, id_a, &attr_a));
            server_tx
                .send(ChannelMsg::Data {
                    data: combined.freeze(),
                })
                .await
                .unwrap();

            // 4) 接收 posix_rename 请求并验证走 SSH_FXP_EXTENDED("posix-rename@openssh.com").
            let rename_req = server_rx.recv().await.unwrap();
            let (tr, id_r, mut br) = parse_client_request(rename_req);
            assert_eq!(tr, SSH_FXP_EXTENDED);
            assert_eq!(read_string_lossy(&mut br).unwrap(), EXT_POSIX_RENAME);
            assert_eq!(read_string_lossy(&mut br).unwrap(), "/tmp/a.part");
            assert_eq!(read_string_lossy(&mut br).unwrap(), "/tmp/a");
            // 用 v2 短 STATUS(Ok) 回复, 顺带验证兼容.
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v2_short_frame(id_r, 0),
                })
                .await
                .unwrap();

            // 5) 接收 READ (非 UTF-8 二进制句柄) 并返回 SSH_FX_EOF -> 客户端应返回空 Bytes.
            let read_req = server_rx.recv().await.unwrap();
            let (td, id_d, mut bd) = parse_client_request(read_req);
            assert_eq!(td, SSH_FXP_READ);
            let handle = read_bytes(&mut bd).unwrap();
            assert_eq!(handle.as_ref(), &[0xFF, 0x00, 0xAB]);
            assert_eq!(read_u64(&mut bd).unwrap(), 1024);
            assert_eq!(read_u32(&mut bd).unwrap(), 4096);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id_d, 1, "EOF", "en"),
                })
                .await
                .unwrap();

            // 6) 接收 READDIR 并返回 v2 短 STATUS(EOF) -> 客户端应返回空 Vec.
            let readdir_req = server_rx.recv().await.unwrap();
            let (trd, id_rd, _) = parse_client_request(readdir_req);
            assert_eq!(trd, SSH_FXP_READDIR);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v2_short_frame(id_rd, 1),
                })
                .await
                .unwrap();
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .expect("SFTP v3 握手与 limits 协商应成功");
        assert_eq!(client.server_version(), 3);
        assert!(client.has_posix_rename());
        assert_eq!(
            client.limits(),
            SftpLimits {
                max_packet_len: 262_144,
                max_read_len: 261_120,
                max_write_len: 131_072,
                open_handles: 512,
            }
        );

        let (res_a, res_b) = tokio::join!(client.stat("/a"), client.stat("/b"));
        assert_eq!(res_a.unwrap().size, Some(111));
        assert_eq!(res_b.unwrap().size, Some(222));

        client
            .rename_replacing("/tmp/a.part", "/tmp/a")
            .await
            .expect("posix-rename 路由应成功");

        let bin_handle = SftpHandle::from(&[0xFF, 0x00, 0xAB][..]);
        let eof_bytes = client.read(&bin_handle, 1024, 4096).await.unwrap();
        assert!(eof_bytes.is_empty());

        let eof_dir = client.readdir(&bin_handle).await.unwrap();
        assert!(eof_dir.is_empty());

        client.close().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn russh_sftp_v3_limits_failure_falls_back_silently() {
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[(EXT_LIMITS, "1")]),
                })
                .await
                .unwrap();
            // 对 limits 返回 OpUnsupported, 客户端应静默回落保守默认值且不断连.
            let req = server_rx.recv().await.unwrap();
            let (_, id, _) = parse_client_request(req);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 8, "unsupported", ""),
                })
                .await
                .unwrap();
            // 保持通道存活直至客户端验证完毕, 并顺带回应一次普通 rename 确认回退路由正常.
            if let Some(rename_req) = server_rx.recv().await {
                let (ptype, rid, mut body) = parse_client_request(rename_req);
                assert_eq!(ptype, SSH_FXP_RENAME);
                assert_eq!(read_string_lossy(&mut body).unwrap(), "/a");
                assert_eq!(read_string_lossy(&mut body).unwrap(), "/b");
                server_tx
                    .send(ChannelMsg::Data {
                        data: make_status_v3_frame(rid, 0, "ok", "en"),
                    })
                    .await
                    .unwrap();
            }
            let _ = done_rx.await;
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .expect("limits 探测失败绝不能阻断建连");
        assert!(!client.is_closed());
        assert!(!client.has_posix_rename());
        assert_eq!(client.limits(), SftpLimits::conservative_default());
        // 不支持 posix-rename 时显式调用 posix_rename 返回 OpUnsupported; rename_replacing 自动走标准 RENAME.
        let err = client.posix_rename("/a", "/b").await.unwrap_err();
        assert!(err.is_unsupported());
        client.rename_replacing("/a", "/b").await.unwrap();
        client.close().await.unwrap();
        let _ = done_tx.send(());
    }

    #[tokio::test]
    async fn russh_sftp_v3_close_and_cancel_wake_inflight_instantly() {
        let (reader, writer, server_tx, mut server_rx, closed_flag) = make_test_pair();
        tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[]),
                })
                .await
                .unwrap();
            // 收到两个在途请求但故意不回复, 等待客户端主动 close.
            let _r1 = server_rx.recv().await;
            let _r2 = server_rx.recv().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = Arc::new(
            RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .unwrap(),
        );

        // 1) 单请求超时取消: 必须从 pending 摘除, 不泄漏内存.
        let cancel_client = client.clone();
        let timeout_res =
            tokio::time::timeout(Duration::from_millis(30), cancel_client.stat("/hang")).await;
        assert!(timeout_res.is_err());
        assert_eq!(
            client
                .shared
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            0
        );

        // 2) 本地 close() 必须瞬时唤醒所有在途请求返回 SftpError::Closed.
        let inflight_client = client.clone();
        let inflight = tokio::spawn(async move { inflight_client.stat("/stuck").await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.close().await.unwrap();

        let err = tokio::time::timeout(Duration::from_millis(200), inflight)
            .await
            .expect("close 后挂起请求应瞬时唤醒")
            .unwrap()
            .unwrap_err();
        assert_eq!(err, SftpError::Closed);
        assert!(client.is_closed());
        assert!(closed_flag.load(Ordering::Acquire));
        assert_eq!(client.stat("/after-close").await.unwrap_err(), SftpError::Closed);
    }

    #[tokio::test]
    async fn russh_sftp_v3_remote_eof_wakes_inflight_immediately() {
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
        tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[]),
                })
                .await
                .unwrap();
            let _ = server_rx.recv().await.unwrap();
            server_tx.send(ChannelMsg::Eof).await.unwrap();
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .unwrap();
        let err = tokio::time::timeout(Duration::from_millis(200), client.stat("/drop"))
            .await
            .expect("远端 Eof 后在途请求应立即返回")
            .unwrap_err();
        assert_eq!(err, SftpError::Closed);
        assert!(err.is_transport_lost());
        assert!(client.is_closed());
    }

    #[tokio::test]
    async fn mock_sftp_supports_shared_inode_and_isolated_writer_fstat_probe_fault() {
        // 场景 A: POSIX 共享 inode (连接 1 写入后连接 0 的 fstat 立即看到最新长度).
        let fs = MockFs::shared();
        let c0: Arc<dyn SftpClient> = Arc::new(MockSftp::new(fs.clone()));
        let c1: Arc<dyn SftpClient> = Arc::new(MockSftp::new(fs.clone()));

        c0.mkdir("/work", SftpAttrs::default()).await.unwrap();
        let h0 = c0
            .open(
                "/work/blob.hippart",
                SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::EXCL,
                SftpAttrs::default(),
            )
            .await
            .unwrap();
        let h1 = c1
            .open(
                "/work/blob.hippart",
                SftpOpenFlags::WRITE,
                SftpAttrs::default(),
            )
            .await
            .unwrap();
        c1.write(&h1, 256 * 1024, Bytes::from_static(b"probe"))
            .await
            .unwrap();
        let seen_by_c0 = c0.fstat(&h0).await.unwrap();
        assert_eq!(seen_by_c0.size, Some(256 * 1024 + 5));
        c1.close_handle(&h1).await.unwrap();
        c0.close_handle(&h0).await.unwrap();
        assert_eq!(fs.lock().unwrap().open_handle_count(), 0);

        // 场景 B: 故障注入「故意不共享 inode」(云对象存储网关) -> 连接 0 fstat 看不到连接 1 的写入, 触发降级单流.
        let gw_fs = MockFs::shared();
        gw_fs.lock().unwrap().set_isolate_concurrent_writers(true);
        let g0 = Arc::new(MockSftp::new(gw_fs.clone()));
        let g1 = Arc::new(MockSftp::new(gw_fs.clone()));

        let gh0 = g0
            .open(
                "/obj.hippart",
                SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::EXCL,
                SftpAttrs::default(),
            )
            .await
            .unwrap();
        let gh1 = g1
            .open("/obj.hippart", SftpOpenFlags::WRITE, SftpAttrs::default())
            .await
            .unwrap();
        g1.write(&gh1, 256 * 1024, Bytes::from_static(b"isolated"))
            .await
            .unwrap();
        let gw_seen = g0.fstat(&gh0).await.unwrap();
        assert_eq!(
            gw_seen.size,
            Some(0),
            "不共享 inode 故障注入下连接 0 fstat 不应看到连接 1 写入"
        );
        g1.close_handle(&gh1).await.unwrap();
        g0.close_handle(&gh0).await.unwrap();

        // 场景 C: 并发写打开直接被拒 (fail_concurrent_writer_open) + 中途断连.
        let deny_fs = MockFs::shared();
        deny_fs
            .lock()
            .unwrap()
            .set_fail_concurrent_writer_open(Some(SftpStatusCode::PermissionDenied));
        let d0 = MockSftp::new(deny_fs.clone());
        let d1 = MockSftp::new(deny_fs.clone());
        let dh0 = d0
            .open(
                "/deny.part",
                SftpOpenFlags::CREAT | SftpOpenFlags::WRITE,
                SftpAttrs::default(),
            )
            .await
            .unwrap();
        let err = d1
            .open("/deny.part", SftpOpenFlags::WRITE, SftpAttrs::default())
            .await
            .unwrap_err();
        assert!(err.is_permission_denied());
        d0.disconnect_after_writes(1);
        d0.write(&dh0, 0, Bytes::from_static(b"ok")).await.unwrap();
        assert_eq!(
            d0.write(&dh0, 2, Bytes::from_static(b"drop"))
                .await
                .unwrap_err(),
            SftpError::Closed
        );
        assert!(d0.is_closed());
        assert_eq!(d0.counts().writes, 2);
        assert_eq!(d0.counts().bytes_written, 2);
    }

    #[tokio::test]
    async fn russh_sftp_v3_full_wire_primitives_and_zero_copy_read() {
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
        let expected_data_ptr = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_ptr_slot = expected_data_ptr.clone();

        let server_task = tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[]),
                })
                .await
                .unwrap();

            // OPEN -> 返回非 UTF-8 二进制句柄.
            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_OPEN);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/data.bin");
            assert_eq!(
                read_u32(&mut b).unwrap(),
                (SftpOpenFlags::READ | SftpOpenFlags::WRITE | SftpOpenFlags::CREAT).bits()
            );
            let _ = decode_attrs(&mut b).unwrap();
            let mut hbody = BytesMut::new();
            put_bytes_string(&mut hbody, &[0xDE, 0xAD, 0x00, 0xFF]).unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_HANDLE, id, &hbody),
                })
                .await
                .unwrap();

            // WRITE -> 校验偏移与数据载荷.
            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_WRITE);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), &[0xDE, 0xAD, 0x00, 0xFF]);
            assert_eq!(read_u64(&mut b).unwrap(), 64);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), b"hello-zero-copy");
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            // READ -> 构造单 SSH 包 SSH_FXP_DATA 并记录线上传输的原始数据指针, 验证客户端零拷贝切片返回.
            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_READ);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), &[0xDE, 0xAD, 0x00, 0xFF]);
            assert_eq!(read_u64(&mut b).unwrap(), 64);
            assert_eq!(read_u32(&mut b).unwrap(), 15);
            let mut dbody = BytesMut::new();
            put_bytes_string(&mut dbody, b"hello-zero-copy").unwrap();
            let wire_frame = make_reply_frame(SSH_FXP_DATA, id, &dbody);
            // 线格式: len(4) + type(1) + id(4) + data_len(4) = 13 B 后即数据首地址.
            let payload_ptr = wire_frame.as_ptr() as usize + 13;
            server_ptr_slot.store(payload_ptr, Ordering::Release);
            server_tx
                .send(ChannelMsg::Data { data: wire_frame })
                .await
                .unwrap();

            // FSTAT / FSETSTAT / CLOSE.
            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_FSTAT);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), &[0xDE, 0xAD, 0x00, 0xFF]);
            let mut abody = BytesMut::new();
            put_attrs(&mut abody, &SftpAttrs::with_size(79));
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_ATTRS, id, &abody),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_FSETSTAT);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), &[0xDE, 0xAD, 0x00, 0xFF]);
            assert_eq!(decode_attrs(&mut b).unwrap().size, Some(0));
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_CLOSE);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), &[0xDE, 0xAD, 0x00, 0xFF]);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            // LSTAT / SETSTAT / MKDIR / OPENDIR / READDIR(含 EXTENDED 与非 UTF-8) / RMDIR / REMOVE / REALPATH / SYMLINK / READLINK.
            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_LSTAT);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/link");
            let mut abody = BytesMut::new();
            put_attrs(&mut abody, &SftpAttrs::with_permissions(S_IFLNK | 0o777));
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_ATTRS, id, &abody),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_SETSTAT);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/data.bin");
            assert_eq!(decode_attrs(&mut b).unwrap().permissions, Some(0o600));
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_MKDIR);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/dir");
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_OPENDIR);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/dir");
            let mut dhb = BytesMut::new();
            put_bytes_string(&mut dhb, b"dir0").unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_HANDLE, id, &dhb),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_READDIR);
            assert_eq!(read_bytes(&mut b).unwrap().as_ref(), b"dir0");
            let mut nbody = BytesMut::new();
            nbody.put_u32(1);
            put_bytes_string(&mut nbody, b"sub.txt").unwrap();
            put_bytes_string(&mut nbody, b"-rw-r--r-- sub.txt").unwrap();
            nbody.put_u32(SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_EXTENDED);
            nbody.put_u64(123);
            nbody.put_u32(1);
            put_bytes_string(&mut nbody, b"ext").unwrap();
            put_bytes_string(&mut nbody, b"val").unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_NAME, id, &nbody),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_RMDIR);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/dir");
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_REMOVE);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/data.bin");
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_REALPATH);
            assert_eq!(read_string_lossy(&mut b).unwrap(), ".");
            let mut rbody = BytesMut::new();
            rbody.put_u32(1);
            put_bytes_string(&mut rbody, b"/home/alice").unwrap();
            put_bytes_string(&mut rbody, b"/home/alice").unwrap();
            rbody.put_u32(0);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_NAME, id, &rbody),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_SYMLINK);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/link");
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/target");
            server_tx
                .send(ChannelMsg::Data {
                    data: make_status_v3_frame(id, 0, "", ""),
                })
                .await
                .unwrap();

            let (t, id, mut b) = parse_client_request(server_rx.recv().await.unwrap());
            assert_eq!(t, SSH_FXP_READLINK);
            assert_eq!(read_string_lossy(&mut b).unwrap(), "/link");
            let mut lbody = BytesMut::new();
            lbody.put_u32(1);
            put_bytes_string(&mut lbody, b"/target").unwrap();
            put_bytes_string(&mut lbody, b"/target").unwrap();
            lbody.put_u32(0);
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_NAME, id, &lbody),
                })
                .await
                .unwrap();
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .unwrap();
        let handle = client
            .open(
                "/data.bin",
                SftpOpenFlags::READ | SftpOpenFlags::WRITE | SftpOpenFlags::CREAT,
                SftpAttrs::default(),
            )
            .await
            .unwrap();
        assert_eq!(handle.as_bytes(), &[0xDE, 0xAD, 0x00, 0xFF]);

        client
            .write(&handle, 64, Bytes::from_static(b"hello-zero-copy"))
            .await
            .unwrap();
        let data = client.read(&handle, 64, 15).await.unwrap();
        assert_eq!(data.as_ref(), b"hello-zero-copy");
        // 断言零拷贝: 返回的 Bytes 指针直接落在线上接收帧缓冲区内, 无二次拷贝.
        assert_eq!(
            data.as_ptr() as usize,
            expected_data_ptr.load(Ordering::Acquire)
        );
        assert_eq!(client.fstat(&handle).await.unwrap().size, Some(79));
        client
            .fsetstat(&handle, SftpAttrs::with_size(0))
            .await
            .unwrap();
        client.close_handle(&handle).await.unwrap();

        assert!(client.lstat("/link").await.unwrap().is_symlink());
        client
            .setstat("/data.bin", SftpAttrs::with_permissions(0o600))
            .await
            .unwrap();
        client.mkdir("/dir", SftpAttrs::default()).await.unwrap();
        let dh = client.opendir("/dir").await.unwrap();
        let entries = client.readdir(&dh).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].filename, "sub.txt");
        assert_eq!(entries[0].attrs.size, Some(123));
        client.rmdir("/dir").await.unwrap();
        client.remove("/data.bin").await.unwrap();
        assert_eq!(client.realpath(".").await.unwrap(), "/home/alice");
        client.symlink("/link", "/target").await.unwrap();
        assert_eq!(client.readlink("/link").await.unwrap(), "/target");

        client.close().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn mock_sftp_full_filesystem_delays_short_read_and_instant_close() {
        let fs = MockFs::shared();
        {
            let mut guard = fs.lock().unwrap();
            guard.mkdir_all("/a/b");
            guard.put_file("/a/b/file.bin", vec![0x5A; 10_000]);
            guard.put_symlink("/a/b/sym", "/a/b/file.bin");
        }
        let cfg = MockSftpConfig {
            posix_rename: false,
            max_read_chunk: Some(2_048),
            readdir_page_size: 1,
            max_open_dir_handles: Some(1),
            include_dot_entries: true,
            ..MockSftpConfig::default()
        };
        let mock = Arc::new(MockSftp::with_config(fs.clone(), cfg));

        // 短读 + EOF 返回空 Bytes.
        let h = mock
            .open("/a/b/file.bin", SftpOpenFlags::READ, SftpAttrs::default())
            .await
            .unwrap();
        let first = mock.read(&h, 0, 8_192).await.unwrap();
        assert_eq!(first.len(), 2_048);
        assert!(mock.read(&h, 10_000, 1024).await.unwrap().is_empty());
        mock.close_handle(&h).await.unwrap();

        // 符号链接 stat vs lstat 与 readlink/symlink.
        assert!(mock.lstat("/a/b/sym").await.unwrap().is_symlink());
        assert!(mock.stat("/a/b/sym").await.unwrap().is_file());
        assert_eq!(mock.readlink("/a/b/sym").await.unwrap(), "/a/b/file.bin");
        mock.symlink("/a/b/sym2", "/a/b/file.bin").await.unwrap();
        assert!(
            mock.open(
                "/a/b/sym2",
                SftpOpenFlags::CREAT | SftpOpenFlags::WRITE | SftpOpenFlags::EXCL,
                SftpAttrs::default()
            )
            .await
            .unwrap_err()
            .is_failure()
        );

        // 分页 readdir + 并发目录句柄上限限制.
        let d1 = mock.opendir("/a/b").await.unwrap();
        assert!(mock.opendir("/a").await.unwrap_err().is_failure());
        let mut names = Vec::new();
        loop {
            let page = mock.readdir(&d1).await.unwrap();
            if page.is_empty() {
                break;
            }
            assert_eq!(page.len(), 1);
            names.extend(page.into_iter().map(|e| e.filename));
        }
        assert!(names.contains(&".".to_owned()));
        assert!(names.contains(&"file.bin".to_owned()));
        mock.close_handle(&d1).await.unwrap();

        // posix_rename 未启用时返回 OpUnsupported, 标准 rename 拒绝覆盖已存在文件.
        assert!(
            mock.posix_rename("/a/b/file.bin", "/a/b/sym")
                .await
                .unwrap_err()
                .is_unsupported()
        );
        assert!(
            mock.rename("/a/b/file.bin", "/a/b/sym")
                .await
                .unwrap_err()
                .is_failure()
        );

        // 注入高延迟后, close() 必须瞬时唤醒挂起操作返回 Closed.
        mock.set_delay(Duration::from_secs(30));
        let slow_mock = mock.clone();
        let slow_task = tokio::spawn(async move { slow_mock.stat("/a/b/file.bin").await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        mock.close().await.unwrap();
        let err = tokio::time::timeout(Duration::from_millis(200), slow_task)
            .await
            .expect("MockSftp close 应瞬时唤醒延迟中的请求")
            .unwrap()
            .unwrap_err();
        assert_eq!(err, SftpError::Closed);
    }

    #[tokio::test]
    async fn russh_sftp_v3_limits_transport_or_protocol_failure_rejects_init() {
        // 1) VERSION 带 limits@openssh.com 后远端立刻 EOF: init 必须报错并关闭通道, 严禁返回死客户端.
        let (reader, writer, server_tx, mut server_rx, closed_flag) = make_test_pair();
        tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[(EXT_LIMITS, "1")]),
                })
                .await
                .unwrap();
            let _ = server_rx.recv().await;
            let _ = server_tx.send(ChannelMsg::Eof).await;
        });
        let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .err()
            .expect("limits 探测遇 EOF 必须让 init 失败");
        assert_eq!(err, SftpError::Closed);
        assert!(closed_flag.load(Ordering::Acquire));

        // 2) limits 返回截断的畸形 EXTENDED_REPLY (协议错包): init 必须返回 Protocol 错误并关闭通道.
        let (reader, writer, server_tx, mut server_rx, closed_flag) = make_test_pair();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[(EXT_LIMITS, "1")]),
                })
                .await
                .unwrap();
            let (_, id, _) = parse_client_request(server_rx.recv().await.unwrap());
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_EXTENDED_REPLY, id, &[0, 0, 0, 1]),
                })
                .await
                .unwrap();
            let _ = done_rx.await;
        });
        let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .err()
            .expect("limits 返回畸形包必须让 init 失败");
        assert!(matches!(err, SftpError::Protocol(_)));
        assert!(closed_flag.load(Ordering::Acquire));
        let _ = done_tx.send(());

        // 3) limits 写帧本身阻塞至超时 (WriteFrameGuard 触发关通道): init 必须返回 Closed 而非死客户端.
        let (s2c_tx, s2c_rx) = mpsc::channel(4);
        let (c2s_tx, mut c2s_rx) = mpsc::channel(1);
        let c2s_blocker = c2s_tx.clone();
        let closed_flag = Arc::new(AtomicBool::new(false));
        let reader = FrameReader::Test(s2c_rx);
        let writer = FrameWriter::Test {
            tx: c2s_tx,
            closed_flag: closed_flag.clone(),
        };
        let (done_tx, done_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = c2s_rx.recv().await.unwrap();
            // 故意先塞满唯一出站槽位, 让后续 limits 写帧阻塞在 write_frame 直至超时.
            c2s_blocker.send(Bytes::from_static(b"stall")).await.unwrap();
            s2c_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[(EXT_LIMITS, "1")]),
                })
                .await
                .unwrap();
            let _ = done_rx.await;
        });
        let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_millis(40))
            .await
            .err()
            .expect("limits 写帧超时关闭通道后 init 必须报错");
        assert_eq!(err, SftpError::Closed);
        assert!(closed_flag.load(Ordering::Acquire));
        let _ = done_tx.send(());

        // 4) limits 写完帧后仅等回包超时、通道仍健康: 静默回落保守默认值且后续操作正常.
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[(EXT_LIMITS, "1")]),
                })
                .await
                .unwrap();
            // 消费 limits 请求但不回包, 触发探针等待超时.
            let _limits_req = server_rx.recv().await.unwrap();
            // 正常回应后续 stat 请求, 验证通道完全健康.
            if let Some(stat_req) = server_rx.recv().await {
                let (ptype, id, _) = parse_client_request(stat_req);
                assert_eq!(ptype, SSH_FXP_STAT);
                let mut abody = BytesMut::new();
                put_attrs(&mut abody, &SftpAttrs::with_size(777));
                server_tx
                    .send(ChannelMsg::Data {
                        data: make_reply_frame(SSH_FXP_ATTRS, id, &abody),
                    })
                    .await
                    .unwrap();
            }
            let _ = done_rx.await;
        });
        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_millis(40))
            .await
            .expect("通道健康时 limits 回包超时应静默回落保守默认值");
        assert!(!client.is_closed());
        assert_eq!(client.limits(), SftpLimits::conservative_default());
        assert_eq!(client.stat("/ok").await.unwrap().size, Some(777));
        client.close().await.unwrap();
        let _ = done_tx.send(());
    }

    #[test]
    fn frame_decoder_releases_backing_buffer_after_large_fragmented_frame() {
        let payload = vec![0x42u8; 300 * 1024];
        let wire = make_reply_frame(SSH_FXP_DATA, 1, &payload);
        let split_at = 100 * 1024;

        let mut decoder = FrameDecoder::new();
        let mut out = Vec::new();
        decoder
            .push_and_drain(wire.slice(..split_at), &mut out)
            .unwrap();
        assert!(out.is_empty());
        assert!(decoder.buf.capacity() >= wire.len());

        decoder
            .push_and_drain(wire.slice(split_at..), &mut out)
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), wire.len() - 4);
        assert!(decoder.buf.is_empty());
        assert_eq!(decoder.buf.capacity(), 0);
        // 确认解码出的 frame 不与 decoder.buf 共享残留大分配 (frame 已独立切出, decoder.buf 已重置为新空缓冲).
        assert_ne!(decoder.buf.as_ptr(), out[0].as_ptr());
    }

    #[tokio::test]
    async fn russh_sftp_v3_dropping_inflight_future_preserves_healthy_session() {
        let (s2c_tx, s2c_rx) = mpsc::channel(8);
        let (c2s_tx, mut c2s_rx) = mpsc::channel(1);
        let c2s_blocker = c2s_tx.clone();
        let closed_flag = Arc::new(AtomicBool::new(false));
        let reader = FrameReader::Test(s2c_rx);
        let writer = FrameWriter::Test {
            tx: c2s_tx,
            closed_flag: closed_flag.clone(),
        };
        let (release_tx, release_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let _init = c2s_rx.recv().await.unwrap();
            // 预先塞满容量为 1 的出站队列, 让后续请求在后台写协程的 write_frame 中阻塞.
            c2s_blocker.send(Bytes::from_static(b"stall")).await.unwrap();
            s2c_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[]),
                })
                .await
                .unwrap();

            // 等调用方取消并丢弃 Future 后再放行出站阻塞.
            let _ = release_rx.await;
            let marker = c2s_rx.recv().await.unwrap();
            assert_eq!(marker.as_ref(), b"stall");

            // 后台写协程仍完整交付被取消请求的帧, 通道未撕裂.
            let cancelled_req = c2s_rx.recv().await.unwrap();
            let (ptype1, id1, mut body1) = parse_client_request(cancelled_req);
            assert_eq!(ptype1, SSH_FXP_STAT);
            assert_eq!(read_string_lossy(&mut body1).unwrap(), "/cancelled");
            let mut attr1 = BytesMut::new();
            put_attrs(&mut attr1, &SftpAttrs::with_size(111));
            s2c_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_ATTRS, id1, &attr1),
                })
                .await
                .unwrap();

            // 后续正常请求仍可在同一条健康通道上完成.
            let ok_req = c2s_rx.recv().await.unwrap();
            let (ptype2, id2, mut body2) = parse_client_request(ok_req);
            assert_eq!(ptype2, SSH_FXP_STAT);
            assert_eq!(read_string_lossy(&mut body2).unwrap(), "/after");
            let mut attr2 = BytesMut::new();
            put_attrs(&mut attr2, &SftpAttrs::with_size(999));
            s2c_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_ATTRS, id2, &attr2),
                })
                .await
                .unwrap();
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .unwrap();
        // 写路径阻塞时主动超时丢弃 Future, 验证不会误杀底层通道.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), client.stat("/cancelled"))
                .await
                .is_err()
        );
        assert!(!client.is_closed());
        assert!(!closed_flag.load(Ordering::Acquire));

        let _ = release_tx.send(());
        let attrs = tokio::time::timeout(Duration::from_secs(2), client.stat("/after"))
            .await
            .expect("放行后后续请求不应卡死")
            .expect("丢弃在途 Future 后通道仍应保持健康");
        assert_eq!(attrs.size, Some(999));
        client.close().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn russh_sftp_v3_late_handle_reply_auto_sends_close() {
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
        let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
        let (closed_seen_tx, closed_seen_rx) = oneshot::channel::<()>();
        let raw_handle = Bytes::from_static(b"\x00\xfeleaked-handle");
        let expected_handle = raw_handle.clone();

        let server = tokio::spawn(async move {
            let _init = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[]),
                })
                .await
                .unwrap();

            // 收到 OPEN 后等调用方超时丢弃 Future, 再迟到回复 SSH_FXP_HANDLE.
            let open_req = server_rx.recv().await.unwrap();
            let (ptype, open_id, _) = parse_client_request(open_req);
            assert_eq!(ptype, SSH_FXP_OPEN);
            let _ = dropped_rx.await;

            let mut handle_body = BytesMut::new();
            put_bytes_string(&mut handle_body, raw_handle.as_ref()).unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_HANDLE, open_id, &handle_body),
                })
                .await
                .unwrap();

            // 客户端必须自动补发 SSH_FXP_CLOSE 归还该句柄.
            let close_req = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
                .await
                .expect("迟到 HANDLE 后应在短时间内自动补发 CLOSE")
                .expect("通道不应提前断开");
            let (close_type, close_id, mut close_body) = parse_client_request(close_req);
            assert_eq!(close_type, SSH_FXP_CLOSE);
            assert_eq!(read_bytes(&mut close_body).unwrap(), expected_handle);

            // 回复 CLOSE 后通知客户端继续发起正常 STAT, 验证会话未受影响.
            let mut ok_status = BytesMut::new();
            ok_status.put_u32(SftpStatusCode::Ok.as_u32());
            put_bytes_string(&mut ok_status, b"").unwrap();
            put_bytes_string(&mut ok_status, b"").unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_STATUS, close_id, &ok_status),
                })
                .await
                .unwrap();
            let _ = closed_seen_tx.send(());

            let stat_req = server_rx.recv().await.unwrap();
            let (stat_type, stat_id, _) = parse_client_request(stat_req);
            assert_eq!(stat_type, SSH_FXP_STAT);
            let mut abody = BytesMut::new();
            put_attrs(&mut abody, &SftpAttrs::with_size(512));
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_ATTRS, stat_id, &abody),
                })
                .await
                .unwrap();
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(25),
                client.open("/slow-open", SftpOpenFlags::READ, SftpAttrs::default()),
            )
            .await
            .is_err()
        );
        let _ = dropped_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), closed_seen_rx)
            .await
            .expect("等待客户端自动补发 CLOSE 超时")
            .unwrap();

        let attrs = tokio::time::timeout(Duration::from_secs(2), client.stat("/healthy"))
            .await
            .expect("自动补发 CLOSE 后通道应保持健康")
            .unwrap();
        assert_eq!(attrs.size, Some(512));
        client.close().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn russh_sftp_v3_dropped_after_oneshot_buffered_handle_still_sends_close() {
        let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
        let (replied_tx, replied_rx) = oneshot::channel::<()>();
        let (closed_seen_tx, closed_seen_rx) = oneshot::channel::<()>();
        let raw_handle = Bytes::from_static(b"\x01\x02buffered-handle");
        let expected_handle = raw_handle.clone();

        let server = tokio::spawn(async move {
            let _init = server_rx.recv().await.unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_version_frame(3, &[]),
                })
                .await
                .unwrap();

            // 收到 OPEN 后立即回复 SSH_FXP_HANDLE, 使 reader 协程在调用方再次 poll 前先将句柄送入 oneshot 缓冲.
            let open_req = server_rx.recv().await.unwrap();
            let (ptype, open_id, _) = parse_client_request(open_req);
            assert_eq!(ptype, SSH_FXP_OPEN);
            let mut handle_body = BytesMut::new();
            put_bytes_string(&mut handle_body, raw_handle.as_ref()).unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_HANDLE, open_id, &handle_body),
                })
                .await
                .unwrap();
            let _ = replied_tx.send(());

            // 调用方未再次 poll 即丢弃 open Future: PendingRequestGuard::drop 必须取出缓冲句柄并补发 CLOSE.
            let close_req = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
                .await
                .expect("drop 已落入 oneshot 的 HANDLE 后必须自动补发 CLOSE")
                .expect("通道不应提前关闭");
            let (close_type, close_id, mut close_body) = parse_client_request(close_req);
            assert_eq!(close_type, SSH_FXP_CLOSE);
            assert_eq!(read_bytes(&mut close_body).unwrap(), expected_handle);

            let mut ok_status = BytesMut::new();
            ok_status.put_u32(SftpStatusCode::Ok.as_u32());
            put_bytes_string(&mut ok_status, b"").unwrap();
            put_bytes_string(&mut ok_status, b"").unwrap();
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_STATUS, close_id, &ok_status),
                })
                .await
                .unwrap();
            let _ = closed_seen_tx.send(());

            // 保持服务端存活并继续响应后续 STAT, 验证 Drop 补发 CLOSE 后会话仍健康可用.
            let stat_req = server_rx.recv().await.unwrap();
            let (stat_type, stat_id, _) = parse_client_request(stat_req);
            assert_eq!(stat_type, SSH_FXP_STAT);
            let mut abody = BytesMut::new();
            put_attrs(&mut abody, &SftpAttrs::with_size(640));
            server_tx
                .send(ChannelMsg::Data {
                    data: make_reply_frame(SSH_FXP_ATTRS, stat_id, &abody),
                })
                .await
                .unwrap();
        });

        let client = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
            .await
            .unwrap();
        {
            let mut open_fut = client.open("/race-open", SftpOpenFlags::READ, SftpAttrs::default());
            // 仅驱动一次 poll 把请求入队并挂起在 rx.await, 不再继续 poll.
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(open_fut.as_mut().poll(&mut cx).is_pending());

            // 等服务端发回 HANDLE 且后台读协程将其写入 oneshot.
            replied_rx.await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            // 直接 drop open_fut (模拟外层 select!/timeout 在未再次 poll rx 时取消).
            drop(open_fut);
        }

        tokio::time::timeout(Duration::from_secs(2), closed_seen_rx)
            .await
            .expect("等待 Drop 补发 CLOSE 超时")
            .unwrap();
        assert!(!client.is_closed());
        let attrs = tokio::time::timeout(Duration::from_secs(2), client.stat("/still-ok"))
            .await
            .expect("Drop 补发 CLOSE 后后续请求不应超时")
            .unwrap();
        assert_eq!(attrs.size, Some(640));
        client.close().await.unwrap();
        server.await.unwrap();
    }

    #[test]
    fn attrs_is_regular_or_unknown_accepts_mode_without_s_ifmt() {
        // 标准 POSIX 普通文件 (带 S_IFREG).
        let posix_file = SftpAttrs {
            size: Some(128),
            permissions: Some(S_IFREG | 0o644),
            ..SftpAttrs::default()
        };
        assert!(posix_file.is_regular_or_unknown());

        // Go io/fs 或对象存储网关仅返回低位权限 (0o644, 不含 S_IFMT) 且带 size.
        let gateway_file = SftpAttrs {
            size: Some(0),
            permissions: Some(0o644),
            ..SftpAttrs::default()
        };
        assert!(gateway_file.is_regular_or_unknown());
        assert!(!gateway_file.is_dir());
        assert!(!gateway_file.is_symlink());
        assert!(!gateway_file.is_other());

        // 完全无 permissions 但带 size.
        let no_perm_file = SftpAttrs {
            size: Some(4096),
            permissions: None,
            ..SftpAttrs::default()
        };
        assert!(no_perm_file.is_regular_or_unknown());

        // 无 S_IFMT 且缺少 size 时不误判为可下载文件.
        let no_size = SftpAttrs {
            size: None,
            permissions: Some(0o644),
            ..SftpAttrs::default()
        };
        assert!(!no_size.is_regular_or_unknown());

        // 目录、符号链接与 FIFO 等显式非普通文件必须严格拒绝.
        let dir = SftpAttrs {
            size: Some(4096),
            permissions: Some(S_IFDIR | 0o755),
            ..SftpAttrs::default()
        };
        assert!(!dir.is_regular_or_unknown());

        let symlink = SftpAttrs {
            size: Some(16),
            permissions: Some(S_IFLNK | 0o777),
            ..SftpAttrs::default()
        };
        assert!(!symlink.is_regular_or_unknown());

        let fifo = SftpAttrs {
            size: Some(0),
            permissions: Some(0o010644),
            ..SftpAttrs::default()
        };
        assert!(!fifo.is_regular_or_unknown());
    }

    #[tokio::test]
    async fn russh_sftp_v3_handshake_distinguishes_missing_sftp_server_from_network_close() {
        // 1) Dropbear 缺 /usr/libexec/sftp-server: 依次发 stderr + Eof + ExitStatus(127) + Close -> 识别为 SubsystemUnavailable.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx
                    .send(ChannelMsg::ExtendedData {
                        data: Bytes::from_static(b"/bin/ash: /usr/libexec/sftp-server: not found\n"),
                        ext: 1,
                    })
                    .await;
                let _ = server_tx.send(ChannelMsg::Eof).await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 127 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .expect("缺 sftp-server 时初始化必须报错");
            assert!(err.is_subsystem_unavailable(), "应归类为 SubsystemUnavailable, 实际为 {err:?}");
            assert!(err.is_definite());
            assert!(!err.is_transport_lost());
            server.await.unwrap();
        }

        // 2) 非零退出码 (1) 且 stderr 明确报 sftp-server No such file -> 识别为 SubsystemUnavailable.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx
                    .send(ChannelMsg::ExtendedData {
                        data: Bytes::from_static(b"exec /usr/libexec/sftp-server: No such file or directory\n"),
                        ext: 1,
                    })
                    .await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 1 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert!(err.is_subsystem_unavailable(), "退出码 1 + sftp-server 缺失 stderr 应识别为 SubsystemUnavailable: {err:?}");
            server.await.unwrap();
        }

        // 3) 普通网络断连 (仅发 Eof + Close, 无退出码) -> 严格保持为 SftpError::Closed, 不误判为无 SFTP 服务.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx.send(ChannelMsg::Eof).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert_eq!(err, SftpError::Closed);
            assert!(err.is_transport_lost());
            server.await.unwrap();
        }

        // 4) 非零退出码 (1) 但无相关 stderr (如临时权限/资源失败) -> 保守保持为 SftpError::Closed, 防止误杀正常服务器.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 1 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert_eq!(err, SftpError::Closed);
            server.await.unwrap();
        }

        // 5) 写端在发 SSH_FXP_INIT 前即遇 Closed, 排空读端缓存的 stderr + ExitStatus(127) 仍应精准识别 SubsystemUnavailable.
        {
            let (reader, writer, server_tx, server_rx, _closed_flag) = make_test_pair();
            drop(server_rx);
            server_tx
                .send(ChannelMsg::ExtendedData {
                    data: Bytes::from_static(b"ash: /usr/libexec/sftp-server: not found\n"),
                    ext: 1,
                })
                .await
                .unwrap();
            server_tx
                .send(ChannelMsg::ExitStatus { exit_status: 127 })
                .await
                .unwrap();
            server_tx.send(ChannelMsg::Close).await.unwrap();
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert!(err.is_subsystem_unavailable(), "写端先关时排空读端应识别 SubsystemUnavailable: {err:?}");
        }

        // 6) 仅发 Eof 而不发 Close (连接悬挂): eof_grace 到期后应返回 Closed 而非误报 Timeout.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let (done_tx, done_rx) = oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx.send(ChannelMsg::Eof).await;
                let _ = done_rx.await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_millis(80))
                .await
                .err()
                .unwrap();
            assert_eq!(err, SftpError::Closed, "仅 Eof 宽限到期应返回 Closed 而非 Timeout");
            let _ = done_tx.send(());
            server.await.unwrap();
        }

        // 7) 已收到部分 SFTP 字节后再遇 ExitStatus(127) + Close -> 属于中途异常中断, 保持为 SftpError::Closed.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                // 只发半截帧头 (2 字节), 表明 SFTP 进程已启动并吐出字节.
                let _ = server_tx
                    .send(ChannelMsg::Data {
                        data: Bytes::from_static(&[0x00, 0x00]),
                    })
                    .await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 127 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert_eq!(err, SftpError::Closed);
            server.await.unwrap();
        }

        // 8) 普通服务器 sftp-server 临时资源错误 (exit 1 + "sftp-server: Too many open files") -> 不得误判为未安装, 保持可重试 Closed.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx
                    .send(ChannelMsg::ExtendedData {
                        data: Bytes::from_static(b"sftp-server: Too many open files\n"),
                        ext: 1,
                    })
                    .await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 1 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert_eq!(err, SftpError::Closed);
            assert!(err.is_transport_lost());
            server.await.unwrap();
        }

        // 9) 普通服务器无关路径报错 (exit 1 + "/home/app: No such file or directory") -> 不含 sftp 关键词, 保持可重试 Closed.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx
                    .send(ChannelMsg::ExtendedData {
                        data: Bytes::from_static(b"/home/app: No such file or directory\n"),
                        ext: 1,
                    })
                    .await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 1 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert_eq!(err, SftpError::Closed);
            assert!(err.is_transport_lost());
            server.await.unwrap();
        }

        // 10) 明确回报 "subsystem request failed" + 非零退出码 -> 归类为 SubsystemUnavailable.
        {
            let (reader, writer, server_tx, mut server_rx, _closed_flag) = make_test_pair();
            let server = tokio::spawn(async move {
                let _ = server_rx.recv().await;
                let _ = server_tx
                    .send(ChannelMsg::ExtendedData {
                        data: Bytes::from_static(b"subsystem request failed on channel 0\n"),
                        ext: 1,
                    })
                    .await;
                let _ = server_tx.send(ChannelMsg::ExitStatus { exit_status: 255 }).await;
                let _ = server_tx.send(ChannelMsg::Close).await;
            });
            let err = RusshSftpV3::init_from_parts(reader, writer, Duration::from_secs(5))
                .await
                .err()
                .unwrap();
            assert!(err.is_subsystem_unavailable());
            server.await.unwrap();
        }
    }
}
