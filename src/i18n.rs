use std::sync::atomic::{AtomicU8, Ordering};

// 界面语言: 0 中文 (默认), 1 英文; 全局原子存储, 界面线程切换后后台弹窗与自检立即生效.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Zh = 0,
    En = 1,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

#[inline]
pub fn current() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == 1 {
        Lang::En
    } else {
        Lang::Zh
    }
}

#[inline]
pub fn is_en() -> bool {
    current() == Lang::En
}

pub fn set(c_lang: Lang) {
    CURRENT.store(c_lang as u8, Ordering::Relaxed);
}

pub fn from_code(c_code: &str) -> Lang {
    if c_code.eq_ignore_ascii_case("en") {
        Lang::En
    } else {
        Lang::Zh
    }
}

pub fn code(c_lang: Lang) -> &'static str {
    match c_lang {
        Lang::Zh => "zh",
        Lang::En => "en",
    }
}

#[inline]
pub fn t(c_zh: &'static str, c_en: &'static str) -> &'static str {
    if is_en() { c_en } else { c_zh }
}

// 默认分组在配置和逻辑中固定存为 "默认", 仅在显示层按语言映射为 "Default".
#[inline]
pub fn display_group(c_group: &str) -> &str {
    if c_group.is_empty() || c_group == "默认" {
        t("默认", "Default")
    } else {
        c_group
    }
}

// 后台兜底客户端名称显示层映射.
#[inline]
pub fn display_client(c_name: &str) -> &str {
    if is_en() && c_name == "AI 客户端" {
        "AI Client"
    } else {
        c_name
    }
}

// 界面报错与状态提示本地化: 中文模式将常见服务器英文错误转为中文, 英文模式将后台中文错误与断连摘要转为英文.
// 只用于界面展示, 不影响后台状态前缀匹配和 MCP 协议返回.
pub fn localize_error(c_error: &str) -> String {
    if !is_en() {
        if c_error.is_empty() {
            return String::new();
        }
        return replace_table(c_error, EN_TO_ZH);
    }
    // 英文模式下全部动态模板与 ZH_TO_EN 键均含中文非 ASCII 字符, 纯 ASCII/空串直接 O(1) 原样返回.
    if c_error.is_ascii() {
        return c_error.to_owned();
    }
    let mut z_text = c_error.to_owned();
    // 先处理带数字或路径参数的动态模板, 再做静态短语替换 (长短语在前避免中英混杂).
    replace_span(&mut z_text, " · 已连接 ", " 秒", |c| {
        localize_cn_duration_body(c).map(|l_dur| format!(" · Connected {l_dur}"))
    });
    replace_digits(&mut z_text, " · 期间疑似系统休眠约 ", " 秒", |c| format!(" · Possible sleep ~{c}s"));
    replace_digits(&mut z_text, " · 业务收包 ", " 秒前", |c| format!(" · Data {c}s ago"));
    replace_digits(&mut z_text, " · 探活 ", " 秒前", |c| format!(" · Keepalive {c}s ago"));
    replace_digits(&mut z_text, " · TCP 收包 ", " 秒前", |c| format!(" · TCP rx {c}s ago"));
    replace_digits(&mut z_text, " · 已重协商 ", " 次", |c| format!(" · Rekeyed {c}x"));
    replace_digits(&mut z_text, "等待服务器响应超时 (", " 秒)", |c| format!("Server response timed out ({c}s)"));
    replace_digits(&mut z_text, "自动重连 ", " 次仍失败", |c| format!("Failed after {c} auto-reconnects"));
    replace_digits(&mut z_text, "连续自动重连 ", " 次后很快断开, 已停止自动重连", |c| {
        format!("Disconnected shortly after {c} consecutive auto-reconnects; auto-reconnect stopped")
    });
    replace_digits(&mut z_text, "自动重连 ", " 次失败 (", |c| format!("Auto-reconnect failed after {c} attempts ("));
    replace_digits(&mut z_text, "端口 ", " 被其他程序占用, 请换一个", |c| format!("Port {c} is in use by another app; pick another"));
    replace_digits(&mut z_text, "端口 ", " 被占用, 请换一个", |c| format!("Port {c} is in use; pick another"));
    replace_digits(&mut z_text, "命令超过 ", " 秒未完成", |c| format!("Command timed out after {c}s"));
    replace_digits(&mut z_text, "命令输出超过 ", " KiB 上限", |c| format!("Command output exceeded {c} KiB limit"));
    replace_digits(&mut z_text, "文件夹超过 ", " 项, 请分批传输", |c| format!("Folder exceeds {c} items; transfer in smaller batches"));
    replace_digits(&mut z_text, "一次最多删除 ", " 项", |c| format!("Delete up to {c} items at once"));
    replace_digits(&mut z_text, "最多保存 ", " 个代理", |c| format!("Maximum {c} proxies allowed"));
    replace_digits(&mut z_text, "远端文件时间超过 ", " 项上限", |c| format!("Remote file timestamps exceeded {c} limit"));
    replace_digits(&mut z_text, "FinalShell 认证方式 ", " 暂不支持", |c| format!("FinalShell auth type {c} is not supported"));
    replace_digits(&mut z_text, "SFTP 帧长度 ", " 超过安全上限 ", |c| format!("SFTP frame length {c} exceeds limit "));
    replace_span(&mut z_text, "SFTP 字段 ", " 长度超出 u32 上限", |c| {
        (!c.contains(char::is_whitespace)).then(|| format!("SFTP field {c} length exceeds u32 limit"))
    });
    replace_digits(&mut z_text, "SFTP 字符串声明长度 ", " 超出剩余字节 ", |c| {
        format!("SFTP string length {c} exceeds remaining bytes ")
    });
    replace_digits(&mut z_text, "SFTP ATTRS 扩展属性数 ", " 超出剩余帧长度", |c| {
        format!("SFTP ATTRS extended count {c} exceeds remaining frame length")
    });
    replace_digits(&mut z_text, "SFTP NAME 条目数 ", " 超出剩余帧长度", |c| {
        format!("SFTP NAME entry count {c} exceeds remaining frame length")
    });
    replace_digits(&mut z_text, "临时文件创建结果未知或清理失败, 可能遗留 ", " 项 (如 ", |c| {
        format!("Temp file state unknown or cleanup failed; {c} item(s) may remain (e.g. ")
    });
    replace_digits(&mut z_text, ": 期望 ", " B, 实际 ", |c| format!(": expected {c} B, got "));
    replace_span(&mut z_text, "连接服务器 ", " 超时", |c| {
        (!c.contains(char::is_whitespace)).then(|| format!("Connection to server {c} timed out"))
    });
    replace_span(&mut z_text, "连接代理 ", " 超时", |c| {
        (!c.contains(char::is_whitespace)).then(|| format!("Connection to proxy {c} timed out"))
    });
    replace_span(&mut z_text, "经代理「", "」连接失败", |c| Some(format!("Connection via proxy \"{c}\" failed")));
    replace_span(&mut z_text, "代理名称不能是「", "」", |c| Some(format!("Proxy name cannot be \"{c}\"")));
    replace_span(&mut z_text, "读取导入文件 ", " 失败", |c| Some(format!("Failed to read import file {c}")));
    replace_span(&mut z_text, "解析导入文件 ", " 失败", |c| Some(format!("Failed to parse import file {c}")));
    replace_span(&mut z_text, "导入文件 ", " 顶层必须是对象或数组", |c| Some(format!("Import file {c} root must be an object or array")));
    replace_span(&mut z_text, "导入文件 ", " 没有连接记录", |c| Some(format!("Import file {c} has no host entries")));
    replace_span(&mut z_text, "准备导出连接 ", " 失败", |c| Some(format!("Failed to prepare host {c} for export")));
    replace_span(&mut z_text, "已导入 ", " 条连接, 保存后续连接失败", |c| {
        is_digits(c).then(|| format!("Imported {c} host(s), failed to save remaining"))
    });
    replace_span(&mut z_text, "旧文件可能已改名为 ", ", 请核对", |c| {
        c.split_once(", 新文件保留在 ").map(|(l_a, l_b)| {
            format!("old file may have been renamed to {l_a}, new file kept at {l_b}; please check")
        })
    });
    replace_span(&mut z_text, "新文件可能已就位于 ", ", 请核对后自行删除备份", |c| {
        c.split_once(", 旧文件备份保留在 ").map(|(l_a, l_b)| {
            format!("new file may be at {l_a}, old backup kept at {l_b}; check and remove backup manually")
        })
    });
    replace_span(&mut z_text, "新文件可能已就位于 ", ", 请核对", |c| {
        c.split_once(", 也可能仍在 ").map(|(l_a, l_b)| {
            format!("new file may be at {l_a} or still at {l_b}; please check")
        })
    });
    replace_folder_summary(&mut z_text);
    replace_table(&z_text, ZH_TO_EN)
}

// 断连完整诊断行本地化 (用于「复制诊断」按钮, 按 " | " 字段结构转换, 不改写主机名与原始错误).
pub fn localize_disconnect_detail(c_detail: &str) -> String {
    if !is_en() || c_detail.is_empty() {
        return c_detail.to_owned();
    }
    let mut z_parts = Vec::new();
    for l_part in c_detail.split(" | ") {
        if let Some(l_val) = l_part.strip_prefix("原因: ") {
            z_parts.push(format!("Reason: {}", localize_error(l_val)));
        } else if let Some(l_val) = l_part.strip_prefix("原始错误: ") {
            z_parts.push(format!("Raw error: {l_val}"));
        } else if let Some(l_val) = l_part.strip_prefix("路径: ") {
            let l_route = if let Some(l_rest) = l_val.strip_prefix("直连 (命中 Fake-IP/TUN)") {
                format!("Direct (Fake-IP/TUN){l_rest}")
            } else if let Some(l_rest) = l_val.strip_prefix("经代理") {
                format!("Via Proxy{l_rest}")
            } else if let Some(l_rest) = l_val.strip_prefix("直连") {
                format!("Direct{l_rest}")
            } else {
                l_val.to_owned()
            };
            z_parts.push(format!("Route: {l_route}"));
        } else if let Some(l_val) = l_part.strip_prefix("服务端: ") {
            z_parts.push(format!("Server: {l_val}"));
        } else if let Some(l_val) = l_part.strip_prefix("算法: ") {
            z_parts.push(format!("Crypto: {l_val}"));
        } else if let Some(l_val) = l_part.strip_prefix("已连接: ") {
            let l_dur = l_val
                .strip_suffix(" 秒")
                .and_then(localize_cn_duration_body)
                .unwrap_or_else(|| l_val.to_owned());
            z_parts.push(format!("Connected: {l_dur}"));
        } else if let Some(l_val) = l_part.strip_prefix("流量: ") {
            z_parts.push(format!("Traffic: {l_val}"));
        } else if let Some(l_val) = l_part.strip_prefix("间隔: ") {
            let l_gaps = l_val
                .replace("业务=", "data=")
                .replace("探活=", "keepalive=")
                .replace("tcp收=", "tcp_rx=")
                .replace("tcp发=", "tcp_tx=");
            z_parts.push(format!("Last: {l_gaps}"));
        } else if let Some(l_val) = l_part.strip_prefix("休眠: ") {
            let l_sleep = if l_val == "无" { "none" } else { l_val };
            z_parts.push(format!("Sleep: {l_sleep}"));
        } else {
            z_parts.push(l_part.to_owned());
        }
    }
    z_parts.join(" | ")
}

// 传输任务的 stdout / stderr 诊断文本本地化 (仅用于上传/下载任务, 不触碰远端命令的原始输出).
pub fn localize_transfer_output(c_text: &str) -> String {
    if !is_en() || c_text.is_empty() {
        return c_text.to_owned();
    }
    let mut z_lines = Vec::new();
    for l_line in c_text.lines() {
        z_lines.push(localize_transfer_line(l_line));
    }
    let mut z_out = z_lines.join("\n");
    if c_text.ends_with('\n') {
        z_out.push('\n');
    }
    z_out
}

// 命令任务仅本地化系统自动释放输出时的占位提示, 保留远端命令原始输出.
pub fn localize_command_output(c_text: &str) -> &str {
    if is_en() && c_text == "(输出已释放: 只保留最近任务的输出)" {
        "(Output evicted: only recent task outputs are kept)"
    } else {
        c_text
    }
}

// MCP 侧栏活动目标与执行内容本地化.
pub fn localize_mcp_detail(c_detail: &str) -> String {
    if !is_en() {
        return c_detail.to_owned();
    }
    match c_detail {
        "全部会话" => "All sessions".into(),
        "本机" => "Local".into(),
        _ => match c_detail.strip_prefix("[默认] ") {
            Some(l_rest) => format!("[Default] {l_rest}"),
            None => c_detail.to_owned(),
        },
    }
}

pub fn localize_mcp_info(c_method: &str, c_info: &str) -> String {
    if !is_en() || c_info.is_empty() {
        return c_info.to_owned();
    }
    match c_method {
        "input_admin_password" if c_info == "[管理员密码]" => "[Admin password]".into(),
        "upload_file" | "download_file" => c_info.replacen("\n到 ", "\nto ", 1),
        "connect" | "reconnect" if c_info == "仅文件" => "Files only".into(),
        "write_terminal" => c_info.replace(" [回车]", " [Enter]").replace("[退格]", "[Backspace]"),
        _ => c_info.to_owned(),
    }
}

// 登录认证弹窗提示本地化 (密码 / 私钥口令).
pub fn localize_auth_prompt(c_prompt: &str) -> String {
    if !is_en() {
        return c_prompt.to_owned();
    }
    if let Some(l_rest) = c_prompt.strip_suffix(" 的 SSH 密码") {
        if let Some(l_target) = l_rest.strip_prefix("密码错误, 请重新输入 ") {
            return format!("Incorrect password. Re-enter SSH password for {l_target}");
        }
        return format!("SSH password for {l_rest}");
    }
    if let Some(l_rest) = c_prompt.strip_suffix(" 的口令") {
        if let Some(l_path) = l_rest.strip_prefix("口令错误, 请重新输入 私钥 ") {
            return format!("Incorrect passphrase. Re-enter passphrase for key {l_path}");
        }
        if let Some(l_path) = l_rest.strip_prefix("私钥 ") {
            return format!("Passphrase for key {l_path}");
        }
    }
    c_prompt.to_owned()
}

fn localize_transfer_line(c_line: &str) -> String {
    if c_line == "经独立 SSH 连接传输" {
        return "Transferred via dedicated SSH connection".into();
    }
    if c_line == "文件夹内传输用时最长的文件" {
        return "Slowest file in folder transfer".into();
    }
    if c_line == "(输出已释放: 只保留最近任务的输出)" {
        return "(Output evicted: only recent task outputs are kept)".into();
    }
    if c_line == "... 其余条目已省略" {
        return "... remaining items omitted".into();
    }
    if let Some(l_rest) = c_line.strip_prefix("经主连接传输 (")
        && let Some(l_reason) = l_rest.strip_suffix("), 传输期间终端和监控可能变慢")
    {
        return format!(
            "Transferred via main connection ({}); terminal and monitor may slow down during transfer",
            localize_error(l_reason)
        );
    }
    if let Some(l_rest) = c_line.strip_prefix("本次上传 ") {
        let (l_bytes_part, l_link_suffix) = match l_rest.split_once(" · 连接: ") {
            Some((l_head, l_link)) => (l_head, Some(l_link)),
            None => (l_rest, None),
        };
        if let Some(l_n) = l_bytes_part.strip_suffix(" 字节") {
            return match l_link_suffix {
                Some(l_link) => format!("Uploaded {l_n} bytes · Link: {}", localize_link_spec(l_link)),
                None => format!("Uploaded {l_n} bytes"),
            };
        }
    }
    if let Some((l_label, l_rest)) = c_line
        .strip_prefix("上传已取消 (已确认 ")
        .map(|c| ("Upload cancelled", c))
        .or_else(|| c_line.strip_prefix("上传中断 (已确认 ").map(|c| ("Upload interrupted", c)))
        && let Some((l_progress, l_after)) = l_rest.split_once(") · 用时 ")
        && let Some((l_secs, l_link)) = l_after.split_once(" 秒 · 连接: ")
    {
        return format!(
            "{l_label} (acked {l_progress}) · elapsed {l_secs}s · Link: {}",
            localize_link_spec(l_link)
        );
    }
    if let Some(l_n) = c_line.strip_prefix("续传起点 ").and_then(|c| c.strip_suffix(" 字节 · 进度按本次上传计算")) {
        return format!("Resumed at {l_n} bytes · progress is for this transfer");
    }
    if let Some(l_rest) = c_line.strip_prefix("上传用时(秒)  首块入队 ") {
        return format!(
            "Upload timing (s)  first queued {}",
            l_rest.replace(" · 首块确认 ", " · first ack ")
        );
    }
    if let Some(l_rest) = c_line.strip_prefix("最长确认间隔 ")
        && let Some(l_body) = l_rest.strip_suffix(" 块")
    {
        return format!(
            "Longest ack gap {} chunks",
            l_body
                .replace(" 秒 · 起始进度 ", "s · at ")
                .replace(" · 当时待确认 ", " · inflight ")
        );
    }
    if c_line.contains("% 累计 · SFTP 入队 ") && c_line.ends_with(" 秒") {
        let l_trimmed = &c_line[..c_line.len() - " 秒".len()];
        return format!(
            "{}s",
            l_trimmed
                .replace("% 累计 · SFTP 入队 ", "% total · SFTP queued ")
                .replace(" · 连接写入 TCP ", " · TCP written ")
                .replace(" · TCP 写入耗时 ", " · TCP write ")
        );
    }
    if let Some(l_rest) = c_line.strip_prefix("下载数据 ")
        && let Some(l_body) = l_rest.strip_suffix(" 秒")
    {
        return format!(
            "Downloaded {}s",
            l_body
                .replace(" · 用时 ", " · elapsed ")
                .replace(" 秒 · 等待远端数据 ", "s · remote wait ")
                .replace(" 秒 · 等待本地写入 ", "s · local write ")
        );
    }
    if let Some((l_label, l_rest)) = c_line
        .strip_prefix("下载已取消 (已传 ")
        .map(|c| ("Download cancelled", c))
        .or_else(|| c_line.strip_prefix("下载中断 (已传 ").map(|c| ("Download interrupted", c)))
        && let Some((l_progress, l_after)) = l_rest.split_once(") · 用时 ")
        && let Some(l_body) = l_after.strip_suffix(" 秒")
    {
        return format!(
            "{l_label} (received {l_progress}) · elapsed {}s",
            l_body
                .replace(" 秒 · 等待远端数据 ", "s · remote wait ")
                .replace(" 秒 · 等待本地写入 ", "s · local write ")
        );
    }
    if let Some(l_rest) = c_line.strip_prefix("连接: ")
        && l_rest.contains(" · 协商块长 ")
    {
        return format!("Link: {}", localize_download_diag_detail(l_rest));
    }
    if let Some(l_rest) = c_line.strip_prefix("TCP 发送缓冲 (SO_SNDBUF): ") {
        let l_parts = l_rest
            .split(" · ")
            .map(|c| {
                if let Some(l_v) = c.strip_prefix("初始 ") {
                    format!("init {l_v}")
                } else if let Some(l_v) = c.strip_prefix("ISB 峰值 ") {
                    format!("ISB peak {l_v}")
                } else if let Some(l_v) = c.strip_prefix("峰值 ") {
                    format!("peak {l_v}")
                } else {
                    localize_error(c)
                }
            })
            .collect::<Vec<_>>()
            .join(" · ");
        return format!("TCP SO_SNDBUF: {l_parts}");
    }
    if let Some(l_reason) = c_line
        .strip_prefix("并行上传降级为单流 (")
        .and_then(|c| c.strip_suffix(')'))
    {
        return format!("Parallel upload -> 1 stream ({})", localize_error(l_reason));
    }
    if let Some(l_rest) = c_line.strip_prefix("连接池降级: 扩容受限已收敛至 ")
        && let Some((l_conns, l_tail)) = l_rest.split_once(" 条专连 (")
        && let Some(l_reason) = l_tail.strip_suffix(')')
    {
        return format!(
            "Pool degraded: capped at {l_conns} dedicated link(s) ({})",
            localize_error(l_reason)
        );
    }
    if c_line == "提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载" {
        return "Note: server did not return file mtime; restarted download from 0 to ensure integrity".into();
    }
    if let Some(l_rest) = c_line.strip_prefix("临时文件创建结果未知或清理失败, 可能遗留: ") {
        return format!("Temp file state unknown or cleanup failed; may remain: {l_rest}");
    }
    if let Some(l_rest) = c_line.strip_prefix("临时文件创建结果未知或清理失败, 可能遗留 ")
        && let Some((l_count, l_sample)) = l_rest.split_once(" 项 (如 ")
        && let Some(l_path) = l_sample.strip_suffix(')')
    {
        return format!(
            "Temp file state unknown or cleanup failed; {l_count} item(s) may remain (e.g. {l_path})"
        );
    }
    if let Some(l_rest) = c_line.strip_prefix("失败 ") {
        if let Some((l_name, l_err)) = l_rest.split_once(": ") {
            return format!("Failed {l_name}: {}", localize_error(l_err));
        }
        return format!("Failed {l_rest}");
    }
    if let Some(l_rest) = c_line.strip_prefix("跳过 ") {
        if let Some((l_path, l_reason)) = l_rest.rsplit_once(": ") {
            let l_en_reason = match l_reason {
                "文件名无效" => "invalid filename".into(),
                "文件名包含无效编码" => "filename contains invalid encoding".into(),
                "符号链接" => "symlink".into(),
                "特殊文件" => "special file".into(),
                "符号链接或特殊文件" => "symlink or special file".into(),
                "本机同目录已有同名项" => "local item with same name already exists".into(),
                _ => {
                    if let Some(l_depth) = l_reason.strip_prefix("目录层级超过 ").and_then(|c| c.strip_suffix(" 层")) {
                        format!("folder depth exceeds {l_depth} levels")
                    } else {
                        localize_error(l_reason)
                    }
                }
            };
            let l_path = l_path.strip_suffix(" 中的一项").map_or_else(
                || l_path.to_owned(),
                |c| format!("{c} (an entry)"),
            );
            return format!("Skipped {l_path}: {l_en_reason}");
        }
        return format!("Skipped {l_rest}");
    }
    localize_error(c_line)
}

// 本地化连接链路描述, 如 "专连 (直连)"、"专连 (代理, 池 3 条)"、"主连 (TUN/Fake-IP)".
fn localize_link_spec(c_spec: &str) -> String {
    let mut z_out = c_spec
        .replace("专连 (", "Dedicated (")
        .replace("主连 (", "Main (")
        .replace("直连 (命中 Fake-IP/TUN)", "Direct (Fake-IP/TUN)")
        .replace("经代理", "Via Proxy")
        .replace("代理", "Proxy")
        .replace("直连", "Direct");
    replace_digits(&mut z_out, ", 池 ", " 条", |c| format!(", pool {c}"));
    z_out
}

// 本地化下载诊断第二行 ("专连 (直连, 池 3 条) · 分段 3 路 · 协商块长 65408 B · 短读 0 次 · 窗口峰值 40 块").
fn localize_download_diag_detail(c_rest: &str) -> String {
    let mut z_out = localize_link_spec(c_rest)
        .replace(" · 协商块长 ", " · chunk ")
        .replace(" -> 实落 ", " -> actual ");
    replace_digits(&mut z_out, " · 分段 ", " 路", |c| format!(" · {c} segments"));
    replace_digits(&mut z_out, " · 短读 ", " 次", |c| format!(" · {c} short reads"));
    replace_digits(&mut z_out, " · 窗口峰值 ", " 块", |c| format!(" · peak window {c}"));
    z_out
}

fn localize_cn_duration_body(c_body: &str) -> Option<String> {
    if let Some((l_min, l_sec)) = c_body.split_once(" 分 ") {
        if is_digits(l_min) && is_digits(l_sec) {
            return Some(format!("{l_min}m {l_sec}s"));
        }
        return None;
    }
    is_digits(c_body).then(|| format!("{c_body}s"))
}

fn is_digits(c_text: &str) -> bool {
    !c_text.is_empty() && c_text.bytes().all(|c| c.is_ascii_digit())
}

fn replace_digits(c_text: &mut String, c_prefix: &str, c_suffix: &str, c_fmt: impl Fn(&str) -> String) {
    replace_span(c_text, c_prefix, c_suffix, |c| is_digits(c).then(|| c_fmt(c)));
}

fn replace_span(
    c_text: &mut String,
    c_prefix: &str,
    c_suffix: &str,
    c_fmt: impl Fn(&str) -> Option<String>,
) {
    let mut z_cursor = 0;
    while let Some(l_rel_start) = c_text[z_cursor..].find(c_prefix) {
        let l_start = z_cursor + l_rel_start;
        let l_mid_start = l_start + c_prefix.len();
        let l_line_end = c_text[l_mid_start..]
            .find('\n')
            .map_or(c_text.len(), |c| l_mid_start + c);
        if let Some(l_rel_end) = c_text[l_mid_start..l_line_end].find(c_suffix) {
            let l_mid_end = l_mid_start + l_rel_end;
            let l_end = l_mid_end + c_suffix.len();
            if let Some(l_replacement) = c_fmt(&c_text[l_mid_start..l_mid_end]) {
                c_text.replace_range(l_start..l_end, &l_replacement);
                z_cursor = l_start + l_replacement.len();
                continue;
            }
        }
        z_cursor = l_mid_start;
    }
}

fn replace_folder_summary(c_text: &mut String) {
    if let Some(l_idx) = c_text.find(" 个目录创建失败, ") {
        let l_num_start = c_text[..l_idx]
            .rfind(|c: char| !c.is_ascii_digit())
            .map_or(0, |c| c + 1);
        let l_dirs = &c_text[l_num_start..l_idx];
        let l_after = l_idx + " 个目录创建失败, ".len();
        if is_digits(l_dirs)
            && let Some(l_rel) = c_text[l_after..].find(" 个文件传输失败, 详见错误输出")
        {
            let l_files = &c_text[l_after..l_after + l_rel];
            if is_digits(l_files) {
                let l_rep = format!("{l_dirs} folder(s) and {l_files} file(s) failed; see stderr");
                c_text.replace_range(l_num_start..l_after + l_rel + " 个文件传输失败, 详见错误输出".len(), &l_rep);
            }
        }
    }
    if let Some(l_idx) = c_text.find(" 个文件传输失败, 其余文件已完成, 详见错误输出. 首个错误: ") {
        let l_num_start = c_text[..l_idx]
            .rfind(|c: char| !c.is_ascii_digit())
            .map_or(0, |c| c + 1);
        let l_files = &c_text[l_num_start..l_idx];
        if is_digits(l_files) {
            let l_rep = format!("{l_files} file(s) failed; others completed (see stderr). First error: ");
            c_text.replace_range(l_num_start..l_idx + " 个文件传输失败, 其余文件已完成, 详见错误输出. 首个错误: ".len(), &l_rep);
        }
    }
}

fn replace_table(c_error: &str, c_table: &[(&str, &str)]) -> String {
    let mut z_text = c_error.to_owned();
    for &(l_from, l_to) in c_table {
        if z_text.contains(l_from) {
            z_text = z_text.replace(l_from, l_to);
            if z_text.contains(": ") {
                let l_dup = format!("{l_to}: {l_to}");
                if z_text.contains(&l_dup) {
                    z_text = z_text.replace(&l_dup, l_to);
                }
            }
        }
    }
    z_text
}

// 较长短语优先匹配, 避免子串替换产生中英混杂.
const ZH_TO_EN: &[(&str, &str)] = &[
    // 断连原因、路径与看门狗
    ("保活超时, 长时间未收到服务器任何数据 (网络或代理链路中断)", "Keepalive timed out; no data from server (network or proxy lost)"),
    ("无活动超时, 长时间数据未能发出或未收到数据 (网络或代理链路堵塞)", "Inactivity timeout; no data sent or received (network or proxy stalled)"),
    ("连接被关闭, 未收到断开说明 (服务器、代理或网络中断)", "Connection closed without disconnect notice (server, proxy, or network)"),
    ("SSH 数据流提前结束, 未收到服务器断开通知", "SSH stream ended unexpectedly without server disconnect notice"),
    ("连接被对端或代理重置 (Connection reset)", "Connection reset by peer or proxy"),
    ("本地网络或代理链路已中断", "Local network or proxy link interrupted"),
    ("网络读写超时, 连接已中断", "Network I/O timed out; connection lost"),
    ("服务器长时间未答复通道打开请求, 无法再打开终端或执行命令", "Server did not reply to channel open requests; cannot open terminal or run commands"),
    ("服务器长时间未答复通道打开请求", "Server did not reply to channel open requests"),
    ("探活超时, 持续发出的数据没有得到服务器回应 (连接发送受阻)", "Keepalive timed out; outbound data received no reply (outbound blocked)"),
    ("探活超时, 长时间没有收到服务器回应 (网络或代理链路中断)", "Keepalive timed out; no reply from server (network or proxy lost)"),
    ("系统唤醒后探活无回应 (网络或代理链路已断开)", "No keepalive reply after system wake (network or proxy lost)"),
    ("探活超时, 约 3 分钟发出的数据没有得到服务器回应 (连接发送受阻)", "Keepalive timed out (~3m without reply; outbound blocked)"),
    ("探活超时, 约 2 分钟没有收到服务器回应 (网络或代理链路中断)", "Keepalive timed out (~2m without reply; network or proxy lost)"),
    ("主机指纹已变化, 已停止自动重连, 请手动核对后重连", "Host key changed; auto-reconnect stopped, please verify manually"),
    ("独立传输连接已关闭", "Dedicated transfer link closed"),
    ("独立传输连接已断开", "Dedicated transfer link disconnected"),
    ("独立传输连接异常断开: ", "Dedicated transfer link lost unexpectedly: "),
    ("建立独立传输连接超时", "Dedicated transfer link timed out"),
    ("建立独立传输连接失败: ", "Failed to establish dedicated transfer link: "),
    ("独立传输连接认证被服务器拒绝", "Dedicated transfer link authentication rejected by server"),
    ("当前认证方式不能自动建立独立传输连接", "Current auth method cannot auto-open a dedicated transfer link"),
    ("独立传输连接池为空", "Dedicated transfer pool is empty"),
    ("缺少已确认的服务器主机指纹, 无法建立独立传输连接", "Missing confirmed host key fingerprint; cannot open dedicated transfer link"),
    ("当前连接未授权 MCP 操作", "MCP access is not permitted for this host"),
    ("传输连接申请已取消", "Transfer link request cancelled"),
    ("旧传输连接池已退役", "Previous transfer pool retired"),
    ("传输连接池已强制关闭", "Transfer pool force-closed"),
    ("暂无可分配的独立传输连接", "No additional dedicated transfer link available"),
    ("打开 SFTP 通道超时", "Timed out opening SFTP channel"),
    ("初始化 SFTP 通道失败", "Failed to initialize SFTP channel"),
    ("SFTP 通道已关闭", "SFTP channel closed"),
    ("SFTP 协议错误: ", "SFTP protocol error: "),
    ("SFTP 操作超时", "SFTP operation timed out"),
    ("SFTP 传输错误: ", "SFTP transport error: "),
    ("收到长度为 0 的空 SFTP 帧", "Received empty SFTP frame (length 0)"),
    ("SFTP 请求帧长度溢出", "SFTP request frame length overflow"),
    ("SFTP 帧意外截断 (缺少 u32)", "SFTP frame truncated unexpectedly (missing u32)"),
    ("SFTP 帧意外截断 (缺少 u64)", "SFTP frame truncated unexpectedly (missing u64)"),
    ("握手响应为空帧", "Handshake response frame is empty"),
    ("服务端返回无效 SFTP 版本号 0", "Server returned invalid SFTP version 0"),
    ("limits@openssh.com 返回了意外的 STATUS(Ok)", "limits@openssh.com returned unexpected STATUS(Ok)"),
    ("limits@openssh.com 收到意外报文类型 ", "limits@openssh.com received unexpected packet type "),
    ("SSH_FXP_NAME 未返回路径条目", "SSH_FXP_NAME returned no path entry"),
    ("SFTP 响应帧过短 (", "SFTP response frame too short ("),
    ("服务端未通告 posix-rename@openssh.com", "Server did not advertise posix-rename@openssh.com"),
    (", 实际收到类型 ", ", got packet type "),
    (", 却收到 STATUS(Ok)", ", got STATUS(Ok)"),
    ("期望 SSH_FXP_", "Expected SSH_FXP_"),
    ("目标不是目录: ", "Target is not a folder: "),
    ("旧会话专连已退役", "Previous session transfer links retired"),
    ("未解析到可用服务器地址", "No usable server address resolved"),
    ("无法建立 TCP 连接", "Unable to establish TCP connection"),
    ("SSH 密码认证超时", "SSH password authentication timed out"),
    ("SSH 公钥认证超时", "SSH public key authentication timed out"),
    ("SSH 握手超时", "SSH handshake timed out"),
    ("发送代理请求失败", "Failed to send proxy request"),
    ("发送代理认证失败", "Failed to send proxy authentication"),
    ("读取连接套接字失败", "Failed to read connection socket"),
    ("复制连接套接字失败", "Failed to clone connection socket"),
    (" · 直连 (命中 Fake-IP/TUN)", " · Direct (Fake-IP/TUN)"),
    (" · 经代理", " · Via Proxy"),
    (" · 直连", " · Direct"),
    ("服务器断开 (", "Server disconnected ("),
    ("网络错误: ", "Network error: "),
    ("独立传输连接已断开: ", "Dedicated transfer link lost: "),
    ("主 SSH 连接已断开: ", "Main SSH link lost: "),
    // 连接、认证、代理与会话
    ("私钥文件不存在或无法读取, 请编辑连接重新选择私钥: ", "Private key file not found or unreadable; edit host to pick a key: "),
    ("私钥必须是 1 MiB 以内的普通文件", "Private key must be a regular file under 1 MiB"),
    ("当前认证方式不能自动建立独立连接", "Current auth method cannot auto-open a dedicated link"),
    ("传输连接认证失败", "Transfer link authentication failed"),
    ("建立独立连接超时", "Dedicated link timed out"),
    ("会话已关闭, 不建立传输连接", "Session closed; skipping transfer link"),
    ("服务器拒绝分配终端 (PTY)", "Server refused to allocate a PTY"),
    ("服务器拒绝启动终端", "Server refused to start shell"),
    ("终端打开失败:", "Failed to open terminal:"),
    ("文件传输仍可使用.", "File transfer is still active."),
    ("标签已重新连接, 请刷新目录", "Tab reconnected; please refresh folder"),
    ("标签已重新连接, 请刷新", "Tab reconnected; please refresh"),
    ("标签已重新连接, 请重试", "Tab reconnected; please retry"),
    ("标签已重新连接", "Tab reconnected"),
    ("会话已断开或已重新连接, 请重试", "Session disconnected or reconnected; please retry"),
    ("标签已连接, 请使用重新连接", "Tab already connected; use Reconnect"),
    ("标签已关闭", "Tab closed"),
    ("最多打开 32 个标签", "Maximum 32 tabs open"),
    ("最多同时连接 8 个会话", "Maximum 8 concurrent connections"),
    ("连接正在使用，断开后再删除", "Host is in use; disconnect before deleting"),
    ("SSH连接超时", "SSH connection timed out"),
    ("SSH会话尚未连接", "SSH session not connected"),
    ("SSH 尚未连接", "SSH not connected"),
    ("无法连接服务器", "Unable to connect to server"),
    ("无法连接代理", "Unable to connect to proxy"),
    ("代理无响应 (握手超过 20 秒)", "Proxy did not respond (handshake > 20s)"),
    ("代理需要认证, 或用户名密码错误", "Proxy requires auth or credentials are invalid"),
    ("代理拒绝连接: ", "Proxy refused connection: "),
    ("代理不是 SOCKS5 代理", "Proxy is not a SOCKS5 server"),
    ("代理用户名或密码过长", "Proxy username or password too long"),
    ("代理认证响应格式无效", "Invalid proxy auth response"),
    ("代理用户名或密码错误", "Invalid proxy username or password"),
    ("代理不接受当前认证方式, 可能需要用户名和密码", "Proxy rejected auth method; username and password may be required"),
    ("代理不接受当前认证方式", "Proxy rejected auth method"),
    ("代理响应头过长", "Proxy response headers too large"),
    ("代理响应格式无效", "Invalid proxy response"),
    ("代理规则不允许", "Blocked by proxy rules"),
    ("代理所在网络不可达", "Proxy network unreachable"),
    ("代理无法到达服务器", "Proxy cannot reach server"),
    ("服务器拒绝连接", "Server refused connection"),
    ("代理连接服务器超时", "Proxy connection to server timed out"),
    ("代理连接失败", "Proxy connection failed"),
    ("连接失败", "Connection failed"),
    ("代理关闭了连接", "Proxy closed the connection"),
    ("SOCKS5 错误码 ", "SOCKS5 error code "),
    ("连接已断开", "Connection lost"),
    ("网络中断", "Network interrupted"),
    (", 等待独立连接超时", "; timed out waiting for dedicated link"),
    ("等待独立连接超时", "Timed out waiting for dedicated link"),
    ("连接超时", "Connection timed out"),
    ("会话已断开", "Session disconnected"),
    ("会话不存在", "Session not found"),
    ("登录认证已取消", "Authentication cancelled"),
    ("认证答案超出限制", "Too many auth responses"),
    ("当前没有待确认的主机指纹", "No pending host key verification"),
    ("主机指纹已变化, 请重新核对", "Host key changed; verify again"),
    // 终端与 MCP
    ("终端通道已被服务器关闭", "Terminal channel closed by server"),
    ("终端已重新打开, 之前的输入已取消", "Terminal reopened; previous input cancelled"),
    ("该会话为仅文件连接, 终端未打开; 可用 run_command 执行命令", "Files-only session without terminal; use run_command"),
    ("终端未打开, 可右键标签选择“重新连接终端”", "Terminal is closed; right-click tab to reopen"),
    ("终端未打开", "Terminal is not open"),
    ("终端已打开", "Terminal is already open"),
    ("终端输入通道已关闭", "Terminal input channel closed"),
    ("终端输入队列已满", "Terminal input queue full"),
    ("终端输入单次不能超过 16 KiB", "Terminal input cannot exceed 16 KiB"),
    ("用户正在输入, 请稍后再操作此终端", "User is typing; wait before writing to terminal"),
    ("此连接未设置管理员密码, 可在编辑连接中设置", "Admin password not configured; set it in Edit Host"),
    ("此连接不是密码登录, 管理员密码需单独设置", "Host does not use password login; set a dedicated admin password"),
    ("终端当前不是密码提示, 未输入", "Terminal is not at a password prompt; skipped"),
    ("距上次代填不足 15 秒, 可能密码错误, 请用户自行输入", "Filled less than 15s ago; password may be wrong, enter manually"),
    ("此连接已撤销 MCP 授权", "MCP access revoked for this host"),
    ("MCP 授权已撤销", "MCP access revoked"),
    ("此连接未授权 MCP", "MCP access not enabled for this host"),
    ("MCP 服务未启动", "MCP server not running"),
    ("MCP 服务已关闭", "MCP server stopped"),
    ("禁止 MCP 访问 HiPShell 配置目录", "MCP cannot access HiPShell config directory"),
    ("此操作仅限用户", "User action required"),
    // 传输、SFTP、文件操作与命令
    ("打开 SFTP 通道失败", "Failed to open SFTP channel"),
    ("服务器拒绝启动 SFTP 子系统", "Server refused to start SFTP subsystem"),
    ("服务器未启用 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)", "SFTP service is disabled on server (e.g. install openssh-sftp-server on OpenWrt)"),
    ("服务器未安装 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)", "SFTP service is not installed on server (e.g. install openssh-sftp-server on OpenWrt)"),
    ("启动 SFTP 时通道已关闭", "Channel closed while starting SFTP"),
    ("SFTP 写入 60 秒无进展", "SFTP write stalled for 60s"),
    ("SFTP 关闭 60 秒无进展", "SFTP close stalled for 60s"),
    ("SFTP 通道已结束", "SFTP channel closed"),
    ("SSH TCP 写入长时间无进展", "SSH TCP write stalled"),
    ("上传 60 秒未收到写入确认", "Upload write ack timed out (60s)"),
    ("上传数据不完整", "Uploaded data incomplete"),
    ("上传源在传输期间被截断", "Upload source truncated during transfer"),
    ("上传源在传输期间被修改", "Upload source modified during transfer"),
    ("上传源必须是普通文件", "Upload source must be a regular file"),
    ("上传源不存在", "Upload source not found"),
    ("下载源在传输期间被截断", "Download source truncated during transfer"),
    ("下载源在传输期间被修改", "Download source modified during transfer"),
    ("下载源必须是普通文件", "Download source must be a regular file"),
    ("下载已中止", "Download aborted"),
    ("分段下载工作任务异常", "Segmented download worker failed"),
    ("分段下载块偏移不连续", "Segmented download chunk offset mismatch"),
    ("分段下载数据不完整", "Segmented download data incomplete"),
    ("预分配本地临时文件任务异常", "Local temp file pre-allocation task failed"),
    ("预分配本地临时文件空间失败", "Failed to pre-allocate local temp file"),
    ("启动分段写盘线程失败", "Failed to start segmented writer thread"),
    ("本地写盘任务异常", "Local disk writer task failed"),
    ("本地写盘通道已关闭", "Local disk writer channel closed"),
    ("本地写盘句柄缺失", "Local disk writer handle missing"),
    ("本地文件写入线程已中止", "Local file writer thread aborted"),
    ("本地文件写入通道已关闭", "Local file writer channel closed"),
    ("本地磁盘写入超时", "Local disk write timed out"),
    ("本地文件读取线程已中止", "Local file reader thread aborted"),
    ("本地文件读取通道已关闭", "Local file reader channel closed"),
    ("本地文件读取排队超时", "Local file read queue timed out"),
    ("本地文件读取线程异常退出", "Local file reader thread exited unexpectedly"),
    ("启动本地文件专职工作线程失败", "Failed to start local file I/O thread"),
    ("本地文件工作线程已关闭", "Local file worker thread is closed"),
    ("等待本地文件线程退出异常", "Failed waiting for local file thread"),
    ("本地文件工作线程发生 panic", "Local file worker thread panicked"),
    ("本地文件读写失败", "Local file I/O failed"),
    ("下载工作任务异常", "Download worker task failed"),
    ("上传工作任务异常", "Upload worker task failed"),
    ("下载分片读队列提前耗尽", "Download segment read queue exhausted early"),
    ("并行上传探针 fstat 失败", "Parallel upload probe fstat failed"),
    ("缺少上传初始通道租约", "Missing initial upload channel lease"),
    ("缺少上传初始远端句柄", "Missing initial upload remote handle"),
    ("并行上传降级重置时未确认主句柄安全关闭", "Primary handle closure not confirmed during parallel upload fallback reset"),
    ("并行上传降级关闭探针句柄失败", "Failed to close probe handle during parallel upload fallback"),
    ("并行上传降级关闭主句柄失败", "Failed to close primary handle during parallel upload fallback"),
    ("并行上传降级单流时重开远端临时文件失败", "Failed to reopen remote temp file when falling back to single-stream upload"),
    ("临时文件正被另一个传输任务占用: ", "Temp file is in use by another transfer: "),
    ("清理本地临时文件失败", "Failed to clean up local temp file"),
    ("定位本地文件续传位置失败", "Failed to seek local file resume offset"),
    ("本地临时文件必须是普通文件", "Local temp file must be a regular file"),
    ("本地临时文件长度不符", "Local temp file size mismatch"),
    ("目标文件正被其他程序占用", "Target file is in use by another program"),
    ("序列化断点元数据失败", "Failed to serialize resume metadata"),
    ("解析断点元数据失败", "Failed to parse resume metadata"),
    ("写入断点元数据临时文件失败", "Failed to write resume metadata temp file"),
    ("保存断点元数据失败", "Failed to save resume metadata"),
    ("读取断点元数据失败", "Failed to read resume metadata"),
    ("尾块长度超出内存范围", "Tail verification length exceeds memory limit"),
    ("设置远端文件权限超时", "Timed out setting remote file permissions"),
    ("设置远端文件权限失败", "Failed to set remote file permissions"),
    ("远端文件改名超时", "Timed out renaming remote file"),
    ("远端文件改名失败", "Failed to rename remote file"),
    ("远端目标已存在或无法改名", "Remote destination exists or cannot be renamed"),
    ("本地目标文件为只读, 无法覆盖写入, 请先取消文件只读属性后重试", "Local target file is read-only; remove read-only attribute and retry"),
    ("本地目标是目录符号链接, 无法作为文件覆写", "Local target is a directory symlink; cannot overwrite as file"),
    ("本地目标预检失败", "Local destination pre-check failed"),
    ("下载数据不完整", "Downloaded data incomplete"),
    ("远端文件提前到达末尾", "Remote file reached EOF unexpectedly"),
    ("源文件在下载期间被修改", "Source file changed during download"),
    ("源文件已变化", "Source file changed"),
    ("读取本地源文件失败", "Failed to read local source file"),
    ("读取本地文件失败", "Failed to read local file"),
    ("打开本地源文件失败", "Failed to open local source file"),
    ("创建远端空临时文件失败", "Failed to create empty remote temp file"),
    ("关闭远端空临时文件失败", "Failed to close empty remote temp file"),
    ("创建本地空临时文件失败", "Failed to create empty local temp file"),
    ("检查远端目标失败", "Failed to check remote target"),
    ("检查远端目标超时", "Timed out checking remote target"),
    ("检查远端临时文件失败", "Failed to check remote temp file"),
    ("截断远端临时文件超时", "Timed out truncating remote temp file"),
    ("截断远端临时文件失败", "Failed to truncate remote temp file"),
    ("创建远端临时文件失败", "Failed to create remote temp file"),
    ("打开远端临时文件失败", "Failed to open remote temp file"),
    ("打开远端临时文件超时", "Timed out opening remote temp file"),
    ("关闭远端临时文件失败", "Failed to close remote temp file"),
    ("关闭远端临时文件超时", "Timed out closing remote temp file"),
    ("扫描远端目录任务异常", "Remote directory scan task failed"),
    ("批量创建本地子目录任务异常", "Local subfolder batch creation task failed"),
    ("创建本地目标上级目录失败", "Failed to create local parent folder"),
    ("创建本地文件夹失败", "Failed to create local folder"),
    ("标签已重新连接, 服务器主机指纹与原连接不同, 无法续传", "Tab reconnected to a host with a different fingerprint; cannot resume"),
    ("标签已重新连接到其他服务器或账号, 无法续传", "Tab reconnected to a different server or account; cannot resume"),
    ("打开远端源文件失败", "Failed to open remote file"),
    ("读取远端文件信息失败", "Failed to read remote file info"),
    ("服务器返回的数据块长度超出请求范围", "Server returned data chunk larger than requested"),
    ("服务器未返回文件长度", "Server did not return file size"),
    ("续传后远端临时文件长度不符", "Remote temp file size mismatch after resume"),
    ("源文件在中断期间被修改, 无法续传", "Source file changed during interruption; cannot resume"),
    ("打开远端源文件超时", "Timed out opening remote file"),
    ("读取远端文件信息超时", "Timed out reading remote file info"),
    ("检查远端临时文件超时", "Timed out checking remote temp file"),
    ("读取远端文件超时", "Timed out reading remote file"),
    ("读取远端文件失败", "Failed to read remote file"),
    ("写入远端文件失败", "Failed to write remote file"),
    ("关闭远端文件超时", "Timed out closing remote file"),
    ("关闭远端文件失败", "Failed to close remote file"),
    ("写入本地文件超时", "Timed out writing local file"),
    ("读取本地文件超时", "Timed out reading local file"),
    ("刷新本地文件超时", "Timed out flushing local file"),
    ("创建本地临时文件任务异常", "Local temp file task failed"),
    ("创建本地临时文件失败", "Failed to create local temp file"),
    ("打开本地临时文件失败", "Failed to open local temp file"),
    ("读取本地临时文件失败", "Failed to read local temp file"),
    ("定位本地临时文件失败", "Failed to seek local temp file"),
    ("截断本地临时文件失败", "Failed to truncate local temp file"),
    ("读取本地文件任务异常", "Local file reader task failed"),
    ("创建本地目标失败", "Failed to create local destination"),
    ("本地文件改名失败 (且清理占位文件失败: ", "Failed to rename local file (and failed to clean up placeholder: "),
    ("本地文件改名失败", "Failed to rename local file"),
    ("提交上传任务异常", "Upload commit task failed"),
    ("提交下载任务异常", "Download commit task failed"),
    ("连接异常, 无法确认提交结果: ", "Connection lost; commit result unknown: "),
    ("无法确认提交结果: ", "Commit result unknown: "),
    ("恢复旧文件失败: ", "Failed to restore previous file: "),
    ("远端根目录在之前的中断中创建结果未知, 现已存在, 请核对后重试", "Remote root folder already exists after prior interruption; verify and retry"),
    ("远端目标已是目录, 无法作为文件覆写", "Remote destination is a folder; cannot overwrite as file"),
    ("远端目标是符号链接, 无法覆写", "Remote destination is a symlink; cannot overwrite"),
    ("远端目标已存在且不是目录", "Remote destination exists and is not a folder"),
    ("目标已存在且不是目录", "Destination exists and is not a folder"),
    ("远端目标已存在或无法创建", "Remote destination already exists or cannot be created"),
    ("远端目标已存在", "Remote destination already exists"),
    ("本地目标必须是普通文件", "Local destination must be a regular file"),
    ("本地目标必须是普通目录", "Local destination must be a regular folder"),
    ("本地目标已存在", "Local destination already exists"),
    ("下载目标已存在", "Download destination already exists"),
    ("目标名称已存在", "Target name already exists"),
    ("读取上传文件夹失败", "Failed to read upload folder"),
    ("文件名包含无效编码", "Filename contains invalid encoding"),
    ("新建远端根目录失败", "Failed to create remote root folder"),
    ("检查远端根目录失败", "Failed to check remote root folder"),
    ("新建远端目录失败: ", "Failed to create remote folder: "),
    ("新建远端目录失败", "Failed to create remote folder"),
    ("新建目录失败: ", "Failed to create folder: "),
    ("并发创建远端目录任务异常", "Concurrent remote folder creation task failed"),
    ("打开远端目录失败", "Failed to open remote folder"),
    ("读取远端目录超时", "Timed out reading remote folder"),
    ("扫描本地目录任务异常", "Local folder scan task failed"),
    ("创建本地目录树任务异常", "Local folder tree creation task failed"),
    ("目录小文件并发任务异常", "Folder small-file transfer task failed"),
    ("目录批量传输因链路中断暂停", "Folder batch transfer paused due to link interruption"),
    ("等待上传流控配额超时", "Timed out waiting for upload flow-control quota"),
    ("读取本地小文件失败", "Failed to read local small file"),
    ("创建远端小文件临时路径失败", "Failed to create remote temp path for small file"),
    ("写入远端小文件超时", "Timed out writing remote small file"),
    ("写入远端小文件失败", "Failed to write remote small file"),
    ("关闭远端小文件句柄失败", "Failed to close remote small file handle"),
    ("设置远端小文件权限失败", "Failed to set remote small file permissions"),
    ("提交远端小文件改名超时", "Timed out renaming remote small file on commit"),
    ("提交远端小文件改名失败", "Failed to rename remote small file on commit"),
    ("打开远端小文件失败", "Failed to open remote small file"),
    ("获取远端小文件属性失败", "Failed to stat remote small file"),
    ("读取远端小文件失败", "Failed to read remote small file"),
    ("远端小文件读取长度不符", "Remote small file read size mismatch"),
    ("写入本地小文件任务异常", "Local small file write task failed"),
    ("写入本地小文件失败", "Failed to write local small file"),
    ("等待其他文件操作完成超时", "Timed out waiting for another file operation"),
    ("等待目录浏览通道超时", "Timed out waiting for browse channel"),
    ("让出目录浏览通道后重试仍失败", "Retry still failed after releasing browse channel"),
    ("等待目录浏览结束超时", "timed out waiting for folder listing"),
    ("主连接", "Main link "),
    (", 改用独立连接也失败", "; dedicated link also failed"),
    ("查询属主与时间超时", "Timed out loading file owner and timestamps"),
    ("解析远端目录超时", "Timed out resolving remote path"),
    ("远端目录没有返回实际路径", "Remote server did not return resolved path"),
    ("远端目录路径无效", "Invalid remote folder path"),
    ("远端父目录路径过长", "Remote parent path too long"),
    ("远端父目录路径包含控制字符", "Remote parent path contains control characters"),
    ("远端父目录返回的实际路径无效", "Invalid resolved remote parent path"),
    ("远端路径长度无效", "Invalid remote path length"),
    ("远端路径包含控制字符", "Remote path contains control characters"),
    ("远端路径包含相对跳转分量", "Remote path cannot contain relative segments"),
    ("远端路径缺少文件名", "Remote path missing filename"),
    ("新路径过长", "New path too long"),
    ("新名称不能为空、为.或..、含路径分隔符或控制字符, 且最多255字节", "Name must be non-empty, <= 255 bytes, and not . / .. or contain separators"),
    ("权限值超出0777", "Permissions must be <= 0777"),
    ("拒绝修改符号链接权限", "Refusing to change symlink permissions"),
    ("仅支持普通文件、符号链接或空目录", "Only regular files, symlinks, or empty folders are supported"),
    ("整体操作超时，未处理", "Batch operation timed out; skipped"),
    ("删除超时", "Delete timed out"),
    ("快速删除未完成, 服务器可能仍在删除, 请稍后刷新", "Fast delete did not complete; server may still be deleting, refresh later"),
    ("快速删除仅接受绝对路径", "Fast delete requires an absolute path"),
    ("仅接受绝对路径", "Absolute path required"),
    ("创建副本失败: ", "Duplicate failed: "),
    ("服务器不支持命令行复制", "Server does not support shell-based copy"),
    ("本机路径必须是有效绝对路径", "Local path must be a valid absolute path"),
    ("本机路径必须是绝对路径", "Local path must be absolute"),
    ("本机路径不能包含上级目录跳转 (..)", "Local path cannot contain '..'"),
    ("本机路径无效", "Invalid local path"),
    ("本地路径无效", "Invalid local path"),
    ("请选择本地目录", "Please select a local folder"),
    ("文件名无效", "Invalid filename"),
    ("一次最多检查 2000 个名称", "Up to 2000 names can be checked at once"),
    ("等待服务器响应超时", "Server response timed out"),
    ("任务队列已满", "Task queue is full"),
    ("任务已取消", "Task cancelled"),
    ("服务器拒绝执行命令", "Server refused to run command"),
    ("远程命令被信号终止: ", "Remote command killed by signal: "),
    ("远程命令超时", "Remote command timed out"),
    ("打开命令通道失败", "Failed to open command channel"),
    ("命令通道已关闭, 未收到退出码", "Command channel closed without exit code"),
    // 较长复合错误须排在短串「命令执行失败」之前, 防止英文替换被子串提前截断.
    ("服务器没有可用的 GNU date/Python 3 批量转换或命令执行失败", "Server lacks GNU date/Python 3 or command failed"),
    ("服务器没有可用的时间查询命令或命令执行失败", "Server lacks a supported time command or command failed"),
    ("命令执行失败", "Command failed"),
    ("命令为空、含 NUL 或超过 8 KiB", "Command is empty, contains NUL, or exceeds 8 KiB"),
    ("命令为空或超过 16 KiB", "Command is empty or exceeds 16 KiB"),
    // 时区与监控
    ("服务器时区查询失败, 修改时间按 UTC 显示: ", "Failed to query server timezone; showing UTC times: "),
    ("服务器时区名称无效", "Invalid server timezone"),
    ("服务器时间行无效", "Invalid server time entry"),
    ("服务器时间戳无效", "Invalid server timestamp"),
    ("服务器时间格式无效", "Invalid server time format"),
    ("服务器时间缺少有效UTC偏移", "Server time missing valid UTC offset"),
    ("服务器时间戳重复或超出请求范围", "Duplicate or out-of-range server timestamps"),
    ("服务器没有返回全部文件时间", "Server did not return all file timestamps"),
    ("远端文件时间输入超过512KiB上限", "Remote file timestamp input exceeded 512 KiB"),
    ("服务器不支持 /proc 系统监控", "Server does not support /proc monitoring"),
    ("打开监控通道超时", "Timed out opening monitor channel"),
    ("启动远端监控命令超时", "Timed out starting remote monitor command"),
    ("发送监控采样指令失败: ", "Failed to send monitor probe: "),
    ("远端 /proc/stat 不可用", "Remote /proc/stat unavailable"),
    ("远端 /proc 不可用", "Remote /proc unavailable"),
    ("仅文件模式, 未开启监控", "Files-only mode; monitor inactive"),
    ("远端监控无响应", "Remote monitor timed out"),
    ("远端监控采样输出超过1MiB上限", "Monitor sample output exceeded 1 MiB"),
    ("服务器拒绝执行监控命令", "Server refused monitor command"),
    ("远端监控已结束", "Remote monitor stopped"),
    ("远端监控采样未完整返回", "Incomplete monitor sample"),
    ("远端 /proc/meminfo 不可用", "Remote /proc/meminfo unavailable"),
    ("远端进程采样参数不可用", "Remote process metrics unavailable"),
    // 配置、分组、代理与常用命令校验
    ("连接名称无效", "Invalid host name"),
    ("主机地址无效", "Invalid host address"),
    ("服务器地址过长", "Host address too long"),
    ("端口不能为 0", "Port cannot be 0"),
    ("端口需在 1024-65535 之间", "Port must be between 1024 and 65535"),
    ("用户名无效", "Invalid username"),
    ("未选择私钥文件", "No private key selected"),
    ("分组名称不能为空", "Group name cannot be empty"),
    ("分组名称过长", "Group name is too long"),
    ("分组名称无效", "Invalid group name"),
    ("分组名称重复", "Group name already exists"),
    ("连接分组最多 64 个", "Maximum 64 host groups allowed"),
    ("默认分组不能改名", "Default group cannot be renamed"),
    ("默认分组不能删除", "Default group cannot be deleted"),
    ("分组顺序无效", "Invalid group order"),
    ("连接顺序无效", "Invalid host order"),
    ("连接 ID 无效", "Invalid host ID"),
    ("连接 ID 与文件名不一致", "Host ID does not match filename"),
    ("请输入管理员密码", "Please enter admin password"),
    ("管理员密码过长或含换行", "Admin password too long or contains line breaks"),
    ("代理名称为空或过长", "Proxy name is empty or too long"),
    ("代理名称重复", "Proxy name already exists"),
    ("代理类型只支持 SOCKS5 或 HTTP", "Proxy type must be SOCKS5 or HTTP"),
    ("代理地址无效", "Invalid proxy host"),
    ("代理端口不能为 0", "Proxy port cannot be 0"),
    ("代理用户名无效", "Invalid proxy username"),
    ("代理密码过长", "Proxy password too long"),
    ("代理不存在, 请刷新后重新选择", "Proxy not found; refresh and select again"),
    ("连接所选的代理已删除, 请重新选择代理", "Selected proxy was deleted; pick another"),
    ("代理不存在", "Proxy not found"),
    ("下载目录不存在或不是绝对路径", "Download folder does not exist or is not absolute"),
    ("下载目录路径无效", "Invalid download folder path"),
    ("历史行数只能是 1000、2000、5000 或 10000", "Scrollback must be 1000, 2000, 5000, or 10000"),
    ("同时传输数范围为 ", "Concurrent transfers must be "),
    ("单次传输数量范围为 ", "Max items per batch must be "),
    ("字体名称无效", "Invalid font name"),
    ("字号范围为 9-28", "Font size must be between 9 and 28"),
    ("常用命令分组不存在, 请先新增分组", "Command group not found; create one first"),
    ("常用命令分组不存在", "Command group not found"),
    ("常用命令分组名称重复", "Command group already exists"),
    ("常用命令最多保存 256 条", "Maximum 256 commands allowed"),
    ("常用命令超过 256 条", "Commands exceed 256 limit"),
    ("常用命令最多保存 64 个分组", "Maximum 64 command groups allowed"),
    ("常用命令分组超过 64 个", "Command groups exceed 64 limit"),
    ("至少保留一个命令分组", "At least one command group is required"),
    ("常用命令不存在", "Command not found"),
    ("命令名称为空或过长", "Command name is empty or too long"),
    ("命令分组名称超过 128 字节", "Command group name exceeds 128 bytes"),
    ("命令分组名称不能含控制字符或路径分隔符", "Command group name cannot contain control chars or separators"),
    ("读取常用命令失败, 文件格式不正确", "Failed to read commands; invalid file format"),
    ("保存常用命令失败", "Failed to save commands"),
    ("写入导出文件失败", "Failed to write export file"),
    ("命令文件超过 1 MiB", "Commands file exceeds 1 MiB"),
    ("命令配置超过 1 MiB", "Commands config exceeds 1 MiB"),
    // FinalShell 导入导出与字体下载
    ("仅支持 FinalShell SSH 连接 (conection_type=100)", "Only FinalShell SSH hosts (conection_type=100) are supported"),
    ("FinalShell 记录引用了未解析的代理 ID", "FinalShell entry references an unresolved proxy ID"),
    ("FinalShell 字符编码暂不支持", "Unsupported FinalShell charset"),
    ("FinalShell 文件没有连接记录", "No host entries found in FinalShell file"),
    ("FinalShell 顶层必须是对象或数组", "FinalShell root must be an object or array"),
    ("FinalShell 记录格式无效", "Invalid FinalShell entry format"),
    ("读取 FinalShell 文件失败", "Failed to read FinalShell file"),
    ("解析 FinalShell JSON 失败", "Failed to parse FinalShell JSON"),
    ("解析 FinalShell 连接记录失败", "Failed to parse FinalShell host entry"),
    ("解析 FinalShell 密码失败", "Failed to parse FinalShell password"),
    ("密码解析失败 ", "Password decode failed: "),
    ("没有可导入的连接", "No importable hosts found"),
    ("没有可导出的连接", "No hosts to export"),
    ("当前连接没有可导出的密码", "Current host has no exportable password"),
    ("导入路径必须是普通文件或目录", "Import path must be a regular file or folder"),
    ("导入路径没有连接配置", "No host configs found in import path"),
    ("导出路径必须是普通目录", "Export path must be a regular folder"),
    ("导出目标已存在或不可访问: ", "Export destination exists or is inaccessible: "),
    ("单次最多导入 512 条连接", "Up to 512 hosts can be imported at once"),
    ("单次最多导出 512 条连接", "Up to 512 hosts can be exported at once"),
    ("单次最多处理 512 条连接", "Up to 512 hosts can be processed at once"),
    ("连接配置最多保存 512 条", "Maximum 512 hosts allowed"),
    ("单次导入总大小不能超过 32 MiB", "Total import size cannot exceed 32 MiB"),
    ("单次导出总大小不能超过 32 MiB", "Total export size cannot exceed 32 MiB"),
    ("不支持下载该字体", "Font download not supported"),
    ("下载失败, 请检查网络或代理", "Download failed; check network or proxy"),
    ("下载文件过大", "Downloaded file is too large"),
    ("解压失败", "Extraction failed"),
    ("发布包中缺少 ", "Release package missing "),
    (" 不是有效的 TrueType 字体", " is not a valid TrueType font"),
    ("命令退出码 ", "Command exited with "),
    ("被占用, 请换一个", "is in use; pick another port"),
    ("端口 ", "Port "),
    ("传输失败", "Transfer failed"),
];

const EN_TO_ZH: &[(&str, &str)] = &[
    ("Permission denied", "权限不足"),
    ("Operation not permitted", "操作不被允许"),
    ("No such file or directory", "文件或目录不存在"),
    ("No such file", "文件或目录不存在"),
    ("Directory not empty", "目录不为空"),
    ("File exists", "文件已存在"),
    ("Not a directory", "不是目录"),
    ("Is a directory", "是一个目录"),
    ("Read-only file system", "只读文件系统"),
    ("No space left on device", "磁盘空间不足"),
    ("Disk quota exceeded", "超出磁盘配额"),
    ("Device or resource busy", "设备或资源正忙"),
    ("Text file busy", "文件正在被使用"),
    ("File name too long", "文件名过长"),
    ("Too many levels of symbolic links", "符号链接层级过多"),
    ("Connection refused", "连接被拒绝"),
    ("Connection reset by peer", "连接被对方重置"),
    ("cannot remove", "无法删除"),
];

#[cfg(test)]
mod tests {
    use super::*;

    struct LangReset(Lang);
    impl Drop for LangReset {
        fn drop(&mut self) {
            set(self.0);
        }
    }

    fn has_cjk(c_text: &str) -> bool {
        c_text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
    }

    #[test]
    fn r15_localize_transfer_output_and_errors_cover_all_new_formats() {
        let _z_guard = LangReset(current());
        set(Lang::En);

        let z_upload_ok = localize_transfer_output(
            "本次上传 1048576 字节 · 连接: 专连 (代理)\n续传起点 4096 字节 · 进度按本次上传计算\n",
        );
        assert_eq!(
            z_upload_ok,
            "Uploaded 1048576 bytes · Link: Dedicated (Proxy)\nResumed at 4096 bytes · progress is for this transfer\n"
        );
        assert!(!has_cjk(&z_upload_ok));

        let z_upload_cancel = localize_transfer_output(
            "上传已取消 (已确认 100/200 B) · 用时 1.25 秒 · 连接: 主连 (TUN/Fake-IP)",
        );
        assert_eq!(
            z_upload_cancel,
            "Upload cancelled (acked 100/200 B) · elapsed 1.25s · Link: Main (TUN/Fake-IP)"
        );
        assert!(!has_cjk(&z_upload_cancel));

        let z_upload_interrupt = localize_transfer_output(
            "上传中断 (已确认 50/200 B) · 用时 0.80 秒 · 连接: 专连 (直连)",
        );
        assert_eq!(
            z_upload_interrupt,
            "Upload interrupted (acked 50/200 B) · elapsed 0.80s · Link: Dedicated (Direct)"
        );
        assert!(!has_cjk(&z_upload_interrupt));

        let z_download_full = localize_transfer_output(concat!(
            "下载数据 4194304 B · 用时 2.50 秒 · 等待远端数据 1.90 秒 · 等待本地写入 0.15 秒\n",
            "连接: 专连 (直连, 池 3 条) · 分段 3 路 · 协商块长 65408 B -> 实落 32768 B · 短读 2 次 · 窗口峰值 40 块\n",
            "连接池降级: 扩容受限已收敛至 2 条专连 (建立独立连接超时)\n",
            "提示: 服务端未返回文件修改时间 (mtime), 为确保数据一致性本次重连从头下载",
        ));
        assert!(z_download_full.contains("Downloaded 4194304 B · elapsed 2.50s · remote wait 1.90s · local write 0.15s"));
        assert!(z_download_full.contains(
            "Link: Dedicated (Direct, pool 3) · 3 segments · chunk 65408 B -> actual 32768 B · 2 short reads · peak window 40"
        ));
        assert!(z_download_full.contains("Pool degraded: capped at 2 dedicated link(s) (Dedicated link timed out)"));
        assert!(z_download_full.contains("Note: server did not return file mtime"));
        assert!(!has_cjk(&z_download_full), "英文模式传输诊断不应残留中文: {z_download_full}");

        let z_download_cancel = localize_transfer_output(
            "下载已取消 (已传 1024/4096 B) · 用时 0.90 秒 · 等待远端数据 0.70 秒 · 等待本地写入 0.05 秒",
        );
        assert_eq!(
            z_download_cancel,
            "Download cancelled (received 1024/4096 B) · elapsed 0.90s · remote wait 0.70s · local write 0.05s"
        );
        assert!(!has_cjk(&z_download_cancel));

        for l_msg in [
            "系统唤醒后探活无回应 (网络或代理链路已断开)",
            "探活超时, 持续发出的数据没有得到服务器回应 (连接发送受阻)",
            "探活超时, 长时间没有收到服务器回应 (网络或代理链路中断)",
            "连续自动重连 5 次后很快断开, 已停止自动重连",
            "连接已断开: 自动重连 5 次失败 (网络中断)",
            "主机指纹已变化, 已停止自动重连, 请手动核对后重连",
            "启动分段写盘线程失败",
            "批量创建本地子目录任务异常",
            "分段下载数据不完整",
            "传输连接申请已取消",
            "旧传输连接池已退役",
            "传输连接池已强制关闭",
            "暂无可分配的独立传输连接",
            "打开 SFTP 通道超时",
            "独立传输连接已断开",
            "建立独立传输连接超时",
            "建立独立传输连接失败: timeout",
            "当前认证方式不能自动建立独立传输连接",
            "SFTP 通道已关闭",
            "SFTP 协议错误: bad frame",
            "SFTP 操作超时",
            "SFTP 传输错误: broken pipe",
            "本地目标文件为只读, 无法覆盖写入, 请先取消文件只读属性后重试",
            "本地目标是目录符号链接, 无法作为文件覆写",
            "本地磁盘写入超时",
            "下载数据不完整",
            "临时文件正被另一个传输任务占用: /tmp/a.hipssh-part",
            "清理本地临时文件失败",
            "定位本地文件续传位置失败",
            "设置远端文件权限超时",
            "设置远端文件权限失败",
            "远端文件改名超时",
            "远端文件改名失败",
            "远端目标已存在或无法改名",
            "本地临时文件必须是普通文件",
            "本地临时文件长度不符: 期望 4096 B, 实际 2048 B",
            "续传后远端临时文件长度不符: 期望 8192 B, 实际 4096 B",
            "本地文件改名失败: 目标文件正被其他程序占用",
            "读取本地文件失败",
            "本地文件工作线程已关闭",
            "源文件已变化",
            "下载分片读队列提前耗尽",
            "下载工作任务异常",
            "上传工作任务异常",
            "并行上传探针 fstat 失败",
            "并行上传降级单流时重开远端临时文件失败",
            "读取上传文件夹失败",
            "文件名包含无效编码",
            "新建远端根目录失败",
            "检查远端根目录失败",
            "远端目标已存在且不是目录",
            "新建目录失败: 目标已存在且不是目录 (denied)",
            "并发创建远端目录任务异常",
            "打开远端目录失败: /srv/demo",
            "读取远端目录超时",
            "扫描本地目录任务异常",
            "创建本地目录树任务异常",
            "目录小文件并发任务异常",
            "读取本地小文件失败",
            "创建远端小文件临时路径失败",
            "写入远端小文件失败",
            "写入远端小文件超时",
            "关闭远端小文件句柄失败",
            "设置远端小文件权限失败",
            "提交远端小文件改名失败",
            "打开远端小文件失败",
            "获取远端小文件属性失败",
            "读取远端小文件失败",
            "远端小文件读取长度不符: 期望 1024 B, 实际 512 B",
            "写入本地小文件任务异常",
            "写入本地小文件失败",
            "传输失败",
            "SSH 密码认证超时",
            "SSH 公钥认证超时",
            "SSH 握手超时",
            "发送代理请求失败",
            "发送代理认证失败",
            "读取连接套接字失败",
            "复制连接套接字失败",
            "独立传输连接池为空",
            "SFTP 协议错误: 期望 SSH_FXP_DATA, 实际收到类型 101",
            "SFTP 协议错误: 期望 SSH_FXP_NAME, 却收到 STATUS(Ok)",
            "SFTP 协议错误: 收到长度为 0 的空 SFTP 帧",
            "SFTP 协议错误: SFTP 帧长度 99999999 超过安全上限 16777216",
            "SFTP 协议错误: SFTP 字段 frame 长度超出 u32 上限",
            "SFTP 协议错误: SFTP 请求帧长度溢出",
            "SFTP 协议错误: SFTP 帧意外截断 (缺少 u32)",
            "SFTP 协议错误: SFTP 帧意外截断 (缺少 u64)",
            "SFTP 协议错误: SFTP 字符串声明长度 128 超出剩余字节 16",
            "SFTP 协议错误: SFTP ATTRS 扩展属性数 500 超出剩余帧长度",
            "SFTP 协议错误: 握手响应为空帧",
            "SFTP 协议错误: 期望 SSH_FXP_VERSION(2), 实际收到类型 99",
            "SFTP 协议错误: 服务端返回无效 SFTP 版本号 0",
            "SFTP 协议错误: SFTP NAME 条目数 999 超出剩余帧长度",
            "SFTP 协议错误: limits@openssh.com 返回了意外的 STATUS(Ok)",
            "SFTP 协议错误: limits@openssh.com 收到意外报文类型 105",
            "SFTP 协议错误: SSH_FXP_NAME 未返回路径条目",
            "SFTP 协议错误: SFTP 响应帧过短 (3 B < 5 B)",
            "服务端未通告 posix-rename@openssh.com",
            "缺少上传初始通道租约",
            "缺少上传初始远端句柄",
            "并行上传降级重置时未确认主句柄安全关闭",
            "并行上传降级关闭探针句柄失败: SFTP 通道已关闭",
            "并行上传降级关闭主句柄失败: SFTP 操作超时",
            "主连接SFTP 通道已关闭, 等待独立连接超时",
            "临时文件创建结果未知或清理失败, 可能遗留 3 项 (如 /tmp/.a.hipssh-part)",
            "本地文件改名失败 (且清理占位文件失败: access denied)",
            "提交远端小文件改名超时",
            "服务器长时间未答复通道打开请求",
            "打开监控通道超时",
            "启动远端监控命令超时",
            "远端 /proc/stat 不可用",
            "远端 /proc 不可用",
            "服务器不支持命令行复制",
            "仅文件模式, 未开启监控",
            "快速删除未完成, 服务器可能仍在删除, 请稍后刷新",
            "打开命令通道失败",
            "目录批量传输因链路中断暂停",
            "等待上传流控配额超时",
            "服务器没有可用的时间查询命令或命令执行失败",
            "服务器时间行无效",
            "服务器时间戳无效",
            "服务器未启用 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)",
            "服务器未安装 SFTP 服务 (如 OpenWrt 可安装 openssh-sftp-server)",
        ] {
            let l_en = localize_error(l_msg);
            assert!(!has_cjk(&l_en), "英文模式错误信息不应残留中文: {l_msg} -> {l_en}");
        }

        let z_leftover_plural = localize_transfer_output(
            "临时文件创建结果未知或清理失败, 可能遗留 3 项 (如 /tmp/.a.hipssh-part)\n",
        );
        assert_eq!(
            z_leftover_plural,
            "Temp file state unknown or cleanup failed; 3 item(s) may remain (e.g. /tmp/.a.hipssh-part)\n"
        );
        assert!(!has_cjk(&z_leftover_plural));

        let z_skip_enc = localize_transfer_output("跳过 /local/bad: 文件名包含无效编码\n失败 sub/a.bin: 传输失败\n");
        assert_eq!(
            z_skip_enc,
            "Skipped /local/bad: filename contains invalid encoding\nFailed sub/a.bin: Transfer failed\n"
        );
        assert!(!has_cjk(&z_skip_enc));

        let z_new_diag = localize_transfer_output(concat!(
            "本次上传 2097152 字节 · 连接: 专连 (直连, 池 3 条)\n",
            "连接: 专连 (直连, 池 3 条) · 分段 3 路 · 协商块长 130816 B · 窗口峰值 24 块 (max 48) · RTT 12 ms\n",
            "TCP 发送缓冲 (SO_SNDBUF): 初始 2.0 MiB · 峰值 4.0 MiB · ISB 峰值 3.0 MiB\n",
            "并行上传降级为单流 (distinct channel unavailable: 暂无可分配的独立传输连接)\n",
        ));
        assert!(z_new_diag.contains("TCP SO_SNDBUF: init 2.0 MiB · peak 4.0 MiB · ISB peak 3.0 MiB\n"), "SO_SNDBUF 映射不符: {z_new_diag}");
        assert!(z_new_diag.contains("Parallel upload -> 1 stream (distinct channel unavailable: No additional dedicated transfer link available)\n"), "并行上传降级映射不符: {z_new_diag}");
        assert!(!has_cjk(&z_new_diag), "新版传输诊断英文模式下不应残留中文: {z_new_diag}");
    }
}
