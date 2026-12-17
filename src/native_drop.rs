use crate::ui::AppWindow;
use slint::{
    ComponentHandle,
    winit_030::{EventResult, WinitWindowAccessor, winit},
};
use std::{
    cell::RefCell,
    collections::HashSet,
    path::PathBuf,
    rc::Rc,
    time::{Duration, Instant},
};

// 多文件拖放尾沿合并窗口与最长等待上限: 避免系统分波投递大量文件时把一次拖放拆成多次冲突弹窗.
const DROP_MERGE_WINDOW: Duration = Duration::from_millis(25);
const DROP_MERGE_MAX_WAIT: Duration = Duration::from_millis(150);
// Windows 滚轮每系统滚动行对应的逻辑像素 (系统默认 3 行 -> 96px/格), 供全界面滚动与远端终端滚轮换算共用.
#[cfg(windows)]
pub(crate) const WINDOWS_WHEEL_LINE_PX: f32 = 32.0;

struct DropBatch {
    paths: Vec<PathBuf>,
    seen: HashSet<PathBuf>,
    session: String,
    directory: String,
    position: (f32, f32),
    started: Instant,
}

pub(crate) fn install(c_ui: &AppWindow, c_on_active_changed: impl Fn(bool) + 'static) {
    #[cfg(target_os = "macos")]
    disable_app_nap();
    #[cfg(windows)]
    let z_wheel_lines = std::cell::Cell::new(windows_wheel_scroll_lines());
    #[cfg(windows)]
    let z_wheel_chars = std::cell::Cell::new(windows_wheel_scroll_chars());
    #[cfg(windows)]
    c_ui.set_wheel_notch(z_wheel_lines.get() as f32 * WINDOWS_WHEEL_LINE_PX);
    // 小屏或高缩放时默认窗口可能比屏幕还大 (标题栏或底部落在屏幕外): 窗口创建后发现放不下就最大化, 正好占满工作区.
    // 高度给任务栏、菜单栏约留出屏幕的 1/12.
    let z_weak = c_ui.as_weak();
    slint::Timer::single_shot(Duration::ZERO, move || {
        let Some(z_ui) = z_weak.upgrade() else { return; };
        // 窗口首次创建完成即同步系统原生标题栏与边框配色, 避免浅色主题保留系统深色标题栏.
        apply_window_theme(z_ui.window(), z_ui.get_theme_index() == 1);
        z_ui.invoke_apply_theme();
        let z_geometry_changed = z_ui.window().with_winit_window(|c_window| {
            let mut l_changed = false;
            // 恢复的位置不在任何显示器上 (显示器已拔掉或分辨率变了) 时, 移到主显示器左上角附近, 标题栏保持可见.
            if let Ok(l_position) = c_window.outer_position() {
                let l_visible = c_window.available_monitors().any(|c| {
                    let (l_origin, l_size) = (c.position(), c.size());
                    l_position.x >= l_origin.x - 50 && l_position.x < l_origin.x + l_size.width as i32 - 100
                        && l_position.y >= l_origin.y - 10 && l_position.y < l_origin.y + l_size.height as i32 - 60
                });
                if !l_visible {
                    let l_origin = c_window.primary_monitor().or_else(|| c_window.current_monitor()).map(|c| c.position()).unwrap_or_default();
                    c_window.set_outer_position(winit::dpi::PhysicalPosition::new(l_origin.x + 60, l_origin.y + 60));
                    l_changed = true;
                }
            }
            if let Some(l_screen) = c_window.current_monitor().map(|c| c.size()) {
                let l_window = c_window.outer_size();
                if l_window.width > l_screen.width || l_window.height + l_screen.height / 12 > l_screen.height {
                    c_window.set_maximized(true);
                    l_changed = true;
                }
            }
            l_changed
        }).unwrap_or(false);
        if z_geometry_changed {
            apply_window_theme(z_ui.window(), z_ui.get_theme_index() == 1);
        }
    });
    let z_weak = c_ui.as_weak();
    let z_pending = Rc::new(RefCell::new(None::<DropBatch>));
    let z_drop_timer = Rc::new(slint::Timer::default());
    let z_cursor = std::cell::Cell::new(None::<(f32, f32)>);
    // 记录窗口建窗后、首次获得焦点后以及防止重入的主题同步状态, 确保浅色启动时不残留系统深色标题栏.
    let z_theme_synced = std::cell::Cell::new(false);
    let z_focus_synced = std::cell::Cell::new(false);
    let z_in_theme_sync = std::cell::Cell::new(false);
    let z_window = c_ui.window();
    let z_minimized = std::cell::Cell::new(false);
    #[cfg(not(windows))]
    let z_occluded = std::cell::Cell::new(false);
    z_window.on_winit_window_event(move |c_window, c_event| {
        if let Some(l_ui) = z_weak.upgrade() {
            let l_light = l_ui.get_theme_index() == 1;
            let l_expected = if l_light { winit::window::Theme::Light } else { winit::window::Theme::Dark };
            let l_is_theme_changed = matches!(c_event, winit::event::WindowEvent::ThemeChanged(_));
            let l_sync = !z_theme_synced.replace(true)
                || (matches!(c_event, winit::event::WindowEvent::Focused(true)) && !z_focus_synced.replace(true))
                || matches!(c_event, winit::event::WindowEvent::ThemeChanged(t) if *t != l_expected);
            if l_sync && !z_in_theme_sync.replace(true) {
                apply_window_theme(c_window, l_light);
                // Slint winit 后端在首次显示窗口或收到系统 ThemeChanged 时会把 Palette.color-scheme 改回系统主题, 需同步拉回应用所选主题.
                l_ui.invoke_apply_theme();
                z_in_theme_sync.set(false);
            }
            // 应用主题由用户设置显式控制, 拦截系统 ThemeChanged 避免 Slint 默认分支把 Palette.color-scheme 改回系统深/浅色.
            if l_is_theme_changed {
                return EventResult::PreventDefault;
            }
        }
        // macOS / Linux: 跟踪窗口最小化与完全遮挡状态 (置于鼠键提前返回前), 后台不可见时暂停界面定时轮询与监控采样, 恢复可见时立即追赶刷新.
        #[cfg(not(windows))]
        if let Some(l_vis_event) = classify_non_windows_visibility_event(c_event)
            && let Some(l_min) = non_windows_minimized_transition(&z_minimized, &z_occluded, l_vis_event, || {
                c_window
                    .with_winit_window(|c| c.is_minimized())
                    .flatten()
                    .unwrap_or(false)
            })
        {
            if let Some(l_ui) = z_weak.upgrade() {
                l_ui.set_window_minimized(l_min);
            }
            c_on_active_changed(!l_min);
        }
        // Windows: 仅在窗口重新获焦时刷新系统滚轮行数/列数缓存, 避免每次滚轮事件重复发起 SystemParametersInfoW 调用.
        #[cfg(windows)]
        if matches!(c_event, winit::event::WindowEvent::Focused(true)) {
            let l_lines = windows_wheel_scroll_lines();
            z_wheel_lines.set(l_lines);
            z_wheel_chars.set(windows_wheel_scroll_chars());
            let l_notch = l_lines as f32 * WINDOWS_WHEEL_LINE_PX;
            if let Some(l_ui) = z_weak.upgrade()
                && (l_ui.get_wheel_notch() - l_notch).abs() > 0.5
            {
                l_ui.set_wheel_notch(l_notch);
            }
        }
        // 跟踪指针逻辑坐标, 供传输面板外部点击判断使用.
        match c_event {
            winit::event::WindowEvent::CursorMoved { position: l_pos, .. } => {
                let l_scale = c_window.scale_factor() as f32;
                z_cursor.set(Some((l_pos.x as f32 / l_scale, l_pos.y as f32 / l_scale)));
            }
            winit::event::WindowEvent::CursorLeft { .. } => {
                z_cursor.set(None);
            }
            winit::event::WindowEvent::MouseInput { state: winit::event::ElementState::Pressed, .. } => {
                if let Some(l_ui) = z_weak.upgrade().filter(|c| c.get_transfers_open()) {
                    let l_pos = z_cursor.get().or_else(|| c_window.with_winit_window(drop_position).flatten());
                    if l_pos.is_some_and(|(l_x, l_y)| l_ui.invoke_transfers_outside(l_x, l_y)) {
                        l_ui.set_transfers_open(false);
                    }
                }
                // 事件继续向下传递, 右键点击文件列表时关闭面板的同时仍立即弹出右键菜单.
                return EventResult::Propagate;
            }
            // Windows: winit 忽略系统滚轮行数且 Slint 对无 phase 的 Moved 强套 180ms 减速动画, 导致全界面发黏并在终端翻历史时连续触发多帧重绘;
            // 改为读取系统 SPI_GETWHEELSCROLLLINES (纵向) / SPI_GETWHEELSCROLLCHARS (横向) 并以 PointerScrolled 即时单帧滚动, macOS 触控板原生平滑惯性不受影响.
            #[cfg(windows)]
            winit::event::WindowEvent::MouseWheel { delta: l_delta, .. } => {
                let Some((l_x, l_y)) = z_cursor
                    .get()
                    .or_else(|| c_window.with_winit_window(drop_position).flatten())
                else {
                    return EventResult::Propagate;
                };
                let (l_notch_x_px, l_notch_y_px) = match *l_delta {
                    winit::event::MouseScrollDelta::LineDelta(lx, _) => {
                        let l_y_px = z_wheel_lines.get() as f32 * WINDOWS_WHEEL_LINE_PX;
                        let l_x_px = if lx != 0.0 {
                            z_wheel_chars.get() as f32 * WINDOWS_WHEEL_LINE_PX
                        } else {
                            l_y_px
                        };
                        (l_x_px, l_y_px)
                    }
                    // PixelDelta 不依赖系统滚轮行数/列数, 跳过换算.
                    winit::event::MouseScrollDelta::PixelDelta(_) => (0.0, 0.0),
                };
                let (l_dx, l_dy) = windows_wheel_delta(
                    *l_delta,
                    c_window.scale_factor() as f64,
                    l_notch_x_px,
                    l_notch_y_px,
                );
                if l_dx != 0.0 || l_dy != 0.0 {
                    c_window.dispatch_event(slint::platform::WindowEvent::PointerScrolled {
                        position: slint::LogicalPosition::new(l_x, l_y),
                        delta_x: l_dx,
                        delta_y: l_dy,
                    });
                }
                return EventResult::PreventDefault;
            }
            _ => {}
        }
        // Windows: 仅由 Resized(0 <-> non-0) 判定最小化/恢复, 停止后台高频轮询并在恢复时补画软件渲染缓冲区 (300ms 单次补画).
        // 不再对 Focused(true) 或 Windows 不派发的 Occluded(false) 触发整窗重绘, 消除 Alt-Tab 额外整窗光栅化.
        #[cfg(windows)]
        {
            let (l_min_changed, l_restore) = windows_repaint_transition(&z_minimized, c_event);
            if let Some(l_min) = l_min_changed {
                if let Some(l_ui) = z_weak.upgrade() {
                    l_ui.set_window_minimized(l_min);
                }
                c_on_active_changed(!l_min);
            }
            if l_restore {
                if let Some(z_ui) = z_weak.upgrade() {
                    z_ui.set_repaint_flip(!z_ui.get_repaint_flip());
                    let l_weak = z_ui.as_weak();
                    slint::Timer::single_shot(Duration::from_millis(300), move || {
                        if let Some(l_ui) = l_weak.upgrade()
                            && !l_ui.get_window_minimized()
                        {
                            l_ui.set_repaint_flip(!l_ui.get_repaint_flip());
                        }
                    });
                }
            }
        }
        // macOS 的 flagsChanged 可能没有对应的按键事件, 需同步修饰键到 Slint;
        // Windows/Linux 由 winit 正常派发修饰键并经 Slint 处理 AltGr, 不重复注入避免破坏 AltGr 字符输入.
        #[cfg(target_os = "macos")]
        if let winit::event::WindowEvent::ModifiersChanged(z_modifiers) = c_event {
            if let Some(z_ui) = z_weak.upgrade() {
                let z_state = z_modifiers.state();
                let z_control = z_state.super_key();
                let z_meta = z_state.control_key();
                // flagsChanged 可能没有对应的按键事件, 同步 Slint 状态让标准输入框也能使用快捷键.
                for (z_key, z_previous, z_pressed) in [
                    (slint::platform::Key::Control, z_ui.get_native_control(), z_control),
                    (slint::platform::Key::Meta, z_ui.get_native_meta(), z_meta),
                    (slint::platform::Key::Alt, z_ui.get_native_alt(), z_state.alt_key()),
                    (slint::platform::Key::Shift, z_ui.get_native_shift(), z_state.shift_key()),
                ] {
                    if z_previous != z_pressed {
                        c_window.dispatch_event(if z_pressed {
                            slint::platform::WindowEvent::KeyPressed { text: z_key.into() }
                        } else {
                            slint::platform::WindowEvent::KeyReleased { text: z_key.into() }
                        });
                    }
                }
                z_ui.set_native_control(z_control);
                z_ui.set_native_meta(z_meta);
                z_ui.set_native_alt(z_state.alt_key());
                z_ui.set_native_shift(z_state.shift_key());
                z_ui.set_native_modifiers_valid(true);
            }
            return EventResult::Propagate;
        }
        if let winit::event::WindowEvent::KeyboardInput { event, .. } = c_event {
            if event.state.is_pressed() {
                // 未启用原生菜单栏, macOS 的纯 ⌘Q 需要自行处理; 排除 ⇧⌘Q 等组合键并经 CloseRequested 复用确认弹窗与布局保存流程.
                if cfg!(target_os = "macos")
                    && z_weak.upgrade().is_some_and(|c| {
                        is_macos_quit_shortcut(
                            &event.logical_key,
                            c.get_native_control(),
                            c.get_native_shift(),
                            c.get_native_alt(),
                            c.get_native_meta(),
                        )
                    })
                {
                    if !event.repeat {
                        c_window.dispatch_event(slint::platform::WindowEvent::CloseRequested);
                    }
                    return EventResult::PreventDefault;
                }
                if matches!(event.logical_key, winit::keyboard::Key::Named(winit::keyboard::NamedKey::Escape))
                    && z_weak.upgrade().is_some_and(|c| {
                        // 仅在无其他模态弹窗时由 Esc 关闭传输面板, 避免拦截设置/连接编辑/删除等弹窗的 Esc.
                        if c.get_transfers_open() && !c.get_modal_open() {
                            c.set_transfers_open(false);
                            true
                        } else {
                            false
                        }
                    })
                {
                    return EventResult::PreventDefault;
                }
            }
        }
        if matches!(c_event, winit::event::WindowEvent::Focused(false)) {
            if let Some(_z_ui) = z_weak.upgrade() {
                for z_key in [slint::platform::Key::Control, slint::platform::Key::Meta, slint::platform::Key::Alt, slint::platform::Key::Shift] {
                    c_window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: z_key.into() });
                }
                #[cfg(target_os = "macos")]
                {
                    _z_ui.set_native_control(false);
                    _z_ui.set_native_meta(false);
                    _z_ui.set_native_alt(false);
                    _z_ui.set_native_shift(false);
                    _z_ui.set_native_modifiers_valid(false);
                }
            }
        }
        let winit::event::WindowEvent::DroppedFile(z_path) = c_event else {
            return EventResult::Propagate;
        };
        let Some(z_ui) = z_weak.upgrade() else {
            return EventResult::PreventDefault;
        };
        // 同一批多文件拖放 (25ms 尾沿合并, 最长 150ms) 复用首批已确认的落点, 避免分波拆批和松手瞬间移开鼠标截断后续文件.
        let z_existing_pos = z_pending.borrow().as_ref().map(|c| c.position);
        let z_position = match z_existing_pos {
            Some(l_pos) => l_pos,
            None => {
                let Some(l_pos) = c_window.with_winit_window(drop_position).flatten().or_else(|| z_cursor.get()) else {
                    z_ui.invoke_notify(2, crate::i18n::t("无法确定拖放位置, 请使用右键上传", "Could not detect drop target; right-click to upload").into());
                    return EventResult::PreventDefault;
                };
                if !z_ui.invoke_native_drop_target(l_pos.0, l_pos.1) {
                    z_ui.invoke_notify(2, crate::i18n::t("请将文件拖入已连接的文件管理区域", "Drop files into the connected Files panel").into());
                    return EventResult::PreventDefault;
                }
                l_pos
            }
        };
        let z_cap = (z_ui.get_transfer_batch_limit().max(1) as usize) + 1;
        let z_rearm = {
            let mut z_pending = z_pending.borrow_mut();
            let z_batch = z_pending.get_or_insert_with(|| DropBatch {
                paths: Vec::with_capacity(z_cap.min(64)),
                seen: HashSet::with_capacity(z_cap.min(64)),
                session: z_ui.get_active_session().to_string(),
                directory: z_ui.get_browse_path().to_string(),
                position: z_position,
                started: Instant::now(),
            });
            // 合并同一批系统事件, 多收 1 项以便交由 upload_paths 统一提示超出单次数量上限.
            if z_batch.paths.len() < z_cap && z_batch.seen.insert(z_path.clone()) {
                z_batch.paths.push(z_path.clone());
            }
            !z_drop_timer.running() || z_batch.started.elapsed() < DROP_MERGE_MAX_WAIT
        };
        if z_rearm {
            let z_weak = z_weak.clone();
            let z_pending = z_pending.clone();
            z_drop_timer.start(slint::TimerMode::SingleShot, DROP_MERGE_WINDOW, move || {
                let Some(z_batch) = z_pending.borrow_mut().take() else {
                    return;
                };
                let Some(z_ui) = z_weak.upgrade() else {
                    return;
                };
                if z_ui.get_active_session().as_str() != z_batch.session
                    || z_ui.get_browse_path().as_str() != z_batch.directory
                    || !z_ui.invoke_native_drop_target(z_batch.position.0, z_batch.position.1)
                {
                    z_ui.invoke_notify(2, crate::i18n::t("上传已取消, 目标目录或窗口状态已变化", "Upload cancelled: target folder or window state changed").into());
                    return;
                }
                let mut z_data = slint::DataTransfer::default();
                z_data.set_file_paths(z_batch.paths);
                z_ui.invoke_drop_files(z_data);
            });
        }
        EventResult::PreventDefault
    });
}

// 同步窗口原生主题与标题栏配色 (Windows/macOS 双端通用):
// 1. 通过 winit set_theme 切换系统窗口明暗外观 (macOS Aqua/DarkAqua 与 Windows 均生效);
// 2. Windows 额外通过 DWM 属性设置标题栏底色、标题文字色与窗口边框色以匹配 Flexoki Paper/Black.
pub(crate) fn apply_window_theme(c_window: &slint::Window, c_light: bool) {
    let z_theme = if c_light {
        winit::window::Theme::Light
    } else {
        winit::window::Theme::Dark
    };
    c_window.with_winit_window(|c_win| {
        c_win.set_theme(Some(z_theme));
        #[cfg(windows)]
        apply_windows_dwm_theme(c_win, c_light);
    });
}

#[cfg(windows)]
fn apply_windows_dwm_theme(c_window: &winit::window::Window, c_light: bool) {
    use std::ffi::c_void;
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

    // Win32 DWM 窗口属性常量; COLORREF 字节序固定为 0x00BBGGRR (BGR).
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            c_hwnd: *mut c_void,
            c_attr: u32,
            c_value: *const c_void,
            c_size: u32,
        ) -> i32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetWindowPos(
            c_hwnd: *mut c_void,
            c_insert_after: *mut c_void,
            c_x: i32,
            c_y: i32,
            c_cx: i32,
            c_cy: i32,
            c_flags: u32,
        ) -> i32;
    }
    // SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED.
    const SWP_REFRESH_FRAME: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020;

    let Ok(z_handle) = c_window.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(z_win32) = z_handle.as_raw() else {
        return;
    };
    let z_hwnd = z_win32.hwnd.get() as *mut c_void;
    let z_dark_mode: u32 = if c_light { 0 } else { 1 };
    // 浅色: 标题栏 #E6E4D9 (Flexoki 100, 与 #F2F0E5 标签栏拉开分区) -> 0x00D9E4E6, 文字 #100F0F -> 0x000F0F10, 边框 #CECDC3 -> 0x00C3CDCE.
    // 深色: 标题栏 #1C1B1A (Flexoki 950, 与 #100F0F 标签栏拉开分区) -> 0x001A1B1C, 文字 #CECDC3 -> 0x00C3CDCE, 边框 #343331 -> 0x00313334.
    let (z_caption, z_text, z_border): (u32, u32, u32) = if c_light {
        (0x00D9_E4E6, 0x000F_0F10, 0x00C3_CDCE)
    } else {
        (0x001A_1B1C, 0x00C3_CDCE, 0x0031_3334)
    };
    let z_size = std::mem::size_of::<u32>() as u32;
    // 在事件主线程借用有效 HWND; Win10 不支持 34/35/36 属性时会返回非零 HRESULT, 安全忽略即可.
    unsafe {
        let _ = DwmSetWindowAttribute(z_hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const z_dark_mode).cast(), z_size);
        let _ = DwmSetWindowAttribute(z_hwnd, DWMWA_CAPTION_COLOR, (&raw const z_caption).cast(), z_size);
        let _ = DwmSetWindowAttribute(z_hwnd, DWMWA_TEXT_COLOR, (&raw const z_text).cast(), z_size);
        let _ = DwmSetWindowAttribute(z_hwnd, DWMWA_BORDER_COLOR, (&raw const z_border).cast(), z_size);
        // 强制刷新非客户区标题栏, 避免首次建窗或未失焦时保留系统默认深色标题栏.
        let _ = SetWindowPos(z_hwnd, std::ptr::null_mut(), 0, 0, 0, 0, SWP_REFRESH_FRAME);
    }
}

#[cfg(target_os = "macos")]
fn drop_position(c_window: &winit::window::Window) -> Option<(f32, f32)> {
    use std::ffi::{c_char, c_void};
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

    #[repr(C)]
    struct Point {
        x: f64,
        y: f64,
    }

    #[link(name = "objc")]
    unsafe extern "C" {
        #[link_name = "objc_msgSend"]
        fn objc_msg_send();
        #[link_name = "sel_registerName"]
        fn sel_register_name(c_name: *const c_char) -> *const c_void;
    }

    let RawWindowHandle::AppKit(z_handle) = c_window.window_handle().ok()?.as_raw() else {
        return None;
    };
    // 只在事件主线程借用存活的 NSView, Winit 视图以左上角为原点.
    // macOS arm64/x86_64 的 NSPoint 返回 ABI 与下列 objc_msgSend 签名一致.
    unsafe {
        let z_send_window: unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void =
            std::mem::transmute(objc_msg_send as unsafe extern "C" fn());
        let z_send_point: unsafe extern "C" fn(*mut c_void, *const c_void) -> Point =
            std::mem::transmute(objc_msg_send as unsafe extern "C" fn());
        let z_convert_point: unsafe extern "C" fn(
            *mut c_void,
            *const c_void,
            Point,
            *mut c_void,
        ) -> Point = std::mem::transmute(objc_msg_send as unsafe extern "C" fn());
        let z_view = z_handle.ns_view.as_ptr();
        let z_window = z_send_window(z_view, sel_register_name(c"window".as_ptr()));
        if z_window.is_null() {
            return None;
        }
        let z_point = z_send_point(
            z_window,
            sel_register_name(c"mouseLocationOutsideOfEventStream".as_ptr()),
        );
        let z_local = z_convert_point(
            z_view,
            sel_register_name(c"convertPoint:fromView:".as_ptr()),
            z_point,
            std::ptr::null_mut(),
        );
        Some((z_local.x as f32, z_local.y as f32))
    }
}

// 仅匹配纯 Command+Q, 排除 Shift/Option/Control 组合键误触发退出.
fn is_macos_quit_shortcut(
    c_key: &winit::keyboard::Key,
    c_command: bool,
    c_shift: bool,
    c_alt: bool,
    c_ctrl: bool,
) -> bool {
    c_command
        && !c_shift
        && !c_alt
        && !c_ctrl
        && matches!(c_key, winit::keyboard::Key::Character(c) if c.eq_ignore_ascii_case("q"))
}

#[cfg(target_os = "windows")]
fn normalize_windows_wheel_lines(c_ok: bool, c_lines: u32) -> u32 {
    if !c_ok || c_lines == 0 {
        3
    } else if c_lines == u32::MAX {
        // Windows "一次滚动一屏" (WHEEL_PAGESCROLL): 映射为适度页步进.
        12
    } else {
        c_lines.clamp(1, 20)
    }
}

#[cfg(target_os = "windows")]
fn normalize_windows_wheel_chars(c_ok: bool, c_chars: u32) -> u32 {
    if !c_ok || c_chars == 0 {
        3
    } else {
        c_chars.clamp(1, 20)
    }
}

#[cfg(target_os = "windows")]
fn query_windows_spi_u32(c_action: u32) -> (bool, u32) {
    use std::ffi::c_void;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(
            c_action: u32,
            c_param: u32,
            c_out: *mut c_void,
            c_flags: u32,
        ) -> i32;
    }
    let mut z_value = 3u32;
    let z_ok = unsafe {
        SystemParametersInfoW(c_action, 0, (&raw mut z_value).cast(), 0) != 0
    };
    (z_ok, z_value)
}

#[cfg(target_os = "windows")]
fn windows_wheel_scroll_lines() -> u32 {
    const SPI_GETWHEELSCROLLLINES: u32 = 0x0068;
    let (z_ok, z_lines) = query_windows_spi_u32(SPI_GETWHEELSCROLLLINES);
    normalize_windows_wheel_lines(z_ok, z_lines)
}

#[cfg(target_os = "windows")]
fn windows_wheel_scroll_chars() -> u32 {
    const SPI_GETWHEELSCROLLCHARS: u32 = 0x006C;
    let (z_ok, z_chars) = query_windows_spi_u32(SPI_GETWHEELSCROLLCHARS);
    normalize_windows_wheel_chars(z_ok, z_chars)
}

#[cfg(target_os = "windows")]
fn windows_wheel_delta(
    c_delta: winit::event::MouseScrollDelta,
    c_scale_factor: f64,
    c_notch_x_px: f32,
    c_notch_y_px: f32,
) -> (f32, f32) {
    match c_delta {
        winit::event::MouseScrollDelta::LineDelta(lx, ly) => (lx * c_notch_x_px, ly * c_notch_y_px),
        winit::event::MouseScrollDelta::PixelDelta(l_d) => {
            let l_d = l_d.to_logical::<f32>(c_scale_factor);
            (l_d.x, l_d.y)
        }
    }
}

#[cfg(target_os = "windows")]
fn drop_position(c_window: &winit::window::Window) -> Option<(f32, f32)> {
    use std::ffi::c_void;
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetCursorPos(c_point: *mut Point) -> i32;
        fn ScreenToClient(c_window: *mut c_void, c_point: *mut Point) -> i32;
    }
    let RawWindowHandle::Win32(z_handle) = c_window.window_handle().ok()?.as_raw() else {
        return None;
    };
    let mut z_point = Point { x: 0, y: 0 };
    // 事件线程内借用有效 HWND, 屏幕像素转换为 Slint 逻辑像素.
    unsafe {
        if GetCursorPos(&mut z_point) == 0
            || ScreenToClient(z_handle.hwnd.get() as *mut c_void, &mut z_point) == 0
        {
            return None;
        }
    }
    let z_scale = c_window.scale_factor() as f32;
    Some((z_point.x as f32 / z_scale, z_point.y as f32 / z_scale))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn drop_position(_: &winit::window::Window) -> Option<(f32, f32)> {
    None
}

// 阻止 macOS App Nap 在窗口切到后台时挂起定时器和网络轮询, 同时允许系统正常空闲睡眠.
#[cfg(target_os = "macos")]
fn disable_app_nap() {
    use std::ffi::{c_char, c_void};
    static Z_ONCE: std::sync::Once = std::sync::Once::new();
    Z_ONCE.call_once(|| {
        #[link(name = "objc")]
        unsafe extern "C" {
            #[link_name = "objc_getClass"]
            fn objc_get_class(c_name: *const c_char) -> *mut c_void;
            #[link_name = "objc_msgSend"]
            fn objc_msg_send();
            #[link_name = "sel_registerName"]
            fn sel_register_name(c_name: *const c_char) -> *const c_void;
        }
        // NSActivityUserInitiatedAllowingIdleSystemSleep = 0x00FFFFFF & ~(1 << 20).
        const ACTIVITY_OPTIONS: u64 = 0x00EF_FFFF;
        unsafe {
            let z_info_cls = objc_get_class(c"NSProcessInfo".as_ptr());
            let z_str_cls = objc_get_class(c"NSString".as_ptr());
            if z_info_cls.is_null() || z_str_cls.is_null() {
                return;
            }
            let z_send_id: unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void =
                std::mem::transmute(objc_msg_send as unsafe extern "C" fn());
            let z_send_str: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_char) -> *mut c_void =
                std::mem::transmute(objc_msg_send as unsafe extern "C" fn());
            let z_send_begin: unsafe extern "C" fn(*mut c_void, *const c_void, u64, *mut c_void) -> *mut c_void =
                std::mem::transmute(objc_msg_send as unsafe extern "C" fn());
            let z_info = z_send_id(z_info_cls, sel_register_name(c"processInfo".as_ptr()));
            let z_reason = z_send_str(
                z_str_cls,
                sel_register_name(c"stringWithUTF8String:".as_ptr()),
                c"SSH active sessions".as_ptr(),
            );
            if z_info.is_null() || z_reason.is_null() {
                return;
            }
            let z_token = z_send_begin(
                z_info,
                sel_register_name(c"beginActivityWithOptions:reason:".as_ptr()),
                ACTIVITY_OPTIONS,
                z_reason,
            );
            if !z_token.is_null() {
                // retain 保证活动令牌在进程运行期间始终有效.
                let _ = z_send_id(z_token, sel_register_name(c"retain".as_ptr()));
            }
        }
    });
}

// Windows 最小化与恢复判定: 仅 Resized(0 <-> non-0) 切换最小化并在 0 -> non-0 时触发恢复补画,
// Focused(true) 与 Occluded(false) 均不触发整窗重绘.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_repaint_transition(
    c_minimized: &std::cell::Cell<bool>,
    c_event: &winit::event::WindowEvent,
) -> (Option<bool>, bool) {
    match c_event {
        winit::event::WindowEvent::Resized(l_size) => {
            let l_zero = l_size.width == 0 || l_size.height == 0;
            let l_prev = c_minimized.replace(l_zero);
            let l_changed = if l_prev != l_zero { Some(l_zero) } else { None };
            (l_changed, l_prev && !l_zero)
        }
        _ => (None, false),
    }
}

#[cfg_attr(windows, allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonWindowsVisibilityEvent {
    Occluded(bool),
    Focused(bool),
    GeometryChanged,
    RedrawRequested,
    UserInteraction,
}

#[cfg_attr(windows, allow(dead_code))]
fn classify_non_windows_visibility_event(
    c_event: &winit::event::WindowEvent,
) -> Option<NonWindowsVisibilityEvent> {
    match c_event {
        winit::event::WindowEvent::Occluded(l_occ) => Some(NonWindowsVisibilityEvent::Occluded(*l_occ)),
        winit::event::WindowEvent::Focused(l_focused) => Some(NonWindowsVisibilityEvent::Focused(*l_focused)),
        winit::event::WindowEvent::Resized(_) | winit::event::WindowEvent::Moved(_) => {
            Some(NonWindowsVisibilityEvent::GeometryChanged)
        }
        winit::event::WindowEvent::RedrawRequested => Some(NonWindowsVisibilityEvent::RedrawRequested),
        winit::event::WindowEvent::MouseInput { .. }
        | winit::event::WindowEvent::KeyboardInput { .. } => {
            Some(NonWindowsVisibilityEvent::UserInteraction)
        }
        _ => None,
    }
}

// macOS / Linux 最小化与完全遮挡状态迁移:
// - Occluded(false) 直接判可见, 避免 macOS 取消最小化动画期间滞后的 isMiniaturized() 否决恢复;
// - 暂停态下 RedrawRequested 仅重查 is_minimized || z_occluded (不清 z_occluded, 防完全遮挡误唤醒);
// - 暂停态下 MouseInput / KeyboardInput (明确可见交互) 清 z_occluded 并复查 is_minimized 以自愈.
#[cfg_attr(windows, allow(dead_code))]
fn non_windows_minimized_transition(
    c_minimized: &std::cell::Cell<bool>,
    c_occluded: &std::cell::Cell<bool>,
    c_event: NonWindowsVisibilityEvent,
    c_is_minimized: impl FnOnce() -> bool,
) -> Option<bool> {
    let z_was_min = c_minimized.get();
    let z_next = match c_event {
        NonWindowsVisibilityEvent::Occluded(l_occ) => {
            c_occluded.set(l_occ);
            l_occ
        }
        NonWindowsVisibilityEvent::Focused(true) => {
            c_occluded.set(false);
            c_is_minimized()
        }
        NonWindowsVisibilityEvent::Focused(false) | NonWindowsVisibilityEvent::GeometryChanged => {
            c_occluded.get() || c_is_minimized()
        }
        NonWindowsVisibilityEvent::RedrawRequested if z_was_min => {
            c_occluded.get() || c_is_minimized()
        }
        NonWindowsVisibilityEvent::UserInteraction if z_was_min => {
            c_occluded.set(false);
            c_is_minimized()
        }
        _ => return None,
    };
    if c_minimized.replace(z_next) != z_next {
        Some(z_next)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_repaint_transition_ignores_focus_and_occluded() {
        let z_min = std::cell::Cell::new(false);
        // 普通尺寸变化、切焦点、Occluded 均不触发最小化切换或补画.
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(1280, 800))),
            (None, false)
        );
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Focused(true)),
            (None, false)
        );
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Focused(false)),
            (None, false)
        );
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Occluded(false)),
            (None, false)
        );
        // 最小化 (尺寸归零) 仅上报进入最小化, 不触发恢复补画.
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(0, 0))),
            (Some(true), false)
        );
        // 重复 0 尺寸或最小化期间焦点事件仍不误报恢复.
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(0, 0))),
            (None, false)
        );
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Focused(true)),
            (None, false)
        );
        // 恢复为非零尺寸时上报退出最小化并触发一次恢复补画.
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Resized(winit::dpi::PhysicalSize::new(1280, 800))),
            (Some(false), true)
        );
        // 恢复后再次切焦点仍不触发补画.
        assert_eq!(
            windows_repaint_transition(&z_min, &winit::event::WindowEvent::Focused(true)),
            (None, false)
        );
    }

    #[test]
    fn non_windows_minimized_transition_recovers_on_occluded_false_and_self_heals() {
        let z_min = std::cell::Cell::new(false);
        let z_occ = std::cell::Cell::new(false);

        // 事件分类覆盖最小化/遮挡/重绘/鼠标点击.
        assert_eq!(
            classify_non_windows_visibility_event(&winit::event::WindowEvent::Occluded(true)),
            Some(NonWindowsVisibilityEvent::Occluded(true))
        );
        assert_eq!(
            classify_non_windows_visibility_event(&winit::event::WindowEvent::RedrawRequested),
            Some(NonWindowsVisibilityEvent::RedrawRequested)
        );
        assert_eq!(
            classify_non_windows_visibility_event(&winit::event::WindowEvent::MouseInput {
                device_id: winit::event::DeviceId::dummy(),
                state: winit::event::ElementState::Pressed,
                button: winit::event::MouseButton::Left,
            }),
            Some(NonWindowsVisibilityEvent::UserInteraction)
        );

        // 活跃态下 RedrawRequested / UserInteraction 零开销直接忽略.
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::RedrawRequested, || {
                panic!("活跃态 RedrawRequested 不应查询 is_minimized")
            }),
            None
        );
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::UserInteraction, || {
                panic!("活跃态 UserInteraction 不应查询 is_minimized")
            }),
            None
        );

        // 最小化/遮挡进入暂停态.
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::Occluded(true), || true),
            Some(true)
        );
        // 完全遮挡期间偶发 RedrawRequested 不清 z_occluded, 不误唤醒.
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::RedrawRequested, || false),
            None
        );
        assert!(z_min.get() && z_occ.get());

        // macOS 取消最小化动画期间 Occluded(false) 先到但 is_minimized() 仍滞后为 true: 须立即恢复.
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::Occluded(false), || true),
            Some(false)
        );
        assert!(!z_min.get() && !z_occ.get());

        // Focused(true) 若在动画结束前到达且 is_minimized() 仍为 true, z_occluded 已清零; 动画后 RedrawRequested 自愈恢复.
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::Occluded(true), || true),
            Some(true)
        );
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::Focused(true), || true),
            None
        );
        assert!(z_min.get() && !z_occ.get());
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::RedrawRequested, || false),
            Some(false)
        );
        assert!(!z_min.get());

        // 滞留暂停态下用户点击或按键 (MouseInput / KeyboardInput) 清 z_occluded 并自愈恢复.
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::Occluded(true), || true),
            Some(true)
        );
        assert_eq!(
            non_windows_minimized_transition(&z_min, &z_occ, NonWindowsVisibilityEvent::UserInteraction, || false),
            Some(false)
        );
        assert!(!z_min.get() && !z_occ.get());
    }

    #[test]
    fn macos_quit_shortcut_requires_only_command_q() {
        let z_q = winit::keyboard::Key::Character("q".into());
        let z_upper_q = winit::keyboard::Key::Character("Q".into());
        let z_w = winit::keyboard::Key::Character("w".into());
        let z_esc = winit::keyboard::Key::Named(winit::keyboard::NamedKey::Escape);

        assert!(is_macos_quit_shortcut(&z_q, true, false, false, false));
        assert!(is_macos_quit_shortcut(&z_upper_q, true, false, false, false));
        assert!(!is_macos_quit_shortcut(&z_upper_q, true, true, false, false));
        assert!(!is_macos_quit_shortcut(&z_q, true, false, true, false));
        assert!(!is_macos_quit_shortcut(&z_q, true, false, false, true));
        assert!(!is_macos_quit_shortcut(&z_q, false, false, false, false));
        assert!(!is_macos_quit_shortcut(&z_w, true, false, false, false));
        assert!(!is_macos_quit_shortcut(&z_esc, true, false, false, false));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_wheel_lines_chars_and_delta_conversion() {
        assert_eq!(normalize_windows_wheel_lines(false, 0), 3);
        assert_eq!(normalize_windows_wheel_lines(true, 0), 3);
        assert_eq!(normalize_windows_wheel_lines(true, 1), 1);
        assert_eq!(normalize_windows_wheel_lines(true, 3), 3);
        assert_eq!(normalize_windows_wheel_lines(true, 6), 6);
        assert_eq!(normalize_windows_wheel_lines(true, 50), 20);
        assert_eq!(normalize_windows_wheel_lines(true, u32::MAX), 12);

        assert_eq!(normalize_windows_wheel_chars(false, 0), 3);
        assert_eq!(normalize_windows_wheel_chars(true, 0), 3);
        assert_eq!(normalize_windows_wheel_chars(true, 1), 1);
        assert_eq!(normalize_windows_wheel_chars(true, 3), 3);
        assert_eq!(normalize_windows_wheel_chars(true, 6), 6);
        assert_eq!(normalize_windows_wheel_chars(true, 50), 20);

        let z_notch_x = 3.0 * WINDOWS_WHEEL_LINE_PX;
        let z_notch_y = 12.0 * WINDOWS_WHEEL_LINE_PX;
        assert_eq!(
            windows_wheel_delta(winit::event::MouseScrollDelta::LineDelta(0.0, 1.0), 1.5, z_notch_x, z_notch_y),
            (0.0, 384.0)
        );
        assert_eq!(
            windows_wheel_delta(winit::event::MouseScrollDelta::LineDelta(-1.0, 0.0), 1.5, z_notch_x, z_notch_y),
            (-96.0, 0.0)
        );
        assert_eq!(
            windows_wheel_delta(winit::event::MouseScrollDelta::LineDelta(0.5, -0.25), 1.5, z_notch_x, z_notch_y),
            (48.0, -96.0)
        );
        assert_eq!(
            windows_wheel_delta(
                winit::event::MouseScrollDelta::PixelDelta(winit::dpi::PhysicalPosition::new(15.0, -30.0)),
                1.5,
                z_notch_x,
                z_notch_y,
            ),
            (10.0, -20.0)
        );
    }
}
