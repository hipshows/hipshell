use crate::ui::{AppWindow, DirectoryRow, FileRow, TerminalRun};
use slint::{Model, ModelRc, SharedString};
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct SessionViews {
    active_id: String,
    views: HashMap<String, SessionView>,
}

impl SessionViews {
    pub(crate) fn activate(&mut self, c_ui: &AppWindow, c_id: &str) -> bool {
        if self.active_id == c_id {
            return false;
        }
        self.retain(c_ui);
        let z_sessions = c_ui.get_sessions();
        // 关闭后的标签不再保存, 避免把删除的视图重新放回缓存.
        if z_sessions.iter().any(|c| c.id.as_str() == self.active_id) {
            self.views
                .insert(self.active_id.clone(), SessionView::capture(c_ui));
        }
        self.active_id = c_id.to_owned();
        c_ui.set_active_session(c_id.into());
        let z_row = z_sessions.iter().enumerate().find(|(_, c)| c.id.as_str() == c_id);
        c_ui.invoke_reveal_session_tab(z_row.as_ref().map_or(-1, |(i, _)| *i as i32));
        let z_row = z_row.map(|(_, c)| c);
        c_ui.set_active_session_empty(z_row.as_ref().is_none_or(|c| c.empty));
        c_ui.set_active_connected(z_row.as_ref().is_some_and(|c| c.connected));
        c_ui.set_active_state(z_row.as_ref().map(|c| c.state).unwrap_or(0));
        // 连接 ID、失败原因与监控标题随下一次状态刷新填入, 切换时先清空, 避免"编辑连接"、连接中遮罩或侧栏残留上一个标签.
        c_ui.set_active_connection_id(SharedString::default());
        c_ui.set_active_error(SharedString::default());
        c_ui.set_active_error_detail(SharedString::default());
        c_ui.set_active_dropped(false);
        c_ui.set_active_reconnecting(false);
        c_ui.set_active_reconnect_waiting(false);
        c_ui.set_active_reconnect_text(SharedString::default());
        c_ui.set_active_latency_ms(-1);
        c_ui.set_peer_status(
            if z_row.as_ref().is_some_and(|c| c.empty) { crate::i18n::t("快速连接", "Quick Connect") } else { "" }.into(),
        );
        c_ui.set_monitor_server_name(SharedString::default());
        c_ui.set_monitor_server_host(SharedString::default());
        c_ui.set_monitor_text(crate::i18n::t("尚未连接", "Not connected").into());
        c_ui.set_processes_truncated(false);
        c_ui.set_selected_terminal_text(SharedString::default());
        c_ui.set_selection_spans(ModelRc::default());
        c_ui.set_selection_dragging(false);
        crate::ui::clear_selection_baseline();
        c_ui.set_tree_loading(SharedString::default());
        c_ui.set_file_loading_path(SharedString::default());
        match self.views.get(c_id) {
            Some(z_view) => z_view.restore(c_ui),
            None => SessionView {
                browse_path: ".".into(),
                ..SessionView::default()
            }
            .restore(c_ui),
        }
        true
    }

    pub(crate) fn retain(&mut self, c_ui: &AppWindow) {
        let z_sessions = c_ui.get_sessions();
        self.views
            .retain(|c_id, _| z_sessions.iter().any(|c| c.id.as_str() == c_id.as_str()));
    }

    // c_discard: 会话已换成新连接 (同一标签重连), 旧列表与目录树不能再显示或操作, 一并清空; 否则读取完成前保留旧列表.
    pub(crate) fn invalidate_files(&mut self, c_ui: &AppWindow, c_id: &str, c_discard: bool) {
        crate::ui::invalidate_file_cache(c_ui, c_id);
        if c_id == self.active_id {
            c_ui.set_remote_listed_session(SharedString::default());
            if c_discard {
                crate::ui::clear_file_rows(c_ui);
                c_ui.set_directory_tree(ModelRc::default());
            }
        } else if let Some(z_view) = self.views.get_mut(c_id) {
            if c_discard {
                z_view.files = ModelRc::default();
                z_view.files_lang = None;
                z_view.directory_tree = ModelRc::default();
                z_view.terminal_scroll_offset = 0;
                z_view.terminal_history_base = None;
            }
            z_view.remote_listed_session = SharedString::default();
            z_view.remote_ready = false;
            z_view.selected_remote = SharedString::default();
            z_view.selected_files_count = 0;
            z_view.selected_file_paths = SharedString::default();
        }
    }
}

#[derive(Default)]
struct SessionView {
    terminal_text: SharedString,
    has_terminal_content: bool,
    terminal_runs: ModelRc<TerminalRun>,
    terminal_display_cols: i32,
    terminal_display_rows: i32,
    terminal_history_lines: i32,
    terminal_evicted_rows: i32,
    terminal_history_base: Option<u64>,
    terminal_view_offset: i32,
    cursor_row: i32,
    cursor_col: i32,
    alternate_screen: bool,
    terminal_scroll_offset: i32,
    bracketed_paste: bool,
    application_cursor: bool,
    modified_keys: i32,
    hide_cursor: bool,
    cursor_shape: i32,
    mouse_mode: i32,
    mouse_tracking: i32,
    files: ModelRc<FileRow>,
    // 记录保存文件列表模型时的界面语言, 切回标签且语言未变时 O(1) 复用原模型, 避免大目录重克隆.
    files_lang: Option<crate::i18n::Lang>,
    directory_tree: ModelRc<DirectoryRow>,
    browse_path: SharedString,
    remote_listed_session: SharedString,
    file_time_label: SharedString,
    remote_ready: bool,
    selected_remote: SharedString,
    selected_files_count: i32,
    selected_file_paths: SharedString,
    file_scroll_y: f32,
    tree_scroll_y: f32,
    network_interface_name: SharedString,
    network_interface_index: i32,
    saved_command_id: SharedString,
    command_text: SharedString,
}

impl SessionView {
    fn capture(c_ui: &AppWindow) -> Self {
        Self {
            terminal_text: c_ui.get_terminal_text(),
            has_terminal_content: c_ui.get_has_terminal_content(),
            terminal_runs: c_ui.get_terminal_runs(),
            terminal_display_cols: c_ui.get_terminal_display_cols(),
            terminal_display_rows: c_ui.get_terminal_display_rows(),
            terminal_history_lines: c_ui.get_terminal_history_lines(),
            terminal_evicted_rows: c_ui.get_terminal_evicted_rows(),
            terminal_history_base: crate::ui::rendered_history_base(),
            terminal_view_offset: c_ui.get_terminal_view_offset(),
            cursor_row: c_ui.get_cursor_row(),
            cursor_col: c_ui.get_cursor_col(),
            alternate_screen: c_ui.get_alternate_screen(),
            terminal_scroll_offset: c_ui.get_terminal_scroll_offset(),
            bracketed_paste: c_ui.get_bracketed_paste(),
            application_cursor: c_ui.get_application_cursor(),
            modified_keys: c_ui.get_modified_keys(),
            hide_cursor: c_ui.get_hide_cursor(),
            cursor_shape: c_ui.get_cursor_shape(),
            mouse_mode: c_ui.get_mouse_mode(),
            mouse_tracking: c_ui.get_mouse_tracking(),
            files: c_ui.get_files(),
            files_lang: Some(crate::i18n::current()),
            directory_tree: c_ui.get_directory_tree(),
            browse_path: c_ui.get_browse_path(),
            // 切换会丢弃旧目录请求, 未完成的列表在恢复后需要重新读取.
            remote_listed_session: if c_ui.get_remote_ready() {
                c_ui.get_remote_listed_session()
            } else {
                SharedString::default()
            },
            remote_ready: c_ui.get_remote_ready(),
            file_time_label: c_ui.get_file_time_label(),
            selected_remote: c_ui.get_selected_remote(),
            selected_files_count: c_ui.get_selected_files_count(),
            selected_file_paths: c_ui.get_selected_file_paths(),
            file_scroll_y: c_ui.get_file_scroll_y(),
            tree_scroll_y: c_ui.get_tree_scroll_y(),
            network_interface_name: c_ui.get_network_interface_name(),
            network_interface_index: c_ui.get_network_interface_index(),
            saved_command_id: c_ui.get_saved_command_id(),
            command_text: c_ui.get_command_text(),
        }
    }

    fn restore(&self, c_ui: &AppWindow) {
        c_ui.set_terminal_text(self.terminal_text.clone());
        c_ui.set_has_terminal_content(self.has_terminal_content);
        c_ui.set_terminal_display_cols(self.terminal_display_cols);
        c_ui.set_terminal_display_rows(self.terminal_display_rows);
        c_ui.set_terminal_history_lines(self.terminal_history_lines);
        c_ui.set_terminal_evicted_rows(self.terminal_evicted_rows);
        crate::ui::set_rendered_history_base(self.terminal_history_base);
        c_ui.set_terminal_view_offset(self.terminal_view_offset);
        c_ui.set_cursor_row(self.cursor_row);
        c_ui.set_cursor_col(self.cursor_col);
        c_ui.set_alternate_screen(self.alternate_screen);
        c_ui.set_terminal_scroll_offset(self.terminal_scroll_offset);
        c_ui.set_bracketed_paste(self.bracketed_paste);
        c_ui.set_application_cursor(self.application_cursor);
        c_ui.set_modified_keys(self.modified_keys);
        c_ui.set_hide_cursor(self.hide_cursor);
        c_ui.set_cursor_shape(self.cursor_shape);
        c_ui.set_mouse_mode(self.mouse_mode);
        c_ui.set_mouse_tracking(self.mouse_tracking);
        c_ui.set_terminal_runs(self.terminal_runs.clone());
        if self.files.row_count() > 0 {
            if self.files_lang == Some(crate::i18n::current()) {
                crate::ui::restore_file_rows(c_ui, self.files.clone());
            } else {
                crate::ui::set_file_rows(c_ui, crate::ui::localize_file_rows(self.files.iter()));
            }
        } else {
            crate::ui::clear_file_rows(c_ui);
        }
        c_ui.set_directory_tree(self.directory_tree.clone());
        c_ui.set_browse_path(self.browse_path.clone());
        c_ui.set_remote_listed_session(self.remote_listed_session.clone());
        c_ui.set_file_time_label(if self.file_time_label.is_empty() {
            crate::i18n::t("修改时间", "Modified").into()
        } else {
            crate::ui::localize_file_time_label(self.file_time_label.as_str()).into()
        });
        c_ui.set_remote_ready(self.remote_ready);
        c_ui.set_selected_remote(self.selected_remote.clone());
        c_ui.set_selected_files_count(self.selected_files_count);
        c_ui.set_selected_file_paths(self.selected_file_paths.clone());
        c_ui.set_file_scroll_y(self.file_scroll_y);
        c_ui.set_tree_scroll_y(self.tree_scroll_y);
        c_ui.set_network_interface_name(self.network_interface_name.clone());
        c_ui.set_network_interface_index(self.network_interface_index);
        c_ui.set_saved_command_id(self.saved_command_id.clone());
        c_ui.set_command_text(self.command_text.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::SessionRow;
    use slint::VecModel;

    #[test]
    fn session_view_captures_and_restores_evicted_rows_and_has_content() {
        let (z_ui, _z_win) = crate::ui::tests::init_test_window(1200, 760);
        z_ui.set_sessions(ModelRc::new(VecModel::from(vec![
            SessionRow {
                id: "s1".into(),
                name: "host1".into(),
                host: "10.0.0.1".into(),
                label: "host1".into(),
                group: "默认".into(),
                empty: false,
                connected: true,
                state: 2,
            },
            SessionRow {
                id: "s2".into(),
                name: "host2".into(),
                host: "10.0.0.2".into(),
                label: "host2".into(),
                group: "默认".into(),
                empty: false,
                connected: true,
                state: 2,
            },
        ])));

        let mut z_views = SessionViews::default();
        assert!(z_views.activate(&z_ui, "s1"));
        z_ui.set_terminal_evicted_rows(123);
        z_ui.set_has_terminal_content(true);
        z_ui.set_terminal_history_lines(500);
        crate::ui::set_rendered_history_base(Some(623));

        // 切至新标签 s2: s1 状态已保存, s2 复位为默认值.
        assert!(z_views.activate(&z_ui, "s2"));
        assert_eq!(z_ui.get_terminal_evicted_rows(), 0);
        assert!(!z_ui.get_has_terminal_content());
        assert_eq!(crate::ui::rendered_history_base(), None);

        z_ui.set_terminal_evicted_rows(7);
        z_ui.set_has_terminal_content(true);

        // 切回 s1: 准确恢复 evicted_rows、has_terminal_content 与 rendered_history_base.
        assert!(z_views.activate(&z_ui, "s1"));
        assert_eq!(z_ui.get_terminal_evicted_rows(), 123);
        assert!(z_ui.get_has_terminal_content());
        assert_eq!(z_ui.get_terminal_history_lines(), 500);
        assert_eq!(crate::ui::rendered_history_base(), Some(623));

        // 再切回 s2: 准确恢复 s2 的字段.
        assert!(z_views.activate(&z_ui, "s2"));
        assert_eq!(z_ui.get_terminal_evicted_rows(), 7);
        assert!(z_ui.get_has_terminal_content());
    }
}
