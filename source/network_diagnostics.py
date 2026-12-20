#!/usr/bin/python3
"""GTK 3 desktop frontend for an isolated diagnostic subprocess."""

import json
import os
import signal
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True

import gi

gi.require_version('Gdk', '3.0')
gi.require_version('GdkPixbuf', '2.0')
gi.require_version('Gtk', '3.0')
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk

from diagnostics import DEADLINE, DNS_DEADLINE, FAMILIES, GLOBAL_PHASES, MAX_LINE, MAX_OUTPUT, PHASES, STAGES, TLS_PHASES, parse_event, validate_host
from messages import describe, family_result, make_report, overall_result, tr


class DiagnosticWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title=tr('title'))
        self.set_border_width(22)
        self.set_default_size(780, 720)
        self.connect('delete-event', self.on_close)
        self.connect('destroy', Gtk.main_quit)
        self.process = None
        self.timer = None
        self.states = {}
        self.outcome = None
        self.output = bytearray()
        self.output_size = 0
        self.done = False
        self.started = 0

        self.icon_path = self.find_icon_path()
        self.icon_pixbuf = None
        if self.icon_path:
            try:
                self.icon_pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    self.icon_path, 52, 52, True,
                )
                self.set_icon(self.icon_pixbuf)
            except GLib.Error:
                self.set_icon_name('syslinuxos-network-diagnostics')
        else:
            self.set_icon_name('syslinuxos-network-diagnostics')

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        self.add(outer)

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        if self.icon_pixbuf:
            app_icon = Gtk.Image.new_from_pixbuf(self.icon_pixbuf)
        else:
            app_icon = Gtk.Image.new_from_icon_name('network-wired', Gtk.IconSize.DIALOG)
            app_icon.set_pixel_size(48)
        header.pack_start(app_icon, False, False, 0)
        heading = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        title = Gtk.Label(label=tr('title'), xalign=0)
        title.get_style_context().add_class('diagnostics-title')
        intro = Gtk.Label(label=tr('intro'), xalign=0)
        intro.set_line_wrap(True)
        intro.set_max_width_chars(92)
        intro.get_style_context().add_class('diagnostics-intro')
        heading.pack_start(title, False, False, 0)
        heading.pack_start(intro, False, False, 0)
        header.pack_start(heading, True, True, 0)
        outer.pack_start(header, False, False, 0)

        target_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        target_panel.set_border_width(16)
        target_panel.get_style_context().add_class('diagnostics-panel')
        target_title = Gtk.Label(label=tr('target_section'), xalign=0)
        target_title.get_style_context().add_class('diagnostics-section-title')
        target_panel.pack_start(target_title, False, False, 0)

        inputs = Gtk.Grid(column_spacing=14, row_spacing=6)
        self.host = Gtk.Entry(hexpand=True)
        self.host.set_max_length(254)
        self.host.set_activates_default(True)
        self.host.set_placeholder_text(tr('host_placeholder'))
        self.port = Gtk.Entry(width_chars=7)
        self.port.set_text('443')
        self.port.set_input_purpose(Gtk.InputPurpose.DIGITS)
        self.port.set_activates_default(True)
        self.use_tls = Gtk.CheckButton.new_with_label(tr('use_tls'))
        self.use_tls.set_active(True)
        self.host_label = Gtk.Label.new_with_mnemonic(tr('host'))
        self.host_label.set_mnemonic_widget(self.host)
        self.host_label.set_xalign(0)
        self.port_label = Gtk.Label.new_with_mnemonic(tr('port'))
        self.port_label.set_mnemonic_widget(self.port)
        self.port_label.set_xalign(0)
        inputs.attach(self.host_label, 0, 0, 2, 1)
        inputs.attach(self.port_label, 2, 0, 1, 1)
        inputs.attach(self.host, 0, 1, 2, 1)
        inputs.attach(self.port, 2, 1, 1, 1)
        inputs.attach(self.use_tls, 0, 2, 3, 1)
        target_panel.pack_start(inputs, False, False, 0)

        actions = Gtk.Box(spacing=8)
        self.start_button = Gtk.Button(label=tr('start'))
        self.start_button.get_style_context().add_class('suggested-action')
        self.start_button.set_can_default(True)
        self.start_button.connect('clicked', self.on_start)
        actions.pack_start(self.start_button, False, False, 0)
        self.cancel_button = Gtk.Button(label=tr('cancel'))
        self.cancel_button.connect('clicked', self.on_cancel)
        self.cancel_button.set_sensitive(False)
        actions.pack_start(self.cancel_button, False, False, 0)
        self.preview_button = Gtk.Button(label=tr('preview'))
        self.preview_button.connect('clicked', self.show_preview)
        self.preview_button.set_sensitive(False)
        actions.pack_end(self.preview_button, False, False, 0)
        target_panel.pack_start(actions, False, False, 0)
        outer.pack_start(target_panel, False, False, 0)
        self.start_button.grab_default()

        self.status = Gtk.Label(label=tr('idle'), xalign=0)
        self.status.get_style_context().add_class('diagnostics-status')
        self.status.set_line_wrap(True)
        self.set_status_style(self.status, 'neutral')
        self.progress = Gtk.ProgressBar()
        self.progress.set_show_text(False)
        self.progress.set_hexpand(True)
        self.progress_count = Gtk.Label(
            label=tr('checks_complete').format(0, len(STAGES)), xalign=0.5
        )
        self.progress_count.get_style_context().add_class('diagnostics-progress-count')

        results_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        results_panel.set_border_width(16)
        results_panel.get_style_context().add_class('diagnostics-panel')
        results_title = Gtk.Label(label=tr('results_section'), xalign=0)
        results_title.get_style_context().add_class('diagnostics-section-title')
        results_panel.pack_start(results_title, False, False, 0)
        status_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        status_row.pack_start(self.status, False, False, 0)
        progress_column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        progress_column.set_hexpand(True)
        progress_column.pack_start(self.progress_count, False, False, 0)
        progress_column.pack_start(self.progress, False, False, 0)
        status_row.pack_start(progress_column, True, True, 0)
        results_panel.pack_start(status_row, False, False, 0)

        self.table = Gtk.Grid(column_spacing=24, row_spacing=12)
        self.table.get_style_context().add_class('diagnostics-table')
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_min_content_height(220)
        scroller.set_shadow_type(Gtk.ShadowType.NONE)
        scroller.add(self.table)
        results_panel.pack_start(scroller, True, True, 0)
        self.result_labels = {}
        self.family_labels = {}
        stage_heading = Gtk.Label(label=tr('stage'), xalign=0)
        stage_heading.get_style_context().add_class('diagnostics-column-header')
        self.table.attach(stage_heading, 0, 0, 1, 1)
        for column, family in enumerate(FAMILIES, 1):
            header = Gtk.Label(label=tr(family), xalign=0)
            header.get_style_context().add_class('diagnostics-column-header')
            self.table.attach(header, column, 0, 1, 1)
        for row, phase in enumerate(GLOBAL_PHASES, 1):
            row_label = Gtk.Label(label=tr(phase), xalign=0)
            row_label.get_style_context().add_class('diagnostics-row-label')
            self.table.attach(row_label, 0, row, 1, 1)
            label = self.result_label()
            self.table.attach(label, 1, row, 2, 1)
            self.result_labels[('global', phase)] = label
        first_family_row = len(GLOBAL_PHASES) + 1
        for row, phase in enumerate(PHASES, first_family_row):
            row_label = Gtk.Label(label=tr(phase), xalign=0)
            row_label.get_style_context().add_class('diagnostics-row-label')
            self.table.attach(row_label, 0, row, 1, 1)
            for column, family in enumerate(FAMILIES, 1):
                label = self.result_label()
                self.table.attach(label, column, row, 1, 1)
                self.result_labels[(family, phase)] = label
        result_row = first_family_row + len(PHASES)
        result_heading = Gtk.Label(label=tr('result'), xalign=0)
        result_heading.get_style_context().add_class('diagnostics-row-label')
        self.table.attach(result_heading, 0, result_row, 1, 1)
        for column, family in enumerate(FAMILIES, 1):
            label = self.result_label()
            self.table.attach(label, column, result_row, 1, 1)
            self.family_labels[family] = label
        outer.pack_start(results_panel, True, True, 0)

        note = Gtk.Label(label=tr('limitations'), xalign=0)
        note.set_line_wrap(True)
        note.set_max_width_chars(90)
        note.get_style_context().add_class('diagnostics-note')
        outer.pack_end(note, False, False, 0)
        self.host.grab_focus()

    @staticmethod
    def find_icon_path():
        candidates = (
            '/usr/share/pixmaps/syslinuxos-network-diagnostics.png',
            os.path.join(os.path.dirname(__file__), '..', 'images', 'syslinuxos-network-diagnostics.png'),
        )
        return next((os.path.abspath(path) for path in candidates if os.path.isfile(path)), None)

    @staticmethod
    def set_status_style(widget, status):
        styles = ('success', 'failure', 'partial', 'running', 'neutral')
        context = widget.get_style_context()
        for style in styles:
            context.remove_class('diagnostics-state-' + style)
        style = {
            'success': 'success',
            'failure': 'failure',
            'timeout': 'failure',
            'partial': 'partial',
            'running': 'running',
        }.get(status, 'neutral')
        context.add_class('diagnostics-state-' + style)

    @staticmethod
    def result_label():
        label = Gtk.Label(label='—', xalign=0, hexpand=True)
        label.set_line_wrap(True)
        label.set_max_width_chars(30)
        return label

    def notice(self, message, parent=None, error=False):
        dialog = Gtk.MessageDialog(
            transient_for=parent or self, modal=True,
            message_type=Gtk.MessageType.ERROR if error else Gtk.MessageType.INFO,
            buttons=Gtk.ButtonsType.OK, text=tr(message),
        )
        dialog.run()
        dialog.destroy()

    def set_running(self, running):
        for widget in (self.host, self.port, self.use_tls, self.start_button):
            widget.set_sensitive(not running)
        self.cancel_button.set_sensitive(running)
        self.preview_button.set_sensitive(not running and self.outcome is not None)

    def on_start(self, _button):
        if self.process is not None:
            return
        host = self.host.get_text()
        try:
            validate_host(host)
        except ValueError:
            self.notice('invalid_host', error=True)
            self.host.grab_focus()
            return
        try:
            port_text = self.port.get_text()
            if not port_text.isascii() or not port_text.isdecimal() or len(port_text) > 5:
                raise ValueError
            port = int(port_text)
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            self.notice('invalid_port', error=True)
            self.port.grab_focus()
            return
        self.run_port = port
        self.run_tls = self.use_tls.get_active()
        self.states = {stage: ('pending', 'none') for stage in STAGES}
        self.outcome = None
        self.output.clear()
        self.output_size = 0
        self.done = False
        self.started = time.monotonic()
        self.status.set_text(tr('running'))
        self.set_status_style(self.status, 'running')
        self.set_running(True)
        self.refresh()
        try:
            environment = os.environ.copy()
            environment.pop('SSLKEYLOGFILE', None)
            self.process = subprocess.Popen(
                [sys.executable, '-I', '-B', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'diagnostics.py')],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True, env=environment,
            )
            request = json.dumps(dict(host=host, port=port, tls=self.run_tls)).encode('ascii') + b'\n'
            self.process.stdin.write(request)
            self.process.stdin.close()
            os.set_blocking(self.process.stdout.fileno(), False)
        except OSError:
            self.finish('unavailable', 'start_error')
            return
        self.timer = GLib.timeout_add(50, self.read_progress)

    def refresh(self):
        for stage, label in self.result_labels.items():
            state, detail = self.states[stage]
            label.set_text(describe(state, detail))
            self.set_status_style(label, 'partial' if detail == 'expires_soon' else state)
        for family, label in self.family_labels.items():
            result = family_result(self.states, family)
            label.set_text(tr(result))
            self.set_status_style(label, result)
        complete = sum(status not in ('pending', 'running') for status, _ in self.states.values())
        self.progress.set_fraction(complete / len(STAGES))
        self.progress_count.set_text(tr('checks_complete').format(complete, len(STAGES)))

    def apply_event(self, event):
        if self.done:
            raise ValueError('protocol')
        if 'done' in event:
            if any(state[0] in ('pending', 'running') for state in self.states.values()):
                raise ValueError('protocol')
            self.done = True
            return
        stage = (event['family'], event['phase'])
        old = self.states[stage][0]
        if old not in ('pending', 'running') or old == event['status']:
            raise ValueError('protocol')
        self.states[stage] = (event['status'], event['detail'])

    def read_progress(self):
        try:
            while True:
                try:
                    chunk = os.read(self.process.stdout.fileno(), 4096)
                except BlockingIOError:
                    break
                if not chunk:
                    self.timer = None
                    if self.done and not self.output and self.process.wait(timeout=0.1) == 0:
                        self.finish(overall_result(self.states), clean=True)
                    else:
                        self.finish('unavailable', 'worker_error')
                    return GLib.SOURCE_REMOVE
                self.output_size += len(chunk)
                if self.output_size > MAX_OUTPUT:
                    raise ValueError('protocol')
                self.output.extend(chunk)
                while b'\n' in self.output:
                    line, _, remaining = self.output.partition(b'\n')
                    self.output = bytearray(remaining)
                    self.apply_event(parse_event(line))
                if len(self.output) > MAX_LINE:
                    raise ValueError('protocol')
            self.refresh()
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.timer = None
            self.finish('unavailable', 'worker_error')
            return GLib.SOURCE_REMOVE
        elapsed = time.monotonic() - self.started
        dns_pending = self.states[('global', 'dns')][0] in ('pending', 'running')
        if elapsed >= DEADLINE or (dns_pending and elapsed >= DNS_DEADLINE):
            self.timer = None
            self.finish('timeout')
            return GLib.SOURCE_REMOVE
        return GLib.SOURCE_CONTINUE

    def finish(self, outcome, message=None, clean=False):
        if self.timer is not None:
            GLib.source_remove(self.timer)
            self.timer = None
        process, self.process = self.process, None
        if process is not None:
            if not clean:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                # The helper may already have exited while a child still holds
                # the process group. Kill the group regardless, then reap off
                # the GTK thread so cancellation never waits on child cleanup.
                threading.Thread(target=process.wait, daemon=True).start()
            if process.stdin and not process.stdin.closed:
                try:
                    process.stdin.close()
                except OSError:
                    pass
            if process.stdout:
                process.stdout.close()
        if not clean:
            active = [stage for stage, state in self.states.items() if state[0] == 'running']
            if not active and self.states[('global', 'dns')][0] == 'pending':
                active = [('global', 'dns')]
            for stage, (status, _) in self.states.items():
                if stage in active:
                    self.states[stage] = (outcome, 'none')
                elif status == 'pending':
                    state = 'cancelled' if outcome == 'cancelled' else 'skipped'
                    if stage[1] in TLS_PHASES and not self.run_tls:
                        state = 'na'
                    self.states[stage] = (state, 'none')
        self.outcome = message or outcome
        self.status.set_text(tr(self.outcome))
        self.set_status_style(self.status, 'unavailable' if message else outcome)
        self.refresh()
        self.set_running(False)

    def on_cancel(self, _button):
        if self.process is not None:
            self.finish('cancelled')

    def on_close(self, *_args):
        if self.process is not None:
            self.finish('cancelled')
        return False

    def show_preview(self, _button):
        if self.outcome is None or self.process is not None:
            return
        report = make_report(self.states, self.run_port, self.run_tls, self.outcome)
        dialog = Gtk.Dialog(title=tr('preview'), transient_for=self, modal=True)
        dialog.set_default_size(650, 540)
        dialog.add_button(tr('close'), Gtk.ResponseType.CLOSE)
        dialog.add_button(tr('copy'), 1)
        dialog.add_button(tr('save'), 2)
        content = dialog.get_content_area()
        content.set_border_width(12)
        content.set_spacing(12)
        warning = Gtk.Label(label=tr('clipboard_warning'), xalign=0)
        warning.set_line_wrap(True)
        content.pack_start(warning, False, False, 0)
        scroll = Gtk.ScrolledWindow()
        view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True,
                            wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.get_buffer().set_text(report)
        scroll.add(view)
        content.pack_start(scroll, True, True, 0)
        dialog.show_all()
        while True:
            response = dialog.run()
            if response == 1:
                Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(report, -1)
                self.notice('copied', parent=dialog)
            elif response == 2:
                self.save_report(dialog, report)
            else:
                break
        dialog.destroy()

    def save_report(self, parent, report):
        chooser = Gtk.FileChooserDialog(title=tr('save'), transient_for=parent,
                                        action=Gtk.FileChooserAction.SAVE)
        chooser.add_buttons(tr('cancel'), Gtk.ResponseType.CANCEL, tr('save'), Gtk.ResponseType.ACCEPT)
        chooser.set_current_name('network-diagnostics.md')
        response = chooser.run()
        filename = chooser.get_filename() if response == Gtk.ResponseType.ACCEPT else None
        chooser.destroy()
        if filename is None:
            return
        try:
            fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(report)
        except OSError:
            self.notice('save_error', parent=parent, error=True)
        else:
            self.notice('saved', parent=parent)


def main():
    provider = Gtk.CssProvider()
    provider.load_from_data(b'''
        window { background-color: #f3f6fb; color: #1d2b3d; }
        .diagnostics-title { font-size: 19pt; font-weight: 700; color: #142e57; }
        .diagnostics-intro { color: #40546d; }
        .diagnostics-panel {
            background-color: #ffffff;
            border: 1px solid #d5deeb;
            border-radius: 12px;
        }
        .diagnostics-section-title { color: #142e57; font-size: 12pt; font-weight: 700; }
        .diagnostics-column-header {
            color: #40546d;
            font-weight: 700;
            padding-bottom: 6px;
            border-bottom: 1px solid #d5deeb;
        }
        .diagnostics-row-label { color: #263d58; font-weight: 600; }
        .diagnostics-status { font-weight: 700; }
        .diagnostics-progress-count { color: #142e57; font-size: 9pt; }
        .diagnostics-state-success { color: #176b45; font-weight: 700; }
        .diagnostics-state-failure { color: #a52a2a; font-weight: 700; }
        .diagnostics-state-partial { color: #805500; font-weight: 700; }
        .diagnostics-state-running { color: #1e5da4; font-weight: 700; }
        .diagnostics-state-neutral { color: #52657c; }
        .diagnostics-note { color: #40546d; font-size: 9pt; }
        progressbar trough { background-color: #dfe8f3; border-radius: 5px; min-height: 8px; }
        progressbar progress { background-color: #2467b5; border-radius: 5px; }
    ''')
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    window = DiagnosticWindow()
    window.show_all()
    Gtk.main()


if __name__ == '__main__':
    main()
