#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Layout, RichText, Stroke, Vec2,
};
use winols_noread::file_ops::{
    atomic_write, ensure_distinct_paths, read_image, suggested_output_path,
};
use winols_noread::{
    ContainerFormat, FirmwareImage, FormatChoice, ScanReport, Signature, SignatureKind, clean,
    inspect,
};

const APP_TITLE: &str = "WinOLS 签名清理器";
const BG: Color32 = Color32::from_rgb(13, 18, 28);
const PANEL: Color32 = Color32::from_rgb(21, 29, 43);
const PANEL_ALT: Color32 = Color32::from_rgb(27, 36, 52);
const BORDER: Color32 = Color32::from_rgb(53, 68, 91);
const TEXT: Color32 = Color32::from_rgb(234, 239, 247);
const MUTED: Color32 = Color32::from_rgb(145, 159, 181);
const ACCENT: Color32 = Color32::from_rgb(238, 91, 69);
const ACCENT_HOVER: Color32 = Color32::from_rgb(255, 109, 84);
const SUCCESS: Color32 = Color32::from_rgb(71, 201, 139);
const WARNING: Color32 = Color32::from_rgb(245, 177, 77);

#[derive(Clone)]
struct Analysis {
    path: PathBuf,
    format: ContainerFormat,
    segment_count: usize,
    addressable_bytes: usize,
    report: ScanReport,
}

impl Analysis {
    fn from_image(path: PathBuf, image: &FirmwareImage, report: ScanReport) -> Self {
        Self {
            path,
            format: image.format,
            segment_count: image.segments.len(),
            addressable_bytes: image.addressable_bytes(),
            report,
        }
    }
}

struct JobOutput {
    analysis: Analysis,
    output: Option<PathBuf>,
    message: String,
}

#[derive(Clone, Copy)]
enum NoticeKind {
    Info,
    Success,
    Error,
}

struct Notice {
    kind: NoticeKind,
    text: String,
}

struct WinOlsGui {
    analysis: Option<Analysis>,
    receiver: Option<Receiver<std::result::Result<JobOutput, String>>>,
    notice: Option<Notice>,
    remove_hidden: bool,
    allow_overwrite: bool,
    last_output: Option<PathBuf>,
}

impl WinOlsGui {
    fn new(context: &eframe::CreationContext<'_>, initial: Option<PathBuf>) -> Self {
        configure_theme(&context.egui_ctx);
        let mut app = Self {
            analysis: None,
            receiver: None,
            notice: None,
            remove_hidden: true,
            allow_overwrite: false,
            last_output: None,
        };
        if let Some(path) = initial {
            app.start_inspect(context.egui_ctx.clone(), path);
        }
        app
    }

    fn busy(&self) -> bool {
        self.receiver.is_some()
    }

    fn start_inspect(&mut self, context: egui::Context, path: PathBuf) {
        if self.busy() {
            return;
        }
        self.last_output = None;
        self.notice = Some(Notice {
            kind: NoticeKind::Info,
            text: "正在分析数据中的 WinOLS 保护签名…".into(),
        });
        self.spawn(context, move || inspect_job(path));
    }

    fn start_clean(&mut self, context: egui::Context) {
        if self.busy() {
            return;
        }
        let Some(analysis) = &self.analysis else {
            return;
        };
        if analysis.report.records.is_empty() {
            self.notice = Some(Notice {
                kind: NoticeKind::Info,
                text: "当前数据中没有可失效化的已知签名。".into(),
            });
            return;
        }

        let input = analysis.path.clone();
        let suggested = suggested_output_path(&input);
        let directory = suggested.parent().unwrap_or_else(|| Path::new("."));
        let file_name = suggested
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "firmware-clean.bin".into());
        let Some(output) = rfd::FileDialog::new()
            .set_title("选择失效化输出文件的保存位置")
            .set_directory(directory)
            .set_file_name(file_name)
            .add_filter("原始二进制", &["bin", "raw", "eol"])
            .add_filter("Intel HEX", &["hex", "ihex", "ihx"])
            .add_filter("Motorola S-record", &["s19", "s28", "s37", "srec", "mot"])
            .save_file()
        else {
            return;
        };

        if output.exists() && !self.allow_overwrite {
            self.notice = Some(Notice {
                kind: NoticeKind::Error,
                text: "目标文件已存在。请换一个文件名，或勾选“允许覆盖已有输出”。".into(),
            });
            return;
        }
        if let Err(message) = output_extension_matches(&output, analysis.format) {
            self.notice = Some(Notice {
                kind: NoticeKind::Error,
                text: message,
            });
            return;
        }

        let keep_hidden = !self.remove_hidden;
        let force = self.allow_overwrite;
        self.notice = Some(Notice {
            kind: NoticeKind::Info,
            text: "正在失效化签名并验证输出…".into(),
        });
        self.spawn(context, move || {
            clean_job(input, output, keep_hidden, force)
        });
    }

    fn spawn(
        &mut self,
        context: egui::Context,
        work: impl FnOnce() -> std::result::Result<JobOutput, String> + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        self.receiver = Some(receiver);
        thread::spawn(move || {
            let result = work();
            let _ = sender.send(result);
            context.request_repaint();
        });
    }

    fn poll_worker(&mut self) {
        let Some(receiver) = &self.receiver else {
            return;
        };
        match receiver.try_recv() {
            Ok(Ok(result)) => {
                self.receiver = None;
                self.last_output = result.output;
                self.analysis = Some(result.analysis);
                self.notice = Some(Notice {
                    kind: NoticeKind::Success,
                    text: result.message,
                });
            }
            Ok(Err(message)) => {
                self.receiver = None;
                self.notice = Some(Notice {
                    kind: NoticeKind::Error,
                    text: message,
                });
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.receiver = None;
                self.notice = Some(Notice {
                    kind: NoticeKind::Error,
                    text: "后台任务意外结束。".into(),
                });
            }
        }
    }

    fn handle_file_dialog(&mut self, context: &egui::Context) {
        if self.busy() {
            return;
        }
        let shortcut =
            context.input(|input| input.modifiers.command && input.key_pressed(egui::Key::O));
        let picked = if shortcut {
            rfd::FileDialog::new()
                .set_title("打开 ECU 数据")
                .add_filter(
                    "支持的数据",
                    &[
                        "bin", "raw", "eol", "hex", "ihex", "ihx", "s19", "s28", "s37", "srec",
                        "mot",
                    ],
                )
                .add_filter("全部文件", &["*"])
                .pick_file()
        } else {
            None
        };
        if let Some(path) = picked {
            self.start_inspect(context.clone(), path);
        }
    }

    fn handle_drop(&mut self, context: &egui::Context) {
        if self.busy() {
            return;
        }
        let dropped = context.input(|input| {
            input
                .raw
                .dropped_files
                .first()
                .map(|file| file.path().to_path_buf())
        });
        if let Some(path) = dropped {
            self.start_inspect(context.clone(), path);
        }
    }

    fn open_output_folder(&mut self) {
        let Some(path) = &self.last_output else {
            return;
        };
        let folder = path.parent().unwrap_or(path);
        let result = reveal_folder(folder);
        if let Err(error) = result {
            self.notice = Some(Notice {
                kind: NoticeKind::Error,
                text: format!("无法打开输出目录：{error}"),
            });
        }
    }
}

fn inspect_job(path: PathBuf) -> std::result::Result<JobOutput, String> {
    let image = read_image(&path, FormatChoice::Auto).map_err(|error| error.to_string())?;
    let report = inspect(&image);
    let analysis = Analysis::from_image(path, &image, report);
    Ok(JobOutput {
        message: "分析完成".into(),
        output: None,
        analysis,
    })
}

fn clean_job(
    input: PathBuf,
    output: PathBuf,
    keep_hidden: bool,
    force: bool,
) -> std::result::Result<JobOutput, String> {
    ensure_distinct_paths(&input, &output).map_err(|error| error.to_string())?;
    let mut image = read_image(&input, FormatChoice::Auto).map_err(|error| error.to_string())?;
    let report = inspect(&image);
    let result = clean(&mut image, &report, keep_hidden).map_err(|error| error.to_string())?;
    let encoded = image.encode().map_err(|error| error.to_string())?;
    atomic_write(&output, &encoded, force).map_err(|error| error.to_string())?;

    let saved = read_image(&output, FormatChoice::Auto).map_err(|error| error.to_string())?;
    let saved_report = inspect(&saved);
    if saved_report.records.len() != result.remaining {
        return Err(format!(
            "输出复检不一致：后端报告剩余 {} 条，实际报告 {} 条",
            result.remaining,
            saved_report.records.len()
        ));
    }
    let analysis = Analysis::from_image(output.clone(), &saved, saved_report);
    Ok(JobOutput {
        output: Some(output),
        message: format!(
            "处理完成：失效化 {} 条签名，修改 {} 个载体字节，复检剩余 {} 条。现代 map 签名的原值未自动恢复。",
            result.modified_records, result.modified_bytes, result.remaining
        ),
        analysis,
    })
}

impl eframe::App for WinOlsGui {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let context = root.ctx().clone();
        self.poll_worker();
        self.handle_drop(&context);
        self.handle_file_dialog(&context);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG)
                    .inner_margin(egui::Margin::same(24)),
            )
            .show(root, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("main-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.header(ui, &context);
                        ui.add_space(16.0);
                        self.drop_card(ui);
                        if let Some(notice) = &self.notice {
                            ui.add_space(12.0);
                            notice_card(ui, notice);
                        }
                        if let Some(analysis) = self.analysis.clone() {
                            ui.add_space(16.0);
                            self.stats(ui, &analysis);
                            ui.add_space(14.0);
                            self.actions(ui, &context, &analysis);
                            ui.add_space(14.0);
                            self.records(ui, &analysis);
                        } else if !self.busy() {
                            ui.add_space(18.0);
                            empty_hint(ui);
                        }
                        if self.busy() {
                            ui.add_space(18.0);
                            ui.horizontal_centered(|ui| {
                                ui.spinner();
                                ui.label(RichText::new("后台处理中，请稍候…").color(MUTED));
                            });
                        }
                    });
            });
    }
}

impl WinOlsGui {
    fn header(&mut self, ui: &mut egui::Ui, context: &egui::Context) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("WINOLS SIGNATURE CLEANER")
                        .size(11.0)
                        .strong()
                        .color(ACCENT),
                );
                ui.label(RichText::new(APP_TITLE).size(29.0).strong().color(TEXT));
                ui.label(
                    RichText::new("拖入数据 → 自动识别 → 一键清理 → 自动复检并另存")
                        .size(14.0)
                        .color(MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let button = ui.add_enabled(
                    !self.busy(),
                    egui::Button::new(
                        RichText::new("打开数据  Ctrl+O")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(ACCENT)
                    .stroke(Stroke::NONE)
                    .corner_radius(10)
                    .min_size(Vec2::new(150.0, 42.0)),
                );
                if button.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if button.clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .set_title("打开 ECU 数据")
                        .add_filter(
                            "支持的数据",
                            &[
                                "bin", "raw", "eol", "hex", "ihex", "ihx", "s19", "s28", "s37",
                                "srec", "mot",
                            ],
                        )
                        .pick_file()
                {
                    self.start_inspect(context.clone(), path);
                }
            });
        });
    }

    fn drop_card(&mut self, ui: &mut egui::Ui) {
        let frame = egui::Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(16)
            .inner_margin(egui::Margin::same(22));
        frame.show(ui, |ui| {
            ui.set_min_height(98.0);
            ui.vertical_centered(|ui| {
                ui.add_space(8.0);
                if let Some(analysis) = &self.analysis {
                    ui.label(
                        RichText::new(
                            analysis
                                .path
                                .file_name()
                                .unwrap_or_else(|| analysis.path.as_os_str())
                                .to_string_lossy(),
                        )
                        .size(20.0)
                        .strong()
                        .color(TEXT),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(analysis.path.display().to_string())
                                .size(12.0)
                                .color(MUTED),
                        )
                        .truncate(),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "{} · {} 个逻辑段 · {} 可寻址字节",
                            analysis.format.label(),
                            analysis.segment_count,
                            format_bytes(analysis.addressable_bytes)
                        ))
                        .color(MUTED),
                    );
                } else {
                    ui.label(
                        RichText::new("把 BIN / HEX / S19 数据拖到这里")
                            .size(21.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.label(
                        RichText::new("也可以点击右上角“打开数据”，不会修改原文件").color(MUTED),
                    );
                }
            });
        });
    }

    fn stats(&mut self, ui: &mut egui::Ui, analysis: &Analysis) {
        ui.columns(4, |columns| {
            metric_card(
                &mut columns[0],
                "发现签名",
                analysis.report.records.len(),
                ACCENT,
            );
            metric_card(
                &mut columns[1],
                "明文标签",
                analysis.report.plain_count(),
                WARNING,
            );
            metric_card(
                &mut columns[2],
                "隐藏记录",
                analysis.report.hidden_count(),
                Color32::from_rgb(105, 166, 255),
            );
            metric_card(
                &mut columns[3],
                "NOREAD",
                analysis.report.noread_count(),
                SUCCESS,
            );
        });
    }

    fn actions(&mut self, ui: &mut egui::Ui, context: &egui::Context, analysis: &Analysis) {
        egui::Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(14)
            .inner_margin(egui::Margin::same(18))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let clean_enabled = !self.busy() && !analysis.report.records.is_empty();
                    let clean_button = ui.add_enabled(
                        clean_enabled,
                        egui::Button::new(
                            RichText::new("失效化全部签名并另存")
                                .size(15.0)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(ACCENT)
                        .stroke(Stroke::NONE)
                        .corner_radius(10)
                        .min_size(Vec2::new(205.0, 44.0)),
                    );
                    if clean_button.clicked() {
                        self.start_clean(context.clone());
                    }

                    let refresh = ui.add_enabled(
                        !self.busy(),
                        egui::Button::new(RichText::new("重新分析").color(TEXT))
                            .fill(PANEL_ALT)
                            .stroke(Stroke::new(1.0, BORDER))
                            .corner_radius(10)
                            .min_size(Vec2::new(112.0, 44.0)),
                    );
                    if refresh.clicked() {
                        self.start_inspect(context.clone(), analysis.path.clone());
                    }

                    let open_folder = ui.add_enabled(
                        self.last_output.is_some(),
                        egui::Button::new(RichText::new("打开输出文件夹").color(TEXT))
                            .fill(PANEL_ALT)
                            .stroke(Stroke::new(1.0, BORDER))
                            .corner_radius(10)
                            .min_size(Vec2::new(145.0, 44.0)),
                    );
                    if open_folder.clicked() {
                        self.open_output_folder();
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(
                        &mut self.remove_hidden,
                        RichText::new("同时失效化现代 WinOLS map 隐藏签名").color(TEXT),
                    );
                    ui.add_space(18.0);
                    ui.checkbox(
                        &mut self.allow_overwrite,
                        RichText::new("允许覆盖已有输出文件").color(TEXT),
                    );
                });
                ui.label(
                    RichText::new(
                        "现代签名按最小单字节改动破坏校验，不声称恢复 WinOLS 覆写过的整条 map 通道；原文件始终保持不变。",
                    )
                        .size(12.0)
                        .color(MUTED),
                );
            });
    }

    fn records(&mut self, ui: &mut egui::Ui, analysis: &Analysis) {
        egui::Frame::new()
            .fill(PANEL)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(14)
            .inner_margin(egui::Margin::same(18))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("识别结果").size(18.0).strong().color(TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{} 条记录", analysis.report.records.len()))
                                .size(12.0)
                                .color(MUTED),
                        );
                    });
                });
                ui.add_space(8.0);
                if analysis.report.records.is_empty() {
                    egui::Frame::new()
                        .fill(PANEL_ALT)
                        .corner_radius(12)
                        .inner_margin(egui::Margin::same(20))
                        .show(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("未发现 WinOLS 保护签名")
                                        .size(17.0)
                                        .strong()
                                        .color(SUCCESS),
                                );
                                ui.label(
                                    RichText::new("当前数据可按普通 BIN 或记录文件继续处理。")
                                        .color(MUTED),
                                );
                            });
                        });
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("signature-list")
                    .max_height(330.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (index, record) in analysis.report.records.iter().enumerate() {
                            if index > 0 {
                                ui.add_space(8.0);
                            }
                            record_card(ui, record);
                        }
                    });
            });
    }
}

fn metric_card(ui: &mut egui::Ui, label: &str, value: usize, color: Color32) {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(13)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_height(76.0);
            ui.label(RichText::new(label).size(12.0).color(MUTED));
            ui.label(
                RichText::new(value.to_string())
                    .size(28.0)
                    .strong()
                    .color(color),
            );
        });
}

fn record_card(ui: &mut egui::Ui, record: &Signature) {
    egui::Frame::new()
        .fill(PANEL_ALT)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(11)
        .inner_margin(egui::Margin::same(13))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (label, color) = kind_style(record.kind);
                ui.label(RichText::new(label).strong().color(color));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.monospace(
                        RichText::new(format!("0x{:08X}  ·  {} 字节", record.address, record.size))
                            .color(MUTED),
                    );
                });
            });
            match record.kind {
                SignatureKind::Noread => {
                    if let Some(account) = record.account {
                        ui.label(
                            RichText::new(format!(
                                "客户号：{account}  ·  0x{account:08X}{}",
                                if record.account_valid() {
                                    ""
                                } else {
                                    "  （占位或无效）"
                                }
                            ))
                            .color(TEXT),
                        );
                    }
                }
                SignatureKind::Bdm2go => {
                    if let (Some(provider), Some(number)) = (record.provider, record.number) {
                        ui.label(
                            RichText::new(format!("Provider：{provider}  ·  Number：{number}"))
                                .color(TEXT),
                        );
                    }
                    let account = record
                        .account
                        .map(|account| format!("{account}  ·  0x{account:08X}"))
                        .unwrap_or_else(|| "未解析（斜杠分隔符缺失或不匹配）".into());
                    ui.label(RichText::new(format!("客户号：{account}")).color(MUTED));
                }
                SignatureKind::UserTag => {
                    ui.label(
                        RichText::new(format!(
                            "正文：{}",
                            record.text.as_deref().unwrap_or("（空）")
                        ))
                        .color(TEXT),
                    );
                }
                SignatureKind::Hidden { encoding } => {
                    ui.label(
                        RichText::new(format!(
                            "编码类型：{encoding}  ·  记录号：0x{:04X}  ·  Hidden：{}  ·  记录载体 {} 字节",
                            record.record_id.unwrap_or(0),
                            if record.hidden == Some(true) {
                                "是"
                            } else {
                                "否"
                            },
                            record.size
                        ))
                        .color(TEXT),
                    );
                    if let Some(payload) = &record.payload {
                        ui.label(
                            RichText::new(format!("解码内容：{}", escape_bytes(payload)))
                                .monospace()
                                .color(Color32::from_rgb(159, 208, 255)),
                        );
                    }
                    ui.label(
                        RichText::new(
                            "WinOLS 会在该字节通道中写满伪随机数据；这里显示的是有效记录所需的载体长度，不是整条 map 通道的边界。",
                        )
                        .size(12.0)
                        .color(MUTED),
                    );
                }
                SignatureKind::Spi | SignatureKind::SuperChips => {
                    ui.label(RichText::new("固定保护标记，不含账号字段。").color(MUTED));
                }
            }
        });
}

fn kind_style(kind: SignatureKind) -> (String, Color32) {
    match kind {
        SignatureKind::Noread => ("NOREAD".into(), ACCENT),
        SignatureKind::Spi => ("EVC.EVC.".into(), Color32::from_rgb(185, 143, 255)),
        SignatureKind::Bdm2go => ("BDM2GO".into(), WARNING),
        SignatureKind::UserTag => ("TAG".into(), Color32::from_rgb(105, 166, 255)),
        SignatureKind::SuperChips => ("SUPERCHIPS".into(), Color32::from_rgb(255, 128, 176)),
        SignatureKind::Hidden { encoding } => (
            format!("隐藏记录 · 类型 {encoding}"),
            Color32::from_rgb(85, 196, 218),
        ),
    }
}

fn notice_card(ui: &mut egui::Ui, notice: &Notice) {
    let (fill, color) = match notice.kind {
        NoticeKind::Info => (
            Color32::from_rgb(28, 50, 76),
            Color32::from_rgb(145, 199, 255),
        ),
        NoticeKind::Success => (Color32::from_rgb(22, 62, 49), SUCCESS),
        NoticeKind::Error => (
            Color32::from_rgb(74, 31, 34),
            Color32::from_rgb(255, 145, 145),
        ),
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.65)))
        .corner_radius(11)
        .inner_margin(egui::Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(&notice.text).color(color)).wrap());
        });
}

fn empty_hint(ui: &mut egui::Ui) {
    ui.columns(3, |columns| {
        hint_card(
            &mut columns[0],
            "1  打开数据",
            "选择或拖入 BIN、Intel HEX、S19 数据。",
        );
        hint_card(
            &mut columns[1],
            "2  查看签名",
            "列出全部标签、账号和隐藏记录载荷。",
        );
        hint_card(
            &mut columns[2],
            "3  一键清理",
            "生成新文件并自动复检，原文件不动。",
        );
    });
}

fn hint_card(ui: &mut egui::Ui, title: &str, body: &str) {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(13)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_height(90.0);
            ui.label(RichText::new(title).strong().color(TEXT));
            ui.add_space(5.0);
            ui.add(egui::Label::new(RichText::new(body).color(MUTED)).wrap());
        });
}

fn configure_theme(context: &egui::Context) {
    install_cjk_font(context);
    context.set_theme(egui::Theme::Dark);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = Color32::from_rgb(11, 16, 25);
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.bg_fill = PANEL_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(37, 49, 69);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT_HOVER);
    visuals.widgets.active.bg_fill = Color32::from_rgb(46, 59, 80);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    context.set_visuals_of(egui::Theme::Dark, visuals);
    context.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = Vec2::new(10.0, 9.0);
        style.spacing.button_padding = Vec2::new(14.0, 9.0);
        style.spacing.scroll = egui::style::ScrollStyle::floating();
    });
}

fn install_cjk_font(context: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Some(data) = find_cjk_font() {
        let name = "cjk-system".to_owned();
        fonts
            .font_data
            .insert(name.clone(), Arc::new(FontData::from_owned(data)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, name.clone());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push(name);
    }
    context.set_fonts(fonts);
}

fn find_cjk_font() -> Option<Vec<u8>> {
    let mut candidates = Vec::new();
    if let Ok(windows) = env::var("WINDIR") {
        candidates.extend([
            PathBuf::from(&windows).join("Fonts").join("msyh.ttc"),
            PathBuf::from(&windows).join("Fonts").join("msyhbd.ttc"),
            PathBuf::from(&windows).join("Fonts").join("simhei.ttf"),
            PathBuf::from(&windows).join("Fonts").join("simsun.ttc"),
        ]);
    }
    candidates.extend([
        PathBuf::from("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
        PathBuf::from("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"),
        PathBuf::from("/System/Library/Fonts/PingFang.ttc"),
    ]);
    candidates.into_iter().find_map(|path| fs::read(path).ok())
}

fn output_extension_matches(
    path: &Path,
    format: ContainerFormat,
) -> std::result::Result<(), String> {
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase());
    let matches = match format {
        ContainerFormat::Raw => extension
            .as_deref()
            .is_none_or(|value| matches!(value, "bin" | "raw" | "eol")),
        ContainerFormat::IntelHex => extension
            .as_deref()
            .is_some_and(|value| matches!(value, "hex" | "ihex" | "ihx")),
        ContainerFormat::SRecord => extension
            .as_deref()
            .is_some_and(|value| matches!(value, "s19" | "s28" | "s37" | "srec" | "mot")),
    };
    if matches {
        Ok(())
    } else {
        Err(format!(
            "输出扩展名与输入容器不匹配。{} 数据应使用相同类型的扩展名。",
            format.label()
        ))
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / 1024.0 / 1024.0)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn escape_bytes(bytes: &[u8]) -> String {
    let mut output = String::new();
    for byte in bytes {
        if byte.is_ascii_graphic() || *byte == b' ' {
            output.push(char::from(*byte));
        } else {
            output.push_str(&format!("\\x{byte:02X}"));
        }
    }
    output
}

#[cfg(target_os = "windows")]
fn reveal_folder(path: &Path) -> std::io::Result<()> {
    Command::new("explorer.exe").arg(path).spawn().map(|_| ())
}

#[cfg(target_os = "macos")]
fn reveal_folder(path: &Path) -> std::io::Result<()> {
    Command::new("open").arg(path).spawn().map(|_| ())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn reveal_folder(path: &Path) -> std::io::Result<()> {
    Command::new("xdg-open").arg(path).spawn().map(|_| ())
}

fn main() -> eframe::Result {
    let initial = env::args_os().nth(1).map(PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 790.0])
            .with_min_inner_size([860.0, 620.0])
            .with_app_id("winols-noread-gui")
            .with_icon(application_icon()),
        ..Default::default()
    };
    eframe::run_native(
        APP_TITLE,
        options,
        Box::new(move |context| Ok(Box::new(WinOlsGui::new(context, initial)))),
    )
}

fn application_icon() -> egui::IconData {
    const SIZE: u32 = 64;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            let corner_x = px - px.clamp(14.0, 50.0);
            let corner_y = py - py.clamp(14.0, 50.0);
            let in_rounded = corner_x.powi(2) + corner_y.powi(2) <= 14.0_f32.powi(2);
            if !in_rounded {
                continue;
            }
            let mut color = PANEL_ALT;
            let dx = (px - 32.0).abs();
            let in_shield = (7.0..=58.0).contains(&py) && {
                let half = if py <= 35.0 {
                    24.0
                } else {
                    24.0 * (59.0 - py) / 24.0
                };
                dx <= half
            };
            if in_shield {
                color = ACCENT;
                let inner_half = if py <= 35.0 {
                    18.0
                } else {
                    18.0 * (55.0 - py) / 20.0
                };
                if (12.0..=54.0).contains(&py) && dx <= inner_half {
                    color = Color32::from_rgb(27, 35, 49);
                }
            }
            if (py - 27.0).abs() <= 2.0 && dx <= 10.0 || (py - 36.0).abs() <= 2.0 && dx <= 8.0 {
                color = Color32::WHITE;
            }
            let index = ((y * SIZE + x) * 4) as usize;
            rgba[index] = color.r();
            rgba[index + 1] = color.g();
            rgba[index + 2] = color.b();
            rgba[index + 3] = 255;
        }
    }
    egui::IconData {
        rgba,
        width: SIZE,
        height: SIZE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn gui_jobs_analyze_clean_and_recheck_a_file() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = env::temp_dir().join(format!(
            "winols-noread-gui-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let input = directory.join("input.bin");
        let output = directory.join("output.bin");
        let mut bytes = vec![0xff; 0x100];
        bytes[0x40..0x46].copy_from_slice(b"NOREAD");
        bytes[0x4c..0x50].copy_from_slice(&22905u32.to_le_bytes());
        fs::write(&input, bytes).unwrap();

        let inspected = inspect_job(input.clone()).unwrap();
        assert_eq!(inspected.analysis.report.records.len(), 1);

        let cleaned = clean_job(input.clone(), output.clone(), false, false).unwrap();
        assert_eq!(cleaned.analysis.report.records.len(), 0);
        assert!(output.exists());

        fs::remove_file(input).unwrap();
        fs::remove_file(output).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn output_extension_must_match_input_container() {
        assert!(output_extension_matches(Path::new("clean.hex"), ContainerFormat::Raw).is_err());
        assert!(
            output_extension_matches(Path::new("clean.hex"), ContainerFormat::IntelHex).is_ok()
        );
    }
}
