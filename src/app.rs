use crate::config::{FlashParams, FirmwareFormat, ParameterFile, ProtocolKind};
use crate::firmware::{FwNode, FwNodeKind, scan_fw_dir};
use crate::flash::{self, FlashOptions, FlashState, ProbeItem};
use crate::logger;
use crate::paths::AppPaths;
use crate::pkg;
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

struct LocalFirmware {
    name: String,
    bytes: Vec<u8>,
}

impl Drop for LocalFirmware {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

pub struct FwToolApp {
    paths: AppPaths,
    probes: Vec<ProbeItem>,
    selected_probe: String,
    fw_tree: FwNode,
    selected_pkg: Option<PathBuf>,
    flash_state: Arc<Mutex<FlashState>>,
    params: FlashParams,
    local_fw: Option<LocalFirmware>,
    chip_filter: String,
    chip_scan_rx: Option<std::sync::mpsc::Receiver<Result<String, String>>>,
    chip_scanning: bool,
    options: FlashOptions,
}

impl FwToolApp {
    pub fn new() -> Self {
        let paths = AppPaths::detect();
        logger::info("程序启动");
        let fw_tree = scan_fw_dir(&paths.fw_dir);
        let probes = flash::list_probes();
        let selected_probe = probes.first().map(|p| p.selector.clone()).unwrap_or_default();
        Self {
            paths,
            probes,
            selected_probe,
            fw_tree,
            selected_pkg: None,
            flash_state: Arc::new(Mutex::new(FlashState::default())),
            params: FlashParams::default(),
            local_fw: None,
            chip_filter: String::new(),
            chip_scan_rx: None,
            chip_scanning: false,
            options: FlashOptions::default(),
        }
    }

    fn poll_chip_scan(&mut self) {
        let Some(rx) = &self.chip_scan_rx else { return };
        match rx.try_recv() {
            Ok(Ok(name)) => {
                self.params.chip = name.clone();
                self.chip_scanning = false;
                self.chip_scan_rx = None;
                logger::info(format!("扫描到芯片: {name}"));
            }
            Ok(Err(e)) => {
                self.chip_scanning = false;
                self.chip_scan_rx = None;
                logger::error(e);
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.chip_scanning = false;
                self.chip_scan_rx = None;
                logger::error("扫描芯片失败: 检测线程已退出");
            }
        }
    }

    fn start_chip_scan(&mut self) {
        let probe = self.selected_probe.clone();
        let params = self.params.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.chip_scan_rx = Some(rx);
        self.chip_scanning = true;
        logger::info("开始扫描芯片型号");
        std::thread::spawn(move || {
            let _ = tx.send(flash::detect_chip(&probe, &params));
        });
    }

    fn refresh_probes(&mut self) {
        self.probes = flash::list_probes();
        let still_valid = self.probes.iter().any(|p| p.selector == self.selected_probe);
        if !still_valid {
            self.selected_probe = self.probes.first().map(|p| p.selector.clone()).unwrap_or_default();
        }
        logger::info(format!("已扫描到 {} 个烧写器", self.probes.len()));
    }

    fn refresh_fw_tree(&mut self) {
        self.fw_tree = scan_fw_dir(&self.paths.fw_dir);
        if let Some(path) = &self.selected_pkg {
            if !path.is_file() {
                self.selected_pkg = None;
            }
        }
        logger::info(format!("已扫描固件目录，共 {} 个固件包", self.fw_tree.package_count()));
    }

    fn is_running(&self) -> bool {
        self.flash_state.lock().map(|s| s.running).unwrap_or(false)
    }

    fn log_checkbox(ui: &mut egui::Ui, value: &mut bool, label: &'static str) {
        if ui.checkbox(value, label).changed() {
            logger::info(format!("{label}: {}", if *value { "开启" } else { "关闭" }));
        }
    }

    fn probe_selector_ui(&mut self, ui: &mut egui::Ui, combo_width: f32) {
        ui.horizontal(|ui| {
            ui.label("烧写器:");
            let selected = self
                .probes
                .iter()
                .find(|p| p.selector == self.selected_probe)
                .map(|p| p.label.clone())
                .unwrap_or_else(|| "(未检测到烧写器)".to_string());
            egui::ComboBox::from_id_salt("probe_combo")
                .selected_text(selected)
                .width(combo_width)
                .show_ui(ui, |ui| {
                    if self.probes.is_empty() {
                        ui.label("未检测到烧写器");
                    }
                    for item in &self.probes {
                        if ui.selectable_value(&mut self.selected_probe, item.selector.clone(), &item.label).clicked() {
                            logger::info(format!("选择烧写器: {}", item.label));
                        }
                    }
                });
            if ui.button("刷新").clicked() {
                self.refresh_probes();
            }
        });
    }

    fn tree_ui(&mut self, ui: &mut egui::Ui, admin: bool) {
        ui.horizontal(|ui| {
            ui.label(format!("固件目录: {}", self.paths.fw_dir.display()));
            if ui.small_button("扫描").clicked() {
                self.refresh_fw_tree();
            }
        });
        ui.label(format!("共 {} 个固件包", self.fw_tree.package_count()));
        ui.separator();

        let node = self.fw_tree.clone();
        self.render_node(ui, &node, 0, admin);
    }

    fn render_node(&mut self, ui: &mut egui::Ui, node: &FwNode, depth: usize, admin: bool) {
        match node.kind {
            FwNodeKind::Dir => {
                let id = node.rel_path.clone();
                egui::CollapsingHeader::new(format!("📁 {} ({})", node.name, node.package_count()))
                    .id_salt(("dir", id))
                    .default_open(depth < 2)
                    .show(ui, |ui| {
                        for child in &node.children {
                            self.render_node(ui, child, depth + 1, admin);
                        }
                    });
            }
            FwNodeKind::Package => {
                let selected = self.selected_pkg.as_deref() == Some(node.path.as_path());
                let resp = ui.selectable_label(selected, format!("📦 {}", node.name));
                if resp.clicked() {
                    self.selected_pkg = Some(node.path.clone());
                    logger::info(format!("选择固件包: {}", node.name));
                }
                if let Some(meta) = &node.meta {
                    ui.label(
                        egui::RichText::new(format!("   备注: {}", meta.params.note.trim()))
                            .small()
                            .weak(),
                    );
                }
                if admin && selected && ui.small_button("载入参数").clicked() {
                    if let Some(meta) = &node.meta {
                        self.params = meta.params.clone();
                        logger::info(format!("载入参数: {}", node.name));
                    }
                }
            }
        }
    }

    fn selected_package_ui(&mut self, ui: &mut egui::Ui) {
        let Some(path) = &self.selected_pkg else {
            ui.label(egui::RichText::new("请选择固件包").weak());
            return;
        };
        let meta = self.fw_tree.find_by_path(path).and_then(|n| n.meta.as_ref());
        ui.group(|ui| {
            ui.label(egui::RichText::new("已选固件包").strong());
            ui.label(format!("文件: {}", path.file_name().unwrap_or_default().to_string_lossy()));
            if let Some(meta) = meta {
                let p = &meta.params;
                egui::Grid::new("pkg_meta_grid").num_columns(2).striped(true).show(ui, |ui| {
                    ui.label("固件文件"); ui.label(&meta.firmware_name); ui.end_row();
                    ui.label("固件大小"); ui.label(format!("{} 字节", meta.firmware_size)); ui.end_row();
                    ui.label("目标芯片"); ui.label(if p.chip.is_empty() { "自动识别" } else { &p.chip }); ui.end_row();
                    ui.label("固件格式"); ui.label(p.format.to_string()); ui.end_row();
                    ui.label("起始地址"); ui.label(format!("0x{:08X}", p.base_address)); ui.end_row();
                    ui.label("速率"); ui.label(if p.speed_khz == 0 { "默认".into() } else { format!("{} kHz", p.speed_khz) }); ui.end_row();
                    ui.label("协议"); ui.label(p.protocol.to_string()); ui.end_row();
                    ui.label("烧写后校验"); ui.label(if p.verify { "是" } else { "否" }); ui.end_row();
                    if !p.note.is_empty() {
                        ui.label("备注: "); ui.label(&p.note); ui.end_row();
                    }
                });
            } else {
                ui.label("参数读取失败");
            }
        });
    }

    fn event_window_ui(&mut self, ui: &mut egui::Ui, height: f32) {
        ui.label(egui::RichText::new("事件窗").strong());
        let events = logger::snapshot();
        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .max_height(height)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for e in &events {
                    let text = format!("[{}] {}", e.time, e.message);
                    let rich = match e.level {
                        logger::Level::Error => egui::RichText::new(text).small().color(egui::Color32::from_rgb(255, 110, 110)),
                        logger::Level::Info => egui::RichText::new(text).small(),
                    };
                    ui.add(egui::Label::new(rich).wrap());
                }
            });
    }

    fn override_combo(ui: &mut egui::Ui, id: &'static str, label: &str, value: &mut Option<bool>) {
        let text = match value {
            None => "跟随包",
            Some(true) => "开启",
            Some(false) => "关闭",
        };
        ui.horizontal(|ui| {
            ui.label(label);
            egui::ComboBox::from_id_salt(id)
                .selected_text(text)
                .width(64.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(value, None, "跟随包");
                    ui.selectable_value(value, Some(true), "开启");
                    ui.selectable_value(value, Some(false), "关闭");
                });
        });
    }

    /// 普通模式烧写选项：默认沿用固件包内参数，显式选择后覆盖对应参数
    fn flash_options_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("烧写选项").strong());
            Self::override_combo(ui, "ov_chip_erase", "全片擦除", &mut self.options.do_chip_erase);
            Self::override_combo(ui, "ov_erase_all", "解除保护", &mut self.options.allow_erase_all);
            Self::override_combo(ui, "ov_reset", "烧完重启", &mut self.options.reset_after_flash);
            Self::override_combo(ui, "ov_verify", "烧写后校验", &mut self.options.verify);
            ui.checkbox(&mut self.options.bypass_chip_check, "绕过芯片检查");
            if self.options.has_overrides() && ui.small_button("恢复默认").clicked() {
                let bypass = self.options.bypass_chip_check;
                self.options = FlashOptions { bypass_chip_check: bypass, ..Default::default() };
            }
        });
    }

    fn start_flash_selected_pkg(&mut self) {
        if self.is_running() {
            return;
        }
        let Some(path) = self.selected_pkg.clone() else { return };
        let probe = self.selected_probe.clone();
        let mut options = self.options;
        if self.paths.admin_mode {
            options.do_chip_erase = None;
            options.allow_erase_all = None;
            options.reset_after_flash = None;
            options.verify = None;
        }
        logger::info(format!("开始烧写固件包: {}", path.file_name().unwrap_or_default().to_string_lossy()));
        flash::start_flash_from_pkg(
            path,
            probe,
            options,
            Arc::clone(&self.flash_state),
        );
    }

    /// 上中下布局：上=下载器选择，中=固件目录（占满剩余全部空间），下=烧写
    fn ui_normal(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("normal_probe_panel").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.label(egui::RichText::new("下载器").strong());
            self.probe_selector_ui(ui, 340.0);
            ui.add_space(6.0);
        });

        egui::TopBottomPanel::bottom("normal_flash_panel").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.label(egui::RichText::new("烧写").strong());
            self.event_window_ui(ui, 140.0);
            ui.add_space(4.0);
            self.flash_options_ui(ui);
            ui.add_space(6.0);
            let enabled = !self.is_running() && self.selected_pkg.is_some();
            if ui.add_enabled(enabled, egui::Button::new("开始烧写").min_size(egui::vec2(180.0, 32.0))).clicked() {
                self.start_flash_selected_pkg();
            }
            ui.add_space(6.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("固件目录").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("扫描").clicked() {
                        self.refresh_fw_tree();
                    }
                });
            });
            ui.label(egui::RichText::new(format!(
                "{} · 共 {} 个固件包",
                self.paths.fw_dir.display(),
                self.fw_tree.package_count()
            )).small().weak());
            ui.separator();
            let node = self.fw_tree.clone();
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.render_node(ui, &node, 0, false);
            });
        });
    }

    /// 左右结构布局：左侧固件树，右侧各区块自然等宽填满中央面板
    fn ui_admin(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("admin_fw_tree")
            .resizable(true)
            .default_width(300.0)
            .min_width(220.0)
            .show(ctx, |ui| {
                ui.heading("固件管理");
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    self.tree_ui(ui, true);
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, true])
                .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.heading("固件打包与烧写");
                ui.separator();

                // 1. 烧写器与芯片
                ui.group(|ui| {
                    ui.label("烧写器与芯片");
                    self.probe_selector_ui(ui, 320.0);
                    ui.horizontal(|ui| {
                        ui.label("目标芯片:");
                        ui.add(egui::TextEdit::singleline(&mut self.params.chip)
                            .hint_text("留空自动识别")
                            .desired_width(220.0));
                        let config = egui::containers::menu::MenuConfig::new()
                            .close_behavior(egui::containers::PopupCloseBehavior::CloseOnClickOutside);
                        egui::containers::menu::MenuButton::from_button(egui::Button::new("选择芯片"))
                            .config(config)
                            .ui(ui, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut self.chip_filter).hint_text("搜索芯片型号").desired_width(240.0));
                                let chips = flash::available_chips();
                                let filter = self.chip_filter.to_lowercase();
                                let matched: Vec<&String> = chips.iter().filter(|n| n.to_lowercase().contains(&filter)).collect();
                                ui.label(format!("共 {} 个", matched.len()));
                                egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                                    for name in matched {
                                        if ui.selectable_label(self.params.chip == *name, name).clicked() {
                                            self.params.chip = name.clone();
                                            logger::info(format!("选择芯片: {name}"));
                                            ui.close();
                                        }
                                    }
                                });
                            });
                        let label = if self.chip_scanning { "扫描中…" } else { "扫描芯片" };
                        if ui.add_enabled(!self.chip_scanning && !self.is_running(), egui::Button::new(label)).clicked() {
                            self.start_chip_scan();
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("时钟(kHz):");
                        if ui.add(egui::DragValue::new(&mut self.params.speed_khz).range(0..=12000).speed(1)).changed() {
                            logger::info(format!("设置时钟: {} kHz", self.params.speed_khz));
                        }
                        ui.label("协议:");
                        egui::ComboBox::from_id_salt("protocol_combo")
                            .selected_text(self.params.protocol.to_string())
                            .show_ui(ui, |ui| {
                                for kind in ProtocolKind::ALL {
                                    if ui.selectable_value(&mut self.params.protocol, kind, kind.to_string()).clicked() {
                                        logger::info(format!("选择协议: {kind}"));
                                    }
                                }
                            });
                    });
                });
                ui.add_space(6.0);

                // 2. 固件文件与参数
                ui.group(|ui| {
                    ui.label("固件文件与烧写参数");
                    ui.horizontal(|ui| {
                        let name = self.local_fw.as_ref().map(|f| f.name.as_str()).unwrap_or("(未选择固件文件)");
                        ui.label(format!("文件: {name}"));
                        if ui.button("选择固件").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("固件镜像", &["bin", "hex", "elf", "axf", "out"])
                                .pick_file()
                            {
                                match std::fs::read(&path) {
                                    Ok(bytes) => {
                                        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                                        let detected = FirmwareFormat::detect(&path, &bytes);
                                        if detected != FirmwareFormat::Bin {
                                            self.params.format = detected;
                                        }
                                        self.local_fw = Some(LocalFirmware { name, bytes });
                                        logger::info(format!("载入固件: {}（{} 字节，{}）",
                                            self.local_fw.as_ref().unwrap().name,
                                            self.local_fw.as_ref().unwrap().bytes.len(),
                                            self.params.format));
                                    }
                                    Err(e) => logger::error(format!("读取固件失败: {e}")),
                                }
                            }
                        }
                    });
                    if let Some(fw) = &self.local_fw {
                        ui.label(format!("{} 字节", fw.bytes.len()));
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("固件格式:");
                        egui::ComboBox::from_id_salt("format_combo")
                            .selected_text(self.params.format.to_string())
                            .show_ui(ui, |ui| {
                                for fmt in FirmwareFormat::ALL {
                                    if ui.selectable_value(&mut self.params.format, fmt, fmt.to_string()).clicked() {
                                        logger::info(format!("选择固件格式: {fmt}"));
                                    }
                                }
                            });
                        if self.params.format == FirmwareFormat::Bin {
                            ui.label("起始地址:");
                            let mut addr = format!("{:08X}", self.params.base_address);
                            if ui.add(egui::TextEdit::singleline(&mut addr).desired_width(110.0).font(egui::TextStyle::Monospace)).changed() {
                                if let Some(v) = crate::config::parse_hex_u64(&addr) {
                                    self.params.base_address = v;
                                }
                            }
                            ui.label("跳过字节:");
                            ui.add(egui::DragValue::new(&mut self.params.skip_bytes).range(0..=0x00FF_FFFF));
                        }
                    });
                    ui.horizontal(|ui| {
                        Self::log_checkbox(ui, &mut self.params.verify, "烧写后校验");
                        Self::log_checkbox(ui, &mut self.params.do_chip_erase, "全片擦除");
                        Self::log_checkbox(ui, &mut self.params.skip_erase, "跳过擦除");
                    });
                    ui.horizontal(|ui| {
                        Self::log_checkbox(ui, &mut self.params.keep_unwritten_bytes, "保留未写入字节");
                        Self::log_checkbox(ui, &mut self.params.preverify, "预校验跳过相同数据");
                        Self::log_checkbox(ui, &mut self.params.attach_under_reset, "复位连接");
                    });
                    ui.horizontal(|ui| {
                        Self::log_checkbox(ui, &mut self.params.allow_erase_all, "允许擦除读保护");
                        Self::log_checkbox(ui, &mut self.params.reset_after_flash, "烧写后复位运行");
                    });
                    ui.horizontal(|ui| {
                        ui.label("备注:");
                        ui.add(egui::TextEdit::singleline(&mut self.params.note).hint_text("可选").desired_width(280.0));
                    });
                });
                ui.add_space(6.0);

                // 3. 烧写、导出与事件窗
                ui.group(|ui| {
                    ui.label("烧写操作");
                    self.selected_package_ui(ui);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(self.local_fw.is_some() && !self.is_running(), egui::Button::new("导出固件包")).clicked() {
                            self.pack_firmware();
                        }
                        if ui.add_enabled(self.selected_pkg.is_some() && !self.is_running(), egui::Button::new("烧写选中固件包")).clicked() {
                            self.start_flash_selected_pkg();
                        }
                        if ui.add_enabled(self.local_fw.is_some() && !self.is_running(), egui::Button::new("烧写当前固件文件")).clicked() {
                            self.start_flash_local();
                        }
                        ui.checkbox(&mut self.options.bypass_chip_check, "绕过芯片检查");
                    });
                    ui.separator();
                    self.event_window_ui(ui, 180.0);
                });
                ui.add_space(12.0);
            });
        });
    }

    fn pack_firmware(&mut self) {
        let Some(fw) = &self.local_fw else { return };
        let stem = Path::new(&fw.name).file_stem().unwrap_or_default().to_string_lossy().into_owned();
        let Some(dest) = rfd::FileDialog::new()
            .set_directory(&self.paths.fw_dir)
            .set_file_name(format!("{stem}.fwpkg"))
            .add_filter("固件包", &["fwpkg"])
            .save_file()
        else {
            logger::info("取消打包");
            return;
        };
        logger::info(format!("开始打包: {}", fw.name));
        let param_file = ParameterFile::new(&fw.name, &fw.bytes, self.params.clone());
        let result = pkg::pack(&param_file, &fw.bytes)
            .map_err(|e| e.to_string())
            .and_then(|bytes| std::fs::write(&dest, bytes).map_err(|e| e.to_string()));
        if let Err(e) = result {
            logger::error(format!("打包失败: {e}"));
            return;
        }
        logger::info(format!("打包完成: {}", dest.display()));
        self.selected_pkg = Some(dest);
        self.refresh_fw_tree();
    }

    fn start_flash_local(&mut self) {
        if self.is_running() {
            return;
        }
        let Some(fw) = &self.local_fw else { return };
        let bytes = fw.bytes.clone();
        let params = self.params.clone();
        let probe = self.selected_probe.clone();
        logger::info(format!("开始烧写: {}", fw.name));
        logger::record_flash(&fw.name);
        flash::start_flash(probe, bytes, params, Arc::clone(&self.flash_state));
    }
}

impl eframe::App for FwToolApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_chip_scan();
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("FW-MG 固件打包 / 烧写工具");
            });
        });
        if self.paths.admin_mode {
            self.ui_admin(ctx);
        } else {
            self.ui_normal(ctx);
        }
    }
}
