#![windows_subsystem = "windows"]

#[path = "../../src/license.rs"]
mod license;

use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;

struct KeygenApp {
    root: PathBuf,
    code: String,
    key: String,
    status: String,
}

impl KeygenApp {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            code: license::machine_code(),
            key: license::expected_key(),
            status: String::new(),
        }
    }
}

fn root_dir() -> PathBuf {
    if let Some(arg) = std::env::args().skip(1).find(|a| !a.starts_with("--")) {
        return PathBuf::from(arg);
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let mut root = exe.parent().unwrap_or_else(|| std::path::Path::new(".")).to_path_buf();
    let s = root.to_string_lossy().replace('\\', "/");
    if s.ends_with("/target/release")
        || s.ends_with("/target/debug")
        || s.ends_with("/target/debug/deps")
    {
        root = std::env::current_dir().unwrap_or(root);
    }
    root
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for path in ["C:/Windows/Fonts/simhei.ttf", "C:/Windows/Fonts/msyh.ttc"] {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "cjk".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

impl eframe::App for KeygenApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("FW-MG 注册机");
            ui.separator();
            ui.label("本机识别码:");
            ui.label(egui::RichText::new(&self.code).monospace());
            ui.add_space(8.0);
            ui.label("授权密钥:");
            ui.label(egui::RichText::new(&self.key).strong().monospace());
            ui.add_space(8.0);
            ui.label(format!("密钥文件目录: {}", self.root.display()));
            ui.add_space(8.0);
            if ui.button("生成密钥文件").clicked() {
                self.status = match license::generate_key_file(&self.root) {
                    Ok(_) => "已生成 license.key".to_string(),
                    Err(e) => e,
                };
            }
            if !self.status.is_empty() {
                ui.label(&self.status);
            }
        });
    }
}

fn main() -> eframe::Result {
    let root = root_dir();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--cli" || a == "--generate") {
        match license::generate_key_file(&root) {
            Ok(key) => println!("已生成 {}，密钥: {key}", license::key_path(&root).display()),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 260.0])
            .with_resizable(false)
            .with_title("FW-MG 注册机"),
        ..Default::default()
    };
    eframe::run_native(
        "FW-MG 注册机",
        options,
        Box::new(move |cc| {
            setup_fonts(&cc.egui_ctx);
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(KeygenApp::new(root)))
        }),
    )
}
