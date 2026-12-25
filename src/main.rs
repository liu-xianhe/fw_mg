#![windows_subsystem = "windows"]

mod app;
mod config;
mod detect;
mod firmware;
mod flash;
mod license;
mod logger;
mod mcp;
mod paths;
mod pkg;

use eframe::egui;
use std::sync::Arc;

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let candidates = [
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/msyhbd.ttc",
        "C:/Windows/Fonts/simsun.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert("cjk".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result {
    let paths = crate::paths::AppPaths::detect();
    if std::env::args().skip(1).any(|a| a == "mcp" || a == "--mcp") {
        std::process::exit(mcp::run_stdio());
    }
    if !paths.license_ok {
        std::process::exit(1);
    }
    let (inner_size, min_size) = if paths.admin_mode {
        ([1160.0, 780.0], [720.0, 520.0])
    } else {
        ([860.0, 780.0], [640.0, 520.0])
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(inner_size)
            .with_min_inner_size(min_size)
            .with_title("FW-MG 固件打包与烧写工具"),
        ..Default::default()
    };
    eframe::run_native(
        "FW-MG 固件打包与烧写工具",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(app::FwToolApp::new()))
        }),
    )
}
