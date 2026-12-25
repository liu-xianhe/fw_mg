//! 日志：事件窗只在内存中显示操作与错误信息；
//! 磁盘 log/YYYY-MM-DD.log 只保存每次烧写的固件包名称，按当前日期命名，跨天自动新建。

use chrono::Local;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Info,
    Error,
}

#[derive(Clone, Debug)]
pub struct EventEntry {
    pub time: String,
    pub message: String,
    pub level: Level,
}

struct Logger {
    dir: PathBuf,
    current_date: String,
}

static LOGGER: Mutex<Option<Logger>> = Mutex::new(None);
static EVENTS: Mutex<Vec<EventEntry>> = Mutex::new(Vec::new());
const MAX_EVENTS: usize = 500;

pub fn init(root: &Path) {
    if let Ok(mut guard) = LOGGER.lock() {
        *guard = Some(Logger {
            dir: root.join("log"),
            current_date: String::new(),
        });
    }
}

/// 只把烧写的固件包名称写入当天日志文件
pub fn record_flash(name: &str) {
    let now = Local::now();
    let date = now.format("%Y-%m-%d").to_string();
    let stamp = now.format("%Y-%m-%d %H:%M:%S").to_string();
    if let Ok(mut guard) = LOGGER.lock() {
        if let Some(logger) = guard.as_mut() {
            logger.current_date = date.clone();
            if fs::create_dir_all(&logger.dir).is_ok() {
                let path = logger.dir.join(format!("{date}.log"));
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
                    let _ = writeln!(file, "[{stamp}] {name}");
                }
            }
        }
    }
}

/// 事件窗信息（仅内存，不落盘）
pub fn info(msg: impl Into<String>) {
    push(Level::Info, msg.into());
}

/// 事件窗错误信息（仅内存，不落盘）
pub fn error(msg: impl Into<String>) {
    push(Level::Error, msg.into());
}

fn push(level: Level, msg: String) {
    let time = Local::now().format("%H:%M:%S").to_string();
    if let Ok(mut events) = EVENTS.lock() {
        events.push(EventEntry { time, message: msg, level });
        if events.len() > MAX_EVENTS {
            let excess = events.len() - MAX_EVENTS;
            events.drain(0..excess);
        }
    }
}

pub fn snapshot() -> Vec<EventEntry> {
    EVENTS.lock().map(|e| e.clone()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_flash_record_written_to_daily_log() {
        let dir = std::env::temp_dir().join("fw_mg_logger_test");
        init(&dir);
        info("事件窗操作");
        error("事件窗错误");
        record_flash("demo.fwpkg");
        let date = Local::now().format("%Y-%m-%d").to_string();
        let path = dir.join("log").join(format!("{date}.log"));
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("demo.fwpkg"));
        assert!(!content.contains("事件窗操作"));
        assert!(!content.contains("事件窗错误"));
        assert_eq!(content.lines().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
