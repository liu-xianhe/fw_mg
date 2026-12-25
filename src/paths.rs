use std::path::PathBuf;

#[derive(Clone)]
pub struct AppPaths {
    /// 软件根目录
    pub root: PathBuf,
    /// root/fw：固件包目录
    pub fw_dir: PathBuf,
    /// root/admin 文件是否存在
    pub admin_mode: bool,
    /// root/license.key 是否与当前计算机匹配
    pub license_ok: bool,
}

impl AppPaths {
    pub fn detect() -> Self {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
        let mut root = exe.parent().unwrap_or_else(|| std::path::Path::new(".")).to_path_buf();

        // cargo run 时可执行文件位于 target/debug 或 target/release，回退到工作目录便于开发调试
        let root_str = root.to_string_lossy().replace('\\', "/");
        if root_str.ends_with("/target/debug")
            || root_str.ends_with("/target/release")
            || root_str.ends_with("/target/debug/deps")
        {
            root = std::env::current_dir().unwrap_or(root);
        }

        let admin_marker = root.join("admin");
        let admin_mode = admin_marker.is_file();
        let license_ok = crate::license::verify(&root);
        let fw_dir = root.join("fw");
        let _ = std::fs::create_dir_all(&fw_dir);
        crate::logger::init(&root);

        Self { root, fw_dir, admin_mode, license_ok }
    }
}
