use crate::config::ParameterFile;
use crate::pkg;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwNodeKind {
    Dir,
    Package,
}

#[derive(Debug, Clone)]
pub struct FwNode {
    pub name: String,
    pub rel_path: String,
    pub path: PathBuf,
    pub kind: FwNodeKind,
    pub meta: Option<ParameterFile>,
    pub children: Vec<FwNode>,
}

impl FwNode {
    pub fn find_by_path(&self, path: &Path) -> Option<&FwNode> {
        if self.path == path {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_by_path(path) {
                return Some(found);
            }
        }
        None
    }

    pub fn package_count(&self) -> usize {
        self.children
            .iter()
            .map(|c| match c.kind {
                FwNodeKind::Package => 1,
                FwNodeKind::Dir => c.package_count(),
            })
            .sum()
    }
}

/// 扫描 fw 目录，按实际目录结构生成固件树；只读取每个 fwpkg 的参数块
pub fn scan_fw_dir(fw_dir: &Path) -> FwNode {
    let mut root = FwNode {
        name: "fw".to_string(),
        rel_path: String::new(),
        path: fw_dir.to_path_buf(),
        kind: FwNodeKind::Dir,
        meta: None,
        children: Vec::new(),
    };
    root.children = scan_dir(fw_dir, fw_dir);
    root
}

fn scan_dir(dir: &Path, base: &Path) -> Vec<FwNode> {
    let mut nodes = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return nodes,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let rel_path = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            nodes.push(FwNode {
                name: name.clone(),
                rel_path,
                path: path.clone(),
                kind: FwNodeKind::Dir,
                meta: None,
                children: scan_dir(&path, base),
            });
        } else if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("fwpkg"))
        {
            let meta = pkg::read_params_from_file(&path).ok();
            nodes.push(FwNode {
                name,
                rel_path,
                path,
                kind: FwNodeKind::Package,
                meta,
                children: Vec::new(),
            });
        }
    }
    nodes.sort_by(|a, b| {
        let a_dir = a.kind == FwNodeKind::Dir;
        let b_dir = b.kind == FwNodeKind::Dir;
        b_dir.cmp(&a_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FlashParams, ParameterFile};
    use crate::pkg;

    #[test]
    fn scan_nested_fw_dir() {
        let base = std::env::temp_dir().join(format!("fw_mg_tree_test_{}", std::process::id()));
        let sub = base.join("product_a").join("v1");
        std::fs::create_dir_all(&sub).unwrap();
        let fw = b"fake firmware payload";
        let pf = ParameterFile::new("app.bin", fw, FlashParams::default());
        let pkg_bytes = pkg::pack(&pf, fw).unwrap();
        let pkg_path = sub.join("app.fwpkg");
        std::fs::write(&pkg_path, &pkg_bytes).unwrap();
        std::fs::write(base.join("ignore.txt"), b"not a package").unwrap();

        let tree = scan_fw_dir(&base);
        assert_eq!(tree.package_count(), 1);
        let found = tree.find_by_path(&pkg_path).unwrap();
        assert_eq!(found.meta.as_ref().unwrap().firmware_size, fw.len() as u64);

        std::fs::remove_dir_all(&base).unwrap();
    }
}
