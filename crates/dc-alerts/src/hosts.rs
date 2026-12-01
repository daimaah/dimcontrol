//! File watcher for the Windows hosts file.

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

pub const HOSTS_PATH: &str = "C:\\Windows\\System32\\drivers\\etc\\hosts";

/// Spawn a watcher that reports `(content_hash, seen_at_ms)` whenever the
/// hosts file is modified. Returns `None`s when the file is missing or the
/// watcher cannot be created.
pub fn spawn_watcher() -> (Option<Receiver<(u64, i64)>>, Option<RecommendedWatcher>) {
    let path = PathBuf::from(HOSTS_PATH);
    if !path.exists() {
        return (None, None);
    }
    let (tx, rx) = channel::<(u64, i64)>();
    let tx: Sender<(u64, i64)> = tx;
    let watch_path = path.clone();
    let watcher = notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
        if let Ok(ev) = res {
            let relevant = matches!(
                ev.kind,
                EventKind::Modify(_) | EventKind::Create(_) | EventKind::Any
            );
            if relevant && ev.paths.iter().any(|p| p == &watch_path) {
                if let Some(hash) = hash_file(&watch_path) {
                    let _ = tx.send((hash, now_ms()));
                }
            }
        }
    });
    let mut watcher = match watcher {
        Ok(w) => w,
        Err(_) => return (None, None),
    };
    if watcher.watch(&path, RecursiveMode::NonRecursive).is_err() {
        return (None, None);
    }
    (Some(rx), Some(watcher))
}

fn hash_file(path: &PathBuf) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    Some(hasher.finish())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    #[test]
    fn hosts_path_is_the_system_one() {
        assert!(super::HOSTS_PATH.ends_with("drivers\\etc\\hosts"));
    }
}
