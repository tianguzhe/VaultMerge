use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

#[cfg(target_os = "macos")]
pub fn authenticate(prompt: bool) -> bool {
    extern "C" {
        fn vaultmerge_owner_auth(prompt: i32) -> i32;
    }
    // The bridge takes a boolean flag by value, never pointers to vault data.
    unsafe { vaultmerge_owner_auth(i32::from(prompt)) == 1 }
}

#[cfg(not(target_os = "macos"))]
pub fn authenticate(_: bool) -> bool {
    false
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockStatus {
    pub available: bool,
    pub locked: bool,
    pub minutes: u32,
}

pub struct Gate {
    state: Mutex<IdleState>,
}

struct IdleState {
    status: LockStatus,
    armed: bool,
    active: Instant,
    wall: SystemTime,
}

impl IdleState {
    fn touch(&mut self) {
        self.active = Instant::now();
        self.wall = SystemTime::now();
    }

    fn check(&mut self) -> bool {
        let timeout = Duration::from_secs(u64::from(self.status.minutes) * 60);
        // Wall time includes sleep on macOS. Also check monotonic time and fail closed on rollback.
        if self.armed
            && !self.status.locked
            && (self.active.elapsed() >= timeout
                || self
                    .wall
                    .elapsed()
                    .map_or(true, |elapsed| elapsed >= timeout))
        {
            self.status.locked = true;
            return true;
        }
        false
    }
}

impl Gate {
    pub fn new(available: bool) -> Self {
        Self {
            state: Mutex::new(IdleState {
                status: LockStatus {
                    available,
                    locked: false,
                    minutes: 5,
                },
                armed: false,
                active: Instant::now(),
                wall: SystemTime::now(),
            }),
        }
    }

    pub fn check(&self) -> bool {
        self.state.lock().unwrap().check()
    }

    pub fn allows(&self, command: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.status.locked {
            return matches!(command, "lock_status" | "unlock_session" | "lock_now");
        }
        if state.status.available
            && !state.armed
            && matches!(
                command,
                "import_vault_files"
                    | "open_local_vault"
                    | "sync_login"
                    | "preview_totp_file"
                    | "preview_totp_text"
            )
        {
            state.armed = true;
            state.touch();
        }
        true
    }

    pub fn status(&self) -> LockStatus {
        self.state.lock().unwrap().status
    }

    pub fn activity(&self, minutes: Option<u32>) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        if state.status.locked || !state.status.available {
            return Err("会话已锁定或系统认证不可用".into());
        }
        if let Some(n) = minutes {
            if !matches!(n, 1 | 5 | 15 | 30) {
                return Err("无效的自动锁定时间".into());
            }
            state.status.minutes = n;
        }
        state.touch();
        Ok(())
    }

    pub fn lock(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        if !state.status.available {
            return Err("系统认证不可用".into());
        }
        state.status.locked = true;
        Ok(())
    }

    pub fn unlock(&self) -> Result<(), String> {
        if !self.status().locked {
            return Ok(());
        }
        if !authenticate(true) {
            return Err("认证未完成，密码库仍处于锁定状态".into());
        }
        let mut state = self.state.lock().unwrap();
        state.touch();
        state.status.locked = false;
        Ok(())
    }

    pub fn disarm(&self) {
        self.state.lock().unwrap().armed = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_session_blocks_reads_writes_and_activity() {
        let gate = Gate::new(true);
        assert!(gate.allows("import_vault_files"));
        gate.activity(Some(1)).unwrap();
        gate.state.lock().unwrap().wall = SystemTime::now() - Duration::from_secs(61);
        assert!(gate.check());
        assert!(!gate.check());
        for command in [
            "get_snapshot",
            "copy_item_secret",
            "sync_get_status",
            "sync_execute_writeback",
            "save_local_vault",
            "open_local_vault",
            "clear_session",
            "reveal_history_password",
            "show_totp_code",
        ] {
            assert!(!gate.allows(command));
        }
        assert!(gate.allows("unlock_session"));
        assert!(gate.activity(Some(30)).is_err());
        assert!(gate.status().locked);
    }

    #[test]
    fn no_unrecoverable_locks_when_auth_unavailable() {
        let gate = Gate::new(false);
        assert!(gate.allows("sync_login"));
        assert!(gate.lock().is_err());
        assert!(!gate.status().locked);
        let gate = Gate::new(true);
        assert!(gate.activity(Some(0)).is_err());
        gate.lock().unwrap();
        assert!(!gate.allows("export_bitwarden_json"));
    }
}
