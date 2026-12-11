//! PIN code that protects the whole vault (every saved connection).
//!
//! A PIN is the existing optional master password mode (Argon2id + AES-256-GCM) with digits
//! only. It is offered **once**, on the first interactive launch after an update, and can be
//! set or changed any time with `ssha security set-pin`.

use crate::i18n;
use crate::storage::Storage;
use crate::updater;
use anyhow::{bail, Result};
use std::io::{self, IsTerminal, Write};
use zeroize::Zeroizing;

pub const PIN_MIN_LEN: usize = 6;
pub const PIN_MAX_LEN: usize = 12;

/// Why a PIN was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PinError {
    NotDigits,
    TooShort,
    TooLong,
}

pub fn validate_pin(pin: &str) -> Result<(), PinError> {
    if pin.is_empty() || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err(PinError::NotDigits);
    }
    if pin.len() < PIN_MIN_LEN {
        return Err(PinError::TooShort);
    }
    if pin.len() > PIN_MAX_LEN {
        return Err(PinError::TooLong);
    }
    Ok(())
}

fn pin_error_text(e: PinError) -> String {
    match e {
        PinError::NotDigits => t!("pin.err.digits").into_owned(),
        PinError::TooShort => t!("pin.err.too_short", min = PIN_MIN_LEN).into_owned(),
        PinError::TooLong => t!("pin.err.too_long", max = PIN_MAX_LEN).into_owned(),
    }
}

/// Asks for a new PIN twice (hidden input). Up to 3 tries; `None` if the user gives up
/// (empty answer).
fn prompt_new_pin() -> Result<Option<Zeroizing<String>>> {
    for _ in 0..3 {
        let pin = Zeroizing::new(rpassword::prompt_password(format!(
            "{} : ",
            t!("pin.prompt_new", min = PIN_MIN_LEN)
        ))?);
        if pin.trim().is_empty() {
            return Ok(None);
        }
        if let Err(e) = validate_pin(pin.trim()) {
            eprintln!("  \x1b[1;31m✗\x1b[0m {}", pin_error_text(e));
            continue;
        }
        let confirm = Zeroizing::new(rpassword::prompt_password(format!(
            "{} : ",
            t!("pin.prompt_confirm")
        ))?);
        if confirm.trim() != pin.trim() {
            eprintln!("  \x1b[1;31m✗\x1b[0m {}", t!("pin.err.mismatch"));
            continue;
        }
        return Ok(Some(Zeroizing::new(pin.trim().to_string())));
    }
    bail!(t!("pin.err.attempts").into_owned())
}

/// Locks the vault with `pin` (or replaces the current master password / PIN).
fn apply_pin(storage: &Storage, pin: &str) -> Result<()> {
    storage.enable_master_password(pin)?;
    storage.set_pin_lock(true)?;
    println!("\x1b[1;32m✓\x1b[0m {}", t!("pin.enabled"));
    println!("  \x1b[33m[!]\x1b[0m {}", t!("pin.forget_warning"));
    Ok(())
}

/// `ssha security set-pin`: set or change the PIN code.
pub fn cmd_set_pin(storage: &Storage) -> Result<()> {
    storage.ensure_unlocked()?;
    match prompt_new_pin()? {
        Some(pin) => apply_pin(storage, &pin),
        None => {
            println!("{}", t!("pin.cancelled"));
            Ok(())
        }
    }
}

/// `true` when the PIN offer must be shown: first launch after an update, never offered
/// before, vault not protected yet and at least one saved connection.
pub fn should_offer(
    previous_version: Option<&str>,
    current_version: &str,
    already_offered: bool,
    already_protected: bool,
    has_connections: bool,
) -> bool {
    let updated = previous_version
        .map(|prev| updater::is_newer_version(current_version, prev))
        .unwrap_or(false);
    updated && !already_offered && !already_protected && has_connections
}

/// Shown once on the first interactive launch after an update: offers to protect all the
/// saved connections with a PIN code. Never blocks startup: errors only print a message.
pub fn offer_after_update(storage: &Storage, previous_version: Option<&str>) {
    if std::env::var_os("SSHA_NO_PIN_OFFER").is_some()
        || !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
    {
        return;
    }
    let mut settings = storage.load_settings();
    let protected = storage.is_master_password_enabled();
    let has_connections = !protected
        && storage
            .load_vault()
            .map(|v| !v.hosts.is_empty())
            .unwrap_or(false);
    if !should_offer(
        previous_version,
        env!("CARGO_PKG_VERSION"),
        settings.pin_offered,
        protected,
        has_connections,
    ) {
        return;
    }

    // Asked once only, whatever the answer.
    settings.pin_offered = true;
    let _ = storage.save_settings(&settings);

    println!();
    println!(
        "\x1b[1;36m🔒 [ssha]\x1b[0m \x1b[1m{}\x1b[0m",
        t!("pin.offer_title", version = env!("CARGO_PKG_VERSION"))
    );
    println!("   {}", t!("pin.offer_why"));
    println!("   {}", t!("pin.offer_how"));
    print!("{} ", t!("pin.offer_question"));
    let _ = io::stdout().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() || !i18n::is_yes(&answer) {
        println!(
            "{}\n",
            t!(
                "pin.offer_later",
                cmd = "\x1b[1;36mssha security set-pin\x1b[0m"
            )
        );
        return;
    }

    match prompt_new_pin() {
        Ok(Some(pin)) => {
            if let Err(e) = apply_pin(storage, &pin) {
                eprintln!("\x1b[1;31m[ssha]\x1b[0m {e:#}");
            }
        }
        Ok(None) => println!(
            "{}",
            t!(
                "pin.offer_later",
                cmd = "\x1b[1;36mssha security set-pin\x1b[0m"
            )
        ),
        Err(e) => eprintln!("\x1b[1;31m[ssha]\x1b[0m {e:#}"),
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthMethod, SshHost, VaultData};
    use chrono::Utc;

    #[test]
    fn pin_rules() {
        assert_eq!(validate_pin("123456"), Ok(()));
        assert_eq!(validate_pin("123456789012"), Ok(()));
        assert_eq!(validate_pin("12345"), Err(PinError::TooShort));
        assert_eq!(validate_pin("1234567890123"), Err(PinError::TooLong));
        assert_eq!(validate_pin("12a456"), Err(PinError::NotDigits));
        assert_eq!(validate_pin(""), Err(PinError::NotDigits));
        assert_eq!(validate_pin("١٢٣٤٥٦"), Err(PinError::NotDigits));
    }

    #[test]
    fn offer_only_once_after_an_update() {
        // Update 0.10.0 -> 0.11.0 with saved connections and no protection: offered.
        assert!(should_offer(Some("0.10.0"), "0.11.0", false, false, true));
        // Fresh install (no previous version) or same version: not offered.
        assert!(!should_offer(None, "0.11.0", false, false, true));
        assert!(!should_offer(Some("0.11.0"), "0.11.0", false, false, true));
        // Already offered, already protected, or nothing to protect: not offered.
        assert!(!should_offer(Some("0.10.0"), "0.11.0", true, false, true));
        assert!(!should_offer(Some("0.10.0"), "0.11.0", false, true, true));
        assert!(!should_offer(Some("0.10.0"), "0.11.0", false, false, false));
    }

    #[test]
    fn pin_locks_every_connection_and_wrong_pin_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::with_dir(dir.path().to_path_buf()).unwrap();
        let mut vault = VaultData::default();
        for name in ["vps", "nas"] {
            vault.hosts.push(SshHost {
                name: name.into(),
                host: "10.0.0.2".into(),
                port: 22,
                username: "root".into(),
                auth: AuthMethod::Password {
                    password: "secret".into(),
                },
                group: None,
                note: None,
                proxy_jump: None,
                local_forwards: Vec::new(),
                extra_keys: Vec::new(),
                forward_agent: false,
                monitor: false,
                created_at: Utc::now(),
                last_used: None,
            });
        }
        storage.save_vault(&vault).unwrap();

        storage.enable_master_password("482913").unwrap();
        storage.set_pin_lock(true).unwrap();
        assert!(storage.is_master_password_enabled());
        assert!(storage.load_settings().pin_lock);

        let raw = std::fs::read(storage.vault_path()).unwrap();
        assert!(crate::crypto::decrypt_vault_with_password(&raw, "000000").is_err());
        let plain = crate::crypto::decrypt_vault_with_password(&raw, "482913").unwrap();
        let reloaded: VaultData = serde_json::from_slice(&plain).unwrap();
        assert_eq!(reloaded.hosts.len(), 2);
    }
}
