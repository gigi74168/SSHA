//! `ssha key <name> [--lock]` and `/key`: move a machine from password login to an SSH key
//! in one command.
//!
//! 1. Generates a new **ed25519** key pair.
//! 2. Adds its public key to `~/.ssh/authorized_keys` on the server.
//! 3. Tests a real login with the key (nothing is saved if it fails).
//! 4. Stores the private key **inside the encrypted vault** (so it follows `ssha export`).
//! 5. With `--lock`: disables password login in `sshd`, then checks again that the key still
//!    works and rolls the change back automatically if it does not.

use crate::crypto::random_seed_32;
use crate::i18n;
use crate::models::{AuthMethod, SshHost, VAULT_KEY_LABEL};
use crate::ssh::{self, exec_remote_command, SshClientHandler};
use crate::storage::Storage;
use anyhow::{anyhow, bail, Result};
use russh::client;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{HashAlg, PrivateKey};
use russh::Disconnect;
use std::io::{self, IsTerminal, Write};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// A freshly generated key: private part (OpenSSH PEM) and public line for `authorized_keys`.
pub struct GeneratedKey {
    pub private_openssh: Zeroizing<String>,
    pub public_line: String,
    pub fingerprint: String,
}

/// Generates a new ed25519 key whose comment is `ssha-<machine name>`.
pub fn generate_ed25519(host_name: &str) -> Result<GeneratedKey> {
    let seed = random_seed_32();
    let keypair = Ed25519Keypair::from_seed(&seed);
    let mut key = PrivateKey::from(keypair);
    key.set_comment(key_comment(host_name));
    let private_openssh = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow!(t!("key.err.generate", error = e).into_owned()))?;
    let public_line = key
        .public_key()
        .to_openssh()
        .map_err(|e| anyhow!(t!("key.err.generate", error = e).into_owned()))?;
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok(GeneratedKey {
        private_openssh,
        public_line,
        fingerprint,
    })
}

/// `ssha-<name>` with only characters that are safe inside a shell single-quoted string.
fn key_comment(host_name: &str) -> String {
    let cleaned: String = host_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("ssha-{cleaned}")
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Remote script that adds `public_line` to `~/.ssh/authorized_keys` (only once) with the
/// right permissions.
pub fn install_script(public_line: &str) -> String {
    let key = shell_single_quote(public_line.trim());
    format!(
        r#"umask 077
A="$HOME/.ssh/authorized_keys"
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && touch "$A" && chmod 600 "$A" || exit 1
if grep -qxF {key} "$A"; then exit 0; fi
if [ -s "$A" ] && [ -n "$(tail -c1 "$A")" ]; then echo >> "$A"; fi
printf '%s\n' {key} >> "$A""#
    )
}

/// Remote script that removes `public_line` from `~/.ssh/authorized_keys` (cleanup on failure).
pub fn remove_script(public_line: &str) -> String {
    let key = shell_single_quote(public_line.trim());
    format!(
        r#"A="$HOME/.ssh/authorized_keys"
[ -f "$A" ] || exit 0
grep -vxF {key} "$A" > "$A.ssha-tmp"; cat "$A.ssha-tmp" > "$A"; rm -f "$A.ssha-tmp""#
    )
}

const LOCK_MARKER: &str = "# Added by ssha (ssha key --lock): key-only SSH login";

/// Root script that turns off password login in sshd, checks the config with `sshd -t`,
/// reloads sshd, and undoes everything if one of these steps fails.
///
/// - If `sshd_config` includes `sshd_config.d/*.conf`: writes `00-ssha-no-password.conf`
///   (loaded first, so it wins over e.g. `50-cloud-init.conf`).
/// - Otherwise: puts the two lines at the top of `sshd_config` (backup in `sshd_config.ssha-bak`).
pub fn lock_script() -> String {
    format!(
        r#"F=/etc/ssh/sshd_config
D=/etc/ssh/sshd_config.d
DROP="$D/00-ssha-no-password.conf"
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
[ -f "$F" ] || {{ echo "sshd_config not found: $F"; exit 2; }}
use_dropin=0
if [ -d "$D" ] && grep -Eqi '^[[:space:]]*Include[[:space:]]+[^#]*sshd_config\.d' "$F"; then use_dropin=1; fi
if [ "$use_dropin" = 0 ]; then cp -p "$F" "$F.ssha-bak" || exit 2; fi
write_conf() {{
  if [ "$use_dropin" = 1 ]; then
    printf '%s\nPasswordAuthentication no\n%s no\n' '{LOCK_MARKER}' "$1" > "$DROP" && chmod 644 "$DROP"
  else
    {{ printf '%s\nPasswordAuthentication no\n%s no\n' '{LOCK_MARKER}' "$1"; cat "$F.ssha-bak"; }} > "$F"
  fi
}}
undo() {{
  rm -f "$DROP"
  if [ "$use_dropin" = 0 ] && [ -f "$F.ssha-bak" ]; then cat "$F.ssha-bak" > "$F"; rm -f "$F.ssha-bak"; fi
}}
reload_sshd() {{
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl reload ssh 2>/dev/null && return 0
    systemctl reload sshd 2>/dev/null && return 0
    systemctl is-active --quiet ssh.socket && return 0
    return 1
  fi
  if command -v rc-service >/dev/null 2>&1; then rc-service sshd reload && return 0; fi
  if command -v service >/dev/null 2>&1; then service ssh reload 2>/dev/null && return 0; service sshd reload 2>/dev/null && return 0; fi
  if [ -f /var/run/sshd.pid ]; then kill -HUP "$(cat /var/run/sshd.pid)" && return 0; fi
  return 1
}}
# OpenSSH >= 8.7 uses KbdInteractiveAuthentication, older ones ChallengeResponseAuthentication.
write_conf KbdInteractiveAuthentication
if ! "$SSHD" -t 2>/dev/null; then
  write_conf ChallengeResponseAuthentication
  if ! "$SSHD" -t; then undo; echo "sshd -t refused the new configuration, nothing was changed."; exit 3; fi
fi
if ! reload_sshd; then undo; reload_sshd; echo "Could not reload sshd, nothing was changed."; exit 4; fi
if "$SSHD" -T 2>/dev/null | grep -qi '^passwordauthentication no'; then echo SSHA_LOCK_OK; else echo SSHA_LOCK_UNVERIFIED; fi
exit 0"#
    )
}

/// Root script that removes what [`lock_script`] added (used if the key stops working).
pub fn unlock_script() -> String {
    format!(
        r#"F=/etc/ssh/sshd_config
rm -f /etc/ssh/sshd_config.d/00-ssha-no-password.conf
if [ -f "$F.ssha-bak" ] && grep -qF '{LOCK_MARKER}' "$F"; then cat "$F.ssha-bak" > "$F"; rm -f "$F.ssha-bak"; fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
elif command -v rc-service >/dev/null 2>&1; then rc-service sshd reload
elif command -v service >/dev/null 2>&1; then service ssh reload 2>/dev/null || service sshd reload
elif [ -f /var/run/sshd.pid ]; then kill -HUP "$(cat /var/run/sshd.pid)"
fi
exit 0"#
    )
}

/// Runs `script` with `sh` on the server, as root: directly when logged in as root,
/// otherwise with `sudo -n` or `sudo -S` and the saved password.
async fn run_as_root(
    session: &client::Handle<SshClientHandler>,
    host: &SshHost,
    script: &str,
) -> Result<(u32, String)> {
    let quoted = shell_single_quote(script);
    let (_, uid) = exec_remote_command(session, "id -u", None).await?;
    if uid.trim() == "0" {
        return exec_remote_command(session, &format!("sh -c {quoted}"), None).await;
    }
    let (sudo_nopass, _) = exec_remote_command(session, "sudo -n true", None).await?;
    if sudo_nopass == 0 {
        return exec_remote_command(session, &format!("sudo -n sh -c {quoted}"), None).await;
    }
    // sudo password: the saved login password, or asked now (the key replaced the password).
    let password = match host.auth {
        AuthMethod::Password { ref password } => Zeroizing::new(password.clone()),
        _ if io::stdin().is_terminal() => Zeroizing::new(rpassword::prompt_password(format!(
            "  {} : ",
            t!("key.sudo_prompt", user = host.username)
        ))?),
        _ => bail!(t!("key.err.root_required", name = host.name).into_owned()),
    };
    let stdin_pw = Zeroizing::new(format!("{}\n", password.as_str()));
    exec_remote_command(
        session,
        &format!("sudo -S -p '' sh -c {quoted}"),
        Some(stdin_pw.as_bytes()),
    )
    .await
}

/// Opens a fresh, silent connection with `host`'s login method, a few times
/// (sshd may need a moment after a reload). `Ok` = the login works.
async fn login_works(host: &SshHost, storage: &Arc<Storage>, tries: u32) -> Result<()> {
    let mut last = None;
    for attempt in 0..tries.max(1) {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        match ssh::connect_quiet(host, Arc::clone(storage)).await {
            Ok(s) => {
                let _ = s.disconnect(Disconnect::ByApplication, "", "en").await;
                return Ok(());
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("login failed")))
}

fn step_ok(text: impl std::fmt::Display) {
    println!("\r\x1b[2K  \x1b[1;32m✓\x1b[0m {text}");
}

fn step_run(text: impl std::fmt::Display) {
    print!("  \x1b[2m…\x1b[0m {text}\r");
    let _ = io::stdout().flush();
}

fn warn(text: impl std::fmt::Display) {
    println!("\r\x1b[2K  \x1b[1;33m!\x1b[0m {text}");
}

fn bold(s: impl std::fmt::Display) -> String {
    format!("\x1b[1m{s}\x1b[0m")
}

fn cyan(s: impl std::fmt::Display) -> String {
    format!("\x1b[1;36m{s}\x1b[0m")
}

fn prompt(label: &str) -> Result<String> {
    print!("{label} ");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

/// `ssha key <name> [--lock] [-y]` (and `/key` in the interface).
pub async fn cmd_key(storage: Arc<Storage>, name: &str, lock: bool, yes: bool) -> Result<()> {
    let vault = storage.load_vault()?;
    let Some(host) = vault.find_by_name(name).cloned() else {
        bail!(t!("cli.err.no_such", name = name).into_owned());
    };
    let already_key = !host.auth.is_password();

    println!(
        "{} {}",
        cyan("[ssha]"),
        t!(
            "key.title",
            name = bold(&host.name),
            endpoint = host.endpoint_display()
        )
    );

    if already_key && !lock {
        bail!(t!(
            "key.err.already_key",
            name = host.name,
            cmd = format!("ssha key {} --lock", host.name)
        )
        .into_owned());
    }

    if lock && !yes {
        let answer = prompt(&t!("key.lock_confirm", name = host.name))?;
        if !i18n::is_yes(&answer) {
            println!("{}", t!("key.cancelled"));
            return Ok(());
        }
    }

    // 1. Log in with the current method (password, or the key for `--lock` only).
    let session = ssh::connect_and_authenticate(&host, Arc::clone(&storage)).await?;
    step_ok(t!("key.step.connected"));

    let mut key_host = host.clone();
    if !already_key {
        // 2. New ed25519 key.
        let generated = generate_ed25519(&host.name)?;
        step_ok(t!(
            "key.step.generated",
            fingerprint = &generated.fingerprint
        ));

        // 3. Public key -> authorized_keys.
        step_run(t!("key.step.installing"));
        let (code, output) = exec_remote_command(
            &session,
            &format!(
                "sh -c {}",
                shell_single_quote(&install_script(&generated.public_line))
            ),
            None,
        )
        .await?;
        if code != 0 {
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            bail!(t!("key.err.install", code = code, output = output).into_owned());
        }
        step_ok(t!("key.step.installed"));

        // 4. Real login test with the key only.
        key_host.auth = AuthMethod::Key {
            path: VAULT_KEY_LABEL.to_string(),
            passphrase: None,
            private_key: Some(generated.private_openssh.to_string()),
        };
        step_run(t!("key.step.testing"));
        if let Err(e) = login_works(&key_host, &storage, 3).await {
            let _ = exec_remote_command(
                &session,
                &format!(
                    "sh -c {}",
                    shell_single_quote(&remove_script(&generated.public_line))
                ),
                None,
            )
            .await;
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            bail!(t!("key.err.test_failed", error = format!("{e:#}")).into_owned());
        }
        step_ok(t!("key.step.tested"));

        // 5. Save the private key in the encrypted vault (replaces the saved password).
        let mut vault = storage.load_vault()?;
        let Some(idx) = vault.find_index_by_name(&host.name) else {
            bail!(t!("cli.err.no_such", name = host.name).into_owned());
        };
        vault.hosts[idx].auth = key_host.auth.clone();
        storage.save_vault(&vault)?;
        step_ok(t!("key.step.saved"));
    }

    if lock {
        lock_password_login(&session, &host, &key_host, &storage).await?;
    }

    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;

    println!(
        "\n\x1b[1;32m✓\x1b[0m {}",
        t!("key.done", name = bold(&host.name))
    );
    if !lock {
        println!(
            "  {}",
            t!(
                "key.hint_lock",
                cmd = cyan(format!("ssha key {} --lock", host.name))
            )
        );
    }
    Ok(())
}

/// Turns off password login in sshd. The key login is tested again afterwards and the change
/// is rolled back if it fails, so the machine never ends up unreachable.
async fn lock_password_login(
    session: &client::Handle<SshClientHandler>,
    original: &SshHost,
    key_host: &SshHost,
    storage: &Arc<Storage>,
) -> Result<()> {
    // The key must work before anything is changed on the server.
    login_works(key_host, storage, 1)
        .await
        .map_err(|e| anyhow!(t!("key.err.precheck", error = format!("{e:#}")).into_owned()))?;

    step_run(t!("key.step.locking"));
    let (code, output) = run_as_root(session, original, &lock_script()).await?;
    if code != 0 {
        bail!(t!("key.err.lock_failed", code = code, output = output).into_owned());
    }
    step_ok(t!("key.step.locked"));
    if output.contains("SSHA_LOCK_UNVERIFIED") {
        warn(t!("key.warn_unverified"));
    }

    // Key login must still work with a brand new connection; otherwise undo everything.
    step_run(t!("key.step.testing"));
    if let Err(e) = login_works(key_host, storage, 3).await {
        let _ = run_as_root(session, original, &unlock_script()).await;
        bail!(t!("key.err.lock_rolled_back", error = format!("{e:#}")).into_owned());
    }
    step_ok(t!("key.step.tested"));

    // With the old password, a login must now be refused.
    if original.auth.is_password() {
        if login_works(original, storage, 1).await.is_ok() {
            warn(t!("key.warn_password_still_works"));
        } else {
            step_ok(t!("key.step.password_refused"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::decode_secret_key;

    #[test]
    fn generated_key_roundtrips_and_has_clean_comment() {
        let k = generate_ed25519("mon vps'; rm -rf /").unwrap();
        assert!(k.public_line.starts_with("ssh-ed25519 "));
        assert!(k.public_line.ends_with(" ssha-mon-vps---rm--rf--"));
        assert!(!k.public_line.contains('\''));
        assert!(k.fingerprint.starts_with("SHA256:"));
        let decoded = decode_secret_key(&k.private_openssh, None).unwrap();
        assert_eq!(
            decoded
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            k.fingerprint
        );
        // Two keys are never the same.
        let k2 = generate_ed25519("x").unwrap();
        assert_ne!(k2.fingerprint, k.fingerprint);
    }

    fn run_sh(script: &str, home: &std::path::Path) -> std::process::Output {
        std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .env("HOME", home)
            .output()
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn install_script_adds_key_once_and_remove_script_removes_it() {
        let home = tempfile::tempdir().unwrap();
        let ssh_dir = home.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        let ak = ssh_dir.join("authorized_keys");
        // Existing key without a final newline must be kept intact.
        std::fs::write(&ak, "ssh-ed25519 AAAAexisting old@pc").unwrap();

        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample ssha-vps";
        assert!(run_sh(&install_script(line), home.path()).status.success());
        assert!(run_sh(&install_script(line), home.path()).status.success());
        let content = std::fs::read_to_string(&ak).unwrap();
        assert_eq!(
            content,
            format!("ssh-ed25519 AAAAexisting old@pc\n{line}\n")
        );

        assert!(run_sh(&remove_script(line), home.path()).status.success());
        let content = std::fs::read_to_string(&ak).unwrap();
        assert_eq!(content, "ssh-ed25519 AAAAexisting old@pc\n");
    }

    #[cfg(unix)]
    #[test]
    fn scripts_are_valid_posix_sh() {
        for script in [
            lock_script(),
            unlock_script(),
            install_script("ssh-ed25519 AAAA x"),
        ] {
            let out = std::process::Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "syntax error: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
