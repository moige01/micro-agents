//! Apple `com.apple.security.virtualization` entitlements plist generator and code-sign preflight.

use std::path::Path;

use crate::VzHelperError;

/// Apple entitlement key required to instantiate `VZVirtualMachine` on macOS.
pub const VIRTUALIZATION_ENTITLEMENT: &str = "com.apple.security.virtualization";

/// Generates a valid Apple XML Property List granting `com.apple.security.virtualization`.
#[must_use]
pub fn generate_entitlements_plist() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>{VIRTUALIZATION_ENTITLEMENT}</key>\n\
         \t<true/>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// Parses XML plist output (such as from `codesign -d --entitlements :-`) and returns `true`
/// if and only if `com.apple.security.virtualization` is granted (`<true/>`).
#[must_use]
pub fn parse_entitlements_has_virtualization(plist_xml: &str) -> bool {
    let key_tag = format!("<key>{VIRTUALIZATION_ENTITLEMENT}</key>");
    let Some(pos) = plist_xml.find(&key_tag) else {
        return false;
    };
    let rest = plist_xml[pos + key_tag.len()..].trim_start();
    rest.starts_with("<true/>") || rest.starts_with("<true />")
}

/// Formats an actionable `codesign` command for signing `micro-agents-vz-helper` on macOS.
#[must_use]
pub fn format_codesign_remediation(binary_path: &Path, entitlements_path: &Path) -> String {
    format!(
        "codesign --force --sign - --entitlements '{}' '{}'",
        entitlements_path.display(),
        binary_path.display()
    )
}

/// Verifies that `binary_path` is code-signed with `com.apple.security.virtualization` on macOS.
///
/// # Errors
///
/// Returns [`VzHelperError`] when `codesign` fails, the entitlement is missing, or the host OS
/// is not macOS.
pub fn verify_codesign_entitlements(binary_path: &Path) -> Result<(), VzHelperError> {
    #[cfg(target_os = "macos")]
    {
        use std::path::PathBuf;
        use std::process::Command;

        if !binary_path.is_file() {
            return Err(VzHelperError::entitlement(format!(
                "micro-agents-vz-helper binary not found at '{}'",
                binary_path.display()
            )));
        }

        let output = Command::new("codesign")
            .args(["-d", "--entitlements", ":-"])
            .arg(binary_path)
            .output()
            .map_err(|err| {
                VzHelperError::entitlement(format!(
                    "failed running `codesign` on '{}': {err}",
                    binary_path.display()
                ))
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success()
            && (parse_entitlements_has_virtualization(&stdout)
                || parse_entitlements_has_virtualization(&stderr))
        {
            return Ok(());
        }

        let remediation =
            format_codesign_remediation(binary_path, &PathBuf::from("vz-helper.entitlements"));
        Err(VzHelperError::entitlement(format!(
            "binary '{}' is missing Apple entitlement '{VIRTUALIZATION_ENTITLEMENT}'; \
             generate the plist via `micro-agents-vz-helper --print-entitlements > vz-helper.entitlements` \
             and sign it with: {remediation}",
            binary_path.display()
        )))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = binary_path;
        Err(VzHelperError::unsupported(
            "Apple codesign virtualization entitlement checks require macOS",
        ))
    }
}
