//! Parser for `distro/distro.toml` build manifest.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

pub struct DistroConfig {
    pub default_profile: String,
    pub bundle_kernel_in_initrd: bool,
    pub profiles: BTreeMap<String, Vec<String>>,
}

pub fn load_distro_config(distro_dir: &Path) -> io::Result<DistroConfig> {
    let cfg_path = distro_dir.join("distro.toml");
    let raw = fs::read_to_string(&cfg_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to read {}: {}", cfg_path.display(), e),
        )
    })?;

    let mut default_profile = String::from("desktop");
    let mut bundle_kernel = false;
    let mut profiles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut section = String::new();
    let mut collecting_modules_for: Option<String> = None;

    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some(ref prof_name) = collecting_modules_for.clone() {
            let entry = profiles.entry(prof_name.clone()).or_default();
            for item in line.trim_end_matches(']').split(',') {
                let s = item.trim().trim_matches('"').trim_matches('\'');
                if !s.is_empty() {
                    entry.push(s.to_string());
                }
            }
            if line.contains(']') {
                collecting_modules_for = None;
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }

        let Some((k, v)) = line.split_once('=') else { continue; };
        let key = k.trim();
        let val = v.trim();

        if section == "distro" {
            if key == "default_profile" {
                default_profile = val.trim_matches('"').to_string();
            } else if key == "bundle_kernel_in_initrd" {
                bundle_kernel = val == "true";
            }
        } else if let Some(prof_name) = section.strip_prefix("profiles.") {
            if key == "modules" {
                let entry = profiles.entry(prof_name.to_string()).or_default();
                let inner = val.trim_start_matches('[');
                for item in inner.trim_end_matches(']').split(',') {
                    let s = item.trim().trim_matches('"').trim_matches('\'');
                    if !s.is_empty() {
                        entry.push(s.to_string());
                    }
                }
                if !val.contains(']') {
                    collecting_modules_for = Some(prof_name.to_string());
                }
            }
        }
    }

    if profiles.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "No [profiles.*] sections found in distro.toml",
        ));
    }

    Ok(DistroConfig {
        default_profile,
        bundle_kernel_in_initrd: bundle_kernel,
        profiles,
    })
}
