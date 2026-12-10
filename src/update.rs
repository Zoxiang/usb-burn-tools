use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex as StdMutex, MutexGuard},
    time::{Duration, Instant},
};

const LATEST_URL: &str = "https://api.github.com/repos/Zoxiang/zusb-bridge/releases/latest";
const MAX_ASSET_BYTES: u64 = 128 * 1024 * 1024;
const CHECK_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheck {
    pub current: String,
    pub latest: String,
    pub update_available: bool,
    pub release_notes: String,
    pub release_url: String,
    pub asset_name: String,
    pub asset_url: String,
    pub asset_size: u64,
    pub checksum_url: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Installed {
    pub size: u64,
    pub path: String,
}

static CHECK_CACHE: StdMutex<Option<(Instant, UpdateCheck)>> = StdMutex::new(None);

fn cache() -> MutexGuard<'static, Option<(Instant, UpdateCheck)>> {
    CHECK_CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Check GitHub Releases for a newer version. Results are cached for five
/// minutes to stay well below the unauthenticated GitHub API rate limit.
pub async fn check() -> Result<UpdateCheck> {
    {
        let cache = cache();
        if let Some((checked_at, info)) = cache.as_ref() {
            if checked_at.elapsed() < CHECK_CACHE_TTL {
                return Ok(info.clone());
            }
        }
    }
    let info = check_from(LATEST_URL).await?;
    *cache() = Some((Instant::now(), info.clone()));
    Ok(info)
}

pub async fn check_from(url: &str) -> Result<UpdateCheck> {
    let release: GithubRelease = reqwest::Client::builder()
        .user_agent(format!("zusb-bridge/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let latest = release.tag_name.trim().trim_start_matches('v').to_string();
    let current = env!("CARGO_PKG_VERSION").to_string();
    let latest_version = semver::Version::parse(&latest)
        .map_err(|error| anyhow!("Invalid release tag {}: {error}", release.tag_name))?;
    let current_version = semver::Version::parse(&current)
        .map_err(|error| anyhow!("Invalid current version {current}: {error}"))?;

    let asset_name = platform_asset()?;
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == asset_name)
        .ok_or_else(|| {
            anyhow!(
                "Release {} has no prebuilt binary named {asset_name}",
                release.tag_name
            )
        })?;
    if asset.size == 0 || asset.size > MAX_ASSET_BYTES {
        bail!(
            "Release asset {asset_name} has an unexpected size ({} bytes)",
            asset.size
        );
    }
    let checksum_url = release
        .assets
        .iter()
        .find(|asset| asset.name == "SHA256SUMS")
        .map(|asset| asset.browser_download_url.clone());

    Ok(UpdateCheck {
        current,
        latest,
        update_available: latest_version > current_version,
        release_notes: release.body.unwrap_or_default(),
        release_url: release.html_url,
        asset_name: asset.name.clone(),
        asset_url: asset.browser_download_url.clone(),
        asset_size: asset.size,
        checksum_url,
    })
}

pub async fn install(info: &UpdateCheck) -> Result<Installed> {
    let client = reqwest::Client::builder()
        .user_agent(format!("zusb-bridge/{}", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(300))
        .build()?;
    let asset = download_and_verify(&client, info).await?;
    let path = replace_executable(&asset)?;
    Ok(Installed {
        size: asset.len() as u64,
        path: path.display().to_string(),
    })
}

async fn download_and_verify(client: &reqwest::Client, info: &UpdateCheck) -> Result<Vec<u8>> {
    let asset = client
        .get(&info.asset_url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    if asset.len() as u64 != info.asset_size {
        bail!(
            "Downloaded asset has an unexpected size: {} bytes (expected {})",
            asset.len(),
            info.asset_size
        );
    }

    let checksum_url = info
        .checksum_url
        .as_deref()
        .ok_or_else(|| anyhow!("Release {} does not provide SHA256SUMS; update manually", info.latest))?;
    let sums = client
        .get(checksum_url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let expected = checksum_for(&sums, &info.asset_name)?;
    let actual = hex::encode(Sha256::digest(&asset));
    if !actual.eq_ignore_ascii_case(&expected) {
        bail!("SHA-256 mismatch for {} (expected {expected}, got {actual})", info.asset_name);
    }
    Ok(asset.to_vec())
}

/// Remove a previous `.old` binary left behind by a Windows self-update.
pub fn cleanup_previous() {
    #[cfg(target_os = "windows")]
    {
        let Ok(current) = std::env::current_exe() else {
            return;
        };
        let Some(dir) = current.parent() else {
            return;
        };
        let Some(name) = current.file_name() else {
            return;
        };
        let old = dir.join(format!("{}.old", name.to_string_lossy()));
        let _ = fs::remove_file(old);
    }
}

fn platform_asset() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("zusb-bridge-linux-x86_64"),
        ("windows", "x86_64") => Ok("zusb-bridge-windows-x86_64.exe"),
        (os, arch) => bail!("No prebuilt binary for {os} {arch}"),
    }
}

fn checksum_for(sums: &str, asset_name: &str) -> Result<String> {
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(sum), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name.trim_start_matches('*') == asset_name {
            if sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(sum.to_ascii_lowercase());
            }
            bail!("Invalid SHA-256 checksum for {asset_name}");
        }
    }
    bail!("No SHA-256 checksum found for {asset_name}")
}

fn replace_executable(bytes: &[u8]) -> Result<PathBuf> {
    let current = std::env::current_exe()?;
    replace_executable_at(bytes, &current)
}

fn replace_executable_at(bytes: &[u8], current: &Path) -> Result<PathBuf> {
    let dir = current
        .parent()
        .ok_or_else(|| anyhow!("Cannot determine the executable directory"))?;
    let file_name = current
        .file_name()
        .ok_or_else(|| anyhow!("Cannot determine the executable name"))?
        .to_string_lossy()
        .to_string();
    let temp = dir.join(format!(".{file_name}.update"));
    fs::write(&temp, bytes)
        .map_err(|error| anyhow!("Cannot write {}: {error}", temp.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&temp, current)
            .map_err(|error| anyhow!("Cannot replace {}: {error}", current.display()))?;
    }

    #[cfg(windows)]
    {
        let old = dir.join(format!("{file_name}.old"));
        let _ = fs::remove_file(&old);
        fs::rename(current, &old)
            .map_err(|error| anyhow!("Cannot move the running executable aside: {error}"))?;
        if let Err(error) = fs::rename(&temp, current) {
            let _ = fs::rename(&old, current);
            return Err(anyhow!("Cannot install the update: {error}"));
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = fs::rename(&temp, current)?;
    }

    Ok(current.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_executable_at_replaces_file() {
        let dir = std::env::temp_dir().join(format!("zusb-update-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let current = dir.join("zusb-bridge-test");
        fs::write(&current, b"old").unwrap();
        let path = replace_executable_at(b"new", &current).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksum_matches_asset_name() {
        let hash = "a".repeat(64);
        let other = "b".repeat(64);
        let sums = format!("{hash}  zusb-bridge-linux-x86_64\n{other}  other.exe\n");
        assert_eq!(
            checksum_for(&sums, "zusb-bridge-linux-x86_64").unwrap(),
            hash
        );
    }

    #[test]
    fn checksum_ignores_other_assets() {
        let sums = "abc123  zusb-bridge-linux-x86_64\n";
        assert!(checksum_for(sums, "zusb-bridge-windows-x86_64.exe").is_err());
    }

    #[test]
    fn checksum_rejects_malformed_hash() {
        let sums = "zzzz  zusb-bridge-linux-x86_64\n";
        assert!(checksum_for(sums, "zusb-bridge-linux-x86_64").is_err());
    }

    async fn latest_release() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({
            "tag_name": "v9.9.9",
            "body": "test release notes",
            "html_url": "https://example.com/release",
            "assets": [
                {
                    "name": platform_asset().unwrap(),
                    "browser_download_url": "http://127.0.0.1/asset",
                    "size": 123
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "http://127.0.0.1/sums",
                    "size": 456
                }
            ]
        }))
    }

    fn sample_update(url: String, size: u64, checksum_url: Option<String>) -> UpdateCheck {
        UpdateCheck {
            current: "1.0.0".into(),
            latest: "9.9.9".into(),
            update_available: true,
            release_notes: String::new(),
            release_url: String::new(),
            asset_name: platform_asset().unwrap().into(),
            asset_url: url,
            asset_size: size,
            checksum_url,
        }
    }

    #[tokio::test]
    async fn download_and_verify_checks_sha256() {
        let payload = "test binary".to_string();
        let hash = hex::encode(Sha256::digest(payload.as_bytes()));
        let sums = format!("{hash}  {}\n", platform_asset().unwrap());

        let app = axum::Router::new()
            .route(
                "/asset",
                axum::routing::get({
                    let payload = payload.clone();
                    move || {
                        let payload = payload.clone();
                        async move { payload }
                    }
                }),
            )
            .route(
                "/sums",
                axum::routing::get({
                    let sums = sums.clone();
                    move || {
                        let sums = sums.clone();
                        async move { sums }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let info = sample_update(
            format!("http://{address}/asset"),
            payload.len() as u64,
            Some(format!("http://{address}/sums")),
        );
        let client = reqwest::Client::new();
        let verified = download_and_verify(&client, &info).await.unwrap();
        assert_eq!(verified, payload.as_bytes());
    }

    #[tokio::test]
    async fn download_and_verify_rejects_bad_checksum() {
        let payload = "test binary".to_string();
        let bad_hash = "0".repeat(64);
        let sums = format!("{bad_hash}  {}\n", platform_asset().unwrap());

        let app = axum::Router::new()
            .route(
                "/asset",
                axum::routing::get({
                    let payload = payload.clone();
                    move || {
                        let payload = payload.clone();
                        async move { payload }
                    }
                }),
            )
            .route(
                "/sums",
                axum::routing::get({
                    let sums = sums.clone();
                    move || {
                        let sums = sums.clone();
                        async move { sums }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let info = sample_update(
            format!("http://{address}/asset"),
            payload.len() as u64,
            Some(format!("http://{address}/sums")),
        );
        let client = reqwest::Client::new();
        assert!(download_and_verify(&client, &info).await.is_err());
    }

    #[tokio::test]
    async fn check_from_parses_release() {
        let app = axum::Router::new().route("/latest", axum::routing::get(latest_release));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let info = check_from(&format!("http://{address}/latest")).await.unwrap();
        assert_eq!(info.latest, "9.9.9");
        assert!(info.update_available);
        assert_eq!(info.release_notes, "test release notes");
        assert_eq!(info.asset_name, platform_asset().unwrap());
        assert!(info.checksum_url.is_some());
    }
}
