use hex::FromHex;
use rivet_attestation::Tpm2;
use rivet_device::{Challenges, Enrollment, Scope};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    audience: String,
    devices: Vec<Device>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    tenant: String,
    device: String,
    public_key: String,
    allow_launch: bool,
    profile: String,
    #[serde(default)]
    attestation: Attestation,
}

#[derive(Default, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Attestation {
    #[default]
    #[serde(skip)]
    Omitted,
    #[serde(rename = "tpm2")]
    Tpm2 {
        ak: String,
        pcr0: String,
        pcr7: String,
    },
}

pub(super) struct Approval {
    pub enrollment: Enrollment,
    pub allow_launch: bool,
    pub profile: String,
    pub attestation: Option<Tpm2>,
}

pub(super) struct Snapshot {
    source: Vec<u8>,
    pub devices: HashMap<(String, String), Approval>,
    pub challenges: Challenges,
}

impl Snapshot {
    fn parse(source: Vec<u8>) -> Option<Self> {
        let policy: Policy = serde_json::from_slice(&source).ok()?;
        let mut devices = HashMap::new();
        if policy.devices.is_empty() {
            Scope::new(&policy.audience, "_", "_", "launch").ok()?;
        }
        for row in policy.devices {
            let scope = Scope::new(&policy.audience, &row.tenant, &row.device, "launch").ok()?;
            let key = <[u8; 65]>::from_hex(&row.public_key).ok()?;
            let attestation = match row.attestation {
                Attestation::Omitted => None,
                Attestation::Tpm2 { ak, pcr0, pcr7 } => {
                    let ak = <[u8; 65]>::from_hex(ak).ok()?;
                    if ak == key {
                        return None;
                    }
                    let pcr0 = <[u8; 32]>::from_hex(pcr0).ok()?;
                    let pcr7 = <[u8; 32]>::from_hex(pcr7).ok()?;
                    Some(Tpm2::new(&ak, &pcr0, &pcr7).ok()?)
                }
            };
            let approval = Approval {
                enrollment: Enrollment::new(scope, &key).ok()?,
                allow_launch: row.allow_launch,
                profile: row.profile,
                attestation,
            };
            if devices.insert((row.tenant, row.device), approval).is_some() {
                return None;
            }
        }
        Some(Self {
            source,
            devices,
            challenges: Challenges::default(),
        })
    }
}

pub(super) struct Gate {
    path: PathBuf,
    active: Option<Snapshot>,
}

impl Gate {
    pub fn new(path: PathBuf) -> Self {
        Self { path, active: None }
    }

    pub fn current(&mut self) -> Option<&mut Snapshot> {
        let Some(bytes) = read_policy(&self.path) else {
            self.active = None;
            return None;
        };
        if self.active.as_ref().is_none_or(|s| s.source != bytes) {
            // Replacing the snapshot also invalidates every pending proof.
            self.active = Snapshot::parse(bytes);
        }
        self.active.as_mut()
    }
}

fn read_policy(path: &Path) -> Option<Vec<u8>> {
    let meta = path.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_BYTES).then_some(bytes)
}
