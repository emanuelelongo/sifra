use crate::model::{password_strength_level, Entry, FieldKind};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

const DAY: i64 = 86_400;
const HEADER: &[u8] = b"SIFRA-AUDIT\x01";

pub struct Source<'a> {
    pub id: &'a str,
    pub enabled: bool,
    pub rescan: bool,
    pub entries: &'a [Entry],
}

#[derive(Clone, Default, Serialize, PartialEq, Eq)]
pub struct Report {
    pub weak: Vec<Location>,
    pub reused_groups: Vec<Vec<Location>>,
    pub compromised: Vec<Location>,
    pub pending: Vec<String>,
    pub failed: Vec<String>,
}

#[derive(Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub vault: String,
    pub entry: String,
    pub fields: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct CheckedVault {
    last_scan: i64,
    passwords: BTreeMap<String, bool>,
    remaining: BTreeSet<String>,
}

impl CheckedVault {
    fn schedule(&mut self, hashes: &BTreeSet<String>, now: i64, busy: bool, rescan: bool) -> bool {
        let previous = self.passwords.len() + self.remaining.len();
        self.passwords.retain(|hash, _| hashes.contains(hash));
        self.remaining.retain(|hash| hashes.contains(hash));
        let due = self.last_scan == 0 || now.saturating_sub(self.last_scan) >= DAY;
        if rescan || (due && !busy && self.remaining.is_empty()) {
            self.last_scan = now;
            self.remaining.clone_from(hashes);
            return true;
        }
        previous != self.passwords.len() + self.remaining.len()
    }
}

struct Job {
    vault: String,
    stop: Arc<AtomicBool>,
    answers: mpsc::Receiver<(String, Option<bool>)>,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct Audit {
    path: Option<PathBuf>,
    checked: BTreeMap<String, CheckedVault>,
    job: Option<Job>,
    dirty: bool,
    retry_at: BTreeMap<String, i64>,
}

impl Audit {
    pub fn update(
        &mut self,
        sources: &[Source<'_>],
        path: &Path,
        key: &[u8; 32],
        now: i64,
    ) -> Result<Report, String> {
        if self.path.as_deref() != Some(path) {
            let (checked, reset) = match std::fs::read(path) {
                Ok(bytes) => {
                    let checked = bytes.starts_with(HEADER)
                        .then(|| crate::vault_file::decrypt(&bytes, HEADER.len(), key).ok()).flatten()
                        .and_then(|plain| serde_json::from_slice(&plain).ok());
                    let reset = checked.is_none();
                    (checked.unwrap_or_default(), reset)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (BTreeMap::new(), false),
                Err(_) => return Err("Could not read the password audit cache.".into()),
            };
            *self = Self { path: Some(path.to_owned()), checked, dirty: reset, ..Self::default() };
        }

        if self.job.as_ref().is_some_and(|job| !sources.iter().any(|source| source.enabled && source.id == job.vault)) {
            self.collect(now);
            self.job = None;
        }
        for source in sources.iter().filter(|source| !source.enabled) {
            if let Some(vault) = self.checked.get_mut(source.id) {
                self.dirty |= !vault.passwords.is_empty() || !vault.remaining.is_empty();
                vault.passwords.clear();
                vault.remaining.clear();
            }
        }
        self.collect(now);
        let priority = sources.iter().find(|source| source.enabled && source.rescan).map(|source| source.id);
        if priority.is_some() {
            self.job = None;
        }

        let mut report = Report::default();
        let mut reuse = HashMap::<&str, BTreeMap<(&str, &str), Vec<&str>>>::new();
        for source in sources {
            let mut hashes = BTreeSet::new();
            for entry in source.entries {
                let mut weak = Vec::new();
                let mut compromised = Vec::new();
                for field in entry.all_fields().filter(|f| f.kind == FieldKind::Password && !f.value.is_empty()) {
                    if password_strength_level(&field.value) == 1 { weak.push(field.id.clone()); }
                    reuse.entry(&field.value).or_default().entry((source.id, &entry.id)).or_default().push(&field.id);
                    if source.enabled {
                        let hash = format!("{:X}", Sha1::digest(field.value.as_bytes()));
                        if self.checked.get(source.id).and_then(|vault| vault.passwords.get(&hash)) == Some(&true) {
                            compromised.push(field.id.clone());
                        }
                        hashes.insert(hash);
                    }
                }
                let location = |fields: Vec<String>| Location { vault: source.id.into(), entry: entry.id.clone(), fields };
                if !weak.is_empty() { report.weak.push(location(weak)); }
                if !compromised.is_empty() { report.compromised.push(location(compromised)); }
            }
            if !source.enabled {
                continue;
            }

            let checked = self.checked.entry(source.id.into()).or_default();
            let busy = self.job.as_ref().is_some_and(|job| job.vault == source.id);
            self.dirty |= checked.schedule(&hashes, now, busy, source.rescan);
            if source.rescan {
                self.retry_at.remove(source.id);
            }

            let waiting_to_retry = self.retry_at.get(source.id).is_some_and(|retry| now < *retry);
            if !checked.remaining.is_empty() || busy {
                if waiting_to_retry {
                    report.failed.push(source.id.into());
                } else {
                    report.pending.push(source.id.into());
                    if self.job.is_none() && priority.is_none_or(|id| id == source.id) {
                        let targets = checked.remaining.iter().cloned().collect();
                        self.persist(path, key)?;
                        self.job = Some(start(source.id.into(), targets));
                    }
                }
            }
        }

        let groups: BTreeSet<Vec<Location>> = reuse.into_values()
            .filter(|entries| entries.values().map(Vec::len).sum::<usize>() > 1)
            .map(|entries| entries.into_iter().map(|((vault, entry), fields)| Location {
                vault: vault.into(),
                entry: entry.into(),
                fields: fields.into_iter().map(str::to_owned).collect(),
            }).collect())
            .collect();
        report.reused_groups = groups.into_iter().collect();
        self.persist(path, key)?;
        Ok(report)
    }

    pub fn pause(&mut self, key: &[u8; 32], now: i64) -> Result<(), String> {
        self.collect(now);
        self.job = None;
        if let Some(path) = self.path.clone() { self.persist(&path, key)?; }
        Ok(())
    }

    fn collect(&mut self, now: i64) {
        let Some(job) = &self.job else { return };
        loop {
            match job.answers.try_recv() {
                Ok((hash, Some(found))) => {
                    if let Some(vault) = self.checked.get_mut(&job.vault) {
                        if vault.remaining.remove(&hash) {
                            vault.passwords.insert(hash, found);
                            if vault.remaining.is_empty() { vault.last_scan = now; }
                            self.dirty = true;
                        }
                    }
                }
                Ok((_, None)) => { self.retry_at.insert(job.vault.clone(), now.saturating_add(60)); }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.job = None;
                    break;
                }
            }
        }
    }

    fn persist(&mut self, path: &Path, key: &[u8; 32]) -> Result<(), String> {
        if self.dirty {
            let data = Zeroizing::new(serde_json::to_vec(&self.checked).map_err(|_| "Could not encode the password audit.")?);
            let sealed = crate::vault_file::encrypt(HEADER.to_vec(), key, &data)?;
            crate::password_audit_write(path, &sealed)?;
            self.dirty = false;
        }
        Ok(())
    }
}

fn start(vault: String, targets: Vec<String>) -> Job {
    let mut ranges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for hash in targets {
        ranges.entry(hash[..5].into()).or_default().push(hash);
    }
    let (sender, answers) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let cancelled = stop.clone();
    std::thread::spawn(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(8)))
            .build().into();
        for (prefix, group) in ranges {
            if cancelled.load(Ordering::Relaxed) { return; }
            let result = fetch(&agent, &prefix);
            for hash in group {
                if cancelled.load(Ordering::Relaxed) { return; }
                let found = result.as_ref().map(|hits| hits.contains(&hash[5..]));
                if sender.send((hash, found)).is_err() { return; }
            }
        }
    });
    Job { vault, stop, answers }
}

fn fetch(agent: &ureq::Agent, prefix: &str) -> Option<BTreeSet<String>> {
    let mut response = agent.get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .header("Add-Padding", "true")
        .header("User-Agent", "Sifra Password Audit")
        .call().ok()?;
    if response.status().as_u16() != 200 { return None; }
    let mut text = String::new();
    response.body_mut().as_reader().take(262_145).read_to_string(&mut text).ok()?;
    (text.len() <= 262_144).then_some(())?;
    parse_range(&text)
}

fn parse_range(text: &str) -> Option<BTreeSet<String>> {
    let mut hits = BTreeSet::new();
    let mut lines = text.lines().peekable();
    lines.peek()?;
    for line in lines {
        let (suffix, count) = line.split_once(':')?;
        if suffix.len() != 35 || !suffix.bytes().all(|c| c.is_ascii_hexdigit()) { return None; }
        if count.parse::<u64>().ok()? > 0 { hits.insert(suffix.to_ascii_uppercase()); }
    }
    Some(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Field;

    #[test]
    fn padded_ranges_match_only_positive_counts() {
        let suffix = "A".repeat(35);
        let padded = "B".repeat(35);
        let hits = parse_range(&format!("{suffix}:3\r\n{padded}:0\r\n")).unwrap();
        assert_eq!(hits, BTreeSet::from([suffix]));
        assert!(parse_range("unexpected response").is_none());
    }

    #[test]
    fn daily_scan_resumes_unchecked_ranges_and_ignores_edits_until_the_next_scan() {
        let first = "A".repeat(40);
        let second = "B".repeat(40);
        let edited = "C".repeat(40);
        let mut vault = CheckedVault::default();
        assert!(vault.schedule(&BTreeSet::from([first.clone(), second.clone()]), DAY, false, false));
        vault.remaining.remove(&first);
        vault.passwords.insert(first.clone(), false);
        let cache = serde_json::to_string(&vault).unwrap();
        let mut resumed: CheckedVault = serde_json::from_str(&cache).unwrap();
        let current = BTreeSet::from([first.clone(), second.clone(), edited]);
        assert!(!resumed.schedule(&current, DAY + 1, false, false));
        assert_eq!(resumed.remaining, BTreeSet::from([second]));
        assert_eq!(resumed.passwords.get(&first), Some(&false));
        assert!(!resumed.schedule(&current, DAY * 2, false, false));
        assert_eq!(resumed.remaining.len(), 1);
        resumed.remaining.clear();
        resumed.last_scan = DAY * 2;
        assert!(!resumed.schedule(&current, DAY * 3 - 1, false, false));
        assert!(resumed.schedule(&current, DAY * 3, false, false));
        assert_eq!(resumed.remaining, current);
    }

    #[test]
    fn reenable_restarts_a_compromised_password_check_on_the_same_day() {
        let hashes = BTreeSet::from(["original hash".into(), "edited hash".into()]);
        let mut vault = CheckedVault { last_scan: DAY, ..Default::default() };
        assert!(!vault.schedule(&hashes, DAY + 1, false, false));
        assert!(vault.schedule(&hashes, DAY + 1, false, true));
        assert_eq!(vault.remaining, hashes);
        assert_eq!(vault.last_scan, DAY + 1);
    }

    #[test]
    fn offline_audit_finds_weak_and_repeated_secrets_across_vaults() {
        let mut first = Entry::blank();
        first.sections[0].fields.push(Field::new("Custom", "abc", FieldKind::Password));
        first.sections[0].fields.push(Field::new("OTP", "ignored", FieldKind::OneTimeCode));
        let mut second = Entry::blank();
        let weak = Field::new("Password", "abc", FieldKind::Password);
        let other = Field::new("Other", "k4m!V73pax94", FieldKind::Password);
        let weak_field = weak.id.clone();
        let other_field = other.id.clone();
        second.sections[0].fields.extend([weak, other]);
        let mut third = Entry::blank();
        third.sections[0].fields.push(Field::new("Password", "k4m!V73pax94", FieldKind::Password));
        third.sections[0].fields.push(Field::new("PIN", "abc", FieldKind::Secret));
        let first_id = first.id.clone();
        let second_id = second.id.clone();
        let third_id = third.id.clone();
        let sources = [
            Source { id: "one", enabled: false, rescan: false, entries: std::slice::from_ref(&first) },
            Source { id: "two", enabled: false, rescan: false, entries: &[second, third] },
        ];
        let path = std::env::temp_dir().join(crate::model::new_id("audit-test"));
        let report = Audit::default().update(&sources, &path, &[0; 32], DAY).unwrap();
        assert_eq!(report.weak.len(), 2);
        let groups: Vec<Vec<_>> = report.reused_groups.iter()
            .map(|group| group.iter().map(|item| item.entry.as_str()).collect()).collect();
        let mut second_group = vec![second_id.as_str(), third_id.as_str()];
        second_group.sort_unstable();
        assert_eq!(groups, vec![vec![first_id.as_str(), second_id.as_str()], second_group]);
        assert_eq!(report.weak.iter().find(|item| item.entry == second_id).unwrap().fields, [weak_field]);
        assert_eq!(report.reused_groups[1].iter().find(|item| item.entry == second_id).unwrap().fields, [other_field]);
        assert!(report.compromised.is_empty());
        assert!(!path.exists());
    }
}
