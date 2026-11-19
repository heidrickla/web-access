//! The service's log: one file per UTC day beside the config, the newest `keep` kept, each at
//! most `LOG_DAY_MAX_BYTES` and two notes.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The most one day's file takes, 32 MiB, besides the two notes about lines left out. Several
/// lines are caused by senders nobody has authenticated (a connection over the limit, a sign-in
/// the directory could not decide), so a day's lines are held to this and the rest counted; the
/// log's disk is `keep` days of it.
pub const LOG_DAY_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// The longest note about lines left out, 256 bytes: the text below with a file name, two counts
/// of 20 digits and the limit.
#[cfg(test)]
pub const LOG_NOTE_MAX_BYTES: usize = 256;

/// The day's file and what it took.
struct Day {
    day: i64,
    file: File,
    /// Bytes in the file, those written before this process opened it included.
    written: u64,
    /// Lines and their bytes left out once the file was full.
    dropped: (u64, u64),
}

pub struct DailyLog {
    dir: PathBuf,
    stem: String,
    keep: usize,
    open: Mutex<Option<Day>>,
}

impl DailyLog {
    /// Files are `<dir>/<stem>-<yyyy>-<mm>-<dd>.log`.
    pub fn new(dir: &Path, stem: &str, keep: usize) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.to_owned(),
            stem: stem.to_owned(),
            keep,
            open: Mutex::new(None),
        })
    }

    fn name_for(&self, day: i64) -> String {
        let (y, m, d, ..) = crate::migrate::utc_parts(day * 86_400);
        format!("{}-{y:04}-{m:02}-{d:02}.log", self.stem)
    }

    /// Today's file, for the first log line.
    pub fn current_path(&self) -> PathBuf {
        self.dir
            .join(self.name_for(crate::store::now().div_euclid(86_400)))
    }

    fn write_at(&self, now: i64, buf: &[u8]) -> io::Result<()> {
        let day = now.div_euclid(86_400);
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if open.as_ref().is_none_or(|d| d.day != day) {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join(self.name_for(day)))?;
            let written = file.metadata().map_or(0, |m| m.len());
            let before = open.replace(Day {
                day,
                file,
                written,
                dropped: (0, 0),
            });
            self.prune();
            // What the day before left out opens the new day's file.
            if let (Some(before), Some(today)) = (before, open.as_mut()) {
                let (lines, bytes) = before.dropped;
                if lines > 0 {
                    let note = format!(
                        "{lines} log lines, {bytes} bytes, were left out of {}: past its {} \
                         bytes\n",
                        self.name_for(before.day),
                        LOG_DAY_MAX_BYTES
                    );
                    today.file.write_all(note.as_bytes())?;
                }
            }
        }
        let Some(today) = open.as_mut() else {
            return Ok(());
        };
        let len = buf.len() as u64;
        if today.written + len <= LOG_DAY_MAX_BYTES {
            today.written += len;
            return today.file.write_all(buf);
        }
        // Past the day's bytes: counted, and said once in the file it would have gone to.
        if today.dropped.0 == 0 {
            let note = format!(
                "log lines past this file's {LOG_DAY_MAX_BYTES} bytes are left out until the \
                 UTC day ends, and counted at the top of the next day's file\n"
            );
            today.file.write_all(note.as_bytes())?;
        }
        today.dropped.0 += 1;
        today.dropped.1 += len;
        Ok(())
    }

    /// Dated files beyond the newest `keep` go. Other files in the directory are never touched.
    fn prune(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let prefix = format!("{}-", self.stem);
        let mut dated: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix(&prefix))
                    .and_then(|rest| rest.strip_suffix(".log"))
                    .is_some_and(is_date)
            })
            .collect();
        dated.sort();
        let excess = dated.len().saturating_sub(self.keep);
        for old in &dated[..excess] {
            let _ = std::fs::remove_file(old);
        }
    }
}

/// `yyyy-mm-dd`, digits in place.
fn is_date(s: &str) -> bool {
    s.len() == 10
        && s.char_indices().all(|(i, c)| match i {
            4 | 7 => c == '-',
            _ => c.is_ascii_digit(),
        })
}

/// What `tracing_subscriber` writes one event through.
pub struct Writer(pub Arc<DailyLog>);

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_at(crate::store::now(), buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_day_opens_a_new_file_and_only_the_newest_are_kept() {
        let dir = std::env::temp_dir().join(format!(
            "web-access-logs-{}",
            &crate::auth::random_token()[..12]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // Not ours: an undated log from an earlier version, and a lookalike name.
        std::fs::write(dir.join("web-access-proxy.log"), "old").unwrap();
        std::fs::write(dir.join("web-access-proxy-notes.log"), "mine").unwrap();
        let log = DailyLog::new(&dir, "web-access-proxy", 3);
        let day = 86_400;
        let start = 20_000 * day;
        for n in 0..5 {
            log.write_at(start + n * day + 5, format!("line {n}\n").as_bytes())
                .unwrap();
            log.write_at(start + n * day + 6, b"more\n").unwrap();
        }
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let newest = log.name_for(start / day + 4);
        assert_eq!(names.len(), 5, "{names:?}");
        assert!(names.contains(&"web-access-proxy.log".to_owned()));
        assert!(names.contains(&"web-access-proxy-notes.log".to_owned()));
        assert_eq!(
            std::fs::read_to_string(dir.join(&newest)).unwrap(),
            "line 4\nmore\n"
        );
        assert!(!names.contains(&log.name_for(start / day + 1)));
    }

    /// A day's file takes `LOG_DAY_MAX_BYTES` and the two notes, whatever is logged, those
    /// written before a restart included; the next day's file opens with the count of what was
    /// left out.
    #[test]
    fn a_days_file_holds_at_most_its_bytes_and_the_rest_are_counted() {
        let dir = std::env::temp_dir().join(format!(
            "web-access-logs-{}",
            &crate::auth::random_token()[..12]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let day = 86_400;
        let start = 20_000 * day;
        let line = vec![b'x'; 1023]
            .into_iter()
            .chain(Some(b'\n'))
            .collect::<Vec<u8>>();
        let lines = LOG_DAY_MAX_BYTES as usize / line.len();
        let first = DailyLog::new(&dir, "web-access-proxy", 3);
        for _ in 0..lines / 2 {
            first.write_at(start, &line).unwrap();
        }
        drop(first);
        // A restart the same day counts what is already in the file.
        let log = DailyLog::new(&dir, "web-access-proxy", 3);
        for _ in 0..lines {
            log.write_at(start + 1, &line).unwrap();
        }
        let today = dir.join(log.name_for(start / day));
        let size = std::fs::metadata(&today).unwrap().len();
        println!(
            "{} lines of {} bytes logged in a day: the file holds {size}",
            lines / 2 + lines,
            line.len()
        );
        assert!(
            size <= LOG_DAY_MAX_BYTES + LOG_NOTE_MAX_BYTES as u64,
            "{size}"
        );
        assert!(size >= LOG_DAY_MAX_BYTES - line.len() as u64, "{size}");
        log.write_at(start + day, b"the next day\n").unwrap();
        let next = std::fs::read_to_string(dir.join(log.name_for(start / day + 1))).unwrap();
        let note = next.lines().next().unwrap();
        println!("{note}");
        assert!(note.len() < LOG_NOTE_MAX_BYTES, "{note}");
        assert!(
            note.starts_with(&format!(
                "{} log lines, {} bytes,",
                lines / 2,
                lines / 2 * line.len()
            )),
            "{note}"
        );
        assert!(next.ends_with("the next day\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
