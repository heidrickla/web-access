//! Setup's questions, answered by a person or by an answers file.
//!
//! Every question has a key. In an answers file the key holds the answer, and a question the file
//! leaves out takes its default. A secret's key ends in `_file` and names a file that holds it, so
//! no secret is written into the answers.

use super::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub trait Ui {
    fn say(&mut self, text: &str);
    /// One line; None when input ended.
    fn line(&mut self, prompt: &str) -> Result<Option<String>>;
    /// One line, not shown.
    fn secret(&mut self, prompt: &str) -> Result<String>;
}

pub struct Console;

impl Ui for Console {
    fn say(&mut self, text: &str) {
        println!("{}", folded(text));
    }

    fn line(&mut self, prompt: &str) -> Result<Option<String>> {
        crate::prompt::read(prompt).map_err(|e| format!("cannot read an answer: {e}"))
    }

    fn secret(&mut self, prompt: &str) -> Result<String> {
        crate::prompt::secret(prompt).map_err(|e| format!("cannot read an answer: {e}"))
    }
}

pub struct Question<'a> {
    pub key: &'static str,
    pub ask: &'a str,
    /// One sentence on what the answer changes.
    pub help: &'a str,
    /// What Enter answers.
    pub default: &'a str,
    /// Whether no answer is an answer: the parser is then given an empty one.
    pub optional: bool,
}

struct Answers {
    path: PathBuf,
    values: BTreeMap<String, String>,
    asked: BTreeSet<String>,
}

pub struct Asker<'a> {
    pub ui: &'a mut dyn Ui,
    answers: Option<Answers>,
}

impl<'a> Asker<'a> {
    pub fn new(ui: &'a mut dyn Ui, answers: Option<&Path>) -> Result<Self> {
        let answers = answers.map(read_answers).transpose()?;
        Ok(Self { ui, answers })
    }

    /// Whether a person is answering.
    pub fn person(&self) -> bool {
        self.answers.is_none()
    }

    /// Whether the answers file has this key.
    pub fn given(&self, key: &str) -> bool {
        let answers = self.answers.as_ref();
        answers.is_some_and(|a| a.values.contains_key(key))
    }

    /// Asks until `parse` accepts the answer. What an answers file holds is refused instead.
    pub fn ask<T>(&mut self, q: Question<'_>, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
        if let Some(a) = &mut self.answers {
            a.asked.insert(q.key.to_owned());
            let given = a.values.get(q.key).map_or(q.default, String::as_str);
            if given.is_empty() && !q.optional {
                return Err(format!(
                    "{} needs `{}` ({})",
                    a.path.display(),
                    q.key,
                    q.ask
                ));
            }
            return parse(given).map_err(|e| format!("{}: {}: {e}", a.path.display(), q.key));
        }
        if !q.help.is_empty() {
            self.ui.say(&format!("\n{}", q.help));
        }
        let hint = match (q.default, q.optional) {
            ("", true) => " (Enter for none)".to_owned(),
            ("", false) => String::new(),
            (d, _) => format!(" [{d}]"),
        };
        loop {
            let typed = self
                .ui
                .line(&format!("{}{hint}: ", q.ask))?
                .ok_or("input ended before the questions were answered; nothing was changed")?;
            let typed = typed.trim();
            let answer = if typed.is_empty() { q.default } else { typed };
            if answer.is_empty() && !q.optional {
                continue;
            }
            match parse(answer) {
                Ok(v) => return Ok(v),
                Err(why) => self.ui.say(&why),
            }
        }
    }

    /// One of `options`, each a value for the answers file and the text a person reads.
    pub fn choose(
        &mut self,
        key: &'static str,
        help: &str,
        options: &[(&'static str, String)],
        default: &str,
    ) -> Result<&'static str> {
        let place = |v: &str| options.iter().position(|(value, _)| *value == v);
        let words = options
            .iter()
            .map(|(v, _)| *v)
            .collect::<Vec<_>>()
            .join(", ");
        let mut text = help.to_owned();
        for (i, (_, shown)) in options.iter().enumerate() {
            text.push_str(&format!("\n  {}  {shown}", i + 1));
        }
        let person = self.person();
        let number = (place(default).unwrap_or(0) + 1).to_string();
        let q = Question {
            key,
            ask: "Choose",
            help: &text,
            default: if person { &number } else { default },
            optional: false,
        };
        self.ask(q, |a| {
            let at = if person {
                a.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
            } else {
                place(a)
            };
            at.and_then(|i| options.get(i))
                .map(|(value, _)| *value)
                .ok_or_else(|| match person {
                    true => format!("Choose a number from 1 to {}.", options.len()),
                    false => format!("must be one of {words}"),
                })
        })
    }

    /// A secret: typed, or read from the file the answers name under `<key>_file`. None when it
    /// was left out.
    pub fn secret(&mut self, key: &str, ask: &str, help: &str) -> Result<Option<String>> {
        if let Some(a) = &mut self.answers {
            let key = format!("{key}_file");
            let file = a.values.get(&key).cloned();
            a.asked.insert(key.clone());
            let Some(file) = file else { return Ok(None) };
            // The text is not repeated: it may be the secret itself.
            if !Path::new(&file).is_absolute() {
                return Err(format!(
                    "{}: {key} must be the full path of a file that holds the secret, never the secret itself",
                    a.path.display()
                ));
            }
            #[cfg(unix)]
            if let Ok(facts) = std::fs::metadata(&file) {
                if std::os::unix::fs::PermissionsExt::mode(&facts.permissions()) & 0o077 != 0 {
                    return Err(format!(
                        "{file} can be read by others on this computer: chmod 600 {file}"
                    ));
                }
            }
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("reading {file}: {e}"))?;
            return Ok(Some(text.trim_end_matches(['\r', '\n']).to_owned()));
        }
        if !help.is_empty() {
            self.ui.say(&format!("\n{help}"));
        }
        Ok(Some(self.ui.secret(&format!("{ask}: "))?).filter(|s| !s.is_empty()))
    }

    /// A new password or passphrase, typed twice and strong enough.
    pub fn new_secret(
        &mut self,
        key: &str,
        ask: &str,
        help: &str,
        optional: bool,
    ) -> Result<Option<String>> {
        let mut help = help;
        loop {
            let given = self.secret(key, ask, help)?;
            help = "";
            let problem = match &given {
                None if optional => return Ok(None),
                None => format!("`{key}_file` must name a file that holds it"),
                Some(s) => match crate::vault::check_strength(s) {
                    Err(e) => e.to_string(),
                    Ok(()) if !self.person() || self.ui.secret("The same again: ")? == *s => {
                        return Ok(given)
                    }
                    Ok(()) => "The two entries differ.".to_owned(),
                },
            };
            if !self.person() {
                return Err(format!("{ask}: {problem}"));
            }
            if given.is_some() {
                self.ui.say(&problem);
            }
        }
    }

    /// Accepts an answer to a question that is settled already, as when the same file is used twice.
    pub fn settled(&mut self, key: &str) {
        if let Some(a) = &mut self.answers {
            a.asked.insert(key.to_owned());
        }
    }

    /// Refuses an answers file with a key no question asked for: a misspelt one, or a secret.
    pub fn all_used(&self) -> Result<()> {
        let Some(a) = &self.answers else {
            return Ok(());
        };
        let Some(key) = a.values.keys().find(|k| !a.asked.contains(*k)) else {
            return Ok(());
        };
        let file = format!("{key}_file");
        Err(if a.asked.contains(&file) {
            format!(
                "{}: a secret is not written here; give `{file}`, the path of a file that holds it",
                a.path.display()
            )
        } else {
            format!(
                "{}: `{key}` answers no question setup asks here",
                a.path.display()
            )
        })
    }
}

/// Lines broken between words, for a console that breaks them anywhere. What follows an indented
/// line's first is indented further.
fn folded(text: &str) -> String {
    const WIDTH: usize = 90;
    let mut out = String::new();
    for line in text.lines() {
        let words = line.trim_start();
        let start = line.len() - words.len();
        let after = if start > 0 { start + 3 } else { 0 };
        out.push_str(&line[..start]);
        let mut at = start;
        for (i, word) in words.split(' ').enumerate() {
            if i > 0 && at + 1 + word.len() > WIDTH {
                out.push('\n');
                out.push_str(&" ".repeat(after));
                at = after;
            } else if i > 0 {
                out.push(' ');
                at += 1;
            }
            out.push_str(word);
            at += word.len();
        }
        out.push('\n');
    }
    out.truncate(out.trim_end().len());
    out
}

fn read_answers(path: &Path) -> Result<Answers> {
    let name = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {name}: {e}"))?;
    let table: toml::Table = toml::from_str(&text).map_err(|e| {
        let line = e
            .span()
            .and_then(|s| text.get(..s.start))
            .map_or(1, |before| before.matches('\n').count() + 1);
        // The error's own text quotes the line, which may hold a secret.
        format!("{name} line {line} is not TOML")
    })?;
    let plain = |v: &toml::Value| match v {
        toml::Value::String(s) => Some(s.trim().to_owned()),
        toml::Value::Integer(n) => Some(n.to_string()),
        _ => None,
    };
    let mut values = BTreeMap::new();
    for (key, value) in &table {
        let given = match value {
            toml::Value::Array(items) => items
                .iter()
                .map(plain)
                .collect::<Option<Vec<_>>>()
                .map(|v| v.join(", ")),
            v => plain(v),
        };
        let given =
            given.ok_or_else(|| format!("{name}: {key} must be text, a number or a list"))?;
        values.insert(key.clone(), given);
    }
    Ok(Answers {
        path: path.to_owned(),
        values,
        asked: BTreeSet::new(),
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A person who types these lines, and a record of what they were shown.
    pub struct Scripted {
        pub lines: VecDeque<String>,
        pub shown: String,
    }

    impl Scripted {
        pub fn new(lines: &[&str]) -> Self {
            Self {
                lines: lines.iter().map(|l| (*l).to_owned()).collect(),
                shown: String::new(),
            }
        }
    }

    impl Ui for Scripted {
        fn say(&mut self, text: &str) {
            self.shown.push_str(text);
            self.shown.push('\n');
        }
        fn line(&mut self, prompt: &str) -> Result<Option<String>> {
            self.say(prompt);
            Ok(self.lines.pop_front())
        }
        fn secret(&mut self, prompt: &str) -> Result<String> {
            self.say(prompt);
            Ok(self.lines.pop_front().unwrap_or_default())
        }
    }

    fn port(default: &str) -> Question<'_> {
        Question {
            key: "port",
            ask: "Port",
            help: "The port browsers use.",
            default,
            optional: false,
        }
    }

    fn number(a: &str) -> Result<u16> {
        a.parse().map_err(|_| "Enter a port.".to_owned())
    }

    #[test]
    fn a_person_is_asked_again_until_the_answer_fits() {
        let mut ui = Scripted::new(&["http", "", "9", "2"]);
        let mut ask = Asker::new(&mut ui, None).unwrap();
        assert_eq!(ask.ask(port("443"), number).unwrap(), 443);
        let options = [
            ("a", "the first".to_owned()),
            ("b", "the second".to_owned()),
        ];
        assert_eq!(ask.choose("pick", "Pick.", &options, "a").unwrap(), "b");
        assert!(ask
            .ask(port(""), number)
            .unwrap_err()
            .contains("nothing was changed"));
        assert!(ui.shown.contains("Enter a port."), "{}", ui.shown);
    }

    #[test]
    fn a_new_secret_is_long_enough_and_typed_the_same_twice() {
        let mut ui = Scripted::new(&[
            "short",
            "long enough 1",
            "long enough 2",
            "long enough 3",
            "long enough 3",
        ]);
        let mut ask = Asker::new(&mut ui, None).unwrap();
        let got = ask.new_secret("p", "Password", "", false).unwrap();
        assert_eq!(got.as_deref(), Some("long enough 3"));
        assert!(ui.shown.contains("differ"));
    }

    fn file(dir: &Path, name: &str, text: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn an_answers_file_never_holds_a_secret_and_no_message_repeats_one() {
        let dir =
            std::env::temp_dir().join(format!("wa-ask-{}", &crate::auth::random_token()[..12]));
        std::fs::create_dir_all(&dir).unwrap();
        for text in [
            "admin_password = \"hunter2hunter2\"\n",
            "admin_password_file = \"hunter2hunter2\"\n",
            "admin_password_file = \"hunter2hunter2\n",
        ] {
            let path = file(&dir, "answers.toml", text);
            let mut ui = Scripted::new(&[]);
            let e = Asker::new(&mut ui, Some(&path))
                .and_then(|mut a| {
                    a.secret("admin_password", "Password", "")?;
                    a.all_used()
                })
                .unwrap_err();
            assert!(!e.contains("hunter2"), "{e}");
        }
        let secret = file(&dir, "secret", "hunter2hunter2\r\n");
        #[cfg(unix)]
        std::fs::set_permissions(&secret, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let path = file(
            &dir,
            "answers.toml",
            &format!(
                "port = 8443\npassword_file = '{}'\nprot = 1\n",
                secret.display()
            ),
        );
        let mut ui = Scripted::new(&[]);
        let mut a = Asker::new(&mut ui, Some(&path)).unwrap();
        assert_eq!(a.ask(port("443"), number).unwrap(), 8443);
        let got = a.new_secret("password", "Password", "", false).unwrap();
        assert_eq!(got.as_deref(), Some("hunter2hunter2"));
        assert!(a.all_used().unwrap_err().contains("`prot`"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
