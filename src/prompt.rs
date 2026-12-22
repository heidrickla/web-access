//! Reading a line from the console, with or without showing it.

use std::io::{BufRead, Write};

/// One line, shown as it is typed. None when input ended.
pub fn read(label: &str) -> std::io::Result<Option<String>> {
    print!("{label}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
}

pub fn line(label: &str) -> std::io::Result<String> {
    Ok(read(label)?.unwrap_or_default())
}

/// One line, not shown. A script's input is read as it comes.
pub fn secret(label: &str) -> std::io::Result<String> {
    let echo = EchoOff::new();
    let typed = read(label);
    drop(echo);
    println!();
    typed?.ok_or_else(|| std::io::Error::other("input ended"))
}

#[cfg(windows)]
struct EchoOff(Option<(windows_sys::Win32::Foundation::HANDLE, u32)>);

#[cfg(windows)]
impl EchoOff {
    fn new() -> Self {
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        // SAFETY: plain console API calls on this process's standard input handle.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) == 0 {
                return Self(None);
            }
            SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT);
            Self(Some((h, mode)))
        }
    }
}

#[cfg(windows)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Some((h, mode)) = self.0 {
            // SAFETY: restores the mode read in new().
            unsafe {
                windows_sys::Win32::System::Console::SetConsoleMode(h, mode);
            }
        }
    }
}

#[cfg(unix)]
struct EchoOff(Option<libc::termios>);

#[cfg(unix)]
impl EchoOff {
    fn new() -> Self {
        // SAFETY: a zeroed termios is a valid value to fill, and the calls take this process's
        // standard input and a pointer to it.
        unsafe {
            let mut mode: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut mode) != 0 {
                return Self(None);
            }
            let mut quiet = mode;
            quiet.c_lflag &= !libc::ECHO;
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet);
            Self(Some(mode))
        }
    }
}

#[cfg(unix)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Some(mode) = self.0 {
            // SAFETY: restores the mode read in new().
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &mode);
            }
        }
    }
}
