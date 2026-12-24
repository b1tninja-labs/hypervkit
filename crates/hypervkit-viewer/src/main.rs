//! `hypervkit-viewer <file.ppm> [--watch ms] [--exit-after-ms ms]` and `hypervkit-viewer --self-test`: an optional Win32
//! window for the P6 PPM that `hypervkit run --fb-snapshot` writes. Not part of the hypervkit workspace (see `README.md`).
//!
//! Exit codes: 0 normal, 2 usage or an unreadable first picture, 3 the window could not be made (or, for `--self-test`,
//! was never painted).

mod ppm;
#[cfg(windows)]
mod win32;

use std::path::PathBuf;

const USAGE: &str = "usage: hypervkit-viewer <file.ppm> [--watch <ms, at least 100>] [--exit-after-ms <ms>]\n       hypervkit-viewer --self-test";

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    file: Option<PathBuf>,
    watch_ms: Option<u32>,
    exit_after_ms: Option<u32>,
    self_test: bool,
}

fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<Args, String> {
    let mut a = Args {
        file: None,
        watch_ms: None,
        exit_after_ms: None,
        self_test: false,
    };
    let number = |it: &mut I, flag: &str| -> Result<u32, String> {
        it.next()
            .ok_or_else(|| format!("{flag} needs a number of milliseconds"))?
            .parse::<u32>()
            .map_err(|_| format!("{flag} needs a number of milliseconds"))
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--watch" => {
                let ms = number(&mut it, "--watch")?;
                if ms < 100 {
                    return Err("--watch must be at least 100 ms".into());
                }
                a.watch_ms = Some(ms);
            }
            "--exit-after-ms" => {
                let ms = number(&mut it, "--exit-after-ms")?;
                if ms == 0 {
                    return Err("--exit-after-ms must be at least 1".into());
                }
                a.exit_after_ms = Some(ms);
            }
            "--self-test" => a.self_test = true,
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => {
                if a.file.replace(PathBuf::from(arg)).is_some() {
                    return Err("more than one file given".into());
                }
            }
        }
    }
    if a.self_test && (a.file.is_some() || a.watch_ms.is_some()) {
        return Err("--self-test takes no file and no --watch".into());
    }
    if !a.self_test && a.file.is_none() {
        return Err("no file given".into());
    }
    Ok(a)
}

#[cfg(windows)]
fn main() {
    std::process::exit(real_main());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("hypervkit-viewer needs Windows (Win32 window)");
    std::process::exit(2);
}

#[cfg(windows)]
fn title_for(path: &std::path::Path) -> String {
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    format!("{name} - hypervkit-viewer")
}

#[cfg(windows)]
fn real_main() -> i32 {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("hypervkit-viewer: {e}\n{USAGE}");
            return 2;
        }
    };
    if args.self_test {
        let cfg = win32::Config {
            title: "hypervkit-viewer self-test".into(),
            image: ppm::gradient(256, 192),
            watch_ms: None,
            exit_after_ms: Some(args.exit_after_ms.unwrap_or(500)),
        };
        return match win32::run(cfg, None) {
            Ok(o) if o.paints > 0 => {
                println!("viewer: window created and painted");
                0
            }
            Ok(_) => {
                eprintln!("hypervkit-viewer: the window closed before it was painted");
                3
            }
            Err(e) => {
                eprintln!("hypervkit-viewer: {e}");
                3
            }
        };
    }
    let Some(path) = args.file else { return 2 };
    let first =
        ppm::read_file(&path).and_then(|(data, stamp)| ppm::parse(&data).map(|i| (i, stamp)));
    let (image, stamp) = match first {
        Ok(v) => v,
        Err(e) => {
            eprintln!("hypervkit-viewer: {}: {e}", path.display());
            return 2;
        }
    };
    let title = title_for(&path);
    let on_tick: Option<Box<dyn FnMut() -> Option<win32::Update>>> = args.watch_ms.map(|_| {
        let mut last = Some(stamp);
        let title = title.clone();
        let path = path.clone();
        Box::new(move || {
            let now = match ppm::Stamp::of(&path) {
                Ok(s) => s,
                Err(e) => {
                    return Some(win32::Update {
                        image: None,
                        title: format!("{title} - {e}"),
                    });
                }
            };
            if !ppm::changed(last.as_ref(), &now) {
                return None;
            }
            last = Some(now);
            match ppm::read_file(&path).and_then(|(data, _)| ppm::parse(&data)) {
                Ok(image) => Some(win32::Update {
                    image: Some(image),
                    title: title.clone(),
                }),
                // Keep the last good picture; the title says why the new one was refused.
                Err(e) => Some(win32::Update {
                    image: None,
                    title: format!("{title} - {e}"),
                }),
            }
        }) as Box<dyn FnMut() -> Option<win32::Update>>
    });
    let cfg = win32::Config {
        title,
        image,
        watch_ms: args.watch_ms,
        exit_after_ms: args.exit_after_ms,
    };
    match win32::run(cfg, on_tick) {
        Ok(o) => {
            if args.exit_after_ms.is_some() {
                println!("viewer: closed after {} paint(s)", o.paints);
            }
            0
        }
        Err(e) => {
            eprintln!("hypervkit-viewer: {e}");
            3
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Args, parse_args};

    fn args(s: &[&str]) -> Result<Args, String> {
        parse_args(s.iter().map(|x| (*x).to_string()))
    }

    #[test]
    fn the_command_line_is_checked() {
        assert!(args(&["a.ppm"]).is_ok());
        assert_eq!(
            args(&["a.ppm", "--watch", "250"]).unwrap().watch_ms,
            Some(250)
        );
        assert!(args(&["a.ppm", "--watch", "99"]).is_err());
        assert!(args(&["a.ppm", "--watch"]).is_err());
        assert!(args(&["a.ppm", "--watch", "x"]).is_err());
        assert!(args(&[]).is_err());
        assert!(args(&["a", "b"]).is_err());
        assert!(args(&["a", "--bogus"]).is_err());
        assert!(args(&["--self-test"]).unwrap().self_test);
        assert!(args(&["--self-test", "a.ppm"]).is_err());
        assert!(args(&["a.ppm", "--exit-after-ms", "0"]).is_err());
    }
}
