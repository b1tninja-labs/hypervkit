//! Writes the built-in initramfs archives to files, for use with any VMM.

use std::io::Write;
use std::process::ExitCode;

use hypervkit_initrd::catalog::{BUILT_INS, BuiltIn};

const USAGE: &str = "usage: hypervkit-initrd list | write <name> <file> | markers <name>";

fn built_in(name: &str) -> Result<&'static BuiltIn, String> {
    BUILT_INS
        .iter()
        .find(|b| b.name == name)
        .ok_or_else(|| format!("no built-in named {name:?}; `list` names them"))
}

/// Runs one command. `write` refuses a file that already exists.
fn run(args: &[&str], out: &mut dyn Write) -> Result<(), String> {
    let printed = |e: std::io::Error| format!("writing the output: {e}");
    match *args {
        ["list"] => {
            for b in BUILT_INS {
                writeln!(out, "{:<20}{}", b.name, b.summary).map_err(printed)?;
            }
        }
        ["markers", name] => {
            for marker in built_in(name)?.markers {
                writeln!(out, "{}", marker.trim_end_matches('\n')).map_err(printed)?;
            }
        }
        ["write", name, file] => {
            let archive = (built_in(name)?.build)();
            std::fs::File::create_new(file)
                .and_then(|mut f| f.write_all(&archive))
                .map_err(|e| format!("writing {file}: {e}"))?;
            writeln!(out, "{file}: {} bytes", archive.len()).map_err(printed)?;
        }
        _ => return Err(USAGE.to_string()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args, &mut std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("hypervkit-initrd: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(args: &[&str]) -> Result<String, String> {
        let mut out = Vec::new();
        run(args, &mut out)?;
        Ok(String::from_utf8(out).expect("text"))
    }

    #[test]
    fn list_names_every_built_in_once() {
        let listed = output(&["list"]).expect("list");
        let names: Vec<_> = listed
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        assert_eq!(
            names,
            [
                "sleeper",
                "hvc-writer",
                "net-sender",
                "shutdown-responder",
                "kvp-daemon",
                "net-probe",
                "serial-echo"
            ]
        );
    }

    #[test]
    fn write_puts_the_archive_in_a_new_file_and_keeps_an_existing_one() {
        let path =
            std::env::temp_dir().join(format!("hypervkit-initrd-{}.cpio", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = path.to_str().expect("a text path");
        output(&["write", "sleeper", file]).expect("write");
        assert_eq!(
            std::fs::read(&path).expect("read"),
            hypervkit_initrd::sleeper_initrd()
        );
        assert!(output(&["write", "net-probe", file]).is_err());
        assert_eq!(
            std::fs::read(&path).expect("read"),
            hypervkit_initrd::sleeper_initrd()
        );
        std::fs::remove_file(&path).expect("remove");
    }

    #[test]
    fn markers_are_printed_one_to_a_line_and_an_unknown_name_is_refused() {
        assert_eq!(
            output(&["markers", "hvc-writer"]).expect("markers"),
            "hello from hvmkit\n"
        );
        assert!(output(&["markers", "nothing"]).is_err());
        assert!(output(&["write", "sleeper"]).is_err());
    }
}
