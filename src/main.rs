#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use athena::app::{
    build_app_entries, desktop_share_dirs, flatpak_app_dirs, flatpak_overrides_dir, format_entries,
    is_flatpak_installed, is_valid_app_id, prefer_french_locale, set_network_cut,
};
use athena::net::read_connections;

fn render_current_list() -> String {
    let proc_root = Path::new("/proc");
    let connections = read_connections(proc_root);
    let flatpak_dirs = flatpak_app_dirs();
    let overrides_dir = flatpak_overrides_dir().ok();
    let share_dirs = desktop_share_dirs();
    let prefer_french = prefer_french_locale();
    let entries = build_app_entries(
        &connections,
        &flatpak_dirs,
        overrides_dir.as_deref(),
        &share_dirs,
        prefer_french,
    );
    format_entries(&entries)
}

fn change_app_network(id: &str, cut: bool) -> Result<(), String> {
    if !is_valid_app_id(id) {
        return Err(format!("invalid app id: {id}"));
    }
    let flatpak_dirs = flatpak_app_dirs();
    if !is_flatpak_installed(&flatpak_dirs, id) {
        return Err(format!("Flatpak app is not installed: {id}"));
    }
    let overrides_dir =
        flatpak_overrides_dir().map_err(|err| format!("cannot locate overrides folder: {err}"))?;
    set_network_cut(&overrides_dir, id, cut)
        .map_err(|err| format!("cannot update override for {id}: {err}"))
}

fn run_watch(seconds: u64) -> Result<(), String> {
    let interval = Duration::from_secs(seconds);
    let mut previous: Option<String> = None;
    let mut stdout = io::stdout().lock();

    loop {
        let current = render_current_list();
        if previous.as_deref() != Some(current.as_str()) {
            if previous.is_some() {
                stdout.write_all(b"\n").map_err(|e| e.to_string())?;
            }
            stdout
                .write_all(current.as_bytes())
                .map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
            previous = Some(current);
        }
        thread::sleep(interval);
    }
}

fn print_usage(writer: &mut dyn Write) {
    let _ = writeln!(
        writer,
        "Usage: athena <check | list | cut ID | open ID | watch SECONDS>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage(&mut io::stderr());
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            print_usage(&mut io::stdout());
            ExitCode::SUCCESS
        }
        "check" if args.len() == 2 => {
            print!("{}", athena::check::report(Path::new("/")));
            ExitCode::SUCCESS
        }
        "list" if args.len() == 2 => {
            let output = render_current_list();
            if let Err(err) = io::stdout().write_all(output.as_bytes()) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        "cut" if args.len() == 3 => match change_app_network(&args[2], true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "open" if args.len() == 3 => match change_app_network(&args[2], false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "watch" if args.len() == 3 => match args[2].parse::<u64>() {
            Ok(secs) if secs >= 1 => match run_watch(secs) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            },
            _ => {
                eprintln!("error: SECONDS must be a positive whole number");
                ExitCode::from(2)
            }
        },
        _ => {
            print_usage(&mut io::stderr());
            ExitCode::from(2)
        }
    }
}
