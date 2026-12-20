//! suspicious-source-compatible non-free-file finder — a faithful port
//! of the devscripts Python script. MIME detection delegates to libmagic
//! via `file --mime-type -b`, matching python-magic output.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const DEFAULT_WHITELISTED_MIMETYPES: &[&str] = &[
    "application/pgp-keys",
    "application/vnd.font-fontforge-sfd",
    "application/x-elc",
    "application/x-empty",
    "application/x-font-otf",
    "application/x-font-ttf",
    "application/x-font-woff",
    "application/x-symlink",
    "application/xml",
    "audio/x-wav",
    "font/otf",
    "font/ttf",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/svg+xml",
    "image/tiff",
    "image/vnd.adobe.photoshop",
    "image/x-icns",
    "image/x-ico",
    "image/x-icon",
    "image/x-ms-bmp",
    "image/x-portable-pixmap",
    "image/x-xpmi",
    "inode/symlink",
    "inode/x-empty",
    "message/rfc822",
    "text/html",
    "text/plain",
    "text/rtf",
    "text/troff",
    "text/x-asm",
    "text/x-c",
    "text/x-c++",
    "text/x-diff",
    "text/x-fortran",
    "text/x-java",
    "text/x-lisp",
    "text/x-m4",
    "text/x-makefile",
    "text/x-msdos-batch",
    "text/x-pascal",
    "text/x-perl",
    "text/x-php",
    "text/x-po",
    "text/x-ruby",
    "text/x-script.python",
    "text/x-shellscript",
    "text/x-tex",
    "text/x-texinfo",
    "text/xml",
];

const DEFAULT_WHITELISTED_EXTENSIONS: &[&str] = &[
    ".el", ".fea", ".fog", ".g2n", ".gdh", ".gdl", ".glyph", ".gmo", ".icns", ".java", ".plate",
    ".rsa", ".sfd", ".sfdir", ".ttx", ".ufo", ".vfb", ".vtp", ".xgf",
];

const VCS_DIRS: &[&str] = &[".bzr", "CVS", ".git", ".svn", ".hg", "_darcs"];

#[derive(Default)]
struct Opts {
    verbose: bool,
    directory: String,
    mimetypes: Vec<String>,
    extensions: Vec<String>,
}

fn progname(argv0: &str) -> String {
    argv0.rsplit('/').next().unwrap_or(argv0).to_string()
}

fn usage_line(prog: &str) -> String {
    format!("usage: {prog} [-h] [-v] [-d DIRECTORY] [-m MIMETYPE] [-e EXTENSION]")
}

fn help_text(prog: &str) -> String {
    format!(
        "{usage}\n\noptions:\n  -h, --help            show this help message and exit\n  -v, --verbose         print more information\n  -d DIRECTORY, --directory DIRECTORY\n                        check the files in the specified directory\n  -m MIMETYPE, --mimetype MIMETYPE\n                        Add MIMETYPE to list of whitelisted mimetypes.\n  -e EXTENSION, --extension EXTENSION\n                        Add EXTENSION to list of whitelisted extensions.\n\nSee {prog}(1) for more info.\n",
        usage = usage_line(prog),
        prog = prog
    )
}

fn arg_error(prog: &str, msg: &str) -> i32 {
    let _ = writeln!(io::stderr(), "{}", usage_line(prog));
    let _ = writeln!(io::stderr(), "{}: error: {}", prog, msg);
    2
}

/// Unique-prefix match for long options (argparse allow_abbrev).
/// Returns (canonical_name, takes_value).
fn match_long(name: &str) -> Result<(&'static str, bool), String> {
    const LONGS: &[(&str, bool)] = &[
        ("help", false),
        ("verbose", false),
        ("directory", true),
        ("mimetype", true),
        ("extension", true),
    ];
    if let Some(&(canon, takes)) = LONGS.iter().find(|(n, _)| *n == name) {
        return Ok((canon, takes));
    }
    let matches: Vec<&&str> = LONGS
        .iter()
        .filter(|(n, _)| n.starts_with(name) && !name.is_empty())
        .map(|(n, _)| n)
        .collect();
    match matches.len() {
        1 => {
            let n = matches[0];
            let takes = LONGS.iter().find(|(l, _)| l == n).map(|(_, t)| *t).unwrap();
            Ok((*n, takes))
        }
        0 => Err(format!("unrecognized arguments: --{}", name)),
        _ => Err(format!(
            "ambiguous option: --{} could match {}",
            name,
            matches
                .iter()
                .map(|m| format!("--{}", m))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

enum Outcome {
    Run(Opts),
    Help,
}

/// Parse argv like argparse. Returns Err(message) on parse error.
/// `-h`/`--help` exits immediately when reached (argparse help action).
fn parse_args(args: &[String]) -> Result<Outcome, String> {
    let mut opts = Opts {
        directory: ".".to_string(),
        mimetypes: DEFAULT_WHITELISTED_MIMETYPES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        extensions: DEFAULT_WHITELISTED_EXTENSIONS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        ..Default::default()
    };
    // argparse with no positionals: every unconsumed token — including
    // the literal "--" separator — lands in `extras` in argv order.
    let mut extras: Vec<String> = Vec::new();
    let mut i = 0;
    let mut no_more_opts = false;

    while i < args.len() {
        let arg = &args[i];
        if no_more_opts {
            extras.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            no_more_opts = true;
            extras.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            if long.is_empty() {
                extras.push(arg.clone());
                i += 1;
                continue;
            }
            let (name_part, inline_val) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            match match_long(name_part) {
                Err(e) => return Err(e),
                Ok((canon, takes)) => {
                    if canon == "help" {
                        if let Some(v) = &inline_val {
                            return Err(format!(
                                "argument -h/--help: ignored explicit argument '{}'",
                                v
                            ));
                        }
                        return Ok(Outcome::Help);
                    }
                    let value = if takes {
                        match inline_val {
                            Some(v) => Some(v),
                            None => {
                                i += 1;
                                if i >= args.len() {
                                    return Err(format!(
                                        "argument -{}/--{}: expected one argument",
                                        canon_short(canon),
                                        canon
                                    ));
                                }
                                Some(args[i].clone())
                            }
                        }
                    } else {
                        if let Some(v) = &inline_val {
                            return Err(format!(
                                "argument -{}/--{}: ignored explicit argument '{}'",
                                canon_short(canon),
                                canon,
                                v
                            ));
                        }
                        None
                    };
                    apply_opt(&mut opts, canon, value.as_deref());
                    i += 1;
                }
            }
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            // short-option cluster
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                match c {
                    'h' => {
                        return Ok(Outcome::Help);
                    }
                    'v' => {
                        apply_opt(&mut opts, "verbose", None);
                        j += 1;
                    }
                    'd' | 'm' | 'e' => {
                        let canon = match c {
                            'd' => "directory",
                            'm' => "mimetype",
                            _ => "extension",
                        };
                        let rest: String = chars[j + 1..].iter().collect();
                        // argparse strips a leading '=' from short-option
                        // explicit args (e.g. -d=. → ".").
                        let rest = rest.strip_prefix('=').unwrap_or(&rest).to_string();
                        let value = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            if i >= args.len() {
                                return Err(format!(
                                    "argument -{}/--{}: expected one argument",
                                    c, canon
                                ));
                            }
                            args[i].clone()
                        };
                        apply_opt(&mut opts, canon, Some(&value));
                        j = chars.len();
                    }
                    _ => {
                        return Err(format!("unrecognized arguments: -{}", c));
                    }
                }
            }
            i += 1;
            continue;
        }
        extras.push(arg.clone());
        i += 1;
    }

    if !extras.is_empty() {
        return Err(format!("unrecognized arguments: {}", extras.join(" ")));
    }
    Ok(Outcome::Run(opts))
}

fn canon_short(canon: &str) -> &'static str {
    match canon {
        "help" => "h",
        "verbose" => "v",
        "directory" => "d",
        "mimetype" => "m",
        _ => "e",
    }
}

fn apply_opt(opts: &mut Opts, canon: &str, value: Option<&str>) {
    match canon {
        "verbose" => opts.verbose = true,
        "directory" => opts.directory = value.unwrap_or("").to_string(),
        "mimetype" => opts.mimetypes.push(value.unwrap_or("").to_string()),
        "extension" => opts.extensions.push(value.unwrap_or("").to_string()),
        _ => {}
    }
}

/// `file --mime-type -b PATH` — returns Some(mimetype) or None on error.
fn magic_mime(path: &Path) -> Option<String> {
    let out = Command::new("file")
        .args(["--mime-type", "-b", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// os.path.join equivalent for display paths.
fn join_display(parent: &str, name: &str) -> String {
    if parent.ends_with('/') {
        format!("{}{}", parent, name)
    } else {
        format!("{}/{}", parent, name)
    }
}

struct Walker<'a> {
    mimetypes: &'a [String],
    extensions: &'a [String],
    verbose: bool,
}

impl<'a> Walker<'a> {
    fn check_file(&self, display: &str, fs_path: &Path) -> Result<(), ()> {
        let mimetype = magic_mime(fs_path);
        let whitelisted_mime = mimetype
            .as_deref()
            .map(|m| self.mimetypes.iter().any(|w| w == m))
            .unwrap_or(false);
        if whitelisted_mime {
            return Ok(());
        }
        // extension check: filename.lower().endswith(ext)
        let fname = display.rsplit('/').next().unwrap_or(display);
        let lower = fname.to_lowercase();
        if self.extensions.iter().any(|e| lower.ends_with(e)) {
            return Ok(());
        }
        match &mimetype {
            Some(m) => {
                if self.verbose {
                    println!("{} ({})", display, m);
                } else {
                    println!("{}", display);
                }
            }
            None => {
                if self.verbose {
                    // python-magic returns None → " (" + None crashes
                    // with TypeError before printing; emulate exit 1.
                    return Err(());
                }
                println!("{}", display);
            }
        }
        Ok(())
    }

    /// os.walk top-down: files first, then VCS-pruned dirs in
    /// scandir order. Errors reading a dir are ignored (onerror=None).
    fn walk(&self, display_dir: &str, fs_dir: &Path) -> Result<(), ()> {
        let entries = match fs::read_dir(fs_dir) {
            Ok(e) => e,
            Err(_) => return Ok(()),
        };
        let mut dirs: Vec<(String, PathBuf)> = Vec::new();
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let name = ent.file_name();
            let name_str = name.to_string_lossy().into_owned();
            let ft = ent.file_type().ok();
            let is_dir = match ft {
                Some(t) if t.is_dir() => true,
                Some(t) if t.is_symlink() => ent.metadata().map(|m| m.is_dir()).unwrap_or(false),
                _ => false,
            };
            let path = ent.path();
            if is_dir {
                dirs.push((name_str, path));
            } else {
                files.push((name_str, path));
            }
        }
        for (name, path) in &files {
            let disp = join_display(display_dir, name);
            self.check_file(&disp, path)?;
        }
        dirs.retain(|(n, _)| !VCS_DIRS.contains(&n.as_str()));
        for (name, path) in &dirs {
            let disp = join_display(display_dir, name);
            self.walk(&disp, path)?;
        }
        Ok(())
    }
}

/// Run suspicious-source; returns process exit code. `prog` is argv[0].
pub fn run(args: &[String], prog: &str) -> i32 {
    let prog_short = progname(prog);

    // libmagic availability probe (python-magic import equivalent).
    let magic_ok = Command::new("file")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !magic_ok {
        let _ = writeln!(
            io::stderr(),
            "Please install 'python3-magic' in order to use this utility."
        );
        return 1;
    }

    let outcome = match parse_args(args) {
        Ok(o) => o,
        Err(e) => return arg_error(&prog_short, &e),
    };
    let opts = match outcome {
        Outcome::Help => {
            print!("{}", help_text(&prog_short));
            return 0;
        }
        Outcome::Run(o) => o,
    };

    let extensions: Vec<String> = opts.extensions.iter().map(|e| e.to_lowercase()).collect();
    let walker = Walker {
        mimetypes: &opts.mimetypes,
        extensions: &extensions,
        verbose: opts.verbose,
    };
    let dir = opts.directory.clone();
    if walker.walk(&dir, Path::new(&dir)).is_err() {
        // Emulate the python TypeError crash on verbose+None mimetype.
        let _ = writeln!(
            io::stderr(),
            "Traceback (most recent call last):\n  File \"suspicious-source\", line {}, in <module>\nTypeError: can only concatenate str (not \"NoneType\") to str",
            0
        );
        return 1;
    }
    0
}
