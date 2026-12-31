//! Child programs in `std` on AROS: `process::Command` over `SystemTagList`. One behaviour per run,
//! chosen by the first argument; the expected results are in README.md. The program starts itself as the
//! child (the `child-*` modes), so it needs nothing else on the volume. The files it makes are in
//! `RAM:ami-rust-m1/`, which the run must create (`MakeDir`) and start in (`CD`).

#![feature(restricted_std)]
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const BASE: &str = "RAM:ami-rust-m1/";

struct T {
    failed: u32,
    total: u32,
}

impl T {
    fn check(&mut self, name: &str, ok: bool, detail: String) {
        self.total += 1;
        if !ok {
            self.failed += 1;
        }
        println!("RESULT process {name} {}{}", if ok { "ok" } else { "FAIL" }, if detail.is_empty() { String::new() } else { format!(" ({detail})") });
    }

    fn is<V: PartialEq + std::fmt::Debug>(&mut self, name: &str, got: V, want: V) {
        let ok = got == want;
        self.check(name, ok, if ok { String::new() } else { format!("got {got:?}, wanted {want:?}") });
    }
}

/// The program itself, as the shell starts it.
fn me() -> String {
    std::env::args().next().unwrap_or_else(|| "NATIVERUN:prog".to_string())
}

fn child(args: &[&str]) -> Command {
    let mut c = Command::new(me());
    c.args(args);
    c
}

/// The free memory of the system in bytes, from `C:Avail TOTAL`.
fn free_memory() -> i64 {
    let out = Command::new("C:Avail").arg("TOTAL").output().expect("C:Avail");
    let text = text(&out.stdout);
    text.split_whitespace().last().and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("C:Avail printed {text:?}"))
}

/// Waits until every file exists, at most `limit`. The limit only ends a run that has gone wrong, so it is
/// far longer than a busy host needs.
fn wait_for(files: &[String], limit: Duration) -> bool {
    let started = Instant::now();
    while !files.iter().all(|f| Path::new(f).exists()) {
        if started.elapsed() > limit {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
    true
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let mut t = T { failed: 0, total: 0 };
    match mode {
        // ---- the child side ----
        "child-exit" => return ExitCode::from(args[2].parse::<u8>().unwrap()),
        "child-args" => {
            for (i, a) in args.iter().enumerate().skip(2) {
                println!("ARG{}={a:?}", i - 2);
            }
            println!("COUNT={}", args.len() - 2);
            return ExitCode::SUCCESS;
        }
        "child-cwd" => {
            println!("CWD={}", std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default());
            return ExitCode::SUCCESS;
        }
        "child-env" => {
            for name in &args[2..] {
                println!("ENV {name}={:?}", std::env::var(name).ok());
            }
            return ExitCode::SUCCESS;
        }
        "child-stdin" => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).unwrap();
            println!("READ {} bytes: {}", s.len(), s.trim_end());
            return ExitCode::SUCCESS;
        }
        "child-late" => {
            thread::sleep(Duration::from_millis(args[2].parse().unwrap()));
            println!("INFO written late by a child");
            return ExitCode::SUCCESS;
        }
        "child-cat" => {
            println!("{}", fs::read_to_string(&args[2]).unwrap_or_else(|e| format!("{:?}", e.kind())));
            return ExitCode::SUCCESS;
        }
        "child-both" => {
            println!("to-stdout");
            eprintln!("to-stderr");
            return ExitCode::SUCCESS;
        }
        // Reports its arrival and waits for the others: child-meet NUMBER COUNT SECONDS.
        "child-meet" => {
            let count: u32 = args[3].parse().unwrap();
            fs::write(format!("{BASE}meet-{}", args[2]), b"").unwrap();
            let all: Vec<String> = (0..count).map(|n| format!("{BASE}meet-{n}")).collect();
            let met = wait_for(&all, Duration::from_secs(args[4].parse().unwrap()));
            return ExitCode::from(if met { 0 } else { 5 });
        }
        // Runs until the parent makes the file `gate`, and leaves the file `passed` just before it ends.
        "child-gate" => {
            if !wait_for(&[format!("{BASE}gate")], Duration::from_secs(60)) {
                return ExitCode::from(5);
            }
            thread::sleep(Duration::from_millis(500));
            fs::write(format!("{BASE}passed"), b"").unwrap();
            return ExitCode::SUCCESS;
        }
        "child-sleep" => {
            thread::sleep(Duration::from_millis(args[2].parse().unwrap()));
            println!("slept");
            return ExitCode::SUCCESS;
        }

        // ---- the parent side ----
        "basic" => {
            let out = Command::new("Echo").arg("hello").output();
            match out {
                Ok(o) => {
                    t.is("Echo gives its text", text(&o.stdout), "hello\n".to_string());
                    t.is("a good status", o.status.code(), Some(0));
                    t.check("success()", o.status.success(), String::new());
                    t.is("nothing on the error", o.stderr.len(), 0);
                }
                Err(e) => t.check("Command::new(\"Echo\").output()", false, format!("{e:?}")),
            }
            let status = Command::new("C:Echo").arg("inherited output line").status();
            t.is("status() of a program in C:", status.map(|s| s.code()).ok(), Some(Some(0)));
            let o = child(&["child-args", "a", "b"]).output().unwrap();
            t.is("the program itself as a child", text(&o.stdout), "ARG0=\"a\"\nARG1=\"b\"\nCOUNT=2\n".to_string());
        }
        "memory" => {
            // A program that ends gives back what it took. Other programs of the system change the free
            // memory too, so the smallest loss of three rounds counts: a real loss is in every round.
            const RUNS: i64 = 16;
            let round = || {
                let before = free_memory();
                for _ in 0..RUNS {
                    assert!(child(&["child-exit", "0"]).status().unwrap().success());
                }
                before - free_memory()
            };
            round();
            let losses = [round(), round(), round()];
            let per_run = losses.iter().min().unwrap() / RUNS;
            t.check("a run gives its memory back", per_run < 16, format!("{per_run} bytes per run, rounds {losses:?}"));
        }
        "exitcodes" => {
            for code in [0u8, 1, 5, 7, 10, 20, 100, 255] {
                let s = child(&["child-exit", &code.to_string()]).status().unwrap();
                // 1 is what an error returned from main gives, which std reports as 10 (see std-runtime).
                let want = if code == 1 { 10 } else { i32::from(code) };
                t.is(&format!("return code {code}"), s.code(), Some(want));
            }
            let s = child(&["child-exit", "0"]).status().unwrap();
            t.check("exit_ok on success", s.success() && s.code() == Some(0), String::new());
            let s = child(&["child-exit", "7"]).status().unwrap();
            t.check("exit_ok on failure", !s.success(), String::new());
        }
        "args" => {
            let nasty: Vec<&str> = vec![
                "plain",
                "two words",
                "",
                "quote\"inside",
                "star*inside",
                "**",
                "tab\there",
                "semi;colon",
                ">RAM:ami-rust-m1/injected",
                "<NIL:",
                "$HOME",
                "{braces}",
                "(paren)",
                "back`tick",
                "single'quote",
                "percent%d",
                "dots...",
                "volume:path/name",
                "a=b",
                "ünïcode",
                "line\nbreak",
                "-flag",
                "--",
                "[ ]",
                "|pipe",
                "&amp",
                "~tilde",
                "trailing space ",
                " leading space",
            ];
            let _ = fs::remove_file(format!("{BASE}injected"));
            let mut a = vec!["child-args"];
            a.extend(nasty.iter().copied());
            let o = child(&a).output().unwrap();
            let got = text(&o.stdout);
            let mut want = String::new();
            for (i, s) in nasty.iter().enumerate() {
                want.push_str(&format!("ARG{i}={s:?}\n"));
            }
            want.push_str(&format!("COUNT={}\n", nasty.len()));
            t.check("every argument arrives as it was given", got == want, format!("got:\n{got}"));
            t.check("a redirection in an argument did not run", !Path::new(&format!("{BASE}injected")).exists(), String::new());
            let o = Command::new("Echo").arg(";Type NIL:").output().unwrap();
            t.is("a semicolon in an argument is text", text(&o.stdout), ";Type NIL:\n".to_string());
        }
        "cwd" => {
            let _ = fs::create_dir_all(format!("{BASE}sub/deep"));
            let before = std::env::current_dir().unwrap();
            let o = child(&["child-cwd"]).output().unwrap();
            t.is("a child starts where the parent is", text(&o.stdout).trim_end().to_string(), format!("CWD={}", before.display()));
            let o = child(&["child-cwd"]).current_dir(format!("{BASE}sub/deep")).output().unwrap();
            t.check("current_dir moves the child", text(&o.stdout).trim_end().ends_with("ami-rust-m1/sub/deep"), text(&o.stdout));
            t.is("the parent stays", std::env::current_dir().unwrap(), before);
            let r = child(&["child-cwd"]).current_dir(format!("{BASE}nothere")).output();
            t.is("a missing directory", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::NotFound));
            let _ = fs::write(format!("{BASE}afile"), b"x");
            let r = child(&["child-cwd"]).current_dir(format!("{BASE}afile")).output();
            t.is("a file as directory", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::NotADirectory));
            let _ = fs::remove_dir_all(format!("{BASE}sub"));
            let _ = fs::remove_file(format!("{BASE}afile"));
        }
        "env" => {
            unsafe { std::env::set_var("AMI_PARENT", "from-parent") };
            unsafe { std::env::set_var("AMI_GONE", "present") };
            let o = child(&["child-env", "AMI_PARENT", "AMI_SET", "AMI_GONE"]).env("AMI_SET", "set-for-child").env_remove("AMI_GONE").output().unwrap();
            let got = text(&o.stdout);
            t.check("the child sees a variable of the parent", got.contains("ENV AMI_PARENT=Some(\"from-parent\")"), got.clone());
            t.check("the child sees one that was set for it", got.contains("ENV AMI_SET=Some(\"set-for-child\")"), got.clone());
            t.check("a removed variable is gone in the child", got.contains("ENV AMI_GONE=None"), got);
            t.is("the parent does not see the child's variable", std::env::var("AMI_SET").ok(), None);
            t.is("the parent still has the removed one", std::env::var("AMI_GONE").ok(), Some("present".to_string()));
            let r = child(&["child-exit", "0"]).env_clear().status();
            t.is("env_clear is unsupported", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::Unsupported));
        }
        "stdio" => {
            let mut c = child(&["child-stdin"]);
            c.stdin(Stdio::piped()).stdout(Stdio::piped());
            let mut p = c.spawn().unwrap();
            p.stdin.take().unwrap().write_all(b"first line\nsecond line\n").unwrap();
            let o = p.wait_with_output().unwrap();
            t.is("stdin reaches the child", text(&o.stdout), "READ 23 bytes: first line\nsecond line\n".to_string());
            let o = child(&["child-both"]).output().unwrap();
            t.is("stdout is captured", text(&o.stdout), "to-stdout\n".to_string());
            t.is("stderr is captured", text(&o.stderr), "to-stderr\n".to_string());
            let o = child(&["child-both"]).stdout(Stdio::null()).stderr(Stdio::piped()).output().unwrap();
            t.is("a null stdout", (o.stdout.len(), text(&o.stderr)), (0, "to-stderr\n".to_string()));
            let mut p = child(&["child-stdin"]).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().unwrap();
            let mut s = String::new();
            p.stdout.take().unwrap().read_to_string(&mut s).unwrap();
            p.wait().unwrap();
            t.is("a null stdin reads nothing", text(s.as_bytes()), "READ 0 bytes: \n".to_string());
            let mut first = child(&["child-args", "x", "y"]).stdout(Stdio::piped()).spawn().unwrap();
            let pipe = first.stdout.take().unwrap();
            let o = child(&["child-stdin"]).stdin(pipe).output().unwrap();
            first.wait().unwrap();
            t.is("the output of one child is the input of the next", text(&o.stdout), "READ 26 bytes: ARG0=\"x\"\nARG1=\"y\"\nCOUNT=2\n".to_string());
            let o = child(&["child-both"]).stderr(Stdio::from(std::io::stdout())).stdout(Stdio::piped()).output().unwrap();
            t.is("stderr to the stdout of the parent", (text(&o.stdout), o.stderr.len()), ("to-stdout\n".to_string(), 0));
            let f = fs::File::create(format!("{BASE}out.txt")).unwrap();
            let r = child(&["child-both"]).stdout(f).status();
            t.is("a File as stdout is unsupported", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::Unsupported));
            let _ = fs::remove_file(format!("{BASE}out.txt"));
        }
        "notfound" => {
            let r = Command::new("NoSuchProgram").status();
            t.is("a missing program", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::NotFound));
            let r = Command::new("RAM:nothere/prog").output();
            t.is("a missing path", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::NotFound));
            let r = Command::new("C:").status();
            t.check("a directory is not a program", r.is_err(), format!("{r:?}"));
            let r = Command::new("").status();
            t.check("an empty program name", r.is_err(), format!("{r:?}"));
            let r = Command::new("Echo").arg("a\0b").output();
            t.is("a nul byte in an argument", r.map(|_| ()).map_err(|e| e.kind()), Err(ErrorKind::InvalidInput));
        }
        "wait" => {
            // The child ends only after the parent has made the gate, so nothing here depends on the speed
            // of the host: a spawn that waited for the child would find it had given up.
            let (gate, passed) = (format!("{BASE}gate"), format!("{BASE}passed"));
            let _ = fs::remove_file(&gate);
            let _ = fs::remove_file(&passed);
            let mut p = child(&["child-gate"]).stdout(Stdio::piped()).spawn().unwrap();
            t.check("spawn returns while the child runs", !Path::new(&passed).exists(), String::new());
            t.is("try_wait while it runs", p.try_wait().map_err(|e| e.kind()), Ok(None));
            let r = p.kill();
            t.is("kill is unsupported while it runs", r.map_err(|e| e.kind()), Err(ErrorKind::Unsupported));
            let id = p.id();
            fs::write(&gate, b"").unwrap();
            let status = p.wait().unwrap();
            t.check("wait returns after the child", Path::new(&passed).exists(), String::new());
            t.is("the status", status.code(), Some(0));
            t.is("wait twice gives the same status", p.wait().map(|s| s.code()).ok(), Some(Some(0)));
            t.is("try_wait after the end", p.try_wait().map(|s| s.map(|s| s.code())).ok(), Some(Some(Some(0))));
            t.is("kill after the end", p.kill().map_err(|e| e.kind()), Ok(()));
            match child(&["child-exit", "0"]).spawn() {
                Ok(other) => {
                    t.check("ids differ", other.id() != id, format!("{id} {}", other.id()));
                    drop(other);
                }
                Err(e) => t.check("a second child starts", false, format!("{e:?}")),
            }
        }
        "concurrent" => {
            let handles: Vec<_> = (0..3)
                .map(|n| {
                    thread::spawn(move || {
                        let tag = format!("worker-{n}");
                        let o = child(&["child-args", &tag]).output().unwrap();
                        (n, text(&o.stdout), o.status.code())
                    })
                })
                .collect();
            for h in handles {
                let (n, out, code) = h.join().unwrap();
                t.is(&format!("thread {n} gets its own child's output"), (out, code), (format!("ARG0=\"worker-{n}\"\nCOUNT=1\n"), Some(0)));
            }
            // Each child waits until all three have arrived, which can only happen when they run together.
            let clear = || (0..3).for_each(|n| drop(fs::remove_file(format!("{BASE}meet-{n}"))));
            clear();
            let mut ps: Vec<_> = (0..3).map(|n| child(&["child-meet", &n.to_string(), "3", "60"]).stdout(Stdio::null()).spawn().unwrap()).collect();
            let codes: Vec<_> = ps.iter_mut().map(|p| p.wait().ok().and_then(|s| s.code())).collect();
            t.is("three children at once", codes, vec![Some(0); 3]);
            // The same children one after the other must not meet, or the check above would prove nothing.
            clear();
            let code = child(&["child-meet", "0", "3", "1"]).stdout(Stdio::null()).status().map(|s| s.code()).ok();
            t.is("a child alone does not meet the others", code, Some(Some(5)));
            clear();
        }
        "end-child-running" => {
            // The parent returns while a child still runs: the program ends after it.
            let p = child(&["child-sleep", "1000"]).stdout(Stdio::null()).spawn().unwrap();
            drop(p);
            println!("RESULT process the parent returns while a child runs ok");
        }
        "lookup" => {
            let o = Command::new("Echo").args(["a", "b"]).output();
            t.check("a program in C: by its name", o.is_ok(), String::new());
            let o = Command::new("c:echo").arg("lower").output();
            t.is("another case", o.map(|o| text(&o.stdout)).ok(), Some("lower\n".to_string()));
            let o = Command::new("SYS:C/Echo").arg("path").output();
            t.is("a program by its full path", o.map(|o| text(&o.stdout)).ok(), Some("path\n".to_string()));
            let _ = fs::create_dir_all(format!("{BASE}bin"));
            let _ = fs::copy(me(), format!("{BASE}bin/mine"));
            let o = Command::new("mine").arg("child-exit").arg("3").current_dir(format!("{BASE}bin")).status();
            t.is("a program in the directory of the child", o.map(|s| s.code()).ok(), Some(Some(3)));
            let o = Command::new(OsStr::new("bin/mine")).args(["child-exit", "4"]).status();
            t.is("a relative path", o.map(|s| s.code()).ok(), Some(Some(4)));
            let _ = fs::remove_dir_all(format!("{BASE}bin"));
        }
        "threadio" => {
            // The child of a thread writes where the program writes, also when the thread has ended.
            let s = thread::spawn(|| Command::new("Echo").arg("INFO written by the child of a thread").status()).join().unwrap();
            t.is("a child started in a thread", s.map(|s| s.code()).ok(), Some(Some(0)));
            thread::spawn(|| drop(child(&["child-late", "700"]).spawn().unwrap())).join().unwrap();
            let blocks: Vec<Vec<u8>> = (0..64).map(|n| vec![n as u8; 600]).collect();
            thread::sleep(Duration::from_millis(1500));
            t.check("the memory is sound", blocks.iter().enumerate().all(|(i, b)| b.iter().all(|&x| x == i as u8)), String::new());
        }
        "stdinargs" => {
            // DOS programs read their arguments from their input. Children that inherit it get their own.
            let mut wrong = 0;
            for round in 0..20 {
                let ps: Vec<_> = (0..4).map(|n| {
                    let word = format!("word-{round}-{n}");
                    let p = Command::new("Echo").arg(&word).stdin(Stdio::inherit()).stdout(Stdio::piped()).spawn().unwrap();
                    (word, p)
                }).collect();
                for (word, p) in ps {
                    let got = text(&p.wait_with_output().unwrap().stdout);
                    if got != format!("{word}\n") {
                        wrong += 1;
                        if wrong < 4 { println!("INFO wanted {word:?}, got {got:?}"); }
                    }
                }
            }
            t.is("every child gets its own arguments", wrong, 0);
            // long ones move the buffer of the input; ReadArgs() takes no more than 256 characters
            let long = "x".repeat(230);
            let ps: Vec<_> = (0..6).map(|n| Command::new("Echo").arg(format!("{n}{long}")).stdin(Stdio::inherit()).stdout(Stdio::piped()).spawn().unwrap()).collect();
            let right = ps.into_iter().enumerate().filter(|(n, _)| *n < 6).map(|(n, p)| text(&p.wait_with_output().unwrap().stdout) == format!("{n}{long}\n")).filter(|x| *x).count();
            t.is("long arguments too", right, 6);
            // many at once, so that several are made before the first one reads
            let mut wrong = 0;
            for round in 0..4 {
                let ps: Vec<_> = (0..24).map(|n| Command::new("Echo").arg(format!("many-{round}-{n}")).stdin(Stdio::inherit()).stdout(Stdio::piped()).spawn().unwrap()).collect();
                for (n, p) in ps.into_iter().enumerate() {
                    let got = text(&p.wait_with_output().unwrap().stdout);
                    if got != format!("many-{round}-{n}\n") {
                        wrong += 1;
                        if wrong < 4 { println!("INFO wanted many-{round}-{n}, got {got:?}"); }
                    }
                }
            }
            t.is("24 children at once", wrong, 0);
        }
        "openinput" => {
            // `wait` does not start the child before its input is complete.
            let mut p = child(&["child-stdin"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
            let mut i = p.stdin.take().unwrap();
            let writer = thread::spawn(move || { for _ in 0..5 { i.write_all(b"0123456789").unwrap(); thread::sleep(Duration::from_millis(100)); } });
            let code = p.wait().map(|s| s.code());
            writer.join().unwrap();
            let mut out = String::new();
            p.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            t.is("the child ends well", code.ok(), Some(Some(0)));
            t.check("the child gets the whole input", out.starts_with("READ 50 bytes"), format!("{out:?}"));
        }
        "again" => {
            let mut c = child(&["child-args", "a"]);
            c.stdout(Stdio::piped());
            let first = c.spawn().unwrap().wait_with_output().map(|o| text(&o.stdout)).ok();
            let second = c.spawn().unwrap();
            t.check("the second run of a command has its pipe too", second.stdout.is_some(), String::new());
            t.is("and the same output", second.wait_with_output().map(|o| text(&o.stdout)).ok(), first);
            let _ = fs::create_dir_all(format!("{BASE}bin"));
            fs::copy(me(), format!("{BASE}bin/mine")).unwrap();
            fs::write(format!("{BASE}bin/note"), b"beside the program").unwrap();
            for name in ["./bin/mine", "bin/../bin/mine", "RAM:ami-rust-m1/bin/./mine"] {
                let r = Command::new(name).args(["child-exit", "4"]).status();
                t.check(&format!("the program {name}"), r.as_ref().is_ok_and(|s| s.code() == Some(4)), format!("{r:?}"));
            }
            let o = Command::new("bin/mine").args(["child-cat", "PROGDIR:note"]).output().unwrap();
            t.is("PROGDIR: of a child is its own directory", text(&o.stdout), "beside the program\n".to_string());
            let _ = fs::remove_dir_all(format!("{BASE}bin"));
            let o = child(&["child-args", "a\rb"]).output().unwrap();
            t.is("a carriage return in an argument", text(&o.stdout), "ARG0=\"a\\rb\"\nCOUNT=1\n".to_string());
            let left = || fs::read_dir("T:").unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with("ami-rust-proc")).count();
            let before = left();
            for _ in 0..3 { drop(child(&["child-late", "100"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()); }
            let started = Instant::now();
            while left() != before && started.elapsed() < Duration::from_secs(20) { thread::sleep(Duration::from_millis(100)); }
            t.is("dropped pipes leave no file in T:", left(), before);
            let mut b = child(&["child-stdin"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
            let r = child(&["child-both"]).stdout(b.stdin.take().unwrap()).stderr(Stdio::null()).spawn();
            t.check("the input of a child as the output of another is refused", r.as_ref().is_err_and(|e| e.kind() == ErrorKind::Unsupported), format!("{:?}", r.map(drop)));
            let _ = b.wait();
            let r = child(&["child-env", "X"]).env("X", "a\0b").output();
            t.check("a nul byte in a variable is refused", r.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidInput), format!("{:?}", r.map(|o| text(&o.stdout))));
        }
        _ => println!("modes: basic memory exitcodes args cwd env stdio notfound wait concurrent end-child-running lookup threadio stdinargs openinput again"),
    }
    println!("RESULT process summary {} of {} checks passed", t.total - t.failed, t.total);
    if t.failed == 0 { ExitCode::SUCCESS } else { ExitCode::from(3) }
}
