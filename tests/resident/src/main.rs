//! Started again and again from one copy in memory (`Resident`), as the shell does it.
//!
//! Every run looks at variables that an earlier run has changed. They must have the values of the
//! file again: `.data` and `.bss` of the program, of `std` and of the C library below it.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use std::{env, process, thread};

static ZERO: AtomicU32 = AtomicU32::new(0);
static SEVEN: AtomicU32 = AtomicU32::new(7);
static TEXT: OnceLock<String> = OnceLock::new();
static LIST: Mutex<Vec<String>> = Mutex::new(Vec::new());
static NAMES: [&str; 2] = ["first", "second"];
static NAME: Mutex<&&str> = Mutex::new(&NAMES[0]);

thread_local! {
    static LOCAL: std::cell::RefCell<Vec<u32>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Changes every variable and says whether all of them were as in the file before.
fn first_use() -> bool {
    let mut fresh = ZERO.fetch_add(1, Ordering::Relaxed) == 0;
    fresh &= SEVEN.fetch_add(1, Ordering::Relaxed) == 7;
    fresh &= TEXT.get().is_none();
    TEXT.get_or_init(|| "kept on the heap".repeat(4));
    fresh &= LIST.lock().is_ok_and(|mut list| {
        list.push("entry".repeat(20));
        list.len() == 1
    });
    fresh &= NAME.lock().is_ok_and(|mut name| {
        let was = **name;
        *name = &NAMES[1];
        was == "first"
    });
    fresh & LOCAL.with_borrow_mut(|local| {
        local.push(1);
        local.len() == 1
    })
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let mode = arguments.first().map_or("run", String::as_str);
    let words = arguments.get(1..).unwrap_or_default();
    let fresh = first_use();
    let verdict = if fresh { "fresh" } else { "FAIL: changed by an earlier run" };
    println!("RESULT {mode} {words:?}: {verdict}");

    // What std keeps for the whole run: buffers, the main thread's handle, hash keys, a new thread.
    let sum = thread::spawn(|| (1..=10).sum::<u32>()).join().unwrap_or(0);
    let map: HashMap<_, _> = words.iter().enumerate().collect();
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line).is_ok();
    println!("RESULT {mode} std: {}", if sum == 55 && map.len() == words.len() && read { "ok" } else { "FAIL" });

    match mode {
        "hold" => {
            thread::sleep(Duration::from_secs(4));
            println!("RESULT held: {}", if ZERO.load(Ordering::Relaxed) == 1 { "undisturbed" } else { "FAIL" });
        }
        "abort" => process::abort(),
        "panic" => panic!("on purpose"),
        "exit" => {
            print!("RESULT exit without a line end");
            let _ = std::io::stdout().flush();
            process::exit(5);
        }
        _ => {}
    }
}
