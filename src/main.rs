use std::process::exit;

use ark_ingest::config::Config;
use ark_ingest::engine::{Engine, TestsSink};

fn usage() -> ! {
    eprintln!("usage: ark-ingest [--tests] -c <arkime.ini> [-n <node>] [-o key=value ...] -r <file> [-r <file> ...]");
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg_path = None;
    let mut node = "test".to_string();
    let mut files = Vec::new();
    let mut tests = false;
    let mut overrides: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match a {
            "--tests" => tests = true,
            "-c" | "--config" => cfg_path = Some(val()),
            "-n" | "--node" => node = val(),
            "-r" | "--pcapfile" => files.push(val()),
            "-o" | "--option" => overrides.push(val()),
            "-h" | "--help" => usage(),
            o => {
                eprintln!("unknown option {o}");
                usage();
            }
        }
        i += 1;
    }
    let Some(cfg_path) = cfg_path else { usage() };
    if files.is_empty() {
        usage();
    }
    let mut text = match std::fs::read_to_string(&cfg_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ERROR - can't read {cfg_path}: {e}");
            exit(1);
        }
    };
    // `-o key=value` overrides everything (like Arkime): appended to the node section, which wins.
    if !overrides.is_empty() {
        text.push_str(&format!("\n[{node}]\n"));
        for o in &overrides {
            if !o.contains('=') {
                eprintln!("ERROR - -o requires key=value, got '{o}'");
                exit(1);
            }
            text.push_str(o);
            text.push('\n');
        }
    }
    let cfg = match Config::from_text(&text, &node) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR - {e}");
            exit(1);
        }
    };
    if !tests {
        eprintln!("NOTE - only --tests output is implemented; writing it to stderr");
    }
    let mut engine = match Engine::new(cfg) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("ERROR - {e}");
            exit(1);
        }
    };
    // Documents go to stderr in Arkime's --tests format; diagnostics are buffered to stdout.
    let stderr = std::io::BufWriter::with_capacity(1 << 20, std::io::stderr());
    let mut sink = TestsSink::new(stderr);
    for (idx, f) in files.iter().enumerate() {
        if let Err(e) = engine.file(f, idx as u32, &mut sink) {
            println!("ERROR - {e}");
        }
    }
    engine.finish(&mut sink);
    sink.finish();
    if let Some(line) = ark_ingest::engine::python_finish() {
        println!("{line}");
    }
}
