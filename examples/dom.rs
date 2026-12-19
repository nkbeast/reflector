//! Reads script files (or pages) for DOM-based XSS flows:
//! `cargo run --release --example dom -- app.js page.html`

use std::io::Read;

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let read = |path: &str| -> Option<String> {
        if path == "-" {
            let mut input = String::new();
            return std::io::stdin().read_to_string(&mut input).ok().map(|_| input);
        }
        std::fs::read_to_string(path).ok()
    };
    for path in &paths {
        let Some(text) = read(path) else {
            eprintln!("! cannot read {path}");
            continue;
        };
        let started = std::time::Instant::now();
        let scripts = reflector::dom::scripts(&text);
        let mut analyses = Vec::new();
        if scripts.is_empty() {
            analyses.push((0usize, reflector::dom::analyze(&text)));
        }
        for script in &scripts {
            if script.src.is_none() && !script.not_javascript {
                analyses.push((script.line, reflector::dom::analyze(&text[script.start..script.end])));
            }
        }
        let took = started.elapsed();
        println!("{}: {} bytes, {} script(s), {} binding(s), {took:?}", path, text.len(), scripts.len(), reflector::dom::bindings(&text).len());
        for (line, analysis) in &analyses {
            for flow in &analysis.flows {
                let element = flow.element.as_ref().map(|e| format!("  <#{e}>")).unwrap_or_default();
                println!("  [{:?}] {} -> {}  ({}:{}){}", flow.severity, flow.source, flow.sink, line + flow.line - 1, flow.snippet, element);
            }
        }
        let sources: Vec<&str> = analyses.iter().flat_map(|(_, a)| a.sources.iter().map(String::as_str)).collect();
        println!("  sources read: {}", sources.join(", "));
    }
}
