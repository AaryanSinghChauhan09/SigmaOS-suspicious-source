fn main() {
    let prog = std::env::args()
        .next()
        .unwrap_or_else(|| "suspicious-source".to_string());
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(sigmaos_suspicious_source::run(&args, &prog));
}
