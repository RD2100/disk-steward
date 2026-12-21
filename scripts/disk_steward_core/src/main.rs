fn main() {
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(disk_steward_core::cli::run(&args));
}