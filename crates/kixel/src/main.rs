const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    match std::env::args().nth(1).as_deref() {
        None | Some("-h") | Some("--help") => print_help(),
        Some("-V") | Some("--version") => println!("kixel {VERSION}"),
        Some(argument) => {
            eprintln!("error: unrecognized argument: {argument}");
            eprintln!("Try 'kixel --help' for more information.");
            std::process::exit(2);
        }
    }
}

fn print_help() {
    println!("kixel {VERSION}");
    println!();
    println!("Usage: kixel [OPTIONS]");
    println!();
    println!("Options:");
    println!("  -h, --help       Print help");
    println!("  -V, --version    Print version");
}
