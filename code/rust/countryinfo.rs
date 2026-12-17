// Needs serde_json: see code/manifest/Cargo.toml
use serde::Deserialize;
use std::collections::HashMap;
use std::{env, fs, process};

#[derive(Deserialize)]
struct Country {
    population: u64,
    languages: Vec<String>,
}

fn main() {
    let path = env::args().nth(1).unwrap_or_else(|| "data/countryinfo.json".into());
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        process::exit(1);
    });
    let data: HashMap<String, Country> = serde_json::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        process::exit(1);
    });

    let mut rows: Vec<_> = data.iter().collect();
    rows.sort_by(|a, b| b.1.population.cmp(&a.1.population));
    for (name, c) in &rows {
        println!("{:<10} {:>12}  {}", name, c.population, c.languages.join(", "));
    }
    println!("{:<10} {:>12}", "total", rows.iter().map(|(_, c)| c.population).sum::<u64>());
}
