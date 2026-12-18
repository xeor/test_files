use smallvec::SmallVec;

fn main() {
    let mut v: SmallVec<[u8; 4]> = SmallVec::new();
    v.extend_from_slice(b"Hello world");
    println!("{}", String::from_utf8_lossy(&v));
}
