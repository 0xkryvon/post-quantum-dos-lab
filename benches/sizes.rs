//! Prints what each scheme puts on the wire, as CSV.

fn main() {
    println!("id,name,library,public_key_bytes,signature_bytes,auth_bytes");
    for scheme in pq_schemes::all() {
        let info = scheme.info();
        println!(
            "{},{},\"{}\",{},{},{}",
            info.id,
            info.name,
            info.library,
            info.public_key_len,
            info.signature_len,
            info.auth_bytes()
        );
    }
}
