use ozmad::ozmafs_remote_origin::fetch_verified_object;
use ozmaro01_readonly_provider::{FileDevice, Origin, Provider};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let device = FileDevice(std::fs::File::open(&args[1]).unwrap());
    let pin = std::array::from_fn(|i| u8::from_str_radix(&args[2][2 * i..2 * i + 2], 16).unwrap());
    let provider = Provider::open(&device, pin, &mut [0; 4096]).unwrap();
    let mut origin = Origin {
        provider: &provider,
        bindings: [(
            args[4].clone(),
            (args[3].clone(), "native".into(), provider.head()),
        )]
        .into(),
    };
    let data = fetch_verified_object(&mut origin, &args[4]).unwrap();
    println!("verified {} bytes", data.len());
}
