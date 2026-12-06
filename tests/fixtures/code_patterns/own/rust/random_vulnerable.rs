// Sample for the Rust random rule: a fast generator, not made for secrets, making a token, a
// code or a key.
use rand::distributions::Alphanumeric;
use rand::rngs::{SmallRng, StdRng};
use rand::{Rng, SeedableRng};

pub fn session_token() -> String {
    let mut rng = SmallRng::from_entropy(); // expect: own-rs-random
    (0..32).map(|_| rng.sample(Alphanumeric) as char).collect()
}

pub fn reset_code() -> u32 {
    fastrand::u32(100_000..999_999) // expect: own-rs-random
}

pub fn make_api_key(user_id: u64) -> String {
    let mut rng = StdRng::seed_from_u64(user_id); // expect: own-rs-random
    format!("{:032x}", rng.gen::<u128>())
}

pub fn otp() -> u64 {
    let mut rng = oorandom::Rand64::new(42); // expect: own-rs-random
    rng.rand_range(0..1_000_000)
}
