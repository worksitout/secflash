// Sample for the Rust random rule: must stay quiet. Secrets from the secure generators, and the
// fast ones for things that are not secrets (a retry delay, sampling, shuffled test data).
use rand::distributions::Alphanumeric;
use rand::rngs::{OsRng, SmallRng, StdRng};
use rand::{Rng, RngCore, SeedableRng};

pub fn session_token() -> String {
    rand::thread_rng().sample_iter(&Alphanumeric).take(32).map(char::from).collect()
}

pub fn api_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

pub fn reset_code() -> u32 {
    let mut rng = StdRng::from_entropy();
    rng.gen_range(100_000..999_999)
}

pub fn retry_delay_ms() -> u64 {
    fastrand::u64(100..500)
}

pub fn sample_requests(rate: f64) -> bool {
    let mut rng = SmallRng::from_entropy();
    rng.gen_bool(rate)
}

pub fn shuffled_rows(seed: u64, rows: &mut [Row]) {
    let mut rng = StdRng::seed_from_u64(seed);
    rows.shuffle(&mut rng);
}
