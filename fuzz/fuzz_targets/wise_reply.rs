#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ark_ingest::fuzzkit::wise_reply(data);
});
