#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ark_ingest::fuzzkit::flow(ark_ingest::fuzzkit::targets::TCP_ANY, data);
});
