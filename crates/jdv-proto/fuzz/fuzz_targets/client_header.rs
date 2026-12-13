#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| jdv_proto::fuzzing::client_header(data));
