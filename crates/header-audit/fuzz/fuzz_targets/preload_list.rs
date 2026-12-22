#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| header_audit::fuzzing::preload_list(data));
