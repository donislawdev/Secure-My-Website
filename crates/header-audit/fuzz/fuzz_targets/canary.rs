//! A fault on purpose. The run is only believed once it has found this one: a fuzzer that
//! does not see which branches an input takes would need years for four exact bytes, and
//! one that sees them needs a second.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut bytes = data.iter();
    if bytes.next() == Some(&b'F')
        && bytes.next() == Some(&b'U')
        && bytes.next() == Some(&b'Z')
        && bytes.next() == Some(&b'Z')
    {
        panic!("the canary was found");
    }
});
