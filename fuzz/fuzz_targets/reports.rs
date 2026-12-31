//! What goes into a usage-log export without keys or names, and the answer of the DNS leak test.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxiwg_reports::usage::{anonymize_conf, scrub};

const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

fuzz_target!(|text: &str| {
    let _ = oxiwg_dnsleak::parse_result(text);
    let _ = anonymize_conf(text);
    assert!(!scrub(&format!("{text} {KEY} {text}")).contains(KEY));
    let home = scrub(&format!("{text}\n/home/somebody/x"));
    assert!(!home.contains("/home/somebody"), "{home}");
});
