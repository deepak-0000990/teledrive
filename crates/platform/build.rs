#[cfg(windows)]
fn main() {
    winfsp::build::winfsp_link_delayload();
}

#[cfg(not(windows))]
fn main() {}
