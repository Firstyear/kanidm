macro_rules! interruptable {
    ($f:expr) => {
        loop {
            match $f {
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                r => break r,
            }
        }
    };
}
