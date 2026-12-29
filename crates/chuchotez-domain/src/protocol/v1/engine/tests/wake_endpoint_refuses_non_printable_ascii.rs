//! Wake.endpoint is printable ASCII.

#[test]
fn wake_endpoint_refuses_non_printable_ascii() {
    assert!(
        crate::protocol::v1::Wake::try_new("https://push.example/\tx", &[4; 65], &[5; 16], None)
            .is_err(),
        "Wake.endpoint is printable ASCII"
    );
}
