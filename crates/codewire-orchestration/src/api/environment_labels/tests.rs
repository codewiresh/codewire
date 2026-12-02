use super::*;

#[test]
fn a_refusal_is_a_field_violation_naming_the_label_and_the_limit() {
    let AppError::Validation { errors } = label_refusal(LabelError::ValueLength("team".into()))
    else {
        panic!("a label refusal is a validation error");
    };
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].path, "/labels");
    assert!(
        errors[0].message.contains("\"team\""),
        "{}",
        errors[0].message
    );
    assert!(errors[0].message.contains("256"), "{}", errors[0].message);

    let AppError::Validation { errors } = label_refusal(LabelError::SetAndRemoved("team".into()))
    else {
        panic!("a label refusal is a validation error");
    };
    assert_eq!(errors[0].path, "/remove");
    assert!(
        errors[0].message.contains("\"team\""),
        "{}",
        errors[0].message
    );
}
