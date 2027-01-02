//! Keep declaration order, spelling, binding and generated diagnostics aligned.
use super::*;
use proptest::prelude::*;

fn argument() -> impl Strategy<Value = OsString> {
    let flags: Vec<_> = UsageCli::command()
        .flags
        .iter()
        .flat_map(|f| f.longs)
        .copied()
        .collect();
    let flag = prop::sample::select(flags);
    prop_oneof![
        flag.clone().prop_map(|name| format!("--{name}")),
        (flag, ".*").prop_map(|(name, value)| format!("--{name}={value}")),
        prop::sample::select(
            ["--", "word", "-", "yes", "1", "x=y", "-hV", "-V", "--help"]
                .map(String::from)
                .to_vec()
        ),
    ]
    .prop_map(OsString::from)
}

fn compare(args: &[OsString]) {
    let refs: Vec<_> = args.iter().map(OsString::as_os_str).collect();
    let expected = match UsageCli::parse_from(&refs) {
        Ok(cli) => cli
            .into_cli(std::env::var_os("KIXEL_TOKEN_FILE"))
            .map(Box::new)
            .map(Parsed::Run),
        Err(usage_rs::Error::Help { cmd, long }) => Ok(Parsed::Answer(
            usage_rs::help::render(UsageCli::spec(), cmd, long).unwrap(),
        )),
        Err(usage_rs::Error::Version { .. }) => Ok(Parsed::Answer(format!(
            "kixel {}",
            env!("CARGO_PKG_VERSION")
        ))),
        Err(error) => Err(usage_rs::render_failure(UsageCli::spec(), &refs, &error)
            .trim_end()
            .to_owned()),
    };
    let actual = Cli::parse(args.iter().cloned());
    assert_eq!(format!("{actual:?}"), format!("{expected:?}"), "{args:?}");
}

#[test]
fn every_spelling_binds_and_diagnoses_the_declared_field() {
    for flag in UsageCli::command().flags {
        for name in flag.longs {
            let flag = format!("--{name}");
            compare(&[flag.clone().into()]);
            compare(&[format!("{flag}=yes").into()]);
            compare(&[format!("{flag}=a").into(), format!("{flag}=b").into()]);
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                compare(&[OsString::from_vec([flag.as_bytes(), b"=a\xff"].concat())]);
            }
        }
    }
}

proptest! {
    #[test]
    fn declared_flags_match_the_help_spec(args in prop::collection::vec(argument(),0..12)) {
        compare(&args);
    }
}
