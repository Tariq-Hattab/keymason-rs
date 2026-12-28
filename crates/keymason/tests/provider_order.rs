// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! OpenSSL reuses its first random generator. Each startup order needs a
//! fresh process so one test cannot determine the outcome of the next.

use keymason::{
    DigestRequest, ErrorKind, Library, Requirement, random_bytes, random_key, self_test,
};

fn check_shared_providers() {
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for restricted in [true, false, true, false] {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for _ in 0..8 {
                    let library = Library::approved_only().unwrap();
                    let library = if restricted {
                        library.allow_only_algorithms(["sha384"])
                    } else {
                        library
                    };
                    let request = DigestRequest {
                        algorithm: "SHA2-256",
                        data: b"shared context",
                        output_bytes: None,
                    };
                    if restricted {
                        assert!(library.digest(&request).is_err());
                    } else {
                        assert_eq!(library.digest(&request).unwrap().len(), 32);
                    }
                    assert_eq!(random_key(32).unwrap().len(), 32);
                }
            });
        }
    });
}

#[test]
fn approved_random_generation_requires_an_approved_primary() {
    const APPROVED_FIRST: &str = "KEYMASON_TEST_APPROVED_FIRST";
    if std::env::var_os(APPROVED_FIRST).is_some() {
        check_shared_providers();
        Library::unrestricted().unwrap();
        openssl::rand::rand_priv_bytes(&mut [0; 16]).unwrap();
        let works = || {
            self_test().unwrap();
            assert_eq!(random_bytes(16).unwrap().len(), 16);
            assert_eq!(random_key(32).unwrap().len(), 32);
        };
        works();
        std::thread::spawn(works).join().unwrap();
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env(APPROVED_FIRST, "1")
        .status()
        .unwrap();
    assert!(status.success(), "{status}");

    Library::unrestricted().unwrap();
    openssl::rand::rand_priv_bytes(&mut [0; 16]).unwrap();
    let error = self_test().expect_err("the primary was already selected");
    assert!(
        error
            .message()
            .contains("primary generator is outside the FIPS provider"),
        "{error}"
    );
    // A failed setup cannot authorize a later draw, even when the calling
    // thread has never used its own public or private generator.
    let refuses = || {
        for result in [
            random_bytes(16).map(drop),
            random_key(32).map(drop),
            Library::approved_only().map(drop),
            self_test().map(drop),
        ] {
            assert_eq!(
                result.unwrap_err().kind(),
                ErrorKind::Environment(Requirement::FipsProvider)
            );
        }
    };
    refuses();
    std::thread::spawn(refuses).join().unwrap();
}
