// SPDX-FileCopyrightText: 2026 Tariq Hattab
// SPDX-FileContributor: Tariq Hattab
// SPDX-License-Identifier: Apache-2.0 OR MIT

mod algorithm;
mod ccm;
mod chacha20_poly1305;
pub(crate) mod gcm;
mod one_time_key;
mod sealed;
mod service;
mod tag;

pub use algorithm::Aead;
pub(crate) use algorithm::Mode;
pub(crate) use sealed::{message_key, open, seal};
pub(crate) use service::execute;
