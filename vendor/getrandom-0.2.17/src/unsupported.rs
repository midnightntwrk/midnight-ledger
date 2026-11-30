//! Backend that always fails. Midnight patch, mirroring the `unsupported` backend of
//! getrandom 0.3+: for hosts with no entropy source, where asking for randomness is a bug.
use crate::Error;
use core::mem::MaybeUninit;

pub fn getrandom_inner(_dest: &mut [MaybeUninit<u8>]) -> Result<(), Error> {
    Err(Error::UNSUPPORTED)
}
