//! Failure budgets: the failed attempts counted for each key, and the policies that bound how many keys are kept,
//! hashed into buckets or named one by one, so that a flood of failures cannot grow memory without limit.

pub(crate) mod hashed_buckets;
