//! The closed-map CBOR codec that the control socket and the local channel share: a map whose keys are a fixed set,
//! read and written in one order, with any other key refused, and the error it gives.
