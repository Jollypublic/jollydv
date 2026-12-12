//! A map with a fixed cap on its keys, generic over the key, that the sign-in rate limits keep their per-source and
//! per-user state in: a new key past the cap gets one fixed answer, so a flood of keys cannot grow memory.
