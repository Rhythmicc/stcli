/* Built-in default X25519 public key for stcli bench pack.
 * Only the public key is embedded here; the matching private key stays strictly
 * on the offline compute host (ssslab-login-1, mode 0600).
 * Compile-time overrides are reserved strictly for automated unit tests.
 */
#ifndef STCLI_BENCH_KEY_H
#define STCLI_BENCH_KEY_H

#ifndef ST_BENCH_DEFAULT_KEY_ID
#define ST_BENCH_DEFAULT_KEY_ID "ssslab-2026-q4"
#endif

#ifndef ST_BENCH_DEFAULT_PUBKEY_HEX
#define ST_BENCH_DEFAULT_PUBKEY_HEX "88d47013e9bc1d76d6e07a1c5c9674ef41a97c30ba4278690428a00b9adf886e"
#endif

#endif /* STCLI_BENCH_KEY_H */
