This directory contains unmodified SHA-256/HMAC support files from
[rweather/arduinolibs](https://github.com/rweather/arduinolibs/tree/37a76b8f7516568e1c575b6dc9268da1ccaac6b6/libraries/Crypto),
commit `37a76b8f7516568e1c575b6dc9268da1ccaac6b6`.

Only SHA256, Hash, Crypto, and their three utility headers are included.
Their MIT license and copyright notices are retained in each source file.
No dependency on PrivacyLRS code is introduced.

`fiat/curve25519_32.h` is `fiat-c/src/curve25519_32.c` from
[mit-plv/fiat-crypto](https://github.com/mit-plv/fiat-crypto/blob/v0.1.6/fiat-c/src/curve25519_32.c)
release v0.1.6 (commit `9d0682462646bf645cba7409fa45794dee0418aa`), unmodified
apart from the file name: it is included by `MurmurX25519.cpp` rather than
compiled on its own. SHA-256 of the file:
`403a8a4431fc85adc030ee0105b694360621cd20de2ae003accafbce661bade1`. It is
licensed MIT OR Apache-2.0 OR BSD-1-Clause; `fiat/LICENSE-MIT` and
`fiat/COPYRIGHT` are copied from the same release.
