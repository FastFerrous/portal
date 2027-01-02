#ifndef PORTAL_USER_SETTINGS_H
#define PORTAL_USER_SETTINGS_H

/* TLS 1.3 only */
#define WOLFSSL_TLS13
#define NO_OLD_TLS

/* ECC with P-256 */
#define HAVE_ECC
#define ECC_SHAMIR
#define TFM_ECC256
#define HAVE_SUPPORTED_CURVES
#define ECC_MIN_KEY_SZ 224

/* cipher suites */
#define HAVE_AESGCM
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH

/* hashing */
#define WOLFSSL_SHA224
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256
#define HAVE_HKDF
#define HAVE_HASHDRBG

/* TLS extensions */
#define HAVE_TLS_EXTENSIONS
#define HAVE_SNI
#define HAVE_ENCRYPT_THEN_MAC
#define HAVE_EXTENDED_MASTER
#define HAVE_SERVER_RENEGOTIATION_INFO

/* hardening */
#define WOLFSSL_HARDEN_TLS 112
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

/* X509 helpers for verify callback (minimal OpenSSL compat) */
#define OPENSSL_EXTRA_X509_SMALL
#define KEEP_PEER_CERT

/* strip unused algorithms and data */
#define NO_ERROR_STRINGS
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_PSK
#define NO_DES3
#define NO_DES3_TLS_SUITES
#define NO_RC4
#define NO_MD4
#define NO_PKCS12

/* no filesystem — certs loaded from buffers */
#define NO_FILESYSTEM

/* entropy via getrandom() syscall — no filesystem needed */
#define WOLFSSL_GETRANDOM

/* debug: compiled in unconditionally, activated at runtime by wolfSSL_Debugging_ON() */
#define DEBUG_WOLFSSL

/* misc */
#define WOLFSSL_AES_CBC_LENGTH_CHECKS
#define WOLFSSL_EXTRA_ALERTS
#define WOLFSSL_CHECK_ALERT_ON_ERR
#define WOLFSSL_BASE64_ENCODE
#define WOLFSSL_USE_ALIGN
#define WC_RNG_AUTOFORK
#define WC_NO_ASYNC_THREADING
#define NO_DO178
#define NO_SESSION_CACHE_REF

#endif
