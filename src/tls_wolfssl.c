#include <stdbool.h>
#include <stdlib.h>
#include <user_settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include "tls.h"
#include "portal.h"
#include "config.h"
#include "debug.h"

typedef struct wolfssl_ctx_t {
    bool isInitialized; 
    WOLFSSL_CTX *ssl_ctx; 
    WOLFSSL *ssl; 
} wolfssl_ctx_t; 

/* custom callback used by wolfssl during certificate verification failure */
static int verify_spki_hash(int preverify_ok, WOLFSSL_X509_STORE_CTX *store)
{
    int result = 0; 
    bool isInit = false; 
    unsigned char *spki = NULL; 
    wc_Sha256 sha = {0}; 

    /* ignoring, we are making our decision based on the spki hash comparison */
    (void)preverify_ok; 

    /* get a copy of the certificate */
    WOLFSSL_X509 *cert = wolfSSL_X509_STORE_CTX_get_current_cert(store);
    if (NULL == cert)
    {
        goto exit; 
    }

    /* get the required length of the DER-encoded SPKI and then allocate */
    int len = 0;
    if (SSL_SUCCESS != wolfSSL_X509_get_pubkey_buffer(cert, NULL, &len))
    {
        goto exit; 
    }

    spki = calloc(sizeof(unsigned char), len); 
    if(NULL == spki)
    {
        goto exit; 
    }

    /* obtain the SPKI and perform required hashing for comparison */
    if (SSL_SUCCESS != wolfSSL_X509_get_pubkey_buffer(cert, spki, &len))
    {
        goto exit; 
    }

    unsigned char hash[WC_SHA256_DIGEST_SIZE] = {0}; 
    if (0 != wc_InitSha256(&sha))
    {
        goto exit; 
    }

    isInit = true; 

    if (0 != wc_Sha256Update(&sha, spki, len))
    {
        goto exit; 
    }

    if (0 != wc_Sha256Final(&sha, hash))
    {
        goto exit; 
    }

    /* compare against the pinned hash */
    /* you'll need access to config->spki here — 
       pass it via wolfSSL_SetIOReadCtx or a static/global */

    // if (0 == memcmp(hash, pinned_spki, WC_SHA256_DIGEST_SIZE))
    // {
    //     return 1;  /* accept */
    // }

    // allocate on heap 
exit: 
    if(spki)
    {
        free(spki); 
    }
    
    if(!isInit)
    {
        wc_Sha256Free(&sha);
    }

    return result; 
}

tls_conn_t *tls_new(portal_config_t *config)
{
    bool result = false; 
    tls_conn_t *tls = NULL; 
    wolfssl_ctx_t *ctx = NULL; 

    DBG("Initializing WolfSSL..."); 

    if(NULL == config)
    {
        DBG("Invalid parameter(s)"); 
        goto exit; 
    }

    /* allocation of both structures to store underlying session and ssl/tls context */
    tls = calloc(sizeof(unsigned char), sizeof(tls_conn_t)); 
    if(NULL == tls)
    {
        DBG("Unable to allocate %zu bytes for tls_conn_t", sizeof(tls_conn_t)); 
        goto exit; 
    }

    tls->fd = INVALID_SOCKET_FD; 

    ctx = calloc(sizeof(unsigned char), sizeof(wolfssl_ctx_t));
    if(NULL == ctx)
    {
        DBG("Unable to allocate %zu bytes for wolfssl_ctx_t", sizeof(wolfssl_ctx_t)); 
        goto exit; 
    }

    tls->ctx = ctx; 

    /* initialize wolfssl and set method based off runtime configuration */
    if(SSL_SUCCESS != wolfSSL_Init())
    {
        DBG("wolfSSL_Init() error"); 
        goto exit; 
    }

    ctx->isInitialized = true; 

    WOLFSSL_METHOD *method = (config->portal_mode == MODE_CALLBACK) \
        ? wolfTLSv1_3_client_method() : wolfTLSv1_3_server_method();

    if(NULL == method)
    {
        DBG("wolfTLSv1_3_server_method()/wolfTLSv1_3_client_method() error"); 
        goto exit; 
    }

    /* this function will take ownership of the WOLFSSL_METHOD *, we do not need to free on success or failure */
    ctx->ssl_ctx = wolfSSL_CTX_new(method); 
    if (NULL ==  ctx->ssl_ctx)
    {
        DBG("wolfSSL_CTX_new()"); 
        goto exit;
    }

    /* import the client certificate and private key */
    if(SSL_SUCCESS != wolfSSL_CTX_use_certificate_buffer(ctx->ssl_ctx, config->client_cert.data, config->client_cert.len, SSL_FILETYPE_ASN1))
    {
        DBG("wolfSSL_CTX_use_certificate_buffer() error"); 
        goto exit; 
    }

    if(SSL_SUCCESS != wolfSSL_CTX_use_PrivateKey_buffer(ctx->ssl_ctx, config->private_key.data, config->private_key.len, SSL_FILETYPE_ASN1))
    {
        DBG("wolfSSL_CTX_use_PrivateKey_buffer() error"); 
        goto exit; 
    }

    /* setup mtls and spki validation */
    wolfSSL_CTX_set_verify(ctx->ssl_ctx, WOLFSSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_spki_hash); 

    /* setup ssl instance */

    /* setup vtable */

    result = true; 

exit: 
    if(!result && tls)
    {
        tls_destroy(&tls); 
    }

    return tls; 
}

void tls_destroy(tls_conn_t **tls_conn)
{
    if(NULL == tls_conn || NULL == *tls_conn)
    {
        goto exit; 
    }

    wolfssl_ctx_t *ctx = (*tls_conn)->ctx; 
    if (ctx)
    {

        if(ctx->ssl_ctx)
        {
            wolfSSL_CTX_free(ctx->ssl_ctx); 
        }

        if(ctx->isInitialized)
        {
            wolfSSL_Cleanup(); 
        }

        free(ctx);
    }

    free(*tls_conn); 
    *tls_conn = NULL; 

exit: 
    return; 
}

// SSL_new()  SSL_free() (SSL_Shutdown() ||wolfSSL_shutdown) SSL_set_fd()
// create hash wrapper function to braek from the callback a bit
// create custom destroy function as intended, and then link to that. do that once done and we can break down the tls_destroy appropriately

