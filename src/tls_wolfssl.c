#include <stdbool.h>
#include <stdlib.h>
#include <user_settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include "tls.h"
#include "portal.h"
#include "config.h"
#include "token.h"
#include "debug.h"

/* 
* wolfssl required session and instance structures
* stored in a single structure to support tls generics
*/
typedef struct wolfssl_ctx_t {
    bool isInitialized; 
    WOLFSSL_CTX *ssl_ctx; 
    WOLFSSL *ssl; 
} wolfssl_ctx_t; 

/* static declarations */
static tls_conn_status_t w_connect(struct tls_conn_t *conn, portal_config_t *config); 
// static tls_conn_status_t w_listen(tls_conn_t *conn, portal_config_t *config, CancellationToken *token); 
// static tls_conn_status_t w_send(struct tls_conn_t *conn, const unsigned char *buf, size_t len); 
// static tls_conn_status_t w_recv(struct tls_conn_t *conn, unsigned char *buf, size_t len); 
// static tls_conn_status_t w_destroy(void *ctx); 

/* debug callback for wolfssl error printing */
#ifdef PORTAL_DEBUG
void w_printdebug(const int logLevel, const char* const logMessage)
{
    if(NULL == logMessage)
    {
        return; 
    }

    (void)logLevel; 

    DBG("%s", logMessage); 
    return; 
}
#endif 

/* custom callback used by wolfssl during certificate verification failure */
static int verify_spki_hash(int preverify_ok, WOLFSSL_X509_STORE_CTX *store)
{
    int result = 0; 
    bool isInit = false; 
    unsigned char *spki = NULL; 
    wc_Sha256 sha = {0}; 

    if(NULL == store || NULL == store->userCtx)
    {
        goto exit; 
    }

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

    spki = calloc(1, len); 
    if(NULL == spki)
    {
        goto exit; 
    }

    /* obtain the SPKI and perform required hashing for comparison */
    if (SSL_SUCCESS != wolfSSL_X509_get_pubkey_buffer(cert, spki, &len))
    {
        goto exit; 
    }

    if (0 != wc_InitSha256(&sha))
    {
        goto exit; 
    }

    isInit = true; 

    if (0 != wc_Sha256Update(&sha, spki, len))
    {
        goto exit; 
    }

    unsigned char hash[WC_SHA256_DIGEST_SIZE] = {0}; 
    if (0 != wc_Sha256Final(&sha, hash))
    {
        goto exit; 
    }

    /* compare patched spki to calculated hash */
    if (0 == memcmp(hash, ((portal_config_t*)store->userCtx)->spki.data, WC_SHA256_DIGEST_SIZE))
    {
        return 1;  
    }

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

/* creates a new ssl session from the derived context and attempts to perform a connection to the provided address */
static tls_conn_status_t w_connect(struct tls_conn_t *conn, portal_config_t *config)
{
    int temp_fd = INVALID_SOCKET_FD; 
    tls_conn_status_t status = TLS_INVALID_ARGS; 

    DBG("w_connect..."); 

    if(NULL == conn || NULL == conn->ctx || NULL == conn->connect || NULL == config)
    {
        DBG("invalid paramater(s)"); 
        goto exit; 
    }

    /* expose underlying structure */
    wolfssl_ctx_t *ctx = conn->ctx; 

    /* create ssl instance */
    ctx->ssl = wolfSSL_new(ctx->ssl_ctx); 
    if(NULL == ctx->ssl)
    {
        DBG("unable to create ssl instance"); 
        status = TLS_INTERNAL_ERR; 
        goto exit; 
    }

    /* create initial socket and attempt connection */
    


exit: 
    return status; 
}

tls_conn_t *tls_new(portal_config_t *config)
{
    bool result = false; 
    tls_conn_t *tls = NULL; 
    wolfssl_ctx_t *ctx = NULL; 

    DBG("Initializing WolfSSL..."); 

#ifdef PORTAL_DEBUG
    if (0 != wolfSSL_SetLoggingCb(w_printdebug))
    {
        goto exit; 
    }

    if (0 != wolfSSL_Debugging_ON())
    {
        goto exit; 
    }
#endif 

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
        goto exit; 
    }

    ctx->isInitialized = true; 

    WOLFSSL_METHOD *method = (config->portal_mode == MODE_CALLBACK) \
        ? wolfTLSv1_3_client_method() : wolfTLSv1_3_server_method();

    if(NULL == method)
    {
        goto exit; 
    }

    /* this function will take ownership of the WOLFSSL_METHOD *, we do not need to free on success or failure */
    ctx->ssl_ctx = wolfSSL_CTX_new(method); 
    if (NULL ==  ctx->ssl_ctx)
    {
        goto exit;
    }

    /* import the client certificate and private key */
    if(SSL_SUCCESS != wolfSSL_CTX_use_certificate_buffer(ctx->ssl_ctx, config->client_cert.data, config->client_cert.len, SSL_FILETYPE_ASN1))
    {
        goto exit; 
    }

    if(SSL_SUCCESS != wolfSSL_CTX_use_PrivateKey_buffer(ctx->ssl_ctx, config->private_key.data, config->private_key.len, SSL_FILETYPE_ASN1))
    {
        goto exit; 
    }

    /* store spki hash within the store for retrieval on spki validation */
    wolfSSL_CTX_SetCertCbCtx(ctx->ssl_ctx, (void *)slice_get(&config->spki, 0)); 

    /* setup mtls and spki validation */
    wolfSSL_CTX_set_verify(ctx->ssl_ctx, WOLFSSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_spki_hash); 

    /* setup vtable */
    tls->connect = w_connect; 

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
        if(ctx->ssl)
        {
            wolfSSL_shutdown(ctx->ssl); 
            wolfSSL_free(ctx->ssl); 
        }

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

// wolfSSL_new(), wolfSSL_free(), wolfSSL_shutdown(), wolfSSL_set_fd() -- per instance, so not performed on session 
// once all destroy functionality is present for connect and listen on initial, lets rework destroy to call into the private destroy 
