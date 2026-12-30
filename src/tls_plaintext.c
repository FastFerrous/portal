#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include "tls.h"
#include "debug.h"

static tls_conn_status_t pt_connect(tls_conn_t *conn, portal_config_t *config)
{
    if(NULL == conn || NULL == config)
    {
        return TLS_INVALID_PTR;
    }

    /* null terminate address for getaddrinfo */
    char host[256] = {0};
    if(config->address.len >= sizeof(host))
    {
        return TLS_INVALID_ARGS;
    }
    memcpy(host, config->address.data, config->address.len);

    char port_str[6] = {0};
    snprintf(port_str, sizeof(port_str), "%u", config->port);

    struct addrinfo hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if(0 != getaddrinfo(host, port_str, &hints, &res))
    {
        DBG("Failed to resolve host: %s", host);
        return TLS_CONNECT_ERR;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if(-1 == fd)
    {
        DBG("Failed to create socket");
        freeaddrinfo(res);
        return TLS_CONNECT_ERR;
    }

    if(-1 == connect(fd, res->ai_addr, res->ai_addrlen))
    {
        DBG("Failed to connect to %s:%u", host, config->port);
        close(fd);
        freeaddrinfo(res);
        return TLS_CONNECT_ERR;
    }

    freeaddrinfo(res);
    conn->fd = fd;

    DBG("Connected to %s:%u", host, config->port);
    return TLS_SUCCESS;
}

static tls_conn_status_t pt_listen(tls_conn_t *conn, portal_config_t *config, CancellationToken *token)
{
    if(NULL == conn || NULL == config)
    {
        return TLS_INVALID_PTR;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(-1 == fd)
    {
        DBG("Failed to create socket");
        return TLS_BIND_ERR;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(config->port);

    if(-1 == bind(fd, (struct sockaddr *)&addr, sizeof(addr)))
    {
        DBG("Failed to bind on port %u", config->port);
        close(fd);
        return TLS_BIND_ERR;
    }

    if(-1 == listen(fd, 1))
    {
        DBG("Failed to listen");
        close(fd);
        return TLS_BIND_ERR;
    }

    DBG("Listening on port %u", config->port);

    int client_fd = accept(fd, NULL, NULL);
    if(-1 == client_fd)
    {
        DBG("Failed to accept connection");
        close(fd);
        return TLS_CONNECT_ERR;
    }

    close(fd);
    conn->fd = client_fd;

    DBG("Accepted connection");
    return TLS_SUCCESS;
}

static tls_conn_status_t pt_send(tls_conn_t *conn, const unsigned char *buf, size_t len)
{
    if(NULL == conn || NULL == buf)
    {
        return TLS_INVALID_PTR;
    }

    ssize_t sent = send(conn->fd, buf, len, 0);
    if(-1 == sent)
    {
        DBG("Send failed");
        return TLS_WRITE_ERR;
    }

    return TLS_SUCCESS;
}

static tls_conn_status_t pt_recv(tls_conn_t *conn, unsigned char *buf, size_t len)
{
    if(NULL == conn || NULL == buf)
    {
        return TLS_INVALID_PTR;
    }

    ssize_t received = recv(conn->fd, buf, len, 0);
    if(-1 == received)
    {
        DBG("Recv failed");
        return TLS_READ_ERR;
    }

    if(0 == received)
    {
        DBG("Connection closed by peer");
        return TLS_READ_ERR;
    }

    return TLS_SUCCESS;
}

static void pt_destroy(void *ctx)
{
    (void)ctx;
}

tls_conn_t *tls_new(portal_config_t *config)
{
    if(NULL == config)
    {
        return NULL;
    }

    tls_conn_t *conn = calloc(1, sizeof(tls_conn_t));
    if(NULL == conn)
    {
        return NULL;
    }

    conn->ctx = NULL;
    conn->fd = -1;
    conn->connect = pt_connect;
    conn->listen = pt_listen;
    conn->send = pt_send;
    conn->recv = pt_recv;
    conn->destroy = pt_destroy;

    return conn;
}

void tls_destroy(tls_conn_t **tls_conn)
{
    if(NULL == tls_conn || NULL == *tls_conn)
    {
        return;
    }


    if((*tls_conn)->destroy)
    {
        (*tls_conn)->destroy((*tls_conn)->ctx);
    }

    free(*tls_conn);
    *tls_conn = NULL;
}
