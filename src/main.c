#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "portal.h"
#include "config.h"
#include "tls.h"
#include "debug.h"

/**
 * @brief Acquire an abstract Unix socket to serve as a process lock, avoiding duplicate processes
 * @return The socket fd on success, PORTAL_ERR on failure.
 */
static int acquire_lock(void)
{
    int fd = 0; 
    struct sockaddr_un addr = {0}; 

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if(-1 == fd)
    {
        goto exit; 
    }

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, PORTAL_LOCK, sizeof(PORTAL_LOCK));

    DBG("Attempting to acquire lock..."); 

    if(-1 == bind(fd, (struct sockaddr*)&addr, offsetof(struct sockaddr_un, sun_path) + sizeof(PORTAL_LOCK)))
    {
        close(fd); 
        fd = -1; 

        DBG("Unable to acquire lock");
        goto exit; 
    }
    
    DBG("Acquired"); 

exit: 
    return fd;
}

int main(void)
{
    int result = PORTAL_ERR; 
    int lock = 0; 
    tls_conn_t *tls = NULL; 

    /* loop through and close std descriptors */
#ifndef PORTAL_DEBUG
    for(int i = 0; i < PORTAL_STD_FDS; i++)
    {
        close(i); 
    }
#endif

    /* attempt to acquire the abstract socket, if unsuccessful, terminate the program as we are a duplicate process */
    lock = acquire_lock(); 
    if(0 > lock)
    {
        goto exit; 
    }

    /* parse stamped configuration */
    portal_config_t config = {0}; 
    if(PORTAL_ERR == parse_configuration(&config))
    {
        goto exit; 
    }

    /* initilize network operations and execute specified mode */
    tls = tls_new(&config); 
    if(NULL == tls)
    {
        DBG("Error while instantiating the underlying TLS library"); 
        goto exit; 
    }

    DBG("tls: %p", (void*)tls); 
    tls->connect(tls, &config); 

    result = PORTAL_SUCC; 

exit:

    if(tls)
    {
        tls_destroy(&tls);
    }

    if (0 <= lock)
    {
        close(lock); 
    }

    return result;
}

// custom portal macros for free and allocations -- get rid of stupid 1 in calloc
