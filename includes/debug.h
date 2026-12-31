#ifndef DEBUG_H
#define DEBUG_H

#ifdef PORTAL_DEBUG
    #include <stdio.h>
    #define DBG(fmt, ...) fprintf(stderr, "[DBG] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__)
#else
    #define DBG(fmt, ...) ((void)0)
#endif

#endif
