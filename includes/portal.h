#ifndef PORTAL_H
#define PORTAL_H

/* used to iterate through and close std file descriptors */
#define PORTAL_STD_FDS 3

/* abstract socket name */
#define PORTAL_LOCK "\0portal.lock"

/* generic portal errors */
typedef enum portal_err_t {
    PORTAL_SUCC = 0, 
    PORTAL_ERR = -1
} portal_err_t; 

#endif 