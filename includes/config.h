#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>
#include "portal.h"
#include "slice.h"

#define PORTAL_CONFIG_LEN 2048
#define SPKI_LEN 32                 
#define MAXIMUM_CB_SECONDS 28800    /* 8 hours */
#define MAXIMUM_CB_ATTEMPTS 5

/* supported network modes */
typedef enum portal_mode_t {
    MODE_CALLBACK, 
    MODE_LISTEN, 
}portal_mode_t; 

/* parsed configuration structure */
typedef struct portal_config_t {
    uint8_t xor_key; 
    portal_mode_t portal_mode;  
    uint8_t init_sleep; 
    uint16_t port; 
    Slice address;
    Slice spki;  
    Slice client_cert; 
    Slice private_key; 

    /* callback mode params */
    uint16_t interval;
    uint8_t max_cb;
    Slice sni;
}portal_config_t; 

/**
 * @brief parse static buffer and extract runtime configuration
 *
 * @param config user supplied portal_config_t ptr to store extracted runtime configuration
 * @return PORTAL_SUCC on success, or an error code on failure.
 */
portal_err_t parse_configuration(portal_config_t *config);

#endif 
