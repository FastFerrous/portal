#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>
#include "portal.h"

#define PORTAL_CONFIG_LEN 512

/* supported network modes */
typedef enum portal_mode_t {
    MODE_CALLBACK, 
    MODE_LISTEN, 
    MODE_TRIGGER
}portal_mode_t; 

/* parsed configuration structure */
typedef struct portal_config_t {
    portal_mode_t portal_mode;  
    uint16_t port; 
    uint32_t addr; 
}portal_config_t; 

portal_err_t parse_configuration(portal_config_t *config); 

#endif 