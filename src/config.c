#include <stdlib.h>
#include "config.h"
#include "portal.h"
#include "debug.h"

/* static buffer that will be used to stamp desired runtime configuration */
static const char configuration[PORTAL_CONFIG_LEN + 1] = 
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

portal_err_t parse_configuration(portal_config_t *config)
{
    portal_err_t result = PORTAL_ERR; 
    int index = 0; 

    if(NULL == config){
        goto exit; 
    }

    DBG("Parsing runtime configuration..."); 

    config->portal_mode = configuration[0]; 
    if(MODE_CALLBACK != config->portal_mode && MODE_LISTEN != config->portal_mode && MODE_TRIGGER != config->portal_mode)
    {
        DBG("Invalid Runtime Mode: %d", config->portal_mode); 
        goto exit; 
    }

    index += sizeof(unsigned char); 


exit:
    return result; 
}  