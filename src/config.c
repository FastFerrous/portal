#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "portal.h"
#include "debug.h"
#include "endianness.h"

__attribute__((used))
static const char configuration[PORTAL_CONFIG_LEN + 1] =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/**
 * @brief parses and extracts variable length fields from the stamped buffer
 *
 * @param field Slice to populate with the extracted data
 * @param index Current index within the stamped buffer
 * @param count Number of elements to extract
 * @param elem_size Size of each element in bytes
 * @return PORTAL_OK on success, or an error code on failure
 */
static portal_err_t parse_field(Slice *field, int *index, uint16_t count, uint8_t elem_size)
{
    portal_err_t result = PORTAL_ERR; 

    if(NULL == field || NULL == index || 0 == count || 0 == elem_size)
    {
        DBG("Invalid parameter(s)"); 
        goto exit; 
    }

    int remaining_len = PORTAL_CONFIG_LEN - *index; 
    int extract_len = count * elem_size; 
    if(remaining_len < extract_len)
    {
        DBG("Error while attempting to extract variable length data, amount requested exceeds remaining bytes"); 
        goto exit; 
    }

    if(SL_OK != slice_new(field, &configuration[*index], count, elem_size))
    {
        DBG("Unable to extract %d bytes from static buffer", count * elem_size); 
        goto exit; 
    }

    *index += extract_len; 

    result = PORTAL_SUCC; 

exit: 
    return result; 
}

/**
 * @brief Parse callback-specific parameters from the stamped buffer
 *
 * @param config user supplied configuration structure to store extracted callback data
 * @param index Current index within the stamped buffer
 * @return PORTAL_OK on success, or an error code on failure
 */
static portal_err_t parse_callback_args(portal_config_t *config, int *index)
{
    portal_err_t result = PORTAL_ERR; 

    if(NULL == config || NULL == index)
    {
        DBG("Invalid parameter(s)"); 
        goto exit; 
    }

    if((int)sizeof(uint32_t) > PORTAL_CONFIG_LEN - *index)
    {
        DBG("Not enough bytes remaining to extract fixed length callback parameters"); 
        goto exit; 
    }

    uint16_t interval = 0; 
    memcpy(&interval, &configuration[*index], sizeof(uint16_t)); 
    *index += sizeof(uint16_t);

    if(!u16_swap(interval, &config->interval))
    {
        DBG("Error while converting %d into host byte order", interval); 
        goto exit; 
    }

    if(0 == config->interval || MAXIMUM_CB_SECONDS < config->interval)
    {
        DBG("Invalid Callback Interval Value -- %d", config->interval); 
        goto exit; 
    }

    config->max_cb = configuration[*index]; 
    if(0 == config->max_cb || MAXIMUM_CB_ATTEMPTS < config->max_cb)
    {
        DBG("Invalid Maximum Callback Value -- %d", config->max_cb); 
        goto exit; 
    }

    *index += sizeof(unsigned char); 

    uint8_t sni_len = configuration[*index];
    *index += sizeof(unsigned char); 

    if (0 != sni_len)
    {
        if(PORTAL_ERR == parse_field(&config->sni, index, sni_len, sizeof(unsigned char)))
        {
            DBG("Unable to extract sni from stamped buffer"); 
            goto exit; 
        }
    }

    result = PORTAL_SUCC; 

exit:
    return result; 
}

portal_err_t parse_configuration(portal_config_t *config)
{
    portal_err_t result = PORTAL_ERR; 
    int index = 0; 

    if(NULL == config)
    {
        DBG("Invalid parameter"); 
        goto exit; 
    }

    DBG("Parsing runtime configuration..."); 

    config->xor_key = configuration[index]; 
    index += sizeof(unsigned char); 

    config->portal_mode = configuration[index]; 
    if(MODE_CALLBACK != config->portal_mode && MODE_LISTEN != config->portal_mode)
    {
        DBG("Invalid Runtime Mode: %d", config->portal_mode); 
        goto exit; 
    }

    index += sizeof(unsigned char); 

    config->init_sleep = configuration[index]; 
    index += sizeof(unsigned char); 

    uint16_t port = 0; 
    memcpy(&port, &configuration[index], sizeof(uint16_t)); 

    if(!u16_swap(port, &config->port))
    {
        DBG("Error while attempting to convert endianness of specified port -- %d", port); 
        goto exit; 
    }

    index += sizeof(uint16_t); 

    uint8_t addr_len = configuration[index]; 
    index += sizeof(unsigned char); 

    if(PORTAL_ERR == parse_field(&config->address, &index, addr_len, sizeof(unsigned char)))
    {
        DBG("Error while attempting to extract address from stamped configuration"); 
        goto exit; 
    }

    if(PORTAL_ERR == parse_field(&config->spki, &index, SPKI_LEN, sizeof(unsigned char)))
    {
        DBG("Error while attempting to extract spki hash from stamped configuration"); 
        goto exit; 
    }

    if((int)sizeof(uint32_t) > PORTAL_CONFIG_LEN - index)
    {
        DBG("Unable to extract public key and private key lengths"); 
        goto exit; 
    }

    uint16_t pubkey_len = 0; 
    memcpy(&pubkey_len, &configuration[index], sizeof(uint16_t)); 
    index += sizeof(uint16_t); 

    uint16_t privkey_len = 0; 
    memcpy(&privkey_len, &configuration[index], sizeof(uint16_t)); 
    index += sizeof(uint16_t); 

    if(!u16_swap(pubkey_len, &pubkey_len))
    {
        DBG("Error while attempting to convert endianness of the public key length -- %d", pubkey_len); 
        goto exit; 
    }

    if(!u16_swap(privkey_len, &privkey_len))
    {
        DBG("Error while attempting to convert endianness of the private key length -- %d", privkey_len); 
        goto exit; 
    }

    if(PORTAL_ERR == parse_field(&config->pubkey, &index, pubkey_len, sizeof(unsigned char)))
    {
        DBG("Error while attempting to extract public key from stamped configuration"); 
        goto exit; 
    }

    if(PORTAL_ERR == parse_field(&config->privkey, &index, privkey_len, sizeof(unsigned char)))
    {
        DBG("Error while attempting to extract private key from stamped configuration"); 
        goto exit; 
    }

    if(MODE_CALLBACK == config->portal_mode)
    {
        if(PORTAL_ERR == parse_callback_args(config, &index))
        {
            goto exit; 
        }
    }

    DBG("Parsed"); 

    result = PORTAL_SUCC; 

exit:
    return result; 
}  

