uint8_t
hydro_header_suite_id(const uint8_t hdr[HYDRO_HEADERBYTES])
{
    if (hdr == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    return hdr[0];
}

uint32_t
hydro_header_key_id(const uint8_t hdr[HYDRO_HEADERBYTES])
{
    if (hdr == NULL) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    return hydro_internal_load32_le(&hdr[1]);
}
