void
hydro_memzero(void *pnt, size_t len)
{
    if (pnt == NULL && len > 0) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_wipe(hydro_internal_out(pnt, len), len);
}
