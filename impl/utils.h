void
hydro_memzero(void *pnt, size_t len)
{
    if (pnt == NULL && len > 0) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    hydro_internal_wipe(hydro_internal_out(pnt, len), len);
}

bool
hydro_equal(const void *b1_, const void *b2_, size_t len)
{
    if (len > 0 && (b1_ == NULL || b2_ == NULL)) {
        HYDRO_INTERNAL_MISUSE_ABORT(BAD_ARGUMENT);
    }
    /* Comparing something with itself is probably a mistake. */
    if (b1_ == b2_) {
        return false;
    }
    return hydro_internal_ct_equal(hydro_internal_in(b1_, len), hydro_internal_in(b2_, len), len) ==
           1U;
}
