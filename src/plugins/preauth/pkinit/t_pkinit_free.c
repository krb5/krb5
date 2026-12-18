/* -*- mode: c; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/* plugins/preauth/pkinit/t_pkinit_free.c - PA-PK-AS-REP release tests */
/*
 * Copyright (C) 2026 by the Massachusetts Institute of Technology.
 * All rights reserved.
 *
 * Export of this software from the United States of America may
 *   require a specific license from the United States Government.
 *   It is the responsibility of any person or organization contemplating
 *   export to obtain such a license before exporting.
 *
 * WITHIN THAT CONSTRAINT, permission to use, copy, modify, and
 * distribute this software and its documentation for any purpose and
 * without fee is hereby granted, provided that the above copyright
 * notice appear in all copies and that both that copyright notice and
 * this permission notice appear in supporting documentation, and that
 * the name of M.I.T. not be used in advertising or publicity pertaining
 * to distribution of the software without specific, written prior
 * permission.  Furthermore if you modify this software you must label
 * your software as modified software and not distribute it in such a
 * fashion that it might be confused with the original M.I.T. software.
 * M.I.T. makes no representations about the suitability of
 * this software for any purpose.  It is provided "as is" without express
 * or implied warranty.
 */

/*
 * Decode each PA-PK-AS-REP variant with all of its optional fields present and
 * release the result with free_krb5_pa_pk_as_rep().  As with
 * tests/asn.1/krb5_decode_leak.c, this program does not report leaks by
 * itself; run it under a leak checker (an --enable-asan build, for instance)
 * to notice a field the free function does not release.
 */

#include "k5-int.h"
#include "pkinit.h"

static void
check(int ok, const char *msg)
{
    if (!ok) {
        fprintf(stderr, "t_pkinit_free: %s\n", msg);
        exit(1);
    }
}

static krb5_data
sample_data(const char *str)
{
    krb5_error_code ret;
    void *copy;

    copy = k5memdup(str, strlen(str), &ret);
    check(copy != NULL, "out of memory");
    return make_data(copy, strlen(str));
}

static krb5_pa_pk_as_rep *
make_dh_info_rep(void)
{
    krb5_pa_pk_as_rep *rep;

    rep = calloc(1, sizeof(*rep));
    check(rep != NULL, "out of memory");
    rep->choice = choice_pa_pk_as_rep_dhInfo;
    rep->u.dh_Info.dhSignedData = sample_data("dhSignedData");
    rep->u.dh_Info.serverDHNonce = sample_data("serverDHNonce");
    rep->u.dh_Info.kdfID = calloc(1, sizeof(*rep->u.dh_Info.kdfID));
    check(rep->u.dh_Info.kdfID != NULL, "out of memory");
    *rep->u.dh_Info.kdfID = sample_data("kdfID");
    return rep;
}

static krb5_pa_pk_as_rep *
make_enc_key_pack_rep(void)
{
    krb5_pa_pk_as_rep *rep;

    rep = calloc(1, sizeof(*rep));
    check(rep != NULL, "out of memory");
    rep->choice = choice_pa_pk_as_rep_encKeyPack;
    rep->u.encKeyPack = sample_data("encKeyPack");
    return rep;
}

/*
 * Encode rep, decode the encoding, and release the decoded form.  Verify that
 * each field survived the round trip, so that the free path under test is one
 * which has every field to release.
 */
static void
round_trip(krb5_pa_pk_as_rep *rep)
{
    krb5_error_code ret;
    krb5_data *der = NULL;
    krb5_pa_pk_as_rep *decoded = NULL;

    ret = k5int_encode_krb5_pa_pk_as_rep(rep, &der);
    check(ret == 0, "cannot encode PA-PK-AS-REP");
    ret = k5int_decode_krb5_pa_pk_as_rep(der, &decoded);
    check(ret == 0, "cannot decode PA-PK-AS-REP");
    check(decoded->choice == rep->choice, "choice not preserved");

    if (rep->choice == choice_pa_pk_as_rep_dhInfo) {
        check(data_eq(decoded->u.dh_Info.dhSignedData,
                      rep->u.dh_Info.dhSignedData),
              "dhSignedData not preserved");
        check(data_eq(decoded->u.dh_Info.serverDHNonce,
                      rep->u.dh_Info.serverDHNonce),
              "serverDHNonce not preserved");
        check(decoded->u.dh_Info.kdfID != NULL, "kdfID not preserved");
    } else {
        check(data_eq(decoded->u.encKeyPack, rep->u.encKeyPack),
              "encKeyPack not preserved");
    }

    free_krb5_pa_pk_as_rep(&decoded);
    krb5_free_data(NULL, der);
}

int
main(void)
{
    krb5_pa_pk_as_rep *rep;

    check(pkinit_accessor_init() == 0, "cannot initialize accessors");

    rep = make_dh_info_rep();
    round_trip(rep);
    free_krb5_pa_pk_as_rep(&rep);

    rep = make_enc_key_pack_rep();
    round_trip(rep);
    free_krb5_pa_pk_as_rep(&rep);

    return 0;
}
