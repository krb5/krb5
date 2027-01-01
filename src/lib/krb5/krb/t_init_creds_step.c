/* -*- mode: c; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/* lib/krb5/krb/t_init_creds_step.c - test krb5_init_creds_step() replies */
/*
 * Copyright (C) 2026 by Alejandro Pacheco.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * * Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 *
 * * Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in
 *   the documentation and/or other materials provided with the
 *   distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Feed short or unrecognized KDC replies to krb5_init_creds_step() and check
 * that they are rejected with the expected error code.  Also check that the
 * time in a preauth-required error is used safely.
 */

#include "k5-int.h"

static void
check_reply(krb5_context context, krb5_principal client,
            const char *bytes, size_t len, krb5_error_code expected)
{
    krb5_error_code ret;
    krb5_init_creds_context icc;
    krb5_data reply, request, realm;
    unsigned int flags;

    ret = krb5_init_creds_init(context, client, NULL, NULL, 0, NULL, &icc);
    assert(!ret);

    reply = empty_data();
    ret = krb5_init_creds_step(context, icc, &reply, &request, &realm, &flags);
    assert(!ret);
    assert(flags == KRB5_INIT_CREDS_STEP_FLAG_CONTINUE);
    krb5_free_data_contents(context, &request);
    krb5_free_data_contents(context, &realm);

    /* Allocate exactly len bytes, as a KDC reply buffer would be. */
    reply.data = malloc(len);
    assert(reply.data != NULL);
    memcpy(reply.data, bytes, len);
    reply.length = len;
    ret = krb5_init_creds_step(context, icc, &reply, &request, &realm, &flags);
    assert(ret == expected);

    free(reply.data);
    krb5_free_data_contents(context, &request);
    krb5_free_data_contents(context, &realm);
    krb5_init_creds_free(context, icc);
}

/* Check that usec is valid and that sec is within a minute of expected. */
static void
check_time(krb5_timestamp sec, krb5_int32 usec, krb5_timestamp expected)
{
    assert(usec >= 0 && usec <= 999999);
    assert(ts_within(sec, expected, 60));
}

/* Answer the first request with a preauth-required error containing stime and
 * susec.  Check the encrypted timestamp in the second request. */
static void
check_error_time(krb5_context context, krb5_principal client,
                 krb5_timestamp stime, krb5_int32 susec)
{
    krb5_error_code ret;
    krb5_init_creds_context icc;
    krb5_data reply, request, realm, salt, plain, *edata, *enc;
    krb5_pa_data pa = { 0 }, *pa_list[2] = { &pa, NULL }, *ts_pa;
    krb5_error error = { 0 };
    krb5_kdc_req *req;
    krb5_enc_data *enc_ts;
    krb5_pa_enc_ts *ts;
    krb5_keyblock key;
    krb5_data password = string2data("password");
    unsigned int flags;

    ret = krb5_init_creds_init(context, client, NULL, NULL, 0, NULL, &icc);
    assert(!ret);
    ret = krb5_init_creds_set_password(context, icc, "password");
    assert(!ret);

    reply = empty_data();
    ret = krb5_init_creds_step(context, icc, &reply, &request, &realm, &flags);
    assert(!ret);
    krb5_free_data_contents(context, &request);
    krb5_free_data_contents(context, &realm);

    pa.pa_type = KRB5_PADATA_ENC_TIMESTAMP;
    ret = encode_krb5_padata_sequence(pa_list, &edata);
    assert(!ret);
    error.stime = stime;
    error.susec = susec;
    error.error = KDC_ERR_PREAUTH_REQUIRED;
    error.server = client;
    error.e_data = *edata;
    ret = encode_krb5_error(&error, &enc);
    assert(!ret);
    ret = krb5_init_creds_step(context, icc, enc, &request, &realm, &flags);
    assert(!ret);
    assert(flags == KRB5_INIT_CREDS_STEP_FLAG_CONTINUE);

    ret = decode_krb5_as_req(&request, &req);
    assert(!ret);
    ts_pa = krb5int_find_pa_data(context, req->padata,
                                 KRB5_PADATA_ENC_TIMESTAMP);
    assert(ts_pa != NULL);
    plain = make_data(ts_pa->contents, ts_pa->length);
    ret = decode_krb5_enc_data(&plain, &enc_ts);
    assert(!ret);
    ret = krb5_principal2salt(context, client, &salt);
    assert(!ret);
    ret = krb5_c_string_to_key(context, enc_ts->enctype, &password, &salt,
                               &key);
    assert(!ret);
    ret = alloc_data(&plain, enc_ts->ciphertext.length);
    assert(!ret);
    ret = krb5_c_decrypt(context, &key, KRB5_KEYUSAGE_AS_REQ_PA_ENC_TS, NULL,
                         enc_ts, &plain);
    assert(!ret);
    ret = decode_krb5_pa_enc_ts(&plain, &ts);
    assert(!ret);
    check_time(ts->patimestamp, ts->pausec, stime);

    krb5_free_pa_enc_ts(context, ts);
    krb5_free_data_contents(context, &plain);
    krb5_free_keyblock_contents(context, &key);
    krb5_free_data_contents(context, &salt);
    krb5_free_enc_data(context, enc_ts);
    krb5_free_kdc_req(context, req);
    krb5_free_data(context, enc);
    krb5_free_data(context, edata);
    krb5_free_data_contents(context, &request);
    krb5_free_data_contents(context, &realm);
    krb5_init_creds_free(context, icc);
}

/* Check the current time after setting an offset of offset_usec. */
static void
check_usec_offset(krb5_context context, krb5_int32 offset_usec)
{
    krb5_error_code ret;
    krb5_timestamp now, sec;
    krb5_int32 usec;

    ret = krb5_set_time_offsets(context, 0, 0);
    assert(!ret);
    ret = krb5_timeofday(context, &now);
    assert(!ret);
    ret = krb5_set_time_offsets(context, 0, offset_usec);
    assert(!ret);
    ret = krb5_us_timeofday(context, &sec, &usec);
    assert(!ret);
    check_time(sec, usec, now);
}

/* Successive calls normally return successive microseconds values.  Use this
 * to step through the end of a second. */
static void
check_usec_rollover(krb5_context context)
{
    krb5_error_code ret;
    krb5_timestamp now, sec;
    krb5_int32 usec;
    int i;

    ret = krb5_set_time_offsets(context, 0, 0);
    assert(!ret);
    ret = krb5_us_timeofday(context, &now, &usec);
    assert(!ret);
    ret = krb5_set_time_offsets(context, 0, 999900 - usec);
    assert(!ret);
    for (i = 0; i < 1000; i++) {
        ret = krb5_us_timeofday(context, &sec, &usec);
        assert(!ret);
        check_time(sec, usec, now);
    }
}

int
main(void)
{
    krb5_error_code ret;
    krb5_context context;
    krb5_principal client;
    krb5_timestamp now;

    ret = krb5_init_context(&context);
    assert(!ret);
    ret = krb5_parse_name(context, "user@KRBTEST.COM", &client);
    assert(!ret);

    /* A one-byte reply is too short to be a V4 error reply. */
    check_reply(context, client, "\x04", 1, KRB5KRB_AP_ERR_MSG_TYPE);

    /* A V4 error reply is recognized as such. */
    check_reply(context, client, "\x04\x0a", 2, KRB5KRB_AP_ERR_V4_REPLY);

    /* Other non-AS-REP replies are rejected as the wrong message type. */
    check_reply(context, client, "\x05\x0a", 2, KRB5KRB_AP_ERR_MSG_TYPE);

    /* The client uses the KDC time from a preauth-required error, but must not
     * send an invalid microseconds value or overflow if susec is invalid. */
    ret = krb5_timeofday(context, &now);
    assert(!ret);
    check_error_time(context, client, ts_incr(now, 3600), 0);
    check_error_time(context, client, ts_incr(now, -3600), 999999);
    check_error_time(context, client, now, -1);
    check_error_time(context, client, now, 1000000);
    check_error_time(context, client, now, INT32_MAX);
    check_error_time(context, client, now, INT32_MIN);

    /* Any microseconds offset yields a valid microseconds value. */
    check_usec_offset(context, -999999);
    check_usec_offset(context, 999999);
    check_usec_offset(context, INT32_MAX);
    check_usec_offset(context, INT32_MIN);
    check_usec_rollover(context);

    krb5_free_principal(context, client);
    krb5_free_context(context);
    return 0;
}
