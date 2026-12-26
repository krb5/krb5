/* -*- mode: c; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/* tests/setpw.c - Test harness for set-password requests */
/*
 * Copyright (C) 2026 by the Massachusetts Institute of Technology.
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
 * This program is intended to be run from a python script as:
 *
 *     setpw clientname password targetname newpassword
 *
 * It obtains a kadmin/changepw ticket for clientname using password, then
 * makes an RFC 3244 set-password request to change the password of
 * targetname to newpassword.  It displays the result and exits with status 0
 * if the server reports success, or 1 if not.
 */

#include "k5-int.h"

static krb5_context ctx;

static void
check(krb5_error_code code)
{
    const char *errmsg;

    if (code) {
        errmsg = krb5_get_error_message(ctx, code);
        fprintf(stderr, "%s\n", errmsg);
        krb5_free_error_message(ctx, errmsg);
        exit(1);
    }
}

int
main(int argc, char **argv)
{
    krb5_principal client, target;
    krb5_creds creds;
    krb5_data result_code_string, result_string;
    int result_code;

    if (argc != 5) {
        fprintf(stderr, "Usage: %s client password target newpw\n", argv[0]);
        return 1;
    }

    check(krb5_init_context(&ctx));
    check(krb5_parse_name(ctx, argv[1], &client));
    check(krb5_parse_name(ctx, argv[3], &target));
    check(krb5_get_init_creds_password(ctx, &creds, client, argv[2], NULL,
                                       NULL, 0, "kadmin/changepw", NULL));
    check(krb5_set_password(ctx, &creds, argv[4], target, &result_code,
                            &result_code_string, &result_string));
    printf("%.*s: %.*s\n", (int)result_code_string.length,
           result_code_string.data, (int)result_string.length,
           result_string.data);

    krb5_free_data_contents(ctx, &result_code_string);
    krb5_free_data_contents(ctx, &result_string);
    krb5_free_cred_contents(ctx, &creds);
    krb5_free_principal(ctx, client);
    krb5_free_principal(ctx, target);
    krb5_free_context(ctx);
    return (result_code == KRB5_KPASSWD_SUCCESS) ? 0 : 1;
}
