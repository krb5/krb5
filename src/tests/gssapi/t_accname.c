/* -*- mode: c; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/*
 * Copyright 2011, 2026 by the Massachusetts Institute of Technology.
 * All Rights Reserved.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mglueP.h"
#include "common.h"

/*
 * Test program for acceptor names, intended to be run from a Python test
 * script.  Establishes contexts with the default initiator name, a specified
 * name as target name, and a specified host-based name as acceptor
 * name (or GSS_C_NO_NAME if no acceptor name is given).  If the exchange is
 * successful, queries the context for the acceptor name and prints it.  If any
 * call is unsuccessful, displays an error message.  Exits with status 0 if all
 * operations are successful, or 1 if not.
 *
 * Usage: ./t_accname [--spnego] [--corrupt-reply] targetname
 *                  [acceptorname [continuation-targetname]]
 *
 * --spnego uses SPNEGO instead of the Kerberos mechanism.  --corrupt-reply
 * changes the last byte of the acceptor reply to test authentication failure.
 *
 * If T_ACCNAME_CONT_KRB5_CONFIG is set, continuation-targetname is processed
 * under that krb5 configuration instead of the one in KRB5_CONFIG.  This lets
 * a test canonicalize the same name string differently for the two initiator
 * calls, simulating a changed DNS response between them.
 */

/*
 * Import str as the continuation target name.  If T_ACCNAME_CONT_KRB5_CONFIG
 * is set, canonicalize the name to a krb5 mechanism name with KRB5_CONFIG
 * temporarily set to its value.  The canonicalization must happen here;
 * otherwise the mechglue would defer the krb5 import until
 * gss_init_sec_context(), after KRB5_CONFIG has been restored.
 */
static gss_name_t
import_continuation_name(const char *str, gss_OID mech)
{
    OM_uint32 major, minor;
    const char *conf = getenv("T_ACCNAME_CONT_KRB5_CONFIG"), *orig;
    char *saved = NULL;
    gss_name_t name, mech_name;

    if (conf == NULL)
        return import_name(str);

    orig = getenv("KRB5_CONFIG");
    if (orig != NULL) {
        saved = strdup(orig);
        if (saved == NULL)
            errout("strdup failed");
    }
    if (setenv("KRB5_CONFIG", conf, 1) != 0)
        errout("setenv failed");
    name = import_name(str);
    major = gss_canonicalize_name(&minor, name, mech, &mech_name);
    check_gsserr("gss_canonicalize_name", major, minor);
    if (mech == &mech_spnego) {
        /*
         * A SPNEGO mechanism name contains another union name.  Canonicalize
         * that inner name in place so the Kerberos import also happens under
         * the temporary configuration, retaining host-based metadata.
         */
        major = gss_canonicalize_name(&minor,
                                      ((gss_union_name_t)mech_name)->mech_name,
                                      &mech_krb5, NULL);
        check_gsserr("gss_canonicalize_name(krb5)", major, minor);
    }
    (void)gss_release_name(&minor, &name);
    if (saved != NULL ? setenv("KRB5_CONFIG", saved, 1) :
        unsetenv("KRB5_CONFIG"))
        errout("restoring KRB5_CONFIG failed");
    free(saved);
    return mech_name;
}

/* Unlike check_gsserr(), also reject unexpected non-error statuses. */
static void
check_status(const char *msg, OM_uint32 major, OM_uint32 minor,
             OM_uint32 expected)
{
    check_gsserr(msg, major, minor);
    if (major != expected) {
        fprintf(stderr, "%s: expected status %u, got %u\n", msg,
                (unsigned int)expected, (unsigned int)major);
        exit(1);
    }
}

int
main(int argc, char *argv[])
{
    OM_uint32 minor, major, flags;
    gss_OID mech = &mech_krb5;
    int arg = 1, corrupt_reply = 0, opened;
    gss_cred_id_t acceptor_cred;
    gss_name_t target_name, acceptor_name = GSS_C_NO_NAME,
        continuation_target = GSS_C_NO_NAME, real_acceptor_name;
    gss_buffer_desc namebuf, initiator_token, acceptor_token;
    gss_ctx_id_t initiator_context, acceptor_context;

    while (arg < argc && strncmp(argv[arg], "--", 2) == 0) {
        if (strcmp(argv[arg], "--spnego") == 0)
            mech = &mech_spnego;
        else if (strcmp(argv[arg], "--corrupt-reply") == 0)
            corrupt_reply = 1;
        else
            errout("unknown option");
        arg++;
    }
    if (argc - arg < 1 || argc - arg > 3 ||
        (corrupt_reply && argc - arg != 3)) {
        fprintf(stderr, "Usage: %s [--spnego] [--corrupt-reply] "
                "targetname [acceptorname "
                "[continuation-targetname]]\n", argv[0]);
        return 1;
    }

    /* Import target and acceptor names. */
    target_name = import_name(argv[arg]);
    if (argc - arg >= 2)
        acceptor_name = import_name(argv[arg + 1]);
    if (argc - arg >= 3)
        continuation_target = import_continuation_name(argv[arg + 2], mech);

    /* Get acceptor cred. */
    major = gss_acquire_cred(&minor, acceptor_name, GSS_C_INDEFINITE,
                             GSS_C_NO_OID_SET, GSS_C_ACCEPT,
                             &acceptor_cred, NULL, NULL);
    check_gsserr("gss_acquire_cred", major, minor);

    flags = GSS_C_REPLAY_FLAG | GSS_C_SEQUENCE_FLAG;
    if (continuation_target == GSS_C_NO_NAME) {
        establish_contexts(mech, GSS_C_NO_CREDENTIAL, acceptor_cred,
                           target_name, flags, &initiator_context,
                           &acceptor_context, NULL, NULL, NULL);
    } else {
        flags |= GSS_C_MUTUAL_FLAG;
        initiator_context = acceptor_context = GSS_C_NO_CONTEXT;
        initiator_token.value = acceptor_token.value = NULL;
        initiator_token.length = acceptor_token.length = 0;
        major = gss_init_sec_context(&minor, GSS_C_NO_CREDENTIAL,
                                     &initiator_context, target_name,
                                     mech, flags, GSS_C_INDEFINITE,
                                     GSS_C_NO_CHANNEL_BINDINGS,
                                     GSS_C_NO_BUFFER, NULL, &initiator_token,
                                     NULL, NULL);
        check_status("gss_init_sec_context", major, minor,
                     GSS_S_CONTINUE_NEEDED);
        major = gss_accept_sec_context(&minor, &acceptor_context,
                                       acceptor_cred, &initiator_token,
                                       GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                       &acceptor_token, NULL, NULL, NULL);
        check_status("gss_accept_sec_context", major, minor, GSS_S_COMPLETE);
        (void)gss_release_buffer(&minor, &initiator_token);
        if (corrupt_reply) {
            if (acceptor_token.length == 0)
                errout("empty acceptor reply");
            ((unsigned char *)acceptor_token.value)[acceptor_token.length - 1]
                ^= 1;
        }
        major = gss_init_sec_context(&minor, GSS_C_NO_CREDENTIAL,
                                     &initiator_context, continuation_target,
                                     mech, flags, GSS_C_INDEFINITE,
                                     GSS_C_NO_CHANNEL_BINDINGS,
                                     &acceptor_token, NULL, &initiator_token,
                                     NULL, NULL);
        check_status("gss_init_sec_context", major, minor, GSS_S_COMPLETE);
        if (corrupt_reply)
            errout("corrupted acceptor reply was accepted");
        if (initiator_token.length != 0)
            errout("unexpected final initiator token");
        (void)gss_release_buffer(&minor, &initiator_token);
        (void)gss_release_buffer(&minor, &acceptor_token);
        major = gss_inquire_context(&minor, initiator_context, NULL, NULL,
                                    NULL, NULL, &flags, NULL, &opened);
        check_gsserr("gss_inquire_context", major, minor);
        if (!opened || !(flags & GSS_C_MUTUAL_FLAG))
            errout("initiator context is not mutually authenticated and open");
    }

    major = gss_inquire_context(&minor, acceptor_context, NULL,
                                &real_acceptor_name, NULL, NULL, &flags, NULL,
                                &opened);
    check_gsserr("gss_inquire_context", major, minor);
    if (!opened || (continuation_target != GSS_C_NO_NAME &&
                    !(flags & GSS_C_MUTUAL_FLAG)))
        errout("acceptor context has incorrect authentication state");

    namebuf.value = NULL;
    namebuf.length = 0;
    major = gss_display_name(&minor, real_acceptor_name, &namebuf, NULL);
    check_gsserr("gss_display_name", major, minor);

    printf("%.*s\n", (int)namebuf.length, (char *)namebuf.value);

    (void)gss_release_name(&minor, &target_name);
    (void)gss_release_name(&minor, &acceptor_name);
    (void)gss_release_name(&minor, &continuation_target);
    (void)gss_release_name(&minor, &real_acceptor_name);
    (void)gss_release_cred(&minor, &acceptor_cred);
    (void)gss_delete_sec_context(&minor, &initiator_context, NULL);
    (void)gss_delete_sec_context(&minor, &acceptor_context, NULL);
    (void)gss_release_buffer(&minor, &namebuf);
    return 0;
}
