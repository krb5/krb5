/* -*- mode: c; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/*
 * Copyright 1993 by OpenVision Technologies, Inc.
 *
 * Permission to use, copy, modify, distribute, and sell this software
 * and its documentation for any purpose is hereby granted without fee,
 * provided that the above copyright notice appears in all copies and
 * that both that copyright notice and this permission notice appear in
 * supporting documentation, and that the name of OpenVision not be used
 * in advertising or publicity pertaining to distribution of the software
 * without specific, written prior permission. OpenVision makes no
 * representations about the suitability of this software for any
 * purpose.  It is provided "as is" without express or implied warranty.
 *
 * OPENVISION DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE,
 * INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS, IN NO
 * EVENT SHALL OPENVISION BE LIABLE FOR ANY SPECIAL, INDIRECT OR
 * CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF
 * USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
 * OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
 * PERFORMANCE OF THIS SOFTWARE.
 */

#include "gssapiP_krb5.h"

/*
 * $Id$
 */

void
kg_release_ctx(krb5_gss_ctx_id_t ctx)
{
    krb5_context context;
    OM_uint32 minor;

    if (ctx == NULL)
        return;
    context = ctx->k5_context;
    g_seqstate_free(ctx->seqstate);
    krb5_k_free_key(context, ctx->enc);
    krb5_k_free_key(context, ctx->seq);
    kg_release_name(context, &ctx->here);
    kg_release_name(context, &ctx->there);
    krb5_k_free_key(context, ctx->subkey);
    krb5_k_free_key(context, ctx->acceptor_subkey);
    if (ctx->auth_context != NULL) {
        if (ctx->cred_rcache)
            (void)krb5_auth_con_setrcache(context, ctx->auth_context, NULL);
        krb5_auth_con_free(context, ctx->auth_context);
    }
    if (ctx->mech_used != NULL)
        krb5_gss_release_oid(&minor, &ctx->mech_used);
    krb5_free_authdata(context, ctx->authdata);
    krb5_free_context(ctx->k5_context);
    free(ctx);
}

OM_uint32 KRB5_CALLCONV
krb5_gss_delete_sec_context(OM_uint32 *minor_status,
                            gss_ctx_id_t *context_handle,
                            gss_buffer_t output_token)
{
    if (output_token != NULL) {
        output_token->length = 0;
        output_token->value = NULL;
    }
    kg_release_ctx((krb5_gss_ctx_id_rec *)*context_handle);
    *context_handle = GSS_C_NO_CONTEXT;
    *minor_status = 0;
    return GSS_S_COMPLETE;
}
