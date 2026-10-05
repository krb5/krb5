from k5test import *

# Test krb5 negotiation under SPNEGO for all enctype configurations.  Also
# test IOV wrap/unwrap with and without SPNEGO.
for realm in multipass_realms():
    realm.run(['./t_spnego','p:' + realm.host_princ, realm.keytab])
    realm.run(['./t_iov', 'p:' + realm.host_princ])
    realm.run(['./t_iov', '-s', 'p:' + realm.host_princ])
    realm.run(['./t_pcontok', 'p:' + realm.host_princ])

realm = K5Realm()
realm.run([kadminl, 'modprinc', '+preauth', realm.user_princ])

remove_default = {'libdefaults': {'default_realm': None}}
change_default = {'libdefaults': {'default_realm': 'WRONG.REALM'}}
no_default = realm.special_env('no_default', False, krb5_conf=remove_default)
wrong_default = realm.special_env('wrong_default', False,
                                  krb5_conf=change_default)

# Test IAKERB with credentials.
realm.run(['./t_iakerb', 'p:' + realm.user_princ, '-', 'h:host@' + hostname,
           'h:host'])

# Test IAKERB getting initial credentials.
realm.run(['./t_iakerb', 'p:' + realm.user_princ, password('user'),
           'h:host@' + hostname, 'h:host'])

# Test IAKERB realm discovery.
realm.run(['./t_iakerb', 'e:user', password('user'), 'h:host@' + hostname,
           'h:host'])

# Test IAKERB realm discovery without default_realm set.  We get an
# error because the acceptor does not know the realm.
realm.run(['./t_iakerb', 'e:user', password('user'), 'h:host@' + hostname,
           'h:host'], env=no_default, expected_code=1,
          expected_msg='The IAKERB proxy could not determine its realm')

# Test again, using a GSS_KRB5_NT_PRINCIPAL_NAME acceptor name so that
# gss_accept_sec_context() knows the realm.
realm.run(['./t_iakerb', 'e:user', password('user'), 'h:host@' + hostname,
           'p:' + realm.host_princ], env=no_default)

# Test IAKERB realm discovery with a non-useful default_realm set.
realm.run(['./t_iakerb', 'e:user', password('user'), 'h:host@' + hostname,
           'p:' + realm.host_princ], env=wrong_default)

# Test gss_add_cred().
realm.run(['./t_add_cred'])

### Test acceptor name behavior.

# Create some host-based principals and put most of them into the
# keytab.  Rename one principal so that the keytab name matches the
# key but not the client name.
realm.run([kadminl, 'addprinc', '-randkey', 'service1/abraham'])
realm.run([kadminl, 'addprinc', '-randkey', 'service1/barack'])
realm.run([kadminl, 'addprinc', '-randkey', 'service2/calvin'])
realm.run([kadminl, 'addprinc', '-randkey', 'service2/dwight'])
realm.run([kadminl, 'addprinc', '-randkey', 'host/-nomatch-'])
realm.run([kadminl, 'addprinc', '-randkey', 'http/localhost'])
realm.run([kadminl, 'xst', 'service1/abraham'])
realm.run([kadminl, 'xst', 'service1/barack'])
realm.run([kadminl, 'xst', 'service2/calvin'])
realm.run([kadminl, 'xst', 'http/localhost'])
realm.run([kadminl, 'renprinc', 'service1/abraham', 'service1/andrew'])

# Test with no default realm and no dots in the server name.
realm.run(['./t_accname', 'h:http@localhost'], expected_msg='http/localhost')
realm.run(['./t_accname', 'h:http@localhost'], expected_msg='http/localhost',
          env=no_default)

# Test with no acceptor name, including client/keytab principal
# mismatch (non-fatal) and missing keytab entry (fatal).
realm.run(['./t_accname', 'p:service1/andrew'],
          expected_msg='service1/abraham')
realm.run(['./t_accname', 'p:service1/barack'], expected_msg='service1/barack')
realm.run(['./t_accname', 'p:service2/calvin'], expected_msg='service2/calvin')
realm.run(['./t_accname', 'p:service2/dwight'], expected_code=1,
          expected_msg=' not found in keytab')

# Test with acceptor name containing service only, including
# client/keytab hostname mismatch (non-fatal) and service name
# mismatch (fatal).
realm.run(['./t_accname', 'p:service1/andrew', 'h:service1'],
          expected_msg='service1/abraham')
realm.run(['./t_accname', 'p:service1/andrew', 'h:service2'], expected_code=1,
          expected_msg=' not found in keytab')
realm.run(['./t_accname', 'p:service2/calvin', 'h:service2'],
          expected_msg='service2/calvin')
realm.run(['./t_accname', 'p:service2/calvin', 'h:service1'], expected_code=1,
          expected_msg=' found in keytab but does not match server principal')
# Regression test for #8892 (trailing @ in name).
realm.run(['./t_accname', 'p:service1/andrew', 'h:service1@'],
          expected_msg='service1/abraham')

# Test with acceptor name containing service and host.  Use the
# client's un-canonicalized hostname as acceptor input to mirror what
# many servers do.
realm.run(['./t_accname', 'p:' + realm.host_princ,
           'h:host@%s' % socket.gethostname()], expected_msg=realm.host_princ)
realm.run(['./t_accname', 'p:host/-nomatch-',
           'h:host@%s' % socket.gethostname()], expected_code=1,
          expected_msg=' not found in keytab')

# If possible, test with an acceptor name requiring fallback to match
# against a keytab entry.
canonname = canonicalize_hostname(hostname)
if canonname != hostname:
    os.rename(realm.keytab, realm.keytab + '.save')
    canonprinc = 'host/' + canonname
    realm.run([kadminl, 'addprinc', '-randkey', canonprinc])
    realm.extract_keytab(canonprinc, realm.keytab)
    # Use the canonical name for the initiator's target name, since
    # host/hostname exists in the KDB (but not the keytab).
    realm.run(['./t_accname', 'h:host@' + canonname, 'h:host@' + hostname])
    os.rename(realm.keytab + '.save', realm.keytab)
else:
    skipped('GSS acceptor name fallback test',
            '%s does not canonicalize to a different name' % hostname)

# Test the target name check when continuing a mutual-auth initiator
# context.  The third t_accname argument is the target name passed to
# the second gss_init_sec_context() call.
bad_name_msg = 'gss_init_sec_context: An invalid name was supplied'

# The same principal or host-based name is accepted.
realm.run(['./t_accname', 'p:' + realm.host_princ, 'h:host',
           'p:' + realm.host_princ], expected_msg=realm.host_princ)
realm.run(['./t_accname', 'h:host@' + hostname, 'h:host',
           'h:host@' + hostname], expected_msg=realm.host_princ)

# A separately imported host-based name for the same service and host
# is accepted even if its principal differs.  With fallback
# canonicalization, the hostname case is preserved in the imported
# principal, so the principals differ but the host names match
# case-insensitively.
realm.run(['./t_accname', 'h:host@' + hostname, 'h:host',
           'h:host@' + hostname.upper()], expected_msg=realm.host_princ)
realm.run(['./t_accname', 'h:host@' + hostname.upper(), 'h:host',
           'h:host@' + hostname], expected_msg=realm.host_princ)

# A host-based name with a different service or host is rejected.
realm.run(['./t_accname', 'h:host@' + hostname, 'h:host',
           'h:service1@' + hostname], expected_code=1,
          expected_msg=bad_name_msg)
realm.run(['./t_accname', 'h:host@' + hostname, 'h:host',
           'h:HOST@' + hostname], expected_code=1, expected_msg=bad_name_msg)
realm.run(['./t_accname', 'h:host@' + hostname, 'h:host',
           'h:host@-nomatch-'], expected_code=1, expected_msg=bad_name_msg)

# A principal name and host-based name are not treated as the same
# target unless their principals match.
realm.run(['./t_accname', 'p:' + realm.host_princ, 'h:host',
           'h:host@' + hostname], expected_code=1, expected_msg=bad_name_msg)
realm.run(['./t_accname', 'h:host@' + hostname, 'h:host',
           'p:' + realm.host_princ], expected_code=1,
          expected_msg=bad_name_msg)
realm.run(['./t_accname', 'p:' + realm.host_princ, 'h:host',
           'p:service1/barack'], expected_code=1, expected_msg=bad_name_msg)

# Simulate a host-based target name being canonicalized differently on
# its two imports, as can happen if DNS answers change between the two
# gss_init_sec_context() calls.  Both configurations canonicalize at
# import time without DNS; the second qualifies short names, so
# "localhost" becomes "localhost.example.com" on the second import.
canon1_conf = {'libdefaults': {'dns_canonicalize_hostname': 'false'}}
canon2_conf = {'libdefaults': {'dns_canonicalize_hostname': 'false',
                               'qualify_shortname': 'example.com'}}
canon1 = realm.special_env('canon1', False, krb5_conf=canon1_conf)
canon2 = realm.special_env('canon2', False, krb5_conf=canon2_conf)
recanon = dict(canon1)
recanon['T_ACCNAME_CONT_KRB5_CONFIG'] = canon2['KRB5_CONFIG']
realm.run(['./t_accname', 'h:http@localhost', 'h:http', 'h:http@localhost'],
          env=recanon, expected_msg='http/localhost')
# A different host is still rejected under the same configurations.
realm.run(['./t_accname', 'h:http@localhost', 'h:http', 'h:http@otherhost'],
          env=recanon, expected_code=1, expected_msg=bad_name_msg)

# The hostname is case-insensitive, but a :port or :instance trailer
# identifies a case-sensitive principal component.  Use synthetic hosts
# and fallback canonicalization to avoid DNS dependencies.
instance_princ = 'MSSQLSvc/server.example.com:InstanceA'
port_princ = 'MSSQLSvc/server.example.com:1433'
ipv6_princ = 'host/2001:db8::a'
for princ in (instance_princ, port_princ, ipv6_princ):
    realm.addprinc(princ)
    realm.extract_keytab(princ, realm.keytab)

for options in ([], ['--spnego']):
    cmd = ['./t_accname'] + options
    realm.run(cmd + ['h:MSSQLSvc@server.example.com:InstanceA', 'h:MSSQLSvc',
                     'h:MSSQLSvc@SERVER.EXAMPLE.COM:InstanceA'],
              expected_msg=instance_princ)
    for host in ('server.example.com:instancea',
                 'server.example.com:InstanceB', 'server.example.com',
                 'server.example.com:'):
        realm.run(cmd + ['h:MSSQLSvc@server.example.com:InstanceA',
                         'h:MSSQLSvc', 'h:MSSQLSvc@' + host],
                  expected_code=1, expected_msg=bad_name_msg)
    realm.run(cmd + ['h:MSSQLSvc@server.example.com:1433', 'h:MSSQLSvc',
                     'h:MSSQLSvc@SERVER.EXAMPLE.COM:1433'],
              expected_msg=port_princ)
    realm.run(cmd + ['h:MSSQLSvc@server.example.com:1433', 'h:MSSQLSvc',
                     'h:MSSQLSvc@server.example.com:1434'],
              expected_code=1, expected_msg=bad_name_msg)
    realm.run(cmd + ['h:host@' + hostname, 'h:host',
                     'h:host@' + hostname + ':1433'],
              expected_code=1, expected_msg=bad_name_msg)
    realm.run(cmd + ['h:host@2001:db8::a', 'h:host', 'h:host@2001:DB8::A'],
              expected_msg=ipv6_princ)
    realm.run(cmd + ['h:host@2001:db8::a', 'h:host', 'h:host@2001:db8::b'],
              expected_code=1, expected_msg=bad_name_msg)

# Force a different realm on the second import to exercise hostless
# comparisons even when the machine's hostname is fully qualified.
hostless_conf = {'libdefaults': {'dns_canonicalize_hostname': 'false'},
                 'domain_realm': {hostname: 'OTHER.REALM'}}
hostless_env = realm.special_env('hostless', False, krb5_conf=hostless_conf)
hostless = dict(canon1)
hostless['T_ACCNAME_CONT_KRB5_CONFIG'] = hostless_env['KRB5_CONFIG']

for options in ([], ['--spnego']):
    cmd = ['./t_accname'] + options
    realm.run(cmd + ['h:host', 'h:host', 'h:host'], env=hostless,
              expected_msg=realm.host_princ)
    realm.run(cmd + ['h:host', 'h:host', 'h:service1'], env=hostless,
              expected_code=1, expected_msg=bad_name_msg)
    realm.run(cmd + ['h:host', 'h:host', 'h:host@' + hostname], env=hostless,
              expected_code=1, expected_msg=bad_name_msg)
    realm.run(cmd + ['h:host@' + hostname, 'h:host', 'h:host'], env=hostless,
              expected_code=1, expected_msg=bad_name_msg)

    # With fallback canonicalization, imported host-based principals have
    # an empty realm.  Explicitly import that same principal in each order.
    empty_realm_princ = 'p:host/' + hostname + '@'
    realm.run(cmd + [empty_realm_princ, 'h:host', 'h:host@' + hostname],
              expected_msg=realm.host_princ)
    realm.run(cmd + ['h:host@' + hostname, 'h:host', empty_realm_princ],
              expected_msg=realm.host_princ)
    realm.run(cmd + ['h:http@localhost', 'h:http', 'h:http@localhost'],
              env=recanon, expected_msg='http/localhost')
    realm.run(cmd + ['h:http@localhost', 'h:http', 'h:http@otherhost'],
              env=recanon, expected_code=1, expected_msg=bad_name_msg)

# Corrupt the encrypted AP-REP while using an equivalent target with a
# different imported principal.  Name matching must not bypass reply
# authentication.  Keep Kerberos framing intact so decryption is exercised.
realm.run(['./t_accname', '--corrupt-reply', 'h:http@localhost', 'h:http',
           'h:http@localhost'], env=recanon, expected_code=1,
          expected_msg='gss_init_sec_context: Decrypt integrity check failed')

# Test krb5_gss_import_cred.
realm.run(['./t_imp_cred', 'p:service1/barack'])
realm.run(['./t_imp_cred', 'p:service1/barack', 'service1/barack'])
realm.run(['./t_imp_cred', 'p:service1/andrew', 'service1/abraham'])
realm.run(['./t_imp_cred', 'p:service2/dwight'], expected_code=1,
          expected_msg=' not found in keytab')

# Verify that we can't acquire acceptor creds without a keytab.
os.remove(realm.keytab)
out = realm.run(['./t_accname', 'p:abc'], expected_code=1)
if ('gss_acquire_cred: Keytab' not in out or
    'nonexistent or empty' not in out):
    fail('Expected error message not seen for nonexistent keytab')

realm.stop()

# Re-run the last acceptor name test with ignore_acceptor_hostname set
# and the principal for the mismatching hostname in the keytab.
ignore_conf = {'libdefaults': {'ignore_acceptor_hostname': 'true'}}
realm = K5Realm(krb5_conf=ignore_conf)
realm.run([kadminl, 'addprinc', '-randkey', 'host/-nomatch-'])
realm.run([kadminl, 'xst', 'host/-nomatch-'])
realm.run(['./t_accname', 'p:host/-nomatch-',
           'h:host@%s' % socket.gethostname()], expected_msg='host/-nomatch-')

realm.stop()

# Make sure a GSSAPI acceptor can handle cross-realm tickets with a
# transited field.  (Regression test for #7639.)
r1, r2, r3 = cross_realms(3, xtgts=((0,1), (1,2)),
                          create_user=False, create_host=False,
                          args=[{'realm': 'A.X', 'create_user': True},
                                {'realm': 'X'},
                                {'realm': 'B.X', 'create_host': True}])
os.rename(r3.keytab, r1.keytab)
r1.run(['./t_accname', 'p:' + r3.host_princ, 'h:host'])
r1.stop()
r2.stop()
r3.stop()

### Test gss_inquire_cred behavior.

realm = K5Realm()

# Test deferred resolution of the default ccache for initiator creds.
realm.run(['./t_inq_cred'], expected_msg=realm.user_princ)
realm.run(['./t_inq_cred', '-k'], expected_msg=realm.user_princ)
realm.run(['./t_inq_cred', '-s'], expected_msg=realm.user_princ)

# Test picking a name from the keytab for acceptor creds.
realm.run(['./t_inq_cred', '-a'], expected_msg=realm.host_princ)
realm.run(['./t_inq_cred', '-k', '-a'], expected_msg=realm.host_princ)
realm.run(['./t_inq_cred', '-s', '-a'], expected_msg=realm.host_princ)

# Test client keytab initiation (non-deferred) with a specified name.
realm.extract_keytab(realm.user_princ, realm.client_keytab)
os.remove(realm.ccache)
realm.run(['./t_inq_cred', '-k'], expected_msg=realm.user_princ)

# Test deferred client keytab initiation and GSS_C_BOTH cred usage.
os.remove(realm.client_keytab)
os.remove(realm.ccache)
shutil.copyfile(realm.keytab, realm.client_keytab)
realm.run(['./t_inq_cred', '-k', '-b'], expected_msg=realm.host_princ)

# Test gss_export_name behavior.
realm.run(['./t_export_name', 'u:x'], expected_msg=\
          '0401000B06092A864886F7120102020000000D78404B5242544553542E434F4D\n')
realm.run(['./t_export_name', '-s', 'u:xyz'],
          expected_msg='0401000806062B06010505020000000378797A\n')
realm.run(['./t_export_name', 'p:a@b'],
          expected_msg='0401000B06092A864886F71201020200000003614062\n')
realm.run(['./t_export_name', '-s', 'p:a@b'],
          expected_msg='0401000806062B060105050200000003614062\n')

# Test that composite-export tokens can be imported.
realm.run(['./t_export_name', '-c', 'p:a@b'], expected_msg=
          '0402000B06092A864886F7120102020000000361406200000000\n')

# Test gss_inquire_mechs_for_name behavior.
krb5_mech = '{ 1 2 840 113554 1 2 2 }'
spnego_mech = '{ 1 3 6 1 5 5 2 }'
out = realm.run(['./t_inq_mechs_name', 'p:a@b'])
if krb5_mech not in out:
    fail('t_inq_mechs_name (principal)')
out = realm.run(['./t_inq_mechs_name', 'u:x'])
if krb5_mech not in out or spnego_mech not in out:
    fail('t_inq_mecs_name (user)')
out = realm.run(['./t_inq_mechs_name', 'h:host'])
if krb5_mech not in out or spnego_mech not in out:
    fail('t_inq_mecs_name (hostbased)')

# Test that accept_sec_context can produce an error token and
# init_sec_context can interpret it.
realm.run(['./t_err', 'p:' + realm.host_princ])
realm.run(['./t_err', '--spnego', 'p:' + realm.host_princ])

# Test the GSS_KRB5_CRED_NO_CI_FLAGS_X cred option.
realm.run(['./t_ciflags', 'p:' + realm.host_princ])

# Test that inquire_context works properly, even on incomplete
# contexts.
realm.run(['./t_inq_ctx', 'user', password('user'), 'p:%s' % realm.host_princ])

if runenv.sizeof_time_t <= 4:
    skip_rest('y2038 GSSAPI tests', 'platform has 32-bit time_t')

# Test lifetime results, using a realm with a large maximum lifetime
# so that we can test ticket end dates after y2038.
realm.stop()
conf = {'realms': {'$realm': {'max_life': '9000d'}}}
realm = K5Realm(kdc_conf=conf, get_creds=False)

# Check a lifetime string result against an expected number value (or None).
# Allow some variance due to time elapsed during the tests.
def check_lifetime(msg, val, expected):
    if expected is None and val != 'indefinite':
        fail('%s: expected indefinite, got %s' % (msg, val))
    if expected is not None and val == 'indefinite':
        fail('%s: expected %d, got indefinite' % (msg, expected))
    if expected is not None and abs(int(val) - expected) > 100:
        fail('%s: expected %d, got %s' % (msg, expected, val))

realm.kinit(realm.user_princ, password('user'), flags=['-l', '8500d'])
out = realm.run(['./t_lifetime', 'p:' + realm.host_princ, str(8000 * 86400)])
ln = out.split('\n')
check_lifetime('icred gss_acquire_cred', ln[0], 8500 * 86400)
check_lifetime('icred gss_inquire_cred', ln[1], 8500 * 86400)
check_lifetime('acred gss_acquire_cred', ln[2], None)
check_lifetime('acred gss_inquire_cred', ln[3], None)
check_lifetime('ictx gss_init_sec_context', ln[4], 8000 * 86400)
check_lifetime('ictx gss_inquire_context', ln[5], 8000 * 86400)
check_lifetime('ictx gss_context_time', ln[6], 8000 * 86400)
check_lifetime('actx gss_accept_sec_context', ln[7], 8000 * 86400 + 300)
check_lifetime('actx gss_inquire_context', ln[8], 8000 * 86400 + 300)
check_lifetime('actx gss_context_time', ln[9], 8000 * 86400 + 300)

realm.stop()

# Test auto_fast_armor with IAKERB driving the state machine.
if pkinit_enabled:
    mark('IAKERB with auto_fast_armor')
    afa_conf = {'realms': {'$realm': {'auto_fast_armor': 'true'}}}
    realm = K5Realm(krb5_conf=afa_conf, get_creds=False, pkinit=True)
    realm.run([kadminl, 'modprinc', '+preauth', realm.user_princ])
    realm.addprinc('WELLKNOWN/ANONYMOUS')
    msgs = ('Acquiring anonymous PKINIT armor ticket for FAST',
            'Getting initial credentials for WELLKNOWN/ANONYMOUS',
            'Using FAST due to armor ccache negotiation result',
            'Preauth module encrypted_challenge (138) (real) returned: 0')
    realm.run(['./t_iakerb', 'p:' + realm.user_princ, password('user'),
               'h:host@' + hostname, 'h:host'], expected_trace=msgs)
else:
    print('Skipping IAKERB auto_fast_armor test: PKINIT not built')

success('GSSAPI tests')
