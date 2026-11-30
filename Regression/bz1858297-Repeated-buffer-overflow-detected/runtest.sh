#!/bin/bash
# vim: dict+=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /CoreOS/rsyslog/Regression/bz1858297-Repeated-buffer-overflow-detected
#   Description: Test for BZ#1858297 (Repeated "buffer overflow detected")
#   Author: Dalibor Pospisil <dapospis@redhat.com>
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2020 Red Hat, Inc.
#
#   This copyrighted material is made available to anyone wishing
#   to use, modify, copy, or redistribute it subject to the terms
#   and conditions of the GNU General Public License version 2.
#
#   This program is distributed in the hope that it will be
#   useful, but WITHOUT ANY WARRANTY; without even the implied
#   warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
#   PURPOSE. See the GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public
#   License along with this program; if not, write to the Free
#   Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
#   Boston, MA 02110-1301, USA.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Include Beaker environment
. /usr/bin/rhts-environment.sh || :
. /usr/share/beakerlib/beakerlib.sh || exit 1

PACKAGE="rsyslog"

rlJournalStart && {
  rlPhaseStartSetup && {
    rlRun "rlImport --all" 0 "Import libraries" || rlDie "cannot continue"
    rlRun "rlCheckRecommended; rlCheckRequired" || rlDie "cannot continue"
    CleanupRegister 'rlRun "rsyslogCleanup"'
    rlRun "rsyslogSetup"
    rlRun "TmpDir=\$(mktemp -d)" 0 "Creating tmp directory"
    CleanupRegister "rlRun 'rm -r $TmpDir' 0 'Removing tmp directory'"
    CleanupRegister 'rlRun "popd"'
    rlRun "pushd $TmpDir"
    CleanupRegister 'rlRun "systemctl daemon-reload"'
    CleanupRegister 'rlRun "rlFileRestore"'
    CleanupRegister 'rlRun "rm -rf /var/log/test*"'
    rlRun "rlFileBackup --clean /etc/systemd/system/rsyslog.service.d/"
    rlRun "mkdir -p /etc/systemd/system/rsyslog.service.d"
    rlRun "echo -e '[Service]\nLimitNOFILE=16384' > /etc/systemd/system/rsyslog.service.d/10-LimitNOFILE.conf"
    rlRun "ulimit -n 16384"
    rlRun "systemctl daemon-reload"
    cat >ca.tmpl <<EOF
organization = "Red Hat"
unit = "GSS"
locality = "Brno"
state = "Moravia"
country = CZ
cn = "rsyslog+gnutls"
serial = 001
expiration_days = 365
dns_name = "$(hostname)"
ip_address = "127.0.0.1"
email = "root@$(hostname)"
crl_dist_points = "http://127.0.0.1/getcrl/"
ca
cert_signing_key
crl_signing_key
EOF
    rlRun "certtool --generate-privkey --outfile ca-key.pem" 0 "Generate key for CA"
    rlRun "certtool --generate-self-signed --load-privkey ca-key.pem --template ca.tmpl --outfile ca-cert.pem" 0 "Generate self-signed CA cert"

    cat >server.tmpl <<EOF
organization = "Red Hat"
unit = "GSS"
locality = "Brno"
state = "Moravia"
country = CZ
cn = "$(hostname)"
serial = 002
expiration_days = 365
dns_name = "$(hostname)"
EOF
    cat server.tmpl
    rlRun "certtool --generate-privkey --outfile server-key.pem --bits 2048" 0 "Generate key for server"
    rlRun "certtool --generate-request --template server.tmpl --load-privkey server-key.pem --outfile server-request.pem" 0 "Generate server cert request"
    rlRun "certtool --generate-certificate --template server.tmpl --load-request server-request.pem  --outfile server-cert.pem --load-ca-certificate ca-cert.pem --load-ca-privkey ca-key.pem" 0 "Generate server cert"

    cat >client.tmpl <<EOF
organization = "Red Hat"
unit = "GSS"
locality = "Brno"
state = "Moravia"
country = CZ
cn = "$(hostname)"
serial = 002
expiration_days = 365
dns_name = "$(hostname)"
EOF
    cat client.tmpl
    rlRun "certtool --generate-privkey --outfile client-key.pem --bits 2048" 0 "Generate key for client"
    rlRun "certtool --generate-request --template client.tmpl --load-privkey client-key.pem --outfile client-request.pem" 0 "Generate client cert request"
    rlRun "certtool --generate-certificate --template client.tmpl --load-request client-request.pem  --outfile client-cert.pem --load-ca-certificate ca-cert.pem --load-ca-privkey ca-key.pem" 0 "Generate client cert"

    rlRun "cp *.pem /etc/rsyslog.d/"
    rlRun "chmod 400 /etc/rsyslog.d/* && restorecon -R /etc/rsyslog.d"

    rsyslogConfigAddTo "GLOBALS" <<EOF
global(
    DefaultNetstreamDriver="gtls"
    DefaultNetstreamDriverCAFile="/etc/rsyslog.d/ca-cert.pem"
    DefaultNetstreamDriverCertFile="/etc/rsyslog.d/server-cert.pem"
    DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/server-key.pem"
)
EOF
    rsyslogConfigAddTo "MODULES" <<EOF
module( load="imtcp"

        # Update if handling large numbers of clients
        MaxSessions = "8000"

        StreamDriver.Name = "gtls"
        StreamDriver.Mode = "1"

        StreamDriver.AuthMode = "x509/name"
        PermittedPeer = [ "$(hostname)" ]
)
input(type="imtcp" port="6514")
EOF
    rsyslogPrintEffectiveConfig -n
    rlRun "rsyslogServiceStart"
    rlPhaseEnd
  }

  rlPhaseStartTest && {
    rsyslogResetLogFilePointer /var/log/messages
    journal_cursor=$(journalctl -u rsyslog -n 0 --show-cursor 2>/dev/null | grep 'cursor:' | sed 's/.*cursor: //')
    rlLogInfo "Opening 1024 connections to test for buffer overflow"
    # Hold the connections open via a single fifo instead of a dedicated
    # `sleep | nc` pipeline per connection.  The pipeline variant spawns
    # three processes per connection (about 3000 in total) which can
    # exhaust memory on smaller guests - seen on aarch64 where the test
    # died with "fork: Cannot allocate memory" and a segfault.  With the
    # fifo there is only one nc process per connection.
    rlRun "mkfifo $TmpDir/hold" 0 "Create fifo to hold the connections open"
    exec 9<>$TmpDir/hold
    CleanupRegister "rlRun 'kill \$CONN_PIDS 2>/dev/null' 0-255 'Closing the test connections'"
    CONN_PIDS=""
    progressHeader 1024
    for ((i = 30000; i <= 31024; i++)); do
      nc --ssl --ssl-cert /etc/rsyslog.d/client-cert.pem \
        --ssl-key /etc/rsyslog.d/client-key.pem \
        127.0.0.1 6514 <$TmpDir/hold &>/dev/null &
      CONN_PIDS+=" $!"
      progressDraw $((i - 30000))
    done
    progressFooter
    # make sure the connections were really established, otherwise the
    # buffer-overflow scenario would silently not be exercised
    # (do not combine "state established" with a dport filter expression,
    # ss returns no rows for such a combination)
    sleep 5
    ESTAB=$(ss -tn '( dport = :6514 )' | grep -c ESTAB)
    rlAssertGreaterOrEqual "At least 1000 TLS connections should be established" $ESTAB 1000
    rlRun "echo 'muj test' | nc --ssl --ssl-cert /etc/rsyslog.d/client-cert.pem --ssl-key /etc/rsyslog.d/client-key.pem 127.0.0.1 6514"
    rlRun -s "journalctl -u rsyslog -l --after-cursor='$journal_cursor' --no-pager"
    rlAssertNotGrep "code=dumped" $rlRun_LOG
    rlAssertNotGrep "code=killed" $rlRun_LOG
    rm -f $rlRun_LOG
    rlRun "rsyslogServiceStatus"
    sleepWithProgress 15
    rlRun "rsyslogCatLogFileFromPointer /var/log/messages | grep 'muj test'"
    rlPhaseEnd
  }

  rlPhaseStartCleanup && {
    CleanupDo
    rlPhaseEnd
  }
  rlJournalPrintText
  rlJournalEnd
}
