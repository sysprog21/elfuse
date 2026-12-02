#!/bin/sh
# perl.sh - ten steps of the x86_64 perl under box64, run by tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# Each step is checked by its result: fork, a pipe from a child, system, an
# alarm signal, a socket pair and a TCP connection on the loopback address.

exec perl -e '
use strict;
use warnings;
use POSIX ();
use Socket;

# The output is a file, so perl would hold the lines back, and lose them when a
# later step hangs.
$| = 1;

# check NAME, WANT, SUB [, KNOWN, ISSUE]: a wrong result that matches KNOWN is
# the failure that ISSUE describes, and is reported as expected.
sub check {
    my ($name, $want, $f, $known, $issue) = @_;
    my $got = eval { $f->() };
    if (defined $got && $got eq $want) {
        print "PASS $name\n";
    } elsif (defined $got && defined $known && $got =~ $known) {
        print "XFAIL $name: $issue, $got\n";
    } else {
        my $why = defined $got ? "output=[$got]" : "died: $@";
        chomp $why;
        my $report = "$why expected=[$want]";
        $report =~ s/\n/\\n/g;
        print "FAIL $name: $report\n";
    }
}

# Write $msg to $w and return what $r reads. A stream may deliver it in pieces,
# so this reads until all of it has arrived.
sub round_trip {
    my ($w, $r, $msg) = @_;
    my $n = syswrite $w, $msg;
    die "write: $!" unless defined $n;
    die "write: $n byte(s) written" unless $n == length($msg);
    my $got = "";
    while (length($got) < length($msg)) {
        $n = sysread $r, $got, length($msg) - length($got), length($got);
        die "read: $!" unless defined $n;
        die "read: end of file after [$got]" unless $n;
    }
    $got;
}

check("hash", "a=1,b=2", sub {
    my %h = (a => 1, b => 2);
    join ",", map { "$_=$h{$_}" } sort keys %h;
});
check("regex", "123", sub { ("abc123def" =~ /(\d+)/)[0] });
check("fork", "child=5", sub {
    my $p = fork();
    die "fork: $!" unless defined $p;
    POSIX::_exit(5) unless $p;
    waitpid($p, 0);
    "child=" . ($? >> 8);
});
check("pipe_open", "piped\n", sub {
    open(my $fh, "-|", "echo", "piped") or die "$!";
    my $all = do { local $/; <$fh> };
    close $fh or die "echo: status=$? error=$!";
    $all;
});
check("system", "true=0", sub { "true=" . system("true") });
check("posix", "3 1970", sub {
    POSIX::floor(3.7) . " " . POSIX::strftime("%Y", gmtime(0));
});
# The alarm has to come after its second, not at once, and the select, which
# would go on for one more, has to end then with EINTR. So both times are taken,
# and the handler is set with sigaction, which runs it when the signal comes:
# perl keeps one from %SIG back until the select has returned. An alarm that
# comes only when the select is over is issue #477: elfuse, not box64, delays the
# signal, because it does not check ITIMER_REAL while a select sleeps, also for
# an aarch64 program. Both times are then about 2 s and the select returns 0, and
# only that is expected to fail, not an early alarm, none, or a select that fails
# or ends after 2.5 s or more. When #477 is fixed, drop the last two arguments,
# the entry in programs.sh, what test-box64-driver.sh expects of them, and what
# this comment and docs/testing.md say about it.
check("alarm", "alarm=1", sub {
    my $came;
    my ($start) = POSIX::times();
    POSIX::sigaction(POSIX::SIGALRM(),
        POSIX::SigAction->new(sub { ($came) = POSIX::times() }))
        or die "sigaction: $!";
    alarm 1;
    my $n = select(undef, undef, undef, 2);
    my $eintr = $n == -1 && $!{EINTR};
    my $result = $n == -1 ? "$!" : "returned $n";
    my ($end) = POSIX::times();
    alarm 0;
    # A SIGALRM that still comes must not kill perl and lose the next steps.
    $SIG{ALRM} = "IGNORE";
    die "no alarm" unless defined $came;
    my ($signal, $select) =
        map { ($_ - $start) / POSIX::sysconf(POSIX::_SC_CLK_TCK()) } $came, $end;
    return "alarm=1" if $eintr && $signal >= 0.9 && $select < 1.9;
    return "alarm late, after $signal s"
        if $n == 0 && $signal >= 1.9 && $select < 2.5;
    "alarm after $signal s, select ended after $select s: $result";
}, qr/^alarm late/, "#477");
check("socketpair", "sp", sub {
    socketpair(my $x, my $y, AF_UNIX, SOCK_STREAM, 0) or die "$!";
    round_trip($x, $y, "sp");
});
check("sort_big", "0 100002 200000 sorted", sub {
    my @a = map { ($_ * 7919) % 100003 } 1 .. 200000;
    my @s = sort { $a <=> $b } @a;
    my $bad = grep { $s[$_ - 1] > $s[$_] } 1 .. $#s;
    "$s[0] $s[-1] " . @s . ($bad ? " unsorted" : " sorted");
});
check("tcp_lo", "hi", sub {
    socket(my $l, AF_INET, SOCK_STREAM, 0) or die "socket $!";
    bind($l, pack_sockaddr_in(0, inet_aton("127.0.0.1"))) or die "bind $!";
    listen($l, 1) or die "listen $!";
    my ($port) = unpack_sockaddr_in(getsockname($l));
    socket(my $c, AF_INET, SOCK_STREAM, 0) or die "socket $!";
    connect($c, pack_sockaddr_in($port, inet_aton("127.0.0.1")))
        or die "connect $!";
    accept(my $s, $l) or die "accept $!";
    round_trip($c, $s, "hi");
});
'
