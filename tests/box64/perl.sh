#!/bin/sh
# perl.sh - ten steps of the x86_64 perl under box64, run by tests/test-box64.sh
#
# Copyright 2026 elfuse contributors
# SPDX-License-Identifier: Apache-2.0
#
# The steps of the perl script of the box64 survey (issue 561), each checked by
# its result: fork, a pipe from a child, system, an alarm signal, a socket pair
# and a TCP connection on the loopback address.

exec perl -e '
use strict;
use warnings;
use POSIX ();
use Socket;

sub check {
    my ($name, $want, $f) = @_;
    my $got = eval { $f->() };
    if (defined $got && $got eq $want) {
        print "PASS $name\n";
    } else {
        my $why = defined $got ? "output=[$got]" : "died: $@";
        chomp $why;
        print "FAIL $name: $why expected=[$want]\n";
    }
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
check("pipe_open", "piped", sub {
    open(my $fh, "-|", "echo", "piped") or die "$!";
    my $l = <$fh>;
    close $fh;
    chomp $l;
    $l;
});
check("system", "true=0", sub { "true=" . system("true") });
check("posix", "3 1970", sub {
    POSIX::floor(3.7) . " " . POSIX::strftime("%Y", gmtime(0));
});
check("alarm", "alarm=1", sub {
    my $got = 0;
    local $SIG{ALRM} = sub { $got = 1 };
    alarm 1;
    select(undef, undef, undef, 2);
    "alarm=$got";
});
check("socketpair", "sp", sub {
    socketpair(my $x, my $y, AF_UNIX, SOCK_STREAM, 0) or die "$!";
    syswrite $x, "sp";
    sysread $y, my $buf, 2;
    $buf;
});
check("sort_big", "0 100002", sub {
    my @a = map { ($_ * 7919) % 100003 } 1 .. 200000;
    my @s = sort { $a <=> $b } @a;
    "$s[0] $s[-1]";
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
    syswrite $c, "hi";
    sysread $s, my $b, 2;
    $b;
});
'
