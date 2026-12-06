#!/usr/bin/perl
# Payment client that trusts any certificate.
use strict;
use LWP::UserAgent;
use HTTP::Tiny;
use IO::Socket::SSL;
use Mojo::UserAgent;

my $ua = LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });  # expect: own-pl-tls
$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME} = 0;  # expect: own-pl-tls
my $tiny = HTTP::Tiny->new(verify_SSL => 0);  # expect: own-pl-tls
my $sock = IO::Socket::SSL->new(
    PeerHost        => 'pay.example.com:443',
    SSL_verify_mode => SSL_VERIFY_NONE,  # expect: own-pl-tls
);
my $mojo = Mojo::UserAgent->new->insecure(1);  # expect: own-pl-tls
