#!/usr/bin/perl
# Payment client that checks certificates; a server that asks visitors for none.
use strict;
use LWP::UserAgent;
use IO::Socket::SSL;

my $ua = LWP::UserAgent->new(ssl_opts => { verify_hostname => 1, SSL_ca_file => '/etc/ssl/ca.pem' });
my $server = IO::Socket::SSL->new(
    LocalPort       => 8443,
    Listen          => 10,
    SSL_server      => 1,
    SSL_verify_mode => SSL_VERIFY_NONE,
    SSL_cert_file   => '/etc/ssl/site.pem',
);
my $sock = IO::Socket::SSL->new(PeerHost => 'pay.example.com:443', SSL_verify_mode => SSL_VERIFY_PEER);
# my $bad = HTTP::Tiny->new(verify_SSL => 0);
use Getopt::Long;
my $web = Mojo::UserAgent->new;
GetOptions('k|insecure' => sub { $web->insecure(1) }, 'v|verbose' => \my $verbose);
