#!/usr/bin/perl
# Link preview (CGI.pm) fetching whatever address it is given.
use strict;
use CGI;
use LWP::UserAgent;
use LWP::Simple qw(get);
use HTTP::Tiny;

my $q   = CGI->new;
my $ua  = LWP::UserAgent->new;
my $url = $q->param('url');
my $res = $ua->get($url);  # expect: own-pl-ssrf
my $page = get($q->param('page'));  # expect: own-pl-ssrf
my $r = HTTP::Tiny->new->get("https://" . $q->param('host') . "/status");  # expect: own-pl-ssrf
print $q->header, $res->decoded_content;
