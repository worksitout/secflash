#!/usr/bin/perl
# Link preview that only fetches the shop's own status pages, by a fixed name.
use strict;
use CGI;
use LWP::UserAgent;

my %PAGES = (status => 'https://status.example.com/', news => 'https://news.example.com/');
my $q   = CGI->new;
my $ua  = LWP::UserAgent->new;
my $res = $ua->get('https://status.example.com/api');
my $id  = int($q->param('id'));
my $one = $ua->get("https://api.example.com/items/$id");
print $q->header, $res->decoded_content;
