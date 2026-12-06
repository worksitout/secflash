#!/usr/bin/perl
# Saved cart kept as JSON; Storable only for the app's own cache file.
use strict;
use CGI;
use JSON::PP qw(decode_json);
use Storable qw(retrieve);

my $q     = CGI->new;
my $cart  = decode_json($q->cookie('cart') // '{}');
my $cache = retrieve('/var/cache/shop/menu.sto');
print $q->header;
