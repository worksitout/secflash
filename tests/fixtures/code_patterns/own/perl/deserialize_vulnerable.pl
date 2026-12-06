#!/usr/bin/perl
# Saved cart, restored from a cookie and a posted field.
use strict;
use CGI;
use Storable qw(thaw);
use MIME::Base64 qw(decode_base64);
use YAML;

my $q    = CGI->new;
my $cart = thaw($q->cookie('cart'));  # expect: own-pl-deserialize
my $prefs = YAML::Load($q->param('prefs'));  # expect: own-pl-deserialize
print $q->header;
