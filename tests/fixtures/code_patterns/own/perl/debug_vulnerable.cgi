#!/usr/bin/perl
# Shop front page.
use strict;
use CGI;
use CGI::Carp qw(fatalsToBrowser);  # expect: own-pl-debug

my $q = CGI->new;
print $q->header, "<h1>Shop</h1>";
