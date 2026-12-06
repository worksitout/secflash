#!/usr/bin/perl
# Shop front page; errors go to the server's log only.
use strict;
use CGI;
use CGI::Carp qw(carpout);

=pod

Turn on use CGI::Carp qw(fatalsToBrowser) only on your own machine.

=cut

my $q = CGI->new;
print $q->header, "<h1>Shop</h1>";
