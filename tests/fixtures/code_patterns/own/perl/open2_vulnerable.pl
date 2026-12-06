#!/usr/bin/perl
# Log viewer with the old two-argument open.
use strict;
use CGI qw(param);

my $log = param('log');
open(LOG, $log) or die "cannot open";  # expect: own-pl-open2
my $file = shift @ARGV;
open my $in, "$file" or die;  # expect: own-pl-open2
print while <LOG>;
