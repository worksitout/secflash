#!/usr/bin/perl
# Log viewer with a fixed mode on every open.
use strict;
use File::Basename qw(basename);

my $file = shift @ARGV;
open(my $in, '<', $file) or die "cannot open";
open(OUT, ">$file.bak") or die;
open(my $cfg, '/etc/shop.conf') or die;
open(LOG, "<$file") or die;
open(my $all, '<', '/var/log/shop/' . basename($file)) or die;
print while <$in>;
