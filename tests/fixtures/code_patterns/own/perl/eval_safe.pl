#!/usr/bin/perl
# eval with a block is Perl's try; loading a module by a fixed name is fine.
use strict;
use warnings;

my $ok = eval { risky(); 1 };
eval { die "boom" } or warn $@;
my $json = eval "use JSON::XS; 1";
my $class = 'Shop::Format::' . ucfirst(lc(shift // 'csv'));
eval "require $class";
eval {
    do_work();
};
my $text = "never eval $input";
sub risky { 1 }
sub do_work { 1 }
sub import {
    my $caller = caller;
    eval "package $caller; use Shop::Base -strict; 1" or die $@;
}
