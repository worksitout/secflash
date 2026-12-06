#!/usr/bin/perl
# A calculator page (Dancer2) and a plugin loader.
use Dancer2;

get '/calc' => sub {
    my $expr = query_parameters->get('expr');
    my $result = eval $expr;  # expect: own-pl-eval
    my $class = param('format');
    eval "require $class";  # expect: own-pl-eval
    return "= $result";
};

sub run_hook {
    my ($code) = @_;
    eval "sub { $code }";  # expect: own-pl-eval
}

start;
