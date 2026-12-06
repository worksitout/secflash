#!/usr/bin/perl
# Order lookup, a CGI.pm script.
use strict;
use warnings;
use CGI;
use DBI;

my $q   = CGI->new;
my $dbh = DBI->connect('dbi:Pg:dbname=shop', 'shop', $ENV{DB_PASS});
my $id  = $q->param('id');
my $rows = $dbh->selectall_arrayref("SELECT * FROM orders WHERE id = $id");  # expect: own-pl-sql
my $sql = "DELETE FROM carts WHERE token = '" . $q->cookie('cart') . "'";
$dbh->do($sql);  # expect: own-pl-sql
my $sort = $ENV{'QUERY_STRING'};
my $sth = $dbh->prepare(qq{SELECT name FROM items ORDER BY $sort});  # expect: own-pl-sql
print $q->header('text/plain'), scalar(@$rows), "\n";
