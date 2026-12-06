#!/usr/bin/perl
# The same lookups with placeholders, quote() and numbers.
use strict;
use warnings;
use CGI;
use DBI;

my $q   = CGI->new;
my $dbh = DBI->connect('dbi:Pg:dbname=shop', 'shop', $ENV{DB_PASS});
my $id  = $q->param('id');
my $rows = $dbh->selectall_arrayref('SELECT * FROM orders WHERE id = ?', undef, $id);
$dbh->do('DELETE FROM carts WHERE token = ?', undef, $q->cookie('cart'));
my $name = $dbh->quote($q->param('name'));
my $sth = $dbh->prepare("SELECT id FROM items WHERE name = $name");
my $page = int($q->param('page'));
$dbh->do("UPDATE stats SET views = views + 1 WHERE page = $page");
my ($code) = $q->param('code') =~ /^(\w{1,8})$/;
my $one = $dbh->selectrow_hashref("SELECT * FROM coupons WHERE code = '$code'");
my $sql = 'SELECT count(*) FROM orders';
my ($n) = $dbh->selectrow_array($sql);
# $dbh->do("DELETE FROM orders WHERE id = $id");
print $q->header('text/plain'), "$n\n";
