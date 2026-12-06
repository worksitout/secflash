#!/usr/bin/perl
# File download page (Mojolicious controller).
package Shop::Controller::Files;
use Mojo::Base 'Mojolicious::Controller';
use File::Slurp qw(read_file);

sub show {
    my $c    = shift;
    my $name = $c->param('name');
    open(my $fh, '<', "/var/shop/files/$name") or die;  # expect: own-pl-path
    my $text = read_file("/var/shop/notes/" . $c->param('note'));  # expect: own-pl-path
    unlink($c->req->param('old'));  # expect: own-pl-path
    $c->reply->file("/var/shop/public/$name");  # expect: own-pl-path
    my $page = slurp("/var/shop/pages/" . $c->param('page'));  # expect: own-pl-path
    my $up = $c->req->upload('scan');
    $up->move_to("/var/shop/scans/" . $up->filename);  # expect: own-pl-path
}

1;
