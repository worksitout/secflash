#!/usr/bin/perl
# The same page keeping only the file's own name, or a number.
package Shop::Controller::Files;
use Mojo::Base 'Mojolicious::Controller';
use File::Basename qw(basename);
use File::Slurp qw(read_file);

sub show {
    my $c    = shift;
    my $name = basename($c->param('name'));
    open(my $fh, '<', "/var/shop/files/$name") or die;
    my $id = int($c->param('note'));
    my $text = read_file("/var/shop/notes/$id.txt");
    unlink('/var/shop/tmp/upload.part');
    $c->reply->file('/var/shop/public/index.html');
    my $page = slurp('/var/shop/pages/home.html');
    my $up = $c->req->upload('scan');
    $up->move_to('/var/shop/scans/' . time() . '.pdf');
}

1;
