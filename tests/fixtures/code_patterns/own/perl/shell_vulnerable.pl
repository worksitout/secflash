#!/usr/bin/perl
# Network tools page (Mojolicious::Lite) and a backup helper.
use Mojolicious::Lite;

get '/ping' => sub {
    my $c    = shift;
    my $host = $c->param('host');
    my $out  = `ping -c 1 $host`;  # expect: own-pl-shell
    system("nslookup " . $c->param('name'));  # expect: own-pl-shell
    my $trace = qx{traceroute $host};  # expect: own-pl-shell
    open(my $fh, "-|", "dig $host") or die;  # expect: own-pl-shell
    open(WHOIS, "whois $host |") or die;  # expect: own-pl-shell
    $c->render(text => $out);
};

sub backup {
    my ($dir) = @_;
    system "tar czf /backups/site.tgz $dir";  # expect: own-pl-shell
    exec($ENV{EDITOR} . " notes.txt");  # expect: own-pl-shell
}

app->start;
