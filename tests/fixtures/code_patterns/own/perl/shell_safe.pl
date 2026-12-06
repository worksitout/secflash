#!/usr/bin/perl
# The same tools with the program run directly and its arguments as a list.
use Mojolicious::Lite;

get '/ping' => sub {
    my $c    = shift;
    my $host = $c->param('host');
    system('ping', '-c', '1', $host);
    open(my $fh, '-|', 'dig', '+short', $host) or die;
    my $up = `uptime`;
    my $who = qx{whoami};
    system('/usr/bin/true');
    exec { '/usr/bin/whois' } 'whois', $host;
    my $text = "run `ping $host` yourself";
    # system("ping $host");
    $c->render(text => $up);
};

app->start;
