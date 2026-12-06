package Shop::Report;
# Report helpers: the values come from the caller, pasted into the SQL text.
use strict;
use warnings;

sub totals {
    my ($dbh, $table, $day) = @_;
    my $sql = "SELECT sum(total) FROM $table WHERE day = '$day'";
    return $dbh->selectrow_array($sql);  # expect: own-pl-sql-built
}

sub purge {
    my ($dbh, $before) = @_;
    $dbh->do('DELETE FROM sessions WHERE seen < ' . $before);  # expect: own-pl-sql-built
}

1;
