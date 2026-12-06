# Sample for own-ps-sql: must not be caught. Values handed over apart from the text.
function Get-User {
    param([string]$Name, $Connection)
    $rows = Invoke-Sqlcmd -ServerInstance 'db' -Query 'SELECT * FROM users WHERE name = $(Name)' -Variable "Name=$Name"
    $cmd = $Connection.CreateCommand()
    $cmd.CommandText = 'SELECT * FROM users WHERE name = @name'
    [void]$cmd.Parameters.AddWithValue('@name', $Name)
    $cmd.ExecuteReader()
}
