# Sample for own-ps-sql and own-ps-sql-built (Pode, Invoke-Sqlcmd, SqlCommand): must be caught on
# the marked lines. Request data and a value pasted into SQL text.
Start-PodeServer {
    Add-PodeRoute -Method Get -Path '/users' -ScriptBlock {
        $name = $WebEvent.Query['name']
        $rows = Invoke-Sqlcmd -ServerInstance 'db' -Query "SELECT * FROM users WHERE name = '$name'" # expect: own-ps-sql
        Write-PodeJsonResponse -Value $rows
    }
}

function Remove-Order {
    param([string]$OrderId, $Connection)
    $cmd = $Connection.CreateCommand()
    $cmd.CommandText = "DELETE FROM orders WHERE id = '$OrderId'" # expect: own-ps-sql-built
    $cmd.ExecuteNonQuery()
}
