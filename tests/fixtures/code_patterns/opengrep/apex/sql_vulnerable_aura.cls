// Sample for sf-apex-sql (Lightning and Visualforce remote calls): must be caught on the marked
// lines. Text a component sends pasted into SOQL and SOSL.
public with sharing class AccountSearchController {
    @AuraEnabled(cacheable=true)
    public static List<Account> search(String term) {
        return Database.query('SELECT Id, Name FROM Account WHERE Name LIKE \'%' + term + '%\''); // expect: sf-apex-sql
    }

    @AuraEnabled
    public static Integer countBy(String field, String value) {
        String soql = 'SELECT COUNT() FROM Contact WHERE ' + field + ' = \'' + value + '\'';
        return Database.countQuery(soql); // expect: sf-apex-sql
    }

    @RemoteAction
    global static List<List<SObject>> find(String text) {
        return Search.query('FIND \'' + text + '\' IN ALL FIELDS RETURNING Account(Name)'); // expect: sf-apex-sql
    }
}
