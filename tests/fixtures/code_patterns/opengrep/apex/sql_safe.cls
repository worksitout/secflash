// Careful sample for sf-apex-sql: a query written in the code binds the value, quotes are
// escaped, or the value is read out as a number.
public with sharing class AccountSearchController {
    @AuraEnabled(cacheable=true)
    public static List<Account> search(String term) {
        String pattern = '%' + term + '%';
        return [SELECT Id, Name FROM Account WHERE Name LIKE :pattern WITH USER_MODE];
    }

    @AuraEnabled
    public static List<Account> byName(String name) {
        String safeName = String.escapeSingleQuotes(name);
        return Database.query('SELECT Id FROM Account WHERE Name = \'' + safeName + '\'', AccessLevel.USER_MODE);
    }

    public List<Account> page() {
        Integer size = Integer.valueOf(ApexPages.currentPage().getParameters().get('size'));
        return Database.query('SELECT Id FROM Account LIMIT ' + size);
    }

    public static List<Order__c> rest() {
        RestRequest req = RestContext.request;
        String customer = String.escapeSingleQuotes(req.params.get('customer'));
        return Database.query('SELECT Id FROM Order__c WHERE Customer__c = \'' + customer + '\'');
    }
}
