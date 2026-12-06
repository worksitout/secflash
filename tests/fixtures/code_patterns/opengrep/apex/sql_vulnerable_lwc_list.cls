// Sample for sf-apex-sql: must be caught on the marked lines. What a Lightning web component
// hands an @AuraEnabled method, put into a list first or handed over as a list of texts.
public with sharing class MaintenanceController {
    @AuraEnabled(cacheable=false)
    public static List<Notice__c> getNotices(String appContext) {
        List<String> filters = new List<String>{'System'};
        filters.add(appContext);
        String clause = '\'' + String.join(filters, '\',\'') + '\'';
        return Database.query('SELECT Id FROM Notice__c WHERE App__c INCLUDES (' + clause + ')'); // expect: sf-apex-sql
    }

    @AuraEnabled
    public static List<Opportunity> getFiltered(List<String> fieldFilters) {
        String whereClause = '';
        for (String filter : fieldFilters) {
            whereClause += filter;
        }
        return Database.query('SELECT Id FROM Opportunity WHERE ' + whereClause); // expect: sf-apex-sql
    }
}
