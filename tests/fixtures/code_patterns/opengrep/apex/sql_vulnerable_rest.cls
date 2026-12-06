// Sample for sf-apex-sql (Apex REST): the request is kept in a variable first, then a query
// parameter is pasted into SOQL.
@RestResource(urlMapping='/orders/*')
global with sharing class OrderSearchApi {
    @HttpGet
    global static void search() {
        RestRequest req = RestContext.request;
        String customer = req.params.get('customer');
        String soql = 'SELECT Id, Total__c FROM Order__c WHERE Customer__c = \'' + customer + '\'';
        RestContext.response.responseBody = Blob.valueOf(JSON.serialize(Database.query(soql))); // expect: sf-apex-sql
    }
}
