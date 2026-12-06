// Sample for sf-apex-sql (a Visualforce controller and an Apex REST resource): must be caught on
// the marked lines. URL parameters pasted into SOQL.
public with sharing class CaseListController {
    public List<Case> cases { get; set; }

    public void load() {
        String status = ApexPages.currentPage().getParameters().get('status');
        cases = Database.query('SELECT Id, Subject FROM Case WHERE Status = \'' + status + '\''); // expect: sf-apex-sql
    }
}

@RestResource(urlMapping='/orders/*')
global with sharing class OrderResource {
    @HttpGet
    global static List<Order> byOwner() {
        String owner = RestContext.request.params.get('owner');
        return Database.query('SELECT Id FROM Order WHERE Owner.Name = \'' + owner + '\''); // expect: sf-apex-sql
    }
}
