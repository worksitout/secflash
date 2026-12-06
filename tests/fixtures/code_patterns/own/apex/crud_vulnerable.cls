// Sample for own-apex-crud: must be caught on the marked lines. An Apex REST class whose entry
// method hands the request to private helpers, a Visualforce controller whose constructor reads
// a page parameter, and an invocable method; none checks object or field permissions.
@RestResource(urlMapping='/members/*')
global with sharing class MemberApi {
    @HttpGet
    global static void route() {
        String action = RestContext.request.params.get('action');
        if (action == 'find') {
            find();
        } else {
            remove();
        }
    }

    private static void find() {
        String email = RestContext.request.params.get('email');
        List<Contact> found = [SELECT Id, Name, Phone FROM Contact WHERE Email = :email]; // expect: own-apex-crud
        RestContext.response.responseBody = Blob.valueOf(JSON.serialize(found));
    }

    private static void remove() {
        Contact c = new Contact(Id = RestContext.request.params.get('id'));
        delete c; // expect: own-apex-crud
    }

    @InvocableMethod(label='Close cases')
    public static void closeCases(List<Id> caseIds) {
        List<Case> cases = [SELECT Id, Status, Description FROM Case WHERE Id IN :caseIds]; // expect: own-apex-crud
        for (Case c : cases) {
            c.Status = 'Closed';
        }
        update cases;
    }
}

public with sharing class OrderPageController {
    public Order__c order { get; private set; }

    public OrderPageController() {
        String num = ApexPages.currentPage().getParameters().get('order');
        order = [SELECT Name, Address__c, Price__c FROM Order__c WHERE Name = :num]; // expect: own-apex-crud
    }
}
