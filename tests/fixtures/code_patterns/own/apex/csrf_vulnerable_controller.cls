// The extension csrf_vulnerable.page runs as its action: it changes the record it is handed.
public with sharing class csrf_vulnerable_controller {
    private final ApexPages.StandardController std;

    public csrf_vulnerable_controller(ApexPages.StandardController std) {
        this.std = std;
    }

    public PageReference markPaid() {
        Order__c o = (Order__c) std.getRecord();
        o.Status__c = 'Paid';
        update o;
        return new PageReference('/' + o.Id);
    }
}
