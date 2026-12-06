// The extension csrf_safe.page uses: its action reads, and a button changes the record.
public with sharing class csrf_safe_controller {
    private final ApexPages.StandardController std;
    public Order__c order { get; private set; }

    public csrf_safe_controller(ApexPages.StandardController std) {
        this.std = std;
    }

    public PageReference loadOrder() {
        order = (Order__c) std.getRecord();
        return null;
    }

    public PageReference markPaid() {
        order.Status__c = 'Paid';
        update order;
        return null;
    }
}
