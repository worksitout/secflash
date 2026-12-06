// Sample for own-apex-sharing and own-apex-crud: must be caught on the marked lines. A Lightning
// controller that runs without sharing, reads and changes records, and checks no object or
// field permission.
public without sharing class OpportunityController { // expect: own-apex-sharing
    @AuraEnabled(cacheable=true)
    public static List<Opportunity> mine() {
        return [SELECT Id, Name, Amount FROM Opportunity]; // expect: own-apex-crud
    }

    @AuraEnabled
    public static void close(Id oppId) {
        Opportunity opp = new Opportunity(Id = oppId, StageName = 'Closed Won');
        update opp; // expect: own-apex-crud
    }

    private static Integer helper() {
        return [SELECT COUNT() FROM Opportunity];
    }
}
