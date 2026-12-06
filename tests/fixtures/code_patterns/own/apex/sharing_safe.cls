// Careful sample for own-apex-sharing and own-apex-crud: with sharing, queries in user mode and
// records stripped of fields the user may not edit; a batch job without sharing that no request
// reaches.
public with sharing class OpportunityController {
    @AuraEnabled(cacheable=true)
    public static List<Opportunity> mine() {
        return [SELECT Id, Name, Amount FROM Opportunity WITH USER_MODE];
    }

    @AuraEnabled
    public static void close(Opportunity opp) {
        SObjectAccessDecision decision = Security.stripInaccessible(AccessType.UPDATABLE, new List<Opportunity>{ opp });
        update decision.getRecords();
    }
}

public without sharing class NightlyCleanup implements Database.Batchable<SObject> {
    public Database.QueryLocator start(Database.BatchableContext ctx) {
        return Database.getQueryLocator('SELECT Id FROM Task WHERE IsClosed = true');
    }
}
