// Careful sample for own-apex-crud: the project's own permission helper checks the object and
// its fields before the records are read.
public with sharing class DonationListController {
    @AuraEnabled(cacheable=true)
    public static List<Opportunity> recent(Id accountId) {
        if (!Shop_Permissions.getInstance().canRead(Opportunity.SObjectType, new Set<SObjectField>{ Opportunity.Amount })) {
            throw new AuraHandledException('No access');
        }
        return [SELECT Id, Amount FROM Opportunity WHERE AccountId = :accountId];
    }
}
