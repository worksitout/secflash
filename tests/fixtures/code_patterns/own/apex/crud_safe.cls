// Careful sample for own-apex-crud and own-apex-sharing: the org's own settings and record ids
// only; a controller that checks access through the project's permission helper held in a
// variable; a helper no request reaches.
public without sharing class OrgInfoController {
    @AuraEnabled(cacheable=true)
    public static String podName() {
        return [SELECT InstanceName FROM Organization].InstanceName;
    }

    @AuraEnabled(cacheable=true)
    public static List<Feature_Flag__mdt> flags() {
        return [SELECT DeveloperName, Enabled__c FROM Feature_Flag__mdt];
    }
}

public with sharing class CopyAddressController {
    private UTIL_Permissions perms = new UTIL_Permissions();
    public Boolean canCopy { get; private set; }

    public CopyAddressController() {
        Id recordId = ApexPages.currentPage().getParameters().get('id');
        SObject target = [SELECT Id FROM Contact WHERE Id = :recordId];
        canCopy = perms.canRead(Contact.SObjectType, new Set<SObjectField>{ Contact.MailingCity });
    }
}

public with sharing class MemberCounter {
    @AuraEnabled
    public static Integer total() {
        return [SELECT COUNT() FROM Contact];
    }

    public static List<Contact> nightly() {
        return [SELECT Id, Name, Phone FROM Contact];
    }
}
