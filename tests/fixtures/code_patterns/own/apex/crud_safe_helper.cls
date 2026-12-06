// Careful sample for own-apex-crud: the access check goes through the project's own helper
// class (crud_safe_access.cls), which wraps the platform's checks.
public with sharing class MemberDirectory {
    @AuraEnabled(cacheable=true)
    public static List<Contact> members() {
        if (!crud_safe_access.canRead(Contact.SObjectType)) {
            return new List<Contact>();
        }
        return [SELECT Id, Name, Phone FROM Contact];
    }
}
